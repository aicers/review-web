//! Tests of what a caller gets, and what is logged, when a row cannot be decoded.

use review_database::{
    AgentKind, AgentStatus, AlertCloseReason, AlertPause, AlertSensorPort, AlertSettingRevision,
    ChannelFields, ChannelMember, ChannelSegment, HostAlertThresholds, Lifecycle,
};

use super::*;
use crate::graphql::{
    MockAgentManager,
    logging_test_support::CapturedEvents,
    store_failure::test_support::{assert_store_failure, damage_rows},
};

const HOUR: i64 = 3_600_000_000_000;
/// The revision in a change that is no revision, so the stored one is read.
const UNREADABLE: &str = "no revision";
const NO_LEVEL: &str = "linkDown: {critical: OFF}";

/// The revisions of the settings that [`fill`] stored, and its channel.
struct Filled {
    own: String,
    pause: String,
    watched: String,
    channel: String,
}

/// Stores something in every table that the API reads: an open and a closed
/// alert, an own set and a pause of host A and of the host without a node, and a
/// watched channel with values.
fn fill(store: &Store) -> Filled {
    let sensor = Agent {
        node_id: u32::MAX,
        key: "sensor".to_string(),
        kind: AgentKind::Sensor,
        status: AgentStatus::Enabled,
        config: None,
        draft: None,
        installed_version: None,
        installed_commit: None,
        lifecycle: Lifecycle::NotInstalled,
        bound_addrs: vec![],
        instance: None,
        run_as_root: false,
        run_as_root_draft: None,
        privilege_profile: None,
    };
    put_node_with(store, 1, HOST_A, vec![sensor]);
    let hosts = store.monitored_hosts_map();
    hosts.record_unregistered(LONE, 1).unwrap();

    let alerts = store.alerts_map();
    for host in [HOST_A, LONE] {
        alerts
            .open_alert(&review_database::NewAlert {
                customer_id: Some(1),
                level: review_database::AlertLevel::Warning,
                condition: review_database::AlertCondition::CpuUsage {
                    host: host.to_string(),
                    percent: review_database::AlertValue::new(90.0),
                },
                thresholds: review_database::AlertThresholds::default(),
                last_value: 1,
                opened: 1,
            })
            .unwrap();
    }
    let open = alerts
        .open_alerts(&review_database::AlertScope::all())
        .unwrap();
    alerts
        .close(open[0].number, 2, AlertCloseReason::Recovered)
        .unwrap();

    let first = AlertSettingRevision::default();
    let own = HostAlertThresholds {
        no_traffic_off: [AlertSensorPort {
            sensor: "sensor".to_string(),
            port: "p".to_string(),
        }]
        .into(),
        ..HostAlertThresholds::default()
    };
    let start = pauses::now();
    let pause = AlertPause {
        start,
        end: start + HOUR,
        reason: "reason".to_string(),
    };
    let thresholds = store.alert_thresholds_map();
    let paused = store.alert_pauses_map();
    thresholds.set_host(LONE, &own, first).unwrap();
    paused.set(LONE, &pause, first).unwrap();

    let channels = store.channels_map();
    let fields = ChannelFields {
        name: "one".to_string(),
        segment: ChannelSegment::Unspecified,
        members: vec![ChannelMember {
            sensor: "piglet.a.example.com".to_string(),
            input_port: "p".to_string(),
            channel_vlan: None,
        }],
        store_all: None,
    };
    let channel = channels.add(1, &fields).unwrap();
    let mut row = crate::graphql::health_api_tests::sensor_minute("Collector", false);
    row.received = start;
    store
        .metrics_map()
        .store_sensor_minute(HOST_A, "sensor", start, &row)
        .unwrap();
    Filled {
        own: thresholds
            .set_host(HOST_A, &own, first)
            .unwrap()
            .to_string(),
        pause: paused.set(HOST_A, &pause, first).unwrap().to_string(),
        watched: channels
            .set_watched(1, channel, true, first)
            .unwrap()
            .to_string(),
        channel: channel.to_string(),
    }
}

/// Returns a schema whose store, filled and then changed by `edit`, cannot decode
/// the rows of `family`.
async fn damaged(family: &str, edit: impl FnOnce(&Store)) -> (TestSchema, Filled) {
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let filled = {
        let store = Store::new(dir.path(), backup.path(), None).unwrap();
        let filled = fill(&store);
        edit(&store);
        filled
    };
    assert_ne!(damage_rows(dir.path(), family), 0, "{family}");
    let manager = std::sync::Arc::new(MockAgentManager {});
    (TestSchema::new_in(manager, dir).await, filled)
}

/// Asserts that each request fails with the fixed text, and that the cause is
/// logged once as a failure of the operation beside it.
async fn assert_failures(schema: &TestSchema, requests: &[(String, &str)]) {
    for (request, operation) in requests {
        let (events, _guard) = CapturedEvents::start();
        let response = schema.execute_as_system_admin(request).await;
        assert_store_failure(&response.errors, &events, operation);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn alerts_that_cannot_be_read_are_a_store_failure() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "alerts_that_cannot_be_read_are_a_store_failure",
    ) {
        return;
    }
    let (schema, _) = damaged("alerts", |_| {}).await;
    let requests = [
        (QUERIES[0], "cannot read the alerts"),
        (QUERIES[1], "cannot read the open alerts"),
        (QUERIES[2], "cannot read the open alerts"),
        (QUERIES[3], "cannot read the closed alerts"),
    ]
    .map(|(query, operation)| (query.to_string(), operation));
    assert_failures(&schema, &requests).await;
    let mut failed = 0;
    for number in 0..=2 {
        let (events, _guard) = CapturedEvents::start();
        let query = format!("{{ healthAlert(number: \"{number}\") {{ alert {{ number }} }} }}");
        let response = schema.execute_as_system_admin(&query).await;
        if !response.errors.is_empty() {
            assert_store_failure(&response.errors, &events, "cannot read an alert");
            failed += 1;
        }
    }
    // One of the numbers is that of no alert.
    assert_eq!(failed, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn thresholds_that_cannot_be_read_or_written_are_a_store_failure() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "thresholds_that_cannot_be_read_or_written_are_a_store_failure",
    ) {
        return;
    }
    let own_set = QUERIES[6].to_string();
    let (schema, stored) = damaged("alert thresholds", |_| {}).await;
    let of_a_host = "cannot read the alert thresholds of a host";
    let not_written = "cannot write the alert thresholds";
    assert_failures(
        &schema,
        &[
            (own_set.clone(), of_a_host),
            (
                ADMIN_ONLY.to_string(),
                "cannot read the alert thresholds of the hosts",
            ),
            (
                thresholds::change_host(HOST_A, NO_LEVEL, UNREADABLE),
                of_a_host,
            ),
            // The sets of the hosts are read to find inverted levels.
            (
                thresholds::change(&thresholds::defaults(), FIRST),
                not_written,
            ),
        ],
    )
    .await;
    // The set of a host can still be replaced.
    let change = thresholds::change_host(HOST_A, NO_LEVEL, &stored.own);
    admin(&schema, &change).await;

    let (schema, stored) = damaged("alert thresholds", |store| {
        store
            .alert_thresholds_map()
            .set_installation(
                &review_database::AlertThresholdSet::default(),
                AlertSettingRevision::default(),
            )
            .unwrap();
    })
    .await;
    let of_the_installation = "cannot read the alert thresholds of the installation";
    assert_failures(
        &schema,
        &[
            (QUERIES[5].to_string(), of_the_installation),
            (own_set, of_the_installation),
            (ADMIN_ONLY.to_string(), of_the_installation),
            (
                thresholds::change(&thresholds::defaults(), UNREADABLE),
                of_the_installation,
            ),
            (
                thresholds::change_host(HOST_A, NO_LEVEL, &stored.own),
                not_written,
            ),
        ],
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn pauses_channels_and_hosts_that_cannot_be_read_or_written_are_a_store_failure() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "pauses_channels_and_hosts_that_cannot_be_read_or_written_are_a_store_failure",
    ) {
        return;
    }
    let end = pauses::now() + HOUR;
    let (host_pauses, watched) = (QUERIES[7].to_string(), QUERIES[8].to_string());

    let (schema, stored) = damaged("alert pauses", |_| {}).await;
    let not_read = "cannot read an alert pause";
    assert_failures(
        &schema,
        &[
            (host_pauses.clone(), not_read),
            (pauses::pause(HOST_A, end, "r", UNREADABLE), not_read),
            (
                pauses::pause(HOST_A, end, "r", &stored.pause),
                "cannot write an alert pause",
            ),
            (pauses::end(HOST_A, &stored.pause), not_read),
            (hosts::remove(LONE), "cannot remove a host"),
        ],
    )
    .await;

    let (schema, stored) = damaged("watched channels", |_| {}).await;
    let change = |revision: &str| watched_channels::change("1", &stored.channel, false, revision);
    let not_read = "cannot read the watched channels";
    assert_failures(
        &schema,
        &[
            (watched.clone(), not_read),
            (change(UNREADABLE), not_read),
            (change(&stored.watched), "cannot write the watched channels"),
        ],
    )
    .await;

    let (schema, _) = damaged("metric minutes", |_| {}).await;
    let not_read = "cannot read the values of the watched channels";
    assert_failures(&schema, &[(watched, not_read)]).await;

    let (schema, _) = damaged("unregistered hosts", |_| {}).await;
    let not_read = "cannot read the hosts without a node";
    assert_failures(
        &schema,
        &[
            (host_pauses, not_read),
            (pauses::pause(UNKNOWN, end, "r", FIRST), not_read),
        ],
    )
    .await;
}
