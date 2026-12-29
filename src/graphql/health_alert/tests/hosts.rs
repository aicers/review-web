use review_database::{MetricSource, MetricSourceKind};

use super::{pauses::now, *};
use crate::graphql::{
    customer_deletion_guard::test_support::{put_running_job, put_stopped_job},
    logging_test_support::{CapturedEvents, FacadeLogs, identity},
};

const HOUR: i64 = 3_600_000_000_000;

pub(super) fn remove(hostname: &str) -> String {
    format!("mutation {{ removeHost(hostname: \"{hostname}\") }}")
}

/// Gives `hostname` an own set, a pause, a component, an alert and a stored
/// value.
async fn fill(schema: &TestSchema, hostname: &str) {
    let own = "linkDown: {critical: OFF}";
    admin(schema, &thresholds::change_host(hostname, own, FIRST)).await;
    admin(
        schema,
        &pauses::pause(hostname, now() + HOUR, "reason", FIRST),
    )
    .await;
    let store = schema.store();
    store
        .monitored_hosts_map()
        .record_component(hostname, "hog", 1)
        .unwrap();
    store
        .alerts_map()
        .open_alert(&review_database::NewAlert {
            customer_id: None,
            level: review_database::AlertLevel::Warning,
            condition: review_database::AlertCondition::CpuUsage {
                host: hostname.to_string(),
                percent: review_database::AlertValue::new(90.0),
            },
            thresholds: review_database::AlertThresholds::default(),
            last_value: 1,
            opened: 1,
        })
        .unwrap();
    store
        .metrics_map()
        .store_polled_minutes(&[review_database::PolledMinute::Host {
            host: hostname.to_string(),
            end: 1,
            values: review_database::HostMinute::default(),
        }])
        .unwrap();
}

/// Asserts whether the settings and components of `hostname` are there, and that
/// its alert and stored value are.
fn assert_filled(store: &Store, hostname: &str, filled: bool) {
    let own = store.alert_thresholds_map().host(hostname).unwrap().value;
    assert_eq!(!own.is_empty(), filled, "{hostname}");
    let pause = store.alert_pauses_map().get(hostname, now()).unwrap().value;
    assert_eq!(pause.is_some(), filled, "{hostname}");
    let hosts = store.monitored_hosts_map();
    let components = hosts.components(Some(hostname)).unwrap();
    assert_eq!(!components.is_empty(), filled, "{hostname}");
    let open = store
        .alerts_map()
        .open_alerts(&review_database::AlertScope::all())
        .unwrap();
    assert!(
        open.iter()
            .any(|alert| alert.condition.host() == Some(hostname))
    );
    let source = MetricSource {
        host: hostname.to_string(),
        kind: MetricSourceKind::Host,
    };
    assert!(
        store
            .metrics_map()
            .latest_minute(&source)
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_host_without_a_node_is_removed_with_its_settings_and_nothing_else() {
    let schema = three_hosts().await;
    for hostname in [HOST_A, LONE] {
        fill(&schema, hostname).await;
    }
    assert_refused(&schema, &remove(HOST_A), "HOST_HAS_NODE").await;
    assert_filled(&schema.store(), HOST_A, true);

    // Removing it twice, or one that never was, is no error.
    for hostname in [LONE, LONE, UNKNOWN] {
        assert_eq!(
            admin(&schema, &remove(hostname)).await,
            json!({"removeHost": hostname})
        );
    }
    let store = schema.store();
    assert_filled(&store, LONE, false);
    assert_filled(&store, HOST_A, true);
    assert_eq!(store.monitored_hosts_map().unregistered().unwrap(), []);
}

#[tokio::test]
async fn a_change_based_on_what_was_read_before_the_removal_is_refused() {
    let schema = three_hosts().await;
    let remove = remove(LONE);
    admin(&schema, &remove).await;
    // The host agent connects again.
    schema
        .store()
        .monitored_hosts_map()
        .record_unregistered(LONE, 2)
        .unwrap();
    for query in [
        thresholds::change_host(LONE, "linkDown: {critical: OFF}", FIRST),
        pauses::pause(LONE, now() + HOUR, "reason", FIRST),
    ] {
        assert_refused(&schema, &query, "STALE_REVISION").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_at_the_same_moment_as_the_removal_leaves_nothing_behind() {
    for _ in 0..10 {
        let schema = three_hosts().await;
        let own = thresholds::change_host(LONE, "linkDown: {critical: OFF}", FIRST);
        let pause = pauses::pause(LONE, now() + HOUR, "reason", FIRST);
        let remove = remove(LONE);
        let mut answers = at_once(&schema, &[&own, &pause, &remove]).await;
        data(answers.pop().unwrap());
        let store = schema.store();
        let thresholds = store.alert_thresholds_map();
        assert!(thresholds.host(LONE).unwrap().value.is_empty());
        let pauses = store.alert_pauses_map();
        assert_eq!(pauses.get(LONE, now()).unwrap().value, None);
    }
}

#[tokio::test]
async fn a_set_that_a_failed_removal_left_behind_is_listed_and_can_be_cleared() {
    let schema = three_hosts().await;
    schema
        .store()
        .alert_thresholds_map()
        .set_host(
            UNKNOWN,
            &review_database::HostAlertThresholds {
                no_traffic_off: [review_database::AlertSensorPort {
                    sensor: "s".to_string(),
                    port: "p".to_string(),
                }]
                .into(),
                ..review_database::HostAlertThresholds::default()
            },
            review_database::AlertSettingRevision::default(),
        )
        .unwrap();
    let list = |hosts: Value| json!({"hostsWithHealthAlertThresholds": hosts});
    assert_eq!(
        admin(&schema, ADMIN_ONLY).await,
        list(json!([{"hostname": UNKNOWN}]))
    );
    admin(&schema, &remove(UNKNOWN)).await;
    assert_eq!(admin(&schema, ADMIN_ONLY).await, list(json!([])));
}

#[tokio::test]
async fn an_unfinished_data_deletion_refuses_none_of_the_changes() {
    for put_job in [put_running_job, put_stopped_job] {
        let schema = three_hosts().await;
        let channel = {
            let store = schema.store();
            put_job(&store, 1, &[HOST_A, LONE]);
            store
                .channels_map()
                .add(
                    1,
                    &review_database::ChannelFields {
                        name: "one".to_string(),
                        segment: review_database::ChannelSegment::Unspecified,
                        members: vec![],
                        store_all: None,
                    },
                )
                .unwrap()
                .to_string()
        };
        fill(&schema, HOST_A).await;
        let revision = pauses::query(&[HOST_A]);
        let revision = admin(&schema, &revision).await["hostHealthAlertPauses"][0]["revision"]
            .as_str()
            .unwrap()
            .to_string();
        for query in [
            pauses::end(HOST_A, &revision),
            watched_channels::change("1", &channel, true, FIRST),
            thresholds::change(&thresholds::defaults(), FIRST),
            remove(LONE),
        ] {
            admin(&schema, &query).await;
        }
    }
}

/// The caller of [`make_every_change`], as the log names it.
const CALLER: &str = "001.web-app.node-01.customer.internal";
/// What the changes of [`make_every_change`] log.
const CHANGES: [&str; 6] = [
    "The alert thresholds of the installation have been changed",
    "The alert thresholds of host a.example.com have been changed",
    "Watching channel",
    "The alerts of host a.example.com have been paused until",
    "The alert pause of host a.example.com has been ended",
    "Host lone.example.com has been removed",
];

/// Adds a channel of customer 1 to `schema`, and returns its ID.
fn add_channel(schema: &TestSchema) -> String {
    let fields = review_database::ChannelFields {
        name: "one".to_string(),
        segment: review_database::ChannelSegment::Unspecified,
        members: vec![],
        store_all: None,
    };
    let id = schema.store().channels_map().add(1, &fields);
    id.unwrap().to_string()
}

/// Makes each change of the settings once, and removes a host.
async fn make_every_change(schema: &TestSchema, channel: &str) {
    let run = async |query: String| {
        data(
            schema
                .execute_as_system_admin_with_data(&query, identity("001"))
                .await,
        )
    };
    run(thresholds::change(&thresholds::defaults(), FIRST)).await;
    run(thresholds::change_host(HOST_A, "", FIRST)).await;
    run(watched_channels::change("1", channel, true, FIRST)).await;
    let paused = run(pauses::pause(HOST_A, now() + HOUR, "reason", FIRST)).await;
    let revision = paused["pauseHostHealthAlerts"].as_str().unwrap();
    run(pauses::end(HOST_A, revision)).await;
    run(remove(LONE)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn every_change_is_logged_with_its_caller() {
    if CapturedEvents::run_isolated(module_path!(), "every_change_is_logged_with_its_caller") {
        return;
    }
    let schema = three_hosts().await;
    let channel = add_channel(&schema);
    let (events, _guard) = CapturedEvents::start();
    make_every_change(&schema, &channel).await;
    for message in CHANGES {
        events.assert_fields(message, CALLER, Some("SystemAdministrator"));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn every_change_is_logged_without_a_tracing_subscriber() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "every_change_is_logged_without_a_tracing_subscriber",
    ) {
        return;
    }
    let schema = three_hosts().await;
    let channel = add_channel(&schema);
    let logs = FacadeLogs::install();
    make_every_change(&schema, &channel).await;
    for message in CHANGES {
        logs.assert_logged(message, CALLER);
    }
}
