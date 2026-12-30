use std::collections::BTreeSet;

use review_database::{
    AlertChange, AlertChannelLoss, AlertCloseReason, AlertCondition, AlertKind, AlertLevel,
    AlertPort, AlertSensor, AlertThreshold, AlertThresholds, AlertValue, ClockCause,
    ComponentStopCause, HostStopCause, MetricsMissingTarget, NewAlert, NoTrafficTarget,
    PacketRetentionCause, StoppedTarget,
};
use review_protocol::types::PacketChannel;

use super::*;

const FIELDS: &str = "number kind host customerId level highestLevel
    target {
        __typename
        ... on HealthAlertHostTarget { host }
        ... on HealthAlertFileSystemTarget { host mountPoint }
        ... on HealthAlertSensorTarget { host sensor }
        ... on HealthAlertPortTarget { host sensor port }
        ... on HealthAlertChannelTarget { customerId channelId name }
        ... on HealthAlertComponentTarget { host component }
        ... on HealthAlertDataStoreTarget { host dataStore }
        ... on HealthAlertInstallationBackupTarget { backup }
        ... on HealthAlertBackupDataTarget { host data }
    }
    percent { opening worst } unsentRecords { opening worst }
    retentionHours { opening worst } configuredRetentionHours
    clockOffsetMicros { opening worst } cause
    channels { inputPort channelVlan lostPackets percent } dataStoreName
    thresholds { warning { on value } critical { on value } }
    opened closed closeReason lastValue lastBackup";

fn cpu(host: &str) -> AlertCondition {
    AlertCondition::CpuUsage {
        host: host.to_string(),
        percent: AlertValue::new(81.5),
    }
}

fn alert(customer_id: Option<u32>, condition: AlertCondition, opened: i64) -> NewAlert {
    NewAlert {
        customer_id,
        level: AlertLevel::Warning,
        condition,
        thresholds: AlertThresholds::default(),
        last_value: opened - 1,
        opened,
    }
}

fn channel_target(customer_id: u32, channel_id: u32) -> AlertCondition {
    AlertCondition::NoTraffic {
        target: NoTrafficTarget::Channel {
            customer_id,
            channel_id,
            name: "uplink".to_string(),
        },
    }
}

/// Returns every non-backup kind with each of its targets and causes, and the
/// fields that differ from null for it.
#[allow(clippy::too_many_lines)] // A table of every kind.
fn non_backup_conditions() -> Vec<(AlertCondition, Value)> {
    let host = || HOST_A.to_string();
    let sensor = || AlertSensor {
        host: host(),
        sensor: "sensor".to_string(),
    };
    let port = || AlertPort {
        host: host(),
        sensor: "sensor".to_string(),
        port: "p0".to_string(),
    };
    let on_host = json!({"__typename": "HealthAlertHostTarget", "host": HOST_A});
    let on_sensor =
        json!({"__typename": "HealthAlertSensorTarget", "host": HOST_A, "sensor": "sensor"});
    let on_port = json!({
        "__typename": "HealthAlertPortTarget", "host": HOST_A, "sensor": "sensor", "port": "p0"
    });
    let percent = AlertValue {
        opening: Some(0.0),
        worst: Some(12.5),
    };
    let shown = json!({"opening": 0.0, "worst": 12.5});
    let mut all = vec![
        (
            AlertCondition::CpuUsage {
                host: host(),
                percent,
            },
            json!({"kind": "CPU_USAGE", "target": on_host, "percent": shown}),
        ),
        (
            AlertCondition::MemoryUsage {
                host: host(),
                percent: AlertValue::default(),
            },
            json!({
                "kind": "MEMORY_USAGE", "target": on_host,
                "percent": {"opening": null, "worst": null}
            }),
        ),
        (
            AlertCondition::DiskUsage {
                host: host(),
                mount_point: "/data".to_string(),
                percent,
            },
            json!({
                "kind": "DISK_USAGE", "percent": shown,
                "target": {
                    "__typename": "HealthAlertFileSystemTarget", "host": HOST_A,
                    "mountPoint": "/data"
                }
            }),
        ),
        (
            AlertCondition::ReceiveErrors {
                port: port(),
                percent,
            },
            json!({"kind": "RECEIVE_ERRORS", "target": on_port, "percent": shown}),
        ),
        (
            AlertCondition::CaptureLoss {
                port: port(),
                percent,
            },
            json!({"kind": "CAPTURE_LOSS", "target": on_port, "percent": shown}),
        ),
        (
            AlertCondition::StorageLoss {
                sensor: sensor(),
                percent,
                channels: vec![AlertChannelLoss {
                    channel: PacketChannel {
                        input_port: "p0".to_string(),
                        channel_vlan: Some(4095),
                    },
                    lost_packets: u64::MAX,
                    percent: 1.5,
                }],
            },
            json!({
                "kind": "STORAGE_LOSS", "target": on_sensor, "percent": shown,
                "channels": [{
                    "inputPort": "p0", "channelVlan": 4095,
                    "lostPackets": u64::MAX.to_string(), "percent": 1.5
                }]
            }),
        ),
        (
            AlertCondition::UnsentRecords {
                sensor: sensor(),
                records: AlertValue {
                    opening: Some(0),
                    worst: Some(u64::MAX),
                },
                percent: AlertValue::default(),
            },
            json!({
                "kind": "UNSENT_RECORDS", "target": on_sensor,
                "unsentRecords": {"opening": "0", "worst": u64::MAX.to_string()},
                "percent": {"opening": null, "worst": null}
            }),
        ),
        (
            AlertCondition::LinkDown { port: port() },
            json!({"kind": "LINK_DOWN", "target": on_port}),
        ),
        (
            AlertCondition::NoTraffic {
                target: NoTrafficTarget::Port(port()),
            },
            json!({"kind": "NO_TRAFFIC", "target": on_port}),
        ),
        (
            // The channel does not exist, as one that was removed since.
            channel_target(1, 7),
            json!({
                "kind": "NO_TRAFFIC", "host": null,
                "target": {
                    "__typename": "HealthAlertChannelTarget", "customerId": "1",
                    "channelId": "7", "name": "uplink"
                }
            }),
        ),
        (
            AlertCondition::MetricsMissing {
                target: MetricsMissingTarget::Sensor(sensor()),
            },
            json!({"kind": "METRICS_MISSING", "target": on_sensor}),
        ),
        (
            AlertCondition::MetricsMissing {
                target: MetricsMissingTarget::Host { host: host() },
            },
            json!({"kind": "METRICS_MISSING", "target": on_host}),
        ),
    ];
    for data_store in [None, Some("giganto")] {
        all.push((
            AlertCondition::NoDataStoreConnection {
                sensor: sensor(),
                data_store: data_store.map(ToString::to_string),
            },
            json!({
                "kind": "NO_DATA_STORE_CONNECTION", "target": on_sensor,
                "dataStoreName": data_store
            }),
        ));
    }
    for (cause, name) in [
        (PacketRetentionCause::VolumeTooSmall, "VOLUME_TOO_SMALL"),
        (PacketRetentionCause::DeletedEarly, "DELETED_EARLY"),
    ] {
        all.push((
            AlertCondition::PacketRetention {
                sensor: sensor(),
                hours: percent,
                cause,
                configured_hours: 720,
            },
            json!({
                "kind": "PACKET_RETENTION", "target": on_sensor, "retentionHours": shown,
                "configuredRetentionHours": 720, "cause": name
            }),
        ));
    }
    for (cause, name) in [
        (ComponentStopCause::NotConnected, "NOT_CONNECTED"),
        (
            ComponentStopCause::ConfigurationNotAccepted,
            "CONFIGURATION_NOT_ACCEPTED",
        ),
        (ComponentStopCause::StoppedOrFailed, "STOPPED_OR_FAILED"),
        (ComponentStopCause::NoAnswer, "NO_ANSWER"),
        (
            ComponentStopCause::ReconnectsRepeatedly,
            "RECONNECTS_REPEATEDLY",
        ),
    ] {
        all.push((
            AlertCondition::ComponentStopped {
                target: StoppedTarget::Component {
                    host: host(),
                    component: "hog".to_string(),
                    cause,
                },
            },
            json!({
                "kind": "COMPONENT_STOPPED", "cause": name,
                "target": {
                    "__typename": "HealthAlertComponentTarget", "host": HOST_A,
                    "component": "hog"
                }
            }),
        ));
        all.push((
            AlertCondition::ComponentStopped {
                target: StoppedTarget::DataStore {
                    host: host(),
                    data_store: "giganto".to_string(),
                    cause,
                },
            },
            json!({
                "kind": "COMPONENT_STOPPED", "cause": name,
                "target": {
                    "__typename": "HealthAlertDataStoreTarget", "host": HOST_A,
                    "dataStore": "giganto"
                }
            }),
        ));
    }
    for (cause, name) in [
        (HostStopCause::HostAgentStopped, "HOST_AGENT_STOPPED"),
        (
            HostStopCause::HostAgentReconnectsRepeatedly,
            "HOST_AGENT_RECONNECTS_REPEATEDLY",
        ),
        (HostStopCause::HostNotAnswering, "HOST_NOT_ANSWERING"),
    ] {
        all.push((
            AlertCondition::ComponentStopped {
                target: StoppedTarget::Host {
                    host: host(),
                    cause,
                },
            },
            json!({"kind": "COMPONENT_STOPPED", "target": on_host, "cause": name}),
        ));
    }
    for (cause, name) in [
        (ClockCause::NotSynchronized, "CLOCK_NOT_SYNCHRONIZED"),
        (ClockCause::Offset, "CLOCK_OFFSET"),
    ] {
        all.push((
            AlertCondition::Clock {
                host: host(),
                offset_micros: AlertValue {
                    opening: None,
                    worst: Some(-1_500_000),
                },
                cause,
            },
            json!({
                "kind": "CLOCK", "target": on_host, "cause": name,
                "clockOffsetMicros": {"opening": null, "worst": "-1500000"}
            }),
        ));
    }
    all
}

#[tokio::test]
async fn non_backup_alerts_of_every_target_cause_and_closing_reason_are_returned_whole() {
    const REASONS: [(AlertCloseReason, &str); 6] = [
        (AlertCloseReason::Recovered, "RECOVERED"),
        (AlertCloseReason::AlertsPaused, "ALERTS_PAUSED"),
        (AlertCloseReason::ThresholdsChanged, "THRESHOLDS_CHANGED"),
        (AlertCloseReason::TargetGone, "TARGET_GONE"),
        (AlertCloseReason::CustomerChanged, "CUSTOMER_CHANGED"),
        (AlertCloseReason::LargerCause, "LARGER_CAUSE"),
    ];
    let schema = TestSchema::new().await;
    let mut kinds = BTreeSet::new();
    for (index, (condition, specific)) in non_backup_conditions().into_iter().enumerate() {
        kinds.insert(condition.kind());
        let number = schema
            .store()
            .alerts_map()
            .open_alert(&NewAlert {
                customer_id: Some(1),
                level: AlertLevel::Critical,
                condition,
                thresholds: AlertThresholds {
                    warning: Some(AlertThreshold::switch(true)),
                    critical: Some(AlertThreshold {
                        on: false,
                        value: Some(0.5),
                    }),
                },
                last_value: 1_700_000_000_123_456_789,
                opened: 1_700_000_000_123_456_790,
            })
            .unwrap();
        let mut expected = json!({
            "number": number.to_string(), "host": HOST_A, "customerId": "1",
            "level": "CRITICAL", "highestLevel": "CRITICAL",
            "percent": null, "unsentRecords": null, "retentionHours": null,
            "configuredRetentionHours": null, "clockOffsetMicros": null, "cause": null,
            "channels": null, "dataStoreName": null, "lastBackup": null,
            "thresholds": {
                "warning": {"on": true, "value": null}, "critical": {"on": false, "value": 0.5}
            },
            "opened": "1700000000123456790", "closed": null, "closeReason": null,
            "lastValue": "1700000000123456789"
        });
        let merge = |into: &mut Value, from: &Value| {
            for (key, value) in from.as_object().unwrap() {
                into[key] = value.clone();
            }
        };
        merge(&mut expected, &specific);
        let one = format!("{{ healthAlert(number: \"{number}\") {{ alert {{ {FIELDS} }} }} }}");
        let open = format!("{{ openHealthAlerts {{ {FIELDS} }} }}");
        assert_eq!(admin(&schema, &one).await["healthAlert"]["alert"], expected);
        assert_eq!(
            admin(&schema, &open).await["openHealthAlerts"],
            json!([expected])
        );

        let (reason, name) = REASONS[index % REASONS.len()];
        schema
            .store()
            .alerts_map()
            .close(number, 1_700_000_000_123_456_791, reason)
            .unwrap();
        merge(
            &mut expected,
            &json!({"closed": "1700000000123456791", "closeReason": name}),
        );
        assert_eq!(admin(&schema, &one).await["healthAlert"]["alert"], expected);
        assert_eq!(admin(&schema, &open).await["openHealthAlerts"], json!([]));
    }
    assert_eq!(kinds.len(), 14);
}

#[tokio::test]
async fn an_alert_has_an_event_for_its_opening_each_change_of_the_level_and_its_closing() {
    let schema = TestSchema::new().await;
    let number = {
        let store = schema.store();
        let map = store.alerts_map();
        let number = map.open_alert(&alert(Some(1), cpu(HOST_A), 10)).unwrap();
        map.open_alert(&alert(Some(2), cpu(HOST_B), 10)).unwrap();
        for (time, level) in [(20, AlertLevel::Critical), (30, AlertLevel::Warning)] {
            let change = AlertChange {
                level: Some(level),
                ..AlertChange::default()
            };
            map.change(number, time, &change).unwrap();
        }
        map.close(number, 40, AlertCloseReason::Recovered).unwrap();
        number
    };
    let query = |number: &str| {
        format!(
            "{{ healthAlert(number: \"{number}\") {{ alert {{ level highestLevel }} \
             events {{ time kind level reason }} }} }}"
        )
    };
    let whole = json!({"healthAlert": {
        "alert": {"level": "WARNING", "highestLevel": "CRITICAL"},
        "events": [
            {"time": "10", "kind": "OPENED", "level": "WARNING", "reason": null},
            {"time": "20", "kind": "LEVEL_CHANGED", "level": "CRITICAL", "reason": null},
            {"time": "30", "kind": "LEVEL_CHANGED", "level": "WARNING", "reason": null},
            {"time": "40", "kind": "CLOSED", "level": "WARNING", "reason": "RECOVERED"}
        ]
    }});
    let number = number.to_string();
    assert_eq!(admin(&schema, &query(&number)).await, whole);
    assert_eq!(scoped(&schema, &query(&number), Some(&[1])).await, whole);
    let none = json!({"healthAlert": null});
    assert_eq!(scoped(&schema, &query(&number), Some(&[2])).await, none);
    assert_eq!(scoped(&schema, &query("999"), Some(&[2])).await, none);
    assert_eq!(admin(&schema, &query("999")).await, none);
}

/// One stored alert as the tests compare it.
#[derive(Clone, Debug)]
struct Stored {
    number: u64,
    customer_id: Option<u32>,
    host: Option<&'static str>,
    kind: AlertKind,
    highest: AlertLevel,
    opened: i64,
    closed: Option<i64>,
}

/// Stores alerts of customers 1 and 2 and of none, many of which opened at the
/// same time.
fn put_alerts(store: &Store) -> Vec<Stored> {
    let mut all = Vec::new();
    for index in 0..48_u32 {
        let customer_id = [Some(1), Some(2), None][index as usize % 3];
        let host = [HOST_A, HOST_B][index as usize / 3 % 2];
        let opened = i64::from(index / 8) * 10;
        let condition = match index % 4 {
            0 => cpu(host),
            1 => AlertCondition::DiskUsage {
                host: host.to_string(),
                mount_point: index.to_string(),
                percent: AlertValue::default(),
            },
            2 => match customer_id {
                Some(customer_id) => channel_target(customer_id, index),
                None => cpu(host),
            },
            _ => AlertCondition::MemoryUsage {
                host: host.to_string(),
                percent: AlertValue::default(),
            },
        };
        let map = store.alerts_map();
        let new = alert(customer_id, condition, opened);
        let Ok(number) = map.open_alert(&new) else {
            // An alert of the same kind and target is open.
            continue;
        };
        let highest = if index % 5 < 2 {
            let level = |level| AlertChange {
                level: Some(level),
                ..AlertChange::default()
            };
            map.change(number, opened + 1, &level(AlertLevel::Critical))
                .unwrap();
            if index % 5 == 0 {
                map.change(number, opened + 2, &level(AlertLevel::Warning))
                    .unwrap();
            }
            AlertLevel::Critical
        } else {
            AlertLevel::Warning
        };
        let closed = (index % 7 != 0).then_some(opened + 15);
        if let Some(time) = closed {
            map.close(number, time, AlertCloseReason::Recovered)
                .unwrap();
        }
        all.push(Stored {
            number,
            customer_id,
            host: new.condition.host().map(|_| host),
            kind: new.condition.kind(),
            highest,
            opened,
            closed,
        });
    }
    all.sort_unstable_by_key(|alert| std::cmp::Reverse((alert.opened, alert.number)));
    all
}

fn numbers<'a>(alerts: impl IntoIterator<Item = &'a Stored>) -> Vec<String> {
    alerts
        .into_iter()
        .map(|alert| alert.number.to_string())
        .collect()
}

/// Reads the list page by page, `size` alerts each, from the first page on or
/// from the last page back.
async fn pages(
    schema: &TestSchema,
    filter: &str,
    size: usize,
    forward: bool,
    customers: Option<&[u32]>,
) -> Vec<String> {
    let mut all = Vec::new();
    let mut cursor = String::new();
    loop {
        let arguments = if forward {
            format!("first: {size}{cursor}")
        } else {
            format!("last: {size}{cursor}")
        };
        let query = format!(
            "{{ healthAlertList(filter: {{{filter}}}, {arguments}) {{ \
             nodes {{ number }} edges {{ cursor node {{ number }} }} \
             pageInfo {{ hasNextPage hasPreviousPage startCursor endCursor }} }} }}"
        );
        let page = match customers {
            Some(_) => scoped(schema, &query, customers).await,
            None => admin(schema, &query).await,
        };
        let page = &page["healthAlertList"];
        let mut found: Vec<_> = page["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["number"].as_str().unwrap().to_string())
            .collect();
        let nodes: Vec<_> = found
            .iter()
            .map(|number| json!({"number": number}))
            .collect();
        assert_eq!(page["nodes"], json!(nodes));
        let info = &page["pageInfo"];
        let more = if forward {
            all.append(&mut found);
            cursor = format!(", after: {}", info["endCursor"]);
            &info["hasNextPage"]
        } else {
            found.append(&mut all);
            all = found;
            cursor = format!(", before: {}", info["startCursor"]);
            &info["hasPreviousPage"]
        };
        if more == false {
            return all;
        }
    }
}

type Matches = fn(&Stored) -> bool;

#[tokio::test]
async fn each_filter_and_any_combination_lists_exactly_the_matching_alerts_once() {
    let schema = TestSchema::new().await;
    let all = put_alerts(&schema.store());
    // An alert opened at t closes at t + 15 or stays open.
    let periods: [(&str, Matches); 5] = [
        ("", |_| true),
        (r#"period: {start: "12", end: "13"}"#, |alert| {
            alert.opened < 13 && alert.closed.is_none_or(|closed| closed > 12)
        }),
        // An alert is open at its opening and no longer at its closing.
        (r#"period: {start: "15", end: "20"}"#, |alert| {
            alert.opened < 20 && alert.closed.is_none_or(|closed| closed > 15)
        }),
        (r#"period: {start: "-9", end: "0"}"#, |_| false),
        (r#"period: {start: "1000", end: "1001"}"#, |alert| {
            alert.closed.is_none()
        }),
    ];
    let hosts: [(&str, Matches); 4] = [
        ("", |_| true),
        (r#"hosts: ["a.example.com"]"#, |alert| {
            alert.host == Some(HOST_A)
        }),
        (
            r#"hosts: ["a.example.com", "b.example.com", "x"]"#,
            |alert| alert.host.is_some(),
        ),
        ("hosts: []", |_| false),
    ];
    let kinds: [(&str, Matches); 3] = [
        ("", |_| true),
        ("kinds: [NO_TRAFFIC]", |alert| {
            alert.kind == AlertKind::NoTraffic
        }),
        ("kinds: [CPU_USAGE, DISK_USAGE]", |alert| {
            matches!(alert.kind, AlertKind::CpuUsage | AlertKind::DiskUsage)
        }),
    ];
    let levels: [(&str, Matches); 3] = [
        ("", |_| true),
        ("highestLevel: WARNING", |alert| {
            alert.highest == AlertLevel::Warning
        }),
        ("highestLevel: CRITICAL", |alert| {
            alert.highest == AlertLevel::Critical
        }),
    ];
    for period in periods {
        for host in hosts {
            for kind in kinds {
                for level in levels {
                    let filters = [period, host, kind, level];
                    let filter = filters
                        .iter()
                        .map(|(text, _)| *text)
                        .filter(|text| !text.is_empty())
                        .collect::<Vec<_>>()
                        .join(", ");
                    let expected = numbers(
                        all.iter()
                            .filter(|alert| filters.iter().all(|(_, matches)| matches(alert))),
                    );
                    assert_eq!(
                        pages(&schema, &filter, 100, true, None).await,
                        expected,
                        "{filter}"
                    );
                }
            }
        }
    }
    for size in [1, 3, 7] {
        for forward in [true, false] {
            for customers in [None, Some(&[1][..]), Some(&[1, 2])] {
                let expected = numbers(all.iter().filter(|alert| {
                    customers.is_none_or(|customers| {
                        alert.customer_id.is_some_and(|id| customers.contains(&id))
                    })
                }));
                assert_eq!(
                    pages(&schema, "", size, forward, customers).await,
                    expected,
                    "{size} {forward} {customers:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_list_refuses_an_empty_period_and_a_cursor_it_did_not_give() {
    let schema = TestSchema::new().await;
    for end in ["5", "4"] {
        let query = format!(
            "{{ healthAlertList(filter: {{period: {{start: \"5\", end: \"{end}\"}}}}) \
             {{ edges {{ cursor }} }} }}"
        );
        assert_refused(&schema, &query, "HEALTH_ALERT_INVALID_PERIOD").await;
    }
    // The second is a cursor in its encoding, `[1]`, but of one byte.
    for cursor in ["AAAA", "WzFd"] {
        let query = format!("{{ healthAlertList(after: \"{cursor}\") {{ edges {{ cursor }} }} }}");
        let response = schema.execute_as_system_admin(&query).await;
        assert_eq!(response.errors.len(), 1, "{cursor}: {response:?}");
    }
}

#[tokio::test]
async fn each_caller_reads_and_counts_the_alerts_of_its_customers_only() {
    let schema = TestSchema::new().await;
    let all = put_alerts(&schema.store());
    let query = "{ openHealthAlerts { number level } openHealthAlertCount { warning critical } }";
    let callers: [(Option<&[u32]>, Matches); 5] = [
        (Some(&[]), |_| false),
        (Some(&[1]), |alert| alert.customer_id == Some(1)),
        (Some(&[2]), |alert| alert.customer_id == Some(2)),
        (Some(&[1, 2]), |alert| alert.customer_id.is_some()),
        (None, |alert| alert.customer_id.is_some()),
    ];
    let check = |answer: &Value, visible: Matches| {
        let open = answer["openHealthAlerts"].as_array().unwrap();
        let found: Vec<_> = open
            .iter()
            .map(|alert| alert["number"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            found,
            numbers(
                all.iter()
                    .filter(|alert| alert.closed.is_none() && visible(alert))
            )
        );
        for (field, level) in [("warning", "WARNING"), ("critical", "CRITICAL")] {
            assert_eq!(
                answer["openHealthAlertCount"][field],
                open.iter().filter(|alert| alert["level"] == level).count()
            );
        }
    };
    for (customers, visible) in callers {
        check(&scoped(&schema, query, customers).await, visible);
        assert_eq!(
            data(
                schema
                    .execute_as_scoped_user(
                        "{ healthAlertList { edges { node { number } } } }",
                        SCOPED,
                        customers.map(<[u32]>::to_vec)
                    )
                    .await
            )["healthAlertList"]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .map(|edge| edge["node"]["number"].as_str().unwrap().to_string())
                .collect::<Vec<_>>(),
            numbers(all.iter().filter(|alert| visible(alert)))
        );
        for alert in &all {
            let one = format!(
                "{{ healthAlert(number: \"{}\") {{ alert {{ number }} }} }}",
                alert.number
            );
            assert_eq!(
                scoped(&schema, &one, customers).await["healthAlert"].is_null(),
                !visible(alert)
            );
        }
    }
    let before = admin(&schema, query).await;
    check(&before, |_| true);
    let open = all.iter().find(|alert| alert.closed.is_none()).unwrap();
    schema
        .store()
        .alerts_map()
        .close(open.number, 1_000, AlertCloseReason::Recovered)
        .unwrap();
    let after = admin(&schema, query).await;
    let total = |answer: &Value| {
        ["warning", "critical"]
            .map(|level| answer["openHealthAlertCount"][level].as_u64().unwrap())
            .iter()
            .sum::<u64>()
    };
    assert_eq!(total(&after) + 1, total(&before));
    assert_eq!(
        after["openHealthAlerts"].as_array().unwrap().len() as u64,
        total(&after)
    );
}

#[tokio::test]
async fn an_alert_stays_with_the_customer_it_holds_after_its_host_moved() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        // The host is that of customer 2 now.
        put_node(&store, 2, HOST_A);
        store
            .alerts_map()
            .open_alert(&alert(Some(1), cpu(HOST_A), 10))
            .unwrap();
    }
    let query = "{ healthAlertList(filter: {hosts: [\"a.example.com\"]}) \
                 { edges { node { customerId } } } }";
    assert_eq!(
        scoped(&schema, query, Some(&[1])).await["healthAlertList"]["edges"],
        json!([{"node": {"customerId": "1"}}])
    );
    assert_eq!(
        scoped(&schema, query, Some(&[2])).await["healthAlertList"]["edges"],
        json!([])
    );
}

#[tokio::test]
async fn recently_closed_alerts_come_latest_closed_first_and_at_most_a_hundred() {
    const HOUR: i64 = 3_600_000_000_000;
    let schema = TestSchema::new().await;
    let now = 1_700_000_000_000_000_000;
    let numbers: Vec<u64> = {
        let store = schema.store();
        let map = store.alerts_map();
        // The first opened a month ago and closed last of all.
        let close = |customer_id, opened, closed| {
            let number = map
                .open_alert(&alert(customer_id, cpu(HOST_A), opened))
                .unwrap();
            map.close(number, closed, AlertCloseReason::Recovered)
                .unwrap();
            number
        };
        let mut numbers = vec![
            close(Some(1), now - 720 * HOUR, now - HOUR),
            close(Some(2), now - 720 * HOUR, now - HOUR),
            close(None, now - 720 * HOUR, now - HOUR),
        ];
        numbers.extend((1..=120).map(|i| close(Some(1), now - 10 * HOUR, now - HOUR - i)));
        numbers
    };
    let query =
        |after: i64| format!("{{ recentlyClosedHealthAlerts(after: \"{after}\") {{ number }} }}");
    let read = |answer: Value| -> Vec<u64> {
        answer["recentlyClosedHealthAlerts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|alert| alert["number"].as_str().unwrap().parse().unwrap())
            .collect()
    };
    let of_customer: Vec<u64> = numbers
        .iter()
        .copied()
        .filter(|number| ![numbers[1], numbers[2]].contains(number))
        .collect();
    assert_eq!(
        read(scoped(&schema, &query(0), Some(&[1])).await),
        of_customer[..100]
    );
    // What closed at the very time is not returned.
    let after = query(now - HOUR - 2);
    assert_eq!(
        read(scoped(&schema, &after, Some(&[1])).await),
        of_customer[..2]
    );
    assert_eq!(
        read(scoped(&schema, &after, None).await),
        [numbers[1], numbers[0], numbers[3]]
    );
    assert_eq!(
        read(admin(&schema, &after).await),
        [numbers[2], numbers[1], numbers[0], numbers[3]]
    );
    assert_eq!(read(admin(&schema, &query(now)).await), Vec::<u64>::new());
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Each query and scope must return the same backup alert.
async fn backup_alerts_have_targets_history_filters_and_no_visibility_outside_admin_scope() {
    use review_protocol::types::node::BackupData;

    for last in [None, Some(1_800_000_000_123_456_789)] {
        for (condition, kind, target, host) in [
            (
                AlertCondition::BackupSetOverdue {
                    last_completed: last,
                },
                "BACKUP_SET_OVERDUE",
                json!({"__typename": "HealthAlertInstallationBackupTarget", "backup": "SET"}),
                None,
            ),
            (
                AlertCondition::BackupDeltaOverdue {
                    last_completed: last,
                },
                "BACKUP_DELTA_OVERDUE",
                json!({"__typename": "HealthAlertInstallationBackupTarget", "backup": "DELTA"}),
                None,
            ),
            (
                AlertCondition::BackupDataIncomplete {
                    host: HOST_A.into(),
                    data: BackupData::Evidence,
                    last_complete: last,
                },
                "BACKUP_DATA_INCOMPLETE",
                json!({"__typename": "HealthAlertBackupDataTarget", "host": HOST_A, "data": "EVIDENCE"}),
                Some(HOST_A),
            ),
            (
                AlertCondition::BackupDataIncomplete {
                    host: HOST_A.into(),
                    data: BackupData::InvestigationAgent,
                    last_complete: last,
                },
                "BACKUP_DATA_INCOMPLETE",
                json!({"__typename": "HealthAlertBackupDataTarget", "host": HOST_A, "data": "INVESTIGATION_AGENT"}),
                Some(HOST_A),
            ),
        ] {
            let schema = three_hosts().await;
            let number = schema
                .store()
                .alerts_map()
                .open_alert(&alert(None, condition, 10))
                .unwrap();
            let one = format!(
                "{{ healthAlert(number: \"{number}\") {{ alert {{ {FIELDS} }} events {{ kind }} }} }}"
            );
            let list = format!(
                "{{ healthAlertList(first: 1) {{ nodes {{ {FIELDS} }} pageInfo {{ hasNextPage hasPreviousPage startCursor endCursor }} }} }}"
            );
            let open = format!("{{ openHealthAlerts {{ {FIELDS} }} }}");
            let closed = format!("{{ recentlyClosedHealthAlerts(after: \"0\") {{ {FIELDS} }} }}");
            let count = "{ openHealthAlertCount { warning critical } }";
            let mut expected = admin(&schema, &one).await["healthAlert"]["alert"].take();
            assert_eq!(expected["kind"], kind);
            assert_eq!(expected["host"], json!(host));
            assert_eq!(expected["customerId"], Value::Null);
            assert_eq!(expected["target"], target);
            assert_eq!(
                expected["lastBackup"],
                json!(last.map(|time| time.to_string()))
            );
            assert_eq!(
                expected["thresholds"],
                json!({"warning": null, "critical": null})
            );
            for field in [
                "percent",
                "unsentRecords",
                "retentionHours",
                "configuredRetentionHours",
                "clockOffsetMicros",
                "cause",
                "channels",
                "dataStoreName",
            ] {
                assert_eq!(expected[field], Value::Null, "{kind} {field}");
            }
            for is_closed in [false, true] {
                if is_closed {
                    schema
                        .store()
                        .alerts_map()
                        .close(number, 20, AlertCloseReason::Recovered)
                        .unwrap();
                    expected["closed"] = json!("20");
                    expected["closeReason"] = json!("RECOVERED");
                }
                assert_eq!(admin(&schema, &one).await["healthAlert"]["alert"], expected);
                assert_eq!(
                    admin(&schema, &list).await["healthAlertList"]["nodes"],
                    json!([expected])
                );
                assert_eq!(
                    admin(&schema, &open).await["openHealthAlerts"],
                    if is_closed {
                        json!([])
                    } else {
                        json!([expected])
                    }
                );
                assert_eq!(
                    admin(&schema, &closed).await["recentlyClosedHealthAlerts"],
                    if is_closed {
                        json!([expected])
                    } else {
                        json!([])
                    }
                );
                assert_eq!(
                    admin(&schema, count).await["openHealthAlertCount"],
                    json!({"warning": usize::from(!is_closed), "critical": 0})
                );
                for filter in [
                    format!("kinds: [{kind}]"),
                    format!("kinds: [{kind}], hosts: [\"{HOST_A}\"]"),
                ] {
                    let query = format!(
                        "{{ healthAlertList(filter: {{{filter}}}) {{ nodes {{ {FIELDS} }} }} }}"
                    );
                    let matches = !filter.contains("hosts:") || host.is_some();
                    assert_eq!(
                        admin(&schema, &query).await["healthAlertList"]["nodes"],
                        if matches {
                            json!([expected])
                        } else {
                            json!([])
                        }
                    );
                }
                for filtered_host in [HOST_A, HOST_B] {
                    let query = format!(
                        "{{ healthAlertList(filter: {{hosts: [\"{filtered_host}\"]}}) {{ nodes {{ number }} }} }}"
                    );
                    let matches = host == Some(filtered_host);
                    assert_eq!(
                        admin(&schema, &query).await["healthAlertList"]["nodes"],
                        if matches {
                            json!([{"number": number.to_string()}])
                        } else {
                            json!([])
                        }
                    );
                }
                for role in [
                    Role::SecurityAdministrator,
                    Role::SecurityMonitor,
                    Role::SecurityManager,
                ] {
                    for customers in [None, Some(vec![1]), Some(vec![])] {
                        for (query, hidden) in [
                            (&one, json!({"healthAlert": null})),
                            (
                                &list,
                                json!({"healthAlertList": {"nodes": [], "pageInfo": {"hasNextPage": false, "hasPreviousPage": false, "startCursor": null, "endCursor": null}}}),
                            ),
                            (&open, json!({"openHealthAlerts": []})),
                            (&closed, json!({"recentlyClosedHealthAlerts": []})),
                            (
                                &count.to_string(),
                                json!({"openHealthAlertCount": {"warning": 0, "critical": 0}}),
                            ),
                        ] {
                            let response = schema
                                .execute_as_scoped_user(query, role, customers.clone())
                                .await;
                            if role == Role::SecurityManager {
                                assert_eq!(response.errors.len(), 1);
                                assert_eq!(response.errors[0].message, "Forbidden");
                            } else {
                                assert_eq!(
                                    data(response),
                                    hidden,
                                    "{role:?} {customers:?} {query}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
