//! Tests of what becomes of a host's list entry, components, own thresholds and
//! alert pause when a write changes or removes its node.

use review_database::{
    AlertPause, AlertSensorPort, AlertSettingRevision, HostAlertThresholds, HostMinute,
    MetricSource, MetricSourceKind, NodeProfile, PolledMinute, Store,
};

use super::test_support::{node_input, stored_node};
use crate::graphql::{
    CustomerIds, Role, RoleGuard, TestSchema,
    customer_deletion_guard::test_support::{assert_locked, put_running_job, put_stopped_job},
    health_alert::BEFORE_CLEANUP,
    logging_test_support::{CapturedEvents, FacadeLogs},
    store_failure::test_support::damage_rows,
};

const HOST_A: &str = "a.example.com";
const HOST_B: &str = "b.example.com";
const HOST_C: &str = "c.example.com";
const APPLIES: [&str; 2] = ["applyNode", "applyNodeDraft"];
const HOUR: i64 = 3_600_000_000_000;

fn now() -> i64 {
    i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap()
}

fn profile(customer_id: u32, hostname: &str) -> NodeProfile {
    NodeProfile {
        customer_id,
        description: String::new(),
        hostname: hostname.to_string(),
    }
}

/// Stores a node `name` with the applied profile `applied` and the draft `draft`.
fn put(store: &Store, name: &str, applied: Option<NodeProfile>, draft: Option<NodeProfile>) -> u32 {
    let node = review_database::Node {
        host_address: None,
        id: u32::MAX,
        name: name.to_string(),
        name_draft: Some(name.to_string()),
        profile: applied,
        profile_draft: draft,
        agents: vec![],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    store.node_map().put(&node).unwrap()
}

/// Pauses the alerts of `hostname` from `start` on, for an hour.
fn pause(store: &Store, hostname: &str, start: i64) {
    let pauses = store.alert_pauses_map();
    let revision = pauses.get(hostname, start).unwrap().revision;
    let pause = AlertPause {
        start,
        end: start + HOUR,
        reason: "of the earlier customer".to_string(),
    };
    pauses.set(hostname, &pause, revision).unwrap();
}

/// Gives `hostname` everything that the store removes with a host, an alert and
/// a stored value.
fn fill(store: &Store, hostname: &str) {
    let hosts = store.monitored_hosts_map();
    hosts.record_unregistered(hostname, 1).unwrap();
    hosts.record_component(hostname, "hog", 1).unwrap();
    let own = HostAlertThresholds {
        no_traffic_off: [AlertSensorPort {
            sensor: "sensor".to_string(),
            port: "p0".to_string(),
        }]
        .into(),
        ..HostAlertThresholds::default()
    };
    store
        .alert_thresholds_map()
        .set_host(hostname, &own, AlertSettingRevision::default())
        .unwrap();
    pause(store, hostname, now() - HOUR / 2);
    store
        .alerts_map()
        .open_alert(&review_database::NewAlert {
            customer_id: Some(1),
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
        .store_polled_minutes(&[PolledMinute::Host {
            host: hostname.to_string(),
            end: 1,
            values: HostMinute::default(),
        }])
        .unwrap();
}

/// What is stored for a host: its list entry, component, own set, and whether it
/// has a pause and whether that is active.
type Left = [bool; 5];

const ALL: Left = [true; 5];
const NOTHING: Left = [false; 5];
/// Everything, with the pause ended.
const PAUSE_ENDED: Left = [true, true, true, true, false];

/// Returns what is left of `hostname`, and checks that its alert and stored value
/// are.
fn left(store: &Store, hostname: &str) -> Left {
    let hosts = store.monitored_hosts_map();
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
    let pause = store.alert_pauses_map().get(hostname, now()).unwrap().value;
    [
        hosts
            .unregistered()
            .unwrap()
            .iter()
            .any(|host| host.host == hostname),
        !hosts.components(Some(hostname)).unwrap().is_empty(),
        !store
            .alert_thresholds_map()
            .host(hostname)
            .unwrap()
            .value
            .is_empty(),
        pause.is_some(),
        pause.is_some_and(|state| state.active),
    ]
}

async fn apply(schema: &TestSchema, mutation: &str, id: u32) -> async_graphql::Response {
    let node = stored_node(&schema.store(), id);
    let selection = if mutation == "applyNodeDraft" {
        " { id }"
    } else {
        ""
    };
    schema
        .execute_as_system_admin(&format!(
            "mutation {{ {mutation}(id: \"{id}\", node: {}){selection} }}",
            node_input(&node)
        ))
        .await
}

async fn remove(schema: &TestSchema, ids: &[u32]) -> async_graphql::Response {
    schema
        .execute_as_system_admin(&format!("mutation {{ removeNodes(ids: {ids:?}) }}"))
        .await
}

fn assert_ok(response: &async_graphql::Response) {
    assert!(response.errors.is_empty(), "{:?}", response.errors);
}

#[tokio::test]
async fn removed_nodes_take_their_hosts_with_them() {
    let schema = TestSchema::new().await;
    let ids = {
        let store = schema.store();
        for hostname in [HOST_A, HOST_B, HOST_C] {
            fill(&store, hostname);
        }
        // The hostname of a draft is not that of the node, so its host stays.
        [
            put(
                &store,
                "a",
                Some(profile(1, HOST_A)),
                Some(profile(1, HOST_C)),
            ),
            put(&store, "b", Some(profile(2, HOST_B)), None),
            put(&store, "draft", None, Some(profile(1, "draft.example.com"))),
        ]
    };
    let response = remove(&schema, &ids).await;
    assert_ok(&response);
    assert_eq!(
        response.data.to_string(),
        r#"{removeNodes: ["a", "b", "draft"]}"#
    );
    let store = schema.store();
    assert_eq!(left(&store, HOST_A), NOTHING);
    assert_eq!(left(&store, HOST_B), NOTHING);
    assert_eq!(left(&store, HOST_C), ALL);
}

#[tokio::test]
async fn hosts_of_removed_nodes_are_gone_also_if_a_later_removal_fails() {
    let schema = TestSchema::new().await;
    let (a, b) = {
        let store = schema.store();
        fill(&store, HOST_A);
        fill(&store, HOST_B);
        (
            put(&store, "a", Some(profile(1, HOST_A)), None),
            put(&store, "b", Some(profile(1, HOST_B)), None),
        )
    };
    // The second removal of the same node fails, before the third.
    let response = remove(&schema, &[a, a, b]).await;
    assert_eq!(response.errors.len(), 1, "{response:?}");
    let store = schema.store();
    assert_eq!(left(&store, HOST_A), NOTHING);
    assert!(store.node_map().get_by_id(b).unwrap().is_some());
    assert_eq!(left(&store, HOST_B), ALL);
}

#[tokio::test]
async fn a_changed_hostname_removes_the_earlier_host_only() {
    for mutation in APPLIES {
        for draft in [
            Some(profile(1, HOST_B)),
            Some(profile(2, HOST_B)),
            // The apply takes the hostname away.
            None,
        ] {
            let schema = TestSchema::new().await;
            let taken = draft.is_some();
            let id = {
                let store = schema.store();
                for hostname in [HOST_A, HOST_B, HOST_C] {
                    fill(&store, hostname);
                }
                put(&store, "a", Some(profile(1, HOST_A)), draft)
            };
            assert_ok(&apply(&schema, mutation, id).await);
            let store = schema.store();
            assert_eq!(left(&store, HOST_A), NOTHING, "{mutation}");
            // The new hostname was a host without a node, paused as such.
            let expected = if taken { PAUSE_ENDED } else { ALL };
            assert_eq!(left(&store, HOST_B), expected, "{mutation}");
            assert_eq!(left(&store, HOST_C), ALL, "{mutation}");
        }
    }
}

#[tokio::test]
async fn a_new_customer_or_a_first_node_ends_the_pause_and_nothing_else() {
    for mutation in APPLIES {
        for applied in [Some(profile(1, HOST_A)), None] {
            let schema = TestSchema::new().await;
            let id = {
                let store = schema.store();
                fill(&store, HOST_A);
                fill(&store, HOST_B);
                put(&store, "a", applied, Some(profile(2, HOST_A)))
            };
            let before = now();
            assert_ok(&apply(&schema, mutation, id).await);
            {
                let store = schema.store();
                assert_eq!(left(&store, HOST_A), PAUSE_ENDED, "{mutation}");
                assert_eq!(left(&store, HOST_B), ALL, "{mutation}");
                let pause = store.alert_pauses_map().get(HOST_A, now()).unwrap().value;
                assert!((before..=now()).contains(&pause.unwrap().pause.end));
                // One set after the change stays, also when the node is applied
                // again.
                pause_now_and_describe(&store, id);
            }
            assert_ok(&apply(&schema, mutation, id).await);
            assert_eq!(left(&schema.store(), HOST_A), ALL, "{mutation}");
        }
    }
}

#[tokio::test]
async fn the_new_customer_never_reads_the_pause_of_the_earlier_one() {
    let query = format!(
        "{{ hostHealthAlertPauses(hostnames: [{HOST_A:?}]) {{ hostname pause {{ reason }} }} }}"
    );
    for mutation in APPLIES {
        for applied in [Some(profile(1, HOST_A)), None] {
            let schema = TestSchema::new().await;
            let id = {
                let store = schema.store();
                pause(&store, HOST_A, now() - HOUR / 2);
                put(&store, "a", applied, Some(profile(2, HOST_A)))
            };
            let (answer, answers) = std::sync::mpsc::channel();
            let executor = schema.schema.clone();
            let store = std::sync::Arc::clone(&schema.store);
            let pause_reasons = std::sync::Arc::clone(&schema.pause_reasons_lock);
            let request = schema.request_with_context(
                query.as_str().into(),
                RoleGuard::Role(Role::SecurityMonitor),
                Some(CustomerIds(Some(vec![2]))),
            );
            let mut request = Some(request);
            // The node has its new customer, and the pause is still active.
            BEFORE_CLEANUP.set(Some(Box::new(move || {
                let (executor, answer) = (executor.clone(), answer.clone());
                let request = request.take().expect("one apply changes the customer");
                let reader = std::thread::spawn(move || {
                    let response = futures::executor::block_on(executor.execute(request));
                    answer.send(response).unwrap();
                });
                while !reader.is_finished() && pause_reasons.readers() == 0 {
                    std::thread::yield_now();
                }
                // The query cannot answer before the cleanup is done, and while it
                // waits, the store lets other readers in.
                assert!(pause_reasons.held_for_a_write());
                assert!(!reader.is_finished());
                assert!(store.try_read().is_ok());
            })));
            let response = apply(&schema, mutation, id).await;
            BEFORE_CLEANUP.set(None);
            assert_ok(&response);
            let response = answers.recv().unwrap();
            assert_ok(&response);
            assert_eq!(
                response.data.into_json().unwrap(),
                serde_json::json!({
                    "hostHealthAlertPauses": [{"hostname": HOST_A, "pause": null}]
                }),
                "{mutation}"
            );
        }
    }
}

/// Pauses host A now, and drafts a change of node `id` that keeps its customer
/// and hostname.
fn pause_now_and_describe(store: &Store, id: u32) {
    pause(store, HOST_A, now());
    let stored = stored_node(store, id);
    let mut described = stored.clone();
    described.profile_draft = described.profile.clone().map(|mut profile| {
        profile.description = "described".to_string();
        profile
    });
    store
        .node_map()
        .update(id, &stored.into(), &described.into())
        .unwrap();
}

#[tokio::test]
async fn a_node_write_that_an_unfinished_deletion_refuses_keeps_the_host() {
    for put_job in [put_running_job, put_stopped_job] {
        let schema = TestSchema::new().await;
        let (renamed, moved) = {
            let store = schema.store();
            fill(&store, HOST_A);
            fill(&store, HOST_B);
            let ids = (
                put(
                    &store,
                    "a",
                    Some(profile(1, HOST_A)),
                    Some(profile(1, HOST_C)),
                ),
                put(
                    &store,
                    "b",
                    Some(profile(1, HOST_B)),
                    Some(profile(2, HOST_B)),
                ),
            );
            put_job(&store, 1, &[HOST_A]);
            ids
        };
        for mutation in APPLIES {
            assert_locked(&apply(&schema, mutation, renamed).await);
            assert_locked(&apply(&schema, mutation, moved).await);
        }
        assert_locked(&remove(&schema, &[renamed, moved]).await);
        let store = schema.store();
        assert_eq!(left(&store, HOST_A), ALL);
        assert_eq!(left(&store, HOST_B), ALL);
    }
}

/// Returns a data directory whose store has a pause of `hostname` that cannot be
/// read.
fn undecodable_pause(hostname: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    {
        let store = Store::new(dir.path(), backup.path(), None).unwrap();
        pause(&store, hostname, now() - HOUR / 2);
    }
    assert_eq!(damage_rows(dir.path(), "alert pauses"), 1);
    dir
}

#[tokio::test(flavor = "current_thread")]
async fn a_store_that_fails_fails_no_node_write_and_is_logged() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "a_store_that_fails_fails_no_node_write_and_is_logged",
    ) {
        return;
    }
    for write in ["applyNode", "applyNodeDraft", "removeNodes", "customer"] {
        let manager = std::sync::Arc::new(super::test_support::MockAgentManager {
            online_apps_by_host_id: std::collections::HashMap::new(),
        });
        let schema = TestSchema::new_in(manager, undecodable_pause(HOST_A)).await;
        let draft = if write == "customer" {
            profile(2, HOST_A)
        } else {
            profile(1, HOST_C)
        };
        let (a, b) = {
            let store = schema.store();
            fill(&store, HOST_B);
            (
                put(&store, "a", Some(profile(1, HOST_A)), Some(draft)),
                put(&store, "b", Some(profile(1, HOST_B)), None),
            )
        };
        let (events, _guard) = CapturedEvents::start();
        let expected = if write == "removeNodes" {
            let response = remove(&schema, &[a, b]).await;
            assert_ok(&response);
            assert_eq!(left(&schema.store(), HOST_B), NOTHING);
            "Failed to remove host a.example.com"
        } else if write == "customer" {
            assert_ok(&apply(&schema, "applyNode", a).await);
            "Failed to end the alert pause of host a.example.com"
        } else {
            assert_ok(&apply(&schema, write, a).await);
            "Failed to remove host a.example.com"
        };
        let errors = events.errors();
        assert_eq!(
            errors
                .iter()
                .filter(|error| error.starts_with(expected))
                .count(),
            1,
            "{write}: {errors:?}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn what_became_of_a_host_is_logged() {
    const REMOVED: &str =
        "Host a.example.com has been removed because its node no longer has the hostname";
    const ENDED: &str = "The alert pause of host a.example.com has been ended because the customer of the host changed";

    if CapturedEvents::run_isolated(module_path!(), "what_became_of_a_host_is_logged") {
        return;
    }
    for (write, draft, message, expected) in [
        ("removeNodes", profile(1, HOST_A), REMOVED, NOTHING),
        ("applyNode", profile(1, HOST_B), REMOVED, NOTHING),
        ("applyNodeDraft", profile(1, HOST_B), REMOVED, NOTHING),
        ("applyNode", profile(2, HOST_A), ENDED, PAUSE_ENDED),
        ("applyNodeDraft", profile(2, HOST_A), ENDED, PAUSE_ENDED),
    ] {
        let schema = TestSchema::new().await;
        let id = {
            let store = schema.store();
            fill(&store, HOST_A);
            put(&store, "a", Some(profile(1, HOST_A)), Some(draft))
        };
        let (events, _guard) = CapturedEvents::start();
        let response = if write == "removeNodes" {
            remove(&schema, &[id]).await
        } else {
            apply(&schema, write, id).await
        };
        assert_ok(&response);
        assert_eq!(left(&schema.store(), HOST_A), expected, "{write}");
        let messages = events.messages();
        let about_the_host: Vec<_> = messages
            .iter()
            .filter(|logged| [REMOVED, ENDED].contains(&logged.as_str()))
            .collect();
        assert_eq!(about_the_host, [message], "{write}: {messages:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn what_became_of_a_host_is_logged_without_a_tracing_subscriber() {
    const CALLER: &str = "an unauthenticated caller";

    if CapturedEvents::run_isolated(
        module_path!(),
        "what_became_of_a_host_is_logged_without_a_tracing_subscriber",
    ) {
        return;
    }
    let logs = FacadeLogs::install();
    let manager = std::sync::Arc::new(super::test_support::MockAgentManager {
        online_apps_by_host_id: std::collections::HashMap::new(),
    });
    let schema = TestSchema::new_in(manager, undecodable_pause(HOST_A)).await;
    let ids = {
        let store = schema.store();
        pause(&store, HOST_C, now() - HOUR / 2);
        [
            // Its pause cannot be read, so neither can it be ended nor removed.
            put(
                &store,
                "a",
                Some(profile(1, HOST_A)),
                Some(profile(2, HOST_A)),
            ),
            put(
                &store,
                "c",
                Some(profile(1, HOST_C)),
                Some(profile(2, HOST_C)),
            ),
        ]
    };
    for id in ids {
        assert_ok(&apply(&schema, "applyNode", id).await);
    }
    assert_ok(&remove(&schema, &ids).await);
    for message in [
        "Failed to end the alert pause of host a.example.com after its customer changed",
        "Failed to remove host a.example.com after its node changed",
        "The alert pause of host c.example.com has been ended because the customer of the host changed",
        "Host c.example.com has been removed because its node no longer has the hostname",
    ] {
        logs.assert_logged(message, CALLER);
    }
}
