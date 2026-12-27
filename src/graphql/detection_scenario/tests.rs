use std::sync::{Arc, Mutex, RwLock};

use async_graphql::Response;
use review_database::{DetectionScenarioReplaceOutcome, NodeUpdate, Store};
use review_protocol::types::{
    DetectionScenario, ScenarioDayCount, ScenarioError, ScenarioSample, ScenarioState,
    ScenarioStatus, ScenarioStatusReport,
};
use serde_json::{Value, json};

use super::*;
use crate::backend::{DetectionScenarioRefusal, DetectionScenariosReplaceOutcome as Outcome};
use crate::graphql::logging_test_support::CapturedEvents;
use crate::graphql::{TestSchema, push_test_support::insert_node};

const UUID: &str = "00000000-0000-0000-0000-000000000001";
const OTHER: &str = "00000000-0000-0000-0000-000000000002";

#[derive(Default)]
struct Manager {
    store: Mutex<Option<Arc<RwLock<Store>>>>,
    calls: Mutex<Vec<String>>,
    refused: Mutex<Vec<DetectionScenarioRefusal>>,
    unavailable: bool,
}

fn problems() -> Vec<backend::DetectionScenarioProblem> {
    vec![
        backend::DetectionScenarioProblem {
            location: Some("detection.c2".into()),
            message: "private field problem".into(),
        },
        backend::DetectionScenarioProblem {
            location: None,
            message: "general problem".into(),
        },
    ]
}

impl_test_agent_manager! { Manager {
    async fn check_detection_scenario(&self, rule: &str) -> anyhow::Result<Vec<backend::DetectionScenarioProblem>> {
        self.calls.lock().unwrap().push(rule.to_owned());
        if self.unavailable { anyhow::bail!("private rule backend error"); }
        Ok(if rule == "good" { Vec::new() } else { problems() })
    }
    async fn replace_detection_scenarios(&self, customer: u32, revision: u64, scenarios: &[DetectionScenario]) -> anyhow::Result<Outcome> {
        self.calls.lock().unwrap().push(format!("replace {customer}"));
        if self.unavailable { anyhow::bail!("private rule backend error"); }
        if !self.refused.lock().unwrap().is_empty() {
            return Ok(Outcome::Refused { scenarios: self.refused.lock().unwrap().clone() });
        }
        let store = self.store.lock().unwrap();
        let store = store.as_ref().unwrap().read().unwrap();
        Ok(match store.detection_scenarios_map().replace(customer, revision, scenarios.to_vec())? {
            DetectionScenarioReplaceOutcome::Written { .. } => Outcome::Stored { revision },
            DetectionScenarioReplaceOutcome::Stale { stored } => Outcome::Stale { stored },
        })
    }
    async fn remove_detection_scenarios(&self, customer: u32) -> anyhow::Result<bool> {
        self.calls.lock().unwrap().push(format!("remove {customer}"));
        if self.unavailable { anyhow::bail!("private rule backend error"); }
        let store = self.store.lock().unwrap();
        let store = store.as_ref().unwrap().read().unwrap();
        Ok(store.detection_scenarios_map().remove(customer)?.is_some())
    }
} }

async fn fixture() -> (TestSchema, Arc<Manager>) {
    let manager = Arc::new(Manager::default());
    let schema = TestSchema::new_with_params(manager.clone(), None).await;
    *manager.store.lock().unwrap() = Some(schema.store.clone());
    (schema, manager)
}

fn replace(customer: u32, revision: u64, scenarios: &str) -> String {
    format!(
        "mutation {{ replaceDetectionScenarios(customerId: \"{customer}\", revision: \"{revision}\", scenarios: [{scenarios}]) }}"
    )
}

fn input(id: &str, state: &str, category: &str) -> String {
    format!(
        r#"{{ id: "{id}", revision: "18446744073709551615", name: "", category: {category}, state: {state}, rule: "not even yaml" }}"#
    )
}

fn code(response: &Response, expected: &str) {
    assert_eq!(response.errors.len(), 1, "{:?}", response.errors);
    assert_eq!(
        response.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from(expected))
    );
}

async fn data(schema: &TestSchema, query: &str) -> Value {
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    response.data.into_json().unwrap()
}

#[tokio::test]
async fn revisions_states_empty_lists_and_removal() {
    let (schema, _) = fixture().await;
    let query = r#"{ detectionScenariosRevision(customerId: "7") }"#;
    assert_eq!(
        data(&schema, query).await,
        json!({"detectionScenariosRevision": null})
    );
    let inputs = format!(
        "{}, {}",
        input(UUID, "TRIAL", "EXFILTRATION"),
        input(OTHER, "ON", "null")
    );
    for revision in [0, 5, 5, 6] {
        assert_eq!(
            data(&schema, &replace(7, revision, &inputs)).await,
            json!({"replaceDetectionScenarios": revision.to_string()})
        );
        assert_eq!(
            data(&schema, query).await,
            json!({"detectionScenariosRevision": revision.to_string()})
        );
        let list = schema
            .store()
            .detection_scenarios_map()
            .get(7)
            .unwrap()
            .unwrap();
        assert_eq!(list.scenarios.len(), 2);
        assert_eq!(list.scenarios[0].revision, u64::MAX);
        assert_eq!(list.scenarios[0].state, ScenarioState::Trial);
        assert_eq!(
            list.scenarios[0].category,
            Some(protocol::EventCategory::Exfiltration)
        );
        assert_eq!(list.scenarios[1].state, ScenarioState::On);
        assert!(list.scenarios[1].category.is_none());
        assert_eq!(list.scenarios[0].name, "");
        assert_eq!(list.scenarios[0].rule, "not even yaml");
    }
    let response = schema.execute_as_system_admin(&replace(7, 4, "")).await;
    code(&response, "STALE_REVISION");
    assert_eq!(
        response.errors[0]
            .extensions
            .as_ref()
            .unwrap()
            .get("storedRevision"),
        Some(&async_graphql::Value::from("6"))
    );
    data(&schema, &replace(7, 6, "")).await;
    assert_eq!(
        schema
            .store()
            .detection_scenarios_map()
            .get(7)
            .unwrap()
            .unwrap()
            .scenarios,
        []
    );
    for expected in [true, false] {
        assert_eq!(
            data(
                &schema,
                r#"mutation { removeDetectionScenarios(customerId: "7") }"#
            )
            .await,
            json!({"removeDetectionScenarios": expected})
        );
    }
    assert_eq!(
        data(&schema, query).await,
        json!({"detectionScenariosRevision": null})
    );
}

#[tokio::test]
async fn malformed_and_duplicate_ids_never_reach_manager() {
    let (schema, manager) = fixture().await;
    for inputs in [
        input("bad", "ON", "null"),
        format!(
            "{}, {}",
            input(UUID, "ON", "null"),
            input(UUID, "TRIAL", "null")
        ),
        format!(
            "{}, {}",
            input(UUID, "ON", "null"),
            input(
                &Uuid::parse_str(UUID).unwrap().simple().to_string(),
                "ON",
                "null"
            )
        ),
    ] {
        assert_eq!(
            schema
                .execute_as_system_admin(&replace(7, 1, &inputs))
                .await
                .errors
                .len(),
            1
        );
    }
    assert!(manager.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn checks_and_each_refused_scenarios_problems_are_unchanged() {
    let (schema, manager) = fixture().await;
    assert_eq!(
        data(
            &schema,
            r#"{ checkDetectionScenario(rule: "good") { location message } }"#
        )
        .await,
        json!({"checkDetectionScenario": []})
    );
    let expected = json!([{"location":"detection.c2","message":"private field problem"},{"location":null,"message":"general problem"}]);
    assert_eq!(
        data(
            &schema,
            r#"{ checkDetectionScenario(rule: "bad") { location message } }"#
        )
        .await["checkDetectionScenario"],
        expected
    );
    for ids in [vec![UUID], vec![UUID, OTHER]] {
        *manager.refused.lock().unwrap() = ids
            .iter()
            .map(|id| DetectionScenarioRefusal {
                id: id.parse().unwrap(),
                problems: problems(),
            })
            .collect();
        let response = schema
            .execute_as_system_admin(&replace(
                7,
                1,
                &format!(
                    "{}, {}",
                    input(UUID, "ON", "null"),
                    input(OTHER, "ON", "null")
                ),
            ))
            .await;
        code(&response, "INVALID_DETECTION_SCENARIOS");
        let scenarios = response.errors[0]
            .extensions
            .as_ref()
            .unwrap()
            .get("scenarios")
            .unwrap()
            .clone()
            .into_json()
            .unwrap();
        assert_eq!(
            scenarios,
            Value::Array(
                ids.iter()
                    .map(|id| json!({"id":id,"problems":expected}))
                    .collect()
            )
        );
        assert!(
            schema
                .store()
                .detection_scenarios_map()
                .get(7)
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn roles_and_customer_scope_are_checked_before_manager() {
    let (schema, manager) = fixture().await;
    let reads = [
        r#"{ detectionScenariosRevision(customerId: "7") }"#.to_owned(),
        r#"{ detectionScenarioStatus(customerId: "7") { nodeId } }"#.to_owned(),
    ];
    let writes = [
        replace(7, 1, ""),
        r#"mutation { removeDetectionScenarios(customerId: "7") }"#.to_owned(),
    ];
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for scope in [
            None,
            Some(vec![7]),
            Some(vec![7, 8]),
            Some(vec![8]),
            Some(vec![]),
        ] {
            for (i, query) in reads.iter().chain(writes.iter()).enumerate() {
                let response = schema
                    .execute_as_scoped_user(query, role, scope.clone())
                    .await;
                let allowed_role = i == 1
                    || matches!(
                        role,
                        Role::SystemAdministrator | Role::SecurityAdministrator
                    );
                let allowed = allowed_role
                    && (role == Role::SystemAdministrator
                        || scope.as_ref().is_none_or(|ids| ids.contains(&7)));
                assert_eq!(
                    response.errors.is_empty(),
                    allowed,
                    "{role:?} {scope:?} {query}: {:?}",
                    response.errors
                );
            }
        }
        let response = schema
            .execute_as_scoped_user(
                r#"{ checkDetectionScenario(rule: "good") { message } }"#,
                role,
                Some(vec![]),
            )
            .await;
        assert_eq!(
            response.errors.is_empty(),
            matches!(
                role,
                Role::SystemAdministrator | Role::SecurityAdministrator
            )
        );
    }
    manager.calls.lock().unwrap().clear();
    for query in reads.iter().chain(writes.iter()) {
        let query = query.replace("\"7\"", "\"8\"");
        assert_eq!(
            schema
                .execute_as_scoped_user(&query, Role::SecurityAdministrator, Some(vec![7]))
                .await
                .errors
                .len(),
            1
        );
    }
    assert!(manager.calls.lock().unwrap().is_empty());
    for query in reads.iter().chain(writes.iter()).chain(std::iter::once(
        &r#"{ checkDetectionScenario(rule: "good") { message } }"#.to_string(),
    )) {
        assert_eq!(schema.schema.execute(query.as_str()).await.errors.len(), 1);
    }
}

#[tokio::test]
async fn unsupported_and_unavailable_managers_have_fixed_errors_without_logging_rules() {
    let schema = TestSchema::new().await;
    let queries = [
        replace(7, 1, ""),
        r#"mutation { removeDetectionScenarios(customerId: "7") }"#.to_owned(),
        r#"{ checkDetectionScenario(rule: "private rule") { message } }"#.to_owned(),
    ];
    if CapturedEvents::run_isolated(
        module_path!(),
        "unsupported_and_unavailable_managers_have_fixed_errors_without_logging_rules",
    ) {
        return;
    }
    let (captured, _guard) = CapturedEvents::start();
    for query in &queries {
        code(
            &schema.execute_as_system_admin(query).await,
            CODE_UNAVAILABLE,
        );
    }
    let manager = Arc::new(Manager {
        unavailable: true,
        ..Manager::default()
    });
    let schema = TestSchema::new_with_params(manager, None).await;
    for query in &queries {
        code(
            &schema.execute_as_system_admin(query).await,
            CODE_UNAVAILABLE,
        );
    }
    assert_eq!(
        captured
            .messages()
            .iter()
            .filter(|message| message.as_str() == "the detection scenario backend is unavailable")
            .count(),
        6
    );
    assert!(!captured.rendered().contains("private rule"));
}

#[tokio::test]
async fn successful_writes_log_customer_and_revision_without_scenario_contents() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "successful_writes_log_customer_and_revision_without_scenario_contents",
    ) {
        return;
    }
    let (captured, _guard) = CapturedEvents::start();
    let (schema, _) = fixture().await;
    for query in [
        replace(7, 42, &input(UUID, "ON", "null")),
        r#"mutation { removeDetectionScenarios(customerId: "7") }"#.to_owned(),
    ] {
        let response = schema
            .execute_as_system_admin_with_data(
                &query,
                crate::graphql::logging_test_support::identity("001"),
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
    }
    for message in [
        "Detection scenarios of customer 7 have been replaced at revision 42",
        "Detection scenarios of customer 7 have been removed",
    ] {
        captured.assert_fields(
            message,
            "001.web-app.node-01.customer.internal",
            Some("SystemAdministrator"),
        );
    }
    assert!(!captured.rendered().contains("not even yaml"));
}

#[tokio::test]
async fn checks_and_refusals_never_log_rules_or_problems() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "checks_and_refusals_never_log_rules_or_problems",
    ) {
        return;
    }
    let (captured, _guard) = CapturedEvents::start();
    let (schema, manager) = fixture().await;
    let checked = data(
        &schema,
        r#"{ checkDetectionScenario(rule: "private customer rule") { location message } }"#,
    )
    .await;
    assert_eq!(
        checked["checkDetectionScenario"][0]["message"],
        "private field problem"
    );
    *manager.refused.lock().unwrap() = vec![DetectionScenarioRefusal {
        id: UUID.parse().unwrap(),
        problems: problems(),
    }];
    let response = schema
        .execute_as_system_admin(&replace(7, 1, &input(UUID, "ON", "null")))
        .await;
    code(&response, "INVALID_DETECTION_SCENARIOS");
    let logged = captured.rendered();
    for private in [
        "private customer rule",
        "not even yaml",
        "detection.c2",
        "private field problem",
        "general problem",
    ] {
        assert!(!logged.contains(private), "customer data was logged");
    }
}

fn scenario(id: &str) -> DetectionScenario {
    DetectionScenario {
        id: id.parse().unwrap(),
        revision: u64::MAX,
        name: "test".into(),
        category: None,
        state: ScenarioState::Trial,
        rule: String::new(),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Keep the full stored report and its expected projection together.
async fn status_returns_every_field_for_two_engines_and_omits_moved_nodes() {
    let (schema, _) = fixture().await;
    assert_eq!(
        data(
            &schema,
            r#"{ detectionScenarioStatus(customerId: "7") { nodeId } }"#
        )
        .await,
        json!({"detectionScenarioStatus":[]})
    );
    let ids = {
        let store = schema.store();
        store
            .detection_scenarios_map()
            .replace(7, 10, vec![scenario(UUID), scenario(OTHER)])
            .unwrap();
        store
            .detection_scenarios_map()
            .replace(8, 10, vec![scenario(UUID)])
            .unwrap();
        drop(store);
        insert_node(&schema, 7, "one.example");
        insert_node(&schema, 7, "two.example");
        let store = schema.store();
        // These are the first two nodes inserted into the fresh store.
        let ids = [0, 1];
        let time: jiff::Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        for (id, error) in ids.iter().zip([
            ScenarioError::UnknownField("new.field".into()),
            ScenarioError::Compile("reason".into()),
        ]) {
            store
                .set_scenario_status_report(
                    &review_database::ModelInstance {
                        node_id: *id,
                        agent_key: "001.hog".into(),
                    },
                    &ScenarioStatusReport {
                        list_revision: u64::MAX,
                        scenarios: vec![
                            ScenarioStatus {
                                id: UUID.parse().unwrap(),
                                revision: u64::MAX,
                                state: ScenarioState::Trial,
                                error: Some(error),
                                days: vec![ScenarioDayCount {
                                    day: "2026-12-26".parse().unwrap(),
                                    matched: u64::MAX,
                                    detections: u64::MAX - 1,
                                    truncated: u64::MAX - 2,
                                    evicted_keys: u64::MAX - 3,
                                    dropped_records: u64::MAX - 4,
                                }],
                                samples: vec![ScenarioSample {
                                    source: Some("10.0.0.1".parse().unwrap()),
                                    destination: None,
                                    time,
                                    observed: u64::MAX,
                                    observed_capped: true,
                                }],
                            },
                            ScenarioStatus {
                                id: OTHER.parse().unwrap(),
                                revision: 1,
                                state: ScenarioState::On,
                                error: None,
                                days: Vec::new(),
                                samples: Vec::new(),
                            },
                        ],
                    },
                    time,
                )
                .unwrap();
        }
        ids
    };
    let query = r#"{ detectionScenarioStatus(customerId:"7") { nodeId agentKey receivedAt listRevision scenarios { id revision state error { kind message } days { day matched detections truncated evictedKeys droppedRecords } samples { source destination time observed observedCapped } } } }"#;
    let result = data(&schema, query).await;
    for (i, kind, message) in [(0, "UNKNOWN_FIELD", "new.field"), (1, "COMPILE", "reason")] {
        assert_eq!(
            result["detectionScenarioStatus"][i],
            json!({"nodeId":ids[i].to_string(),"agentKey":"001.hog","receivedAt":"2026-12-26T12:00:00Z","listRevision":u64::MAX.to_string(),"scenarios":[{"id":UUID,"revision":u64::MAX.to_string(),"state":"TRIAL","error":{"kind":kind,"message":message},"days":[{"day":"2026-12-26","matched":u64::MAX.to_string(),"detections":(u64::MAX-1).to_string(),"truncated":(u64::MAX-2).to_string(),"evictedKeys":(u64::MAX-3).to_string(),"droppedRecords":(u64::MAX-4).to_string()}],"samples":[{"source":"10.0.0.1","destination":null,"time":"2026-12-26T12:00:00Z","observed":u64::MAX.to_string(),"observedCapped":true}]},{"id":OTHER,"revision":"1","state":"ON","error":null,"days":[],"samples":[]}]})
        );
    }
    {
        let store = schema.store();
        let mut nodes = store.node_map();
        let (node, _, _) = nodes.get_by_id(ids[0]).unwrap().unwrap();
        let old = NodeUpdate::from(node.clone());
        let mut new = NodeUpdate::from(node);
        new.profile.as_mut().unwrap().customer_id = 8;
        nodes.update(ids[0], &old, &new).unwrap();
    }
    assert_eq!(
        data(&schema, query).await["detectionScenarioStatus"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        data(&schema, &query.replace("\"7\"", "\"8\"")).await["detectionScenarioStatus"],
        json!([])
    );
}

#[tokio::test]
async fn invalid_customer_ids_do_not_reach_backend() {
    let (schema, manager) = fixture().await;
    for query in [
        r#"{ detectionScenariosRevision(customerId: "bad") }"#,
        r#"{ detectionScenarioStatus(customerId: "bad") { nodeId } }"#,
        r#"mutation { replaceDetectionScenarios(customerId: "bad", revision: "1", scenarios: []) }"#,
        r#"mutation { removeDetectionScenarios(customerId: "bad") }"#,
    ] {
        let response = schema.execute_as_system_admin(query).await;
        assert_eq!(response.errors.len(), 1, "{query}: {response:?}");
    }
    assert!(manager.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn scenario_operations_report_missing_context_without_panicking() {
    let schema = crate::graphql::Schema::build(
        crate::graphql::Query::default(),
        crate::graphql::Mutation::default(),
        crate::graphql::Subscription::default(),
    )
    .finish();
    for query in [
        r#"{ detectionScenariosRevision(customerId: "7") }"#.to_owned(),
        r#"{ detectionScenarioStatus(customerId: "7") { nodeId } }"#.to_owned(),
        r#"{ checkDetectionScenario(rule: "good") { message } }"#.to_owned(),
        replace(7, 1, ""),
        r#"mutation { removeDetectionScenarios(customerId: "7") }"#.to_owned(),
    ] {
        let response = schema
            .execute(
                async_graphql::Request::new(query.clone())
                    .data(RoleGuard::Role(Role::SystemAdministrator)),
            )
            .await;
        assert_eq!(response.errors.len(), 1, "{query}: {response:?}");
        assert!(
            response.errors[0].message.contains("does not exist"),
            "{query}: {response:?}"
        );
    }
}

#[test]
fn scenario_samples_preserve_destination_keys_and_uncapped_counts() {
    let time = "2026-12-26T12:00:00Z".parse().unwrap();
    let projected = DetectionScenarioSample::from(ScenarioSample {
        source: None,
        destination: Some("2001:db8::1".parse().unwrap()),
        time,
        observed: u64::MAX,
        observed_capped: false,
    });
    assert_eq!(projected.source, None);
    assert_eq!(projected.destination.as_deref(), Some("2001:db8::1"));
    assert_eq!(projected.observed.0, u64::MAX);
    assert!(!projected.observed_capped);
}
