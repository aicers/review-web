//! Tests of the alerts and their settings through the schema.

mod alerts;
mod failing_store;
mod hosts;
mod pauses;
mod thresholds;
mod watched_channels;

use review_database::{Agent, Node, NodeProfile, Store};
use serde_json::{Value, json};

use crate::graphql::{Role, RoleGuard, TestSchema};

const HOST_A: &str = "a.example.com";
const HOST_B: &str = "b.example.com";
/// A host without a node.
const LONE: &str = "lone.example.com";
const UNKNOWN: &str = "unknown.example.com";
/// The revision of settings that nobody ever wrote.
const FIRST: &str = "00000000000000000000000000000000";

/// The callers that may read, by role and customers.
const SCOPED: Role = Role::SecurityMonitor;

fn put_node(store: &Store, customer_id: u32, hostname: &str) -> u32 {
    put_node_with(store, customer_id, hostname, vec![])
}

fn put_node_with(store: &Store, customer_id: u32, hostname: &str, agents: Vec<Agent>) -> u32 {
    store
        .node_map()
        .put(&Node {
            host_address: None,
            id: u32::MAX,
            name: hostname.to_string(),
            name_draft: None,
            profile: Some(NodeProfile {
                customer_id,
                description: String::new(),
                hostname: hostname.to_string(),
            }),
            profile_draft: None,
            agents,
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        })
        .unwrap()
}

/// Returns a schema with a host of customer 1, one of customer 2 and one without
/// a node.
async fn three_hosts() -> TestSchema {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        put_node(&store, 1, HOST_A);
        put_node(&store, 2, HOST_B);
        store
            .monitored_hosts_map()
            .record_unregistered(LONE, 1)
            .unwrap();
    }
    schema
}

fn data(response: async_graphql::Response) -> Value {
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    response.data.into_json().unwrap()
}

/// Returns what a System Administrator gets.
async fn admin(schema: &TestSchema, query: &str) -> Value {
    data(schema.execute_as_system_admin(query).await)
}

/// Returns what a caller limited to `customers`, or to none, gets.
async fn scoped(schema: &TestSchema, query: &str, customers: Option<&[u32]>) -> Value {
    data(
        schema
            .execute_as_scoped_user(query, SCOPED, customers.map(<[u32]>::to_vec))
            .await,
    )
}

/// Has a System Administrator make all of `queries` at the same time, each in a
/// task of its own, and returns the answers in their order.
async fn at_once(schema: &TestSchema, queries: &[&str]) -> Vec<async_graphql::Response> {
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(queries.len()));
    let tasks: Vec<_> = queries
        .iter()
        .map(|query| {
            let guard = RoleGuard::Role(Role::SystemAdministrator);
            let request = schema.request_with_guard((*query).into(), guard);
            let (schema, start) = (schema.schema.clone(), std::sync::Arc::clone(&start));
            tokio::spawn(async move {
                start.wait().await;
                schema.execute(request).await
            })
        })
        .collect();
    let mut answers = Vec::new();
    for task in tasks {
        answers.push(task.await.unwrap());
    }
    answers
}

/// Asserts that of two changes made at the same time with `query`, one succeeds
/// and the other is refused with `STALE_REVISION`.
async fn assert_one_succeeds(schema: &TestSchema, query: &str) {
    let refused: Vec<_> = at_once(schema, &[query, query])
        .await
        .into_iter()
        .flat_map(|answer| answer.errors)
        .map(|error| serde_json::to_value(error.extensions).unwrap()["code"].take())
        .collect();
    assert_eq!(refused, ["STALE_REVISION"], "{query}");
}

/// Returns the extensions of the refusal that a System Administrator gets.
async fn refusal(schema: &TestSchema, query: &str) -> Value {
    let response = schema.execute_as_system_admin(query).await;
    assert_eq!(response.errors.len(), 1, "{query}: {response:?}");
    serde_json::to_value(response.errors[0].extensions.as_ref().unwrap()).unwrap()
}

async fn assert_refused(schema: &TestSchema, query: &str, code: &str) {
    assert_eq!(refusal(schema, query).await["code"], code, "{query}");
}

async fn assert_stale(schema: &TestSchema, query: &str, stored: &str) {
    assert_eq!(
        refusal(schema, query).await,
        json!({"code": "STALE_REVISION", "storedRevision": stored}),
        "{query}"
    );
}

const QUERIES: [&str; 9] = [
    "{ healthAlertList { edges { cursor } } }",
    "{ openHealthAlerts { number } }",
    "{ openHealthAlertCount { warning } }",
    r#"{ recentlyClosedHealthAlerts(after: "0") { number } }"#,
    r#"{ healthAlert(number: "1") { alert { number } } }"#,
    "{ healthAlertThresholds { revision } }",
    r#"{ hostHealthAlertThresholds(hostnames: ["a.example.com"]) { revision } }"#,
    r#"{ hostHealthAlertPauses(hostnames: ["a.example.com"]) { revision } }"#,
    r#"{ watchedChannels(customerId: "1") { revision } }"#,
];
const ADMIN_ONLY: &str = "{ hostsWithHealthAlertThresholds { hostname } }";

fn mutations() -> [String; 6] {
    [
        thresholds::change(&thresholds::defaults(), FIRST),
        thresholds::change_host(HOST_A, "", FIRST),
        watched_channels::change("1", "0", true, FIRST),
        pauses::pause(HOST_A, i64::MAX, "reason", FIRST),
        pauses::end(HOST_A, FIRST),
        hosts::remove(HOST_A),
    ]
}

#[tokio::test]
async fn only_the_roles_that_read_the_node_status_read_and_only_administrators_change() {
    let schema = three_hosts().await;
    let refused = |response: async_graphql::Response, query: &str| {
        assert_eq!(response.errors.len(), 1, "{query}: {response:?}");
        assert_eq!(response.errors[0].message, "Forbidden", "{query}");
    };
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for query in QUERIES {
            let response = schema.execute_as_scoped_user(query, role, None).await;
            if role == Role::SecurityManager {
                refused(response, query);
            } else {
                assert!(response.errors.is_empty(), "{query}: {response:?}");
            }
        }
        refused(
            schema.execute_as_scoped_user(ADMIN_ONLY, role, None).await,
            ADMIN_ONLY,
        );
        for mutation in mutations() {
            refused(
                schema.execute_as_scoped_user(&mutation, role, None).await,
                &mutation,
            );
        }
    }
    for query in QUERIES.into_iter().chain([ADMIN_ONLY]) {
        admin(&schema, query).await;
    }
}
