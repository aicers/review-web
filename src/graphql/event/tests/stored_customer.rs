//! Who may see an event: the customer stored with it says so, whichever
//! customer its sensor, endpoint or policy belongs to now.

use std::collections::{BTreeSet, HashMap};

use review_database::{
    HostNetworkGroup, OwnedNetwork, Store,
    event::{InternalNetworks, NetworkType},
};
use review_protocol::types::{EndpointRole, PrimarySubject, RawEventKind, WindowOutlierDetail};
use serde_json::{Value, json};

use super::{
    endpoint_customer_scope::{driver_load_event, enroll},
    text_conditions::queries,
    *,
};
use crate::graphql::{
    event_test_support::{related, subject_event},
    time_series_generation_test_support::{
        PolicyShape, insert_generator_node, insert_shaped_policy, sensor_name,
    },
};

/// The customer the sensor of [`MOVED`] belonged to first.
const OLD: u32 = 7;
/// The customer the sensor of [`MOVED`] belongs to now.
const NEW: u32 = 8;
/// A customer that does not exist.
const UNKNOWN: u32 = 9;

/// The host whose node moved from [`OLD`] to [`NEW`].
const MOVED: &str = "moved.example.com";
/// A host of [`OLD`] that never moved.
const KEPT: &str = "kept.example.com";
/// A host of [`OLD`] whose node was removed.
const REMOVED: &str = "removed.example.com";
/// A host of [`NEW`] that never moved.
const OTHER: &str = "other.example.com";
/// An endpoint of [`OLD`] that was removed.
const ENDPOINT: &str = "00000000-0000-0000-0000-0000000000a1";

/// An address in the internal network of [`OLD`].
const OLD_ADDR: &str = "10.0.0.1";
/// An address in the internal network of [`NEW`].
const NEW_ADDR: &str = "20.0.0.1";

/// The events of [`stored_events`] stored for [`OLD`], by position.
const OF_OLD: [usize; 7] = [0, 1, 2, 3, 4, 5, 6];
/// The events of [`stored_events`] stored for [`NEW`], by position.
const OF_NEW: [usize; 5] = [7, 8, 9, 10, 11];
const ALL: [usize; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

fn at(second: i64) -> Timestamp {
    Timestamp::from_second(1_700_000_000 + second).expect("a test time")
}

/// Returns a DNS event of `host`'s sensor, from [`OLD_ADDR`] to [`NEW_ADDR`].
fn dns(second: i64, host: &str) -> DetectionEvent {
    dns_event(
        at(second),
        OLD_ADDR.parse().unwrap(),
        NEW_ADDR.parse().unwrap(),
        None,
        &sensor_name(host),
    )
}

/// Returns an event about `primary` without a sensor, from [`OLD_ADDR`] to
/// [`NEW_ADDR`].
fn without_sensor(second: i64, primary: PrimarySubject, detail: Detail) -> DetectionEvent {
    subject_event(
        at(second),
        None,
        primary,
        vec![
            related(OLD_ADDR, EndpointRole::Source),
            related(NEW_ADDR, EndpointRole::Destination),
        ],
        detail,
    )
}

/// Returns a time series detection of `policy` without a sensor.
fn time_series(second: i64, policy: u32) -> DetectionEvent {
    let mut event = without_sensor(
        second,
        PrimarySubject::Sensor,
        Detail::WindowOutlier(WindowOutlierDetail {
            time_series_id: policy.to_string(),
            window_start: at(second),
            nearest_cluster_id: 0,
            distance: 1.0,
            top_slots: Vec::new(),
            truncated: 0,
            pcap_truncated: None,
        }),
    );
    event.raw_event_kind = RawEventKind::Conn;
    event
}

fn cluster(second: i64) -> DetectionEvent {
    without_sensor(
        second,
        PrimarySubject::Cluster {
            clustering_model: 3,
            cluster_id: 4,
        },
        Detail::TorExitNode,
    )
}

/// The policies of a [`Fixture`].
struct Policies {
    /// A policy of [`OLD`] over the sensors of [`MOVED`] and [`KEPT`].
    kept: u32,
    /// A policy like `kept` that was deleted.
    deleted: u32,
    /// A policy of [`NEW`] over the sensor of [`OTHER`].
    other: u32,
}

/// Returns the events of the fixture, each with the customer it is stored for.
/// The first and the eighth are about the same raw event key.
fn stored_events(policies: &Policies) -> Vec<(u32, DetectionEvent)> {
    vec![
        (OLD, dns(0, MOVED)),
        (OLD, dns(1, KEPT)),
        (OLD, dns(2, REMOVED)),
        (OLD, driver_load_event(at(3), ENDPOINT)),
        (OLD, time_series(4, policies.kept)),
        (OLD, time_series(5, policies.deleted)),
        (OLD, cluster(6)),
        (NEW, dns(0, MOVED)),
        (NEW, dns(8, MOVED)),
        (NEW, dns(9, OTHER)),
        (NEW, time_series(10, policies.other)),
        (NEW, cluster(11)),
    ]
}

struct Fixture {
    schema: TestSchema,
    policies: Policies,
    moved_node: u32,
    kept_node: u32,
    /// The keys of [`stored_events`].
    keys: Vec<i128>,
}

fn move_node(store: &Store, id: u32, customer_id: u32) {
    let mut nodes = store.node_map();
    let (node, _, _) = nodes.get_by_id(id).unwrap().unwrap();
    let old = review_database::NodeUpdate::from(node.clone());
    let mut new = review_database::NodeUpdate::from(node);
    new.profile.as_mut().unwrap().customer_id = customer_id;
    nodes.update(id, &old, &new).unwrap();
}

/// Inserts the network that `eventCountsByNetwork` counts by.
async fn insert_network(schema: &TestSchema) {
    let res = schema
        .execute_as_system_admin(
            r#"mutation { insertNetwork(name: "n", description: "",
                networks: { hosts: [], networks: ["10.0.0.0/8"], ranges: [] }) }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
}

/// Stores the events, moves one node, and removes a node, an endpoint and a
/// policy.
async fn seed() -> Fixture {
    let schema = TestSchema::new().await;
    insert_network(&schema).await;
    let (policies, moved_node, kept_node, keys) = {
        let store = schema.store();
        let moved_node = insert_generator_node(&store, MOVED, OLD).node_id;
        let kept_node = insert_generator_node(&store, KEPT, OLD).node_id;
        let removed_node = insert_generator_node(&store, REMOVED, OLD).node_id;
        insert_generator_node(&store, OTHER, NEW);
        enroll(&store, OLD, ENDPOINT);
        for (customer_id, cidr) in [(OLD, "10.0.0.0/8"), (NEW, "20.0.0.0/8")] {
            store
                .customer_networks_map()
                .replace(customer_id, 0, vec![internal(cidr)])
                .unwrap();
        }
        let policy = |name: &str, customer_id, hosts: &[&str]| {
            let sensors: Vec<_> = hosts.iter().map(|host| sensor_name(host)).collect();
            let sensors: Vec<_> = sensors.iter().map(String::as_str).collect();
            insert_shaped_policy(&store, name, customer_id, &sensors, PolicyShape::default())
        };
        let policies = Policies {
            kept: policy("kept", OLD, &[MOVED, KEPT]),
            deleted: policy("deleted", OLD, &[MOVED, KEPT]),
            other: policy("other", NEW, &[OTHER]),
        };

        let keys = stored_events(&policies)
            .iter()
            .map(|(customer_id, event)| store.events().put_event_of(*customer_id, event).unwrap())
            .collect();

        move_node(&store, moved_node, NEW);
        store.node_map().remove(removed_node).unwrap();
        store
            .senta_endpoint_map()
            .delete(ENDPOINT.parse().unwrap())
            .unwrap();
        store
            .time_series_generation_policy_map()
            .remove_unused(policies.deleted)
            .unwrap();
        (policies, moved_node, kept_node, keys)
    };
    Fixture {
        schema,
        policies,
        moved_node,
        kept_node,
        keys,
    }
}

fn internal(cidr: &str) -> OwnedNetwork {
    OwnedNetwork {
        name: cidr.to_string(),
        network_type: NetworkType::Intranet,
        group: HostNetworkGroup::new(vec![], vec![cidr.parse().unwrap()], vec![]),
    }
}

/// A caller: limited to the listed customers, or without that limit.
type Caller = Option<&'static [u32]>;

const CALLER_OF_OLD: Caller = Some(&[OLD]);
const CALLER_OF_NEW: Caller = Some(&[NEW]);
const CALLER_OF_BOTH: Caller = Some(&[OLD, NEW]);
const UNLIMITED: Caller = None;

/// Every caller with the events it may see.
const CALLERS: [(Caller, &[usize]); 5] = [
    (CALLER_OF_OLD, &OF_OLD),
    (CALLER_OF_NEW, &OF_NEW),
    (CALLER_OF_BOTH, &ALL),
    (UNLIMITED, &ALL),
    (Some(&[]), &[]),
];

async fn execute(schema: &TestSchema, caller: Caller, query: &str) -> async_graphql::Response {
    match caller {
        Some(customers) => {
            schema
                .execute_as_scoped_user(query, Role::SecurityMonitor, Some(customers.to_vec()))
                .await
        }
        None => schema.execute_as_system_admin(query).await,
    }
}

async fn run(schema: &TestSchema, caller: Caller, query: &str) -> Value {
    let res = execute(schema, caller, query).await;
    assert!(
        res.errors.is_empty(),
        "{caller:?} {query}: {:?}",
        res.errors
    );
    res.data.into_json().unwrap()
}

impl Fixture {
    /// Returns the `id` and `customerId` of the events at `positions`.
    fn nodes(&self, positions: &[usize]) -> BTreeSet<(String, String)> {
        positions
            .iter()
            .map(|&position| {
                let customer = if OF_OLD.contains(&position) { OLD } else { NEW };
                (self.keys[position].to_string(), customer.to_string())
            })
            .collect()
    }
}

/// Returns the `id` and `customerId` of each of `events`, none of which may
/// occur twice.
fn nodes<'a>(events: impl IntoIterator<Item = &'a Value>) -> BTreeSet<(String, String)> {
    let mut nodes = BTreeSet::new();
    for event in events {
        let text = |field: &str| event[field].as_str().unwrap().to_string();
        assert!(nodes.insert((text("id"), text("customerId"))), "{event}");
    }
    nodes
}

/// Returns `filter` with a time range over every stored event.
fn ranged(filter: &str) -> String {
    format!(r#"start: "{}", end: "{}", {filter}"#, at(0), at(12))
}

/// Returns what each counting query and the series answer, the counts sorted,
/// since equal counts come in no fixed order.
async fn counted(schema: &TestSchema, caller: Caller, filter: &str) -> Vec<(&'static str, Value)> {
    let mut answers = Vec::new();
    for (name, query) in queries(&ranged(filter)) {
        if name == "eventList" {
            continue;
        }
        let mut answer = run(schema, caller, &query).await[name].take();
        if let Some(values) = answer.get("values").and_then(Value::as_array) {
            let mut counts: Vec<_> = values
                .iter()
                .zip(answer["counts"].as_array().unwrap())
                .map(|(value, count)| (value.to_string(), count.to_string()))
                .collect();
            counts.sort_unstable();
            answer = json!(counts);
        }
        answers.push((name, answer));
    }
    answers
}

/// Checks that every query that takes the filter gives `caller` the events at
/// `positions` with `filter`: the list and its total directly, and each count
/// and the series by what they are on a store that holds nothing else.
async fn assert_selects(f: &Fixture, caller: Caller, filter: &str, positions: &[usize]) {
    let list = run(
        &f.schema,
        caller,
        &format!(
            "{{ eventList(filter: {{ {filter} }}) {{ \
                edges {{ node {{ id customerId }} }} totalCount }} }}"
        ),
    )
    .await;
    let edges = list["eventList"]["edges"].as_array().unwrap();
    assert_eq!(
        nodes(edges.iter().map(|edge| &edge["node"])),
        f.nodes(positions),
        "{caller:?} {filter}"
    );
    assert_eq!(
        list["eventList"]["totalCount"],
        positions.len().to_string(),
        "{caller:?} {filter}"
    );

    let alone = TestSchema::new().await;
    insert_network(&alone).await;
    {
        let store = alone.store();
        let events = stored_events(&f.policies);
        for &position in positions {
            let (customer_id, event) = &events[position];
            store.events().put_event_of(*customer_id, event).unwrap();
        }
    }
    assert_eq!(
        counted(&f.schema, caller, filter).await,
        counted(&alone, UNLIMITED, "").await,
        "{caller:?} {filter}"
    );
}

#[tokio::test]
async fn each_caller_gets_the_events_stored_for_its_customers() {
    let f = seed().await;
    for (caller, positions) in CALLERS {
        assert_selects(&f, caller, "", positions).await;
        assert_selects(&f, caller, "customers: null, sensors: null", positions).await;
    }
}

#[tokio::test]
async fn customers_choose_among_those_the_caller_may_see() {
    let f = seed().await;
    for (caller, customers, positions) in [
        (CALLER_OF_OLD, "7", &OF_OLD[..]),
        (CALLER_OF_NEW, "8", &OF_NEW),
        (CALLER_OF_BOTH, "7", &OF_OLD),
        (CALLER_OF_BOTH, "8, 8", &OF_NEW),
        (CALLER_OF_BOTH, r#""8", "7""#, &ALL),
        (UNLIMITED, "7", &OF_OLD),
        (UNLIMITED, "8", &OF_NEW),
        (UNLIMITED, "7, 8", &ALL),
        // An unknown customer selects nothing.
        (UNLIMITED, "9", &[]),
        (UNLIMITED, "9, 7", &OF_OLD),
        // Neither does an empty list.
        (CALLER_OF_OLD, "", &[]),
        (CALLER_OF_BOTH, "", &[]),
        (UNLIMITED, "", &[]),
        (Some(&[]), "", &[]),
    ] {
        assert_selects(&f, caller, &format!("customers: [{customers}]"), positions).await;
    }
}

/// `sensors` is only a choice of sensors: whose events they are is still up to
/// the customers.
#[tokio::test]
async fn sensors_and_customers_apply_together() {
    let f = seed().await;
    let moved = format!("sensors: [{}]", f.moved_node);
    let kept = format!("sensors: [{}]", f.kept_node);
    for (caller, filter, positions) in [
        // The time series detection of `OLD` is found through its policy, by
        // the sensor that moved too, but not once the policy is deleted.
        (UNLIMITED, moved.clone(), &[0, 4, 7, 8][..]),
        (CALLER_OF_BOTH, moved.clone(), &[0, 4, 7, 8]),
        (CALLER_OF_NEW, moved.clone(), &[7, 8]),
        (UNLIMITED, format!("{moved}, customers: [7]"), &[0, 4]),
        (CALLER_OF_BOTH, format!("{moved}, customers: [7]"), &[0, 4]),
        (CALLER_OF_BOTH, format!("{moved}, customers: [8]"), &[7, 8]),
        (CALLER_OF_NEW, format!("{moved}, customers: [8]"), &[7, 8]),
        (
            UNLIMITED,
            format!("{moved}, customers: [7, 8]"),
            &[0, 4, 7, 8],
        ),
        (UNLIMITED, format!("{moved}, customers: [9]"), &[]),
        (UNLIMITED, format!("{moved}, customers: []"), &[]),
        (CALLER_OF_OLD, kept.clone(), &[1, 4]),
        (CALLER_OF_OLD, format!("{kept}, customers: [7]"), &[1, 4]),
        (CALLER_OF_BOTH, format!("{kept}, customers: [8]"), &[]),
        (UNLIMITED, "sensors: []".to_string(), &[]),
        (UNLIMITED, "sensors: [], customers: [7]".to_string(), &[]),
        (UNLIMITED, "sensors: [], customers: []".to_string(), &[]),
    ] {
        assert_selects(&f, caller, &filter, positions).await;
    }
}

/// Names include historical sensors, and the stored customer still decides
/// whose events match, through every list, total, count and series read.
#[tokio::test]
async fn sensor_names_and_customers_apply_together_through_every_query() {
    let f = seed().await;
    let moved = format!("sensorNames: [{}]", json!(sensor_name(MOVED)));
    let removed = format!("sensorNames: [{}]", json!(sensor_name(REMOVED)));
    let kept = format!("sensorNames: [{}]", json!(sensor_name(KEPT)));
    let both = format!("{moved}, sensors: [{}]", f.kept_node);
    for (caller, filter, positions) in [
        (CALLER_OF_OLD, moved.clone(), &[0, 4][..]),
        (CALLER_OF_NEW, moved.clone(), &[7, 8]),
        (CALLER_OF_BOTH, moved.clone(), &[0, 4, 7, 8]),
        (UNLIMITED, moved.clone(), &[0, 4, 7, 8]),
        (CALLER_OF_BOTH, format!("{moved}, customers: [7]"), &[0, 4]),
        (CALLER_OF_BOTH, format!("{moved}, customers: [8]"), &[7, 8]),
        (CALLER_OF_BOTH, format!("{kept}, customers: [8]"), &[]),
        (CALLER_OF_OLD, format!("{moved}, customers: []"), &[]),
        (UNLIMITED, format!("{moved}, customers: [9]"), &[]),
        (CALLER_OF_OLD, removed.clone(), &[2]),
        (UNLIMITED, removed, &[2]),
        (CALLER_OF_OLD, both.clone(), &[0, 1, 4]),
        (CALLER_OF_BOTH, both.clone(), &[0, 1, 4, 7, 8]),
        (UNLIMITED, format!("{both}, customers: [8]"), &[7, 8]),
        (
            UNLIMITED,
            format!("{kept}, sensors: [{}]", f.moved_node),
            &[0, 1, 4, 7, 8],
        ),
        (CALLER_OF_OLD, format!("{moved}, sensors: []"), &[0, 4]),
        (
            CALLER_OF_OLD,
            format!("sensorNames: [], sensors: [{}]", f.kept_node),
            &[1, 4],
        ),
        (CALLER_OF_OLD, "sensorNames: []".to_string(), &[]),
        (UNLIMITED, "sensorNames: [], sensors: []".to_string(), &[]),
        (Some(&[]), "sensorNames: []".to_string(), &[]),
        (
            UNLIMITED,
            r#"sensorNames: ["never-existed"]"#.to_string(),
            &[],
        ),
        (
            UNLIMITED,
            format!(
                "sensorNames: [\"never-existed\"], sensors: [{}]",
                f.kept_node
            ),
            &[1, 4],
        ),
        (CALLER_OF_OLD, "sensorNames: null".to_string(), &OF_OLD),
    ] {
        assert_selects(&f, caller, &filter, positions).await;
    }
    // Repeating either choice never repeats a matching event.
    let duplicated = format!(
        "sensorNames: [{0}, {0}], sensors: [{1}, {1}]",
        json!(sensor_name(MOVED)),
        f.kept_node
    );
    assert_selects(&f, CALLER_OF_OLD, &duplicated, &[0, 1, 4]).await;
    move_node(&f.schema.store(), f.moved_node, OLD);
    assert_selects(&f, CALLER_OF_OLD, &moved, &[0, 4]).await;
    assert_selects(&f, CALLER_OF_NEW, &moved, &[7, 8]).await;
}

#[tokio::test]
async fn sensor_names_outside_the_scope_are_refused_by_every_query() {
    let f = seed().await;
    let other = format!("sensorNames: [{}]", json!(sensor_name(OTHER)));
    let kept = format!("sensorNames: [{}]", json!(sensor_name(KEPT)));
    let unknown = r#"sensorNames: ["never-existed"]"#;
    let invalid_node = format!("sensorNames: [], sensors: [{}]", f.moved_node);
    let mixed = format!(
        "sensorNames: [{}, {}]",
        json!(sensor_name(MOVED)),
        json!(sensor_name(OTHER))
    );
    for (caller, filter) in [
        (CALLER_OF_OLD, other.as_str()),
        (CALLER_OF_NEW, kept.as_str()),
        (CALLER_OF_OLD, unknown),
        (CALLER_OF_BOTH, unknown),
        (Some(&[]), kept.as_str()),
        (CALLER_OF_OLD, invalid_node.as_str()),
        (CALLER_OF_OLD, mixed.as_str()),
        (CALLER_OF_NEW, "customers: [7], sensorNames: []"),
    ] {
        for (name, query) in queries(&ranged(filter)) {
            let res = execute(&f.schema, caller, &query).await;
            assert_eq!(res.errors.len(), 1, "{name}: {caller:?} {filter}");
            assert_eq!(
                res.errors[0].message, "Forbidden",
                "{name}: {caller:?} {filter}"
            );
        }
    }
}

#[tokio::test]
async fn every_event_reader_role_can_filter_by_a_historical_sensor_name() {
    let f = seed().await;
    let filter = format!("sensorNames: [{}]", json!(sensor_name(MOVED)));
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        let query = format!(
            "{{ eventList(filter: {{ {filter} }}) {{ edges {{ node {{ id customerId }} }} totalCount }} }}"
        );
        let res = f
            .schema
            .execute_as_scoped_user(&query, role, Some(vec![OLD]))
            .await;
        assert!(res.errors.is_empty(), "{role:?}: {:?}", res.errors);
        let positions = if role == Role::SystemAdministrator {
            &[0, 4, 7, 8][..]
        } else {
            &[0, 4]
        };
        let data = res.data.into_json().unwrap();
        assert_eq!(
            nodes(
                data["eventList"]["edges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|edge| &edge["node"])
            ),
            f.nodes(positions)
        );
        assert_eq!(data["eventList"]["totalCount"], positions.len().to_string());
    }
}

#[tokio::test]
async fn renaming_a_sensor_keeps_its_old_events_selectable_by_name() {
    const RENAMED: &str = "renamed.example.com";

    let f = seed().await;
    {
        let store = f.schema.store();
        let mut nodes = store.node_map();
        let (node, _, _) = nodes.get_by_id(f.kept_node).unwrap().unwrap();
        let old = review_database::NodeUpdate::from(node.clone());
        let mut new = review_database::NodeUpdate::from(node);
        new.profile.as_mut().unwrap().hostname = RENAMED.to_string();
        nodes.update(f.kept_node, &old, &new).unwrap();
    }

    let old_name = format!("sensorNames: [{}]", json!(sensor_name(KEPT)));
    let new_name = format!("sensorNames: [{}]", json!(sensor_name(RENAMED)));
    assert_selects(&f, CALLER_OF_OLD, &old_name, &[1, 4]).await;
    assert_selects(&f, CALLER_OF_OLD, &new_name, &[]).await;
    let either = format!("{old_name}, sensors: [{}]", f.kept_node);
    assert_selects(&f, CALLER_OF_OLD, &either, &[1, 4]).await;

    f.schema
        .store()
        .time_series_generation_policy_map()
        .remove_unused(f.policies.kept)
        .unwrap();
    assert_selects(&f, CALLER_OF_OLD, &old_name, &[1]).await;
}

#[tokio::test]
async fn forgetting_a_customer_removes_its_historical_sensor_name_access() {
    let f = seed().await;
    let moved = format!("sensorNames: [{}]", json!(sensor_name(MOVED)));
    f.schema
        .store()
        .sensor_customers_map()
        .forget_customer(OLD)
        .unwrap();

    for (name, query) in queries(&ranged(&moved)) {
        let res = execute(&f.schema, CALLER_OF_OLD, &query).await;
        assert_eq!(res.errors.len(), 1, "{name}: {:?}", res.errors);
        assert_eq!(res.errors[0].message, "Forbidden", "{name}");
    }
    assert_selects(&f, CALLER_OF_NEW, &moved, &[7, 8]).await;
}

/// A sensor that came from another customer shows a caller of its new
/// customer only that one's events, and the other way round.
#[tokio::test]
async fn a_sensor_that_moved_here_shows_no_event_of_its_earlier_customer() {
    let f = seed().await;
    move_node(&f.schema.store(), f.moved_node, OLD);
    let filter = format!("sensors: [{}]", f.moved_node);
    assert_selects(&f, CALLER_OF_OLD, &filter, &[0, 4]).await;
    assert_selects(&f, UNLIMITED, &filter, &[0, 4, 7, 8]).await;
}

#[tokio::test]
async fn customers_and_sensors_outside_the_scope_are_refused_by_every_query() {
    let f = seed().await;
    let moved = format!("sensors: [{}]", f.moved_node);
    for (caller, filter, message) in [
        (CALLER_OF_NEW, "customers: [7]", "Forbidden"),
        (CALLER_OF_OLD, "customers: [8]", "Forbidden"),
        (CALLER_OF_OLD, "customers: [7, 8]", "Forbidden"),
        (CALLER_OF_OLD, "customers: [9]", "Forbidden"),
        (Some(&[]), "customers: [7]", "Forbidden"),
        // The sensor belongs to `NEW` now.
        (CALLER_OF_OLD, moved.as_str(), "Forbidden"),
        (CALLER_OF_OLD, r#"customers: ["x"]"#, "invalid ID: x"),
        (UNLIMITED, r#"customers: ["x"]"#, "invalid ID: x"),
        (UNLIMITED, r#"customers: [7, ""]"#, "invalid ID: "),
        (UNLIMITED, "customers: [-1]", "invalid ID: -1"),
        (
            UNLIMITED,
            r#"customers: ["4294967296"]"#,
            "invalid ID: 4294967296",
        ),
    ] {
        for (name, query) in queries(&ranged(filter)) {
            let res = execute(&f.schema, caller, &query).await;
            assert_eq!(res.errors.len(), 1, "{caller:?} {query}");
            assert_eq!(
                res.errors[0].message, message,
                "{name}: {caller:?} {filter}"
            );
        }
    }
}

#[tokio::test]
async fn an_event_is_looked_up_only_for_its_customer() {
    let f = seed().await;
    for (caller, positions) in CALLERS {
        let mut found = Vec::new();
        for key in &f.keys {
            let data = run(
                &f.schema,
                caller,
                &format!(r#"{{ event(id: "{key}") {{ id customerId }} }}"#),
            )
            .await;
            if !data["event"].is_null() {
                found.push(data["event"].clone());
            }
        }
        assert_eq!(nodes(&found), f.nodes(positions), "{caller:?}");
    }
}

#[tokio::test]
async fn raw_event_keys_leave_out_the_events_of_other_customers() {
    let f = seed().await;
    // The key two customers have an event about, one of each, and one of a
    // sensor whose node was removed.
    let keys = [(MOVED, 0), (MOVED, 8), (KEPT, 1), (REMOVED, 2)].map(|(host, second)| {
        format!(
            r#"{{ rawEventKind: DNS, sensor: "{}", time: "{}" }}"#,
            sensor_name(host),
            at(second)
        )
    });
    let query = format!(
        "{{ detectionEventsByRawEventKeys(keys: [{}]) {{ id customerId }} }}",
        keys.join(", ")
    );
    for (caller, expected) in [
        (CALLER_OF_OLD, [&[0][..], &[], &[1], &[2]]),
        (CALLER_OF_NEW, [&[7], &[8], &[], &[]]),
        (CALLER_OF_BOTH, [&[0, 7], &[8], &[1], &[2]]),
        (UNLIMITED, [&[0, 7], &[8], &[1], &[2]]),
        (Some(&[]), [&[], &[], &[], &[]]),
    ] {
        let data = run(&f.schema, caller, &query).await;
        let lists: Vec<_> = data["detectionEventsByRawEventKeys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|list| nodes(list.as_array().unwrap()))
            .collect();
        assert_eq!(
            lists,
            expected.map(|positions| f.nodes(positions)),
            "{caller:?}"
        );
    }
}

/// A read by arrival returns each event of the customer once and in the order
/// stored, and its cursor ends at the last row, whoever that belongs to.
#[tokio::test]
async fn arrival_returns_each_event_of_the_customer_once() {
    let f = seed().await;
    let mut last_cursors = BTreeSet::new();
    for (customer, positions, callers) in [
        (OLD, &OF_OLD[..], [CALLER_OF_OLD, CALLER_OF_BOTH, UNLIMITED]),
        (NEW, &OF_NEW, [CALLER_OF_NEW, CALLER_OF_BOTH, UNLIMITED]),
    ] {
        for caller in callers {
            let mut read = Vec::new();
            let mut after = String::new();
            for _ in 0..ALL.len() {
                let data = run(
                    &f.schema,
                    caller,
                    &format!(
                        r#"{{ detectionEventsByArrival(customerId: "{customer}", first: 2{after}) {{
                            events {{ id customerId }} cursor hasMore }} }}"#
                    ),
                )
                .await;
                let page = &data["detectionEventsByArrival"];
                read.extend(page["events"].as_array().unwrap().iter().map(|event| {
                    assert_eq!(event["customerId"], customer.to_string());
                    event["id"].as_str().unwrap().to_string()
                }));
                let cursor = page["cursor"].as_str().unwrap();
                after = format!(r#", after: "{cursor}""#);
                if page["hasMore"] == false {
                    last_cursors.insert(cursor.to_string());
                    break;
                }
            }
            let expected: Vec<_> = positions
                .iter()
                .map(|&position| f.keys[position].to_string())
                .collect();
            assert_eq!(read, expected, "{caller:?}");
        }
    }
    assert_eq!(last_cursors.len(), 1, "{last_cursors:?}");

    for (caller, customer) in [(CALLER_OF_NEW, OLD), (CALLER_OF_OLD, NEW)] {
        let res = execute(
            &f.schema,
            caller,
            &format!(r#"{{ detectionEventsByArrival(customerId: "{customer}") {{ cursor }} }}"#),
        )
        .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Forbidden");
    }
}

/// Each event goes from the network of `OLD` to that of `NEW`, so it is
/// outbound for the one and inbound for the other. The endpoint event has no
/// addresses.
#[tokio::test]
async fn directions_go_by_the_networks_of_the_stored_customer() {
    const OUTBOUND: [usize; 6] = [0, 1, 2, 4, 5, 6];

    let f = seed().await;
    for (caller, filter, positions) in [
        (CALLER_OF_OLD, "directions: [OUTBOUND]", &OUTBOUND[..]),
        (CALLER_OF_OLD, "directions: [INBOUND, INTERNAL]", &[]),
        (CALLER_OF_NEW, "directions: [INBOUND]", &OF_NEW),
        (CALLER_OF_NEW, "directions: [OUTBOUND, INTERNAL]", &[]),
        (CALLER_OF_BOTH, "directions: [OUTBOUND]", &OUTBOUND),
        (CALLER_OF_BOTH, "directions: [INBOUND]", &OF_NEW),
        (UNLIMITED, "directions: [OUTBOUND]", &OUTBOUND),
        (UNLIMITED, "directions: [INBOUND]", &OF_NEW),
        (UNLIMITED, "directions: [INBOUND], customers: [7]", &[]),
        (UNLIMITED, "directions: [INBOUND], customers: [8]", &OF_NEW),
    ] {
        assert_selects(&f, caller, filter, positions).await;
    }
}

#[tokio::test]
async fn only_the_networks_of_the_customers_are_read() {
    let f = seed().await;
    let store = f.schema.store();
    let read = |customers: Option<&[u32]>| {
        super::super::internal_networks(&store, customers).expect("readable networks")
    };
    let networks = |of: &[(u32, &str)]| {
        InternalNetworks::PerCustomer(HashMap::from_iter(of.iter().map(|&(customer, cidr)| {
            (
                customer,
                vec![HostNetworkGroup::new(
                    vec![],
                    vec![cidr.parse().unwrap()],
                    vec![],
                )],
            )
        })))
    };
    assert_eq!(read(Some(&[OLD])), networks(&[(OLD, "10.0.0.0/8")]));
    assert_eq!(
        read(Some(&[NEW, UNKNOWN])),
        networks(&[(NEW, "20.0.0.0/8")])
    );
    assert_eq!(read(Some(&[])), networks(&[]));
    assert_eq!(
        read(None),
        networks(&[(OLD, "10.0.0.0/8"), (NEW, "20.0.0.0/8")])
    );
}

/// The caller keeps the time series detection of a policy over two sensors
/// when the policy is deleted; only the choice of a sensor finds it no more.
#[tokio::test]
async fn deleting_a_policy_hides_none_of_its_events() {
    let f = seed().await;
    let kept = format!("sensors: [{}]", f.kept_node);
    assert_selects(&f, CALLER_OF_OLD, "", &OF_OLD).await;
    assert_selects(&f, CALLER_OF_OLD, &kept, &[1, 4]).await;
    f.schema
        .store()
        .time_series_generation_policy_map()
        .remove_unused(f.policies.kept)
        .unwrap();
    assert_selects(&f, CALLER_OF_OLD, "", &OF_OLD).await;
    assert_selects(&f, CALLER_OF_OLD, &kept, &[1]).await;
}
