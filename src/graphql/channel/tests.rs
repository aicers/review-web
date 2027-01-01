use std::sync::{
    Arc, Mutex, OnceLock, RwLock,
    atomic::{AtomicBool, Ordering},
};

use async_graphql::Response;
use review_database::{
    Agent, AgentKind, AgentStatus, ChannelFields, ChannelSegment, Lifecycle, Node, NodeProfile,
    Store,
};
use serde_json::{Value, json};

use crate::graphql::{
    Role, TestSchema,
    customer_deletion_guard::test_support::{
        assert_locked, put_completed_job, put_running_job, put_stopped_job,
    },
};

const PORT: &str = "0000:3b:00.0";
/// A sensor of customer 1.
const A: &str = "piglet.a.example.com";
/// Another sensor of customer 1.
const B: &str = "piglet.b.example.com";
/// A sensor of customer 2.
const C: &str = "piglet.c.example.com";

/// The sensors the manager was told of, and the channels of customer 1 then,
/// each as its name and `store_all`.
type RulesChange = (Vec<String>, Vec<(String, Option<bool>)>);

/// Records of which sensors it is told that their storage rules changed.
#[derive(Default)]
struct RulesRecorder {
    store: OnceLock<Arc<RwLock<Store>>>,
    changes: Mutex<Vec<RulesChange>>,
    fails: AtomicBool,
}

impl_test_agent_manager! { RulesRecorder {
    async fn packet_storage_rules_changed(&self, sensors: &[String]) -> Result<(), anyhow::Error> {
        let stored = self.store.get().unwrap().read().unwrap().channels_map().list(1).unwrap();
        self.changes.lock().unwrap().push((
            sensors.to_vec(),
            stored
                .into_iter()
                .map(|channel| (channel.name, channel.store_all))
                .collect(),
        ));
        if self.fails.load(Ordering::SeqCst) {
            anyhow::bail!("cannot start sending");
        }
        Ok(())
    }
} }

/// A schema whose customer 1 has the sensors [`A`] and [`B`], and customer 2
/// the sensor [`C`].
struct Fixture {
    schema: TestSchema,
    manager: Arc<RulesRecorder>,
    /// The ID of the node of [`A`].
    node_a: u32,
}

impl Fixture {
    async fn new() -> Self {
        let manager = Arc::new(RulesRecorder::default());
        let schema = TestSchema::new_with_params(manager.clone(), None).await;
        manager.store.set(Arc::clone(&schema.store)).ok().unwrap();
        let node_a = put_node(&schema, "a", Some(1), None);
        put_node(&schema, "b", Some(1), None);
        put_node(&schema, "c", Some(2), None);
        Self {
            schema,
            manager,
            node_a,
        }
    }

    async fn admin(&self, query: &str) -> Response {
        self.schema.execute_as_system_admin(query).await
    }

    /// Adds a channel to customer 1 and returns its ID.
    async fn insert(&self, channel: &str) -> String {
        inserted(self.admin(&insert(1, channel)).await)
    }

    /// Returns the channels of `customer_id` as the query answers them.
    async fn channels(&self, customer_id: u32) -> Value {
        data(self.admin(&list(customer_id)).await)["channels"].take()
    }

    /// Asserts that `mutation` is refused with exactly `extensions` and
    /// leaves the channels of both customers as they were.
    async fn assert_refused(&self, mutation: &str, extensions: Value) {
        let before = (self.channels(1).await, self.channels(2).await);
        let res = self.admin(mutation).await;
        assert_eq!(refusal(&res), extensions, "{mutation}");
        assert_eq!(
            (self.channels(1).await, self.channels(2).await),
            before,
            "{mutation}"
        );
    }

    /// Asserts that `mutation` succeeds with the ID `id`.
    async fn assert_updated(&self, mutation: &str, id: &str) {
        let answer = data(self.admin(mutation).await);
        assert_eq!(answer, json!({ "updateChannel": id }), "{mutation}");
    }

    /// Returns the changes the manager was told of since the last time it was
    /// asked.
    fn rules_changes(&self) -> Vec<RulesChange> {
        std::mem::take(&mut self.manager.changes.lock().unwrap())
    }

    fn remove_node(&self, id: u32) {
        self.schema.store().node_map().remove(id).unwrap();
    }
}

/// Stores the node `<name>.example.com` with a Sensor, its applied and draft
/// profile of the given customers.
fn put_node(schema: &TestSchema, name: &str, applied: Option<u32>, draft: Option<u32>) -> u32 {
    let profile = |customer_id| NodeProfile {
        customer_id,
        description: String::new(),
        hostname: format!("{name}.example.com"),
    };
    let node = Node {
        host_address: None,
        id: u32::MAX,
        name: name.to_string(),
        name_draft: Some(name.to_string()),
        profile: applied.map(profile),
        profile_draft: draft.map(profile),
        agents: vec![Agent {
            node_id: u32::MAX,
            key: "001.piglet".to_string(),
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
        }],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    schema.store().node_map().put(&node).unwrap()
}

/// Returns a member literal; `vlan` is the literal of its `channelVlan`.
fn member(sensor: &str, port: &str, vlan: &str) -> String {
    format!(r#"{{ sensor: "{sensor}", inputPort: "{port}", channelVlan: {vlan} }}"#)
}

/// Returns a channel literal.
fn channel(name: &str, segment: &str, members: &[String]) -> String {
    format!(
        r#"{{ name: "{name}", segment: {segment}, members: [{}] }}"#,
        members.join(", ")
    )
}

/// Returns a channel literal with the segment `UNSPECIFIED`.
fn plain(name: &str, members: &[String]) -> String {
    channel(name, "UNSPECIFIED", members)
}

/// Returns the channel literal `channel` with `storeAll: <store_all>`.
fn storing(channel: &str, store_all: &str) -> String {
    let fields = channel.strip_suffix('}').unwrap();
    format!("{fields}, storeAll: {store_all} }}")
}

fn list(customer_id: u32) -> String {
    format!(
        r#"{{ channels(customerId: "{customer_id}") {{
            id name segment members {{ sensor inputPort channelVlan }}
        }} }}"#
    )
}

fn insert(customer_id: u32, channel: &str) -> String {
    format!(r#"mutation {{ insertChannel(customerId: "{customer_id}", channel: {channel}) }}"#)
}

fn update(customer_id: u32, id: &str, old: &str, new: &str) -> String {
    format!(
        r#"mutation {{ updateChannel(
            customerId: "{customer_id}", id: "{id}", old: {old}, new: {new}
        ) }}"#
    )
}

fn remove(customer_id: u32, id: &str) -> String {
    format!(r#"mutation {{ removeChannel(customerId: "{customer_id}", id: "{id}") }}"#)
}

fn data(res: Response) -> Value {
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    res.data.into_json().unwrap()
}

fn inserted(res: Response) -> String {
    data(res)["insertChannel"].as_str().unwrap().to_string()
}

/// Returns the extensions of the one error of `res`.
fn refusal(res: &Response) -> Value {
    let [error] = res.errors.as_slice() else {
        panic!("one error expected: {res:?}");
    };
    serde_json::to_value(&error.extensions).unwrap()
}

/// Asserts that `res` is the one error `message`, which has no code.
fn assert_message(res: &Response, message: &str) {
    let [error] = res.errors.as_slice() else {
        panic!("one error expected: {res:?}");
    };
    assert_eq!(error.message, message);
    assert!(error.extensions.is_none(), "{error:?}");
}

fn code(code: &str) -> Value {
    json!({ "code": code })
}

fn sensor_refusal(sensor: &str) -> Value {
    json!({ "code": "CHANNEL_SENSOR_NOT_IN_CUSTOMER", "sensor": sensor })
}

#[tokio::test]
async fn a_channel_is_returned_as_it_was_given() {
    let test = Fixture::new().await;
    assert_eq!(test.channels(1).await, json!([]));

    // Neither the name nor a port is trimmed, and the order is kept.
    let untagged = format!(r#"{{ sensor: "{B}", inputPort: " eth0 " }}"#);
    let line = test
        .insert(&channel(
            " Line 1 ",
            "ENCRYPTED",
            &[
                member(B, PORT, "210"),
                member(A, PORT, "null"),
                member(A, "", "null"),
                member(A, PORT, "210"),
                untagged,
            ],
        ))
        .await;
    let empty = test.insert(&channel("empty", "DECRYPTED", &[])).await;
    let blank = test.insert(&plain(" ", &[])).await;

    assert_eq!(
        test.channels(1).await,
        json!([
            {
                "id": line,
                "name": " Line 1 ",
                "segment": "ENCRYPTED",
                "members": [
                    { "sensor": B, "inputPort": PORT, "channelVlan": 210 },
                    { "sensor": A, "inputPort": PORT, "channelVlan": null },
                    { "sensor": A, "inputPort": "", "channelVlan": null },
                    { "sensor": A, "inputPort": PORT, "channelVlan": 210 },
                    { "sensor": B, "inputPort": " eth0 ", "channelVlan": null },
                ],
            },
            { "id": empty, "name": "empty", "segment": "DECRYPTED", "members": [] },
            { "id": blank, "name": " ", "segment": "UNSPECIFIED", "members": [] },
        ])
    );
    assert_eq!(test.channels(2).await, json!([]));
}

#[tokio::test]
async fn administrators_write_and_all_four_roles_read_their_own_customers() {
    for (role, scope, writes) in [
        (Role::SystemAdministrator, None, true),
        (Role::SecurityAdministrator, Some(vec![1]), true),
        (Role::SecurityManager, Some(vec![1]), false),
        (Role::SecurityMonitor, Some(vec![1]), false),
    ] {
        let test = Fixture::new().await;
        let members = [member(A, PORT, "null")];
        let old = plain("line", &members);
        let new = plain("renamed", &members);
        let mut own = test.insert(&old).await;
        let other = plain("other", &[member(C, PORT, "null")]);
        let others = inserted(test.admin(&insert(2, &other)).await);
        let run = |query: String| {
            let scope = scope.clone();
            let schema = &test.schema;
            async move { schema.execute_as_scoped_user(&query, role, scope).await }
        };

        let expected = test.channels(1).await;
        assert_eq!(data(run(list(1)).await)["channels"], expected, "{role:?}");

        // The caller's own customer.
        let before = (test.channels(1).await, test.channels(2).await);
        if writes {
            let updated = data(run(update(1, &own, &old, &new)).await);
            assert_eq!(updated, json!({ "updateChannel": own }));
            assert_eq!(test.channels(1).await[0]["name"], "renamed");
            let removed = data(run(remove(1, &own)).await);
            assert_eq!(removed, json!({ "removeChannel": own }));
            assert_eq!(test.channels(1).await, json!([]));
            own = inserted(run(insert(1, &old)).await);
            assert_eq!(test.channels(1).await[0]["id"], own);
        } else {
            for mutation in [
                insert(1, &plain("new", &[])),
                update(1, &own, &old, &new),
                remove(1, &own),
            ] {
                assert_message(&run(mutation).await, "Forbidden");
            }
            assert_eq!((test.channels(1).await, test.channels(2).await), before);
        }

        // Another customer.
        let changed = plain("other", &[]);
        let queries = [
            list(2),
            insert(2, &plain("new", &[])),
            update(2, &others, &other, &changed),
            remove(2, &others),
        ];
        if scope.is_some() {
            for query in queries {
                assert_message(&run(query).await, "Forbidden");
            }
            assert_eq!(test.channels(2).await, before.1);
        } else {
            for query in queries {
                data(run(query).await);
            }
            assert_eq!(test.channels(2).await.as_array().unwrap().len(), 1);
            assert_eq!(test.channels(2).await[0]["name"], "new");
        }
    }
}

#[tokio::test]
async fn a_customer_id_must_be_a_u32() {
    let test = Fixture::new().await;
    for query in [
        r#"{ channels(customerId: "x") { id } }"#.to_string(),
        format!(
            r#"mutation {{ insertChannel(customerId: "x", channel: {}) }}"#,
            plain("line", &[])
        ),
        r#"mutation { removeChannel(customerId: "-1", id: "1") }"#.to_string(),
    ] {
        assert_message(&test.admin(&query).await, "invalid customer ID");
    }
}

#[tokio::test]
async fn customers_have_channels_of_the_same_name_apart() {
    let test = Fixture::new().await;
    let own = plain("line", &[member(A, PORT, "null")]);
    let other = plain("line", &[member(C, PORT, "null")]);
    let own_id = test.insert(&own).await;
    let other_id = inserted(test.admin(&insert(2, &other)).await);
    assert_ne!(own_id, other_id);

    // Another customer's channel does not exist for this one, whatever `old`
    // and `new` say.
    for (old, new) in [
        (&other, plain("stolen", &[])),
        (&other, plain("stolen", &[member(C, PORT, "1")])),
        (&own, own.clone()),
    ] {
        test.assert_refused(&update(1, &other_id, old, &new), code("CHANNEL_NOT_FOUND"))
            .await;
    }
    test.assert_refused(&remove(1, &other_id), code("CHANNEL_NOT_FOUND"))
        .await;

    test.assert_updated(&update(1, &own_id, &own, &plain("line", &[])), &own_id)
        .await;
    assert_eq!(
        test.channels(2).await,
        json!([{
            "id": other_id,
            "name": "line",
            "segment": "UNSPECIFIED",
            "members": [{ "sensor": C, "inputPort": PORT, "channelVlan": null }],
        }])
    );
    data(test.admin(&remove(1, &own_id)).await);
    assert_eq!(test.channels(2).await[0]["id"], other_id);
}

#[tokio::test]
async fn refused_names_and_members_change_nothing() {
    let test = Fixture::new().await;
    let holder = test
        .insert(&plain(
            "holder",
            &[member(A, PORT, "10"), member(A, "", "null")],
        ))
        .await;
    let old = plain("line", &[member(B, PORT, "null")]);
    let id = test.insert(&old).await;

    let taken = |port: &str, vlan: Value| {
        json!({
            "code": "CHANNEL_MEMBER_TAKEN",
            "member": { "sensor": A, "inputPort": port, "channelVlan": vlan },
            "channel": { "id": holder, "name": "holder" },
        })
    };
    let repeated = member(B, PORT, "null");
    let repeated_tag = member(A, PORT, "7");
    for (refused, extensions) in [
        (plain("", &[]), code("CHANNEL_NAME_EMPTY")),
        (plain("holder", &[]), code("CHANNEL_NAME_TAKEN")),
        (
            plain("new", &[repeated.clone(), repeated]),
            code("CHANNEL_MEMBER_DUPLICATED"),
        ),
        (
            plain("new", &[repeated_tag.clone(), repeated_tag]),
            code("CHANNEL_MEMBER_DUPLICATED"),
        ),
        (
            plain("new", &[member(A, PORT, "null"), member(A, PORT, "10")]),
            taken(PORT, json!(10)),
        ),
        (
            plain("new", &[member(A, "", "null")]),
            taken("", Value::Null),
        ),
    ] {
        test.assert_refused(&insert(1, &refused), extensions.clone())
            .await;
        test.assert_refused(&update(1, &id, &old, &refused), extensions)
            .await;
    }
}

#[tokio::test]
async fn a_channel_vlan_is_null_or_from_1_through_4094() {
    let test = Fixture::new().await;
    let old = plain("line", &[]);
    let id = test.insert(&old).await;
    for vlan in [-1, 0, 4095, 70000, i32::MIN, i32::MAX] {
        let refused = plain("new", &[member(A, PORT, &vlan.to_string())]);
        let extensions = json!({
            "code": "CHANNEL_VLAN_OUT_OF_RANGE",
            "member": { "sensor": A, "inputPort": PORT, "channelVlan": vlan },
        });
        test.assert_refused(&insert(1, &refused), extensions.clone())
            .await;
        test.assert_refused(&update(1, &id, &old, &refused), extensions)
            .await;
    }

    let mut old = old;
    for vlan in ["null", "1", "4094"] {
        let inserted = plain(&format!("new {vlan}"), &[member(A, PORT, vlan)]);
        test.insert(&inserted).await;
        let new = plain("line", &[member(B, PORT, vlan)]);
        test.assert_updated(&update(1, &id, &old, &new), &id).await;
        old = new;
    }

    // In `old`, a tag out of range only means that `old` is not the stored
    // channel, also where it would become the stored one if cut to 16 bits.
    for vlan in ["-1", "0", "4095", "70000", "69630"] {
        let wrong = plain("line", &[member(B, PORT, vlan)]);
        test.assert_refused(&update(1, &id, &wrong, &old), code("CHANNEL_CHANGED"))
            .await;
        test.assert_refused(&update(1, "999", &wrong, &old), code("CHANNEL_NOT_FOUND"))
            .await;
    }
}

#[tokio::test]
async fn a_channel_that_does_not_exist_is_not_found() {
    let test = Fixture::new().await;
    let line = plain("line", &[]);
    let id = test.insert(&line).await;
    for missing in ["999", "0", "-1", "4294967296", "x", ""] {
        test.assert_refused(&update(1, missing, &line, &line), code("CHANNEL_NOT_FOUND"))
            .await;
        test.assert_refused(&remove(1, missing), code("CHANNEL_NOT_FOUND"))
            .await;
    }
    data(test.admin(&remove(1, &id)).await);
    test.assert_refused(&remove(1, &id), code("CHANNEL_NOT_FOUND"))
        .await;
}

#[tokio::test]
async fn an_update_replaces_name_segment_and_members_and_keeps_the_id() {
    let test = Fixture::new().await;
    let members = [member(A, PORT, "null"), member(B, PORT, "10")];
    let first = plain("line", &members);
    let id = test.insert(&first).await;

    let steps = [
        // The same channel, then only another segment, no member, and all.
        first.clone(),
        channel("line", "DECRYPTED", &members),
        channel("line", "DECRYPTED", &[]),
        channel("renamed", "ENCRYPTED", &[member(B, "", "null")]),
    ];
    let mut old = first;
    for new in steps {
        test.assert_updated(&update(1, &id, &old, &new), &id).await;
        old = new;
    }
    assert_eq!(
        test.channels(1).await,
        json!([{
            "id": id,
            "name": "renamed",
            "segment": "ENCRYPTED",
            "members": [{ "sensor": B, "inputPort": "", "channelVlan": null }],
        }])
    );
}

#[tokio::test]
async fn an_update_from_an_outdated_reading_is_refused() {
    let test = Fixture::new().await;
    let a = member(A, PORT, "null");
    let b = member(B, PORT, "null");
    let read = plain("line", &[a.clone(), b.clone()]);
    let id = test.insert(&read).await;

    // Each differs from the stored channel in one thing.
    for wrong in [
        plain("Line", &[a.clone(), b.clone()]),
        channel("line", "ENCRYPTED", &[a.clone(), b.clone()]),
        plain("line", std::slice::from_ref(&a)),
        plain("line", &[a.clone(), b.clone(), member(B, "", "null")]),
        plain("line", &[b.clone(), a.clone()]),
        plain("line", &[a.clone(), member(B, PORT, "1")]),
        plain("line", &[a.clone(), member(B, "", "null")]),
    ] {
        test.assert_refused(&update(1, &id, &wrong, &read), code("CHANNEL_CHANGED"))
            .await;
    }

    let first = plain("first", &[a, b]);
    test.assert_updated(&update(1, &id, &read, &first), &id)
        .await;
    let second = plain("second", &[]);
    test.assert_refused(&update(1, &id, &read, &second), code("CHANNEL_CHANGED"))
        .await;
}

#[tokio::test]
async fn an_added_member_needs_an_applied_sensor_of_the_customer() {
    let test = Fixture::new().await;
    put_node(&test.schema, "draft", None, Some(1));
    // Applied to another customer, with a draft that moves it to this one.
    put_node(&test.schema, "moving", Some(2), Some(1));
    let kept = member(A, PORT, "null");
    let old = plain("line", std::slice::from_ref(&kept));
    let id = test.insert(&old).await;

    for sensor in [
        C,
        "piglet.draft.example.com",
        "piglet.moving.example.com",
        "piglet.nowhere.example.com",
        "a.example.com",
        "PIGLET.a.example.com",
        "",
    ] {
        let refused = plain("new", &[kept.clone(), member(sensor, PORT, "null")]);
        test.assert_refused(
            &insert(1, &plain("new", &[member(sensor, PORT, "null")])),
            sensor_refusal(sensor),
        )
        .await;
        test.assert_refused(&update(1, &id, &old, &refused), sensor_refusal(sensor))
            .await;
        // Naming the sensor in `old` too does not make it a kept member.
        test.assert_refused(&update(1, &id, &refused, &refused), code("CHANNEL_CHANGED"))
            .await;
    }
}

/// How the node of the sensor [`A`] left customer 1 under that name.
#[derive(Clone, Copy, Debug)]
enum Left {
    Removed,
    Moved,
    Renamed,
}

#[tokio::test]
async fn a_member_whose_sensor_left_the_customer_can_be_kept_but_not_added() {
    for left in [Left::Removed, Left::Moved, Left::Renamed] {
        let test = Fixture::new().await;
        let gone = member(A, PORT, "null");
        let first = plain("line", std::slice::from_ref(&gone));
        let id = test.insert(&first).await;

        test.remove_node(test.node_a);
        match left {
            Left::Removed => {}
            Left::Moved => {
                put_node(&test.schema, "a", Some(2), None);
            }
            Left::Renamed => {
                put_node(&test.schema, "a-renamed", Some(1), None);
            }
        }
        assert_eq!(test.channels(1).await[0]["members"][0]["sensor"], A);

        // Renamed, given another member, and its segment changed.
        let renamed = plain("renamed", std::slice::from_ref(&gone));
        test.assert_updated(&update(1, &id, &first, &renamed), &id)
            .await;
        let more = channel(
            "renamed",
            "DECRYPTED",
            &[member(B, PORT, "null"), gone.clone()],
        );
        test.assert_updated(&update(1, &id, &renamed, &more), &id)
            .await;

        // Another port or tag on the sensor is a new member.
        for changed in [member(A, "", "null"), member(A, PORT, "1")] {
            for members in [vec![changed.clone()], vec![gone.clone(), changed]] {
                let new = plain("renamed", &members);
                test.assert_refused(&update(1, &id, &more, &new), sensor_refusal(A))
                    .await;
            }
        }

        // Relieved of the member, the channel does not take it again.
        let relieved = plain("renamed", &[member(B, PORT, "null")]);
        test.assert_updated(&update(1, &id, &more, &relieved), &id)
            .await;
        for new in [&more, &renamed] {
            test.assert_refused(&update(1, &id, &relieved, new), sensor_refusal(A))
                .await;
        }
        test.assert_refused(
            &insert(1, &plain("new", std::slice::from_ref(&gone))),
            sensor_refusal(A),
        )
        .await;

        // The sensor's present customer and name can be used.
        match left {
            Left::Removed => {}
            Left::Moved => {
                inserted(test.admin(&insert(2, &plain("line", &[gone]))).await);
            }
            Left::Renamed => {
                let new = member("piglet.a-renamed.example.com", PORT, "null");
                test.insert(&plain("new", &[new])).await;
            }
        }
    }
}

#[tokio::test]
async fn a_name_and_a_member_can_be_reused_after_a_removal() {
    let test = Fixture::new().await;
    let line = plain("line", &[member(A, PORT, "10")]);
    let first = test.insert(&line).await;
    assert_eq!(
        data(test.admin(&remove(1, &first)).await),
        json!({ "removeChannel": first })
    );
    let second = test.insert(&line).await;
    assert_ne!(first, second);
    let channels = test.channels(1).await;
    assert_eq!(channels.as_array().unwrap().len(), 1);
    assert_eq!(channels[0]["id"], second);
}

#[tokio::test]
async fn writes_wait_for_a_customer_data_deletion_and_reads_do_not() {
    let test = Fixture::new().await;
    let old = plain("line", &[member(A, PORT, "null")]);
    let new = plain("renamed", &[]);
    let id = test.insert(&old).await;
    let before = test.channels(1).await;
    let mutations = [
        insert(1, &plain("new", &[])),
        update(1, &id, &old, &new),
        remove(1, &id),
    ];

    for put_job in [put_running_job, put_stopped_job] {
        put_job(&test.schema.store(), 1, &["a.example.com"]);
        for mutation in &mutations {
            let res = test.admin(mutation).await;
            assert_locked(&res);
            assert!(res.errors[0].message.contains("channels"), "{res:?}");
        }
        assert_eq!(test.channels(1).await, before);
        // The other customer is not being deleted.
        let other = inserted(test.admin(&insert(2, &plain("new", &[]))).await);
        data(test.admin(&remove(2, &other)).await);
    }

    put_completed_job(&test.schema.store(), 1, &["a.example.com"]);
    for mutation in &mutations {
        data(test.admin(mutation).await);
    }
    let channels = test.channels(1).await;
    assert_eq!(channels.as_array().unwrap().len(), 1);
    assert_eq!(channels[0]["name"], "new");
}

/// The table checks no sensor, so a channel stored without this API can have a
/// member whose sensor never was the customer's. It is kept like any other.
#[tokio::test]
async fn a_channel_written_to_the_table_directly_reads_and_updates() {
    let test = Fixture::new().await;
    let id = test
        .schema
        .store()
        .channels_map()
        .add(
            1,
            &ChannelFields {
                store_all: None,
                name: "line".to_string(),
                segment: ChannelSegment::Encrypted,
                members: vec![review_database::ChannelMember {
                    sensor: C.to_string(),
                    input_port: PORT.to_string(),
                    channel_vlan: Some(4094),
                }],
            },
        )
        .unwrap()
        .to_string();
    let members = [member(C, PORT, "4094")];
    let old = channel("line", "ENCRYPTED", &members);
    let new = channel("renamed", "DECRYPTED", &members);
    test.assert_updated(&update(1, &id, &old, &new), &id).await;
    assert_eq!(test.channels(1).await[0]["name"], "renamed");
}

#[tokio::test]
async fn store_all_is_returned_as_it_was_given_and_compared_with_the_rest() {
    async fn store_all(test: &Fixture) -> Value {
        let query = r#"{ channels(customerId: "1") { storeAll } }"#;
        data(test.admin(query).await)["channels"][0]["storeAll"].take()
    }

    let line = plain("line", &[member(A, PORT, "null")]);
    for given in ["null", "true", "false"] {
        let test = Fixture::new().await;
        let given_line = storing(&line, given);
        let id = test.insert(&given_line).await;
        assert_eq!(store_all(&test).await.to_string(), given);

        // An `old` that leaves it out says that it is null.
        let kept = storing(&line, "true");
        if given == "null" {
            test.assert_updated(&update(1, &id, &line, &given_line), &id)
                .await;
        } else {
            test.assert_refused(&update(1, &id, &line, &kept), code("CHANNEL_CHANGED"))
                .await;
        }
        let mut stored = given;
        for new in ["true", "false", "null", "true", "null", "false"] {
            for outdated in ["null", "true", "false"]
                .iter()
                .filter(|old| **old != stored)
            {
                test.assert_refused(
                    &update(1, &id, &storing(&line, outdated), &storing(&line, new)),
                    code("CHANNEL_CHANGED"),
                )
                .await;
            }
            let change = update(1, &id, &storing(&line, stored), &storing(&line, new));
            test.assert_updated(&change, &id).await;
            assert_eq!(store_all(&test).await.to_string(), new);
            stored = new;
        }
        // Leaving it out of `new` stores null.
        test.assert_updated(&update(1, &id, &storing(&line, stored), &line), &id)
            .await;
        assert_eq!(store_all(&test).await, Value::Null);
    }
}

#[tokio::test]
async fn the_manager_is_told_of_the_sensors_whose_rules_a_change_can_affect() {
    let test = Fixture::new().await;
    let told = |sensors: &[&str], stored: &[(&str, Option<bool>)]| {
        vec![(
            sensors.iter().map(ToString::to_string).collect::<Vec<_>>(),
            stored
                .iter()
                .map(|(name, store_all)| ((*name).to_string(), *store_all))
                .collect::<Vec<_>>(),
        )]
    };
    let on_a = [member(A, PORT, "null"), member(A, PORT, "7")];
    let on_both = [on_a[1].clone(), member(B, PORT, "null"), on_a[0].clone()];
    let on_b = [member(B, PORT, "null")];
    let reordered = [on_a[1].clone(), on_a[0].clone()];

    // Each sensor once, after the write.
    let line = plain("line", &on_a);
    let id = test.insert(&line).await;
    assert_eq!(test.rules_changes(), told(&[A], &[("line", None)]));

    let mut old = line;
    for (new, sensors) in [
        // Only the name, only the segment, nothing, and only the order.
        (plain("renamed", &on_a), None),
        (channel("renamed", "ENCRYPTED", &on_a), None),
        (channel("renamed", "ENCRYPTED", &on_a), None),
        (channel("renamed", "ENCRYPTED", &reordered), None),
        // A member more, another one instead, one less, and `storeAll`.
        (plain("line", &on_both), Some(&[A, B][..])),
        (plain("line", &on_b), Some(&[A, B])),
        (storing(&plain("line", &on_b), "false"), Some(&[B])),
        (storing(&plain("line", &on_b), "true"), Some(&[B])),
        (storing(&plain("line", &on_a), "true"), Some(&[A, B])),
        (plain("line", &on_a), Some(&[A])),
        (plain("line", &[]), Some(&[A])),
        // No sensor has a rule of a channel without members.
        (storing(&plain("line", &[]), "true"), None),
        (storing(&plain("line", &on_b), "true"), Some(&[B])),
    ] {
        test.assert_updated(&update(1, &id, &old, &new), &id).await;
        let changes: Vec<_> = test
            .rules_changes()
            .into_iter()
            .map(|(sensors, _)| sensors)
            .collect();
        let expected: Vec<Vec<&str>> = sensors.into_iter().map(<[&str]>::to_vec).collect();
        assert_eq!(changes, expected, "{new}");
        old = new;
    }

    // A refused change tells nothing, and one the manager fails at succeeds.
    test.assert_refused(
        &update(1, &id, &plain("line", &on_a), &plain("line", &on_b)),
        code("CHANNEL_CHANGED"),
    )
    .await;
    test.assert_refused(&remove(1, "77"), code("CHANNEL_NOT_FOUND"))
        .await;
    assert_eq!(test.rules_changes(), []);
    test.manager.fails.store(true, Ordering::SeqCst);
    data(test.admin(&remove(1, &id)).await);
    assert_eq!(test.rules_changes(), told(&[B], &[]));

    let empty = test.insert(&plain("empty", &[])).await;
    data(test.admin(&remove(1, &empty)).await);
    assert_eq!(test.rules_changes(), []);
}

/// A manager written before it had the method has only its default, which
/// fails.
#[tokio::test]
async fn a_channel_changes_with_a_manager_without_support() {
    let schema = TestSchema::new().await;
    put_node(&schema, "a", Some(1), None);
    let line = plain("line", &[member(A, PORT, "null")]);
    let id = inserted(schema.execute_as_system_admin(&insert(1, &line)).await);
    data(schema.execute_as_system_admin(&remove(1, &id)).await);
}

#[tokio::test]
async fn a_new_channel_refuses_a_marked_sensor_and_accepts_an_unmarked_one() {
    let test = Fixture::new().await;
    crate::graphql::run_test_support::mark_restored_sensor(&test.schema.store(), A, None);
    test.assert_refused(
        &insert(1, &plain("marked", &[member(A, PORT, "null")])),
        sensor_refusal(A),
    )
    .await;
    test.insert(&plain("ordinary", &[member(B, PORT, "null")]))
        .await;
}
