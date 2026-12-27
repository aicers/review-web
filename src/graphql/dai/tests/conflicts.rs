//! The identifier conflicts, their states and the device filter over them.

use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::devices::{collecting, device_of_mac};
use super::{
    Agent, CUSTOMER, MINUTE, OTHER, REALM, ack, apply_all, code, data, data_at, edited, extension,
    kerberos, named_ack, refused, rfc3339,
};
use crate::graphql::TestSchema;

const UNKNOWN: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";
const STATES: [&str; 3] = ["OPEN", "ACKNOWLEDGED", "DISMISSED"];

fn list(arguments: &str) -> String {
    format!(
        r#"{{ daiConflicts(customerId: "{CUSTOMER}"{arguments}) {{
            totalCount pageInfo {{ hasPreviousPage hasNextPage endCursor }}
            nodes {{ id version identifierKind identifierValue
                devices {{ deviceId name currentAddresses {{ site ip }} }}
                firstSeen lastSeen state stateTime }}
        }} }}"#
    )
}

/// Returns the conflicts of [`CUSTOMER`], as `arguments` select them on one
/// page.
pub(super) async fn conflicts(schema: &TestSchema, arguments: &str) -> Vec<Value> {
    let value = data(schema, &list(arguments)).await;
    let nodes = value["daiConflicts"]["nodes"].as_array().unwrap().clone();
    assert_eq!(
        value["daiConflicts"]["totalCount"],
        json!(nodes.len().to_string())
    );
    nodes
}

fn set(customer: u32, conflict: &str, version: &str, state: &str) -> String {
    format!(
        r#"mutation {{ setDaiConflictState(customerId: "{customer}", conflictId: "{conflict}", version: "{version}", state: {state}) }}"#
    )
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// Sets the state of `conflict`, as it was read.
pub(super) async fn give(schema: &TestSchema, conflict: &Value, state: &str) {
    let mutation = set(
        CUSTOMER,
        text(&conflict["id"]),
        text(&conflict["version"]),
        state,
    );
    assert_eq!(
        data(schema, &mutation).await,
        json!({ "setDaiConflictState": true })
    );
}

/// Returns the minute in the slot `slot` at which [`claim`] has the machine
/// account seen.
fn claimed(slot: i64) -> i64 {
    slot * 5 + 2
}

/// Observes in the slot `slot`, of which each call needs a later one, that
/// the device of MAC `n`, at 10.0.0.`n`, renews its lease and then claims
/// the machine account `<name>$`.
fn claim(schema: &TestSchema, agent: &mut Agent, slot: i64, n: u8, name: &str) {
    let store = schema.store();
    let (time, address) = (agent.at(claimed(slot)), format!("10.0.0.{n}"));
    agent.send(
        &store,
        vec![
            ack(time - MINUTE, &address, n),
            kerberos(time, &address, &format!("{name}$"), REALM),
        ],
    );
    apply_all(&store);
}

/// Six devices, the one of MAC `n` at 10.0.0.`n` and named `desk-<n>`, and
/// their ids in the order of `n`.
fn six_devices(schema: &TestSchema) -> (Agent, String, Vec<String>) {
    let (mut agent, site) = collecting(schema);
    let store = schema.store();
    let seen = (1..=6)
        .map(|n| named_ack(agent.at(1), &format!("10.0.0.{n}"), n, &format!("desk-{n}")))
        .collect();
    agent.send(&store, seen);
    agent.reach(&store, &[Kind::DhcpLease], agent.at(5));
    apply_all(&store);
    let ids = (1..=6).map(|n| device_of_mac(&store, n)).collect();
    (agent, site, ids)
}

/// Three conflicts, over `A$`, `B$` and `C$`, the last one last seen first,
/// of the devices 1 and 2, 3 and 4, and 5 and 1; device 6 has none.
fn three_conflicts(schema: &TestSchema) -> (Agent, String, Vec<String>) {
    let (mut agent, site, ids) = six_devices(schema);
    for (slot, n, name) in [
        (1, 1, "A"),
        (2, 2, "A"),
        (3, 3, "B"),
        (4, 4, "B"),
        (5, 5, "C"),
        (6, 1, "C"),
    ] {
        claim(schema, &mut agent, slot, n, name);
    }
    (agent, site, ids)
}

fn accounts(conflicts: &[Value]) -> Vec<&str> {
    conflicts
        .iter()
        .map(|conflict| {
            text(&conflict["identifierValue"])
                .split_once('$')
                .unwrap()
                .0
        })
        .collect()
}

#[tokio::test]
async fn an_observed_conflict_is_listed_and_in_the_change_feed() {
    let schema = TestSchema::new().await;
    let (mut agent, site, ids) = six_devices(&schema);
    claim(&schema, &mut agent, 1, 1, "A");
    assert_eq!(conflicts(&schema, "").await, Vec::<Value>::new());
    claim(&schema, &mut agent, 2, 2, "A");
    // Seen again, it only widens its times.
    claim(&schema, &mut agent, 3, 2, "A");

    let now = agent.at(15);
    let value = data_at(&schema, &list(""), now).await;
    let nodes = value["daiConflicts"]["nodes"].as_array().unwrap();
    let [conflict] = nodes.as_slice() else {
        panic!("one conflict: {value}")
    };
    let mut devices: Vec<Value> = (0..2)
        .map(|n| {
            json!({
                "deviceId": ids[n], "name": format!("desk-{}", n + 1),
                "currentAddresses": [{ "site": site, "ip": format!("10.0.0.{}", n + 1) }],
            })
        })
        .collect();
    devices.sort_unstable_by_key(|device| text(&device["deviceId"]).to_string());
    assert_eq!(
        *conflict,
        json!({
            "id": conflict["id"], "version": "1",
            "identifierKind": "MACHINE_ACCOUNT", "identifierValue": "A$@CORP.EXAMPLE",
            "devices": devices, "firstSeen": rfc3339(agent.at(claimed(2))),
            "lastSeen": rfc3339(agent.at(claimed(3))),
            "state": "OPEN", "stateTime": conflict["stateTime"],
        })
    );

    let value = data_at(
        &schema,
        &format!(
            r#"{{ daiChanges(customerId: "{CUSTOMER}", order: NEWEST_FIRST, limit: 10) {{ lastSeq nextSeq changes {{
                seq kind observedAt recordedAt conflictId identifierKind
                devices {{ deviceId name currentAddresses {{ site ip }} }}
            }} }} }}"#
        ),
        now,
    )
    .await;
    let page = &value["daiChanges"];
    let change = &page["changes"][0];
    assert_eq!(
        *page,
        json!({
            "lastSeq": change["seq"], "nextSeq": null, "changes": [{
                "seq": change["seq"], "kind": "CONFLICT_OPENED",
                "observedAt": rfc3339(agent.at(claimed(2))), "recordedAt": conflict["stateTime"],
                "conflictId": conflict["id"], "identifierKind": "MACHINE_ACCOUNT",
                "devices": devices,
            }],
        })
    );
}

#[tokio::test]
async fn the_list_pages_latest_first_and_filters_by_state() {
    let schema = TestSchema::new().await;
    three_conflicts(&schema);
    let all = conflicts(&schema, "").await;
    assert_eq!(accounts(&all), ["C", "B", "A"]);
    give(&schema, &all[1], "ACKNOWLEDGED").await;
    give(&schema, &all[2], "DISMISSED").await;

    for (states, expected) in [
        ("null", vec!["C", "B", "A"]),
        ("[]", vec![]),
        ("[OPEN]", vec!["C"]),
        ("[ACKNOWLEDGED]", vec!["B"]),
        ("[DISMISSED]", vec!["A"]),
        ("[DISMISSED, OPEN, OPEN]", vec!["C", "A"]),
        ("[OPEN, ACKNOWLEDGED, DISMISSED]", vec!["C", "B", "A"]),
    ] {
        let listed = conflicts(&schema, &format!(", states: {states}")).await;
        assert_eq!(accounts(&listed), expected, "{states}");
    }

    for (states, expected) in [
        ("", vec!["C", "B", "A"]),
        (", states: [OPEN, DISMISSED]", vec!["C", "A"]),
    ] {
        let mut read = Vec::new();
        let mut after = String::new();
        loop {
            let value = data(&schema, &list(&format!("{states}, first: 1{after}"))).await;
            let page = &value["daiConflicts"];
            assert_eq!(page["totalCount"], json!(expected.len().to_string()));
            assert_eq!(
                page["pageInfo"]["hasPreviousPage"],
                json!(!after.is_empty())
            );
            let nodes = page["nodes"].as_array().unwrap();
            assert_eq!(nodes.len(), 1);
            read.extend(nodes.iter().cloned());
            if page["pageInfo"]["hasNextPage"] == json!(false) {
                break;
            }
            after = format!(", after: {}", page["pageInfo"]["endCursor"]);
        }
        assert_eq!(accounts(&read), expected);
    }

    for page in [", first: 101", ", first: -1", r#", after: "x""#] {
        refused(&schema, &list(page)).await;
    }
    conflicts(&schema, ", first: 100").await;

    // Another customer has none.
    let value = data(
        &schema,
        &format!(r#"{{ daiConflicts(customerId: "{OTHER}") {{ totalCount nodes {{ id }} }} }}"#),
    )
    .await;
    assert_eq!(
        value["daiConflicts"],
        json!({ "totalCount": "0", "nodes": [] })
    );
}

#[tokio::test]
async fn any_state_can_be_set_from_any_and_the_same_one_changes_nothing() {
    let schema = TestSchema::new().await;
    three_conflicts(&schema);
    for from in STATES {
        for to in STATES {
            let conflict = conflicts(&schema, "").await[0].clone();
            give(&schema, &conflict, from).await;
            let before = conflicts(&schema, "").await;
            assert_eq!(before[0]["state"], json!(from));

            give(&schema, &before[0], to).await;
            let after = conflicts(&schema, "").await;
            if from == to {
                assert_eq!(after, before);
                continue;
            }
            assert_eq!(after[0]["state"], json!(to));
            assert_ne!(after[0]["version"], before[0]["version"]);
            let before_time = &before[0]["stateTime"];
            let after_time = &after[0]["stateTime"];
            assert!(
                super::timestamp(after_time) >= super::timestamp(before_time),
                "stateTime went backwards: after={after_time}, before={before_time}"
            );
            let mut unchanged = after.clone();
            for field in ["state", "version", "stateTime"] {
                unchanged[0][field] = before[0][field].clone();
            }
            assert_eq!(unchanged, before);
        }
    }
}

#[tokio::test]
async fn an_old_version_or_an_unknown_conflict_is_refused_and_changes_nothing() {
    let schema = TestSchema::new().await;
    three_conflicts(&schema);
    let conflict = conflicts(&schema, "").await[0].clone();
    give(&schema, &conflict, "ACKNOWLEDGED").await;
    let before = conflicts(&schema, "").await;
    let id = text(&conflict["id"]);

    // Also with the state the conflict has.
    for (version, state) in [("1", "DISMISSED"), ("1", "ACKNOWLEDGED"), ("3", "OPEN")] {
        let error = refused(&schema, &set(CUSTOMER, id, version, state)).await;
        assert_eq!(error.message, "stale version");
        assert_eq!(code(&error).as_deref(), Some("STALE_VERSION"));
        assert_eq!(extension(&error, "storedVersion"), before[0]["version"]);
    }
    for (customer, asked) in [
        (CUSTOMER, UNKNOWN),
        (CUSTOMER, "A$@CORP.EXAMPLE"),
        (CUSTOMER, ""),
        // A conflict of another customer.
        (OTHER, id),
    ] {
        let error = refused(
            &schema,
            &set(customer, asked, text(&before[0]["version"]), "OPEN"),
        )
        .await;
        assert_eq!(error.message, "the customer has no conflict with this id");
        assert_eq!(code(&error).as_deref(), Some("UNKNOWN_DAI_CONFLICT"));
    }
    assert_eq!(conflicts(&schema, "").await, before);
}

#[tokio::test]
async fn a_device_that_joins_after_the_read_opens_the_conflict_again_and_makes_the_read_stale() {
    let schema = TestSchema::new().await;
    let (mut agent, _, ids) = three_conflicts(&schema);
    for (slot, n, state) in [(7, 4, "ACKNOWLEDGED"), (8, 6, "DISMISSED")] {
        // The latest one, over C, of the devices 5 and 1.
        let conflict = conflicts(&schema, "").await[0].clone();
        give(&schema, &conflict, state).await;
        let read = conflicts(&schema, "").await[0].clone();
        assert_eq!(read["state"], json!(state));

        claim(&schema, &mut agent, slot, n, "C");
        let joined = conflicts(&schema, "").await[0].clone();
        assert_eq!(joined["id"], read["id"]);
        assert_eq!(joined["state"], json!("OPEN"));
        let devices = joined["devices"].as_array().unwrap();
        assert!(
            devices
                .iter()
                .any(|device| device["deviceId"] == json!(ids[usize::from(n) - 1]))
        );

        let mutation = set(
            CUSTOMER,
            text(&read["id"]),
            text(&read["version"]),
            "DISMISSED",
        );
        let error = refused(&schema, &mutation).await;
        assert_eq!(code(&error).as_deref(), Some("STALE_VERSION"));
        assert_eq!(extension(&error, "storedVersion"), joined["version"]);
        assert_eq!(conflicts(&schema, "").await[0], joined);
    }
}

#[tokio::test]
async fn the_devices_of_a_conflict_are_as_they_are_now_or_only_an_id() {
    let schema = TestSchema::new().await;
    let (mut agent, site, ids) = three_conflicts(&schema);
    claim(&schema, &mut agent, 7, 6, "C");
    // The leases of 5, 1 and 6 are in effect, and that of 3 has ended.
    let now = agent.at(33);
    // Of the conflict over C, of 5, 1 and 6: 1 is merged into 3, which has no
    // part in it, and 6 is deleted.
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{}", others: ["{}"]) }}"#,
            ids[2], ids[0]
        ),
    )
    .await;
    let gone: uuid::Uuid = ids[5].parse().unwrap();
    let schema = edited(schema, |db| {
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.extend_from_slice(gone.as_bytes());
        let devices = db.cf_handle("dai devices").unwrap();
        assert!(db.get_cf(devices, &key).unwrap().is_some());
        db.delete_cf(devices, &key).unwrap();
    })
    .await;

    let survivor = data(
        &schema,
        &format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{}") {{ representativeName }} }}"#,
            ids[2]
        ),
    )
    .await;
    let name = &survivor["daiDevice"]["representativeName"];
    assert_ne!(*name, Value::Null);
    let value = data_at(&schema, &list(""), now).await;
    let conflict = &value["daiConflicts"]["nodes"][0];
    assert_eq!(conflict["identifierValue"], json!("C$@CORP.EXAMPLE"));
    let address = |n: u8| json!({ "site": site, "ip": format!("10.0.0.{n}") });
    let mut devices = conflict["devices"].as_array().unwrap().clone();
    let mut expected = vec![
        json!({ "deviceId": ids[4], "name": "desk-5", "currentAddresses": [address(5)] }),
        json!({ "deviceId": ids[2], "name": name, "currentAddresses": [address(1)] }),
        json!({ "deviceId": ids[5], "name": null, "currentAddresses": null }),
    ];
    for list in [&mut devices, &mut expected] {
        list.sort_unstable_by_key(|device| text(&device["deviceId"]).to_string());
    }
    assert_eq!(devices, expected);
}

#[tokio::test]
async fn a_device_of_a_conflict_has_every_address_it_holds_now_and_no_ended_one() {
    let schema = TestSchema::new().await;
    let (mut agent, site, ids) = six_devices(&schema);
    claim(&schema, &mut agent, 1, 1, "A");
    claim(&schema, &mut agent, 2, 2, "A");
    // The leases of 1, 3 and 5 are in effect, and those of 2 and 4 have ended.
    {
        let store = schema.store();
        let renewed = [1, 3, 5].map(|n| ack(agent.at(21), &format!("10.0.0.{n}"), n));
        agent.send(&store, renewed.into());
        agent.reach(&store, &[Kind::DhcpLease, Kind::Kerberos], agent.at(25));
        apply_all(&store);
    }
    let now = agent.at(24);
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{}", others: ["{}", "{}"]) }}"#,
            ids[0], ids[2], ids[3]
        ),
    )
    .await;

    let value = data_at(&schema, &list(""), now).await;
    let nodes = value["daiConflicts"]["nodes"].as_array().unwrap();
    let [conflict] = nodes.as_slice() else {
        panic!("one conflict: {value}")
    };
    assert_eq!(conflict["identifierValue"], json!("A$@CORP.EXAMPLE"));
    let devices = conflict["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 2);
    let addresses = |id: &str| {
        let device = devices
            .iter()
            .find(|device| device["deviceId"] == json!(id))
            .unwrap();
        // The API gives the addresses in no stated order.
        let mut addresses = device["currentAddresses"].as_array().unwrap().clone();
        addresses.sort_unstable_by_key(|address| text(&address["ip"]).to_string());
        addresses
    };
    assert_eq!(
        addresses(&ids[0]),
        [
            json!({ "site": site, "ip": "10.0.0.1" }),
            json!({ "site": site, "ip": "10.0.0.3" }),
        ]
    );
    assert_eq!(addresses(&ids[1]), Vec::<Value>::new());
}

#[tokio::test]
async fn a_merge_a_split_and_a_machine_account_mark_delete_the_conflicts_they_settle() {
    let schema = TestSchema::new().await;
    let (_, _, ids) = three_conflicts(&schema);
    assert_eq!(accounts(&conflicts(&schema, "").await), ["C", "B", "A"]);

    // One device is left of the conflict over B.
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{}", others: ["{}"]) }}"#,
            ids[2], ids[3]
        ),
    )
    .await;
    assert_eq!(accounts(&conflicts(&schema, "").await), ["C", "A"]);

    // The account that moves is that of the conflict over A.
    data(
        &schema,
        &format!(
            r#"mutation {{ splitDaiDevice(customerId: "{CUSTOMER}", deviceId: "{}", identifiers: [{{ kind: MACHINE_ACCOUNT, value: "A$@CORP.EXAMPLE" }}]) }}"#,
            ids[0]
        ),
    )
    .await;
    assert_eq!(accounts(&conflicts(&schema, "").await), ["C"]);
    let value = data(
        &schema,
        &format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{}") {{ version }} }}"#,
            ids[4]
        ),
    )
    .await;
    data(
        &schema,
        &format!(
            r#"mutation {{ removeDaiDeviceMachineAccount(customerId: "{CUSTOMER}", deviceId: "{}", version: {}) }}"#,
            ids[4], value["daiDevice"]["version"]
        ),
    )
    .await;
    assert_eq!(conflicts(&schema, "").await, Vec::<Value>::new());
}

#[tokio::test]
async fn setting_and_importing_a_machine_account_delete_its_conflict() {
    let schema = TestSchema::new().await;
    let (mut agent, _, ids) = six_devices(&schema);
    for (slot, n, name) in [
        (1, 1, "WS01"),
        (2, 2, "WS01"),
        (3, 3, "WS02"),
        (4, 4, "WS02"),
    ] {
        claim(&schema, &mut agent, slot, n, name);
    }
    assert_eq!(accounts(&conflicts(&schema, "").await), ["WS02", "WS01"]);

    // Set again on the device that holds it already.
    let value = data(
        &schema,
        &format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{}") {{ version }} }}"#,
            ids[0]
        ),
    )
    .await;
    data(
        &schema,
        &format!(
            r#"mutation {{ setDaiDeviceMachineAccount(customerId: "{CUSTOMER}", deviceId: "{}", version: {}, account: "WS01$@CORP.EXAMPLE") }}"#,
            ids[0], value["daiDevice"]["version"]
        ),
    )
    .await;
    assert_eq!(accounts(&conflicts(&schema, "").await), ["WS02"]);

    // An import that leaves the account with its holder keeps the conflict,
    // and one that takes it away, for another account, deletes it.
    for (account, left) in [("WS02$@CORP.EXAMPLE", 1), ("WS03$@CORP.EXAMPLE", 0)] {
        let value = data(
            &schema,
            &format!(
                r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{ assetId: "A-3", macs: ["{}"], fixedIps: [], machineAccount: "{account}" }}]) {{ outcome error {{ message }} }} }}"#,
                super::mac_text(3)
            ),
        )
        .await;
        assert_eq!(value["importDaiDevices"][0]["error"], Value::Null);
        assert_eq!(conflicts(&schema, "").await.len(), left, "{account}");
    }
}

#[tokio::test]
async fn the_device_list_follows_the_open_conflicts() {
    let schema = TestSchema::new().await;
    let (_, _, ids) = three_conflicts(&schema);
    data(
        &schema,
        &format!(
            r#"mutation {{ setDaiDeviceStates(customerId: "{CUSTOMER}", deviceIds: ["{}", "{}"], verdict: CONFIRMED) }}"#,
            ids[0], ids[5]
        ),
    )
    .await;
    let matching = async |filter: &str| {
        let mut read = Vec::new();
        let mut after = String::new();
        loop {
            let value = data(
                &schema,
                &format!(
                    r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ {filter} }}, first: 2{after}) {{
                        totalCount pageInfo {{ hasNextPage endCursor }} nodes {{ deviceId }}
                    }} }}"#
                ),
            )
            .await;
            let page = &value["daiDevices"];
            for node in page["nodes"].as_array().unwrap() {
                read.push(ids.iter().position(|id| node["deviceId"] == **id).unwrap() + 1);
            }
            if page["pageInfo"]["hasNextPage"] == json!(false) {
                assert_eq!(
                    page["totalCount"],
                    json!(read.len().to_string()),
                    "{filter}"
                );
                read.sort_unstable();
                return read;
            }
            after = format!(", after: {}", page["pageInfo"]["endCursor"]);
        }
    };
    let all = vec![1, 2, 3, 4, 5, 6];
    assert_eq!(matching("").await, all);
    assert_eq!(matching("openConflict: null").await, all);
    assert_eq!(matching("openConflict: true").await, [1, 2, 3, 4, 5]);
    assert_eq!(matching("openConflict: false").await, [6]);
    let confirmed = "verdicts: [CONFIRMED]";
    assert_eq!(
        matching(&format!("openConflict: true, {confirmed}")).await,
        [1]
    );
    assert_eq!(
        matching(&format!("openConflict: false, {confirmed}")).await,
        [6]
    );

    // Neither an acknowledged nor a dismissed conflict is open; device 1 is
    // still in the one over A.
    let listed = conflicts(&schema, "").await;
    give(&schema, &listed[0], "ACKNOWLEDGED").await;
    give(&schema, &listed[1], "DISMISSED").await;
    assert_eq!(matching("openConflict: true").await, [1, 2]);
    assert_eq!(matching("openConflict: false").await, [3, 4, 5, 6]);
    let listed = conflicts(&schema, "").await;
    give(&schema, &listed[2], "ACKNOWLEDGED").await;
    give(&schema, &listed[1], "OPEN").await;
    assert_eq!(matching("openConflict: true").await, [3, 4]);
    assert_eq!(matching("openConflict: false").await, [1, 2, 5, 6]);
}

#[tokio::test]
async fn a_nameless_device_without_an_address_is_not_taken_for_a_gone_one() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    claim(&schema, &mut agent, 1, 1, "A");
    claim(&schema, &mut agent, 2, 2, "A");
    // Long after the leases ended.
    let value = data_at(&schema, &list(""), agent.at(30) + 30 * super::DAY).await;
    let devices = value["daiConflicts"]["nodes"][0]["devices"]
        .as_array()
        .unwrap();
    assert_eq!(devices.len(), 2);
    for device in devices {
        assert_eq!(device["currentAddresses"], json!([]));
        assert_eq!(device["name"], Value::Null);
    }
}
