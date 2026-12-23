//! The devices that held an identifier before, and the identifiers a device
//! held before.

use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::devices::{collecting, device_of_mac};
use super::{CUSTOMER, REALM, ack, apply_all, data, edited, refused};
use crate::graphql::TestSchema;

const EARLIER: &str = "earlierIdentifiers { kind value leftAt }";

/// Returns the devices of MACs 1 to 4, observed at an address each.
fn observed(schema: &TestSchema) -> [String; 4] {
    let (mut agent, _) = collecting(schema);
    let store = schema.store();
    let seen = [1, 2, 3, 4].map(|n| ack(agent.at(1), &format!("10.0.0.{n}"), n));
    agent.send(&store, seen.into());
    agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
    apply_all(&store);
    [1, 2, 3, 4].map(|n| device_of_mac(&store, n))
}

fn account(name: &str) -> String {
    format!("{name}$@{REALM}")
}

/// Gives `device` the machine account `name`, or removes the one it has.
async fn mark(schema: &TestSchema, device: &str, name: Option<&str>) {
    let version = data(
        schema,
        &format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{ version }} }}"#
        ),
    )
    .await["daiDevice"]["version"]
        .clone();
    let args = format!(r#"customerId: "{CUSTOMER}", deviceId: "{device}", version: {version}"#);
    let mutation = match name {
        Some(name) => format!(
            r#"mutation {{ setDaiDeviceMachineAccount({args}, account: "{}") }}"#,
            account(name)
        ),
        None => format!("mutation {{ removeDaiDeviceMachineAccount({args}) }}"),
    };
    data(schema, &mutation).await;
}

/// Returns the earlier identifiers of `device`, asserting that the detail
/// and both lists give the same.
async fn earlier(schema: &TestSchema, device: &str) -> Vec<Value> {
    let value = data(
        schema,
        &format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{ deviceId {EARLIER} }}
                daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{device}"]) {{ device {{ deviceId {EARLIER} }} }}
                daiDevices(customerId: "{CUSTOMER}") {{ nodes {{ deviceId {EARLIER} }} }} }}"#
        ),
    )
    .await;
    let detail = &value["daiDevice"];
    assert_eq!(&value["daiDevicesById"][0]["device"], detail);
    let nodes = value["daiDevices"]["nodes"].as_array().unwrap();
    assert!(nodes.contains(detail), "{value}");
    detail["earlierIdentifiers"].as_array().unwrap().clone()
}

/// Returns the earlier owners of the identifier of `kind` that `device`
/// holds.
async fn owners(schema: &TestSchema, device: &str, kind: &str) -> Vec<Value> {
    let query = format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
            identifiers {{ kind earlierOwners {{ deviceId leftAt }} }} }} }}"#
    );
    let value = data(schema, &query).await;
    let identifiers = value["daiDevice"]["identifiers"].as_array().unwrap();
    let held = identifiers.iter().find(|held| held["kind"] == kind);
    held.unwrap()["earlierOwners"].as_array().unwrap().clone()
}

fn time(entry: &Value) -> jiff::Timestamp {
    entry["leftAt"].as_str().unwrap().parse().unwrap()
}

#[tokio::test]
async fn a_moved_identifier_is_on_both_devices_with_one_time_and_may_come_back() {
    let schema = TestSchema::new().await;
    let [first, second, ..] = observed(&schema);
    let none = Vec::<Value>::new();
    assert_eq!(earlier(&schema, &first).await, none);
    assert_eq!(owners(&schema, &first, "MAC").await, none);

    mark(&schema, &first, Some("HOST")).await;
    assert_eq!(owners(&schema, &first, "MACHINE_ACCOUNT").await, none);
    mark(&schema, &first, None).await;
    // No device holds it now.
    let [left] = earlier(&schema, &first).await.try_into().unwrap();
    assert_eq!(left["kind"], "MACHINE_ACCOUNT");
    assert_eq!(left["value"], account("HOST"));

    mark(&schema, &second, Some("HOST")).await;
    let owned = json!({ "deviceId": first, "leftAt": left["leftAt"] });
    assert_eq!(
        owners(&schema, &second, "MACHINE_ACCOUNT").await,
        std::slice::from_ref(&owned)
    );
    assert_eq!(earlier(&schema, &first).await, std::slice::from_ref(&left));
    assert_eq!(earlier(&schema, &second).await, none);

    // Back at the first device, and left again: every holding is listed, the
    // identifier once.
    mark(&schema, &second, None).await;
    mark(&schema, &first, Some("HOST")).await;
    assert_eq!(earlier(&schema, &first).await, none);
    let [from_second] = earlier(&schema, &second).await.try_into().unwrap();
    let came_back = json!({ "deviceId": second, "leftAt": from_second["leftAt"] });
    assert_eq!(
        owners(&schema, &first, "MACHINE_ACCOUNT").await,
        [came_back.clone(), owned.clone()]
    );
    mark(&schema, &first, None).await;
    let [again] = earlier(&schema, &first).await.try_into().unwrap();
    assert!(time(&again) > time(&left));
    mark(&schema, &second, Some("HOST")).await;
    assert_eq!(
        owners(&schema, &second, "MACHINE_ACCOUNT").await,
        [
            json!({ "deviceId": first, "leftAt": again["leftAt"] }),
            came_back,
            owned
        ]
    );

    // The latest to leave comes first.
    mark(&schema, &first, Some("LATER")).await;
    mark(&schema, &first, None).await;
    let values: Vec<Value> = earlier(&schema, &first)
        .await
        .iter()
        .map(|entry| entry["value"].clone())
        .collect();
    assert_eq!(values, [account("LATER"), account("HOST")]);

    // A merge of the old and the new device leaves no move between them.
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{second}", others: ["{first}"]) }}"#
        ),
    )
    .await;
    assert_eq!(owners(&schema, &second, "MACHINE_ACCOUNT").await, none);
    let values: Vec<Value> = earlier(&schema, &second)
        .await
        .iter()
        .map(|entry| entry["value"].clone())
        .collect();
    assert_eq!(values, [account("LATER")]);
}

#[tokio::test]
async fn both_lists_give_each_device_its_own_and_follow_an_old_id() {
    let schema = TestSchema::new().await;
    let [first, second, third, old] = observed(&schema);
    for (device, name) in [(&first, "ONE"), (&second, "TWO"), (&old, "OLD")] {
        mark(&schema, device, Some(name)).await;
        mark(&schema, device, None).await;
    }
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{first}", others: ["{old}"]) }}"#
        ),
    )
    .await;
    let value = data(
        &schema,
        &format!(
            r#"{{ daiDevices(customerId: "{CUSTOMER}") {{ nodes {{ deviceId {EARLIER} }} }}
                daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{old}", "{second}", "{third}", "{first}"]) {{
                    device {{ deviceId {EARLIER} }} }}
                daiDevice(customerId: "{CUSTOMER}", deviceId: "{old}") {{ deviceId {EARLIER} }} }}"#
        ),
    )
    .await;
    let nodes = value["daiDevices"]["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 3);
    for (index, device, names) in [
        (0, &first, vec!["OLD", "ONE"]),
        (1, &second, vec!["TWO"]),
        (2, &third, vec![]),
        (3, &first, vec!["OLD", "ONE"]),
    ] {
        let by_id = &value["daiDevicesById"][index]["device"];
        assert_eq!(by_id["deviceId"], **device);
        let node = nodes.iter().find(|node| node["deviceId"] == **device);
        assert_eq!(node, Some(by_id));
        let values: Vec<&Value> = by_id["earlierIdentifiers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| &entry["value"])
            .collect();
        let names: Vec<Value> = names.into_iter().map(|name| json!(account(name))).collect();
        assert_eq!(values, names.iter().collect::<Vec<_>>());
    }
    assert_eq!(value["daiDevice"], value["daiDevicesById"][0]["device"]);

    // With an unreadable identifier row, whatever reads the ownership history
    // fails: the lists do only when the field is selected.
    let schema = edited(schema, |db| {
        let identifiers = db.cf_handle("dai device identifiers").unwrap();
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.push(0xff);
        db.put_cf(identifiers, key, [0xff]).unwrap();
    })
    .await;
    for query in [
        format!(r#"{{ daiDevices(customerId: "{CUSTOMER}", first: 1) {{ nodes {{ FIELDS }} }} }}"#),
        format!(
            r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{first}"]) {{ device {{ FIELDS }} }} }}"#
        ),
    ] {
        data(
            &schema,
            &query.replace(
                "FIELDS",
                "deviceId aliasIds representativeName currentIps { ip } checks",
            ),
        )
        .await;
        refused(&schema, &query.replace("FIELDS", EARLIER)).await;
    }
}
