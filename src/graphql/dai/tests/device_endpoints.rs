//! The endpoints of a device and the device of an endpoint.

use std::sync::atomic::Ordering;

use review_database::Store;
use serde_json::{Value, json};
use uuid::Uuid;

use super::endpoints::{
    device_of, enroll, enroll_as, id, interfaces, office, process, split, status,
};
use super::{Agent, CUSTOMER, DAY, MINUTE, OTHER, data, data_at, enable, rfc3339};
use crate::graphql::TestSchema;
use crate::graphql::dai::device::EndpointReads;

const ENDPOINTS: &str = "endpoints { endpointId hostName lastReport vdi keyDuplicatedUntil }";

/// Has endpoint `n` of [`CUSTOMER`], whose adapter has the MAC `mac`, report
/// itself at `time`, and returns its device.
pub(super) fn join(store: &Store, n: u8, mac: u8, time: i64) -> String {
    let address = format!("10.0.0.{mac}");
    interfaces(store, CUSTOMER, n, time, &[(mac, &address)]);
    store
        .store_dai_endpoint_report(&status(n, time, &[&address]))
        .unwrap();
    process(store, CUSTOMER, &[n], time);
    device_of(store, n)
}

/// Merges the device `other` into `survivor` as an operator.
pub(super) async fn merge(schema: &TestSchema, survivor: &str, other: &str) {
    let mutation = format!(
        r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{survivor}", others: ["{other}"]) }}"#
    );
    data(schema, &mutation).await;
}

/// A customer whose endpoints 1 and 2 are on one device: the device, an old id
/// of it, and its agent. The endpoints 3 and 4 are enrolled only.
pub(super) async fn two_on_one(schema: &TestSchema) -> (String, String, Agent) {
    let (agent, _) = office(schema);
    let (device, old) = {
        let store = schema.store();
        (
            join(&store, 1, 9, agent.at(0)),
            join(&store, 2, 8, agent.at(1)),
        )
    };
    assert_ne!(device, old);
    merge(schema, &device, &old).await;
    (device, old, agent)
}

fn by_endpoint(customer: u32, endpoint: &str, fields: &str) -> String {
    format!(
        r#"{{ daiDeviceByEndpoint(customerId: "{customer}", endpointId: "{endpoint}") {{ {fields} }} }}"#
    )
}

/// Returns the id of the device `endpoint` is on, null for no device.
async fn device_id_of(schema: &TestSchema, customer: u32, endpoint: &str) -> Value {
    let value = data(schema, &by_endpoint(customer, endpoint, "deviceId")).await;
    let row = &value["daiDeviceByEndpoint"];
    if row.is_null() {
        return Value::Null;
    }
    assert!(row["deviceId"].is_string(), "{row}");
    row["deviceId"].clone()
}

/// Returns the endpoints each read of `device`, on which endpoint `n` is,
/// gives at `now`, asserting they agree.
async fn endpoints(schema: &TestSchema, device: &str, n: Option<u8>, now: i64) -> Value {
    let read = |query: String| async move { data_at(schema, &query, now).await };
    let detail = read(format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{ {ENDPOINTS} }} }}"#
    ))
    .await["daiDevice"]["endpoints"]
        .clone();
    let by_id = read(format!(
        r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{device}"]) {{ device {{ {ENDPOINTS} }} }} }}"#
    ))
    .await;
    assert_eq!(by_id["daiDevicesById"][0]["device"]["endpoints"], detail);
    let list = read(format!(
        r#"{{ daiDevices(customerId: "{CUSTOMER}") {{ nodes {{ deviceId {ENDPOINTS} }} }} }}"#
    ))
    .await;
    let row = list["daiDevices"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["deviceId"] == device)
        .unwrap();
    assert_eq!(row["endpoints"], detail);
    if let Some(n) = n {
        let value = read(by_endpoint(CUSTOMER, &id(n).to_string(), ENDPOINTS)).await;
        assert_eq!(value["daiDeviceByEndpoint"]["endpoints"], detail);
    }
    detail
}

#[tokio::test]
async fn every_read_of_a_device_gives_its_endpoints() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let now = agent.at(5);
    let endpoint = |n: u8, name: Value, minute: i64, vdi: bool| {
        json!({
            "endpointId": id(n).to_string(), "hostName": name,
            "lastReport": rfc3339(agent.at(minute)), "vdi": vdi, "keyDuplicatedUntil": null,
        })
    };
    assert_eq!(
        endpoints(&schema, &device, Some(2), now).await,
        json!([
            endpoint(1, json!("host-1"), 0, false),
            endpoint(2, json!("host-2"), 1, false),
        ])
    );

    // A virtual desktop without a host name.
    let desktop = {
        let store = schema.store();
        enroll_as(&store, CUSTOMER, 5, "", "windows", true);
        join(&store, 5, 5, agent.at(2))
    };
    assert_eq!(
        endpoints(&schema, &desktop, Some(5), now).await,
        json!([endpoint(5, Value::Null, 2, true)])
    );

    // A device without an endpoint.
    let value = data(
        &schema,
        &format!(
            r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{ assetId: "A-1", macs: [], fixedIps: [] }}]) {{ deviceId }} }}"#
        ),
    )
    .await;
    let bare = value["importDaiDevices"][0]["deviceId"].as_str().unwrap();
    assert_eq!(endpoints(&schema, bare, None, now).await, json!([]));
}

#[tokio::test]
async fn the_list_queries_read_endpoints_only_if_they_are_selected() {
    let schema = TestSchema::new().await;
    let (device, _, _) = two_on_one(&schema).await;
    for (fields, expected) in [
        ("deviceId representativeName aliasIds", 0),
        ("deviceId endpoints { endpointId }", 1),
    ] {
        for query in [
            format!(r#"{{ daiDevices(customerId: "{CUSTOMER}") {{ nodes {{ {fields} }} }} }}"#),
            format!(
                r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{device}"]) {{ device {{ {fields} }} }} }}"#
            ),
        ] {
            let reads = EndpointReads::default();
            let res = schema
                .execute_as_system_admin_with_data(&query, reads.clone())
                .await;
            assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
            assert_eq!(reads.0.load(Ordering::SeqCst), expected, "{query}");
        }
    }
}

#[tokio::test]
async fn a_key_is_marked_as_duplicated_until_the_time_it_no_longer_counts_as_such() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let happened = agent.at(3);
    schema
        .store()
        .record_dai_duplicate_key(id(1), happened, happened)
        .unwrap();
    let until = happened + DAY;
    for (now, expected) in [
        (happened, json!(rfc3339(until))),
        (until - 1, json!(rfc3339(until))),
        (until, Value::Null),
        (until + 1, Value::Null),
    ] {
        let given = endpoints(&schema, &device, Some(1), now).await;
        assert_eq!(given[0]["keyDuplicatedUntil"], expected, "{now}");
        assert_eq!(given[1]["keyDuplicatedUntil"], Value::Null, "{now}");
    }
}

#[tokio::test]
async fn the_device_of_an_endpoint_is_the_current_one_after_a_merge_and_a_split() {
    let schema = TestSchema::new().await;
    let (device, old, _) = two_on_one(&schema).await;
    let endpoint = id(2).to_string();
    assert_eq!(device_id_of(&schema, CUSTOMER, &endpoint).await, device);

    // It is the row of the list queries.
    let fields = "deviceId aliasIds verdict representativeName firstSeen lastSeen";
    let row = data(&schema, &by_endpoint(CUSTOMER, &endpoint, fields)).await;
    let by_id = data(
        &schema,
        &format!(
            r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{device}"]) {{ device {{ {fields} }} }} }}"#
        ),
    )
    .await;
    assert_eq!(
        row["daiDeviceByEndpoint"],
        by_id["daiDevicesById"][0]["device"]
    );
    assert_eq!(row["daiDeviceByEndpoint"]["aliasIds"], json!([old]));

    let value = data(&schema, &split(&device, &[("ENDPOINT_ID", &endpoint)])).await;
    let new = value["splitDaiDevice"].as_str().unwrap();
    assert_ne!(new, device);
    assert_eq!(device_id_of(&schema, CUSTOMER, &endpoint).await, new);
    let other = id(1).to_string();
    assert_eq!(device_id_of(&schema, CUSTOMER, &other).await, device);
}

#[tokio::test]
async fn an_id_without_a_device_of_the_customer_gives_null_whatever_the_cause() {
    let schema = TestSchema::new().await;
    let (_, _, agent) = two_on_one(&schema).await;
    {
        let store = schema.store();
        enable(&store, OTHER);
        enroll(&store, OTHER, &[7]);
        // It reports, but has not sent its network interfaces.
        store
            .store_dai_endpoint_report(&status(3, agent.at(1), &[]))
            .unwrap();
        process(&store, CUSTOMER, &[3], agent.at(1));
        interfaces(&store, OTHER, 7, agent.at(1), &[(7, "10.0.0.7")]);
        store
            .store_dai_endpoint_report(&status(7, agent.at(1), &[]))
            .unwrap();
        process(&store, OTHER, &[7], agent.at(1) + MINUTE);
    }
    let others = id(7).to_string();
    assert!(device_id_of(&schema, OTHER, &others).await.is_string());
    for endpoint in [
        id(3).to_string(),
        Uuid::from_u128(99).to_string(),
        others,
        "host-1".to_string(),
        String::new(),
    ] {
        assert_eq!(
            device_id_of(&schema, CUSTOMER, &endpoint).await,
            Value::Null,
            "{endpoint}"
        );
    }
}
