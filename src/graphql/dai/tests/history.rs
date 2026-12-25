//! The paged change history of a device.

use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::devices::{collecting, device_of_mac};
use super::{CUSTOMER, OTHER, ack, apply_all, data, named_ack, refused};
use crate::graphql::TestSchema;

const UNKNOWN: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";

fn history(customer: u32, device: &str, page: &str) -> String {
    format!(
        r#"{{ daiDeviceChanges(customerId: "{customer}", deviceId: "{device}"{page}) {{
            totalCount pageInfo {{ hasPreviousPage hasNextPage endCursor }}
            nodes {{ deviceId version kind relatedDeviceId time source observationKind
                reason {{ endpointId mac }}
                fields {{ path op before after }} }}
        }} }}"#
    )
}

/// Returns the whole change history of `device`, asserting it is on one page.
async fn whole(schema: &TestSchema, device: &str) -> Vec<Value> {
    let value = data(schema, &history(CUSTOMER, device, "")).await;
    let page = &value["daiDeviceChanges"];
    let nodes = page["nodes"].as_array().unwrap().clone();
    assert_eq!(page["totalCount"], json!(nodes.len().to_string()));
    assert_eq!(page["pageInfo"]["hasNextPage"], json!(false));
    // Only an automatic merge has a reason, not those of an operator here.
    assert!(nodes.iter().all(|node| node["reason"].is_null()));
    nodes
}

/// Reads the rest of the change history of `device` by pages of `first`,
/// after the cursor `after` if one is given.
async fn paged(
    schema: &TestSchema,
    device: &str,
    first: usize,
    mut after: Option<String>,
) -> Vec<Value> {
    let mut entries = Vec::new();
    loop {
        let arguments = after
            .as_ref()
            .map_or_default(|cursor| format!(", after: {cursor:?}"));
        let value = data(
            schema,
            &history(CUSTOMER, device, &format!(", first: {first}{arguments}")),
        )
        .await;
        let page = &value["daiDeviceChanges"];
        assert_eq!(page["pageInfo"]["hasPreviousPage"], json!(after.is_some()));
        let nodes = page["nodes"].as_array().unwrap();
        entries.extend(nodes.iter().cloned());
        if page["pageInfo"]["hasNextPage"] == json!(false) {
            return entries;
        }
        assert_eq!(nodes.len(), first);
        after = Some(page["pageInfo"]["endCursor"].as_str().unwrap().to_string());
    }
}

/// Four devices, each with entries of several times, by MAC number.
fn four_devices(schema: &TestSchema) -> Vec<String> {
    let (mut agent, _) = collecting(schema);
    let store = schema.store();
    let mut seen = Vec::new();
    for n in 1..=4u8 {
        let address = format!("10.0.0.{n}");
        seen.push(ack(agent.at(1), &address, n));
        for minute in [11, 21, 31] {
            let time = agent.at(minute + i64::from(n));
            seen.push(named_ack(time, &address, n, &format!("desk-{n}-{minute}")));
        }
    }
    agent.send(&store, seen);
    agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
    apply_all(&store);
    (1..=4).map(|n| device_of_mac(&store, n)).collect()
}

async fn merge(schema: &TestSchema, survivor: &str, other: &str) {
    data(
        schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{survivor}", others: ["{other}"]) }}"#
        ),
    )
    .await;
}

fn time(entry: &Value) -> jiff::Timestamp {
    entry["time"].as_str().unwrap().parse().unwrap()
}

/// Returns the id and the version of each of `entries`, sorted.
fn sorted_keys(entries: &[Value]) -> Vec<(String, u64)> {
    let mut keys: Vec<(String, u64)> = entries
        .iter()
        .map(|entry| {
            (
                entry["deviceId"].as_str().unwrap().to_string(),
                entry["version"].as_str().unwrap().parse().unwrap(),
            )
        })
        .collect();
    keys.sort_unstable();
    keys
}

#[tokio::test]
async fn a_chain_of_merges_keeps_every_entry_once_under_the_id_it_was_recorded_with() {
    let schema = TestSchema::new().await;
    let ids = four_devices(&schema);
    let mut own = Vec::new();
    for id in &ids {
        let entries = whole(&schema, id).await;
        assert!(entries.len() > 2, "{entries:?}");
        assert!(entries.iter().all(|entry| entry["deviceId"] == json!(id)));
        assert_eq!(entries.last().unwrap()["kind"], json!("CREATED"));
        own.push(entries);
    }

    // The third goes into the second, and that into the first.
    merge(&schema, &ids[1], &ids[2]).await;
    merge(&schema, &ids[0], &ids[1]).await;
    let merged = whole(&schema, &ids[0]).await;
    assert!(merged.is_sorted_by_key(|entry| std::cmp::Reverse(time(entry))));

    // Every entry from before is there as it was, and each merge added one
    // for each of its two devices.
    for (id, entries) in ids[..3].iter().zip(&own) {
        let kept: Vec<&Value> = merged
            .iter()
            .filter(|entry| entry["deviceId"] == json!(id))
            .filter(|entry| entry["kind"] != json!("MERGED"))
            .collect();
        assert_eq!(kept, entries.iter().collect::<Vec<_>>(), "{id}");
    }
    let added: Vec<&Value> = merged
        .iter()
        .filter(|entry| entry["kind"] == json!("MERGED"))
        .collect();
    let mut recorded: Vec<&str> = added
        .iter()
        .map(|entry| entry["deviceId"].as_str().unwrap())
        .collect();
    recorded.sort_unstable();
    let mut expected: Vec<&str> = [0, 1, 1, 2].map(|n| ids[n].as_str()).to_vec();
    expected.sort_unstable();
    assert_eq!(recorded, expected);
    assert!(
        added
            .iter()
            .all(|entry| entry["relatedDeviceId"] == json!(ids[0]))
    );
    let mut keys = sorted_keys(&merged);
    let all = keys.len();
    keys.dedup();
    assert_eq!(keys.len(), all);

    // The other device is as it was.
    assert_eq!(whole(&schema, &ids[3]).await, own[3]);

    for asked in &ids[..3] {
        // An old id gives the same as the current one.
        assert_eq!(whole(&schema, asked).await, merged);
        for first in [1, 2, 5, 100] {
            assert_eq!(paged(&schema, asked, first, None).await, merged, "{first}");
        }
    }
}

#[tokio::test]
async fn a_cursor_stays_valid_when_the_device_is_merged_between_two_pages() {
    let schema = TestSchema::new().await;
    let ids = four_devices(&schema);
    let value = data(&schema, &history(CUSTOMER, &ids[1], ", first: 2")).await;
    let page = &value["daiDeviceChanges"];
    let first_page = page["nodes"].as_array().unwrap().clone();
    let cursor = page["pageInfo"]["endCursor"].as_str().unwrap().to_string();
    let own = whole(&schema, &ids[1]).await;

    merge(&schema, &ids[0], &ids[1]).await;
    let merged = whole(&schema, &ids[0]).await;
    // What lies after the last entry read, of either device.
    let place = merged
        .iter()
        .position(|entry| entry == first_page.last().unwrap())
        .unwrap();
    for asked in [&ids[0], &ids[1]] {
        let rest = paged(&schema, asked, 2, Some(cursor.clone())).await;
        assert_eq!(rest, merged[place + 1..]);
        let mut read = first_page.clone();
        read.extend(rest);
        // Nothing of the device asked for first is missing or repeated, and
        // the merge added an entry.
        let of_device: Vec<Value> = read
            .into_iter()
            .filter(|entry| entry["deviceId"] == json!(ids[1]))
            .filter(|entry| entry["kind"] != json!("MERGED"))
            .collect();
        assert_eq!(of_device, own);
    }
}

#[tokio::test]
async fn an_unknown_id_gives_no_entry_and_a_malformed_one_or_a_page_beyond_100_is_refused() {
    let schema = TestSchema::new().await;
    let ids = four_devices(&schema);
    let empty = json!({
        "totalCount": "0",
        "pageInfo": { "hasPreviousPage": false, "hasNextPage": false, "endCursor": null },
        "nodes": [],
    });
    for query in [
        history(CUSTOMER, UNKNOWN, ""),
        // A device of another customer.
        history(OTHER, &ids[0], ""),
    ] {
        assert_eq!(data(&schema, &query).await["daiDeviceChanges"], empty);
    }

    let error = refused(&schema, &history(CUSTOMER, "desk-01", "")).await;
    assert_eq!(error.message, "deviceId is not a device id");
    for page in [", first: 101", ", first: -1", r#", after: "x""#] {
        refused(&schema, &history(CUSTOMER, &ids[0], page)).await;
    }
    // A cursor of another listing: "7" as the bytes of a JSON text.
    let cursor = async_graphql::connection::CursorType::encode_cursor(
        &async_graphql::connection::OpaqueCursor(b"7".to_vec()),
    );
    let error = refused(
        &schema,
        &history(CUSTOMER, &ids[0], &format!(", after: {cursor:?}")),
    )
    .await;
    assert_eq!(error.message, "invalid cursor");
    data(&schema, &history(CUSTOMER, &ids[0], ", first: 100")).await;
}
