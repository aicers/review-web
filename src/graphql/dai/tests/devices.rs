//! The device list, the IP device rows, the device detail and search.

use review_database::{DaiImportRow, DaiSearchTarget, Store};
use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::{
    Agent, CUSTOMER, DAY, MINUTE, ack, activity, apply_all, data, data_at, default_site, enable,
    mac, mac_text, named_ack, refused, rfc3339, sensor, service, wall_clock,
};
use crate::graphql::TestSchema;

/// Returns the current id of the device holding MAC `n`.
pub(super) fn device_of_mac(store: &Store, n: u8) -> String {
    let result = store
        .dai_search(CUSTOMER, &mac_text(n), false, wall_clock())
        .unwrap();
    match &result.matches.first().unwrap().target {
        DaiSearchTarget::Device(device) => device.to_string(),
        DaiSearchTarget::Account(_) | DaiSearchTarget::IpDevice { .. } => {
            panic!("a MAC names a device")
        }
    }
}

/// A customer with device identification on and one sensor in its default
/// site, the site's token, and an agent of the sensor.
pub(super) fn collecting(schema: &TestSchema) -> (Agent, String) {
    let store = schema.store();
    let a = sensor(&store, "a.example.com", CUSTOMER);
    enable(&store, CUSTOMER);
    let site = default_site(&store, CUSTOMER);
    (Agent::start(&store, &a, CUSTOMER), site)
}

fn devices(filter: &str, page: &str) -> String {
    format!(
        r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ {filter} }}{page}) {{
            totalCount
            pageInfo {{ hasPreviousPage hasNextPage }}
            edges {{ cursor node {{
                deviceId verdict activity representativeName firstSeen lastSeen
                currentIps {{ site ip start }}
                latestBinding {{ site ip start end endEstimated }}
            }} }}
        }} }}"#
    )
}

fn devices_by_id(ids: &[&str]) -> String {
    format!(
        r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: {}) {{
            askedId device {{ deviceId aliasIds representativeName verdict activity
                firstSeen lastSeen currentIps {{ site ip start }}
                latestBinding {{ site ip start end endEstimated }}
            }}
        }} }}"#,
        json!(ids)
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Checks each stage of one alias chain against both reads.
async fn by_id_keeps_order_duplicates_and_missing_ids_and_follows_alias_chains() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let now = agent.at(55);
    let (first, second, third, foreign) = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(agent.at(1), "10.0.0.1", 1, "desk-01"),
                ack(agent.at(1), "10.0.0.2", 2),
                ack(agent.at(1), "10.0.0.3", 3),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
        apply_all(&store);
        let imported = store
            .import_dai_devices(
                super::OTHER,
                &[DaiImportRow {
                    asset_id: "FOREIGN".to_string(),
                    ..DaiImportRow::default()
                }],
            )
            .unwrap();
        let review_database::DaiImportOutcome::Created { device: foreign } = imported[0] else {
            panic!("the foreign import creates one device");
        };
        (
            device_of_mac(&store, 1),
            device_of_mac(&store, 2),
            device_of_mac(&store, 3),
            foreign.to_string(),
        )
    };

    let value = data_at(
        &schema,
        &devices_by_id(&[&third, &first, &second, &third]),
        now,
    )
    .await;
    let ids: Vec<_> = value["daiDevicesById"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["device"]["deviceId"].clone())
        .collect();
    assert_eq!(json!(ids), json!([third, first, second, third]));

    // Each step checks identical list rows from both reads, including the
    // empty list, a single alias, and a chain of two merges.
    for (survivor, old, expected_aliases) in [
        (&first, None, vec![]),
        (&second, Some(&first), vec![first.clone()]),
        (&third, Some(&second), vec![first.clone(), second.clone()]),
    ] {
        if let Some(old) = old {
            data(&schema, &format!(
                r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{survivor}", others: ["{old}"]) }}"#
            )).await;
        }
        let list = data_at(
            &schema,
            &devices("", "").replace("deviceId verdict", "deviceId aliasIds verdict"),
            now,
        )
        .await;
        let row = nodes(&list, "daiDevices")
            .into_iter()
            .find(|row| row["deviceId"] == *survivor)
            .unwrap();
        assert_eq!(row["aliasIds"], json!(expected_aliases));

        let asked = [
            "malformed",
            first.as_str(),
            survivor.as_str(),
            "00000000-0000-4000-8000-000000000000",
            first.as_str(),
            &foreign,
            "",
            "6B7D2C4E-9A1F-4C3B-8E5D-0F1A2B3C4D5E",
        ];
        let value = data_at(&schema, &devices_by_id(&asked), now).await;
        let got = value["daiDevicesById"].as_array().unwrap();
        assert_eq!(got.len(), asked.len());
        for (lookup, asked) in got.iter().zip(asked) {
            assert_eq!(lookup["askedId"], json!(asked));
        }
        for index in [0, 3, 5, 6, 7] {
            assert_eq!(got[index]["device"], Value::Null);
        }
        for index in [1, 2, 4] {
            assert_eq!(&got[index]["device"], row);
        }
        // Parsing may normalize an id, but askedId preserves its spelling.
        let spelling = format!(" {} ", first.to_uppercase());
        let value = data_at(&schema, &devices_by_id(&[&spelling]), now).await;
        assert_eq!(value["daiDevicesById"][0]["askedId"], json!(spelling));
        assert_eq!(&value["daiDevicesById"][0]["device"], row);
    }
}

#[tokio::test]
async fn by_id_uses_the_request_time_for_current_ips_and_latest_binding() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let id = {
        let store = schema.store();
        agent.send(&store, vec![ack(agent.at(1), "10.0.0.1", 1)]);
        agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
        apply_all(&store);
        device_of_mac(&store, 1)
    };
    for (now, current) in [(agent.at(5), true), (agent.at(55), false)] {
        let value = data_at(&schema, &devices_by_id(&[&id]), now).await;
        let row = &value["daiDevicesById"][0]["device"];
        let list = data_at(
            &schema,
            &devices("", "").replace("deviceId verdict", "deviceId aliasIds verdict"),
            now,
        )
        .await;
        assert_eq!(row, nodes(&list, "daiDevices")[0]);
        if current {
            assert_eq!(
                row["currentIps"],
                json!([{ "site": site, "ip": "10.0.0.1", "start": rfc3339(agent.at(1)) }])
            );
            assert_eq!(row["latestBinding"], Value::Null);
        } else {
            assert_eq!(row["currentIps"], json!([]));
            assert_eq!(
                row["latestBinding"],
                json!({
                    "site": site, "ip": "10.0.0.1", "start": rfc3339(agent.at(1)),
                    "end": rfc3339(agent.at(11)), "endEstimated": true
                })
            );
        }
    }
}

#[tokio::test]
async fn by_id_accepts_empty_and_1000_ids_and_refuses_1001_including_malformed() {
    let schema = TestSchema::new().await;
    let id = "00000000-0000-4000-8000-000000000000";
    let value = data(&schema, &devices_by_id(&[])).await;
    assert_eq!(value, json!({ "daiDevicesById": [] }));
    let value = data(&schema, &devices_by_id(&vec![id; 1000])).await;
    let got = value["daiDevicesById"].as_array().unwrap();
    assert_eq!(got.len(), 1000);
    assert!(
        got.iter()
            .all(|row| *row == json!({ "askedId": id, "device": null }))
    );
    let value = data(&schema, &devices_by_id(&["malformed", ""])).await;
    assert_eq!(
        value["daiDevicesById"],
        json!([
            { "askedId": "malformed", "device": null },
            { "askedId": "", "device": null }
        ])
    );
    for ids in [vec![id; 1001], vec!["malformed"; 1001]] {
        let error = refused(&schema, &devices_by_id(&ids)).await;
        assert!(error.message.contains("1000"), "{}", error.message);
        assert!(error.message.contains("1001"), "{}", error.message);
    }
}

fn ip_devices(filter: &str, page: &str) -> String {
    format!(
        r#"{{ daiIpOnlyDevices(customerId: "{CUSTOMER}", filter: {{ {filter} }}{page}) {{
            totalCount
            pageInfo {{ hasPreviousPage hasNextPage }}
            edges {{ cursor node {{ site ip firstSeen lastSeen }} }}
        }} }}"#
    )
}

/// Returns the nodes of the connection `name` of `value`.
fn nodes<'a>(value: &'a Value, name: &str) -> Vec<&'a Value> {
    value[name]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| &edge["node"])
        .collect()
}

/// Returns the field `field` of each node of the connection `name`.
fn listed(value: &Value, name: &str, field: &str) -> Vec<Value> {
    nodes(value, name)
        .into_iter()
        .map(|node| node[field].clone())
        .collect()
}

/// Reads every page of the connection `name` that `query` gives for a page
/// argument, `size` rows at a time, forward and then backward, and returns
/// the rows of each direction in order, asserting `total` on every page.
async fn page_both_ways(
    schema: &TestSchema,
    query: impl Fn(&str) -> String,
    name: &str,
    size: usize,
    total: usize,
    now: i64,
) -> (Vec<Value>, Vec<Value>) {
    let mut forward = Vec::new();
    let mut after = String::new();
    loop {
        let value = data_at(schema, &query(&format!(", first: {size}{after}")), now).await;
        assert_eq!(value[name]["totalCount"], json!(total.to_string()));
        let edges = value[name]["edges"].as_array().unwrap();
        forward.extend(edges.iter().map(|edge| edge["node"].clone()));
        assert_eq!(
            value[name]["pageInfo"]["hasPreviousPage"],
            json!(!after.is_empty())
        );
        if value[name]["pageInfo"]["hasNextPage"] == json!(false) {
            break;
        }
        let cursor = edges.last().unwrap()["cursor"].as_str().unwrap();
        after = format!(r#", after: "{cursor}""#);
    }
    let mut backward = Vec::new();
    let mut before = String::new();
    loop {
        let value = data_at(schema, &query(&format!(", last: {size}{before}")), now).await;
        assert_eq!(value[name]["totalCount"], json!(total.to_string()));
        let edges = value[name]["edges"].as_array().unwrap();
        let mut page: Vec<Value> = edges.iter().map(|edge| edge["node"].clone()).collect();
        page.extend(backward);
        backward = page;
        assert_eq!(
            value[name]["pageInfo"]["hasNextPage"],
            json!(!before.is_empty())
        );
        if value[name]["pageInfo"]["hasPreviousPage"] == json!(false) {
            break;
        }
        let cursor = edges.first().unwrap()["cursor"].as_str().unwrap();
        before = format!(r#", before: "{cursor}""#);
    }
    (forward, backward)
}

#[tokio::test]
// One fixture, checked against every filter or kind in turn.
#[allow(clippy::too_many_lines)]
async fn the_device_list_pages_both_ways_and_applies_every_filter() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let ids: Vec<String> = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(t(1), "10.0.0.1", 1),
                ack(t(1), "10.0.0.2", 2),
                ack(t(50), "10.0.0.2", 2),
                ack(t(20), "10.0.0.3", 3),
                ack(t(1), "192.168.1.4", 4),
                ack(t(1), "10.0.0.5", 5),
                // An address seen with no device is no device.
                activity(t(2), t(3), "10.0.0.21"),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], t(60));
        apply_all(&store);
        (1..=5).map(|n| device_of_mac(&store, n)).collect()
    };
    data(
        &schema,
        &format!(
            r#"mutation {{ setDaiDeviceStates(customerId: "{CUSTOMER}", deviceIds: ["{}"], verdict: CONFIRMED) }}"#,
            ids[4]
        ),
    )
    .await;
    data(
        &schema,
        &format!(
            r#"mutation {{ setDaiDeviceStates(customerId: "{CUSTOMER}", deviceIds: ["{}"], activity: HIDDEN) }}"#,
            ids[2]
        ),
    )
    .await;
    let now = t(55);
    let mut sorted = ids.clone();
    sorted.sort_unstable();

    let (forward, backward) =
        page_both_ways(&schema, |page| devices("", page), "daiDevices", 2, 5, now).await;
    let expected: Vec<Value> = sorted.iter().map(|id| json!(id)).collect();
    let ids_of = |nodes: &[Value]| -> Vec<Value> {
        nodes.iter().map(|node| node["deviceId"].clone()).collect()
    };
    assert_eq!(ids_of(&forward), expected);
    assert_eq!(ids_of(&backward), expected);

    // A device with a binding in effect now lists it; one without lists its
    // latest binding.
    let node = |id: &str| forward.iter().find(|node| node["deviceId"] == id).unwrap();
    assert_eq!(node(&ids[1])["currentIps"][0]["ip"], json!("10.0.0.2"));
    assert_eq!(node(&ids[1])["currentIps"][0]["site"], json!(site));
    assert_eq!(node(&ids[1])["latestBinding"], Value::Null);
    assert_eq!(node(&ids[0])["currentIps"], json!([]));
    assert_eq!(
        node(&ids[0])["latestBinding"],
        json!({
            "site": site, "ip": "10.0.0.1", "start": rfc3339(t(1)),
            "end": rfc3339(t(11)), "endEstimated": true,
        })
    );
    assert_eq!(node(&ids[0])["verdict"], json!("OBSERVED"));
    assert_eq!(node(&ids[0])["activity"], json!("ACTIVE"));
    assert_eq!(node(&ids[0])["firstSeen"], json!(rfc3339(t(1))));

    for (filter, expected) in [
        (format!(r#"sites: ["{site}"]"#), sorted.clone()),
        (r#"sites: ["nosuchst"]"#.to_string(), vec![]),
        ("verdicts: [CONFIRMED]".to_string(), vec![ids[4].clone()]),
        ("verdicts: [OBSERVED], activities: [ACTIVE]".to_string(), {
            let mut ids = vec![ids[0].clone(), ids[1].clone(), ids[3].clone()];
            ids.sort_unstable();
            ids
        }),
        ("activities: [HIDDEN]".to_string(), vec![ids[2].clone()]),
        (
            r#"network: "192.168.0.0/16""#.to_string(),
            vec![ids[3].clone()],
        ),
        (
            format!(
                r#"seen: {{ from: "{}", to: "{}" }}"#,
                rfc3339(t(15)),
                rfc3339(t(25))
            ),
            {
                let mut ids = vec![ids[1].clone(), ids[2].clone()];
                ids.sort_unstable();
                ids
            },
        ),
    ] {
        let value = data_at(&schema, &devices(&filter, ""), now).await;
        assert_eq!(
            listed(&value, "daiDevices", "deviceId"),
            expected.iter().map(|id| json!(id)).collect::<Vec<_>>(),
            "{filter}"
        );
        assert_eq!(
            value["daiDevices"]["totalCount"],
            json!(expected.len().to_string()),
            "{filter}"
        );
    }

    let error = refused(&schema, &devices(r#"network: "10.0.0.0/33""#, "")).await;
    assert!(error.message.contains("network"), "{}", error.message);
}

#[tokio::test]
async fn ip_device_rows_are_addresses_seen_unbound_in_the_last_30_days() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(t(1), "10.0.0.1", 1),
                ack(t(1), "10.0.0.7", 7),
                // Bound at its last seen time.
                activity(t(2), t(3), "10.0.0.1"),
                activity(t(2), t(3), "10.0.0.21"),
                activity(t(5), t(6), "10.0.0.22"),
                activity(t(5), t(6), "192.168.1.22"),
                // Last seen after the binding ended.
                activity(t(10), t(14), "10.0.0.7"),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease, Kind::IpActivity], t(60));
        apply_all(&store);
    }
    let now = t(55);
    let row = |addr: &str, first: i64, last: i64| json!({ "site": site, "ip": addr, "firstSeen": rfc3339(first), "lastSeen": rfc3339(last) });
    let all = vec![
        row("10.0.0.7", t(10), t(14)),
        row("10.0.0.21", t(2), t(3)),
        row("10.0.0.22", t(5), t(6)),
        row("192.168.1.22", t(5), t(6)),
    ];

    let (forward, backward) = page_both_ways(
        &schema,
        |page| ip_devices("", page),
        "daiIpOnlyDevices",
        3,
        4,
        now,
    )
    .await;
    assert_eq!(forward, all);
    assert_eq!(backward, all);

    for (filter, expected) in [
        (r#"network: "10.0.0.0/8""#.to_string(), all[..3].to_vec()),
        (
            format!(
                r#"seen: {{ from: "{}", to: "{}" }}"#,
                rfc3339(t(4)),
                rfc3339(t(5))
            ),
            all[2..].to_vec(),
        ),
        (format!(r#"sites: ["{site}"]"#), all.clone()),
        (r#"sites: ["nosuchst"]"#.to_string(), vec![]),
    ] {
        let value = data_at(&schema, &ip_devices(&filter, ""), now).await;
        assert_eq!(
            nodes(&value, "daiIpOnlyDevices"),
            expected.iter().collect::<Vec<_>>(),
            "{filter}"
        );
        assert_eq!(
            value["daiIpOnlyDevices"]["totalCount"],
            json!(expected.len().to_string())
        );
    }

    // They are not devices.
    let value = data_at(&schema, &devices("", ""), now).await;
    assert_eq!(value["daiDevices"]["totalCount"], json!("2"));

    // Last seen more than 30 days ago.
    let value = data_at(&schema, &ip_devices("", ""), t(6) + 30 * DAY + MINUTE).await;
    assert_eq!(nodes(&value, "daiIpOnlyDevices"), vec![&all[0]],);
}

fn detail(device: &str) -> String {
    format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
            requestedId deviceId aliasFollowed
            identifiers {{ kind value }}
            names {{ value source }} representativeName
            assetId memo version
            ipHistory {{ site ip start }}
            services {{ port protocol removed notSeen lastSeen }}
            aliases {{ deviceId reason }}
        }} }}"#
    )
}

#[tokio::test]
async fn the_detail_follows_an_old_id_and_marks_services_not_seen() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let (first, second) = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(t(1), "10.0.0.1", 1, "desk-01"),
                ack(t(1), "10.0.0.2", 2),
                service(t(2), "10.0.0.1", 22),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], t(60));
        apply_all(&store);
        (device_of_mac(&store, 1), device_of_mac(&store, 2))
    };

    let value = data_at(&schema, &detail(&first), t(55)).await;
    let device = &value["daiDevice"];
    assert_eq!(device["requestedId"], json!(first));
    assert_eq!(device["deviceId"], json!(first));
    assert_eq!(device["aliasFollowed"], json!(false));
    assert_eq!(
        device["identifiers"],
        json!([{ "kind": "MAC", "value": mac_text(1) }])
    );
    assert_eq!(
        device["names"],
        json!([{ "value": "desk-01", "source": "DHCP" }])
    );
    assert_eq!(device["representativeName"], json!("desk-01"));
    assert_eq!(
        device["ipHistory"],
        json!([{ "site": site, "ip": "10.0.0.1", "start": rfc3339(t(1)) }])
    );
    assert_eq!(
        device["services"],
        json!([{ "port": 22, "protocol": 6, "removed": false, "notSeen": false, "lastSeen": rfc3339(t(2)) }])
    );
    // Unseen for more than 30 days.
    let value = data_at(&schema, &detail(&first), t(2) + 30 * DAY + MINUTE).await;
    assert_eq!(value["daiDevice"]["services"][0]["notSeen"], json!(true));

    // An old id returns the current device.
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{first}", others: ["{second}"]) }}"#
        ),
    )
    .await;
    let value = data_at(&schema, &detail(&second), t(55)).await;
    let device = &value["daiDevice"];
    assert_eq!(device["requestedId"], json!(second));
    assert_eq!(device["deviceId"], json!(first));
    assert_eq!(device["aliasFollowed"], json!(true));
    assert_eq!(
        device["aliases"],
        json!([{ "deviceId": second, "reason": "MERGED" }])
    );

    // An unknown id is no device; text that is no id is refused.
    let value = data_at(
        &schema,
        &detail("00000000-0000-4000-8000-000000000000"),
        t(55),
    )
    .await;
    assert_eq!(value, json!({ "daiDevice": null }));
    let error = refused(&schema, &detail("desk-01")).await;
    assert!(error.message.contains("desk-01"), "{}", error.message);
}

#[tokio::test]
async fn changes_are_those_of_the_device_itself_in_version_order() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let (first, second) = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(agent.at(1), "10.0.0.1", 1),
                ack(agent.at(1), "10.0.0.2", 2),
                // The later of the changes of the first device by time, but
                // not by version.
                named_ack(agent.at(50), "10.0.0.1", 1, "desk-01"),
                named_ack(agent.at(50), "10.0.0.2", 2, "desk-02"),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
        apply_all(&store);
        (device_of_mac(&store, 1), device_of_mac(&store, 2))
    };
    let query = |device: &str| {
        format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
                version changes {{ version kind relatedDeviceId time source observationKind }}
            }} }}"#
        )
    };
    let before = data_at(&schema, &query(&first), agent.at(55)).await;
    let absorbed = data_at(&schema, &query(&second), agent.at(55)).await;
    assert!(
        absorbed["daiDevice"]["changes"].as_array().unwrap().len() > 1,
        "{absorbed}"
    );
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{first}", others: ["{second}"]) }}"#
        ),
    )
    .await;

    // An old id gives the same as the current one.
    for asked in [&first, &second] {
        let value = data_at(&schema, &query(asked), agent.at(55)).await;
        let device = &value["daiDevice"];
        let changes = device["changes"].as_array().unwrap();
        let (merge, kept) = changes.split_last().unwrap();
        assert_eq!(kept, before["daiDevice"]["changes"].as_array().unwrap());
        assert_eq!(merge["kind"], "MERGED");
        assert_eq!(merge["source"], "OPERATOR");
        assert_eq!(merge["version"], device["version"]);
        let versions: Vec<u64> = changes
            .iter()
            .map(|change| change["version"].as_str().unwrap().parse().unwrap())
            .collect();
        assert!(versions.is_sorted(), "{versions:?}");
        let time = |change: &Value| -> jiff::Timestamp {
            change["time"].as_str().unwrap().parse().unwrap()
        };
        assert!(time(merge) < time(kept.last().unwrap()), "{value}");
    }
}

fn search(text: &str) -> String {
    format!(
        r#"{{ daiSearch(customerId: "{CUSTOMER}", text: {text:?}) {{
            truncated
            matches {{ matched target {{
                __typename
                ... on DaiSearchDevice {{ deviceId }}
                ... on DaiSearchIpDevice {{ site ip lastSeen }}
            }} }}
        }} }}"#
    )
}

fn device_match(matched: &str, device: &str) -> Value {
    json!({ "matched": matched, "target": { "__typename": "DaiSearchDevice", "deviceId": device } })
}

#[tokio::test]
async fn search_finds_by_each_kind_and_truncates_beyond_100() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let (named, lettered, merged_away, asset) = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(t(1), "10.0.0.1", 1, "Printer-Lobby"),
                ack(t(1), "10.0.0.2", 0xab),
                ack(t(1), "10.0.0.3", 3),
                activity(t(2), t(3), "10.0.0.21"),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease, Kind::IpActivity], t(60));
        apply_all(&store);
        store
            .import_dai_devices(
                CUSTOMER,
                &[DaiImportRow {
                    asset_id: "ASSET-77".to_string(),
                    macs: vec![mac(77)],
                    ..DaiImportRow::default()
                }],
            )
            .unwrap();
        (
            device_of_mac(&store, 1),
            device_of_mac(&store, 0xab),
            device_of_mac(&store, 3),
            device_of_mac(&store, 77),
        )
    };
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{lettered}", others: ["{merged_away}"]) }}"#
        ),
    )
    .await;
    let now = t(55);
    let found = |value: &Value| value["daiSearch"]["matches"].clone();

    for (text, expected) in [
        ("10.0.0.1", vec![device_match("IP", &named)]),
        ("02:00:00:00:00:ab", vec![device_match("MAC", &lettered)]),
        ("02:00:00:00:00:AB", vec![device_match("MAC", &lettered)]),
        ("02-00-00-00-00-Ab", vec![device_match("MAC", &lettered)]),
        ("0200.0000.00AB", vec![device_match("MAC", &lettered)]),
        ("ASSET-77", vec![device_match("ASSET_ID", &asset)]),
        ("printer-lob", vec![device_match("NAME", &named)]),
        ("LOBBY", vec![device_match("NAME", &named)]),
        (named.as_str(), vec![device_match("DEVICE_ID", &named)]),
        (
            merged_away.as_str(),
            vec![device_match("OLD_DEVICE_ID", &lettered)],
        ),
        (
            "10.0.0.21",
            vec![json!({ "matched": "IP", "target": {
                "__typename": "DaiSearchIpDevice", "site": site, "ip": "10.0.0.21",
                "lastSeen": rfc3339(t(3)),
            } })],
        ),
    ] {
        let value = data_at(&schema, &search(text), now).await;
        assert_eq!(found(&value), json!(expected), "{text}");
        assert_eq!(value["daiSearch"]["truncated"], json!(false), "{text}");
    }

    // More than 100 matches.
    let rows: Vec<DaiImportRow> = (0..101)
        .map(|n| DaiImportRow {
            asset_id: format!("BULK-{n}"),
            name: Some(format!("bulk-{n}")),
            ..DaiImportRow::default()
        })
        .collect();
    schema.store().import_dai_devices(CUSTOMER, &rows).unwrap();
    let value = data_at(&schema, &search("bulk"), now).await;
    assert_eq!(found(&value).as_array().unwrap().len(), 100);
    assert_eq!(value["daiSearch"]["truncated"], json!(true));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn detail_exposes_fingerprints_attributes_and_each_name_source() {
    use review_protocol::types::{
        DaiDhcpClientMsg, DaiDnsNameSource, DaiLocalNameSource, DaiObservationBody as Body,
    };

    use super::{Seen, ip, rfc3339};

    let schema = TestSchema::new().await;
    let (initial_agent, site) = collecting(&schema);
    let (agent, t, device) = {
        let store = schema.store();
        let settings = store.dai_settings(CUSTOMER).unwrap();
        store
            .set_dai_settings(
                CUSTOMER,
                settings.revision,
                &review_database::DaiSettingsUpdate {
                    device_account_identification: true,
                    observation_kinds: vec![
                        Kind::DhcpFingerprint,
                        Kind::MdnsAdvert,
                        Kind::SynFingerprint,
                        Kind::SsdpAdvert,
                        Kind::NbnsLlmnrName,
                    ],
                    inactivity_multiplier: 2,
                    no_lease_inactivity_secs: 3600,
                    evidence_aging_secs: 86_400,
                    kerberos_preauth_realms: vec![],
                    coverage_alert_percent: None,
                    history_retention_days: None,
                    host_kinds: None,
                },
            )
            .unwrap();
        // Start a slot after the new kind was enabled.
        let mut agent = super::Agent::start(&store, &initial_agent.sensor, CUSTOMER);
        let t = agent.at(2);
        let addr = ip("10.0.0.1");
        let mut observations = vec![named_ack(agent.at(1), "10.0.0.1", 1, "dhcp-host")];
        let bodies = vec![
            Body::DhcpFingerprint {
                mac: [2, 0, 0, 0, 0, 1],
                msg: DaiDhcpClientMsg::Request,
                param_req_list: vec![55, 1, 255],
                class_id: vec![0, 171, 255],
                client_id_type: Some(1),
                client_arch: vec![9, 0, 65535],
                lease_secs: Some(300),
                htype: 1,
                hops: 2,
                flags: 32768,
                sname: "boot-server".into(),
                file: "boot.img".into(),
                ip_ttl: Some(64),
                renewing: true,
            },
            Body::MdnsAdvert {
                ip: addr,
                host: "mdns-host".into(),
                services: vec!["_http._tcp".into()],
                txt: vec!["model=printer".into()],
            },
            Body::SynFingerprint {
                ip: addr,
                mac: Some([2, 0, 0, 0, 0, 1]),
                ip_ttl: 64,
                df: true,
                tcp_flags: 2,
                window: 65535,
                window_scale: Some(7),
                mss: Some(1460),
                options: vec![2, 4, 1, 3],
            },
            Body::SsdpAdvert {
                ip: addr,
                kind: "upnp:rootdevice".into(),
                usn: "uuid:printer".into(),
                server: "printer/1".into(),
            },
            Body::DnsName {
                ip: addr,
                name: "query-host".into(),
                source: DaiDnsNameSource::Query,
            },
            Body::DnsName {
                ip: addr,
                name: "canonical-host".into(),
                source: DaiDnsNameSource::Canonical,
            },
            Body::DnsName {
                ip: addr,
                name: "ptr-host".into(),
                source: DaiDnsNameSource::Ptr,
            },
            Body::NbnsLlmnrName {
                ip: addr,
                name: "nbns-host".into(),
                source: DaiLocalNameSource::Nbns,
                suffix: Some(0),
                unit_id: None,
            },
            Body::NbnsLlmnrName {
                ip: addr,
                name: "llmnr-host".into(),
                source: DaiLocalNameSource::Llmnr,
                suffix: None,
                unit_id: None,
            },
        ];
        observations.extend(bodies.into_iter().map(|body| Seen {
            first: t,
            last: t,
            body,
        }));
        agent.send(&store, observations);
        agent.reach(
            &store,
            &[
                Kind::DhcpLease,
                Kind::DhcpFingerprint,
                Kind::MdnsAdvert,
                Kind::SynFingerprint,
                Kind::SsdpAdvert,
                Kind::DnsName,
                Kind::NbnsLlmnrName,
            ],
            agent.at(60),
        );
        apply_all(&store);
        let device = device_of_mac(&store, 1);
        store
            .import_dai_devices(
                CUSTOMER,
                &[DaiImportRow {
                    asset_id: "printer".into(),
                    macs: vec![mac(1)],
                    name: Some("operator-host".into()),
                    ..DaiImportRow::default()
                }],
            )
            .unwrap();
        (agent, t, device)
    };
    let value = data_at(&schema, &format!(r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
        names {{ value source }}
        dhcpFingerprints {{ mac msg paramReqList classId clientIdType clientArch leaseSecs htype hops flags sname file ipTtl renewing firstSeen lastSeen }}
        observedAttributes {{ __typename
            ... on DaiMdnsAttribute {{ site ip firstSeen lastSeen host services txt }}
            ... on DaiSynFingerprintAttribute {{ site ip firstSeen lastSeen mac ipTtl df tcpFlags window windowScale mss options }}
            ... on DaiSsdpAttribute {{ site ip firstSeen lastSeen kind usn server }}
        }}
    }} }}"#), agent.at(55)).await;
    let detail = &value["daiDevice"];
    assert_eq!(
        detail["dhcpFingerprints"],
        json!([{
            "mac": mac_text(1), "msg": "REQUEST", "paramReqList": [55,1,255], "classId": "00abff", "clientIdType": 1,
            "clientArch": [9,0,65535], "leaseSecs": "300", "htype": 1, "hops": 2, "flags": 32768, "sname": "boot-server", "file": "boot.img", "ipTtl": 64, "renewing": true,
            "firstSeen": rfc3339(t), "lastSeen": rfc3339(t)
        }])
    );
    let attributes = detail["observedAttributes"].as_array().unwrap();
    assert_eq!(attributes.len(), 3);
    for row in attributes {
        assert_eq!(row["site"], site);
        assert_eq!(row["ip"], "10.0.0.1");
        assert_eq!(row["firstSeen"], rfc3339(t));
        assert_eq!(row["lastSeen"], rfc3339(t));
        match row["__typename"].as_str().unwrap() {
            "DaiMdnsAttribute" => {
                assert_eq!(row["host"], "mdns-host");
                assert_eq!(row["services"], json!(["_http._tcp"]));
                assert_eq!(row["txt"], json!(["model=printer"]));
            }
            "DaiSynFingerprintAttribute" => {
                assert_eq!(row["mac"], mac_text(1));
                assert_eq!(row["ipTtl"], 64);
                assert_eq!(row["df"], true);
                assert_eq!(row["tcpFlags"], 2);
                assert_eq!(row["window"], 65535);
                assert_eq!(row["windowScale"], 7);
                assert_eq!(row["mss"], 1460);
                assert_eq!(row["options"], json!([2, 4, 1, 3]));
            }
            "DaiSsdpAttribute" => {
                assert_eq!(row["kind"], "upnp:rootdevice");
                assert_eq!(row["usn"], "uuid:printer");
                assert_eq!(row["server"], "printer/1");
            }
            other => panic!("unexpected attribute {other}"),
        }
    }
    for (value, source) in [
        ("query-host", "DNS_QUERY"),
        ("canonical-host", "DNS_CANONICAL"),
        ("ptr-host", "DNS_PTR"),
        ("nbns-host", "NBNS"),
        ("llmnr-host", "LLMNR"),
        ("mdns-host", "MDNS"),
        ("dhcp-host", "DHCP"),
        ("operator-host", "OPERATOR"),
    ] {
        assert!(
            detail["names"]
                .as_array()
                .unwrap()
                .contains(&json!({"value": value, "source": source})),
            "{detail}"
        );
    }
}
