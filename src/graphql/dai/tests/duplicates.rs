//! The duplicate candidates: the pairs with what their devices share, and
//! their dismissal.

use std::collections::BTreeSet;

use bincode::Options;
use review_database::{
    DaiDuplicateCandidateState as State, DaiDuplicateEvidence as Evidence, DaiImportOutcome,
    DaiImportRow, Store,
};
use review_protocol::types::{
    DaiLocalNameSource, DaiObservationBody as Body, DaiObservationKind as Kind,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::devices::{collecting, device_of_mac};
use super::fingerprints::dhcp;
use super::ipv6::{neighbor, reply};
use super::{
    CUSTOMER, HOUR, MINUTE, OTHER, REALM, Seen, ack, apply_all, code, data, data_at, edited, ip,
    mac, mac_text, named_ack, refused, rfc3339, run_as, wall_clock,
};
use crate::graphql::{Role, TestSchema};

const UNKNOWN: &str = "UNKNOWN_DAI_DUPLICATE_CANDIDATE";
/// A well-formed device id of no device.
const NO_SUCH_DEVICE: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";
const PAIR: &str = "evidence firstRaised state dismissedAt seenTogether \
    first { device { deviceId name currentAddresses { site ip } } identifiers { kind value } } \
    second { device { deviceId name currentAddresses { site ip } } identifiers { kind value } } \
    sharedNames { first { value source lastSeen } second { value source lastSeen } } \
    sharedDhcpFingerprints { paramReqList classId }";

fn candidates(args: &str) -> String {
    format!(
        r#"{{ daiDuplicateCandidates(customerId: "{CUSTOMER}"{args}) {{
            totalCount pageInfo {{ hasPreviousPage hasNextPage }} edges {{ cursor node {{ {PAIR} }} }}
        }} }}"#
    )
}

fn dismiss(ids: &[&str]) -> String {
    format!(
        r#"mutation {{ dismissDaiDuplicateCandidate(customerId: "{CUSTOMER}", deviceIds: {}) }}"#,
        json!(ids)
    )
}

/// Returns the pairs `args` lists at `now`, asserting that the total is
/// their number.
async fn listed(schema: &TestSchema, args: &str, now: i64) -> Vec<Value> {
    let value = data_at(schema, &candidates(args), now).await;
    let connection = &value["daiDuplicateCandidates"];
    let edges = connection["edges"].as_array().unwrap();
    assert_eq!(connection["totalCount"], edges.len().to_string());
    edges.iter().map(|edge| edge["node"].clone()).collect()
}

/// Returns the ids of the devices of `pair`.
fn ids(pair: &Value) -> [String; 2] {
    ["first", "second"].map(|side| {
        let id = &pair[side]["device"]["deviceId"];
        id.as_str().unwrap().to_string()
    })
}

fn sorted(a: &str, b: &str) -> [String; 2] {
    let mut pair = [a.to_string(), b.to_string()];
    pair.sort_unstable();
    pair
}

/// Imports a device of `customer` with the asset id `asset` and no name, and
/// returns its id.
fn import(store: &Store, customer: u32, asset: &str) -> String {
    let outcome = store
        .import_dai_devices(
            customer,
            &[DaiImportRow {
                asset_id: asset.to_string(),
                ..DaiImportRow::default()
            }],
        )
        .unwrap();
    match outcome.first().unwrap() {
        DaiImportOutcome::Created { device } => device.to_string(),
        other => panic!("a new asset id creates a device: {other:?}"),
    }
}

/// A stored pair of [`CUSTOMER`]: its devices, first raised time and time of
/// dismissal.
type Stored<'a> = (&'a str, &'a str, i64, Option<i64>);

/// Stores `pairs` as searches and dismissals leave them, whatever their
/// devices have in common.
async fn store_pairs(schema: TestSchema, pairs: &[Stored<'_>]) -> TestSchema {
    store_pairs_with_evidence(schema, pairs, &[Evidence::SameName]).await
}

async fn store_pairs_with_evidence(
    schema: TestSchema,
    pairs: &[Stored<'_>],
    evidence: &[Evidence],
) -> TestSchema {
    edited(schema, |db| {
        let family = db.cf_handle("dai duplicate candidates").unwrap();
        for (a, b, first_raised, dismissed_at) in pairs {
            let mut key = CUSTOMER.to_be_bytes().to_vec();
            for id in sorted(a, b) {
                key.extend_from_slice(id.parse::<Uuid>().unwrap().as_bytes());
            }
            let state = if dismissed_at.is_some() {
                State::Dismissed
            } else {
                State::Open
            };
            let row = (
                evidence.iter().copied().collect::<BTreeSet<_>>(),
                *first_raised,
                state,
                *dismissed_at,
            );
            let value = bincode::DefaultOptions::new().serialize(&row).unwrap();
            db.put_cf(family, key, value).unwrap();
        }
    })
    .await
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture, checked field by field on both sides of two pairs.
async fn a_pair_has_what_its_devices_share_and_how_they_differ() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let now = t(55);
    let nbns = |addr: &str, name: &str| Body::NbnsLlmnrName {
        ip: ip(addr),
        name: name.to_string(),
        source: DaiLocalNameSource::Nbns,
        suffix: Some(0),
        unit_id: None,
    };
    assert_eq!(listed(&schema, "", now).await, Vec::<Value>::new());
    let [laptop, dock, printer, new_printer] = {
        let store = schema.store();
        let mut seen = vec![
            // Together, and the first one again later.
            named_ack(t(1), "10.0.0.1", 1, "Laptop"),
            named_ack(t(1), "10.0.0.2", 2, "LAPTOP"),
            named_ack(t(50), "10.0.0.1", 1, "Laptop"),
            // One after the other.
            named_ack(t(1), "10.0.0.3", 3, "printer"),
            named_ack(t(20), "10.0.0.4", 4, "printer"),
            // A name of its own.
            named_ack(t(1), "10.0.0.5", 5, "desk"),
        ];
        seen.extend(
            [
                Body::MdnsAdvert {
                    ip: ip("10.0.0.2"),
                    host: "laptop.local".to_string(),
                    services: Vec::new(),
                    txt: Vec::new(),
                },
                nbns("10.0.0.1", "OFFICE"),
                nbns("10.0.0.2", "office"),
                dhcp(1, &[1, 3, 6, 15], b"MSFT 5.0"),
                dhcp(2, &[1, 3, 6, 15], b"MSFT 5.0"),
                dhcp(3, &[1, 3], b""),
            ]
            .map(|body| Seen {
                first: t(2),
                last: t(2),
                body,
            }),
        );
        agent.send(&store, seen);
        agent.reach(
            &store,
            &[
                Kind::DhcpLease,
                Kind::MdnsAdvert,
                Kind::NbnsLlmnrName,
                Kind::DhcpFingerprint,
            ],
            t(60),
        );
        apply_all(&store);
        store
            .import_dai_devices(
                CUSTOMER,
                &[DaiImportRow {
                    asset_id: "PRN-3".to_string(),
                    macs: vec![mac(3)],
                    machine_account: Some(format!("PRN3$@{REALM}")),
                    ..DaiImportRow::default()
                }],
            )
            .unwrap();
        store.find_dai_duplicate_candidates(CUSTOMER, now).unwrap();
        [1, 2, 3, 4].map(|n| device_of_mac(&store, n))
    };

    let pairs = listed(&schema, "", now).await;
    let mut expected = [sorted(&laptop, &dock), sorted(&printer, &new_printer)];
    // Found by one search, so in the order of the ids.
    expected.sort_unstable();
    assert_eq!(pairs.iter().map(ids).collect::<Vec<_>>(), expected);

    let name = |value: &str, source: &str, last_seen: i64| json!({ "value": value, "source": source, "lastSeen": rfc3339(last_seen) });
    // Gives each side of a pair of `a` and `b` its own of the two values.
    let sides = |a: &str, b: &str, of_a: Value, of_b: Value| {
        if a < b {
            json!({ "first": of_a, "second": of_b })
        } else {
            json!({ "first": of_b, "second": of_a })
        }
    };
    let pair_of = |id: &str| {
        let found = pairs.iter().find(|pair| ids(pair).iter().any(|i| i == id));
        found.unwrap()
    };

    let pair = pair_of(&laptop);
    assert_eq!(pair["evidence"], json!(["SAME_NAME", "SAME_FINGERPRINT"]));
    assert_eq!(pair["firstRaised"], rfc3339(now));
    assert_eq!(pair["state"], "OPEN");
    assert_eq!(pair["dismissedAt"], Value::Null);
    assert_eq!(pair["seenTogether"], true);
    assert_eq!(
        pair["sharedDhcpFingerprints"],
        json!([{ "paramReqList": [1, 3, 6, 15], "classId": "MSFT 5.0" }])
    );
    let shared = pair["sharedNames"].as_array().unwrap();
    assert_eq!(shared.len(), 2);
    let expected = [
        sides(
            &laptop,
            &dock,
            json!([name("Laptop", "DHCP", t(50))]),
            json!([
                name("LAPTOP", "DHCP", t(1)),
                name("laptop.local", "MDNS", t(2))
            ]),
        ),
        sides(
            &laptop,
            &dock,
            json!([name("OFFICE", "NBNS", t(2))]),
            json!([name("office", "NBNS", t(2))]),
        ),
    ];
    for (shared, expected) in shared.iter().zip(expected) {
        for side in ["first", "second"] {
            let mut names = shared[side].as_array().unwrap().clone();
            names.sort_unstable_by_key(|name| name["source"].to_string());
            assert_eq!(json!(names), expected[side]);
        }
    }
    let expected = sides(
        &laptop,
        &dock,
        json!({
            "device": { "deviceId": laptop, "name": "Laptop",
                "currentAddresses": [{ "site": site, "ip": "10.0.0.1" }] },
            "identifiers": [{ "kind": "MAC", "value": mac_text(1) }],
        }),
        json!({
            "device": { "deviceId": dock, "name": "LAPTOP", "currentAddresses": [] },
            "identifiers": [{ "kind": "MAC", "value": mac_text(2) }],
        }),
    );
    assert_eq!(pair["first"], expected["first"]);
    assert_eq!(pair["second"], expected["second"]);

    let pair = pair_of(&printer);
    assert_eq!(pair["evidence"], json!(["SAME_NAME"]));
    assert_eq!(pair["seenTogether"], false);
    assert_eq!(pair["sharedDhcpFingerprints"], json!([]));
    assert_eq!(
        pair["sharedNames"],
        json!([sides(
            &printer,
            &new_printer,
            json!([name("printer", "DHCP", t(1))]),
            json!([name("printer", "DHCP", t(20))]),
        )])
    );
    let of_printer = [&pair["first"], &pair["second"]]
        .into_iter()
        .find(|device| device["device"]["deviceId"] == *printer);
    let mut identifiers = of_printer.unwrap()["identifiers"]
        .as_array()
        .unwrap()
        .clone();
    identifiers.sort_unstable_by_key(|identifier| identifier["kind"].to_string());
    assert_eq!(
        json!(identifiers),
        json!([
            { "kind": "MAC", "value": mac_text(3) },
            { "kind": "MACHINE_ACCOUNT", "value": format!("PRN3$@{REALM}") },
            { "kind": "OPERATOR_ASSET_ID", "value": "PRN-3" },
        ])
    );

    // Being seen together is of the 30 days up to the request.
    let later = listed(&schema, "", now + 31 * super::DAY).await;
    assert!(later.iter().all(|pair| pair["seenTogether"] == false));
}

#[tokio::test]
async fn leases_of_one_client_make_a_pair_without_a_shared_name_that_can_be_dismissed() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let now = agent.at(20);
    let [holder, other] = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(agent.at(0), "10.0.0.1", 1),
                // The lease is of the first device, and the second one uses its
                // address.
                reply(agent.at(1), "fd00::1", 1, Some(1)),
                neighbor(agent.at(2), "fd00::1", 2),
                neighbor(agent.at(7), "fd00::1", 2),
            ],
        );
        apply_all(&store);
        store.find_dai_duplicate_candidates(CUSTOMER, now).unwrap();
        [1, 2].map(|n| device_of_mac(&store, n))
    };
    let pairs = listed(&schema, "", now).await;
    let [pair] = pairs.as_slice() else {
        panic!("one pair: {pairs:?}");
    };
    assert_eq!(ids(pair), sorted(&holder, &other));
    assert_eq!(pair["evidence"], json!(["SAME_DHCPV6_LEASE"]));
    assert_eq!(pair["sharedNames"], json!([]));
    assert_eq!(pair["state"], "OPEN");

    assert_eq!(
        data_at(&schema, &dismiss(&[&holder, &other]), now).await,
        json!({ "dismissDaiDuplicateCandidate": true })
    );
    assert_eq!(listed(&schema, "", now).await, Vec::<Value>::new());
    let dismissed = listed(&schema, ", includeDismissed: true", now).await;
    assert_eq!(dismissed[0]["state"], "DISMISSED");
    assert_eq!(dismissed[0]["evidence"], json!(["SAME_DHCPV6_LEASE"]));
}

#[tokio::test]
async fn a_pair_is_listed_also_with_nothing_in_common_and_without_a_device() {
    let schema = TestSchema::new().await;
    let now = wall_clock();
    let [a, b] = ["a", "b"].map(|asset| import(&schema.store(), CUSTOMER, asset));
    let schema = store_pairs(schema, &[(&a, &b, now - HOUR, None)]).await;
    let [first, second] = sorted(&a, &b);
    let side = |id: &str, addresses: Value, held: bool| {
        let asset = if *id == *a { "a" } else { "b" };
        let identifiers = if held {
            json!([{ "kind": "OPERATOR_ASSET_ID", "value": asset }])
        } else {
            json!([])
        };
        json!({
            "device": { "deviceId": id, "name": null, "currentAddresses": addresses },
            "identifiers": identifiers,
        })
    };
    let mut expected = json!({
        "evidence": ["SAME_NAME"], "firstRaised": rfc3339(now - HOUR),
        "state": "OPEN", "dismissedAt": null, "seenTogether": false,
        "first": side(&first, json!([]), true), "second": side(&second, json!([]), true),
        "sharedNames": [], "sharedDhcpFingerprints": [],
    });
    assert_eq!(listed(&schema, "", now).await, [expected.clone()]);

    let gone: Uuid = second.parse().unwrap();
    let schema = edited(schema, |db| {
        let devices = db.cf_handle("dai devices").unwrap();
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.extend_from_slice(gone.as_bytes());
        assert!(db.get_cf(devices, &key).unwrap().is_some());
        db.delete_cf(devices, &key).unwrap();
    })
    .await;
    expected["second"] = side(&second, Value::Null, false);
    assert_eq!(listed(&schema, "", now).await, [expected]);
}

/// Returns the devices of every pair `args` lists at `now`, read `size` at a
/// time, asserting `total` on every page.
async fn paged(
    schema: &TestSchema,
    args: &str,
    size: usize,
    total: usize,
    now: i64,
) -> Vec<[String; 2]> {
    let mut pairs = Vec::new();
    let mut after = String::new();
    loop {
        let query = candidates(&format!("{args}, first: {size}{after}"));
        let value = data_at(schema, &query, now).await;
        let connection = &value["daiDuplicateCandidates"];
        assert_eq!(connection["totalCount"], total.to_string());
        assert_eq!(connection["pageInfo"]["hasPreviousPage"], !after.is_empty());
        let edges = connection["edges"].as_array().unwrap();
        pairs.extend(edges.iter().map(|edge| ids(&edge["node"])));
        if connection["pageInfo"]["hasNextPage"] == false {
            return pairs;
        }
        after = format!(", after: {}", edges.last().unwrap()["cursor"]);
    }
}

#[tokio::test]
async fn pages_give_every_pair_once_latest_first_then_by_the_ids() {
    let schema = TestSchema::new().await;
    let now = wall_clock();
    let mut devices = ["a", "b", "c", "d"].map(|asset| import(&schema.store(), CUSTOMER, asset));
    devices.sort_unstable();
    let [a, b, c, d] = &devices;
    let raised = now - HOUR;
    let schema = store_pairs(
        schema,
        &[
            (a, b, raised - 1, None),
            (a, c, raised, None),
            (a, d, raised, None),
            (b, c, raised, Some(raised + MINUTE)),
            (b, d, raised, None),
            (c, d, raised + 1, None),
        ],
    )
    .await;
    let pair = |a: &String, b: &String| [a.clone(), b.clone()];
    let all = [
        pair(c, d),
        pair(a, c),
        pair(a, d),
        pair(b, c),
        pair(b, d),
        pair(a, b),
    ];
    let open: Vec<_> = all.iter().filter(|p| **p != all[3]).cloned().collect();
    for size in [1, 2, 4, 100] {
        for args in ["", ", includeDismissed: false"] {
            assert_eq!(paged(&schema, args, size, 5, now).await, open);
        }
        let args = ", includeDismissed: true";
        assert_eq!(paged(&schema, args, size, 6, now).await, all);
    }

    // The pair a page ended with is dismissed before the next page is read.
    let value = data_at(&schema, &candidates(", first: 2"), now).await;
    let cursor = value["daiDuplicateCandidates"]["edges"][1]["cursor"].clone();
    data(&schema, &dismiss(&[a, c])).await;
    let value = data_at(&schema, &candidates(&format!(", after: {cursor}")), now).await;
    let connection = &value["daiDuplicateCandidates"];
    assert_eq!(connection["totalCount"], "4");
    let edges = connection["edges"].as_array().unwrap();
    let rest: Vec<_> = edges.iter().map(|edge| ids(&edge["node"])).collect();
    assert_eq!(rest, open[2..]);

    for args in [
        ", first: 101",
        ", first: -1",
        // "not a cursor", "1/2" and "1/x/y".
        r#", after: "bm90IGEgY3Vyc29y""#,
        r#", after: "MS8y""#,
        r#", after: "MS94L3k""#,
    ] {
        refused(&schema, &candidates(args)).await;
    }
}

#[tokio::test]
async fn a_dismissed_pair_keeps_its_time_and_is_listed_only_when_asked_for() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let now = agent.at(55);
    let [a, b, old] = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(agent.at(1), "10.0.0.1", 1, "laptop"),
                named_ack(agent.at(1), "10.0.0.2", 2, "laptop"),
                ack(agent.at(1), "10.0.0.3", 3),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
        apply_all(&store);
        store.find_dai_duplicate_candidates(CUSTOMER, now).unwrap();
        [1, 2, 3].map(|n| device_of_mac(&store, n))
    };
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{a}", others: ["{old}"]) }}"#
        ),
    )
    .await;
    let [open] = listed(&schema, ", includeDismissed: true", now)
        .await
        .try_into()
        .unwrap();
    assert_eq!(ids(&open), sorted(&a, &b));

    // One device, twice and as its old and its current id.
    for ids in [[&a, &a], [&a, &old], [&old, &a], [&old, &old]] {
        let error = refused(&schema, &dismiss(&ids.map(String::as_str))).await;
        assert_eq!(code(&error).as_deref(), Some(UNKNOWN), "{error:?}");
    }
    assert_eq!(listed(&schema, "", now).await, std::slice::from_ref(&open));

    // By an old id, and then again in both orders.
    let mut dismissed = open;
    dismissed["state"] = json!("DISMISSED");
    dismissed["dismissedAt"] = json!(rfc3339(now));
    for (ids, at) in [([&b, &old], now), ([&a, &b], now + 1), ([&b, &a], now + 2)] {
        let query = dismiss(&ids.map(String::as_str));
        assert_eq!(
            data_at(&schema, &query, at).await,
            json!({ "dismissDaiDuplicateCandidate": true })
        );
        assert_eq!(listed(&schema, "", now).await, Vec::<Value>::new());
        assert_eq!(
            listed(&schema, ", includeDismissed: true", now).await,
            std::slice::from_ref(&dismissed)
        );
    }
}

#[tokio::test]
async fn a_refused_dismissal_changes_nothing() {
    let schema = TestSchema::new().await;
    let now = wall_clock();
    let [a, b, c] = ["a", "b", "c"].map(|asset| import(&schema.store(), CUSTOMER, asset));
    let [foreign, other] = ["a", "b"].map(|asset| import(&schema.store(), OTHER, asset));
    let schema = store_pairs(schema, &[(&a, &b, now, None)]).await;
    let stored = listed(&schema, ", includeDismissed: true", now).await;
    assert_eq!(stored.len(), 1);

    for ids in [
        [a.as_str(), c.as_str()],
        [&a, NO_SUCH_DEVICE],
        [NO_SUCH_DEVICE, &b],
        [NO_SUCH_DEVICE, NO_SUCH_DEVICE],
        [&a, &foreign],
        [&foreign, &other],
    ] {
        let error = refused(&schema, &dismiss(&ids)).await;
        assert_eq!(code(&error).as_deref(), Some(UNKNOWN), "{error:?}");
        assert_eq!(
            listed(&schema, ", includeDismissed: true", now).await,
            stored
        );
    }
    for ids in [
        vec![],
        vec![a.as_str()],
        vec![&a, &b, &c],
        vec![&a, &b, &b],
        vec![&a, "malformed"],
        vec!["", &b],
    ] {
        let error = refused(&schema, &dismiss(&ids)).await;
        assert_eq!(code(&error), None, "{error:?}");
        assert!(error.message.contains("deviceIds"), "{error:?}");
        assert!(!error.message.contains("malformed"), "{error:?}");
        assert_eq!(
            listed(&schema, ", includeDismissed: true", now).await,
            stored
        );
    }
}

#[tokio::test]
async fn a_caller_of_another_customer_is_refused_before_anything_is_read() {
    let schema = TestSchema::new().await;
    for query in [
        // Arguments that are refused themselves once they are looked at.
        candidates(r#", after: "bm90IGEgY3Vyc29y", first: 101"#),
        dismiss(&["malformed"]),
    ] {
        let res = run_as(&schema, &query, Role::SecurityAdministrator, &[OTHER]).await;
        assert_eq!(res.errors.len(), 1, "{query}: {:?}", res.errors);
        assert_eq!(res.errors[0].message, "Forbidden", "{query}");
    }
}

#[tokio::test]
async fn dhcpv6_duplicate_evidence_keeps_pairs_readable_using_the_existing_schema() {
    use crate::graphql::logging_test_support::CapturedEvents;

    if CapturedEvents::run_isolated(
        module_path!(),
        "dhcpv6_duplicate_evidence_keeps_pairs_readable_using_the_existing_schema",
    ) {
        return;
    }
    let schema = TestSchema::new().await;
    let [first, second, third] = ["private-first", "private-second", "private-third"]
        .map(|asset| import(&schema.store(), CUSTOMER, asset));
    let schema = store_pairs_with_evidence(
        schema,
        &[(&first, &second, wall_clock(), None)],
        &[Evidence::SameName, Evidence::SameDhcpv6Lease],
    )
    .await;
    let schema = store_pairs_with_evidence(
        schema,
        &[(&first, &third, wall_clock() - 1, None)],
        &[Evidence::SameDhcpv6Lease],
    )
    .await;
    let values = data(
        &schema,
        r#"{ __type(name: "DaiDuplicateEvidence") { enumValues { name } } }"#,
    )
    .await;
    assert_eq!(
        values["__type"]["enumValues"],
        json!([{"name": "SAME_NAME"}, {"name": "SAME_FINGERPRINT"}, {"name": "SAME_ENDPOINT"}, {"name": "SAME_DHCPV6_LEASE"}])
    );
    let (events, _guard) = CapturedEvents::start();
    let response = schema.execute_as_system_admin(&candidates("")).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let value = response.data.into_json().unwrap();
    let edges = value["daiDuplicateCandidates"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    let evidence: Vec<_> = edges
        .iter()
        .map(|edge| edge["node"]["evidence"].clone())
        .collect();
    assert!(
        evidence.contains(&json!(["SAME_NAME", "SAME_DHCPV6_LEASE"])),
        "{evidence:?}"
    );
    assert!(
        evidence.contains(&json!(["SAME_DHCPV6_LEASE"])),
        "{evidence:?}"
    );
    assert_eq!(events.errors(), Vec::<String>::new());
}
