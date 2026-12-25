//! Shared-IP candidates and the owner devices of declared shared IPs.

use review_database::{DaiImportOutcome, DaiImportRow, Store};
use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::devices::collecting;
use super::fingerprints::{apply_pack, fingerprinting, syn};
use super::{
    CUSTOMER, MINUTE, Seen, apply_all, code, data, data_at, mac, named_ack, refused, rfc3339,
};
use crate::graphql::TestSchema;

/// A well-formed device id of no device.
const NO_SUCH_DEVICE: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";

/// Imports a device of `asset_id` holding the MACs `macs`, named `name`, and
/// returns its id.
fn import(store: &Store, asset_id: &str, macs: &[u8], name: Option<&str>) -> String {
    let outcome = store
        .import_dai_devices(
            CUSTOMER,
            &[DaiImportRow {
                asset_id: asset_id.to_string(),
                macs: macs.iter().map(|n| mac(*n)).collect(),
                name: name.map(ToString::to_string),
                ..DaiImportRow::default()
            }],
        )
        .unwrap();
    match outcome.first().unwrap() {
        DaiImportOutcome::Created { device } => device.to_string(),
        other => panic!("a new asset id creates a device: {other:?}"),
    }
}

fn candidates(include_dismissed: Option<bool>) -> String {
    let flag =
        include_dismissed.map_or(String::new(), |flag| format!(", includeDismissed: {flag}"));
    format!(
        r#"{{ daiSharedIpCandidates(customerId: "{CUSTOMER}"{flag}) {{ site ip firstRaised lastRaised osFamilies state dismissedAt }} }}"#
    )
}

fn dismiss(site: &str, ip: &str) -> String {
    format!(
        r#"mutation {{ dismissDaiSharedIpCandidate(customerId: "{CUSTOMER}", site: "{site}", ip: "{ip}") }}"#
    )
}

/// Returns the replacement of the declared shared IPs with `entries`, each
/// a site, an IP and the owner field as GraphQL text, empty to leave it
/// out.
pub(super) fn replace(revision: u64, entries: &[(&str, &str, &str)]) -> String {
    let entries = entries
        .iter()
        .map(|(site, ip, owner)| format!(r#"{{ site: "{site}", ip: "{ip}", memo: "", {owner} }}"#))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"mutation {{ replaceDaiSharedIps(customerId: "{CUSTOMER}", revision: "{revision}", entries: [{entries}]) }}"#
    )
}

fn owner(id: &str) -> String {
    format!(r#"ownerDeviceId: "{id}""#)
}

/// Returns the owner device id of each declared shared IP, in order.
async fn owners(schema: &TestSchema) -> Vec<Value> {
    let query = format!(
        r#"{{ daiSharedIps(customerId: "{CUSTOMER}") {{ entries {{ ip ownerDeviceId }} }} }}"#
    );
    data(schema, &query).await["daiSharedIps"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["ownerDeviceId"].clone())
        .collect()
}

/// Returns the ids of the devices with the role `SHARED_IP_OWNER` in the
/// device list, after checking each one's detail shows the role from the
/// operator.
async fn role_holders(schema: &TestSchema) -> Vec<String> {
    let query = format!(
        r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ roles: [SHARED_IP_OWNER] }}, first: 100) {{ edges {{ node {{ deviceId roles }} }} }} }}"#
    );
    let value = data(schema, &query).await;
    let mut holders = Vec::new();
    for edge in value["daiDevices"]["edges"].as_array().unwrap() {
        let id = edge["node"]["deviceId"].as_str().unwrap().to_string();
        assert!(
            edge["node"]["roles"]
                .as_array()
                .unwrap()
                .contains(&json!("SHARED_IP_OWNER"))
        );
        let detail = format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{id}") {{ classification {{ roles {{ role origin }} }} }} }}"#
        );
        let roles = data(schema, &detail).await["daiDevice"]["classification"]["roles"].clone();
        assert!(
            roles
                .as_array()
                .unwrap()
                .contains(&json!({"role": "SHARED_IP_OWNER", "origin": "DEVICE_OPERATOR"})),
            "{roles}"
        );
        holders.push(id);
    }
    holders.sort_unstable();
    holders
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One candidate lifecycle, from raising to declaring.
async fn candidates_are_listed_dismissed_and_removed_by_a_declaration() {
    let schema = TestSchema::new().await;
    let (initial, site) = collecting(&schema);
    let (seen, now) = {
        let store = schema.store();
        apply_pack(
            &store,
            1,
            false,
            &[(1, "windows"), (2, "linux"), (3, "macos")],
        );
        let mut agent = fingerprinting(&store, &initial.sensor);
        let seen = agent.at(2);
        let observations = ["10.0.0.50", "10.0.0.60"]
            .into_iter()
            .flat_map(|addr| [1, 2, 3].map(|window| (addr, window)))
            .map(|(addr, window)| Seen {
                first: seen,
                last: seen,
                body: syn(addr, 64, true, window, None, None, &[]),
            })
            .collect();
        agent.send(&store, observations);
        agent.reach(&store, &[Kind::SynFingerprint], agent.at(60));
        apply_all(&store);
        (seen, agent.at(55))
    };
    let day = jiff::Timestamp::from_nanosecond(i128::from(seen))
        .unwrap()
        .strftime("%Y-%m-%d")
        .to_string();
    let families = {
        let stored = schema
            .store()
            .dai_shared_ip_candidates(CUSTOMER, false)
            .unwrap();
        assert_eq!(stored.len(), 2);
        // The store's order of the families.
        let value = json!(
            stored[0]
                .os_families
                .iter()
                .map(|family| format!("{family:?}").to_uppercase())
                .collect::<Vec<_>>()
        );
        assert_eq!(value.as_array().unwrap().len(), 3);
        value
    };
    let open = |ip: &str| {
        json!({"site": site, "ip": ip, "firstRaised": day, "lastRaised": day, "osFamilies": families,
            "state": "OPEN", "dismissedAt": null})
    };
    for flag in [None, Some(false), Some(true)] {
        assert_eq!(
            data(&schema, &candidates(flag)).await["daiSharedIpCandidates"],
            json!([open("10.0.0.50"), open("10.0.0.60")])
        );
    }

    // Dismissing twice keeps the first time.
    for (at, address) in [(now, "10.0.0.50"), (now + MINUTE, " 10.0.0.50 ")] {
        assert_eq!(
            data_at(&schema, &dismiss(&site, address), at).await,
            json!({"dismissDaiSharedIpCandidate": true})
        );
    }
    let mut dismissed = open("10.0.0.50");
    dismissed["state"] = json!("DISMISSED");
    dismissed["dismissedAt"] = json!(rfc3339(now));
    assert_eq!(
        data(&schema, &candidates(None)).await["daiSharedIpCandidates"],
        json!([open("10.0.0.60")])
    );
    assert_eq!(
        data(&schema, &candidates(Some(true))).await["daiSharedIpCandidates"],
        json!([dismissed, open("10.0.0.60")])
    );

    // An address without a candidate, and an IP that does not parse.
    let before = schema
        .store()
        .dai_shared_ip_candidates(CUSTOMER, true)
        .unwrap();
    for (site, address) in [(site.as_str(), "10.0.0.70"), ("nosuchst", "10.0.0.60")] {
        let error = refused(&schema, &dismiss(site, address)).await;
        assert_eq!(
            code(&error).as_deref(),
            Some("UNKNOWN_DAI_SHARED_IP_CANDIDATE"),
            "{error:?}"
        );
    }
    let error = refused(&schema, &dismiss(&site, "not an ip")).await;
    assert!(error.message.contains("ip"), "{error:?}");
    assert_eq!(
        schema
            .store()
            .dai_shared_ip_candidates(CUSTOMER, true)
            .unwrap(),
        before
    );

    // Declaring an address removes its candidate, open or dismissed.
    data_at(&schema, &replace(0, &[(&site, "10.0.0.60", "")]), now).await;
    assert_eq!(
        data(&schema, &candidates(Some(true))).await["daiSharedIpCandidates"],
        json!([dismissed])
    );
    data_at(
        &schema,
        &replace(1, &[(&site, "10.0.0.60", ""), (&site, "10.0.0.50", "")]),
        now,
    )
    .await;
    assert_eq!(
        data(&schema, &candidates(Some(true))).await["daiSharedIpCandidates"],
        json!([])
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One owner through each change of its declaration and device.
async fn an_owner_is_set_changed_cleared_and_follows_merges() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let (a, b, c) = {
        let store = schema.store();
        // An observed device, without an asset id, to merge into another.
        agent.send(&store, vec![super::ack(agent.at(1), "10.0.0.4", 4)]);
        agent.reach(&store, &[Kind::DhcpLease], agent.at(10));
        apply_all(&store);
        (
            import(&store, "owner-a", &[1, 2], Some("owner-host")),
            import(&store, "owner-b", &[3], None),
            super::devices::device_of_mac(&store, 4),
        )
    };
    assert_eq!(role_holders(&schema).await, Vec::<String>::new());

    // Set.
    data(
        &schema,
        &replace(
            0,
            &[(&site, "10.0.0.1", &owner(&a)), (&site, "10.0.0.2", "")],
        ),
    )
    .await;
    assert_eq!(owners(&schema).await, [json!(a), Value::Null]);
    assert_eq!(role_holders(&schema).await, std::slice::from_ref(&a));

    // Changed.
    data(
        &schema,
        &replace(
            1,
            &[(&site, "10.0.0.1", &owner(&b)), (&site, "10.0.0.2", "")],
        ),
    )
    .await;
    assert_eq!(owners(&schema).await, [json!(b), Value::Null]);
    assert_eq!(role_holders(&schema).await, std::slice::from_ref(&b));

    // Left out, and cleared with null.
    data(&schema, &replace(2, &[(&site, "10.0.0.1", "")])).await;
    assert_eq!(owners(&schema).await, [Value::Null]);
    assert_eq!(role_holders(&schema).await, Vec::<String>::new());
    data(&schema, &replace(3, &[(&site, "10.0.0.1", &owner(&b))])).await;
    data(
        &schema,
        &replace(4, &[(&site, "10.0.0.1", "ownerDeviceId: null")]),
    )
    .await;
    assert_eq!(owners(&schema).await, [Value::Null]);

    // An unknown and a malformed id write nothing.
    let before = schema.store().dai_shared_ips(CUSTOMER).unwrap();
    let error = refused(
        &schema,
        &replace(5, &[(&site, "10.0.0.1", &owner(NO_SUCH_DEVICE))]),
    )
    .await;
    assert!(error.message.contains("owner"), "{error:?}");
    let error = refused(&schema, &replace(5, &[(&site, "10.0.0.1", &owner("bad"))])).await;
    assert!(error.message.contains("ownerDeviceId"), "{error:?}");
    assert_eq!(schema.store().dai_shared_ips(CUSTOMER).unwrap(), before);

    // The survivor of a merge becomes the owner, and an old id names it.
    data(&schema, &replace(5, &[(&site, "10.0.0.1", &owner(&c))])).await;
    let merge = format!(
        r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{a}", others: ["{c}"]) }}"#
    );
    data(&schema, &merge).await;
    assert_eq!(owners(&schema).await, [json!(a)]);
    assert_eq!(role_holders(&schema).await, std::slice::from_ref(&a));
    data(&schema, &replace(6, &[(&site, "10.0.0.1", &owner(&c))])).await;
    assert_eq!(owners(&schema).await, [json!(a)]);

    // The original device of a split stays the owner.
    let split = format!(
        r#"mutation {{ splitDaiDevice(customerId: "{CUSTOMER}", deviceId: "{a}", identifiers: [{{ kind: MAC, value: "02:00:00:00:00:02" }}]) }}"#
    );
    let new = data(&schema, &split).await["splitDaiDevice"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(new, a);
    assert_eq!(owners(&schema).await, [json!(a)]);
    assert_eq!(role_holders(&schema).await, std::slice::from_ref(&a));
}

#[tokio::test]
async fn a_resolve_answer_at_a_declared_address_names_its_owner() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let (named, unnamed) = {
        let store = schema.store();
        agent.send(&store, vec![named_ack(t(55), "10.0.0.1", 9, "bound-host")]);
        agent.reach(&store, &[Kind::DhcpLease], t(60));
        apply_all(&store);
        (
            import(&store, "named", &[1], Some("owner-host")),
            import(&store, "unnamed", &[2], None),
        )
    };
    data_at(
        &schema,
        &replace(
            0,
            &[
                (&site, "10.0.0.1", &owner(&named)),
                (&site, "10.0.0.2", &owner(&unnamed)),
                (&site, "10.0.0.3", ""),
            ],
        ),
        t(61),
    )
    .await;
    let at = |addr: &str, time: i64| {
        format!(
            r#"{{ site: "{site}", ip: "{addr}", at: "{}" }}"#,
            rfc3339(time)
        )
    };
    let items = [
        at("10.0.0.1", t(56)),
        format!(
            r#"{{ site: "{site}", ip: "10.0.0.1", from: "{}", to: "{}" }}"#,
            rfc3339(t(56)),
            rfc3339(t(57))
        ),
        at("10.0.0.1", t(62)),
        at("10.0.0.2", t(56)),
        at("10.0.0.3", t(56)),
        at("10.0.0.4", t(56)),
    ];
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [{}]) {{ ... on DaiResolveAnswer {{
            kind deviceIds deviceName classification {{ os }} sharedIpOwner {{ deviceId name }} }} }} }}"#,
        items.join(", ")
    );
    let value = data_at(&schema, &query, t(61)).await;
    let answers = value["daiResolve"].as_array().unwrap();
    let expected = [
        (
            "IP_SUBJECT",
            json!({"deviceId": named, "name": "owner-host"}),
        ),
        (
            "IP_SUBJECT",
            json!({"deviceId": named, "name": "owner-host"}),
        ),
        (
            "EVIDENCE_GAP",
            json!({"deviceId": named, "name": "owner-host"}),
        ),
        ("IP_SUBJECT", json!({"deviceId": unnamed, "name": null})),
        ("IP_SUBJECT", Value::Null),
        ("IP_SUBJECT", Value::Null),
    ];
    assert_eq!(answers.len(), expected.len());
    for (answer, (kind, owner)) in answers.iter().zip(expected) {
        assert_eq!(answer["kind"], kind, "{answer}");
        assert_eq!(answer["sharedIpOwner"], owner, "{answer}");
        assert_eq!(answer["deviceIds"], json!([]), "{answer}");
        assert_eq!(answer["deviceName"], Value::Null, "{answer}");
        assert_eq!(answer["classification"], Value::Null, "{answer}");
    }
}
