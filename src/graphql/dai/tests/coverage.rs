//! The coverage of a customer's sites and of the networks of a site.

use review_database::{DaiImportRow, DaiSharedIpEntry, Store};
use review_protocol::types::{DaiDhcpv6Msg, DaiObservationBody, DaiObservationKind as Kind};
use serde_json::{Value, json};

use super::devices::collecting;
use super::resolve::radius;
use super::{
    Agent, CUSTOMER, DAY, HOUR, MINUTE, SLOT, Seen, ack, activity, apply_all, data, data_at, ip,
    rfc3339,
};
use crate::graphql::TestSchema;

const COUNTS: &str = "counts { percent base resolved dhcp dhcpv6 arp radius fixedIp unresolved \
    accountOnly shared }";

fn coverage() -> String {
    format!(
        r#"{{ daiCoverage(customerId: "{CUSTOMER}") {{
            alertPercent sites {{ site {COUNTS} alertSince days {{ date {COUNTS} }} }}
        }} }}"#
    )
}

fn subnets(site: &str) -> String {
    format!(
        r#"{{ daiCoverageSubnets(customerId: "{CUSTOMER}", site: "{site}") {{ network {COUNTS} }} }}"#
    )
}

/// Returns the counts of a site or network with none of any kind but those
/// of `given`, whose `percent`, `base` and `resolved` the caller gives too.
fn counts(given: &Value) -> Value {
    let mut counts = json!({
        "percent": null, "base": "0", "resolved": "0", "dhcp": "0", "dhcpv6": "0", "arp": "0",
        "radius": "0", "fixedIp": "0", "unresolved": "0", "accountOnly": "0", "shared": "0",
    });
    for (name, value) in given.as_object().unwrap() {
        assert!(counts.get(name).is_some(), "{name}");
        counts[name] = value.clone();
    }
    counts
}

/// Returns the UTC date of `time`.
fn date(time: i64) -> String {
    rfc3339(time)[..10].to_string()
}

fn evaluate(store: &Store, now: i64) {
    store.evaluate_dai_coverage(CUSTOMER, now).unwrap();
}

/// Returns the entry of `site` in the coverage at `now`.
async fn site_at(schema: &TestSchema, site: &str, now: i64) -> Value {
    data_at(schema, &coverage(), now).await["daiCoverage"]["sites"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["site"] == site)
        .unwrap()
        .clone()
}

/// Makes an address of each kind of evidence, and others, active 3 minutes
/// after the start of `agent`: in 10.0.0.0/24 one resolved by each of DHCP,
/// ARP, RADIUS and a fixed IP, one shared and four unresolved, in `fd00::/64`
/// one resolved by `DHCPv6`, in 10.0.1.0/24 two unresolved, and in
/// 10.0.2.0/24 one of an account.
fn observe_each_kind(store: &Store, agent: &mut Agent, site: &str) {
    let time = agent.at(1);
    let seen = |body| Seen {
        first: time,
        last: time,
        body,
    };
    let mut observations = vec![
        ack(time, "10.0.0.1", 1),
        // RADIUS and `DHCPv6` resolve to devices that are known already.
        ack(agent.at(0), "10.0.9.3", 3),
        ack(agent.at(0), "10.0.9.4", 4),
        seen(DaiObservationBody::ArpPair {
            mac: [2, 0, 0, 0, 0, 2],
            ip: ip("10.0.0.2"),
            vlan: None,
            gratuitous: false,
        }),
        radius(time, "10.0.0.3", "alice", Some(3)),
        radius(time, "10.0.2.1", "bob", None),
        seen(DaiObservationBody::Dhcpv6Lease {
            time,
            msg: DaiDhcpv6Msg::Reply,
            duid: vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 4],
            duid_type: 3,
            duid_mac: Some([2, 0, 0, 0, 0, 4]),
            iaid: 1,
            ip: ip("fd00::4"),
            prefix_len: None,
            valid_lifetime: 3600,
            preferred_lifetime: 1800,
            server_duid: vec![0, 1],
            server_ip: ip("fd00::fe"),
            link_addr: None,
        }),
    ];
    observations.extend(
        [
            "10.0.0.1",
            "10.0.0.2",
            "10.0.0.3",
            "10.0.2.1",
            "fd00::4",
            "10.0.0.5",
            "10.0.0.6",
            "10.0.0.7",
            "10.0.0.8",
            "10.0.0.9",
            "10.0.0.10",
            "10.0.1.1",
            "10.0.1.2",
        ]
        .map(|addr| activity(agent.at(2), agent.at(3), addr)),
    );
    agent.send(store, observations);
    agent.reach(
        store,
        &[
            Kind::DhcpLease,
            Kind::ArpPair,
            Kind::RadiusSession,
            Kind::Dhcpv6Lease,
            Kind::IpActivity,
        ],
        agent.at(10),
    );
    apply_all(store);
    store
        .import_dai_devices(
            CUSTOMER,
            &[DaiImportRow {
                asset_id: "A-1".to_string(),
                fixed_ips: vec![(site.to_string(), ip("10.0.0.5"))],
                ..DaiImportRow::default()
            }],
        )
        .unwrap();
    store
        .replace_dai_shared_ips(
            CUSTOMER,
            0,
            &[DaiSharedIpEntry {
                site: site.to_string(),
                ip: ip("10.0.0.6"),
                memo: String::new(),
                owner_device: None,
            }],
            agent.at(4),
        )
        .unwrap();
}

#[tokio::test]
async fn a_customer_without_sites_has_the_default_threshold_and_no_site() {
    let schema = TestSchema::new().await;
    assert_eq!(
        data(&schema, &coverage()).await,
        json!({ "daiCoverage": { "alertPercent": 50, "sites": [] } })
    );
    assert_eq!(
        data(&schema, &subnets("nosuchst")).await,
        json!({ "daiCoverageSubnets": [] })
    );
}

#[tokio::test]
async fn each_active_address_counts_by_what_it_resolves_to() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let empty = {
        let store = schema.store();
        observe_each_kind(&store, &mut agent, &site);
        store.create_dai_site(CUSTOMER, "Empty", &[]).unwrap()
    };
    let now = agent.at(5);
    let expected = counts(&json!({
        // 5 of 11 is 45.45 percent.
        "percent": 45, "base": "11", "resolved": "5", "dhcp": "1", "dhcpv6": "1", "arp": "1",
        "radius": "1", "fixedIp": "1", "unresolved": "6", "accountOnly": "1", "shared": "1",
    }));
    let mut sites = vec![
        json!({ "site": site, "counts": expected, "alertSince": null, "days": [] }),
        json!({ "site": empty, "counts": counts(&json!({})), "alertSince": null, "days": [] }),
    ];
    sites.sort_unstable_by_key(|entry| entry["site"].as_str().unwrap().to_string());
    assert_eq!(
        data_at(&schema, &coverage(), now).await,
        json!({ "daiCoverage": { "alertPercent": 50, "sites": sites } })
    );

    // The lowest coverage first; one with no base is left out.
    assert_eq!(
        data_at(&schema, &subnets(&site), now).await["daiCoverageSubnets"],
        json!([
            { "network": "10.0.1.0/24", "counts": counts(&json!({
                "percent": 0, "base": "2", "unresolved": "2",
            })) },
            { "network": "10.0.0.0/24", "counts": counts(&json!({
                "percent": 50, "base": "8", "resolved": "4", "dhcp": "1", "arp": "1",
                "radius": "1", "fixedIp": "1", "unresolved": "4", "shared": "1",
            })) },
            { "network": "fd00::/64", "counts": counts(&json!({
                "percent": 100, "base": "1", "resolved": "1", "dhcpv6": "1",
            })) },
        ])
    );
    for other in [empty.as_str(), "nosuchst"] {
        assert_eq!(
            data_at(&schema, &subnets(other), now).await["daiCoverageSubnets"],
            json!([])
        );
    }

    // They are counted over the 24 hours up to the request.
    let last_seen = agent.at(3);
    assert_eq!(
        site_at(&schema, &site, last_seen + DAY).await["counts"]["base"],
        "11"
    );
    assert_eq!(
        site_at(&schema, &site, last_seen + DAY + 1).await["counts"],
        counts(&json!({}))
    );
}

#[tokio::test]
async fn days_are_the_stored_ones_of_the_last_30_dates_oldest_first() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let first = agent.at(5);
    {
        let store = schema.store();
        observe_each_kind(&store, &mut agent, &site);
        for day in [3, 0, 1] {
            evaluate(&store, first + day * DAY);
        }
    }
    let of_first = site_at(&schema, &site, first).await["counts"].clone();
    assert_eq!(of_first["percent"], 45);
    let day = |n: i64, counts: &Value| json!({ "date": date(first + n * DAY), "counts": counts });
    let none = counts(&json!({}));
    let stored = [day(0, &of_first), day(1, &none), day(3, &none)];
    for (asked, expected) in [
        (0, &stored[..1]),
        (3, &stored[..]),
        (29, &stored[..]),
        (30, &stored[1..]),
        (33, &stored[3..]),
    ] {
        assert_eq!(
            site_at(&schema, &site, first + asked * DAY).await["days"],
            json!(expected),
            "{asked}"
        );
    }
}

#[tokio::test]
async fn an_open_alert_has_its_time_until_the_threshold_changes() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    // After the 7 days in which no evaluation counts.
    let start = agent.start + 8 * DAY;
    let evaluated = |n: i64| start + 10 * MINUTE + n * HOUR;
    {
        let store = schema.store();
        agent.skip(&store, Kind::IpActivity, start);
        let seen = (1..=20)
            .map(|n| activity(start + SLOT, start + SLOT + MINUTE, &format!("10.0.0.{n}")))
            .collect();
        agent.send(&store, seen);
        apply_all(&store);
        evaluate(&store, evaluated(0));
        evaluate(&store, evaluated(1));
    }
    let entry = site_at(&schema, &site, evaluated(1)).await;
    assert_eq!(entry["counts"]["percent"], 0);
    assert_eq!(entry["counts"]["base"], "20");
    assert_eq!(entry["alertSince"], Value::Null);

    evaluate(&schema.store(), evaluated(2));
    evaluate(&schema.store(), evaluated(3));
    let entry = site_at(&schema, &site, evaluated(3)).await;
    assert_eq!(entry["alertSince"], rfc3339(evaluated(2)));

    let revision = schema.store().dai_settings(CUSTOMER).unwrap().revision;
    data(
        &schema,
        &format!(
            r#"mutation {{ updateDaiCustomerSettings(customerId: "{CUSTOMER}", revision: "{revision}", input: {{
                observationKinds: [], deviceAccountIdentification: true, inactivityMultiplier: 2,
                noLeaseInactivitySecs: "3600", evidenceAgingSecs: "86400", kerberosPreauthRealms: [],
                coverageAlertPercent: 0
            }}) {{ coverageAlertPercent }} }}"#
        ),
    )
    .await;
    let value = data_at(&schema, &coverage(), evaluated(3)).await;
    assert_eq!(value["daiCoverage"]["alertPercent"], 0);
    assert_eq!(
        site_at(&schema, &site, evaluated(3)).await["alertSince"],
        Value::Null
    );
}
