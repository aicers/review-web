//! What the reads tell of IPv6 addresses: the bindings neighbor discovery made or
//! decided, the networks where sensors see too little evidence, and the addresses
//! without a device by family and by network.

use async_graphql::connection::{CursorType, OpaqueCursor};
use review_database::{DaiSharedIpEntry, Store};
use review_protocol::types::{
    DaiDhcpv6Msg, DaiNeighborClaim, DaiObservationBody, DaiObservationKind as Kind,
};
use serde_json::{Value, json};

use super::devices::{collecting, device_of_mac, nodes, page_both_ways};
use super::endpoints::{device_of, interfaces, office, report_from};
use super::resolve::{at, fixed, radius};
use super::{
    Agent, CUSTOMER, DAY, MINUTE, SLOT, Seen, ack, activity, apply_all, data, data_at, ip, refused,
    rfc3339, sensor,
};
use crate::graphql::TestSchema;

/// Returns the neighbor discovery of `addr` by the MAC `mac_n` at `time`, with
/// which the host says it uses the address.
pub(super) fn neighbor(time: i64, addr: &str, mac_n: u8) -> Seen {
    Seen {
        first: time,
        last: time,
        body: DaiObservationBody::NeighborDiscovery {
            mac: [2, 0, 0, 0, 0, mac_n],
            ip: ip(addr),
            vlan: None,
            claim: DaiNeighborClaim::Claimed,
            router: false,
        },
    }
}

/// Returns a `DHCPv6` Reply that gives `addr` at `time` to the client `client`,
/// whose client id holds the MAC `mac_n`.
pub(super) fn reply(time: i64, addr: &str, client: u8, mac_n: Option<u8>) -> Seen {
    Seen {
        first: time,
        last: time,
        body: DaiObservationBody::Dhcpv6Lease {
            time,
            msg: DaiDhcpv6Msg::Reply,
            duid: vec![0, 4, client],
            duid_type: 4,
            duid_mac: mac_n.map(|n| [2, 0, 0, 0, 0, n]),
            iaid: 1,
            ip: ip(addr),
            prefix_len: None,
            valid_lifetime: 86_400,
            preferred_lifetime: 43_200,
            server_duid: vec![0, 1],
            server_ip: ip("fd00::fe"),
            link_addr: None,
        },
    }
}

// ---- The device neighbor discovery found ----

/// Returns the kind and the mark of each binding of `device` at `addr` at `now`,
/// oldest first.
async fn history(schema: &TestSchema, device: &str, addr: &str, now: i64) -> Vec<Value> {
    let query = format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
            ipHistory {{ ip start evidenceKind deviceByNdp }}
        }} }}"#
    );
    let value = data_at(schema, &query, now).await;
    let mut bindings: Vec<_> = value["daiDevice"]["ipHistory"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|binding| binding["ip"] == addr)
        .cloned()
        .collect();
    bindings.sort_unstable_by_key(|binding| super::timestamp(&binding["start"]));
    bindings
        .into_iter()
        .map(|binding| json!([binding["evidenceKind"], binding["deviceByNdp"]]))
        .collect()
}

#[tokio::test]
async fn only_a_lease_whose_device_neighbor_discovery_found_is_marked() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let now = agent.at(40);
    let own = "fd00::2";
    let devices = {
        let store = schema.store();
        // The adapter of endpoint 1 has the MAC 2 and the address.
        interfaces(&store, CUSTOMER, 1, agent.at(0), &[(2, own)]);
        let seen = vec![
            ack(agent.at(1), "10.0.0.1", 1),
            // The client id holds the MAC of a device.
            reply(agent.at(2), "fd00::1", 1, Some(1)),
            // No device is known yet; a report links the client to the endpoint.
            reply(agent.at(2), own, 2, None),
            // Neighbor discovery finds the device.
            reply(agent.at(2), "fd00::3", 3, None),
            neighbor(agent.at(3), "fd00::3", 3),
            // No lease.
            neighbor(agent.at(3), "fd00::4", 4),
        ];
        agent.send(&store, seen);
        apply_all(&store);
        report_from(&store, 1, own, agent.at(5), agent.at(15));
        agent.send(&store, vec![reply(agent.at(21), own, 2, None)]);
        agent.reach(
            &store,
            &[Kind::DhcpLease, Kind::Dhcpv6Lease, Kind::NeighborDiscovery],
            agent.at(45),
        );
        apply_all(&store);
        [
            device_of_mac(&store, 1),
            device_of(&store, 1),
            device_of_mac(&store, 3),
            device_of_mac(&store, 4),
        ]
    };
    let [by_mac, by_endpoint, by_ndp, seen] = devices.each_ref().map(String::as_str);

    let lease = json!(["DHCPV6_LEASE", false]);
    // The address, a minute at which its last binding is in effect, the device and
    // its bindings there.
    let cases = [
        ("10.0.0.1", 3, by_mac, vec![json!(["DHCP_LEASE", false])]),
        ("fd00::1", 30, by_mac, vec![lease.clone()]),
        (
            own,
            30,
            by_endpoint,
            vec![json!(["ENDPOINT_REPORT", false]), lease],
        ),
        ("fd00::3", 30, by_ndp, vec![json!(["DHCPV6_LEASE", true])]),
        (
            "fd00::4",
            30,
            seen,
            vec![json!(["NEIGHBOR_DISCOVERY", false])],
        ),
    ];
    for (addr, _, device, bindings) in &cases {
        assert_eq!(
            history(&schema, device, addr, now).await,
            *bindings,
            "{addr}"
        );
    }

    let items: Vec<String> = cases
        .iter()
        .map(|(addr, minute, ..)| at(addr, agent.at(*minute)))
        .collect();
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", withExplanation: true, items: [{}]) {{
            ... on DaiResolveAnswer {{
                deviceIds evidenceSources
                explanation {{ bindings {{ deviceId evidenceKind deviceByNdp evidence {{ kind }} }} }}
            }}
        }} }}"#,
        items.join(", ")
    );
    let value = data_at(&schema, &query, now).await;
    let answers = value["daiResolve"].as_array().unwrap();
    assert_eq!(answers.len(), cases.len());
    for (answer, (addr, _, device, bindings)) in answers.iter().zip(&cases) {
        let last = bindings.last().unwrap();
        assert_eq!(answer["deviceIds"], json!([device]), "{addr}");
        assert_eq!(answer["evidenceSources"], json!([last[0]]), "{addr}");
        let [binding] = answer["explanation"]["bindings"]
            .as_array()
            .unwrap()
            .as_slice()
        else {
            panic!("one binding at {addr}: {answer}");
        };
        assert_eq!(binding["deviceId"], *device, "{addr}");
        assert_eq!(
            json!([binding["evidenceKind"], binding["deviceByNdp"]]),
            *last,
            "{addr}"
        );
    }
    assert_eq!(
        answers[4]["explanation"]["bindings"][0]["evidence"],
        json!([{ "kind": "NEIGHBOR_DISCOVERY" }])
    );
}

// ---- The networks and the addresses without a device ----

const D_VISIBLE: &str = "fd00::/64";
const D_PARTIAL: &str = "fd00:0:0:1::/64";
const D_NONE: &str = "fd00:0:0:2::/64";

/// A customer with addresses of both families in two sites.
struct Office {
    /// The default site.
    default: String,
    north: String,
    /// The start of the slot everything was seen in.
    start: i64,
}

impl Office {
    /// Returns the time `minutes` minutes after [`start`](Self::start).
    fn at(&self, minutes: i64) -> i64 {
        self.start + minutes * MINUTE
    }

    /// Returns `rows`, each with its site first, in the order of the sites.
    fn in_order(&self, default: Vec<Value>, north: Vec<Value>) -> Vec<Value> {
        if self.default < self.north {
            [default, north].concat()
        } else {
            [north, default].concat()
        }
    }

    /// Returns the rows of `daiIpOnlyDevices`, in order.
    fn addresses(&self) -> Vec<Value> {
        let row = |site: &str, addr: &str, first: i64, last: i64| {
            json!({
                "site": site, "ip": addr,
                "firstSeen": rfc3339(self.at(first)), "lastSeen": rfc3339(self.at(last)),
            })
        };
        let (d, n) = (self.default.as_str(), self.north.as_str());
        self.in_order(
            vec![
                row(d, "10.0.0.21", 1, 2),
                row(d, "10.0.1.22", 1, 2),
                row(d, "fd00::9", 1, 2),
                row(d, "fd00:0:0:1::2", 1, 2),
                row(d, "fd00:0:0:1::3", 2, 3),
                row(d, "fd00::1:8000:0:0:4", 1, 4),
                row(d, "fd00:0:0:2::1", 1, 2),
                row(d, "fd00:0:0:2::2", 1, 2),
            ],
            vec![row(n, "10.0.0.21", 1, 2), row(n, "fd00::9", 1, 2)],
        )
    }

    /// Returns the rows of `daiIpOnlyNetworks`, in order.
    fn networks(&self) -> Vec<Value> {
        let (d, n) = (self.default.as_str(), self.north.as_str());
        self.in_order(
            vec![
                self.network(d, D_VISIBLE, "1", (1, 2), "VISIBLE"),
                self.network(d, D_PARTIAL, "3", (1, 4), "PARTIAL"),
                self.network(d, D_NONE, "2", (1, 2), "NONE"),
            ],
            vec![self.network(n, D_VISIBLE, "1", (1, 2), "NONE")],
        )
    }

    fn network(
        &self,
        site: &str,
        network: &str,
        count: &str,
        (first, last): (i64, i64),
        visibility: &str,
    ) -> Value {
        json!({
            "site": site, "network": network, "addressCount": count,
            "firstSeen": rfc3339(self.at(first)), "lastSeen": rfc3339(self.at(last)),
            "visibility": visibility,
        })
    }
}

/// Fills an [`Office`]: in the default site, half of the addresses of
/// [`D_VISIBLE`], a quarter of those of [`D_PARTIAL`] and none of those of
/// [`D_NONE`] are bound by neighbor discovery.
fn populated(schema: &TestSchema) -> Office {
    let (mut agent, default) = collecting(schema);
    let store = schema.store();
    let b = sensor(&store, "north.example.com", CUSTOMER);
    let north = store
        .create_dai_site(CUSTOMER, "North", std::slice::from_ref(&b), &[])
        .unwrap();
    let mut north_agent = Agent::start(&store, &b, CUSTOMER);
    // A site change takes effect from the next slot on.
    let office = Office {
        default,
        north,
        start: agent.at(55),
    };
    let seen =
        |first: i64, last: i64, addr: &str| activity(office.at(first), office.at(last), addr);
    agent.send(
        &store,
        vec![
            neighbor(office.at(0), "fd00::1", 1),
            neighbor(office.at(0), "fd00:0:0:1::1", 2),
            seen(1, 2, "10.0.0.21"),
            seen(1, 2, "10.0.1.22"),
            seen(1, 2, "fd00::1"),
            seen(1, 2, "fd00::9"),
            seen(1, 2, "fd00:0:0:1::1"),
            seen(1, 2, "fd00:0:0:1::2"),
            seen(2, 3, "fd00:0:0:1::3"),
            seen(1, 4, "fd00::1:8000:0:0:4"),
            seen(1, 2, "fd00:0:0:2::1"),
            seen(1, 2, "fd00:0:0:2::2"),
        ],
    );
    north_agent.send(&store, vec![seen(1, 2, "10.0.0.21"), seen(1, 2, "fd00::9")]);
    apply_all(&store);
    office
}

/// Returns the query of the connection `name` with `filter` and `page`, the
/// latter starting with a comma if it is not empty.
fn listing(name: &str, filter: &str, page: &str) -> String {
    let fields = match name {
        "daiIpOnlyDevices" => "site ip firstSeen lastSeen",
        _ => "site network addressCount firstSeen lastSeen visibility",
    };
    format!(
        r#"{{ {name}(customerId: "{CUSTOMER}", filter: {{ {filter} }}{page}) {{
            totalCount
            pageInfo {{ hasPreviousPage hasNextPage }}
            edges {{ cursor node {{ {fields} }} }}
        }} }}"#
    )
}

/// Returns the nodes of the connection `name` for `filter` at `now`, asserting that
/// they are all on one page.
async fn listed(schema: &TestSchema, name: &str, filter: &str, now: i64) -> Vec<Value> {
    let value = data_at(schema, &listing(name, filter, ""), now).await;
    let nodes: Vec<Value> = nodes(&value, name).into_iter().cloned().collect();
    assert_eq!(value[name]["totalCount"], nodes.len().to_string());
    nodes
}

/// Asserts that for each network of `filter`, which names none, the list of
/// addresses has as many in the network.
async fn assert_counts(schema: &TestSchema, filter: &str, now: i64) {
    let rows = listed(schema, "daiIpOnlyNetworks", filter, now).await;
    assert!(!rows.is_empty(), "{filter}");
    for row in rows {
        // The site of the row takes the place of those of the filter.
        let rest = filter.split("sites:").next().unwrap();
        let of_row = format!(
            "{rest} sites: [{}], network: {}",
            row["site"], row["network"]
        );
        let value = data_at(schema, &listing("daiIpOnlyDevices", &of_row, ""), now).await;
        assert_eq!(
            value["daiIpOnlyDevices"]["totalCount"], row["addressCount"],
            "{of_row}"
        );
    }
}

#[tokio::test]
async fn the_family_limits_the_addresses_and_changes_nothing_else() {
    let schema = TestSchema::new().await;
    let office = populated(&schema);
    let now = office.at(5);
    let all = office.addresses();
    let (v6, v4): (Vec<_>, Vec<_>) = all
        .iter()
        .cloned()
        .partition(|row| row["ip"].as_str().unwrap().contains(':'));
    assert_eq!((v4.len(), v6.len()), (3, 7));
    for (filter, expected) in [
        ("", &all),
        ("family: null", &all),
        ("family: IPV4", &v4),
        ("family: IPV6", &v6),
    ] {
        assert_eq!(
            listed(&schema, "daiIpOnlyDevices", filter, now).await,
            *expected,
            "{filter}"
        );
        let paged = page_both_ways(
            &schema,
            |page| listing("daiIpOnlyDevices", filter, page),
            "daiIpOnlyDevices",
            2,
            expected.len(),
            now,
        )
        .await;
        assert_eq!(paged, (expected.clone(), expected.clone()), "{filter}");
    }
    assert_eq!(
        listed(
            &schema,
            "daiIpOnlyDevices",
            r#"family: IPV6, network: "10.0.0.0/8""#,
            now
        )
        .await,
        Vec::<Value>::new()
    );

    // The cursors are those of the site and the address.
    let value = data_at(&schema, &listing("daiIpOnlyDevices", "", ""), now).await;
    for edge in value["daiIpOnlyDevices"]["edges"].as_array().unwrap() {
        let [site, addr] = ["site", "ip"].map(|field| edge["node"][field].as_str().unwrap());
        let cursor = OpaqueCursor(format!("{site}/{addr}").into_bytes()).encode_cursor();
        assert_eq!(edge["cursor"], cursor);
    }
}

#[tokio::test]
async fn networks_without_a_device_are_paged_both_ways_and_count_their_addresses() {
    let schema = TestSchema::new().await;
    let office = populated(&schema);
    let now = office.at(5);
    let name = "daiIpOnlyNetworks";
    let all = office.networks();
    for size in [1, 3, 4] {
        let paged = page_both_ways(
            &schema,
            |page| listing(name, "", page),
            name,
            size,
            all.len(),
            now,
        )
        .await;
        assert_eq!(paged, (all.clone(), all.clone()), "{size}");
    }
    for filter in [
        String::new(),
        "family: IPV6".to_string(),
        "family: null".to_string(),
        format!(r#"sites: ["{}"]"#, office.default),
        format!(
            r#"seen: {{ from: "{0}", to: "{0}" }}"#,
            rfc3339(office.at(3))
        ),
    ] {
        assert_counts(&schema, &filter, now).await;
    }

    // A cursor holds a place, whether or not its row is listed.
    let value = data_at(&schema, &listing(name, "", ""), now).await;
    let edges = value[name]["edges"].as_array().unwrap();
    let place = edges
        .iter()
        .position(|edge| edge["node"]["network"] == D_PARTIAL)
        .unwrap();
    let cursor = edges[place]["cursor"].as_str().unwrap();
    let without = |row: &&Value| row["network"] != D_PARTIAL && row["addressCount"] == "1";
    let filter = r#"network: "fd00::/64""#;
    for (page, expected) in [
        (format!(r#", first: 9, after: "{cursor}""#), &all[place..]),
        (format!(r#", last: 9, before: "{cursor}""#), &all[..place]),
    ] {
        let value = data_at(&schema, &listing(name, filter, &page), now).await;
        assert_eq!(
            nodes(&value, name),
            expected.iter().filter(without).collect::<Vec<_>>(),
            "{page}"
        );
        assert_eq!(value[name]["totalCount"], "2");
    }

    // The errors are those of the list of addresses.
    let address = OpaqueCursor(format!("{}/fd00::9", office.default).into_bytes()).encode_cursor();
    for page in [
        r#", first: 1, after: "printer""#.to_string(),
        format!(r#", first: 1, after: "{cursor}", before: "{cursor}""#),
        format!(r#", last: 1, after: "{cursor}""#),
        ", first: 101".to_string(),
        ", last: 101".to_string(),
        ", first: -1".to_string(),
    ] {
        let of_networks = refused(&schema, &listing(name, "", &page)).await;
        let of_addresses = refused(&schema, &listing("daiIpOnlyDevices", "", &page)).await;
        assert_eq!(of_networks.message, of_addresses.message, "{page}");
    }
    // A cursor of the other list is not one of this list.
    for (name, cursor) in [(name, address.as_str()), ("daiIpOnlyDevices", cursor)] {
        let page = format!(r#", first: 1, after: "{cursor}""#);
        let error = refused(&schema, &listing(name, "", &page)).await;
        assert_eq!(error.message, "invalid cursor", "{name}");
    }
}

#[tokio::test]
async fn a_filter_limits_the_addresses_grouped_but_not_the_network() {
    let schema = TestSchema::new().await;
    let office = populated(&schema);
    let now = office.at(5);
    let (d, n) = (office.default.as_str(), office.north.as_str());
    let of_default = |filter: &str| format!(r#"sites: ["{d}"], {filter}"#);
    let visible = office.network(d, D_VISIBLE, "1", (1, 2), "VISIBLE");
    let partial = office.network(d, D_PARTIAL, "3", (1, 4), "PARTIAL");
    let none = office.network(d, D_NONE, "2", (1, 2), "NONE");
    let of_minute_3 = format!(
        r#"seen: {{ from: "{0}", to: "{0}" }}"#,
        rfc3339(office.at(3))
    );
    for (filter, expected) in [
        (
            format!(r#"sites: ["{n}"]"#),
            vec![office.network(n, D_VISIBLE, "1", (1, 2), "NONE")],
        ),
        (r#"sites: ["nosuchst"]"#.to_string(), vec![]),
        // Wider than a /64.
        (
            of_default(r#"network: "fd00::/63""#),
            vec![visible, partial.clone()],
        ),
        (of_default(r#"network: "fd00:0:0:2::/64""#), vec![none]),
        // Narrower: the /64 with its own visibility, and the addresses in it.
        (
            of_default(r#"network: "fd00:0:0:1:8000::/65""#),
            vec![office.network(d, D_PARTIAL, "1", (1, 4), "PARTIAL")],
        ),
        (
            of_default(r#"network: "fd00:0:0:1::3""#),
            vec![office.network(d, D_PARTIAL, "1", (2, 3), "PARTIAL")],
        ),
        (r#"network: "10.0.0.0/8""#.to_string(), vec![]),
        (
            of_minute_3,
            vec![office.network(d, D_PARTIAL, "2", (1, 4), "PARTIAL")],
        ),
        ("family: IPV6".to_string(), office.networks()),
        ("family: null".to_string(), office.networks()),
        ("family: IPV4".to_string(), vec![]),
    ] {
        assert_eq!(
            listed(&schema, "daiIpOnlyNetworks", &filter, now).await,
            expected,
            "{filter}"
        );
    }

    // The refusal does not repeat the address.
    for name in ["daiIpOnlyNetworks", "daiIpOnlyDevices"] {
        let filter = r#"network: "fd00::1/200""#;
        let error = refused(&schema, &listing(name, filter, "")).await;
        assert_eq!(error.message, "network is not an IP network", "{name}");
    }
}

/// Declares `addrs` of `site` shared at `time`, and nothing else.
fn share(store: &Store, site: &str, addrs: &[&str], time: i64) {
    let entries: Vec<_> = addrs
        .iter()
        .map(|addr| DaiSharedIpEntry {
            site: site.to_string(),
            ip: ip(addr),
            memo: String::new(),
            owner_device: None,
        })
        .collect();
    let revision = store.dai_shared_ips(CUSTOMER).unwrap().revision;
    store
        .replace_dai_shared_ips(CUSTOMER, revision, &entries, time)
        .unwrap();
}

#[tokio::test]
async fn a_network_has_no_visibility_without_an_active_address_and_none_without_a_counted_one() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    // More than a day after the first address was seen.
    let later = agent.at(0) + DAY + 6 * SLOT;
    let seen = later + SLOT;
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![activity(agent.at(1), agent.at(2), "fd00:0:0:1::1")],
        );
        agent.skip(&store, Kind::IpActivity, later);
        agent.send(&store, vec![activity(seen, seen + MINUTE, "fd00:0:0:2::1")]);
        apply_all(&store);
        share(&store, &site, &["fd00:0:0:2::1"], seen);
    }
    let now = seen + 2 * MINUTE;
    let row = |network: &str, first: i64, visibility: Value| {
        json!({
            "site": site, "network": network, "addressCount": "1",
            "firstSeen": rfc3339(first), "lastSeen": rfc3339(first + MINUTE),
            "visibility": visibility,
        })
    };
    assert_eq!(
        listed(&schema, "daiIpOnlyNetworks", "", now).await,
        [
            row("fd00:0:0:1::/64", agent.at(1), Value::Null),
            row("fd00:0:0:2::/64", seen, json!("NONE")),
        ]
    );
    assert_counts(&schema, "", now).await;
    assert_eq!(
        networks(&schema, &site, now).await,
        json!([network(&site, "fd00:0:0:2::/64", "NONE", "0", "0")])
    );
}

/// Returns the networks of `site` that `daiIpv6Networks` gives at `now`.
async fn networks(schema: &TestSchema, site: &str, now: i64) -> Value {
    let query = format!(
        r#"{{ daiIpv6Networks(customerId: "{CUSTOMER}", site: "{site}") {{
            site network visibility activeCount boundCount
        }} }}"#
    );
    data_at(schema, &query, now).await["daiIpv6Networks"].clone()
}

/// Returns an entry of `daiIpv6Networks`.
fn network(site: &str, network: &str, visibility: &str, active: &str, bound: &str) -> Value {
    json!({
        "site": site, "network": network, "visibility": visibility,
        "activeCount": active, "boundCount": bound,
    })
}

#[tokio::test]
async fn networks_that_are_not_visible_are_listed_by_their_unbound_addresses() {
    let schema = TestSchema::new().await;
    let office = populated(&schema);
    let now = office.at(5);
    let (d, n) = (office.default.as_str(), office.north.as_str());
    let expected = json!([
        network(d, D_PARTIAL, "PARTIAL", "4", "1"),
        network(d, D_NONE, "NONE", "2", "0"),
    ]);
    assert_eq!(networks(&schema, d, now).await, expected);
    assert_eq!(
        networks(&schema, n, now).await,
        json!([network(n, D_VISIBLE, "NONE", "1", "0")])
    );
    assert_eq!(networks(&schema, "nosuchst", now).await, json!([]));
    // Only the last 24 hours count.
    assert_eq!(networks(&schema, d, office.at(5) + DAY).await, json!([]));

    // Both reads work with device identification off, too.
    super::resolve::set_enabled(&schema.store(), false);
    assert_eq!(networks(&schema, d, now).await, expected);
    assert_eq!(
        listed(&schema, "daiIpOnlyNetworks", "", now).await,
        office.networks()
    );
}

#[tokio::test]
async fn a_network_of_addresses_that_are_all_left_out_is_none_with_counts_of_0() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = office(&schema);
    let now = agent.at(60);
    let [shared, pool, reported, fixed_ip] = [1, 2, 3, 4].map(|host| format!("fd00:0:0:3::{host}"));
    {
        let store = schema.store();
        interfaces(&store, CUSTOMER, 1, agent.at(0), &[(9, &reported)]);
        report_from(&store, 1, &reported, agent.at(5), agent.at(40));
        let mut seen = vec![radius(agent.at(31), &pool, "alice", None)];
        seen.extend(
            [&shared, &pool, &reported, &fixed_ip]
                .map(|addr| activity(agent.at(32), agent.at(33), addr)),
        );
        agent.send(&store, seen);
        apply_all(&store);
        fixed(&store, "A-1", &[], &site, &fixed_ip);
        share(&store, &site, &[&shared], agent.at(34));
    }
    assert_eq!(
        networks(&schema, &site, now).await,
        json!([network(&site, "fd00:0:0:3::/64", "NONE", "0", "0")])
    );
    // The coverage keeps the shared and the account-only one apart.
    let query = format!(
        r#"{{ daiCoverage(customerId: "{CUSTOMER}") {{ sites {{
            counts {{ base endpoint fixedIp accountOnly shared ipv6NotVisible }}
        }} }} }}"#
    );
    assert_eq!(
        data_at(&schema, &query, now).await["daiCoverage"]["sites"][0]["counts"],
        json!({
            "base": "0", "endpoint": "0", "fixedIp": "0", "accountOnly": "1", "shared": "1",
            "ipv6NotVisible": "2",
        })
    );
}

#[tokio::test]
async fn a_customer_without_addresses_has_no_network() {
    let schema = TestSchema::new().await;
    let value = data(&schema, &listing("daiIpOnlyNetworks", "", "")).await;
    assert_eq!(
        value["daiIpOnlyNetworks"],
        json!({
            "totalCount": "0", "edges": [],
            "pageInfo": { "hasPreviousPage": false, "hasNextPage": false },
        })
    );
}
