//! The collection status and the candidate unregistered ranges.

use review_database::{NodeUpdate, Store, event::Direction};
use review_protocol::types::{
    DaiHostLogonWay, DaiObservationKind as Kind, DaiRangeBlock, DaiRangeDay, DaiRangeEvidence,
    DaiRangeGrant, DaiRangeUnit,
};
use serde_json::{Value, json};

use super::devices::collecting;
use super::endpoints::{controller, interfaces, office, os_table, ticket};
use super::ipv6::neighbor;
use super::logons::{Logon, log_on, record};
use super::network_sites::replace;
use super::resolve::set_enabled;
use super::{
    Agent, CUSTOMER, DAY, HOUR, MINUTE, NS, OTHER, ack, activity, apply_all, data, data_at,
    default_site, refused, rfc3339, sensor, wall_clock,
};
use crate::graphql::TestSchema;

/// Returns the UTC date of `time` as days since the UNIX epoch.
fn date_of(time: i64) -> i32 {
    i32::try_from(time.div_euclid(DAY)).unwrap()
}

/// Returns `date`, days since the UNIX epoch, as `YYYY-MM-DD`.
fn date_text(date: i32) -> String {
    jiff::Timestamp::from_second(i64::from(date) * DAY / NS)
        .unwrap()
        .strftime("%Y-%m-%d")
        .to_string()
}

#[tokio::test]
async fn the_collection_status_reports_receipts_cursors_gaps_and_counts() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let sensor = agent.sensor.clone();
    {
        let store = schema.store();
        // An observation whose last seen time is outside its slot is
        // filtered at receipt.
        let mut stray = ack(t(2), "10.0.0.2", 2);
        stray.last = t(7);
        agent.send(&store, vec![ack(t(1), "10.0.0.1", 1), stray]);
        agent.reach(&store, &[Kind::DhcpLease], t(30));
        agent.skip(&store, Kind::DhcpLease, t(40));
        agent.reach(&store, &[Kind::DhcpLease], t(60));
        apply_all(&store);
    }
    let today = date_text(date_of(wall_clock()));
    let query = format!(
        r#"{{ daiCollectionStatus(customerId: "{CUSTOMER}") {{
            sites {{ site receipts {{ kind time sensor }} quietSensors unsentPairs {{ sensor kind }} }}
            sensors {{ sensor site lastRecordTime cursors {{ kind cursor lagSecs }} }}
            catchupGaps {{ sensor kind start end }}
            cutSlots {{ ranges {{ sensor kind start end leftOut leftOutOneDevice }} more }}
            skippedByCatchup {{ date count }}
            relaySiteUnknown {{ date count }}
            filteredAtReceipt {{ date count }}
            notApplied {{ date count }}
            arpDeviceCapExceeded {{ date count }}
            accountCapExceeded {{ date serverIp count }}
            candidateRanges
        }} }}"#
    );
    let mut value = data_at(&schema, &query, t(61)).await;
    let status = value["daiCollectionStatus"].as_object_mut().unwrap();

    let receipts = status["sites"][0]["receipts"].as_array_mut().unwrap();
    assert!(receipts[0]["time"].is_string(), "{receipts:?}");
    receipts[0]["time"] = Value::Null;
    assert_eq!(
        status["sites"],
        json!([{
            "site": site,
            "receipts": [
                { "kind": "DHCP_LEASE", "time": null, "sensor": sensor },
                { "kind": "KERBEROS", "time": null, "sensor": null },
                { "kind": "NTLM", "time": null, "sensor": null },
                { "kind": "ARP_PAIR", "time": null, "sensor": null },
                { "kind": "RADIUS_SESSION", "time": null, "sensor": null },
                { "kind": "DHCPV6_LEASE", "time": null, "sensor": null },
            ],
            "quietSensors": [],
            "unsentPairs": [
                { "sensor": sensor, "kind": "KERBEROS" },
                { "sensor": sensor, "kind": "NTLM" },
                { "sensor": sensor, "kind": "ARP_PAIR" },
                { "sensor": sensor, "kind": "RADIUS_SESSION" },
                { "sensor": sensor, "kind": "DHCPV6_LEASE" },
            ],
        }])
    );
    let sensors = status["sensors"].as_array().unwrap();
    assert_eq!(sensors.len(), 1);
    assert_eq!(sensors[0]["sensor"], json!(sensor));
    assert_eq!(sensors[0]["site"], json!(site));
    assert_eq!(sensors[0]["lastRecordTime"], json!(rfc3339(t(60))));
    let cursors = sensors[0]["cursors"].as_array().unwrap();
    assert_eq!(cursors.len(), 17);
    assert_eq!(
        cursors[0],
        json!({ "kind": "DHCP_LEASE", "cursor": rfc3339(t(60)), "lagSecs": "60" })
    );
    assert_eq!(
        status["catchupGaps"],
        json!([{ "sensor": sensor, "kind": "DHCP_LEASE", "start": rfc3339(t(30)), "end": rfc3339(t(40)) }])
    );
    assert_eq!(
        status["skippedByCatchup"],
        json!([{ "date": today, "count": "2" }])
    );
    assert_eq!(
        status["filteredAtReceipt"],
        json!([{ "date": today, "count": "1" }])
    );
    assert_eq!(status["cutSlots"], json!({ "ranges": [], "more": false }));
    assert_eq!(status["relaySiteUnknown"], json!([]));
    assert_eq!(status["notApplied"], json!([]));
    assert_eq!(status["arpDeviceCapExceeded"], json!([]));
    assert_eq!(status["accountCapExceeded"], json!([]));
    assert_eq!(status["candidateRanges"], json!("0"));
}

/// Stores, for `sensor`, the range days of the three dates before the date
/// of `now`, each counting `blocks`.
fn range_days(store: &Store, sensor: &str, customer: u32, blocks: &[&str], now: i64) {
    let today = date_of(now);
    for date in today - 3..today {
        range_day(store, sensor, customer, date, blocks, now);
    }
}

/// Stores, for `sensor`, the range day `date`, counting 5 addresses in each of
/// `blocks`.
fn range_day(store: &Store, sensor: &str, customer: u32, date: i32, blocks: &[&str], now: i64) {
    let blocks: Vec<_> = blocks.iter().map(|block| (*block, 5)).collect();
    let evidence = DaiRangeEvidence::Sensor;
    range_day_of(store, (sensor, customer), date, evidence, &blocks, now);
}

/// Stores, for the sensor `sensor` of a customer, the range day `date` of
/// `evidence`, with the number of addresses, or of routers, of each of `blocks`.
fn range_day_of(
    store: &Store,
    (sensor, customer): (&str, u32),
    date: i32,
    evidence: DaiRangeEvidence,
    blocks: &[(&str, u32)],
    now: i64,
) {
    let unit = DaiRangeUnit {
        sensor: sensor.to_string(),
        date,
        evidence,
    };
    let restore_generation = store.dai_restore_generation().unwrap();
    let Some(DaiRangeGrant::Granted {
        version,
        lease_token,
        ..
    }) = store
        .begin_dai_range_day(&unit, restore_generation, now)
        .unwrap()
    else {
        panic!("the range day is granted");
    };
    let networks = store.customer_networks_map().get(customer).unwrap();
    let day = DaiRangeDay {
        restore_generation,
        config_epoch: store.dai_sensor_config_epoch(sensor).unwrap(),
        network_digest: review_database::dai_network_digest(networks.as_ref())
            .unwrap()
            .digest,
        unit,
        version,
        mark: None,
        lease_token,
        blocks: blocks
            .iter()
            .map(|(block, distinct_addrs)| DaiRangeBlock {
                block: block.parse().unwrap(),
                distinct_addrs: *distinct_addrs,
                conns: 10,
                saturated: false,
            })
            .collect(),
        subnets: Vec::new(),
    };
    store.send_dai_range_day(&day, now).unwrap();
}

/// Returns the noon of a date after that `agent` starts at, so that what is
/// timed whole days after it is of a date of its own.
fn noon(agent: &Agent) -> i64 {
    agent.at(0) - agent.at(0).rem_euclid(DAY) + DAY + 12 * HOUR
}

/// Has a domain controller, endpoint 1, issue a ticket to each of `clients` at
/// `time`.
fn tickets(store: &Store, clients: &[&str], time: i64) {
    let tickets = clients.iter().map(|c| ticket(1, time, "alice", c));
    record(store, tickets, time);
}

/// Has someone log on to the Windows endpoint 2 and the Linux endpoint 4 from
/// each of `remotes` at `time`.
fn logons(store: &Store, remotes: &[&'static str], time: i64) {
    let number = u64::try_from(time).unwrap();
    for (n, remote) in (0..).zip(remotes) {
        let windows = Logon {
            way: DaiHostLogonWay::Remote,
            remote: Some(remote),
            ..Logon::windows(2, number + u64::from(n), time)
        };
        let linux = Logon {
            way: DaiHostLogonWay::Ssh,
            remote: Some(remote),
            ..Logon::linux(4, 1, n, time)
        };
        log_on(store, [windows, linux], time);
    }
}

/// Has the server endpoint 3 report `addresses` as its own at `time`.
fn server(store: &Store, addresses: &[&str], time: i64) {
    os_table(store, CUSTOMER, 3, time, ("server", "corp.example"));
    let adapters: Vec<(u8, &str)> = (1..).zip(addresses.iter().copied()).collect();
    interfaces(store, CUSTOMER, 3, time, &adapters);
}

/// Returns `counts` of the other kinds of evidence and no router advertisements.
fn values(counts: [u64; 4]) -> Value {
    values_with(counts, 0)
}

/// Returns `counts` of the other kinds of evidence and `advertised` of router
/// advertisements.
fn values_with(counts: [u64; 4], advertised: u64) -> Value {
    ["SENSOR", "DC_LOG", "LOGON", "HOST_STATE"]
        .into_iter()
        .zip(counts)
        .chain(std::iter::once(("ROUTER_ADVERTISEMENT", advertised)))
        .map(|(evidence, count)| json!({ "evidence": evidence, "count": count.to_string() }))
        .collect()
}

/// Returns the candidate ranges at `now`, asserting that the collection status
/// counts them.
async fn candidates(schema: &TestSchema, now: i64) -> Vec<Value> {
    let query = format!(
        r#"{{
            daiRangeCandidates(customerId: "{CUSTOMER}") {{
                range seenAddrs seenAddrsAtLeast routerCount values {{ evidence count }}
                firstDate lastDate sites siteUnknown cgnat
            }}
            daiCollectionStatus(customerId: "{CUSTOMER}") {{ candidateRanges }}
        }}"#
    );
    let value = data_at(schema, &query, now).await;
    let listed = value["daiRangeCandidates"].as_array().unwrap().clone();
    assert_eq!(
        value["daiCollectionStatus"]["candidateRanges"],
        listed.len().to_string()
    );
    listed
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One range for each kind of evidence and mix of them.
async fn each_kind_of_evidence_makes_a_range_a_candidate_and_counts_beside_the_others() {
    let schema = TestSchema::new().await;
    let (agent, site) = office(&schema);
    let first = noon(&agent);
    let now = first + 3 * DAY;
    let dates = date_of(first)..date_of(now);
    {
        let store = schema.store();
        controller(&store, CUSTOMER, 1, first, "corp.example");
        for (day, date) in (0..3).zip(dates.clone()) {
            let time = first + day * DAY;
            // The third range has too few dates of each kind, and the last is a
            // candidate by the logs alone.
            let blocks = [
                "192.168.1.0/24",
                "192.168.5.0/24",
                "192.168.6.0/24",
                "192.168.7.0/24",
            ];
            let count = match day {
                0 => 4,
                1 => 3,
                _ => 2,
            };
            range_day(&store, &agent.sensor, CUSTOMER, date, &blocks[..count], now);
            let clients = [
                "192.168.2.9",
                "192.168.5.9",
                "192.168.7.9",
                "203.0.113.9",
                "192.168.6.9",
            ];
            let count = if day == 2 { 5 } else { 4 };
            tickets(&store, &clients[..count], time);
            // A public address of a logon does not count.
            logons(&store, &["192.168.3.9", "192.168.5.9", "192.0.2.9"], time);
            server(
                &store,
                &["192.168.4.9", "192.168.5.8", "198.51.100.9"],
                time,
            );
        }
    }
    let candidate = |range: &str, seen_addrs: &str, counts: [u64; 4]| {
        json!({
            "range": range, "seenAddrs": seen_addrs, "seenAddrsAtLeast": false,
            "routerCount": "0", "values": values(counts),
            "firstDate": date_text(dates.start), "lastDate": date_text(dates.end - 1),
            "sites": [site], "siteUnknown": false, "cgnat": false,
        })
    };
    let public = candidate("203.0.113.0/24", "1", [0, 3, 0, 0]);
    let all = [
        candidate("192.168.1.0/24", "5", [3, 0, 0, 0]),
        candidate("192.168.2.0/24", "1", [0, 3, 0, 0]),
        candidate("192.168.3.0/24", "1", [0, 0, 3, 0]),
        candidate("192.168.4.0/24", "1", [0, 0, 0, 3]),
        candidate("192.168.5.0/24", "5", [3, 3, 3, 3]),
        candidate("192.168.7.0/24", "5", [1, 3, 0, 0]),
        candidate("198.51.100.0/24", "1", [0, 0, 0, 3]),
        public.clone(),
    ];
    assert_eq!(candidates(&schema, now).await, all);

    // A range that only host evidence shows is ignored as any other.
    for (field, listed) in [
        ("ignoreDaiRangeCandidate", &all[..7]),
        ("unignoreDaiRangeCandidate", &all[..]),
    ] {
        let account = if field == "ignoreDaiRangeCandidate" {
            r#", account: "alice""#
        } else {
            ""
        };
        let mutation = format!(
            r#"mutation {{ {field}(customerId: "{CUSTOMER}", range: "203.0.113.0/24"{account}) }}"#
        );
        data_at(&schema, &mutation, now).await;
        assert_eq!(candidates(&schema, now).await, listed, "{field}");
    }

    // While device identification is off, only the sensors count.
    set_enabled(&schema.store(), false);
    assert_eq!(
        candidates(&schema, now).await,
        [
            candidate("192.168.1.0/24", "5", [3, 0, 0, 0]),
            candidate("192.168.5.0/24", "5", [3, 0, 0, 0]),
        ]
    );
}

#[tokio::test]
async fn a_range_routers_advertise_is_a_candidate_with_its_routers_also_with_dai_off() {
    let schema = TestSchema::new().await;
    let (agent, site) = collecting(&schema);
    let now = wall_clock();
    let today = date_of(now);
    {
        let store = schema.store();
        let of = (agent.sensor.as_str(), CUSTOMER);
        for (date, routers) in (today - 3..today).zip([1, 3, 2]) {
            let advertised = [
                ("fd00:0:0:7::/64", routers),
                ("fd00:0:0:8::/64", 2),
                ("2001:db8:1::/48", 1),
            ];
            let evidence = DaiRangeEvidence::RouterAdvertisement;
            range_day_of(&store, of, date, evidence, &advertised, now);
            let seen = [("fd00:0:0:8::/64", 5)];
            range_day_of(&store, of, date, DaiRangeEvidence::Sensor, &seen, now);
        }
    }
    let candidate = |range: &str, seen: u64, routers: u64| {
        json!({
            "range": range, "seenAddrs": seen.to_string(), "seenAddrsAtLeast": false,
            "routerCount": routers.to_string(),
            "values": values_with([if seen > 0 { 3 } else { 0 }, 0, 0, 0], 3),
            "firstDate": date_text(today - 3), "lastDate": date_text(today - 1),
            "sites": [site], "siteUnknown": false, "cgnat": false,
        })
    };
    let expected = [
        // Public.
        candidate("2001:db8:1::/48", 0, 1),
        candidate("fd00:0:0:7::/64", 0, 3),
        candidate("fd00:0:0:8::/64", 5, 2),
    ];
    assert_eq!(candidates(&schema, now).await, expected);
    set_enabled(&schema.store(), false);
    assert_eq!(candidates(&schema, now).await, expected);
}

/// Gives the node `host` to `customer`.
fn give(store: &Store, host: &str, customer: u32) {
    let node = store
        .node_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == host)
        .unwrap();
    let old = NodeUpdate::from(node.clone());
    let mut new = NodeUpdate::from(node.clone());
    for profile in [&mut new.profile, &mut new.profile_draft] {
        profile.as_mut().unwrap().customer_id = customer;
    }
    store.node_map().update(node.id, &old, &new).unwrap();
}

/// Returns the last record time and the cursors `daiCollectionStatus` gives of
/// `sensor` for `customer`, or `None` if it does not list the sensor.
async fn collected(schema: &TestSchema, customer: u32, sensor: &str) -> Option<Value> {
    let query = format!(
        r#"{{ daiCollectionStatus(customerId: "{customer}") {{
            sensors {{ sensor lastRecordTime cursors {{ cursor }} }}
        }} }}"#
    );
    let value = data(schema, &query).await;
    let sensors = value["daiCollectionStatus"]["sensors"].as_array().unwrap();
    let of = sensors.iter().find(|of| of["sensor"] == sensor)?;
    Some(json!([of["lastRecordTime"], of["cursors"]]))
}

/// Returns the sensor and kind of each receipt `daiSensorKindReceipts` gives for
/// `customer`, having asserted that each time lies in the test, from `before` on,
/// and that `daiCollectionStatus` has the same times of the kinds it lists.
async fn receipts(schema: &TestSchema, customer: u32, before: i64) -> Vec<Value> {
    let query = format!(
        r#"{{
            daiSensorKindReceipts(customerId: "{customer}") {{ sensor kind time }}
            daiCollectionStatus(customerId: "{customer}") {{
                sites {{ receipts {{ sensor kind time }} }}
            }}
        }}"#
    );
    let value = data(schema, &query).await;
    let after = wall_clock();
    let receipts = value["daiSensorKindReceipts"].as_array().unwrap();
    for receipt in receipts {
        let time: jiff::Timestamp = receipt["time"].as_str().unwrap().parse().unwrap();
        let time = i64::try_from(time.as_nanosecond()).unwrap();
        assert!((before..=after).contains(&time), "{receipt}");
    }
    let of_sites = value["daiCollectionStatus"]["sites"].as_array().unwrap();
    for receipt in of_sites
        .iter()
        .flat_map(|site| site["receipts"].as_array().unwrap())
    {
        let of_kind = || receipts.iter().filter(|of| of["kind"] == receipt["kind"]);
        if receipt["time"].is_null() {
            assert_eq!(of_kind().count(), 0, "{receipt}");
        } else {
            assert!(of_kind().any(|of| of == receipt), "{receipt}");
        }
    }
    receipts
        .iter()
        .map(|receipt| json!([receipt["sensor"], receipt["kind"]]))
        .collect()
}

#[tokio::test]
async fn each_sensor_has_its_last_receipt_of_each_kind_for_its_customer_only() {
    let schema = TestSchema::new().await;
    let (mut a, _) = collecting(&schema);
    let before = wall_clock();
    let b = {
        let store = schema.store();
        // One without a receipt sorts between the two.
        sensor(&store, "aa.example.com", CUSTOMER);
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let mut b = Agent::start(&store, &b, CUSTOMER);
        a.send(
            &store,
            vec![
                neighbor(a.at(1), "fd00::1", 1),
                ack(a.at(1), "10.0.0.1", 1),
                activity(a.at(1), a.at(2), "10.0.0.1"),
            ],
        );
        b.send(&store, vec![ack(b.at(1), "10.0.0.2", 2)]);
        // A slot without an observation is no receipt.
        b.reach(&store, &[Kind::ArpPair], b.at(10));
        super::enable(&store, OTHER);
        default_site(&store, OTHER);
        b
    };
    let of_a = [
        json!([a.sensor, "DHCP_LEASE"]),
        json!([a.sensor, "IP_ACTIVITY"]),
        json!([a.sensor, "NEIGHBOR_DISCOVERY"]),
    ];
    let of_b = json!([b.sensor, "DHCP_LEASE"]);
    let both = [&of_a[..], std::slice::from_ref(&of_b)].concat();
    assert_eq!(receipts(&schema, CUSTOMER, before).await, both);
    assert_eq!(receipts(&schema, OTHER, before).await, Vec::<Value>::new());
    set_enabled(&schema.store(), false);
    assert_eq!(receipts(&schema, CUSTOMER, before).await, both);
    set_enabled(&schema.store(), true);

    let status = collected(&schema, CUSTOMER, &a.sensor).await.unwrap();
    assert!(status[0].is_string(), "{status}");

    // Neither customer has a time of a sensor that moved.
    let left = wall_clock();
    give(&schema.store(), "a.example.com", OTHER);
    assert_eq!(
        receipts(&schema, CUSTOMER, before).await,
        std::slice::from_ref(&of_b)
    );
    assert_eq!(receipts(&schema, OTHER, before).await, Vec::<Value>::new());
    assert_eq!(collected(&schema, CUSTOMER, &a.sensor).await, None);
    let status = collected(&schema, OTHER, &a.sensor).await.unwrap();
    assert_eq!(status[0], Value::Null);
    // Its cursors start anew after the move.
    for cursor in status[1].as_array().unwrap() {
        let time: jiff::Timestamp = cursor["cursor"].as_str().unwrap().parse().unwrap();
        assert!(time.as_nanosecond() >= i128::from(left), "{cursor}");
    }

    // What it sends from then on is of the new one.
    let moved = wall_clock();
    {
        let store = schema.store();
        let mut a = Agent::start(&store, &a.sensor, OTHER);
        a.send(&store, vec![ack(a.at(1), "10.0.0.1", 1)]);
    }
    assert_eq!(receipts(&schema, OTHER, moved).await, of_a[..1]);
    assert_eq!(receipts(&schema, CUSTOMER, before).await, [of_b]);
}

#[tokio::test]
async fn a_site_that_could_not_be_decided_is_told_and_not_shown_as_the_default_one() {
    let schema = TestSchema::new().await;
    let (agent, default) = office(&schema);
    let first = noon(&agent);
    let now = first + 3 * DAY;
    let north = {
        let store = schema.store();
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let north = store.create_dai_site(CUSTOMER, "North", &[b], &[]).unwrap();
        controller(&store, CUSTOMER, 1, first, "corp.example");
        north
    };
    let rows = [
        ("192.168.1.0/24", None, north.as_str()),
        // Half of the range.
        ("192.168.3.0/25", None, north.as_str()),
    ];
    data(&schema, &replace(0, &rows)).await;
    {
        let store = schema.store();
        for (day, date) in (0..3).zip(date_of(first)..) {
            let clients = [
                "192.168.1.9",
                "192.168.2.9",
                "192.168.3.9",
                "192.168.3.200",
                "192.168.4.9",
            ];
            tickets(&store, &clients, first + day * DAY);
            let blocks = ["192.168.4.0/24", "192.168.5.0/24"];
            range_day(&store, &agent.sensor, CUSTOMER, date, &blocks, now);
        }
    }
    let sites = async || -> Vec<Value> {
        let listed = candidates(&schema, now).await;
        let sites = listed.into_iter();
        sites
            .map(|row| json!([row["range"], row["sites"], row["siteUnknown"]]))
            .collect()
    };
    let expected = [
        json!(["192.168.1.0/24", [north], false]),
        json!(["192.168.2.0/24", [], true]),
        json!(["192.168.3.0/24", [north], true]),
        // The site is that of the sensor.
        json!(["192.168.4.0/24", [default], true]),
        json!(["192.168.5.0/24", [default], false]),
    ];
    assert_eq!(sites().await, expected);
    // A table completed later decides nothing that was counted before.
    data(
        &schema,
        &replace(1, &[("192.168.0.0/16", None, north.as_str())]),
    )
    .await;
    assert_eq!(sites().await, expected);
}

#[tokio::test]
async fn an_ignored_range_leaves_the_candidates_until_it_is_unignored() {
    let schema = TestSchema::new().await;
    let (agent, site) = collecting(&schema);
    let now = wall_clock();
    range_days(
        &schema.store(),
        &agent.sensor,
        CUSTOMER,
        &["10.20.30.0/24", "100.64.1.0/24"],
        now,
    );
    assert_eq!(default_site(&schema.store(), CUSTOMER), site);
    let today = date_of(now);
    let candidate = |range: &str, cgnat: bool| {
        json!({
            "range": range,
            "seenAddrs": "5",
            "seenAddrsAtLeast": false,
            "values": values([3, 0, 0, 0]),
            "firstDate": date_text(today - 3),
            "lastDate": date_text(today - 1),
            "sites": [site],
            "siteUnknown": false,
            "cgnat": cgnat,
        })
    };
    let candidates = format!(
        r#"{{ daiRangeCandidates(customerId: "{CUSTOMER}") {{
            range seenAddrs seenAddrsAtLeast values {{ evidence count }} firstDate lastDate sites siteUnknown cgnat
        }} }}"#
    );
    let ignored = format!(
        r#"{{ daiIgnoredRanges(customerId: "{CUSTOMER}") {{ range ignoredAt account }} }}"#
    );
    let ignore = |range: &str, account: &str| {
        format!(
            r#"mutation {{ ignoreDaiRangeCandidate(customerId: "{CUSTOMER}", range: "{range}", account: "{account}") }}"#
        )
    };
    let unignore = |range: &str| {
        format!(
            r#"mutation {{ unignoreDaiRangeCandidate(customerId: "{CUSTOMER}", range: "{range}") }}"#
        )
    };
    let both = json!({ "daiRangeCandidates": [
        candidate("10.20.30.0/24", false),
        candidate("100.64.1.0/24", true),
    ] });
    assert_eq!(data_at(&schema, &candidates, now).await, both);
    let status =
        format!(r#"{{ daiCollectionStatus(customerId: "{CUSTOMER}") {{ candidateRanges }} }}"#);
    assert_eq!(
        data_at(&schema, &status, now).await,
        json!({ "daiCollectionStatus": { "candidateRanges": "2" } })
    );

    // Ignoring normalizes the range and records the account, trimmed.
    assert_eq!(
        data_at(&schema, &ignore("10.20.30.7/24", "  alice "), now).await,
        json!({ "ignoreDaiRangeCandidate": "10.20.30.0/24" })
    );
    assert_eq!(
        data_at(&schema, &candidates, now).await,
        json!({ "daiRangeCandidates": [candidate("100.64.1.0/24", true)] })
    );
    let alice = json!({ "daiIgnoredRanges": [
        { "range": "10.20.30.0/24", "ignoredAt": rfc3339(now), "account": "alice" },
    ] });
    assert_eq!(data_at(&schema, &ignored, now).await, alice);
    // Again changes nothing.
    data_at(&schema, &ignore("10.20.30.0/24", "bob"), now + MINUTE).await;
    assert_eq!(data_at(&schema, &ignored, now).await, alice);

    for (mutation, cause) in [
        (ignore("10.20.30.0/24", "  "), "account"),
        (ignore("10.20.30", "alice"), "10.20.30"),
        (unignore("not a range"), "not a range"),
    ] {
        let error = refused(&schema, &mutation).await;
        assert!(error.message.contains(cause), "{}", error.message);
    }

    assert_eq!(
        data_at(&schema, &unignore("10.20.30.0/24"), now).await,
        json!({ "unignoreDaiRangeCandidate": true })
    );
    assert_eq!(
        data_at(&schema, &unignore("10.20.30.0/24"), now).await,
        json!({ "unignoreDaiRangeCandidate": false })
    );
    assert_eq!(data_at(&schema, &candidates, now).await, both);
    assert_eq!(
        data_at(&schema, &ignored, now).await,
        json!({ "daiIgnoredRanges": [] })
    );
}

#[tokio::test]
async fn collection_returns_cap_counts_including_repeated_refusals_for_one_name() {
    let schema = TestSchema::new().await;
    crate::graphql::time_series_generation_test_support::insert_internal_network(
        &schema.store(),
        CUSTOMER,
    );
    let (mut agent, _) = collecting(&schema);
    let now = wall_clock() + 8 * DAY;
    {
        let store = schema.store();
        let mut observations: Vec<_> = (1..=200)
            .map(|n| {
                super::kerberos(
                    agent.at(1),
                    "10.0.0.1",
                    &format!("account-{n}"),
                    super::REALM,
                )
            })
            .collect();
        observations.extend((1..=205).map(|n| super::Seen {
            first: agent.at(1),
            last: agent.at(1),
            body: review_protocol::types::DaiObservationBody::ArpPair {
                mac: [2, 0, 1, 0, 0, n],
                ip: super::ip(&format!("10.1.0.{n}")),
                vlan: None,
                gratuitous: false,
            },
        }));
        agent.send(&store, observations);
        while let Some(head) = store.dai_pending_heads().unwrap().into_iter().next() {
            store
                .apply_dai_slot(
                    &head.sensor,
                    head.slot_start,
                    review_database::DAI_APPLY_DEFAULT_MAX_COUNT,
                    now,
                )
                .unwrap();
        }
        // Separate evidence for the same refused name counts three attempts.
        agent.send(
            &store,
            [6, 11, 16]
                .into_iter()
                .map(|minute| {
                    super::kerberos(agent.at(minute), "10.0.0.1", "refused-name", super::REALM)
                })
                .collect(),
        );
        while let Some(head) = store.dai_pending_heads().unwrap().into_iter().next() {
            store
                .apply_dai_slot(
                    &head.sensor,
                    head.slot_start,
                    review_database::DAI_APPLY_DEFAULT_MAX_COUNT,
                    now,
                )
                .unwrap();
        }
    }
    let status = schema.store().dai_collection_status(CUSTOMER, now).unwrap();
    assert_eq!(
        status
            .arp_device_cap_exceeded
            .iter()
            .map(|c| c.count)
            .sum::<u64>(),
        5
    );
    assert_eq!(
        status
            .account_cap_exceeded
            .iter()
            .map(|c| c.count)
            .sum::<u64>(),
        3
    );
    let query = format!(
        r#"{{ daiCollectionStatus(customerId: "{CUSTOMER}") {{
        arpDeviceCapExceeded {{ date count }} accountCapExceeded {{ date serverIp count }}
    }} }}"#
    );
    assert_eq!(
        data_at(&schema, &query, now).await,
        json!({"daiCollectionStatus": {
            "arpDeviceCapExceeded": status.arp_device_cap_exceeded.iter().map(|row| json!({
                "date": date_text(row.date), "count": row.count.to_string(),
            })).collect::<Vec<_>>(),
            "accountCapExceeded": status.account_cap_exceeded.iter().map(|row| json!({
                "date": date_text(row.date), "serverIp": row.server_ip.to_string(), "count": row.count.to_string(),
            })).collect::<Vec<_>>(),
        }})
    );
    let sdl = schema.schema.sdl();
    assert!(sdl.contains("account creation attempts"));
    assert!(sdl.contains("repeated refusals for the same name count each time"));
}

#[tokio::test]
async fn cut_slots_keep_the_stores_ranges_order_counts_and_limit() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let query = format!(
        r#"{{ daiCollectionStatus(customerId: "{CUSTOMER}") {{
        cutSlots {{ ranges {{ sensor kind start end leftOut leftOutOneDevice }} more }}
    }} }}"#
    );
    {
        let store = schema.store();
        agent.cut_slot(&store, Kind::DhcpLease, (9_007_199_254_740_993, 2));
        agent.cut_slot(&store, Kind::DhcpLease, (7, 0));
        agent.cut_slot(&store, Kind::DhcpLease, (0, 11));
        agent.cut_slot(&store, Kind::Kerberos, (13, 0));
    }
    let range = |kind, from, to, left_out: u64, one: u64| {
        json!({
            "sensor": agent.sensor, "kind": kind,
            "start": rfc3339(agent.at(from)), "end": rfc3339(agent.at(to)),
            "leftOut": left_out.to_string(), "leftOutOneDevice": one.to_string(),
        })
    };
    assert_eq!(
        data_at(&schema, &query, agent.at(20)).await,
        json!({
            "daiCollectionStatus": { "cutSlots": { "ranges": [
                range("DHCP_LEASE", 10, 15, 0, 11),
                range("DHCP_LEASE", 0, 10, 9_007_199_254_741_000, 2),
                range("KERBEROS", 0, 5, 13, 0),
            ], "more": false } }
        })
    );

    // Alternating reasons keep the remaining slots as separate ranges.
    let limit = review_database::DAI_CUT_SLOTS_MAX_ENTRIES;
    {
        let store = schema.store();
        for n in 0..limit {
            let counts = if n % 2 == 0 { (17, 0) } else { (0, 19) };
            agent.cut_slot(&store, Kind::DhcpLease, counts);
        }
    }
    let now = agent.at(i64::try_from(limit + 4).unwrap() * 5);
    let status = schema.store().dai_collection_status(CUSTOMER, now).unwrap();
    assert_eq!(status.cut_slots.len(), limit);
    assert!(status.has_more_cut_slots);
    let expected: Vec<_> = (0..limit)
        .rev()
        .map(|n| {
            let start = i64::try_from(n + 3).unwrap() * 5;
            let (left_out, one): (u64, u64) = if n % 2 == 0 { (17, 0) } else { (0, 19) };
            json!({
                "sensor": agent.sensor, "kind": "DHCP_LEASE",
                "start": rfc3339(agent.at(start)), "end": rfc3339(agent.at(start + 5)),
                "leftOut": left_out.to_string(), "leftOutOneDevice": one.to_string(),
            })
        })
        .collect();
    assert_eq!(
        data_at(&schema, &query, now).await,
        json!({
            "daiCollectionStatus": { "cutSlots": { "ranges": expected, "more": true } }
        })
    );
}
