//! The collection status and the candidate unregistered ranges.

use review_database::Store;
use review_protocol::types::{
    DaiObservationKind as Kind, DaiRangeBlock, DaiRangeDay, DaiRangeEvidence, DaiRangeGrant,
    DaiRangeUnit,
};
use serde_json::{Value, json};

use super::devices::collecting;
use super::endpoints::{controller, office, ticket};
use super::logons::record;
use super::{
    CUSTOMER, DAY, HOUR, MINUTE, NS, ack, apply_all, data_at, default_site, refused, rfc3339,
    sensor, wall_clock,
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
    assert_eq!(cursors.len(), 16);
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

/// Stores, for `sensor`, the range day `date`, counting `blocks`.
fn range_day(store: &Store, sensor: &str, customer: u32, date: i32, blocks: &[&str], now: i64) {
    let unit = DaiRangeUnit {
        sensor: sensor.to_string(),
        date,
        evidence: DaiRangeEvidence::Sensor,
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
            .map(|block| DaiRangeBlock {
                block: block.parse().unwrap(),
                distinct_addrs: 5,
                conns: 10,
                saturated: false,
            })
            .collect(),
        subnets: Vec::new(),
    };
    store.send_dai_range_day(&day, now).unwrap();
}

#[tokio::test]
async fn what_endpoints_report_makes_no_range_a_candidate() {
    let schema = TestSchema::new().await;
    let (agent, site) = office(&schema);
    // At noon, so that each ticket is of a date of its own.
    let first = agent.at(0) - agent.at(0).rem_euclid(DAY) + DAY + 12 * HOUR;
    let now = first + 3 * DAY;
    let dates = date_of(first)..date_of(now);
    {
        let store = schema.store();
        controller(&store, CUSTOMER, 1, first, "corp.example");
        for day in 0..3 {
            let time = first + day * DAY;
            // A public range and a private one that no sensor saw, one that a
            // sensor saw on too few dates, and one that it suggests itself.
            let clients = ["203.0.113.9", "192.168.1.9", "192.168.2.9", "192.168.3.9"];
            let tickets = clients.map(|client| ticket(1, time, "alice", client));
            record(&store, tickets, time);
        }
        for date in dates.clone() {
            let blocks = ["192.168.3.0/24", "192.168.4.0/24", "192.168.2.0/24"];
            let count = if date == dates.start { 2 } else { 3 };
            range_day(&store, &agent.sensor, CUSTOMER, date, &blocks[..count], now);
        }
        let stored: Vec<_> = store
            .dai_range_candidates(CUSTOMER, now)
            .unwrap()
            .iter()
            .map(|candidate| candidate.range.to_string())
            .collect();
        assert_eq!(
            stored,
            [
                "192.168.1.0/24",
                "192.168.2.0/24",
                "192.168.3.0/24",
                "192.168.4.0/24",
                "203.0.113.0/24",
            ]
        );
    }
    let query = format!(
        r#"{{
            daiRangeCandidates(customerId: "{CUSTOMER}") {{
                range seenAddrs seenAddrsAtLeast values {{ evidence count }} firstDate lastDate sites cgnat
            }}
            daiCollectionStatus(customerId: "{CUSTOMER}") {{ candidateRanges }}
        }}"#
    );
    let candidate = |range: &str| {
        json!({
            "range": range, "seenAddrs": "5", "seenAddrsAtLeast": false,
            "values": [{ "evidence": "SENSOR", "count": "3" }],
            "firstDate": date_text(dates.start), "lastDate": date_text(dates.end - 1),
            "sites": [site], "cgnat": false,
        })
    };
    assert_eq!(
        data_at(&schema, &query, now).await,
        json!({
            "daiRangeCandidates": [candidate("192.168.3.0/24"), candidate("192.168.4.0/24")],
            "daiCollectionStatus": { "candidateRanges": "2" },
        })
    );
}

/// The store gives what sensors and endpoints tell of a range as one, so the
/// part of the sensors cannot be told. If a release of it gives them apart, the
/// comparison of the two candidates here fails, and `sensor_candidates` can
/// decide by the sensors alone.
#[tokio::test]
async fn a_range_that_sensors_and_endpoints_saw_covers_both() {
    let schema = TestSchema::new().await;
    let (agent, site) = office(&schema);
    // At noon, so that each ticket is of a date of its own.
    let first = agent.at(0) - agent.at(0).rem_euclid(DAY) + DAY + 12 * HOUR;
    let now = first + 4 * DAY;
    let dates = date_of(first)..date_of(now);
    // One sensor saw the first range on three dates, three sensors saw the
    // second on one, and endpoints told of both on the same three dates.
    let three_dates = "192.168.1.0/24";
    let three_sensors = "192.168.2.0/24";
    // A sensor saw this one on three dates, and an endpoint on the one before.
    let earlier = "192.168.3.0/24";
    {
        let store = schema.store();
        controller(&store, CUSTOMER, 1, first, "corp.example");
        record(&store, [ticket(1, first, "alice", "192.168.3.9")], first);
        for day in 1..4 {
            let time = first + day * DAY;
            let clients = ["192.168.1.9", "192.168.2.9"];
            let tickets = clients.map(|client| ticket(1, time, "alice", client));
            record(&store, tickets, time);
        }
        let middle = dates.start + 2;
        for date in dates.start + 1..dates.end {
            let blocks = [three_dates, earlier, three_sensors];
            let count = if date == middle { 3 } else { 2 };
            range_day(&store, &agent.sensor, CUSTOMER, date, &blocks[..count], now);
        }
        for host in ["second", "third"] {
            let sensor = sensor(&store, host, CUSTOMER);
            range_day(&store, &sensor, CUSTOMER, middle, &[three_sensors], now);
        }
        let stored = store.dai_range_candidates(CUSTOMER, now).unwrap();
        let find = |range: &str| {
            let mut found = stored.iter().filter(|c| c.range.to_string() == range);
            found.next().unwrap().clone()
        };
        let mut other = find(three_sensors);
        other.range = find(three_dates).range;
        assert_eq!(other, find(three_dates));
    }
    let query = format!(
        r#"{{
            daiRangeCandidates(customerId: "{CUSTOMER}") {{
                range seenAddrs values {{ evidence count }} firstDate lastDate sites
            }}
            daiCollectionStatus(customerId: "{CUSTOMER}") {{ candidateRanges }}
        }}"#
    );
    let candidate = |range: &str, first_date: i32| {
        json!({
            "range": range, "seenAddrs": "5",
            "values": [{ "evidence": "SENSOR", "count": "3" }],
            "firstDate": date_text(first_date), "lastDate": date_text(dates.end - 1),
            "sites": [site],
        })
    };
    assert_eq!(
        data_at(&schema, &query, now).await,
        json!({
            "daiRangeCandidates": [
                candidate(three_dates, dates.start + 1),
                candidate(three_sensors, dates.start + 1),
                candidate(earlier, dates.start),
            ],
            "daiCollectionStatus": { "candidateRanges": "3" },
        })
    );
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
            "values": [{ "evidence": "SENSOR", "count": "3" }],
            "firstDate": date_text(today - 3),
            "lastDate": date_text(today - 1),
            "sites": [site],
            "cgnat": cgnat,
        })
    };
    let candidates = format!(
        r#"{{ daiRangeCandidates(customerId: "{CUSTOMER}") {{
            range seenAddrs seenAddrsAtLeast values {{ evidence count }} firstDate lastDate sites cgnat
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
