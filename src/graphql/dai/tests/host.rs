//! The collection of the evidence endpoints send, and the domain controllers.

use review_database::{DaiAuditPolicyState, DaiSettings, DaiSettingsUpdate, Store};
use review_protocol::types::{
    DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservation, DaiHostObservationBody,
    DaiHostOsFamily, DaiHostRecordTime, DaiHostStatus, DaiHostTimeRange,
    DaiObservationKind as Kind, HostAccountName,
};
use serde_json::{Value, json};

use super::endpoints::{
    APPLY_DELAY, DOMAIN_SID, apply_host, controller, enroll, id, interfaces, internal_networks,
    office, os_table, process, send, status, ticket,
};
use super::{
    CUSTOMER, DAY, HOUR, MINUTE, OTHER, SLOT, code, data, data_at, enable, ip, refused, rfc3339,
    sensor, wall_clock,
};
use crate::graphql::TestSchema;

const AGENT: &str = "agent@node1.example";
const HOST_KINDS: [Kind; 4] = [
    Kind::DcLog,
    Kind::WindowsLogon,
    Kind::LinuxLogon,
    Kind::HostState,
];

fn collection(customer: u32) -> String {
    format!(
        r#"{{ daiHostCollection(customerId: "{customer}") {{
            extractor {{ agent statusReceivedAt extractingSince storedUntil }}
            kinds {{ kind endpoints lastRecordTime }}
            oldestPendingSlot
            gaps {{ start end cause }}
            endpointAddressesWithoutSite {{ network addresses }}
            clientAddressesWithoutSite {{ network addresses }}
            queuedMerges endpointsWithoutInterfaceTable auditPolicyOffEndpoints
            domainControllers {{
                endpointId confirmed denied firstConfirmedAt lastRecordTime auditPolicy
                domainSid domainName domainNameDiffers
            }}
            logonsWithoutDevice {{ date count }}
            accountCapExceeded {{ date endpointId count }}
        }} }}"#
    )
}

async fn collected(schema: &TestSchema, customer: u32, now: i64) -> Value {
    data_at(schema, &collection(customer), now).await["daiHostCollection"].clone()
}

/// Returns the collection of a customer without anything but `given`.
fn nothing_but(given: &Value) -> Value {
    let kinds = ["DC_LOG", "WINDOWS_LOGON", "LINUX_LOGON", "HOST_STATE"]
        .map(|kind| json!({ "kind": kind, "endpoints": "0", "lastRecordTime": null }));
    let mut value = json!({
        "extractor": null,
        "kinds": kinds,
        "oldestPendingSlot": null, "gaps": [], "endpointAddressesWithoutSite": [],
        "clientAddressesWithoutSite": [], "queuedMerges": "0",
        "endpointsWithoutInterfaceTable": "0", "auditPolicyOffEndpoints": "0",
        "domainControllers": [], "logonsWithoutDevice": [], "accountCapExceeded": [],
    });
    for (name, field) in given.as_object().unwrap() {
        assert!(value.get(name).is_some(), "{name}");
        value[name] = field.clone();
    }
    value
}

/// Turns device identification of `customer` on or off, with `kinds` as its
/// only host kinds.
pub(super) fn switch(store: &Store, customer: u32, on: bool, kinds: &[Kind]) {
    let stored = store.dai_settings(customer).unwrap();
    store
        .set_dai_settings(
            customer,
            stored.revision,
            &DaiSettingsUpdate {
                observation_kinds: DaiSettings::default().enabled_observation_kinds(),
                device_account_identification: on,
                inactivity_multiplier: stored.inactivity_multiplier,
                no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
                evidence_aging_secs: stored.evidence_aging_secs,
                kerberos_preauth_realms: Vec::new(),
                coverage_alert_percent: None,
                history_retention_days: None,
                host_kinds: Some(kinds.to_vec()),
            },
        )
        .unwrap();
}

fn agent_status(customer: u32, extracting_since: Option<i64>, stored_until: i64) -> DaiHostStatus {
    DaiHostStatus {
        customer_id: customer,
        extracting_since,
        last_record_time: Vec::new(),
        stored_until,
        dropped: Vec::new(),
    }
}

/// Returns a logon of `account` of the domain `corp.example` over the network
/// on the Windows endpoint `n`.
fn windows_logon(n: u8, time: i64, account: &str, remote: Option<&str>) -> DaiHostObservation {
    logon(n, time, DaiHostOsFamily::Windows, account, remote)
}

pub(super) fn logon(
    n: u8,
    time: i64,
    os: DaiHostOsFamily,
    account: &str,
    remote: Option<&str>,
) -> DaiHostObservation {
    DaiHostObservation {
        endpoint: id(n),
        first_seen: time,
        last_seen: time,
        count: 1,
        body: DaiHostObservationBody::Logon {
            os,
            way: DaiHostLogonWay::Network,
            phase: DaiHostLogonPhase::Start,
            account: HostAccountName {
                name: account.to_string(),
                domain: Some("corp.example".to_string()),
                sid: None,
            },
            session: None,
            linked_session: None,
            remote_ip: remote.map(ip),
            time: None,
        },
    }
}

/// Returns the UTC date of `time`.
fn date(time: i64) -> String {
    rfc3339(time)[..10].to_string()
}

/// Returns the start of the current slot.
fn slot_start() -> i64 {
    let now = wall_clock();
    now - now.rem_euclid(SLOT)
}

#[tokio::test]
async fn a_customer_with_neither_an_extractor_nor_evidence_has_an_empty_collection() {
    let schema = TestSchema::new().await;
    assert_eq!(
        data(&schema, &collection(CUSTOMER)).await["daiHostCollection"],
        nothing_but(&json!({}))
    );
    {
        let store = schema.store();
        enable(&store, CUSTOMER);
        enroll(&store, CUSTOMER, &[1]);
    }
    assert_eq!(
        collected(&schema, CUSTOMER, wall_clock()).await,
        nothing_but(&json!({}))
    );
}

#[tokio::test]
async fn the_extractor_is_returned_with_what_its_last_status_says() {
    let schema = TestSchema::new().await;
    let now = slot_start();
    enable(&schema.store(), CUSTOMER);
    enable(&schema.store(), OTHER);

    let record = || {
        schema
            .store()
            .record_dai_host_extractor(CUSTOMER, AGENT)
            .unwrap();
    };
    let without_status = nothing_but(&json!({ "extractor": {
        "agent": AGENT, "statusReceivedAt": null, "extractingSince": null, "storedUntil": null,
    } }));
    record();
    assert_eq!(collected(&schema, CUSTOMER, now).await, without_status);

    // A status of an agent that is not extracting.
    schema
        .store()
        .store_dai_host_status(AGENT, &agent_status(CUSTOMER, None, now), now)
        .unwrap();
    assert_eq!(
        collected(&schema, CUSTOMER, now).await["extractor"],
        json!({
            "agent": AGENT, "statusReceivedAt": rfc3339(now), "extractingSince": null,
            "storedUntil": null,
        })
    );

    // One of an agent that is.
    let mut extracting = agent_status(CUSTOMER, Some(now - HOUR), now + MINUTE);
    extracting.last_record_time = vec![
        DaiHostRecordTime {
            kind: Kind::DcLog,
            time: now - 1,
        },
        DaiHostRecordTime {
            kind: Kind::LinuxLogon,
            time: now - 2,
        },
        DaiHostRecordTime {
            kind: Kind::HostState,
            time: now - 3,
        },
    ];
    schema
        .store()
        .store_dai_host_status(AGENT, &extracting, now + 2 * MINUTE)
        .unwrap();
    let kind = |kind: &str, time: Option<i64>| json!({ "kind": kind, "endpoints": "0", "lastRecordTime": time.map(rfc3339) });
    assert_eq!(
        collected(&schema, CUSTOMER, now + 3 * MINUTE).await,
        nothing_but(&json!({
            "extractor": {
                "agent": AGENT, "statusReceivedAt": rfc3339(now + 2 * MINUTE),
                "extractingSince": rfc3339(now - HOUR), "storedUntil": rfc3339(now + MINUTE),
            },
            "kinds": [
                kind("DC_LOG", Some(now - 1)), kind("WINDOWS_LOGON", None),
                kind("LINUX_LOGON", Some(now - 2)), kind("HOST_STATE", Some(now - 3)),
            ],
        }))
    );
    assert_eq!(
        collected(&schema, OTHER, now + 3 * MINUTE).await,
        nothing_but(&json!({}))
    );

    // Of another agent that takes the role, the store keeps the status of the
    // one before until it sends its own.
    schema
        .store()
        .record_dai_host_extractor(CUSTOMER, "agent@node2.example")
        .unwrap();
    let extractor = collected(&schema, CUSTOMER, now + 3 * MINUTE).await["extractor"].clone();
    assert_eq!(
        extractor,
        json!({
            "agent": "agent@node2.example", "statusReceivedAt": rfc3339(now + 2 * MINUTE),
            "extractingSince": rfc3339(now - HOUR), "storedUntil": rfc3339(now + MINUTE),
        })
    );

    // Off, there is none, and on again none until an agent takes the role.
    for (on, kinds) in [(false, HOST_KINDS.as_slice()), (true, &[])] {
        switch(&schema.store(), CUSTOMER, on, kinds);
        record();
        assert_eq!(
            collected(&schema, CUSTOMER, now + 3 * MINUTE).await,
            nothing_but(&json!({})),
            "{on} {kinds:?}"
        );
        switch(&schema.store(), CUSTOMER, true, &HOST_KINDS);
        assert_eq!(
            collected(&schema, CUSTOMER, now + 3 * MINUTE).await,
            nothing_but(&json!({}))
        );
        record();
        assert_eq!(
            collected(&schema, CUSTOMER, now + 3 * MINUTE).await,
            without_status
        );
    }
}

#[tokio::test]
async fn a_status_without_a_kind_keeps_the_last_record_time_of_the_kind() {
    let schema = TestSchema::new().await;
    let now = slot_start();
    enable(&schema.store(), CUSTOMER);
    let send_status = |agent: &str, since: Option<i64>, times: &[(Kind, i64)], received: i64| {
        let mut status = agent_status(CUSTOMER, since, received);
        status.last_record_time = times
            .iter()
            .map(|&(kind, time)| DaiHostRecordTime { kind, time })
            .collect();
        schema
            .store()
            .store_dai_host_status(agent, &status, received)
            .unwrap();
    };
    let kinds = |times: [Option<i64>; 4]| {
        let names = ["DC_LOG", "WINDOWS_LOGON", "LINUX_LOGON", "HOST_STATE"];
        let row = |(kind, time): (&str, Option<i64>)| json!({ "kind": kind, "endpoints": "0", "lastRecordTime": time.map(rfc3339) });
        Value::from_iter(names.into_iter().zip(times).map(row))
    };

    let since = Some(now - HOUR);
    let first = [(Kind::DcLog, now - 5), (Kind::WindowsLogon, now - 4)];
    send_status(AGENT, since, &first, now);
    let value = collected(&schema, CUSTOMER, now).await;
    assert_eq!(
        value["kinds"],
        kinds([Some(now - 5), Some(now - 4), None, None])
    );

    // The next status names only one of the two kinds.
    let second = now + MINUTE;
    send_status(AGENT, since, &[(Kind::WindowsLogon, now + 1)], second);
    let value = collected(&schema, CUSTOMER, second).await;
    assert_eq!(value["extractor"]["statusReceivedAt"], rfc3339(second));
    assert_eq!(
        value["kinds"],
        kinds([Some(now - 5), Some(now + 1), None, None])
    );

    // One of another agent that is not extracting names none, and leaves
    // `storedUntil` too.
    let third = now + 2 * MINUTE;
    send_status("agent@node2.example", None, &[], third);
    let value = collected(&schema, CUSTOMER, third).await;
    assert_eq!(
        value["extractor"],
        json!({
            "agent": "agent@node2.example", "statusReceivedAt": rfc3339(third),
            "extractingSince": null, "storedUntil": rfc3339(second),
        })
    );
    assert_eq!(
        value["kinds"],
        kinds([Some(now - 5), Some(now + 1), None, None])
    );
}

#[tokio::test]
async fn each_kind_counts_its_endpoints_of_the_last_24_hours() {
    let schema = TestSchema::new().await;
    let time = slot_start();
    {
        let store = schema.store();
        for customer in [CUSTOMER, OTHER] {
            enable(&store, customer);
        }
        enroll(&store, CUSTOMER, &[1, 2, 3, 4]);
        enroll(&store, OTHER, &[5]);
        send(
            &store,
            CUSTOMER,
            Kind::LinuxLogon,
            [1, 2, 3]
                .map(|n| logon(n, time, DaiHostOsFamily::Linux, "alice", None))
                .to_vec(),
            time,
        );
        send(
            &store,
            CUSTOMER,
            Kind::WindowsLogon,
            // Two of one endpoint count once.
            vec![
                windows_logon(3, time - SLOT, "alice", None),
                windows_logon(3, time - SLOT, "bob", None),
                windows_logon(4, time - SLOT, "bob", None),
            ],
            time,
        );
        send(
            &store,
            CUSTOMER,
            Kind::DcLog,
            vec![ticket(1, time, "alice", "10.0.0.1")],
            time,
        );
        for n in 1..=4 {
            interfaces(&store, CUSTOMER, n, time, &[(n, "10.0.0.1")]);
        }
        send(
            &store,
            OTHER,
            Kind::WindowsLogon,
            vec![windows_logon(5, time, "carol", None)],
            time,
        );
    }
    let kinds = |counts: [&str; 4]| {
        let names = ["DC_LOG", "WINDOWS_LOGON", "LINUX_LOGON", "HOST_STATE"];
        let row =
            |(kind, count)| json!({ "kind": kind, "endpoints": count, "lastRecordTime": null });
        Value::from_iter(names.into_iter().zip(counts).map(row))
    };
    let value = collected(&schema, CUSTOMER, time).await;
    assert_eq!(value["kinds"], kinds(["1", "2", "3", "4"]));
    assert_eq!(value["oldestPendingSlot"], rfc3339(time - SLOT));
    let other = collected(&schema, OTHER, time).await;
    assert_eq!(other["kinds"], kinds(["0", "1", "0", "0"]));
    assert_eq!(other["oldestPendingSlot"], rfc3339(time));

    // Applied observations count too, but are not pending. The record of the
    // log waits, as nothing tells whether its endpoint is a domain controller.
    apply_host(&schema.store(), CUSTOMER, time);
    let value = collected(&schema, CUSTOMER, time + DAY).await;
    assert_eq!(value["kinds"], kinds(["1", "2", "3", "4"]));
    assert_eq!(value["oldestPendingSlot"], Value::Null);
    let value = collected(&schema, CUSTOMER, time + DAY + 1).await;
    assert_eq!(value["kinds"], kinds(["0", "0", "0", "0"]));
}

#[tokio::test]
async fn an_account_that_exists_only_on_one_host_has_its_plain_name() {
    let schema = TestSchema::new().await;
    let time = slot_start();
    {
        let store = schema.store();
        enable(&store, CUSTOMER);
        enroll(&store, CUSTOMER, &[1, 2]);
        let logons = [1, 2]
            .map(|n| {
                let mut logon = logon(n, time, DaiHostOsFamily::Linux, "root", None);
                if let DaiHostObservationBody::Logon { account, .. } = &mut logon.body {
                    account.domain = None;
                }
                logon
            })
            .to_vec();
        send(&store, CUSTOMER, Kind::LinuxLogon, logons, time);
        apply_host(&store, CUSTOMER, time);
    }
    let query = format!(r#"{{ daiAccounts(customerId: "{CUSTOMER}") {{ nodes {{ name }} }} }}"#);
    // One account for each host, neither named after its endpoint.
    assert_eq!(
        data_at(&schema, &query, time).await["daiAccounts"]["nodes"],
        json!([{ "name": "ROOT" }, { "name": "ROOT" }])
    );
}

#[tokio::test]
async fn gaps_of_the_last_30_days_are_listed_latest_start_first() {
    let schema = TestSchema::new().await;
    let now = slot_start();
    let oldest = now - 30 * DAY;
    {
        let store = schema.store();
        for customer in [CUSTOMER, OTHER] {
            enable(&store, customer);
        }
        let first = agent_status(CUSTOMER, Some(now - 5 * HOUR), now - 4 * HOUR);
        store.store_dai_host_status(AGENT, &first, now).unwrap();
        // It received nothing from the end of the last status until it
        // started again.
        let mut second = agent_status(CUSTOMER, Some(now - 2 * HOUR), now);
        second.dropped = [
            (now - HOUR, now - MINUTE),
            // These two end on either side of 30 days ago.
            (oldest - 2 * DAY, oldest - 1),
            (oldest - DAY, oldest),
        ]
        .map(|(start, end)| DaiHostTimeRange { start, end })
        .to_vec();
        store.store_dai_host_status(AGENT, &second, now).unwrap();
        let mut other = agent_status(OTHER, Some(now), now);
        other.dropped = vec![DaiHostTimeRange {
            start: now - DAY,
            end: now - HOUR,
        }];
        store.store_dai_host_status(AGENT, &other, now).unwrap();
    }
    let gap = |start: i64, end: i64, cause: &str| json!({ "start": rfc3339(start), "end": rfc3339(end), "cause": cause });
    assert_eq!(
        collected(&schema, CUSTOMER, now).await["gaps"],
        json!([
            gap(now - HOUR, now - MINUTE, "DROPPED"),
            gap(now - 4 * HOUR, now - 2 * HOUR, "INTERRUPTED"),
            gap(oldest - DAY, oldest, "DROPPED"),
        ])
    );
    assert_eq!(
        collected(&schema, OTHER, now).await["gaps"],
        json!([gap(now - DAY, now - HOUR, "DROPPED")])
    );
}

#[tokio::test]
async fn at_most_100_gaps_are_listed_those_that_start_last() {
    let schema = TestSchema::new().await;
    let now = slot_start();
    let start = |nth: i64| now - nth * HOUR;
    {
        let store = schema.store();
        enable(&store, CUSTOMER);
        let mut status = agent_status(CUSTOMER, Some(now), now);
        status.dropped = (1..=103)
            .map(|nth| DaiHostTimeRange {
                start: start(nth),
                end: start(nth) + MINUTE,
            })
            .collect();
        store.store_dai_host_status(AGENT, &status, now).unwrap();
    }
    let value = collected(&schema, CUSTOMER, now).await;
    let starts: Vec<&Value> = value["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| &gap["start"])
        .collect();
    let expected: Vec<String> = (1..=100).map(|nth| rfc3339(start(nth))).collect();
    assert_eq!(json!(starts), json!(expected));
}

#[tokio::test]
async fn addresses_whose_site_is_unknown_are_counted_by_network_until_24_hours_passed() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let time = agent.at(6);
    let site = {
        let store = schema.store();
        // Two sites in use, so an address alone does not tell its site.
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let site = store.create_dai_site(CUSTOMER, "East", &[b], &[]).unwrap();
        controller(&store, CUSTOMER, 1, time, "corp.example");
        send(
            &store,
            CUSTOMER,
            Kind::DcLog,
            [
                ("alice", "10.1.0.1"),
                ("alice", "10.2.0.1"),
                ("alice", "10.2.0.2"),
                ("bob", "10.2.0.2"),
                ("bob", "fd00:0:0:5::1"),
                // Not internal, so no evidence with any site.
                ("bob", "203.0.113.1"),
            ]
            .map(|(account, client)| ticket(1, time, account, client))
            .to_vec(),
            time,
        );
        apply_host(&store, CUSTOMER, time);

        let addresses = ["10.3.0.1", "10.3.0.2", "10.4.0.1"];
        interfaces(
            &store,
            CUSTOMER,
            2,
            time - APPLY_DELAY,
            &[(8, addresses[0]), (9, addresses[1]), (10, addresses[2])],
        );
        for reported in [time - APPLY_DELAY, time - APPLY_DELAY + SLOT] {
            store
                .store_dai_endpoint_report(&status(2, reported, &addresses))
                .unwrap();
            process(&store, CUSTOMER, &[2], reported);
        }
        process(&store, CUSTOMER, &[2], time);
        site
    };
    let network =
        |network: &str, addresses: &str| json!({ "network": network, "addresses": addresses });
    let clients = json!([
        network("10.2.0.0/24", "2"),
        network("10.1.0.0/24", "1"),
        network("fd00:0:0:5::/64", "1"),
    ]);
    let endpoints = json!([network("10.3.0.0/24", "2"), network("10.4.0.0/24", "1")]);
    let value = collected(&schema, CUSTOMER, time).await;
    assert_eq!(value["clientAddressesWithoutSite"], clients);
    assert_eq!(value["endpointAddressesWithoutSite"], endpoints);
    assert_eq!(
        collected(&schema, OTHER, time).await,
        nothing_but(&json!({}))
    );

    // A row for them does not take them out at once.
    let mutation = format!(
        r#"mutation {{ replaceDaiNetworkSites(customerId: "{CUSTOMER}", revision: "0", rows: [
            {{ network: "10.0.0.0/8", site: "{site}" }}
        ]) }}"#
    );
    data(&schema, &mutation).await;
    let value = collected(&schema, CUSTOMER, time + DAY).await;
    assert_eq!(value["clientAddressesWithoutSite"], clients);
    let value = collected(&schema, CUSTOMER, time + DAY + 1).await;
    assert_eq!(value["clientAddressesWithoutSite"], json!([]));
    assert_eq!(value["endpointAddressesWithoutSite"], json!([]));
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture of two customers for all counts.
async fn the_counts_are_those_of_the_customer_alone() {
    let schema = TestSchema::new().await;
    // The daily cap applies from 7 days after the first enabling. At noon, the
    // next slot is of the same date.
    let now = wall_clock();
    let time = now - now.rem_euclid(DAY) + 8 * DAY + 12 * HOUR;
    {
        let store = schema.store();
        for (customer, endpoints) in [(CUSTOMER, &[1, 2, 3, 4][..]), (OTHER, &[5])] {
            enable(&store, customer);
            internal_networks(&store, customer);
            enroll(&store, customer, endpoints);
        }
        let report = |n, audit_policy| {
            let mut report = status(n, time, &[]);
            report.audit_policy = audit_policy;
            store.store_dai_endpoint_report(&report).unwrap();
        };
        report(1, DaiAuditPolicyState::Off);
        report(2, DaiAuditPolicyState::Off);
        report(3, DaiAuditPolicyState::Applied);
        report(5, DaiAuditPolicyState::Applied);
        // Endpoint 2 alone gets a device.
        interfaces(&store, CUSTOMER, 2, time, &[(2, "10.0.0.2")]);
        process(&store, CUSTOMER, &[1, 2, 3], time);
        process(&store, OTHER, &[5], time);

        // 200 accounts a day; the last 2 names are refused, one of them again
        // in the next slot. No logon of endpoint 1 is counted on a device, and
        // only those of a known account are counted at all.
        let logons: Vec<_> = (1..=202)
            .map(|nth| windows_logon(1, time, &format!("user-{nth:03}"), None))
            .collect();
        send(&store, CUSTOMER, Kind::WindowsLogon, logons, time);
        apply_host(&store, CUSTOMER, time);
    }
    let first = collected(&schema, CUSTOMER, time).await;
    assert_eq!(
        first["accountCapExceeded"],
        json!([{ "date": date(time), "endpointId": id(1).to_string(), "count": "2" }])
    );
    // A name refused before is counted again.
    let refused_name = {
        let store = schema.store();
        let known: Vec<String> = store
            .dai_accounts(
                CUSTOMER,
                &review_database::DaiAccountFilter::default(),
                &review_database::DaiPageRequest {
                    from: None,
                    direction: review_database::DaiPageDirection::Forward,
                    limit: 1000,
                },
                time,
            )
            .unwrap()
            .rows
            .into_iter()
            .map(|row| row.name)
            .collect();
        assert_eq!(known.len(), 200);
        (1..=202)
            .map(|nth| format!("user-{nth:03}"))
            .find(|name| {
                !known
                    .iter()
                    .any(|known| known.to_lowercase().ends_with(name))
            })
            .unwrap()
    };
    {
        let store = schema.store();
        let again = vec![windows_logon(1, time + SLOT, &refused_name, None)];
        send(&store, CUSTOMER, Kind::WindowsLogon, again, time + SLOT);
        apply_host(&store, CUSTOMER, time + SLOT);
    }

    let now = time + SLOT;
    let value = collected(&schema, CUSTOMER, now).await;
    let stored = schema
        .store()
        .dai_host_collection_status(CUSTOMER, now)
        .unwrap();
    assert_eq!(
        stored
            .account_cap_exceeded
            .iter()
            .map(|row| row.count)
            .sum::<u64>(),
        3
    );
    assert_eq!(
        value["accountCapExceeded"],
        Value::from_iter(stored.account_cap_exceeded.iter().map(|row| json!({
            "date": date(i64::from(row.date) * DAY), "endpointId": row.endpoint.to_string(),
            "count": row.count.to_string(),
        })))
    );
    assert_eq!(
        value["logonsWithoutDevice"],
        json!([{ "date": date(time), "count": "200" }])
    );
    assert_eq!(value["auditPolicyOffEndpoints"], "2");
    assert_eq!(value["endpointsWithoutInterfaceTable"], "2");
    assert_eq!(value["queuedMerges"], "0");
    assert_eq!(
        collected(&schema, OTHER, now).await,
        nothing_but(&json!({ "endpointsWithoutInterfaceTable": "1" }))
    );

    // The endpoints that reported count for 24 hours.
    let value = collected(&schema, CUSTOMER, time + DAY).await;
    assert_eq!(value["auditPolicyOffEndpoints"], "2");
    let value = collected(&schema, CUSTOMER, time + DAY + 1).await;
    assert_eq!(value["auditPolicyOffEndpoints"], "0");
    assert_eq!(value["endpointsWithoutInterfaceTable"], "0");
}

fn deny(customer: u32, endpoint: &str, denied: bool) -> String {
    format!(
        r#"mutation {{ setDaiDomainController(customerId: "{customer}", endpointId: "{endpoint}", denied: {denied}) }}"#
    )
}

/// Returns a domain controller of `endpoint` that is and has nothing but
/// `given`.
fn listed(endpoint: u8, given: &Value) -> Value {
    let mut value = json!({
        "endpointId": id(endpoint).to_string(), "confirmed": false, "denied": false,
        "firstConfirmedAt": null, "lastRecordTime": null, "auditPolicy": null,
        "domainSid": null, "domainName": null, "domainNameDiffers": false,
    });
    for (name, field) in given.as_object().unwrap() {
        assert!(value.get(name).is_some(), "{name}");
        value[name] = field.clone();
    }
    value
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One controller of each kind, listed together.
async fn domain_controllers_are_listed_by_what_makes_them_one() {
    let schema = TestSchema::new().await;
    let time = slot_start();
    {
        let store = schema.store();
        for (customer, endpoints) in [(CUSTOMER, &[1, 2, 3, 4, 5, 6][..]), (OTHER, &[9])] {
            enable(&store, customer);
            internal_networks(&store, customer);
            enroll(&store, customer, endpoints);
        }
        // The records of endpoint 4 are used while `HOST_STATE` is off.
        switch(
            &store,
            CUSTOMER,
            true,
            &[Kind::DcLog, Kind::WindowsLogon, Kind::LinuxLogon],
        );
        send(
            &store,
            CUSTOMER,
            Kind::DcLog,
            vec![ticket(4, time, "alice", "10.0.0.1")],
            time,
        );
        apply_host(&store, CUSTOMER, time);
        switch(&store, CUSTOMER, true, &HOST_KINDS);

        controller(&store, CUSTOMER, 1, time, "corp.example");
        // Endpoint 2 was one until it said otherwise.
        controller(&store, CUSTOMER, 2, time, "corp.example");
        os_table(
            &store,
            CUSTOMER,
            2,
            time + MINUTE,
            ("member_server", "corp.example"),
        );
        controller(&store, CUSTOMER, 5, time + MINUTE, "evil.example");
        controller(&store, OTHER, 9, time + MINUTE, "other.example");
        for (n, audit_policy) in [
            (1, DaiAuditPolicyState::Applied),
            (2, DaiAuditPolicyState::ManagedByGpo),
            (4, DaiAuditPolicyState::Off),
            (5, DaiAuditPolicyState::Other),
        ] {
            let mut report = status(n, time, &[]);
            report.audit_policy = audit_policy;
            store.store_dai_endpoint_report(&report).unwrap();
        }
    }
    let now = time + 2 * MINUTE;
    let set = |endpoint: u8, denied| deny(CUSTOMER, &id(endpoint).to_string(), denied);
    let done = json!({ "setDaiDomainController": true });
    assert_eq!(data_at(&schema, &set(3, true), now).await, done);

    let first = listed(
        1,
        &json!({
            "confirmed": true, "firstConfirmedAt": rfc3339(time), "auditPolicy": "APPLIED",
            "domainSid": DOMAIN_SID, "domainName": "CORP.EXAMPLE",
        }),
    );
    let others = [
        listed(
            2,
            &json!({ "firstConfirmedAt": rfc3339(time), "auditPolicy": "GPO_MANAGED" }),
        ),
        listed(3, &json!({ "denied": true })),
        listed(
            4,
            &json!({ "lastRecordTime": rfc3339(time), "auditPolicy": "OFF" }),
        ),
        listed(
            5,
            &json!({
                "confirmed": true, "firstConfirmedAt": rfc3339(time + MINUTE),
                "auditPolicy": "OTHER", "domainSid": DOMAIN_SID, "domainName": "EVIL.EXAMPLE",
                "domainNameDiffers": true,
            }),
        ),
    ];
    let all = |first: &Value| Value::from_iter(std::iter::once(first).chain(&others).cloned());
    let controllers = |customer, now| {
        let schema = &schema;
        async move { collected(schema, customer, now).await["domainControllers"].clone() }
    };
    assert_eq!(controllers(CUSTOMER, now).await, all(&first));
    let theirs = listed(
        9,
        &json!({
            "confirmed": true, "firstConfirmedAt": rfc3339(time + MINUTE),
            "domainSid": DOMAIN_SID, "domainName": "OTHER.EXAMPLE",
        }),
    );
    assert_eq!(controllers(OTHER, now).await, json!([theirs]));

    // Denied, it is no confirmed one and states nothing. Twice is as once.
    let denied = listed(
        1,
        &json!({
            "denied": true, "firstConfirmedAt": rfc3339(time), "auditPolicy": "APPLIED",
        }),
    );
    for _ in 0..2 {
        assert_eq!(data_at(&schema, &set(1, true), now).await, done);
        assert_eq!(controllers(CUSTOMER, now).await, all(&denied));
    }
    // Taken back, also twice, it is one again, first confirmed when it was.
    for _ in 0..2 {
        assert_eq!(data_at(&schema, &set(1, false), now + MINUTE).await, done);
        assert_eq!(controllers(CUSTOMER, now + MINUTE).await, all(&first));
    }
    // One that is not listed stays so.
    assert_eq!(data_at(&schema, &set(6, false), now).await, done);
    assert_eq!(controllers(CUSTOMER, now + MINUTE).await, all(&first));

    // The os table that makes it one counts for 30 days.
    let late = controllers(CUSTOMER, time + 31 * DAY).await;
    assert_eq!(late[0]["confirmed"], false);
    assert_eq!(late[0]["domainName"], Value::Null);
    assert_eq!(late[0]["firstConfirmedAt"], rfc3339(time));
}

#[tokio::test]
async fn an_id_of_no_endpoint_of_the_customer_is_refused() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        enroll(&store, CUSTOMER, &[1]);
        enroll(&store, OTHER, &[9]);
    }
    for endpoint in [id(2).to_string(), id(9).to_string(), "PRINTER".to_string()] {
        for denied in [true, false] {
            let error = refused(&schema, &deny(CUSTOMER, &endpoint, denied)).await;
            assert_eq!(code(&error).as_deref(), Some("UNKNOWN_DAI_ENDPOINT"));
            assert_eq!(error.message, "the customer has no endpoint with this id");
        }
    }
    for customer in [CUSTOMER, OTHER] {
        assert_eq!(
            collected(&schema, customer, wall_clock()).await,
            nothing_but(&json!({}))
        );
    }
}
