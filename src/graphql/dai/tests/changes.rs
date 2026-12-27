//! The change feed.
//!
//! Most changes are not recorded in the first week of a customer, a device
//! or an account, and the store examines 10,000 changes a call, so these
//! tests write the rows of the feed as review-database stores them. That a
//! change recorded by an observation is read is tested with the conflicts.

use std::cell::Cell;
use std::collections::BTreeSet;

use bincode::Options;
use review_database::{
    DaiDeviceCheck, DaiDeviceRole, DaiDeviceType, DaiFeedOrder, DaiFeedRequest, DaiOsFamily,
    DetectionEventStamp, ModelInstance, Store,
};
use review_protocol::types::{
    DaiObservationKind as Kind, Detail, HostStateChange, HostStateChangeDetail, PrimarySubject,
    RawEventKind, ThreatRole,
    raw_event::{HostStateValue, NetStateSource},
};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::device_endpoints::join;
use super::devices::{collecting, device_of_mac};
use super::endpoints::{id, office};
use super::names::{account_named, merge_accounts};
use super::{
    CUSTOMER, DAY, MINUTE, OTHER, REALM, ack, apply_all, data, data_at, edited, kerberos,
    named_ack, ntlm, refused, rfc3339,
};
use crate::graphql::TestSchema;
use crate::graphql::dai::{change::page_devices, name::GoneDevices};
use crate::graphql::event_test_support::{stamp, subject_event};
use crate::graphql::time_series_generation_test_support::insert_generator_node;

/// A device id no device has.
const GONE: Uuid = Uuid::from_u128(0x6b7d_2c4e_9a1f_4c3b_8e5d_0f1a_2b3c_4d5e);
/// The SID of a privileged group.
const GROUP: &str = "S-1-5-21-1-2-3-512";
const ALL_FIELDS: &str = "seq recordedAt observedAt kind
    devices { deviceId name currentAddresses { site ip } } account { accountId name }
    before after addedRoles removedRoles port proto product version
    identifierKind conflictId check site percent threshold groupSid coveredByDetection sensor observationKind leftOut";

/// A row of the feed as review-database stores it.
#[derive(Serialize)]
struct Row {
    recorded_at: i64,
    observed_at: i64,
    change: Change,
}

/// A change as review-database stores it: by position, so the order of the
/// variants is the store's.
#[derive(Clone, Serialize)]
enum Change {
    NewDevice {
        device: Uuid,
    },
    DeviceTypeChanged {
        device: Uuid,
        before: DaiDeviceType,
        after: DaiDeviceType,
    },
    OsChanged {
        device: Uuid,
        before: DaiOsFamily,
        after: DaiOsFamily,
    },
    RolesChanged {
        device: Uuid,
        added: BTreeSet<DaiDeviceRole>,
        removed: BTreeSet<DaiDeviceRole>,
    },
    ServiceNew {
        device: Uuid,
        port: u16,
        protocol: u8,
    },
    SoftwareVersionNew {
        device: Uuid,
        product: String,
        version: String,
    },
    AccountFirstDevice {
        account: Uuid,
        device: Uuid,
    },
    PrivilegedAccountFirstDevice {
        account: Uuid,
        device: Uuid,
    },
    ConflictOpened {
        conflict: Uuid,
        identifier_kind: IdentifierKind,
        devices: BTreeSet<Uuid>,
    },
    CheckMatched {
        check: DaiDeviceCheck,
        device: Uuid,
    },
    CoverageLow {
        site: String,
        percent: u8,
        threshold: u8,
    },
    CoverageRecovered {
        site: String,
        percent: u8,
        threshold: u8,
    },
    AccountCheckMatched {
        check: DaiDeviceCheck,
        group: String,
        account: Option<Uuid>,
    },
    ObservationsLeftOut {
        sensor: String,
        kind: u8,
        slot_start: i64,
        left_out: u64,
    },
}

/// The kind of an identifier as review-database stores it.
#[derive(Clone, Copy, Serialize)]
enum IdentifierKind {
    Mac,
    OperatorAssetId,
    MachineAccount,
    EndpointId,
    MachineIdHash,
    Smbios,
}

/// Writes `changes` as the whole feed of [`CUSTOMER`]: each with its
/// sequence number, which is also the second it was recorded at; it was
/// observed at second 0.
async fn seeded(schema: TestSchema, changes: Vec<(u64, Change)>) -> TestSchema {
    edited(schema, move |db| {
        let feed = db.cf_handle("dai change feed").unwrap();
        let heads = db.cf_handle("dai change feed heads").unwrap();
        let last = changes.iter().map(|(seq, _)| *seq).max().unwrap();
        for (seq, change) in changes {
            let mut key = CUSTOMER.to_be_bytes().to_vec();
            key.extend_from_slice(&seq.to_be_bytes());
            let row = Row {
                recorded_at: second(seq),
                observed_at: 0,
                change,
            };
            db.put_cf(feed, key, encode(&row)).unwrap();
        }
        db.put_cf(heads, CUSTOMER.to_be_bytes(), encode(&last))
            .unwrap();
    })
    .await
}

/// Returns `value` as review-database encodes its values.
fn encode(value: &impl Serialize) -> Vec<u8> {
    bincode::DefaultOptions::new().serialize(value).unwrap()
}

/// Returns second `n` since the UNIX epoch, in nanoseconds.
fn second(n: u64) -> i64 {
    i64::try_from(n).unwrap() * super::NS
}

fn changes(arguments: &str, fields: &str) -> String {
    format!(
        r#"{{ daiChanges(customerId: "{CUSTOMER}", {arguments}) {{ lastSeq nextSeq changes {{ {fields} }} }} }}"#
    )
}

/// Returns the sequence numbers of a page's changes.
fn seqs(page: &Value) -> Vec<u64> {
    page["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|change| change["seq"].as_str().unwrap().parse().unwrap())
        .collect()
}

/// Reads the feed by `nextSeq` until it is null, and returns the sequence
/// numbers read and how many pages were empty while `nextSeq` was set.
async fn walk(schema: &TestSchema, order: &str, limit: usize, filters: &str) -> (Vec<u64>, usize) {
    let mut read = Vec::new();
    let mut empty = 0;
    let mut from = String::new();
    loop {
        let query = changes(
            &format!("order: {order}, limit: {limit}{filters}{from}"),
            "seq",
        );
        let value = data(schema, &query).await;
        let page = &value["daiChanges"];
        let seqs = seqs(page);
        assert!(seqs.len() <= limit);
        let Some(next) = page["nextSeq"].as_str() else {
            read.extend(seqs);
            return (read, empty);
        };
        empty += usize::from(seqs.is_empty());
        read.extend(seqs);
        from = format!(r#", fromSeq: "{next}""#);
    }
}

/// Whether a filter matches the change of a sequence number.
type Matches = Box<dyn Fn(u64) -> bool>;

fn low(percent: u8) -> Change {
    Change::CoverageLow {
        site: "hq".to_string(),
        percent,
        threshold: 50,
    }
}

const NEW: Change = Change::NewDevice { device: GONE };

/// Returns a match of a member of [`GROUP`] whose account is `account`.
fn member(account: Option<Uuid>) -> Change {
    Change::AccountCheckMatched {
        check: DaiDeviceCheck::PrivilegedGroupAdded,
        group: GROUP.to_string(),
        account,
    }
}

fn conflict(identifier_kind: IdentifierKind, devices: &[Uuid]) -> Change {
    Change::ConflictOpened {
        conflict: Uuid::from_u128(7),
        identifier_kind,
        devices: devices.iter().copied().collect(),
    }
}

/// Returns `fields` with every other field of a change null.
fn only(kind: &str, seq: u64, devices: &Value, fields: &Value) -> Value {
    let mut change = json!({
        "seq": seq.to_string(), "recordedAt": rfc3339(second(seq)), "observedAt": rfc3339(0),
        "kind": kind, "devices": devices, "account": null, "before": null, "after": null,
        "addedRoles": null, "removedRoles": null, "port": null, "proto": null, "product": null,
        "version": null, "identifierKind": null, "conflictId": null, "check": null, "site": null,
        "percent": null, "threshold": null, "groupSid": null, "coveredByDetection": null,
        "sensor": null, "observationKind": null, "leftOut": null,
    });
    for (name, value) in fields.as_object().unwrap() {
        assert!(change.get(name).is_some(), "{name}");
        change[name] = value.clone();
    }
    change
}

#[tokio::test]
async fn device_silent_changes_are_exposed_without_losing_feed_pagination() {
    let schema = TestSchema::new().await;
    let schema = seeded(
        schema,
        vec![
            (
                1,
                Change::CheckMatched {
                    check: DaiDeviceCheck::CriticalWithoutOwner,
                    device: GONE,
                },
            ),
            (
                2,
                Change::CheckMatched {
                    check: DaiDeviceCheck::DeviceSilent,
                    device: GONE,
                },
            ),
            (
                3,
                Change::CheckMatched {
                    check: DaiDeviceCheck::EolOs,
                    device: GONE,
                },
            ),
        ],
    )
    .await;
    let query = changes(
        "order: OLDEST_FIRST, limit: 500, kinds: [CHECK_MATCHED]",
        "seq kind check",
    );
    assert_eq!(
        data(&schema, &query).await["daiChanges"],
        json!({
            "lastSeq": "3", "nextSeq": null,
            "changes": [
                {"seq": "1", "kind": "CHECK_MATCHED", "check": "CRITICAL_WITHOUT_OWNER"},
                {"seq": "2", "kind": "CHECK_MATCHED", "check": "DEVICE_SILENT"},
                {"seq": "3", "kind": "CHECK_MATCHED", "check": "EOL_OS"},
            ],
        })
    );
    for (order, expected) in [
        ("OLDEST_FIRST", vec![1, 2, 3]),
        ("NEWEST_FIRST", vec![3, 2, 1]),
    ] {
        let (read, empty) = walk(&schema, order, 1, ", kinds: [CHECK_MATCHED]").await;
        assert_eq!(read, expected);
        assert_eq!(empty, 0);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One row and one expected change for each kind.
async fn each_kind_has_exactly_its_fields() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let now = agent.at(5);
    let (first, second_device) = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(agent.at(1), "10.0.0.1", 1, "desk-01"),
                named_ack(agent.at(1), "10.0.0.2", 2, "desk-02"),
                kerberos(agent.at(1), "10.0.0.1", "alice", REALM),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease, Kind::Kerberos], agent.at(60));
        apply_all(&store);
        (device_of_mac(&store, 1), device_of_mac(&store, 2))
    };
    let account = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let device: Uuid = first.parse().unwrap();
    let other: Uuid = second_device.parse().unwrap();
    let user: Uuid = account.parse().unwrap();
    let both = BTreeSet::from([device, other]);

    let schema = seeded(
        schema,
        vec![
            (1, Change::NewDevice { device }),
            (
                2,
                Change::DeviceTypeChanged {
                    device,
                    before: DaiDeviceType::Workstation,
                    after: DaiDeviceType::Server,
                },
            ),
            (
                3,
                Change::OsChanged {
                    device,
                    before: DaiOsFamily::Windows,
                    after: DaiOsFamily::Linux,
                },
            ),
            (
                4,
                Change::RolesChanged {
                    device,
                    added: BTreeSet::from([
                        DaiDeviceRole::DomainController,
                        DaiDeviceRole::DnsServer,
                    ]),
                    removed: BTreeSet::new(),
                },
            ),
            (
                5,
                Change::ServiceNew {
                    device,
                    port: 65_535,
                    protocol: 17,
                },
            ),
            (
                6,
                Change::SoftwareVersionNew {
                    device,
                    product: "openssh".to_string(),
                    version: "9.6".to_string(),
                },
            ),
            (
                7,
                Change::AccountFirstDevice {
                    account: user,
                    device,
                },
            ),
            (
                8,
                Change::PrivilegedAccountFirstDevice {
                    account: user,
                    device,
                },
            ),
            (
                9,
                conflict(IdentifierKind::MachineAccount, &[device, other]),
            ),
            (
                10,
                Change::CheckMatched {
                    check: DaiDeviceCheck::CriticalWithoutOwner,
                    device,
                },
            ),
            (11, low(0)),
            (
                12,
                Change::CoverageRecovered {
                    site: "hq".to_string(),
                    percent: 100,
                    threshold: 98,
                },
            ),
            (13, member(Some(user))),
            (14, member(None)),
        ],
    )
    .await;

    let reference = |id: Uuid| {
        let n = if id == device { 1 } else { 2 };
        json!({
            "deviceId": id.to_string(), "name": format!("desk-0{n}"),
            "currentAddresses": [{ "site": site, "ip": format!("10.0.0.{n}") }],
        })
    };
    let one = json!([reference(device)]);
    let several = Value::Array(both.into_iter().map(reference).collect());
    let holder = json!({ "accountId": account, "name": "ALICE@CORP.EXAMPLE" });
    let expected = [
        only("NEW_DEVICE", 1, &one, &json!({})),
        only(
            "DEVICE_TYPE_CHANGED",
            2,
            &one,
            &json!({ "before": "WORKSTATION", "after": "SERVER" }),
        ),
        only(
            "OS_CHANGED",
            3,
            &one,
            &json!({ "before": "WINDOWS", "after": "LINUX" }),
        ),
        only(
            "ROLES_CHANGED",
            4,
            &one,
            &json!({ "addedRoles": ["DOMAIN_CONTROLLER", "DNS_SERVER"], "removedRoles": [] }),
        ),
        only(
            "SERVICE_NEW",
            5,
            &one,
            &json!({ "port": 65_535, "proto": 17, "coveredByDetection": false }),
        ),
        only(
            "SOFTWARE_VERSION_NEW",
            6,
            &one,
            &json!({ "product": "openssh", "version": "9.6" }),
        ),
        only(
            "ACCOUNT_FIRST_DEVICE",
            7,
            &one,
            &json!({ "account": holder }),
        ),
        only(
            "PRIVILEGED_ACCOUNT_FIRST_DEVICE",
            8,
            &one,
            &json!({ "account": holder }),
        ),
        only(
            "CONFLICT_OPENED",
            9,
            &several,
            &json!({ "identifierKind": "MACHINE_ACCOUNT", "conflictId": Uuid::from_u128(7).to_string() }),
        ),
        only(
            "CHECK_MATCHED",
            10,
            &one,
            &json!({ "check": "CRITICAL_WITHOUT_OWNER" }),
        ),
        only(
            "COVERAGE_LOW",
            11,
            &json!([]),
            &json!({ "site": "hq", "percent": 0, "threshold": 50 }),
        ),
        only(
            "COVERAGE_RECOVERED",
            12,
            &json!([]),
            &json!({ "site": "hq", "percent": 100, "threshold": 98 }),
        ),
        only(
            "CHECK_MATCHED",
            13,
            &json!([]),
            &json!({ "check": "PRIVILEGED_GROUP_ADDED", "groupSid": GROUP, "account": holder }),
        ),
        only(
            "CHECK_MATCHED",
            14,
            &json!([]),
            &json!({ "check": "PRIVILEGED_GROUP_ADDED", "groupSid": GROUP }),
        ),
    ];
    let query = changes("order: OLDEST_FIRST, limit: 500", ALL_FIELDS);
    let value = data_at(&schema, &query, now).await;
    let page = &value["daiChanges"];
    assert_eq!(page["nextSeq"], Value::Null);
    assert_eq!(page["lastSeq"], json!("14"));
    for (change, expected) in page["changes"].as_array().unwrap().iter().zip(&expected) {
        assert_eq!(change, expected);
    }
    assert_eq!(page["changes"].as_array().unwrap().len(), expected.len());

    // Each kind alone, and all the others.
    for change in &expected {
        let filter = format!(", kinds: [{}]", change["kind"].as_str().unwrap());
        let of_kind = (1..)
            .zip(&expected)
            .filter(|(_, other)| other["kind"] == change["kind"])
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            walk(&schema, "OLDEST_FIRST", 1, &filter).await,
            (of_kind, 0)
        );
    }
}

/// Stores the detection that the port `port` of `protocol` was opened on
/// endpoint `n` at `time`, made by the engine `engine`.
fn opened(store: &Store, engine: &ModelInstance, n: u8, (protocol, port): (&str, i64), time: i64) {
    let key = [
        ("protocol", HostStateValue::Text(protocol.to_string())),
        ("address", HostStateValue::Text("0.0.0.0".to_string())),
        ("port", HostStateValue::Int(port)),
    ];
    let mut event = subject_event(
        jiff::Timestamp::from_nanosecond(i128::from(time)).unwrap(),
        None,
        PrimarySubject::Endpoint {
            endpoint_id: id(n),
            ips: Vec::new(),
            default_route_ip: None,
            net_state_source: NetStateSource::Unknown,
            role: ThreatRole::Target,
        },
        Vec::new(),
        Detail::HostStateChange(HostStateChangeDetail {
            table: "listening_port".to_string(),
            change: HostStateChange::Added,
            key: key
                .into_iter()
                .map(|(name, value)| (name.to_string(), value))
                .collect(),
            before: None,
            after: Vec::new(),
            baseline_snapshot: 1,
            baseline_time: time,
            snapshot: 2,
            truncated: 0,
        }),
    );
    event.raw_event_kind = RawEventKind::HostState;
    let stamp = DetectionEventStamp {
        engine_instance: engine.clone(),
        ..stamp()
    };
    store
        .put_endpoint_detection_event(&event, &stamp, id(n))
        .unwrap();
}

#[tokio::test]
async fn a_new_service_is_covered_once_a_detection_of_its_port_is_stored() {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let (device, other, engine) = {
        let store = schema.store();
        let engine = insert_generator_node(&store, "engine.example.com", CUSTOMER);
        let device = join(&store, 1, 9, agent.at(0));
        let other = join(&store, 2, 8, agent.at(1));
        // Each change was observed at second 0.
        opened(&store, &engine, 1, ("tcp", 443), DAY);
        opened(&store, &engine, 1, ("tcp", 25), DAY + 1);
        (
            device.parse::<Uuid>().unwrap(),
            other.parse::<Uuid>().unwrap(),
            engine,
        )
    };
    let service = |device, port, protocol| Change::ServiceNew {
        device,
        port,
        protocol,
    };
    let rows = [
        service(device, 443, TCP),
        service(device, 443, UDP),
        service(device, 25, TCP),
        service(other, 443, TCP),
        service(device, 53, UDP),
        NEW,
    ];
    let schema = seeded(schema, (1..).zip(rows).collect()).await;
    let read = async || {
        let query = changes("order: OLDEST_FIRST, limit: 500", "coveredByDetection");
        let value = data(&schema, &query).await;
        let changes = value["daiChanges"]["changes"].as_array().unwrap();
        let covered = changes.iter().map(|c| c["coveredByDetection"].clone());
        Value::Array(covered.collect())
    };
    assert_eq!(
        read().await,
        json!([true, false, false, false, false, null])
    );
    // One that arrives after the change was read.
    opened(&schema.store(), &engine, 1, ("udp", 53), MINUTE);
    assert_eq!(read().await, json!([true, false, false, false, true, null]));
}

#[tokio::test]
async fn every_check_and_identifier_kind_has_its_name() {
    let kinds = [
        (IdentifierKind::Mac, json!("MAC")),
        (IdentifierKind::OperatorAssetId, json!("OPERATOR_ASSET_ID")),
        (IdentifierKind::MachineAccount, json!("MACHINE_ACCOUNT")),
        (IdentifierKind::EndpointId, json!("ENDPOINT_ID")),
        (IdentifierKind::MachineIdHash, json!("MACHINE_ID_HASH")),
        (IdentifierKind::Smbios, json!("SMBIOS")),
    ];
    let checks = [
        (DaiDeviceCheck::EolOs, "EOL_OS"),
        (DaiDeviceCheck::EndpointMissing, "ENDPOINT_MISSING"),
        (
            DaiDeviceCheck::CriticalWithoutOwner,
            "CRITICAL_WITHOUT_OWNER",
        ),
        (
            DaiDeviceCheck::MobileInServerRange,
            "MOBILE_IN_SERVER_RANGE",
        ),
        (DaiDeviceCheck::DeviceSilent, "DEVICE_SILENT"),
    ];
    let rows = kinds
        .iter()
        .map(|(kind, _)| conflict(*kind, &[GONE]))
        .chain(checks.iter().map(|(check, _)| Change::CheckMatched {
            check: *check,
            device: GONE,
        }));
    let schema = seeded(TestSchema::new().await, (1..).zip(rows).collect()).await;
    let query = changes("order: OLDEST_FIRST, limit: 500", "identifierKind check");
    let value = data(&schema, &query).await;
    let expected: Vec<Value> = kinds
        .into_iter()
        .map(|(_, name)| json!({ "identifierKind": name, "check": null }))
        .chain(
            checks
                .into_iter()
                .map(|(_, name)| json!({ "identifierKind": null, "check": name })),
        )
        .collect();
    assert_eq!(value["daiChanges"]["changes"], json!(expected));
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One feed over each state a device or an account can be in.
async fn devices_and_accounts_are_as_they_are_now_or_only_an_id() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let now = agent.at(5);
    let ids: Vec<String> = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(agent.at(1), "10.0.0.1", 1, "desk-01"),
                ack(agent.at(1), "10.0.0.2", 2),
                ack(agent.at(1), "10.0.0.3", 3),
                kerberos(agent.at(1), "10.0.0.1", "alice", REALM),
                ntlm(agent.at(2), "10.0.0.2", "CORP\\alice", "CORP", ""),
            ],
        );
        agent.reach(
            &store,
            &[Kind::DhcpLease, Kind::Kerberos, Kind::Ntlm],
            agent.at(60),
        );
        apply_all(&store);
        (1..=3).map(|n| device_of_mac(&store, n)).collect()
    };
    let listed = data(
        &schema,
        &format!(r#"{{ daiAccounts(customerId: "{CUSTOMER}") {{ nodes {{ accountId }} }} }}"#),
    )
    .await;
    let old_accounts: Vec<Uuid> = listed["daiAccounts"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| account["accountId"].as_str().unwrap().parse().unwrap())
        .collect();
    assert_eq!(old_accounts.len(), 2);
    // A device without an address and without a name.
    let value = data(
        &schema,
        &format!(
            r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{ assetId: "A-1", macs: [], fixedIps: [] }}]) {{ deviceId }} }}"#
        ),
    )
    .await;
    let bare = value["importDaiDevices"][0]["deviceId"]
        .as_str()
        .unwrap()
        .to_string();
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{}", others: ["{}"]) }}"#,
            ids[0], ids[1]
        ),
    )
    .await;
    merge_accounts(&schema).await;
    let account = account_named(&schema, "ALICE@CORP.EXAMPLE").await;

    let id = |text: &String| text.parse::<Uuid>().unwrap();
    let schema = seeded(
        schema,
        vec![
            (
                1,
                Change::NewDevice {
                    device: id(&ids[0]),
                },
            ),
            (
                2,
                Change::NewDevice {
                    device: id(&ids[1]),
                },
            ),
            (
                3,
                Change::NewDevice {
                    device: id(&ids[2]),
                },
            ),
            (4, Change::NewDevice { device: id(&bare) }),
            (5, NEW),
            // The two merged since are one.
            (
                6,
                conflict(IdentifierKind::MachineAccount, &[id(&ids[0]), id(&ids[1])]),
            ),
            (
                7,
                Change::AccountFirstDevice {
                    account: old_accounts[0],
                    device: GONE,
                },
            ),
            (
                8,
                Change::PrivilegedAccountFirstDevice {
                    account: old_accounts[1],
                    device: GONE,
                },
            ),
            (
                9,
                Change::AccountFirstDevice {
                    account: GONE,
                    device: GONE,
                },
            ),
        ],
    )
    .await;

    let address = |n: u8| json!({ "site": site, "ip": format!("10.0.0.{n}") });
    let merged = json!({
        "deviceId": ids[0], "name": "desk-01", "currentAddresses": [address(1), address(2)],
    });
    let gone = json!({ "deviceId": GONE.to_string(), "name": null, "currentAddresses": null });
    let alice = json!({ "accountId": account, "name": "ALICE@CORP.EXAMPLE" });
    let expected = json!([
        { "devices": [merged], "account": null },
        { "devices": [merged], "account": null },
        {
            "devices": [{ "deviceId": ids[2], "name": null, "currentAddresses": [address(3)] }],
            "account": null,
        },
        {
            "devices": [{ "deviceId": bare, "name": null, "currentAddresses": [] }],
            "account": null,
        },
        { "devices": [gone], "account": null },
        { "devices": [merged], "account": null },
        { "devices": [gone], "account": alice },
        { "devices": [gone], "account": alice },
        { "devices": [gone], "account": { "accountId": GONE.to_string(), "name": null } },
    ]);
    let query = changes(
        "order: OLDEST_FIRST, limit: 500",
        "devices { deviceId name currentAddresses { site ip } } account { accountId name }",
    );
    let value = data_at(&schema, &query, now).await;
    assert_eq!(value["daiChanges"]["changes"], expected);
}

#[tokio::test]
async fn more_than_100_devices_without_a_name_or_an_address_are_told_from_gone_ones() {
    const COUNT: u64 = 150;
    let schema = TestSchema::new().await;
    let rows: Vec<String> = (0..COUNT)
        .map(|n| format!(r#"{{ assetId: "A-{n}", macs: [], fixedIps: [] }}"#))
        .collect();
    let value = data(
        &schema,
        &format!(
            r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{}]) {{ deviceId }} }}"#,
            rows.join(", ")
        ),
    )
    .await;
    let mut rows = Vec::new();
    let mut expected = Vec::new();
    for (n, result) in (0u128..).zip(value["importDaiDevices"].as_array().unwrap()) {
        let device: Uuid = result["deviceId"].as_str().unwrap().parse().unwrap();
        let gone = Uuid::from_u128(n);
        rows.extend([
            Change::NewDevice { device },
            Change::NewDevice { device: gone },
        ]);
        expected.extend([
            json!({ "devices": [{ "deviceId": device.to_string(), "currentAddresses": [] }] }),
            json!({ "devices": [{ "deviceId": gone.to_string(), "currentAddresses": null }] }),
        ]);
    }
    let schema = seeded(schema, (1..).zip(rows).collect()).await;
    let query = changes(
        "order: OLDEST_FIRST, limit: 500",
        "devices { deviceId currentAddresses { ip } }",
    );
    let value = data(&schema, &query).await;
    assert_eq!(value["daiChanges"]["changes"], json!(expected));
}

/// What the resolver reads, with the customer's data deleted between the read
/// of the changes and that of which devices exist: the changes, `nextSeq` and
/// `lastSeq` of the snapshot in which the device still existed must not be
/// returned with the device as gone.
#[tokio::test]
async fn a_page_and_whether_its_devices_exist_are_from_one_snapshot() {
    let schema = TestSchema::new().await;
    let value = data(
        &schema,
        &format!(
            r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{ assetId: "A-1", macs: [], fixedIps: [] }}]) {{ deviceId }} }}"#
        ),
    )
    .await;
    let device: Uuid = value["importDaiDevices"][0]["deviceId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let schema = seeded(
        schema,
        vec![
            (1, Change::NewDevice { device }),
            (2, Change::NewDevice { device }),
        ],
    )
    .await;
    let store = schema.store();
    let request = DaiFeedRequest {
        order: DaiFeedOrder::OldestFirst,
        from: None,
        limit: 1,
        kinds: None,
        recorded: None,
    };
    let read = Cell::new(Vec::new());
    let (page, _) = GoneDevices::read_with(
        &store,
        CUSTOMER,
        || {
            let page = store.dai_change_feed(CUSTOMER, &request, second(3))?;
            let mut pages = read.take();
            pages.push((page.changes.len(), page.next_number, page.last_number));
            if pages.len() == 1 {
                store.delete_dai_customer(CUSTOMER, &[])?;
            }
            read.set(pages);
            Ok(page)
        },
        page_devices,
    )
    .unwrap();
    assert_eq!(read.take(), [(1, Some(1), 2), (0, None, 0)]);
    assert_eq!(
        (page.changes.len(), page.next_number, page.last_number),
        (0, None, 0)
    );
}

#[tokio::test]
async fn reading_by_next_seq_gives_every_matching_change_once_in_both_orders() {
    // Every third is another kind, and the numbers have gaps.
    let rows: Vec<(u64, Change)> = (1..=40)
        .map(|n| (n * 10, if n % 3 == 0 { low(10) } else { NEW }))
        .collect();
    let all: Vec<u64> = rows.iter().map(|(seq, _)| *seq).collect();
    let schema = seeded(TestSchema::new().await, rows).await;
    let time = |seq: u64| rfc3339(second(seq));
    let filters: [(String, Matches); 8] = [
        (String::new(), Box::new(|_| true)),
        (
            ", kinds: null, from: null, to: null, fromSeq: null".to_string(),
            Box::new(|_| true),
        ),
        (
            ", kinds: [COVERAGE_LOW]".to_string(),
            Box::new(|seq| seq % 30 == 0),
        ),
        (
            ", kinds: [NEW_DEVICE, COVERAGE_LOW, NEW_DEVICE]".to_string(),
            Box::new(|_| true),
        ),
        (", kinds: []".to_string(), Box::new(|_| false)),
        // Both ends of the range belong to it.
        (
            format!(r#", from: "{}""#, time(50)),
            Box::new(|seq| seq >= 50),
        ),
        (
            format!(r#", to: "{}""#, time(350)),
            Box::new(|seq| seq <= 350),
        ),
        (
            format!(
                r#", kinds: [NEW_DEVICE], from: "{}", to: "{}""#,
                time(50),
                time(350)
            ),
            Box::new(|seq| (50..=350).contains(&seq) && seq % 30 != 0),
        ),
    ];
    for (filter, matches) in &filters {
        let mut expected: Vec<u64> = all.iter().copied().filter(|seq| matches(*seq)).collect();
        for order in ["OLDEST_FIRST", "NEWEST_FIRST"] {
            for limit in [1, 7, 40, 500] {
                if filter.contains("fromSeq") && limit < 40 {
                    // The walk adds a `fromSeq` of its own from the second
                    // page on.
                    continue;
                }
                let (read, _) = walk(&schema, order, limit, filter).await;
                assert_eq!(read, expected, "{order} {limit} {filter}");
            }
            expected.reverse();
        }
    }

    // An end just inside or outside a change, and a range that ends before
    // it starts.
    for (range, expected) in [
        (
            format!(r#"from: "{}""#, rfc3339(second(390) + 1)),
            vec![400],
        ),
        (format!(r#"to: "{}""#, rfc3339(second(20) - 1)), vec![10]),
        (format!(r#"from: "{0}", to: "{0}""#, time(200)), vec![200]),
        (
            format!(r#"from: "{}", to: "{}""#, time(200), time(190)),
            vec![],
        ),
    ] {
        let query = changes(&format!("order: OLDEST_FIRST, limit: 500, {range}"), "seq");
        let value = data(&schema, &query).await;
        assert_eq!(seqs(&value["daiChanges"]), expected, "{range}");
        assert_eq!(value["daiChanges"]["lastSeq"], json!("400"));
    }
}

#[tokio::test]
async fn from_seq_is_excluded_and_may_lie_between_or_beyond_the_changes() {
    let schema = seeded(
        TestSchema::new().await,
        vec![(10, NEW), (20, NEW), (30, NEW)],
    )
    .await;
    let max = u64::MAX;
    for (order, from, limit, expected, next) in [
        ("OLDEST_FIRST", 0, 500, vec![10, 20, 30], None),
        ("OLDEST_FIRST", 9, 500, vec![10, 20, 30], None),
        ("OLDEST_FIRST", 10, 1, vec![20], Some("20")),
        ("OLDEST_FIRST", 15, 2, vec![20, 30], None),
        ("OLDEST_FIRST", 30, 500, vec![], None),
        ("OLDEST_FIRST", 31, 500, vec![], None),
        ("OLDEST_FIRST", max, 500, vec![], None),
        ("NEWEST_FIRST", max, 500, vec![30, 20, 10], None),
        ("NEWEST_FIRST", 31, 1, vec![30], Some("30")),
        ("NEWEST_FIRST", 30, 1, vec![20], Some("20")),
        ("NEWEST_FIRST", 15, 500, vec![10], None),
        ("NEWEST_FIRST", 10, 500, vec![], None),
        ("NEWEST_FIRST", 0, 500, vec![], None),
    ] {
        let query = changes(
            &format!(r#"order: {order}, limit: {limit}, fromSeq: "{from}""#),
            "seq",
        );
        let value = data(&schema, &query).await;
        let page = &value["daiChanges"];
        assert_eq!(seqs(page), expected, "{order} {from}");
        assert_eq!(page["nextSeq"], json!(next), "{order} {from}");
        assert_eq!(page["lastSeq"], json!("30"));
    }
}

#[tokio::test]
async fn a_page_may_be_empty_while_next_seq_is_set() {
    // More than twice as many changes as one call examines, the only
    // matching ones at both ends.
    const LAST: u64 = 20_003;
    let rows = (1..=LAST)
        .map(|seq| {
            (
                seq,
                if seq == 1 || seq == LAST {
                    low(10)
                } else {
                    NEW
                },
            )
        })
        .collect();
    let schema = seeded(TestSchema::new().await, rows).await;
    let filter = ", kinds: [COVERAGE_LOW]";
    assert_eq!(
        walk(&schema, "OLDEST_FIRST", 500, filter).await,
        (vec![1, LAST], 1)
    );
    assert_eq!(
        walk(&schema, "NEWEST_FIRST", 500, filter).await,
        (vec![LAST, 1], 1)
    );
    // A list that matches nothing ends too.
    let (read, empty) = walk(&schema, "OLDEST_FIRST", 1, ", kinds: []").await;
    assert_eq!((read, empty), (Vec::new(), 2));

    let query = changes(
        "order: OLDEST_FIRST, limit: 500, kinds: [OS_CHANGED]",
        "seq",
    );
    assert_eq!(
        data(&schema, &query).await["daiChanges"],
        json!({ "lastSeq": LAST.to_string(), "nextSeq": "10000", "changes": [] })
    );
}

#[tokio::test]
async fn a_customer_without_changes_has_an_empty_page_and_the_last_number_0() {
    let schema = seeded(TestSchema::new().await, vec![(7, NEW)]).await;
    for order in ["OLDEST_FIRST", "NEWEST_FIRST"] {
        let value = data(
            &schema,
            &format!(
                r#"{{ daiChanges(customerId: "{OTHER}", order: {order}, limit: 500) {{ lastSeq nextSeq changes {{ seq }} }} }}"#
            ),
        )
        .await;
        assert_eq!(
            value["daiChanges"],
            json!({ "lastSeq": "0", "nextSeq": null, "changes": [] })
        );
    }
}

#[tokio::test]
async fn a_limit_is_1_to_500() {
    let rows = (1..=501).map(|seq| (seq, NEW)).collect();
    let schema = seeded(TestSchema::new().await, rows).await;
    for limit in [i32::MIN, -1, 0, 501, i32::MAX] {
        let query = changes(&format!("order: OLDEST_FIRST, limit: {limit}"), "seq");
        let error = refused(&schema, &query).await;
        assert_eq!(error.message, format!("limit is 1 to 500, not {limit}"));
        assert!(error.extensions.is_none());
    }
    for limit in [1, 500] {
        let query = changes(&format!("order: OLDEST_FIRST, limit: {limit}"), "seq");
        let value = data(&schema, &query).await;
        assert_eq!(seqs(&value["daiChanges"]).len(), limit);
        assert_eq!(value["daiChanges"]["nextSeq"], json!(limit.to_string()));
    }
}

#[tokio::test]
async fn a_sequence_number_beyond_a_double_is_exact() {
    const SEQ: u64 = (1 << 53) + 1;
    let schema = TestSchema::new().await;
    let schema = edited(schema, |db| {
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.extend_from_slice(&SEQ.to_be_bytes());
        let row = Row {
            recorded_at: 0,
            observed_at: 0,
            change: NEW,
        };
        let feed = db.cf_handle("dai change feed").unwrap();
        db.put_cf(feed, key, encode(&row)).unwrap();
        let heads = db.cf_handle("dai change feed heads").unwrap();
        db.put_cf(heads, CUSTOMER.to_be_bytes(), encode(&SEQ))
            .unwrap();
    })
    .await;
    let query = changes(
        &format!(r#"order: NEWEST_FIRST, limit: 1, fromSeq: "{}""#, SEQ + 1),
        "seq",
    );
    let value = data(&schema, &query).await;
    let page = &value["daiChanges"];
    assert_eq!(page["lastSeq"], json!(SEQ.to_string()));
    assert_eq!(page["changes"], json!([{ "seq": SEQ.to_string() }]));
}

#[tokio::test]
async fn observations_left_out_have_no_devices_and_page_between_other_kinds() {
    let schema = seeded(
        TestSchema::new().await,
        vec![
            (1, NEW),
            (
                2,
                Change::ObservationsLeftOut {
                    sensor: "a.example.com".to_string(),
                    kind: Kind::DhcpLease as u8,
                    slot_start: second(300),
                    left_out: 9_007_199_254_740_993,
                },
            ),
            (3, low(10)),
        ],
    )
    .await;
    for (order, seqs) in [
        ("OLDEST_FIRST", vec![1, 2, 3]),
        ("NEWEST_FIRST", vec![3, 2, 1]),
    ] {
        assert_eq!(walk(&schema, order, 1, "").await, (seqs, 0));
        let value = data(
            &schema,
            &changes(&format!("order: {order}, limit: 3"), ALL_FIELDS),
        )
        .await;
        let rows = value["daiChanges"]["changes"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[1],
            only(
                "OBSERVATIONS_LEFT_OUT",
                2,
                &json!([]),
                &json!({
                    "sensor": "a.example.com", "observationKind": "DHCP_LEASE",
                    "leftOut": "9007199254740993", "observedAt": rfc3339(second(300)),
                })
            )
        );
        for row in [rows.first().unwrap(), rows.last().unwrap()] {
            for field in ["sensor", "observationKind", "leftOut"] {
                assert!(row[field].is_null(), "{row}");
            }
        }
        assert_eq!(
            walk(&schema, order, 1, ", kinds: [OBSERVATIONS_LEFT_OUT]").await,
            (vec![2], 0)
        );
    }
}

#[tokio::test]
async fn a_cut_slot_received_from_an_agent_is_returned_in_the_feed() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    agent.cut_slot(&schema.store(), Kind::DhcpLease, (37, 41));
    let value = data_at(
        &schema,
        &changes("order: OLDEST_FIRST, limit: 1", ALL_FIELDS),
        agent.at(6),
    )
    .await;
    let rows = value["daiChanges"]["changes"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let row = rows.first().unwrap();
    assert_eq!(row["kind"], "OBSERVATIONS_LEFT_OUT");
    assert_eq!(row["sensor"], agent.sensor);
    assert_eq!(row["observationKind"], "DHCP_LEASE");
    assert_eq!(row["observedAt"], rfc3339(agent.start));
    assert_eq!(row["leftOut"], "37");
    assert_eq!(row["devices"], json!([]));
}
