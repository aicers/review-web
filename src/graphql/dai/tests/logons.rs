//! The logon sessions of devices and accounts with the gaps of their records,
//! the network logons to a device, the protocols of the logon counts, and the
//! accounts that exist only on one host.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use async_graphql::connection::{CursorType, OpaqueCursor};
use review_database::{
    DAI_HOST_APPLY_DEFAULT_MAX_COUNT, DaiEndpointReportTimes, DaiHostSnapshotOutcome, Store,
};
use review_protocol::types::{
    DaiHostGroupRow, DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservation,
    DaiHostObservationBatch, DaiHostObservationBody, DaiHostOsFamily, DaiHostRows, DaiHostSession,
    DaiHostSnapshot, DaiHostStatus, DaiHostTimeRange, DaiObservationKind as Kind, HostAccountName,
};
use serde_json::{Value, json};

use super::super::account::LocalDeviceReads;
use super::accounts::assert_refusal;
use super::endpoints::{
    controller, hardware, id, interfaces, office, process, report_from, status, ticket,
};
use super::names::{account_named, merge_accounts};
use super::{
    CUSTOMER, DAY, HOUR, MINUTE, OTHER, SLOT, ack, apply_all, data, data_at, ip, kerberos, refused,
    rfc3339, sensor,
};
use crate::graphql::TestSchema;

/// The names of two accounts as the records of a host have them.
const ALICE: &str = "alice@corp.example";
const BOB: &str = "bob@corp.example";
const UNKNOWN: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";
const SESSION: &str = "endpointId device { deviceId name currentAddresses { ip } } account { accountId name } system way remoteIp remoteSubject start end endReason administrator";
const NETWORK_LOGON: &str =
    "date account { accountId name } sourceSubject success firstSeen lastSeen";

// ---- What endpoints send ----

/// A logon record of an endpoint, by default the start of a console session of
/// `ALICE@CORP.EXAMPLE` on a Windows host.
#[derive(Clone)]
pub(super) struct Logon {
    pub(super) endpoint: u8,
    pub(super) way: DaiHostLogonWay,
    pub(super) phase: DaiHostLogonPhase,
    pub(super) name: &'static str,
    pub(super) domain: Option<&'static str>,
    pub(super) session: Option<DaiHostSession>,
    pub(super) remote: Option<&'static str>,
    pub(super) time: i64,
}

impl Logon {
    pub(super) fn windows(endpoint: u8, number: u64, time: i64) -> Self {
        Self {
            endpoint,
            way: DaiHostLogonWay::Console,
            phase: DaiHostLogonPhase::Start,
            name: ALICE,
            domain: None,
            session: Some(DaiHostSession::Windows { logon_id: number }),
            remote: None,
            time,
        }
    }

    /// The start of a session of `root` of the host, which was booted for the
    /// `boot`th time.
    pub(super) fn linux(endpoint: u8, boot: u8, pid: u32, time: i64) -> Self {
        Self {
            name: "root",
            domain: None,
            session: Some(DaiHostSession::Linux {
                boot_id: id(boot),
                pid,
            }),
            ..Self::windows(endpoint, 0, time)
        }
    }

    /// A network logon of `name` from `remote`.
    fn network(endpoint: u8, name: &'static str, remote: Option<&'static str>, time: i64) -> Self {
        Self {
            way: DaiHostLogonWay::Network,
            name,
            session: None,
            remote,
            ..Self::windows(endpoint, 0, time)
        }
    }

    /// The end of the session at `time`.
    pub(super) fn ended(self, time: i64) -> Self {
        Self {
            phase: DaiHostLogonPhase::End,
            way: DaiHostLogonWay::Console,
            time,
            ..self
        }
    }

    fn observation(&self) -> DaiHostObservation {
        let is_network = self.way == DaiHostLogonWay::Network;
        let is_linux = matches!(self.session, Some(DaiHostSession::Linux { .. }));
        DaiHostObservation {
            endpoint: id(self.endpoint),
            first_seen: self.time,
            last_seen: self.time,
            count: 1,
            body: DaiHostObservationBody::Logon {
                os: if is_linux {
                    DaiHostOsFamily::Linux
                } else {
                    DaiHostOsFamily::Windows
                },
                way: self.way,
                phase: self.phase,
                account: HostAccountName {
                    name: self.name.to_string(),
                    domain: self.domain.map(ToString::to_string),
                    sid: None,
                },
                session: self.session,
                linked_session: None,
                remote_ip: self.remote.map(ip),
                time: (!is_network).then_some(self.time),
            },
        }
    }
}

/// Stores each of `observations` as a send of its own, received at `now`, and
/// applies them.
pub(super) fn record(
    store: &Store,
    observations: impl IntoIterator<Item = DaiHostObservation>,
    now: i64,
) {
    static SEND: AtomicU64 = AtomicU64::new(1);
    for observation in observations {
        let kind = match &observation.body {
            DaiHostObservationBody::Logon {
                os: DaiHostOsFamily::Windows,
                ..
            } => Kind::WindowsLogon,
            DaiHostObservationBody::Logon { .. } | DaiHostObservationBody::Sudo { .. } => {
                Kind::LinuxLogon
            }
            DaiHostObservationBody::DcKerberos { .. }
            | DaiHostObservationBody::DcGroupMember { .. } => Kind::DcLog,
        };
        let time = observation.first_seen;
        let batch = DaiHostObservationBatch {
            customer_id: CUSTOMER,
            kind,
            slot_start: time - time.rem_euclid(SLOT),
            send_id: SEND.fetch_add(1, Ordering::Relaxed),
            part: 0,
            part_count: 1,
            observations: vec![observation],
        };
        assert_eq!(store.store_dai_host_observations(&batch, now).unwrap(), 0);
        while store
            .apply_dai_host_observations(CUSTOMER, DAI_HOST_APPLY_DEFAULT_MAX_COUNT, now)
            .unwrap()
        {}
    }
}

pub(super) fn log_on(store: &Store, logons: impl IntoIterator<Item = Logon>, now: i64) {
    let observations: Vec<_> = logons.into_iter().map(|l| l.observation()).collect();
    record(store, observations, now);
}

/// Stores the group table `rows` of endpoint `n`, taken and received at `time`.
pub(super) fn group_table(
    store: &Store,
    n: u8,
    time: i64,
    rows: Vec<DaiHostGroupRow>,
    partial: bool,
) {
    let snapshot = DaiHostSnapshot {
        customer_id: CUSTOMER,
        endpoint: id(n),
        taken_at: time,
        host_name: format!("host-{n}"),
        content_hash: format!("{rows:?}"),
        partial,
        part: 0,
        part_count: 1,
        rows: DaiHostRows::Group(rows),
    };
    assert_eq!(
        store.store_dai_host_snapshot(&snapshot, time).unwrap(),
        DaiHostSnapshotOutcome::Stored
    );
}

/// Returns the group `sudo` of a Linux host, which makes `members`
/// administrators.
pub(super) fn sudo_group(members: &[&str]) -> Vec<DaiHostGroupRow> {
    vec![DaiHostGroupRow {
        name: Some("sudo".to_string()),
        sid: None,
        gid: Some(27),
        privileged: Some(true),
        members: Some(members.iter().map(ToString::to_string).collect()),
        member_names: None,
    }]
}

/// Puts endpoint `n` on a device of its own with the MAC `mac_n` and `address`.
fn host(store: &Store, n: u8, mac_n: u8, address: &str, time: i64) -> String {
    interfaces(store, CUSTOMER, n, time, &[(mac_n, address)]);
    store
        .store_dai_endpoint_report(&status(n, time, &[address]))
        .unwrap();
    process(store, CUSTOMER, &[n], time);
    device_of(store, n)
}

fn device_of(store: &Store, n: u8) -> String {
    store
        .dai_endpoint_device(CUSTOMER, id(n))
        .unwrap()
        .unwrap()
        .to_string()
}

/// Has the store hold a gap of each of `dropped`, and one from `interrupted.0`
/// to `interrupted.1` in which no agent received records.
fn gaps(store: &Store, dropped: &[(i64, i64)], interrupted: Option<(i64, i64)>, now: i64) {
    let status = |since: i64, until: i64, dropped: &[(i64, i64)]| DaiHostStatus {
        customer_id: CUSTOMER,
        extracting_since: Some(since),
        last_record_time: Vec::new(),
        stored_until: until,
        dropped: dropped
            .iter()
            .map(|&(start, end)| DaiHostTimeRange { start, end })
            .collect(),
    };
    let mut since = now;
    if let Some((from, to)) = interrupted {
        store
            .store_dai_host_status("agent@a", &status(from - MINUTE, from, &[]), now)
            .unwrap();
        since = to;
    }
    store
        .store_dai_host_status("agent@a", &status(since, now, dropped), now)
        .unwrap();
}

// ---- Queries ----

/// Returns the query for the sessions of `of`, such as `deviceId: "…"`, from
/// `range.0` to `range.1`.
fn sessions(of: &str, range: (i64, i64), page: &str) -> String {
    let (from, to) = (rfc3339(range.0), rfc3339(range.1));
    format!(
        r#"{{ daiLogonSessions(customerId: "{CUSTOMER}", {of} from: "{from}", to: "{to}" {page}) {{
            totalCount pageInfo {{ hasNextPage hasPreviousPage }}
            gaps {{ start end cause }} gapCount
            edges {{ cursor node {{ {SESSION} }} }}
        }} }}"#
    )
}

fn of_device(device: &str) -> String {
    format!(r#"deviceId: "{device}","#)
}

fn of_account(account: &str) -> String {
    format!(r#"accountId: "{account}","#)
}

fn network_logons(device: &str, page: &str) -> String {
    format!(
        r#"{{ daiDeviceNetworkLogons(customerId: "{CUSTOMER}", deviceId: "{device}" {page}) {{
            totalCount pageInfo {{ hasNextPage hasPreviousPage }}
            edges {{ cursor node {{ {NETWORK_LOGON} }} }}
        }} }}"#
    )
}

fn nodes(connection: &Value) -> Vec<Value> {
    connection["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["node"].clone())
        .collect()
}

/// Returns the sessions of `of` that overlap `range` at `now`.
async fn sessions_of(
    schema: &TestSchema,
    of: &str,
    range: (i64, i64),
    now: i64,
) -> (Value, Vec<Value>) {
    let value = data_at(schema, &sessions(of, range, ""), now).await;
    let connection = value["daiLogonSessions"].clone();
    let rows = nodes(&connection);
    assert_eq!(connection["totalCount"], rows.len().to_string());
    (connection, rows)
}

/// Returns the start of each of `rows`.
fn starts(rows: &[Value]) -> Vec<String> {
    rows.iter()
        .map(|row| row["start"].as_str().unwrap().to_string())
        .collect()
}

fn times(times: &[i64]) -> Vec<String> {
    times.iter().copied().map(rfc3339).collect()
}

// ---- Sessions ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture for each system, way and remote address.
async fn sessions_have_the_system_the_way_the_remote_address_and_the_current_device() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let now = t(30);
    let (windows, linux, remote) = {
        let store = schema.store();
        agent.send(&store, vec![ack(t(1), "10.0.0.9", 9)]);
        agent.reach(&store, &[Kind::DhcpLease], t(5));
        apply_all(&store);
        let windows = host(&store, 1, 1, "10.0.0.50", t(1));
        let linux = host(&store, 2, 2, "10.0.0.60", t(1));
        report_from(&store, 1, "10.0.0.50", t(5), t(15));
        log_on(
            &store,
            [
                Logon::windows(1, 7, t(2)),
                // From an address of a device, one without, and one that is not
                // internal, so its site is not known.
                Logon {
                    way: DaiHostLogonWay::Remote,
                    remote: Some("10.0.0.9"),
                    ..Logon::windows(1, 8, t(3))
                },
                Logon {
                    way: DaiHostLogonWay::Remote,
                    remote: Some("10.0.0.77"),
                    ..Logon::windows(1, 9, t(4))
                },
                Logon::linux(2, 1, 10, t(5)),
                Logon {
                    way: DaiHostLogonWay::Ssh,
                    remote: Some("203.0.113.9"),
                    ..Logon::linux(2, 1, 11, t(6))
                },
                // An endpoint without a device.
                Logon::linux(3, 1, 12, t(7)),
                // Not a session.
                Logon::network(1, ALICE, Some("10.0.0.77"), t(8)),
            ],
            now,
        );
        (windows, linux, super::devices::device_of_mac(&store, 9))
    };
    let alice = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let range = (t(0), t(20));
    let current = data_at(
        &schema,
        &format!(
            r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{windows}", "{linux}"]) {{
                device {{ representativeName currentIps {{ ip }} }}
            }} }}"#
        ),
        now,
    )
    .await;
    let device = |id: &str, nth: usize| {
        let current = &current["daiDevicesById"][nth]["device"];
        json!({
            "deviceId": id, "name": current["representativeName"],
            "currentAddresses": current["currentIps"],
        })
    };
    let session = |n: u8, device: &Value, account: &Value, system, way, minute| {
        json!({
            "endpointId": id(n).to_string(), "device": device, "account": account,
            "system": system, "way": way, "remoteIp": null, "remoteSubject": null,
            "start": rfc3339(t(minute)), "end": null, "endReason": null, "administrator": null,
        })
    };
    let from = |mut session: Value, ip: &str, subject: String| {
        session["remoteIp"] = json!(ip);
        session["remoteSubject"] = json!(subject);
        session
    };

    let account = json!({ "accountId": alice, "name": "ALICE@CORP.EXAMPLE" });
    let on = device(&windows, 0);
    assert_eq!(on["currentAddresses"], json!([{ "ip": "10.0.0.50" }]));
    assert!(on["name"].is_string());
    let expected = vec![
        from(
            session(1, &on, &account, "WINDOWS", "REMOTE", 4),
            "10.0.0.77",
            "ip:10.0.0.77".to_string(),
        ),
        from(
            session(1, &on, &account, "WINDOWS", "REMOTE", 3),
            "10.0.0.9",
            format!("dev:{remote}"),
        ),
        session(1, &on, &account, "WINDOWS", "CONSOLE", 2),
    ];
    let (_, rows) = sessions_of(&schema, &of_device(&windows), range, now).await;
    assert_eq!(rows, expected);
    // The account has the same ones.
    let (_, rows) = sessions_of(&schema, &of_account(&alice), range, now).await;
    assert_eq!(rows, expected);

    let (_, rows) = sessions_of(&schema, &of_device(&linux), range, now).await;
    let root = rows[0]["account"].clone();
    assert_eq!(root["name"], "ROOT");
    let on = device(&linux, 1);
    assert_eq!(on["currentAddresses"], json!([]));
    assert_eq!(
        rows,
        [
            from(
                session(2, &on, &root, "LINUX", "SSH", 6),
                "203.0.113.9",
                "ip:203.0.113.9".to_string(),
            ),
            session(2, &on, &root, "LINUX", "CONSOLE", 5),
        ]
    );
    let (_, rows) = sessions_of(
        &schema,
        &of_account(root["accountId"].as_str().unwrap()),
        range,
        now,
    )
    .await;
    assert_eq!(rows.len(), 2, "the other root is of another host");

    // The endpoint without a device: its account tells its session.
    let accounts = data_at(
        &schema,
        &format!(
            r#"{{ daiAccounts(customerId: "{CUSTOMER}") {{ nodes {{ accountId localEndpointId }} }} }}"#
        ),
        now,
    )
    .await;
    let other_root = accounts["daiAccounts"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|account| account["localEndpointId"] == id(3).to_string())
        .unwrap()["accountId"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, rows) = sessions_of(&schema, &of_account(&other_root), range, now).await;
    let root = json!({ "accountId": other_root, "name": "ROOT" });
    assert_eq!(
        rows,
        [session(3, &Value::Null, &root, "LINUX", "CONSOLE", 7)]
    );
}

#[tokio::test]
async fn a_remote_address_at_a_known_site_of_several_has_the_site_in_its_subject() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let time = agent.at(6);
    let (device, site) = {
        let store = schema.store();
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let site = store.create_dai_site(CUSTOMER, "East", &[b], &[]).unwrap();
        (host(&store, 1, 1, "10.0.0.50", time), site)
    };
    data(
        &schema,
        &format!(
            r#"mutation {{ replaceDaiNetworkSites(customerId: "{CUSTOMER}", revision: "0", rows: [{{ network: "10.1.0.0/16", site: "{site}" }}]) }}"#
        ),
    )
    .await;
    let remote = |number, address, minute| Logon {
        way: DaiHostLogonWay::Remote,
        remote: Some(address),
        ..Logon::windows(1, number, time + minute * MINUTE)
    };
    log_on(
        &schema.store(),
        [remote(1, "10.1.0.7", 1), remote(2, "10.2.0.7", 2)],
        time + 5 * MINUTE,
    );
    let (_, rows) = sessions_of(
        &schema,
        &of_device(&device),
        (time, time + HOUR),
        time + HOUR,
    )
    .await;
    let subjects: Vec<_> = rows.iter().map(|row| &row["remoteSubject"]).collect();
    assert_eq!(
        json!(subjects),
        json!(["ip:10.2.0.7", format!("ip:{site}/10.1.0.7")])
    );
}

#[tokio::test]
async fn each_end_has_its_reason_and_an_open_session_has_neither() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let now = t(40);
    let (windows, linux) = {
        let store = schema.store();
        let windows = host(&store, 1, 1, "10.0.0.50", t(0));
        let linux = host(&store, 2, 2, "10.0.0.60", t(0));
        log_on(
            &store,
            [
                Logon::windows(1, 7, t(1)),
                Logon::windows(1, 7, t(1)).ended(t(4)),
                // The same number again, twice.
                Logon::windows(1, 8, t(5)),
                Logon::windows(1, 8, t(9)),
                // The host started again.
                Logon::linux(2, 1, 10, t(2)),
                Logon::linux(2, 3, 10, t(12)),
            ],
            now,
        );
        (windows, linux)
    };
    let ends = |rows: &[Value]| -> Vec<Value> {
        rows.iter()
            .map(|row| json!([row["start"], row["end"], row["endReason"]]))
            .collect()
    };
    let range = (t(0), t(40));
    let (_, rows) = sessions_of(&schema, &of_device(&windows), range, now).await;
    assert_eq!(
        ends(&rows),
        [
            json!([rfc3339(t(9)), null, null]),
            json!([rfc3339(t(5)), rfc3339(t(9)), "REUSED"]),
            json!([rfc3339(t(1)), rfc3339(t(4)), "LOGOFF"]),
        ]
    );
    let (_, rows) = sessions_of(&schema, &of_device(&linux), range, now).await;
    assert_eq!(
        ends(&rows),
        [
            json!([rfc3339(t(12)), null, null]),
            json!([rfc3339(t(2)), rfc3339(t(12)), "REBOOT"]),
        ]
    );
    // 30 days after its start an open one is given as expired.
    let expiry = t(12) + 30 * DAY;
    let (_, rows) = sessions_of(&schema, &of_device(&linux), range, expiry - 1).await;
    assert_eq!(rows[0]["end"], Value::Null);
    let (_, rows) = sessions_of(&schema, &of_device(&linux), range, expiry).await;
    assert_eq!(rows[0]["end"], rfc3339(expiry));
    assert_eq!(rows[0]["endReason"], "EXPIRED");
}

#[tokio::test]
async fn an_administrator_is_told_by_the_tables_the_host_sent_last() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let device = {
        let store = schema.store();
        let device = host(&store, 1, 1, "10.0.0.50", t(0));
        log_on(
            &store,
            [
                Logon::linux(1, 1, 10, t(1)),
                Logon {
                    name: "dave",
                    ..Logon::linux(1, 1, 11, t(2))
                },
            ],
            t(3),
        );
        device
    };
    let marks = async |now| {
        let (_, rows) = sessions_of(&schema, &of_device(&device), (t(0), t(3)), now).await;
        Value::from_iter(rows.iter().map(|row| row["administrator"].clone()))
    };
    assert_eq!(marks(t(3)).await, json!([null, null]));
    // The table is of after the sessions.
    group_table(&schema.store(), 1, t(4), sudo_group(&["root"]), false);
    assert_eq!(marks(t(4)).await, json!([false, true]));
    group_table(&schema.store(), 1, t(5), sudo_group(&["dave"]), false);
    assert_eq!(marks(t(5)).await, json!([true, false]));
}

#[tokio::test]
async fn sessions_overlap_the_range_with_both_edges_included() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let now = t(60);
    let device = {
        let store = schema.store();
        let device = host(&store, 1, 1, "10.0.0.50", t(0));
        // From 10 to 20 minutes, from 30 to 40, and open from 50 on.
        for (number, start, end) in [(1, 10, Some(20)), (2, 30, Some(40)), (3, 50, None)] {
            let logon = Logon::windows(1, number, t(start));
            log_on(&store, [logon.clone()], now);
            if let Some(end) = end {
                log_on(&store, [logon.ended(t(end))], now);
            }
        }
        device
    };
    let account = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    for (from, to, expected) in [
        (t(0), t(60), &[50, 30, 10][..]),
        // The end of the first and the start of the second.
        (t(20), t(30), &[30, 10]),
        (t(20) + 1, t(30) - 1, &[]),
        (t(20), t(20), &[10]),
        (t(20) + 1, t(30), &[30]),
        // The second one spans it.
        (t(33), t(34), &[30]),
        (t(0), t(10) - 1, &[]),
        (t(0), t(10), &[10]),
        (t(41), t(49), &[]),
        // After now, the open one alone.
        (t(70), t(80), &[50]),
    ] {
        for of in [of_device(&device), of_account(&account)] {
            let (_, rows) = sessions_of(&schema, &of, (from, to), now).await;
            let expected: Vec<i64> = expected.iter().map(|&minute| t(minute)).collect();
            assert_eq!(starts(&rows), times(&expected), "{of} {from} {to}");
        }
    }
}

#[tokio::test]
async fn sessions_are_refused_without_exactly_one_id_and_with_a_range_that_ends_first() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let time = agent.at(0);
    let one = "exactly one of deviceId and accountId is required";
    let both = format!("{} {}", of_device(UNKNOWN), of_account(UNKNOWN));
    for (of, range, message) in [
        (String::new(), (time, time), one),
        (
            "deviceId: null, accountId: null,".to_string(),
            (time, time),
            one,
        ),
        (both, (time, time), one),
        (
            of_device(UNKNOWN),
            (time + 1, time),
            "from is later than to",
        ),
        (
            of_device("secret-host"),
            (time, time),
            "deviceId is not a device id",
        ),
        (
            of_account("secret-host"),
            (time, time),
            "invalid account id",
        ),
    ] {
        let error = refused(&schema, &sessions(&of, range, "")).await;
        assert_refusal(&error, message, &Value::Null, &["secret-host"]);
    }
    let error = refused(&schema, &network_logons("secret-host", "")).await;
    assert_refusal(
        &error,
        "deviceId is not a device id",
        &Value::Null,
        &["secret-host"],
    );
    // An id that is null counts as none, and an unknown one has no session.
    for of in [
        format!("{} accountId: null,", of_device(UNKNOWN)),
        of_device(UNKNOWN),
        of_account(UNKNOWN),
    ] {
        let (connection, rows) = sessions_of(&schema, &of, (time, time), time).await;
        assert_eq!(rows, Vec::<Value>::new());
        assert_eq!(
            connection["pageInfo"],
            json!({ "hasNextPage": false, "hasPreviousPage": false })
        );
    }
    // Nor has a device without an endpoint.
    let import = format!(
        r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{ assetId: "A-1", macs: [], fixedIps: [] }}]) {{ deviceId }} }}"#
    );
    let imported = data(&schema, &import).await["importDaiDevices"][0]["deviceId"].clone();
    let of = of_device(imported.as_str().unwrap());
    let (_, rows) = sessions_of(&schema, &of, (time, time), time).await;
    assert_eq!(rows, Vec::<Value>::new());
    let value = data(&schema, &network_logons(UNKNOWN, "")).await;
    assert_eq!(value["daiDeviceNetworkLogons"]["totalCount"], "0");
    assert_eq!(value["daiDeviceNetworkLogons"]["edges"], json!([]));

    // A cursor that is none and a page of more than 100.
    let cursor = OpaqueCursor(br#"{"name":"secret-host"}"#.to_vec()).encode_cursor();
    for (page, message) in [
        (format!(r#"after: "{cursor}""#), "invalid cursor"),
        (
            "first: 101".to_string(),
            "The value of first and last must be within 0-100",
        ),
    ] {
        for query in [
            sessions(&of_device(UNKNOWN), (time, time), &page),
            network_logons(UNKNOWN, &page),
        ] {
            let error = refused(&schema, &query).await;
            assert_refusal(&error, message, &Value::Null, &["secret-host"]);
        }
    }
}

#[tokio::test]
async fn sessions_follow_their_endpoint_through_a_merge_a_split_and_a_detachment() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let now = t(60);
    let range = (t(0), now);
    let (first, second) = {
        let store = schema.store();
        let first = host(&store, 1, 1, "10.0.0.50", t(0));
        let second = host(&store, 2, 2, "10.0.0.60", t(0));
        log_on(
            &store,
            [Logon::windows(1, 1, t(1)), Logon::windows(2, 1, t(2))],
            now,
        );
        (first, second)
    };
    let started = async |device: &str| {
        let (_, rows) = sessions_of(&schema, &of_device(device), range, now).await;
        for row in &rows {
            assert!(row["device"]["deviceId"].is_string());
        }
        starts(&rows)
    };
    assert_eq!(started(&first).await, times(&[t(1)]));
    let merge = format!(
        r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{first}", others: ["{second}"]) }}"#
    );
    data(&schema, &merge).await;
    // A device with two endpoints, also by the old id.
    for device in [&first, &second] {
        assert_eq!(started(device).await, times(&[t(2), t(1)]));
    }
    let account = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let (_, by_account) = sessions_of(&schema, &of_account(&account), range, now).await;
    let (_, by_device) = sessions_of(&schema, &of_device(&second), range, now).await;
    assert_eq!(by_account, by_device);

    let endpoint = id(2);
    let split = format!(
        r#"mutation {{ splitDaiDevice(customerId: "{CUSTOMER}", deviceId: "{first}", identifiers: [{{ kind: ENDPOINT_ID, value: "{endpoint}" }}]) }}"#
    );
    let new = data(&schema, &split).await["splitDaiDevice"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(started(&first).await, times(&[t(1)]));
    assert_eq!(started(&new).await, times(&[t(2)]));
    let (_, by_account) = sessions_of(&schema, &of_account(&account), range, now).await;
    assert_eq!(by_account[0]["device"]["deviceId"], new);
    assert_eq!(by_account[1]["device"]["deviceId"], first);
}

#[tokio::test]
async fn sessions_of_a_detached_endpoint_go_with_it() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let now = t(60);
    let (before, first, second) = {
        let store = schema.store();
        interfaces(&store, CUSTOMER, 1, t(0), &[(9, "10.0.0.50")]);
        // Two endpoints with one machine id are on one device until both are
        // found to be alive at the same time.
        let mut seen = DaiEndpointReportTimes::default();
        let mut before = None;
        for (minute, n) in (1..).zip([1, 2, 1, 2]) {
            let mut report = status(n, t(minute), &[]);
            report.hardware = hardware(5, Some(5));
            store.store_dai_endpoint_report(&report).unwrap();
            store
                .process_dai_endpoints(CUSTOMER, &[id(n)], &mut seen, t(minute))
                .unwrap();
            if minute == 2 {
                log_on(
                    &store,
                    [Logon::windows(1, 1, t(1)), Logon::windows(2, 1, t(2))],
                    t(2),
                );
                before = Some((device_of(&store, 1), device_of(&store, 2)));
            }
        }
        (before.unwrap(), device_of(&store, 1), device_of(&store, 2))
    };
    assert_eq!(before.0, before.1);
    assert_ne!(first, second);
    for (device, time) in [(&first, t(1)), (&second, t(2))] {
        let (_, rows) = sessions_of(&schema, &of_device(device), (t(0), now), now).await;
        assert_eq!(starts(&rows), times(&[time]));
        assert_eq!(rows[0]["device"]["deviceId"], *device);
    }
}

#[tokio::test]
async fn pages_have_each_session_once_also_when_the_account_is_merged_between_them() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let now = t(60);
    let device = {
        let store = schema.store();
        let device = host(&store, 1, 1, "10.0.0.50", t(0));
        let mut logons: Vec<Logon> = Vec::new();
        // Seven sessions of `CORP\ALICE`, several of them with one start.
        for (number, (endpoint, minute)) in
            (1..).zip([(1, 5), (1, 5), (2, 5), (3, 5), (1, 9), (2, 9), (1, 12)])
        {
            logons.push(Logon {
                name: "alice",
                domain: Some("CORP"),
                ..Logon::windows(endpoint, number, t(minute))
            });
        }
        // The account it is merged into has one, which starts first.
        logons.push(Logon::windows(1, 20, t(2)));
        log_on(&store, logons, now);
        device
    };
    let old = account_named(&schema, "CORP\\ALICE").await;
    let current = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let range = (t(0), now);

    let mut after = String::new();
    let mut paged: Vec<Value> = Vec::new();
    loop {
        let page = sessions(&of_account(&old), range, &format!("first: 3 {after}"));
        let value = data_at(&schema, &page, now).await["daiLogonSessions"].clone();
        let expected_total = if paged.is_empty() { "7" } else { "8" };
        assert_eq!(value["totalCount"], expected_total);
        assert_eq!(value["pageInfo"]["hasPreviousPage"], !paged.is_empty());
        if paged.is_empty() {
            merge_accounts(&schema).await;
        }
        paged.extend(nodes(&value));
        let last = value["edges"].as_array().unwrap().last().unwrap();
        after = format!("after: {}", last["cursor"]);
        if value["pageInfo"]["hasNextPage"] == false {
            break;
        }
    }
    // Each is of the account it was of when its page was read.
    assert_eq!(paged[0]["account"]["accountId"], old);
    assert_eq!(paged[7]["account"]["accountId"], current);
    let (_, all) = sessions_of(&schema, &of_account(&current), range, now).await;
    for session in &mut paged {
        session["account"] = json!({ "accountId": current, "name": "ALICE@CORP.EXAMPLE" });
    }
    assert_eq!(paged, all);
    assert_eq!(
        starts(&all),
        times(&[12, 9, 9, 5, 5, 5, 5, 2].map(t)),
        "newest start first"
    );
    let (_, of_device) = sessions_of(&schema, &of_device(&device), range, now).await;
    assert_eq!(of_device.len(), 5);
}

// ---- Gaps ----

#[tokio::test]
async fn gaps_are_those_that_overlap_the_range_on_every_page() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let now = t(100);
    let device = {
        let store = schema.store();
        let device = host(&store, 1, 1, "10.0.0.50", t(0));
        log_on(
            &store,
            [Logon::windows(1, 1, t(1)), Logon::windows(1, 2, t(2))],
            now,
        );
        device
    };
    let of = of_device(&device);
    let (connection, _) = sessions_of(&schema, &of, (t(0), now), now).await;
    assert_eq!(connection["gaps"], json!([]));
    assert_eq!(connection["gapCount"], "0");

    gaps(
        &schema.store(),
        &[(t(5), t(10)), (t(20), t(30)), (t(60), t(65))],
        Some((t(40), t(50))),
        now,
    );
    let gap = |from: i64, to: i64, cause: &str| json!({ "start": rfc3339(t(from)), "end": rfc3339(t(to)), "cause": cause });
    let all = [
        gap(60, 65, "DROPPED"),
        gap(40, 50, "INTERRUPTED"),
        gap(20, 30, "DROPPED"),
        gap(5, 10, "DROPPED"),
    ];
    for (from, to, expected) in [
        (t(0), t(70), &all[..]),
        // One across each edge, unchanged.
        (t(25), t(45), &all[1..3]),
        // Both edges included.
        (t(10), t(20), &all[2..]),
        (t(10) + 1, t(20) - 1, &[]),
    ] {
        let (connection, _) = sessions_of(&schema, &of, (from, to), now).await;
        assert_eq!(connection["gaps"], json!(expected));
        assert_eq!(connection["gapCount"], expected.len().to_string());
    }
    // They are not of the device, so that of an unknown one has them too.
    let (connection, rows) = sessions_of(&schema, &of_device(UNKNOWN), (t(0), t(70)), now).await;
    assert_eq!(rows, Vec::<Value>::new());
    assert_eq!(connection["gaps"], json!(all));

    let page = |page: &str| sessions(&of, (t(0), t(70)), page);
    let first = data_at(&schema, &page("first: 1"), now).await["daiLogonSessions"].clone();
    let after = format!("first: 1 after: {}", first["edges"][0]["cursor"]);
    let second = data_at(&schema, &page(&after), now).await["daiLogonSessions"].clone();
    assert_ne!(first["edges"], second["edges"]);
    for value in [&first, &second] {
        assert_eq!(value["gaps"], json!(all));
        assert_eq!(value["gapCount"], "4");
    }
}

#[tokio::test]
async fn at_most_100_gaps_are_listed_and_all_are_counted() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let start = |nth: i64| agent.at(nth * 10);
    let now = start(102);
    let dropped: Vec<_> = (1..=101)
        .map(|nth| (start(nth), start(nth) + MINUTE))
        .collect();
    gaps(&schema.store(), &dropped, None, now);
    let (connection, _) = sessions_of(&schema, &of_device(UNKNOWN), (start(0), now), now).await;
    assert_eq!(connection["gapCount"], "101");
    let listed = starts(connection["gaps"].as_array().unwrap());
    let expected: Vec<i64> = (2..=101).rev().map(start).collect();
    assert_eq!(listed, times(&expected));
}

// ---- Logon counts ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // One account with a logon of each protocol of a host.
async fn logons_have_the_protocols_of_hosts_and_a_null_source_without_one() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let now = t(30);
    let devices = {
        let store = schema.store();
        agent.send(
            &store,
            vec![kerberos(t(1), "10.0.0.9", "alice", "CORP.EXAMPLE")],
        );
        agent.reach(&store, &[Kind::Kerberos], t(5));
        apply_all(&store);
        controller(&store, CUSTOMER, 3, t(0), "corp.example");
        let devices = [
            host(&store, 1, 1, "10.0.0.50", t(1)),
            host(&store, 2, 2, "10.0.0.60", t(1)),
            host(&store, 3, 3, "10.0.0.70", t(1)),
        ];
        let linux = |way, pid, remote| Logon {
            name: ALICE,
            way,
            remote,
            ..Logon::linux(2, 1, pid, t(3))
        };
        let logons = [
            Logon::windows(1, 1, t(2)),
            Logon {
                way: DaiHostLogonWay::Remote,
                remote: Some("10.0.0.77"),
                ..Logon::windows(1, 2, t(2))
            },
            Logon::network(1, ALICE, Some("10.0.0.77"), t(2)),
            linux(DaiHostLogonWay::Ssh, 10, Some("10.0.0.77")),
            linux(DaiHostLogonWay::Console, 11, None),
        ];
        let mut observations: Vec<_> = logons.iter().map(Logon::observation).collect();
        observations.push(DaiHostObservation {
            body: DaiHostObservationBody::Sudo {
                account: HostAccountName {
                    name: ALICE.to_string(),
                    domain: None,
                    sid: None,
                },
                target: "root".to_string(),
            },
            ..logons[4].observation()
        });
        observations.push(ticket(3, t(4), "alice", "10.0.0.77"));
        record(&store, observations, now);
        devices
    };
    let account = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let query = format!(
        r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{account}") {{
            logons {{ nodes {{ protocol sourceSubject targetSubject success }} }}
        }} }}"#
    );
    let value = data_at(&schema, &query, now).await;
    let rows = value["daiAccount"]["logons"]["nodes"].as_array().unwrap();
    let mut found = std::collections::BTreeMap::new();
    for row in rows {
        for subject in ["sourceSubject", "targetSubject"] {
            assert_ne!(row[subject], "", "{row}");
        }
        let protocol = row["protocol"].as_str().unwrap();
        found.insert(protocol, row["sourceSubject"].clone());
    }
    let source = json!("ip:10.0.0.77");
    let expected = [
        ("WINDOWS_CONSOLE", Value::Null),
        ("WINDOWS_REMOTE", source.clone()),
        ("WINDOWS_NETWORK", source.clone()),
        ("SSH", source.clone()),
        ("LINUX_CONSOLE", Value::Null),
        ("SUDO", Value::Null),
        ("KERBEROS_DC", source),
        ("KERBEROS", json!("ip:10.0.0.9")),
    ];
    assert_eq!(found, expected.into_iter().collect());

    // Of all these only the one over the network is a network logon.
    for (device, count) in devices.iter().zip(["1", "0", "0"]) {
        let value = data_at(&schema, &network_logons(device, ""), now).await;
        assert_eq!(value["daiDeviceNetworkLogons"]["totalCount"], count);
    }
}

#[tokio::test]
async fn network_logons_are_paged_with_those_of_merged_devices_for_30_days() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    // At noon, so that a few minutes later is the same date.
    let day = agent.at(0) - agent.at(0).rem_euclid(DAY) + DAY + 12 * HOUR;
    let (first, second) = {
        let store = schema.store();
        let first = host(&store, 1, 1, "10.0.0.50", day);
        let second = host(&store, 2, 2, "10.0.0.60", day);
        for logon in [
            // Two accounts from one source, one of them twice.
            Logon::network(1, ALICE, Some("10.0.0.77"), day),
            Logon::network(1, ALICE, Some("10.0.0.77"), day + SLOT),
            Logon::network(1, BOB, Some("10.0.0.77"), day),
            Logon::network(1, BOB, None, day),
            Logon::network(2, ALICE, Some("10.0.0.77"), day),
            Logon::network(1, ALICE, Some("10.0.0.77"), day + DAY),
            Logon::windows(1, 1, day),
        ] {
            let time = logon.time;
            log_on(&store, [logon], time);
        }
        (first, second)
    };
    let alice = json!({ "accountId": account_named(&schema, "ALICE@CORP.EXAMPLE").await, "name": "ALICE@CORP.EXAMPLE" });
    let bob = json!({ "accountId": account_named(&schema, "BOB@CORP.EXAMPLE").await, "name": "BOB@CORP.EXAMPLE" });
    let date = |time: i64| rfc3339(time)[..10].to_string();
    let logon = |account: &Value, source: Option<&str>, success: &str, from: i64, to: i64| {
        json!({
            "date": date(from), "account": account, "sourceSubject": source, "success": success,
            "firstSeen": rfc3339(from), "lastSeen": rfc3339(to),
        })
    };
    let source = Some("ip:10.0.0.77");
    let sorted = |mut rows: Vec<Value>| {
        rows.sort_unstable_by_key(ToString::to_string);
        rows
    };
    let next_day = logon(&alice, source, "1", day + DAY, day + DAY);
    let of_first = vec![
        next_day.clone(),
        logon(&alice, source, "2", day, day + SLOT),
        logon(&bob, source, "1", day, day),
        logon(&bob, None, "1", day, day),
    ];
    let of_second = logon(&alice, source, "1", day, day);
    let now = day + DAY;
    let value = data_at(&schema, &network_logons(&first, ""), now).await;
    let rows = nodes(&value["daiDeviceNetworkLogons"]);
    assert_eq!(rows[0], next_day, "newest date first");
    assert_eq!(sorted(rows), sorted(of_first.clone()));
    let value = data_at(&schema, &network_logons(&second, ""), now).await;
    assert_eq!(
        nodes(&value["daiDeviceNetworkLogons"]),
        std::slice::from_ref(&of_second)
    );

    let merge = format!(
        r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{first}", others: ["{second}"]) }}"#
    );
    data(&schema, &merge).await;
    let mut expected = of_first;
    expected.push(of_second);
    for device in [&first, &second] {
        let mut after = String::new();
        let mut paged = Vec::new();
        loop {
            let page = network_logons(device, &format!("first: 2 {after}"));
            let value = data_at(&schema, &page, now).await["daiDeviceNetworkLogons"].clone();
            assert_eq!(value["totalCount"], "5");
            paged.extend(nodes(&value));
            let last = value["edges"].as_array().unwrap().last().unwrap();
            after = format!("after: {}", last["cursor"]);
            if value["pageInfo"]["hasNextPage"] == false {
                break;
            }
        }
        assert_eq!(sorted(paged), sorted(expected.clone()));
    }

    // The 30 UTC days include that of the request.
    for (days, count) in [(29, "5"), (30, "1"), (31, "0")] {
        let query = network_logons(&first, "");
        let value = data_at(&schema, &query, day + days * DAY).await;
        assert_eq!(value["daiDeviceNetworkLogons"]["totalCount"], count);
    }
}

// ---- Local accounts ----

/// Runs `query`, and returns its data and how often it read the devices of
/// local accounts.
pub(super) async fn with_reads(schema: &TestSchema, query: &str) -> (Value, usize) {
    let reads = LocalDeviceReads::default();
    let res = schema
        .execute_as_system_admin_with_data(query, reads.clone())
        .await;
    assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
    let count = AtomicUsize::load(&reads.0, Ordering::SeqCst);
    (res.data.into_json().unwrap(), count)
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // The same accounts, read in each of the four ways.
async fn local_accounts_of_one_name_are_told_apart_by_their_host() {
    const LOCAL: &str =
        "accountId name localEndpointId localDevice { deviceId name currentAddresses { ip } }";
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let devices = {
        let store = schema.store();
        let devices = [
            host(&store, 1, 1, "10.0.0.50", t(0)),
            host(&store, 2, 2, "10.0.0.60", t(0)),
        ];
        log_on(
            &store,
            [
                Logon::linux(1, 1, 10, t(1)),
                Logon::linux(2, 1, 10, t(1)),
                Logon::linux(3, 1, 10, t(1)),
                Logon::windows(1, 1, t(1)),
            ],
            t(2),
        );
        devices
    };
    let list = |fields: &str| {
        format!(r#"{{ daiAccounts(customerId: "{CUSTOMER}") {{ nodes {{ {fields} }} }} }}"#)
    };
    let (value, reads) = with_reads(&schema, &list(LOCAL)).await;
    assert_eq!(reads, 1, "the devices of all accounts are read together");
    let accounts = value["daiAccounts"]["nodes"].as_array().unwrap();
    assert_eq!(accounts.len(), 4);
    for (n, device) in [
        (1, json!(devices[0])),
        (2, json!(devices[1])),
        (3, Value::Null),
    ] {
        let account = accounts
            .iter()
            .find(|account| account["localEndpointId"] == id(n).to_string())
            .unwrap();
        assert_eq!(account["name"], "ROOT");
        if device.is_null() {
            assert_eq!(account["localDevice"], Value::Null);
        } else {
            assert_eq!(account["localDevice"]["deviceId"], device);
            assert!(account["localDevice"]["currentAddresses"].is_array());
        }
    }
    let domain = accounts
        .iter()
        .find(|account| account["name"] == "ALICE@CORP.EXAMPLE")
        .unwrap();
    assert_eq!(domain["localEndpointId"], Value::Null);
    assert_eq!(domain["localDevice"], Value::Null);
    let (_, reads) = with_reads(&schema, &list("accountId name localEndpointId")).await;
    assert_eq!(reads, 0);

    let ids: Vec<&str> = accounts
        .iter()
        .chain(accounts)
        .map(|account| account["accountId"].as_str().unwrap())
        .collect();
    let by_id = |fields: &str| {
        format!(
            r#"{{ daiAccountsById(customerId: "{CUSTOMER}", accountIds: {ids:?}) {{ account {{ {fields} }} }} }}"#
        )
    };
    let (value, reads) = with_reads(&schema, &by_id(LOCAL)).await;
    assert_eq!(reads, 1);
    let found = value["daiAccountsById"].as_array().unwrap();
    for (row, account) in found.iter().zip(accounts.iter().chain(accounts)) {
        assert_eq!(&row["account"], account);
    }
    let (_, reads) = with_reads(&schema, &by_id("name localEndpointId")).await;
    assert_eq!(reads, 0);
    // A fragment and an alias select it too, and a skipped field does not.
    let fragment = format!(
        r#"{{ daiAccounts(customerId: "{CUSTOMER}") {{ nodes {{ ...F }} }} }}
           fragment F on DaiAccount {{ host: localDevice {{ deviceId }} name }}"#
    );
    let (_, reads) = with_reads(&schema, &fragment).await;
    assert_eq!(reads, 1);
    let (_, reads) = with_reads(
        &schema,
        &list("name localDevice @skip(if: true) { deviceId }"),
    )
    .await;
    assert_eq!(reads, 0);

    for account in accounts {
        let id = account["accountId"].as_str().unwrap();
        let detail = format!(
            r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{id}") {{ {LOCAL} revision }} }}"#
        );
        let mut detail = data(&schema, &detail).await["daiAccount"].clone();
        let revision = detail["revision"].take();
        detail.as_object_mut().unwrap().remove("revision");
        assert_eq!(&detail, account);
        let edit = format!(
            r#"mutation {{ updateDaiAccount(customerId: "{CUSTOMER}", accountId: "{id}", revision: {revision}, kind: SERVICE) {{ {LOCAL} }} }}"#
        );
        assert_eq!(&data(&schema, &edit).await["updateDaiAccount"], account);
    }
}

#[tokio::test]
async fn another_customer_has_none_of_it() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let device = {
        let store = schema.store();
        let device = host(&store, 1, 1, "10.0.0.50", t(0));
        log_on(
            &store,
            [
                Logon::windows(1, 1, t(1)),
                Logon::network(1, ALICE, None, t(1)),
            ],
            t(2),
        );
        device
    };
    let of_other = |query: String| {
        query.replace(
            &format!(r#"customerId: "{CUSTOMER}""#),
            &format!(r#"customerId: "{OTHER}""#),
        )
    };
    let query = of_other(sessions(&of_device(&device), (t(0), t(9)), ""));
    let value = data_at(&schema, &query, t(9)).await;
    assert_eq!(value["daiLogonSessions"]["totalCount"], "0");
    let query = of_other(network_logons(&device, ""));
    let value = data_at(&schema, &query, t(9)).await;
    assert_eq!(value["daiDeviceNetworkLogons"]["totalCount"], "0");
}
