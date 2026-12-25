//! What the endpoints of a device report of its hosts, as the reads of the
//! device show it: the host details, the administrators, the shared adapters,
//! the installed software, the open ports, and the classification, the products
//! and the certainty that come of it.

use async_graphql::connection::{CursorType, OpaqueCursor};
use review_database::DaiEndpointReport;
use review_protocol::types::{
    DaiHostGroupRow, DaiHostHardwareRow, DaiHostListeningPortRow, DaiHostMemberName,
    DaiHostObservation, DaiHostObservationBody, DaiHostOsFamily, DaiHostOsRow, DaiHostRows,
    DaiHostSoftwareRow, DaiHostUserRow, DaiObservationBody, DaiObservationKind as Kind, DaiSide,
    DaiSoftwareSource,
};
use serde_json::{Value, json};

use super::classification::{apply_pack, set};
use super::device_endpoints::{join, merge, two_on_one};
use super::devices::device_of_mac;
use super::endpoints::{
    DOMAIN_SID, apply_host, controller, device_of, enroll_as, id, interfaces, office, process,
    report_from, send, status, table, table_as, ticket,
};
use super::host::{logon, switch};
use super::{
    CUSTOMER, DAY, MINUTE, OTHER, Seen, ack, apply_all, data, data_at, ip, mac_text, refused,
    rfc3339,
};
use crate::graphql::TestSchema;

/// What the SIDs of the local accounts of the Windows host start with.
const MACHINE_SID: &str = "S-1-5-21-4-4-4";
const UNKNOWN: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";
/// The kinds of the sensors a resolve answer waits for.
const COMPARED: [Kind; 6] = [
    Kind::DhcpLease,
    Kind::Kerberos,
    Kind::Ntlm,
    Kind::ArpPair,
    Kind::RadiusSession,
    Kind::Dhcpv6Lease,
];

const OS_ROW: DaiHostOsRow = DaiHostOsRow {
    name: None,
    version: None,
    build: None,
    last_boot: None,
    kernel_release: None,
    edition: None,
    install_time: None,
    domain: None,
    domain_role: None,
};
const HARDWARE_ROW: DaiHostHardwareRow = DaiHostHardwareRow {
    vendor: None,
    model: None,
    r#virtual: None,
};

/// Returns the os row of a Windows 11 host with `role` in the domain the domain
/// controllers of the tests state.
fn windows_row(role: &str) -> DaiHostOsRow {
    DaiHostOsRow {
        name: Some("Windows 11 Pro".to_string()),
        build: Some("22631.1".to_string()),
        domain: Some("corp.example".to_string()),
        domain_role: Some(role.to_string()),
        ..OS_ROW
    }
}

fn host_info(customer: u32, device: &str) -> String {
    format!(
        r#"{{ daiDeviceHostInfo(customerId: "{customer}", deviceId: "{device}") {{
            deviceId
            hosts {{
                endpointId hostName selfReportUsed
                os {{ confirmedAt partial name version build edition kernelRelease domain
                    domainRole lastBoot installTime }}
                hardware {{ confirmedAt partial vendor model virtual }}
                administrators {{
                    userTable {{ endpointId confirmedAt partial }}
                    groupTable {{ endpointId confirmedAt partial }}
                    administrators {{ name sid uid account {{ accountId name }} }}
                }}
            }}
            sharedAdapters {{ mac endpointIds }}
        }} }}"#
    )
}

async fn info(schema: &TestSchema, device: &str, now: i64) -> Value {
    data_at(schema, &host_info(CUSTOMER, device), now).await["daiDeviceHostInfo"].clone()
}

/// Returns an os table as the API gives it, with nothing but `given`.
fn os(confirmed_at: i64, partial: bool, given: &Value) -> Value {
    let mut value = json!({
        "confirmedAt": rfc3339(confirmed_at), "partial": partial, "name": null, "version": null,
        "build": null, "edition": null, "kernelRelease": null, "domain": null,
        "domainRole": null, "lastBoot": null, "installTime": null,
    });
    for (name, field) in given.as_object().unwrap() {
        value[name] = field.clone();
    }
    value
}

// ---- Host details ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // Two hosts with every column of both tables.
async fn each_host_shows_what_its_own_endpoint_reported() {
    let schema = TestSchema::new().await;
    let (device, old, agent) = two_on_one(&schema).await;
    let (t2, t3, boot) = (agent.at(2), agent.at(3), agent.at(-600));
    {
        let store = schema.store();
        let windows = DaiHostOsRow {
            version: Some("10.0.22631".to_string()),
            edition: Some("Professional".to_string()),
            last_boot: Some(boot),
            install_time: Some(boot - DAY),
            ..windows_row("workstation")
        };
        table(
            &store,
            CUSTOMER,
            1,
            t2,
            "pc-1",
            DaiHostRows::Os(vec![windows]),
        );
        let hardware = DaiHostHardwareRow {
            vendor: Some("Acme Incorporated".to_string()),
            model: Some("A1".to_string()),
            r#virtual: Some(false),
        };
        table(
            &store,
            CUSTOMER,
            1,
            t2,
            "pc-1",
            DaiHostRows::Hardware(vec![hardware]),
        );
        let linux = DaiHostOsRow {
            name: Some("Ubuntu".to_string()),
            version: Some("24.04".to_string()),
            kernel_release: Some("6.8.0-40-generic".to_string()),
            ..OS_ROW
        };
        table_as(
            &store,
            CUSTOMER,
            2,
            t3,
            "web-2",
            DaiHostRows::Os(vec![linux]),
            true,
        );
        process(&store, CUSTOMER, &[1, 2], t3);
    }
    let now = agent.at(5);
    let value = info(&schema, &device, now).await;
    let used: Vec<bool> = value["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|host| host["selfReportUsed"].as_bool().unwrap())
        .collect();
    // The endpoint the store says its classification goes by.
    let stored: Vec<bool> = schema
        .store()
        .dai_device_hosts(CUSTOMER, device.parse().unwrap())
        .unwrap()
        .unwrap()
        .iter()
        .map(|host| host.is_self_report)
        .collect();
    assert_eq!(used, stored);
    assert_eq!(used.iter().filter(|used| **used).count(), 1);
    assert_eq!(
        value,
        json!({
            "deviceId": device,
            "hosts": [
                {
                    "endpointId": id(1).to_string(), "hostName": "pc-1",
                    "selfReportUsed": used[0],
                    "os": os(t2, false, &json!({
                        "name": "Windows 11 Pro", "version": "10.0.22631", "build": "22631.1",
                        "edition": "Professional", "domain": "corp.example",
                        "domainRole": "workstation", "lastBoot": rfc3339(boot),
                        "installTime": rfc3339(boot - DAY),
                    })),
                    "hardware": {
                        "confirmedAt": rfc3339(t2), "partial": false,
                        "vendor": "Acme Incorporated", "model": "A1", "virtual": false,
                    },
                    "administrators": null,
                },
                {
                    "endpointId": id(2).to_string(), "hostName": "web-2",
                    "selfReportUsed": used[1],
                    "os": os(t3, true, &json!({
                        "name": "Ubuntu", "version": "24.04",
                        "kernelRelease": "6.8.0-40-generic",
                    })),
                    "hardware": null,
                    "administrators": null,
                },
            ],
            "sharedAdapters": [],
        })
    );
    assert_eq!(info(&schema, &old, now).await, value);

    // Neither the kind nor device identification has to be on.
    for (on, kinds) in [(true, vec![Kind::DcLog]), (false, vec![])] {
        switch(&schema.store(), CUSTOMER, on, &kinds);
        let read = info(&schema, &device, now).await;
        for host in 0..2 {
            for field in ["os", "hardware", "hostName"] {
                assert_eq!(read["hosts"][host][field], value["hosts"][host][field]);
            }
        }
    }
}

#[tokio::test]
async fn a_table_not_received_one_without_rows_and_one_without_columns_differ() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let (time, now) = (agent.at(2), agent.at(5));
    let value = info(&schema, &device, now).await;
    assert_eq!(value["hosts"][0]["os"], Value::Null);
    assert_eq!(value["hosts"][0]["hardware"], Value::Null);
    {
        let store = schema.store();
        for (n, os_rows, hardware_rows) in
            [(1, vec![], vec![]), (2, vec![OS_ROW], vec![HARDWARE_ROW])]
        {
            table(&store, CUSTOMER, n, time, "", DaiHostRows::Os(os_rows));
            table(
                &store,
                CUSTOMER,
                n,
                time,
                "",
                DaiHostRows::Hardware(hardware_rows),
            );
        }
    }
    let value = info(&schema, &device, now).await;
    for (host, partial) in [(0, true), (1, false)] {
        assert_eq!(value["hosts"][host]["os"], os(time, partial, &json!({})));
        assert_eq!(
            value["hosts"][host]["hardware"],
            json!({
                "confirmedAt": rfc3339(time), "partial": partial,
                "vendor": null, "model": null, "virtual": null,
            })
        );
        assert_eq!(value["hosts"][host]["hostName"], Value::Null);
    }
}

#[tokio::test]
async fn a_hardware_table_is_returned_as_stored_when_partial_and_however_old() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let (t2, t3) = (agent.at(2), agent.at(3));
    {
        let store = schema.store();
        // The model is missing from the partial table.
        let cut = DaiHostHardwareRow {
            vendor: Some("Acme Incorporated".to_string()),
            r#virtual: Some(false),
            ..HARDWARE_ROW
        };
        let whole = DaiHostHardwareRow {
            vendor: Some("Zed".to_string()),
            model: Some("Z9".to_string()),
            r#virtual: Some(true),
        };
        for (n, time, row, partial) in [(1, t2, cut, true), (2, t3, whole, false)] {
            let rows = DaiHostRows::Hardware(vec![row]);
            table_as(&store, CUSTOMER, n, time, "pc", rows, partial);
        }
    }
    // At the last of these both tables are older than 30 days.
    for now in [agent.at(5), t3 + 30 * DAY + 1] {
        let value = info(&schema, &device, now).await;
        assert_eq!(
            value["hosts"][0]["hardware"],
            json!({
                "confirmedAt": rfc3339(t2), "partial": true,
                "vendor": "Acme Incorporated", "model": null, "virtual": false,
            })
        );
        assert_eq!(
            value["hosts"][1]["hardware"],
            json!({
                "confirmedAt": rfc3339(t3), "partial": false,
                "vendor": "Zed", "model": "Z9", "virtual": true,
            })
        );
    }
}

#[tokio::test]
async fn a_device_without_an_endpoint_has_no_host_and_an_unknown_one_no_info() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let imported = data(
        &schema,
        &format!(
            r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{ assetId: "A-1", macs: [], fixedIps: [] }}]) {{ deviceId }} }}"#
        ),
    )
    .await;
    let bare = imported["importDaiDevices"][0]["deviceId"]
        .as_str()
        .unwrap();
    let now = agent.at(5);
    assert_eq!(
        info(&schema, bare, now).await,
        json!({ "deviceId": bare, "hosts": [], "sharedAdapters": [] })
    );
    assert_eq!(info(&schema, UNKNOWN, now).await, Value::Null);
    let foreign = data_at(&schema, &host_info(OTHER, &device), now).await;
    assert_eq!(foreign["daiDeviceHostInfo"], Value::Null);

    for query in [
        host_info(CUSTOMER, "reception-pc"),
        software_page("reception-pc", ""),
        ports_page("reception-pc", ""),
    ] {
        let error = refused(&schema, &query).await;
        assert_eq!(error.message, "deviceId is not a device id", "{query}");
    }
}

// ---- Administrators ----

fn user(name: &str, sid: Option<&str>, uid: Option<u32>, privileged: bool) -> DaiHostUserRow {
    DaiHostUserRow {
        name: name.to_string(),
        sid: sid.map(ToString::to_string),
        uid,
        enabled: Some(true),
        privileged: Some(privileged),
    }
}

/// Returns the group `sid` that makes its `members`, each a SID and a name,
/// administrators.
fn windows_group(sid: &str, members: &[(&str, Option<&str>)]) -> DaiHostGroupRow {
    let names = members.iter().filter_map(|(sid, name)| {
        Some(DaiHostMemberName {
            sid: (*sid).to_string(),
            name: (*name)?.to_string(),
        })
    });
    DaiHostGroupRow {
        name: None,
        sid: Some(sid.to_string()),
        gid: None,
        privileged: Some(true),
        members: Some(members.iter().map(|(sid, _)| (*sid).to_string()).collect()),
        member_names: Some(names.collect()),
    }
}

/// Returns `observation` with an account that has the SID `sid` and, if
/// `is_local`, no domain.
fn of_account(
    mut observation: DaiHostObservation,
    sid: Option<&str>,
    is_local: bool,
) -> DaiHostObservation {
    match &mut observation.body {
        DaiHostObservationBody::DcKerberos { account, .. }
        | DaiHostObservationBody::Logon { account, .. } => {
            account.sid = sid.map(ToString::to_string);
            if is_local {
                account.domain = None;
            }
        }
        _ => panic!("a ticket or a logon"),
    }
    observation
}

/// Returns the current account whose name is `name`, as an administrator gives
/// it.
async fn account(schema: &TestSchema, name: &str) -> Value {
    let query =
        format!(r#"{{ daiAccounts(customerId: "{CUSTOMER}") {{ nodes {{ accountId name }} }} }}"#);
    let value = data(schema, &query).await;
    let accounts: Vec<&Value> = value["daiAccounts"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|account| account["name"] == name)
        .collect();
    let [account] = accounts[..] else {
        panic!("one account {name}: {value}");
    };
    account.clone()
}

/// Returns the administrators `value` gives of the host at `index`, sorted by
/// SID and name.
fn administrators(value: &Value, index: usize) -> Vec<Value> {
    let mut found = value["hosts"][index]["administrators"]["administrators"]
        .as_array()
        .unwrap()
        .clone();
    found.sort_by_key(|row| (row["sid"].to_string(), row["name"].to_string()));
    found
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // A Windows host with each kind of administrator.
async fn a_windows_host_names_local_and_domain_accounts_and_groups_as_administrators() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    // The tables of a domain controller count only from when device
    // identification was turned on, which is within the first slot.
    let at = |minute: i64| agent.at(10 + minute);
    let time = at(2);
    let sid = |rid: u32| format!("{DOMAIN_SID}-{rid}");
    let (alice, carol, admins) = (sid(1104), sid(1105), sid(512));
    let unseen = sid(1106);
    let local = format!("{MACHINE_SID}-500");
    let device = {
        let store = schema.store();
        // The domain, with one account among the Domain Admins.
        controller(&store, CUSTOMER, 4, at(0), "corp.example");
        let group = windows_group(&admins, &[(&alice, Some("alice"))]);
        table(
            &store,
            CUSTOMER,
            4,
            at(1),
            "dc",
            DaiHostRows::Group(vec![group]),
        );
        let tickets = [("alice", &alice), ("carol", &carol)]
            .map(|(name, sid)| of_account(ticket(4, time, name, "10.0.0.77"), Some(sid), false));
        send(&store, CUSTOMER, Kind::DcLog, tickets.to_vec(), time);

        let device = join(&store, 1, 9, at(0));
        let row = windows_row("member_workstation");
        table(
            &store,
            CUSTOMER,
            1,
            at(1),
            "pc-1",
            DaiHostRows::Os(vec![row]),
        );
        let logon = logon(1, time, DaiHostOsFamily::Windows, "Administrator", None);
        let logon = of_account(logon, Some(&local), true);
        send(&store, CUSTOMER, Kind::WindowsLogon, vec![logon], time);
        apply_host(&store, CUSTOMER, time);

        let users = vec![
            user("Administrator", Some(&local), None, true),
            user("guest", Some(&format!("{MACHINE_SID}-501")), None, false),
        ];
        table(&store, CUSTOMER, 1, at(3), "pc-1", DaiHostRows::User(users));
        let members = [
            (local.as_str(), None),
            (carol.as_str(), Some("CORP\\carol")),
            (unseen.as_str(), None),
            (admins.as_str(), Some("CORP\\Domain Admins")),
        ];
        let group = windows_group("S-1-5-32-544", &members);
        let rows = DaiHostRows::Group(vec![group]);
        table_as(&store, CUSTOMER, 1, at(4), "pc-1", rows, true);
        device
    };
    let value = info(&schema, &device, at(5)).await;
    let source = |minute: i64, partial: bool| {
        json!({
            "endpointId": id(1).to_string(), "confirmedAt": rfc3339(at(minute)),
            "partial": partial,
        })
    };
    let given = &value["hosts"][0]["administrators"];
    assert_eq!(given["userTable"], source(3, false));
    assert_eq!(given["groupTable"], source(4, true));
    let row = |name: Value, sid: &str, account: Value| json!({ "name": name, "sid": sid, "uid": null, "account": account });
    let mut expected = [
        row(json!("CORP\\Domain Admins"), &admins, Value::Null),
        // Through the group of the domain, with the SID that is a member of it.
        row(
            json!("ALICE@CORP.EXAMPLE"),
            &alice,
            account(&schema, "ALICE@CORP.EXAMPLE").await,
        ),
        row(
            json!("CORP\\carol"),
            &carol,
            account(&schema, "CAROL@CORP.EXAMPLE").await,
        ),
        row(Value::Null, &unseen, Value::Null),
        // The name of the local account is without its endpoint.
        row(
            json!("Administrator"),
            &local,
            account(&schema, "ADMINISTRATOR").await,
        ),
    ];
    expected.sort_by_key(|row| (row["sid"].to_string(), row["name"].to_string()));
    assert_eq!(administrators(&value, 0), expected);
}

#[tokio::test]
async fn a_linux_host_names_its_administrators_with_their_user_ids() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let time = agent.at(2);
    let device = {
        let store = schema.store();
        enroll_as(&store, CUSTOMER, 5, "web-5", "linux", false);
        let report = DaiEndpointReport {
            os_family: DaiHostOsFamily::Linux,
            ..status(5, time, &[])
        };
        interfaces(&store, CUSTOMER, 5, time, &[(5, "10.0.0.5")]);
        store.store_dai_endpoint_report(&report).unwrap();
        process(&store, CUSTOMER, &[5], time);
        let logon = logon(5, time, DaiHostOsFamily::Linux, "root", None);
        send(
            &store,
            CUSTOMER,
            Kind::LinuxLogon,
            vec![of_account(logon, None, true)],
            time,
        );
        apply_host(&store, CUSTOMER, time);
        let users = vec![
            user("root", None, Some(0), true),
            user("ann", None, Some(u32::MAX - 1), false),
            user("ben", None, Some(1001), false),
        ];
        table(&store, CUSTOMER, 5, time, "web-5", DaiHostRows::User(users));
        let sudo = DaiHostGroupRow {
            name: Some("sudo".to_string()),
            sid: None,
            gid: Some(27),
            privileged: Some(true),
            members: Some(vec!["ann".to_string()]),
            member_names: None,
        };
        table(
            &store,
            CUSTOMER,
            5,
            time,
            "web-5",
            DaiHostRows::Group(vec![sudo]),
        );
        device_of(&store, 5)
    };
    let value = info(&schema, &device, agent.at(5)).await;
    assert_eq!(
        administrators(&value, 0),
        [
            json!({ "name": "ann", "sid": null, "uid": "4294967294", "account": null }),
            json!({ "name": "root", "sid": null, "uid": "0", "account": account(&schema, "ROOT").await }),
        ]
    );
}

#[tokio::test]
async fn a_partial_user_table_gives_administrators_and_is_named_as_partial() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let time = agent.at(2);
    let sid = |rid: u32| format!("{MACHINE_SID}-{rid}");
    let users = vec![
        user("Administrator", Some(&sid(500)), None, true),
        user("guest", Some(&sid(501)), None, false),
    ];
    table_as(
        &schema.store(),
        CUSTOMER,
        2,
        time,
        "pc-2",
        DaiHostRows::User(users),
        true,
    );
    let value = info(&schema, &device, agent.at(5)).await;
    assert_eq!(value["hosts"][0]["administrators"], Value::Null);
    assert_eq!(
        value["hosts"][1]["administrators"],
        json!({
            "userTable": {
                "endpointId": id(2).to_string(), "confirmedAt": rfc3339(time), "partial": true,
            },
            "groupTable": null,
            "administrators": [
                { "name": "Administrator", "sid": sid(500), "uid": null, "account": null },
            ],
        })
    );
}

#[tokio::test]
async fn only_tables_of_the_last_30_days_and_after_a_duplicated_key_give_administrators() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let early = agent.at(-40 * 24 * 60);
    let recent = agent.at(2);
    let sid = format!("{MACHINE_SID}-500");
    let users = || DaiHostRows::User(vec![user("Administrator", Some(&sid), None, true)]);
    {
        let store = schema.store();
        // The first endpoint has an old os and user table and a recent group
        // table without rows, the second a recent user table only.
        table(
            &store,
            CUSTOMER,
            1,
            early,
            "pc",
            DaiHostRows::Os(vec![windows_row("server")]),
        );
        table(&store, CUSTOMER, 1, early, "pc", users());
        table(
            &store,
            CUSTOMER,
            1,
            recent,
            "pc",
            DaiHostRows::Group(vec![]),
        );
        table(&store, CUSTOMER, 2, recent, "pc", users());
    }
    let now = agent.at(5);
    let source = |n: u8| json!({ "endpointId": id(n).to_string(), "confirmedAt": rfc3339(recent), "partial": false });
    let given = |value: &Value, index: usize| value["hosts"][index]["administrators"].clone();
    let named = json!([{ "name": "Administrator", "sid": sid, "uid": null, "account": null }]);
    let value = info(&schema, &device, now).await;
    assert_eq!(value["hosts"][0]["os"]["confirmedAt"], rfc3339(early));
    assert_eq!(value["hosts"][0]["os"]["name"], "Windows 11 Pro");
    // The usable table names none, which is not the same as no usable one.
    assert_eq!(
        given(&value, 0),
        json!({ "userTable": null, "groupTable": source(1), "administrators": [] })
    );
    let of_second = json!({ "userTable": source(2), "groupTable": null, "administrators": named });
    assert_eq!(given(&value, 1), of_second);

    let value = info(&schema, &device, recent + 30 * DAY).await;
    assert_eq!(given(&value, 1), of_second);
    let value = info(&schema, &device, recent + 30 * DAY + 1).await;
    assert_eq!(
        [given(&value, 0), given(&value, 1)],
        [Value::Null, Value::Null]
    );

    // The key counts as duplicated after the last confirmation: until a later
    // one the table is not used, also once the key no longer does.
    schema
        .store()
        .record_dai_duplicate_key(id(2), agent.at(3), agent.at(3))
        .unwrap();
    let until = agent.at(3) + DAY;
    for time in [now, until, until + MINUTE] {
        let value = info(&schema, &device, time).await;
        assert_eq!(given(&value, 1), Value::Null);
        assert_eq!(given(&value, 0)["groupTable"], source(1));
    }
    table(&schema.store(), CUSTOMER, 2, until + MINUTE, "pc", users());
    let value = info(&schema, &device, until + MINUTE).await;
    assert_eq!(given(&value, 1)["administrators"], named);
}

// ---- Shared adapters ----

#[tokio::test]
async fn an_adapter_endpoints_of_several_devices_reported_names_all_of_them() {
    let schema = TestSchema::new().await;
    let (device, old, agent) = two_on_one(&schema).await;
    let time = agent.at(3);
    // The endpoint with the adapter of its own `own` has that of the MAC 7 too.
    let docks = |n: u8, own: u8| {
        let (first, second) = (format!("10.0.0.{own}"), format!("10.0.0.{}", 100 + n));
        let store = schema.store();
        interfaces(&store, CUSTOMER, n, time, &[(own, &first), (7, &second)]);
        process(&store, CUSTOMER, &[n], time);
    };
    let third = join(&schema.store(), 3, 3, agent.at(2));
    join(&schema.store(), 4, 4, agent.at(2));
    docks(2, 8);
    let shared = |ids: &[u8]| {
        let ids: Vec<String> = ids.iter().map(|n| id(*n).to_string()).collect();
        json!([{ "mac": mac_text(7), "endpointIds": ids }])
    };
    let adapters = |device: String, now: i64| {
        let schema = &schema;
        async move { info(schema, &device, now).await["sharedAdapters"].clone() }
    };
    let now = agent.at(5);
    assert_eq!(adapters(device.clone(), now).await, json!([]));
    docks(3, 3);
    assert_ne!(device_of(&schema.store(), 3), device);
    for given in [&device, &old, &third] {
        assert_eq!(adapters(given.clone(), now).await, shared(&[2, 3]));
    }
    docks(4, 4);
    docks(1, 9);
    for given in [&device, &third] {
        assert_eq!(adapters(given.clone(), now).await, shared(&[1, 2, 3, 4]));
    }
    assert_eq!(adapters(device, time + 31 * DAY).await, json!([]));
}

// ---- Installed software and open ports ----

fn software_page(device: &str, arguments: &str) -> String {
    format!(
        r#"{{ listing: daiDeviceInstalledSoftware(customerId: "{CUSTOMER}", deviceId: "{device}"{arguments}) {{
            totalCount pageInfo {{ hasPreviousPage hasNextPage endCursor }}
            nodes {{ endpointId name version publisher }}
            tables {{ endpointId confirmedAt partial }}
        }} }}"#
    )
}

fn ports_page(device: &str, arguments: &str) -> String {
    format!(
        r#"{{ listing: daiDeviceOpenPorts(customerId: "{CUSTOMER}", deviceId: "{device}"{arguments}) {{
            totalCount pageInfo {{ hasPreviousPage hasNextPage endCursor }}
            nodes {{ endpointId protocol address port processName }}
            tables {{ endpointId confirmedAt partial }}
        }} }}"#
    )
}

async fn listing(schema: &TestSchema, query: &str) -> Value {
    data(schema, query).await["listing"].clone()
}

/// Reads every page of `first` rows of the listing `page` gives for further
/// arguments, asserting that each has the same count and tables, and returns
/// the rows with those.
async fn whole(
    schema: &TestSchema,
    first: usize,
    page: impl Fn(&str) -> String,
) -> (Vec<Value>, Value, Value) {
    let mut rows = Vec::new();
    let mut after = String::new();
    let mut same: Option<(Value, Value)> = None;
    loop {
        let value = listing(schema, &page(&format!(", first: {first}{after}"))).await;
        let given = (value["totalCount"].clone(), value["tables"].clone());
        assert_eq!(same.get_or_insert_with(|| given.clone()), &given);
        assert_eq!(value["pageInfo"]["hasPreviousPage"], !after.is_empty());
        let nodes = value["nodes"].as_array().unwrap();
        rows.extend(nodes.iter().cloned());
        if value["pageInfo"]["hasNextPage"] == false {
            let (total, tables) = same.unwrap();
            assert_eq!(total, rows.len().to_string());
            return (rows, total, tables);
        }
        assert_eq!(nodes.len(), first);
        after = format!(", after: {}", value["pageInfo"]["endCursor"]);
    }
}

fn program(name: &str, version: Option<&str>, publisher: Option<&str>) -> DaiHostSoftwareRow {
    DaiHostSoftwareRow {
        name: name.to_string(),
        version: version.map(ToString::to_string),
        publisher: publisher.map(ToString::to_string),
    }
}

fn programs(rows: Vec<DaiHostSoftwareRow>) -> DaiHostRows {
    DaiHostRows::Software(rows)
}

#[tokio::test]
async fn installed_software_is_paged_by_name_and_filtered_by_a_part_of_it() {
    let schema = TestSchema::new().await;
    let (device, old, agent) = two_on_one(&schema).await;
    let (t2, t3) = (agent.at(2), agent.at(3));
    {
        let store = schema.store();
        let mut rows: Vec<DaiHostSoftwareRow> = (0..120)
            .map(|n| program(&format!("Pkg-{n:03}"), Some("1"), None))
            .collect();
        rows.extend([
            program("zlib", None, None),
            program("Acme Agent", Some("3.1"), Some("Acme")),
            // Equal rows are one.
            program("Acme Agent", Some("3.1"), Some("Acme")),
            program("acme base", Some(""), None),
        ]);
        table(&store, CUSTOMER, 1, t2, "pc-1", programs(rows));
        let rows = vec![program("Acme Agent", Some("3.1"), Some("Acme"))];
        table_as(&store, CUSTOMER, 2, t3, "pc-2", programs(rows), true);
    }
    let row = |n: u8, name: &str, version: Option<&str>, publisher: Option<&str>| {
        json!({
            "endpointId": id(n).to_string(), "name": name, "version": version,
            "publisher": publisher,
        })
    };
    let mut expected = vec![
        row(1, "Acme Agent", Some("3.1"), Some("Acme")),
        row(2, "Acme Agent", Some("3.1"), Some("Acme")),
        row(1, "acme base", Some(""), None),
    ];
    expected.extend((0..120).map(|n| row(1, &format!("Pkg-{n:03}"), Some("1"), None)));
    expected.push(row(1, "zlib", None, None));
    let tables = json!([
        { "endpointId": id(1).to_string(), "confirmedAt": rfc3339(t2), "partial": false },
        { "endpointId": id(2).to_string(), "confirmedAt": rfc3339(t3), "partial": true },
    ]);
    for (first, of) in [(1, &device), (50, &device), (100, &old)] {
        let (rows, total, given) = whole(&schema, first, |page| software_page(of, page)).await;
        assert_eq!((rows, given), (expected.clone(), tables.clone()), "{first}");
        assert_eq!(total, "124");
    }
    // A page has 100 rows unless asked for fewer.
    let value = listing(&schema, &software_page(&device, "")).await;
    assert_eq!(value["nodes"].as_array().unwrap().len(), 100);
    let value = listing(&schema, &software_page(&device, ", first: 0")).await;
    assert_eq!((&value["nodes"], &value["tables"]), (&json!([]), &tables));
    assert_eq!(value["pageInfo"]["hasNextPage"], true);
    refused(&schema, &software_page(&device, ", first: 101")).await;

    for (part, count) in [
        (r#""pKG-1""#, 20),
        (r#""ACME""#, 3),
        (r#""""#, 124),
        ("null", 124),
        (r#""no such""#, 0),
    ] {
        let (rows, _, given) = whole(&schema, 7, |page| {
            software_page(&device, &format!(", namePart: {part}{page}"))
        })
        .await;
        assert_eq!((rows.len(), &given), (count, &tables), "{part}");
    }
}

#[tokio::test]
async fn open_ports_are_paged_by_port() {
    let schema = TestSchema::new().await;
    let (device, old, agent) = two_on_one(&schema).await;
    let port = |port: u16, address: &str, process: Option<&str>| DaiHostListeningPortRow {
        protocol: "tcp".to_string(),
        address: ip(address),
        port,
        process_name: process.map(ToString::to_string),
    };
    let time = agent.at(2);
    {
        let store = schema.store();
        let rows = vec![
            port(8443, "::1", None),
            port(22, "0.0.0.0", Some("sshd")),
            port(443, "fd00::5", Some("nginx")),
            port(22, "0.0.0.0", Some("sshd")),
            port(22, "::", Some("sshd")),
        ];
        table(
            &store,
            CUSTOMER,
            1,
            time,
            "a",
            DaiHostRows::ListeningPort(rows),
        );
        let rows = vec![port(443, "10.0.0.8", Some("nginx"))];
        table(
            &store,
            CUSTOMER,
            2,
            time,
            "b",
            DaiHostRows::ListeningPort(rows),
        );
    }
    let row = |n: u8, port: u16, address: &str, process: Option<&str>| {
        json!({
            "endpointId": id(n).to_string(), "protocol": "tcp", "address": address, "port": port,
            "processName": process,
        })
    };
    let expected = [
        row(1, 22, "0.0.0.0", Some("sshd")),
        row(1, 22, "::", Some("sshd")),
        row(2, 443, "10.0.0.8", Some("nginx")),
        row(1, 443, "fd00::5", Some("nginx")),
        row(1, 8443, "::1", None),
    ];
    let tables = json!([1, 2].map(|n| json!({
        "endpointId": id(n).to_string(), "confirmedAt": rfc3339(time), "partial": false,
    })));
    for (first, of) in [(1, &device), (2, &old), (100, &device)] {
        let (rows, _, given) = whole(&schema, first, |page| ports_page(of, page)).await;
        assert_eq!((rows.as_slice(), &given), (&expected[..], &tables));
    }
    refused(&schema, &ports_page(&device, ", first: 101")).await;
}

#[tokio::test]
async fn the_tables_tell_an_empty_table_from_one_never_received() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let time = agent.at(2);
    let empty = json!({
        "totalCount": "0", "nodes": [], "tables": [],
        "pageInfo": { "hasPreviousPage": false, "hasNextPage": false, "endCursor": null },
    });
    for of in [device.as_str(), UNKNOWN] {
        assert_eq!(listing(&schema, &software_page(of, "")).await, empty);
        assert_eq!(listing(&schema, &ports_page(of, "")).await, empty);
    }
    {
        let store = schema.store();
        table(&store, CUSTOMER, 2, time, "b", programs(vec![]));
        table(
            &store,
            CUSTOMER,
            2,
            time,
            "b",
            DaiHostRows::ListeningPort(vec![]),
        );
    }
    let mut expected = empty;
    expected["tables"] = json!([{
        "endpointId": id(2).to_string(), "confirmedAt": rfc3339(time), "partial": false,
    }]);
    assert_eq!(
        listing(&schema, &software_page(&device, "")).await,
        expected
    );
    assert_eq!(listing(&schema, &ports_page(&device, "")).await, expected);
    switch(&schema.store(), CUSTOMER, false, &[]);
    assert_eq!(
        listing(&schema, &software_page(&device, "")).await,
        expected
    );
    assert_eq!(listing(&schema, &ports_page(&device, "")).await, expected);
}

#[tokio::test]
async fn a_cursor_stays_valid_when_the_table_is_replaced_between_two_pages() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let store_programs = |minute: i64, names: &[&str]| {
        let rows = names.iter().map(|name| program(name, None, None)).collect();
        table(
            &schema.store(),
            CUSTOMER,
            1,
            agent.at(minute),
            "a",
            programs(rows),
        );
    };
    let store_ports = |minute: i64, ports: &[u16]| {
        let rows = ports
            .iter()
            .map(|&port| DaiHostListeningPortRow {
                protocol: "udp".to_string(),
                address: ip("::"),
                port,
                process_name: None,
            })
            .collect();
        let rows = DaiHostRows::ListeningPort(rows);
        table(&schema.store(), CUSTOMER, 1, agent.at(minute), "a", rows);
    };
    store_programs(2, &["a", "b", "d"]);
    store_ports(2, &[1, 2, 4]);
    let next = |value: &Value| format!(", after: {}", value["pageInfo"]["endCursor"]);
    let software = next(&listing(&schema, &software_page(&device, ", first: 2")).await);
    let ports = next(&listing(&schema, &ports_page(&device, ", first: 2")).await);
    // The rows the cursors stand for are gone, and there are others on both
    // sides of them.
    store_programs(3, &["A2", "c", "d"]);
    store_ports(3, &[1, 3, 4]);
    let value = listing(&schema, &software_page(&device, &software)).await;
    let names: Vec<&Value> = value["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| &row["name"])
        .collect();
    assert_eq!(names, ["c", "d"]);
    let value = listing(&schema, &ports_page(&device, &ports)).await;
    let numbers: Vec<&Value> = value["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| &row["port"])
        .collect();
    assert_eq!(numbers, [3, 4]);
}

#[tokio::test]
async fn a_refusal_of_a_listing_repeats_no_name() {
    let schema = TestSchema::new().await;
    let (device, _, _) = two_on_one(&schema).await;
    let key = OpaqueCursor(br#"["no id","secret",null,null]"#.to_vec()).encode_cursor();
    for cursor in [key.as_str(), "secret"] {
        let after = format!(r#", after: "{cursor}""#);
        for query in [software_page(&device, &after), ports_page(&device, &after)] {
            let error = refused(&schema, &query).await;
            assert!(!error.message.contains("secret"), "{}", error.message);
        }
    }
    let error = refused(
        &schema,
        &software_page(&device, r#", namePart: ["secret"]"#),
    )
    .await;
    assert!(!error.message.contains("secret"), "{}", error.message);
}

// ---- What comes of the reports ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // One device, read in each way it can be.
async fn a_self_reported_classification_is_reliable_and_ranks_below_an_operators() {
    let schema = TestSchema::new().await;
    apply_pack(&schema.store(), 1);
    let (mut agent, _) = office(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let device = {
        let store = schema.store();
        let row = windows_row("domain_controller");
        table(&store, CUSTOMER, 1, t(0), "dc", DaiHostRows::Os(vec![row]));
        let row = DaiHostHardwareRow {
            vendor: Some("ACME incorporated".to_string()),
            ..HARDWARE_ROW
        };
        table(
            &store,
            CUSTOMER,
            1,
            t(0),
            "dc",
            DaiHostRows::Hardware(vec![row]),
        );
        // The table is confirmed once more, so that it says at every time
        // that the address is the endpoint's own.
        interfaces(&store, CUSTOMER, 1, t(0), &[(9, "10.0.0.50")]);
        report_from(&store, 1, "10.0.0.50", t(5), t(100));
        interfaces(&store, CUSTOMER, 1, t(105), &[(9, "10.0.0.50")]);
        report_from(&store, 1, "10.0.0.50", t(105), t(205));
        agent.reach(&store, &COMPARED, t(220));
        device_of(&store, 1)
    };
    let now = t(220);

    let detail = format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{ classification {{
            deviceType {{ ...value }} osFamily {{ ...value }} osName {{ ...value }}
            osVersion {{ ...value }} vendor {{ ...value }}
            roles {{ role grade origin evidence {{ input }} }}
        }} }} }}
        fragment value on DaiClassifiedValue {{
            value grade origin evidence {{ input }} conflicts {{ value }}
        }}"#
    );
    let own = |value: &str| {
        json!({
            "value": value, "grade": "HIGH", "origin": "SELF_REPORT", "evidence": [],
            "conflicts": [],
        })
    };
    let value = data_at(&schema, &detail, now).await;
    assert_eq!(
        value["daiDevice"]["classification"],
        json!({
            "deviceType": own("SERVER"), "osFamily": own("WINDOWS"), "osName": own("Windows 11"),
            "osVersion": own("23H2"), "vendor": own("Acme"),
            "roles": [{
                "role": "DOMAIN_CONTROLLER", "grade": "HIGH", "origin": "SELF_REPORT",
                "evidence": [],
            }],
        })
    );
    let list = format!(
        r#"{{ daiDevices(customerId: "{CUSTOMER}") {{ nodes {{
            deviceType osFamily osName vendor roles classificationMarks {{
                deviceType {{ ...mark }} osFamily {{ ...mark }} osName {{ ...mark }}
                vendor {{ ...mark }}
            }}
        }} }} }}
        fragment mark on DaiClassificationMark {{ grade origin conflicted }}"#
    );
    let mark = json!({ "grade": "HIGH", "origin": "SELF_REPORT", "conflicted": false });
    assert_eq!(
        data_at(&schema, &list, now).await["daiDevices"]["nodes"],
        json!([{
            "deviceType": "SERVER", "osFamily": "WINDOWS", "osName": "Windows 11",
            "vendor": "Acme", "roles": ["DOMAIN_CONTROLLER"],
            "classificationMarks": {
                "deviceType": mark, "osFamily": mark, "osName": mark, "vendor": mark,
            },
        }])
    );

    // An endpoint's own report makes an answer certain an hour after the first
    // one. Nothing else tells whose the address is.
    let resolve = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [
            {{ ip: "10.0.0.50", at: "{}" }}, {{ ip: "10.0.0.50", at: "{}" }}
        ]) {{ ... on DaiResolveAnswer {{
            deviceIds certainty evidenceSources classification {{ deviceType os roles }}
        }} }} }}"#,
        rfc3339(t(30)),
        rfc3339(t(120))
    );
    let answer = |certainty: &str| {
        json!({
            "deviceIds": [device], "certainty": certainty, "evidenceSources": ["ENDPOINT_REPORT"],
            "classification": {
                "deviceType": "SERVER", "os": "Windows 11 23H2", "roles": ["DOMAIN_CONTROLLER"],
            },
        })
    };
    assert_eq!(
        data_at(&schema, &resolve, now).await["daiResolve"],
        json!([answer("LOW"), answer("HIGH")])
    );

    // An operator's value hides the endpoint's, in part or as a whole.
    let used = |value: Value| value["hosts"][0]["selfReportUsed"].clone();
    set(&schema, &device, "deviceType: WORKSTATION").await;
    let value = data_at(&schema, &detail, now).await;
    let classification = &value["daiDevice"]["classification"];
    assert_eq!(
        classification["deviceType"],
        json!({
            "value": "WORKSTATION", "grade": null, "origin": "DEVICE_OPERATOR", "evidence": [],
            "conflicts": [],
        })
    );
    assert_eq!(classification["osName"], own("Windows 11"));
    assert_eq!(used(info(&schema, &device, now).await), true);
    set(
        &schema,
        &device,
        r#"deviceType: MOBILE, osName: "Ubuntu", osVersion: "24.04", vendor: "Zed 1",
            removeRoles: [DOMAIN_CONTROLLER]"#,
    )
    .await;
    let value = data_at(&schema, &detail, now).await;
    assert!(!value.to_string().contains("SELF_REPORT"), "{value}");
    assert_eq!(used(info(&schema, &device, now).await), true);
}

#[tokio::test]
async fn a_product_has_the_versions_the_hosts_report_under_its_display_name() {
    let schema = TestSchema::new().await;
    apply_pack(&schema.store(), 1);
    let (mut agent, _) = office(&schema);
    let time = agent.at(6);
    {
        let store = schema.store();
        let seen = Seen {
            first: time,
            last: time,
            body: DaiObservationBody::SoftwareString {
                ip: ip("10.0.0.1"),
                side: DaiSide::Server,
                source: DaiSoftwareSource::Ssh,
                text: "SSH-2.0-Acme_2.0".to_string(),
            },
        };
        agent.send(&store, vec![ack(time, "10.0.0.1", 1), seen]);
        apply_all(&store);
    }
    let device = device_of_mac(&schema.store(), 1);
    let now = agent.at(10);
    assert_eq!(join(&schema.store(), 1, 1, agent.at(8)), device);
    let query = format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
            softwareProducts {{ product displayName hostVersions versions {{ version }} }}
        }} }}"#
    );
    let products = |host_versions: &[&str]| {
        json!([{
            "product": "acme:agent", "displayName": "Acme Agent", "hostVersions": host_versions,
            "versions": [{ "version": "2.0" }],
        }])
    };
    let read =
        async |now| data_at(&schema, &query, now).await["daiDevice"]["softwareProducts"].clone();
    assert_eq!(read(now).await, products(&[]));
    let install = |minute: i64, versions: &[Option<&str>]| {
        let mut rows: Vec<_> = versions
            .iter()
            .map(|version| program("ACME agent", *version, None))
            .collect();
        rows.push(program("Another program", Some("9"), None));
        table(
            &schema.store(),
            CUSTOMER,
            1,
            agent.at(minute),
            "a",
            programs(rows),
        );
    };
    install(8, &[Some("3.1")]);
    assert_eq!(read(now).await, products(&["3.1"]));
    install(9, &[Some("3.1"), None, Some("2.9")]);
    assert_eq!(read(now).await, products(&["2.9", "3.1"]));

    // A table older than 30 days gives no version, though its programs are
    // still listed as installed.
    let confirmed = agent.at(9);
    let last = confirmed + 30 * DAY;
    assert_eq!(read(last).await, products(&["2.9", "3.1"]));
    assert_eq!(read(last + 1).await, products(&[]));
    let page = software_page(&device, r#", namePart: "acme agent""#);
    let installed = async |now| data_at(&schema, &page, now).await["listing"].clone();
    let listed = installed(last + 1).await;
    let mut versions: Vec<_> = listed["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["name"], "ACME agent");
            row["version"].as_str()
        })
        .collect();
    versions.sort_unstable();
    assert_eq!(versions, [None, Some("2.9"), Some("3.1")]);
    assert_eq!(
        listed["tables"],
        json!([{
            "endpointId": id(1).to_string(), "confirmedAt": rfc3339(confirmed), "partial": false,
        }])
    );

    // Nor does one from before the endpoint's key last counted as duplicated.
    schema
        .store()
        .record_dai_duplicate_key(id(1), now, now)
        .unwrap();
    assert_eq!(read(now).await, products(&[]));
    assert_eq!(installed(now).await, listed);
}

#[tokio::test]
async fn the_host_info_of_a_merged_device_has_the_hosts_of_both() {
    let schema = TestSchema::new().await;
    let (device, _, agent) = two_on_one(&schema).await;
    let other = join(&schema.store(), 3, 3, agent.at(2));
    merge(&schema, &device, &other).await;
    let value = info(&schema, &other, agent.at(5)).await;
    assert_eq!(value["deviceId"], device);
    let ids: Vec<&Value> = value["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|host| &host["endpointId"])
        .collect();
    assert_eq!(ids, [1, 2, 3].map(|n| id(n).to_string()).each_ref());
}
