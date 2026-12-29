//! Stored account and IPv6 evidence, including full producer-sized lists.

use review_protocol::types as protocol;

use super::*;

const NANOS: i64 = 1_700_000_000_123_456_789;
const NANOS_TEXT: &str = "2023-11-14T22:13:20.123456789Z";

/// The canonical strings expected for the stored IPv6 address lists.
fn ipv6_text(index: u16, prefix: &str) -> String {
    if index == 0 {
        format!("{prefix}::")
    } else {
        format!("{prefix}::{index:x}")
    }
}

fn segment(index: u16, present: bool) -> protocol::SegmentRef {
    protocol::SegmentRef {
        sensor: format!("sensor-{index}"),
        input_port: format!("port-{index}"),
        channel_vlan: present.then_some(index),
        vlan: present.then_some(4094 - index),
    }
}
fn segment_json(index: u16, present: bool) -> Value {
    json!({"sensor": format!("sensor-{index}"), "inputPort": format!("port-{index}"), "channelVlan": present.then_some(index), "vlan": present.then_some(4094 - index)})
}
fn account(index: u16, present: bool) -> protocol::AuthAccount {
    protocol::AuthAccount {
        name: format!("account-{index}"),
        form: [
            protocol::AccountForm::Sam,
            protocol::AccountForm::Upn,
            protocol::AccountForm::Dn,
        ][usize::from(index % 3)],
        domain: present.then(|| "REALM".into()),
        wrong_password: u64::MAX,
        locked: u64::from(index),
        unknown: 47,
        last: NANOS,
        correct_credential_at: present.then_some(NANOS),
        possibly_correct: present,
    }
}
fn account_json(index: u16, present: bool) -> Value {
    json!({"name": format!("account-{index}"), "form": (["SAM", "UPN", "DN"][usize::from(index % 3)]), "domain": present.then_some("REALM"), "wrongPassword": u64::MAX.to_string(), "locked": index.to_string(), "unknown": "47", "last": NANOS_TEXT, "correctCredentialAt": present.then_some(NANOS_TEXT), "possiblyCorrect": present})
}
fn server(index: u16) -> protocol::AuthServer {
    protocol::AuthServer {
        ip: if index % 2 == 0 {
            addr("192.0.2.1")
        } else {
            addr("2001:db8::2")
        },
        port: index,
        protocol: [
            protocol::AuthProtocol::Kerberos,
            protocol::AuthProtocol::LdapSimple,
            protocol::AuthProtocol::LdapNtlm,
            protocol::AuthProtocol::HttpNtlm,
            protocol::AuthProtocol::SmbNtlm,
        ][usize::from(index % 5)],
        udp: index % 2 == 0,
        sensor: format!("server-{index}"),
        failures: if index == 0 {
            u64::MAX
        } else {
            u64::from(index)
        },
    }
}
fn server_json(index: u16) -> Value {
    json!({"ip": if index % 2 == 0 {"192.0.2.1"} else {"2001:db8::2"}, "port": index, "protocol": (["KERBEROS", "LDAP_SIMPLE", "LDAP_NTLM", "HTTP_NTLM", "SMB_NTLM"][usize::from(index % 5)]), "udp": index % 2 == 0, "sensor": format!("server-{index}"), "failures": if index == 0 {u64::MAX.to_string()} else {index.to_string()} })
}
fn learned(index: u16) -> protocol::LearnedRouter {
    let present = index % 2 == 0;
    protocol::LearnedRouter {
        role: if present {
            protocol::RouterRole::Router
        } else {
            protocol::RouterRole::Dhcpv6Server
        },
        address: present.then(|| "fe80::1234".parse().unwrap()),
        mac: present.then_some([0, 1, 10, 171, 205, 239]),
        duid: present.then(|| vec![0, 0, 10, 255]),
        dns_servers: if present {
            (0..64)
                .map(|i| format!("2001:db8::{i:x}").parse().unwrap())
                .collect()
        } else {
            vec![]
        },
        segment: segment(index, present),
    }
}
fn learned_json(index: u16) -> Value {
    let present = index % 2 == 0;
    json!({"role": if present {"ROUTER"} else {"DHCPV6_SERVER"}, "address": present.then_some("fe80::1234"), "mac": present.then_some("00:01:0a:ab:cd:ef"), "duid": present.then_some("00000aff"), "dnsServers": if present { (0..64).map(|i| ipv6_text(i, "2001:db8")).collect::<Vec<_>>() } else {vec![]}, "segment": segment_json(index, present)})
}

fn network_password_spray(
    basis: protocol::NetworkPasswordSprayBasis,
    present: bool,
    wide: bool,
    same_password: Option<bool>,
) -> (Detail, Value) {
    let _ = same_password;
    let detail = protocol::NetworkPasswordSprayDetail {
        accounts: if wide { u64::MAX } else { 11 },
        account_list: if present {
            (0..64).map(|i| account(i, i % 2 == 0)).collect()
        } else {
            vec![]
        },
        servers: if present {
            (0..64).map(server).collect()
        } else {
            vec![]
        },
        failures: if wide { u64::MAX } else { 14 },
        unattributed_failures: if wide { u64::MAX } else { 15 },
        usual_level: present.then_some(6.25),
        history_days: if wide { u32::MAX } else { 17 },
        low_per_account_share: 0.125,
        prefix: present.then(|| addr("2001:db8::1")),
        truncated_accounts: if wide { u64::MAX } else { 20 },
        truncated_servers: if wide { u64::MAX } else { 21 },
        basis,
        repeated: present,
        suppressed_detections: if wide { u64::MAX } else { 24 },
        truncated_related_ips: if wide { u64::MAX } else { 25 },
    };
    (
        Detail::NetworkPasswordSpray(detail),
        json!({
            "__typename": "NetworkPasswordSprayDetail",
            "accounts": if wide { u64::MAX.to_string() } else { "11".into() },
            "accountList": if present { (0..64).map(|i| account_json(i, i % 2 == 0)).collect::<Vec<_>>() } else { vec![] },
            "servers": if present { (0..64).map(server_json).collect::<Vec<_>>() } else { vec![] },
            "failures": if wide { u64::MAX.to_string() } else { "14".into() },
            "unattributedFailures": if wide { u64::MAX.to_string() } else { "15".into() },
            "usualLevel": present.then_some(6.25),
            "historyDays": if wide { u32::MAX.to_string() } else { "17".into() },
            "lowPerAccountShare": 0.125,
            "prefix": present.then_some("2001:db8::1"),
            "truncatedAccounts": if wide { u64::MAX.to_string() } else { "20".into() },
            "truncatedServers": if wide { u64::MAX.to_string() } else { "21".into() },
            "basis": match basis { protocol::NetworkPasswordSprayBasis::Burst => "BURST", protocol::NetworkPasswordSprayBasis::Hour => "HOUR", protocol::NetworkPasswordSprayBasis::Day => "DAY", protocol::NetworkPasswordSprayBasis::Prefix => "PREFIX", protocol::NetworkPasswordSprayBasis::Unattributed => "UNATTRIBUTED", protocol::NetworkPasswordSprayBasis::HighBaseline => "HIGH_BASELINE" },
            "repeated": present,
            "suppressedDetections": if wide { u64::MAX.to_string() } else { "24".into() },
            "truncatedRelatedIps": if wide { u64::MAX.to_string() } else { "25".into() },
        }),
    )
}

#[tokio::test]
async fn network_password_spray_projects_every_stored_field() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for basis in [
        protocol::NetworkPasswordSprayBasis::Burst,
        protocol::NetworkPasswordSprayBasis::Hour,
        protocol::NetworkPasswordSprayBasis::Day,
        protocol::NetworkPasswordSprayBasis::Prefix,
        protocol::NetworkPasswordSprayBasis::Unattributed,
        protocol::NetworkPasswordSprayBasis::HighBaseline,
    ] {
        for (present, wide, same_password) in [
            (true, true, None),
            (false, false, Some(true)),
            (true, false, Some(false)),
        ] {
            let (detail, projected) = network_password_spray(basis, present, wide, same_password);
            let mut event = subject_event(
                at(i64::try_from(expected.len()).unwrap()),
                Some("sensor1"),
                PrimarySubject::Host {
                    ip: addr("2001:db8::1"),
                    role: ThreatRole::Actor,
                },
                Vec::new(),
                detail,
            );
            event.raw_event_kind = RawEventKind::Kerberos;
            schema.store().events().put_event(&event).unwrap();
            expected.push(json!({"detail": projected}));
        }
    }
    let fields = "detail { ... on NetworkPasswordSprayDetail { __typename accounts accountList { name form domain wrongPassword locked unknown last correctCredentialAt possiblyCorrect } servers { ip port protocol udp sensor failures } failures unattributedFailures usualLevel historyDays lowPerAccountShare prefix truncatedAccounts truncatedServers basis repeated suppressedDetections truncatedRelatedIps } }";
    assert_eq!(nodes(&schema, fields).await, expected);
}

fn network_password_guessing(
    basis: protocol::NetworkPasswordGuessingBasis,
    present: bool,
    wide: bool,
    same_password: Option<bool>,
) -> (Detail, Value) {
    let _ = same_password;
    let detail = protocol::NetworkPasswordGuessingDetail {
        accounts: if wide { u64::MAX } else { 11 },
        account_list: if present {
            (0..64).map(|i| account(i, i % 2 == 0)).collect()
        } else {
            vec![]
        },
        servers: if present {
            (0..64).map(server).collect()
        } else {
            vec![]
        },
        failures: if wide { u64::MAX } else { 14 },
        sources: if wide { u64::MAX } else { 15 },
        locked_at: present.then_some(NANOS),
        stale: present,
        same_password,
        last_success_before: present.then_some(NANOS),
        per_hour: 10.125,
        truncated_accounts: if wide { u64::MAX } else { 21 },
        truncated_servers: if wide { u64::MAX } else { 22 },
        basis,
        repeated: !present,
        suppressed_detections: if wide { u64::MAX } else { 25 },
        truncated_related_ips: if wide { u64::MAX } else { 26 },
    };
    (
        Detail::NetworkPasswordGuessing(detail),
        json!({
            "__typename": "NetworkPasswordGuessingDetail",
            "accounts": if wide { u64::MAX.to_string() } else { "11".into() },
            "accountList": if present { (0..64).map(|i| account_json(i, i % 2 == 0)).collect::<Vec<_>>() } else { vec![] },
            "servers": if present { (0..64).map(server_json).collect::<Vec<_>>() } else { vec![] },
            "failures": if wide { u64::MAX.to_string() } else { "14".into() },
            "sources": if wide { u64::MAX.to_string() } else { "15".into() },
            "lockedAt": present.then_some(NANOS_TEXT),
            "stale": present,
            "samePassword": same_password,
            "lastSuccessBefore": present.then_some(NANOS_TEXT),
            "perHour": 10.125,
            "truncatedAccounts": if wide { u64::MAX.to_string() } else { "21".into() },
            "truncatedServers": if wide { u64::MAX.to_string() } else { "22".into() },
            "basis": match basis { protocol::NetworkPasswordGuessingBasis::Hour => "HOUR", protocol::NetworkPasswordGuessingBasis::Day => "DAY", protocol::NetworkPasswordGuessingBasis::NameForms => "NAME_FORMS", protocol::NetworkPasswordGuessingBasis::AllSources => "ALL_SOURCES", protocol::NetworkPasswordGuessingBasis::Grouped => "GROUPED" },
            "repeated": !present,
            "suppressedDetections": if wide { u64::MAX.to_string() } else { "25".into() },
            "truncatedRelatedIps": if wide { u64::MAX.to_string() } else { "26".into() },
        }),
    )
}

#[tokio::test]
async fn network_password_guessing_projects_every_stored_field() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for basis in [
        protocol::NetworkPasswordGuessingBasis::Hour,
        protocol::NetworkPasswordGuessingBasis::Day,
        protocol::NetworkPasswordGuessingBasis::NameForms,
        protocol::NetworkPasswordGuessingBasis::AllSources,
        protocol::NetworkPasswordGuessingBasis::Grouped,
    ] {
        for (present, wide, same_password) in [
            (true, true, None),
            (false, false, Some(true)),
            (true, false, Some(false)),
        ] {
            let (detail, projected) =
                network_password_guessing(basis, present, wide, same_password);
            let mut event = subject_event(
                at(i64::try_from(expected.len()).unwrap()),
                Some("sensor1"),
                PrimarySubject::Host {
                    ip: addr("2001:db8::1"),
                    role: ThreatRole::Actor,
                },
                Vec::new(),
                detail,
            );
            event.raw_event_kind = RawEventKind::Kerberos;
            schema.store().events().put_event(&event).unwrap();
            expected.push(json!({"detail": projected}));
        }
    }
    let fields = "detail { ... on NetworkPasswordGuessingDetail { __typename accounts accountList { name form domain wrongPassword locked unknown last correctCredentialAt possiblyCorrect } servers { ip port protocol udp sensor failures } failures sources lockedAt stale samePassword lastSuccessBefore perHour truncatedAccounts truncatedServers basis repeated suppressedDetections truncatedRelatedIps } }";
    assert_eq!(nodes(&schema, fields).await, expected);
}

fn account_enumeration(
    basis: protocol::AccountEnumerationBasis,
    present: bool,
    wide: bool,
    same_password: Option<bool>,
) -> (Detail, Value) {
    let _ = same_password;
    let detail = protocol::AccountEnumerationDetail {
        names: if wide { u64::MAX } else { 11 },
        unknown_names: if wide { u64::MAX } else { 12 },
        existing_names: if wide { u64::MAX } else { 13 },
        account_list: if present {
            (0..64).map(|i| account(i, i % 2 == 0)).collect()
        } else {
            vec![]
        },
        servers: if present {
            (0..64).map(server).collect()
        } else {
            vec![]
        },
        usual_level: present.then_some(6.25),
        history_days: if wide { u32::MAX } else { 17 },
        prefix: present.then(|| addr("2001:db8::1")),
        truncated_accounts: if wide { u64::MAX } else { 19 },
        truncated_servers: if wide { u64::MAX } else { 20 },
        basis,
        repeated: !present,
        suppressed_detections: if wide { u64::MAX } else { 23 },
        truncated_related_ips: if wide { u64::MAX } else { 24 },
    };
    (
        Detail::AccountEnumeration(detail),
        json!({
            "__typename": "AccountEnumerationDetail",
            "names": if wide { u64::MAX.to_string() } else { "11".into() },
            "unknownNames": if wide { u64::MAX.to_string() } else { "12".into() },
            "existingNames": if wide { u64::MAX.to_string() } else { "13".into() },
            "accountList": if present { (0..64).map(|i| account_json(i, i % 2 == 0)).collect::<Vec<_>>() } else { vec![] },
            "servers": if present { (0..64).map(server_json).collect::<Vec<_>>() } else { vec![] },
            "usualLevel": present.then_some(6.25),
            "historyDays": if wide { u32::MAX.to_string() } else { "17".into() },
            "prefix": present.then_some("2001:db8::1"),
            "truncatedAccounts": if wide { u64::MAX.to_string() } else { "19".into() },
            "truncatedServers": if wide { u64::MAX.to_string() } else { "20".into() },
            "basis": match basis { protocol::AccountEnumerationBasis::Hour => "HOUR", protocol::AccountEnumerationBasis::Day => "DAY", protocol::AccountEnumerationBasis::Prefix => "PREFIX", protocol::AccountEnumerationBasis::HighBaseline => "HIGH_BASELINE" },
            "repeated": !present,
            "suppressedDetections": if wide { u64::MAX.to_string() } else { "23".into() },
            "truncatedRelatedIps": if wide { u64::MAX.to_string() } else { "24".into() },
        }),
    )
}

#[tokio::test]
async fn account_enumeration_projects_every_stored_field() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for basis in [
        protocol::AccountEnumerationBasis::Hour,
        protocol::AccountEnumerationBasis::Day,
        protocol::AccountEnumerationBasis::Prefix,
        protocol::AccountEnumerationBasis::HighBaseline,
    ] {
        for (present, wide, same_password) in [
            (true, true, None),
            (false, false, Some(true)),
            (true, false, Some(false)),
        ] {
            let (detail, projected) = account_enumeration(basis, present, wide, same_password);
            let mut event = subject_event(
                at(i64::try_from(expected.len()).unwrap()),
                Some("sensor1"),
                PrimarySubject::Host {
                    ip: addr("2001:db8::1"),
                    role: ThreatRole::Actor,
                },
                Vec::new(),
                detail,
            );
            event.raw_event_kind = RawEventKind::Kerberos;
            schema.store().events().put_event(&event).unwrap();
            expected.push(json!({"detail": projected}));
        }
    }
    let fields = "detail { ... on AccountEnumerationDetail { __typename names unknownNames existingNames accountList { name form domain wrongPassword locked unknown last correctCredentialAt possiblyCorrect } servers { ip port protocol udp sensor failures } usualLevel historyDays prefix truncatedAccounts truncatedServers basis repeated suppressedDetections truncatedRelatedIps } }";
    assert_eq!(nodes(&schema, fields).await, expected);
}

fn network_kerberoasting(
    basis: protocol::NetworkKerberoastingBasis,
    present: bool,
    wide: bool,
    same_password: Option<bool>,
) -> (Detail, Value) {
    let _ = same_password;
    let detail = protocol::NetworkKerberoastingDetail {
        account: "account-value".into(),
        realm: present.then(|| "realm-value".into()),
        services: if wide { u64::MAX } else { 13 },
        service_list: if present {
            (0..64)
                .map(|i| protocol::RequestedServiceTicket {
                    name: format!("service-{i}"),
                    encryption_type: -i - 1,
                    first: NANOS,
                })
                .collect()
        } else {
            vec![]
        },
        weak_services: if wide { u64::MAX } else { 15 },
        truncated_services: if wide { u64::MAX } else { 16 },
        sources: if present {
            (0..64)
                .map(|i| {
                    if i % 2 == 0 {
                        addr("192.0.2.3")
                    } else {
                        addr("2001:db8::4")
                    }
                })
                .collect()
        } else {
            vec![]
        },
        servers: if present {
            (0..64).map(server).collect()
        } else {
            vec![]
        },
        truncated_servers: if wide { u64::MAX } else { 19 },
        basis,
        repeated: present,
        suppressed_detections: if wide { u64::MAX } else { 22 },
        truncated_related_ips: if wide { u64::MAX } else { 23 },
    };
    (
        Detail::NetworkKerberoasting(detail),
        json!({
            "__typename": "NetworkKerberoastingDetail",
            "account": "account-value",
            "realm": present.then_some("realm-value"),
            "services": if wide { u64::MAX.to_string() } else { "13".into() },
            "serviceList": if present { (0..64).map(|i| json!({"name": format!("service-{i}"), "encryptionType": -i - 1, "first": NANOS_TEXT})).collect::<Vec<_>>() } else { vec![] },
            "weakServices": if wide { u64::MAX.to_string() } else { "15".into() },
            "truncatedServices": if wide { u64::MAX.to_string() } else { "16".into() },
            "sources": if present { (0..64).map(|i| if i % 2 == 0 {"192.0.2.3"} else {"2001:db8::4"}).collect::<Vec<_>>() } else { vec![] },
            "servers": if present { (0..64).map(server_json).collect::<Vec<_>>() } else { vec![] },
            "truncatedServers": if wide { u64::MAX.to_string() } else { "19".into() },
            "basis": match basis { protocol::NetworkKerberoastingBasis::WeakTickets => "WEAK_TICKETS", protocol::NetworkKerberoastingBasis::NewServices => "NEW_SERVICES", protocol::NetworkKerberoastingBasis::NewWebAndSqlServices => "NEW_WEB_AND_SQL_SERVICES", protocol::NetworkKerberoastingBasis::AccountNames => "ACCOUNT_NAMES", protocol::NetworkKerberoastingBasis::TicketWithoutTgt => "TICKET_WITHOUT_TGT", protocol::NetworkKerberoastingBasis::SingleWeakTicket => "SINGLE_WEAK_TICKET" },
            "repeated": present,
            "suppressedDetections": if wide { u64::MAX.to_string() } else { "22".into() },
            "truncatedRelatedIps": if wide { u64::MAX.to_string() } else { "23".into() },
        }),
    )
}

#[tokio::test]
async fn network_kerberoasting_projects_every_stored_field() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for basis in [
        protocol::NetworkKerberoastingBasis::WeakTickets,
        protocol::NetworkKerberoastingBasis::NewServices,
        protocol::NetworkKerberoastingBasis::NewWebAndSqlServices,
        protocol::NetworkKerberoastingBasis::AccountNames,
        protocol::NetworkKerberoastingBasis::TicketWithoutTgt,
        protocol::NetworkKerberoastingBasis::SingleWeakTicket,
    ] {
        for (present, wide, same_password) in [
            (true, true, None),
            (false, false, Some(true)),
            (true, false, Some(false)),
        ] {
            let (detail, projected) = network_kerberoasting(basis, present, wide, same_password);
            let mut event = subject_event(
                at(i64::try_from(expected.len()).unwrap()),
                Some("sensor1"),
                PrimarySubject::Host {
                    ip: addr("2001:db8::1"),
                    role: ThreatRole::Actor,
                },
                Vec::new(),
                detail,
            );
            event.raw_event_kind = RawEventKind::Kerberos;
            schema.store().events().put_event(&event).unwrap();
            expected.push(json!({"detail": projected}));
        }
    }
    let fields = "detail { ... on NetworkKerberoastingDetail { __typename account realm services serviceList { name encryptionType first } weakServices truncatedServices sources servers { ip port protocol udp sensor failures } truncatedServers basis repeated suppressedDetections truncatedRelatedIps } }";
    assert_eq!(nodes(&schema, fields).await, expected);
}

fn as_rep_roasting(
    basis: protocol::AsRepRoastingBasis,
    present: bool,
    wide: bool,
    same_password: Option<bool>,
) -> (Detail, Value) {
    let _ = same_password;
    let detail = protocol::AsRepRoastingDetail {
        realm: present.then(|| "realm-value".into()),
        accounts: if wide { u64::MAX } else { 12 },
        account_list: if present {
            (0..64).map(|i| account(i, i % 2 == 0)).collect()
        } else {
            vec![]
        },
        encryption_types: if present {
            vec![-1, i32::MIN, 18]
        } else {
            vec![]
        },
        servers: if present {
            (0..64).map(server).collect()
        } else {
            vec![]
        },
        realm_accounts: if wide { u64::MAX } else { 16 },
        realm_without_preauth: if wide { u64::MAX } else { 17 },
        truncated_accounts: if wide { u64::MAX } else { 18 },
        truncated_servers: if wide { u64::MAX } else { 19 },
        basis,
        repeated: present,
        suppressed_detections: if wide { u64::MAX } else { 22 },
        truncated_related_ips: if wide { u64::MAX } else { 23 },
    };
    (
        Detail::AsRepRoasting(detail),
        json!({
            "__typename": "AsRepRoastingDetail",
            "realm": present.then_some("realm-value"),
            "accounts": if wide { u64::MAX.to_string() } else { "12".into() },
            "accountList": if present { (0..64).map(|i| account_json(i, i % 2 == 0)).collect::<Vec<_>>() } else { vec![] },
            "encryptionTypes": if present { vec![-1, i32::MIN, 18] } else { vec![] },
            "servers": if present { (0..64).map(server_json).collect::<Vec<_>>() } else { vec![] },
            "realmAccounts": if wide { u64::MAX.to_string() } else { "16".into() },
            "realmWithoutPreauth": if wide { u64::MAX.to_string() } else { "17".into() },
            "truncatedAccounts": if wide { u64::MAX.to_string() } else { "18".into() },
            "truncatedServers": if wide { u64::MAX.to_string() } else { "19".into() },
            "basis": match basis { protocol::AsRepRoastingBasis::Account => "ACCOUNT", protocol::AsRepRoastingBasis::Several => "SEVERAL", protocol::AsRepRoastingBasis::WholeRealm => "WHOLE_REALM" },
            "repeated": present,
            "suppressedDetections": if wide { u64::MAX.to_string() } else { "22".into() },
            "truncatedRelatedIps": if wide { u64::MAX.to_string() } else { "23".into() },
        }),
    )
}

#[tokio::test]
async fn as_rep_roasting_projects_every_stored_field() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for basis in [
        protocol::AsRepRoastingBasis::Account,
        protocol::AsRepRoastingBasis::Several,
        protocol::AsRepRoastingBasis::WholeRealm,
    ] {
        for (present, wide, same_password) in [
            (true, true, None),
            (false, false, Some(true)),
            (true, false, Some(false)),
        ] {
            let (detail, projected) = as_rep_roasting(basis, present, wide, same_password);
            let mut event = subject_event(
                at(i64::try_from(expected.len()).unwrap()),
                Some("sensor1"),
                PrimarySubject::Host {
                    ip: addr("2001:db8::1"),
                    role: ThreatRole::Actor,
                },
                Vec::new(),
                detail,
            );
            event.raw_event_kind = RawEventKind::Kerberos;
            schema.store().events().put_event(&event).unwrap();
            expected.push(json!({"detail": projected}));
        }
    }
    let fields = "detail { ... on AsRepRoastingDetail { __typename realm accounts accountList { name form domain wrongPassword locked unknown last correctCredentialAt possiblyCorrect } encryptionTypes servers { ip port protocol udp sensor failures } realmAccounts realmWithoutPreauth truncatedAccounts truncatedServers basis repeated suppressedDetections truncatedRelatedIps } }";
    assert_eq!(nodes(&schema, fields).await, expected);
}

fn rogue_ipv6_router(
    basis: protocol::RogueIpv6RouterBasis,
    present: bool,
    wide: bool,
    same_password: Option<bool>,
) -> (Detail, Value) {
    let _ = same_password;
    let detail = protocol::RogueIpv6RouterDetail {
        role: if present {
            protocol::RouterRole::Router
        } else {
            protocol::RouterRole::Dhcpv6Server
        },
        address: present.then(|| "fe80::1234".parse().unwrap()),
        mac: present.then_some([0, 1, 10, 171, 205, 239]),
        option_mac: present.then_some([254, 220, 186, 10, 1, 0]),
        duid: present.then(|| vec![0, 0, 10, 255]),
        segments: if present {
            (0..64).map(|i| segment(i, i % 2 == 0)).collect()
        } else {
            vec![]
        },
        segments_total: if wide { u64::MAX } else { 17 },
        prefixes: if present {
            vec![
                ("2001:db8::abcd".parse().unwrap(), 64),
                ("2001:db8::1234".parse().unwrap(), 0),
            ]
        } else {
            vec![]
        },
        dns_servers: if present {
            (0..64)
                .map(|i| format!("2001:db8::{i:x}").parse().unwrap())
                .collect()
        } else {
            vec![]
        },
        known_dns_servers: if present {
            (0..64)
                .map(|i| format!("2001:db9::{i:x}").parse().unwrap())
                .collect()
        } else {
            vec![]
        },
        managed: present,
        other_config: !present,
        router_lifetime: present.then_some(u16::MAX),
        redirect_target: present.then(|| "fe80::5678".parse().unwrap()),
        senders: if wide { u64::MAX } else { 25 },
        learned: if present {
            (0..256).map(learned).collect()
        } else {
            vec![]
        },
        learned_total: if wide { u64::MAX } else { 27 },
        basis,
        repeated: present,
        suppressed_detections: if wide { u64::MAX } else { 30 },
        truncated_related_ips: if wide { u64::MAX } else { 31 },
    };
    (
        Detail::RogueIpv6Router(detail),
        json!({
            "__typename": "RogueIpv6RouterDetail",
            "role": if present {"ROUTER"} else {"DHCPV6_SERVER"},
            "address": present.then_some("fe80::1234"),
            "mac": present.then_some("00:01:0a:ab:cd:ef"),
            "optionMac": present.then_some("fe:dc:ba:0a:01:00"),
            "duid": present.then_some("00000aff"),
            "segments": if present { (0..64).map(|i| segment_json(i, i % 2 == 0)).collect::<Vec<_>>() } else { vec![] },
            "segmentsTotal": if wide { u64::MAX.to_string() } else { "17".into() },
            "prefixes": if present { vec!["2001:db8::abcd/64", "2001:db8::1234/0"] } else { vec![] },
            "dnsServers": if present { (0..64).map(|i| ipv6_text(i, "2001:db8")).collect::<Vec<_>>() } else { vec![] },
            "knownDnsServers": if present { (0..64).map(|i| ipv6_text(i, "2001:db9")).collect::<Vec<_>>() } else { vec![] },
            "managed": present,
            "otherConfig": !present,
            "routerLifetime": present.then_some(u16::MAX),
            "redirectTarget": present.then_some("fe80::5678"),
            "senders": if wide { u64::MAX.to_string() } else { "25".into() },
            "learned": if present { (0..256).map(learned_json).collect::<Vec<_>>() } else { vec![] },
            "learnedTotal": if wide { u64::MAX.to_string() } else { "27".into() },
            "basis": match basis { protocol::RogueIpv6RouterBasis::ToolLike => "TOOL_LIKE", protocol::RogueIpv6RouterBasis::NewDns => "NEW_DNS", protocol::RogueIpv6RouterBasis::LifetimeFlapping => "LIFETIME_FLAPPING", protocol::RogueIpv6RouterBasis::Unknown => "UNKNOWN", protocol::RogueIpv6RouterBasis::ContentChanged => "CONTENT_CHANGED", protocol::RogueIpv6RouterBasis::LocalOnly => "LOCAL_ONLY", protocol::RogueIpv6RouterBasis::Redirect => "REDIRECT", protocol::RogueIpv6RouterBasis::LateServer => "LATE_SERVER", protocol::RogueIpv6RouterBasis::TwoServers => "TWO_SERVERS", protocol::RogueIpv6RouterBasis::Flood => "FLOOD", protocol::RogueIpv6RouterBasis::Learned => "LEARNED" },
            "repeated": present,
            "suppressedDetections": if wide { u64::MAX.to_string() } else { "30".into() },
            "truncatedRelatedIps": if wide { u64::MAX.to_string() } else { "31".into() },
        }),
    )
}

#[tokio::test]
async fn rogue_ipv6_router_projects_every_stored_field() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for basis in [
        protocol::RogueIpv6RouterBasis::ToolLike,
        protocol::RogueIpv6RouterBasis::NewDns,
        protocol::RogueIpv6RouterBasis::LifetimeFlapping,
        protocol::RogueIpv6RouterBasis::Unknown,
        protocol::RogueIpv6RouterBasis::ContentChanged,
        protocol::RogueIpv6RouterBasis::LocalOnly,
        protocol::RogueIpv6RouterBasis::Redirect,
        protocol::RogueIpv6RouterBasis::LateServer,
        protocol::RogueIpv6RouterBasis::TwoServers,
        protocol::RogueIpv6RouterBasis::Flood,
        protocol::RogueIpv6RouterBasis::Learned,
    ] {
        for (present, wide, same_password) in [
            (true, true, None),
            (false, false, Some(true)),
            (true, false, Some(false)),
        ] {
            let (detail, projected) = rogue_ipv6_router(basis, present, wide, same_password);
            let mut event = subject_event(
                at(i64::try_from(expected.len()).unwrap()),
                Some("sensor1"),
                PrimarySubject::Host {
                    ip: addr("2001:db8::1"),
                    role: ThreatRole::Actor,
                },
                Vec::new(),
                detail,
            );
            event.raw_event_kind = RawEventKind::Ndp;
            schema.store().events().put_event(&event).unwrap();
            expected.push(json!({"detail": projected}));
        }
    }
    let fields = "detail { ... on RogueIpv6RouterDetail { __typename role address mac optionMac duid segments { sensor inputPort channelVlan vlan } segmentsTotal prefixes dnsServers knownDnsServers managed otherConfig routerLifetime redirectTarget senders learned { role address mac duid dnsServers segment { sensor inputPort channelVlan vlan } } learnedTotal basis repeated suppressedDetections truncatedRelatedIps } }";
    assert_eq!(nodes(&schema, fields).await, expected);
}

fn ipv6_address_conflict(
    basis: protocol::Ipv6AddressConflictBasis,
    present: bool,
    wide: bool,
    same_password: Option<bool>,
) -> (Detail, Value) {
    let _ = same_password;
    let detail = protocol::Ipv6AddressConflictDetail {
        address: "2001:db8::1234".parse().unwrap(),
        owner_mac: present.then_some([0, 1, 10, 171, 205, 239]),
        claiming_mac: [254, 220, 186, 10, 1, 0],
        addresses: if present {
            (0..64)
                .map(|i| format!("2001:db8::{i:x}").parse().unwrap())
                .collect()
        } else {
            vec![]
        },
        addresses_total: if wide { u64::MAX } else { 15 },
        claims: if wide { u64::MAX } else { 16 },
        owner_claims_after: if wide { u64::MAX } else { 17 },
        is_router: !present,
        is_dns_server: present,
        override_seen: !present,
        virtual_mac: present,
        mixed_segment: !present,
        segment: segment(17, present),
        basis,
        repeated: present,
        suppressed_detections: if wide { u64::MAX } else { 26 },
        truncated_related_ips: if wide { u64::MAX } else { 27 },
    };
    (
        Detail::Ipv6AddressConflict(detail),
        json!({
            "__typename": "Ipv6AddressConflictDetail",
            "address": "2001:db8::1234",
            "ownerMac": present.then_some("00:01:0a:ab:cd:ef"),
            "claimingMac": "fe:dc:ba:0a:01:00",
            "addresses": if present { (0..64).map(|i| ipv6_text(i, "2001:db8")).collect::<Vec<_>>() } else { vec![] },
            "addressesTotal": if wide { u64::MAX.to_string() } else { "15".into() },
            "claims": if wide { u64::MAX.to_string() } else { "16".into() },
            "ownerClaimsAfter": if wide { u64::MAX.to_string() } else { "17".into() },
            "isRouter": !present,
            "isDnsServer": present,
            "overrideSeen": !present,
            "virtualMac": present,
            "mixedSegment": !present,
            "segment": segment_json(17, present),
            "basis": match basis { protocol::Ipv6AddressConflictBasis::Contested => "CONTESTED", protocol::Ipv6AddressConflictBasis::Alternating => "ALTERNATING", protocol::Ipv6AddressConflictBasis::Taken => "TAKEN", protocol::Ipv6AddressConflictBasis::ManyClaimants => "MANY_CLAIMANTS", protocol::Ipv6AddressConflictBasis::AddressDenial => "ADDRESS_DENIAL" },
            "repeated": present,
            "suppressedDetections": if wide { u64::MAX.to_string() } else { "26".into() },
            "truncatedRelatedIps": if wide { u64::MAX.to_string() } else { "27".into() },
        }),
    )
}

#[tokio::test]
async fn ipv6_address_conflict_projects_every_stored_field() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for basis in [
        protocol::Ipv6AddressConflictBasis::Contested,
        protocol::Ipv6AddressConflictBasis::Alternating,
        protocol::Ipv6AddressConflictBasis::Taken,
        protocol::Ipv6AddressConflictBasis::ManyClaimants,
        protocol::Ipv6AddressConflictBasis::AddressDenial,
    ] {
        for (present, wide, same_password) in [
            (true, true, None),
            (false, false, Some(true)),
            (true, false, Some(false)),
        ] {
            let (detail, projected) = ipv6_address_conflict(basis, present, wide, same_password);
            let mut event = subject_event(
                at(i64::try_from(expected.len()).unwrap()),
                Some("sensor1"),
                PrimarySubject::Host {
                    ip: addr("2001:db8::1"),
                    role: ThreatRole::Actor,
                },
                Vec::new(),
                detail,
            );
            event.raw_event_kind = RawEventKind::Ndp;
            schema.store().events().put_event(&event).unwrap();
            expected.push(json!({"detail": projected}));
        }
    }
    let fields = "detail { ... on Ipv6AddressConflictDetail { __typename address ownerMac claimingMac addresses addressesTotal claims ownerClaimsAfter isRouter isDnsServer overrideSeen virtualMac mixedSegment segment { sensor inputPort channelVlan vlan } basis repeated suppressedDetections truncatedRelatedIps } }";
    assert_eq!(nodes(&schema, fields).await, expected);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Keeps the mixed-model fixture beside its filter and count assertions.
async fn account_ipv6_filters_and_counts_select_only_the_named_events() {
    let schema = TestSchema::new().await;
    let cases = [
        (
            "NETWORK_PASSWORD_SPRAY",
            network_password_spray(
                protocol::NetworkPasswordSprayBasis::Burst,
                false,
                false,
                None,
            )
            .0,
            RawEventKind::Kerberos,
        ),
        (
            "NETWORK_PASSWORD_GUESSING",
            network_password_guessing(
                protocol::NetworkPasswordGuessingBasis::Hour,
                false,
                false,
                None,
            )
            .0,
            RawEventKind::Kerberos,
        ),
        (
            "ACCOUNT_ENUMERATION",
            account_enumeration(protocol::AccountEnumerationBasis::Hour, false, false, None).0,
            RawEventKind::Kerberos,
        ),
        (
            "NETWORK_KERBEROASTING",
            network_kerberoasting(
                protocol::NetworkKerberoastingBasis::WeakTickets,
                false,
                false,
                None,
            )
            .0,
            RawEventKind::Kerberos,
        ),
        (
            "AS_REP_ROASTING",
            as_rep_roasting(protocol::AsRepRoastingBasis::Account, false, false, None).0,
            RawEventKind::Kerberos,
        ),
        (
            "ROGUE_IPV6_ROUTER",
            rogue_ipv6_router(protocol::RogueIpv6RouterBasis::ToolLike, false, false, None).0,
            RawEventKind::Ndp,
        ),
        (
            "IPV6_ADDRESS_CONFLICT",
            ipv6_address_conflict(
                protocol::Ipv6AddressConflictBasis::Contested,
                false,
                false,
                None,
            )
            .0,
            RawEventKind::Ndp,
        ),
        (
            "ROGUE_IPV6_ROUTER",
            rogue_ipv6_router(protocol::RogueIpv6RouterBasis::Unknown, false, false, None).0,
            RawEventKind::Dhcpv6,
        ),
        (
            "LOCKY_RANSOMWARE",
            Detail::LockyRansomware,
            RawEventKind::Conn,
        ),
    ];
    for (index, (_, detail, kind)) in cases.iter().enumerate() {
        let mut event = subject_event(
            at(i64::try_from(index).unwrap()),
            Some("sensor1"),
            PrimarySubject::Host {
                ip: addr("192.0.2.1"),
                role: ThreatRole::Actor,
            },
            Vec::new(),
            detail.clone(),
        );
        event.raw_event_kind = *kind;
        schema.store().events().put_event(&event).unwrap();
    }
    for (model, _, _) in &cases {
        let result = data(&schema, &format!("{{eventList(filter:{{detectionModels:[{model}]}}){{totalCount edges{{node{{detectionModel}}}}}}}}" )).await;
        let expected: Vec<_> = cases
            .iter()
            .filter(|(name, ..)| name == model)
            .map(|_| json!({"node":{"detectionModel":model}}))
            .collect();
        assert_eq!(
            result["eventList"],
            json!({"totalCount":expected.len().to_string(), "edges":expected})
        );
    }
    for (kind, expected) in [
        ("DHCPV6", vec!["ROGUE_IPV6_ROUTER"]),
        ("NDP", vec!["ROGUE_IPV6_ROUTER", "IPV6_ADDRESS_CONFLICT"]),
    ] {
        let result = data(&schema, &format!("{{eventList(filter:{{rawEventKinds:[{kind}]}}){{totalCount edges{{node{{detectionModel}}}}}}}}" )).await;
        let edges: Vec<_> = expected
            .iter()
            .map(|model| json!({"node":{"detectionModel":model}}))
            .collect();
        assert_eq!(
            result["eventList"],
            json!({"totalCount":expected.len().to_string(), "edges":edges})
        );
    }
    let result = data(
        &schema,
        "{eventCountsByDetectionModel(filter:{},first:100){values counts}}",
    )
    .await;
    let counter = &result["eventCountsByDetectionModel"];
    assert_eq!(counter["values"].as_array().unwrap().len(), 8);
    for (model, _, _) in &cases {
        let index = counter["values"]
            .as_array()
            .unwrap()
            .iter()
            .position(|v| v == model)
            .unwrap();
        assert_eq!(
            counter["counts"][index],
            cases.iter().filter(|(name, ..)| name == model).count()
        );
    }
}

#[tokio::test]
async fn removed_ldap_model_and_detail_refuse_the_whole_query() {
    let schema = TestSchema::new().await;
    for query in [
        "{eventList(filter:{}){totalCount edges{node{detail{... on LdapBruteForceDetail {respPort}}}}}}",
        "{eventList(filter:{detectionModels:[LDAP_BRUTE_FORCE]}){totalCount}}",
    ] {
        let response = schema.execute_as_system_admin(query).await;
        assert!(!response.errors.is_empty(), "{query}");
        assert_eq!(response.data, async_graphql::Value::Null, "{query}");
    }
}
