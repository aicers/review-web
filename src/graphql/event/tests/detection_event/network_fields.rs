//! The capture origin of detection events, and the fields each network raw
//! event body has of its own.

use std::fmt::Write as _;

use review_protocol::types::DetectionOrigin;

use super::*;

const PORT: &str = "0000:3b:00.0";
const EPOCH: &str = "1970-01-01T00:00:00Z";
/// A time whose nanoseconds do not fit a coarser unit, and its text.
const NANOS: i64 = 1_700_000_000_123_456_789;
const NANOS_TEXT: &str = "2023-11-14T22:13:20.123456789Z";

/// Stores an event about each of `bodies` and returns what `fields` select of
/// each body.
async fn bodies(
    bodies: impl IntoIterator<Item = (RawEventKind, RawEventBody)>,
    fields: &str,
) -> Vec<Value> {
    let schema = TestSchema::new().await;
    for (second, (kind, body)) in bodies.into_iter().enumerate() {
        let time = at(i64::try_from(second).unwrap());
        schema
            .store()
            .events()
            .put_event(&raw_event(time, "sensor1", kind, body, Detail::TorExitNode))
            .unwrap();
    }
    nodes(
        &schema,
        &format!("target {{ ... on RawEventTarget {{ body {{ {fields} }} }} }}"),
    )
    .await
    .into_iter()
    .map(|mut node| node["target"]["body"].take())
    .collect()
}

#[tokio::test]
async fn every_network_body_returns_its_capture_origin() {
    // A network body of each kind captured at the origin it is given, by the
    // name of the kind.
    macro_rules! network {
        ($($kind:ident),* $(,)?) => {
            [$((
                stringify!($kind),
                (|origin| {
                    let mut body: raw_event::$kind = zero_body();
                    body.origin = origin;
                    (RawEventKind::$kind, RawEventBody::$kind(body))
                }) as fn(raw_event::CaptureOrigin) -> (RawEventKind, RawEventBody),
            )),*]
        };
    }
    let kinds = network![
        Conn,
        Dns,
        MalformedDns,
        Http,
        Rdp,
        Smtp,
        Ntlm,
        Kerberos,
        Ssh,
        DceRpc,
        Ftp,
        Mqtt,
        Ldap,
        Tls,
        Smb,
        Nfs,
        Bootp,
        Dhcp,
        Radius,
        Icmp,
        Arp,
    ];
    assert_eq!(kinds.len(), 21);

    let mut stored = Vec::new();
    let mut expected = Vec::new();
    let mut fields = "__typename".to_string();
    for (index, (name, body)) in (0_u16..).zip(kinds) {
        write!(
            fields,
            " ... on {name}Body {{ inputPort channelVlan vlan }}"
        )
        .unwrap();
        let port = format!("0000:3b:00.{index}");
        for (port, channel_vlan, vlan) in [
            (port.as_str(), Some(100 + index), Some(200 + index)),
            ("", None, None),
        ] {
            stored.push(body(raw_event::CaptureOrigin {
                input_port: port.to_string(),
                channel_vlan,
                vlan,
            }));
            expected.push(json!({
                "__typename": format!("{name}Body"),
                "inputPort": port, "channelVlan": channel_vlan, "vlan": vlan,
            }));
        }
    }
    assert_eq!(bodies(stored, &fields).await, expected);
}

#[tokio::test]
async fn conn_tls_and_smtp_bodies_return_their_own_fields() {
    let conn = |continued, orig_missed_bytes, resp_missed_bytes| {
        RawEventBody::Conn(raw_event::Conn {
            continued,
            orig_missed_bytes,
            resp_missed_bytes,
            ..zero_body()
        })
    };
    let ja4 = "t13d1516h2_8daaf6152771_02713d6af862";
    let tls = |ja4: &str| {
        RawEventBody::Tls(raw_event::Tls {
            ja4: ja4.to_string(),
            ..zero_body()
        })
    };
    let hash = "0a".repeat(32);
    let smtp = |hash: &str| {
        RawEventBody::Smtp(raw_event::Smtp {
            message_sha256: hash.to_string(),
            ..zero_body()
        })
    };
    let returned = bodies(
        [
            (RawEventKind::Conn, conn(true, u64::MAX, u64::MAX - 1)),
            (RawEventKind::Conn, conn(false, 0, 0)),
            (RawEventKind::Tls, tls(ja4)),
            (RawEventKind::Tls, tls("")),
            (RawEventKind::Smtp, smtp(&hash)),
            (RawEventKind::Smtp, smtp("")),
        ],
        "... on ConnBody { continued origMissedBytes respMissedBytes }
        ... on TlsBody { ja4 }
        ... on SmtpBody { messageSha256 }",
    )
    .await;
    assert_eq!(
        returned,
        [
            json!({
                "continued": true,
                "origMissedBytes": "18446744073709551615",
                "respMissedBytes": "18446744073709551614",
            }),
            json!({ "continued": false, "origMissedBytes": "0", "respMissedBytes": "0" }),
            json!({ "ja4": ja4 }),
            json!({ "ja4": "" }),
            json!({ "messageSha256": hash }),
            json!({ "messageSha256": "" }),
        ]
    );
}

#[tokio::test]
async fn http_file_hashes_keep_the_positions_of_the_filenames() {
    let (first, third) = ("1b".repeat(32), "2c".repeat(32));
    let http = |filenames: &[&str], hashes: &[&str]| {
        let strings = |values: &[&str]| values.iter().map(ToString::to_string).collect();
        let body = raw_event::Http {
            filenames: strings(filenames),
            file_sha256: strings(hashes),
            ..zero_body()
        };
        (RawEventKind::Http, RawEventBody::Http(body))
    };
    assert_eq!(
        bodies(
            [
                http(&["a", "b", "c"], &[&first, "", &third]),
                http(&[], &[])
            ],
            "... on HttpBody { filenames fileSha256 }",
        )
        .await,
        [
            json!({ "filenames": ["a", "b", "c"], "fileSha256": [first, "", third] }),
            json!({ "filenames": [], "fileSha256": [] }),
        ]
    );
}

#[tokio::test]
async fn ftp_commands_return_their_time_file_hash_and_user() {
    let hash = "3d".repeat(32);
    let command = |command: &str, time, hash: &str, user: &str| raw_event::FtpCommand {
        command: command.to_string(),
        reply_code: String::new(),
        reply_msg: String::new(),
        data_passive: false,
        data_orig_addr: addr("0.0.0.0"),
        data_resp_addr: addr("0.0.0.0"),
        data_resp_port: 0,
        file: String::new(),
        file_size: 0,
        file_id: String::new(),
        time,
        file_sha256: hash.to_string(),
        user: user.to_string(),
    };
    let body = raw_event::Ftp {
        user: "session".to_string(),
        commands: vec![
            command("RETR", NANOS, &hash, "alice"),
            command("STOR", NANOS + 1, "", "bob"),
            command("NOOP", 0, "", ""),
        ],
        ..zero_body()
    };
    assert_eq!(
        bodies(
            [(RawEventKind::Ftp, RawEventBody::Ftp(body))],
            "... on FtpBody { user commands { command time fileSha256 user } }",
        )
        .await,
        [json!({ "user": "session", "commands": [
            { "command": "RETR", "time": NANOS_TEXT, "fileSha256": hash, "user": "alice" },
            {
                "command": "STOR", "time": "2023-11-14T22:13:20.12345679Z",
                "fileSha256": "", "user": "bob",
            },
            { "command": "NOOP", "time": EPOCH, "fileSha256": "", "user": "" },
        ] })]
    );
}

#[tokio::test]
async fn part_numbers_and_omitted_entry_counts_are_returned_as_stored() {
    // Bodies of a kind, one with each of the given values in the field.
    macro_rules! with {
        ($kind:ident, $field:ident, $values:expr) => {
            $values.map(|value| {
                let body = raw_event::$kind {
                    $field: value,
                    ..zero_body()
                };
                (RawEventKind::$kind, RawEventBody::$kind(body))
            })
        };
    }
    let dce_rpc = |omitted_contexts, omitted_requests| {
        let body = raw_event::DceRpc {
            omitted_contexts,
            omitted_requests,
            ..zero_body()
        };
        (RawEventKind::DceRpc, RawEventBody::DceRpc(body))
    };
    // A distinct value, the unknown value and the largest value of each field.
    let stored = [
        with!(Ftp, part, [2, 1, u32::MAX]),
        with!(Nfs, part, [3, 1, u32::MAX]),
        [
            dce_rpc(4, 5),
            dce_rpc(0, 0),
            dce_rpc(u64::MAX, u64::MAX - 1),
        ],
        with!(Ldap, omitted_operations, [6, 0, u64::MAX]),
        with!(Mqtt, omitted_subscriptions, [7, 0, u64::MAX]),
        with!(Http, omitted_files, [8, 0, u64::MAX]),
    ];
    // The other of the two counts of a DCE/RPC body at its largest value.
    let largest_requests = dce_rpc(u64::MAX - 1, u64::MAX);
    let returned = bodies(
        stored
            .into_iter()
            .flatten()
            .chain([largest_requests])
            .collect::<Vec<_>>(),
        "... on FtpBody { part }
        ... on NfsBody { part }
        ... on DceRpcBody { omittedContexts omittedRequests }
        ... on LdapBody { omittedOperations }
        ... on MqttBody { omittedSubscriptions }
        ... on HttpBody { omittedFiles }",
    )
    .await;
    assert_eq!(
        returned,
        [
            json!({ "part": "2" }),
            json!({ "part": "1" }),
            json!({ "part": "4294967295" }),
            json!({ "part": "3" }),
            json!({ "part": "1" }),
            json!({ "part": "4294967295" }),
            json!({ "omittedContexts": "4", "omittedRequests": "5" }),
            json!({ "omittedContexts": "0", "omittedRequests": "0" }),
            json!({
                "omittedContexts": "18446744073709551615",
                "omittedRequests": "18446744073709551614",
            }),
            json!({ "omittedOperations": "6" }),
            json!({ "omittedOperations": "0" }),
            json!({ "omittedOperations": "18446744073709551615" }),
            json!({ "omittedSubscriptions": "7" }),
            json!({ "omittedSubscriptions": "0" }),
            json!({ "omittedSubscriptions": "18446744073709551615" }),
            json!({ "omittedFiles": "8" }),
            json!({ "omittedFiles": "0" }),
            json!({ "omittedFiles": "18446744073709551615" }),
            json!({
                "omittedContexts": "18446744073709551614",
                "omittedRequests": "18446744073709551615",
            }),
        ]
    );
}

#[tokio::test]
async fn the_parts_of_an_ftp_connection_are_listed_each_with_its_own_values() {
    let part = |part, start_time, orig_pkts, user: &str| {
        let body = raw_event::Ftp {
            orig_addr: addr("192.0.2.1"),
            orig_port: 50_000,
            resp_addr: addr("192.0.2.2"),
            resp_port: 21,
            proto: 6,
            start_time,
            orig_pkts,
            user: user.to_string(),
            part,
            ..zero_body()
        };
        (RawEventKind::Ftp, RawEventBody::Ftp(body))
    };
    assert_eq!(
        bodies(
            [part(1, NANOS, 10, "alice"), part(2, NANOS + 1, 20, "")],
            "... on FtpBody { origAddr origPort respAddr respPort startTime origPkts user part }",
        )
        .await,
        [
            ("1700000000123456789", "10", "alice", "1"),
            ("1700000000123456790", "20", "", "2"),
        ]
        .map(|(start_time, orig_pkts, user, part)| json!({
            "origAddr": "192.0.2.1", "origPort": 50_000,
            "respAddr": "192.0.2.2", "respPort": 21,
            "startTime": start_time, "origPkts": orig_pkts, "user": user, "part": part,
        }))
    );
}

#[tokio::test]
async fn ldap_times_keep_the_positions_of_the_operations() {
    let ldap = |times: &[i64]| {
        let body = raw_event::Ldap {
            opcode: vec!["bind".to_string(), "search".to_string()],
            times: times.to_vec(),
            ..zero_body()
        };
        (RawEventKind::Ldap, RawEventBody::Ldap(body))
    };
    assert_eq!(
        bodies(
            [ldap(&[NANOS, 1]), ldap(&[]), ldap(&[i64::MIN, i64::MAX])],
            "... on LdapBody { opcode times }",
        )
        .await,
        [
            json!([NANOS_TEXT, "1970-01-01T00:00:00.000000001Z"]),
            json!([]),
            json!([
                "1677-09-21T00:12:43.145224192Z",
                "2262-04-11T23:47:16.854775807Z"
            ]),
        ]
        .map(|times| json!({ "opcode": ["bind", "search"], "times": times }))
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn smb_bodies_return_their_own_fields() {
    let mut smb1_fid = [0; 16];
    smb1_fid[..2].copy_from_slice(&0x4002_u16.to_le_bytes());
    let smb1 = raw_event::Smb {
        command: 0xa2,
        fid: smb1_fid,
        dialect: 1,
        status: 0xc000_0022,
        session_id: 2048,
        tree_id: 2049,
        user: "alice".to_string(),
        domain: "EXAMPLE".to_string(),
        desired_access: 0x0012_019f,
        create_disposition: 3,
        create_action: 2,
        read_bytes: 10,
        write_bytes: 11,
        new_file_name: "renamed.txt".to_string(),
        deleted: true,
        encrypted: false,
        continued: true,
        previous_session_id: 12,
        ..zero_body()
    };
    let largest = raw_event::Smb {
        command: u16::MAX,
        fid: std::array::from_fn(|index| 0xf0 + u8::try_from(index).unwrap()),
        dialect: u16::MAX,
        status: u32::MAX,
        session_id: u64::MAX,
        tree_id: u32::MAX - 1,
        desired_access: u32::MAX - 2,
        create_disposition: u32::MAX - 3,
        create_action: u32::MAX,
        read_bytes: u64::MAX - 1,
        write_bytes: u64::MAX - 2,
        encrypted: true,
        previous_session_id: u64::MAX - 3,
        server_guid: std::array::from_fn(|index| u8::try_from(index).unwrap()),
        ..zero_body()
    };
    let unknown = raw_event::Smb {
        command: u16::MAX,
        status: u32::MAX,
        create_action: u32::MAX,
        ..zero_body()
    };
    let returned = bodies(
        [smb1, largest, unknown].map(|body| (RawEventKind::Smb, RawEventBody::Smb(body))),
        "... on SmbBody {
            command fid dialect status sessionId treeId user domain desiredAccess
            createDisposition createAction readBytes writeBytes newFileName deleted encrypted
            continued previousSessionId serverGuid
        }",
    )
    .await;
    assert_eq!(
        returned,
        [
            json!({
                "command": 0xa2,
                "fid": "02400000000000000000000000000000",
                "dialect": 1,
                "status": "3221225506",
                "sessionId": "2048",
                "treeId": "2049",
                "user": "alice",
                "domain": "EXAMPLE",
                "desiredAccess": "1180063",
                "createDisposition": "3",
                "createAction": "2",
                "readBytes": "10",
                "writeBytes": "11",
                "newFileName": "renamed.txt",
                "deleted": true,
                "encrypted": false,
                "continued": true,
                "previousSessionId": "12",
                "serverGuid": "00000000000000000000000000000000",
            }),
            json!({
                "command": 65535,
                "fid": "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                "dialect": 65535,
                "status": "4294967295",
                "sessionId": "18446744073709551615",
                "treeId": "4294967294",
                "user": "",
                "domain": "",
                "desiredAccess": "4294967293",
                "createDisposition": "4294967292",
                "createAction": "4294967295",
                "readBytes": "18446744073709551614",
                "writeBytes": "18446744073709551613",
                "newFileName": "",
                "deleted": false,
                "encrypted": true,
                "continued": false,
                "previousSessionId": "18446744073709551612",
                "serverGuid": "000102030405060708090a0b0c0d0e0f",
            }),
            json!({
                "command": 65535,
                "fid": "00000000000000000000000000000000",
                "dialect": 0,
                "status": "4294967295",
                "sessionId": "0",
                "treeId": "0",
                "user": "",
                "domain": "",
                "desiredAccess": "0",
                "createDisposition": "0",
                "createAction": "4294967295",
                "readBytes": "0",
                "writeBytes": "0",
                "newFileName": "",
                "deleted": false,
                "encrypted": false,
                "continued": false,
                "previousSessionId": "0",
                "serverGuid": "00000000000000000000000000000000",
            }),
        ]
    );
}

#[tokio::test]
async fn the_origin_of_an_event_is_the_stored_one() {
    let schema = TestSchema::new().await;
    let origin = |channel_vlan| {
        Some(DetectionOrigin {
            input_port: PORT.to_string(),
            channel_vlan,
        })
    };
    for (second, origin) in (0..).zip([None, origin(Some(300)), origin(None)]) {
        let mut event = subject_event(
            at(second),
            Some("sensor1"),
            PrimarySubject::Sensor,
            Vec::new(),
            Detail::TorExitNode,
        );
        event.origin = origin;
        schema.store().events().put_event(&event).unwrap();
    }
    // An event about a single raw event has none; the body names the channel.
    let mut conn = conn_body(addr("192.0.2.1"), addr("192.0.2.2"));
    conn.origin = captured(Some(300), Some(20));
    schema
        .store()
        .events()
        .put_event(&raw_event(
            at(3),
            "sensor1",
            RawEventKind::Conn,
            RawEventBody::Conn(conn),
            Detail::TorExitNode,
        ))
        .unwrap();

    let fields = "origin { inputPort channelVlan } target { __typename ... on RawEventTarget {
        body { ... on ConnBody { inputPort channelVlan vlan } }
    } }";
    let subject = json!({ "__typename": "SubjectTarget" });
    assert_eq!(
        nodes(&schema, fields).await,
        [
            json!({ "origin": null, "target": subject }),
            json!({ "origin": { "inputPort": PORT, "channelVlan": 300 }, "target": subject }),
            json!({ "origin": { "inputPort": PORT, "channelVlan": null }, "target": subject }),
            json!({
                "origin": null,
                "target": { "__typename": "RawEventTarget", "body": { "inputPort": PORT, "channelVlan": 300, "vlan": 20 } },
            }),
        ]
    );
}

#[tokio::test]
async fn smb_file_evidence_fields_return_distinct_largest_and_unknown_values() {
    let records = [
        (17, 19, true, 23, 29, 31),
        (u64::MAX, u64::MAX, true, u32::MAX, u32::MAX, u32::MAX),
        (u64::MAX, u64::MAX, false, 0, 0, 0),
    ];
    let returned = bodies(
        records.map(
            |(min_write_offset, set_file_size, rename_replaces, create_options, file_attributes, server_flags)| {
                (
                    RawEventKind::Smb,
                    RawEventBody::Smb(raw_event::Smb {
                        min_write_offset,
                        set_file_size,
                        rename_replaces,
                        create_options,
                        file_attributes,
                        server_flags,
                        ..zero_body()
                    }),
                )
            },
        ),
        "... on SmbBody { minWriteOffset setFileSize renameReplaces createOptions fileAttributes serverFlags }",
    )
    .await;
    let expected = records.map(|(offset, size, replaces, options, attributes, flags)| {
        json!({
            "minWriteOffset": offset.to_string(),
            "setFileSize": size.to_string(),
            "renameReplaces": replaces,
            "createOptions": options.to_string(),
            "fileAttributes": attributes.to_string(),
            "serverFlags": flags.to_string(),
        })
    });
    assert_eq!(returned, expected);
}

#[tokio::test]
async fn dce_rpc_pipe_evidence_returns_stored_values_including_unseen_open_and_tcp() {
    let records = [
        (r"\host\pipe\winreg", 123, [0x12; 16], [0x34; 16]),
        ("", u64::MAX, [0xff; 16], [0xff; 16]),
        ("", 0, [0; 16], [0; 16]),
    ];
    let returned = bodies(
        records.map(|(pipe, session_id, fid, server_guid)| {
            (
                RawEventKind::DceRpc,
                RawEventBody::DceRpc(raw_event::DceRpc {
                    pipe: pipe.into(),
                    session_id,
                    fid,
                    server_guid,
                    ..zero_body()
                }),
            )
        }),
        "... on DceRpcBody {pipe sessionId fid serverGuid}",
    )
    .await;
    let expected = records.map(|(pipe, session, fid, guid)| {
        json!({
            "pipe": pipe,
            "sessionId": session.to_string(),
            "fid": crate::graphql::hex(&fid),
            "serverGuid": crate::graphql::hex(&guid),
        })
    });
    assert_eq!(returned, expected);
}
