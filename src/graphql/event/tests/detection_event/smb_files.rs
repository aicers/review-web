//! Stored SMB file detections, including producer-sized lists and optional evidence.
use review_protocol::types as protocol;

use super::*;

const BASES: [(protocol::RemoteFileEncryptionBasis, &str); 8] = [
    (protocol::RemoteFileEncryptionBasis::Burst, "BURST"),
    (protocol::RemoteFileEncryptionBasis::Hour, "HOUR"),
    (protocol::RemoteFileEncryptionBasis::Day, "DAY"),
    (protocol::RemoteFileEncryptionBasis::Mass, "MASS"),
    (
        protocol::RemoteFileEncryptionBasis::SameNewSuffix,
        "SAME_NEW_SUFFIX",
    ),
    (protocol::RemoteFileEncryptionBasis::Server, "SERVER"),
    (protocol::RemoteFileEncryptionBasis::HugeFiles, "HUGE_FILES"),
    (
        protocol::RemoteFileEncryptionBasis::HighBaseline,
        "HIGH_BASELINE",
    ),
];
const FIELDS: &str = "detail { __typename
 ... on RemoteFileEncryptionDetail { bases lostFiles counts { basis count } writtenFiles
 servers { address files sensor } sources shares newSuffix examples { share name newName }
 readBytes writtenBytes usualLevel historyDays account { name form domain last wrongPassword locked unknown correctCredentialAt possiblyCorrect }
 truncatedServers repeated suppressedDetections truncatedRelatedIps }
 ... on CredentialStoreReadDetail { servers { address files sensor } share files registrySave readBytes writtenBytes
 account { name form domain last wrongPassword locked unknown correctCredentialAt possiblyCorrect }
 previousDays truncatedServers repeated suppressedDetections truncatedRelatedIps } }";

fn account() -> protocol::AuthAccount {
    protocol::AuthAccount {
        name: "a".into(),
        form: protocol::AccountForm::Sam,
        domain: Some("D".into()),
        wrong_password: 0,
        locked: 0,
        unknown: 0,
        last: 1_700_000_000_123_456_789,
        correct_credential_at: None,
        possibly_correct: false,
    }
}
fn account_json() -> Value {
    json!({
        "name": "a",
        "form": "SAM",
        "domain": "D",
        "last": "2023-11-14T22:13:20.123456789Z",
        "wrongPassword": "0",
        "locked": "0",
        "unknown": "0",
        "correctCredentialAt": null,
        "possiblyCorrect": false,
    })
}
fn servers(present: bool) -> Vec<protocol::SmbServer> {
    (0..if present { 64 } else { 0 })
        .map(|i| protocol::SmbServer {
            address: addr(if i % 2 == 0 {
                "192.0.2.1"
            } else {
                "2001:db8::2"
            }),
            files: if i == 0 { u64::MAX } else { i },
            sensor: format!("sensor-{i}"),
        })
        .collect()
}
fn servers_json(present: bool) -> Vec<Value> {
    (0..if present { 64 } else { 0 })
        .map(|i| {
            json!({
                "address": if i % 2 == 0 { "192.0.2.1" } else { "2001:db8::2" },
                "files": (if i == 0 { u64::MAX } else { i }).to_string(),
                "sensor": format!("sensor-{i}"),
            })
        })
        .collect()
}
fn names(present: bool) -> Vec<String> {
    (0..if present { 16 } else { 0 })
        .rev()
        .map(|i| format!("file-{i}"))
        .collect()
}
fn encryption(basis: protocol::RemoteFileEncryptionBasis, present: bool) -> (Detail, Value) {
    let high = basis == protocol::RemoteFileEncryptionBasis::HighBaseline;
    let index = BASES.iter().position(|(b, _)| *b == basis).unwrap();
    let counts = if high {
        &BASES[..7]
    } else {
        &BASES[index..=index]
    };
    let detail = protocol::RemoteFileEncryptionDetail {
        bases: vec![basis],
        lost_files: u64::MAX,
        counts: counts.iter().map(|(b, _)| (*b, u64::MAX)).collect(),
        written_files: u64::MAX - 1,
        servers: servers(present),
        sources: names(present)
            .iter()
            .enumerate()
            .map(|(i, _)| {
                addr(if i % 2 == 0 {
                    "192.0.2.3"
                } else {
                    "2001:db8::4"
                })
            })
            .collect(),
        shares: names(present),
        new_suffix: present.then(|| ".locked".into()),
        examples: names(present)
            .into_iter()
            .enumerate()
            .map(|(i, name)| protocol::RenamedFile {
                share: format!("share-{i}"),
                new_name: (i % 2 == 0).then(|| format!("{name}.locked")),
                name,
            })
            .collect(),
        read_bytes: u64::MAX - 2,
        written_bytes: u64::MAX - 3,
        usual_level: present.then_some(u64::MAX),
        history_days: u32::MAX,
        account: present.then(account),
        truncated_servers: u64::MAX - 4,
        repeated: present,
        suppressed_detections: u64::MAX - 5,
        truncated_related_ips: u64::MAX - 6,
    };
    let expected_counts: Vec<_> = counts
        .iter()
        .map(|(_, basis)| json!({ "basis": basis, "count": u64::MAX.to_string() }))
        .collect();
    let expected_sources: Vec<_> = names(present)
        .iter()
        .enumerate()
        .map(|(i, _)| {
            if i % 2 == 0 {
                "192.0.2.3"
            } else {
                "2001:db8::4"
            }
        })
        .collect();
    let expected_examples: Vec<_> = names(present)
        .iter()
        .enumerate()
        .map(|(i, name)| {
            json!({
                "share": format!("share-{i}"),
                "name": name,
                "newName": (i % 2 == 0).then(|| format!("{name}.locked")),
            })
        })
        .collect();
    let expected = json!({
        "__typename": "RemoteFileEncryptionDetail",
        "bases": [BASES.get(index).unwrap().1],
        "lostFiles": u64::MAX.to_string(),
        "counts": expected_counts,
        "writtenFiles": (u64::MAX - 1).to_string(),
        "servers": servers_json(present),
        "sources": expected_sources,
        "shares": names(present),
        "newSuffix": present.then_some(".locked"),
        "examples": expected_examples,
        "readBytes": (u64::MAX - 2).to_string(),
        "writtenBytes": (u64::MAX - 3).to_string(),
        "usualLevel": present.then(|| u64::MAX.to_string()),
        "historyDays": u32::MAX.to_string(),
        "account": present.then(account_json),
        "truncatedServers": (u64::MAX - 4).to_string(),
        "repeated": present,
        "suppressedDetections": (u64::MAX - 5).to_string(),
        "truncatedRelatedIps": (u64::MAX - 6).to_string(),
    });
    (Detail::RemoteFileEncryption(detail), expected)
}
fn credential(present: bool) -> (Detail, Value) {
    (
        Detail::CredentialStoreRead(protocol::CredentialStoreReadDetail {
            servers: servers(present),
            share: if present {
                "share".into()
            } else {
                String::new()
            },
            files: names(present),
            registry_save: present,
            read_bytes: u64::MAX,
            written_bytes: u64::MAX - 1,
            account: present.then(account),
            previous_days: u32::MAX,
            truncated_servers: u64::MAX - 2,
            repeated: present,
            suppressed_detections: u64::MAX - 3,
            truncated_related_ips: u64::MAX - 4,
        }),
        json!({
            "__typename": "CredentialStoreReadDetail",
            "servers": servers_json(present),
            "share": if present { "share" } else { "" },
            "files": names(present),
            "registrySave": present,
            "readBytes": u64::MAX.to_string(),
            "writtenBytes": (u64::MAX - 1).to_string(),
            "account": present.then(account_json),
            "previousDays": u32::MAX.to_string(),
            "truncatedServers": (u64::MAX - 2).to_string(),
            "repeated": present,
            "suppressedDetections": (u64::MAX - 3).to_string(),
            "truncatedRelatedIps": (u64::MAX - 4).to_string(),
        }),
    )
}
#[tokio::test]
async fn smb_file_details_preserve_all_fields_and_stored_order_and_select_their_models() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for (detail, projected, kind, role) in BASES
        .into_iter()
        .flat_map(|(basis, _)| {
            [false, true].map(|present| {
                let (d, p) = encryption(basis, present);
                (
                    d,
                    p,
                    RawEventKind::Smb,
                    if present {
                        ThreatRole::Actor
                    } else {
                        ThreatRole::Target
                    },
                )
            })
        })
        .chain([false, true].into_iter().flat_map(|present| {
            [RawEventKind::Smb, RawEventKind::DceRpc].map(|kind| {
                let (d, p) = credential(present);
                (d, p, kind, ThreatRole::Actor)
            })
        }))
    {
        let mut event = subject_event(
            at(i64::try_from(expected.len()).unwrap()),
            Some("sensor1"),
            PrimarySubject::Host {
                ip: addr("192.0.2.1"),
                role,
            },
            Vec::new(),
            detail,
        );
        event.raw_event_kind = kind;
        event.validate().unwrap();
        schema.store().events().put_event(&event).unwrap();
        expected.push(json!({"detail":projected}));
    }
    assert_eq!(nodes(&schema, FIELDS).await, expected);
    schema
        .store()
        .events()
        .put_event(&subject_event(
            at(30),
            Some("sensor1"),
            PrimarySubject::Sensor,
            Vec::new(),
            Detail::TorExitNode,
        ))
        .unwrap();
    for (model, count) in [
        ("REMOTE_FILE_ENCRYPTION", 16),
        ("CREDENTIAL_STORE_READ", 4),
        ("TOR_EXIT_NODE", 1),
    ] {
        let result = data(
            &schema,
            &format!(
                "{{
                    eventList(filter: {{ detectionModels: [{model}] }}) {{
                        totalCount edges {{ node {{ detectionModel }} }}
                    }}
                    eventCountsByDetectionModel(
                        filter: {{ detectionModels: [{model}] }}, first: 10
                    ) {{ values counts }}
                }}"
            ),
        )
        .await;
        assert_eq!(
            result,
            json!({
                "eventList": {
                    "totalCount": count.to_string(),
                    "edges": vec![json!({ "node": { "detectionModel": model } }); count],
                },
                "eventCountsByDetectionModel": { "values": [model], "counts": [count] },
            })
        );
    }
    let result = data(
        &schema,
        "{eventCountsByDetectionModel(filter:{},first:10){values counts}}",
    )
    .await;
    assert_eq!(
        result["eventCountsByDetectionModel"]["values"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test]
async fn bases_and_count_pairs_are_returned_without_sorting_or_completion() {
    let schema = TestSchema::new().await;
    for (second, empty) in [false, true].into_iter().enumerate() {
        let (Detail::RemoteFileEncryption(mut detail), _) =
            encryption(protocol::RemoteFileEncryptionBasis::Burst, false)
        else {
            unreachable!()
        };
        detail.bases = if empty {
            vec![]
        } else {
            vec![
                protocol::RemoteFileEncryptionBasis::Server,
                protocol::RemoteFileEncryptionBasis::Burst,
            ]
        };
        detail.counts = if empty {
            vec![]
        } else {
            vec![
                (protocol::RemoteFileEncryptionBasis::Server, 17),
                (protocol::RemoteFileEncryptionBasis::Burst, 11),
            ]
        };
        let mut event = subject_event(
            at(i64::try_from(second).unwrap()),
            Some("sensor1"),
            PrimarySubject::Host {
                ip: addr("2001:db8::1"),
                role: ThreatRole::Target,
            },
            Vec::new(),
            Detail::RemoteFileEncryption(detail),
        );
        event.raw_event_kind = RawEventKind::Smb;
        schema.store().events().put_event(&event).unwrap();
    }
    assert_eq!(
        nodes(
            &schema,
            "detail {... on RemoteFileEncryptionDetail {bases counts {basis count}}}"
        )
        .await,
        [
            json!({"detail":{"bases":["SERVER","BURST"],"counts":[{"basis":"SERVER","count":"17"},{"basis":"BURST","count":"11"}]}}),
            json!({"detail":{"bases":[],"counts":[]}})
        ]
    );
}
