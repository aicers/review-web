//! Endpoint verdict raw events, their nested evidence records, and the
//! endpoint verdict and customer first-seen binary details.

use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema};
use review_protocol::types::{
    CustomerFirstSeenBinaryDetail, EndpointVerdictDetail, EndpointVerdictRuleDetail, IndicatorKind,
    IndicatorMatchDetail, SignatureSource,
};

use super::*;

const ENDPOINT: u128 = 0xa1;
const ENDPOINT_ID: &str = "00000000-0000-0000-0000-0000000000a1";
const VERDICT_ID: &str = "0b5d3c1e-7a4f-4e8b-9c2d-1f3a5b7c9d0e";
/// Above 2^53, where a JSON number would lose precision.
const WIDE: u64 = (1 << 53) + 1;

/// Returns a `not_sent` verdict of the endpoint [`ENDPOINT`] carrying
/// `record`, with every other optional field present.
pub(super) fn verdict(
    record: Option<raw_event::EndpointVerdictRecord>,
) -> raw_event::EndpointVerdict {
    raw_event::EndpointVerdict {
        verdict_id: VERDICT_ID.parse().unwrap(),
        reason: raw_event::EndpointVerdictReason::NotSent,
        pack_sha256: "ab".repeat(32),
        pack_version: u64::MAX,
        hog_revision: WIDE,
        rule: Some(raw_event::EndpointVerdictRule {
            source: "sigma_hq".to_string(),
            source_rule_id: "5f4d3c2b-1a09-4877-8665-544332211000".to_string(),
            source_version: "r2026-12-01".to_string(),
            title: "Suspicious shell".to_string(),
            severity: "high".to_string(),
            author: Some("Jane".to_string()),
            license: Some("DRL-1.1".to_string()),
            techniques: vec!["T1059".to_string(), "T1059.001".to_string()],
            tactics: vec!["TA0002".to_string(), "TA0005".to_string()],
        }),
        matched_kind: Some(u16::MAX),
        matched_fields: vec!["command_line".to_string(), "image".to_string()],
        value_truncated: Some(true),
        dedup_key: Some(vec![0x00, 0xab, 0xff]),
        process_guid: Some("{AAAAAAAA-0000-0000-0000-000000000001}".to_string()),
        parent_process_guid: Some("{AAAAAAAA-0000-0000-0000-000000000002}".to_string()),
        image: Some("C:\\Windows\\cmd.exe".to_string()),
        target_filename: Some("C:\\temp\\x.ps1".to_string()),
        sha256: Some("cd".repeat(32)),
        event_record_id: Some(u64::MAX),
        record_truncated: record.as_ref().map(|_| true),
        record,
        action: Some(raw_event::EndpointVerdictAction::None),
        minute: None,
        dropped: Vec::new(),
        endpoint: header(ENDPOINT, 0),
    }
}

/// The GraphQL value of [`verdict`] without its `record` and
/// `recordTruncated`.
fn verdict_json() -> Value {
    json!({
        "verdictId": VERDICT_ID,
        "reason": "not_sent",
        "packSha256": "ab".repeat(32),
        "packVersion": u64::MAX.to_string(),
        "hogRevision": WIDE.to_string(),
        "rule": {
            "source": "sigma_hq",
            "sourceRuleId": "5f4d3c2b-1a09-4877-8665-544332211000",
            "sourceVersion": "r2026-12-01",
            "title": "Suspicious shell",
            "severity": "high",
            "author": "Jane",
            "license": "DRL-1.1",
            "techniques": ["T1059", "T1059.001"],
            "tactics": ["TA0002", "TA0005"],
        },
        "matchedKind": u16::MAX,
        "matchedFields": ["command_line", "image"],
        "valueTruncated": true,
        "dedupKey": "00abff",
        "processGuid": "{AAAAAAAA-0000-0000-0000-000000000001}",
        "parentProcessGuid": "{AAAAAAAA-0000-0000-0000-000000000002}",
        "image": "C:\\Windows\\cmd.exe",
        "targetFilename": "C:\\temp\\x.ps1",
        "sha256": "cd".repeat(32),
        "eventRecordId": u64::MAX.to_string(),
        "action": "none",
        "minute": null,
        "dropped": [],
        "endpoint": header_json(ENDPOINT_ID, 0),
    })
}

/// Every field of `EndpointVerdictBody` but `record` and `recordTruncated`.
fn verdict_fields() -> String {
    format!(
        "verdictId reason packSha256 packVersion hogRevision
        rule {{ source sourceRuleId sourceVersion title severity author license techniques tactics }}
        matchedKind matchedFields valueTruncated dedupKey processGuid parentProcessGuid image
        targetFilename sha256 eventRecordId action minute
        dropped {{ source sourceRuleId count }}
        endpoint {{ {HEADER_FIELDS} }}"
    )
}

/// Returns every field of the object type `name`, with the fields of a
/// `SentaEndpointHeader` selected under each field of that type.
async fn every_field(schema: &TestSchema, name: &str) -> String {
    let introspection = data(
        schema,
        &format!(
            r#"{{ __type(name: "{name}") {{ fields {{ name type {{ name ofType {{ name ofType {{ name }} }} }} }} }} }}"#
        ),
    )
    .await;
    introspection["__type"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| {
            let name = field["name"].as_str().unwrap();
            if field.to_string().contains("SentaEndpointHeader") {
                format!("{name} {{ {HEADER_FIELDS} }}")
            } else {
                name.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A `ProcessCreate` body with every optional field present.
fn full_process_create() -> raw_event::ProcessCreate {
    let mut body = process_create_body();
    body.endpoint = Some(header(ENDPOINT, 3));
    body.logon_id_full = Some(u64::MAX);
    body
}

#[tokio::test]
async fn a_not_sent_verdict_returns_every_field_and_its_record_as_a_raw_event_body() {
    let schema = TestSchema::new().await;
    let record = full_process_create();
    {
        let store = schema.store();
        let events = store.events();
        events
            .put_event(&raw_event(
                at(0),
                ENDPOINT_ID,
                RawEventKind::ProcessCreate,
                RawEventBody::ProcessCreate(record.clone()),
                Detail::TorExitNode,
            ))
            .unwrap();
        events
            .put_event(&raw_event(
                at(1),
                ENDPOINT_ID,
                RawEventKind::EndpointVerdict,
                RawEventBody::EndpointVerdict(verdict(Some(
                    raw_event::EndpointVerdictRecord::ProcessCreate(Box::new(record)),
                ))),
                Detail::TorExitNode,
            ))
            .unwrap();
    }
    let process_create = every_field(&schema, "ProcessCreateBody").await;
    assert!(process_create.contains("logonIdFull"), "{process_create}");
    let fields = format!(
        "rawEventKind target {{ ... on RawEventTarget {{ body {{
            __typename
            ... on ProcessCreateBody {{ {process_create} }}
            ... on EndpointVerdictBody {{
                {verdict}
                recordTruncated
                record {{ __typename ... on ProcessCreateBody {{ {process_create} }} }}
            }}
        }} }} }}",
        verdict = verdict_fields(),
    );
    let nodes = nodes(&schema, &fields).await;
    let [raw, verdict_node] = nodes.as_slice() else {
        panic!("two events expected: {nodes:?}");
    };
    assert_eq!(raw["rawEventKind"], "PROCESS_CREATE");
    assert_eq!(verdict_node["rawEventKind"], "ENDPOINT_VERDICT");
    let raw_body = &raw["target"]["body"];
    let verdict_body = &verdict_node["target"]["body"];
    assert_eq!(raw_body["__typename"], "ProcessCreateBody");
    assert_eq!(raw_body["logonIdFull"], u64::MAX.to_string());
    assert_eq!(raw_body["endpoint"], header_json(ENDPOINT_ID, 3));

    let mut expected = verdict_json();
    expected["__typename"] = json!("EndpointVerdictBody");
    expected["recordTruncated"] = json!(true);
    expected["record"] = raw_body.clone();
    assert_eq!(*verdict_body, expected);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One entry per nested kind.
async fn every_nested_kind_is_its_own_raw_event_body_type() {
    use raw_event::EndpointVerdictRecord as Record;

    let records = vec![
        (
            Record::ProcessCreate(Box::new(zero_body())),
            "ProcessCreate",
        ),
        (
            Record::FileCreateTime(Box::new(zero_body())),
            "FileCreateTime",
        ),
        (
            Record::NetworkConnect(Box::new(zero_body())),
            "NetworkConnect",
        ),
        (
            Record::ProcessTerminate(Box::new(zero_body())),
            "ProcessTerminate",
        ),
        (Record::DriverLoad(Box::new(zero_body())), "DriverLoad"),
        (Record::ImageLoad(Box::new(zero_body())), "ImageLoad"),
        (
            Record::CreateRemoteThread(Box::new(zero_body())),
            "CreateRemoteThread",
        ),
        (
            Record::RawAccessRead(Box::new(zero_body())),
            "RawAccessRead",
        ),
        (
            Record::ProcessAccess(Box::new(zero_body())),
            "ProcessAccess",
        ),
        (Record::FileCreate(Box::new(zero_body())), "FileCreate"),
        (
            Record::RegistryObjectAddDel(Box::new(zero_body())),
            "RegistryObjectAddDel",
        ),
        (
            Record::RegistryValueSet(Box::new(zero_body())),
            "RegistryValueSet",
        ),
        (
            Record::RegistryKeyRename(Box::new(zero_body())),
            "RegistryKeyRename",
        ),
        (
            Record::FileCreateStreamHash(Box::new(zero_body())),
            "FileCreateStreamHash",
        ),
        (Record::PipeEvent(Box::new(zero_body())), "PipeEvent"),
        (Record::DnsQuery(Box::new(zero_body())), "DnsQuery"),
        (Record::FileDelete(Box::new(zero_body())), "FileDelete"),
        (
            Record::ProcessTamper(Box::new(zero_body())),
            "ProcessTamper",
        ),
        (
            Record::FileDeleteDetected(Box::new(zero_body())),
            "FileDeleteDetected",
        ),
        (
            Record::SysmonServiceStateChange(Box::new(zero_body())),
            "SysmonServiceStateChange",
        ),
        (
            Record::SysmonConfigChange(Box::new(zero_body())),
            "SysmonConfigChange",
        ),
        (Record::SysmonError(Box::new(zero_body())), "SysmonError"),
        (
            Record::WindowsEventLog(Box::new(windows_event_log(header(ENDPOINT, 1)))),
            "WindowsEventLog",
        ),
        (
            Record::Journald(Box::new(raw_event::Journald {
                fields: None,
                endpoint: header(ENDPOINT, 1),
            })),
            "Journald",
        ),
        (
            Record::Auditd(Box::new(raw_event::Auditd {
                serial: None,
                records: None,
                endpoint: header(ENDPOINT, 1),
            })),
            "Auditd",
        ),
        (Record::Amsi(Box::new(amsi_body())), "Amsi"),
    ];
    assert_eq!(records.len(), 26);
    let schema = TestSchema::new().await;
    let expected: Vec<Value> = {
        let store = schema.store();
        let events = store.events();
        records
            .into_iter()
            .enumerate()
            .map(|(second, (record, kind))| {
                // The record's own kind is the raw event kind of its body.
                let kind_name = format!("{:?}", record.raw_event_kind());
                assert_eq!(kind_name, kind);
                events
                    .put_event(&raw_event(
                        at(i64::try_from(second).unwrap()),
                        ENDPOINT_ID,
                        RawEventKind::EndpointVerdict,
                        RawEventBody::EndpointVerdict(verdict(Some(record))),
                        Detail::TorExitNode,
                    ))
                    .unwrap();
                json!({ "__typename": format!("{kind}Body") })
            })
            .collect()
    };
    let records: Vec<Value> = nodes(
        &schema,
        "target { ... on RawEventTarget { body { ... on EndpointVerdictBody { record { __typename } } } } }",
    )
    .await
    .into_iter()
    .map(|mut node| node["target"]["body"]["record"].take())
    .collect();
    assert_eq!(records, expected);

    // The union's members are exactly the existing body types.
    let union = data(
        &schema,
        r#"{ __type(name: "EndpointVerdictRecord") { kind possibleTypes { name } } }"#,
    )
    .await;
    assert_eq!(union["__type"]["kind"], "UNION");
    let mut members: Vec<String> = union["__type"]["possibleTypes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| member["name"].as_str().unwrap().to_string())
        .collect();
    members.sort_unstable();
    let mut names: Vec<String> = expected
        .iter()
        .map(|record| record["__typename"].as_str().unwrap().to_string())
        .collect();
    names.sort_unstable();
    assert_eq!(members, names);
}

#[tokio::test]
async fn a_verdict_without_a_record_returns_null() {
    let schema = TestSchema::new().await;
    let mut body = verdict(None);
    body.reason = raw_event::EndpointVerdictReason::Other("future_reason".to_string());
    body.action = Some(raw_event::EndpointVerdictAction::Other(
        "quarantined".to_string(),
    ));
    schema
        .store()
        .events()
        .put_event(&raw_event(
            at(0),
            ENDPOINT_ID,
            RawEventKind::EndpointVerdict,
            RawEventBody::EndpointVerdict(body),
            Detail::TorExitNode,
        ))
        .unwrap();
    let nodes = nodes(
        &schema,
        "target { ... on RawEventTarget { body { ... on EndpointVerdictBody {
            reason action recordTruncated record { __typename }
        } } } }",
    )
    .await;
    assert_eq!(
        nodes,
        [json!({ "target": { "body": {
            "reason": "future_reason",
            "action": "quarantined",
            "recordTruncated": null,
            "record": null,
        } } })]
    );
}

/// Serves one raw event body, since a summary never becomes a detection
/// event.
struct BodyQuery(review_protocol::types::RawEventBody);

#[Object]
impl BodyQuery {
    async fn body(&self) -> async_graphql::Result<crate::graphql::event::body::RawEventBody<'_>> {
        (&self.0).try_into()
    }
}

#[tokio::test]
async fn a_summary_shaped_body_has_no_rule_and_its_minute_and_counts() {
    let summary = raw_event::EndpointVerdict {
        verdict_id: VERDICT_ID.parse().unwrap(),
        reason: raw_event::EndpointVerdictReason::Summary,
        pack_sha256: "ab".repeat(32),
        pack_version: 3,
        hog_revision: 4,
        rule: None,
        matched_kind: None,
        matched_fields: Vec::new(),
        value_truncated: None,
        dedup_key: None,
        process_guid: None,
        parent_process_guid: None,
        image: None,
        target_filename: None,
        sha256: None,
        event_record_id: None,
        record: None,
        record_truncated: None,
        action: None,
        minute: Some(1_700_000_040_000_000_000),
        dropped: vec![
            raw_event::DroppedVerdicts {
                source: "sigma_hq".to_string(),
                source_rule_id: "rule-a".to_string(),
                count: u64::MAX,
            },
            raw_event::DroppedVerdicts {
                source: "future_source".to_string(),
                source_rule_id: "rule-b".to_string(),
                count: 2,
            },
        ],
        endpoint: header(ENDPOINT, 1),
    };
    let schema = Schema::new(
        BodyQuery(review_protocol::types::RawEventBody::EndpointVerdict(
            summary,
        )),
        EmptyMutation,
        EmptySubscription,
    );
    let response = schema
        .execute(format!(
            "{{ body {{ __typename ... on EndpointVerdictBody {{ {} recordTruncated record {{ __typename }} }} }} }}",
            verdict_fields()
        ))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({ "body": {
            "__typename": "EndpointVerdictBody",
            "verdictId": VERDICT_ID,
            "reason": "summary",
            "packSha256": "ab".repeat(32),
            "packVersion": "3",
            "hogRevision": "4",
            "rule": null,
            "matchedKind": null,
            "matchedFields": [],
            "valueTruncated": null,
            "dedupKey": null,
            "processGuid": null,
            "parentProcessGuid": null,
            "image": null,
            "targetFilename": null,
            "sha256": null,
            "eventRecordId": null,
            "action": null,
            "minute": "2023-11-14T22:14:00Z",
            "dropped": [
                { "source": "sigma_hq", "sourceRuleId": "rule-a", "count": u64::MAX.to_string() },
                { "source": "future_source", "sourceRuleId": "rule-b", "count": "2" },
            ],
            "endpoint": header_json(ENDPOINT_ID, 1),
            "recordTruncated": null,
            "record": null,
        } })
    );
}

fn verdict_detail() -> EndpointVerdictDetail {
    EndpointVerdictDetail {
        rule: EndpointVerdictRuleDetail {
            source: SignatureSource::SigmaHqEmerging,
            rule_id: "rule-1".to_string(),
            source_version: "e2026-12-01".to_string(),
            title: "Suspicious shell".to_string(),
            severity: "critical".to_string(),
            author: Some("Jane".to_string()),
            license: Some("DRL-1.1".to_string()),
            techniques: vec!["T1059".to_string()],
            tactics: vec!["TA0002".to_string()],
        },
        pack_version: u64::MAX,
        matched_kind: 1,
        matched_fields: vec!["command_line".to_string()],
        reason: raw_event::EndpointVerdictReason::NotSent,
        action: raw_event::EndpointVerdictAction::None,
        process_guid: Some("{guid}".to_string()),
        parent_process_guid: Some("{parent}".to_string()),
        image: Some("C:\\cmd.exe".to_string()),
        target_filename: Some("C:\\t".to_string()),
        sha256: Some("cd".repeat(32)),
        event_record_id: Some(WIDE),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Every field of both details, present and absent.
async fn endpoint_details_return_every_protocol_field() {
    let sparse = EndpointVerdictDetail {
        rule: EndpointVerdictRuleDetail {
            source: SignatureSource::SigmaHq,
            author: None,
            license: None,
            techniques: Vec::new(),
            tactics: Vec::new(),
            ..verdict_detail().rule
        },
        reason: raw_event::EndpointVerdictReason::Other("future_reason".to_string()),
        action: raw_event::EndpointVerdictAction::Other("blocked".to_string()),
        process_guid: None,
        parent_process_guid: None,
        image: None,
        target_filename: None,
        sha256: None,
        event_record_id: None,
        ..verdict_detail()
    };
    let details = [
        (
            RawEventKind::EndpointVerdict,
            RawEventBody::EndpointVerdict(verdict(None)),
            Detail::EndpointVerdict(verdict_detail()),
        ),
        (
            RawEventKind::EndpointVerdict,
            RawEventBody::EndpointVerdict(verdict(None)),
            Detail::EndpointVerdict(sparse),
        ),
        (
            RawEventKind::ProcessCreate,
            RawEventBody::ProcessCreate(full_process_create()),
            Detail::CustomerFirstSeenBinary(CustomerFirstSeenBinaryDetail {
                sha256: "ef".repeat(32),
                kind: RawEventKind::ProcessCreate,
                image: "C:\\Windows\\cmd.exe".to_string(),
                first_seen: 1_700_000_000_123_456_789,
                endpoints_seen: vec![
                    ENDPOINT_ID.parse().unwrap(),
                    uuid::Uuid::from_u128(u128::MAX),
                ],
                endpoints_seen_overflow: false,
                signed: None,
                signature: None,
                truncated: 0,
            }),
        ),
        (
            RawEventKind::DriverLoad,
            RawEventBody::DriverLoad(zero_body()),
            Detail::CustomerFirstSeenBinary(CustomerFirstSeenBinaryDetail {
                sha256: "01".repeat(32),
                kind: RawEventKind::DriverLoad,
                image: "C:\\drivers\\x.sys".to_string(),
                first_seen: i64::MIN,
                endpoints_seen: Vec::new(),
                endpoints_seen_overflow: true,
                signed: Some(false),
                signature: Some("Publisher".to_string()),
                truncated: u64::MAX,
            }),
        ),
    ];
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        let events = store.events();
        for (second, (kind, body, detail)) in details.into_iter().enumerate() {
            events
                .put_event(&raw_event(
                    at(i64::try_from(second).unwrap()),
                    ENDPOINT_ID,
                    kind,
                    body,
                    detail,
                ))
                .unwrap();
        }
    }
    let fields = "detectionModel detail { __typename
        ... on EndpointVerdictDetail {
            rule { source ruleId sourceVersion title severity author license techniques tactics }
            packVersion matchedKind matchedFields reason action processGuid parentProcessGuid
            image targetFilename sha256 eventRecordId
        }
        ... on CustomerFirstSeenBinaryDetail {
            sha256 kind image firstSeen endpointsSeen endpointsSeenOverflow signed signature
            truncated
        }
    }";
    let rule = json!({
        "source": "SIGMA_HQ_EMERGING",
        "ruleId": "rule-1",
        "sourceVersion": "e2026-12-01",
        "title": "Suspicious shell",
        "severity": "critical",
        "author": "Jane",
        "license": "DRL-1.1",
        "techniques": ["T1059"],
        "tactics": ["TA0002"],
    });
    assert_eq!(
        nodes(&schema, fields).await,
        [
            json!({ "detectionModel": "ENDPOINT_VERDICT", "detail": {
                "__typename": "EndpointVerdictDetail",
                "rule": rule,
                "packVersion": u64::MAX.to_string(),
                "matchedKind": 1,
                "matchedFields": ["command_line"],
                "reason": "not_sent",
                "action": "none",
                "processGuid": "{guid}",
                "parentProcessGuid": "{parent}",
                "image": "C:\\cmd.exe",
                "targetFilename": "C:\\t",
                "sha256": "cd".repeat(32),
                "eventRecordId": WIDE.to_string(),
            } }),
            json!({ "detectionModel": "ENDPOINT_VERDICT", "detail": {
                "__typename": "EndpointVerdictDetail",
                "rule": {
                    "source": "SIGMA_HQ",
                    "ruleId": "rule-1",
                    "sourceVersion": "e2026-12-01",
                    "title": "Suspicious shell",
                    "severity": "critical",
                    "author": null,
                    "license": null,
                    "techniques": [],
                    "tactics": [],
                },
                "packVersion": u64::MAX.to_string(),
                "matchedKind": 1,
                "matchedFields": ["command_line"],
                "reason": "future_reason",
                "action": "blocked",
                "processGuid": null,
                "parentProcessGuid": null,
                "image": null,
                "targetFilename": null,
                "sha256": null,
                "eventRecordId": null,
            } }),
            json!({ "detectionModel": "CUSTOMER_FIRST_SEEN_BINARY", "detail": {
                "__typename": "CustomerFirstSeenBinaryDetail",
                "sha256": "ef".repeat(32),
                "kind": "PROCESS_CREATE",
                "image": "C:\\Windows\\cmd.exe",
                "firstSeen": "2023-11-14T22:13:20.123456789Z",
                "endpointsSeen": [ENDPOINT_ID, "ffffffff-ffff-ffff-ffff-ffffffffffff"],
                "endpointsSeenOverflow": false,
                "signed": null,
                "signature": null,
                "truncated": "0",
            } }),
            json!({ "detectionModel": "CUSTOMER_FIRST_SEEN_BINARY", "detail": {
                "__typename": "CustomerFirstSeenBinaryDetail",
                "sha256": "01".repeat(32),
                "kind": "DRIVER_LOAD",
                "image": "C:\\drivers\\x.sys",
                "firstSeen": "1677-09-21T00:12:43.145224192Z",
                "endpointsSeen": [],
                "endpointsSeenOverflow": true,
                "signed": false,
                "signature": "Publisher",
                "truncated": u64::MAX.to_string(),
            } }),
        ]
    );

    // Both models filter like every other one.
    for (model, count) in [("ENDPOINT_VERDICT", 2), ("CUSTOMER_FIRST_SEEN_BINARY", 2)] {
        let filtered = data(
            &schema,
            &format!(
                "{{ eventList(filter: {{ detectionModels: [{model}] }}) {{ edges {{ node {{ detectionModel }} }} }} }}"
            ),
        )
        .await;
        assert_eq!(
            filtered["eventList"]["edges"].as_array().unwrap().len(),
            count,
            "{model}"
        );
    }
    let filtered = data(
        &schema,
        "{ eventList(filter: { rawEventKinds: [ENDPOINT_VERDICT] }) { edges { node { rawEventKind } } } }",
    )
    .await;
    assert_eq!(filtered["eventList"]["edges"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_sha256_threat_feed_match_returns_its_kind() {
    let schema = TestSchema::new().await;
    schema
        .store()
        .events()
        .put_event(&raw_event(
            at(0),
            ENDPOINT_ID,
            RawEventKind::ProcessCreate,
            RawEventBody::ProcessCreate(full_process_create()),
            Detail::ThreatFeedMatch(IndicatorMatchDetail {
                list_id: "feed".into(),
                list_name: "Feed".into(),
                list_version_time: 1_700_000_000_000_000_000,
                indicator_kind: IndicatorKind::Sha256,
                indicator: "ab".repeat(32),
                matched_field: "process_create.hashes".into(),
                matched_side: None,
                reference: None,
                context: None,
            }),
        ))
        .unwrap();
    assert_eq!(
        nodes(
            &schema,
            "detail { ... on ThreatFeedMatchDetail { indicatorKind indicator matchedField matchedSide } }"
        )
        .await,
        [json!({ "detail": {
            "indicatorKind": "SHA256",
            "indicator": "ab".repeat(32),
            "matchedField": "process_create.hashes",
            "matchedSide": null,
        } })]
    );
}
