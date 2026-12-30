//! The details of the periodic connection, outbound transfer and remote
//! administration models, each with every field, and their selection by
//! detection model.

use review_protocol::types::{
    Destination, DestinationNameSource, OutboundTransferDetail, PeriodicConnectionsDetail,
    RemoteAction, RemoteAdminChannel, RemoteAdminDetail, RemoteInterface, RemoteOperation,
    TransferBasis,
};

use super::*;

/// 2023-11-14T22:13:20.123456789Z
const NANOS: i64 = 1_700_000_000_123_456_789;
/// The start of the UTC day of [`NANOS`].
const DAY: i64 = 1_699_920_000_000_000_000;

const DESTINATION_FIELDS: &str =
    "destination { name nameSource ports internalHosts internalShare firstSeen }";
const TRANSFER_FIELDS: &str = "basis sentBytes receivedBytes dailySent { day sentBytes }
    previousDailyMax hostDailyMax otherUploadingHosts hostFirstSeen repeated
    suppressedDetections truncatedRelatedIps";
const ADMIN_FIELDS: &str = "channels ports operations { interface opnum action technique }
    newTargets usualTargets previousMax sourceFirstSeen targetLimitReached uploadedFile repeated
    suppressedDetections truncatedRelatedIps";

fn destination(name: &str, name_source: DestinationNameSource, ports: Vec<u16>) -> Destination {
    Destination {
        name: name.to_string(),
        name_source,
        ports,
        internal_hosts: u64::MAX,
        internal_share: 0.25,
        first_seen: NANOS,
    }
}

fn periodic(name: &str, name_source: DestinationNameSource, ports: Vec<u16>) -> Detail {
    Detail::PeriodicConnections(PeriodicConnectionsDetail {
        destination: destination(name, name_source, ports),
        port: u16::MAX,
        proto: u8::MAX,
        check_ins: u64::MAX,
        median_interval_secs: 60.5,
        dispersion: 0.125,
        median_sent_bytes: u64::MAX - 1,
        sent_dispersion: 0.75,
        active_hours: 24,
        unanswered_share: 0.5,
        other_hosts: u64::MAX - 2,
        repeated: true,
        suppressed_detections: u64::MAX - 3,
        truncated_related_ips: u64::MAX - 4,
    })
}

fn transfer(basis: TransferBasis, daily_sent: Vec<(i64, u64)>) -> OutboundTransferDetail {
    OutboundTransferDetail {
        basis,
        destination: destination("example.com", DestinationNameSource::Tls, vec![443]),
        sent_bytes: u64::MAX,
        received_bytes: u64::MAX - 1,
        daily_sent,
        previous_daily_max: u64::MAX - 2,
        host_daily_max: u64::MAX - 3,
        other_uploading_hosts: u64::MAX - 4,
        host_first_seen: NANOS + 1,
        repeated: true,
        suppressed_detections: u64::MAX - 5,
        truncated_related_ips: u64::MAX - 6,
    }
}

/// A detail with every value of each enum, in an order that is not sorted.
fn filled_admin() -> RemoteAdminDetail {
    let operation = |interface, opnum, action, technique: &str| RemoteOperation {
        interface,
        opnum,
        action,
        technique: technique.to_string(),
    };
    RemoteAdminDetail {
        channels: vec![
            RemoteAdminChannel::Ssh,
            RemoteAdminChannel::WinRm,
            RemoteAdminChannel::RemoteExecution,
            RemoteAdminChannel::Rdp,
            RemoteAdminChannel::EncryptedSmb,
            RemoteAdminChannel::AdminShare,
        ],
        ports: vec![u16::MAX, 22, 3389],
        operations: vec![
            operation(
                RemoteInterface::RemoteRegistry,
                16,
                RemoteAction::Execute,
                "T1003",
            ),
            operation(
                RemoteInterface::LegacyTask,
                0,
                RemoteAction::Create,
                "T1053",
            ),
            operation(
                RemoteInterface::Wmi,
                u16::MAX,
                RemoteAction::Execute,
                "T1047",
            ),
            operation(
                RemoteInterface::ServiceControl,
                12,
                RemoteAction::Create,
                "T1569.002",
            ),
            operation(
                RemoteInterface::ServiceControl,
                19,
                RemoteAction::Start,
                "T1569.002",
            ),
            operation(
                RemoteInterface::TaskScheduler,
                1,
                RemoteAction::Change,
                "T1053.005",
            ),
        ],
        new_targets: u64::MAX,
        usual_targets: u64::MAX - 1,
        previous_max: u64::MAX - 2,
        source_first_seen: NANOS,
        target_limit_reached: true,
        uploaded_file: Some("payload.exe".into()),
        repeated: true,
        suppressed_detections: u64::MAX - 3,
        truncated_related_ips: u64::MAX - 4,
    }
}

fn empty_admin() -> RemoteAdminDetail {
    RemoteAdminDetail {
        channels: Vec::new(),
        ports: Vec::new(),
        operations: Vec::new(),
        new_targets: 0,
        usual_targets: 0,
        previous_max: 0,
        source_first_seen: 0,
        target_limit_reached: false,
        uploaded_file: None,
        repeated: false,
        suppressed_detections: 0,
        truncated_related_ips: 0,
    }
}

/// An event about a host at `at(second)`, as the producers of the six models
/// send it.
fn host_event(second: i64, detail: Detail) -> review_protocol::types::DetectionEvent {
    subject_event(
        at(second),
        Some("sensor1"),
        PrimarySubject::Host {
            ip: addr("10.0.0.1"),
            role: ThreatRole::Actor,
        },
        Vec::new(),
        detail,
    )
}

/// Stores one valid event per detail, one second apart.
fn put(schema: &TestSchema, details: Vec<Detail>) {
    let store = schema.store();
    let events = store.events();
    for (second, detail) in (0..).zip(details) {
        let event = host_event(second, detail);
        event.validate().unwrap();
        events.put_event(&event).unwrap();
    }
}

/// One event of each of the six models, in model number order, with its
/// GraphQL name.
fn six_models() -> [(&'static str, Detail); 6] {
    [
        (
            "PERIODIC_CONNECTIONS",
            periodic("example.com", DestinationNameSource::Tls, vec![443]),
        ),
        (
            "LARGE_OUTBOUND_TRANSFER",
            Detail::LargeOutboundTransfer(transfer(TransferBasis::Hour, Vec::new())),
        ),
        (
            "NEW_DESTINATION_UPLOAD",
            Detail::NewDestinationUpload(transfer(TransferBasis::Day, Vec::new())),
        ),
        (
            "REMOTE_EXECUTION_FIRST_SEEN",
            Detail::RemoteExecutionFirstSeen(filled_admin()),
        ),
        (
            "REMOTE_ADMIN_FIRST_SEEN",
            Detail::RemoteAdminFirstSeen(filled_admin()),
        ),
        (
            "REMOTE_ADMIN_FAN_OUT",
            Detail::RemoteAdminFanOut(filled_admin()),
        ),
    ]
}

fn destination_json(name: &str, name_source: &str, ports: &[u16]) -> Value {
    json!({
        "name": name,
        "nameSource": name_source,
        "ports": ports,
        "internalHosts": u64::MAX.to_string(),
        "internalShare": 0.25,
        "firstSeen": "2023-11-14T22:13:20.123456789Z",
    })
}

#[tokio::test]
async fn periodic_connections_return_every_field_and_name_source() {
    let cases = [
        ("tls.example", DestinationNameSource::Tls, "TLS", vec![443]),
        (
            "http.example",
            DestinationNameSource::Http,
            "HTTP",
            vec![u16::MAX, 80],
        ),
        ("dns.example", DestinationNameSource::Dns, "DNS", vec![53]),
        // The engine knows no name for the network.
        (
            "203.0.113.0/24",
            DestinationNameSource::None,
            "NONE",
            vec![],
        ),
    ];
    let schema = TestSchema::new().await;
    put(
        &schema,
        cases
            .iter()
            .map(|(name, source, _, ports)| periodic(name, *source, ports.clone()))
            .collect(),
    );
    let expected: Vec<_> = cases
        .iter()
        .map(|(name, _, source, ports)| {
            json!({ "detectionModel": "PERIODIC_CONNECTIONS", "detail": {
                "__typename": "PeriodicConnectionsDetail",
                "destination": destination_json(name, source, ports),
                "port": 65535,
                "proto": 255,
                "checkIns": u64::MAX.to_string(),
                "medianIntervalSecs": 60.5,
                "dispersion": 0.125,
                "medianSentBytes": (u64::MAX - 1).to_string(),
                "sentDispersion": 0.75,
                "activeHours": 24,
                "unansweredShare": 0.5,
                "otherHosts": (u64::MAX - 2).to_string(),
                "repeated": true,
                "suppressedDetections": (u64::MAX - 3).to_string(),
                "truncatedRelatedIps": (u64::MAX - 4).to_string(),
            } })
        })
        .collect();
    let fields = format!(
        "detectionModel detail {{ __typename ... on PeriodicConnectionsDetail {{
            {DESTINATION_FIELDS} port proto checkIns medianIntervalSecs dispersion
            medianSentBytes sentDispersion activeHours unansweredShare otherHosts repeated
            suppressedDetections truncatedRelatedIps
        }} }}"
    );
    assert_eq!(nodes(&schema, &fields).await, expected);
}

#[tokio::test]
async fn outbound_transfers_return_every_field_and_basis() {
    // Not in day order: the days are returned as stored.
    let days = vec![(DAY + 86_400_000_000_000, 7), (DAY, u64::MAX)];
    let days_json = json!([
        { "day": "2023-11-15T00:00:00Z", "sentBytes": "7" },
        { "day": "2023-11-14T00:00:00Z", "sentBytes": u64::MAX.to_string() },
    ]);
    let schema = TestSchema::new().await;
    put(
        &schema,
        vec![
            Detail::LargeOutboundTransfer(transfer(TransferBasis::Hour, Vec::new())),
            Detail::LargeOutboundTransfer(transfer(TransferBasis::Week, days.clone())),
            Detail::NewDestinationUpload(transfer(TransferBasis::Day, Vec::new())),
            Detail::NewDestinationUpload(transfer(TransferBasis::Week, days)),
        ],
    );
    let expected = |model: &str, member: &str, basis: &str, daily_sent: Value| {
        json!({ "detectionModel": model, "detail": {
            "__typename": member,
            "basis": basis,
            "destination": destination_json("example.com", "TLS", &[443]),
            "sentBytes": u64::MAX.to_string(),
            "receivedBytes": (u64::MAX - 1).to_string(),
            "dailySent": daily_sent,
            "previousDailyMax": (u64::MAX - 2).to_string(),
            "hostDailyMax": (u64::MAX - 3).to_string(),
            "otherUploadingHosts": (u64::MAX - 4).to_string(),
            "hostFirstSeen": "2023-11-14T22:13:20.12345679Z",
            "repeated": true,
            "suppressedDetections": (u64::MAX - 5).to_string(),
            "truncatedRelatedIps": (u64::MAX - 6).to_string(),
        } })
    };
    let large = ("LARGE_OUTBOUND_TRANSFER", "LargeOutboundTransferDetail");
    let upload = ("NEW_DESTINATION_UPLOAD", "NewDestinationUploadDetail");
    let fields = format!(
        "detectionModel detail {{ __typename
            ... on LargeOutboundTransferDetail {{ {DESTINATION_FIELDS} {TRANSFER_FIELDS} }}
            ... on NewDestinationUploadDetail {{ {DESTINATION_FIELDS} {TRANSFER_FIELDS} }}
        }}"
    );
    assert_eq!(
        nodes(&schema, &fields).await,
        [
            expected(large.0, large.1, "HOUR", json!([])),
            expected(large.0, large.1, "WEEK", days_json.clone()),
            expected(upload.0, upload.1, "DAY", json!([])),
            expected(upload.0, upload.1, "WEEK", days_json),
        ]
    );
}

#[tokio::test]
async fn remote_administration_returns_every_field_and_enum_value() {
    let schema = TestSchema::new().await;
    put(
        &schema,
        [filled_admin(), empty_admin()]
            .into_iter()
            .flat_map(|detail| {
                [
                    Detail::RemoteExecutionFirstSeen(detail.clone()),
                    Detail::RemoteAdminFirstSeen(detail.clone()),
                    Detail::RemoteAdminFanOut(detail),
                ]
            })
            .collect(),
    );
    let filled = json!({
        "channels": ["SSH", "WIN_RM", "REMOTE_EXECUTION", "RDP", "ENCRYPTED_SMB", "ADMIN_SHARE"],
        "ports": [65535, 22, 3389],
        "operations": [
            { "interface": "REMOTE_REGISTRY", "opnum": 16, "action": "EXECUTE", "technique": "T1003" },
            { "interface": "LEGACY_TASK", "opnum": 0, "action": "CREATE", "technique": "T1053" },
            { "interface": "WMI", "opnum": 65535, "action": "EXECUTE", "technique": "T1047" },
            { "interface": "SERVICE_CONTROL", "opnum": 12, "action": "CREATE", "technique": "T1569.002" },
            { "interface": "SERVICE_CONTROL", "opnum": 19, "action": "START", "technique": "T1569.002" },
            { "interface": "TASK_SCHEDULER", "opnum": 1, "action": "CHANGE", "technique": "T1053.005" },
        ],
        "newTargets": u64::MAX.to_string(),
        "usualTargets": (u64::MAX - 1).to_string(),
        "previousMax": (u64::MAX - 2).to_string(),
        "sourceFirstSeen": "2023-11-14T22:13:20.123456789Z",
        "targetLimitReached": true,
        "uploadedFile": "payload.exe",
        "repeated": true,
        "suppressedDetections": (u64::MAX - 3).to_string(),
        "truncatedRelatedIps": (u64::MAX - 4).to_string(),
    });
    let empty = json!({
        "channels": [], "ports": [], "operations": [],
        "newTargets": "0", "usualTargets": "0", "previousMax": "0",
        "sourceFirstSeen": "1970-01-01T00:00:00Z",
        "targetLimitReached": false, "uploadedFile": null, "repeated": false,
        "suppressedDetections": "0", "truncatedRelatedIps": "0",
    });
    let mut expected = Vec::new();
    for detail in [filled, empty] {
        for (model, member) in [
            (
                "REMOTE_EXECUTION_FIRST_SEEN",
                "RemoteExecutionFirstSeenDetail",
            ),
            ("REMOTE_ADMIN_FIRST_SEEN", "RemoteAdminFirstSeenDetail"),
            ("REMOTE_ADMIN_FAN_OUT", "RemoteAdminFanOutDetail"),
        ] {
            let mut detail = detail.clone();
            detail["__typename"] = json!(member);
            expected.push(json!({ "detectionModel": model, "detail": detail }));
        }
    }
    let fields = format!(
        "detectionModel detail {{ __typename
            ... on RemoteExecutionFirstSeenDetail {{ {ADMIN_FIELDS} }}
            ... on RemoteAdminFirstSeenDetail {{ {ADMIN_FIELDS} }}
            ... on RemoteAdminFanOutDetail {{ {ADMIN_FIELDS} }}
        }}"
    );
    assert_eq!(nodes(&schema, &fields).await, expected);
}

#[tokio::test]
async fn model_filter_and_counts_tell_the_six_models_apart() {
    let schema = TestSchema::new().await;
    let models = six_models();
    // The model at index `i` has `i + 1` events, so that no two counts agree.
    let mut details = vec![Detail::TorExitNode];
    for (index, (_, detail)) in models.iter().enumerate() {
        details.extend(std::iter::repeat_n(detail.clone(), index + 1));
    }
    put(&schema, details);

    for (index, (name, _)) in models.iter().enumerate() {
        let count = index + 1;
        let result = data(
            &schema,
            &format!(
                "{{
                    eventList(filter: {{ detectionModels: [{name}] }}) {{
                        totalCount edges {{ node {{ detectionModel }} }}
                    }}
                    eventCountsByDetectionModel(
                        filter: {{ detectionModels: [{name}] }}, first: 10
                    ) {{ values counts }}
                }}"
            ),
        )
        .await;
        let edges = vec![json!({ "node": { "detectionModel": name } }); count];
        assert_eq!(
            result,
            json!({
                "eventList": { "totalCount": count.to_string(), "edges": edges },
                "eventCountsByDetectionModel": { "values": [name], "counts": [count] },
            }),
            "{name}"
        );
    }

    let result = data(
        &schema,
        "{ eventCountsByDetectionModel(filter: {}, first: 10) { values counts } }",
    )
    .await;
    let counter = &result["eventCountsByDetectionModel"];
    let counts: std::collections::BTreeMap<_, _> = counter["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .zip(
            counter["counts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|count| count.as_u64().unwrap()),
        )
        .collect();
    let expected = models
        .iter()
        .map(|(name, _)| *name)
        .zip(1..)
        .chain([("TOR_EXIT_NODE", 1)])
        .collect();
    assert_eq!(counts, expected);
}

/// The events are about a host, so a raw event key does not find them.
#[tokio::test]
async fn raw_event_lookups_exclude_the_six_models() {
    let schema = TestSchema::new().await;
    let details: Vec<_> = six_models().into_iter().map(|(_, detail)| detail).collect();
    let keys = (0..)
        .zip(&details)
        .map(|(second, _)| {
            format!(
                r#"{{ rawEventKind: CONN, sensor: "sensor1", time: "{}" }}"#,
                at(second)
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    let expected = vec![json!([]); details.len()];
    put(&schema, details);
    assert_eq!(
        data(
            &schema,
            &format!(
                "{{ detectionEventsByRawEventKeys(keys: [{keys}]) {{ detail {{ __typename }} }} }}"
            ),
        )
        .await,
        json!({ "detectionEventsByRawEventKeys": expected })
    );
}
