use std::{net::Ipv4Addr, sync::Arc};

use jiff::{SignedDuration, Timestamp};
use review_protocol::types::{Detail, DetectionEvent, EventCategory};

use crate::graphql::{
    Role, RoleGuard, TestSchema,
    event_test_support::{INLINE_POLICY_SENSOR, PutEvent, dns_event, inline_policy_schema},
};

#[test]
fn undecodable_event_records_are_skippable() {
    use review_database::event::InvalidEvent;

    for error in [
        InvalidEvent::Key(Box::new([0xff])),
        InvalidEvent::Value(Box::new([0xff])),
    ] {
        assert!(!super::is_event_read_failure(&error), "{error:?}");
    }
}

fn sst_files(dir: &std::path::Path) -> std::collections::HashSet<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "sst"))
        .collect()
}

async fn corrupted_event_store() -> (TestSchema, Vec<i128>, i128, i128) {
    use std::io::{Seek, SeekFrom, Write};

    use review_database::event::InvalidEvent;

    let schema = TestSchema::new().await;
    let db_dir = schema.dir.path().join("states.db");
    let existing = sst_files(&db_dir);
    let keys = {
        let store = schema.store();
        let events = store.events();
        (0..20_000)
            .map(|second| {
                events
                    .put_event(&event_message_at_timestamp(
                        Timestamp::from_second(second).unwrap(),
                        1,
                        2,
                        Some(EventCategory::CommandAndControl),
                        "sensor1",
                    ))
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    review_database::backup::create(&schema.store, true, 1).unwrap();
    let new_files = sst_files(&db_dir);
    // The flush writes every column family holding unflushed data; the
    // events, by far the most of it, are in the largest new file.
    let created = new_files
        .difference(&existing)
        .max_by_key(|path| std::fs::metadata(path).unwrap().len())
        .expect("the flush writes the events");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(created)
        .unwrap();
    file.seek(SeekFrom::Start(file.metadata().unwrap().len() / 3))
        .unwrap();
    file.write_all(&[0; 64]).unwrap();
    file.sync_all().unwrap();

    let (last_good, first_bad) = {
        let store = schema.store();
        let events = store.events();
        let mut last_good = None;
        let mut failure = None;
        for (index, item) in events.iter_forward().enumerate() {
            match item {
                Ok((key, _)) => last_good = Some(key),
                Err(error) => {
                    assert!(matches!(&error, InvalidEvent::Iteration(error)
                        if error.kind() == rocksdb::ErrorKind::Corruption));
                    assert!(super::is_event_read_failure(&error));
                    failure = Some((last_good.unwrap(), keys[index]));
                    break;
                }
            }
        }
        failure.expect("the damaged SST block must produce an iteration failure")
    };
    (schema, keys, last_good, first_bad)
}

/// A schema whose only event record, five seconds before 1970, cannot be
/// decoded.
async fn undecodable_event_store() -> TestSchema {
    const STATES_DIRECTORY: &str = "states.db";

    let db_dir = tempfile::tempdir().unwrap();
    {
        // The events table is review-database's default column family. Close
        // the raw database before Store opens it.
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        let db = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open(
            &options,
            db_dir.path().join(STATES_DIRECTORY),
        )
        .unwrap();
        db.put((-5_000_000_000_i128 << 64).to_be_bytes(), [0xff])
            .unwrap();
    }
    TestSchema::new_in(Arc::new(crate::graphql::MockAgentManager {}), db_dir).await
}

#[tokio::test]
async fn corrupted_event_store_returns_field_errors() {
    let (schema, keys, last_good, first_bad) = corrupted_event_store().await;
    let after_bad = keys.iter().copied().find(|key| *key > first_bad).unwrap();
    let cases = [
        ("eventList(filter: {}) { totalCount }".to_string(), serde_json::json!({"eventList": null}), vec!["eventList", "totalCount"]),
        (format!("eventList(filter: {{}}, after: \"{last_good}\", first: 100) {{ edges {{ cursor }} }}"), serde_json::Value::Null, vec!["eventList"]),
        (format!("eventList(filter: {{}}, before: \"{after_bad}\", last: 100) {{ edges {{ cursor }} }}"), serde_json::Value::Null, vec!["eventList"]),
        (format!("event(id: \"{first_bad}\") {{ __typename }}"), serde_json::Value::Null, vec!["event"]),
        ("eventCountsByDetectionModel(filter: {}, first: 10) { counts }".to_string(), serde_json::Value::Null, vec!["eventCountsByDetectionModel"]),
        ("eventCountsByNetwork(filter: {}, first: 10) { counts }".to_string(), serde_json::Value::Null, vec!["eventCountsByNetwork"]),
        (r#"eventFrequencySeries(filter: {start: "1970-01-01T00:00:00Z", end: "1970-01-01T05:33:20Z"}, slotSize: 20000)"#.to_string(), serde_json::Value::Null, vec!["eventFrequencySeries"]),
        // No customer has the channel, so no event fills the page before the damaged record.
        ("eventList(filter: {channels: [1]}) { totalCount }".to_string(), serde_json::Value::Null, vec!["eventList"]),
        (r#"detectionSessionKeys(start: "1970-01-01T00:00:00Z", end: "1970-01-01T05:33:20Z", sensors: ["sensor1"]) { arrivedUntil }"#.to_string(), serde_json::Value::Null, vec!["detectionSessionKeys"]),
        // The period holds no damaged record, but the arrivals to leave out do.
        (r#"detectionSessionKeys(start: "1970-01-01T00:00:00Z", end: "1970-01-01T00:00:01Z", sensors: ["sensor1"], arrivedUntil: "1970-01-01T00:00:00Z") { arrivedUntil }"#.to_string(), serde_json::Value::Null, vec!["detectionSessionKeys"]),
    ];
    for (query, data, path) in cases {
        let response = schema
            .execute_as_system_admin(&format!("{{ {query} }}"))
            .await;
        assert_eq!(response.data.into_json().unwrap(), data, "{query}");
        assert_eq!(response.errors.len(), 1, "{query}: {:?}", response.errors);
        let error = response.errors.first().unwrap();
        assert_eq!(error.message, "failed to read events", "{query}");
        assert_eq!(
            serde_json::to_value(&error.path).unwrap(),
            serde_json::json!(path),
            "{query}"
        );
        if let Some(source) = &error.source {
            if let Some(source) = source.downcast_ref::<anyhow::Error>() {
                assert_eq!(source.chain().count(), 1);
                assert_eq!(format!("{source:#}"), "failed to read events");
            } else {
                assert_eq!(
                    source.downcast_ref::<String>().unwrap(),
                    "failed to read events"
                );
            }
        }
    }

    // An independently resolved sibling can still read an unaffected range.
    let response = schema
        .execute_as_system_admin(&format!(
            "{{ eventList(filter: {{}}) {{ totalCount }} event(id: \"{}\") {{ __typename }} }}",
            keys[0]
        ))
        .await;
    assert_eq!(response.errors.len(), 1);
    assert!(!response.data.into_json().unwrap()["event"].is_null());

    // `detectionEventsByArrival` reads the record of every row it scans,
    // the damaged one included, even for a customer with no sensors.
    let mut after = String::new();
    let error = loop {
        let response = schema
            .execute_as_system_admin(&format!(
                "{{ detectionEventsByArrival(customerId: \"1\"{after}) {{ cursor hasMore }} }}"
            ))
            .await;
        if let Some(error) = response.errors.first() {
            assert_eq!(response.data.into_json().unwrap(), serde_json::Value::Null);
            break error.clone();
        }
        let data = response.data.into_json().unwrap();
        let page = &data["detectionEventsByArrival"];
        assert_eq!(page["hasMore"], serde_json::json!(true), "{data}");
        after = format!(", after: \"{}\"", page["cursor"].as_str().unwrap());
    };
    assert_eq!(error.message, "failed to read events");
    assert_eq!(
        serde_json::to_value(&error.path).unwrap(),
        serde_json::json!(["detectionEventsByArrival"])
    );
}

/// Selects the query of a DNS raw event body.
const DNS_QUERY: &str = "target { ... on RawEventTarget { body { ... on DnsBody { query } } } }";

/// Selects the originator address of a DNS raw event body.
const DNS_ORIG_ADDR: &str =
    "target { ... on RawEventTarget { body { ... on DnsBody { origAddr } } } }";

/// The `Event.sensor` of events emitted by the test node whose hostname is
/// `sensor1`.
const SENSOR1_EVENT_SENSOR: &str = "piglet.sensor1";

/// Creates an event message at `timestamp` emitted by the `sensor1` test
/// node.
fn sensor1_event_at(timestamp: Timestamp, src: u32, dst: u32) -> DetectionEvent {
    event_message_with_category(
        timestamp,
        src,
        dst,
        Some(EventCategory::CommandAndControl),
        SENSOR1_EVENT_SENSOR,
    )
}

async fn connection_page(schema: &TestSchema, field: &str, arguments: &str) -> serde_json::Value {
    let output = schema
        .execute_as_system_admin(&format!(
            r"{{ {field}({arguments}) {{
                edges {{ cursor node {{
                    ... on DetectionEvent {{ time triageScores {{ policyId }} }}
                }} }}
                pageInfo {{ hasNextPage hasPreviousPage }}
                totalCount
            }} }}"
        ))
        .await;
    assert!(output.errors.is_empty(), "{:?}", output.errors);
    output.data.into_json().expect("valid GraphQL JSON")[field].clone()
}

/// Creates an event message at `timestamp` with the given sensor and
/// destination `IPv4` addresses.
fn event_message_at(timestamp: Timestamp, src: u32, dst: u32) -> DetectionEvent {
    event_message_at_timestamp(
        timestamp,
        src,
        dst,
        Some(EventCategory::CommandAndControl),
        "sensor1",
    )
}

fn event_message_with_category(
    timestamp: Timestamp,
    src: u32,
    dst: u32,
    category: Option<EventCategory>,
    sensor: &str,
) -> DetectionEvent {
    event_message_at_timestamp(timestamp, src, dst, category, sensor)
}

fn event_message_at_timestamp(
    timestamp: Timestamp,
    src: u32,
    dst: u32,
    category: Option<EventCategory>,
    sensor: &str,
) -> DetectionEvent {
    dns_event(
        timestamp,
        Ipv4Addr::from(src).into(),
        Ipv4Addr::from(dst).into(),
        category,
        sensor,
    )
}

/// Returns the UTC time of the given date and time of day.
pub(super) fn utc_micro(
    year: i16,
    month: i8,
    day: i8,
    hour: i8,
    minute: i8,
    second: i8,
    microsecond: i32,
) -> Timestamp {
    jiff::tz::Offset::UTC
        .to_timestamp(jiff::civil::date(year, month, day).at(
            hour,
            minute,
            second,
            microsecond * 1_000,
        ))
        .expect("a test time is representable")
}

#[tokio::test]
async fn event_timestamps_preserve_rfc3339_io_and_datetime_schema() {
    let schema = TestSchema::new().await;
    let cases = [
        (-1, "1969-12-31T23:59:59.999999999Z"),
        (0, "1970-01-01T00:00:00Z"),
        (1_123_456_789, "1970-01-01T00:00:01.123456789Z"),
        (i64::MIN, "1677-09-21T00:12:43.145224192Z"),
        (i64::MAX, "2262-04-11T23:47:16.854775807Z"),
    ];

    for (nanos, expected) in cases {
        let timestamp = Timestamp::from_nanosecond(i128::from(nanos))
            .expect("i64 nanoseconds must fit in jiff");
        assert_eq!(timestamp.to_string(), expected);

        let key = {
            let store = schema.store();
            store
                .events()
                .put_event(&event_message_at_timestamp(
                    timestamp,
                    1,
                    2,
                    Some(EventCategory::CommandAndControl),
                    "sensor1",
                ))
                .expect("event timestamp must be stored")
        };
        let output = schema
            .execute_as_system_admin(&format!(
                "{{ event(id: \"{key}\") {{ ... on DetectionEvent {{ time }} }} }}"
            ))
            .await;
        assert!(output.errors.is_empty(), "{:?}", output.errors);
        assert_eq!(
            output.data.to_string(),
            format!(r#"{{event: {{time: "{expected}"}}}}"#)
        );

        let input = schema
            .execute_as_system_admin(&format!(
                "{{ eventList(filter: {{ start: \"{expected}\", end: \"{expected}\" }}, first: 1) {{ totalCount }} }}"
            ))
            .await;
        assert!(input.errors.is_empty(), "{:?}", input.errors);
        assert_eq!(input.data.to_string(), r#"{eventList: {totalCount: "0"}}"#);
    }

    let compatible_offset = schema
        .execute_as_system_admin(
            r#"{ eventList(filter: { start: "1970-01-01T00:00:00+00:00", end: "1970-01-01T00:00:00+00:00" }, first: 1) { totalCount } }"#,
        )
        .await;
    assert!(
        compatible_offset.errors.is_empty(),
        "{:?}",
        compatible_offset.errors
    );
    assert_eq!(
        compatible_offset.data.to_string(),
        r#"{eventList: {totalCount: "0"}}"#
    );

    let out_of_range = schema
        .execute_as_system_admin(
            r#"{ eventList(filter: { start: "2262-04-11T23:47:16.854775808Z" }, first: 1) { totalCount } }"#,
        )
        .await;
    assert_eq!(out_of_range.errors.len(), 1);
    assert!(
        out_of_range.errors[0]
            .message
            .contains("outside the supported nanosecond range")
    );

    let introspection = schema
        .execute_as_system_admin(
            r#"{ __type(name: "EventListFilterInput") {
                inputFields { name type { kind name ofType { kind name } } }
            } }"#,
        )
        .await;
    assert!(
        introspection.errors.is_empty(),
        "{:?}",
        introspection.errors
    );
    let data = introspection.data.to_string();
    assert!(data.contains(r#"name: "start""#));
    assert!(data.contains(r#"kind: SCALAR, name: "DateTime""#));
}

#[tokio::test]
async fn empty_time_range_does_not_skip_filter_validation() {
    let schema = TestSchema::new().await;
    let queries = [
        r#"{
            eventList(
                filter: {
                    start: "2026-01-01T00:00:00Z"
                    end: "2026-01-01T00:00:00Z"
                    source: "invalid"
                }
                first: 1
            ) { edges { cursor } }
        }"#,
        r#"{
            eventCountsByCategory(
                filter: {
                    start: "2026-01-01T00:00:00Z"
                    end: "2026-01-01T00:00:00Z"
                    source: "invalid"
                }
                first: 1
            ) { counts }
        }"#,
        r#"{
            eventCountsByNetwork(
                filter: {
                    start: "2026-01-01T00:00:00Z"
                    end: "2026-01-01T00:00:00Z"
                    source: "invalid"
                }
                first: 1
            ) { counts }
        }"#,
        r#"{
            eventFrequencySeries(
                filter: {
                    start: "2026-01-01T00:00:00Z"
                    end: "2026-01-01T00:00:00Z"
                    source: "invalid"
                }
                slotSize: 1
            )
        }"#,
    ];

    for query in queries {
        let output = schema.execute_as_system_admin(query).await;
        assert_eq!(output.errors.len(), 1, "query: {query}");
        assert_eq!(output.errors[0].message, "invalid source IP address");
    }
}

#[test]
fn event_end_boundaries_are_exclusive() {
    let epoch = Timestamp::UNIX_EPOCH;
    let negative = Timestamp::from_nanosecond(-1).expect("valid timestamp");
    let positive = Timestamp::from_nanosecond(1).expect("valid timestamp");
    let minimum =
        Timestamp::from_nanosecond(i128::from(i64::MIN)).expect("i64 nanoseconds must fit in jiff");

    assert_eq!(super::latest(Some(epoch)).unwrap(), -1);
    assert_eq!(super::latest(Some(minimum)).unwrap(), i128::MIN);
    assert_eq!(super::latest(None).unwrap(), i128::MAX);
    assert_eq!(
        super::latest(Some(negative)).unwrap(),
        -((1_i128 << 64) + 1)
    );
    assert_eq!(super::latest(Some(positive)).unwrap(), (1_i128 << 64) - 1);
}

#[test]
fn event_cursor_bounds_cover_the_signed_key_range() {
    assert_eq!(super::earliest(None).unwrap(), i128::MIN);
    assert_eq!(super::earliest_after("-1").unwrap(), Some(0));
    assert_eq!(super::earliest_after(&i128::MAX.to_string()).unwrap(), None);
    assert_eq!(super::latest_before("1").unwrap(), Some(0));
    assert_eq!(super::latest_before("0").unwrap(), Some(-1));
    assert_eq!(super::latest_before(&i128::MIN.to_string()).unwrap(), None);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unbounded_event_list_paginates_across_the_unix_epoch() {
    let schema = TestSchema::new().await;
    let before_epoch = Timestamp::from_nanosecond(-1).expect("valid timestamp");
    let epoch = Timestamp::UNIX_EPOCH;
    let after_epoch = Timestamp::from_nanosecond(1).expect("valid timestamp");
    let store = schema.store();
    let events = store.events();
    let mut keys = Vec::new();
    for (timestamp, source, destination) in [
        (before_epoch, 1, 2),
        (before_epoch, 7, 8),
        (epoch, 3, 4),
        (epoch, 9, 10),
        (after_epoch, 5, 6),
        (after_epoch, 11, 12),
    ] {
        keys.push(
            events
                .put_event(&event_message_at_timestamp(
                    timestamp,
                    source,
                    destination,
                    Some(EventCategory::CommandAndControl),
                    "sensor1",
                ))
                .expect("event timestamp must be stored"),
        );
    }
    drop(store);

    keys.sort_unstable();
    let expected: Vec<String> = keys.iter().map(ToString::to_string).collect();
    let mut after = None;
    let mut forward = Vec::new();
    for (index, expected_cursor) in expected.iter().enumerate() {
        let cursor_argument = after
            .as_ref()
            .map_or_else(String::new, |cursor| format!(r#", after: "{cursor}""#));
        let page = connection_page(
            &schema,
            "eventList",
            &format!("filter: {{}}, first: 1{cursor_argument}"),
        )
        .await;
        assert_eq!(page["totalCount"], "6");
        assert_eq!(page["pageInfo"]["hasNextPage"], index < expected.len() - 1);
        assert_eq!(page["pageInfo"]["hasPreviousPage"], false);
        let cursor = page["edges"][0]["cursor"]
            .as_str()
            .expect("page must contain a cursor")
            .to_string();
        assert_eq!(&cursor, expected_cursor);
        forward.push(cursor.clone());
        after = Some(cursor);
    }
    assert_eq!(forward, expected);

    let mut before = None;
    let mut backward = Vec::new();
    for (index, expected_cursor) in expected.iter().rev().enumerate() {
        let cursor_argument = before
            .as_ref()
            .map_or_else(String::new, |cursor| format!(r#", before: "{cursor}""#));
        let page = connection_page(
            &schema,
            "eventList",
            &format!("filter: {{}}, last: 1{cursor_argument}"),
        )
        .await;
        assert_eq!(page["totalCount"], "6");
        assert_eq!(page["pageInfo"]["hasNextPage"], false);
        assert_eq!(
            page["pageInfo"]["hasPreviousPage"],
            index < expected.len() - 1
        );
        let cursor = page["edges"][0]["cursor"]
            .as_str()
            .expect("page must contain a cursor")
            .to_string();
        assert_eq!(&cursor, expected_cursor);
        backward.push(cursor.clone());
        before = Some(cursor);
    }
    backward.reverse();
    assert_eq!(backward, expected);

    for (arguments, field, total_count) in [
        (
            format!(r#"filter: {{}}, after: "{}", first: 1"#, i128::MAX),
            "eventList",
            "6",
        ),
        (
            format!(r#"filter: {{}}, before: "{}", last: 1"#, i128::MIN),
            "eventList",
            "6",
        ),
    ] {
        let page = connection_page(&schema, field, &arguments).await;
        assert_eq!(page["edges"], serde_json::json!([]));
        assert_eq!(page["totalCount"], total_count);
        assert_eq!(page["pageInfo"]["hasNextPage"], false);
        assert_eq!(page["pageInfo"]["hasPreviousPage"], false);
    }

    let page = connection_page(&schema, "eventList", r#"filter: {}, before: "0", last: 1"#).await;
    assert_eq!(page["edges"][0]["cursor"], expected[1]);
    assert_eq!(page["totalCount"], "6");

    let range = format!(r#"{{ start: "{epoch}", end: "{after_epoch}" }}"#);
    for (cursor, argument, expected_cursors) in [
        (&expected[1], "after", vec![&expected[2], &expected[3]]),
        (&expected[4], "after", vec![]),
        (&expected[2], "before", vec![]),
        (&expected[5], "before", vec![&expected[2], &expected[3]]),
    ] {
        let page = connection_page(
            &schema,
            "eventList",
            &format!(r#"filter: {range}, {argument}: "{cursor}", first: 10"#),
        )
        .await;
        let cursors = page["edges"]
            .as_array()
            .expect("connection edges must be an array")
            .iter()
            .map(|edge| {
                edge["cursor"]
                    .as_str()
                    .expect("edge cursor must be a string")
            })
            .collect::<Vec<_>>();
        assert_eq!(cursors, expected_cursors);
        assert_eq!(page["totalCount"], "2");
    }
}

#[tokio::test]
async fn minimum_end_is_an_empty_event_range() {
    let schema = TestSchema::new().await;
    let minimum =
        Timestamp::from_nanosecond(i128::from(i64::MIN)).expect("i64 nanoseconds must fit in jiff");
    let before_epoch = Timestamp::from_nanosecond(-1).expect("valid timestamp");
    let store = schema.store();
    let events = store.events();
    let minimum_key = events
        .put_event(&event_message_at_timestamp(
            minimum,
            1,
            2,
            Some(EventCategory::CommandAndControl),
            "sensor1",
        ))
        .expect("event timestamp must be stored");
    // The key holds the time in its upper 64 bits, then the detection model.
    assert_eq!(minimum_key >> 64, i128::from(i64::MIN));
    let before_epoch_key = events
        .put_event(&event_message_at_timestamp(
            before_epoch,
            1,
            2,
            Some(EventCategory::CommandAndControl),
            "sensor1",
        ))
        .expect("event timestamp must be stored");
    assert_eq!(before_epoch_key >> 64, -1);
    drop(store);

    let output = schema
        .execute_as_system_admin(&format!(
            r#"{{
                eventList(filter: {{ end: "{minimum}" }}) {{ edges {{ cursor }} totalCount }}
                eventCountsByCategory(filter: {{ end: "{minimum}" }}, first: 10) {{ counts }}
                eventFrequencySeries(filter: {{ start: "{minimum}", end: "{minimum}" }}, slotSize: 1)
                beforeMinimum: eventList(
                    filter: {{}}
                    before: "{}"
                    last: 10
                ) {{ edges {{ cursor }} totalCount }}
            }}"#,
            i128::MIN
        ))
        .await;
    assert!(output.errors.is_empty(), "{:?}", output.errors);
    assert_eq!(
        output.data.to_string(),
        r#"{eventList: {edges: [], totalCount: "0"}, eventCountsByCategory: {counts: []}, eventFrequencySeries: [], beforeMinimum: {edges: [], totalCount: "2"}}"#
    );

    let epoch_output = schema
        .execute_as_system_admin(&format!(
            r#"{{ eventList(filter: {{ start: "{before_epoch}", end: "1970-01-01T00:00:00Z" }}) {{ edges {{ cursor }} totalCount }} }}"#
        ))
        .await;
    assert!(epoch_output.errors.is_empty(), "{:?}", epoch_output.errors);
    assert_eq!(
        epoch_output.data.to_string(),
        format!(r#"{{eventList: {{edges: [{{cursor: "{before_epoch_key}"}}], totalCount: "1"}}}}"#)
    );
}

#[tokio::test]
async fn negative_end_is_exclusive_across_event_queries() {
    let schema = inline_policy_schema().await;
    let start = Timestamp::from_nanosecond(-2).expect("valid timestamp");
    let end = Timestamp::from_nanosecond(-1).expect("valid timestamp");
    let store = schema.store();
    let events = store.events();
    events
        .put_event(&event_message_at_timestamp(
            start,
            1,
            2,
            Some(EventCategory::CommandAndControl),
            INLINE_POLICY_SENSOR,
        ))
        .expect("event at start must be stored");
    events
        .put_event(&event_message_at_timestamp(
            end,
            1,
            2,
            Some(EventCategory::CommandAndControl),
            INLINE_POLICY_SENSOR,
        ))
        .expect("event at end must be stored");
    drop(store);

    let network = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNetwork(
                    name: "negative-time-range"
                    description: ""
                    networks: { hosts: ["0.0.0.2"], networks: [], ranges: [] }
                )
            }"#,
        )
        .await;
    assert!(network.errors.is_empty(), "{:?}", network.errors);

    let output = schema
        .execute_as_system_admin(&format!(
            r#"{{
                eventList(filter: {{ start: "{start}", end: "{end}" }}) {{
                    edges {{ node {{ time }} }}
                }}
                detectionEventsByArrival(
                    customerId: "1"
                    policies: [{{
                        id: 0
                        packetAttr: []
                        score: [{{
                            threatCategory: COMMAND_AND_CONTROL
                            detectionModel: DNS_COVERT_CHANNEL
                            score: 0.0
                            weight: 1.0
                        }}]
                        response: [{{ minimumScore: 0.5, kind: MANUAL }}]
                    }}]
                    first: 1
                ) {{
                    events {{ time triageScores {{ policyId }} }}
                }}
                eventCountsByCategory(
                    filter: {{ start: "{start}", end: "{end}" }}
                    first: 10
                ) {{ counts }}
                eventCountsByNetwork(
                    filter: {{ start: "{start}", end: "{end}" }}
                    first: 10
                ) {{ values counts }}
                eventFrequencySeries(
                    filter: {{ start: "{start}", end: "{end}" }}
                    slotSize: 1
                )
            }}"#
        ))
        .await;
    assert!(output.errors.is_empty(), "{:?}", output.errors);
    assert_eq!(
        output.data.to_string(),
        r#"{eventList: {edges: [{node: {time: "1969-12-31T23:59:59.999999998Z"}}]}, detectionEventsByArrival: {events: [{time: "1969-12-31T23:59:59.999999998Z", triageScores: [{policyId: "0"}]}]}, eventCountsByCategory: {counts: [1]}, eventCountsByNetwork: {values: ["0"], counts: [1]}, eventFrequencySeries: [1]}"#
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn grouped_event_queries_cross_the_unix_epoch() {
    let schema = inline_policy_schema().await;
    let start = Timestamp::from_nanosecond(-2_000_000_000).unwrap();
    let epoch = Timestamp::UNIX_EPOCH;
    let positive = Timestamp::from_nanosecond(2_000_000_000).unwrap();
    let end = Timestamp::from_nanosecond(4_000_000_000).unwrap();
    let store = schema.store();
    let events = store.events();
    for (time, detail, category, source) in [
        (
            start,
            Detail::DnsCovertChannel,
            EventCategory::CommandAndControl,
            1,
        ),
        (
            epoch,
            Detail::LockyRansomware,
            EventCategory::CommandAndControl,
            3,
        ),
        (
            positive,
            Detail::DnsCovertChannel,
            EventCategory::InitialAccess,
            5,
        ),
        (
            end,
            Detail::DnsCovertChannel,
            EventCategory::InitialAccess,
            7,
        ),
    ] {
        let mut message =
            event_message_at_timestamp(time, source, 2, Some(category), INLINE_POLICY_SENSOR);
        message.detection_model = detail.detection_model();
        message.detail = detail;
        events.put_event(&message).expect("event must be stored");
    }
    drop(store);

    let network = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNetwork(
                    name: "cross-epoch"
                    description: ""
                    networks: { hosts: ["0.0.0.2"], networks: [], ranges: [] }
                )
            }"#,
        )
        .await;
    assert!(network.errors.is_empty(), "{:?}", network.errors);

    let output = schema
        .execute_as_system_admin(&format!(
            r#"{{
                detectionEventsByArrival(
                    customerId: "1"
                    policies: [{{
                        id: 0
                        packetAttr: []
                        score: [
                            {{
                                threatCategory: COMMAND_AND_CONTROL
                                detectionModel: DNS_COVERT_CHANNEL
                                score: 0.0
                                weight: 0.9
                            }}
                            {{
                                threatCategory: COMMAND_AND_CONTROL
                                detectionModel: LOCKY_RANSOMWARE
                                score: 0.0
                                weight: 0.9
                            }}
                            {{
                                threatCategory: INITIAL_ACCESS
                                detectionModel: DNS_COVERT_CHANNEL
                                score: 0.0
                                weight: 0.5
                            }}
                        ]
                        response: [{{ minimumScore: 0.3, kind: MANUAL }}]
                    }}]
                    first: 3
                ) {{
                    events {{ detectionModel time triageScores {{ score }} }}
                }}
                eventCountsByCategory(
                    filter: {{ start: "{start}", end: "{end}" }}
                    first: 10
                ) {{ counts }}
                eventCountsByNetwork(
                    filter: {{ start: "{start}", end: "{end}" }}
                    first: 10
                ) {{ values counts }}
                eventFrequencySeries(
                    filter: {{ start: "{start}", end: "{end}" }}
                    slotSize: 1
                )
            }}"#
        ))
        .await;
    assert!(output.errors.is_empty(), "{:?}", output.errors);
    let data = output.data.into_json().expect("valid GraphQL JSON");
    let triage = data["detectionEventsByArrival"]["events"]
        .as_array()
        .expect("arrival events must be an array");
    assert_eq!(triage.len(), 3);
    assert!(triage.iter().all(|node| !node["triageScores"].is_null()));
    assert_eq!(triage[0]["detectionModel"], "DNS_COVERT_CHANNEL");
    assert_eq!(triage[0]["time"], start.to_string());
    assert_eq!(triage[1]["detectionModel"], "LOCKY_RANSOMWARE");
    assert_eq!(triage[1]["time"], epoch.to_string());
    assert_eq!(triage[2]["detectionModel"], "DNS_COVERT_CHANNEL");
    assert_eq!(triage[2]["time"], positive.to_string());
    assert_eq!(
        triage[0]["triageScores"][0]["score"],
        triage[1]["triageScores"][0]["score"]
    );
    assert!(
        triage[1]["triageScores"][0]["score"].as_f64().unwrap()
            > triage[2]["triageScores"][0]["score"].as_f64().unwrap()
    );
    assert_eq!(
        data["eventCountsByCategory"]["counts"],
        serde_json::json!([2, 1])
    );
    assert_eq!(
        data["eventCountsByNetwork"]["values"],
        serde_json::json!(["0"])
    );
    assert_eq!(
        data["eventCountsByNetwork"]["counts"],
        serde_json::json!([3])
    );
    assert_eq!(
        data["eventFrequencySeries"],
        serde_json::json!([1, 0, 1, 0, 1, 0])
    );
}

const IP2LOCATION_HEADER_LEN: usize = 35;
const IP2LOCATION_ROW_LEN: usize = 8;

fn write_fixture_u32(bytes: &mut [u8], offset: usize, value: u32) {
    let end = offset
        .checked_add(size_of::<u32>())
        .expect("fixture offset must fit in usize");
    bytes
        .get_mut(offset..end)
        .expect("fixture offset must be within the buffer")
        .copy_from_slice(&value.to_le_bytes());
}

fn append_fixture_country(bytes: &mut Vec<u8>, code: [u8; 2], name: &str) -> u32 {
    let pointer = u32::try_from(bytes.len()).expect("test fixture must fit in u32");
    bytes.push(u8::try_from(code.len()).expect("country code length must fit in u8"));
    bytes.extend_from_slice(&code);
    bytes.push(u8::try_from(name.len()).expect("country name length must fit in u8"));
    bytes.extend_from_slice(name.as_bytes());
    pointer
}

fn write_fixture_row(bytes: &mut [u8], row: usize, ip_from: Ipv4Addr, country_pointer: u32) {
    let offset = IP2LOCATION_HEADER_LEN + row * IP2LOCATION_ROW_LEN;
    write_fixture_u32(bytes, offset, u32::from(ip_from));
    write_fixture_u32(bytes, offset + size_of::<u32>(), country_pointer);
}

/// Creates a minimal DB1 file mapping `1.0.0.0/8` to US and
/// `2.0.0.0/8` to KR for deterministic ingestion-time country resolution.
pub(super) fn event_country_locator() -> (tempfile::TempDir, Arc<ip2location::DB>) {
    let locator_dir = tempfile::tempdir().unwrap();
    let locator_path = locator_dir.path().join("event-countries.bin");

    // DB1 has a 35-byte header, two 8-byte data rows, and one boundary row.
    let mut bytes = vec![
        1, 2, 26, 8, 27, // DB type, columns, and creation date.
        1, 0, 0, 0, // Last searchable IPv4 row index.
        36, 0, 0, 0, // One-based IPv4 row address.
        0, 0, 0, 0, // IPv6 row count.
        0, 0, 0, 0, // IPv6 row address.
        0, 0, 0, 0, // IPv4 index address.
        0, 0, 0, 0, // IPv6 index address.
        1, 0, // Product and license codes.
        0, 0, 0, 0, // Database size, populated below.
    ];
    bytes.resize(IP2LOCATION_HEADER_LEN + 3 * IP2LOCATION_ROW_LEN, 0);

    let us_pointer = append_fixture_country(&mut bytes, *b"US", "United States");
    let kr_pointer = append_fixture_country(&mut bytes, *b"KR", "South Korea");
    write_fixture_row(&mut bytes, 0, Ipv4Addr::new(1, 0, 0, 0), us_pointer);
    write_fixture_row(&mut bytes, 1, Ipv4Addr::new(2, 0, 0, 0), kr_pointer);
    write_fixture_row(&mut bytes, 2, Ipv4Addr::new(3, 0, 0, 0), 0);
    let database_size = u32::try_from(bytes.len()).expect("test fixture must fit in u32");
    write_fixture_u32(&mut bytes, 31, database_size);

    std::fs::write(&locator_path, bytes).unwrap();
    let locator = ip2location::DB::from_file(locator_path).unwrap();
    (locator_dir, Arc::new(locator))
}

/// Creates a schema with one US-to-KR event and one KR-only event while
/// keeping the ingestion-time country locator out of the GraphQL context.
pub(super) async fn schema_with_country_filter_events(
    us_event_time: Timestamp,
    kr_event_time: Timestamp,
) -> (tempfile::TempDir, TestSchema) {
    let (locator_dir, locator) = event_country_locator();
    let schema = TestSchema::new_with_event_country_locator(locator).await;
    let store = schema.store();
    let db = store.events();
    db.put_event(&event_message_at(
        us_event_time,
        u32::from(Ipv4Addr::new(1, 0, 0, 1)),
        u32::from(Ipv4Addr::new(2, 0, 0, 1)),
    ))
    .unwrap();
    db.put_event(&event_message_at(
        kr_event_time,
        u32::from(Ipv4Addr::new(2, 0, 0, 2)),
        u32::from(Ipv4Addr::new(2, 0, 0, 3)),
    ))
    .unwrap();
    drop(store);
    (locator_dir, schema)
}

#[test]
fn country_code_converts_stored_bytes() {
    assert_eq!(super::detection::country_code(b"KR"), "KR");
    assert_eq!(super::detection::country_code(b"ZZ"), "ZZ");
    assert_eq!(super::detection::country_code(b"XX"), "XX");
    assert_eq!(super::detection::country_code(&[0xff, b'X']), "ZZ");
}

#[tokio::test]
async fn event_lookup_by_id_returns_matching_event() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let db = store.events();
    let ts = utc_micro(2018, 1, 26, 18, 30, 9, 453_829);
    let key = db.put_event(&event_message_at(ts, 1, 2)).unwrap();
    drop(store);

    let query = format!("{{ event(id: \"{key}\") {{ id time {DNS_QUERY} }} }}");
    let res = schema.execute_as_system_admin(&query).await;
    assert_eq!(
        res.data.to_string(),
        format!(
            r#"{{event: {{id: "{key}", time: "2018-01-26T18:30:09.453829Z", target: {{body: {{query: "domain"}}}}}}}}"#
        )
    );
}

mod dns_body {
    use review_protocol::types::{RawEventBody, RawEventKind, raw_event};
    use serde_json::{Value, json};

    use super::*;
    use crate::graphql::event_test_support::{dns_body, raw_event};

    async fn query(body: raw_event::Dns) -> Value {
        let schema = TestSchema::new().await;
        let event = raw_event(
            Timestamp::from_second(1_700_000_000).unwrap(),
            "dns",
            RawEventKind::Dns,
            RawEventBody::Dns(body),
            Detail::DnsCovertChannel,
        );
        let key = schema.store().events().put_event(&event).unwrap();
        let response = schema
            .execute_as_system_admin(&format!(
                r#"{{ event(id: "{key}") {{ target {{ ... on RawEventTarget {{ body {{
                    ... on DnsBody {{
                        origAddr origPort respAddr respPort proto startTime duration
                        origPkts respPkts origL2Bytes respL2Bytes query transId rtt
                        qclass qtype rcode aaFlag tcFlag rdFlag raFlag adFlag cdFlag
                        answers {{ name rtype class ttl data }}
                        authorities {{ name rtype class ttl data }}
                        additionals {{ name rtype class ttl data }}
                        edns {{ udpPayloadSize extendedRcode version dnssecOk options {{ code data }} }}
                    }}
                }} }} }} }} }}"#
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        response.data.into_json().unwrap()["event"]["target"]["body"].take()
    }

    fn empty_body() -> raw_event::Dns {
        dns_body("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap())
    }

    #[tokio::test]
    async fn empty_sections_and_absent_edns_preserve_other_fields() {
        assert_eq!(
            query(empty_body()).await,
            json!({
                "origAddr": "192.0.2.1", "origPort": 10000,
                "respAddr": "192.0.2.2", "respPort": 53, "proto": 17,
                "startTime": "0", "duration": "0", "origPkts": "0", "respPkts": "0",
                "origL2Bytes": "0", "respL2Bytes": "0", "query": "domain", "transId": 0,
                "rtt": "0", "qclass": 0, "qtype": 0, "rcode": 0,
                "aaFlag": false, "tcFlag": false, "rdFlag": false, "raFlag": false,
                "adFlag": false, "cdFlag": false,
                "answers": [], "authorities": [], "additionals": [], "edns": null,
            })
        );
    }

    fn records(records: &[raw_event::DnsResourceRecord]) -> Vec<Value> {
        records
            .iter()
            .map(|record| {
                json!({
                    "name": record.name, "rtype": record.rtype, "class": record.class,
                    "ttl": record.ttl.to_string(), "data": record.data.to_string(),
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn structured_sections_flags_and_edns_use_protocol_display() {
        use raw_event::DnsRecordData;

        let mut body = empty_body();
        let values = [
            (1, DnsRecordData::Address("192.0.2.5".parse().unwrap())),
            (28, DnsRecordData::Address("2001:db8::5".parse().unwrap())),
            (5, DnsRecordData::Name("alias.example".into())),
            (
                15,
                DnsRecordData::Mx {
                    preference: 10,
                    exchange: "mail.example".into(),
                },
            ),
            (
                33,
                DnsRecordData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: "service.example".into(),
                },
            ),
            (
                16,
                DnsRecordData::Txt(vec![b"first".to_vec(), vec![0xff, b'"', b'\\']]),
            ),
            (
                6,
                DnsRecordData::Soa {
                    mname: "ns.example".into(),
                    rname: "hostmaster.example".into(),
                    serial: u32::MAX,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 60,
                },
            ),
            (65535, DnsRecordData::Raw(vec![0, 10, 128, 255])),
            (65000, DnsRecordData::Text("imported value".into())),
        ];
        for (index, (rtype, data)) in values.into_iter().enumerate() {
            let record = raw_event::DnsResourceRecord {
                name: format!("record-{index}.example"),
                rtype,
                class: 0x8001,
                ttl: u32::MAX,
                data,
            };
            match index {
                0..=3 => body.answers.push(record),
                4..=6 => body.authorities.push(record),
                _ => body.additionals.push(record),
            }
        }
        body.ad_flag = true;
        body.cd_flag = true;
        body.edns = Some(raw_event::DnsEdns {
            udp_payload_size: 4096,
            extended_rcode: 255,
            version: 1,
            dnssec_ok: true,
            options: vec![
                raw_event::DnsEdnsOption {
                    code: 65001,
                    data: vec![0, 127, 128, 255],
                },
                raw_event::DnsEdnsOption {
                    code: 12,
                    data: vec![],
                },
            ],
        });
        let answers = records(&body.answers);
        let authorities = records(&body.authorities);
        let additionals = records(&body.additionals);
        let answer_texts = body.answer_texts();
        let result = query(body).await;
        assert_eq!(result["answers"], json!(answers));
        assert_eq!(result["authorities"], json!(authorities));
        assert_eq!(result["additionals"], json!(additionals));
        assert_eq!(
            result["answers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|record| record["data"].as_str().unwrap())
                .collect::<Vec<_>>(),
            answer_texts,
        );
        assert_eq!(result["adFlag"], true);
        assert_eq!(result["cdFlag"], true);
        assert_eq!(result["answers"][0]["ttl"], "4294967295");
        assert_eq!(
            result["edns"],
            json!({
                "udpPayloadSize": 4096, "extendedRcode": 255, "version": 1, "dnssecOk": true,
                "options": [{"code": 65001, "data": [0, 127, 128, 255]}, {"code": 12, "data": []}],
            })
        );
    }
}

#[tokio::test]
async fn single_endpoint_event_countries_use_stored_codes_without_locator() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let db = store.events();
    let ts = utc_micro(2026, 1, 1, 0, 0, 0, 0);
    let key = db.put_event(&event_message_at(ts, 1, 2)).unwrap();
    drop(store);

    let query = format!(
        "{{ event(id: \"{key}\") {{ \
            endpointCountries {{ ip country }} \
        }} }}"
    );
    let res = schema.execute_as_system_admin(&query).await;

    assert_eq!(
        res.data.to_string(),
        r#"{event: {endpointCountries: [{ip: "0.0.0.1", country: "XX"}, {ip: "0.0.0.2", country: "XX"}]}}"#
    );
}

#[tokio::test]
async fn event_country_filter_uses_stored_endpoint_codes_without_locator() {
    let (_locator_dir, locator) = event_country_locator();
    let schema = TestSchema::new_with_event_country_locator(locator).await;
    let store = schema.store();
    let db = store.events();
    let ts = utc_micro(2026, 1, 1, 0, 0, 0, 0);
    db.put_event(&event_message_at(
        ts,
        u32::from(Ipv4Addr::new(1, 0, 0, 1)),
        u32::from(Ipv4Addr::new(2, 0, 0, 1)),
    ))
    .unwrap();
    drop(store);

    // The schema has no IP2Location value in its request context. Both
    // endpoint filters therefore depend exclusively on the stored codes.
    let res = schema
        .execute_as_system_admin(
            r#"{
                byOrigin: eventList(filter: { countries: ["US"] }) {
                    edges { node { endpointCountries { country } } }
                    totalCount
                }
                byResponder: eventList(filter: { countries: ["KR"] }) {
                    edges { node { endpointCountries { country } } }
                    totalCount
                }
                noMatch: eventList(filter: { countries: ["JP"] }) {
                    edges { node { endpointCountries { country } } }
                    totalCount
                }
            }"#,
        )
        .await;

    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        r#"{byOrigin: {edges: [{node: {endpointCountries: [{country: "US"}, {country: "KR"}]}}], totalCount: "1"}, byResponder: {edges: [{node: {endpointCountries: [{country: "US"}, {country: "KR"}]}}], totalCount: "1"}, noMatch: {edges: [], totalCount: "0"}}"#
    );
}

#[tokio::test]
async fn country_filter_with_no_locator_selects_xx() {
    // The store is created without a locator, so the event is written with
    // the unresolved country code.
    let schema = TestSchema::new().await;
    let store = schema.store();
    let db = store.events();
    let ts = utc_micro(2026, 1, 1, 0, 0, 0, 0);
    db.put_event(&event_message_at(
        ts,
        u32::from(Ipv4Addr::new(1, 0, 0, 1)),
        u32::from(Ipv4Addr::new(2, 0, 0, 1)),
    ))
    .unwrap();
    drop(store);

    let res = schema
        .execute_as_system_admin(
            r#"{
                unfiltered: eventList(filter: {}) { totalCount }
                byUnresolved: eventList(filter: { countries: ["XX"] }) { totalCount }
                byUnknown: eventList(filter: { countries: ["ZZ"] }) { totalCount }
                byCountry: eventList(filter: { countries: ["US"] }) { totalCount }
            }"#,
        )
        .await;

    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        r#"{unfiltered: {totalCount: "1"}, byUnresolved: {totalCount: "1"}, byUnknown: {totalCount: "0"}, byCountry: {totalCount: "0"}}"#
    );
}

#[tokio::test]
async fn failed_country_lookup_stores_zz_and_filter_selects_it() {
    let (_locator_dir, locator) = event_country_locator();
    let schema = TestSchema::new_with_event_country_locator(locator).await;
    let store = schema.store();
    let db = store.events();
    let ts = utc_micro(2026, 1, 1, 0, 0, 0, 0);
    let key = db
        .put_event(&event_message_at(
            ts,
            u32::from(Ipv4Addr::new(4, 0, 0, 1)),
            u32::from(Ipv4Addr::new(5, 0, 0, 1)),
        ))
        .unwrap();
    drop(store);

    let res = schema
        .execute_as_system_admin(&format!(
            r#"{{
                event(id: "{key}") {{
                    endpointCountries {{ country }}
                }}
                byUnknown: eventList(filter: {{ countries: ["ZZ"] }}) {{ totalCount }}
                byUnresolved: eventList(filter: {{ countries: ["XX"] }}) {{ totalCount }}
                byCountry: eventList(filter: {{ countries: ["US"] }}) {{ totalCount }}
            }}"#
        ))
        .await;

    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        r#"{event: {endpointCountries: [{country: "ZZ"}, {country: "ZZ"}]}, byUnknown: {totalCount: "1"}, byUnresolved: {totalCount: "0"}, byCountry: {totalCount: "0"}}"#
    );
}

#[tokio::test]
async fn country_aggregation_placeholder_buckets_round_trip_to_filters() {
    let unresolved_schema = TestSchema::new().await;
    let (_locator_dir, locator) = event_country_locator();
    let unknown_schema = TestSchema::new_with_event_country_locator(locator).await;

    for (schema, code, address) in [
        (unresolved_schema, "XX", Ipv4Addr::new(1, 0, 0, 1)),
        (unknown_schema, "ZZ", Ipv4Addr::new(4, 0, 0, 1)),
    ] {
        let store = schema.store();
        let db = store.events();
        let ts = utc_micro(2026, 1, 1, 0, 0, 0, 0);
        for offset in 0..2 {
            db.put_event(&event_message_at(
                ts + SignedDuration::from_secs(offset),
                u32::from(address),
                u32::from(address),
            ))
            .unwrap();
        }
        drop(store);

        let aggregation = schema
            .execute_as_system_admin(
                r"{
                    eventCountsByCountry(filter: {}, first: 100) {
                        values
                        counts
                    }
                }",
            )
            .await;
        assert!(
            aggregation.errors.is_empty(),
            "unexpected errors for {code}: {:?}",
            aggregation.errors
        );
        let aggregation = aggregation.data.into_json().unwrap();
        let buckets = aggregation
            .get("eventCountsByCountry")
            .expect("country aggregation must be present");
        let values = buckets
            .get("values")
            .and_then(serde_json::Value::as_array)
            .expect("country aggregation values must be an array");
        let counts = buckets
            .get("counts")
            .and_then(serde_json::Value::as_array)
            .expect("country aggregation counts must be an array");
        let index = values
            .iter()
            .position(|value| value.as_str() == Some(code))
            .expect("placeholder aggregation bucket must be present");
        let bucket_code = values
            .get(index)
            .and_then(serde_json::Value::as_str)
            .expect("placeholder aggregation bucket must be a string");
        let count = counts
            .get(index)
            .and_then(serde_json::Value::as_u64)
            .expect("placeholder aggregation count must be an integer");

        let filtered = schema
            .execute_as_system_admin(&format!(
                r#"{{ eventList(filter: {{ countries: ["{bucket_code}"] }}) {{ totalCount }} }}"#
            ))
            .await;
        assert!(
            filtered.errors.is_empty(),
            "unexpected errors for {code}: {:?}",
            filtered.errors
        );
        let filtered = filtered.data.into_json().unwrap();
        let expected_count = count.to_string();
        assert_eq!(
            filtered
                .get("eventList")
                .and_then(|event_list| event_list.get("totalCount"))
                .and_then(serde_json::Value::as_str),
            Some(expected_count.as_str())
        );
    }
}

#[tokio::test]
async fn event_lookup_unknown_id_returns_null() {
    let schema = TestSchema::new().await;
    let res = schema
        .execute_as_system_admin("{ event(id: \"0\") { id } }")
        .await;
    assert_eq!(res.data.to_string(), r"{event: null}");
}

#[tokio::test]
async fn event_lookup_invalid_id_errors() {
    let schema = TestSchema::new().await;
    let res = schema
        .execute_as_system_admin("{ event(id: \"not-a-number\") { id } }")
        .await;
    assert_ne!(res.errors, Vec::new());
}

#[tokio::test]
async fn event_lookup_id_matches_event_list_cursor() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let db = store.events();
    let ts = utc_micro(2018, 1, 26, 18, 30, 9, 453_829);
    db.put_event(&event_message_at(ts, 1, 2)).unwrap();
    drop(store);

    let res = schema
        .execute_as_system_admin("{ eventList(filter: {}) { edges { cursor, node { id } } } }")
        .await;
    let s = res.data.to_string();
    let cursor_pos = s.find("cursor: \"").expect("cursor present");
    let cursor_start = cursor_pos + "cursor: \"".len();
    let cursor_end = cursor_start + s[cursor_start..].find('"').unwrap();
    let cursor = &s[cursor_start..cursor_end];
    let id_pos = s.find("id: \"").expect("id present");
    let id_start = id_pos + "id: \"".len();
    let id_end = id_start + s[id_start..].find('"').unwrap();
    let id = &s[id_start..id_end];
    assert_eq!(cursor, id);
}

#[tokio::test]
async fn event_lookup_respects_tenant_scope() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "sensor1",
                    customerId: 0,
                    description: "This is the sensor node",
                    hostname: "sensor1",
                    agents: [{
                        key: "sensor"
                        kind: SENSOR
                        status: ENABLED
                    }],
                    externalServices: [],
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);
    let _ = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "sensor1",
                        nameDraft: "sensor1",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "This is the sensor node",
                            hostname: "sensor1",
                        }
                        agents: [
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;

    let store = schema.store();
    let db = store.events();
    let ts = utc_micro(2018, 1, 26, 18, 30, 9, 453_829);
    let key = db.put_event_of(0, &sensor1_event_at(ts, 1, 2)).unwrap();
    drop(store);

    let query = format!("{{ event(id: \"{key}\") {{ ... on DetectionEvent {{ sensor }} }} }}");

    // Scoped user assigned to customer 0, whose event it is, can see it.
    let res = schema
        .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![0]))
        .await;
    assert_eq!(
        res.data.to_string(),
        format!(r#"{{event: {{sensor: "{SENSOR1_EVENT_SENSOR}"}}}}"#)
    );

    // Scoped user assigned to customer 1 cannot.
    let res = schema
        .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![1]))
        .await;
    assert_eq!(res.data.to_string(), r"{event: null}");
}

#[tokio::test]
async fn event_list() {
    let schema = TestSchema::new().await;
    let res = schema
        .execute_as_system_admin("{eventList(filter: {}){edges{node{time}}totalCount}}")
        .await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [], totalCount: "0"}}"#
    );

    let store = schema.store();
    let db = store.events();
    let ts1 = utc_micro(2018, 1, 26, 18, 30, 9, 453_829);
    db.put_event(&event_message_at(ts1, 1, 2)).unwrap();
    let ts2 = utc_micro(2018, 1, 27, 18, 30, 9, 453_829);
    db.put_event(&event_message_at(ts2, 3, 4)).unwrap();
    let ts3 = utc_micro(2018, 1, 28, 18, 30, 9, 453_829);
    db.put_event(&event_message_at(ts3, 5, 6)).unwrap();
    let query = format!(
        "{{ \
            eventList(filter: {{ start:\"{ts2}\", end:\"{ts3}\" }}) {{ \
                edges {{ node {{... on DetectionEvent {{ time }} }} }} \
                totalCount \
            }} \
        }}"
    );
    let res = schema.execute_as_system_admin(&query).await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [{node: {time: "2018-01-27T18:30:09.453829Z"}}], totalCount: "1"}}"#
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn filter_by_categories_and_sensors() {
    let schema = TestSchema::new().await;
    let res = schema
        .execute_as_system_admin("{eventList(filter: {}){edges{node{time}}totalCount}}")
        .await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [], totalCount: "0"}}"#
    );

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "sensor1",
                    customerId: 0,
                    description: "This is the sensor node",
                    hostname: "sensor1",
                    agents: [{
                        key: "sensor"
                        kind: SENSOR
                        status: ENABLED
                    }],
                    externalServices: [],
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);
    let _ = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "sensor1",
                        nameDraft: "sensor1",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "This is the sensor node",
                            hostname: "sensor1",
                        }
                        agents: [
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;

    let store = schema.store();
    let db = store.events();
    let ts1 = utc_micro(2018, 1, 26, 18, 30, 9, 453_829);
    db.put_event(&sensor1_event_at(ts1, 1, 2)).unwrap();
    let ts2 = utc_micro(2018, 1, 27, 18, 30, 9, 453_829);
    db.put_event(&sensor1_event_at(ts2, 3, 4)).unwrap();
    let ts3 = utc_micro(2018, 1, 28, 18, 30, 9, 453_829);
    db.put_event(&sensor1_event_at(ts3, 5, 6)).unwrap();

    let query = format!(
        "{{ \
            eventList( \
                filter: {{ \
                    start:\"{ts2}\", end:\"{ts3}\", \
                    categories: 7, \
                    sensors: [0], \
                }}, \
            ) {{ \
                edges {{ node {{... on DetectionEvent {{ time, sensor }} }} }} \
                totalCount \
            }} \
        }}"
    );
    let res = schema.execute_as_system_admin(&query).await;
    assert_eq!(
        res.data.to_string(),
        format!(
            r#"{{eventList: {{edges: [{{node: {{time: "2018-01-27T18:30:09.453829Z", sensor: "{SENSOR1_EVENT_SENSOR}"}}}}], totalCount: "1"}}}}"#
        )
    );
}

#[tokio::test]
async fn explicit_sensors_outside_scope_returns_forbidden() {
    let schema = TestSchema::new().await;

    // Insert and apply a sensor node owned by customer 0.
    let _ = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "sensor1",
                    customerId: 0,
                    description: "",
                    hostname: "sensor1",
                    agents: [{
                        key: "sensor"
                        kind: SENSOR
                        status: ENABLED
                    }],
                    externalServices: [],
                )
            }"#,
        )
        .await;
    let _ = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "sensor1",
                        nameDraft: "sensor1",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "",
                            hostname: "sensor1",
                        }
                        agents: [
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;

    // Caller scoped to customer 1 (out of scope for sensor node 0) must be
    // rejected when supplying `sensors: [0]`.
    let res = schema
        .execute_as_scoped_user(
            "{ eventList(filter: { sensors: [0] }) { edges { node { ... on DetectionEvent { sensor } } } totalCount } }",
            Role::SecurityMonitor,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1, "errors: {:?}", res.errors);
    assert!(
        res.errors[0].message.contains("Forbidden"),
        "message: {}",
        res.errors[0].message
    );

    // Caller scoped to customer 0 (in scope) succeeds.
    let res = schema
        .execute_as_scoped_user(
            "{ eventList(filter: { sensors: [0] }) { totalCount } }",
            Role::SecurityMonitor,
            Some(vec![0]),
        )
        .await;
    assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
}

#[tokio::test]
async fn total_count() {
    let timestamps: Vec<_> = [
        (2018, 1, 26, 18, 30, 9, 453_829),
        (2018, 1, 27, 18, 30, 9, 453_829),
        (2018, 1, 28, 18, 30, 9, 453_829),
    ]
    .into_iter()
    .map(|(y, m, d, h, min, s, micro)| utc_micro(y, m, d, h, min, s, micro))
    .collect();
    let src_dst: Vec<_> = vec![(1, 2), (3, 1), (2, 3)];
    let schema = TestSchema::new().await;
    let store = schema.store();
    let db = store.events();
    timestamps
        .iter()
        .zip(src_dst.into_iter())
        .for_each(|(ts, (src, dst))| {
            db.put_event(&event_message_at(*ts, src, dst)).unwrap();
        });

    let query = format!(
        "{{ \
                    eventList(filter: {{ start:\"{}\", end:\"{}\" }}) {{ \
                        edges {{ node {{... on DetectionEvent {{ time }} }} }} \
                        totalCount \
                    }} \
                }}",
        timestamps[0], timestamps[2]
    );
    let res = schema.execute_as_system_admin(&query).await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [{node: {time: "2018-01-26T18:30:09.453829Z"}}, {node: {time: "2018-01-27T18:30:09.453829Z"}}], totalCount: "2"}}"#
    );
    let query = format!(
        "{{ \
                eventList(filter: {{ start:\"{}\", end:\"{}\" }}) {{ \
                    edges {{ node {{... on DetectionEvent {{ time }} }} }} \
                    totalCount \
                }} \
            }}",
        timestamps[1], timestamps[2]
    );
    let res = schema.execute_as_system_admin(&query).await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [{node: {time: "2018-01-27T18:30:09.453829Z"}}], totalCount: "1"}}"#
    );
}

#[tokio::test]
async fn filter_by_network() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let db = store.events();
    let ts1 = utc_micro(2018, 1, 26, 18, 30, 9, 453_829);
    db.put_event(&event_message_at(ts1, 1, 2)).unwrap();
    let ts2 = utc_micro(2018, 1, 27, 18, 30, 9, 453_829);
    db.put_event(&event_message_at(ts2, 3, 4)).unwrap();
    let ts3 = utc_micro(2018, 1, 28, 18, 30, 9, 453_829);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNetwork(
                    name: "n0",
                    description: "",
                    networks: {
                        hosts: ["0.0.0.4"],
                        networks: [],
                        ranges: []
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNetwork: "0"}"#);
    let query = format!(
        "{{ \
            eventList(filter: {{
                start:\"{ts1}\",
                end:\"{ts3}\",
                endpoints: [{{predefined: \"0\"}}]
            }}) {{ \
                edges {{ node {{ {DNS_ORIG_ADDR} }} }} \
            }} \
        }}"
    );
    let res = schema.execute_as_system_admin(&query).await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [{node: {target: {body: {origAddr: "0.0.0.3"}}}}]}}"#
    );
}

#[tokio::test]
async fn filter_by_unknown_category() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let db = store.events();

    let ts1 = utc_micro(2024, 1, 1, 0, 0, 0, 0);
    db.put_event(&event_message_with_category(
        ts1,
        1,
        2,
        Some(EventCategory::InitialAccess), //category = 2
        "s1",
    ))
    .unwrap();

    let ts2 = utc_micro(2024, 1, 1, 0, 0, 1, 0);
    db.put_event(&event_message_with_category(ts2, 3, 4, None, "s2"))
        .unwrap();

    // 1. Filter by unknown category
    let query = r"{ eventList(filter: { categories: [null] }) { edges { node { ... on DetectionEvent { sensor } } } totalCount } }";
    let res = schema.execute_as_system_admin(query).await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [{node: {sensor: "s2"}}], totalCount: "1"}}"#
    );

    // 2. Filter by a specific category (InitialAccess = 2)
    let query = r"{ eventList(filter: { categories: [2] }) { edges { node { ... on DetectionEvent { sensor } } } totalCount } }";
    let res = schema.execute_as_system_admin(query).await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [{node: {sensor: "s1"}}], totalCount: "1"}}"#
    );

    // 3. Filter by both specific and unknown categories
    let query = r"{ eventList(filter: { categories: [2, null] }) { edges { node { ... on DetectionEvent { sensor } } } totalCount } }";
    let res = schema.execute_as_system_admin(query).await;
    assert_eq!(
        res.data.to_string(),
        r#"{eventList: {edges: [{node: {sensor: "s1"}}, {node: {sensor: "s2"}}], totalCount: "2"}}"#
    );
}

#[tokio::test]
async fn arrival_scores_watchlist_and_exclusion_list_responses_like_manual() {
    let schema = inline_policy_schema().await;
    let store = schema.store();
    let ts = utc_micro(2026, 1, 1, 0, 0, 0, 0);
    store
        .events()
        .put_event(&event_message_at_timestamp(
            ts,
            1,
            2,
            Some(EventCategory::CommandAndControl),
            INLINE_POLICY_SENSOR,
        ))
        .unwrap();
    drop(store);

    let policy = |id: u32, minimum_score: f64, kinds: &[&str]| {
        let response = kinds
            .iter()
            .map(|kind| format!("{{ minimumScore: {minimum_score:?}, kind: {kind} }}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{{ id: {id}, packetAttr: [], \
                score: [{{ threatCategory: COMMAND_AND_CONTROL, \
                    detectionModel: DNS_COVERT_CHANNEL, score: 0.0, weight: 0.5 }}], \
                response: [{response}] }}"
        )
    };
    let policies = [
        policy(1, 0.5, &["MANUAL"]),
        policy(2, 0.5, &["WATCHLIST"]),
        policy(3, 0.5, &["EXCLUSION_LIST"]),
        policy(4, 0.51, &["MANUAL"]),
        policy(5, 0.51, &["WATCHLIST"]),
        policy(6, 0.51, &["EXCLUSION_LIST"]),
        policy(7, 0.51, &["WATCHLIST", "EXCLUSION_LIST"]),
        policy(8, 0.5, &["WATCHLIST", "EXCLUSION_LIST"]),
    ]
    .join(", ");
    let query = format!(
        r#"{{ detectionEventsByArrival(customerId: "1", policies: [{policies}]) {{
            events {{ triageScores {{ policyId score }} }}
        }} }}"#,
    );
    let res = schema.execute_as_system_admin(&query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let scores = data["detectionEventsByArrival"]["events"][0]["triageScores"]
        .as_array()
        .expect("the event is scored")
        .iter()
        .map(|score| {
            (
                score["policyId"].as_str().unwrap().to_string(),
                score["score"].as_f64().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let ids: Vec<_> = scores.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(ids, ["1", "2", "3", "8"]);
    for (id, score) in &scores {
        assert!((score - 0.5).abs() < 1e-9, "{id}: {score}");
    }
}

#[tokio::test]
async fn arrival_inline_policies_reject_old_response_kinds() {
    let schema = TestSchema::new().await;
    for old in ["BLACKLIST", "WHITELIST"] {
        let query = format!(
            r#"{{ detectionEventsByArrival(customerId: "1", policies: [{{
                id: 1, packetAttr: [], score: [],
                response: [{{ minimumScore: 0.0, kind: {old} }}]
            }}]) {{ events {{ id }} }} }}"#
        );
        let res = schema.execute_as_system_admin(&query).await;
        assert_eq!(res.data, async_graphql::Value::Null, "{old}");
        assert!(!res.errors.is_empty(), "{old}");
    }
}

#[tokio::test]
async fn event_list_filter_rejects_triage_policies() {
    let schema = TestSchema::new().await;
    for query in [
        r#"{ eventList(filter: { triagePolicies: ["0"] }, first: 1) { totalCount } }"#,
        r#"{ eventCountsByCategory(filter: { triagePolicies: ["0"] }, first: 1) { counts } }"#,
    ] {
        let res = schema.execute_as_system_admin(query).await;
        assert!(!res.errors.is_empty(), "expected an error for {query}");
        assert_eq!(res.data, async_graphql::Value::Null, "{query}");
    }

    // Sending the field as `null` is rejected too.
    let request = async_graphql::Request::new(
        "query($filter: EventListFilterInput!) { eventList(filter: $filter) { totalCount } }",
    )
    .variables(async_graphql::Variables::from_json(
        serde_json::json!({ "filter": { "triagePolicies": null } }),
    ));
    let request =
        schema.request_with_context(request, RoleGuard::Role(Role::SystemAdministrator), None);
    let res = schema.schema.execute(request).await;
    assert!(!res.errors.is_empty(), "expected a variables error");
    assert_eq!(res.data, async_graphql::Value::Null);
}

mod event_sensor_names {
    use review_database::{Agent, AgentKind, AgentStatus, Lifecycle, Node, NodeProfile, Store};
    use serde_json::{Value, json};

    use super::*;

    const SENSOR_A: &str = "piglet.a.example.com";
    const SENSOR_B: &str = "piglet.b.example.com";
    const STALE_SENSOR: &str = "piglet.removed.example.com";

    struct Fixture {
        node_a: u32,
        node_b: u32,
        hog_only: u32,
        event_a: i128,
        event_b: i128,
        event_stale: i128,
        event_bare: i128,
    }

    fn agent(kind: AgentKind, key: &str) -> Agent {
        Agent {
            node_id: u32::MAX,
            key: key.to_string(),
            kind,
            status: AgentStatus::Enabled,
            config: Some(String::new().try_into().expect("empty TOML is valid")),
            draft: None,
            installed_version: None,
            installed_commit: None,
            lifecycle: Lifecycle::NotInstalled,
            bound_addrs: vec![],
            instance: None,
            run_as_root: false,
            run_as_root_draft: None,
            privilege_profile: None,
        }
    }

    fn insert_node(store: &Store, customer_id: u32, hostname: &str, agents: Vec<Agent>) -> u32 {
        let node = Node {
            host_address: None,
            id: u32::MAX,
            name: hostname.to_string(),
            name_draft: Some(hostname.to_string()),
            profile: Some(NodeProfile {
                customer_id,
                description: String::new(),
                hostname: hostname.to_string(),
            }),
            profile_draft: None,
            agents,
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        };
        store.node_map().put(&node).expect("insert node")
    }

    /// Seeds two customers, each with one sensor node, a customer-1 node
    /// without a sensor, and events of both sensors, of a removed node's
    /// sensor, and one carrying a bare node hostname. The event of customer
    /// 2's sensor is stored for customer 2, the others for customer 1.
    fn seed(schema: &TestSchema) -> Fixture {
        let store = schema.store();
        let node_a = insert_node(
            &store,
            1,
            "a.example.com",
            vec![
                agent(AgentKind::Sensor, "001.piglet"),
                agent(AgentKind::SemiSupervised, "001.hog"),
            ],
        );
        let node_b = insert_node(
            &store,
            2,
            "b.example.com",
            vec![agent(AgentKind::Sensor, "001.piglet")],
        );
        let hog_only = insert_node(
            &store,
            1,
            "hog.example.com",
            vec![agent(AgentKind::SemiSupervised, "001.hog")],
        );

        let db = store.events();
        let ts = |day| utc_micro(2018, 1, day, 0, 0, 0, 0);
        let put = |customer_id, day, sensor| {
            db.put_event_of(
                customer_id,
                &event_message_with_category(
                    ts(day),
                    1,
                    2,
                    Some(EventCategory::CommandAndControl),
                    sensor,
                ),
            )
            .unwrap()
        };
        let event_a = put(1, 1, SENSOR_A);
        let event_b = put(2, 2, SENSOR_B);
        let event_stale = put(1, 3, STALE_SENSOR);
        // A bare hostname is not a name events carry under bootroot, and
        // must never match a node.
        let event_bare = put(1, 4, "a.example.com");

        Fixture {
            node_a,
            node_b,
            hog_only,
            event_a,
            event_b,
            event_stale,
            event_bare,
        }
    }

    fn sensors_of(res: async_graphql::Response) -> Vec<String> {
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        data["eventList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["sensor"].as_str().unwrap().to_string())
            .collect()
    }

    fn event_list_query(filter: &str) -> String {
        format!(
            "{{ eventList(filter: {{ {filter} }}) {{ \
                edges {{ node {{ ... on DetectionEvent {{ sensor }} }} }} \
            }} }}"
        )
    }

    #[tokio::test]
    async fn sensors_filter_matches_service_fqdn() {
        let schema = TestSchema::new().await;
        let fixture = seed(&schema);

        let res = schema
            .execute_as_system_admin(&event_list_query(&format!(
                "sensors: [\"{}\"]",
                fixture.node_a
            )))
            .await;
        assert_eq!(sensors_of(res), vec![SENSOR_A]);

        let res = schema
            .execute_as_scoped_user(
                &event_list_query(&format!("sensors: [\"{}\"]", fixture.node_b)),
                Role::SecurityMonitor,
                Some(vec![2]),
            )
            .await;
        assert_eq!(sensors_of(res), vec![SENSOR_B]);

        let res = schema
            .execute_as_system_admin(&format!(
                "{{ eventCountsByCategory(filter: {{ sensors: [\"{}\"] }}, first: 10) \
                    {{ counts }} }}",
                fixture.node_a
            ))
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        assert_eq!(data["eventCountsByCategory"]["counts"], json!([1]));
    }

    #[tokio::test]
    async fn sensors_filter_on_node_without_sensor_matches_nothing() {
        let schema = TestSchema::new().await;
        let fixture = seed(&schema);

        let res = schema
            .execute_as_system_admin(&event_list_query(&format!(
                "sensors: [\"{}\"]",
                fixture.hog_only
            )))
            .await;
        assert_eq!(sensors_of(res), Vec::<String>::new());
    }

    #[tokio::test]
    async fn sensors_filter_outside_scope_is_forbidden() {
        let schema = TestSchema::new().await;
        let fixture = seed(&schema);

        let res = schema
            .execute_as_scoped_user(
                &event_list_query(&format!("sensors: [\"{}\"]", fixture.node_b)),
                Role::SecurityMonitor,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1, "errors: {:?}", res.errors);
        assert!(res.errors[0].message.contains("Forbidden"));
    }

    #[tokio::test]
    async fn scoped_caller_without_sensors_sees_only_its_customers() {
        let schema = TestSchema::new().await;
        seed(&schema);
        let query = event_list_query("");

        // Also those whose sensor belongs to no node any more.
        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![1]))
            .await;
        assert_eq!(
            sensors_of(res),
            vec![SENSOR_A, STALE_SENSOR, "a.example.com"]
        );

        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![2]))
            .await;
        assert_eq!(sensors_of(res), vec![SENSOR_B]);

        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![]))
            .await;
        assert_eq!(sensors_of(res), Vec::<String>::new());

        let res = schema
            .execute_as_scoped_user(
                "{ eventCountsByCategory(filter: {}, first: 10) { counts } }",
                Role::SecurityMonitor,
                Some(vec![2]),
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        assert_eq!(data["eventCountsByCategory"]["counts"], json!([1]));
    }

    #[tokio::test]
    async fn administrator_without_sensors_sees_every_sensor() {
        let schema = TestSchema::new().await;
        seed(&schema);

        let res = schema.execute_as_system_admin(&event_list_query("")).await;
        assert_eq!(
            sensors_of(res),
            vec![SENSOR_A, SENSOR_B, STALE_SENSOR, "a.example.com"]
        );
    }

    #[tokio::test]
    async fn event_lookup_goes_by_the_stored_customer() {
        let schema = TestSchema::new().await;
        let fixture = seed(&schema);
        let lookup = |key: i128| {
            format!("{{ event(id: \"{key}\") {{ ... on DetectionEvent {{ sensor }} }} }}")
        };
        let sensor = |res: async_graphql::Response| -> Value {
            assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
            res.data.into_json().unwrap()["event"].clone()
        };

        for (key, expected) in [
            (fixture.event_a, json!({ "sensor": SENSOR_A })),
            (fixture.event_b, Value::Null),
            (fixture.event_stale, json!({ "sensor": STALE_SENSOR })),
            (fixture.event_bare, json!({ "sensor": "a.example.com" })),
        ] {
            let res = schema
                .execute_as_scoped_user(&lookup(key), Role::SecurityMonitor, Some(vec![1]))
                .await;
            assert_eq!(sensor(res), expected);
        }

        let res = schema
            .execute_as_system_admin(&lookup(fixture.event_stale))
            .await;
        assert_eq!(sensor(res), json!({ "sensor": STALE_SENSOR }));
    }
}

/// The `directions` filter, which tests each event against the networks
/// of its own customer.
mod directions_by_customer {
    use review_database::{
        Agent, AgentKind, AgentStatus, HostNetworkGroup, Lifecycle, Node, NodeProfile,
        OwnedNetwork, Store, event::NetworkType,
    };

    use super::*;

    const SENSOR_A: &str = "piglet.a.example.com";
    const SENSOR_B: &str = "piglet.b.example.com";
    const SENSOR_C: &str = "piglet.c.example.com";
    const UNMAPPED_SENSOR: &str = "piglet.unmapped.example.com";

    fn insert_sensor_node(store: &Store, customer_id: u32, hostname: &str) {
        let node = Node {
            host_address: None,
            id: u32::MAX,
            name: hostname.to_string(),
            name_draft: Some(hostname.to_string()),
            profile: Some(NodeProfile {
                customer_id,
                description: String::new(),
                hostname: hostname.to_string(),
            }),
            profile_draft: None,
            agents: vec![Agent {
                node_id: u32::MAX,
                key: "001.piglet".to_string(),
                kind: AgentKind::Sensor,
                status: AgentStatus::Enabled,
                config: None,
                draft: None,
                installed_version: None,
                installed_commit: None,
                lifecycle: Lifecycle::NotInstalled,
                bound_addrs: vec![],
                instance: None,
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            }],
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        };
        store.node_map().put(&node).expect("insert node");
    }

    fn owned(name: &str, network_type: NetworkType, cidr: &str) -> OwnedNetwork {
        OwnedNetwork {
            name: name.to_string(),
            network_type,
            group: HostNetworkGroup::new(vec![], vec![cidr.parse().unwrap()], vec![]),
        }
    }

    fn put_event(store: &Store, customer_id: u32, day: i8, sensor: &str, src: &str, dst: &str) {
        let timestamp = utc_micro(2018, 1, day, 0, 0, 0, 0);
        let src: Ipv4Addr = src.parse().unwrap();
        let dst: Ipv4Addr = dst.parse().unwrap();
        store
            .events()
            .put_event_of(
                customer_id,
                &event_message_with_category(
                    timestamp,
                    src.into(),
                    dst.into(),
                    Some(EventCategory::CommandAndControl),
                    sensor,
                ),
            )
            .unwrap();
    }

    /// Seeds customer 1 (sensor A) owning Intranet `10.0.0.0/8` and
    /// Extranet `8.0.0.0/8`, customer 2 (sensor B) owning nothing, and
    /// customer 0 (sensor C) with no customer networks row; and one
    /// `10.1.1.1 -> 8.8.8.8` event of each of them, and one of a customer 3
    /// that is gone, on a sensor that maps to no node.
    fn seed(schema: &TestSchema) {
        let store = schema.store();
        insert_sensor_node(&store, 1, "a.example.com");
        insert_sensor_node(&store, 2, "b.example.com");
        insert_sensor_node(&store, 0, "c.example.com");
        let table = store.customer_networks_map();
        table
            .replace(
                1,
                1,
                vec![
                    owned("office", NetworkType::Intranet, "10.0.0.0/8"),
                    owned("partner", NetworkType::Extranet, "8.0.0.0/8"),
                ],
            )
            .unwrap();
        put_event(&store, 1, 1, SENSOR_A, "10.1.1.1", "8.8.8.8");
        put_event(&store, 2, 2, SENSOR_B, "10.1.1.1", "8.8.8.8");
        put_event(&store, 0, 3, SENSOR_C, "10.1.1.1", "8.8.8.8");
        put_event(&store, 3, 4, UNMAPPED_SENSOR, "10.1.1.1", "8.8.8.8");
    }

    async fn sensors_matching(schema: &TestSchema, directions: &str) -> Vec<String> {
        let res = schema
            .execute_as_system_admin(&format!(
                "{{ eventList(filter: {{ directions: [{directions}] }}) {{ \
                    edges {{ node {{ ... on DetectionEvent {{ sensor }} }} }} \
                }} }}"
            ))
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        data["eventList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["sensor"].as_str().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn event_is_classified_by_its_own_customer() {
        let schema = TestSchema::new().await;
        seed(&schema);

        assert_eq!(sensors_matching(&schema, "OUTBOUND").await, vec![SENSOR_A]);
        assert_eq!(
            sensors_matching(&schema, "INBOUND").await,
            Vec::<String>::new()
        );
        assert_eq!(
            sensors_matching(&schema, "INTERNAL").await,
            Vec::<String>::new()
        );
        assert_eq!(
            sensors_matching(&schema, "OUTBOUND, INBOUND, INTERNAL").await,
            vec![SENSOR_A]
        );
    }

    /// The direction goes by the networks of the customer the event is stored
    /// for, whichever customer its sensor belongs to, and without one too.
    #[tokio::test]
    async fn the_customer_stored_with_an_event_decides_its_direction() {
        let schema = TestSchema::new().await;
        seed(&schema);
        {
            let store = schema.store();
            // Stored for customer 2, which has no networks.
            put_event(&store, 2, 5, SENSOR_A, "10.1.1.1", "8.8.8.8");
            // Stored for customer 1, which has.
            put_event(&store, 1, 6, SENSOR_B, "10.1.1.1", "8.8.8.8");
            put_event(&store, 1, 7, UNMAPPED_SENSOR, "10.1.1.1", "8.8.8.8");
            let mut event = event_message_with_category(
                utc_micro(2018, 1, 8, 0, 0, 0, 0),
                Ipv4Addr::new(10, 1, 1, 1).into(),
                Ipv4Addr::new(8, 8, 8, 8).into(),
                None,
                SENSOR_A,
            );
            event.sensor = None;
            store.events().put_event_of(1, &event).unwrap();
        }
        let res = schema
            .execute_as_system_admin(
                "{ eventList(filter: { directions: [OUTBOUND, INBOUND, INTERNAL] }) { \
                       edges { node { sensor customerId } } } \
                   eventCountsByDetectionModel(filter: { directions: [OUTBOUND] }, first: 10) { \
                       counts } }",
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap(),
            serde_json::json!({
                "eventList": { "edges": [
                    { "node": { "sensor": SENSOR_A, "customerId": "1" } },
                    { "node": { "sensor": SENSOR_B, "customerId": "1" } },
                    { "node": { "sensor": UNMAPPED_SENSOR, "customerId": "1" } },
                    { "node": { "sensor": null, "customerId": "1" } },
                ] },
                "eventCountsByDetectionModel": { "counts": [4] },
            })
        );
    }

    #[tokio::test]
    async fn internal_and_inbound_follow_the_owner() {
        let schema = TestSchema::new().await;
        let store = schema.store();
        insert_sensor_node(&store, 1, "a.example.com");
        insert_sensor_node(&store, 2, "b.example.com");
        let table = store.customer_networks_map();
        table
            .replace(
                1,
                0,
                vec![
                    owned("office", NetworkType::Intranet, "10.0.0.0/8"),
                    owned("edge", NetworkType::Gateway, "192.168.0.0/16"),
                ],
            )
            .unwrap();
        table
            .replace(2, 0, vec![owned("lab", NetworkType::Intranet, "8.0.0.0/8")])
            .unwrap();
        // Internal for customer 1: both sides are in its networks.
        put_event(&store, 1, 1, SENSOR_A, "10.1.1.1", "192.168.1.1");
        // Inbound for customer 2: only the responder is its own.
        put_event(&store, 2, 2, SENSOR_B, "10.1.1.1", "8.8.8.8");
        drop(store);

        assert_eq!(sensors_matching(&schema, "INTERNAL").await, vec![SENSOR_A]);
        assert_eq!(sensors_matching(&schema, "INBOUND").await, vec![SENSOR_B]);
        assert_eq!(
            sensors_matching(&schema, "OUTBOUND").await,
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn extranet_only_customer_has_no_internal_side() {
        let schema = TestSchema::new().await;
        let store = schema.store();
        insert_sensor_node(&store, 1, "a.example.com");
        store
            .customer_networks_map()
            .replace(
                1,
                0,
                vec![owned("partner", NetworkType::Extranet, "10.0.0.0/8")],
            )
            .unwrap();
        put_event(&store, 1, 1, SENSOR_A, "10.1.1.1", "8.8.8.8");
        drop(store);

        assert_eq!(
            sensors_matching(&schema, "OUTBOUND, INBOUND, INTERNAL").await,
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn nested_extranet_network_is_not_internal() {
        use review_protocol::types::{RawEventBody, RawEventKind};

        use crate::graphql::event_test_support::{conn_body, raw_event};

        let put_conn = |store: &Store, day: i8, sensor: &str, orig: &str, resp: &str| {
            store
                .events()
                .put_event(&raw_event(
                    utc_micro(2018, 1, day, 0, 0, 0, 0),
                    sensor,
                    RawEventKind::Conn,
                    RawEventBody::Conn(conn_body(orig.parse().unwrap(), resp.parse().unwrap())),
                    Detail::TorExitNode,
                ))
                .unwrap();
        };
        let schema = TestSchema::new().await;
        let store = schema.store();
        insert_sensor_node(&store, 1, "a.example.com");
        store
            .customer_networks_map()
            .replace(
                1,
                0,
                vec![
                    owned("office", NetworkType::Intranet, "10.0.0.0/8"),
                    owned("partner", NetworkType::Extranet, "10.200.0.0/16"),
                ],
            )
            .unwrap();
        // The narrowest network holding the responder is the Extranet one,
        // so only the originator is internal.
        put_conn(&store, 1, SENSOR_A, "10.1.0.1", "10.200.0.1");
        // Neither side is internal.
        put_conn(&store, 2, SENSOR_A, "10.200.0.1", "10.200.0.2");
        drop(store);

        assert_eq!(sensors_matching(&schema, "OUTBOUND").await, vec![SENSOR_A]);
        assert_eq!(
            sensors_matching(&schema, "INTERNAL").await,
            Vec::<String>::new()
        );
        assert_eq!(
            sensors_matching(&schema, "INBOUND").await,
            Vec::<String>::new()
        );
        // Only the first conn matches any direction.
        assert_eq!(
            sensors_matching(&schema, "OUTBOUND, INBOUND, INTERNAL").await,
            vec![SENSOR_A]
        );
    }
}

/// Inserts and applies node `sensor1`, whose sensor's events have the sensor
/// [`SENSOR1_EVENT_SENSOR`], for customer 0.
async fn insert_sensor1_node(schema: &TestSchema) {
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "sensor1",
                    customerId: 0,
                    description: "This is the sensor node",
                    hostname: "sensor1",
                    agents: [{ key: "sensor", kind: SENSOR, status: ENABLED }],
                    externalServices: [],
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "sensor1",
                        nameDraft: "sensor1",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "This is the sensor node",
                            hostname: "sensor1",
                        }
                        agents: [{ key: "sensor", kind: "SENSOR", status: "ENABLED" }],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
}

/// The contract of the detection event type: the union member names clients
/// fragment on, and the shape of every stored value.
mod detection_event {
    use std::net::IpAddr;

    use review_database::DetectionEventStamp;
    use review_protocol::types::{
        DetectionModel, EndpointRole, PrimarySubject, RawEventBody, RawEventKind, ThreatRole,
        UnusualDestinationPatternDetail, WatchlistMatchDetail, raw_event,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::graphql::event_test_support::{conn_body, raw_event, related, stamp, subject_event};

    fn addr(text: &str) -> IpAddr {
        text.parse().expect("a test address")
    }

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + second).expect("a test time")
    }

    /// Returns the `data` of `query`, run as a system administrator, as JSON.
    async fn data(schema: &TestSchema, query: &str) -> Value {
        let res = schema.execute_as_system_admin(query).await;
        assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
        res.data.into_json().unwrap()
    }

    /// Returns the nodes `eventList(filter: {})` returns, each with `fields`.
    async fn nodes(schema: &TestSchema, fields: &str) -> Vec<Value> {
        let data = data(
            schema,
            &format!("{{ eventList(filter: {{}}) {{ edges {{ node {{ {fields} }} }} }} }}"),
        )
        .await;
        data["eventList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect()
    }

    #[tokio::test]
    async fn detection_sites_are_returned_as_stored_for_raw_and_subject_targets() {
        let schema = TestSchema::new().await;
        let mut expected = Vec::new();
        let mut second = 0;
        for site in [Some("oldtoken"), None] {
            for subject in [false, true] {
                let mut event = if subject {
                    subject_event(
                        at(second),
                        Some("sensor1"),
                        PrimarySubject::Sensor,
                        Vec::new(),
                        Detail::TorExitNode,
                    )
                } else {
                    raw_event(
                        at(second),
                        "sensor1",
                        RawEventKind::Conn,
                        RawEventBody::Conn(conn_body(addr("10.0.0.1"), addr("10.0.0.2"))),
                        Detail::TorExitNode,
                    )
                };
                event.site = site.map(str::to_owned);
                schema.store().events().put_event(&event).unwrap();
                expected.push(json!({"site": site}));
                second += 1;
            }
        }
        // The token need not name a current site, and every event query
        // exposes the stored value through the same GraphQL type.
        let arrival = data(
            &schema,
            r#"{ detectionEventsByArrival(customerId: "1") { events { site } } }"#,
        )
        .await;
        assert_eq!(
            arrival["detectionEventsByArrival"]["events"],
            json!(expected)
        );
        for node in nodes(&schema, "id site").await {
            let single = data(
                &schema,
                &format!("{{ event(id: {}) {{ site }} }}", node["id"]),
            )
            .await;
            assert_eq!(single["event"]["site"], node["site"]);
        }
        for (second, site) in [(0, Some("oldtoken")), (2, None)] {
            let raw = data(&schema, &format!(r#"{{ detectionEventsByRawEventKeys(keys: [{{ rawEventKind: CONN, sensor: "sensor1", time: "{}" }}]) {{ site }} }}"#, at(second))).await;
            assert_eq!(
                raw["detectionEventsByRawEventKeys"],
                json!([[{"site": site}]])
            );
        }
        let body = conn_body(addr("10.0.0.1"), addr("10.0.0.2"));
        let community = review_protocol::types::community_id(
            body.orig_addr,
            body.orig_port,
            body.resp_addr,
            body.resp_port,
            body.proto,
            0,
        );
        let sessions = data(&schema, &format!(r#"{{ detectionEventsBySession(sensor: "sensor1", inputPort: "", communityId: {community:?}, start: "{}", end: "{}") {{ edges {{ node {{ site }} }} }} }}"#, at(0), at(4))).await;
        assert_eq!(
            sessions["detectionEventsBySession"]["edges"],
            json!([{"node": {"site": "oldtoken"}}, {"node": {"site": null}}])
        );
        assert_eq!(nodes(&schema, "site").await, expected);
    }

    /// Returns the possible types of the union `name`, in schema order.
    async fn union_members(schema: &TestSchema, name: &str) -> Vec<String> {
        let data = data(
            schema,
            &format!(r#"{{ __type(name: "{name}") {{ kind possibleTypes {{ name }} }} }}"#),
        )
        .await;
        assert_eq!(data["__type"]["kind"], "UNION", "{name}");
        data["__type"]["possibleTypes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| member["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unions_have_the_fixed_member_names() {
        let schema = TestSchema::new().await;
        let mut target = union_members(&schema, "Target").await;
        target.sort_unstable();
        assert_eq!(target, ["RawEventTarget", "SubjectTarget"]);

        let mut primary = union_members(&schema, "PrimarySubject").await;
        primary.sort_unstable();
        assert_eq!(
            primary,
            [
                "ClusterSubject",
                "HostSubject",
                "NetworkSubject",
                "SensorSubject",
                "SentaEndpointSubject",
            ]
        );

        let mut bodies = union_members(&schema, "RawEventBody").await;
        bodies.sort_unstable();
        let mut expected: Vec<String> = [
            "Conn",
            "Dns",
            "Http",
            "Rdp",
            "Smtp",
            "Ntlm",
            "Kerberos",
            "Ssh",
            "DceRpc",
            "Ftp",
            "Mqtt",
            "Ldap",
            "Tls",
            "Smb",
            "Nfs",
            "Bootp",
            "Dhcp",
            "Radius",
            "MalformedDns",
            "Icmp",
            "ProcessCreate",
            "FileCreateTime",
            "NetworkConnect",
            "ProcessTerminate",
            "ImageLoad",
            "FileCreate",
            "RegistryValueSet",
            "RegistryKeyRename",
            "FileCreateStreamHash",
            "PipeEvent",
            "DnsQuery",
            "FileDelete",
            "ProcessTamper",
            "FileDeleteDetected",
            "Netflow5",
            "Netflow9",
            "DriverLoad",
            "CreateRemoteThread",
            "RawAccessRead",
            "ProcessAccess",
            "RegistryObjectAddDel",
            "WindowsEventLog",
            "Journald",
            "Auditd",
            "Arp",
            "SysmonServiceStateChange",
            "SysmonConfigChange",
            "SysmonError",
            "Amsi",
            "Etw",
            "EndpointVerdict",
            "MacosProcessExec",
            "MacosProcessExit",
            "MacosFile",
            "MacosNetwork",
            "MacosEvent",
        ]
        .iter()
        .map(|kind| format!("{kind}Body"))
        .collect();
        expected.sort_unstable();
        assert_eq!(bodies, expected);

        let mut details = union_members(&schema, "Detail").await;
        details.sort_unstable();
        let mut expected: Vec<String> = [
            "WatchlistMatch",
            "CryptocurrencyMiningPool",
            "LockyRansomware",
            "SuspiciousTlsTraffic",
            "PortScan",
            "MultiHostPortScan",
            "ExternalDdos",
            "RdpBruteForce",
            "FtpBruteForce",
            "RepeatedHttpSessions",
            "FtpPlainText",
            "LdapPlainText",
            "NonBrowser",
            "TorExitNode",
            "DomainGenerationAlgorithm",
            "DnsCovertChannel",
            "UnusualDestinationPattern",
            "LabelDbMatch",
            "FarOutlier",
            "WindowOutlier",
            "EtSignature",
            "EtPolicySignature",
            "SigmaSignature",
            "SnortSignature",
            "YaraSignature",
            "NetworkPasswordSpray",
            "NetworkPasswordGuessing",
            "AccountEnumeration",
            "NetworkKerberoasting",
            "AsRepRoasting",
            "RogueIpv6Router",
            "Ipv6AddressConflict",
            "ArpDhcpMismatch",
            "RogueDhcpServer",
            "ThreatFeedMatch",
            "ScenarioMatch",
            "PolicyScenarioMatch",
            "AgenticAttackSignature",
            "AgenticAttackIndicator",
            "HostLogonBruteForce",
            "PasswordSpray",
            "DefenderAlert",
            "Kerberoasting",
            "ListedAddressLogon",
            "RoastedAccountLogon",
            "HostStateChange",
            "EndpointTelemetryGap",
            "RepeatedOutlier",
            "SourceConcentratedOutlier",
            "ClusterNovelty",
            "ClusterInflowSurge",
            "EmergingPattern",
            "PeriodicConnections",
            "LargeOutboundTransfer",
            "NewDestinationUpload",
            "RemoteExecutionFirstSeen",
            "RemoteAdminFirstSeen",
            "RemoteAdminFanOut",
            "EndpointVerdict",
            "CustomerFirstSeenBinary",
            "WindowClusterNovelty",
            "WindowClusterShift",
            "TimeOfWeekDeviation",
            "TimeSeriesFirstSeen",
            "RemoteFileEncryption",
            "CredentialStoreRead",
            "ReverseConnection",
        ]
        .iter()
        .map(|model| format!("{model}Detail"))
        .collect();
        expected.sort_unstable();
        assert_eq!(details, expected);

        // A model whose detail carries nothing still has its own member,
        // whose only field is its detection model.
        for model in [
            "LockyRansomware",
            "SuspiciousTlsTraffic",
            "FtpPlainText",
            "LdapPlainText",
            "NonBrowser",
            "TorExitNode",
            "DomainGenerationAlgorithm",
            "DnsCovertChannel",
        ] {
            let data = data(
                &schema,
                &format!(
                    r#"{{ __type(name: "{model}Detail") {{ fields {{ name type {{ kind ofType {{ name }} }} }} }} }}"#
                ),
            )
            .await;
            assert_eq!(
                data["__type"]["fields"],
                json!([{
                    "name": "detectionModel",
                    "type": { "kind": "NON_NULL", "ofType": { "name": "DetectionModel" } },
                }]),
                "{model}"
            );
        }
    }

    fn bootp_body() -> raw_event::Bootp {
        raw_event::Bootp {
            orig_addr: addr("192.0.2.10"),
            orig_port: 68,
            resp_addr: addr("192.0.2.11"),
            resp_port: 67,
            proto: 17,
            start_time: 0,
            duration: 0,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 300,
            resp_l2_bytes: 300,
            op: 1,
            htype: 1,
            hops: 0,
            // Above the signed 32-bit range.
            xid: (1 << 31) + 7,
            ciaddr: addr("0.0.0.0"),
            yiaddr: addr("192.0.2.50"),
            siaddr: addr("0.0.0.0"),
            giaddr: addr("0.0.0.0"),
            chaddr: vec![0x00, 0x1a, 0x2b, 0xff, 0x00, 0x01],
            sname: String::new(),
            file: String::new(),
            origin: raw_event::CaptureOrigin::default(),
        }
    }

    fn dce_rpc_body() -> raw_event::DceRpc {
        raw_event::DceRpc {
            orig_addr: addr("192.0.2.20"),
            orig_port: 50000,
            resp_addr: addr("192.0.2.21"),
            resp_port: 135,
            proto: 6,
            start_time: 0,
            duration: 0,
            orig_pkts: 0,
            resp_pkts: 0,
            orig_l2_bytes: 0,
            resp_l2_bytes: 0,
            context: vec![raw_event::DceRpcContext {
                id: 1,
                // Above the unsigned 64-bit range.
                abstract_syntax: (1 << 64) + 3,
                abstract_major: 4,
                abstract_minor: 0,
                transfer_syntax: u128::MAX,
                transfer_major: 2,
                transfer_minor: 0,
                acceptance: 0,
                reason: 0,
            }],
            request: vec!["1:2".to_string()],
            omitted_contexts: 3,
            // Above the signed 32-bit range.
            omitted_requests: (1 << 31) + 9,
            pipe: String::new(),
            session_id: 0,
            fid: [0; 16],
            server_guid: [0; 16],
            origin: raw_event::CaptureOrigin::default(),
        }
    }

    fn dhcp_body() -> raw_event::Dhcp {
        raw_event::Dhcp {
            orig_addr: addr("192.0.2.30"),
            orig_port: 68,
            resp_addr: addr("192.0.2.31"),
            resp_port: 67,
            proto: 17,
            start_time: 0,
            duration: 0,
            orig_pkts: 0,
            resp_pkts: 0,
            orig_l2_bytes: 0,
            resp_l2_bytes: 0,
            msg_type: 5,
            ciaddr: addr("0.0.0.0"),
            yiaddr: addr("192.0.2.60"),
            siaddr: addr("0.0.0.0"),
            giaddr: addr("0.0.0.0"),
            subnet_mask: addr("255.255.255.0"),
            router: vec![addr("192.0.2.1"), addr("192.0.2.2")],
            domain_name_server: vec![addr("192.0.2.53")],
            req_ip_addr: addr("192.0.2.60"),
            lease_time: 86_400,
            server_id: addr("192.0.2.31"),
            param_req_list: vec![1, 3, 6],
            message: String::new(),
            renewal_time: 43_200,
            rebinding_time: 75_600,
            class_id: vec![0x4d, 0x53],
            client_id_type: 1,
            client_id: vec![0xaa, 0xbb],
            options: vec![(90, vec![0x01, 0x02, 0xff]), (12, vec![]), (61, vec![0x00])],
            origin: raw_event::CaptureOrigin::default(),
        }
    }

    pub(super) fn process_create_body() -> raw_event::ProcessCreate {
        raw_event::ProcessCreate {
            agent_name: "agent".to_string(),
            agent_id: "agent-1".to_string(),
            process_guid: "{guid}".to_string(),
            process_id: u32::MAX,
            image: "C:\\Windows\\cmd.exe".to_string(),
            file_version: String::new(),
            description: String::new(),
            product: String::new(),
            company: String::new(),
            original_file_name: String::new(),
            command_line: "cmd.exe".to_string(),
            current_directory: String::new(),
            user: "user".to_string(),
            logon_guid: String::new(),
            logon_id: 0,
            terminal_session_id: 0,
            integrity_level: String::new(),
            hashes: vec!["SHA256=00".to_string(), "MD5=11".to_string()],
            parent_process_guid: String::new(),
            parent_process_id: 0,
            parent_image: String::new(),
            parent_command_line: String::new(),
            parent_user: String::new(),
            endpoint: None,
            logon_id_full: None,
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn raw_event_bodies_are_returned_exactly() {
        let schema = TestSchema::new().await;
        let mut conn = conn_body(addr("192.0.2.1"), addr("2001:db8::2"));
        // Below the signed 32-bit range.
        conn.duration = -(1 << 31) - 5;
        conn.orig_bytes = u64::MAX;
        let keys = {
            let store = schema.store();
            let events = store.events();
            [
                (RawEventKind::Conn, RawEventBody::Conn(conn)),
                (RawEventKind::Bootp, RawEventBody::Bootp(bootp_body())),
                (RawEventKind::DceRpc, RawEventBody::DceRpc(dce_rpc_body())),
                (RawEventKind::Dhcp, RawEventBody::Dhcp(dhcp_body())),
                (
                    RawEventKind::ProcessCreate,
                    RawEventBody::ProcessCreate(process_create_body()),
                ),
            ]
            .into_iter()
            .enumerate()
            .map(|(second, (kind, body))| {
                let second = i64::try_from(second).unwrap();
                events
                    .put_event(&raw_event(
                        at(second),
                        "sensor1",
                        kind,
                        body,
                        Detail::TorExitNode,
                    ))
                    .unwrap()
            })
            .collect::<Vec<_>>()
        };

        let fields = "id rawEventKind target { __typename ... on RawEventTarget { time body {
            __typename
            ... on ConnBody { origAddr respAddr proto duration origBytes connState }
            ... on BootpBody { xid chaddr yiaddr }
            ... on DceRpcBody {
                context { id abstractSyntax transferSyntax abstractMajor }
                request omittedContexts omittedRequests
            }
            ... on DhcpBody {
                options { code value } router classId leaseTime paramReqList
            }
            ... on ProcessCreateBody { processId image hashes }
        } } }
        endpointCountries { ip country }";
        let nodes = nodes(&schema, fields).await;
        let expected = [
            json!({
                "rawEventKind": "CONN",
                "target": { "__typename": "RawEventTarget", "time": at(0).to_string(), "body": {
                    "__typename": "ConnBody",
                    "origAddr": "192.0.2.1",
                    "respAddr": "2001:db8::2",
                    "proto": 6,
                    "duration": "-2147483653",
                    "origBytes": u64::MAX.to_string(),
                    "connState": "SF",
                } },
                "endpointCountries": [
                    { "ip": "192.0.2.1", "country": "XX" },
                    { "ip": "2001:db8::2", "country": "XX" },
                ],
            }),
            json!({
                "rawEventKind": "BOOTP",
                "target": { "__typename": "RawEventTarget", "time": at(1).to_string(), "body": {
                    "__typename": "BootpBody",
                    "xid": "2147483655",
                    "chaddr": [0, 26, 43, 255, 0, 1],
                    "yiaddr": "192.0.2.50",
                } },
                "endpointCountries": [
                    { "ip": "192.0.2.10", "country": "XX" },
                    { "ip": "192.0.2.11", "country": "XX" },
                ],
            }),
            json!({
                "rawEventKind": "DCE_RPC",
                "target": { "__typename": "RawEventTarget", "time": at(2).to_string(), "body": {
                    "__typename": "DceRpcBody",
                    "context": [{
                        "id": 1,
                        "abstractSyntax": "18446744073709551619",
                        "transferSyntax": u128::MAX.to_string(),
                        "abstractMajor": 4,
                    }],
                    "request": ["1:2"],
                    "omittedContexts": "3",
                    "omittedRequests": "2147483657",
                } },
                "endpointCountries": [
                    { "ip": "192.0.2.20", "country": "XX" },
                    { "ip": "192.0.2.21", "country": "XX" },
                ],
            }),
            json!({
                "rawEventKind": "DHCP",
                "target": { "__typename": "RawEventTarget", "time": at(3).to_string(), "body": {
                    "__typename": "DhcpBody",
                    "options": [
                        { "code": 90, "value": [1, 2, 255] },
                        { "code": 12, "value": [] },
                        { "code": 61, "value": [0] },
                    ],
                    "router": ["192.0.2.1", "192.0.2.2"],
                    "classId": [77, 83],
                    "leaseTime": "86400",
                    "paramReqList": [1, 3, 6],
                } },
                "endpointCountries": [
                    { "ip": "192.0.2.30", "country": "XX" },
                    { "ip": "192.0.2.31", "country": "XX" },
                ],
            }),
            json!({
                "rawEventKind": "PROCESS_CREATE",
                "target": { "__typename": "RawEventTarget", "time": at(4).to_string(), "body": {
                    "__typename": "ProcessCreateBody",
                    "processId": u32::MAX.to_string(),
                    "image": "C:\\Windows\\cmd.exe",
                    "hashes": ["SHA256=00", "MD5=11"],
                } },
                // A Sysmon body has no endpoint address.
                "endpointCountries": [],
            }),
        ];
        assert_eq!(nodes.len(), expected.len());
        for ((node, mut expected), key) in nodes.into_iter().zip(expected).zip(&keys) {
            expected["id"] = json!(key.to_string());
            assert_eq!(node, expected);
        }

        // `event(id)` returns the same as the list.
        let data = data(
            &schema,
            &format!(
                r#"{{ event(id: "{}") {{ target {{ ... on RawEventTarget {{ body {{ ... on BootpBody {{ xid chaddr }} }} }} }} }} }}"#,
                keys[1]
            ),
        )
        .await;
        assert_eq!(
            data,
            json!({ "event": { "target": { "body": {
                "xid": "2147483655", "chaddr": [0, 26, 43, 255, 0, 1],
            } } } })
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn subjects_are_returned_with_their_related_ips_and_countries() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            let events = store.events();
            for event in [
                subject_event(
                    at(0),
                    Some("sensor1"),
                    PrimarySubject::Host {
                        ip: addr("192.0.2.9"),
                        role: ThreatRole::Target,
                    },
                    vec![
                        related("198.51.100.1", EndpointRole::Source),
                        related("198.51.100.2", EndpointRole::Destination),
                    ],
                    Detail::TorExitNode,
                ),
                subject_event(
                    at(1),
                    Some("sensor1"),
                    PrimarySubject::Sensor,
                    vec![related("198.51.100.3", EndpointRole::Destination)],
                    Detail::TorExitNode,
                ),
                subject_event(
                    at(2),
                    None,
                    PrimarySubject::Cluster {
                        clustering_model: 7,
                        cluster_id: u32::MAX,
                    },
                    Vec::new(),
                    Detail::TorExitNode,
                ),
                subject_event(
                    at(3),
                    Some("sensor1"),
                    PrimarySubject::Network {
                        customer: 3,
                        name: "office".to_string(),
                        role: ThreatRole::Actor,
                    },
                    vec![related("198.51.100.4", EndpointRole::Source)],
                    Detail::TorExitNode,
                ),
            ] {
                events.put_event(&event).unwrap();
            }
        }

        let fields = "sensor target { __typename ... on SubjectTarget {
            primary {
                __typename
                ... on HostSubject { ip role }
                ... on ClusterSubject { clusteringModel clusterId }
                ... on SensorSubject { sensor }
                ... on NetworkSubject { customer name role }
            }
            relatedIps { ip role }
            window { start end }
        } }
        endpointCountries { ip country }";
        let window = |second: i64| json!({ "start": at(second).to_string(), "end": at(second + 1).to_string() });
        assert_eq!(
            nodes(&schema, fields).await,
            [
                json!({
                    "sensor": "sensor1",
                    "target": {
                        "__typename": "SubjectTarget",
                        "primary": { "__typename": "HostSubject", "ip": "192.0.2.9", "role": "TARGET" },
                        "relatedIps": [
                            { "ip": "198.51.100.1", "role": "SOURCE" },
                            { "ip": "198.51.100.2", "role": "DESTINATION" },
                        ],
                        "window": window(0),
                    },
                    // The host IP comes first, then each related IP in order.
                    "endpointCountries": [
                        { "ip": "192.0.2.9", "country": "XX" },
                        { "ip": "198.51.100.1", "country": "XX" },
                        { "ip": "198.51.100.2", "country": "XX" },
                    ],
                }),
                json!({
                    "sensor": "sensor1",
                    "target": {
                        "__typename": "SubjectTarget",
                        "primary": { "__typename": "SensorSubject", "sensor": "sensor1" },
                        "relatedIps": [{ "ip": "198.51.100.3", "role": "DESTINATION" }],
                        "window": window(1),
                    },
                    // A sensor subject has only its related IPs.
                    "endpointCountries": [{ "ip": "198.51.100.3", "country": "XX" }],
                }),
                json!({
                    "sensor": null,
                    "target": {
                        "__typename": "SubjectTarget",
                        "primary": {
                            "__typename": "ClusterSubject",
                            "clusteringModel": "7",
                            "clusterId": u32::MAX.to_string(),
                        },
                        "relatedIps": [],
                        "window": window(2),
                    },
                    "endpointCountries": [],
                }),
                json!({
                    "sensor": "sensor1",
                    "target": {
                        "__typename": "SubjectTarget",
                        "primary": {
                            "__typename": "NetworkSubject",
                            "customer": "3",
                            "name": "office",
                            "role": "ACTOR",
                        },
                        "relatedIps": [{ "ip": "198.51.100.4", "role": "SOURCE" }],
                        "window": window(3),
                    },
                    "endpointCountries": [{ "ip": "198.51.100.4", "country": "XX" }],
                }),
            ]
        );
    }

    #[tokio::test]
    async fn details_are_returned_exactly() {
        // Above 2^53, where a JSON number would lose precision.
        const WIDE_ENTRY_ID: u64 = (1 << 53) + 1;

        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            let events = store.events();
            for (second, detail) in [
                Detail::WatchlistMatch(WatchlistMatchDetail {
                    entry_id: WIDE_ENTRY_ID,
                    matched_side: EndpointRole::Destination,
                    raw_event_count: 12,
                    truncated_related_ips: u64::MAX,
                    closed_early: true,
                }),
                Detail::LockyRansomware,
                Detail::UnusualDestinationPattern(UnusualDestinationPatternDetail {
                    count: 40,
                    expected_mean: 2.5,
                    std_deviation: 0.5,
                    z_score: 75.0,
                    truncated_related_ips: 0,
                }),
            ]
            .into_iter()
            .enumerate()
            {
                let second = i64::try_from(second).unwrap();
                let event = subject_event(
                    at(second),
                    Some("sensor1"),
                    PrimarySubject::Sensor,
                    Vec::new(),
                    detail,
                );
                events.put_event(&event).unwrap();
            }
        }

        let fields = "detectionModel detail {
            __typename
            ... on WatchlistMatchDetail {
                entryId matchedSide rawEventCount truncatedRelatedIps closedEarly
            }
            ... on LockyRansomwareDetail { detectionModel }
            ... on UnusualDestinationPatternDetail { count expectedMean stdDeviation zScore }
        }";
        assert_eq!(
            nodes(&schema, fields).await,
            [
                json!({ "detectionModel": "WATCHLIST_MATCH", "detail": {
                    "__typename": "WatchlistMatchDetail",
                    "entryId": WIDE_ENTRY_ID.to_string(),
                    "matchedSide": "DESTINATION",
                    "rawEventCount": "12",
                    "truncatedRelatedIps": u64::MAX.to_string(),
                    "closedEarly": true,
                } }),
                json!({ "detectionModel": "LOCKY_RANSOMWARE", "detail": {
                    "__typename": "LockyRansomwareDetail",
                    "detectionModel": "LOCKY_RANSOMWARE",
                } }),
                json!({ "detectionModel": "UNUSUAL_DESTINATION_PATTERN", "detail": {
                    "__typename": "UnusualDestinationPatternDetail",
                    "count": "40",
                    "expectedMean": 2.5,
                    "stdDeviation": 0.5,
                    "zScore": 75.0,
                } }),
            ]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn label_db_match_and_far_outlier_details_are_returned_exactly() {
        use review_protocol::types::{FarOutlierDetail, LabelDbMatchDetail};

        // Above 2^53, where a JSON number would lose precision.
        const WIDE: u64 = (1 << 53) + 1;
        const RULE_CONFIDENCE: f32 = 0.7;
        const MATCH_SCORE: f32 = 0.3;

        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            let events = store.events();
            for (second, detail) in [
                Detail::LabelDbMatch(LabelDbMatchDetail {
                    label_db: "web-rules".to_string(),
                    rule_id: u32::MAX,
                    rule_name: "admin path probe".to_string(),
                    matched_to: "GET /admin".to_string(),
                    cluster_id: u32::MAX - 1,
                    rule_confidence: Some(RULE_CONFIDENCE),
                    match_score: MATCH_SCORE,
                }),
                Detail::LabelDbMatch(LabelDbMatchDetail {
                    label_db: "url-rules".to_string(),
                    rule_id: 0,
                    rule_name: "exact".to_string(),
                    matched_to: "example.com/x".to_string(),
                    cluster_id: 3,
                    rule_confidence: None,
                    match_score: 1.0,
                }),
                Detail::FarOutlier(FarOutlierDetail::Prefix {
                    rule_likeness: None,
                    nearest_cluster_id: Some(u32::MAX),
                    nearest_signature: Some("GET /api".to_string()),
                    matched_tokens: 2,
                    prefix_len: u32::MAX,
                    diverged_token: Some("v9".to_string()),
                    pattern_count: WIDE,
                    truncated_in_pattern: u64::MAX,
                }),
                Detail::FarOutlier(FarOutlierDetail::Prefix {
                    rule_likeness: None,
                    nearest_cluster_id: None,
                    nearest_signature: None,
                    matched_tokens: 0,
                    prefix_len: 0,
                    diverged_token: None,
                    pattern_count: 1,
                    truncated_in_pattern: 0,
                }),
            ]
            .into_iter()
            .enumerate()
            {
                let second = i64::try_from(second).unwrap();
                let event = subject_event(
                    at(second),
                    Some("sensor1"),
                    PrimarySubject::Sensor,
                    Vec::new(),
                    detail,
                );
                events.put_event(&event).unwrap();
            }
        }

        let fields = "detectionModel detail {
            __typename
            ... on LabelDbMatchDetail {
                labelDb ruleId ruleName matchedTo clusterId ruleConfidence matchScore
            }
            ... on FarOutlierDetail {
                prefix {
                    nearestClusterId nearestSignature matchedTokens prefixLen divergedToken
                    patternCount truncatedInPattern
                }
            }
        }";
        assert_eq!(
            nodes(&schema, fields).await,
            [
                json!({ "detectionModel": "LABEL_DB_MATCH", "detail": {
                    "__typename": "LabelDbMatchDetail",
                    "labelDb": "web-rules",
                    "ruleId": u32::MAX.to_string(),
                    "ruleName": "admin path probe",
                    "matchedTo": "GET /admin",
                    "clusterId": (u32::MAX - 1).to_string(),
                    "ruleConfidence": f64::from(RULE_CONFIDENCE),
                    "matchScore": f64::from(MATCH_SCORE),
                } }),
                json!({ "detectionModel": "LABEL_DB_MATCH", "detail": {
                    "__typename": "LabelDbMatchDetail",
                    "labelDb": "url-rules",
                    "ruleId": "0",
                    "ruleName": "exact",
                    "matchedTo": "example.com/x",
                    "clusterId": "3",
                    "ruleConfidence": null,
                    "matchScore": 1.0,
                } }),
                json!({ "detectionModel": "FAR_OUTLIER", "detail": {
                    "__typename": "FarOutlierDetail",
                    "prefix": {
                        "nearestClusterId": u32::MAX.to_string(),
                        "nearestSignature": "GET /api",
                        "matchedTokens": "2",
                        "prefixLen": u32::MAX.to_string(),
                        "divergedToken": "v9",
                        "patternCount": WIDE.to_string(),
                        "truncatedInPattern": u64::MAX.to_string(),
                    },
                } }),
                json!({ "detectionModel": "FAR_OUTLIER", "detail": {
                    "__typename": "FarOutlierDetail",
                    "prefix": {
                        "nearestClusterId": null,
                        "nearestSignature": null,
                        "matchedTokens": "0",
                        "prefixLen": "0",
                        "divergedToken": null,
                        "patternCount": "1",
                        "truncatedInPattern": "0",
                    },
                } }),
            ]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn raw_event_clustering_details_are_returned_exactly() {
        use review_protocol::types::{
            ClusterInflowSurgeDetail, ClusterNoveltyDetail, ClusterShape, RepeatedOutlierDetail,
            RepresentativeEvent, SourceConcentratedOutlierDetail,
        };

        const NANOS: i64 = 1_700_000_000_123_456_789;
        const TIME: &str = "2023-11-14T22:13:20.123456789Z";
        let representatives = || {
            vec![RepresentativeEvent {
                sensor: "sensor1".into(),
                time: NANOS,
            }]
        };
        let representative_json = json!([{ "sensor": "sensor1", "time": TIME }]);
        let cluster = || {
            Some(PrimarySubject::Cluster {
                clustering_model: 7,
                cluster_id: u32::MAX,
            })
        };
        let novelty = ClusterNoveltyDetail {
            rule_likeness: None,
            created_at: NANOS,
            age_seconds: u64::MAX,
            first_seen: Some(NANOS),
            outlier_rounds: Some(u32::MAX),
            cumulative: u64::MAX,
            this_round: u64::MAX,
            sources: u32::MAX,
            top_sources: vec!["192.0.2.1".into()],
            truncated_related_ips: u64::MAX,
            shape: ClusterShape::Prefix {
                signature: "GET /admin".into(),
            },
            representatives: representatives(),
        };
        let novelty_json = json!({
            "__typename": "ClusterNoveltyDetail", "createdAt": TIME, "ageSeconds": u64::MAX.to_string(),
            "firstSeen": TIME, "outlierRounds": u32::MAX.to_string(), "cumulative": u64::MAX.to_string(),
            "thisRound": u64::MAX.to_string(), "sources": u32::MAX.to_string(), "topSources": ["192.0.2.1"],
            "truncatedRelatedIps": u64::MAX.to_string(), "shape": {"prefix": {"signature": "GET /admin"}, "profile": null},
            "representatives": representative_json,
        });
        let mut empty_novelty_json = novelty_json.clone();
        empty_novelty_json["firstSeen"] = Value::Null;
        empty_novelty_json["outlierRounds"] = Value::Null;
        empty_novelty_json["shape"] = json!({"prefix": null, "profile": {"columns": []}});
        empty_novelty_json["representatives"] = json!([]);
        let cases = [
            (
                Detail::RepeatedOutlier(RepeatedOutlierDetail {
                    rule_likeness: None,
                    pattern: "GET /admin".into(),
                    first_seen: NANOS,
                    rounds: u32::MAX,
                    cumulative: u64::MAX,
                    this_round: u64::MAX,
                    sources: u32::MAX,
                    top_sources: vec!["192.0.2.1".into()],
                    truncated_in_pattern: u64::MAX,
                }),
                None,
                json!({
                    "__typename": "RepeatedOutlierDetail", "pattern": "GET /admin", "firstSeen": TIME,
                    "rounds": u32::MAX.to_string(), "cumulative": u64::MAX.to_string(), "thisRound": u64::MAX.to_string(),
                    "sources": u32::MAX.to_string(), "topSources": ["192.0.2.1"], "truncatedInPattern": u64::MAX.to_string(),
                }),
            ),
            (
                Detail::SourceConcentratedOutlier(SourceConcentratedOutlierDetail {
                    outliers: u64::MAX,
                    events: u64::MAX,
                    base_rate: 0.25,
                    distinct_shapes: u32::MAX,
                    top_shapes: vec!["GET /admin".into(), "7".into()],
                    top_destinations: vec!["192.0.2.2".into()],
                    representatives: representatives(),
                }),
                Some(PrimarySubject::Host {
                    ip: addr("192.0.2.1"),
                    role: ThreatRole::Actor,
                }),
                json!({
                    "__typename": "SourceConcentratedOutlierDetail", "outliers": u64::MAX.to_string(), "events": u64::MAX.to_string(),
                    "baseRate": 0.25, "distinctShapes": u32::MAX.to_string(), "topShapes": ["GET /admin", "7"],
                    "topDestinations": ["192.0.2.2"], "representatives": representative_json,
                }),
            ),
            (
                Detail::ClusterNovelty(novelty.clone()),
                cluster(),
                novelty_json,
            ),
            (
                Detail::ClusterNovelty(ClusterNoveltyDetail {
                    first_seen: None,
                    outlier_rounds: None,
                    shape: ClusterShape::Profile { columns: vec![] },
                    representatives: vec![],
                    ..novelty
                }),
                cluster(),
                empty_novelty_json,
            ),
            (
                Detail::ClusterInflowSurge(ClusterInflowSurgeDetail {
                    rule_likeness: None,
                    inflow: u64::MAX,
                    carried_inflow: u64::MAX,
                    expected: 2.5,
                    ratio: 4.0,
                    top_sources: vec![("192.0.2.1".into(), u64::MAX)],
                    truncated_related_ips: u64::MAX,
                    shape: ClusterShape::Profile {
                        columns: vec![
                            ("duration".into(), "42".into()),
                            ("method".into(), "GET".into()),
                        ],
                    },
                    representatives: representatives(),
                }),
                cluster(),
                json!({
                    "__typename": "ClusterInflowSurgeDetail", "inflow": u64::MAX.to_string(), "carriedInflow": u64::MAX.to_string(),
                    "expected": 2.5, "ratio": 4.0, "topSources": [{"source": "192.0.2.1", "count": u64::MAX.to_string()}],
                    "truncatedRelatedIps": u64::MAX.to_string(),
                    "shape": {"prefix": null, "profile": {"columns": [{"name": "duration", "value": "42"}, {"name": "method", "value": "GET"}]}},
                    "representatives": representative_json,
                }),
            ),
        ];
        let schema = TestSchema::new().await;
        let mut expected = Vec::new();
        for (second, (detail, primary, json)) in cases.into_iter().enumerate() {
            let time = at(i64::try_from(second).unwrap());
            let mut event = if let Some(primary) = primary {
                subject_event(time, Some("sensor1"), primary, vec![], detail)
            } else {
                raw_event(
                    time,
                    "sensor1",
                    RawEventKind::Http,
                    RawEventBody::Http(zero_body()),
                    detail,
                )
            };
            event.raw_event_kind = RawEventKind::Http;
            event.validate().unwrap();
            schema.store().events().put_event(&event).unwrap();
            expected.push(json!({"detail": json}));
        }
        assert_eq!(nodes(&schema, "detail {
            __typename
            ... on RepeatedOutlierDetail { pattern firstSeen rounds cumulative thisRound sources topSources truncatedInPattern }
            ... on SourceConcentratedOutlierDetail { outliers events baseRate distinctShapes topShapes topDestinations representatives { sensor time } }
            ... on ClusterNoveltyDetail { createdAt ageSeconds firstSeen outlierRounds cumulative thisRound sources topSources truncatedRelatedIps shape { prefix { signature } profile { columns { name value } } } representatives { sensor time } }
            ... on ClusterInflowSurgeDetail { inflow carriedInflow expected ratio topSources { source count } truncatedRelatedIps shape { prefix { signature } profile { columns { name value } } } representatives { sensor time } }
        }").await, expected);
    }

    #[tokio::test]
    async fn far_outlier_centroid_and_joint_forms_are_returned_exactly() {
        use review_protocol::types::FarOutlierDetail;

        let schema = TestSchema::new().await;
        let mut expected = Vec::new();
        for (index, nearest_cluster_id) in [None, Some(u32::MAX)].into_iter().enumerate() {
            for joint in [false, true] {
                let detail = if joint {
                    FarOutlierDetail::Joint {
                        nearest_cluster_id,
                        distance: 0.5,
                        eps: 0.4,
                        prefix_share: 0.75,
                        numeric_share: 0.25,
                        top_columns: vec![("duration".into(), 0.25)],
                    }
                } else {
                    FarOutlierDetail::Centroid {
                        nearest_cluster_id,
                        distance: 0.5,
                        eps: 0.4,
                        top_columns: vec![("duration".into(), 0.25)],
                    }
                };
                let event = raw_event(
                    at(i64::try_from(index * 2 + usize::from(joint)).unwrap()),
                    "sensor1",
                    RawEventKind::Http,
                    RawEventBody::Http(zero_body()),
                    Detail::FarOutlier(detail),
                );
                event.validate().unwrap();
                schema.store().events().put_event(&event).unwrap();
                let mut form = json!({"nearestClusterId": nearest_cluster_id.map(|n| n.to_string()),
                    "distance": 0.5, "eps": 0.4, "topColumns": [{"name": "duration", "share": 0.25}]});
                let mut detail = json!({"prefix": null, "centroid": null, "joint": null});
                if joint {
                    form["prefixShare"] = json!(0.75);
                    form["numericShare"] = json!(0.25);
                    detail["joint"] = form;
                } else {
                    detail["centroid"] = form;
                }
                expected.push(json!({"detail": detail}));
            }
        }
        let prefix = FarOutlierDetail::Prefix {
            rule_likeness: None,
            nearest_cluster_id: None,
            nearest_signature: None,
            matched_tokens: 0,
            prefix_len: 0,
            diverged_token: None,
            pattern_count: 1,
            truncated_in_pattern: 0,
        };
        let event = raw_event(
            at(4),
            "sensor1",
            RawEventKind::Http,
            RawEventBody::Http(zero_body()),
            Detail::FarOutlier(prefix),
        );
        event.validate().unwrap();
        schema.store().events().put_event(&event).unwrap();
        expected.push(
            json!({"detail": {"prefix": {"patternCount": "1"}, "centroid": null, "joint": null}}),
        );
        assert_eq!(nodes(&schema, "detail { ... on FarOutlierDetail {
            prefix { patternCount }
            centroid { nearestClusterId distance eps topColumns { name share } }
            joint { nearestClusterId distance eps prefixShare numericShare topColumns { name share } }
        } }").await, expected);
    }

    /// The four details with rule likeness return it as stored, whatever the
    /// rules and the digest in use are.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rule_likeness_of_details_is_returned_as_stored() {
        use review_protocol::types::{
            ClusterInflowSurgeDetail, ClusterNoveltyDetail, ClusterShape, FarOutlierDetail,
            NotComparedReason, RepeatedOutlierDetail, RuleCandidate, RuleLikeness, RuleMember,
            SignatureSource,
        };

        const LIKENESS: &str = "ruleLikeness {
            __typename
            ... on RuleNotCompared { reason }
            ... on RuleComparison {
                rulesDigest measuredAt rules rulesSkipped sourceSamples recordSamples total
                valueTruncated rulesUnchecked siteWordsKnown rulesTurnedOff
                candidates { matchedWords matchedTotal membersTotal highestSeverity
                    members { source ruleId title author classification techniques severity
                        similarity evidence matchedSourceSamples matchedRecordSamples missingWords
                        otherWords conditionsUnread exclusionUnread } }
            }
        }";
        const DIGEST: [u8; 32] = [0xab; 32];

        let compared = |candidates, total| RuleLikeness::Compared {
            rules_digest: DIGEST,
            measured_at: 1_700_000_000_123_456_789,
            rules: u32::MAX,
            rules_skipped: 2,
            source_samples: 3,
            record_samples: 4,
            total,
            value_truncated: true,
            rules_unchecked: 5,
            site_words_known: true,
            candidates,
        };
        let compared_json = |candidates: Value, total: &str| {
            json!({
                "__typename": "RuleComparison", "rulesDigest": "ab".repeat(32),
                "measuredAt": "2023-11-14T22:13:20.123456789Z", "rules": u32::MAX.to_string(),
                "rulesSkipped": "2", "sourceSamples": "3", "recordSamples": "4", "total": total,
                "valueTruncated": true, "rulesUnchecked": "5", "siteWordsKnown": true,
                "rulesTurnedOff": false, "candidates": candidates,
            })
        };
        // The most severe rule is not listed, and the lists are in no order.
        let candidates = vec![RuleCandidate {
            matched_words: vec!["b".into(), "a".into()],
            matched_total: 20,
            members: vec![
                RuleMember {
                    source: SignatureSource::SnortCommunity,
                    rule_id: "2".into(),
                    title: "second".into(),
                    author: Some("a".repeat(1024)),
                    classification: Some("class".into()),
                    techniques: vec!["T2".into(), "T1".into()],
                    severity: Some("low".into()),
                    similarity: 0.5,
                    evidence: 0.25,
                    matched_source_samples: 6,
                    matched_record_samples: 7,
                    missing_words: 8,
                    other_words: 9,
                    conditions_unread: true,
                    exclusion_unread: false,
                },
                RuleMember {
                    source: SignatureSource::EtOpen,
                    rule_id: "1".into(),
                    title: "first".into(),
                    author: None,
                    classification: None,
                    techniques: vec![],
                    severity: None,
                    similarity: 0.75,
                    evidence: 0.5,
                    matched_source_samples: 1,
                    matched_record_samples: 1,
                    missing_words: 0,
                    other_words: 0,
                    conditions_unread: false,
                    exclusion_unread: true,
                },
            ],
            members_total: 3,
            members_max_severity: Some("Critical".into()),
        }];
        let candidates_json = json!([{
            "matchedWords": ["b", "a"], "matchedTotal": "20", "membersTotal": "3",
            "highestSeverity": "Critical",
            "members": [
                {
                    "source": "SNORT_COMMUNITY", "ruleId": "2", "title": "second",
                    "author": "a".repeat(1024), "classification": "class",
                    "techniques": ["T2", "T1"], "severity": "low", "similarity": 0.5,
                    "evidence": 0.25, "matchedSourceSamples": "6", "matchedRecordSamples": "7",
                    "missingWords": "8", "otherWords": "9", "conditionsUnread": true,
                    "exclusionUnread": false,
                },
                {
                    "source": "ET_OPEN", "ruleId": "1", "title": "first", "author": null,
                    "classification": null, "techniques": [], "severity": null,
                    "similarity": 0.75, "evidence": 0.5, "matchedSourceSamples": "1",
                    "matchedRecordSamples": "1", "missingWords": "0", "otherWords": "0",
                    "conditionsUnread": false, "exclusionUnread": true,
                },
            ],
        }]);
        let mut results = vec![
            (None, Value::Null),
            (
                Some(compared(candidates, 11)),
                compared_json(candidates_json, "11"),
            ),
            (Some(compared(vec![], 0)), compared_json(json!([]), "0")),
            (Some(compared(vec![], 3)), compared_json(json!([]), "3")),
        ];
        for (reason, name) in [
            (NotComparedReason::Disabled, "DISABLED"),
            (NotComparedReason::TooFewRules, "TOO_FEW_RULES"),
            (NotComparedReason::TooFewSamples, "TOO_FEW_SAMPLES"),
            (NotComparedReason::OutOfTime, "OUT_OF_TIME"),
            (NotComparedReason::NotCarried, "NOT_CARRIED"),
        ] {
            results.push((
                Some(RuleLikeness::NotCompared { reason }),
                json!({ "__typename": "RuleNotCompared", "reason": name }),
            ));
        }

        let schema = TestSchema::new().await;
        let mut expected = Vec::new();
        let mut second = 0;
        for (rule_likeness, result) in results {
            let shape = ClusterShape::Prefix {
                signature: "GET /admin".into(),
            };
            let details = [
                Detail::FarOutlier(FarOutlierDetail::Prefix {
                    rule_likeness: rule_likeness.clone(),
                    nearest_cluster_id: None,
                    nearest_signature: None,
                    matched_tokens: 0,
                    prefix_len: 0,
                    diverged_token: None,
                    pattern_count: 1,
                    truncated_in_pattern: 0,
                }),
                Detail::RepeatedOutlier(RepeatedOutlierDetail {
                    rule_likeness: rule_likeness.clone(),
                    pattern: "GET /admin".into(),
                    first_seen: 0,
                    rounds: 1,
                    cumulative: 1,
                    this_round: 1,
                    sources: 1,
                    top_sources: vec![],
                    truncated_in_pattern: 0,
                }),
                Detail::ClusterNovelty(ClusterNoveltyDetail {
                    rule_likeness: rule_likeness.clone(),
                    created_at: 0,
                    age_seconds: 0,
                    first_seen: None,
                    outlier_rounds: None,
                    cumulative: 1,
                    this_round: 1,
                    sources: 1,
                    top_sources: vec![],
                    truncated_related_ips: 0,
                    shape: shape.clone(),
                    representatives: vec![],
                }),
                Detail::ClusterInflowSurge(ClusterInflowSurgeDetail {
                    rule_likeness,
                    inflow: 1,
                    carried_inflow: 0,
                    expected: 0.5,
                    ratio: 2.0,
                    top_sources: vec![],
                    truncated_related_ips: 0,
                    shape,
                    representatives: vec![],
                }),
            ];
            for detail in details {
                let far_outlier = matches!(detail, Detail::FarOutlier(_));
                let event = subject_event(
                    at(second),
                    Some("sensor1"),
                    PrimarySubject::Sensor,
                    vec![],
                    detail,
                );
                second += 1;
                schema.store().events().put_event(&event).unwrap();
                let result = json!({ "ruleLikeness": result });
                expected.push(json!({ "detail": if far_outlier {
                    json!({ "prefix": result })
                } else {
                    result
                } }));
            }
        }
        let fields = format!(
            "detail {{
                ... on FarOutlierDetail {{ prefix {{ {LIKENESS} }} }}
                ... on RepeatedOutlierDetail {{ {LIKENESS} }}
                ... on ClusterNoveltyDetail {{ {LIKENESS} }}
                ... on ClusterInflowSurgeDetail {{ {LIKENESS} }}
            }}"
        );
        // No digest and every source off, then the sources on with the digest
        // of the results, then a listed rule turned off and another digest.
        assert_eq!(nodes(&schema, &fields).await, expected);
        for source in [SignatureSource::EtOpen, SignatureSource::SnortCommunity] {
            let store = schema.store();
            store.set_signature_source_enabled(source, true).unwrap();
        }
        schema.store().set_rule_outlines_digest(&DIGEST).unwrap();
        assert_eq!(nodes(&schema, &fields).await, expected);
        schema
            .store()
            .disable_signature_rule(SignatureSource::SnortCommunity, "2", "admin", at(0))
            .unwrap();
        schema.store().set_rule_outlines_digest(&[1; 32]).unwrap();
        assert_eq!(nodes(&schema, &fields).await, expected);
    }

    #[tokio::test]
    async fn a_representative_event_finds_its_event_by_raw_event_key() {
        use review_protocol::types::{
            RepeatedOutlierDetail, RepresentativeEvent, SourceConcentratedOutlierDetail,
        };

        let schema = TestSchema::new().await;
        let time = Timestamp::from_nanosecond(1_700_000_000_123_456_789).unwrap();
        let repeated = raw_event(
            time,
            "sensor1",
            RawEventKind::Http,
            RawEventBody::Http(zero_body()),
            Detail::RepeatedOutlier(RepeatedOutlierDetail {
                rule_likeness: None,
                pattern: "GET /".into(),
                first_seen: i64::try_from(time.as_nanosecond()).unwrap(),
                rounds: 2,
                cumulative: 2,
                this_round: 1,
                sources: 1,
                top_sources: vec![],
                truncated_in_pattern: 0,
            }),
        );
        repeated.validate().unwrap();
        let id = schema
            .store()
            .events()
            .put_event(&repeated)
            .unwrap()
            .to_string();
        let mut source = subject_event(
            at(1),
            Some("sensor1"),
            PrimarySubject::Host {
                ip: addr("192.0.2.1"),
                role: ThreatRole::Actor,
            },
            vec![],
            Detail::SourceConcentratedOutlier(SourceConcentratedOutlierDetail {
                outliers: 1,
                events: 10,
                base_rate: 0.01,
                distinct_shapes: 1,
                top_shapes: vec![],
                top_destinations: vec![],
                representatives: vec![RepresentativeEvent {
                    sensor: "sensor1".into(),
                    time: i64::try_from(time.as_nanosecond()).unwrap(),
                }],
            }),
        );
        source.raw_event_kind = RawEventKind::Http;
        source.validate().unwrap();
        schema.store().events().put_event(&source).unwrap();
        let rows = nodes(&schema, "rawEventKind detail { ... on SourceConcentratedOutlierDetail { representatives { sensor time } } }").await;
        let source = rows
            .iter()
            .find(|r| r["detail"].get("representatives").is_some())
            .unwrap();
        let representative = &source["detail"]["representatives"][0];
        assert_eq!(representative["time"], time.to_string());
        let result = data(&schema, &format!("{{ detectionEventsByRawEventKeys(keys: [{{ rawEventKind: {}, sensor: {}, time: {} }}]) {{ id }} }}",
            source["rawEventKind"].as_str().unwrap(), representative["sensor"], representative["time"])).await;
        assert_eq!(
            result,
            json!({"detectionEventsByRawEventKeys": [[{"id": id}]]})
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn every_other_detail_is_returned_as_its_own_member() {
        use review_protocol::types::{
            CryptocurrencyMiningPoolDetail, ExternalDdosDetail, FtpBruteForceDetail,
            MultiHostPortScanDetail, PortScanDetail, RdpBruteForceDetail,
            RepeatedHttpSessionsDetail,
        };

        // `details_are_returned_exactly` covers the other three details.
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            let events = store.events();
            for (second, detail) in [
                Detail::CryptocurrencyMiningPool(CryptocurrencyMiningPoolDetail {
                    coins: vec!["XMR".to_string(), "BTC".to_string()],
                }),
                Detail::SuspiciousTlsTraffic,
                Detail::PortScan(PortScanDetail {
                    resp_ports: vec![22, 80, 443],
                    proto: 6,
                }),
                Detail::MultiHostPortScan(MultiHostPortScanDetail {
                    resp_port: 445,
                    proto: 6,
                    truncated_related_ips: u64::MAX,
                }),
                Detail::ExternalDdos(ExternalDdosDetail {
                    proto: 17,
                    truncated_related_ips: 3,
                }),
                Detail::RdpBruteForce(RdpBruteForceDetail {
                    proto: 6,
                    truncated_related_ips: 0,
                }),
                Detail::FtpBruteForce(FtpBruteForceDetail {
                    resp_port: 21,
                    proto: 6,
                    user_list: vec!["admin".to_string(), "root".to_string()],
                    is_internal: true,
                    refused_logins: 300,
                }),
                Detail::RepeatedHttpSessions(RepeatedHttpSessionsDetail {
                    orig_port: 50000,
                    resp_port: 8080,
                    proto: 6,
                }),
                Detail::FtpPlainText,
                Detail::LdapPlainText,
                Detail::NonBrowser,
                Detail::TorExitNode,
                Detail::DomainGenerationAlgorithm,
                Detail::DnsCovertChannel,
            ]
            .into_iter()
            .enumerate()
            {
                let event = subject_event(
                    at(i64::try_from(second).unwrap()),
                    Some("sensor1"),
                    PrimarySubject::Sensor,
                    Vec::new(),
                    detail,
                );
                events.put_event(&event).unwrap();
            }
        }

        let fields = "detectionModel detail {
            __typename
            ... on CryptocurrencyMiningPoolDetail { coins }
            ... on SuspiciousTlsTrafficDetail { detectionModel }
            ... on PortScanDetail { respPorts proto }
            ... on MultiHostPortScanDetail { respPort proto truncatedRelatedIps }
            ... on ExternalDdosDetail { proto truncatedRelatedIps }
            ... on RdpBruteForceDetail { proto truncatedRelatedIps }
            ... on FtpBruteForceDetail { respPort proto userList isInternal refusedLogins }
            ... on RepeatedHttpSessionsDetail { origPort respPort proto }
            ... on FtpPlainTextDetail { detectionModel }
            ... on LdapPlainTextDetail { detectionModel }
            ... on NonBrowserDetail { detectionModel }
            ... on TorExitNodeDetail { detectionModel }
            ... on DomainGenerationAlgorithmDetail { detectionModel }
            ... on DnsCovertChannelDetail { detectionModel }
        }";
        // A detail that carries nothing reports the model of its own event.
        let empty = |model: &str, member: &str| {
            json!({ "detectionModel": model, "detail": {
                "__typename": member,
                "detectionModel": model,
            } })
        };
        assert_eq!(
            nodes(&schema, fields).await,
            [
                json!({ "detectionModel": "CRYPTOCURRENCY_MINING_POOL", "detail": {
                    "__typename": "CryptocurrencyMiningPoolDetail",
                    "coins": ["XMR", "BTC"],
                } }),
                empty("SUSPICIOUS_TLS_TRAFFIC", "SuspiciousTlsTrafficDetail"),
                json!({ "detectionModel": "PORT_SCAN", "detail": {
                    "__typename": "PortScanDetail",
                    "respPorts": [22, 80, 443],
                    "proto": 6,
                } }),
                json!({ "detectionModel": "MULTI_HOST_PORT_SCAN", "detail": {
                    "__typename": "MultiHostPortScanDetail",
                    "respPort": 445,
                    "proto": 6,
                    "truncatedRelatedIps": u64::MAX.to_string(),
                } }),
                json!({ "detectionModel": "EXTERNAL_DDOS", "detail": {
                    "__typename": "ExternalDdosDetail",
                    "proto": 17,
                    "truncatedRelatedIps": "3",
                } }),
                json!({ "detectionModel": "RDP_BRUTE_FORCE", "detail": {
                    "__typename": "RdpBruteForceDetail",
                    "proto": 6,
                    "truncatedRelatedIps": "0",
                } }),
                json!({ "detectionModel": "FTP_BRUTE_FORCE", "detail": {
                    "__typename": "FtpBruteForceDetail",
                    "respPort": 21,
                    "proto": 6,
                    "userList": ["admin", "root"],
                    "isInternal": true,
                    "refusedLogins": "300",
                } }),
                json!({ "detectionModel": "REPEATED_HTTP_SESSIONS", "detail": {
                    "__typename": "RepeatedHttpSessionsDetail",
                    "origPort": 50000,
                    "respPort": 8080,
                    "proto": 6,
                } }),
                empty("FTP_PLAIN_TEXT", "FtpPlainTextDetail"),
                empty("LDAP_PLAIN_TEXT", "LdapPlainTextDetail"),
                empty("NON_BROWSER", "NonBrowserDetail"),
                empty("TOR_EXIT_NODE", "TorExitNodeDetail"),
                empty(
                    "DOMAIN_GENERATION_ALGORITHM",
                    "DomainGenerationAlgorithmDetail"
                ),
                empty("DNS_COVERT_CHANNEL", "DnsCovertChannelDetail"),
            ]
        );
    }

    #[tokio::test]
    async fn ftp_brute_force_returns_stored_counts_and_user_order() {
        use review_protocol::types::FtpBruteForceDetail;

        let schema = TestSchema::new().await;
        let mut expected = Vec::new();
        {
            let store = schema.store();
            let events = store.events();
            for (second, (refused_logins, user_list)) in [
                (300, vec!["root".to_string(), "admin".to_string()]),
                (u64::MAX, vec!["bob".to_string()]),
                (12, Vec::new()),
                (0, Vec::new()),
            ]
            .into_iter()
            .enumerate()
            {
                expected.push(json!({ "detail": {
                    "respPort": 21,
                    "proto": 6,
                    "userList": user_list,
                    "isInternal": true,
                    "refusedLogins": refused_logins.to_string(),
                } }));
                let event = subject_event(
                    at(i64::try_from(second).unwrap()),
                    Some("sensor1"),
                    PrimarySubject::Sensor,
                    Vec::new(),
                    Detail::FtpBruteForce(FtpBruteForceDetail {
                        resp_port: 21,
                        proto: 6,
                        user_list,
                        is_internal: true,
                        refused_logins,
                    }),
                );
                events.put_event(&event).unwrap();
            }
        }
        assert_eq!(
            nodes(
                &schema,
                "detail { ... on FtpBruteForceDetail { respPort proto userList isInternal refusedLogins } }",
            )
            .await,
            expected,
        );
    }

    #[tokio::test]
    async fn signature_details_preserve_every_field_and_have_distinct_types() {
        use review_protocol::types::{SignatureMatchDetail, SignatureSource};
        let detail = SignatureMatchDetail {
            source: SignatureSource::SigmaHq,
            source_version: "release".into(),
            converter_version: "converter".into(),
            rule_id: "rule".into(),
            rule_revision: Some("3".into()),
            rule_title: "Title".into(),
            classification: Some("class".into()),
            techniques: vec!["T1059.001".into()],
            severity: "high".into(),
            author: Some("Author".into()),
            matched_fields: vec!["CommandLine".into()],
            home_net_fallback: true,
            event_channel: Some("Security".into()),
            event_id: Some(u32::MAX),
        };
        let schema = TestSchema::new().await;
        for (second, detail) in [
            Detail::EtSignature(detail.clone()),
            Detail::EtPolicySignature(detail.clone()),
            Detail::SigmaSignature(detail),
        ]
        .into_iter()
        .enumerate()
        {
            schema
                .store()
                .events()
                .put_event(&raw_event(
                    at(i64::try_from(second).unwrap()),
                    "sensor1",
                    RawEventKind::Conn,
                    RawEventBody::Conn(conn_body(addr("10.0.0.1"), addr("10.0.0.2"))),
                    detail,
                ))
                .unwrap();
        }
        let fields = "source sourceVersion converterVersion ruleId ruleRevision ruleTitle classification techniques severity author matchedFields homeNetFallback eventChannel eventId";
        let query = format!(
            "detectionModel detail {{__typename ... on EtSignatureDetail {{{fields}}} ... on EtPolicySignatureDetail {{{fields}}} ... on SigmaSignatureDetail {{{fields}}}}}"
        );
        let expected: Vec<_> = [("ET_SIGNATURE","EtSignatureDetail"),("ET_POLICY_SIGNATURE","EtPolicySignatureDetail"),("SIGMA_SIGNATURE","SigmaSignatureDetail")].into_iter().map(|(model,name)| json!({"detectionModel":model,"detail":{"__typename":name,"source":"SIGMA_HQ","sourceVersion":"release","converterVersion":"converter","ruleId":"rule","ruleRevision":"3","ruleTitle":"Title","classification":"class","techniques":["T1059.001"],"severity":"high","author":"Author","matchedFields":["CommandLine"],"homeNetFallback":true,"eventChannel":"Security","eventId":u32::MAX.to_string()}})).collect();
        assert_eq!(nodes(&schema, &query).await, expected);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // Full and nullable details, filtering and counts share stored events.
    async fn snort_details_preserve_fields_and_filter_and_count_the_model() {
        use review_protocol::types::{SignatureMatchDetail, SignatureSource};

        let schema = TestSchema::new().await;
        let full = SignatureMatchDetail {
            source: SignatureSource::SnortCommunity,
            source_version: "release".into(),
            converter_version: "converter".into(),
            rule_id: "1000001".into(),
            rule_revision: Some("7".into()),
            rule_title: "Title".into(),
            classification: Some("class".into()),
            techniques: vec!["T1190".into()],
            severity: "Major".into(),
            author: Some("Author".into()),
            matched_fields: vec!["http.uri".into()],
            home_net_fallback: true,
            event_channel: Some("channel".into()),
            event_id: Some(u32::MAX),
        };
        let empty = SignatureMatchDetail {
            rule_revision: None,
            classification: None,
            author: None,
            event_channel: None,
            event_id: None,
            severity: "Minor".into(),
            techniques: Vec::new(),
            matched_fields: Vec::new(),
            home_net_fallback: false,
            ..full.clone()
        };
        for (second, detail) in [
            Detail::SnortSignature(full.clone()),
            Detail::SnortSignature(empty),
            Detail::EtSignature(SignatureMatchDetail {
                source: SignatureSource::EtOpen,
                ..full.clone()
            }),
            Detail::EtPolicySignature(SignatureMatchDetail {
                source: SignatureSource::EtOpen,
                ..full.clone()
            }),
            Detail::SigmaSignature(SignatureMatchDetail {
                source: SignatureSource::SigmaHq,
                ..full.clone()
            }),
            Detail::AgenticAttackSignature(SignatureMatchDetail {
                source: SignatureSource::AgenticAttackDetections,
                ..full
            }),
        ]
        .into_iter()
        .enumerate()
        {
            let event = raw_event(
                at(i64::try_from(second).unwrap()),
                "sensor1",
                RawEventKind::Http,
                RawEventBody::Http(zero_body()),
                detail,
            );
            event.validate().unwrap();
            schema.store().events().put_event(&event).unwrap();
        }
        let fields = "source sourceVersion converterVersion ruleId ruleRevision ruleTitle classification techniques severity author matchedFields homeNetFallback eventChannel eventId";
        let query = format!(
            "{{eventList(filter:{{detectionModels:[SNORT_SIGNATURE]}}){{totalCount edges{{node{{detectionModel detail{{__typename ... on SnortSignatureDetail{{{fields}}}}}}}}}}}}}"
        );
        let result = data(&schema, &query).await;
        assert_eq!(
            result,
            json!({"eventList":{"totalCount":"2","edges":[
                {"node":{"detectionModel":"SNORT_SIGNATURE","detail":{
                    "__typename":"SnortSignatureDetail","source":"SNORT_COMMUNITY","sourceVersion":"release","converterVersion":"converter",
                    "ruleId":"1000001","ruleRevision":"7","ruleTitle":"Title","classification":"class","techniques":["T1190"],"severity":"Major",
                    "author":"Author","matchedFields":["http.uri"],"homeNetFallback":true,"eventChannel":"channel","eventId":u32::MAX.to_string(),
                }}},
                {"node":{"detectionModel":"SNORT_SIGNATURE","detail":{
                    "__typename":"SnortSignatureDetail","source":"SNORT_COMMUNITY","sourceVersion":"release","converterVersion":"converter",
                    "ruleId":"1000001","ruleRevision":null,"ruleTitle":"Title","classification":null,"techniques":[],"severity":"Minor",
                    "author":null,"matchedFields":[],"homeNetFallback":false,"eventChannel":null,"eventId":null,
                }}},
            ]}})
        );
        let result = data(
            &schema,
            "{eventCountsByDetectionModel(filter:{},first:10){values counts}}",
        )
        .await;
        let counts = &result["eventCountsByDetectionModel"];
        let actual: std::collections::BTreeMap<_, _> = counts["values"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .zip(
                counts["counts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value.as_u64().unwrap()),
            )
            .collect();
        assert_eq!(
            actual,
            std::collections::BTreeMap::from([
                ("SNORT_SIGNATURE", 2),
                ("ET_SIGNATURE", 1),
                ("ET_POLICY_SIGNATURE", 1),
                ("SIGMA_SIGNATURE", 1),
                ("AGENTIC_ATTACK_SIGNATURE", 1),
            ])
        );
        let filtered = data(&schema, "{eventCountsByDetectionModel(filter:{detectionModels:[SNORT_SIGNATURE]},first:10){values counts}}").await;
        assert_eq!(
            filtered,
            json!({"eventCountsByDetectionModel":{"values":["SNORT_SIGNATURE"],"counts":[2]}})
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // Full and sparse details share filtering, counts and raw-event assertions.
    async fn yara_details_preserve_attribution_locations_and_amsi_and_filter_the_model() {
        use review_protocol::types::{
            EventCategory, SignatureMatchDetail, SignatureSource, YaraMatchedRule,
            YaraMatchedString, YaraRulesByAuthor, YaraSignatureDetail,
        };

        let schema = TestSchema::new().await;
        let author = "가상 작가".repeat(50);
        let long_id = "InventedRule".repeat(30);
        assert!(author.len() > 256 && long_id.len() > 256);
        let full = YaraSignatureDetail {
            source: SignatureSource::YaraForge,
            source_version: "made-up-release".into(),
            converter_version: "made-up-converter".into(),
            rules: (0..16)
                .map(|index| YaraMatchedRule {
                    id: format!("{long_id}_{index}"),
                    title: format!("Made-up title {index}"),
                    author: author.clone(),
                    severity: "Major".into(),
                    score: Some(100),
                    reference: Some("https://example.com/reference".into()),
                    license_url: "https://example.com/license".into(),
                    strings: (0..8)
                        .map(|index| YaraMatchedString {
                            name: format!("$made_up_{index}"),
                            offset: u64::MAX,
                            length: (1 << 53) + 1,
                        })
                        .collect(),
                })
                .collect(),
            other_rules: ["Z author", "A author", &author]
                .into_iter()
                .map(|author| YaraRulesByAuthor {
                    author: author.into(),
                    ids: vec![long_id.clone(), "invented_other".into()],
                })
                .collect(),
            omitted_rules: u64::MAX,
            scanned_bytes: (1 << 53) + 1,
            truncated: true,
            endpoint_cap_reached: true,
        };
        let sparse = YaraSignatureDetail {
            rules: vec![YaraMatchedRule {
                id: "InventedSparse".into(),
                title: "Sparse title".into(),
                author: "Sparse author".into(),
                severity: "Informational".into(),
                score: None,
                reference: None,
                license_url: "https://example.com/sparse-license".into(),
                strings: Vec::new(),
            }],
            other_rules: Vec::new(),
            omitted_rules: 0,
            scanned_bytes: 0,
            truncated: false,
            endpoint_cap_reached: false,
            ..full.clone()
        };
        let mut amsi = amsi_body();
        amsi.content_text = Some("Write-Output 'made-up example'".into());
        let sensor = amsi.endpoint.endpoint_id.to_string();
        for (second, detail) in [full, sparse].into_iter().enumerate() {
            let mut event = raw_event(
                at(i64::try_from(second).unwrap()),
                &sensor,
                RawEventKind::Amsi,
                RawEventBody::Amsi(amsi.clone()),
                Detail::YaraSignature(detail),
            );
            event.category = Some(EventCategory::Execution);
            event.validate().unwrap();
            schema.store().events().put_event(&event).unwrap();
        }
        let other = SignatureMatchDetail {
            source: SignatureSource::EtOpen,
            source_version: "release".into(),
            converter_version: "converter".into(),
            rule_id: "made-up-signature".into(),
            rule_revision: None,
            rule_title: "Other title".into(),
            classification: None,
            techniques: Vec::new(),
            severity: "Minor".into(),
            author: None,
            matched_fields: Vec::new(),
            home_net_fallback: false,
            event_channel: None,
            event_id: None,
        };
        for (second, detail) in [
            Detail::EtSignature(other.clone()),
            Detail::SnortSignature(SignatureMatchDetail {
                source: SignatureSource::SnortCommunity,
                ..other
            }),
        ]
        .into_iter()
        .enumerate()
        {
            schema
                .store()
                .events()
                .put_event(&raw_event(
                    at(i64::try_from(second).unwrap() + 2),
                    "sensor1",
                    RawEventKind::Http,
                    RawEventBody::Http(zero_body()),
                    detail,
                ))
                .unwrap();
        }
        let query = "{eventList(filter:{detectionModels:[YARA_SIGNATURE]}){totalCount edges{node{
            detectionModel rawEventKind
            detail{__typename ... on YaraSignatureDetail{
                source sourceVersion converterVersion rules{ruleId title author severity score reference licenseUrl strings{name offset length}}
                otherRules{author ruleIds} omittedRules scannedBytes truncated endpointCapReached
            }}
            target{... on RawEventTarget{body{__typename ... on AmsiBody{contentText truncated}}}}
        }}}}";
        let result = data(&schema, query).await;
        assert_eq!(result["eventList"]["totalCount"], "2");
        let nodes: Vec<_> = result["eventList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| &edge["node"])
            .collect();
        assert_eq!(nodes.len(), 2);
        for node in &nodes {
            assert_eq!(node["detectionModel"], "YARA_SIGNATURE");
            assert_eq!(node["rawEventKind"], "AMSI");
            assert_eq!(
                node["target"],
                json!({"body":{"__typename":"AmsiBody","contentText":"Write-Output 'made-up example'","truncated":true}})
            );
        }
        assert_eq!(
            nodes[0]["detail"],
            json!({
                "__typename":"YaraSignatureDetail", "source":"YARA_FORGE", "sourceVersion":"made-up-release", "converterVersion":"made-up-converter",
                "rules":(0..16).map(|index| json!({
                    "ruleId":format!("{long_id}_{index}"), "title":format!("Made-up title {index}"), "author":author,
                    "severity":"Major", "score":100, "reference":"https://example.com/reference", "licenseUrl":"https://example.com/license",
                    "strings":(0..8).map(|index| json!({"name":format!("$made_up_{index}"),"offset":u64::MAX.to_string(),"length":"9007199254740993"})).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "otherRules":(["Z author", "A author", &author].into_iter().map(|author| json!({"author":author,"ruleIds":[long_id,"invented_other"]})).collect::<Vec<_>>()),
                "omittedRules":u64::MAX.to_string(), "scannedBytes":"9007199254740993", "truncated":true, "endpointCapReached":true,
            })
        );
        assert_eq!(
            nodes[1]["detail"],
            json!({
                "__typename":"YaraSignatureDetail", "source":"YARA_FORGE", "sourceVersion":"made-up-release", "converterVersion":"made-up-converter",
                "rules":[{"ruleId":"InventedSparse", "title":"Sparse title", "author":"Sparse author", "severity":"Informational", "score":null, "reference":null,
                    "licenseUrl":"https://example.com/sparse-license", "strings":[]}],
                "otherRules":[], "omittedRules":"0", "scannedBytes":"0", "truncated":false, "endpointCapReached":false,
            })
        );
        let counts = data(
            &schema,
            "{eventCountsByDetectionModel(filter:{},first:10){values counts}}",
        )
        .await;
        let counts = &counts["eventCountsByDetectionModel"];
        let actual: std::collections::BTreeMap<_, _> = counts["values"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .zip(
                counts["counts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap()),
            )
            .collect();
        assert_eq!(
            actual,
            std::collections::BTreeMap::from([
                ("YARA_SIGNATURE", 2),
                ("ET_SIGNATURE", 1),
                ("SNORT_SIGNATURE", 1)
            ])
        );
        assert_eq!(data(&schema, "{eventCountsByDetectionModel(filter:{detectionModels:[YARA_SIGNATURE]},first:10){values counts}}").await,
            json!({"eventCountsByDetectionModel":{"values":["YARA_SIGNATURE"],"counts":[2]}}));
    }

    #[tokio::test]
    async fn agentic_signature_detail_preserves_every_signature_field() {
        use review_protocol::types::{SignatureMatchDetail, SignatureSource};
        let schema = TestSchema::new().await;
        schema
            .store()
            .events()
            .put_event(&raw_event(
                at(0),
                "sensor1",
                RawEventKind::Conn,
                RawEventBody::Conn(conn_body(addr("10.0.0.1"), addr("10.0.0.2"))),
                Detail::AgenticAttackSignature(SignatureMatchDetail {
                    source: SignatureSource::AgenticAttackDetections,
                    source_version: "2026.01".into(),
                    converter_version: "0.2.0".into(),
                    rule_id: "agentic-1".into(),
                    rule_revision: None,
                    rule_title: "Prompt injection".into(),
                    classification: None,
                    techniques: vec!["T1190".into(), "T1059".into()],
                    severity: "critical".into(),
                    author: None,
                    matched_fields: vec![],
                    home_net_fallback: false,
                    event_channel: None,
                    event_id: None,
                }),
            ))
            .unwrap();
        let fields = "source sourceVersion converterVersion ruleId ruleRevision ruleTitle classification techniques severity author matchedFields homeNetFallback eventChannel eventId";
        assert_eq!(
            nodes(
                &schema,
                &format!(
                    "detectionModel detail {{__typename ... on AgenticAttackSignatureDetail {{{fields}}}}}"
                )
            )
            .await,
            [json!({"detectionModel":"AGENTIC_ATTACK_SIGNATURE","detail":{"__typename":"AgenticAttackSignatureDetail","source":"AGENTIC_ATTACK_DETECTIONS","sourceVersion":"2026.01","converterVersion":"0.2.0","ruleId":"agentic-1","ruleRevision":null,"ruleTitle":"Prompt injection","classification":null,"techniques":["T1190","T1059"],"severity":"critical","author":null,"matchedFields":[],"homeNetFallback":false,"eventChannel":null,"eventId":null}})]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // Every optional value is checked absent and present.
    async fn indicator_details_preserve_every_field_and_optional_value() {
        use review_protocol::types::{IndicatorContext, IndicatorKind, IndicatorMatchDetail};

        let full = IndicatorContext {
            framework: Some("MITRE ATLAS".into()),
            actor: Some("actor".into()),
            source: Some("source".into()),
            source_url: Some("https://source.example/report".into()),
            review_by: Some("2026-12-31".into()),
        };
        let without = |field: usize| {
            let mut context = full.clone();
            match field {
                0 => context.framework = None,
                1 => context.actor = None,
                2 => context.source = None,
                3 => context.source_url = None,
                _ => context.review_by = None,
            }
            context
        };
        let base = IndicatorMatchDetail {
            list_id: "feed".into(),
            list_name: "Feed".into(),
            list_version_time: 1_700_000_000_123_456_789,
            indicator_kind: IndicatorKind::Domain,
            // The matched parent domain, not the observed subdomain.
            indicator: "evil.example".into(),
            matched_field: "dns.query".into(),
            matched_side: None,
            reference: None,
            context: None,
        };
        let mut details = vec![
            Detail::ThreatFeedMatch(base.clone()),
            Detail::ThreatFeedMatch(IndicatorMatchDetail {
                list_version_time: i64::MAX,
                indicator_kind: IndicatorKind::IpNetwork,
                // The CIDR, not the observed address.
                indicator: "203.0.113.0/24".into(),
                matched_field: "conn.resp_addr".into(),
                matched_side: Some(EndpointRole::Destination),
                reference: Some("ref-1".into()),
                ..base.clone()
            }),
            Detail::AgenticAttackIndicator(IndicatorMatchDetail {
                list_id: "agentic_attack_indicators".into(),
                list_version_time: i64::MIN,
                indicator_kind: IndicatorKind::UserAgent,
                indicator: "evil-agent/1.0".into(),
                matched_field: "http.user_agent".into(),
                matched_side: Some(EndpointRole::Source),
                context: Some(full.clone()),
                ..base.clone()
            }),
            Detail::AgenticAttackIndicator(IndicatorMatchDetail {
                context: Some(IndicatorContext::default()),
                ..base.clone()
            }),
        ];
        details.extend((0..5).map(|field| {
            Detail::AgenticAttackIndicator(IndicatorMatchDetail {
                context: Some(without(field)),
                ..base.clone()
            })
        }));
        let schema = TestSchema::new().await;
        for (second, detail) in details.into_iter().enumerate() {
            schema
                .store()
                .events()
                .put_event(&raw_event(
                    at(i64::try_from(second).unwrap()),
                    "sensor1",
                    RawEventKind::Conn,
                    RawEventBody::Conn(conn_body(addr("10.0.0.1"), addr("10.0.0.2"))),
                    detail,
                ))
                .unwrap();
        }
        let fields = "listId listName listVersionTime indicatorKind indicator matchedField matchedSide reference context { framework actor source sourceUrl reviewBy }";
        let nodes = nodes(
            &schema,
            &format!(
                "detectionModel detail {{__typename ... on ThreatFeedMatchDetail {{{fields}}} ... on AgenticAttackIndicatorDetail {{{fields}}}}}"
            ),
        )
        .await;
        let full_json = json!({"framework":"MITRE ATLAS","actor":"actor","source":"source","sourceUrl":"https://source.example/report","reviewBy":"2026-12-31"});
        let base_json = json!({"listId":"feed","listName":"Feed","listVersionTime":"2023-11-14T22:13:20.123456789Z","indicatorKind":"DOMAIN","indicator":"evil.example","matchedField":"dns.query","matchedSide":null,"reference":null,"context":null});
        let with = |patch: Value| {
            let mut detail = base_json.clone();
            for (key, value) in patch.as_object().unwrap() {
                detail[key] = value.clone();
            }
            detail
        };
        let threat = |detail: Value| {
            let mut detail = detail;
            detail["__typename"] = json!("ThreatFeedMatchDetail");
            json!({"detectionModel":"THREAT_FEED_MATCH","detail":detail})
        };
        let agentic = |detail: Value| {
            let mut detail = detail;
            detail["__typename"] = json!("AgenticAttackIndicatorDetail");
            json!({"detectionModel":"AGENTIC_ATTACK_INDICATOR","detail":detail})
        };
        let mut expected = vec![
            threat(base_json.clone()),
            threat(with(
                json!({"listVersionTime":"2262-04-11T23:47:16.854775807Z","indicatorKind":"IP_NETWORK","indicator":"203.0.113.0/24","matchedField":"conn.resp_addr","matchedSide":"DESTINATION","reference":"ref-1"}),
            )),
            agentic(with(
                json!({"listId":"agentic_attack_indicators","listVersionTime":"1677-09-21T00:12:43.145224192Z","indicatorKind":"USER_AGENT","indicator":"evil-agent/1.0","matchedField":"http.user_agent","matchedSide":"SOURCE","context":full_json}),
            )),
            agentic(with(
                json!({"context":{"framework":null,"actor":null,"source":null,"sourceUrl":null,"reviewBy":null}}),
            )),
        ];
        for key in ["framework", "actor", "source", "sourceUrl", "reviewBy"] {
            let mut context = full_json.clone();
            context[key] = Value::Null;
            expected.push(agentic(with(json!({ "context": context }))));
        }
        assert_eq!(nodes, expected);

        for (model, count) in [
            ("THREAT_FEED_MATCH", 2),
            ("AGENTIC_ATTACK_INDICATOR", 7),
            ("AGENTIC_ATTACK_SIGNATURE", 0),
        ] {
            let data = data(
                &schema,
                &format!(
                    "{{ eventList(filter: {{detectionModels: [{model}]}}) {{ totalCount }} }}"
                ),
            )
            .await;
            assert_eq!(
                data["eventList"]["totalCount"],
                json!(count.to_string()),
                "{model}"
            );
        }
    }

    #[tokio::test]
    async fn http_request_headers_preserve_stored_values() {
        let schema = TestSchema::new().await;
        let mut body: raw_event::Http = zero_body();
        body.request_header_names = vec!["Accept".into(), "X-Custom".into(), "Accept".into()];
        body.accept = "text/html".into();
        body.connection = "keep-alive".into();
        body.accept_encoding = "gzip".into();
        body.accept_language = "en-US".into();
        body.pragma = "no-cache".into();
        schema
            .store()
            .events()
            .put_event(&raw_event(
                at(0),
                "sensor1",
                RawEventKind::Http,
                RawEventBody::Http(body),
                Detail::NonBrowser,
            ))
            .unwrap();
        assert_eq!(nodes(&schema,"target {... on RawEventTarget {body {... on HttpBody {requestHeaderNames accept connection acceptEncoding acceptLanguage pragma}}}}").await,vec![json!({"target":{"body":{"requestHeaderNames":["Accept","X-Custom","Accept"],"accept":"text/html","connection":"keep-alive","acceptEncoding":"gzip","acceptLanguage":"en-US","pragma":"no-cache"}}})]);
    }

    const ARP_FIELDS: &str =
        "startTime op senderMac senderIp targetMac targetIp inputPort channelVlan vlan
        ethSrcMac ethDstMac gratuitous";

    /// Returns a capture point with the VLAN of its channel and that of the
    /// original network, which is the only one a body's `vlan` gives.
    fn captured(channel_vlan: Option<u16>, vlan: Option<u16>) -> raw_event::CaptureOrigin {
        raw_event::CaptureOrigin {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan,
            vlan,
        }
    }

    /// Deliberately inconsistent flags and addresses verify that projections do
    /// not infer values again. Expected JSON is independent of the resolvers.
    fn arp_samples() -> Vec<(raw_event::Arp, Value)> {
        vec![
            (
                raw_event::Arp {
                    start_time: i64::MIN,
                    op: u16::MAX,
                    sender_mac: [0, 1, 10, 171, 205, 239],
                    sender_ip: addr("192.0.2.1"),
                    target_mac: [255, 0, 16, 32, 48, 64],
                    target_ip: addr("2001:db8::2"),
                    eth_src_mac: None,
                    eth_dst_mac: None,
                    gratuitous: true,
                    origin: captured(Some(300), Some(0)),
                },
                json!({
                    "startTime": i64::MIN.to_string(), "op": 65535,
                    "senderMac": "00:01:0a:ab:cd:ef", "senderIp": "192.0.2.1",
                    "targetMac": "ff:00:10:20:30:40", "targetIp": "2001:db8::2",
                    "inputPort": "0000:3b:00.0", "channelVlan": 300, "vlan": 0,
                    "ethSrcMac": null, "ethDstMac": null, "gratuitous": true,
                }),
            ),
            (
                raw_event::Arp {
                    start_time: i64::MAX,
                    op: 0,
                    sender_mac: [0; 6],
                    sender_ip: addr("0.0.0.0"),
                    target_mac: [0; 6],
                    target_ip: addr("0.0.0.0"),
                    eth_src_mac: Some([0, 10, 187, 204, 221, 238]),
                    eth_dst_mac: Some([255; 6]),
                    gratuitous: false,
                    origin: captured(Some(300), None),
                },
                json!({
                    "startTime": i64::MAX.to_string(), "op": 0,
                    "senderMac": "00:00:00:00:00:00", "senderIp": "0.0.0.0",
                    "targetMac": "00:00:00:00:00:00", "targetIp": "0.0.0.0",
                    "inputPort": "0000:3b:00.0", "channelVlan": 300, "vlan": null,
                    "ethSrcMac": "00:0a:bb:cc:dd:ee", "ethDstMac": "ff:ff:ff:ff:ff:ff",
                    "gratuitous": false,
                }),
            ),
            (
                raw_event::Arp {
                    start_time: -1,
                    op: 2,
                    sender_mac: [170; 6],
                    sender_ip: addr("2001:db8::1"),
                    target_mac: [187; 6],
                    target_ip: addr("192.0.2.2"),
                    eth_src_mac: Some([0; 6]),
                    eth_dst_mac: None,
                    gratuitous: false,
                    origin: captured(None, Some(4095)),
                },
                json!({
                    "startTime": "-1", "op": 2,
                    "senderMac": "aa:aa:aa:aa:aa:aa", "senderIp": "2001:db8::1",
                    "targetMac": "bb:bb:bb:bb:bb:bb", "targetIp": "192.0.2.2",
                    "inputPort": "0000:3b:00.0", "channelVlan": null, "vlan": 4095,
                    "ethSrcMac": "00:00:00:00:00:00", "ethDstMac": null, "gratuitous": false,
                }),
            ),
            (
                raw_event::Arp {
                    start_time: 0,
                    op: 1,
                    sender_mac: [1; 6],
                    sender_ip: addr("192.0.2.3"),
                    target_mac: [2; 6],
                    target_ip: addr("192.0.2.4"),
                    eth_src_mac: None,
                    eth_dst_mac: None,
                    gratuitous: false,
                    origin: raw_event::CaptureOrigin::default(),
                },
                json!({
                    "startTime": "0", "op": 1,
                    "senderMac": "01:01:01:01:01:01", "senderIp": "192.0.2.3",
                    "targetMac": "02:02:02:02:02:02", "targetIp": "192.0.2.4",
                    "inputPort": "", "channelVlan": null, "vlan": null,
                    "ethSrcMac": null, "ethDstMac": null, "gratuitous": false,
                }),
            ),
        ]
    }

    #[tokio::test]
    async fn arp_bodies_preserve_all_fields_and_optional_zero_values() {
        let schema = TestSchema::new().await;
        let mut expected = Vec::new();
        for (index, (body, value)) in arp_samples().into_iter().enumerate() {
            schema
                .store()
                .events()
                .put_event(&raw_event(
                    at(i64::try_from(index).unwrap()),
                    "sensor1",
                    RawEventKind::Arp,
                    RawEventBody::Arp(body),
                    Detail::TorExitNode,
                ))
                .unwrap();
            expected.push(json!({"rawEventKind": "ARP", "target": {"body": value}}));
        }
        let fields = format!(
            "rawEventKind target {{ ... on RawEventTarget {{ body {{ ... on ArpBody {{ {ARP_FIELDS} }} }} }} }}"
        );
        assert_eq!(nodes(&schema, &fields).await, expected);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn arp_dhcp_mismatch_projects_every_field_without_recomputing() {
        use review_protocol::types::{ArpDhcpLease, ArpDhcpMismatchDetail};

        let schema = TestSchema::new().await;
        let mut expected = Vec::new();
        for (index, ((representative, representative_json), comparison)) in arp_samples()
            .into_iter()
            .zip([Some(false), Some(true), None, None])
            .enumerate()
        {
            let mut detail = ArpDhcpMismatchDetail {
                lease_conflict: true,
                role_ip_conflict: false,
                claimed_ip: addr("2001:db8::99"),
                claiming_mac: [0, 10, 187, 204, 221, 238],
                expected_macs: vec![[255; 6], [0, 1, 10, 171, 205, 239]],
                lease: Some(ArpDhcpLease {
                    yiaddr: addr("192.0.2.9"),
                    chaddr: vec![0, 1, 10, 255, 0],
                    xid: u32::MAX,
                    acked_at: i64::MIN,
                    lease_time: u32::MAX,
                    verified: false,
                }),
                eth_src_mac_differs: comparison,
                representative,
                representative_time: i64::MAX,
                arp_count: u64::MAX,
                reply_count: 0,
                technique_id: "T1557.002".into(),
                truncated_related_ips: u64::MAX,
                closed_early: false,
            };
            let mut value = json!({
                "__typename": "ArpDhcpMismatchDetail", "leaseConflict": true,
                "roleIpConflict": false, "claimedIp": "2001:db8::99",
                "claimingMac": "00:0a:bb:cc:dd:ee",
                "expectedMacs": ["ff:ff:ff:ff:ff:ff", "00:01:0a:ab:cd:ef"],
                "lease": {"yiaddr": "192.0.2.9", "chaddr": "00010aff00",
                    "xid": u32::MAX.to_string(), "ackedAt": i64::MIN.to_string(),
                    "leaseTime": u32::MAX.to_string(), "verified": false},
                "ethSrcMacDiffers": comparison, "representative": representative_json,
                "representativeTime": i64::MAX.to_string(), "arpCount": u64::MAX.to_string(),
                "replyCount": "0", "techniqueId": "T1557.002",
                "truncatedRelatedIps": u64::MAX.to_string(), "closedEarly": false,
            });
            if index == 1 {
                detail.lease = None;
                detail.expected_macs.clear();
                detail.lease_conflict = false;
                detail.role_ip_conflict = true;
                detail.closed_early = true;
                detail.arp_count = 0;
                detail.reply_count = u64::MAX;
                detail.truncated_related_ips = 0;
                detail.representative_time = -1;
                value["lease"] = Value::Null;
                value["expectedMacs"] = json!([]);
                value["leaseConflict"] = json!(false);
                value["roleIpConflict"] = json!(true);
                value["closedEarly"] = json!(true);
                value["arpCount"] = json!("0");
                value["replyCount"] = json!(u64::MAX.to_string());
                value["truncatedRelatedIps"] = json!("0");
                value["representativeTime"] = json!("-1");
            } else if index == 2 {
                let lease = detail.lease.as_mut().unwrap();
                lease.chaddr.clear();
                lease.xid = 0;
                lease.acked_at = 0;
                lease.lease_time = 0;
                lease.verified = true;
                value["lease"] = json!({"yiaddr": "192.0.2.9", "chaddr": "",
                    "xid": "0", "ackedAt": "0", "leaseTime": "0", "verified": true});
            }
            schema
                .store()
                .events()
                .put_event(&subject_event(
                    at(i64::try_from(index).unwrap()),
                    Some("sensor1"),
                    PrimarySubject::Sensor,
                    Vec::new(),
                    Detail::ArpDhcpMismatch(detail),
                ))
                .unwrap();
            expected.push(
                json!({"detectionModel": "ARP_DHCP_MISMATCH", "score": 0.8, "detail": value}),
            );
        }
        let fields = format!(
            "detectionModel score detail {{ __typename ... on ArpDhcpMismatchDetail {{
            leaseConflict roleIpConflict claimedIp claimingMac expectedMacs
            lease {{ yiaddr chaddr xid ackedAt leaseTime verified }} ethSrcMacDiffers
            representative {{ {ARP_FIELDS} }} representativeTime arpCount replyCount
            techniqueId truncatedRelatedIps closedEarly
        }} }}"
        );
        assert_eq!(nodes(&schema, &fields).await, expected);
    }

    #[tokio::test]
    async fn rogue_dhcp_projects_every_field_without_recomputing() {
        use review_protocol::types::RogueDhcpServerDetail;

        let schema = TestSchema::new().await;
        let mut expected = Vec::new();
        for (index, present) in [true, false].into_iter().enumerate() {
            let detail = RogueDhcpServerDetail {
                server_ip: addr("192.0.2.1"),
                src_mac: present.then_some([0, 1, 10, 171, 205, 239]),
                server_id: addr("2001:db8::1"),
                giaddr: addr("0.0.0.0"),
                xid: if present { u32::MAX } else { 0 },
                relayed: present,
                unknown_server_ip: !present,
                mac_mismatch: present,
                server_id_mismatch: !present,
                judged_without_mac: present,
                client_chaddrs: if present {
                    vec![vec![0, 10, 255], vec![], vec![0, 1]]
                } else {
                    vec![]
                },
                truncated_client_chaddrs: if present { u64::MAX } else { 0 },
                response_count: if present { u64::MAX } else { 0 },
                technique_id: "T1557.003".into(),
                truncated_related_ips: if present { u64::MAX } else { 0 },
                closed_early: !present,
            };
            schema
                .store()
                .events()
                .put_event(&subject_event(
                    at(i64::try_from(index).unwrap()),
                    Some("sensor1"),
                    PrimarySubject::Sensor,
                    Vec::new(),
                    Detail::RogueDhcpServer(detail),
                ))
                .unwrap();
            expected.push(json!({"detectionModel": "ROGUE_DHCP_SERVER", "score": 0.8, "detail": {
                "__typename": "RogueDhcpServerDetail", "serverIp": "192.0.2.1",
                "srcMac": if present { json!("00:01:0a:ab:cd:ef") } else { Value::Null },
                "serverId": "2001:db8::1", "giaddr": "0.0.0.0",
                "xid": if present { u32::MAX.to_string() } else { "0".into() },
                "relayed": present, "unknownServerIp": !present, "macMismatch": present,
                "serverIdMismatch": !present, "judgedWithoutMac": present,
                "clientChaddrs": if present { json!(["000aff", "", "0001"]) } else { json!([]) },
                "truncatedClientChaddrs": if present { u64::MAX.to_string() } else { "0".into() },
                "responseCount": if present { u64::MAX.to_string() } else { "0".into() },
                "techniqueId": "T1557.003",
                "truncatedRelatedIps": if present { u64::MAX.to_string() } else { "0".into() },
                "closedEarly": !present,
            }}));
        }
        let fields = "detectionModel score detail { __typename ... on RogueDhcpServerDetail {
            serverIp srcMac serverId giaddr xid relayed unknownServerIp macMismatch
            serverIdMismatch judgedWithoutMac clientChaddrs truncatedClientChaddrs
            responseCount techniqueId truncatedRelatedIps closedEarly
        } }";
        assert_eq!(nodes(&schema, fields).await, expected);
    }

    /// Returns a raw event body of type `T` with every field at its zero
    /// value: zero numbers, `false`, empty strings and lists, and `0.0.0.0`.
    ///
    /// The body is decoded from zero bytes with `bincode`, whose fixed-width
    /// encoding reads each of those values from all-zero input.
    fn zero_body<T: serde::de::DeserializeOwned>() -> T {
        bincode::deserialize(&[0; 1024]).expect("a body decodable from zero bytes")
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn every_raw_event_body_is_returned_as_its_own_member() {
        // Each entry is a raw event kind, its GraphQL enum value, the union
        // member of its body, and a zero body of that kind.
        macro_rules! bodies {
            ($(($kind:ident, $name:literal)),* $(,)?) => {
                vec![$((
                    RawEventKind::$kind,
                    $name,
                    concat!(stringify!($kind), "Body"),
                    RawEventBody::$kind(zero_body()),
                )),*]
            };
        }

        let bodies = bodies![
            (Conn, "CONN"),
            (Dns, "DNS"),
            (Http, "HTTP"),
            (Rdp, "RDP"),
            (Smtp, "SMTP"),
            (Ntlm, "NTLM"),
            (Kerberos, "KERBEROS"),
            (Ssh, "SSH"),
            (DceRpc, "DCE_RPC"),
            (Ftp, "FTP"),
            (Mqtt, "MQTT"),
            (Ldap, "LDAP"),
            (Tls, "TLS"),
            (Smb, "SMB"),
            (Nfs, "NFS"),
            (Bootp, "BOOTP"),
            (Dhcp, "DHCP"),
            (Radius, "RADIUS"),
            (MalformedDns, "MALFORMED_DNS"),
            (Icmp, "ICMP"),
            (ProcessCreate, "PROCESS_CREATE"),
            (FileCreateTime, "FILE_CREATE_TIME"),
            (NetworkConnect, "NETWORK_CONNECT"),
            (ProcessTerminate, "PROCESS_TERMINATE"),
            (ImageLoad, "IMAGE_LOAD"),
            (FileCreate, "FILE_CREATE"),
            (RegistryValueSet, "REGISTRY_VALUE_SET"),
            (RegistryKeyRename, "REGISTRY_KEY_RENAME"),
            (FileCreateStreamHash, "FILE_CREATE_STREAM_HASH"),
            (PipeEvent, "PIPE_EVENT"),
            (DnsQuery, "DNS_QUERY"),
            (FileDelete, "FILE_DELETE"),
            (ProcessTamper, "PROCESS_TAMPER"),
            (FileDeleteDetected, "FILE_DELETE_DETECTED"),
            (Netflow5, "NETFLOW_5"),
            (Netflow9, "NETFLOW_9"),
            (DriverLoad, "DRIVER_LOAD"),
            (CreateRemoteThread, "CREATE_REMOTE_THREAD"),
            (RawAccessRead, "RAW_ACCESS_READ"),
            (ProcessAccess, "PROCESS_ACCESS"),
            (RegistryObjectAddDel, "REGISTRY_OBJECT_ADD_DEL"),
            (Arp, "ARP"),
            (SysmonServiceStateChange, "SYSMON_SERVICE_STATE_CHANGE"),
            (SysmonConfigChange, "SYSMON_CONFIG_CHANGE"),
            (SysmonError, "SYSMON_ERROR"),
        ];
        // A log body's host header is required, and a UUID does not decode
        // from zero bytes.
        let mut bodies = bodies;
        bodies.extend([
            (
                RawEventKind::MacosProcessExec,
                "MACOS_PROCESS_EXEC",
                "MacosProcessExecBody",
                RawEventBody::MacosProcessExec(macos::macos_process_exec()),
            ),
            (
                RawEventKind::MacosProcessExit,
                "MACOS_PROCESS_EXIT",
                "MacosProcessExitBody",
                RawEventBody::MacosProcessExit(macos::macos_process_exit()),
            ),
            (
                RawEventKind::MacosFile,
                "MACOS_FILE",
                "MacosFileBody",
                RawEventBody::MacosFile(macos::macos_file()),
            ),
            (
                RawEventKind::MacosNetwork,
                "MACOS_NETWORK",
                "MacosNetworkBody",
                RawEventBody::MacosNetwork(macos::macos_network()),
            ),
            (
                RawEventKind::MacosEvent,
                "MACOS_EVENT",
                "MacosEventBody",
                RawEventBody::MacosEvent(macos::macos_event()),
            ),
            (
                RawEventKind::Amsi,
                "AMSI",
                "AmsiBody",
                RawEventBody::Amsi(amsi_body()),
            ),
            (
                RawEventKind::Etw,
                "ETW",
                "EtwBody",
                RawEventBody::Etw(etw_body()),
            ),
            (
                RawEventKind::WindowsEventLog,
                "WINDOWS_EVENT_LOG",
                "WindowsEventLogBody",
                RawEventBody::WindowsEventLog(windows_event_log(header(1, 1))),
            ),
            (
                RawEventKind::Journald,
                "JOURNALD",
                "JournaldBody",
                RawEventBody::Journald(raw_event::Journald {
                    fields: None,
                    endpoint: header(1, 1),
                }),
            ),
            (
                RawEventKind::Auditd,
                "AUDITD",
                "AuditdBody",
                RawEventBody::Auditd(raw_event::Auditd {
                    serial: None,
                    records: None,
                    endpoint: header(1, 1),
                }),
            ),
            (
                RawEventKind::EndpointVerdict,
                "ENDPOINT_VERDICT",
                "EndpointVerdictBody",
                RawEventBody::EndpointVerdict(endpoint_verdict::verdict(None)),
            ),
        ]);
        let schema = TestSchema::new().await;
        let expected: Vec<Value> = {
            let store = schema.store();
            let events = store.events();
            bodies
                .into_iter()
                .enumerate()
                .map(|(second, (kind, name, member, body))| {
                    let event = raw_event(
                        at(i64::try_from(second).unwrap()),
                        "sensor1",
                        kind,
                        body,
                        Detail::TorExitNode,
                    );
                    events.put_event(&event).unwrap();
                    json!({
                        "rawEventKind": name,
                        "target": { "body": { "__typename": member } },
                    })
                })
                .collect()
        };
        assert_eq!(expected.len(), 56);

        // The union has one member per raw event kind, and each body is
        // returned as the member of its own kind.
        let fields = "rawEventKind target { ... on RawEventTarget { body { __typename } } }";
        assert_eq!(nodes(&schema, fields).await, expected);

        for name in [
            "SYSMON_SERVICE_STATE_CHANGE",
            "SYSMON_CONFIG_CHANGE",
            "SYSMON_ERROR",
            "AMSI",
            "ETW",
            "MACOS_PROCESS_EXEC",
            "MACOS_PROCESS_EXIT",
            "MACOS_FILE",
            "MACOS_NETWORK",
            "MACOS_EVENT",
        ] {
            let filtered = data(
                &schema,
                &format!(
                    "{{ eventList(filter: {{ rawEventKinds: [{name}] }}) {{
                        edges {{ node {{ {fields} }} }}
                    }} }}"
                ),
            )
            .await;
            let expected_node = expected
                .iter()
                .find(|node| node["rawEventKind"] == name)
                .expect("each endpoint kind has a stored event");
            assert_eq!(
                filtered["eventList"]["edges"],
                json!([{ "node": expected_node }]),
                "{name}"
            );
        }

        // The fields come from the stored body: a zero body has
        // `0.0.0.0` addresses, an empty string and a zero number.
        let fields = "target { ... on RawEventTarget { body {
            ... on HttpBody { origAddr respAddr method statusCode }
            ... on NetworkConnectBody { sourceIp destinationIp }
            ... on Netflow9Body { origAddr respAddr }
        } } }";
        let bodies: Vec<Value> = nodes(&schema, fields)
            .await
            .into_iter()
            .map(|node| node["target"]["body"].clone())
            .filter(|body| body.as_object().is_some_and(|body| !body.is_empty()))
            .collect();
        assert_eq!(
            bodies,
            [
                json!({ "origAddr": "0.0.0.0", "respAddr": "0.0.0.0", "method": "", "statusCode": 0 }),
                json!({ "sourceIp": "0.0.0.0", "destinationIp": "0.0.0.0" }),
                json!({ "origAddr": "0.0.0.0", "respAddr": "0.0.0.0" }),
            ]
        );

        // Every Sysmon body has a nullable host header, null in a zero body,
        // and every log body a non-null one.
        let sysmon = [
            "ProcessCreate",
            "FileCreateTime",
            "NetworkConnect",
            "ProcessTerminate",
            "ImageLoad",
            "FileCreate",
            "RegistryValueSet",
            "RegistryKeyRename",
            "FileCreateStreamHash",
            "PipeEvent",
            "DnsQuery",
            "FileDelete",
            "ProcessTamper",
            "FileDeleteDetected",
            "DriverLoad",
            "CreateRemoteThread",
            "RawAccessRead",
            "ProcessAccess",
            "RegistryObjectAddDel",
        ];
        let logs = ["WindowsEventLog", "Journald", "Auditd"];
        let fragments: String = sysmon
            .iter()
            .map(|kind| format!("... on {kind}Body {{ endpoint {{ endpointId }} }}\n"))
            .chain(logs.iter().map(|kind| {
                format!("... on {kind}Body {{ logEndpoint: endpoint {{ endpointId }} }}\n")
            }))
            .collect();
        let headers: Vec<Value> = nodes(
            &schema,
            &format!("target {{ ... on RawEventTarget {{ body {{ __typename {fragments} }} }} }}"),
        )
        .await
        .into_iter()
        .map(|mut node| node["target"]["body"].take())
        .filter(|body| body.as_object().is_some_and(|body| body.len() > 1))
        .collect();
        let expected: Vec<Value> = sysmon
            .iter()
            .map(|kind| json!({ "__typename": format!("{kind}Body"), "endpoint": null }))
            .chain(logs.iter().map(|kind| {
                json!({
                    "__typename": format!("{kind}Body"),
                    "logEndpoint": { "endpointId": "00000000-0000-0000-0000-000000000001" },
                })
            }))
            .collect();
        assert_eq!(headers, expected);

        let res = schema
            .execute_as_system_admin(
                r#"{ __type(name: "ProcessCreateBody") { fields { name type { kind name } } } }"#,
            )
            .await;
        let data = res.data.into_json().unwrap();
        let fields = data["__type"]["fields"].as_array().unwrap();
        // The two added fields come last, both nullable.
        assert_eq!(
            fields[fields.len() - 2..],
            [
                json!({ "name": "endpoint", "type": { "kind": "OBJECT", "name": "SentaEndpointHeader" } }),
                json!({ "name": "logonIdFull", "type": { "kind": "SCALAR", "name": "StringNumber" } }),
            ]
        );
    }

    #[tokio::test]
    async fn stamped_fields_are_read_verbatim() {
        let schema = TestSchema::new().await;
        let trained_at: Timestamp = "2026-03-15T15:00:04.123456789Z".parse().unwrap();
        let stamps = [
            stamp(),
            DetectionEventStamp {
                engine_instance: review_database::ModelInstance {
                    node_id: 9,
                    agent_key: "unsupervised".to_string(),
                },
                customer_id: 1,
                clustering_model_id: Some(u32::MAX),
                trained_at: Some(trained_at),
                installed_version: Some("1.2.3".to_string()),
                installed_commit: None,
                config_revision: Some(u64::MAX),
                clustering_model_type: None,
            },
            DetectionEventStamp {
                installed_commit: Some("0123abc".to_string()),
                config_revision: Some(0),
                ..stamp()
            },
        ];
        {
            let store = schema.store();
            let events = store.events();
            for (second, stamp) in stamps.iter().enumerate() {
                let event = dns_event(
                    at(i64::try_from(second).unwrap()),
                    addr("192.0.2.1"),
                    addr("192.0.2.2"),
                    None,
                    "sensor1",
                );
                events.put(&event, stamp).unwrap();
            }
        }

        let fields = "engineInstance { nodeId agentKey } clusteringModelId trainedAt
            engineVersion { version commit } configRevision";
        assert_eq!(
            nodes(&schema, fields).await,
            [
                json!({
                    "engineInstance": { "nodeId": "1", "agentKey": "semi-supervised" },
                    "clusteringModelId": null,
                    "trainedAt": null,
                    "engineVersion": null,
                    "configRevision": null,
                }),
                json!({
                    "engineInstance": { "nodeId": "9", "agentKey": "unsupervised" },
                    "clusteringModelId": u32::MAX.to_string(),
                    "trainedAt": "2026-03-15T15:00:04.123456789Z",
                    "engineVersion": { "version": "1.2.3", "commit": null },
                    "configRevision": u64::MAX.to_string(),
                }),
                json!({
                    "engineInstance": { "nodeId": "1", "agentKey": "semi-supervised" },
                    "clusteringModelId": null,
                    "trainedAt": null,
                    "engineVersion": { "version": null, "commit": "0123abc" },
                    "configRevision": "0",
                }),
            ]
        );
    }

    #[tokio::test]
    async fn the_clustering_model_type_is_read_from_the_stamp() {
        use crate::graphql::model_test_support::{TestModel, http_url};

        let schema = TestSchema::new().await;
        let retrain = |model_type| {
            TestModel {
                clustering_model_type: model_type,
                ..TestModel::new("url-model", 1)
            }
            .replace(&schema.store())
        };
        let model_id = retrain(http_url(1));
        let stamps = [
            DetectionEventStamp {
                clustering_model_id: Some(model_id),
                clustering_model_type: Some(http_url(1)),
                ..stamp()
            },
            DetectionEventStamp {
                clustering_model_type: Some(review_database::ClusteringModelTypeRef::Custom),
                ..stamp()
            },
            stamp(),
        ];
        {
            let store = schema.store();
            let events = store.events();
            for (second, stamp) in stamps.iter().enumerate() {
                let event = dns_event(
                    at(i64::try_from(second).unwrap()),
                    addr("192.0.2.1"),
                    addr("192.0.2.2"),
                    None,
                    "sensor1",
                );
                events.put(&event, stamp).unwrap();
            }
        }

        let expected = [
            json!({ "clusteringModelType": { "id": "http_url", "version": "1" } }),
            json!({ "clusteringModelType": { "id": "custom", "version": null } }),
            json!({ "clusteringModelType": null }),
        ];
        let fields = "clusteringModelType { id version }";
        assert_eq!(nodes(&schema, fields).await, expected);

        // A retrain of the model as another type does not change what its
        // earlier events recorded.
        assert_eq!(
            retrain(review_database::ClusteringModelTypeRef::Custom),
            model_id
        );
        assert_eq!(nodes(&schema, fields).await, expected);
    }

    #[tokio::test]
    async fn header_fields_are_returned() {
        let schema = TestSchema::new().await;
        {
            let mut event = dns_event(
                at(0),
                addr("192.0.2.1"),
                addr("192.0.2.2"),
                Some(EventCategory::CommandAndControl),
                "sensor1",
            );
            event.score = 0.25;
            schema.store().events().put_event(&event).unwrap();
            let mut event = subject_event(
                at(1),
                None,
                PrimarySubject::Sensor,
                Vec::new(),
                Detail::PortScan(review_protocol::types::PortScanDetail {
                    resp_ports: vec![22, 80, 443],
                    proto: 6,
                }),
            );
            event.detection_model = DetectionModel::PortScan;
            schema.store().events().put_event(&event).unwrap();
        }
        assert_eq!(
            nodes(
                &schema,
                "__typename time sensor detectionModel rawEventKind category score triageScores { policyId }"
            )
            .await,
            [
                json!({
                    "__typename": "DetectionEvent",
                    "time": at(0).to_string(),
                    "sensor": "sensor1",
                    "detectionModel": "DNS_COVERT_CHANNEL",
                    "rawEventKind": "DNS",
                    "category": "COMMAND_AND_CONTROL",
                    "score": 0.25,
                    "triageScores": null,
                }),
                json!({
                    "__typename": "DetectionEvent",
                    "time": at(1).to_string(),
                    "sensor": null,
                    "detectionModel": "PORT_SCAN",
                    "rawEventKind": "CONN",
                    "category": null,
                    "score": 0.8,
                    "triageScores": null,
                }),
            ]
        );
    }

    /// The fields of a `SentaEndpointHeader`, every one of them.
    const HEADER_FIELDS: &str = "endpointId stream seq eventTime collectedAt
        clockOffset { offsetMs uncertaintyMs measuredAt }
        hostname ips defaultRouteIp netStateSource osFamily osVersion collectionMode
        processKey schema";

    /// Returns a host header of the endpoint `endpoint`, in one of four
    /// shapes that together cover every enum value and every `None`.
    fn header(endpoint: u128, shape: u8) -> raw_event::EndpointHeader {
        let mut header = raw_event::EndpointHeader {
            endpoint_id: uuid::Uuid::from_u128(endpoint),
            stream: uuid::Uuid::from_u128(0xfedc_ba98_7654_3210_fedc_ba98_7654_3210),
            seq: u64::MAX,
            event_time: 1_700_000_000_000_000_001,
            collected_at: -1_700_000_000_000_000_002,
            clock_offset: Some(raw_event::ClockOffset {
                offset_ms: -1_500,
                uncertainty_ms: u32::MAX,
                measured_at: i64::MAX,
            }),
            hostname: "pc-1".to_string(),
            ips: vec![addr("192.0.2.5"), addr("2001:db8::5")],
            default_route_ip: Some(addr("192.0.2.1")),
            net_state_source: raw_event::NetStateSource::Observed,
            os_family: raw_event::OsFamily::Windows,
            os_version: "10.0.19045".to_string(),
            collection_mode: raw_event::CollectionMode::Extended,
            process_key: Some(vec![0x00, 0xab, 0xff]),
            schema: u16::MAX,
        };
        match shape {
            0 => {}
            1 => {
                header.clock_offset = None;
                header.ips = Vec::new();
                header.default_route_ip = None;
                header.net_state_source = raw_event::NetStateSource::Inferred;
                header.os_family = raw_event::OsFamily::Linux;
                header.collection_mode = raw_event::CollectionMode::Essential;
                header.process_key = None;
                header.schema = 0;
            }
            2 => {
                header.net_state_source = raw_event::NetStateSource::Unknown;
                header.os_family = raw_event::OsFamily::Macos;
                header.collection_mode = raw_event::CollectionMode::Other("minimal".to_string());
                // No bytes are an empty string.
                header.process_key = Some(Vec::new());
            }
            _ => {
                header.net_state_source = raw_event::NetStateSource::Other("netlink".to_string());
                header.os_family = raw_event::OsFamily::Other("freebsd".to_string());
                header.process_key = None;
            }
        }
        header
    }

    /// The GraphQL value of [`header`]`(endpoint, shape)`.
    fn header_json(endpoint: &str, shape: u8) -> Value {
        let mut value = json!({
            "endpointId": endpoint,
            "stream": "fedcba98-7654-3210-fedc-ba9876543210",
            "seq": u64::MAX.to_string(),
            "eventTime": "1700000000000000001",
            "collectedAt": "-1700000000000000002",
            "clockOffset": {
                "offsetMs": "-1500",
                "uncertaintyMs": u32::MAX.to_string(),
                "measuredAt": i64::MAX.to_string(),
            },
            "hostname": "pc-1",
            "ips": ["192.0.2.5", "2001:db8::5"],
            "defaultRouteIp": "192.0.2.1",
            "netStateSource": "observed",
            "osFamily": "windows",
            "osVersion": "10.0.19045",
            "collectionMode": "extended",
            "processKey": "00abff",
            "schema": u16::MAX,
        });
        match shape {
            0 => {}
            1 => {
                value["clockOffset"] = Value::Null;
                value["ips"] = json!([]);
                value["defaultRouteIp"] = Value::Null;
                value["netStateSource"] = json!("inferred");
                value["osFamily"] = json!("linux");
                value["collectionMode"] = json!("essential");
                value["processKey"] = Value::Null;
                value["schema"] = json!(0);
            }
            2 => {
                value["netStateSource"] = json!("unknown");
                value["osFamily"] = json!("macos");
                value["collectionMode"] = json!("minimal");
                value["processKey"] = json!("");
            }
            _ => {
                value["netStateSource"] = json!("netlink");
                value["osFamily"] = json!("freebsd");
                value["processKey"] = Value::Null;
            }
        }
        value
    }

    fn log_field(name: &str, value: raw_event::LogValue) -> raw_event::LogField {
        raw_event::LogField {
            name: name.to_string(),
            value,
        }
    }

    fn text(value: &str) -> raw_event::LogValue {
        raw_event::LogValue::Text(value.to_string())
    }

    fn windows_event_log(endpoint: raw_event::EndpointHeader) -> raw_event::WindowsEventLog {
        raw_event::WindowsEventLog {
            channel: None,
            provider: None,
            event_id: None,
            version: None,
            level: None,
            task: None,
            opcode: None,
            keywords: None,
            record_id: None,
            computer: None,
            user_sid: None,
            event_data: None,
            user_data_xml: None,
            endpoint,
        }
    }

    /// The eight raw event bodies added for Clumit Endpoint, with a full and
    /// a sparse body of each log kind.
    #[allow(clippy::too_many_lines)]
    fn endpoint_bodies(endpoint: u128) -> Vec<(RawEventKind, RawEventBody)> {
        let mut full_log = windows_event_log(header(endpoint, 3));
        full_log.channel = Some("Security".to_string());
        full_log.provider = Some("Microsoft-Windows-Security-Auditing".to_string());
        full_log.event_id = Some(u16::MAX);
        full_log.version = Some(2);
        full_log.level = Some(u8::MAX);
        full_log.task = Some(12_544);
        full_log.opcode = Some(0);
        full_log.keywords = Some(u64::MAX);
        full_log.record_id = Some((1 << 53) + 1);
        full_log.computer = Some("pc-1".to_string());
        full_log.user_sid = Some("S-1-5-18".to_string());
        full_log.event_data = Some(vec![
            raw_event::EventData {
                name: Some("TargetUserName".to_string()),
                value: "user".to_string(),
            },
            raw_event::EventData {
                name: None,
                value: "unnamed".to_string(),
            },
        ]);
        full_log.user_data_xml = Some("<UserData/>".to_string());
        vec![
            (
                RawEventKind::DriverLoad,
                RawEventBody::DriverLoad(raw_event::DriverLoad {
                    agent_name: "sysmon".to_string(),
                    agent_id: "agent-1".to_string(),
                    image_loaded: "C:\\Windows\\driver.sys".to_string(),
                    hashes: vec!["SHA256=00".to_string()],
                    signed: true,
                    signature: "Microsoft Windows".to_string(),
                    signature_status: "Valid".to_string(),
                    endpoint: Some(header(endpoint, 0)),
                }),
            ),
            (
                RawEventKind::CreateRemoteThread,
                RawEventBody::CreateRemoteThread(raw_event::CreateRemoteThread {
                    agent_name: "sysmon".to_string(),
                    agent_id: "agent-1".to_string(),
                    source_process_guid: "{source}".to_string(),
                    source_process_id: u32::MAX,
                    source_image: "a.exe".to_string(),
                    target_process_guid: "{target}".to_string(),
                    target_process_id: 7,
                    target_image: "b.exe".to_string(),
                    new_thread_id: 8,
                    start_address: "0x7ff0".to_string(),
                    start_module: "kernel32.dll".to_string(),
                    start_function: "LoadLibraryW".to_string(),
                    source_user: "alice".to_string(),
                    target_user: "bob".to_string(),
                    endpoint: None,
                }),
            ),
            (
                RawEventKind::RawAccessRead,
                RawEventBody::RawAccessRead(raw_event::RawAccessRead {
                    agent_name: "sysmon".to_string(),
                    agent_id: "agent-1".to_string(),
                    process_guid: "{guid}".to_string(),
                    process_id: 9,
                    image: "dd.exe".to_string(),
                    device: "\\Device\\HarddiskVolume1".to_string(),
                    user: "alice".to_string(),
                    endpoint: Some(header(endpoint, 1)),
                }),
            ),
            (
                RawEventKind::ProcessAccess,
                RawEventBody::ProcessAccess(raw_event::ProcessAccess {
                    agent_name: "sysmon".to_string(),
                    agent_id: "agent-1".to_string(),
                    source_process_guid: "{source}".to_string(),
                    source_process_id: 10,
                    source_thread_id: u32::MAX,
                    source_image: "a.exe".to_string(),
                    target_process_guid: "{target}".to_string(),
                    target_process_id: 11,
                    target_image: "lsass.exe".to_string(),
                    granted_access: u64::MAX,
                    call_trace: "ntdll.dll+1".to_string(),
                    source_user: "alice".to_string(),
                    target_user: "SYSTEM".to_string(),
                    endpoint: None,
                }),
            ),
            (
                RawEventKind::RegistryObjectAddDel,
                RawEventBody::RegistryObjectAddDel(raw_event::RegistryObjectAddDel {
                    agent_name: "sysmon".to_string(),
                    agent_id: "agent-1".to_string(),
                    event_type: "CreateKey".to_string(),
                    process_guid: "{guid}".to_string(),
                    process_id: 12,
                    image: "reg.exe".to_string(),
                    target_object: "HKLM\\Software\\Test".to_string(),
                    user: "alice".to_string(),
                    endpoint: Some(header(endpoint, 2)),
                }),
            ),
            (
                RawEventKind::WindowsEventLog,
                RawEventBody::WindowsEventLog(full_log),
            ),
            (
                RawEventKind::WindowsEventLog,
                RawEventBody::WindowsEventLog(windows_event_log(header(endpoint, 1))),
            ),
            (
                RawEventKind::Journald,
                RawEventBody::Journald(raw_event::Journald {
                    fields: Some(vec![
                        log_field("MESSAGE", text("started")),
                        log_field(
                            "_CMDLINE",
                            raw_event::LogValue::Bytes(vec![0x61, 0x00, 0xff]),
                        ),
                        log_field("EMPTY", raw_event::LogValue::Bytes(Vec::new())),
                    ]),
                    endpoint: header(endpoint, 0),
                }),
            ),
            (
                RawEventKind::Journald,
                RawEventBody::Journald(raw_event::Journald {
                    fields: None,
                    endpoint: header(endpoint, 2),
                }),
            ),
            (
                RawEventKind::Auditd,
                RawEventBody::Auditd(raw_event::Auditd {
                    serial: Some(u64::MAX),
                    records: Some(vec![
                        raw_event::AuditRecord {
                            record_type: "EXECVE".to_string(),
                            fields: vec![
                                log_field("argc", text("2")),
                                log_field("a1", raw_event::LogValue::Bytes(vec![0x0f, 0xa0])),
                            ],
                        },
                        raw_event::AuditRecord {
                            record_type: "EOE".to_string(),
                            fields: Vec::new(),
                        },
                    ]),
                    endpoint: header(endpoint, 1),
                }),
            ),
            (
                RawEventKind::Auditd,
                RawEventBody::Auditd(raw_event::Auditd {
                    serial: None,
                    records: None,
                    endpoint: header(endpoint, 3),
                }),
            ),
        ]
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn endpoint_bodies_are_returned_exactly() {
        const ENDPOINT: u128 = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef;
        const ENDPOINT_ID: &str = "01234567-89ab-cdef-0123-456789abcdef";

        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            let events = store.events();
            for (second, (kind, body)) in endpoint_bodies(ENDPOINT).into_iter().enumerate() {
                events
                    .put_event(&raw_event(
                        at(i64::try_from(second).unwrap()),
                        ENDPOINT_ID,
                        kind,
                        body,
                        Detail::TorExitNode,
                    ))
                    .unwrap();
            }
        }

        // The log bodies' non-null `endpoint` is aliased, so that it does not
        // overlap the nullable `endpoint` of the Sysmon bodies.
        let fields = format!(
            "rawEventKind target {{ ... on RawEventTarget {{ body {{
                __typename
                ... on DriverLoadBody {{
                    agentName agentId imageLoaded hashes signed signature signatureStatus
                    endpoint {{ {HEADER_FIELDS} }}
                }}
                ... on CreateRemoteThreadBody {{
                    agentName agentId sourceProcessGuid sourceProcessId sourceImage
                    targetProcessGuid targetProcessId targetImage newThreadId startAddress
                    startModule startFunction sourceUser targetUser
                    endpoint {{ {HEADER_FIELDS} }}
                }}
                ... on RawAccessReadBody {{
                    agentName agentId processGuid processId image device user
                    endpoint {{ {HEADER_FIELDS} }}
                }}
                ... on ProcessAccessBody {{
                    agentName agentId sourceProcessGuid sourceProcessId sourceThreadId
                    sourceImage targetProcessGuid targetProcessId targetImage grantedAccess
                    callTrace sourceUser targetUser
                    endpoint {{ {HEADER_FIELDS} }}
                }}
                ... on RegistryObjectAddDelBody {{
                    agentName agentId eventType processGuid processId image targetObject user
                    endpoint {{ {HEADER_FIELDS} }}
                }}
                ... on WindowsEventLogBody {{
                    channel provider eventId version level task opcode keywords recordId
                    computer userSid eventData {{ name value }} userDataXml
                    logEndpoint: endpoint {{ {HEADER_FIELDS} }}
                }}
                ... on JournaldBody {{
                    fields {{ name value valueIsBytes }}
                    logEndpoint: endpoint {{ {HEADER_FIELDS} }}
                }}
                ... on AuditdBody {{
                    serial records {{ recordType fields {{ name value valueIsBytes }} }}
                    logEndpoint: endpoint {{ {HEADER_FIELDS} }}
                }}
            }} }} }}"
        );
        let bodies: Vec<Value> = nodes(&schema, &fields)
            .await
            .into_iter()
            .map(|mut node| {
                let mut body = node["target"]["body"].take();
                body["rawEventKind"] = node["rawEventKind"].take();
                body
            })
            .collect();
        let header = |shape| header_json(ENDPOINT_ID, shape);
        assert_eq!(
            bodies,
            [
                json!({
                    "rawEventKind": "DRIVER_LOAD",
                    "__typename": "DriverLoadBody",
                    "agentName": "sysmon",
                    "agentId": "agent-1",
                    "imageLoaded": "C:\\Windows\\driver.sys",
                    "hashes": ["SHA256=00"],
                    "signed": true,
                    "signature": "Microsoft Windows",
                    "signatureStatus": "Valid",
                    "endpoint": header(0),
                }),
                json!({
                    "rawEventKind": "CREATE_REMOTE_THREAD",
                    "__typename": "CreateRemoteThreadBody",
                    "agentName": "sysmon",
                    "agentId": "agent-1",
                    "sourceProcessGuid": "{source}",
                    "sourceProcessId": u32::MAX.to_string(),
                    "sourceImage": "a.exe",
                    "targetProcessGuid": "{target}",
                    "targetProcessId": "7",
                    "targetImage": "b.exe",
                    "newThreadId": "8",
                    "startAddress": "0x7ff0",
                    "startModule": "kernel32.dll",
                    "startFunction": "LoadLibraryW",
                    "sourceUser": "alice",
                    "targetUser": "bob",
                    "endpoint": null,
                }),
                json!({
                    "rawEventKind": "RAW_ACCESS_READ",
                    "__typename": "RawAccessReadBody",
                    "agentName": "sysmon",
                    "agentId": "agent-1",
                    "processGuid": "{guid}",
                    "processId": "9",
                    "image": "dd.exe",
                    "device": "\\Device\\HarddiskVolume1",
                    "user": "alice",
                    "endpoint": header(1),
                }),
                json!({
                    "rawEventKind": "PROCESS_ACCESS",
                    "__typename": "ProcessAccessBody",
                    "agentName": "sysmon",
                    "agentId": "agent-1",
                    "sourceProcessGuid": "{source}",
                    "sourceProcessId": "10",
                    "sourceThreadId": u32::MAX.to_string(),
                    "sourceImage": "a.exe",
                    "targetProcessGuid": "{target}",
                    "targetProcessId": "11",
                    "targetImage": "lsass.exe",
                    "grantedAccess": u64::MAX.to_string(),
                    "callTrace": "ntdll.dll+1",
                    "sourceUser": "alice",
                    "targetUser": "SYSTEM",
                    "endpoint": null,
                }),
                json!({
                    "rawEventKind": "REGISTRY_OBJECT_ADD_DEL",
                    "__typename": "RegistryObjectAddDelBody",
                    "agentName": "sysmon",
                    "agentId": "agent-1",
                    "eventType": "CreateKey",
                    "processGuid": "{guid}",
                    "processId": "12",
                    "image": "reg.exe",
                    "targetObject": "HKLM\\Software\\Test",
                    "user": "alice",
                    "endpoint": header(2),
                }),
                json!({
                    "rawEventKind": "WINDOWS_EVENT_LOG",
                    "__typename": "WindowsEventLogBody",
                    "channel": "Security",
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "eventId": u16::MAX,
                    "version": 2,
                    "level": u8::MAX,
                    "task": 12_544,
                    "opcode": 0,
                    "keywords": u64::MAX.to_string(),
                    "recordId": "9007199254740993",
                    "computer": "pc-1",
                    "userSid": "S-1-5-18",
                    "eventData": [
                        { "name": "TargetUserName", "value": "user" },
                        { "name": null, "value": "unnamed" },
                    ],
                    "userDataXml": "<UserData/>",
                    "logEndpoint": header(3),
                }),
                json!({
                    "rawEventKind": "WINDOWS_EVENT_LOG",
                    "__typename": "WindowsEventLogBody",
                    "channel": null,
                    "provider": null,
                    "eventId": null,
                    "version": null,
                    "level": null,
                    "task": null,
                    "opcode": null,
                    "keywords": null,
                    "recordId": null,
                    "computer": null,
                    "userSid": null,
                    "eventData": null,
                    "userDataXml": null,
                    "logEndpoint": header(1),
                }),
                json!({
                    "rawEventKind": "JOURNALD",
                    "__typename": "JournaldBody",
                    "fields": [
                        { "name": "MESSAGE", "value": "started", "valueIsBytes": false },
                        { "name": "_CMDLINE", "value": "6100ff", "valueIsBytes": true },
                        { "name": "EMPTY", "value": "", "valueIsBytes": true },
                    ],
                    "logEndpoint": header(0),
                }),
                json!({
                    "rawEventKind": "JOURNALD",
                    "__typename": "JournaldBody",
                    "fields": null,
                    "logEndpoint": header(2),
                }),
                json!({
                    "rawEventKind": "AUDITD",
                    "__typename": "AuditdBody",
                    "serial": u64::MAX.to_string(),
                    "records": [
                        {
                            "recordType": "EXECVE",
                            "fields": [
                                { "name": "argc", "value": "2", "valueIsBytes": false },
                                { "name": "a1", "value": "0fa0", "valueIsBytes": true },
                            ],
                        },
                        { "recordType": "EOE", "fields": [] },
                    ],
                    "logEndpoint": header(1),
                }),
                json!({
                    "rawEventKind": "AUDITD",
                    "__typename": "AuditdBody",
                    "serial": null,
                    "records": null,
                    "logEndpoint": header(3),
                }),
            ]
        );
    }

    /// Projects stored raw bodies through the detection event query.
    async fn projected_raw_bodies(
        samples: Vec<(RawEventKind, RawEventBody)>,
        fields: &str,
    ) -> Vec<Value> {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            let events = store.events();
            for (second, (kind, body)) in samples.into_iter().enumerate() {
                events
                    .put_event(&raw_event(
                        at(i64::try_from(second).unwrap()),
                        "sensor1",
                        kind,
                        body,
                        Detail::TorExitNode,
                    ))
                    .unwrap();
            }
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
    async fn sysmon_service_config_and_error_preserve_all_fields() {
        let mut samples = Vec::new();
        let mut expected = Vec::new();
        for present in [true, false] {
            let endpoint = || present.then(|| header(1, 0));
            let endpoint_json = if present {
                header_json("00000000-0000-0000-0000-000000000001", 0)
            } else {
                Value::Null
            };
            samples.extend([
                (
                    RawEventKind::SysmonServiceStateChange,
                    RawEventBody::SysmonServiceStateChange(raw_event::SysmonServiceStateChange {
                        agent_name: "sysmon".into(),
                        agent_id: "agent-4".into(),
                        state: "Started".into(),
                        version: "15.15".into(),
                        schema_version: "4.90".into(),
                        endpoint: endpoint(),
                    }),
                ),
                (
                    RawEventKind::SysmonConfigChange,
                    RawEventBody::SysmonConfigChange(raw_event::SysmonConfigChange {
                        agent_name: "sysmon".into(),
                        agent_id: "agent-16".into(),
                        configuration: "<Sysmon>\n  설정\n</Sysmon>".into(),
                        configuration_file_hash: "SHA256=abcdef".into(),
                        endpoint: endpoint(),
                    }),
                ),
                (
                    RawEventKind::SysmonError,
                    RawEventBody::SysmonError(raw_event::SysmonError {
                        agent_name: "sysmon".into(),
                        agent_id: "agent-255".into(),
                        id: "ID007".into(),
                        description: "Error: <details>\nunchanged".into(),
                        endpoint: endpoint(),
                    }),
                ),
            ]);
            expected.extend([
                json!({"agentName": "sysmon", "agentId": "agent-4", "state": "Started",
                    "version": "15.15", "schemaVersion": "4.90", "endpoint": endpoint_json}),
                json!({"agentName": "sysmon", "agentId": "agent-16",
                    "configuration": "<Sysmon>\n  설정\n</Sysmon>",
                    "configurationFileHash": "SHA256=abcdef", "endpoint": endpoint_json}),
                json!({"agentName": "sysmon", "agentId": "agent-255", "id": "ID007",
                    "description": "Error: <details>\nunchanged", "endpoint": endpoint_json}),
            ]);
        }
        let fields = format!(
            "... on SysmonServiceStateChangeBody {{
                agentName agentId state version schemaVersion endpoint {{ {HEADER_FIELDS} }}
            }}
            ... on SysmonConfigChangeBody {{
                agentName agentId configuration configurationFileHash endpoint {{ {HEADER_FIELDS} }}
            }}
            ... on SysmonErrorBody {{
                agentName agentId id description endpoint {{ {HEADER_FIELDS} }}
            }}"
        );
        assert_eq!(projected_raw_bodies(samples, &fields).await, expected);
    }

    fn amsi_body() -> raw_event::Amsi {
        raw_event::Amsi {
            app_name: "PowerShell_Example".into(),
            app_family: "future-family".into(),
            content_name: Some("script.ps1".into()),
            session: Some(u64::MAX),
            process_id: Some(u32::MAX),
            process_start_time: Some(i64::MIN),
            process_image: Some("C:\\pwsh.exe".into()),
            user_sid: Some("S-1-5-18".into()),
            content_state: "future-state".into(),
            content_text: Some("  Write-Host '비밀'\n\0<raw>&\r\n".repeat(1024)),
            content_bytes: Some(vec![0x00, 0x7f, 0xab]),
            original_size: u64::MAX,
            truncated: true,
            content_sha256: "CONTENT-SHA256".into(),
            stored_sha256: Some("STORED-SHA256".into()),
            suppressed_count: Some(u64::MAX),
            provider_dropped: u64::MAX,
            endpoint: header(1, 0),
        }
    }

    #[tokio::test]
    async fn amsi_bodies_preserve_text_bytes_extremes_and_nulls() {
        let full = amsi_body();
        let mut empty = amsi_body();
        empty.content_bytes = Some(Vec::new());
        empty.process_start_time = Some(i64::MAX);
        let mut sparse = amsi_body();
        sparse.content_name = None;
        sparse.session = None;
        sparse.process_id = None;
        sparse.process_start_time = None;
        sparse.process_image = None;
        sparse.user_sid = None;
        sparse.content_text = None;
        sparse.content_bytes = None;
        sparse.stored_sha256 = None;
        sparse.suppressed_count = None;
        sparse.original_size = 0;
        sparse.truncated = false;
        sparse.provider_dropped = 0;

        let full_json = json!({
            "appName": "PowerShell_Example", "appFamily": "future-family",
            "contentName": "script.ps1", "session": u64::MAX.to_string(),
            "processId": u32::MAX.to_string(), "processStartTime": i64::MIN.to_string(),
            "processImage": "C:\\pwsh.exe", "userSid": "S-1-5-18",
            "contentState": "future-state", "contentText": "  Write-Host '비밀'\n\0<raw>&\r\n".repeat(1024),
            "contentBytes": "007fab", "originalSize": u64::MAX.to_string(),
            "truncated": true, "contentSha256": "CONTENT-SHA256", "storedSha256": "STORED-SHA256",
            "suppressedCount": u64::MAX.to_string(), "providerDropped": u64::MAX.to_string(),
            "endpoint": header_json("00000000-0000-0000-0000-000000000001", 0),
        });
        let mut empty_json = full_json.clone();
        empty_json["contentBytes"] = json!("");
        empty_json["processStartTime"] = json!(i64::MAX.to_string());
        let mut sparse_json = full_json.clone();
        for field in [
            "contentName",
            "session",
            "processId",
            "processStartTime",
            "processImage",
            "userSid",
            "contentText",
            "contentBytes",
            "storedSha256",
            "suppressedCount",
        ] {
            sparse_json[field] = Value::Null;
        }
        sparse_json["originalSize"] = json!("0");
        sparse_json["truncated"] = json!(false);
        sparse_json["providerDropped"] = json!("0");
        let samples = [full, empty, sparse]
            .into_iter()
            .map(|body| (RawEventKind::Amsi, RawEventBody::Amsi(body)))
            .collect();
        let fields = format!(
            "... on AmsiBody {{
                appName appFamily contentName session processId processStartTime processImage
                userSid contentState contentText contentBytes originalSize truncated
                contentSha256 storedSha256 suppressedCount providerDropped
                endpoint {{ {HEADER_FIELDS} }}
            }}"
        );
        assert_eq!(
            projected_raw_bodies(samples, &fields).await,
            [full_json, empty_json, sparse_json]
        );
    }

    fn etw_body() -> raw_event::Etw {
        raw_event::Etw {
            provider: "Custom-Provider".into(),
            provider_guid: "ABCDEF01-2345-6789-ABCD-EF0123456789".parse().unwrap(),
            event_id: u16::MAX,
            version: u8::MAX,
            level: u8::MAX,
            opcode: u8::MAX,
            task: u16::MAX,
            keywords: u64::MAX,
            process_id: u32::MAX,
            thread_id: u32::MAX,
            process_start_time: Some(i64::MIN),
            process_image: Some("C:\\process.exe".into()),
            properties: vec![
                log_field("duplicate", text("  비밀\n\0<&>  ")),
                log_field("binary", raw_event::LogValue::Bytes(vec![0x00, 0x7f, 0xab])),
                log_field("duplicate", text("last")),
                log_field("empty", raw_event::LogValue::Bytes(Vec::new())),
            ],
            endpoint: header(1, 0),
        }
    }

    #[tokio::test]
    async fn etw_bodies_preserve_guid_properties_extremes_and_nulls() {
        let full = etw_body();
        let mut latest = etw_body();
        latest.process_start_time = Some(i64::MAX);
        let mut sparse = etw_body();
        sparse.process_start_time = None;
        sparse.process_image = None;
        sparse.properties.clear();
        let full_json = json!({
            "provider": "Custom-Provider", "providerGuid": "abcdef01-2345-6789-abcd-ef0123456789",
            "eventId": u16::MAX, "version": u8::MAX, "level": u8::MAX, "opcode": u8::MAX,
            "task": u16::MAX, "keywords": u64::MAX.to_string(),
            "processId": u32::MAX.to_string(), "threadId": u32::MAX.to_string(),
            "processStartTime": i64::MIN.to_string(), "processImage": "C:\\process.exe",
            "properties": [
                {"name": "duplicate", "value": "  비밀\n\0<&>  ", "valueIsBytes": false},
                {"name": "binary", "value": "007fab", "valueIsBytes": true},
                {"name": "duplicate", "value": "last", "valueIsBytes": false},
                {"name": "empty", "value": "", "valueIsBytes": true},
            ],
            "endpoint": header_json("00000000-0000-0000-0000-000000000001", 0),
        });
        let mut latest_json = full_json.clone();
        latest_json["processStartTime"] = json!(i64::MAX.to_string());
        let mut sparse_json = full_json.clone();
        sparse_json["processStartTime"] = Value::Null;
        sparse_json["processImage"] = Value::Null;
        sparse_json["properties"] = json!([]);
        let samples = [full, latest, sparse]
            .into_iter()
            .map(|body| (RawEventKind::Etw, RawEventBody::Etw(body)))
            .collect();
        let fields = format!(
            "... on EtwBody {{
                provider providerGuid eventId version level opcode task keywords processId
                threadId processStartTime processImage properties {{ name value valueIsBytes }}
                endpoint {{ {HEADER_FIELDS} }}
            }}"
        );
        assert_eq!(
            projected_raw_bodies(samples, &fields).await,
            [full_json, latest_json, sparse_json]
        );
    }

    #[tokio::test]
    async fn sysmon_bodies_carry_their_endpoint_header_and_full_logon_id() {
        const ENDPOINT_ID: &str = "00000000-0000-0000-0000-00000000000a";

        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            let events = store.events();
            let mut with_header = process_create_body();
            with_header.endpoint = Some(header(0xa, 0));
            with_header.logon_id = u32::MAX;
            with_header.logon_id_full = Some(u64::MAX);
            let mut file_delete: raw_event::FileDeleteDetected = zero_body();
            file_delete.endpoint = Some(header(0xa, 1));
            for (second, (kind, body)) in [
                (
                    RawEventKind::ProcessCreate,
                    RawEventBody::ProcessCreate(with_header),
                ),
                // Neither a header nor a full logon id.
                (
                    RawEventKind::ProcessCreate,
                    RawEventBody::ProcessCreate(process_create_body()),
                ),
                (
                    RawEventKind::FileDeleteDetected,
                    RawEventBody::FileDeleteDetected(file_delete),
                ),
            ]
            .into_iter()
            .enumerate()
            {
                events
                    .put_event(&raw_event(
                        at(i64::try_from(second).unwrap()),
                        ENDPOINT_ID,
                        kind,
                        body,
                        Detail::TorExitNode,
                    ))
                    .unwrap();
            }
        }

        let fields = format!(
            "target {{ ... on RawEventTarget {{ body {{
                ... on ProcessCreateBody {{ logonId logonIdFull endpoint {{ {HEADER_FIELDS} }} }}
                ... on FileDeleteDetectedBody {{ endpoint {{ {HEADER_FIELDS} }} }}
            }} }} }}"
        );
        let bodies: Vec<Value> = nodes(&schema, &fields)
            .await
            .into_iter()
            .map(|mut node| node["target"]["body"].take())
            .collect();
        assert_eq!(
            bodies,
            [
                json!({
                    "logonId": u32::MAX.to_string(),
                    "logonIdFull": u64::MAX.to_string(),
                    "endpoint": header_json(ENDPOINT_ID, 0),
                }),
                json!({ "logonId": "0", "logonIdFull": null, "endpoint": null }),
                json!({ "endpoint": header_json(ENDPOINT_ID, 1) }),
            ]
        );
    }

    #[tokio::test]
    async fn an_endpoint_subject_is_returned() {
        let schema = TestSchema::new().await;
        let sources = [
            raw_event::NetStateSource::Observed,
            raw_event::NetStateSource::Inferred,
            raw_event::NetStateSource::Unknown,
            raw_event::NetStateSource::Other("netlink".to_string()),
        ];
        {
            let store = schema.store();
            let events = store.events();
            for (second, net_state_source) in sources.into_iter().enumerate() {
                let endpoint_id =
                    uuid::Uuid::from_u128(0xabcd_0000 + u128::try_from(second).unwrap());
                let (ips, default_route_ip, role) = if second == 0 {
                    (
                        vec![addr("192.0.2.5"), addr("2001:db8::5")],
                        Some(addr("192.0.2.1")),
                        ThreatRole::Actor,
                    )
                } else {
                    (Vec::new(), None, ThreatRole::Target)
                };
                events
                    .put_event(&subject_event(
                        at(i64::try_from(second).unwrap()),
                        Some(&endpoint_id.to_string()),
                        PrimarySubject::Endpoint {
                            endpoint_id,
                            ips,
                            default_route_ip,
                            net_state_source,
                            role,
                        },
                        vec![related("198.51.100.1", EndpointRole::Destination)],
                        Detail::TorExitNode,
                    ))
                    .unwrap();
            }
        }

        let fields = "sensor target { ... on SubjectTarget {
            primary {
                __typename
                ... on SentaEndpointSubject { endpointId ips defaultRouteIp netStateSource role }
            }
        } }";
        let subject = |id: &str, ips: Value, route: Value, source: &str, role: &str| {
            json!({
                "sensor": id,
                "target": { "primary": {
                    "__typename": "SentaEndpointSubject",
                    "endpointId": id,
                    "ips": ips,
                    "defaultRouteIp": route,
                    "netStateSource": source,
                    "role": role,
                } },
            })
        };
        assert_eq!(
            nodes(&schema, fields).await,
            [
                subject(
                    "00000000-0000-0000-0000-0000abcd0000",
                    json!(["192.0.2.5", "2001:db8::5"]),
                    json!("192.0.2.1"),
                    "observed",
                    "ACTOR",
                ),
                subject(
                    "00000000-0000-0000-0000-0000abcd0001",
                    json!([]),
                    Value::Null,
                    "inferred",
                    "TARGET",
                ),
                subject(
                    "00000000-0000-0000-0000-0000abcd0002",
                    json!([]),
                    Value::Null,
                    "unknown",
                    "TARGET",
                ),
                subject(
                    "00000000-0000-0000-0000-0000abcd0003",
                    json!([]),
                    Value::Null,
                    "netlink",
                    "TARGET",
                ),
            ]
        );
    }

    mod account_ipv6;
    mod connection_transfer_admin;
    mod emerging_pattern;
    mod endpoint_verdict;
    mod macos;
    mod network_fields;
    mod reverse_connection;
    mod smb_files;
}

mod stored_customer;
mod text_conditions;

mod session;
mod traffic_conditions;

/// The conditions of `EventListFilterInput`.
mod filter_conditions {
    use std::collections::BTreeSet;

    use review_protocol::types::{
        DetectionModel, EndpointRole, PrimarySubject, RawEventBody, RawEventKind, ThreatRole,
    };

    use super::*;
    use crate::graphql::event_test_support::{raw_event, related, subject_event};

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + second).expect("a test time")
    }

    /// Stores one event per row, at the row's second, labelled by its
    /// sensor so a test can tell which were selected.
    fn seed(schema: &TestSchema) {
        let store = schema.store();
        let events = store.events();
        let mut dns = dns_event(
            at(0),
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            Some(EventCategory::CommandAndControl),
            "dns",
        );
        dns.score = 0.5;
        events.put_event(&dns).unwrap();

        let mut sysmon = raw_event(
            at(1),
            "sysmon",
            RawEventKind::ProcessCreate,
            RawEventBody::ProcessCreate(super::detection_event::process_create_body()),
            Detail::NonBrowser,
        );
        sysmon.score = 0.2;
        events.put_event(&sysmon).unwrap();

        let mut host = subject_event(
            at(2),
            Some("host"),
            PrimarySubject::Host {
                ip: "192.0.2.9".parse().unwrap(),
                role: ThreatRole::Actor,
            },
            Vec::new(),
            Detail::LockyRansomware,
        );
        host.score = 0.8;
        events.put_event(&host).unwrap();

        let mut sensor = subject_event(
            at(3),
            Some("sensor"),
            PrimarySubject::Sensor,
            vec![
                related("198.51.100.1", EndpointRole::Source),
                related("198.51.100.2", EndpointRole::Destination),
            ],
            Detail::TorExitNode,
        );
        sensor.score = 0.800_000_1;
        sensor.category = Some(EventCategory::Reconnaissance);
        events.put_event(&sensor).unwrap();
    }

    /// Returns the sensors of the events `filter` selects through
    /// `eventList`, checking its `totalCount` matches.
    async fn selected(schema: &TestSchema, filter: &str) -> BTreeSet<String> {
        let res = schema
            .execute_as_system_admin(&format!(
                "{{ eventList(filter: {{ {filter} }}) {{ edges {{ node {{ sensor }} }} totalCount }} }}"
            ))
            .await;
        assert!(res.errors.is_empty(), "{filter}: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let sensors: BTreeSet<String> = data["eventList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["sensor"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            data["eventList"]["totalCount"],
            sensors.len().to_string(),
            "{filter}"
        );
        sensors
    }

    fn set(sensors: &[&str]) -> BTreeSet<String> {
        sensors.iter().map(ToString::to_string).collect()
    }

    #[tokio::test]
    async fn detection_models_and_raw_event_kinds_select_exactly_the_listed_values() {
        let schema = TestSchema::new().await;
        seed(&schema);
        assert_eq!(selected(&schema, "detectionModels: []").await, set(&[]));
        assert_eq!(selected(&schema, "rawEventKinds: []").await, set(&[]));
        assert_eq!(
            selected(
                &schema,
                "detectionModels: [DNS_COVERT_CHANNEL, TOR_EXIT_NODE]"
            )
            .await,
            set(&["dns", "sensor"])
        );
        assert_eq!(
            selected(&schema, "rawEventKinds: [PROCESS_CREATE]").await,
            set(&["sysmon"])
        );
        // Subject events carry the raw event kind of their fixture, `CONN`.
        assert_eq!(
            selected(&schema, "rawEventKinds: [CONN, DNS]").await,
            set(&["dns", "host", "sensor"])
        );
        assert_eq!(
            selected(
                &schema,
                "detectionModels: [LOCKY_RANSOMWARE], rawEventKinds: [DNS]"
            )
            .await,
            set(&[])
        );
    }

    #[tokio::test]
    async fn score_bounds_are_inclusive() {
        let schema = TestSchema::new().await;
        seed(&schema);
        assert_eq!(
            selected(&schema, "scoreMin: 0.5, scoreMax: 0.8").await,
            set(&["dns", "host"])
        );
        assert_eq!(
            selected(&schema, "scoreMin: 0.8").await,
            set(&["host", "sensor"])
        );
        assert_eq!(selected(&schema, "scoreMax: 0.2").await, set(&["sysmon"]));
        assert_eq!(selected(&schema, "scoreMin: 0.9").await, set(&[]));
    }

    #[tokio::test]
    async fn categories_and_learning_methods() {
        let schema = TestSchema::new().await;
        seed(&schema);
        assert_eq!(
            selected(&schema, "categories: [null]").await,
            set(&["sysmon", "host"])
        );
        assert_eq!(
            selected(&schema, "categories: [1, null]").await,
            set(&["sysmon", "host", "sensor"])
        );
        // The seeded events are all of semi-supervised models in
        // review-database's property table.
        assert_eq!(
            selected(&schema, "learningMethods: [SEMI_SUPERVISED]").await,
            set(&["dns", "sysmon", "host", "sensor"])
        );
        assert_eq!(
            selected(&schema, "learningMethods: [UNSUPERVISED]").await,
            set(&[])
        );
        assert_eq!(selected(&schema, "learningMethods: []").await, set(&[]));
        for model in (0..=u32::from(u8::MAX)).filter_map(|n| DetectionModel::try_from(n).ok()) {
            let expected = if matches!(
                model,
                DetectionModel::LabelDbMatch
                    | DetectionModel::FarOutlier
                    | DetectionModel::WindowOutlier
                    | DetectionModel::RepeatedOutlier
                    | DetectionModel::SourceConcentratedOutlier
                    | DetectionModel::ClusterNovelty
                    | DetectionModel::ClusterInflowSurge
                    | DetectionModel::EmergingPattern
                    | DetectionModel::WindowClusterNovelty
                    | DetectionModel::WindowClusterShift
            ) {
                review_database::event::LearningMethod::Unsupervised
            } else {
                review_database::event::LearningMethod::SemiSupervised
            };
            assert_eq!(
                review_database::properties(model).learning_method,
                expected,
                "{model:?}"
            );
        }
    }

    #[tokio::test]
    async fn address_conditions_use_the_originator_and_responder_sides() {
        let schema = TestSchema::new().await;
        seed(&schema);
        // A host subject's IP is on both sides.
        assert_eq!(
            selected(&schema, r#"source: "192.0.2.9""#).await,
            set(&["host"])
        );
        assert_eq!(
            selected(&schema, r#"destination: "192.0.2.9""#).await,
            set(&["host"])
        );
        // A sensor subject is matched only through its related IPs, each on
        // the side it was observed on.
        assert_eq!(
            selected(&schema, r#"source: "198.51.100.1""#).await,
            set(&["sensor"])
        );
        assert_eq!(
            selected(&schema, r#"destination: "198.51.100.1""#).await,
            set(&[])
        );
        assert_eq!(
            selected(&schema, r#"destination: "198.51.100.2""#).await,
            set(&["sensor"])
        );
        // A raw event body's addresses.
        assert_eq!(
            selected(&schema, r#"source: "192.0.2.1""#).await,
            set(&["dns"])
        );
        assert_eq!(
            selected(&schema, r#"destination: "192.0.2.1""#).await,
            set(&[])
        );
        for (direction, expected) in [
            ("FROM", set(&["host", "sensor"])),
            ("TO", set(&["host", "sensor"])),
        ] {
            let range = if direction == "FROM" {
                r#"{ start: "192.0.2.9", end: "198.51.100.1" }"#
            } else {
                r#"{ start: "192.0.2.9", end: "198.51.100.2" }"#
            };
            assert_eq!(
                selected(
                    &schema,
                    &format!(
                        "endpoints: [{{ direction: {direction}, custom: {{ hosts: [], networks: [], ranges: [{range}] }} }}]"
                    )
                )
                .await,
                expected,
                "{direction}"
            );
        }
        assert_eq!(
            selected(
                &schema,
                r#"endpoints: [{ direction: FROM, custom: { hosts: ["198.51.100.2"], networks: [], ranges: [] } }]"#
            )
            .await,
            set(&[])
        );
        // A Sysmon body has no address, so no address condition selects it.
        assert_eq!(
            selected(
                &schema,
                r#"endpoints: [{ custom: { hosts: [], networks: ["0.0.0.0/0"], ranges: [] } }]"#
            )
            .await,
            set(&["dns", "host", "sensor"])
        );
    }

    #[tokio::test]
    async fn a_scoped_caller_sees_its_customers_events_without_a_sensor() {
        let schema = TestSchema::new().await;
        insert_sensor1_node(&schema).await;
        let (with_sensor, own, other) = {
            let store = schema.store();
            let events = store.events();
            let with_sensor = events
                .put_event_of(0, &super::sensor1_event_at(at(0), 1, 2))
                .unwrap();
            let mut event = super::sensor1_event_at(at(1), 3, 4);
            event.sensor = None;
            let own = events.put_event_of(0, &event).unwrap();
            event.time = at(2);
            let other = events.put_event_of(1, &event).unwrap();
            (with_sensor, own, other)
        };
        let query = format!(
            r#"{{
                eventList(filter: {{}}) {{ edges {{ cursor }} totalCount }}
                own: event(id: "{own}") {{ id }}
                other: event(id: "{other}") {{ id }}
            }}"#
        );
        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![0]))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap(),
            serde_json::json!({
                "eventList": {
                    "edges": [
                        { "cursor": with_sensor.to_string() },
                        { "cursor": own.to_string() },
                    ],
                    "totalCount": "2",
                },
                "own": { "id": own.to_string() },
                "other": null,
            })
        );

        let res = schema.execute_as_system_admin(&query).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        assert_eq!(data["eventList"]["totalCount"], "3");
        assert_eq!(data["other"]["id"], other.to_string());
    }

    #[tokio::test]
    async fn removed_filter_fields_are_rejected() {
        let schema = TestSchema::new().await;
        for field in [
            "kinds: [DNS_COVERT_CHANNEL]",
            "levels: [LOW]",
            "confidenceMin: 0.1",
            "confidenceMax: 0.9",
        ] {
            let res = schema
                .execute_as_system_admin(&format!(
                    "{{ eventList(filter: {{ {field} }}) {{ totalCount }} }}"
                ))
                .await;
            assert!(!res.errors.is_empty(), "{field}");
        }
    }
}

/// `detectionEventsByRawEventKeys`.
mod raw_event_keys {
    use review_protocol::types::{Detail, PrimarySubject, RawEventBody, RawEventKind};
    use serde_json::{Value, json};

    use super::*;
    use crate::graphql::event_test_support::{conn_body, raw_event, subject_event};

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + second).expect("a test time")
    }

    fn key(kind: &str, sensor: &str, time: Timestamp) -> String {
        format!(r#"{{ rawEventKind: {kind}, sensor: "{sensor}", time: "{time}" }}"#)
    }

    fn query(keys: &[String]) -> String {
        format!(
            "{{ detectionEventsByRawEventKeys(keys: [{}]) {{ id detectionModel }} }}",
            keys.join(", ")
        )
    }

    /// Stores, at `at(0)` for `SENSOR1_EVENT_SENSOR`, two models' events
    /// about one DNS raw event, and records that differ from it in one way
    /// each. The one of another sensor is stored for customer 1, the others for
    /// customer 0. Returns the keys of the two matching events.
    fn seed(schema: &TestSchema) -> (i128, i128) {
        let store = schema.store();
        let events = store.events();
        let dns = |detail: Detail| {
            let mut event = super::sensor1_event_at(at(0), 1, 2);
            event.detection_model = detail.detection_model();
            event.detail = detail;
            event
        };
        let first = events
            .put_event_of(0, &dns(Detail::DnsCovertChannel))
            .unwrap();
        let second = events
            .put_event_of(0, &dns(Detail::LockyRansomware))
            .unwrap();
        // Another kind at the same time and sensor.
        events
            .put_event_of(
                0,
                &raw_event(
                    at(0),
                    SENSOR1_EVENT_SENSOR,
                    RawEventKind::Conn,
                    RawEventBody::Conn(conn_body(
                        "0.0.0.1".parse().unwrap(),
                        "0.0.0.2".parse().unwrap(),
                    )),
                    Detail::TorExitNode,
                ),
            )
            .unwrap();
        // Another sensor.
        let mut other = super::sensor1_event_at(at(0), 1, 2);
        other.sensor = Some("piglet.other".to_string());
        events.put_event_of(1, &other).unwrap();
        // A subject at the same time, sensor and raw event kind.
        let mut subject = subject_event(
            at(0),
            Some(SENSOR1_EVENT_SENSOR),
            PrimarySubject::Sensor,
            Vec::new(),
            Detail::TorExitNode,
        );
        subject.raw_event_kind = RawEventKind::Dns;
        events.put_event_of(0, &subject).unwrap();
        // Another time.
        events
            .put_event_of(0, &super::sensor1_event_at(at(1), 1, 2))
            .unwrap();
        (first, second)
    }

    fn ids(value: &Value) -> Vec<Vec<String>> {
        value["detectionEventsByRawEventKeys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|list| {
                list.as_array()
                    .unwrap()
                    .iter()
                    .map(|event| event["id"].as_str().unwrap().to_string())
                    .collect()
            })
            .collect()
    }

    #[tokio::test]
    async fn every_model_on_the_raw_event_is_returned_and_nothing_else() {
        let schema = TestSchema::new().await;
        let (first, second) = seed(&schema);
        let res = schema
            .execute_as_system_admin(&query(&[key("DNS", SENSOR1_EVENT_SENSOR, at(0))]))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let lists = data["detectionEventsByRawEventKeys"].as_array().unwrap();
        assert_eq!(lists.len(), 1);
        let mut models: Vec<_> = lists[0]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["detectionModel"].as_str().unwrap())
            .collect();
        models.sort_unstable();
        assert_eq!(models, ["DNS_COVERT_CHANNEL", "LOCKY_RANSOMWARE"]);
        let mut found = ids(&data).pop().unwrap();
        found.sort_unstable();
        let mut expected = vec![first.to_string(), second.to_string()];
        expected.sort_unstable();
        assert_eq!(found, expected);
    }

    #[tokio::test]
    async fn each_key_keeps_its_position() {
        let schema = TestSchema::new().await;
        insert_sensor1_node(&schema).await;
        let (first, second) = seed(&schema);
        let keys = [
            key("DNS", "piglet.nowhere", at(0)),
            key("DNS", SENSOR1_EVENT_SENSOR, at(0)),
            key("DNS", "piglet.other", at(0)),
            key("DNS", SENSOR1_EVENT_SENSOR, at(5)),
            key("CONN", SENSOR1_EVENT_SENSOR, at(0)),
        ];
        let mut matching = vec![first.to_string(), second.to_string()];
        matching.sort_unstable();
        let sorted = |mut lists: Vec<Vec<String>>| {
            for list in &mut lists {
                list.sort_unstable();
            }
            lists
        };

        let res = schema.execute_as_system_admin(&query(&keys)).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let lists = sorted(ids(&res.data.into_json().unwrap()));
        assert_eq!(lists.len(), 5);
        assert_eq!(lists[0], Vec::<String>::new());
        assert_eq!(lists[1], matching);
        assert_eq!(lists[2].len(), 1);
        assert_eq!(lists[3], Vec::<String>::new());
        assert_eq!(lists[4].len(), 1);

        // A caller scoped to customer 0 gets an empty list for the key of
        // customer 1's event, at its position.
        let res = schema
            .execute_as_scoped_user(&query(&keys), Role::SecurityMonitor, Some(vec![0]))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let scoped = sorted(ids(&res.data.into_json().unwrap()));
        assert_eq!(scoped.len(), 5);
        assert_eq!(scoped[0], Vec::<String>::new());
        assert_eq!(scoped[1], matching);
        assert_eq!(scoped[2], Vec::<String>::new());
        assert_eq!(scoped[3], Vec::<String>::new());
        assert_eq!(scoped[4], lists[4]);

        // A caller scoped to a customer without events gets only empty lists.
        let res = schema
            .execute_as_scoped_user(&query(&keys), Role::SecurityMonitor, Some(vec![2]))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert!(
            ids(&res.data.into_json().unwrap())
                .iter()
                .all(Vec::is_empty)
        );
    }

    #[tokio::test]
    async fn an_empty_input_returns_an_empty_list() {
        let schema = TestSchema::new().await;
        let res = schema.execute_as_system_admin(&query(&[])).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap(),
            json!({ "detectionEventsByRawEventKeys": [] })
        );
    }

    #[tokio::test]
    async fn more_than_the_maximum_keys_is_an_error() {
        let schema = TestSchema::new().await;
        seed(&schema);
        let keys: Vec<String> = (0..1001)
            .map(|_| key("DNS", SENSOR1_EVENT_SENSOR, at(0)))
            .collect();
        let res = schema.execute_as_system_admin(&query(&keys)).await;
        assert_eq!(res.data, async_graphql::Value::Null);
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
        assert!(
            res.errors[0].message.contains("exceed the maximum of 1000"),
            "{:?}",
            res.errors
        );

        let res = schema.execute_as_system_admin(&query(&keys[..1000])).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
    }

    #[tokio::test]
    async fn a_caller_without_a_role_is_refused() {
        let schema = TestSchema::new().await;
        seed(&schema);
        let res = schema
            .schema
            .execute(async_graphql::Request::new(query(&[key(
                "DNS",
                SENSOR1_EVENT_SENSOR,
                at(0),
            )])))
            .await;
        assert_eq!(res.data, async_graphql::Value::Null);
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    }
}

/// Header-less time-series detection events: their `WindowOutlier` detail,
/// and their selection through the sensors of the policy their time-series
/// id names.
mod time_series_events {
    use review_protocol::types::{
        DetectionModel, PrimarySubject, RawEventKind, SlotDeviation, ThreatRole,
        WindowOutlierDetail,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::graphql::{
        event_test_support::subject_event,
        time_series_generation_test_support::{
            PolicyShape, insert_generator_node, insert_shaped_policy, sensor_name,
        },
    };

    const HOST_1: &str = "s1.example.com";
    const HOST_2: &str = "s2.example.com";
    const OTHER_HOST: &str = "d.example.com";

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + second).expect("a test time")
    }

    /// A store with two sensor nodes of customer 1, one of customer 2, a
    /// policy of customer 1 reading both of customer 1's sensors, and two
    /// header-less `WindowOutlier` events of that policy.
    struct Fixture {
        schema: TestSchema,
        second_node: u32,
        other_node: u32,
        /// The key of the first event.
        first: i128,
    }

    /// Returns a header-less `WindowOutlier` event of the series `series` at
    /// `second`, whose session lookup cut `pcap_truncated` sessions.
    fn window_outlier(second: i64, series: &str, pcap_truncated: Option<u64>) -> DetectionEvent {
        let mut event = subject_event(
            at(second),
            None,
            PrimarySubject::Host {
                ip: "10.0.0.1".parse().unwrap(),
                role: ThreatRole::Target,
            },
            Vec::new(),
            Detail::WindowOutlier(WindowOutlierDetail {
                time_series_id: series.to_string(),
                window_start: at(second),
                nearest_cluster_id: u32::MAX,
                distance: 12.5,
                top_slots: vec![
                    SlotDeviation {
                        slot_start: at(second + 300),
                        value: 310.0,
                        centroid_value: 12.0,
                    },
                    SlotDeviation {
                        slot_start: at(second),
                        value: 95.0,
                        centroid_value: 10.5,
                    },
                ],
                truncated: u64::MAX,
                pcap_truncated,
            }),
        );
        event.raw_event_kind = RawEventKind::Tls;
        event.score = 12.5;
        event
    }

    async fn seed() -> Fixture {
        let schema = TestSchema::new().await;
        let (second_node, other_node, first) = {
            let store = schema.store();
            insert_generator_node(&store, HOST_1, 1);
            let second = insert_generator_node(&store, HOST_2, 1);
            let other = insert_generator_node(&store, OTHER_HOST, 2);
            let policy = insert_shaped_policy(
                &store,
                "series",
                1,
                &[&sensor_name(HOST_1), &sensor_name(HOST_2)],
                PolicyShape::default(),
            );
            let events = store.events();
            let series = format!("{policy}/10.0.0.1");
            let first = events
                .put_event(&window_outlier(0, &series, Some(17)))
                .unwrap();
            events.put_event(&window_outlier(1, &series, None)).unwrap();
            (second.node_id, other.node_id, first)
        };
        Fixture {
            schema,
            second_node,
            other_node,
            first,
        }
    }

    fn times(res: async_graphql::Response) -> Vec<String> {
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        res.data.into_json().unwrap()["eventList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["time"].as_str().unwrap().to_string())
            .collect()
    }

    fn list(filter: &str) -> String {
        format!(
            "{{ eventList(filter: {{ {filter} }}) {{ \
                edges {{ node {{ ... on DetectionEvent {{ time }} }} }} \
            }} }}"
        )
    }

    #[tokio::test]
    async fn a_window_outlier_event_returns_its_detail() {
        let f = seed().await;
        let res = f
            .schema
            .execute_as_system_admin(&list("detectionModels: [WINDOW_OUTLIER]").replace(
                "{ time }",
                "{ time sensor detectionModel detail { __typename ... on WindowOutlierDetail { \
                    timeSeriesId windowStart nearestClusterId distance \
                    topSlots { slotStart value centroidValue } truncated pcapTruncated } } }",
            ))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let nodes: Vec<Value> = data["eventList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect();
        let expected = |second: i64, pcap_truncated: Value| {
            json!({
                "time": at(second).to_string(),
                "sensor": null,
                "detectionModel": "WINDOW_OUTLIER",
                "detail": {
                    "__typename": "WindowOutlierDetail",
                    "timeSeriesId": "0/10.0.0.1",
                    "windowStart": at(second).to_string(),
                    "nearestClusterId": u32::MAX.to_string(),
                    "distance": 12.5,
                    "topSlots": [
                        {
                            "slotStart": at(second + 300).to_string(),
                            "value": 310.0,
                            "centroidValue": 12.0,
                        },
                        {
                            "slotStart": at(second).to_string(),
                            "value": 95.0,
                            "centroidValue": 10.5,
                        },
                    ],
                    "truncated": u64::MAX.to_string(),
                    "pcapTruncated": pcap_truncated,
                },
            })
        };
        assert_eq!(nodes, [expected(0, json!("17")), expected(1, Value::Null)]);

        // `detectionModels` selects the model.
        let res = f
            .schema
            .execute_as_system_admin(&list("detectionModels: [FAR_OUTLIER]"))
            .await;
        assert_eq!(times(res), Vec::<String>::new());
        assert_eq!(
            DetectionModel::from(crate::graphql::filter::DetectionModel::WindowOutlier),
            DetectionModel::WindowOutlier
        );
    }

    #[tokio::test]
    async fn a_header_less_event_is_selected_through_its_policys_sensors() {
        let f = seed().await;
        let both = vec![at(0).to_string(), at(1).to_string()];

        let res = f
            .schema
            .execute_as_scoped_user(&list(""), Role::SecurityMonitor, Some(vec![1]))
            .await;
        assert_eq!(times(res), both);
        let res = f
            .schema
            .execute_as_scoped_user(&list(""), Role::SecurityMonitor, Some(vec![2]))
            .await;
        assert_eq!(times(res), Vec::<String>::new());

        // A sensor filter naming the policy's second sensor selects it, and
        // one naming another customer's sensor does not.
        let res = f
            .schema
            .execute_as_system_admin(&list(&format!("sensors: [\"{}\"]", f.second_node)))
            .await;
        assert_eq!(times(res), both);
        let res = f
            .schema
            .execute_as_scoped_user(
                &list(&format!("sensors: [\"{}\"]", f.second_node)),
                Role::SecurityMonitor,
                Some(vec![1]),
            )
            .await;
        assert_eq!(times(res), both);
        let res = f
            .schema
            .execute_as_system_admin(&list(&format!("sensors: [\"{}\"]", f.other_node)))
            .await;
        assert_eq!(times(res), Vec::<String>::new());

        // Reading one event by its ID takes the customer scope too.
        let query = format!(
            "{{ event(id: \"{}\") {{ ... on DetectionEvent {{ time }} }} }}",
            f.first
        );
        let res = f
            .schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![1]))
            .await;
        assert_eq!(
            res.data.to_string(),
            format!(r#"{{event: {{time: "{}"}}}}"#, at(0))
        );
        let res = f
            .schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![2]))
            .await;
        assert_eq!(res.data.to_string(), r"{event: null}");
    }

    /// A policy's sensor that moved to another customer does not take the
    /// policy's events along: its new customer sees none of them, also not by
    /// choosing the sensor. It still selects them for who may see them.
    #[tokio::test]
    async fn a_sensor_that_moved_does_not_show_the_policys_events_to_its_new_customer() {
        let f = seed().await;
        {
            let store = f.schema.store();
            let mut nodes = store.node_map();
            let (node, _, _) = nodes.get_by_id(f.second_node).unwrap().unwrap();
            let old = review_database::NodeUpdate::from(node.clone());
            let mut new = review_database::NodeUpdate::from(node);
            new.profile.as_mut().unwrap().customer_id = 2;
            nodes.update(f.second_node, &old, &new).unwrap();
        }
        let both = vec![at(0).to_string(), at(1).to_string()];
        let counts = "{ eventCountsByDetectionModel(filter: {}, first: 10) { counts } }";
        let event = format!(
            "{{ event(id: \"{}\") {{ ... on DetectionEvent {{ time }} }} }}",
            f.first
        );
        for (customer, expected) in [(1, both), (2, Vec::new())] {
            let run = async |query: &str| {
                let res = f
                    .schema
                    .execute_as_scoped_user(query, Role::SecurityMonitor, Some(vec![customer]))
                    .await;
                assert!(res.errors.is_empty(), "{:?}", res.errors);
                res
            };
            let selected = !expected.is_empty();
            assert_eq!(times(run(&list("")).await), expected);
            let data = run(counts).await.data.into_json().unwrap();
            assert_eq!(
                data["eventCountsByDetectionModel"]["counts"],
                if selected { json!([2]) } else { json!([]) }
            );
            let data = run(&event).await.data.into_json().unwrap();
            assert_eq!(data["event"].is_null(), !selected);
            let arrival = format!(
                "{{ detectionEventsByArrival(customerId: \"{customer}\") {{ events {{ id }} }} }}"
            );
            let data = run(&arrival).await.data.into_json().unwrap();
            assert_eq!(
                data["detectionEventsByArrival"]["events"]
                    .as_array()
                    .unwrap()
                    .len(),
                if selected { 2 } else { 0 }
            );
        }
        let chosen = list(&format!("sensors: [\"{}\"]", f.second_node));
        let res = f
            .schema
            .execute_as_scoped_user(&chosen, Role::SecurityMonitor, Some(vec![2]))
            .await;
        assert_eq!(times(res), Vec::<String>::new());
        let res = f.schema.execute_as_system_admin(&chosen).await;
        assert_eq!(times(res), [at(0).to_string(), at(1).to_string()]);
    }

    mod details;
}

/// `detectionEventsByArrival` and `oldestDetectionEventTime`.
mod arrival {
    use review_protocol::types::{PrimarySubject, ThreatRole, WindowOutlierDetail};
    use serde_json::{Value, json};

    use super::*;
    use crate::graphql::{
        event_test_support::subject_event,
        time_series_generation_test_support::{
            PolicyShape, insert_generator_node, insert_shaped_policy, sensor_name,
        },
    };

    const HOST_A: &str = "a.example.com";
    const HOST_B: &str = "b.example.com";
    const CUSTOMER_A: u32 = 1;
    const CUSTOMER_B: u32 = 2;

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + second).expect("a test time")
    }

    /// Returns a test schema with a sensor node of customer 1 and one of
    /// customer 2.
    async fn schema() -> TestSchema {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_generator_node(&store, HOST_A, CUSTOMER_A);
            insert_generator_node(&store, HOST_B, CUSTOMER_B);
        }
        schema
    }

    /// Returns the customer whose sensor [`schema`] puts on `host`.
    fn customer_of(host: &str) -> u32 {
        if host == HOST_B {
            CUSTOMER_B
        } else {
            CUSTOMER_A
        }
    }

    /// Stores a `DnsCovertChannel` event of `host`'s sensor at `time`, for
    /// the customer of `host`, and returns its key.
    fn put(schema: &TestSchema, time: Timestamp, host: &str) -> i128 {
        put_with_category(schema, time, host, Some(EventCategory::CommandAndControl))
    }

    fn put_with_category(
        schema: &TestSchema,
        time: Timestamp,
        host: &str,
        category: Option<EventCategory>,
    ) -> i128 {
        schema
            .store()
            .events()
            .put_event_of(
                customer_of(host),
                &dns_event(
                    time,
                    Ipv4Addr::new(10, 0, 0, 1).into(),
                    Ipv4Addr::new(10, 0, 0, 2).into(),
                    category,
                    &sensor_name(host),
                ),
            )
            .unwrap()
    }

    /// A page read by `detectionEventsByArrival`.
    #[derive(Debug)]
    struct Page {
        ids: Vec<String>,
        cursor: Option<String>,
        has_more: bool,
    }

    fn query(customer: u32, arguments: &str) -> String {
        format!(
            "{{ detectionEventsByArrival(customerId: \"{customer}\"{arguments}) {{ \
                events {{ id time triageScores {{ policyId score }} }} cursor hasMore \
            }} }}"
        )
    }

    fn after(cursor: Option<&str>) -> String {
        cursor.map_or_else(String::new, |cursor| format!(", after: \"{cursor}\""))
    }

    fn page_of(res: async_graphql::Response) -> Page {
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let page = &data["detectionEventsByArrival"];
        Page {
            ids: page["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|event| event["id"].as_str().unwrap().to_string())
                .collect(),
            cursor: page["cursor"].as_str().map(ToString::to_string),
            has_more: page["hasMore"].as_bool().unwrap(),
        }
    }

    async fn read(schema: &TestSchema, customer: u32, arguments: &str) -> Page {
        page_of(
            schema
                .execute_as_system_admin(&query(customer, arguments))
                .await,
        )
    }

    fn ids(keys: &[i128]) -> Vec<String> {
        keys.iter().map(ToString::to_string).collect()
    }

    fn error_of(res: &async_graphql::Response) -> &str {
        assert_eq!(res.data, async_graphql::Value::Null, "{:?}", res.data);
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
        &res.errors[0].message
    }

    #[tokio::test]
    async fn a_late_event_is_read_after_the_events_that_arrived_before_it() {
        let schema = schema().await;
        let on_time: Vec<_> = (0..3)
            .map(|i| put(&schema, at(2 * 86_400 + i), HOST_A))
            .collect();
        let first = read(&schema, CUSTOMER_A, "").await;
        assert_eq!(first.ids, ids(&on_time));
        assert!(!first.has_more);
        let cursor = first.cursor.expect("rows were scanned");
        assert_eq!(cursor.len(), 48);
        assert!(
            cursor
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );

        let late = put(&schema, at(0), HOST_A);
        let later = put(&schema, at(2 * 86_400 + 3), HOST_A);
        let next = read(&schema, CUSTOMER_A, &after(Some(&cursor))).await;
        assert_eq!(next.ids, ids(&[late, later]));
        assert!(!next.has_more);

        // From the start, the late event comes after the ones stored before
        // it, although its detection time is two days earlier.
        let all = read(&schema, CUSTOMER_A, "").await;
        assert_eq!(
            all.ids,
            ids(&[on_time[0], on_time[1], on_time[2], late, later])
        );
        let res = schema
            .execute_as_system_admin(&query(CUSTOMER_A, ", first: 4"))
            .await;
        let data = res.data.into_json().unwrap();
        let times: Vec<_> = data["detectionEventsByArrival"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["time"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            times,
            [
                at(2 * 86_400).to_string(),
                at(2 * 86_400 + 1).to_string(),
                at(2 * 86_400 + 2).to_string(),
                at(0).to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn polling_until_nothing_is_left_returns_every_event_once() {
        let schema = schema().await;
        let mut own = Vec::new();
        for i in 0..23 {
            // Detection times out of arrival order, and the other
            // customer's events between the customer's.
            let time = at((i * 7) % 11);
            if i % 3 == 0 {
                put(&schema, time, HOST_B);
            } else {
                own.push(put(&schema, time, HOST_A));
            }
        }

        let mut cursor: Option<String> = None;
        let mut read_ids = Vec::new();
        for _ in 0..100 {
            let page = read(
                &schema,
                CUSTOMER_A,
                &format!(", first: 4{}", after(cursor.as_deref())),
            )
            .await;
            assert!(page.ids.len() <= 4);
            read_ids.extend(page.ids);
            if let Some(next) = page.cursor {
                cursor = Some(next);
            }
            if !page.has_more {
                break;
            }
        }
        assert_eq!(read_ids, ids(&own));

        // Nothing is left after the last cursor.
        let page = read(&schema, CUSTOMER_A, &after(cursor.as_deref())).await;
        assert_eq!(page.ids, Vec::<String>::new());
        assert_eq!(page.cursor, None);
        assert!(!page.has_more);
    }

    #[tokio::test]
    async fn only_the_customers_events_are_returned() {
        let schema = schema().await;
        let a = put(&schema, at(0), HOST_A);
        let b = put(&schema, at(1), HOST_B);
        // Of a sensor that belongs to no node any more.
        let stray = put(&schema, at(2), "removed.example.com");

        let page = read(&schema, CUSTOMER_A, "").await;
        assert_eq!(page.ids, ids(&[a, stray]));
        let page = read(&schema, CUSTOMER_B, "").await;
        assert_eq!(page.ids, ids(&[b]));

        // A customer without events selects none, though the read still
        // scans, and the cursor follows it.
        let page = read(&schema, 9, "").await;
        assert_eq!(page.ids, Vec::<String>::new());
        assert!(page.cursor.is_some());
        assert!(!page.has_more);

        // A scoped caller reads only a customer it belongs to.
        let res = schema
            .execute_as_scoped_user(
                &query(CUSTOMER_A, ""),
                Role::SecurityMonitor,
                Some(vec![CUSTOMER_A]),
            )
            .await;
        assert_eq!(page_of(res).ids, ids(&[a, stray]));
        let res = schema
            .execute_as_scoped_user(
                &query(CUSTOMER_A, ""),
                Role::SecurityMonitor,
                Some(vec![CUSTOMER_B]),
            )
            .await;
        assert_eq!(error_of(&res), "Forbidden");
        let res = schema
            .execute_as_scoped_user(&query(CUSTOMER_A, ""), Role::SecurityManager, Some(vec![]))
            .await;
        assert_eq!(error_of(&res), "Forbidden");

        // A malformed customer ID is refused.
        let res = schema
            .execute_as_system_admin(
                "{ detectionEventsByArrival(customerId: \"x\") { cursor hasMore } }",
            )
            .await;
        assert_eq!(error_of(&res), "invalid customer ID");
    }

    #[tokio::test]
    async fn a_header_less_time_series_event_belongs_to_its_stored_customer() {
        let schema = schema().await;
        let event = {
            let store = schema.store();
            let policy = insert_shaped_policy(
                &store,
                "series",
                CUSTOMER_A,
                &[&sensor_name(HOST_A)],
                PolicyShape::default(),
            );
            let mut event = subject_event(
                at(0),
                None,
                PrimarySubject::Host {
                    ip: "10.0.0.1".parse().unwrap(),
                    role: ThreatRole::Target,
                },
                Vec::new(),
                Detail::WindowOutlier(WindowOutlierDetail {
                    time_series_id: format!("{policy}/10.0.0.1"),
                    window_start: at(0),
                    nearest_cluster_id: 0,
                    distance: 1.0,
                    top_slots: Vec::new(),
                    truncated: 0,
                    pcap_truncated: None,
                }),
            );
            event.score = 1.0;
            store.events().put_event(&event).unwrap()
        };

        let page = read(&schema, CUSTOMER_A, "").await;
        assert_eq!(page.ids, ids(&[event]));
        let page = read(&schema, CUSTOMER_B, "").await;
        assert_eq!(page.ids, Vec::<String>::new());

        // `eventList` decides the same way.
        for (customer, expected) in [
            (CUSTOMER_A, json!([{ "id": event.to_string() }])),
            (CUSTOMER_B, json!([])),
        ] {
            let res = schema
                .execute_as_scoped_user(
                    "{ eventList(filter: {}) { edges { node { id } } } }",
                    Role::SecurityMonitor,
                    Some(vec![customer]),
                )
                .await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            let data = res.data.into_json().unwrap();
            let nodes: Vec<Value> = data["eventList"]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .map(|edge| edge["node"].clone())
                .collect();
            assert_eq!(Value::from(nodes), expected);
        }
    }

    #[tokio::test]
    async fn a_call_scans_at_most_ten_thousand_rows() {
        let schema = schema().await;
        let before = put(&schema, at(0), HOST_A);
        let start = read(&schema, CUSTOMER_A, "").await;
        assert_eq!(start.ids, ids(&[before]));
        let start = start.cursor.unwrap();

        {
            let store = schema.store();
            let events = store.events();
            let other = dns_event(
                at(1),
                Ipv4Addr::new(10, 0, 0, 1).into(),
                Ipv4Addr::new(10, 0, 0, 2).into(),
                None,
                &sensor_name(HOST_B),
            );
            for _ in 0..10_005 {
                events.put_event_of(CUSTOMER_B, &other).unwrap();
            }
        }
        let behind = [put(&schema, at(2), HOST_A), put(&schema, at(3), HOST_A)];

        let capped = read(&schema, CUSTOMER_A, &after(Some(&start))).await;
        assert_eq!(capped.ids, Vec::<String>::new());
        assert!(capped.has_more);
        let cursor = capped.cursor.unwrap();
        assert!(cursor > start, "{cursor} <= {start}");

        let next = read(&schema, CUSTOMER_A, &after(Some(&cursor))).await;
        assert_eq!(next.ids, ids(&behind));
        assert!(!next.has_more);
    }

    #[tokio::test]
    async fn policies_score_events_without_removing_any() {
        let schema = schema().await;
        let matched = put(&schema, at(0), HOST_A);
        let unmatched =
            put_with_category(&schema, at(1), HOST_A, Some(EventCategory::Reconnaissance));
        let policy = |id: i64, minimum_score: f64| {
            format!(
                "{{ id: {id}, packetAttr: [], \
                    score: [{{ threatCategory: COMMAND_AND_CONTROL, \
                        detectionModel: DNS_COVERT_CHANNEL, score: 0.0, weight: 0.5 }}], \
                    response: [{{ minimumScore: {minimum_score:?}, kind: MANUAL }}] }}"
            )
        };
        let scores = |res: async_graphql::Response| {
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            let data = res.data.into_json().unwrap();
            data["detectionEventsByArrival"]["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|event| (event["id"].clone(), event["triageScores"].clone()))
                .collect::<Vec<_>>()
        };

        let res = schema
            .execute_as_system_admin(&query(
                CUSTOMER_A,
                &format!(", policies: [{}, {}]", policy(3, 0.5), policy(4, 999.0)),
            ))
            .await;
        assert_eq!(
            scores(res),
            [
                (
                    json!(matched.to_string()),
                    json!([{ "policyId": "3", "score": 0.5 }])
                ),
                (json!(unmatched.to_string()), Value::Null),
            ]
        );

        for arguments in ["", ", policies: []"] {
            let res = schema
                .execute_as_system_admin(&query(CUSTOMER_A, arguments))
                .await;
            assert_eq!(
                scores(res),
                [
                    (json!(matched.to_string()), Value::Null),
                    (json!(unmatched.to_string()), Value::Null),
                ],
                "{arguments}"
            );
        }

        let res = schema
            .execute_as_system_admin(&query(
                CUSTOMER_A,
                &format!(", policies: [{}]", policy(7, 999.0)),
            ))
            .await;
        assert_eq!(
            scores(res),
            [
                (json!(matched.to_string()), Value::Null),
                (json!(unmatched.to_string()), Value::Null),
            ]
        );

        let res = schema
            .execute_as_system_admin(&query(
                CUSTOMER_A,
                &format!(", policies: [{}]", policy(-1, 0.5)),
            ))
            .await;
        assert_eq!(error_of(&res), "triage policy id must be non-negative");
    }

    #[tokio::test]
    async fn arguments_are_checked() {
        let schema = schema().await;
        let keys: Vec<_> = (0..105).map(|i| put(&schema, at(i), HOST_A)).collect();

        let page = read(&schema, CUSTOMER_A, "").await;
        assert_eq!(page.ids, ids(&keys[..100]));
        assert!(page.has_more);
        let page = read(&schema, CUSTOMER_A, ", first: 100").await;
        assert_eq!(page.ids.len(), 100);
        let page = read(&schema, CUSTOMER_A, ", first: 1").await;
        assert_eq!(page.ids, ids(&keys[..1]));
        assert!(page.has_more);

        for first in [0, 101, -1] {
            let res = schema
                .execute_as_system_admin(&query(CUSTOMER_A, &format!(", first: {first}")))
                .await;
            assert_eq!(
                error_of(&res),
                "`first` must be between 1 and 100",
                "{first}"
            );
        }

        let valid = page.cursor.unwrap();
        for cursor in [
            "",
            "abc",
            &valid[..46],
            &format!("{valid}00"),
            &format!("{}zz", &valid[..46]),
            &keys[0].to_string(),
        ] {
            let res = schema
                .execute_as_system_admin(&query(CUSTOMER_A, &after(Some(cursor))))
                .await;
            assert_eq!(
                error_of(&res),
                "invalid cursor `after`: expected 48 hex digits",
                "{cursor}"
            );
        }

        // Nothing after the cursor: no event, no cursor, nothing more.
        let mut cursor = None;
        loop {
            let page = read(&schema, CUSTOMER_A, &after(cursor.as_deref())).await;
            cursor = page.cursor;
            if !page.has_more {
                break;
            }
        }
        let page = read(&schema, CUSTOMER_A, &after(cursor.as_deref())).await;
        assert_eq!(page.ids, Vec::<String>::new());
        assert_eq!(page.cursor, None);
        assert!(!page.has_more);

        // An empty store scans nothing.
        let empty = TestSchema::new().await;
        let page = read(&empty, CUSTOMER_A, "").await;
        assert_eq!(page.ids, Vec::<String>::new());
        assert_eq!(page.cursor, None);
        assert!(!page.has_more);
    }

    #[tokio::test]
    async fn a_caller_without_an_allowed_role_is_refused() {
        let schema = schema().await;
        put(&schema, at(0), HOST_A);
        // Every role a request can carry is one `eventList` allows, so the
        // only caller it refuses is one without a role.
        let res = schema
            .schema
            .execute(async_graphql::Request::new(query(CUSTOMER_A, "")))
            .await;
        assert_eq!(error_of(&res), "Forbidden");

        let res = schema
            .schema
            .execute(async_graphql::Request::new("{ oldestDetectionEventTime }"))
            .await;
        assert_eq!(error_of(&res), "Forbidden");
    }

    async fn oldest(schema: &TestSchema) -> Value {
        let res = schema
            .execute_as_scoped_user(
                "{ oldestDetectionEventTime }",
                Role::SecurityMonitor,
                Some(vec![CUSTOMER_B]),
            )
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        res.data.into_json().unwrap()["oldestDetectionEventTime"].clone()
    }

    #[tokio::test]
    async fn the_oldest_detection_time_is_store_wide() {
        let schema = schema().await;
        assert_eq!(oldest(&schema).await, Value::Null);

        // After 1970 only, the earliest belonging to the other customer
        // than the caller's, and stored after a later one.
        put(&schema, at(5), HOST_B);
        put(&schema, at(1), HOST_A);
        put(&schema, at(9), HOST_B);
        assert_eq!(oldest(&schema).await, json!(at(1).to_string()));
        let res = schema
            .execute_as_system_admin("{ oldestDetectionEventTime }")
            .await;
        assert_eq!(
            res.data.into_json().unwrap(),
            json!({ "oldestDetectionEventTime": at(1).to_string() })
        );

        // Before 1970 too: a negative key sorts first, although its bytes
        // sort after every non-negative key.
        let before_epoch = Timestamp::from_nanosecond(-1_500_000_000_123).unwrap();
        let just_before = Timestamp::from_nanosecond(-1).unwrap();
        put(&schema, just_before, HOST_B);
        put(&schema, before_epoch, HOST_A);
        put(&schema, Timestamp::UNIX_EPOCH, HOST_A);
        assert_eq!(oldest(&schema).await, json!(before_epoch.to_string()));
    }

    #[tokio::test]
    async fn an_undecodable_record_is_not_the_oldest() {
        let schema = undecodable_event_store().await;
        assert_eq!(oldest(&schema).await, Value::Null);

        put(&schema, at(1), HOST_A);
        assert_eq!(oldest(&schema).await, json!(at(1).to_string()));
    }
}

/// The customer scope of detection events about Clumit Endpoint endpoints,
/// whose sensor is the endpoint id and whose customer is that of the
/// endpoint's row.
mod endpoint_customer_scope {
    use std::collections::BTreeSet;

    use review_database::{
        Agent, AgentKind, AgentStatus, HostNetworkGroup, Lifecycle, Node, NodeProfile,
        OwnedNetwork, SentaEndpoint, SentaEndpointCustomer, SentaEndpointEnrollmentAttempt,
        SentaEndpointEnrollmentResult, SentaEndpointKeysetDocument, SentaEndpointKeysetVersion,
        Store, event::NetworkType,
    };
    use review_protocol::types::{
        EndpointRole, PrimarySubject, RawEventBody, RawEventKind, ThreatRole, raw_event,
    };
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::*;
    use crate::graphql::event_test_support::{raw_event, related, subject_event};

    const CUSTOMER_A: u32 = 1;
    const CUSTOMER_B: u32 = 2;
    const SENSOR_A: &str = "piglet.a.example.com";
    const SENSOR_B: &str = "piglet.b.example.com";
    /// The sensor of a second node of customer A.
    const SENSOR_A2: &str = "piglet.a2.example.com";
    /// The endpoint of customer A.
    const ENDPOINT_A: &str = "00000000-0000-0000-0000-0000000000a1";
    /// The endpoint of customer B.
    const ENDPOINT_B: &str = "00000000-0000-0000-0000-0000000000b1";
    const INSTALL_ID: &str = "install-1";
    /// An endpoint id with no endpoint row and no node, whose events are
    /// stored for customer A.
    const UNKNOWN_ENDPOINT: &str = "00000000-0000-0000-0000-0000000000ff";

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + second).expect("a test time")
    }

    fn uuid(text: &str) -> Uuid {
        text.parse().expect("a test endpoint id")
    }

    /// Inserts a node of `customer_id` named `name`, with a configured sensor
    /// agent on `hostname`, and returns its id.
    fn insert_node(store: &Store, customer_id: u32, name: &str, hostname: &str) -> u32 {
        let node = Node {
            host_address: None,
            id: u32::MAX,
            name: name.to_string(),
            name_draft: Some(name.to_string()),
            profile: Some(NodeProfile {
                customer_id,
                description: String::new(),
                hostname: hostname.to_string(),
            }),
            profile_draft: None,
            agents: vec![Agent {
                node_id: u32::MAX,
                key: "001.piglet".to_string(),
                kind: AgentKind::Sensor,
                status: AgentStatus::Enabled,
                config: Some(String::new().try_into().expect("empty TOML is valid")),
                draft: None,
                installed_version: None,
                installed_commit: None,
                lifecycle: Lifecycle::NotInstalled,
                bound_addrs: vec![],
                instance: None,
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            }],
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        };
        store.node_map().put(&node).expect("insert node")
    }

    /// Registers `customer_id` for Clumit Endpoint, and the install it
    /// belongs to unless it is registered, and enrolls `endpoint` for it.
    pub(super) fn enroll(store: &Store, customer_id: u32, endpoint: &str) {
        let installs = store.senta_endpoint_install_map();
        if installs.get(INSTALL_ID).unwrap().is_none() {
            installs.register(INSTALL_ID, "{\"k\":1}", 1).unwrap();
        }
        let customer_endpoint_id = Uuid::from_u128(0x1000 + u128::from(customer_id));
        store
            .register_senta_endpoint_customer(
                &SentaEndpointCustomer {
                    customer_id,
                    trust_state: vec![1],
                    customer_endpoint_id,
                    customer_key_name: format!("key-{customer_id}"),
                    install_id: INSTALL_ID.to_string(),
                    last_keyset: SentaEndpointKeysetVersion::default(),
                    recovery_key_version: 1,
                },
                &SentaEndpointKeysetDocument {
                    customer_id,
                    recovery_epoch: 0,
                    keyset_version: 0,
                    signing_kid: "kid".to_string(),
                    jws: "k.e.y".to_string(),
                },
            )
            .unwrap();
        let endpoint_id = uuid(endpoint);
        let spki_hash = [endpoint_id.as_bytes()[15]; 32];
        let attempt_id = Uuid::from_u128(!endpoint_id.as_u128());
        store
            .senta_endpoint_enrollment_attempt_map()
            .insert(&SentaEndpointEnrollmentAttempt {
                spki_hash,
                attempt_id,
                customer_id,
                request: vec![1],
                source_address: "192.0.2.1".parse().unwrap(),
                received_at: 1,
                result: SentaEndpointEnrollmentResult::Pending {
                    reason: "awaiting_approval".to_string(),
                },
            })
            .unwrap();
        store
            .approve_senta_endpoint_enrollment(
                &spki_hash,
                attempt_id,
                "e.r.j",
                &SentaEndpoint {
                    endpoint_id,
                    customer_id,
                    customer_endpoint_id,
                    spki_hash,
                    standing: "active".to_string(),
                    host_name: "pc.example".to_string(),
                    os: "windows".to_string(),
                    senta_version: "1.0.0".to_string(),
                    bundle: "default".to_string(),
                    enrolled_at: 1,
                    last_connected_at: 1,
                    connected: true,
                },
                false,
            )
            .unwrap();
    }

    /// Returns a `DriverLoad` detection event of the endpoint `endpoint` at
    /// `time`, its sensor the endpoint id.
    pub(super) fn driver_load_event(time: Timestamp, endpoint: &str) -> DetectionEvent {
        raw_event(
            time,
            endpoint,
            RawEventKind::DriverLoad,
            RawEventBody::DriverLoad(raw_event::DriverLoad {
                agent_name: "sysmon".to_string(),
                agent_id: "agent-1".to_string(),
                image_loaded: "C:\\Windows\\driver.sys".to_string(),
                hashes: Vec::new(),
                signed: true,
                signature: String::new(),
                signature_status: String::new(),
                endpoint: None,
            }),
            Detail::TorExitNode,
        )
    }

    /// The events [`seed`] stores, as their sensor, raw event kind and
    /// second, in key order.
    const EVENTS: [(&str, &str, i64); 6] = [
        (SENSOR_A, "DNS", 0),
        (SENSOR_B, "DNS", 1),
        (SENSOR_A2, "DNS", 2),
        (ENDPOINT_A, "DRIVER_LOAD", 3),
        (ENDPOINT_B, "DRIVER_LOAD", 4),
        (UNKNOWN_ENDPOINT, "DRIVER_LOAD", 5),
    ];

    /// Returns the customer the events of `sensor` are stored for.
    fn customer_of(sensor: &str) -> u32 {
        if [SENSOR_B, ENDPOINT_B].contains(&sensor) {
            CUSTOMER_B
        } else {
            CUSTOMER_A
        }
    }

    struct Fixture {
        /// The node of customer A whose sensor is [`SENSOR_A`].
        node_a: u32,
        /// The key of each of [`EVENTS`].
        keys: Vec<i128>,
    }

    /// Seeds customer A with two sensor nodes and an endpoint, customer B with
    /// a sensor node and an endpoint, and one event of each of [`EVENTS`].
    fn seed(schema: &TestSchema) -> Fixture {
        let store = schema.store();
        let node_a = insert_node(&store, CUSTOMER_A, "a", "a.example.com");
        insert_node(&store, CUSTOMER_B, "b", "b.example.com");
        insert_node(&store, CUSTOMER_A, "a2", "a2.example.com");
        enroll(&store, CUSTOMER_A, ENDPOINT_A);
        enroll(&store, CUSTOMER_B, ENDPOINT_B);
        let events = store.events();
        let keys = EVENTS
            .iter()
            .map(|&(sensor, kind, second)| {
                let event = if kind == "DNS" {
                    dns_event(
                        at(second),
                        "10.0.0.1".parse().unwrap(),
                        "10.0.0.2".parse().unwrap(),
                        None,
                        sensor,
                    )
                } else {
                    driver_load_event(at(second), sensor)
                };
                events.put_event_of(customer_of(sensor), &event).unwrap()
            })
            .collect();
        Fixture { node_a, keys }
    }

    /// A caller: scoped to the listed customers, or unscoped.
    #[derive(Clone, Copy, Debug)]
    enum Caller {
        Scoped(&'static [u32]),
        Unscoped,
    }

    async fn run(schema: &TestSchema, caller: Caller, query: &str) -> Value {
        let res = match caller {
            Caller::Scoped(customers) => {
                schema
                    .execute_as_scoped_user(query, Role::SecurityMonitor, Some(customers.to_vec()))
                    .await
            }
            Caller::Unscoped => schema.execute_as_system_admin(query).await,
        };
        assert!(
            res.errors.is_empty(),
            "{caller:?} {query}: {:?}",
            res.errors
        );
        res.data.into_json().unwrap()
    }

    fn edge_sensors(connection: &Value) -> BTreeSet<String> {
        connection["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["sensor"].as_str().unwrap().to_string())
            .collect()
    }

    fn total(counts: &Value) -> u64 {
        counts["counts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|count| match count {
                Value::String(count) => count.parse::<u64>().unwrap(),
                count => count.as_u64().unwrap(),
            })
            .sum()
    }

    /// Returns the sensors of the events `caller` sees through each of
    /// `event(id)`, `eventList` and
    /// `detectionEventsByRawEventKeys`, and the number of events
    /// `eventCountsByDetectionModel` counts.
    async fn visible(
        schema: &TestSchema,
        fixture: &Fixture,
        caller: Caller,
    ) -> [(BTreeSet<String>, u64); 3] {
        let mut by_id = BTreeSet::new();
        for (&(sensor, _, _), key) in EVENTS.iter().zip(&fixture.keys) {
            let data = run(
                schema,
                caller,
                &format!(r#"{{ event(id: "{key}") {{ sensor }} }}"#),
            )
            .await;
            if !data["event"].is_null() {
                assert_eq!(data["event"]["sensor"], sensor);
                by_id.insert(sensor.to_string());
            }
        }

        let data = run(
            schema,
            caller,
            "{ eventList(filter: {}) { edges { node { sensor } } }
               eventCountsByDetectionModel(filter: {}, first: 10) { counts } }",
        )
        .await;
        let count = total(&data["eventCountsByDetectionModel"]);
        let list = edge_sensors(&data["eventList"]);

        let keys: Vec<String> = EVENTS
            .iter()
            .map(|(sensor, kind, second)| {
                format!(
                    r#"{{ rawEventKind: {kind}, sensor: "{sensor}", time: "{}" }}"#,
                    at(*second)
                )
            })
            .collect();
        let data = run(
            schema,
            caller,
            &format!(
                "{{ detectionEventsByRawEventKeys(keys: [{}]) {{ sensor }} }}",
                keys.join(", ")
            ),
        )
        .await;
        let by_keys: BTreeSet<String> = data["detectionEventsByRawEventKeys"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|events| events.as_array().unwrap())
            .map(|event| event["sensor"].as_str().unwrap().to_string())
            .collect();

        [(by_id, count), (list, count), (by_keys, count)]
    }

    fn set(sensors: &[&str]) -> BTreeSet<String> {
        sensors.iter().map(ToString::to_string).collect()
    }

    #[tokio::test]
    async fn each_caller_sees_the_endpoint_events_of_its_own_customers() {
        let schema = TestSchema::new().await;
        let fixture = seed(&schema);

        // The endpoint without a row, such as one removed since, stays with
        // the customer its event is stored for.
        let of_a = set(&[SENSOR_A, SENSOR_A2, ENDPOINT_A, UNKNOWN_ENDPOINT]);
        let of_b = set(&[SENSOR_B, ENDPOINT_B]);
        let every = set(&[
            SENSOR_A,
            SENSOR_B,
            SENSOR_A2,
            ENDPOINT_A,
            ENDPOINT_B,
            UNKNOWN_ENDPOINT,
        ]);
        for (caller, expected) in [
            (Caller::Scoped(&[CUSTOMER_A]), of_a),
            (Caller::Scoped(&[CUSTOMER_B]), of_b),
            (Caller::Scoped(&[CUSTOMER_A, CUSTOMER_B]), every.clone()),
            (Caller::Scoped(&[]), BTreeSet::new()),
            (Caller::Unscoped, every),
        ] {
            let count = u64::try_from(expected.len()).unwrap();
            for (read, seen) in visible(&schema, &fixture, caller)
                .await
                .into_iter()
                .enumerate()
            {
                assert_eq!(seen, (expected.clone(), count), "{caller:?}, read {read}");
            }
        }
    }

    #[tokio::test]
    async fn arrival_reads_the_events_of_the_customers_endpoints() {
        let schema = TestSchema::new().await;
        let fixture = seed(&schema);
        let arrival = |customer: u32| {
            format!(
                r#"{{ detectionEventsByArrival(customerId: "{customer}") {{ events {{ id sensor }} }} }}"#
            )
        };
        let ids = |indices: &[usize]| -> Vec<Value> {
            indices
                .iter()
                .map(|&index| {
                    json!({ "id": fixture.keys[index].to_string(), "sensor": EVENTS[index].0 })
                })
                .collect()
        };

        // A caller of both customers gets only the selected customer's events.
        let both = Caller::Scoped(&[CUSTOMER_A, CUSTOMER_B]);
        for caller in [Caller::Unscoped, Caller::Scoped(&[CUSTOMER_A]), both] {
            let data = run(&schema, caller, &arrival(CUSTOMER_A)).await;
            assert_eq!(
                data["detectionEventsByArrival"]["events"],
                json!(ids(&[0, 2, 3, 5])),
                "{caller:?}"
            );
        }
        for caller in [Caller::Unscoped, Caller::Scoped(&[CUSTOMER_B]), both] {
            let data = run(&schema, caller, &arrival(CUSTOMER_B)).await;
            assert_eq!(
                data["detectionEventsByArrival"]["events"],
                json!(ids(&[1, 4])),
                "{caller:?}"
            );
        }
    }

    #[tokio::test]
    async fn customer_sensors_and_node_sensor_filters_hold_no_endpoint() {
        let schema = TestSchema::new().await;
        let fixture = seed(&schema);

        let data = run(
            &schema,
            Caller::Unscoped,
            "{ customerSensorList(first: 10) {
                totalCount edges { node { customerId hostFqdn eventSensorNames } }
            } }",
        )
        .await;
        let mut rows: Vec<Value> = data["customerSensorList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect();
        rows.sort_unstable_by_key(|row| row["hostFqdn"].as_str().unwrap().to_string());
        // One row per node, none per endpoint.
        assert_eq!(data["customerSensorList"]["totalCount"], "3");
        assert_eq!(
            rows,
            [
                json!({ "customerId": CUSTOMER_A, "hostFqdn": "a.example.com", "eventSensorNames": [SENSOR_A] }),
                json!({ "customerId": CUSTOMER_A, "hostFqdn": "a2.example.com", "eventSensorNames": [SENSOR_A2] }),
                json!({ "customerId": CUSTOMER_B, "hostFqdn": "b.example.com", "eventSensorNames": [SENSOR_B] }),
            ]
        );

        // A node id selects that node's sensor only, never an endpoint.
        let data = run(
            &schema,
            Caller::Scoped(&[CUSTOMER_A]),
            &format!(
                r#"{{ eventList(filter: {{ sensors: ["{}"] }}) {{ edges {{ node {{ sensor }} }} }} }}"#,
                fixture.node_a
            ),
        )
        .await;
        assert_eq!(edge_sensors(&data["eventList"]), set(&[SENSOR_A]));
        // An endpoint id is not a node id.
        let res = schema
            .execute_as_system_admin(&format!(
                r#"{{ eventList(filter: {{ sensors: ["{ENDPOINT_A}"] }}) {{ totalCount }} }}"#
            ))
            .await;
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
        assert!(
            res.errors[0].message.contains("invalid ID"),
            "{:?}",
            res.errors
        );
    }

    /// A `PasswordSpray` or `Kerberoasting` event has a host subject, the
    /// remote address, and names an endpoint as its sensor; it is stored for
    /// that endpoint's customer, who sees it.
    #[tokio::test]
    async fn host_subject_events_with_an_endpoint_sensor_belong_to_its_customer() {
        use review_protocol::types::{KerberoastingDetail, PasswordSprayDetail};

        let schema = TestSchema::new().await;
        let keys: Vec<i128> = {
            let store = schema.store();
            insert_node(&store, CUSTOMER_A, "a", "a.example.com");
            insert_node(&store, CUSTOMER_B, "b", "b.example.com");
            enroll(&store, CUSTOMER_A, ENDPOINT_A);
            enroll(&store, CUSTOMER_B, ENDPOINT_B);
            let spray = Detail::PasswordSpray(PasswordSprayDetail {
                accounts: 20,
                account_sample: vec!["alice".to_string()],
                failures: 40,
                endpoints: vec![uuid(ENDPOINT_A)],
                endpoints_total: 1,
                succeeded: Vec::new(),
                truncated: 0,
            });
            let kerberoasting = Detail::Kerberoasting(KerberoastingDetail {
                dc_endpoint_ids: vec![uuid(ENDPOINT_B)],
                account: "svc".to_string(),
                services: 12,
                services_requested: Vec::new(),
                burst: review_protocol::types::ServiceBurst {
                    start: 0,
                    services: 0,
                    new_services: 0,
                },
                history_since: 0,
                encryption_types: vec!["0x17".to_string()],
                truncated: 0,
            });
            let events = store.events();
            [
                (0, ENDPOINT_A, spray.clone()),
                (1, ENDPOINT_B, spray),
                (2, ENDPOINT_A, kerberoasting.clone()),
                (3, ENDPOINT_B, kerberoasting),
            ]
            .into_iter()
            .map(|(second, endpoint, detail)| {
                let mut event = subject_event(
                    at(second),
                    Some(endpoint),
                    PrimarySubject::Host {
                        ip: "203.0.113.9".parse().unwrap(),
                        role: ThreatRole::Actor,
                    },
                    Vec::new(),
                    detail,
                );
                event.raw_event_kind = RawEventKind::WindowsEventLog;
                events.put_event_of(customer_of(endpoint), &event).unwrap()
            })
            .collect()
        };

        let list = "{ eventList(filter: {}) {
            totalCount edges { node { sensor detectionModel time } }
        } }";
        for (caller, expected) in [
            (Caller::Scoped(&[CUSTOMER_A]), vec![0, 2]),
            (Caller::Scoped(&[CUSTOMER_B]), vec![1, 3]),
            (Caller::Scoped(&[CUSTOMER_A, CUSTOMER_B]), vec![0, 1, 2, 3]),
            (Caller::Unscoped, vec![0, 1, 2, 3]),
        ] {
            let data = run(&schema, caller, list).await;
            let nodes: Vec<Value> = data["eventList"]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .map(|edge| edge["node"].clone())
                .collect();
            let expected_nodes: Vec<Value> = expected
                .iter()
                .map(|&index: &i64| {
                    let sensor = if index % 2 == 0 { ENDPOINT_A } else { ENDPOINT_B };
                    let model = if index < 2 { "PASSWORD_SPRAY" } else { "KERBEROASTING" };
                    json!({ "sensor": sensor, "detectionModel": model, "time": at(index).to_string() })
                })
                .collect();
            assert_eq!(nodes, expected_nodes, "{caller:?}");
            assert_eq!(
                data["eventList"]["totalCount"],
                expected.len().to_string(),
                "{caller:?}"
            );
            for (index, key) in keys.iter().enumerate() {
                let data = run(
                    &schema,
                    caller,
                    &format!(r#"{{ event(id: "{key}") {{ sensor }} }}"#),
                )
                .await;
                let index = i64::try_from(index).unwrap();
                assert_eq!(
                    !data["event"].is_null(),
                    expected.contains(&index),
                    "{caller:?}, event {index}"
                );
            }
        }
    }

    fn owned(network_type: NetworkType, cidr: &str) -> OwnedNetwork {
        OwnedNetwork {
            name: cidr.to_string(),
            network_type,
            group: HostNetworkGroup::new(vec![], vec![cidr.parse().unwrap()], vec![]),
        }
    }

    /// Returns a detection event about the endpoint `endpoint`, with no
    /// address of its own, a source-side address `src` and a
    /// destination-side address `dst`.
    fn endpoint_event(second: i64, endpoint: &str, src: &str, dst: &str) -> DetectionEvent {
        subject_event(
            at(second),
            Some(endpoint),
            PrimarySubject::Endpoint {
                endpoint_id: uuid(endpoint),
                ips: Vec::new(),
                default_route_ip: None,
                net_state_source: raw_event::NetStateSource::Unknown,
                role: ThreatRole::Actor,
            },
            vec![
                related(src, EndpointRole::Source),
                related(dst, EndpointRole::Destination),
            ],
            Detail::TorExitNode,
        )
    }

    #[tokio::test]
    async fn directions_use_the_internal_networks_of_the_endpoints_customer() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(&store, CUSTOMER_A, "a", "a.example.com");
            enroll(&store, CUSTOMER_A, ENDPOINT_A);
            enroll(&store, CUSTOMER_B, ENDPOINT_B);
            let table = store.customer_networks_map();
            table
                .replace(
                    CUSTOMER_A,
                    0,
                    vec![owned(NetworkType::Intranet, "10.0.0.0/8")],
                )
                .unwrap();
            table
                .replace(
                    CUSTOMER_B,
                    0,
                    vec![owned(NetworkType::Intranet, "172.16.0.0/12")],
                )
                .unwrap();
            let events = store.events();
            for event in [
                // Outbound and inbound for customer A.
                endpoint_event(0, ENDPOINT_A, "10.1.1.1", "8.8.8.8"),
                endpoint_event(1, ENDPOINT_A, "8.8.8.8", "10.1.1.2"),
                // A node-sensor event of customer A, outbound.
                dns_event(
                    at(2),
                    "10.1.1.3".parse().unwrap(),
                    "8.8.8.8".parse().unwrap(),
                    None,
                    SENSOR_A,
                ),
                // Neither side is internal to customer B.
                endpoint_event(3, ENDPOINT_B, "10.1.1.1", "8.8.8.8"),
                // Outbound for customer A, with no endpoint row and no node.
                endpoint_event(4, UNKNOWN_ENDPOINT, "10.1.1.1", "8.8.8.8"),
            ] {
                let customer_id = customer_of(event.sensor.as_deref().unwrap());
                events.put_event_of(customer_id, &event).unwrap();
            }
        }

        for (directions, expected) in [
            (
                "OUTBOUND",
                vec![(ENDPOINT_A, 0), (SENSOR_A, 2), (UNKNOWN_ENDPOINT, 4)],
            ),
            ("INBOUND", vec![(ENDPOINT_A, 1)]),
            ("INTERNAL", Vec::new()),
            (
                "OUTBOUND, INBOUND, INTERNAL",
                vec![
                    (ENDPOINT_A, 0),
                    (ENDPOINT_A, 1),
                    (SENSOR_A, 2),
                    (UNKNOWN_ENDPOINT, 4),
                ],
            ),
        ] {
            let data = run(
                &schema,
                Caller::Unscoped,
                &format!(
                    "{{ eventList(filter: {{ directions: [{directions}] }}) {{
                        edges {{ node {{ sensor time }} }}
                    }}
                    eventCountsByDetectionModel(filter: {{ directions: [{directions}] }}, first: 10) {{
                        counts
                    }} }}"
                ),
            )
            .await;
            let selected: Vec<Value> = data["eventList"]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .map(|edge| edge["node"].clone())
                .collect();
            let expected_nodes: Vec<Value> = expected
                .iter()
                .map(
                    |(sensor, second)| json!({ "sensor": sensor, "time": at(*second).to_string() }),
                )
                .collect();
            assert_eq!(selected, expected_nodes, "{directions}");
            assert_eq!(
                total(&data["eventCountsByDetectionModel"]),
                u64::try_from(expected.len()).unwrap(),
                "{directions}"
            );
        }
    }
}

#[tokio::test]
async fn retired_inline_triage_connection_is_absent() {
    let schema = TestSchema::new().await;
    let res = schema
        .execute_as_system_admin("{ eventListWithTriage(filter: {}) { totalCount } }")
        .await;
    assert_eq!(res.data, async_graphql::Value::Null);
    assert_eq!(res.errors.len(), 1);
    assert!(
        res.errors[0]
            .message
            .starts_with("Unknown field \"eventListWithTriage\""),
        "{:?}",
        res.errors
    );

    let res = schema
        .execute_as_system_admin(
            r#"{
                standard: __type(name: "EventStandardFilterInput") { name }
                triage: __type(name: "EventTriageInput") { name }
                policy: __type(name: "EventTriagePolicyInput") { name }
            }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.into_json().unwrap(),
        serde_json::json!({
            "standard": null,
            "triage": null,
            "policy": { "name": "EventTriagePolicyInput" },
        })
    );
}

mod host_record_details {
    use review_protocol::types::{
        DefenderAlertDetail, EndpointTelemetryGapDetail, HostLogonBruteForceDetail,
        HostStateChange, HostStateChangeDetail, KerberoastingDetail, PasswordSprayDetail,
        PasswordSpraySuccess, PrimarySubject, RawEventBody, RawEventKind, ThreatRole, raw_event,
    };
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::*;
    use crate::graphql::event_test_support::{raw_event, subject_event};

    const ENDPOINT: &str = "00000000-0000-0000-0000-0000000000a1";
    const ENDPOINT_2: &str = "00000000-0000-0000-0000-0000000000a2";
    /// Above 2^53, where a JSON number would lose precision.
    const WIDE: u64 = (1 << 53) + 1;

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + second).expect("a test time")
    }

    fn uuid(text: &str) -> Uuid {
        text.parse().expect("a test endpoint id")
    }

    fn endpoint_subject() -> PrimarySubject {
        PrimarySubject::Endpoint {
            endpoint_id: uuid(ENDPOINT),
            ips: Vec::new(),
            default_route_ip: None,
            net_state_source: raw_event::NetStateSource::Unknown,
            role: ThreatRole::Target,
        }
    }

    fn host_subject() -> PrimarySubject {
        PrimarySubject::Host {
            ip: "203.0.113.9".parse().unwrap(),
            role: ThreatRole::Actor,
        }
    }

    /// Stores `events` and returns the `detectionModel` and `detail { fields
    /// }` of every stored event, in key order.
    async fn stored_details(events: Vec<DetectionEvent>, fields: &str) -> Vec<Value> {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            let db = store.events();
            for event in &events {
                db.put_event(event).unwrap();
            }
        }
        let query = format!(
            "{{ eventList(filter: {{}}) {{ edges {{ node {{
                detectionModel detail {{ __typename {fields} }}
            }} }} }} }}"
        );
        let res = schema.execute_as_system_admin(&query).await;
        assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        data["eventList"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect()
    }

    fn subject(
        second: i64,
        primary: PrimarySubject,
        kind: RawEventKind,
        detail: Detail,
    ) -> DetectionEvent {
        let mut event = subject_event(at(second), Some(ENDPOINT), primary, Vec::new(), detail);
        event.raw_event_kind = kind;
        event
    }

    #[tokio::test]
    async fn host_logon_brute_force_details_are_returned_exactly() {
        let events = vec![
            subject(
                0,
                endpoint_subject(),
                RawEventKind::WindowsEventLog,
                Detail::HostLogonBruteForce(HostLogonBruteForceDetail {
                    os_family: raw_event::OsFamily::Windows,
                    account: "alice".to_string(),
                    failures: WIDE,
                    logon_types: vec![3, 10, u32::MAX],
                    statuses: vec![
                        ("0xC000006D".to_string(), "0xC000006A".to_string()),
                        ("0xC000006D".to_string(), "0xC0000064".to_string()),
                    ],
                    succeeded_at: Some(i64::MIN),
                    truncated: u64::MAX,
                }),
            ),
            subject(
                1,
                endpoint_subject(),
                RawEventKind::Journald,
                Detail::HostLogonBruteForce(HostLogonBruteForceDetail {
                    os_family: raw_event::OsFamily::Other("freebsd".to_string()),
                    account: "root".to_string(),
                    failures: 5,
                    logon_types: Vec::new(),
                    statuses: Vec::new(),
                    succeeded_at: None,
                    truncated: 0,
                }),
            ),
            subject(
                2,
                endpoint_subject(),
                RawEventKind::Journald,
                Detail::HostLogonBruteForce(HostLogonBruteForceDetail {
                    os_family: raw_event::OsFamily::Linux,
                    account: "bob".to_string(),
                    failures: 6,
                    logon_types: Vec::new(),
                    statuses: Vec::new(),
                    succeeded_at: Some(1_700_000_002_000_000_000),
                    truncated: 0,
                }),
            ),
        ];
        let fields = "... on HostLogonBruteForceDetail {
            osFamily account failures logonTypes statuses { status subStatus }
            succeededAt truncated
        }";
        assert_eq!(
            stored_details(events, fields).await,
            [
                json!({ "detectionModel": "HOST_LOGON_BRUTE_FORCE", "detail": {
                    "__typename": "HostLogonBruteForceDetail",
                    "osFamily": "windows",
                    "account": "alice",
                    "failures": WIDE.to_string(),
                    "logonTypes": ["3", "10", u32::MAX.to_string()],
                    "statuses": [
                        { "status": "0xC000006D", "subStatus": "0xC000006A" },
                        { "status": "0xC000006D", "subStatus": "0xC0000064" },
                    ],
                    "succeededAt": i64::MIN.to_string(),
                    "truncated": u64::MAX.to_string(),
                } }),
                json!({ "detectionModel": "HOST_LOGON_BRUTE_FORCE", "detail": {
                    "__typename": "HostLogonBruteForceDetail",
                    "osFamily": "freebsd",
                    "account": "root",
                    "failures": "5",
                    "logonTypes": [],
                    "statuses": [],
                    "succeededAt": null,
                    "truncated": "0",
                } }),
                json!({ "detectionModel": "HOST_LOGON_BRUTE_FORCE", "detail": {
                    "__typename": "HostLogonBruteForceDetail",
                    "osFamily": "linux",
                    "account": "bob",
                    "failures": "6",
                    "logonTypes": [],
                    "statuses": [],
                    "succeededAt": "1700000002000000000",
                    "truncated": "0",
                } }),
            ]
        );
    }

    #[tokio::test]
    async fn password_spray_details_are_returned_exactly() {
        let events = vec![subject(
            0,
            host_subject(),
            RawEventKind::WindowsEventLog,
            Detail::PasswordSpray(PasswordSprayDetail {
                accounts: WIDE,
                account_sample: vec!["alice".to_string(), "bob".to_string()],
                failures: 40,
                endpoints: vec![uuid(ENDPOINT), uuid(ENDPOINT_2)],
                endpoints_total: 2,
                succeeded: vec![PasswordSpraySuccess {
                    endpoint_id: uuid(ENDPOINT_2),
                    account: "bob".to_string(),
                    time: i64::MAX,
                }],
                truncated: u64::MAX,
            }),
        )];
        let fields = "... on PasswordSprayDetail {
            accounts accountSample failures endpoints endpointsTotal
            succeeded { endpointId account time } truncated
        }";
        assert_eq!(
            stored_details(events, fields).await,
            [json!({ "detectionModel": "PASSWORD_SPRAY", "detail": {
                "__typename": "PasswordSprayDetail",
                "accounts": WIDE.to_string(),
                "accountSample": ["alice", "bob"],
                "failures": "40",
                "endpoints": [ENDPOINT, ENDPOINT_2],
                "endpointsTotal": "2",
                "succeeded": [
                    { "endpointId": ENDPOINT_2, "account": "bob", "time": i64::MAX.to_string() },
                ],
                "truncated": u64::MAX.to_string(),
            } })]
        );
    }

    fn windows_event_log() -> RawEventBody {
        RawEventBody::WindowsEventLog(raw_event::WindowsEventLog {
            channel: Some("Microsoft-Windows-Windows Defender/Operational".to_string()),
            provider: None,
            event_id: Some(1116),
            version: None,
            level: None,
            task: None,
            opcode: None,
            keywords: None,
            record_id: None,
            computer: None,
            user_sid: None,
            event_data: None,
            user_data_xml: None,
            endpoint: raw_event::EndpointHeader {
                endpoint_id: uuid(ENDPOINT),
                stream: Uuid::nil(),
                seq: 0,
                event_time: 0,
                collected_at: 0,
                clock_offset: None,
                hostname: "pc.example".to_string(),
                ips: Vec::new(),
                default_route_ip: None,
                net_state_source: raw_event::NetStateSource::Unknown,
                os_family: raw_event::OsFamily::Windows,
                os_version: "10".to_string(),
                collection_mode: raw_event::CollectionMode::Extended,
                process_key: None,
                schema: 1,
            },
        })
    }

    #[tokio::test]
    async fn defender_alert_details_are_returned_exactly() {
        let full = DefenderAlertDetail {
            event_id: u32::MAX,
            threat_name: Some("Trojan:Win32/Test".to_string()),
            threat_id: Some("2147519003".to_string()),
            severity: Some("Severe".to_string()),
            category: Some("Trojan".to_string()),
            detection_id: Some("{11111111-2222-3333-4444-555555555555}".to_string()),
            detection_user: Some("PC\\alice".to_string()),
            process_name: Some("C:\\Windows\\explorer.exe".to_string()),
            action: Some("Quarantine".to_string()),
            error_code: Some("0x00000000".to_string()),
            origin: Some("Local machine".to_string()),
            engine_version: Some("1.1.24030.4".to_string()),
            signature_version: Some("1.409.1.0".to_string()),
            paths: vec!["file:_C:\\a.exe".to_string(), "file:_C:\\b.exe".to_string()],
        };
        let empty = DefenderAlertDetail {
            event_id: 1117,
            threat_name: None,
            threat_id: None,
            severity: None,
            category: None,
            detection_id: None,
            detection_user: None,
            process_name: None,
            action: None,
            error_code: None,
            origin: None,
            engine_version: None,
            signature_version: None,
            paths: Vec::new(),
        };
        let events = [full, empty]
            .into_iter()
            .zip(0..)
            .map(|(detail, second)| {
                raw_event(
                    at(second),
                    ENDPOINT,
                    RawEventKind::WindowsEventLog,
                    windows_event_log(),
                    Detail::DefenderAlert(detail),
                )
            })
            .collect();
        let fields = "... on DefenderAlertDetail {
            eventId threatName threatId severity category detectionId detectionUser
            processName action errorCode origin engineVersion signatureVersion paths
        }";
        assert_eq!(
            stored_details(events, fields).await,
            [
                json!({ "detectionModel": "DEFENDER_ALERT", "detail": {
                    "__typename": "DefenderAlertDetail",
                    "eventId": u32::MAX.to_string(),
                    "threatName": "Trojan:Win32/Test",
                    "threatId": "2147519003",
                    "severity": "Severe",
                    "category": "Trojan",
                    "detectionId": "{11111111-2222-3333-4444-555555555555}",
                    "detectionUser": "PC\\alice",
                    "processName": "C:\\Windows\\explorer.exe",
                    "action": "Quarantine",
                    "errorCode": "0x00000000",
                    "origin": "Local machine",
                    "engineVersion": "1.1.24030.4",
                    "signatureVersion": "1.409.1.0",
                    "paths": ["file:_C:\\a.exe", "file:_C:\\b.exe"],
                } }),
                json!({ "detectionModel": "DEFENDER_ALERT", "detail": {
                    "__typename": "DefenderAlertDetail",
                    "eventId": "1117",
                    "threatName": null,
                    "threatId": null,
                    "severity": null,
                    "category": null,
                    "detectionId": null,
                    "detectionUser": null,
                    "processName": null,
                    "action": null,
                    "errorCode": null,
                    "origin": null,
                    "engineVersion": null,
                    "signatureVersion": null,
                    "paths": [],
                } }),
            ]
        );
    }

    #[tokio::test]
    async fn kerberoasting_details_are_returned_exactly() {
        use review_protocol::types::{RequestedService, ServiceBurst};

        let mut detail = KerberoastingDetail {
            dc_endpoint_ids: vec![uuid(ENDPOINT_2), uuid(ENDPOINT)],
            account: "svc-scan".to_string(),
            services: u64::MAX,
            services_requested: vec![
                RequestedService {
                    name: "MSSQLSvc/db1".into(),
                    first_time: i64::MAX,
                    encryption_type: Some("0x17".into()),
                    reported_before: false,
                },
                RequestedService {
                    name: "HTTP/web1".into(),
                    first_time: i64::MIN,
                    encryption_type: None,
                    reported_before: true,
                },
            ],
            burst: ServiceBurst {
                start: i64::MAX,
                services: u64::MAX,
                new_services: WIDE,
            },
            history_since: i64::MIN,
            encryption_types: vec!["0x17".to_string(), "0x12".to_string()],
            truncated: u64::MAX,
        };
        let full = subject(
            0,
            host_subject(),
            RawEventKind::WindowsEventLog,
            Detail::Kerberoasting(detail.clone()),
        );
        detail.services_requested.clear();
        let empty = subject(
            1,
            host_subject(),
            RawEventKind::WindowsEventLog,
            Detail::Kerberoasting(detail),
        );
        let fields = "... on KerberoastingDetail {
            dcEndpointIds account services servicesRequested { name firstTime encryptionType reportedBefore }
            burst { start services newServices } historySince encryptionTypes truncated
        }";
        let expected = json!({ "detectionModel": "KERBEROASTING", "detail": {
            "__typename": "KerberoastingDetail", "dcEndpointIds": [ENDPOINT_2, ENDPOINT],
            "account": "svc-scan", "services": u64::MAX.to_string(),
            "servicesRequested": [
                {"name": "MSSQLSvc/db1", "firstTime": i64::MAX.to_string(), "encryptionType": "0x17", "reportedBefore": false},
                {"name": "HTTP/web1", "firstTime": i64::MIN.to_string(), "encryptionType": null, "reportedBefore": true}
            ],
            "burst": {"start": i64::MAX.to_string(), "services": u64::MAX.to_string(), "newServices": WIDE.to_string()},
            "historySince": i64::MIN.to_string(), "encryptionTypes": ["0x17", "0x12"], "truncated": u64::MAX.to_string()
        }});
        let mut expected_empty = expected.clone();
        expected_empty["detail"]["servicesRequested"] = json!([]);
        assert_eq!(
            stored_details(vec![full, empty], fields).await,
            [expected, expected_empty]
        );
    }

    fn listed_logon(kind: review_protocol::types::LogonKind) -> Detail {
        use review_protocol::types::{ListedAddressLogonDetail, ListedLogonSource};

        Detail::ListedAddressLogon(ListedAddressLogonDetail {
            account: "alice".into(),
            logon_kind: kind,
            sources: [
                ("2001:db8::9", "2001:db8::/64", 0.4),
                ("203.0.113.9", "203.0.113.0/24", 0.9),
            ]
            .into_iter()
            .map(|(ip, indicator, list_score)| ListedLogonSource {
                ip: ip.parse().unwrap(),
                first_time: i64::MIN,
                last_time: i64::MAX,
                logons: u64::MAX,
                list_id: format!("list-{ip}"),
                list_name: format!("name-{ip}"),
                list_score,
                indicator: indicator.into(),
            })
            .collect(),
            sources_total: u64::MAX,
            truncated: u64::MAX,
        })
    }

    fn roasted_logon() -> Detail {
        use review_protocol::types::{
            LogonCount, LogonsByKind, RoastedAccountLogonDetail, TicketRequester,
        };

        Detail::RoastedAccountLogon(RoastedAccountLogonDetail {
            account: "svc".into(),
            domains: vec!["Z.EXAMPLE".into(), "A.EXAMPLE".into()],
            logons_by_kind: LogonsByKind {
                windows: Some(LogonCount {
                    count: u64::MAX,
                    first_time: i64::MIN,
                    last_time: i64::MAX,
                }),
                kerberos: Some(LogonCount {
                    count: WIDE,
                    first_time: i64::MIN + 1,
                    last_time: i64::MAX - 1,
                }),
            },
            endpoint_ids: vec![uuid(ENDPOINT_2), uuid(ENDPOINT)],
            endpoints_total: u64::MAX,
            first_time: i64::MIN,
            last_time: i64::MAX,
            requests: ["2001:db8::2", "203.0.113.2"]
                .into_iter()
                .map(|client| TicketRequester {
                    account: format!("requester-{client}"),
                    client: client.parse().unwrap(),
                    first_time: i64::MIN,
                    last_time: i64::MAX,
                })
                .collect(),
            requests_truncated: true,
            same_client: true,
            truncated: u64::MAX,
        })
    }

    #[tokio::test]
    async fn listed_address_logon_details_are_returned_exactly() {
        use review_protocol::types::LogonKind;

        let events = [
            (LogonKind::Windows, RawEventKind::WindowsEventLog),
            (LogonKind::Ssh, RawEventKind::Journald),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (kind, raw_kind))| {
            subject(
                i64::try_from(i).unwrap(),
                endpoint_subject(),
                raw_kind,
                listed_logon(kind),
            )
        })
        .collect();
        let rows = stored_details(events, "... on ListedAddressLogonDetail { account logonKind sources { ip firstTime lastTime logons listId listName listScore indicator } sourcesTotal truncated }").await;
        for (row, kind) in rows.iter().zip(["WINDOWS", "SSH"]) {
            assert_eq!(
                *row,
                json!({ "detectionModel": "LISTED_ADDRESS_LOGON", "detail": {
                    "__typename": "ListedAddressLogonDetail", "account": "alice", "logonKind": kind,
                    "sources": ([ ("2001:db8::9", "2001:db8::/64", 0.4), ("203.0.113.9", "203.0.113.0/24", 0.9) ]
                        .into_iter().map(|(ip, indicator, list_score)| json!({
                            "ip": ip, "firstTime": i64::MIN.to_string(), "lastTime": i64::MAX.to_string(),
                            "logons": u64::MAX.to_string(), "listId": format!("list-{ip}"), "listName": format!("name-{ip}"),
                            "listScore": list_score, "indicator": indicator,
                        })).collect::<Vec<_>>()),
                    "sourcesTotal": u64::MAX.to_string(), "truncated": u64::MAX.to_string(),
                }})
            );
        }
        assert_eq!(rows.len(), 2);
    }

    #[tokio::test]
    async fn roasted_account_logon_details_are_returned_exactly() {
        let mut sparse = roasted_logon();
        if let Detail::RoastedAccountLogon(detail) = &mut sparse {
            detail.requests.clear();
            detail.domains.clear();
            detail.endpoint_ids.clear();
            detail.logons_by_kind.windows = None;
            detail.logons_by_kind.kerberos = None;
            detail.requests_truncated = false;
            detail.same_client = false;
        }
        let events = [roasted_logon(), sparse]
            .into_iter()
            .enumerate()
            .map(|(i, detail)| {
                subject(
                    i64::try_from(i).unwrap(),
                    host_subject(),
                    RawEventKind::WindowsEventLog,
                    detail,
                )
            })
            .collect();
        let fields = "... on RoastedAccountLogonDetail { account domains logonsByKind { windows {count firstTime lastTime} kerberos {count firstTime lastTime} } endpointIds endpointsTotal firstTime lastTime requests { account client firstTime lastTime } requestsTruncated sameClient truncated }";
        let expected = json!({"detectionModel": "ROASTED_ACCOUNT_LOGON", "detail": {
            "__typename": "RoastedAccountLogonDetail", "account": "svc", "domains": ["Z.EXAMPLE", "A.EXAMPLE"],
            "logonsByKind": {
                "windows": {"count": u64::MAX.to_string(), "firstTime": i64::MIN.to_string(), "lastTime": i64::MAX.to_string()},
                "kerberos": {"count": WIDE.to_string(), "firstTime": (i64::MIN + 1).to_string(), "lastTime": (i64::MAX - 1).to_string()},
            },
            "endpointIds": [ENDPOINT_2, ENDPOINT], "endpointsTotal": u64::MAX.to_string(),
            "firstTime": i64::MIN.to_string(), "lastTime": i64::MAX.to_string(),
            "requests": (["2001:db8::2", "203.0.113.2"].into_iter().map(|client| json!({
                "account": format!("requester-{client}"), "client": client, "firstTime": i64::MIN.to_string(), "lastTime": i64::MAX.to_string(),
            })).collect::<Vec<_>>()),
            "requestsTruncated": true, "sameClient": true, "truncated": u64::MAX.to_string(),
        }});
        let mut empty = expected.clone();
        for field in ["requests", "domains", "endpointIds"] {
            empty["detail"][field] = json!([]);
        }
        empty["detail"]["logonsByKind"] = json!({"windows": null, "kerberos": null});
        for field in ["requestsTruncated", "sameClient"] {
            empty["detail"][field] = json!(false);
        }
        assert_eq!(stored_details(events, fields).await, [expected, empty]);
    }

    #[tokio::test]
    async fn roasted_account_logon_kinds_are_independently_optional() {
        let events = [true, false]
            .into_iter()
            .enumerate()
            .map(|(i, windows)| {
                let mut detail = roasted_logon();
                let Detail::RoastedAccountLogon(logon) = &mut detail else {
                    unreachable!("roasted_logon constructs this detail");
                };
                if windows {
                    logon.logons_by_kind.kerberos = None;
                } else {
                    logon.logons_by_kind.windows = None;
                }
                subject(
                    i64::try_from(i).unwrap(),
                    host_subject(),
                    RawEventKind::WindowsEventLog,
                    detail,
                )
            })
            .collect();
        let fields = "... on RoastedAccountLogonDetail { logonsByKind { windows { count } kerberos { count } } }";
        assert_eq!(
            stored_details(events, fields).await,
            [
                json!({"detectionModel": "ROASTED_ACCOUNT_LOGON", "detail": {
                    "__typename": "RoastedAccountLogonDetail", "logonsByKind": {
                        "windows": {"count": u64::MAX.to_string()}, "kerberos": null,
                    },
                }}),
                json!({"detectionModel": "ROASTED_ACCOUNT_LOGON", "detail": {
                    "__typename": "RoastedAccountLogonDetail", "logonsByKind": {
                        "windows": null, "kerberos": {"count": WIDE.to_string()},
                    },
                }}),
            ]
        );
    }

    #[tokio::test]
    async fn logon_models_filter_only_their_stored_events() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            for (second, primary, detail) in [
                (
                    0,
                    endpoint_subject(),
                    listed_logon(review_protocol::types::LogonKind::Windows),
                ),
                (1, host_subject(), roasted_logon()),
                (2, host_subject(), Detail::DnsCovertChannel),
            ] {
                store
                    .events()
                    .put_event(&subject(
                        second,
                        primary,
                        RawEventKind::WindowsEventLog,
                        detail,
                    ))
                    .unwrap();
            }
        }
        for model in ["LISTED_ADDRESS_LOGON", "ROASTED_ACCOUNT_LOGON"] {
            let response = schema.execute_as_system_admin(&format!("{{ eventList(filter: {{ detectionModels: [{model}] }}) {{ totalCount edges {{ node {{ detectionModel }} }} }} }}")).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({"eventList": {
                    "totalCount": "1", "edges": [{"node": {"detectionModel": model}}]
                }})
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // One fixture covers every value variant.
    async fn host_state_change_details_render_rows_as_ordered_json() {
        use raw_event::HostStateValue::{Bool, Fields, Int, List, Text};

        let text = |value: &str| Text(value.to_string());
        let field = |name: &str, value: raw_event::HostStateValue| (name.to_string(), value);
        // Names out of sorted order, so a sorted rendering would differ.
        let key = vec![
            field("path", text("C:\\run\\\"x\".exe")),
            field("name", text("x")),
        ];
        let before = vec![
            field("zeta", Int(i64::MIN)),
            field("alpha", Int(i64::MAX)),
            field("enabled", Bool(false)),
        ];
        let after = vec![
            field("zeta", Int(i64::MIN)),
            field("alpha", Int(i64::MAX)),
            field("enabled", Bool(true)),
            field(
                "members",
                List(vec![text("a"), Int(-1), Bool(true), List(Vec::new())]),
            ),
            field(
                "owner",
                Fields(vec![
                    field("sid", text("S-1-5-18")),
                    field(
                        "groups",
                        List(vec![Fields(vec![
                            field("id", Int(0)),
                            field("names", List(vec![text("wheel")])),
                        ])]),
                    ),
                    field("empty", Fields(Vec::new())),
                ]),
            ),
        ];
        let events = vec![
            subject(
                0,
                endpoint_subject(),
                RawEventKind::HostState,
                Detail::HostStateChange(HostStateChangeDetail {
                    table: "startup_item".to_string(),
                    change: HostStateChange::Modified,
                    key: key.clone(),
                    before: Some(before),
                    after,
                    baseline_snapshot: WIDE,
                    baseline_time: i64::MIN,
                    snapshot: u64::MAX,
                    truncated: 3,
                }),
            ),
            subject(
                1,
                endpoint_subject(),
                RawEventKind::HostState,
                Detail::HostStateChange(HostStateChangeDetail {
                    table: "listening_port".to_string(),
                    change: HostStateChange::Added,
                    key: Vec::new(),
                    before: None,
                    after: vec![field("port", Int(4444))],
                    baseline_snapshot: 1,
                    baseline_time: 1_700_000_000_000_000_000,
                    snapshot: 2,
                    truncated: 0,
                }),
            ),
            subject(
                2,
                endpoint_subject(),
                RawEventKind::HostState,
                Detail::HostStateChange(HostStateChangeDetail {
                    table: "group".to_string(),
                    change: HostStateChange::MemberAdded,
                    key: key.clone(),
                    before: Some(Vec::new()),
                    after: Vec::new(),
                    baseline_snapshot: 1,
                    baseline_time: 0,
                    snapshot: 2,
                    truncated: 0,
                }),
            ),
            subject(
                3,
                endpoint_subject(),
                RawEventKind::HostState,
                Detail::HostStateChange(HostStateChangeDetail {
                    table: "firewall".to_string(),
                    change: HostStateChange::Disabled,
                    key,
                    before: None,
                    after: Vec::new(),
                    baseline_snapshot: 1,
                    baseline_time: 0,
                    snapshot: 2,
                    truncated: 0,
                }),
            ),
        ];
        let fields = "... on HostStateChangeDetail {
            table change key before after baselineSnapshot baselineTime snapshot truncated
        }";
        let details = stored_details(events, fields).await;

        let key_json = r#"{"path":"C:\\run\\\"x\".exe","name":"x"}"#;
        let before_json =
            r#"{"zeta":-9223372036854775808,"alpha":9223372036854775807,"enabled":false}"#;
        let after_json = concat!(
            r#"{"zeta":-9223372036854775808,"alpha":9223372036854775807,"enabled":true,"#,
            r#""members":["a",-1,true,[]],"#,
            r#""owner":{"sid":"S-1-5-18","groups":[{"id":0,"names":["wheel"]}],"empty":{}}}"#,
        );
        assert_eq!(
            details,
            [
                json!({ "detectionModel": "HOST_STATE_CHANGE", "detail": {
                    "__typename": "HostStateChangeDetail",
                    "table": "startup_item",
                    "change": "MODIFIED",
                    "key": key_json,
                    "before": before_json,
                    "after": after_json,
                    "baselineSnapshot": WIDE.to_string(),
                    "baselineTime": i64::MIN.to_string(),
                    "snapshot": u64::MAX.to_string(),
                    "truncated": "3",
                } }),
                json!({ "detectionModel": "HOST_STATE_CHANGE", "detail": {
                    "__typename": "HostStateChangeDetail",
                    "table": "listening_port",
                    "change": "ADDED",
                    "key": "{}",
                    "before": null,
                    "after": r#"{"port":4444}"#,
                    "baselineSnapshot": "1",
                    "baselineTime": "1700000000000000000",
                    "snapshot": "2",
                    "truncated": "0",
                } }),
                json!({ "detectionModel": "HOST_STATE_CHANGE", "detail": {
                    "__typename": "HostStateChangeDetail",
                    "table": "group",
                    "change": "MEMBER_ADDED",
                    "key": key_json,
                    "before": "{}",
                    "after": "{}",
                    "baselineSnapshot": "1",
                    "baselineTime": "0",
                    "snapshot": "2",
                    "truncated": "0",
                } }),
                json!({ "detectionModel": "HOST_STATE_CHANGE", "detail": {
                    "__typename": "HostStateChangeDetail",
                    "table": "firewall",
                    "change": "DISABLED",
                    "key": key_json,
                    "before": null,
                    "after": "{}",
                    "baselineSnapshot": "1",
                    "baselineTime": "0",
                    "snapshot": "2",
                    "truncated": "0",
                } }),
            ]
        );

        // The JSON keeps every digit of the integer extremes once parsed.
        let after = details[0]["detail"]["after"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(after).unwrap();
        assert_eq!(parsed["zeta"].as_i64(), Some(i64::MIN));
        assert_eq!(parsed["alpha"].as_i64(), Some(i64::MAX));
    }

    #[tokio::test]
    async fn endpoint_telemetry_gap_details_are_returned_exactly() {
        let events = ["192.0.2.10", "2001:db8::10"]
            .into_iter()
            .zip(0..)
            .map(|(ip, second)| {
                subject(
                    second,
                    endpoint_subject(),
                    RawEventKind::Conn,
                    Detail::EndpointTelemetryGap(EndpointTelemetryGapDetail {
                        last_received: i64::MIN,
                        quiet_since: 1_700_000_000_000_000_000,
                        last_header_time: i64::MAX,
                        matched_ip: ip.parse().unwrap(),
                        network_sensor: "piglet.example.com".to_string(),
                        first_conn_after_gap: 1_700_000_100_000_000_000,
                        conn_count: WIDE,
                        truncated: u64::MAX,
                    }),
                )
            })
            .collect();
        let fields = "... on EndpointTelemetryGapDetail {
            lastReceived quietSince lastHeaderTime matchedIp networkSensor
            firstConnAfterGap connCount truncated
        }";
        let expected = |ip: &str| {
            json!({ "detectionModel": "ENDPOINT_TELEMETRY_GAP", "detail": {
                "__typename": "EndpointTelemetryGapDetail",
                "lastReceived": i64::MIN.to_string(),
                "quietSince": "1700000000000000000",
                "lastHeaderTime": i64::MAX.to_string(),
                "matchedIp": ip,
                "networkSensor": "piglet.example.com",
                "firstConnAfterGap": "1700000100000000000",
                "connCount": WIDE.to_string(),
                "truncated": u64::MAX.to_string(),
            } })
        };
        assert_eq!(
            stored_details(events, fields).await,
            [expected("192.0.2.10"), expected("2001:db8::10")]
        );
    }
}

mod scenarios;
