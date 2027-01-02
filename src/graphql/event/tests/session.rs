//! `detectionSessionKeys` and `detectionEventsBySession`.

use std::net::IpAddr;

use review_database::event::{Direction, EventDb};
use review_protocol::types::{
    DetectionOrigin, PrimarySubject, RawEventBody, RawEventKind, ThreatRole, community_id,
    raw_event::{self, CaptureOrigin},
};
use serde_json::{Value, json};

use super::{
    text_conditions::{at, zero_body},
    *,
};
use crate::graphql::{
    event::session::{ARRIVAL_PAGE, LateEvents, MAX_SNAPSHOTS, ReadStep, events_until},
    event_test_support::{conn_body, raw_event, subject_event},
    time_series_generation_test_support::{insert_generator_node, sensor_name},
};

const HOST_A: &str = "a.example.com";
const HOST_B: &str = "b.example.com";
const PORT: &str = "0000:3b:00.0";
const CUSTOMER_A: u32 = 1;
const CUSTOMER_B: u32 = 2;
const RESP_PORT: u16 = 80;

fn orig() -> IpAddr {
    "10.0.0.1".parse().unwrap()
}

fn resp() -> IpAddr {
    "10.0.0.2".parse().unwrap()
}

/// The Community ID of a connection of [`conn`].
fn id_of(orig_port: u16, seed: u16) -> String {
    community_id(orig(), orig_port, resp(), RESP_PORT, 6, seed)
}

/// Returns a detection about a connection from `orig_port`, captured on
/// [`PORT`] with `channel_vlan`.
fn conn(
    time: Timestamp,
    sensor: &str,
    orig_port: u16,
    channel_vlan: Option<u16>,
) -> DetectionEvent {
    let mut body = conn_body(orig(), resp());
    body.orig_port = orig_port;
    body.resp_port = RESP_PORT;
    body.origin = CaptureOrigin {
        input_port: PORT.to_string(),
        channel_vlan,
        vlan: Some(7),
    };
    raw_event(
        time,
        sensor,
        RawEventKind::Conn,
        RawEventBody::Conn(body),
        Detail::TorExitNode,
    )
}

/// Moves the input port of the event's connection to `input_port`.
fn on_port(mut event: DetectionEvent, input_port: &str) -> DetectionEvent {
    if let review_protocol::types::Target::RawEvent {
        body: RawEventBody::Conn(body),
        ..
    } = &mut event.target
    {
        body.origin.input_port = input_port.to_string();
    }
    event
}

fn put(schema: &TestSchema, events: &[DetectionEvent]) -> Vec<String> {
    let store = schema.store();
    let db = store.events();
    events
        .iter()
        .map(|event| db.put_event(event).unwrap().to_string())
        .collect()
}

/// Stores `events` for `customer`.
fn put_of(schema: &TestSchema, customer: u32, events: &[DetectionEvent]) -> Vec<String> {
    let store = schema.store();
    let db = store.events();
    events
        .iter()
        .map(|event| db.put_event_of(customer, event).unwrap().to_string())
        .collect()
}

/// A schema with a sensor node of each of two customers.
async fn schema() -> TestSchema {
    let schema = TestSchema::new().await;
    insert_generator_node(&schema.store(), HOST_A, CUSTOMER_A);
    insert_generator_node(&schema.store(), HOST_B, CUSTOMER_B);
    schema
}

fn keys_query(start: Timestamp, end: Timestamp, sensors: &[&str], more: &str) -> String {
    format!(
        r#"{{ detectionSessionKeys(start: "{start}", end: "{end}", sensors: {sensors:?}{more}) {{
            keys {{ sensor inputPort channelVlan communityId times }} arrivedUntil }} }}"#
    )
}

fn data(res: async_graphql::Response, query: &str) -> Value {
    assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
    res.data.into_json().unwrap()
}

/// Returns the `detectionSessionKeys` an administrator gets.
async fn session_keys(
    schema: &TestSchema,
    start: Timestamp,
    end: Timestamp,
    sensors: &[&str],
    more: &str,
) -> Value {
    let query = keys_query(start, end, sensors, more);
    data(schema.execute_as_system_admin(&query).await, &query)["detectionSessionKeys"].take()
}

fn until(answer: &Value) -> String {
    format!(", arrivedUntil: {}", answer["arrivedUntil"])
}

fn entry(sensor: &str, port: &str, vlan: Option<u16>, id: &str, times: &[Timestamp]) -> Value {
    let times: Vec<_> = times.iter().map(ToString::to_string).collect();
    json!({
        "sensor": sensor, "inputPort": port, "channelVlan": vlan, "communityId": id,
        "times": times,
    })
}

/// Returns a `detectionEventsBySession` query for the session `entry`, an
/// entry of `detectionSessionKeys`.
fn events_query(entry: &Value, start: &Value, end: &Value, more: &str) -> String {
    format!(
        "{{ detectionEventsBySession(sensor: {}, inputPort: {}, channelVlan: {},
            communityId: {}, start: {start}, end: {end}{more}) {{
            edges {{ cursor node {{ time }} }} totalCount
            pageInfo {{ hasNextPage hasPreviousPage }} }} }}",
        entry["sensor"], entry["inputPort"], entry["channelVlan"], entry["communityId"],
    )
}

/// Returns the cursors and the total count an administrator gets.
async fn session_events(
    schema: &TestSchema,
    entry: &Value,
    start: Timestamp,
    end: Timestamp,
    more: &str,
) -> (Vec<String>, String) {
    let query = events_query(
        entry,
        &json!(start.to_string()),
        &json!(end.to_string()),
        more,
    );
    let page =
        data(schema.execute_as_system_admin(&query).await, &query)["detectionEventsBySession"]
            .take();
    (
        cursors(&page),
        page["totalCount"].as_str().unwrap().to_string(),
    )
}

fn cursors(page: &Value) -> Vec<String> {
    page["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["cursor"].as_str().unwrap().to_string())
        .collect()
}

/// Reads the events of each entry of `answer` from the first to the last of
/// its times, and asserts that they are one per time.
async fn assert_entries_return_their_events(schema: &TestSchema, answer: &Value, seed: u16) {
    for entry in answer["keys"].as_array().unwrap() {
        let times = entry["times"].as_array().unwrap();
        let query = events_query(
            entry,
            &times[0],
            times.last().unwrap(),
            &format!(", communityIdSeed: {seed}"),
        );
        let page = data(schema.execute_as_system_admin(&query).await, &query);
        let page = &page["detectionEventsBySession"];
        let returned: Vec<_> = page["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["time"].clone())
            .collect();
        assert_eq!(&returned, times, "{query}");
        assert_eq!(page["totalCount"], times.len().to_string());
    }
}

/// Each part of a session tells it from the others, for every seed.
#[tokio::test]
async fn each_combination_is_one_entry() {
    let schema = schema().await;
    let (a, b) = (sensor_name(HOST_A), sensor_name(HOST_B));
    // The answer to the connection from port 1000, as its own connection.
    let mut reversed = conn(at(3), &a, 1000, Some(100));
    if let review_protocol::types::Target::RawEvent {
        body: RawEventBody::Conn(body),
        ..
    } = &mut reversed.target
    {
        std::mem::swap(&mut body.orig_addr, &mut body.resp_addr);
        std::mem::swap(&mut body.orig_port, &mut body.resp_port);
    }
    // A second model on the raw event at `at(0)`.
    let mut second_model = conn(at(0), &a, 1000, Some(100));
    second_model.detection_model = Detail::NonBrowser.detection_model();
    second_model.detail = Detail::NonBrowser;
    put(
        &schema,
        &[
            // The same addresses and ports, used again later.
            conn(at(50), &a, 1000, Some(100)),
            conn(at(0), &a, 1000, Some(100)),
            second_model,
            reversed,
            conn(at(1), &a, 1001, Some(100)),
            conn(at(1), &a, 1000, Some(101)),
            conn(at(1), &a, 1000, None),
            on_port(conn(at(1), &a, 1000, Some(100)), ""),
            conn(at(1), &b, 1000, Some(100)),
            conn(at(1), "piglet.other", 1000, Some(100)),
        ],
    );

    for seed in [0, 1, 65535] {
        let (first, second) = (id_of(1000, seed), id_of(1001, seed));
        let mut expected = vec![
            entry(&a, "", Some(100), &first, &[at(1)]),
            entry(&a, PORT, None, &first, &[at(1)]),
            entry(&a, PORT, Some(100), &first, &[at(0), at(0), at(3), at(50)]),
            entry(&a, PORT, Some(100), &second, &[at(1)]),
            entry(&a, PORT, Some(101), &first, &[at(1)]),
            entry(&b, PORT, Some(100), &first, &[at(1)]),
        ];
        if second < first {
            expected.swap(2, 3);
        }
        let seed_argument = format!(", communityIdSeed: {seed}");
        let answer = session_keys(&schema, at(0), at(60), &[&a, &b, &a], &seed_argument).await;
        assert_eq!(answer["keys"], json!(expected), "{seed}");
        assert_entries_return_their_events(&schema, &answer, seed).await;
    }
    // Zero is the default.
    assert_eq!(
        session_keys(&schema, at(0), at(60), &[&a], "").await,
        session_keys(&schema, at(0), at(60), &[&a], ", communityIdSeed: 0").await
    );
    let none = session_keys(&schema, at(0), at(60), &[], "").await;
    assert_eq!(none["keys"], json!([]));
}

/// Every network body but `Arp` belongs to the session of its own capture
/// point and Community ID.
#[tokio::test]
async fn every_body_with_a_community_id_has_a_session() {
    macro_rules! events {
        ($($kind:ident),* $(,)?) => {
            vec![$({
                let mut body: raw_event::$kind = zero_body();
                body.origin.input_port = stringify!($kind).to_string();
                body.origin.channel_vlan = Some(9);
                raw_event(
                    at(0),
                    &sensor_name(HOST_A),
                    RawEventKind::$kind,
                    RawEventBody::$kind(body),
                    Detail::NonBrowser,
                )
            }),*]
        };
    }
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let events = events![
        Conn,
        Dns,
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
        MalformedDns,
        Icmp,
    ];
    put(&schema, &events);
    let mut expected: Vec<_> = events
        .iter()
        .map(|event| {
            let review_protocol::types::Target::RawEvent { body, .. } = &event.target else {
                panic!("an event about a raw event");
            };
            let id = body.community_id(3).unwrap();
            entry(
                &a,
                &format!("{:?}", event.raw_event_kind),
                Some(9),
                &id,
                &[at(0)],
            )
        })
        .collect();
    expected.sort_unstable_by_key(|entry| entry["inputPort"].as_str().unwrap().to_string());

    // Events without a session.
    let mut no_sensor = conn(at(0), &a, 1000, None);
    no_sensor.sensor = None;
    let mut subject = subject_event(
        at(0),
        Some(&a),
        PrimarySubject::Host {
            ip: orig(),
            role: ThreatRole::Actor,
        },
        Vec::new(),
        Detail::TorExitNode,
    );
    subject.origin = Some(DetectionOrigin {
        input_port: PORT.to_string(),
        channel_vlan: None,
    });
    let mut others = vec![no_sensor, subject];
    others.extend(
        [
            (RawEventKind::Arp, RawEventBody::Arp(zero_body())),
            (RawEventKind::Netflow5, RawEventBody::Netflow5(zero_body())),
            (RawEventKind::Netflow9, RawEventBody::Netflow9(zero_body())),
            (
                RawEventKind::NetworkConnect,
                RawEventBody::NetworkConnect(zero_body()),
            ),
        ]
        .map(|(kind, body)| raw_event(at(0), &a, kind, body, Detail::NonBrowser)),
    );
    put(&schema, &others);

    let answer = session_keys(&schema, at(0), at(1), &[&a], ", communityIdSeed: 3").await;
    assert_eq!(answer["keys"], json!(expected));
    assert_entries_return_their_events(&schema, &answer, 3).await;
}

#[tokio::test]
async fn the_time_range_ends_as_described() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let nano = SignedDuration::from_nanos(1);
    let (start, end) = (at(10) + nano, at(20) + nano * 9);
    let times = [start - nano, start, end - nano, end, end + nano];
    let keys = put(&schema, &times.map(|time| conn(time, &a, 1000, Some(100))));
    let id = id_of(1000, 0);
    let session = entry(&a, PORT, Some(100), &id, &[start, end - nano]);

    // `end` is exclusive for the keys, and inclusive for the events.
    let answer = session_keys(&schema, start, end, &[&a], "").await;
    assert_eq!(answer["keys"], json!([session]));
    assert_eq!(
        session_events(&schema, &session, start, end, "").await,
        (keys[1..4].to_vec(), "3".to_string())
    );

    // A range of one time, and ranges without any.
    assert_eq!(
        session_keys(&schema, start, start, &[&a], "").await["keys"],
        json!([])
    );
    assert_eq!(
        session_keys(&schema, end, start, &[&a], "").await["keys"],
        json!([])
    );
    assert_eq!(
        session_events(&schema, &session, start, start, "").await,
        (keys[1..2].to_vec(), "1".to_string())
    );
    assert_eq!(
        session_events(&schema, &session, end, start, "").await,
        (Vec::new(), "0".to_string())
    );
    assert_eq!(
        session_events(&schema, &session, at(30), at(40), "").await,
        (Vec::new(), "0".to_string())
    );
}

/// The order of the keys, and the ends of a range, hold on both sides of the
/// Unix epoch.
#[tokio::test]
async fn times_cross_the_unix_epoch() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let times = [-2, -1, 0, 1].map(|nanos| Timestamp::from_nanosecond(nanos).unwrap());
    let keys = put(&schema, &times.map(|time| conn(time, &a, 1000, None)));
    let answer = session_keys(&schema, times[1], times[3], &[&a], "").await;
    let session = entry(&a, PORT, None, &id_of(1000, 0), &times[1..3]);
    assert_eq!(answer["keys"], json!([session]));
    assert_eq!(
        session_events(&schema, &session, times[0], times[1], "").await,
        (keys[..2].to_vec(), "2".to_string())
    );
}

/// A record that cannot be decoded is passed over, and hides no other event.
#[tokio::test]
async fn an_undecodable_record_is_left_out() {
    let schema = undecodable_event_store().await;
    let a = sensor_name(HOST_A);
    let keys = put(&schema, &[conn(at(0), &a, 1000, None)]);
    let start = Timestamp::from_second(-10).unwrap();
    let answer = session_keys(&schema, start, at(1), &[&a], "").await;
    let session = entry(&a, PORT, None, &id_of(1000, 0), &[at(0)]);
    assert_eq!(answer["keys"], json!([session]));
    assert_eq!(
        session_events(&schema, &session, start, at(1), "").await,
        (keys, "1".to_string())
    );
}

#[tokio::test]
async fn a_repeated_call_leaves_out_what_arrived_since() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let everything = |more: String| {
        let query = keys_query(at(0), at(100), &[&a], &more);
        let schema = &schema;
        async move {
            data(schema.execute_as_system_admin(&query).await, &query)["detectionSessionKeys"]
                .take()
        }
    };

    // No event has arrived yet.
    let empty = everything(String::new()).await;
    assert_eq!(empty["keys"], json!([]));
    assert!(empty["arrivedUntil"].is_string());

    put(
        &schema,
        &[
            conn(at(50), &a, 1000, None),
            conn(at(60), &a, 1000, None),
            conn(at(55), &a, 1001, None),
        ],
    );
    assert_eq!(everything(until(&empty)).await, empty);
    let first = everything(String::new()).await;
    assert_eq!(first["keys"].as_array().unwrap().len(), 2);

    // Detections of the period, earlier, equal and later, of sessions in the
    // list and of others.
    put(
        &schema,
        &[
            conn(at(10), &a, 1000, None),
            conn(at(50), &a, 1000, None),
            conn(at(70), &a, 1001, None),
            conn(at(20), &a, 1002, None),
        ],
    );
    assert_eq!(everything(until(&first)).await, first);
    assert_eq!(everything(until(&empty)).await, empty);
    let second = everything(String::new()).await;
    assert_eq!(second["keys"].as_array().unwrap().len(), 3);
    let times: usize = second["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["times"].as_array().unwrap().len())
        .sum();
    assert_eq!(times, 7);
    // The arrival time is exact to the nanosecond.
    let latest = schema.store().events().latest_arrival().unwrap().unwrap();
    let latest = Timestamp::from_nanosecond(latest.into()).unwrap();
    assert_eq!(second["arrivedUntil"], latest.to_string());
    let before = latest - SignedDuration::from_nanos(1);
    let earlier = everything(format!(r#", arrivedUntil: "{before}""#)).await;
    assert_eq!(earlier["arrivedUntil"], before.to_string());
    assert_eq!(earlier["keys"].as_array().unwrap().len(), 2);

    // Events removed since are left out, also when all are gone.
    schema.store().events().remove_before(at(55)).unwrap();
    let (x, y) = (id_of(1000, 0), id_of(1001, 0));
    let mut left = [
        entry(&a, PORT, None, &x, &[at(60)]),
        entry(&a, PORT, None, &y, &[at(55)]),
    ];
    if y < x {
        left.reverse();
    }
    let repeated = everything(until(&first)).await;
    assert_eq!(repeated["keys"], json!(left));
    assert_eq!(repeated["arrivedUntil"], first["arrivedUntil"]);
    schema.store().events().remove_before(at(1000)).unwrap();
    let gone = everything(String::new()).await;
    assert_eq!(gone["keys"], json!([]));
    assert_eq!(gone["arrivedUntil"], second["arrivedUntil"]);
}

/// Lists read while events are being stored are the same when read again
/// after more were.
#[tokio::test]
async fn events_stored_during_a_call_do_not_change_its_repetition() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let writer = {
        let store = Arc::clone(&schema.store);
        let a = a.clone();
        std::thread::spawn(move || {
            for i in 0..600_u16 {
                // Detection times jump back and forth over the period.
                let time = at(i64::from(i) * 37 % 100);
                store
                    .read()
                    .unwrap()
                    .events()
                    .put_event(&conn(time, &a, i % 50, None))
                    .unwrap();
            }
        })
    };
    let mut answers = Vec::new();
    while !writer.is_finished() || answers.is_empty() {
        answers.push(session_keys(&schema, at(0), at(100), &[&a], "").await);
    }
    writer.join().unwrap();
    let step = answers.len().div_ceil(50);
    for answer in answers.iter().step_by(step) {
        assert_eq!(
            session_keys(&schema, at(0), at(100), &[&a], &until(answer)).await,
            *answer
        );
    }
}

/// The keys of every event.
const EVERY_KEY: (i128, i128) = (i128::MIN, i128::MAX);

/// Returns the keys of the events that arrived up to `arrived_until`, running
/// `after_step` between the reads.
fn keys_until(
    events: &EventDb<'_>,
    arrived_until: i64,
    after_step: impl FnMut(ReadStep),
) -> Vec<String> {
    events_until(events, EVERY_KEY, arrived_until, after_step)
        .unwrap()
        .map(|item| item.unwrap().0.to_string())
        .collect()
}

/// A late event is left out although it is removed before the arrival index is
/// read, and another event is stored under its key for the next snapshot of
/// the records only and removed before the index is read again.
#[tokio::test]
async fn a_late_event_whose_key_is_freed_twice_during_a_call_is_left_out() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let store = schema.store();
    let events = store.events();
    let first = put(&schema, &[conn(at(10), &a, 1000, None)]);
    let until = events.latest_arrival().unwrap().unwrap();
    let late = conn(at(20), &a, 1000, None);
    let key = put_of(&schema, CUSTOMER_B, std::slice::from_ref(&late));

    let mut steps = Vec::new();
    let found = keys_until(&events, until, |step| {
        steps.push(step);
        match steps.len() {
            // Between the first snapshot, with its latest arrival, and the
            // first read of the index; and the same for the second.
            2 | 5 => events.remove_by_customer(CUSTOMER_B).unwrap(),
            // Between the first read of the index and the second snapshot.
            3 => assert_eq!(
                put_of(&schema, CUSTOMER_B, std::slice::from_ref(&late)),
                key
            ),
            _ => {}
        }
    });
    assert_eq!(found, first);
    let read = [
        ReadStep::Snapshot,
        ReadStep::LatestArrival,
        ReadStep::ArrivalIndex,
    ];
    assert_eq!(steps, [&read[..], &read[..], &read[..2]].concat());
}

/// Whenever during a call a late event is stored, removed, stored again under
/// the same key and removed again, it is left out, and the events in time are
/// returned.
#[tokio::test]
async fn late_events_are_left_out_whenever_they_are_stored_and_removed() {
    /// The reads of a call that takes three snapshots, and the time before it.
    const POINTS: usize = 9;

    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let store = schema.store();
    let events = store.events();
    let first = put(
        &schema,
        &[conn(at(10), &a, 1000, None), conn(at(30), &a, 1000, None)],
    );
    let until = events.latest_arrival().unwrap().unwrap();
    let late = conn(at(20), &a, 1000, None);
    let change = |number: usize| {
        if number.is_multiple_of(2) {
            put_of(&schema, CUSTOMER_B, std::slice::from_ref(&late));
        } else {
            events.remove_by_customer(CUSTOMER_B).unwrap();
        }
    };

    for store_at in 0..POINTS {
        for remove_at in store_at..POINTS {
            for store_again_at in remove_at..POINTS {
                for remove_again_at in store_again_at..POINTS {
                    let changes = [store_at, remove_at, store_again_at, remove_again_at];
                    let mut point = 0;
                    let mut change_at_point = || {
                        for (number, _) in
                            changes.iter().enumerate().filter(|(_, at)| **at == point)
                        {
                            change(number);
                        }
                        point += 1;
                    };
                    change_at_point();
                    let found = keys_until(&events, until, |_| change_at_point());
                    assert_eq!(found, first, "{changes:?}");
                    events.remove_by_customer(CUSTOMER_B).unwrap();
                }
            }
        }
    }
}

/// An event in time that is removed before the snapshot that is used is left
/// out as well, and one removed after it is not.
#[tokio::test]
async fn events_removed_during_a_call_are_those_of_one_moment() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let store = schema.store();
    let events = store.events();
    let first = put(
        &schema,
        &[conn(at(10), &a, 1000, None), conn(at(30), &a, 1000, None)],
    );
    let until = events.latest_arrival().unwrap().unwrap();

    // Without a late event, the first snapshot is used, whatever is stored
    // after the latest arrival was read.
    let found = keys_until(&events, until, |step| {
        if step == ReadStep::LatestArrival {
            put(&schema, &[conn(at(40), &a, 1000, None)]);
        }
    });
    assert_eq!(found, first);

    let mut removed = false;
    let found = keys_until(&events, until, |step| {
        if step == ReadStep::ArrivalIndex && !removed {
            events.remove_before(at(20)).unwrap();
            removed = true;
        }
    });
    assert!(removed);
    assert_eq!(found, first[1..]);
}

/// A call during which events arrive between all reads ends with an error
/// rather than a list that may hold late events.
#[tokio::test]
async fn events_that_arrive_between_all_reads_end_the_call() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let store = schema.store();
    let events = store.events();
    let first = put(&schema, &[conn(at(0), &a, 1000, None)]);
    let until = events.latest_arrival().unwrap().unwrap();
    let read_while_arriving = |arrivals: usize| {
        let mut snapshots = 0;
        let read = events_until(&events, EVERY_KEY, until, |step| {
            if step == ReadStep::Snapshot {
                snapshots += 1;
                if snapshots <= arrivals {
                    let time = at(i64::try_from(snapshots).unwrap());
                    put(&schema, &[conn(time, &a, 1000, None)]);
                }
            }
        });
        let keys = read.map(|read| {
            read.map(|item| item.unwrap().0.to_string())
                .collect::<Vec<_>>()
        });
        (keys, snapshots)
    };

    let (keys, snapshots) = read_while_arriving(MAX_SNAPSHOTS - 1);
    assert_eq!(keys.unwrap(), first);
    assert_eq!(snapshots, MAX_SNAPSHOTS);

    let (keys, snapshots) = read_while_arriving(usize::MAX);
    assert!(keys.is_err());
    assert_eq!(snapshots, MAX_SNAPSHOTS);
}

/// The arrival index is read up to the given arrival time, by whole pages,
/// and not on to events that arrived later.
#[tokio::test]
async fn later_arrivals_do_not_prolong_the_read_of_late_events() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let store = schema.store();
    let events = store.events();
    put(&schema, &[conn(at(0), &a, 1000, None)]);
    let until = events.latest_arrival().unwrap().unwrap();
    let mut late = LateEvents::new(EVERY_KEY, until);
    late.read(&events, until).unwrap();
    assert!(late.keys.is_empty());

    put(&schema, &[conn(at(1), &a, 1000, None)]);
    let latest = events.latest_arrival().unwrap().unwrap();
    let count = i64::try_from(2 * ARRIVAL_PAGE).unwrap();
    let later: Vec<_> = (0..count)
        .map(|i| conn(at(2 + i), &a, 1000, None))
        .collect();
    put(&schema, &later);
    late.read(&events, latest).unwrap();
    assert_eq!(late.keys.len(), ARRIVAL_PAGE);

    // Reading on takes up the rest.
    late.read(&events, events.latest_arrival().unwrap().unwrap())
        .unwrap();
    assert_eq!(late.keys.len(), 1 + later.len());
}

#[tokio::test]
async fn more_than_the_limits_is_refused() {
    const SESSIONS: u16 = 10_000;
    const ROUNDS: i64 = 5;

    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let time =
        |round: i64, session: u16| at(round) + SignedDuration::from_micros(i64::from(session));
    let refused = |res: async_graphql::Response| {
        assert_eq!(res.data, async_graphql::Value::Null);
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
        let extensions = res.errors[0].extensions.as_ref().unwrap();
        assert_eq!(
            extensions.get("code"),
            Some(&async_graphql::Value::from("TOO_MANY_DETECTIONS"))
        );
        res.errors[0].message.clone()
    };
    for round in 0..ROUNDS {
        let events: Vec<_> = (0..SESSIONS)
            .map(|session| conn(time(round, session), &a, session, None))
            .collect();
        put(&schema, &events);
    }
    let sizes = |answer: &Value| {
        let keys = answer["keys"].as_array().unwrap();
        let times: usize = keys
            .iter()
            .map(|entry| entry["times"].as_array().unwrap().len())
            .sum();
        (keys.len(), times)
    };

    // Exactly the most entries and the most times.
    let full = session_keys(&schema, at(0), at(ROUNDS), &[&a], "").await;
    assert_eq!(sizes(&full), (10_000, 50_000));

    // One more time of another customer counts only for who may see it.
    put_of(&schema, CUSTOMER_B, &[conn(time(4, 2), &a, 0, None)]);
    let query = keys_query(at(0), at(ROUNDS), &[&a], "");
    refused(schema.execute_as_system_admin(&query).await);
    let scoped = schema
        .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![CUSTOMER_A]))
        .await;
    let scoped = data(scoped, &query)["detectionSessionKeys"].take();
    assert!(scoped["keys"] == full["keys"], "the scoped list differs");

    // One more time, of a session in the list.
    put(&schema, &[conn(time(4, 1), &a, 0, None)]);
    let query = keys_query(at(0), at(ROUNDS), &[&a], "");
    let message = refused(schema.execute_as_system_admin(&query).await);
    assert!(message.contains("50000"), "{message}");

    // One more session, in a round of few times.
    put(&schema, &[conn(time(0, 1), &a, SESSIONS, None)]);
    let query = keys_query(at(0), at(1), &[&a], "");
    let message = refused(schema.execute_as_system_admin(&query).await);
    assert!(message.contains("10000"), "{message}");

    // Neither counts in a repeated call.
    let repeated = session_keys(&schema, at(0), at(ROUNDS), &[&a], &until(&full)).await;
    assert!(repeated == full, "the repeated list differs");
}

#[tokio::test]
async fn paging_returns_every_event_of_the_session_once() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    let mut keys = Vec::new();
    for i in 0..7 {
        keys.extend(put(&schema, &[conn(at(i), &a, 1000, Some(100))]));
        // The same Community ID on another channel, and another one.
        put(
            &schema,
            &[
                conn(at(i), &a, 1000, None),
                on_port(conn(at(i), &a, 1000, Some(100)), "other"),
                conn(at(i), &a, 1001, Some(100)),
            ],
        );
    }
    // The same session outside the time range.
    put(&schema, &[conn(at(100), &a, 1000, Some(100))]);
    let session = entry(&a, PORT, Some(100), &id_of(1000, 0), &[]);

    let (start, end) = (json!(at(0).to_string()), json!(at(6).to_string()));
    for (size, position, more) in [
        ("first", "after", "hasNextPage"),
        ("last", "before", "hasPreviousPage"),
    ] {
        let mut pages: Vec<Vec<String>> = Vec::new();
        let mut cursor = String::new();
        loop {
            let query = events_query(&session, &start, &end, &format!(", {size}: 3{cursor}"));
            let page = data(schema.execute_as_system_admin(&query).await, &query)
                ["detectionEventsBySession"]
                .take();
            assert_eq!(page["totalCount"], "7");
            let read = cursors(&page);
            let next = if size == "first" {
                read.last()
            } else {
                read.first()
            };
            cursor = format!(r#", {position}: "{}""#, next.unwrap());
            pages.push(read);
            if page["pageInfo"][more] == false {
                break;
            }
        }
        assert_eq!(pages.iter().map(Vec::len).collect::<Vec<_>>(), [3, 3, 1]);
        if size == "last" {
            pages.reverse();
        }
        assert_eq!(pages.concat(), keys, "{size}");
    }
}

#[tokio::test]
async fn a_scoped_caller_reads_only_its_own_sensors() {
    let schema = schema().await;
    let (a, b) = (sensor_name(HOST_A), sensor_name(HOST_B));
    let removed = "piglet.removed.example.com";
    for (customer, sensor) in [(CUSTOMER_A, &*a), (CUSTOMER_B, &*b), (CUSTOMER_A, removed)] {
        put_of(&schema, customer, &[conn(at(0), sensor, 1000, None)]);
    }
    let id = id_of(1000, 0);
    let session = |sensor| entry(sensor, PORT, None, &id, &[at(0)]);
    let by_session = |sensor| {
        events_query(
            &session(sensor),
            &json!(at(0).to_string()),
            &json!(at(0).to_string()),
            "",
        )
    };

    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for (customers, sensors) in [
            (vec![CUSTOMER_A], vec![a.as_str()]),
            (vec![CUSTOMER_A, CUSTOMER_B], vec![a.as_str(), b.as_str()]),
        ] {
            let query = keys_query(at(0), at(1), &sensors, "");
            let res = schema
                .execute_as_scoped_user(&query, role, Some(customers.clone()))
                .await;
            let expected: Vec<_> = sensors.iter().copied().map(session).collect();
            assert_eq!(
                data(res, &query)["detectionSessionKeys"]["keys"],
                json!(expected),
                "{role:?}"
            );
            for sensor in sensors {
                let query = by_session(sensor);
                let res = schema
                    .execute_as_scoped_user(&query, role, Some(customers.clone()))
                    .await;
                assert_eq!(
                    data(res, &query)["detectionEventsBySession"]["totalCount"],
                    "1"
                );
            }
        }
        let mut refused = vec![
            // An empty period does not hide the refusal.
            keys_query(at(5), at(5), &[&b], ""),
            keys_query(at(0), at(1), &[&a, &b], ""),
        ];
        for sensor in [b.as_str(), removed, "unknown"] {
            refused.push(keys_query(at(0), at(1), &[sensor], ""));
            refused.push(keys_query(at(0), at(1), &[&a, sensor], ""));
            refused.push(by_session(sensor));
        }
        for query in refused {
            let res = schema
                .execute_as_scoped_user(&query, role, Some(vec![CUSTOMER_A]))
                .await;
            assert_eq!(res.data, async_graphql::Value::Null, "{role:?}: {query}");
            assert_eq!(res.errors.len(), 1, "{role:?}: {query}");
            assert_eq!(res.errors[0].message, "Forbidden", "{role:?}: {query}");
        }
    }

    // An administrator reads any sensor, also one without a node.
    let answer = session_keys(&schema, at(0), at(1), &[&a, &b, removed, "unknown"], "").await;
    assert_eq!(
        answer["keys"],
        json!([session(&a), session(&b), session(removed)])
    );
    assert_entries_return_their_events(&schema, &answer, 0).await;
}

/// A sensor that had another customer shows a scoped caller only the
/// detections stored for the caller's customers, in the list, in each session,
/// in its total and on every page.
#[tokio::test]
async fn a_scoped_caller_gets_only_the_events_stored_for_its_customers() {
    let schema = schema().await;
    let a = sensor_name(HOST_A);
    // The sensor belongs to customer A now. Both customers have detections of
    // one session, and customer B alone has those of another one.
    let of_a = put_of(
        &schema,
        CUSTOMER_A,
        &[0, 2, 4].map(|second| conn(at(second), &a, 1000, None)),
    );
    let of_b = put_of(
        &schema,
        CUSTOMER_B,
        &[1, 2, 5].map(|second| conn(at(second), &a, 1000, None)),
    );
    put_of(&schema, CUSTOMER_B, &[conn(at(3), &a, 1001, None)]);
    let (shared, other) = (id_of(1000, 0), id_of(1001, 0));
    let entry_of = |id: &str, seconds: &[i64]| {
        let times: Vec<_> = seconds.iter().map(|&second| at(second)).collect();
        entry(&a, PORT, None, id, &times)
    };
    let mut every_entry = vec![
        entry_of(&shared, &[0, 1, 2, 2, 4, 5]),
        entry_of(&other, &[3]),
    ];
    if other < shared {
        every_entry.reverse();
    }
    let mut every_key = [of_a.clone(), of_b].concat();
    every_key.sort_unstable_by_key(|key| key.parse::<i128>().unwrap());

    let keys = keys_query(at(0), at(10), &[&a], "");
    let events = |id: &str, more: &str| {
        events_query(
            &entry_of(id, &[]),
            &json!(at(0).to_string()),
            &json!(at(10).to_string()),
            more,
        )
    };
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for (customers, entries, shared_keys, of_other) in [
            (
                vec![CUSTOMER_A],
                vec![entry_of(&shared, &[0, 2, 4])],
                &of_a,
                "0",
            ),
            (
                vec![CUSTOMER_A, CUSTOMER_B],
                every_entry.clone(),
                &every_key,
                "1",
            ),
        ] {
            let run = async |query: &str| {
                let res = schema
                    .execute_as_scoped_user(query, role, Some(customers.clone()))
                    .await;
                data(res, query)
            };
            let answer = run(&keys).await["detectionSessionKeys"].take();
            assert_eq!(answer["keys"], json!(entries), "{role:?} {customers:?}");
            let again = run(&keys_query(at(0), at(10), &[&a], &until(&answer))).await;
            assert_eq!(again["detectionSessionKeys"], answer);

            let page = run(&events(&shared, "")).await["detectionEventsBySession"].take();
            assert_eq!(&cursors(&page), shared_keys, "{role:?} {customers:?}");
            assert_eq!(page["totalCount"], shared_keys.len().to_string());
            let page = run(&events(&other, "")).await["detectionEventsBySession"].take();
            assert_eq!(page["totalCount"], of_other, "{role:?} {customers:?}");

            // The first and the last page of two.
            let count = shared_keys.len();
            for (size, more, expected) in [
                ("first", "hasNextPage", &shared_keys[..2]),
                ("last", "hasPreviousPage", &shared_keys[count - 2..]),
            ] {
                let query = events(&shared, &format!(", {size}: 2"));
                let page = run(&query).await["detectionEventsBySession"].take();
                assert_eq!(cursors(&page), expected, "{size}");
                assert_eq!(page["pageInfo"][more], true, "{size}");
                assert_eq!(page["totalCount"], count.to_string(), "{size}");
            }
        }
        // The customer the sensor had before does not have it any more.
        for query in [&keys, &events(&shared, "")] {
            let res = schema
                .execute_as_scoped_user(query, role, Some(vec![CUSTOMER_B]))
                .await;
            assert_eq!(res.errors.len(), 1, "{role:?}: {query}");
            assert_eq!(res.errors[0].message, "Forbidden", "{role:?}: {query}");
        }
    }

    let answer = session_keys(&schema, at(0), at(10), &[&a], "").await;
    assert_eq!(answer["keys"], json!(every_entry));
    assert_entries_return_their_events(&schema, &answer, 0).await;
}

/// The id of an endpoint is the sensor of its events, so a caller may name
/// those of its customers. Their events are in no session.
#[tokio::test]
async fn a_scoped_caller_may_name_its_own_endpoints() {
    const OWN: &str = "00000000-0000-0000-0000-0000000000a1";
    const OTHER: &str = "00000000-0000-0000-0000-0000000000b1";

    let schema = schema().await;
    endpoint_customer_scope::enroll(&schema.store(), CUSTOMER_A, OWN);
    endpoint_customer_scope::enroll(&schema.store(), CUSTOMER_B, OTHER);
    for (endpoint, refused) in [(OWN, false), (OTHER, true)] {
        let query = keys_query(at(0), at(1), &[endpoint], "");
        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![CUSTOMER_A]))
            .await;
        if refused {
            assert_eq!(res.errors[0].message, "Forbidden");
        } else {
            assert_eq!(data(res, &query)["detectionSessionKeys"]["keys"], json!([]));
        }
    }
}

#[tokio::test]
async fn a_caller_without_a_role_is_refused() {
    let schema = schema().await;
    let session = entry("s", PORT, None, "1:x", &[]);
    let time = json!(at(0).to_string());
    for query in [
        keys_query(at(0), at(1), &[], ""),
        events_query(&session, &time, &time, ""),
    ] {
        let res = schema
            .schema
            .execute(async_graphql::Request::new(&query))
            .await;
        assert_eq!(res.data, async_graphql::Value::Null);
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    }
}

#[tokio::test]
async fn numbers_out_of_range_are_refused() {
    let schema = schema().await;
    let time = json!(at(0).to_string());
    let session = entry("s", PORT, None, "1:x", &[]);
    let mut bad_vlan = session.clone();
    bad_vlan["channelVlan"] = json!(65536);
    let mut queries = vec![events_query(&bad_vlan, &time, &time, "")];
    for seed in [-1, 65536] {
        let seed = format!(", communityIdSeed: {seed}");
        queries.push(keys_query(at(0), at(1), &[], &seed));
        queries.push(events_query(&session, &time, &time, &seed));
    }
    // A time no event can have.
    queries.push(keys_query(Timestamp::MIN, at(1), &[], ""));
    queries.push(keys_query(
        at(0),
        at(1),
        &[],
        &format!(r#", arrivedUntil: "{}""#, Timestamp::MAX),
    ));
    for query in queries {
        let res = schema.execute_as_system_admin(&query).await;
        assert_eq!(res.errors.len(), 1, "{query}: {:?}", res.errors);
    }
}

#[tokio::test]
async fn marked_session_sensors_are_refused_and_the_customers_other_sensor_stays_readable() {
    let schema = schema().await;
    let sensor = sensor_name(HOST_A);
    let ordinary = sensor_name("ordinary.example");
    insert_generator_node(&schema.store(), "ordinary.example", CUSTOMER_A);
    crate::graphql::run_test_support::mark_restored_sensor(&schema.store(), &sensor, None);
    let session = entry(&sensor, PORT, None, &id_of(1000, 0), &[at(0)]);
    let query = events_query(
        &session,
        &json!(at(0).to_string()),
        &json!(at(1).to_string()),
        "",
    );
    for customers in [vec![1], vec![2], vec![3], vec![1, 2, 3]] {
        let response = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(customers))
            .await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(response.errors[0].message, "Forbidden");
    }
    put_of(&schema, CUSTOMER_A, &[conn(at(0), &ordinary, 1000, None)]);
    let session = entry(&ordinary, PORT, None, &id_of(1000, 0), &[at(0)]);
    let query = events_query(
        &session,
        &json!(at(0).to_string()),
        &json!(at(1).to_string()),
        "",
    );
    let response = schema
        .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![CUSTOMER_A]))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap()["detectionEventsBySession"]["edges"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn restore_release_keeps_earlier_detections_readable_by_sensor_name_and_node() {
    let schema = schema().await;
    let sensor = sensor_name(HOST_A);
    let boundary = Timestamp::now();
    let before = boundary - jiff::SignedDuration::from_nanos(1);
    let after = boundary + jiff::SignedDuration::from_nanos(1);
    {
        let store = schema.store();
        store.record_restore(boundary, boundary).unwrap();
    }
    put_of(
        &schema,
        CUSTOMER_A,
        &[
            conn(before, &sensor, 1000, None),
            conn(boundary, &sensor, 1000, None),
            conn(after, &sensor, 1000, None),
        ],
    );
    {
        let store = schema.store();
        for confirmation in store.sensor_confirmations().unwrap() {
            store
                .answer_sensor(
                    &confirmation.sensor,
                    if confirmation.sensor == sensor {
                        review_database::SensorAnswer::Moved(Some(
                            review_database::timestamp::to_i64_nanos(boundary).unwrap(),
                        ))
                    } else {
                        review_database::SensorAnswer::Correct
                    },
                )
                .unwrap();
        }
        store.release_confirmation_mode().unwrap();
    }
    let node = schema
        .store()
        .node_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| {
            node.profile
                .as_ref()
                .is_some_and(|profile| profile.hostname == HOST_A)
        })
        .unwrap();
    for filter in [
        format!("sensorNames:[{sensor:?}]"),
        format!("sensors:[\"{}\"]", node.id),
    ] {
        let query =
            format!("{{eventList(filter:{{{filter}}},first:10){{edges{{node{{time}}}}}}}} ");
        for customer in [CUSTOMER_A, CUSTOMER_B, 3] {
            let response = schema
                .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![customer]))
                .await;
            if customer == CUSTOMER_A {
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                assert_eq!(
                    response.data.into_json().unwrap()["eventList"]["edges"],
                    json!([{ "node": {"time":before.to_string()} }])
                );
            } else {
                assert_eq!(response.errors.len(), 1);
            }
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Keep the complete ownership regression together.
async fn restored_sensor_detections_follow_history_before_and_after_assignment() {
    for explicit in [false, true] {
        for destination_exists in [false, true] {
            let schema = if destination_exists {
                schema().await
            } else {
                let schema = TestSchema::new().await;
                insert_generator_node(&schema.store(), HOST_A, CUSTOMER_A);
                schema
            };
            let sensor = sensor_name(HOST_A);
            let boundary = Timestamp::now();
            let before = boundary - jiff::SignedDuration::from_nanos(1);
            schema.store().record_restore(boundary, boundary).unwrap();
            put_of(
                &schema,
                CUSTOMER_A,
                &[
                    conn(before, &sensor, 1000, None),
                    conn(boundary, &sensor, 1000, None),
                    conn(
                        boundary + jiff::SignedDuration::from_nanos(1),
                        &sensor,
                        1000,
                        None,
                    ),
                ],
            );
            {
                let store = schema.store();
                for row in store.sensor_confirmations().unwrap() {
                    store
                        .answer_sensor(
                            &row.sensor,
                            if row.sensor == sensor {
                                review_database::SensorAnswer::Moved(explicit.then_some(
                                    review_database::timestamp::to_i64_nanos(boundary).unwrap(),
                                ))
                            } else {
                                review_database::SensorAnswer::Correct
                            },
                        )
                        .unwrap();
                }
                store.release_confirmation_mode().unwrap();
            }
            let node_id = schema
                .store()
                .node_map()
                .iter(Direction::Forward, None)
                .map(Result::unwrap)
                .find(|node| node.profile.as_ref().is_some_and(|p| p.hostname == HOST_A))
                .unwrap()
                .id;
            let mut after = None;
            for stage in 0..4 {
                if stage > 0 {
                    let store = schema.store();
                    let (node, _, _) = store.node_map().get_by_id(node_id).unwrap().unwrap();
                    let old = review_database::NodeUpdate::from(node.clone());
                    let mut new = review_database::NodeUpdate::from(node);
                    match stage {
                        1 => new.profile.as_mut().unwrap().description = "changed".into(),
                        2 => new.name = Some("renamed".into()),
                        3 => new.profile.as_mut().unwrap().customer_id = CUSTOMER_B,
                        _ => unreachable!(),
                    }
                    store.node_map().update(node_id, &old, &new).unwrap();
                    if stage == 3 {
                        let since = store
                            .sensor_customers_map()
                            .parts(CUSTOMER_B, &sensor, 0..i64::MAX)
                            .unwrap()
                            .parts[0]
                            .start;
                        after =
                            Some(review_database::timestamp::from_i64_nanos(since + 1).unwrap());
                    }
                }
                if stage == 3 {
                    put_of(
                        &schema,
                        CUSTOMER_B,
                        &[conn(after.unwrap(), &sensor, 1000, None)],
                    );
                }
                for customer in [CUSTOMER_A, CUSTOMER_B, 3] {
                    let response = schema
                        .execute_as_scoped_user(
                            "{eventList(filter:{},first:10){edges{node{time}}}}",
                            Role::SecurityMonitor,
                            Some(vec![customer]),
                        )
                        .await;
                    let expected = match customer {
                        CUSTOMER_A => json!([{ "node": {"time":before.to_string()} }]),
                        CUSTOMER_B if stage == 3 => {
                            json!([{ "node": {"time":after.unwrap().to_string()} }])
                        }
                        _ => json!([]),
                    };
                    assert!(response.errors.is_empty(), "{:?}", response.errors);
                    assert_eq!(
                        response.data.into_json().unwrap()["eventList"]["edges"],
                        expected
                    );
                    let session = entry(&sensor, PORT, None, &id_of(1000, 0), &[]);
                    let end = after.unwrap_or(boundary) + jiff::SignedDuration::from_nanos(1);
                    let query = events_query(
                        &session,
                        &json!(before.to_string()),
                        &json!(end.to_string()),
                        "",
                    );
                    let response = schema
                        .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![customer]))
                        .await;
                    if stage == 3 && customer == CUSTOMER_B {
                        assert!(response.errors.is_empty(), "{:?}", response.errors);
                        let data = response.data.into_json().unwrap();
                        let times: Vec<_> = data["detectionEventsBySession"]["edges"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|edge| edge["node"]["time"].clone())
                            .collect();
                        assert_eq!(times, [json!(after.unwrap().to_string())]);
                    } else {
                        assert_eq!(response.errors.len(), 1);
                        assert_eq!(response.errors[0].message, "Forbidden");
                    }
                }
            }
        }
    }
}
