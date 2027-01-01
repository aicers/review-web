use review_protocol::types::{
    PacketAvailability, PacketChannel, PacketChannelCoverage, PacketCoverage,
    PacketExtractionResult, PacketHold, PacketJob, PacketJobFailure, PacketJobStatus, PacketLosses,
    PacketQueueReason, PacketSegment, PacketSegmentState, PacketTimeRange as NanosRange,
    UnlistedPacketHold,
};

use super::*;

const NEW: &str = "piglet.new.example.com";
/// The beginning of time in a history.
const ALWAYS: i64 = i64::MIN;

/// How a sensor answers when it is asked for its status.
#[derive(Clone)]
pub(super) enum StatusAnswer {
    Status(PacketStorageStatus),
    Fail(fn() -> PacketStorageFailure),
    /// Never answers.
    Silent,
}

impl Fixture {
    /// Returns a fixture whose sensors answer with a status that tells them
    /// apart.
    async fn answering(prepare: impl FnOnce(&Path)) -> Self {
        let test = Self::prepared(prepare).await;
        for (held_bytes, sensor) in (1..).zip([A, B, C, D]) {
            test.sends(sensor, status(held_bytes));
        }
        test
    }

    fn on_status(&self, sensor: &str, answer: StatusAnswer) {
        let mut statuses = self.manager.statuses.lock().unwrap();
        statuses.insert(sensor.to_string(), answer);
    }

    fn sends(&self, sensor: &str, status: PacketStorageStatus) {
        self.on_status(sensor, StatusAnswer::Status(status));
    }

    async fn statuses(&self, customer_id: u32, sensors: &[&str]) -> Value {
        data(self.admin(&query(customer_id, sensors)).await)["packetStorageStatuses"].take()
    }

    /// Returns the status of one sensor, which must not fail.
    async fn status(&self, customer_id: u32, sensor: &str) -> Value {
        let mut answer = self.statuses(customer_id, &[sensor]).await;
        assert_eq!(answer.as_array().unwrap().len(), 1);
        assert_eq!(answer[0]["sensor"], sensor);
        assert_eq!(answer[0]["failure"], Value::Null);
        answer[0]["status"].take()
    }
}

fn query(customer_id: u32, sensors: &[&str]) -> String {
    format!(
        r#"{{ packetStorageStatuses(customerId: "{customer_id}", sensors: {}) {{
            sensor
            status {{
                availability {{
                    start end stopped coverage channels {{ inputPort channelVlan coverage }}
                }}
                diskTotalBytes diskUsedBytes heldBytes holdLimitBytes
                unlistedHolds {{ id start end releasedAfterSeconds }}
                extractions {{ id state }}
            }}
            failure {{ reason message }}
        }} }}"#,
        json!(sensors)
    )
}

/// Returns a status without any segment, hold or extraction.
fn status(held_bytes: u64) -> PacketStorageStatus {
    PacketStorageStatus {
        availability: PacketAvailability::default(),
        total_bytes: u64::MAX,
        used_bytes: (1 << 53) + 1,
        held_bytes,
        held_limit_bytes: u64::MAX - 1,
        unlisted_holds: Vec::new(),
        unfinished_jobs: Vec::new(),
    }
}

/// Returns the entry of `sensor` in the answer when it sent [`status`].
fn entry(sensor: &str, held_bytes: u64) -> Value {
    json!({
        "sensor": sensor,
        "status": {
            "availability": [],
            "diskTotalBytes": "18446744073709551615",
            "diskUsedBytes": "9007199254740993",
            "heldBytes": held_bytes.to_string(),
            "holdLimitBytes": "18446744073709551614",
            "unlistedHolds": [],
            "extractions": [],
        },
        "failure": null,
    })
}

fn failed(sensor: &str, reason: &str, message: Option<&str>) -> Value {
    json!({
        "sensor": sensor,
        "status": null,
        "failure": { "reason": reason, "message": message },
    })
}

fn not_in_storage_customer(sensor: &str) -> Value {
    json!({ "code": "PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER", "sensor": sensor })
}

fn asked(sensors: &[&str]) -> Vec<Call> {
    sensors
        .iter()
        .map(|sensor| Call::Status((*sensor).to_string()))
        .collect()
}

fn nanos(time: jiff::Timestamp) -> i64 {
    i64::try_from(time.as_nanosecond()).unwrap()
}

fn between(start: i64, end: i64) -> NanosRange {
    NanosRange { start, end }
}

fn text(nanos: i64) -> String {
    crate::graphql::packet_hold::from_nanos(nanos).to_string()
}

fn hours_ago(hours: i64) -> i64 {
    nanos(jiff::Timestamp::now() - jiff::SignedDuration::from_hours(hours))
}

fn stored(range: NanosRange) -> PacketSegment {
    PacketSegment {
        range,
        state: PacketSegmentState::Stored {
            other_channels: PacketCoverage::ParsedOnly,
            channels: vec![channel("p0", Some(7), PacketCoverage::AllFrames)],
        },
    }
}

fn stopped(range: NanosRange) -> PacketSegment {
    PacketSegment {
        range,
        state: PacketSegmentState::Stopped,
    }
}

fn channel(port: &str, vlan: Option<u16>, coverage: PacketCoverage) -> PacketChannelCoverage {
    PacketChannelCoverage {
        channel: PacketChannel {
            input_port: port.to_string(),
            channel_vlan: vlan,
        },
        coverage,
    }
}

/// Returns how a segment made by [`stored`] is answered.
fn stored_json(start: i64, end: i64) -> Value {
    json!({
        "start": text(start),
        "end": text(end),
        "stopped": false,
        "coverage": "PARSED_ONLY",
        "channels": [{ "inputPort": "p0", "channelVlan": 7, "coverage": "ALL" }],
    })
}

/// Returns how a segment made by [`stopped`] is answered.
fn stopped_json(start: i64, end: i64) -> Value {
    json!({
        "start": text(start),
        "end": text(end),
        "stopped": true,
        "coverage": null,
        "channels": [],
    })
}

fn unlisted(id: u128, range: NanosRange, remaining_seconds: u64) -> UnlistedPacketHold {
    UnlistedPacketHold {
        hold: PacketHold {
            id: Uuid::from_u128(id),
            range,
        },
        remaining_seconds,
    }
}

/// Returns the IDs of the unlisted holds in `status`.
fn unlisted_ids(status: &Value) -> Vec<u128> {
    let holds = status["unlistedHolds"].as_array().unwrap();
    holds
        .iter()
        .map(|hold| hold["id"].as_str().unwrap().parse::<Uuid>().unwrap())
        .map(|id| id.as_u128())
        .collect()
}

fn job(id: u128, status: PacketJobStatus) -> PacketJob {
    PacketJob {
        id: Uuid::from_u128(id),
        status,
    }
}

fn result() -> PacketExtractionResult {
    PacketExtractionResult {
        packets: 0,
        first_packet_time: None,
        last_packet_time: None,
        file: None,
        availability: PacketAvailability::default(),
        losses: PacketLosses {
            not_stored: 0,
            not_received: 0,
            stopped: 0,
        },
        truncated_at: None,
    }
}

/// Returns a status with one queued extraction.
fn with_job() -> PacketStorageStatus {
    PacketStorageStatus {
        unfinished_jobs: vec![job(
            1,
            PacketJobStatus::Queued(PacketQueueReason::DiskSpace),
        )],
        ..status(0)
    }
}

// One status with every kind of value, and the whole answer to it.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn a_full_status_is_returned_as_the_sensor_sent_it() {
    let test = Fixture::answering(|_| ()).await;
    let [t0, t1, t2, t3, t4] = [
        "2026-01-02T03:00:00.000000001Z",
        "2026-01-02T03:10:00.123456789Z",
        "2026-01-02T03:20:00Z",
        "2026-01-02T03:30:00.999999999Z",
        "2026-01-02T03:40:00.000000004Z",
    ]
    .map(|text| nanos(time(text)));
    let segment = |start, end, other_channels, channels| PacketSegment {
        range: between(start, end),
        state: PacketSegmentState::Stored {
            other_channels,
            channels,
        },
    };
    test.sends(
        A,
        PacketStorageStatus {
            availability: PacketAvailability {
                segments: vec![
                    segment(
                        t0,
                        t1,
                        PacketCoverage::AllFrames,
                        vec![
                            channel("0000:3b:00.0", None, PacketCoverage::Nothing),
                            channel("0000:3b:00.0", Some(4094), PacketCoverage::ParsedOnly),
                            channel("0000:3b:00.1", Some(0), PacketCoverage::AllFrames),
                        ],
                    ),
                    stopped(between(t1, t2)),
                    segment(t2, t3, PacketCoverage::ParsedOnly, Vec::new()),
                    // After a gap.
                    segment(t3 + 1, t4, PacketCoverage::Nothing, Vec::new()),
                ],
            },
            total_bytes: (1 << 53) + 1,
            used_bytes: (1 << 53) + 3,
            held_bytes: (1 << 53) + 5,
            held_limit_bytes: u64::MAX,
            unlisted_holds: vec![
                unlisted(8, between(t0, t1), 86_400),
                unlisted(9, between(t0 - 5, t4), 0),
            ],
            unfinished_jobs: vec![
                job(1, PacketJobStatus::Queued(PacketQueueReason::AnotherJob)),
                job(
                    2,
                    PacketJobStatus::Scanning {
                        scanned_bytes: 1,
                        packets: 2,
                        packet_bytes: 3,
                    },
                ),
                job(3, PacketJobStatus::FileReady(result())),
                job(
                    4,
                    PacketJobStatus::Uploading {
                        result: result(),
                        remaining_parts: vec![1],
                        needs_urls: true,
                    },
                ),
                // A sensor does not send these, and they are not unfinished.
                job(5, PacketJobStatus::Unknown),
                job(6, PacketJobStatus::Finished(result())),
                job(7, PacketJobStatus::Failed(PacketJobFailure::DeadlinePassed)),
            ],
        },
    );
    assert_eq!(
        test.status(1, A).await,
        json!({
            "availability": [
                {
                    "start": "2026-01-02T03:00:00.000000001Z",
                    "end": "2026-01-02T03:10:00.123456789Z",
                    "stopped": false,
                    "coverage": "ALL",
                    "channels": [
                        { "inputPort": "0000:3b:00.0", "channelVlan": null, "coverage": "NONE" },
                        {
                            "inputPort": "0000:3b:00.0",
                            "channelVlan": 4094,
                            "coverage": "PARSED_ONLY",
                        },
                        { "inputPort": "0000:3b:00.1", "channelVlan": 0, "coverage": "ALL" },
                    ],
                },
                stopped_json(t1, t2),
                {
                    "start": "2026-01-02T03:20:00Z",
                    "end": "2026-01-02T03:30:00.999999999Z",
                    "stopped": false,
                    "coverage": "PARSED_ONLY",
                    "channels": [],
                },
                {
                    "start": "2026-01-02T03:30:01Z",
                    "end": "2026-01-02T03:40:00.000000004Z",
                    "stopped": false,
                    "coverage": "NONE",
                    "channels": [],
                },
            ],
            "diskTotalBytes": "9007199254740993",
            "diskUsedBytes": "9007199254740995",
            "heldBytes": "9007199254740997",
            "holdLimitBytes": "18446744073709551615",
            "unlistedHolds": [
                {
                    "id": Uuid::from_u128(8).to_string(),
                    "start": "2026-01-02T03:00:00.000000001Z",
                    "end": "2026-01-02T03:10:00.123456789Z",
                    "releasedAfterSeconds": 86400,
                },
                {
                    "id": Uuid::from_u128(9).to_string(),
                    "start": "2026-01-02T02:59:59.999999996Z",
                    "end": "2026-01-02T03:40:00.000000004Z",
                    "releasedAfterSeconds": 0,
                },
            ],
            "extractions": [
                { "id": Uuid::from_u128(1).to_string(), "state": "QUEUED" },
                { "id": Uuid::from_u128(2).to_string(), "state": "SCANNING" },
                { "id": Uuid::from_u128(3).to_string(), "state": "FILE_READY" },
                { "id": Uuid::from_u128(4).to_string(), "state": "UPLOADING" },
            ],
        })
    );
}

#[tokio::test]
async fn each_sensor_is_asked_and_returned_once_in_the_order_given() {
    let test = Fixture::answering(|_| ()).await;
    assert_eq!(
        test.statuses(1, &[D, A, D, B, A]).await,
        json!([entry(D, 4), entry(A, 1), entry(B, 2)])
    );
    assert_eq!(test.manager.calls(), asked(&[D, A, B]));

    assert_eq!(test.statuses(1, &[]).await, json!([]));
    assert_eq!(test.manager.calls(), []);
}

#[tokio::test(start_paused = true)]
async fn a_sensor_that_fails_has_its_reason_and_the_others_their_status() {
    let test = Fixture::answering(|_| ()).await;
    let cases: [(StatusAnswer, &str, Option<&str>); 5] = [
        (
            StatusAnswer::Fail(|| PacketStorageFailure::NotConnected),
            "NOT_CONNECTED",
            None,
        ),
        (
            StatusAnswer::Fail(|| PacketStorageFailure::NoAnswer),
            "NO_ANSWER",
            None,
        ),
        (StatusAnswer::Silent, "NO_ANSWER", None),
        (
            StatusAnswer::Fail(|| PacketStorageFailure::Unsupported),
            "UNSUPPORTED",
            None,
        ),
        (
            StatusAnswer::Fail(|| {
                anyhow::anyhow!("reset")
                    .context("reading the answer")
                    .into()
            }),
            "ERROR",
            Some("reading the answer: reset"),
        ),
    ];
    for (answer, reason, message) in cases {
        test.on_status(B, answer);
        assert_eq!(
            test.statuses(1, &[A, B, D]).await,
            json!([entry(A, 1), failed(B, reason, message), entry(D, 4)])
        );
    }
}

#[tokio::test(start_paused = true)]
async fn several_sensors_that_never_answer_take_no_longer_than_one() {
    let test = Fixture::answering(|_| ()).await;
    for silent in [&[B][..], &[A, B, D]] {
        for sensor in silent {
            test.on_status(sensor, StatusAnswer::Silent);
        }
        let started = Instant::now();
        let answer = test.statuses(1, &[A, B, D]).await;
        assert!(
            (ANSWER_TIMEOUT..ANSWER_TIMEOUT + Duration::from_secs(1)).contains(&started.elapsed()),
            "{:?}",
            started.elapsed()
        );
        for (entry, sensor) in answer.as_array().unwrap().iter().zip([A, B, D]) {
            if silent.contains(&sensor) {
                assert_eq!(*entry, failed(sensor, "NO_ANSWER", None));
            } else {
                assert_eq!(entry["failure"], Value::Null);
            }
        }
    }
}

#[tokio::test]
async fn a_hold_timer_that_does_not_fit_fails_only_its_sensor() {
    let test = Fixture::answering(|data_dir| {
        put_history(data_dir, A, &[(ALWAYS, Some(2)), (1000, Some(1))]);
    })
    .await;
    let largest = u64::from(i32::MAX.unsigned_abs());
    let sends = |id, range, remaining_seconds| {
        test.sends(
            A,
            PacketStorageStatus {
                unlisted_holds: vec![unlisted(id, range, remaining_seconds)],
                ..status(1)
            },
        );
    };
    for seconds in [largest + 1, u64::MAX] {
        sends(1, between(1000, 2000), seconds);
        let message = format!(
            "the sensor releases the unlisted hold {} after {seconds} seconds, which is more \
             than can be returned: {}",
            Uuid::from_u128(1),
            i32::try_from(seconds).unwrap_err()
        );
        assert_eq!(
            test.statuses(1, &[A, B]).await,
            json!([failed(A, "ERROR", Some(&message)), entry(B, 2)])
        );

        // Nothing tells of a hold that is left out.
        sends(2, between(500, 1000), seconds);
        assert_eq!(
            test.statuses(1, &[A, B]).await,
            json!([entry(A, 1), entry(B, 2)])
        );
    }

    sends(1, between(1000, 2000), largest);
    let status = test.status(1, A).await;
    assert_eq!(status["unlistedHolds"][0]["releasedAfterSeconds"], i32::MAX);
}

/// An implementation of `AgentManager` written before it had the method for
/// the status has only its default.
#[tokio::test]
async fn a_manager_without_support_fails_for_each_sensor() {
    let (schema, _) = schema_with(Arc::new(MockAgentManager {})).await;
    let answer = data(schema.execute_as_system_admin(&query(1, &[B, A])).await);
    assert_eq!(
        answer["packetStorageStatuses"],
        json!([
            failed(B, "UNSUPPORTED", None),
            failed(A, "UNSUPPORTED", None),
        ])
    );
}

#[tokio::test]
async fn a_sensor_that_is_not_the_customers_refuses_the_whole_query() {
    let test = Fixture::answering(|_| ()).await;
    put_node(&test.schema.store(), "draft", None, Some(1));
    put_node(&test.schema.store(), "moving", Some(2), Some(1));
    for sensor in [
        C,
        "piglet.none.example.com",
        "piglet.draft.example.com",
        "piglet.moving.example.com",
        "a.example.com",
        "piglet.",
        "",
    ] {
        for sensors in [&[A, sensor, B][..], &[sensor]] {
            let res = test.admin(&query(1, sensors)).await;
            assert_eq!(refusal(&res), not_in_storage_customer(sensor));
            assert_eq!(res.data, async_graphql::Value::Null);
        }
    }
    // Also a customer that had the sensor until now.
    test.move_a(2);
    let res = test.admin(&query(1, &[A])).await;
    assert_eq!(refusal(&res), not_in_storage_customer(A));

    let res = test.admin(&query(1, &[B]).replace("\"1\"", "\"x\"")).await;
    assert_message(&res, "invalid customer ID");
    assert_eq!(test.manager.calls(), []);
}

#[tokio::test]
async fn all_four_roles_read_the_status_of_their_own_customers() {
    let test = Fixture::answering(|_| ()).await;
    for (role, scope) in [
        (Role::SystemAdministrator, None),
        (Role::SecurityAdministrator, Some(vec![1])),
        (Role::SecurityManager, Some(vec![1])),
        (Role::SecurityMonitor, Some(vec![1])),
    ] {
        let run = async |query: String| {
            test.schema
                .execute_as_scoped_user(&query, role, scope.clone())
                .await
        };
        assert_eq!(
            data(run(query(1, &[A])).await)["packetStorageStatuses"],
            json!([entry(A, 1)])
        );
        assert_eq!(test.manager.calls(), asked(&[A]));

        // Another customer, and a sensor of one or of nobody.
        let others = [query(2, &[C]), query(2, &[])];
        let unknown = "piglet.none.example.com";
        if scope.is_some() {
            for query in others
                .into_iter()
                .chain([C, unknown].map(|sensor| query(1, &[A, sensor])))
            {
                assert_message(&run(query).await, "Forbidden");
            }
            // A sensor name of nobody on a host the caller may access.
            assert_eq!(
                refusal(&run(query(1, &["a.example.com"])).await),
                not_in_storage_customer("a.example.com")
            );
            assert_eq!(test.manager.calls(), []);
        } else {
            for query in others {
                data(run(query).await);
            }
            assert_eq!(test.manager.calls(), asked(&[C]));
        }
    }

    // A caller of both customers.
    let run = async |query: String| {
        test.schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![1, 2]))
            .await
    };
    assert_eq!(
        refusal(&run(query(1, &[A, C])).await),
        not_in_storage_customer(C)
    );
    assert_eq!(test.manager.calls(), []);
    data(run(query(2, &[C])).await);
}

#[tokio::test]
async fn an_unfinished_deletion_of_the_customer_refuses_the_query() {
    let test = Fixture::answering(|_| ()).await;
    for put_job in [put_running_job, put_stopped_job] {
        put_job(&test.schema.store(), 1, &["a.example.com"]);
        for sensors in [&[A][..], &[C], &[]] {
            let res = test.admin(&query(1, sensors)).await;
            assert_locked(&res);
            assert_eq!(
                res.errors[0].message,
                "the data of customer 1 is being deleted; the packet storage status of its \
                 sensors cannot be read until the deletion completes"
            );
        }
        assert_eq!(test.manager.calls(), []);
        // The other customer is not being deleted.
        assert_eq!(test.statuses(2, &[C]).await, json!([entry(C, 3)]));
        test.manager.calls();
    }
    put_completed_job(&test.schema.store(), 1, &["a.example.com"]);
    assert_eq!(test.statuses(1, &[A]).await, json!([entry(A, 1)]));
}

#[tokio::test]
async fn what_changes_while_the_sensors_are_asked_refuses_the_query() {
    let test = Fixture::answering(|_| ()).await;
    let on_next_status = |hook: Box<dyn FnOnce(&Store) + Send>| {
        let store = Arc::clone(&test.schema.store);
        *test.manager.on_status.lock().unwrap() =
            Some(Box::new(move || hook(&store.read().unwrap())));
    };
    let node_a = test.node_a;
    on_next_status(Box::new(move |store| move_node(store, node_a, 2)));
    let res = test.admin(&query(1, &[A, B])).await;
    assert_eq!(refusal(&res), not_in_storage_customer(A));

    on_next_status(Box::new(|store| {
        put_running_job(store, 1, &["b.example.com"]);
    }));
    assert_locked(&test.admin(&query(1, &[B])).await);
}

#[tokio::test]
async fn a_sensor_that_moved_shows_each_customer_only_its_own_time() {
    let test = Fixture::answering(|_| ()).await;
    let moved = nanos(test.move_a(2));
    let hour = 3_600_000_000_000;
    let later = moved + hour;
    test.sends(
        A,
        PacketStorageStatus {
            availability: PacketAvailability {
                segments: vec![
                    stopped(between(moved - 3 * hour, moved - 2 * hour)),
                    stored(between(moved - 2 * hour, moved - hour)),
                    // Spans the move.
                    stored(between(moved - hour, moved + 5)),
                    stopped(between(moved + 5, later)),
                ],
            },
            unlisted_holds: vec![
                unlisted(1, between(moved - hour, moved), 5),
                unlisted(2, between(moved - 1, moved + 5), 5),
                unlisted(3, between(moved, moved + 5), 5),
            ],
            ..with_job()
        },
    );
    let status = test.status(2, A).await;
    assert_eq!(
        status["availability"],
        json!([
            stored_json(moved, moved + 5),
            stopped_json(moved + 5, later)
        ])
    );
    assert_eq!(unlisted_ids(&status), [3]);
    assert_eq!(status["extractions"], json!([]));
    // The sizes count everything on the disk.
    assert_eq!(status["diskUsedBytes"], "9007199254740993");
    let res = test.admin(&query(1, &[A])).await;
    assert_eq!(refusal(&res), not_in_storage_customer(A));

    // Back again, the first customer has its time before and after.
    let returned = nanos(test.move_a(1));
    let status = test.status(1, A).await;
    assert_eq!(
        status["availability"],
        json!([
            stopped_json(moved - 3 * hour, moved - 2 * hour),
            stored_json(moved - 2 * hour, moved - hour),
            stored_json(moved - hour, moved),
            // The sensor was stopped at the return.
            stopped_json(returned, later),
        ])
    );
    assert_eq!(unlisted_ids(&status), [1]);
    assert_eq!(status["extractions"], json!([]));
}

#[tokio::test]
async fn a_segment_is_cut_at_every_move_in_it() {
    let test = Fixture::answering(|data_dir| {
        put_history(
            data_dir,
            A,
            &[(ALWAYS, Some(1)), (1000, Some(2)), (2000, Some(1))],
        );
        // The customer that had it before was deleted.
        put_history(data_dir, B, &[(ALWAYS, None), (1000, Some(1))]);
    })
    .await;
    for (segment, json) in [
        (
            stored as fn(NanosRange) -> PacketSegment,
            stored_json as fn(i64, i64) -> Value,
        ),
        (stopped, stopped_json),
    ] {
        let sent = |ranges: &[(i64, i64)]| PacketStorageStatus {
            availability: PacketAvailability {
                segments: ranges
                    .iter()
                    .map(|(start, end)| segment(between(*start, *end)))
                    .collect(),
            },
            ..status(0)
        };
        for sensor in [A, B] {
            for (ranges, of_a, of_b) in [
                (
                    &[(500, 2500)][..],
                    json!([json(500, 1000), json(2000, 2500)]),
                    json!([json(1000, 2500)]),
                ),
                // Segments that end or start with a move, or lie between two.
                (
                    &[(500, 1000), (1000, 2000), (2000, 2001)],
                    json!([json(500, 1000), json(2000, 2001)]),
                    json!([json(1000, 2000), json(2000, 2001)]),
                ),
                (
                    &[(500, 1001), (1999, 2001)],
                    json!([json(500, 1000), json(2000, 2001)]),
                    json!([json(1000, 1001), json(1999, 2001)]),
                ),
            ] {
                test.sends(sensor, sent(ranges));
                let expected = if sensor == A { of_a } else { of_b };
                let status = test.status(1, sensor).await;
                assert_eq!(status["availability"], expected, "{sensor} {ranges:?}");
            }
        }
    }
    // A hold in the time of the other customer, or across it, is left out.
    test.sends(
        A,
        PacketStorageStatus {
            unlisted_holds: vec![
                unlisted(1, between(500, 1000), 1),
                unlisted(2, between(1000, 2000), 1),
                unlisted(3, between(500, 2500), 1),
                unlisted(4, between(2000, 2500), 1),
            ],
            ..with_job()
        },
    );
    let status = test.status(1, A).await;
    assert_eq!(unlisted_ids(&status), [1, 4]);
    // The moves are long ago.
    assert_eq!(status["extractions"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn extractions_are_listed_once_no_other_customer_had_the_sensor_for_a_day() {
    let job = json!([{ "id": Uuid::from_u128(1).to_string(), "state": "QUEUED" }]);
    let recent = hours_ago(23);
    let old = hours_ago(24);
    for (history, listed) in [
        (vec![(ALWAYS, Some(2)), (recent, Some(1))], false),
        (vec![(ALWAYS, Some(2)), (old, Some(1))], true),
        // The customer that had it before was deleted.
        (vec![(ALWAYS, None), (recent, Some(1))], false),
        // It was away for a moment.
        (
            vec![(ALWAYS, Some(1)), (recent, Some(2)), (recent + 1, Some(1))],
            false,
        ),
        (
            vec![(ALWAYS, Some(1)), (old - 1, Some(2)), (old, Some(1))],
            true,
        ),
        // Registered an hour ago, for this customer or for another one.
        (vec![(hours_ago(1), Some(1))], true),
        (
            vec![(hours_ago(2), Some(2)), (hours_ago(1), Some(1))],
            false,
        ),
    ] {
        let test = Fixture::answering(|data_dir| put_history(data_dir, A, &history)).await;
        test.sends(A, with_job());
        let expected = if listed { job.clone() } else { json!([]) };
        assert_eq!(
            test.status(1, A).await["extractions"],
            expected,
            "{history:?}"
        );
    }
}

#[tokio::test]
async fn time_before_the_registration_is_left_out() {
    let test = Fixture::answering(|_| ()).await;
    put_node(&test.schema.store(), "new", Some(1), None);
    let registered = {
        let store = test.schema.store();
        let owned = store
            .sensor_customers_map()
            .parts(1, NEW, 0..i64::MAX)
            .unwrap();
        owned.registered_since.unwrap()
    };
    let end = registered + 10;
    test.sends(
        NEW,
        PacketStorageStatus {
            availability: PacketAvailability {
                segments: vec![
                    stored(between(registered - 20, registered - 10)),
                    stopped(between(registered - 10, registered + 2)),
                    stored(between(registered + 2, end)),
                ],
            },
            unlisted_holds: vec![
                unlisted(1, between(registered - 1, end), 1),
                unlisted(2, between(registered, end), 1),
            ],
            ..with_job()
        },
    );
    let status = test.status(1, NEW).await;
    assert_eq!(
        status["availability"],
        json!([
            stopped_json(registered, registered + 2),
            stored_json(registered + 2, end),
        ])
    );
    assert_eq!(unlisted_ids(&status), [2]);
    // Those of the first day are listed.
    assert_eq!(status["extractions"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_marked_sensor_is_refused_before_asking_it_for_storage_status() {
    let test = Fixture::answering(|_| ()).await;
    crate::graphql::run_test_support::mark_restored_sensor(&test.schema.store(), A, None);
    let response = test.admin(&query(1, &[A])).await;
    assert_eq!(refusal(&response), not_in_storage_customer(A));
    assert_eq!(test.manager.calls(), []);
    assert_eq!(test.statuses(1, &[B]).await[0]["sensor"], B);
}

#[tokio::test]
async fn a_restored_sensor_exposes_no_packets_until_reassigned_and_only_the_new_owners_time() {
    for explicit in [false, true] {
        let test = Fixture::answering(|_| ()).await;
        let now = nanos(jiff::Timestamp::now());
        let moved = crate::graphql::run_test_support::mark_restored_sensor(
            &test.schema.store(),
            A,
            explicit.then_some(now),
        );
        test.sends(
            A,
            PacketStorageStatus {
                availability: PacketAvailability {
                    segments: vec![stored(between(moved - 100, moved + 3_600_000_000_000))],
                },
                unlisted_holds: vec![
                    unlisted(1, between(moved - 100, moved), 5),
                    unlisted(2, between(moved - 1, moved + 1), 5),
                    unlisted(3, between(moved, moved + 3_600_000_000_000), 5),
                ],
                ..with_job()
            },
        );
        for stage in 0..4 {
            if stage > 0 {
                let store = test.schema.store();
                let (node, _, _) = store.node_map().get_by_id(test.node_a).unwrap().unwrap();
                let old = NodeUpdate::from(node.clone());
                let mut new = NodeUpdate::from(node);
                match stage {
                    1 => new.profile.as_mut().unwrap().description = "changed".into(),
                    2 => new.name = Some("renamed".into()),
                    3 => new.profile.as_mut().unwrap().customer_id = 2,
                    _ => unreachable!(),
                }
                store.node_map().update(test.node_a, &old, &new).unwrap();
            }
            for customer in [1, 2, 3] {
                let response = test
                    .schema
                    .execute_as_scoped_user(
                        &query(customer, &[A]),
                        Role::SecurityMonitor,
                        Some(vec![customer]),
                    )
                    .await;
                if stage < 3 || customer != 2 {
                    if stage < 3 && customer == 1 {
                        assert_eq!(refusal(&response), not_in_storage_customer(A));
                    } else {
                        assert_message(&response, "Forbidden");
                    }
                    assert_eq!(test.manager.calls(), []);
                } else {
                    let answer = data(response)["packetStorageStatuses"][0]["status"].clone();
                    let since = test
                        .schema
                        .store()
                        .sensor_customers_map()
                        .parts(2, A, moved - 100..i64::MAX)
                        .unwrap()
                        .parts[0]
                        .start;
                    assert!(since >= moved);
                    assert_eq!(
                        answer["availability"],
                        json!([stored_json(since, moved + 3_600_000_000_000)])
                    );
                    assert!(unlisted_ids(&answer).iter().all(|id| *id == 3));
                    assert_eq!(answer["extractions"], json!([]));
                    assert_eq!(test.manager.calls(), asked(&[A]));
                }
            }
        }
    }
}
