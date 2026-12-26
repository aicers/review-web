use std::path::Path;

use serde_json::{Value as Json, json};

use super::*;
use crate::graphql::{
    customer_access::customer_sensor_names,
    rfc3339,
    run_test_support::{insert_sensor_node, move_sensor_in_store},
};

const A: u32 = 1;
const B: u32 = 2;
const HOST: &str = "sensor.example.com";
const SENSOR: &str = "piglet.sensor.example.com";
/// A time long before the tests run.
const EARLY: &str = "2020-01-01T00:00:00Z";
/// A time long after the tests run.
const LATE: &str = "2100-01-01T00:00:00Z";

fn time(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn nanosecond() -> jiff::SignedDuration {
    jiff::SignedDuration::from_nanos(1)
}

/// Returns the window from `start` to `end`, read as a definition's is.
fn window(start: &str, end: &str) -> ReadTime {
    ReadTime::Window {
        start: rfc3339::parse(start).unwrap(),
        end: LeapAwareTime::parse(end).unwrap(),
    }
}

fn open(dir: &Path) -> Store {
    let [data, backup] = ["data", "backup"].map(|name| dir.join(name));
    for dir in [&data, &backup] {
        std::fs::create_dir_all(dir).unwrap();
    }
    Store::new(&data, &backup, None).unwrap()
}

/// Moves [`SENSOR`] to `customer_id`, and returns the time of the move.
fn move_sensor(store: &Store, customer_id: u32) -> Timestamp {
    move_sensor_in_store(store, SENSOR, customer_id)
}

fn check(store: &Store, customer_id: u32, time: ReadTime) -> Result<()> {
    let sensors = customer_sensor_names(store, customer_id).unwrap();
    check_source_times(store, customer_id, &[SENSOR.to_string()], &sensors, time)
}

/// Returns the `earliestStart` of the refusal of [`SENSOR`] in `time`.
fn refused(store: &Store, customer_id: u32, time: ReadTime) -> Json {
    let error = check(store, customer_id, time).unwrap_err();
    let extensions = serde_json::to_value(error.extensions.unwrap()).unwrap();
    assert_eq!(extensions["code"], "SOURCE_OF_ANOTHER_CUSTOMER");
    assert_eq!(extensions["field"], "sources[0]");
    assert_eq!(extensions["value"], SENSOR);
    assert_eq!(extensions["sources"][0]["source"], SENSOR);
    extensions["sources"][0]["earliestStart"].clone()
}

#[test]
fn time_before_the_registration_is_open_to_the_first_customer_only() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let before = Timestamp::now();
    insert_sensor_node(&store, A, HOST);
    let early = window(EARLY, "2020-01-08T00:00:00Z");
    check(&store, A, early).unwrap();
    check(&store, A, window(EARLY, LATE)).unwrap();
    check(&store, A, ReadTime::From(time(EARLY))).unwrap();

    let moved = move_sensor(&store, B);
    assert_eq!(refused(&store, B, early), Json::Null);
    assert_eq!(
        refused(&store, B, window(EARLY, &before.to_string())),
        Json::Null
    );
    assert_eq!(
        refused(&store, B, window(EARLY, LATE)),
        json!(moved.to_string())
    );
    assert_eq!(
        refused(&store, B, ReadTime::From(time(EARLY))),
        json!(moved.to_string())
    );

    // The first customer keeps that time when it gets the sensor back.
    let returned = move_sensor(&store, A);
    check(&store, A, early).unwrap();
    assert_eq!(
        refused(&store, A, ReadTime::From(time(EARLY))),
        json!(returned.to_string())
    );

    // A customer whose data was deleted is still not the later one.
    move_sensor(&store, B);
    store.sensor_customers_map().forget_customer(A).unwrap();
    assert_eq!(refused(&store, B, early), Json::Null);
}

#[test]
fn a_sensor_from_before_the_history_is_open_until_it_moves() {
    let dir = tempfile::tempdir().unwrap();
    insert_sensor_node(&open(dir.path()), A, HOST);
    {
        let path = dir.path().join("data").join("states.db");
        let options = rocksdb::Options::default();
        // Every column family of an existing database has to be opened.
        let families = rocksdb::DB::list_cf(&options, &path).unwrap();
        let db: rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded> =
            rocksdb::OptimisticTransactionDB::open_cf(&options, &path, families).unwrap();
        let history = db.cf_handle("sensor_customers").unwrap();
        assert!(db.get_cf(history, SENSOR).unwrap().is_some());
        db.delete_cf(history, SENSOR).unwrap();
    }
    let store = open(dir.path());
    check(&store, A, window(EARLY, LATE)).unwrap();
    check(&store, A, ReadTime::From(time(EARLY))).unwrap();

    let moved = move_sensor(&store, B);
    assert_eq!(
        refused(&store, B, window(EARLY, "2020-01-08T00:00:00Z")),
        Json::Null
    );
    assert_eq!(
        refused(&store, B, window(EARLY, LATE)),
        json!(moved.to_string())
    );
    check(&store, B, window(&moved.to_string(), LATE)).unwrap();
    check(&store, B, ReadTime::From(moved)).unwrap();
}

#[test]
fn a_sensor_whose_history_gives_it_to_nobody_now_has_no_earliest_start() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    insert_sensor_node(&store, A, HOST);
    store.sensor_customers_map().forget_customer(A).unwrap();
    for time in [window(EARLY, LATE), ReadTime::From(time(LATE))] {
        assert_eq!(refused(&store, A, time), Json::Null);
    }
}

#[test]
fn a_source_that_is_not_a_network_sensor_is_not_checked() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let sources = ["reproduce.logs.example.com".to_string()];
    check_source_times(&store, A, &sources, &HashSet::new(), window(EARLY, LATE)).unwrap();
}

fn unreadable(start: Option<&str>, end: Option<&str>) -> UnreadableTime {
    UnreadableTime {
        start: start.map(time),
        end: end.map(time),
    }
}

#[test]
fn a_window_includes_both_its_ends_to_the_nanosecond() {
    let (start, end) = ("2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z");
    let absence = unreadable(Some(start), Some(end));
    let times = [absence];
    let before = |text: &str| (time(text) - nanosecond()).to_string();
    for (from, to, included) in [
        (EARLY.to_string(), before(start), false),
        (EARLY.to_string(), start.to_string(), true),
        (before(end), LATE.to_string(), true),
        (end.to_string(), LATE.to_string(), false),
        // The same time with another offset.
        (
            "2026-03-02T09:00:00+09:00".to_string(),
            LATE.to_string(),
            false,
        ),
    ] {
        assert_eq!(
            window(&from, &to).last_included(&times),
            included.then_some(absence),
            "{from} to {to}"
        );
    }
}

#[test]
fn the_last_time_that_begins_in_the_window_decides() {
    let first = unreadable(Some("2026-03-01T00:00:00Z"), Some("2026-03-02T00:00:00Z"));
    let second = unreadable(Some("2026-03-05T00:00:00Z"), Some("2026-03-06T00:00:00Z"));
    let times = [first, second];
    for (from, to, expected) in [
        (EARLY, "2026-03-04T00:00:00Z", Some(first)),
        (EARLY, "2026-03-05T12:00:00Z", Some(second)),
        (EARLY, LATE, Some(second)),
        ("2026-03-02T00:00:00Z", "2026-03-04T00:00:00Z", None),
    ] {
        assert_eq!(
            window(from, to).last_included(&times),
            expected,
            "{from} to {to}"
        );
    }
    assert_eq!(
        ReadTime::From(time(EARLY)).last_included(&times),
        Some(second)
    );
}

#[test]
fn a_leap_second_starts_a_window_as_the_second_before_it_and_ends_it_after_that() {
    let end = "2016-12-31T23:59:59.7Z";
    let times = [unreadable(None, Some(end))];
    assert!(
        window("2016-12-31T23:59:60.5Z", LATE)
            .last_included(&times)
            .is_some()
    );
    assert!(
        window("2016-12-31T23:59:60.8Z", LATE)
            .last_included(&times)
            .is_none()
    );

    let leap = window(EARLY, "2016-12-31T23:59:60.5Z");
    assert!(leap.can_start_at(time(end)));
    assert!(leap.reaches(time(end)));
    assert!(!leap.reaches(time("2017-01-01T00:00:00Z")));
}

#[test]
fn a_start_must_be_before_the_end_of_the_window() {
    let window = window(EARLY, "2026-03-01T00:00:00Z");
    assert!(!window.can_start_at(time("2026-03-01T00:00:00Z")));
    assert!(window.can_start_at(time("2026-03-01T00:00:00Z") - nanosecond()));
    assert!(ReadTime::From(time(EARLY)).can_start_at(time(LATE)));
}

#[test]
fn the_message_says_what_can_be_done_and_not_whose_the_time_was() {
    let refused = [
        ("s", Some(time("2026-03-01T00:00:00.000000001Z"))),
        ("t", None),
    ];
    assert_eq!(
        window(EARLY, LATE).message(&refused),
        "the training window includes time whose records of these sources the customer may not \
         read: \"s\" (window_start must be 2026-03-01T00:00:00.000000001Z or later), \"t\" (no \
         window_start is possible with this window_end)"
    );
    assert_eq!(
        ReadTime::From(time(EARLY)).message(&refused),
        "the detector reads time whose records of these sources the customer may not read: \
         \"s\" (start must be 2026-03-01T00:00:00.000000001Z or later), \"t\" (no start is \
         possible)"
    );
}
