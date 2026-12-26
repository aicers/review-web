//! The details of the time-series detection models of RFC 0050:
//! `WindowClusterNovelty`, `WindowClusterShift`, `TimeOfWeekDeviation` and
//! `TimeSeriesFirstSeen`, each with every field, and their selection by
//! `detectionModels`.

use review_protocol::types::{
    DayTotal, DeviatingSlot, DeviationBasis, DeviationHistory, TimeOfWeekDeviationDetail,
    TimeSeriesFirstSeenDetail, WindowClusterNoveltyDetail, WindowClusterShiftDetail,
};

use super::*;

/// Returns a header-less event of the series `0/10.0.0.1` at `second` with
/// `detail`.
fn event(second: i64, detail: Detail) -> DetectionEvent {
    let mut event = subject_event(
        at(second),
        None,
        PrimarySubject::Host {
            ip: "10.0.0.1".parse().unwrap(),
            role: ThreatRole::Target,
        },
        Vec::new(),
        detail,
    );
    event.raw_event_kind = RawEventKind::Tls;
    event
}

fn slot(second: i64, value: f64, centroid_value: f64) -> SlotDeviation {
    SlotDeviation {
        slot_start: at(second),
        value,
        centroid_value,
    }
}

fn novelty(second: i64, pcap_truncated: Option<u64>) -> Detail {
    Detail::WindowClusterNovelty(WindowClusterNoveltyDetail {
        time_series_id: "0/10.0.0.1".to_string(),
        window_start: at(second),
        nearest_cluster_id: u32::MAX,
        distance: 4.5,
        eps: 1.5,
        windows: u64::MAX,
        hosts: 3,
        top_slots: vec![slot(second + 300, 20.0, 2.5)],
        truncated_related_ips: 7,
        truncated: 1,
        pcap_truncated,
    })
}

fn shift(second: i64, current_cluster_id: Option<u32>, pcap_truncated: Option<u64>) -> Detail {
    Detail::WindowClusterShift(WindowClusterShiftDetail {
        time_series_id: "0/10.0.0.1".to_string(),
        window_start: at(second),
        usual_cluster_id: 5,
        usual_windows: 20,
        history_windows: u32::MAX,
        current_cluster_id,
        distance: 2.25,
        top_slots: vec![slot(second, 9.0, 1.0), slot(second + 600, 8.0, 0.5)],
        truncated: u64::MAX,
        pcap_truncated,
        device_history: None,
    })
}

fn deviation(second: i64, day_total: Option<DayTotal>, pcap_truncated: Option<u64>) -> Detail {
    Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
        time_series_id: "0/10.0.0.1".to_string(),
        window_start: at(second),
        basis: DeviationBasis::DayTotal,
        history: DeviationHistory::WeekdayOrWeekend,
        history_windows: 8,
        value: 1000.0,
        usual_max: 400.0,
        usual_mean: 250.5,
        usual_std_dev: 30.25,
        slots: vec![DeviatingSlot {
            slot_start: at(second + 900),
            value: 120.0,
            usual_max: 40.0,
            score: 6.5,
        }],
        slot_count: 4,
        day_total,
        co_deviating_hosts: 2,
        truncated: 0,
        pcap_truncated,
        device_history: None,
    })
}

fn first_seen(second: i64, last_seen: Option<Timestamp>, pcap_truncated: Option<u64>) -> Detail {
    Detail::TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail {
        time_series_id: "0/10.0.0.1".to_string(),
        window_start: at(second),
        last_seen,
        idle_days: 14,
        first_slot: at(second + 300),
        active_slots: 6,
        value: 33.0,
        new_hosts: 2,
        truncated: 9,
        pcap_truncated,
        device_history: None,
    })
}

/// Returns the details of the events `model` selects, in time order, with
/// the fields `fields` of the detail type `type_name`.
async fn details(schema: &TestSchema, model: &str, type_name: &str, fields: &str) -> Vec<Value> {
    let query = format!(
        "{{ eventList(filter: {{ detectionModels: [{model}] }}) {{ edges {{ node {{ \
            ... on DetectionEvent {{ detectionModel detail {{ __typename \
            ... on {type_name} {{ {fields} }} }} }} }} }} }} }}"
    );
    let res = schema.execute_as_system_admin(&query).await;
    assert!(res.errors.is_empty(), "{model}: {:?}", res.errors);
    res.data.into_json().unwrap()["eventList"]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| {
            let node = &edge["node"];
            assert_eq!(node["detectionModel"], model, "{node}");
            assert_eq!(node["detail"]["__typename"], type_name, "{node}");
            node["detail"].clone()
        })
        .collect()
}

fn slot_json(second: i64, value: f64, centroid_value: f64) -> Value {
    json!({
        "slotStart": at(second).to_string(),
        "value": value,
        "centroidValue": centroid_value,
    })
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one expected detail per model
async fn each_time_series_model_returns_its_detail_and_is_selected_by_its_model() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        let events = store.events();
        for (second, detail) in [
            (0, novelty(0, Some(17))),
            (1, novelty(1, None)),
            (10, shift(10, Some(6), Some(3))),
            (11, shift(11, None, None)),
            (
                20,
                deviation(
                    20,
                    Some(DayTotal {
                        value: 1000.0,
                        usual_max: 400.0,
                        usual_mean: 250.5,
                        score: Some(12.5),
                    }),
                    Some(1),
                ),
            ),
            (
                21,
                deviation(
                    21,
                    Some(DayTotal {
                        value: 10.0,
                        usual_max: 40.0,
                        usual_mean: 25.0,
                        score: None,
                    }),
                    None,
                ),
            ),
            (22, deviation(22, None, None)),
            (30, first_seen(30, Some(at(-86_400 * 20)), Some(0))),
            (31, first_seen(31, None, None)),
        ] {
            events.put_event(&event(second, detail)).unwrap();
        }
    }

    let novelty = |second: i64, pcap_truncated: Value| {
        json!({
            "__typename": "WindowClusterNoveltyDetail",
            "timeSeriesId": "0/10.0.0.1",
            "windowStart": at(second).to_string(),
            "nearestClusterId": u32::MAX.to_string(),
            "distance": 4.5,
            "eps": 1.5,
            "windows": u64::MAX.to_string(),
            "hosts": "3",
            "topSlots": [slot_json(second + 300, 20.0, 2.5)],
            "truncatedRelatedIps": "7",
            "truncated": "1",
            "pcapTruncated": pcap_truncated,
        })
    };
    assert_eq!(
        details(
            &schema,
            "WINDOW_CLUSTER_NOVELTY",
            "WindowClusterNoveltyDetail",
            "timeSeriesId windowStart nearestClusterId distance eps windows hosts \
             topSlots { slotStart value centroidValue } truncatedRelatedIps truncated \
             pcapTruncated",
        )
        .await,
        [novelty(0, json!("17")), novelty(1, Value::Null)]
    );

    let shift = |second: i64, current: Value, pcap_truncated: Value| {
        json!({
            "__typename": "WindowClusterShiftDetail",
            "timeSeriesId": "0/10.0.0.1",
            "windowStart": at(second).to_string(),
            "usualClusterId": "5",
            "usualWindows": "20",
            "historyWindows": u32::MAX.to_string(),
            "currentClusterId": current,
            "distance": 2.25,
            "topSlots": [slot_json(second, 9.0, 1.0), slot_json(second + 600, 8.0, 0.5)],
            "truncated": u64::MAX.to_string(),
            "pcapTruncated": pcap_truncated,
        })
    };
    assert_eq!(
        details(
            &schema,
            "WINDOW_CLUSTER_SHIFT",
            "WindowClusterShiftDetail",
            "timeSeriesId windowStart usualClusterId usualWindows historyWindows \
             currentClusterId distance topSlots { slotStart value centroidValue } truncated \
             pcapTruncated",
        )
        .await,
        [
            shift(10, json!("6"), json!("3")),
            shift(11, Value::Null, Value::Null)
        ]
    );

    let deviation = |second: i64, day_total: Value, pcap_truncated: Value| {
        json!({
            "__typename": "TimeOfWeekDeviationDetail",
            "timeSeriesId": "0/10.0.0.1",
            "windowStart": at(second).to_string(),
            "basis": "DAY_TOTAL",
            "history": "WEEKDAY_OR_WEEKEND",
            "historyWindows": "8",
            "value": 1000.0,
            "usualMax": 400.0,
            "usualMean": 250.5,
            "usualStdDev": 30.25,
            "slots": [{
                "slotStart": at(second + 900).to_string(),
                "value": 120.0,
                "usualMax": 40.0,
                "score": 6.5,
            }],
            "slotCount": "4",
            "dayTotal": day_total,
            "coDeviatingHosts": "2",
            "truncated": "0",
            "pcapTruncated": pcap_truncated,
        })
    };
    assert_eq!(
        details(
            &schema,
            "TIME_OF_WEEK_DEVIATION",
            "TimeOfWeekDeviationDetail",
            "timeSeriesId windowStart basis history historyWindows value usualMax usualMean \
             usualStdDev slots { slotStart value usualMax score } slotCount \
             dayTotal { value usualMax usualMean score } coDeviatingHosts truncated \
             pcapTruncated",
        )
        .await,
        [
            deviation(
                20,
                json!({ "value": 1000.0, "usualMax": 400.0, "usualMean": 250.5, "score": 12.5 }),
                json!("1")
            ),
            deviation(
                21,
                json!({ "value": 10.0, "usualMax": 40.0, "usualMean": 25.0, "score": null }),
                Value::Null
            ),
            deviation(22, Value::Null, Value::Null),
        ]
    );

    let first_seen = |second: i64, last_seen: Value, pcap_truncated: Value| {
        json!({
            "__typename": "TimeSeriesFirstSeenDetail",
            "timeSeriesId": "0/10.0.0.1",
            "windowStart": at(second).to_string(),
            "lastSeen": last_seen,
            "idleDays": "14",
            "firstSlot": at(second + 300).to_string(),
            "activeSlots": "6",
            "value": 33.0,
            "newHosts": "2",
            "truncated": "9",
            "pcapTruncated": pcap_truncated,
        })
    };
    assert_eq!(
        details(
            &schema,
            "TIME_SERIES_FIRST_SEEN",
            "TimeSeriesFirstSeenDetail",
            "timeSeriesId windowStart lastSeen idleDays firstSlot activeSlots value newHosts \
             truncated pcapTruncated",
        )
        .await,
        [
            first_seen(30, json!(at(-86_400 * 20).to_string()), json!("0")),
            first_seen(31, Value::Null, Value::Null),
        ]
    );

    // Each GraphQL value is the protocol's model.
    for (graphql, protocol) in [
        (
            crate::graphql::filter::DetectionModel::WindowClusterNovelty,
            DetectionModel::WindowClusterNovelty,
        ),
        (
            crate::graphql::filter::DetectionModel::WindowClusterShift,
            DetectionModel::WindowClusterShift,
        ),
        (
            crate::graphql::filter::DetectionModel::TimeOfWeekDeviation,
            DetectionModel::TimeOfWeekDeviation,
        ),
        (
            crate::graphql::filter::DetectionModel::TimeSeriesFirstSeen,
            DetectionModel::TimeSeriesFirstSeen,
        ),
    ] {
        assert_eq!(DetectionModel::from(graphql), protocol);
    }
}
