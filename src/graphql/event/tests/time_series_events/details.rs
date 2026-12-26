//! The details of the time-series detection models of RFC 0050:
//! `WindowClusterNovelty`, `WindowClusterShift`, `TimeOfWeekDeviation` and
//! `TimeSeriesFirstSeen`, each with every field, and their selection by
//! `detectionModels`.

use review_protocol::types::{
    DayTotal, DeviatingSlot, DeviationBasis, DeviationHistory, DeviceHistory,
    TimeOfWeekDeviationDetail, TimeSeriesFirstSeenDetail, WindowClusterNoveltyDetail,
    WindowClusterShiftDetail,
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
        range_changed: None,
        truncated: 0,
        pcap_truncated,
        device_history: None,
        range_changed: None,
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
            "rangeChanged": null,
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
             dayTotal { value usualMax usualMean score } coDeviatingHosts rangeChanged truncated \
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

/// Device history is an explanation stored with each detection, not an
/// address source for the event's target or country list.
#[tokio::test]
async fn device_history_is_returned_as_stored_for_each_model() {
    let schema = TestSchema::new().await;
    let ips = ["2001:db8::9", "198.51.100.9", "192.0.2.1", "2001:db8::1"];
    for (history, expected) in [
        (
            Some(DeviceHistory {
                other_ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                other_ip_count: u64::MAX,
                shared_adapter: true,
            }),
            json!({
                "otherIps": ips,
                "otherIpCount": u64::MAX.to_string(),
                "sharedAdapter": true,
            }),
        ),
        (
            Some(DeviceHistory {
                other_ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                other_ip_count: 17,
                shared_adapter: false,
            }),
            json!({ "otherIps": ips, "otherIpCount": "17", "sharedAdapter": false }),
        ),
        (
            Some(DeviceHistory {
                other_ips: Vec::new(),
                other_ip_count: 0,
                shared_adapter: false,
            }),
            json!({ "otherIps": [], "otherIpCount": "0", "sharedAdapter": false }),
        ),
        (None, Value::Null),
    ] {
        for (type_name, mut detail) in [
            ("WindowClusterShiftDetail", shift(0, None, None)),
            ("TimeOfWeekDeviationDetail", deviation(0, None, None)),
            ("TimeSeriesFirstSeenDetail", first_seen(0, None, None)),
        ] {
            match &mut detail {
                Detail::WindowClusterShift(detail) => detail.device_history = history.clone(),
                Detail::TimeOfWeekDeviation(detail) => detail.device_history = history.clone(),
                Detail::TimeSeriesFirstSeen(detail) => detail.device_history = history.clone(),
                _ => unreachable!("the fixtures use only the three device-history models"),
            }
            let event = subject_event(
                at(0),
                None,
                PrimarySubject::Host {
                    ip: "10.0.0.1".parse().unwrap(),
                    role: ThreatRole::Target,
                },
                vec![crate::graphql::event_test_support::related(
                    "203.0.113.1",
                    review_protocol::types::EndpointRole::Destination,
                )],
                detail,
            );
            let key = schema.store().events().put_event(&event).unwrap();
            let query = format!(
                r#"{{ event(id: "{key}") {{
                    detail {{ ... on {type_name} {{
                        deviceHistory {{ otherIps otherIpCount sharedAdapter }}
                    }} }}
                    target {{ ... on SubjectTarget {{ relatedIps {{ ip role }} }} }}
                    endpointCountries {{ ip country }}
                }} }}"#
            );
            let response = schema.execute_as_system_admin(&query).await;
            assert!(
                response.errors.is_empty(),
                "{type_name}: {:?}",
                response.errors
            );
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({ "event": {
                    "detail": { "deviceHistory": expected },
                    "target": { "relatedIps": [
                        { "ip": "203.0.113.1", "role": "DESTINATION" },
                    ] },
                    "endpointCountries": [
                        { "ip": "10.0.0.1", "country": "XX" },
                        { "ip": "203.0.113.1", "country": "XX" },
                    ],
                } }),
                "{type_name}"
            );
        }
    }
}

#[tokio::test]
async fn device_history_addresses_do_not_match_event_address_filters() {
    let schema = TestSchema::new().await;
    let ips = ["198.51.100.9", "2001:db8::9"];
    {
        let store = schema.store();
        let events = store.events();
        for mut detail in [
            shift(0, None, None),
            deviation(0, None, None),
            first_seen(0, None, None),
        ] {
            let history = Some(DeviceHistory {
                other_ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                other_ip_count: 2,
                shared_adapter: false,
            });
            match &mut detail {
                Detail::WindowClusterShift(detail) => detail.device_history = history,
                Detail::TimeOfWeekDeviation(detail) => detail.device_history = history,
                Detail::TimeSeriesFirstSeen(detail) => detail.device_history = history,
                _ => unreachable!("the fixtures use only the three device-history models"),
            }
            events.put_event(&event(0, detail)).unwrap();
        }
    }

    for (ip, expected) in std::iter::once(("10.0.0.1", 3)).chain(ips.into_iter().map(|ip| (ip, 0)))
    {
        for filter in [
            format!("source: \"{ip}\""),
            format!("destination: \"{ip}\""),
            format!("endpoints: [{{ custom: {{ hosts: [\"{ip}\"], networks: [], ranges: [] }} }}]"),
        ] {
            let response = schema
                .execute_as_system_admin(&format!(
                    "{{ eventList(filter: {{ {filter} }}) {{ edges {{ node {{ id }} }} totalCount }} }}"
                ))
                .await;
            assert!(
                response.errors.is_empty(),
                "{filter}: {:?}",
                response.errors
            );
            let data = response.data.into_json().unwrap();
            assert_eq!(
                data["eventList"]["edges"].as_array().unwrap().len(),
                expected,
                "{filter}"
            );
            assert_eq!(
                data["eventList"]["totalCount"],
                expected.to_string(),
                "{filter}"
            );
        }
    }
}

#[tokio::test]
async fn network_deviations_return_the_subject_series_id_day_total_and_stored_range_change() {
    let schema = TestSchema::new().await;
    let changed: Timestamp = "2026-12-01T12:34:56.123456789Z".parse().unwrap();
    let window: Timestamp = "2026-12-02T00:00:00Z".parse().unwrap();
    let name = "office / 서울";
    let series = "42/net:office%20%2F%20%EC%84%9C%EC%9A%B8";
    for (second, range_changed) in [(0, Some(changed)), (1, None)] {
        let Detail::TimeOfWeekDeviation(mut detail) = deviation(
            0,
            Some(DayTotal {
                value: 1000.0,
                usual_max: 400.0,
                usual_mean: 250.5,
                score: Some(12.5),
            }),
            None,
        ) else {
            unreachable!()
        };
        detail.time_series_id = series.to_string();
        detail.window_start = window;
        detail.range_changed = range_changed;
        let event = subject_event(
            at(second),
            None,
            PrimarySubject::Network {
                customer: 1,
                name: name.to_string(),
                role: ThreatRole::Target,
            },
            Vec::new(),
            Detail::TimeOfWeekDeviation(detail),
        );
        schema.store().events().put_event(&event).unwrap();
    }
    let res = schema
        .execute_as_system_admin(
            "{
        eventList(filter: { detectionModels: [TIME_OF_WEEK_DEVIATION] }) {
            edges { node { ... on DetectionEvent {
                rawEventKind
                target { ... on SubjectTarget {
                    primary { __typename ... on NetworkSubject { customer name role } }
                } }
                detail { ... on TimeOfWeekDeviationDetail {
                    timeSeriesId windowStart rangeChanged dayTotal { value }
                    coDeviatingHosts pcapTruncated deviceHistory { otherIpCount }
                } }
            } } }
        }
    }",
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let nodes = data["eventList"]["edges"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    for (edge, range_changed) in nodes.iter().zip([json!(changed.to_string()), Value::Null]) {
        assert_eq!(
            edge["node"],
            json!({
                "rawEventKind": "CONN",
                "target": { "primary": { "__typename": "NetworkSubject", "customer": "1", "name": name, "role": "TARGET" } },
                "detail": { "timeSeriesId": series, "windowStart": window.to_string(), "rangeChanged": range_changed,
                    "dayTotal": { "value": 1000.0 }, "coDeviatingHosts": "2", "pcapTruncated": null, "deviceHistory": null },
            })
        );
    }
}
