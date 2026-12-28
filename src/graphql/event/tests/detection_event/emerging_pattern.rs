use review_protocol::types::{
    ClusterShape, EmergingPatternDetail, PatternColumn, PatternValue, RepresentativeEvent,
};

use super::*;

fn detail() -> Detail {
    Detail::EmergingPattern(EmergingPatternDetail {
        records: u64::MAX,
        usual_records: 2.5,
        cluster_records: u64::MAX - 1,
        known_records: u64::MAX - 2,
        known_since: "2023-11-14T22:13:20.123456789Z".parse().unwrap(),
        columns: vec![
            PatternColumn {
                name: "method".into(),
                value: PatternValue::Same {
                    value: "POST".into(),
                },
            },
            PatternColumn {
                name: "duration".into(),
                value: PatternValue::Range {
                    low: -1.25,
                    high: 9.5,
                    usual_low: -2.75,
                    usual_high: 3.125,
                },
            },
        ],
        top_sources: vec![("192.0.2.1".into(), u64::MAX - 3)],
        top_destinations: vec![("[2001:db8::1]:443".into(), u64::MAX - 4)],
        truncated_sources: u64::MAX - 5,
        truncated_destinations: u64::MAX - 6,
        shape: ClusterShape::Profile {
            columns: vec![("method".into(), "GET".into())],
        },
        representatives: vec![RepresentativeEvent {
            sensor: "sensor1".into(),
            time: 1_700_000_000_123_456_789,
        }],
        truncated: u64::MAX - 7,
    })
}

fn event() -> review_protocol::types::DetectionEvent {
    subject_event(
        at(0),
        Some("sensor1"),
        PrimarySubject::Cluster {
            clustering_model: 7,
            cluster_id: 9,
        },
        vec![],
        detail(),
    )
}

#[tokio::test]
async fn every_field_and_both_column_values_are_returned() {
    let schema = TestSchema::new().await;
    let event = event();
    event.validate().unwrap();
    schema.store().events().put_event(&event).unwrap();
    assert_eq!(
        nodes(
            &schema,
            "detectionModel detail {
            __typename ... on EmergingPatternDetail {
                records usualRecords clusterRecords knownRecords knownSince
                columns { name value {
                    __typename ... on PatternSame { value }
                    ... on PatternRange { low high usualLow usualHigh }
                } }
                topSources { source count } topDestinations { destination count }
                truncatedSources truncatedDestinations
                shape { prefix { signature } profile { columns { name value } } }
                representatives { sensor time } truncated
            }
        }"
        )
        .await,
        vec![json!({
            "detectionModel": "EMERGING_PATTERN",
            "detail": {
                "__typename": "EmergingPatternDetail",
                "records": u64::MAX.to_string(),
                "usualRecords": 2.5,
                "clusterRecords": (u64::MAX - 1).to_string(),
                "knownRecords": (u64::MAX - 2).to_string(),
                "knownSince": "2023-11-14T22:13:20.123456789Z",
                "columns": [
                    { "name": "method", "value": { "__typename": "PatternSame", "value": "POST" } },
                    { "name": "duration", "value": {
                        "__typename": "PatternRange", "low": -1.25, "high": 9.5,
                        "usualLow": -2.75, "usualHigh": 3.125,
                    } },
                ],
                "topSources": [{ "source": "192.0.2.1", "count": (u64::MAX - 3).to_string() }],
                "topDestinations": [{ "destination": "[2001:db8::1]:443", "count": (u64::MAX - 4).to_string() }],
                "truncatedSources": (u64::MAX - 5).to_string(),
                "truncatedDestinations": (u64::MAX - 6).to_string(),
                "shape": { "prefix": null, "profile": { "columns": [{ "name": "method", "value": "GET" }] } },
                "representatives": [{ "sensor": "sensor1", "time": "2023-11-14T22:13:20.123456789Z" }],
                "truncated": (u64::MAX - 7).to_string(),
            },
        })],
    );
}

#[tokio::test]
async fn empty_collections_and_zero_counts_are_returned_without_nulls() {
    let schema = TestSchema::new().await;
    let mut event = event();
    let Detail::EmergingPattern(detail) = &mut event.detail else {
        unreachable!("the fixture is an emerging pattern");
    };
    detail.columns.clear();
    detail.top_sources.clear();
    detail.top_destinations.clear();
    detail.representatives.clear();
    detail.truncated_sources = 0;
    detail.truncated_destinations = 0;
    detail.truncated = 0;
    detail.shape = ClusterShape::Profile { columns: vec![] };
    event.validate().unwrap();
    schema.store().events().put_event(&event).unwrap();
    assert_eq!(
        nodes(
            &schema,
            "detail { ... on EmergingPatternDetail {
                columns { name value { __typename } }
                topSources { source count } topDestinations { destination count }
                truncatedSources truncatedDestinations truncated
                shape { prefix { signature } profile { columns { name value } } }
                representatives { sensor time }
            } }"
        )
        .await,
        vec![json!({ "detail": {
            "columns": [], "topSources": [], "topDestinations": [],
            "truncatedSources": "0", "truncatedDestinations": "0", "truncated": "0",
            "shape": { "prefix": null, "profile": { "columns": [] } },
            "representatives": [],
        } })],
    );
}

#[tokio::test]
async fn model_filter_and_counts_select_only_emerging_patterns() {
    let schema = TestSchema::new().await;
    schema.store().events().put_event(&event()).unwrap();
    let other = subject_event(
        at(1),
        Some("sensor1"),
        PrimarySubject::Sensor,
        vec![],
        Detail::TorExitNode,
    );
    schema.store().events().put_event(&other).unwrap();
    let result = data(&schema, "{
        eventList(filter: { detectionModels: [EMERGING_PATTERN] }) {
            totalCount edges { node { detectionModel } }
        }
        selected: eventCountsByDetectionModel(filter: { detectionModels: [EMERGING_PATTERN] }, first: 10) {
            values counts
        }
        all: eventCountsByDetectionModel(filter: {}, first: 10) { values counts }
    }").await;
    assert_eq!(
        result["eventList"],
        json!({
            "totalCount": "1", "edges": [{ "node": { "detectionModel": "EMERGING_PATTERN" } }],
        })
    );
    assert_eq!(
        result["selected"],
        json!({ "values": ["EMERGING_PATTERN"], "counts": [1] })
    );
    let mut names: Vec<_> = result["all"]["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["EMERGING_PATTERN", "TOR_EXIT_NODE"]);
    assert_eq!(result["all"]["counts"], json!([1, 1]));
}
