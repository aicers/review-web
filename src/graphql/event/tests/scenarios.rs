use review_protocol::types::{
    PrimarySubject, ScenarioGroupBy, ScenarioMatchDetail, ScenarioMethod, ThreatRole,
};
use serde_json::json;

use super::*;
use crate::graphql::event_test_support::{related, subject_event};

const ONE: &str = "00000000-0000-0000-0000-000000000001";
const TWO: &str = "00000000-0000-0000-0000-000000000002";
const OTHER: &str = "00000000-0000-0000-0000-000000000003";

fn detail(id: &str, method: ScenarioMethod, group_by: ScenarioGroupBy) -> ScenarioMatchDetail {
    ScenarioMatchDetail {
        scenario_id: id.parse().unwrap(),
        scenario_revision: u64::MAX,
        scenario_name: "scenario name".into(),
        method,
        field: match method {
            ScenarioMethod::EventCount => None,
            ScenarioMethod::ValueCount => Some("resp_addr".into()),
            ScenarioMethod::ValueSum => Some("orig_bytes".into()),
        },
        group_by,
        timespan_secs: 1,
        threshold: 1,
        observed: u64::MAX,
        observed_capped: true,
        record_count: u64::MAX,
        truncated_related_ips: u64::MAX,
        repeated: true,
    }
}

fn event(second: i64, detail: Detail) -> DetectionEvent {
    let mut event = subject_event(
        text_conditions::at(second),
        Some(SENSOR1_EVENT_SENSOR),
        PrimarySubject::Host {
            ip: "10.0.0.1".parse().unwrap(),
            role: ThreatRole::Actor,
        },
        vec![related(
            "10.0.0.2",
            review_protocol::types::EndpointRole::Destination,
        )],
        detail,
    );
    if matches!(event.detail, Detail::ScenarioMatch(_)) {
        event.category = Some(EventCategory::Exfiltration);
    }
    event.site = Some("site".into());
    event
}

#[tokio::test]
async fn both_details_return_every_field_for_every_method_and_grouping() {
    let schema = TestSchema::new().await;
    let fields = "scenarioId scenarioRevision scenarioName method field groupBy timespanSecs threshold observed observedCapped recordCount truncatedRelatedIps repeated";
    for (method, method_name) in [
        (ScenarioMethod::EventCount, "EVENT_COUNT"),
        (ScenarioMethod::ValueCount, "VALUE_COUNT"),
        (ScenarioMethod::ValueSum, "VALUE_SUM"),
    ] {
        for (group_by, group_name) in [
            (ScenarioGroupBy::Source, "SOURCE"),
            (ScenarioGroupBy::Destination, "DESTINATION"),
            (ScenarioGroupBy::Pair, "PAIR"),
        ] {
            let detail = detail(ONE, method, group_by);
            for (detail, typename) in [
                (Detail::ScenarioMatch(detail.clone()), "ScenarioMatchDetail"),
                (
                    Detail::PolicyScenarioMatch(detail.clone()),
                    "PolicyScenarioMatchDetail",
                ),
            ] {
                let value = match &detail {
                    Detail::ScenarioMatch(d) | Detail::PolicyScenarioMatch(d) => d.clone(),
                    _ => unreachable!(),
                };
                let event = event(0, detail);
                schema.store().events().put_event_of(7, &event).unwrap();
                let query = format!(
                    "{{ eventList(filter:{{}}) {{ edges {{ node {{ detail {{ __typename ... on {typename} {{ {fields} }} }} }} }} }} }}"
                );
                let response = schema.execute_as_system_admin(&query).await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let result = response.data.into_json().unwrap();
                assert_eq!(
                    result["eventList"]["edges"][0]["node"]["detail"],
                    json!({"__typename":typename,"scenarioId":ONE,"scenarioRevision":u64::MAX.to_string(),"scenarioName":"scenario name","method":method_name,"field":value.field,"groupBy":group_name,"timespanSecs":"1","threshold":"1","observed":u64::MAX.to_string(),"observedCapped":true,"recordCount":u64::MAX.to_string(),"truncatedRelatedIps":u64::MAX.to_string(),"repeated":true})
                );
                schema.store().events().remove_by_customer(7).unwrap();
            }
        }
    }
}

fn seed(schema: &TestSchema) -> Vec<(u32, DetectionEvent, i128)> {
    crate::graphql::push_test_support::insert_node(schema, 7, "sensor1");
    let models = [
        (7, ONE, false),
        (7, ONE, true),
        (7, TWO, false),
        (8, OTHER, true),
        (7, "", false),
        (8, ONE, false),
    ];
    models
        .into_iter()
        .zip(0..)
        .map(|((customer, id, policy), second)| {
            let d = detail(
                if id.is_empty() { ONE } else { id },
                ScenarioMethod::EventCount,
                ScenarioGroupBy::Source,
            );
            let event = event(
                second,
                if id.is_empty() {
                    Detail::TorExitNode
                } else if policy {
                    Detail::PolicyScenarioMatch(d)
                } else {
                    Detail::ScenarioMatch(d)
                },
            );
            let key = schema
                .store()
                .events()
                .put_event_of(customer, &event)
                .unwrap();
            (customer, event, key)
        })
        .collect()
}

/// Compares all reads with the same store containing only the expected events.
/// This exercises the shared filter through lists, totals, all counts and series.
#[tokio::test]
async fn scenario_filters_and_other_conditions_agree_in_every_read() {
    for (ids, scope, other, selected) in [
        (vec![ONE], None, "", vec![0, 1, 5]),
        (vec![ONE, TWO], None, "", vec![0, 1, 2, 5]),
        (vec![OTHER], None, "", vec![3]),
        (vec![OTHER], Some(vec![7]), "", vec![]),
        (vec![ONE], Some(vec![7]), "", vec![0, 1]),
        (
            vec![ONE, TWO],
            Some(vec![7, 8]),
            "customers:[\"7\"]",
            vec![0, 1, 2],
        ),
        (
            vec![ONE, TWO],
            Some(vec![7]),
            "sensorNames:[\"piglet.sensor1\"]",
            vec![0, 1, 2],
        ),
        (
            vec![ONE, TWO],
            Some(vec![7]),
            "detectionModels:[SCENARIO_MATCH]",
            vec![0, 2],
        ),
        (
            vec![ONE, TWO],
            Some(vec![7]),
            "customers:[\"7\"], sensors:[\"0\"], detectionModels:[SCENARIO_MATCH], scoreMin:0.5",
            vec![0, 2],
        ),
        (vec![ONE], None, "detectionModels:[TOR_EXIT_NODE]", vec![]),
        (vec![], None, "", vec![]),
        (
            vec!["00000000-0000-0000-0000-000000000099"],
            None,
            "",
            vec![],
        ),
    ] {
        let schema = TestSchema::new().await;
        let seeded = seed(&schema);
        let ids = serde_json::to_string(&ids).unwrap();
        let actual = text_conditions::answers_to(
            &schema,
            Role::SecurityMonitor,
            scope.clone(),
            &format!("scenarioIds:{ids}, {other}"),
        )
        .await;
        schema.store().events().remove_by_customer(7).unwrap();
        schema.store().events().remove_by_customer(8).unwrap();
        for (index, (customer, event, _)) in seeded.iter().enumerate() {
            if selected.contains(&index) {
                schema
                    .store()
                    .events()
                    .put_event_of(*customer, event)
                    .unwrap();
            }
        }
        let expected =
            text_conditions::answers_to(&schema, Role::SecurityMonitor, scope, other).await;
        assert_eq!(actual, expected, "scenarioIds:{ids}, {other}");
    }
}

#[tokio::test]
async fn scenario_filter_intersects_time_boundaries_customer_sensor_and_model_in_every_read() {
    let other = r#"customers:["7"], sensors:["0"], detectionModels:[SCENARIO_MATCH]"#;
    for (start, end, selected) in [
        (1, 3, vec![2]),
        (0, 1, vec![0]),
        (3, 6, vec![]),
        (1, 1, vec![]),
    ] {
        let schema = TestSchema::new().await;
        let seeded = seed(&schema);
        let filtered = format!(r#"scenarioIds:["{ONE}","{TWO}"], {other}"#);
        let actual = text_conditions::answers_in_range(
            &schema,
            Role::SecurityMonitor,
            Some(vec![7]),
            &filtered,
            text_conditions::at(start),
            text_conditions::at(end),
        )
        .await;
        schema.store().events().remove_by_customer(7).unwrap();
        schema.store().events().remove_by_customer(8).unwrap();
        for index in selected {
            let (customer, event, _) = &seeded[index];
            schema
                .store()
                .events()
                .put_event_of(*customer, event)
                .unwrap();
        }
        let expected = text_conditions::answers_in_range(
            &schema,
            Role::SecurityMonitor,
            Some(vec![7]),
            other,
            text_conditions::at(start),
            text_conditions::at(end),
        )
        .await;
        assert_eq!(actual, expected, "range [{start}, {end})");
    }
}

#[tokio::test]
async fn malformed_scenario_ids_are_refused_by_every_read() {
    let schema = TestSchema::new().await;
    for (_, query) in text_conditions::queries("scenarioIds:[\"not a UUID\"]") {
        let response = schema.execute_as_system_admin(&query).await;
        assert!(!response.errors.is_empty(), "{query}");
        assert!(response.errors[0].message.contains("invalid scenario UUID"));
    }
}
