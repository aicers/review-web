//! Cluster metadata, conditions and training consistency through GraphQL.

use std::cell::Cell;

use review_database::{Cluster, ClusterColumnValue, ClusterFirstSeen, ClusterValue};
use serde_json::{Value, json};

use super::{prepare_search, read_training_result};
use crate::graphql::model_test_support::{TestModel, data, replace_model};
use crate::graphql::{Role, TestSchema};

const TIME: i64 = 1_700_000_000_123_456_789;
const CUSTOMER: u32 = 1;

fn cluster(model_id: u32, id: u32, value: &str) -> Cluster {
    Cluster {
        model_id,
        id,
        category_id: 1,
        detector_id: 1,
        event_ids: vec![TIME, TIME + 1],
        sensors: vec!["first".into(), "second".into()],
        labels: None,
        qualifier_id: 1,
        status_id: 1,
        signature: format!("signature-{id}"),
        size: i64::from(id),
        score: None,
        last_modification_time: None,
        rule_likeness: None,
        first_seen: ClusterFirstSeen::At(TIME),
        column_values: vec![common(0, "6", true), common(1, value, false)],
    }
}

fn common(column: u32, value: &str, uniform: bool) -> ClusterColumnValue {
    ClusterColumnValue {
        column,
        value: ClusterValue::Common {
            value: value.into(),
            uniform,
        },
    }
}

async fn query(schema: &TestSchema, model: u32, args: &str, fields: &str) -> Value {
    let query = format!(
        "{{ clusters(model: {model}{args}) {{ totalCount trainedRunId nodes {{ {fields} }} pageInfo {{ hasNextPage hasPreviousPage startCursor endCursor }} }} }}"
    );
    data(
        schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![CUSTOMER]))
            .await,
    )["clusters"]
        .clone()
}

fn ids(connection: &Value) -> Vec<String> {
    connection["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn search_preparation_removes_one_suffix_and_whitespace() {
    for (text, expected) in [
        (" 443/tcp ", Some("443")),
        ("443/UDP", Some("443")),
        ("443/ICmP", Some("443")),
        ("/tcp", Some("/tcp")),
        ("443/tcp/tcp", Some("443/tcp")),
        ("  \t\n", None),
        (" rdp ", Some("rdp")),
        ("é/tcp", Some("é")),
        ("🦀tcp", Some("🦀tcp")),
    ] {
        assert_eq!(prepare_search(Some(text)).as_deref(), expected, "{text:?}");
    }
    assert_eq!(prepare_search(None), None);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn metadata_and_samples_are_from_the_selected_training() {
    let schema = TestSchema::new().await;
    let model = {
        let store = schema.store();
        let model = TestModel {
            trained_run_id: 10,
            ..TestModel::new("metadata", CUSTOMER)
        }
        .replace(&store);
        let mut row = cluster(model, 1, "old");
        row.column_values = vec![
            common(7, "", true),
            common(2, "RDP", false),
            ClusterColumnValue {
                column: 4,
                value: ClusterValue::Median(-4.5),
            },
            ClusterColumnValue {
                column: 5,
                value: ClusterValue::Median(f64::INFINITY),
            },
            ClusterColumnValue {
                column: 8,
                value: ClusterValue::Missing,
            },
            ClusterColumnValue {
                column: 9,
                value: ClusterValue::Median(f64::NAN),
            },
            ClusterColumnValue {
                column: 10,
                value: ClusterValue::Median(f64::NEG_INFINITY),
            },
        ];
        store.cluster_map().put(&row).unwrap();
        row.id = 2;
        row.first_seen = ClusterFirstSeen::Training;
        row.column_values.clear();
        store.cluster_map().put(&row).unwrap();
        row.id = 3;
        row.first_seen = ClusterFirstSeen::Unknown;
        row.event_ids.clear();
        row.sensors.clear();
        store.cluster_map().put(&row).unwrap();
        TestModel {
            trained_run_id: 20,
            ..TestModel::new("metadata", CUSTOMER)
        }
        .replace(&store);
        let mut current = cluster(model, 4, "new");
        current.first_seen = ClusterFirstSeen::At(TIME + 50);
        current.event_ids = vec![TIME + 100];
        current.sensors = vec!["current".into()];
        store.cluster_map().put(&current).unwrap();
        model
    };
    let fields = "id firstSeen {kind time} columnValues {columnIndex common {value uniform} median} events samples {time sensor}";
    let current = query(&schema, model, "", fields).await;
    assert_eq!(current["trainedRunId"], "20");
    assert_eq!(ids(&current), ["4"]);
    assert_eq!(
        current["nodes"][0]["firstSeen"],
        json!({"kind":"ROUND","time":"2023-11-14T22:13:20.123456839Z"})
    );
    assert_eq!(
        current["nodes"][0]["samples"],
        json!([{"time":"2023-11-14T22:13:20.123456889Z","sensor":"current"}])
    );
    assert_eq!(
        current["nodes"][0]["columnValues"][1]["common"]["value"],
        "new"
    );
    let previous = query(&schema, model, ", previous: true", fields).await;
    assert_eq!(previous["trainedRunId"], "20");
    assert_eq!(previous["totalCount"], "3");
    let rows = previous["nodes"].as_array().unwrap();
    let row = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap();
    assert_eq!(
        row("1")["firstSeen"],
        json!({"kind":"ROUND", "time":"2023-11-14T22:13:20.123456789Z"})
    );
    assert_eq!(
        row("2")["firstSeen"],
        json!({"kind":"TRAINING", "time":null})
    );
    assert_eq!(
        row("3")["firstSeen"],
        json!({"kind":"UNKNOWN", "time":null})
    );
    assert_eq!(row("2")["columnValues"], json!([]));
    assert_eq!(row("3")["samples"], json!([]));
    assert_eq!(row("3")["events"], json!([]));
    let columns = &row("1")["columnValues"];
    assert_eq!(
        columns[0],
        json!({"columnIndex":"7", "common":{"value":"", "uniform":true}, "median":null})
    );
    assert_eq!(
        columns[1]["common"],
        json!({"value":"RDP", "uniform":false})
    );
    assert_eq!(columns[2]["median"], -4.5);
    assert_eq!(columns[2]["common"], Value::Null);
    for column in columns.as_array().unwrap().iter().skip(3) {
        assert_eq!(column["common"], Value::Null);
        assert_eq!(column["median"], Value::Null);
    }
    let samples = &row("1")["samples"];
    assert_eq!(
        samples,
        &json!([
        {"time":"2023-11-14T22:13:20.123456789Z", "sensor":"first"},
        {"time":"2023-11-14T22:13:20.12345679Z", "sensor":"second"}])
    );
    assert_eq!(
        row("1")["events"],
        json!([samples[0]["time"], samples[1]["time"]])
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn search_conditions_counts_and_bidirectional_paging() {
    let schema = TestSchema::new().await;
    let model = {
        let store = schema.store();
        let model = TestModel {
            trained_definition: crate::graphql::training_test_support::csv_definition(&[
                "proto", "service",
            ]),
            ..TestModel::new("search", CUSTOMER)
        }
        .replace(&store);
        for (id, text) in [
            (1, "443"),
            (2, "8443"),
            (3, "RDP"),
            (4, "rdp"),
            (5, "/tcp"),
            (6, "443/tcp"),
        ] {
            let mut row = cluster(model, id, text);
            if id == 3 {
                row.first_seen = ClusterFirstSeen::Training;
            }
            if id == 4 {
                row.first_seen = ClusterFirstSeen::Unknown;
            }
            store.cluster_map().put(&row).unwrap();
        }
        model
    };
    for (args, expected) in [
        (", ids: []", vec![]),
        (", ids: [99]", vec![]),
        (", ids: [1,3,99]", vec!["3", "1"]),
        (", search: \"443\"", vec!["1"]),
        (", search: \" 443/tcp \"", vec!["1"]),
        (", search: \"443/UDP\"", vec!["1"]),
        (", search: \"/tcp\"", vec!["6", "5"]),
        (", search: \"443/tcp/tcp\"", vec!["6"]),
        (", search: \"6\"", vec!["6"]),
        (", search: \"rDp\"", vec!["4", "3"]),
        (", search: \"nature-2\"", vec!["2"]),
        (", search: \"  \"", vec!["6", "5", "4", "3", "2", "1"]),
        (
            ", firstSeenSince: \"2023-11-14T22:13:20.123456788Z\"",
            vec!["6", "5", "2", "1"],
        ),
        (
            ", firstSeenSince: \"2023-11-14T22:13:20.123456789Z\"",
            vec!["6", "5", "2", "1"],
        ),
        (
            ", firstSeenSince: \"2023-11-14T22:13:20.123456790Z\"",
            vec![],
        ),
        (
            ", ids: [1,2,3], categories: [1], search: \"443\", firstSeenSince: \"2023-11-14T22:13:20.123456789Z\"",
            vec!["1"],
        ),
        (", categories: [3], search: \"443\"", vec![]),
    ] {
        let result = query(&schema, model, args, "id").await;
        assert_eq!(ids(&result), expected, "{args}");
        assert_eq!(result["totalCount"], expected.len().to_string(), "{args}");
    }
    for args in [
        ", ids: [\"invalid\"]",
        ", firstSeenSince: \"2262-04-11T23:47:16.854775808Z\"",
        ", firstSeenSince: \"1677-09-21T00:12:43.145224191Z\"",
    ] {
        let result = schema
            .execute_as_system_admin(&format!("{{clusters(model:{model}{args}){{totalCount}}}}"))
            .await;
        assert!(!result.errors.is_empty(), "{args}");
    }
    let filter =
        ", ids:[1,2,5,6], categories:[1], search:\"tcp\", firstSeenSince:\"2023-11-14T22:13:20Z\"";
    let first = query(&schema, model, &format!("{filter}, first:1"), "id").await;
    assert_eq!(ids(&first), ["6"]);
    assert_eq!(first["totalCount"], "2");
    assert_eq!(first["pageInfo"]["hasNextPage"], true);
    let after = first["pageInfo"]["endCursor"].as_str().unwrap();
    let second = query(
        &schema,
        model,
        &format!("{filter}, first:1, after:{after:?}"),
        "id",
    )
    .await;
    assert_eq!(ids(&second), ["5"]);
    assert_eq!(second["totalCount"], "2");
    let last = query(&schema, model, &format!("{filter}, last:1"), "id").await;
    assert_eq!(ids(&last), ["5"]);
    assert_eq!(last["pageInfo"]["hasPreviousPage"], true);
    let before = last["pageInfo"]["startCursor"].as_str().unwrap();
    let prior = query(
        &schema,
        model,
        &format!("{filter}, last:1, before:{before:?}"),
        "id",
    )
    .await;
    assert_eq!(ids(&prior), ["6"]);
    assert_eq!(prior["totalCount"], "2");
}

#[tokio::test]
async fn previous_search_excludes_its_own_protocol_column() {
    let schema = TestSchema::new().await;
    let model = {
        let store = schema.store();
        let model = TestModel {
            trained_definition: crate::graphql::training_test_support::csv_definition(&[
                "service", "proto",
            ]),
            ..TestModel::new("definitions", CUSTOMER)
        }
        .replace(&store);
        let mut row = cluster(model, 1, "17");
        row.column_values = vec![common(0, "443", false), common(1, "17", true)];
        store.cluster_map().put(&row).unwrap();
        TestModel {
            trained_run_id: 2,
            trained_definition: crate::graphql::training_test_support::csv_definition(&[
                "proto", "service",
            ]),
            ..TestModel::new("definitions", CUSTOMER)
        }
        .replace(&store);
        store.cluster_map().put(&cluster(model, 2, "17")).unwrap();
        model
    };
    for (args, expected) in [("", vec!["2"]), (", previous:true", vec![])] {
        assert_eq!(
            ids(&query(&schema, model, &format!("{args}, search:\"17\""), "id").await),
            expected
        );
    }
    assert_eq!(
        ids(&query(&schema, model, ", previous:true, search:\"443\"", "id").await),
        ["1"]
    );
    let plain = {
        let store = schema.store();
        let model = replace_model(&store, "plain", CUSTOMER);
        store.cluster_map().put(&cluster(model, 1, "443")).unwrap();
        model
    };
    assert_eq!(
        ids(&query(&schema, plain, ", search:\"6\"", "id").await),
        ["1"]
    );
}

#[tokio::test]
async fn retry_reloads_current_and_previous_definition_rows_and_count() {
    let schema = TestSchema::new().await;
    for previous in [false, true] {
        let store = schema.store();
        let name = format!("retry-{previous}");
        let model = TestModel {
            trained_run_id: 10,
            trained_definition: "A".into(),
            ..TestModel::new(&name, CUSTOMER)
        }
        .replace(&store);
        store.cluster_map().put(&cluster(model, 1, "A")).unwrap();
        let mut extra = cluster(model, 11, "A");
        extra.size = 0;
        store.cluster_map().put(&extra).unwrap();
        TestModel {
            trained_run_id: 20,
            trained_definition: "B".into(),
            ..TestModel::new(&name, CUSTOMER)
        }
        .replace(&store);
        store.cluster_map().put(&cluster(model, 2, "B")).unwrap();
        let reads = Cell::new(0);
        let (run, (definition, rows, count)) = read_training_result(
            || Ok(store.model_map().get_by_id(model).unwrap().unwrap()),
            |digest| {
                reads.set(reads.get() + 1);
                let definition =
                    crate::graphql::training_result::definition(digest, previous).to_string();
                let table = crate::graphql::training_result::cluster_map(&store, previous);
                let rows = table
                    .load_clusters(
                        model,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        &None,
                        &None,
                        true,
                        usize::MAX,
                    )
                    .unwrap();
                let count = table
                    .count_clusters(model, None, None, None, None, None, None, None)
                    .unwrap();
                if reads.get() == 1 {
                    TestModel {
                        trained_run_id: 30,
                        trained_definition: "C".into(),
                        ..TestModel::new(&name, CUSTOMER)
                    }
                    .replace(&store);
                    store.cluster_map().put(&cluster(model, 3, "C")).unwrap();
                    let mut extra = cluster(model, 4, "C");
                    extra.size = 0;
                    store.cluster_map().put(&extra).unwrap();
                }
                Ok((definition, rows, count))
            },
        )
        .unwrap();
        assert_eq!(reads.get(), 2);
        assert_eq!(run, 30);
        assert_eq!(count, if previous { 1 } else { 2 });
        assert_eq!(definition, if previous { "B" } else { "C" });
        assert_eq!(rows.first().unwrap().id, if previous { 2 } else { 3 });
    }
}

#[tokio::test]
async fn deletion_between_run_reads_returns_unknown_model() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let model = replace_model(&store, "deleted", CUSTOMER);
    let result = read_training_result(
        || {
            store
                .model_map()
                .get_by_id(model)
                .unwrap()
                .ok_or_else(|| crate::graphql::refusal::model_not_found("model", model))
        },
        |_| {
            store.delete_model("deleted").unwrap();
            Ok(())
        },
    );
    assert_eq!(
        result.unwrap_err().extensions.unwrap().get("code").unwrap(),
        &async_graphql::Value::from("NOT_FOUND")
    );
}

#[tokio::test]
async fn read_errors_are_retried_only_when_training_changed() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    for retrain in [false, true] {
        let name = format!("read-error-{retrain}");
        let model = replace_model(&store, &name, CUSTOMER);
        let reads = Cell::new(0);
        let result = read_training_result(
            || Ok(store.model_map().get_by_id(model).unwrap().unwrap()),
            |_| {
                reads.set(reads.get() + 1);
                if reads.get() == 1 {
                    if retrain {
                        TestModel {
                            trained_run_id: 2,
                            ..TestModel::new(&name, CUSTOMER)
                        }
                        .replace(&store);
                    }
                    return Err(async_graphql::Error::new("cannot read clusters"));
                }
                Ok(())
            },
        );
        if retrain {
            assert_eq!(result.unwrap(), (2, ()));
            assert_eq!(reads.get(), 2);
        } else {
            assert_eq!(result.unwrap_err().message, "cannot read clusters");
            assert_eq!(reads.get(), 1);
        }
    }
}
