//! Tests of the clustering model type catalog, the training definition key
//! table and the custom defaults as GraphQL reads them.

use async_graphql::{
    EmptyMutation, EmptySubscription, InputType, Request, Schema, resolver_utils::EnumType,
};
use review_database::Role;
use serde_json::{Value, json};

use super::*;
use crate::graphql::TestSchema;

fn schema() -> Schema<ClusteringModelTypeQuery, EmptyMutation, EmptySubscription> {
    Schema::build(ClusteringModelTypeQuery, EmptyMutation, EmptySubscription).finish()
}

async fn query(text: &str) -> Value {
    let res = schema()
        .execute(Request::new(text).data(RoleGuard::Role(Role::SecurityMonitor)))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    res.data.into_json().expect("JSON data")
}

/// Returns `value` as a TOML value, built without the resolver's writer.
fn toml_value(value: &database::DefinitionValue) -> toml::Value {
    match value {
        database::DefinitionValue::String(s) => toml::Value::String((*s).to_string()),
        database::DefinitionValue::Integer(i) => toml::Value::Integer(*i),
        database::DefinitionValue::Float(f) => toml::Value::Float(*f),
        database::DefinitionValue::IntegerList(items) => {
            toml::Value::Array(items.iter().map(|i| toml::Value::Integer(*i)).collect())
        }
        database::DefinitionValue::Table(fields) => toml_table(fields),
        database::DefinitionValue::TableList(tables) => {
            toml::Value::Array(tables.iter().map(|fields| toml_table(fields)).collect())
        }
    }
}

fn toml_table(fields: &[database::FixedValue]) -> toml::Value {
    toml::Value::Table(
        fields
            .iter()
            .map(|field| (field.key.to_string(), toml_value(&field.value)))
            .collect(),
    )
}

/// Parses `text`, the text of one TOML value.
fn parse(text: &str) -> toml::Value {
    let mut table: toml::Table =
        toml::from_str(&format!("v = {text}")).unwrap_or_else(|e| panic!("{text}: {e}"));
    table.remove("v").expect("the value")
}

/// Returns the keys of the inline table `text` at its top level, in order.
fn top_level_keys(text: &str) -> Vec<String> {
    let body = text
        .strip_prefix("{ ")
        .and_then(|t| t.strip_suffix(" }"))
        .expect("an inline table");
    let mut keys = Vec::new();
    let mut depth = 0_i32;
    let mut start = 0;
    for (i, c) in body.char_indices() {
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            '=' if depth == 0 => {
                keys.push(body[start..i].trim().trim_start_matches(", ").to_string());
            }
            ',' if depth == 0 => start = i,
            _ => {}
        }
    }
    keys
}

fn enum_name<T: InputType>(value: &T) -> String {
    match value.to_value() {
        async_graphql::Value::Enum(name) => name.to_string(),
        other => panic!("not an enum: {other:?}"),
    }
}

const TYPES: &str = "{
    clusteringModelTypes {
        id version order rawEventKind method approach
        fixedValues { key value }
        operatorValues { name valueType optional min max defaultValue }
        minWindowSeconds detectionModels descriptionEn descriptionKo
    }
}";

#[tokio::test]
async fn the_rule_likeness_fields_are_those_of_the_catalog() {
    let data = query("{ clusteringModelTypes { id ruleLikeness ruleLikenessDefault } }").await;
    let expected: Vec<Value> = [
        ("http_url", true),
        ("tls_sni", false),
        ("conn_shape", false),
        ("http_request", false),
        ("dns_query", false),
        ("http_user_agent", true),
        ("process_command_line_windows", true),
        ("process_command_line_linux", true),
        ("http_url_profile", false),
    ]
    .into_iter()
    .map(|(id, likeness)| {
        json!({ "id": id, "ruleLikeness": likeness, "ruleLikenessDefault": false })
    })
    .collect();
    assert_eq!(data["clusteringModelTypes"], json!(expected));
}

#[tokio::test]
async fn http_url_version_4_is_returned_with_every_field() {
    let data = query(TYPES).await;
    let types = data["clusteringModelTypes"].as_array().unwrap();
    assert_eq!(types.len(), database::clustering_model_types().len());
    let http_url = database::clustering_model_type("http_url").unwrap();
    let entry = types.first().unwrap();
    assert_eq!(entry["id"], "http_url");
    assert_eq!(entry["version"], "4");
    assert_eq!(entry["order"], "0");
    assert_eq!(entry["rawEventKind"], "HTTP");
    assert_eq!(entry["method"], "MULTIDIMENSION");
    assert_eq!(entry["approach"], "PREFIX");
    assert_eq!(entry["minWindowSeconds"], 604_800);
    assert_eq!(
        entry["detectionModels"],
        json!([
            "LABEL_DB_MATCH",
            "FAR_OUTLIER",
            "REPEATED_OUTLIER",
            "SOURCE_CONCENTRATED_OUTLIER",
            "CLUSTER_NOVELTY",
            "CLUSTER_INFLOW_SURGE"
        ])
    );
    assert_eq!(entry["descriptionEn"], http_url.description_en);
    assert_eq!(entry["descriptionKo"], http_url.description_ko);

    let fixed = entry["fixedValues"].as_array().unwrap();
    assert_eq!(fixed.len(), 10);
    let keys: Vec<&str> = fixed.iter().map(|f| f["key"].as_str().unwrap()).collect();
    assert_eq!(
        keys,
        [
            "raw_event_kind",
            "method",
            "csv",
            "numbers_of_top_n",
            "precision",
            "min_token_length",
            "max_data_len",
            "long_pattern_len",
            "algorithm",
            "eps",
        ]
    );
    for (entry, expected) in fixed.iter().zip(http_url.fixed) {
        let text = entry["value"].as_str().unwrap();
        assert_eq!(parse(text), toml_value(&expected.value), "{}", expected.key);
    }
    let value = |key: &str| {
        fixed
            .iter()
            .find(|f| f["key"] == key)
            .and_then(|f| f["value"].as_str())
            .unwrap()
            .to_string()
    };
    assert_eq!(value("raw_event_kind"), "\"http\"");
    assert_eq!(value("eps"), "5.0");
    assert_eq!(value("precision"), "2");
    // `csv` is one inline table whose keys keep the catalog's order.
    let csv = value("csv");
    assert_eq!(
        top_level_keys(&csv),
        [
            "reader",
            "format",
            "prefix_columns",
            "slot_sizes",
            "time_column",
            "count_columns",
        ]
    );
    assert!(
        csv.contains("{ name = \"uri\", data_type = \"utf8\", weight = 2147483647.0 }"),
        "{csv}"
    );

    assert_eq!(
        entry["operatorValues"],
        json!([
            { "name": "sources", "valueType": "STRING_LIST", "optional": false,
              "min": null, "max": null, "defaultValue": null },
            { "name": "window_start", "valueType": "TIMESTAMP", "optional": false,
              "min": null, "max": null, "defaultValue": null },
            { "name": "window_end", "valueType": "TIMESTAMP", "optional": false,
              "min": null, "max": null, "defaultValue": null },
            { "name": "batch_size", "valueType": "INTEGER", "optional": false,
              "min": "10000", "max": "1000000", "defaultValue": "1000000" },
            { "name": "max_event_id_num", "valueType": "INTEGER", "optional": false,
              "min": "1", "max": "100", "defaultValue": "50" },
            { "name": "suspicious_tokens", "valueType": "STRING", "optional": true,
              "min": null, "max": null, "defaultValue": null },
            { "name": "data_store", "valueType": "TABLE", "optional": false,
              "min": null, "max": null, "defaultValue": null },
        ])
    );
}

#[tokio::test]
async fn every_catalog_type_equals_the_catalog() {
    let data = query(TYPES).await;
    let types = data["clusteringModelTypes"].as_array().unwrap();
    assert_eq!(types.len(), database::clustering_model_types().len());
    assert_eq!(
        types
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "http_url",
            "tls_sni",
            "conn_shape",
            "http_request",
            "dns_query",
            "http_user_agent",
            "process_command_line_windows",
            "process_command_line_linux",
            "http_url_profile"
        ]
    );
    let profile = types
        .iter()
        .find(|t| t["id"] == "http_url_profile")
        .unwrap();
    assert_eq!(profile["approach"], "JOINT");
    let csv = profile["fixedValues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["key"] == "csv")
        .unwrap()["value"]
        .as_str()
        .unwrap();
    assert!(
        csv.ends_with("mixed_distance = { prefix_distance_cap = 8 } }"),
        "{csv}"
    );
    for (entry, t) in types.iter().zip(database::clustering_model_types()) {
        assert_eq!(entry["id"], t.id);
        assert_eq!(entry["version"], t.version.to_string());
        assert_eq!(entry["order"], t.order.to_string());
        assert_eq!(
            entry["rawEventKind"],
            enum_name(&RawEventKind::from(t.raw_event_kind))
        );
        assert_eq!(entry["method"], enum_name(&ModelMethod::from(t.method)));
        assert_eq!(
            entry["approach"],
            enum_name(&ClusteringApproach::from(t.approach))
        );
        let detection_models: Vec<String> = t
            .detection_models
            .iter()
            .map(|m| enum_name(&DetectionModel::from(*m)))
            .collect();
        assert_eq!(entry["detectionModels"], json!(detection_models));
        let fixed = entry["fixedValues"].as_array().unwrap();
        assert_eq!(fixed.len(), t.fixed.len());
        for (entry, expected) in fixed.iter().zip(t.fixed) {
            assert_eq!(entry["key"], expected.key);
            assert_eq!(
                parse(entry["value"].as_str().unwrap()),
                toml_value(&expected.value)
            );
        }
        let values = entry["operatorValues"].as_array().unwrap();
        assert_eq!(values.len(), t.operator_values.len());
        for (entry, expected) in values.iter().zip(t.operator_values) {
            assert_eq!(entry["name"], expected.name);
            assert_eq!(
                entry["valueType"],
                enum_name(&TrainingValueType::from(expected.value_type))
            );
            assert_eq!(entry["optional"], expected.optional);
            if let Some(database::DefinitionValueRange::Integer { min, max }) = expected.range {
                assert_eq!(entry["min"], min.to_string());
                assert_eq!(entry["max"], max.to_string());
            } else {
                assert_eq!(entry["min"], Value::Null);
                assert_eq!(entry["max"], Value::Null);
            }
            match &expected.default {
                Some(default) => assert_eq!(
                    parse(entry["defaultValue"].as_str().unwrap()),
                    toml_value(default)
                ),
                None => assert_eq!(entry["defaultValue"], Value::Null),
            }
        }
    }
}

#[tokio::test]
async fn dns_query_and_the_centroid_types_are_served_as_the_catalog_holds() {
    let data = query(TYPES).await;
    let types = data["clusteringModelTypes"].as_array().unwrap();
    for (id, approach, models) in [
        (
            "dns_query",
            "PREFIX",
            vec![
                "FAR_OUTLIER",
                "REPEATED_OUTLIER",
                "SOURCE_CONCENTRATED_OUTLIER",
                "CLUSTER_NOVELTY",
                "CLUSTER_INFLOW_SURGE",
            ],
        ),
        (
            "conn_shape",
            "CENTROID",
            vec![
                "FAR_OUTLIER",
                "SOURCE_CONCENTRATED_OUTLIER",
                "CLUSTER_NOVELTY",
                "CLUSTER_INFLOW_SURGE",
                "EMERGING_PATTERN",
            ],
        ),
        (
            "http_request",
            "CENTROID",
            vec![
                "FAR_OUTLIER",
                "SOURCE_CONCENTRATED_OUTLIER",
                "CLUSTER_NOVELTY",
                "CLUSTER_INFLOW_SURGE",
                "EMERGING_PATTERN",
            ],
        ),
    ] {
        let entry = types.iter().find(|t| t["id"] == id).unwrap();
        assert_eq!(entry["approach"], approach, "{id}");
        assert_eq!(entry["detectionModels"], json!(models), "{id}");
        if approach == "CENTROID" {
            let csv = entry["fixedValues"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["key"] == "csv")
                .unwrap()["value"]
                .as_str()
                .unwrap();
            let parsed = parse(csv);
            assert_eq!(
                parsed,
                toml_value(
                    database::clustering_model_type(id)
                        .unwrap()
                        .fixed_value("csv")
                        .unwrap()
                ),
                "{id}"
            );
            assert_eq!(
                top_level_keys(csv),
                [
                    "reader",
                    "format",
                    "slot_sizes",
                    "time_column",
                    "count_columns"
                ],
                "{id}"
            );
            let columns = parsed["format"].as_array().unwrap();
            assert!(
                columns
                    .iter()
                    .any(|c| c.get("data_type").and_then(toml::Value::as_str) == Some("enum")),
                "{id}"
            );
            assert!(
                columns
                    .iter()
                    .any(|c| c.get("transform").and_then(toml::Value::as_str) == Some("log1p")),
                "{id}"
            );
        }
    }
}

#[test]
fn every_value_type_and_key_status_maps() {
    use database::{DefinitionKeyStatus as Status, DefinitionValueType as Type};

    let cases = [
        (Type::String, "STRING"),
        (Type::Timestamp, "TIMESTAMP"),
        (Type::Integer, "INTEGER"),
        (Type::Float, "FLOAT"),
        (Type::StringList, "STRING_LIST"),
        (Type::EndpointScope, "ENDPOINT_SCOPE"),
        (Type::IntegerList, "INTEGER_LIST"),
        (Type::Table, "TABLE"),
        (Type::TableList, "TABLE_LIST"),
    ];
    assert_eq!(cases.len(), TrainingValueType::items().len());
    for (value_type, name) in cases {
        assert_eq!(enum_name(&TrainingValueType::from(value_type)), name);
    }

    let cases = [
        (Status::Required, "REQUIRED"),
        (Status::RequiredForHostKind, "REQUIRED_FOR_HOST_KIND"),
        (Status::RequiredForNonHostKind, "REQUIRED_FOR_NON_HOST_KIND"),
        (Status::AbsentMeans, "ABSENT_MEANS"),
        (Status::Rejected, "REJECTED"),
        (Status::RequiredForCatalogType, "CATALOG_TYPE_ONLY"),
    ];
    assert_eq!(cases.len(), TrainingKeyStatus::items().len());
    for (status, name) in cases {
        assert_eq!(enum_name(&TrainingKeyStatus::from(status)), name);
    }
}

#[test]
fn values_are_written_as_toml_that_parses_back() {
    const NESTED: &[database::FixedValue] = &[
        database::FixedValue {
            key: "z first",
            value: database::DefinitionValue::String("a \"quoted\" \\ text"),
        },
        database::FixedValue {
            key: "a_second",
            value: database::DefinitionValue::TableList(&[
                &[database::FixedValue {
                    key: "w",
                    value: database::DefinitionValue::Float(-0.5),
                }],
                &[],
            ]),
        },
        database::FixedValue {
            key: "list",
            value: database::DefinitionValue::IntegerList(&[]),
        },
    ];
    let value = database::DefinitionValue::Table(NESTED);
    let text = value_text(&value);
    assert_eq!(
        text,
        r#"{ "z first" = 'a "quoted" \ text', a_second = [{ w = -0.5 }, {}], list = [] }"#
    );
    assert_eq!(parse(&text), toml_value(&value));
    let column = database::DefinitionValue::TableList(&[&[
        database::FixedValue {
            key: "name",
            value: database::DefinitionValue::String("duration"),
        },
        database::FixedValue {
            key: "data_type",
            value: database::DefinitionValue::String("int64"),
        },
        database::FixedValue {
            key: "weight",
            value: database::DefinitionValue::Float(1.0),
        },
        database::FixedValue {
            key: "transform",
            value: database::DefinitionValue::String("log1p"),
        },
    ]]);
    assert_eq!(parse(&value_text(&column)), toml_value(&column));
    assert!(value_text(&column).contains("transform = \"log1p\""));
    assert_eq!(value_text(&database::DefinitionValue::Float(2.0)), "2.0");
    assert_eq!(value_text(&database::DefinitionValue::Integer(-3)), "-3");
}

#[tokio::test]
async fn the_key_table_of_each_method_is_returned_in_order() {
    for (method, name) in [
        (database::ModelMethod::Multidimension, "MULTIDIMENSION"),
        (database::ModelMethod::Prefix, "PREFIX"),
        (database::ModelMethod::Timeseries, "TIMESERIES"),
    ] {
        let data = query(&format!(
            "{{ trainingDefinitionKeys(method: {name}) {{ key status description }} }}"
        ))
        .await;
        let expected: Vec<Value> = database::definition_keys(method)
            .iter()
            .map(|row| {
                json!({
                    "key": row.key,
                    "status": enum_name(&TrainingKeyStatus::from(row.status)),
                    "description": row.note,
                })
            })
            .collect();
        assert_eq!(data["trainingDefinitionKeys"], json!(expected), "{name}");
    }

    let data = query("{ trainingDefinitionKeys(method: PREFIX) { key status description } }").await;
    let rows = data["trainingDefinitionKeys"].as_array().unwrap();
    assert_eq!(
        rows.first().unwrap(),
        &json!({ "key": "type", "status": "REQUIRED", "description": null })
    );
    assert_eq!(
        rows.get(1).unwrap(),
        &json!({ "key": "type_version", "status": "CATALOG_TYPE_ONLY", "description": null })
    );
    assert!(
        rows.contains(&json!({ "key": "log_kind", "status": "REQUIRED", "description": null }))
    );
    assert!(rows.contains(&json!({
        "key": "max_token_length",
        "status": "ABSENT_MEANS",
        "description": "Absent means no limit.",
    })));
    let data =
        query("{ trainingDefinitionKeys(method: MULTIDIMENSION) { key status description } }")
            .await;
    let rows = data["trainingDefinitionKeys"].as_array().unwrap();
    let expected = database::definition_keys(database::ModelMethod::Multidimension);
    for (key, status) in [
        ("csv.mixed_distance", "ABSENT_MEANS"),
        ("csv.format", "REQUIRED"),
        ("min_cluster_size", "ABSENT_MEANS"),
    ] {
        let row = rows.iter().find(|r| r["key"] == key).unwrap();
        let note = expected
            .iter()
            .find(|r| r.key == key)
            .unwrap()
            .note
            .unwrap();
        assert_eq!(
            *row,
            json!({"key": key, "status": status, "description": note})
        );
    }
    assert!(
        rows.iter().find(|r| r["key"] == "csv.format").unwrap()["description"]
            .as_str()
            .unwrap()
            .contains("transform")
    );
    let slot = rows
        .iter()
        .position(|r| r["key"] == "csv.slot_sizes")
        .unwrap();
    assert_eq!(rows.get(slot + 1).unwrap()["key"], "csv.mixed_distance");
}

#[tokio::test]
async fn custom_defaults_are_returned_per_method_with_csv_only_for_a_multidimension_kind() {
    for (method, name) in [
        (database::ModelMethod::Multidimension, "MULTIDIMENSION"),
        (database::ModelMethod::Prefix, "PREFIX"),
        (database::ModelMethod::Timeseries, "TIMESERIES"),
    ] {
        for (kind, catalog_id) in [
            ("", None),
            ("HTTP", Some("http_url")),
            ("TLS", Some("tls_sni")),
            ("CONN", Some("conn_shape")),
            ("DNS", Some("dns_query")),
            ("DNS_QUERY", None),
        ] {
            let arguments = if kind.is_empty() {
                format!("(method: {name})")
            } else {
                format!("(method: {name}, rawEventKind: {kind})")
            };
            let data = query(&format!(
                "{{ customTrainingDefaults{arguments} {{ key value }} }}"
            ))
            .await;
            let entries = data["customTrainingDefaults"].as_array().unwrap();
            let defaults = database::custom_defaults(method);
            let with_csv = method == database::ModelMethod::Multidimension && catalog_id.is_some();
            assert_eq!(
                entries.len(),
                defaults.len() + usize::from(with_csv),
                "{arguments}"
            );
            for (entry, expected) in entries.iter().zip(defaults) {
                assert_eq!(entry["key"], expected.key, "{arguments}");
                assert_eq!(
                    parse(entry["value"].as_str().unwrap()),
                    toml_value(&expected.value),
                    "{arguments}"
                );
            }
            if with_csv {
                let csv = entries.last().unwrap();
                assert_eq!(csv["key"], "csv");
                let expected = toml_value(
                    database::clustering_model_type(catalog_id.unwrap())
                        .unwrap()
                        .fixed_value("csv")
                        .unwrap(),
                );
                assert_eq!(parse(csv["value"].as_str().unwrap()), expected);
            } else {
                assert!(
                    entries.iter().all(|entry| entry["key"] != "csv"),
                    "{arguments}"
                );
            }
        }
    }

    let data = query(
        "{ customTrainingDefaults(method: MULTIDIMENSION, rawEventKind: HTTP) { key value } }",
    )
    .await;
    let entries = data["customTrainingDefaults"].as_array().unwrap();
    let size = entries
        .iter()
        .position(|entry| entry["key"] == "min_cluster_size")
        .unwrap();
    assert_eq!(entries.get(size).unwrap()["value"], "3");
    assert_eq!(entries.get(size + 1).unwrap()["key"], "csv");

    let data = query("{ customTrainingDefaults(method: PREFIX) { key value } }").await;
    assert_eq!(
        data["customTrainingDefaults"],
        json!([
            { "key": "type", "value": "\"custom\"" },
            { "key": "batch_size", "value": "1000000" },
            { "key": "max_event_id_num", "value": "25" },
            { "key": "min_token_length", "value": "2" },
            { "key": "long_pattern_len", "value": "16000" },
        ])
    );
}

#[tokio::test]
async fn the_queries_take_the_training_definition_roles() {
    const QUERY: &str = "{
        clusteringModelTypes { id }
        trainingDefinitionKeys(method: PREFIX) { key }
        customTrainingDefaults(method: PREFIX) { key }
    }";
    let schema = TestSchema::new().await;
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        let res = schema
            .execute_as_scoped_user(QUERY, role, Some(vec![7]))
            .await;
        assert!(res.errors.is_empty(), "{role:?}: {:?}", res.errors);
    }
    let res = schema.schema.execute(Request::new(QUERY)).await;
    assert_eq!(res.errors.first().unwrap().message, "Forbidden");
}

#[test]
fn training_read_times_keep_their_nanoseconds() {
    let at = timestamp(1_773_586_804_123_456_789).unwrap();
    assert_eq!(at.to_string(), "2026-03-15T15:00:04.123456789Z");
    let at = timestamp(i64::MIN).unwrap();
    assert_eq!(at.to_string(), "1677-09-21T00:12:43.145224192Z");
}

#[tokio::test]
async fn host_catalog_metadata_and_csv_defaults_come_from_recipes() {
    let result = query("{ clusteringModelTypes { id sourceColumn { kind name } osFamily operatorValues { name valueType } } customTrainingDefaults(method: MULTIDIMENSION, rawEventKind: PROCESS_CREATE) { key value } trainingDefinitionKeys(method: MULTIDIMENSION) { key status } }").await;
    let types = result["clusteringModelTypes"].as_array().unwrap();
    let http = types
        .iter()
        .find(|entry| entry["id"] == "http_url")
        .unwrap();
    assert_eq!(
        http["sourceColumn"],
        json!({"kind":"IP", "name":"orig_addr"})
    );
    assert!(http["osFamily"].is_null());
    let csv = result["customTrainingDefaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key"] == "csv")
        .unwrap();
    for os in ["windows", "linux"] {
        let id = format!("process_command_line_{os}");
        let entry = types.iter().find(|entry| entry["id"] == id).unwrap();
        assert_eq!(
            entry["sourceColumn"],
            json!({"kind":"ENDPOINT", "name":"endpoint_id"})
        );
        assert_eq!(entry["osFamily"], os);
        assert!(
            entry["operatorValues"]
                .as_array()
                .unwrap()
                .contains(&json!({"name":"endpoint_scope", "valueType":"ENDPOINT_SCOPE"}))
        );
        let recipe = database::clustering_model_type(&id).unwrap();
        assert_eq!(
            parse(csv["value"].as_str().unwrap()),
            toml_value(recipe.fixed_value("csv").unwrap())
        );
    }
    let keys = result["trainingDefinitionKeys"].as_array().unwrap();
    for key in ["endpoint_scope", "os_family"] {
        assert!(keys.contains(&json!({"key":key, "status":"REQUIRED_FOR_HOST_KIND"})));
    }
    assert!(keys.contains(&json!({"key":"sources", "status":"REQUIRED_FOR_NON_HOST_KIND"})));
}

#[tokio::test]
async fn emerging_pattern_is_listed_only_for_raw_event_centroid_types() {
    let data = query(TYPES).await;
    for entry in data["clusteringModelTypes"].as_array().unwrap() {
        let models = entry["detectionModels"].as_array().unwrap();
        assert_eq!(
            models.contains(&json!("EMERGING_PATTERN")),
            entry["approach"] == "CENTROID" && entry["method"] == "MULTIDIMENSION",
            "{}",
            entry["id"],
        );
    }
}
