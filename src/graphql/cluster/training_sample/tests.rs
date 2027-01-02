//! The stored training sample through GraphQL.

use bincode::Options;
use review_database::{
    ClusterColumnValue, ClusterSample, ClusterValue, SampleCluster, SampleColumn, SampleColumnKind,
    Store,
};
use serde_json::{Value, json};

use crate::graphql::logging_test_support::CapturedEvents;
use crate::graphql::model_test_support::{TestModel, data, replace_model, single_error};
use crate::graphql::store_failure::test_support::{assert_store_failure, overwrite_rows};
use crate::graphql::{Role, TestSchema};

const CUSTOMER: u32 = 1;
const OTHER_CUSTOMER: u32 = 2;
const MISSING_MODEL: u32 = 99;
const ROLES: [Role; 4] = [
    Role::SystemAdministrator,
    Role::SecurityAdministrator,
    Role::SecurityManager,
    Role::SecurityMonitor,
];
const WITHOUT_RECORDS: &str = "trainedRunId eventCount clusterCount outlierCount
    columns { columnIndex scale { log subtract multiply } texts }
    clusters { clusterId size columnValues { columnIndex common { value uniform } median } }";
/// Four records of two `f32` and two `u8` columns.
const RECORDS: [u8; 56] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3f, 0x00, 0x00, 0x80, 0xbf, 0x00, 0x00, //
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x3f, 0x00, 0x00, 0x00, 0x40, 0x00, 0x01, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xbe, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, //
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00, 0x90, 0xc0, 0x01, 0x00,
];
const RECORDS_BASE64: &str =
    "AQAAAAAAAD8AAIC/AAABAAAAAABAPwAAAEAAAQAAAAAAAIC+AAAAAP8B/////wAAQEAAAJDAAQA=";

fn number(column: u32, log: bool, subtract: f64, multiply: f64) -> SampleColumn {
    SampleColumn {
        column,
        kind: SampleColumnKind::Number {
            log,
            subtract,
            multiply,
        },
    }
}

fn texts(column: u32, values: &[&str]) -> SampleColumn {
    SampleColumn {
        column,
        kind: SampleColumnKind::Enum {
            values: values.iter().map(ToString::to_string).collect(),
        },
    }
}

fn common(column: u32, value: &str, uniform: bool) -> ClusterColumnValue {
    ClusterColumnValue {
        column,
        value: ClusterValue::Common {
            value: value.to_string(),
            uniform,
        },
    }
}

fn median(column: u32, value: f64) -> ClusterColumnValue {
    ClusterColumnValue {
        column,
        value: ClusterValue::Median(value),
    }
}

/// A sample whose lists are in no sorted order.
fn sample() -> ClusterSample {
    ClusterSample {
        // Above 2^53, so that a detour through a float would show.
        event_count: 9_007_199_254_740_993,
        cluster_count: 12,
        outlier_count: 345,
        columns: vec![
            texts(3, &["443", "80"]),
            number(5, true, 1.5, 0.25),
            texts(8, &["tls", ""]),
            number(6, false, -2.0, 0.5),
        ],
        clusters: vec![
            SampleCluster {
                cluster_id: 1,
                size: 290,
                values: vec![
                    common(3, "443", true),
                    median(5, 1200.0),
                    common(8, "tls", false),
                    median(6, -1.5),
                ],
            },
            SampleCluster {
                cluster_id: 0,
                size: 5,
                values: vec![
                    common(3, "", true),
                    median(5, f64::NAN),
                    ClusterColumnValue {
                        column: 8,
                        value: ClusterValue::Missing,
                    },
                    median(6, f64::INFINITY),
                ],
            },
        ],
        records: RECORDS.to_vec(),
    }
}

/// What [`WITHOUT_RECORDS`] answers for [`sample`] of the run `run`.
fn answer(run: u32) -> Value {
    json!({
        "trainedRunId": run.to_string(),
        "eventCount": "9007199254740993",
        "clusterCount": "12",
        "outlierCount": "345",
        "columns": [
            { "columnIndex": "3", "scale": null, "texts": ["443", "80"] },
            {
                "columnIndex": "5",
                "scale": { "log": true, "subtract": 1.5, "multiply": 0.25 },
                "texts": null,
            },
            { "columnIndex": "8", "scale": null, "texts": ["tls", ""] },
            {
                "columnIndex": "6",
                "scale": { "log": false, "subtract": -2.0, "multiply": 0.5 },
                "texts": null,
            },
        ],
        "clusters": [
            {
                "clusterId": "1",
                "size": "290",
                "columnValues": [
                    {
                        "columnIndex": "3",
                        "common": { "value": "443", "uniform": true },
                        "median": null,
                    },
                    { "columnIndex": "5", "common": null, "median": 1200.0 },
                    {
                        "columnIndex": "8",
                        "common": { "value": "tls", "uniform": false },
                        "median": null,
                    },
                    { "columnIndex": "6", "common": null, "median": -1.5 },
                ],
            },
            {
                "clusterId": "0",
                "size": "5",
                "columnValues": [
                    {
                        "columnIndex": "3",
                        "common": { "value": "", "uniform": true },
                        "median": null,
                    },
                    { "columnIndex": "5", "common": null, "median": null },
                    { "columnIndex": "8", "common": null, "median": null },
                    { "columnIndex": "6", "common": null, "median": null },
                ],
            },
        ],
    })
}

/// Trains the model `name` by the run `run`, with `sample`. Returns its id.
fn train(
    store: &Store,
    name: &str,
    customer_id: u32,
    run: u32,
    sample: Option<ClusterSample>,
) -> u32 {
    TestModel {
        trained_run_id: run,
        sample,
        ..TestModel::new(name, customer_id)
    }
    .replace(store)
}

fn query(model: impl std::fmt::Display, fields: &str) -> String {
    format!("{{ trainingSample(model: \"{model}\") {{ {fields} }} }}")
}

async fn read(schema: &TestSchema, model: u32, fields: &str) -> Value {
    data(schema.execute_as_system_admin(&query(model, fields)).await)["trainingSample"].clone()
}

#[tokio::test]
async fn the_answer_is_the_stored_sample() {
    let schema = TestSchema::new().await;
    let model = train(&schema.store(), "m", CUSTOMER, 7, Some(sample()));

    assert_eq!(read(&schema, model, WITHOUT_RECORDS).await, answer(7));
    let mut expected = answer(7);
    expected["records"] = RECORDS_BASE64.into();
    let fields = format!("{WITHOUT_RECORDS} records");
    assert_eq!(read(&schema, model, &fields).await, expected);
}

#[tokio::test]
async fn empty_records_are_an_empty_text() {
    let schema = TestSchema::new().await;
    let stored = ClusterSample {
        records: Vec::new(),
        ..sample()
    };
    let model = train(&schema.store(), "m", CUSTOMER, 7, Some(stored));

    assert_eq!(
        read(&schema, model, "records").await,
        json!({ "records": "" })
    );
}

#[tokio::test]
async fn a_scale_that_is_not_finite_is_an_error_only_if_selected() {
    let schema = TestSchema::new().await;
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        for (field, other, column) in [
            ("subtract", "multiply", number(41, true, value, 2.0)),
            ("multiply", "subtract", number(41, true, 2.0, value)),
        ] {
            let stored = ClusterSample {
                columns: vec![number(40, false, 1.0, 1.0), column],
                ..sample()
            };
            let model = train(&schema.store(), "m", CUSTOMER, 7, Some(stored));

            let fields = format!("columns {{ scale {{ {field} }} }}");
            let response = schema.execute_as_system_admin(&query(model, &fields)).await;
            assert_eq!(
                single_error(&response).0,
                format!("the stored `{field}` of column 41 is not finite")
            );

            let fields = format!("columns {{ columnIndex scale {{ log {other} }} }}");
            assert_eq!(
                read(&schema, model, &fields).await["columns"][1],
                json!({ "columnIndex": "41", "scale": { "log": true, other: 2.0 } })
            );
        }
    }
}

#[tokio::test]
async fn a_model_without_a_sample_answers_null() {
    let schema = TestSchema::new().await;
    let model = replace_model(&schema.store(), "never", CUSTOMER);
    assert_eq!(read(&schema, model, "records").await, Value::Null);

    let model = train(&schema.store(), "once", CUSTOMER, 7, Some(sample()));
    assert_ne!(read(&schema, model, "records").await, Value::Null);
    train(&schema.store(), "once", CUSTOMER, 8, None);
    assert_eq!(read(&schema, model, "records").await, Value::Null);
}

#[tokio::test]
async fn training_again_answers_the_new_sample_and_run() {
    let schema = TestSchema::new().await;
    let first = ClusterSample {
        event_count: 1,
        records: vec![1],
        ..sample()
    };
    let model = train(&schema.store(), "m", CUSTOMER, 7, Some(first));
    assert_eq!(
        read(&schema, model, "trainedRunId").await["trainedRunId"],
        "7"
    );

    assert_eq!(
        train(&schema.store(), "m", CUSTOMER, 8, Some(sample())),
        model
    );
    assert_eq!(read(&schema, model, WITHOUT_RECORDS).await, answer(8));
    let response = schema
        .execute_as_system_admin(&format!(
            "{{ trainingSample(model: {model}) {{ trainedRunId records }}
                models {{ nodes {{ trainedRunId }} }} }}"
        ))
        .await;
    assert_eq!(
        data(response),
        json!({
            "trainingSample": { "trainedRunId": "8", "records": RECORDS_BASE64 },
            "models": { "nodes": [{ "trainedRunId": "8" }] },
        })
    );
}

#[tokio::test]
async fn access_is_checked_before_the_sample_is_read() {
    let schema = TestSchema::new().await;
    let (own, other, other_without) = {
        let store = schema.store();
        (
            train(&store, "own", CUSTOMER, 7, Some(sample())),
            train(&store, "other", OTHER_CUSTOMER, 7, Some(sample())),
            train(&store, "without", OTHER_CUSTOMER, 7, None),
        )
    };
    for role in ROLES {
        let run = |query: String| {
            let schema = &schema;
            async move {
                schema
                    .execute_as_scoped_user(&query, role, Some(vec![CUSTOMER]))
                    .await
            }
        };
        let response = run(query(own, "trainedRunId")).await;
        assert_eq!(
            data(response),
            json!({ "trainingSample": { "trainedRunId": "7" } })
        );
        for (model, stored) in [
            (other, json!({ "trainedRunId": "7" })),
            (other_without, Value::Null),
        ] {
            let response = run(query(model, "trainedRunId")).await;
            if role == Role::SystemAdministrator {
                // A System Administrator has the models of every customer.
                assert_eq!(data(response), json!({ "trainingSample": stored }));
            } else {
                assert_eq!(single_error(&response), ("Forbidden".into(), Value::Null));
            }
        }
        let response = run(query(MISSING_MODEL, "trainedRunId")).await;
        assert_eq!(
            single_error(&response).1,
            json!({ "code": "NOT_FOUND", "field": "model", "value": "99" })
        );
        let response = run(query("one", "trainedRunId")).await;
        assert_eq!(single_error(&response).0, "invalid digit found in string");
    }

    // Every role may read, so a caller with none of them has no role at all.
    for model in [own, other, other_without, MISSING_MODEL] {
        let response = schema.schema.execute(query(model, "trainedRunId")).await;
        assert_eq!(single_error(&response).0, "Forbidden");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_sample_that_cannot_be_read_leaks_nothing_of_it() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "a_sample_that_cannot_be_read_leaks_nothing_of_it",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let model = {
        let store = Store::new(dir.path(), backup.path(), None).unwrap();
        train(&store, "m", CUSTOMER, 7, Some(sample()))
    };
    // The row differs in one byte if only `log` differs. bincode quotes a
    // byte there that is no boolean in its error.
    let row = |log| {
        let mut sample = sample();
        sample.columns[1] = number(5, log, 1.5, 0.25);
        bincode::DefaultOptions::new()
            .serialize(&(7_u32, sample))
            .unwrap()
    };
    let (mut damaged, without_log) = (row(true), row(false));
    let log = damaged
        .iter()
        .zip(&without_log)
        .position(|(with, without)| with != without)
        .unwrap();
    damaged[log] = 0xab;
    let cause = bincode::DefaultOptions::new()
        .deserialize::<(u32, ClusterSample)>(&damaged)
        .unwrap_err();
    assert!(cause.to_string().contains("171"), "{cause}");
    assert_eq!(overwrite_rows(dir.path(), "model samples", &damaged), 1);

    let manager = std::sync::Arc::new(crate::graphql::MockAgentManager {});
    let schema = TestSchema::new_in(manager, dir).await;
    let (events, _guard) = CapturedEvents::start();
    let response = schema
        .execute_as_system_admin(&query(model, "trainedRunId"))
        .await;
    assert_store_failure(&response.errors, &events, "cannot read training sample");
    assert_eq!(
        events.errors(),
        [format!(
            "cannot read training sample: decoding sample for model {model}: \
             the stored sample is malformed"
        )]
    );
    assert!(!events.rendered().contains("171"), "{}", events.rendered());

    // Reading the model and its clusters does not read the sample.
    let response = schema
        .execute_as_system_admin(&format!(
            "{{ models {{ nodes {{ trainedRunId }} }} clusters(model: {model}) {{ totalCount }} }}"
        ))
        .await;
    assert!(response.errors.is_empty(), "{response:?}");
}
