//! Tests of the answer and the log entry of a store failure: the shared
//! function by itself, and the places whose read a test can make fail.

use std::sync::Arc;

use anyhow::anyhow;
use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema};
use review_database::{
    ChannelFields, ChannelSegment, Iterable, ModelInstance, Store, event::Direction,
};
use review_protocol::types::EndpointScope;

use super::{
    STORE_FAILURE, store_failure,
    test_support::{answered, assert_store_failure},
};
use crate::graphql::{
    MockAgentManager, TestSchema,
    customer_deletion_guard::{check_customers, check_hostnames, test_support::put_running_job},
    engine_instance::round_filter_report,
    host_scope::{check_groups, customer_groups},
    logging_test_support::CapturedEvents,
    model_test_support::TestModel,
    training_test_support::write_group_policy,
};

type RawDb = rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>;

const CUSTOMER: u32 = 7;
const HOST: &str = "sensor.example.com";
const GROUP: &str = "6f1e2d3c-4b5a-4987-8a6b-5c4d3e2f1a0b";
/// The names of tables in review-database.
const CHANNELS: &str = "channels";
const DELETION_JOBS: &str = "customer data deletion jobs";
const CURRENT_DOCUMENTS: &str = "senta endpoint current documents";
const ENGINE_INSTANCES: &str = "engine instances";
const ENROLLMENT_ATTEMPTS: &str = "senta endpoint enrollment attempts";
const TRAINING_FILTER_REPORTS: &str = "training filter reports";
/// A value no table decodes.
const UNDECODABLE: [u8; 1] = [0xff];

/// Returns a schema on a store that `fill` populates and whose rows `edit`
/// then changes in the closed database.
async fn schema_with(fill: impl FnOnce(&Store), edit: impl FnOnce(&RawDb)) -> TestSchema {
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    fill(&Store::new(dir.path(), backup.path(), None).unwrap());
    {
        // Every column family of an existing database has to be opened with
        // it.
        let path = dir.path().join("states.db");
        let options = rocksdb::Options::default();
        let families = rocksdb::DB::list_cf(&options, &path).unwrap();
        edit(&RawDb::open_cf(&options, &path, families).unwrap());
    }
    TestSchema::new_in(Arc::new(MockAgentManager {}), dir).await
}

/// Makes every row of `table` undecodable, of which there is at least one.
fn break_rows(db: &RawDb, table: &str) {
    let family = db.cf_handle(table).unwrap();
    let keys: Vec<_> = db
        .iterator_cf(family, rocksdb::IteratorMode::Start)
        .map(|row| row.unwrap().0)
        .collect();
    assert!(!keys.is_empty(), "{table} has no row");
    for key in keys {
        db.put_cf(family, key, UNDECODABLE).unwrap();
    }
}

/// Runs `read` on the store of `schema`, and asserts that its failure is
/// answered with the fixed text and logged once as `operation`.
fn assert_read_fails<T>(
    schema: &TestSchema,
    operation: &str,
    read: impl FnOnce(&Store) -> async_graphql::Result<T>,
) {
    let (events, _guard) = CapturedEvents::start();
    let Err(error) = read(&schema.store()) else {
        panic!("{operation}: the read succeeded");
    };
    assert_store_failure(&answered(error), &events, operation);
}

/// Runs `query`, and asserts the same of its failure.
async fn assert_query_fails(schema: &TestSchema, operation: &str, query: &str) {
    let (events, _guard) = CapturedEvents::start();
    let response = schema.execute_as_system_admin(query).await;
    assert_store_failure(&response.errors, &events, operation);
}

struct FailingQuery;

#[Object]
impl FailingQuery {
    async fn row(&self) -> async_graphql::Result<bool> {
        let error = anyhow!("no route from alice-laptop at 192.0.2.7")
            .context("reading the row of bob at 2001:db8::9");
        Err(store_failure("cannot read label DB", &error))
    }
}

#[tokio::test]
async fn the_answer_holds_no_part_of_the_error_and_the_log_holds_all_of_it() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "the_answer_holds_no_part_of_the_error_and_the_log_holds_all_of_it",
    ) {
        return;
    }
    let schema = Schema::new(FailingQuery, EmptyMutation, EmptySubscription);
    let (events, _guard) = CapturedEvents::start();
    let response = schema.execute("{ row }").await;

    let serialized = serde_json::to_value(&response).unwrap();
    assert_eq!(
        serialized,
        serde_json::json!({
            "data": null,
            "errors": [{
                "message": STORE_FAILURE,
                "locations": [{ "line": 1, "column": 3 }],
                "path": ["row"],
            }],
        })
    );
    let text = serialized.to_string();
    for private in ["alice", "192.0.2.7", "bob", "2001:db8::9", "label DB"] {
        assert!(!text.contains(private), "{private}: {text}");
    }
    assert_eq!(
        events.errors(),
        [
            "cannot read label DB: reading the row of bob at 2001:db8::9: no route from \
             alice-laptop at 192.0.2.7"
        ]
    );
    assert_eq!(events.messages(), events.errors());
}

#[tokio::test]
async fn an_unreadable_deletion_job_fails_every_check_of_it() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_deletion_job_fails_every_check_of_it",
    ) {
        return;
    }
    let schema = schema_with(
        |store| put_running_job(store, CUSTOMER, &[HOST]),
        |db| break_rows(db, DELETION_JOBS),
    )
    .await;
    assert_read_fails(
        &schema,
        "cannot check for a customer data deletion: reading the deletion job of customer 7",
        |store| check_customers(store, [CUSTOMER]),
    );
    assert_read_fails(&schema, "reading the customer deletion jobs", |store| {
        check_hostnames(store, [HOST])
    });
    assert_query_fails(
        &schema,
        "reading the deletion job of customer 7",
        r#"mutation {
            buildEndpointRulePack(
                customerId: "7",
                selection: {
                    sources: [SIGMA_HQ],
                    severityThreshold: HIGH,
                    includedRules: [],
                    excludedRules: []
                }
            ) { packSha256 }
        }"#,
    )
    .await;
}

#[tokio::test]
async fn unreadable_channels_fail_every_operation_on_them() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "unreadable_channels_fail_every_operation_on_them",
    ) {
        return;
    }
    let mut id = 0;
    let schema = schema_with(
        |store| {
            let line = ChannelFields {
                store_all: None,
                name: "line".to_string(),
                segment: ChannelSegment::Unspecified,
                members: vec![],
            };
            id = store.channels_map().add(CUSTOMER, &line).unwrap();
        },
        |db| break_rows(db, CHANNELS),
    )
    .await;
    let line = r#"{ name: "line", segment: UNSPECIFIED, members: [] }"#;
    for (operation, query) in [
        (
            "cannot read the channels",
            r#"{ channels(customerId: "7") { id } }"#.to_string(),
        ),
        (
            "cannot write a channel",
            format!(r#"mutation {{ insertChannel(customerId: "7", channel: {line}) }}"#),
        ),
        (
            "cannot read a channel",
            format!(
                r#"mutation {{
                    updateChannel(customerId: "7", id: "{id}", old: {line}, new: {line})
                }}"#
            ),
        ),
        (
            "cannot write a channel",
            format!(r#"mutation {{ removeChannel(customerId: "7", id: "{id}") }}"#),
        ),
    ] {
        assert_query_fails(&schema, operation, &query).await;
    }
}

#[tokio::test]
async fn an_unreadable_enrollment_attempt_fails_its_approval() {
    const SPKI_HASH: [u8; 32] = [0x11; 32];

    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_enrollment_attempt_fails_its_approval",
    ) {
        return;
    }
    let attempt = uuid::Uuid::parse_str(GROUP).unwrap();
    let schema = schema_with(
        |_| {},
        |db| {
            let key = [&SPKI_HASH[..], attempt.as_bytes()].concat();
            db.put_cf(db.cf_handle(ENROLLMENT_ATTEMPTS).unwrap(), key, UNDECODABLE)
                .unwrap();
        },
    )
    .await;
    assert_query_fails(
        &schema,
        &format!("reading enrollment attempt {attempt}"),
        &format!(
            r#"mutation {{
                resolveEndpointEnrollment(
                    spkiHash: "{}", attemptId: "{attempt}", resolution: {{ approve: "a.b.c" }}
                )
            }}"#,
            "11".repeat(SPKI_HASH.len())
        ),
    )
    .await;
}

#[tokio::test]
async fn an_unreadable_endpoint_policy_fails_the_group_reads() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_endpoint_policy_fails_the_group_reads",
    ) {
        return;
    }
    let schema = schema_with(
        |store| write_group_policy(store, CUSTOMER, GROUP, "a.b.c", 1),
        |db| break_rows(db, CURRENT_DOCUMENTS),
    )
    .await;
    assert_read_fails(
        &schema,
        &format!("cannot read current policy for customer 7, group {GROUP:?}"),
        |store| {
            check_groups(
                store,
                CUSTOMER,
                &EndpointScope::Groups(vec![GROUP.to_string()]),
            )
        },
    );
    assert_read_fails(
        &schema,
        "cannot read current endpoint policies of customer 7",
        |store| customer_groups(store, CUSTOMER),
    );
}

#[tokio::test]
async fn an_unreadable_training_filter_report_fails_its_field() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_training_filter_report_fails_its_field",
    ) {
        return;
    }
    let mut run_id = 0;
    let schema = schema_with(
        |store| {
            TestModel::new("model", CUSTOMER).replace(store);
            let model = store.model_map().iter(Direction::Forward, None).next();
            run_id = model.unwrap().unwrap().trained_run_id;
        },
        |db| {
            // The report of whichever of the first runs trained the model.
            let family = db.cf_handle(TRAINING_FILTER_REPORTS).unwrap();
            for id in 0_u32..16 {
                db.put_cf(family, id.to_be_bytes(), UNDECODABLE).unwrap();
            }
        },
    )
    .await;
    assert_query_fails(
        &schema,
        &format!("cannot read training filter report for run {run_id}"),
        "{ models { edges { node { trainingFilterReport { endpointSources } } } } }",
    )
    .await;
}

/// The query reads the state and the statuses of the instance from the same
/// row before the report, so this calls the read of the report by itself.
#[tokio::test]
async fn an_unreadable_engine_instance_fails_the_round_filter_report() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_engine_instance_fails_the_round_filter_report",
    ) {
        return;
    }
    let instance = ModelInstance {
        node_id: 3,
        agent_key: "001.reconverge".to_string(),
    };
    let schema = schema_with(
        |_| {},
        |db| {
            let key = [
                &instance.node_id.to_be_bytes()[..],
                instance.agent_key.as_bytes(),
            ]
            .concat();
            db.put_cf(db.cf_handle(ENGINE_INSTANCES).unwrap(), key, UNDECODABLE)
                .unwrap();
        },
    )
    .await;
    assert_read_fails(
        &schema,
        "cannot read round filter report for node 3, agent \"001.reconverge\", detector 1, \
         model \"model\"",
        |store| round_filter_report(store, &instance, 1, "model"),
    );
}
