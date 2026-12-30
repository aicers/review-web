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
    EntryKind, STORE_FAILURE, StoreResultExt, store_failure,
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

#[test]
fn result_boundaries_preserve_success_without_logging() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "result_boundaries_preserve_success_without_logging",
    ) {
        return;
    }
    let (events, _guard) = CapturedEvents::start();
    assert_eq!(Ok(7).map_store_failure("read").unwrap(), 7);
    assert_eq!(
        Ok(8).map_store_write("write", EntryKind::Network).unwrap(),
        8
    );
    assert_eq!(Ok(9).map_store_failure_as_anyhow("read").unwrap(), 9);
    assert_eq!(events.messages(), Vec::<String>::new());
}

#[test]
fn mixed_helper_failure_is_sanitized_and_logged_once() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "mixed_helper_failure_is_sanitized_and_logged_once",
    ) {
        return;
    }
    let (events, _guard) = CapturedEvents::start();
    let result: anyhow::Result<()> = Err(anyhow!("private row").context("private table"));
    let error = result.map_store_failure_as_anyhow("read").unwrap_err();
    assert_eq!(error.to_string(), STORE_FAILURE);
    assert_eq!(events.errors(), ["read: private table: private row"]);
    assert_eq!(events.messages(), events.errors());
}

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

#[tokio::test]
async fn an_unreadable_installation_backup_state_returns_a_store_failure() {
    const META: &str = "meta";
    const BACKUP_STATE: &[u8] = b"installation backup state";

    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_installation_backup_state_returns_a_store_failure",
    ) {
        return;
    }
    let schema = schema_with(
        |_| {},
        |db| {
            db.put_cf(db.cf_handle(META).unwrap(), BACKUP_STATE, UNDECODABLE)
                .unwrap();
        },
    )
    .await;
    let (events, _guard) = CapturedEvents::start();
    let response = schema
        .execute_as_system_admin("{ installationBackup { observed setUp } }")
        .await;
    assert_eq!(response.data, async_graphql::Value::Null);
    assert_store_failure(
        &response.errors,
        &events,
        "cannot read the installation backup state",
    );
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
    assert_query_fails(
        &schema,
        "cannot read customer data deletion job",
        r#"{ customerDataDeletionResult(customerId: "7") { customerId } }"#,
    )
    .await;
    assert_read_fails(
        &schema,
        "cannot check for a customer data deletion: reading the deletion job of customer 7",
        |store| check_customers(store, [CUSTOMER]),
    );
    assert_read_fails(&schema, "cannot read the customer deletion jobs", |store| {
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

#[test]
fn shared_write_refusals_are_safe_under_context_and_not_logged() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "shared_write_refusals_are_safe_under_context_and_not_logged",
    ) {
        return;
    }
    let (events, _guard) = CapturedEvents::start();
    for (cause, code, sentence) in [
        (
            review_database::EntryError::Taken,
            "NAME_TAKEN",
            "the network name is used already; choose another one",
        ),
        (
            review_database::EntryError::Empty,
            "NAME_INVALID",
            "the network name must not be empty",
        ),
        (
            review_database::EntryError::Changed,
            "ENTRY_CHANGED",
            "somebody changed the network in the meantime; read it again",
        ),
        (
            review_database::EntryError::NotFound,
            "NOT_FOUND",
            "there is no such network",
        ),
    ] {
        for contextual in [false, true] {
            let mut error = anyhow::Error::new(cause);
            if contextual {
                error = error.context("another customer's private row");
            }
            let answer = Err::<(), _>(error)
                .map_store_write("cannot update a network", EntryKind::Network)
                .unwrap_err();
            assert_eq!(answer.message, sentence);
            assert_eq!(
                answer.extensions.unwrap().get("code"),
                Some(&async_graphql::Value::from(code))
            );
        }
    }
    let csv = super::store_write(
        "cannot insert CSV column extras",
        EntryKind::CsvColumnExtra,
        &anyhow::Error::new(review_database::EntryError::Taken).context("private model"),
    );
    assert_eq!(
        csv.message,
        "the model already has CSV column extras; update them instead"
    );
    assert_eq!(
        csv.extensions.unwrap().get("code"),
        Some(&async_graphql::Value::from("NAME_TAKEN"))
    );
    let hostname = anyhow::Error::new(review_database::HostnameInUse {
        hostname: "sent.example".into(),
    })
    .context("private owner");
    let answer = super::store_write("cannot write a node", EntryKind::Node, &hostname);
    assert_eq!(
        answer.message,
        "another node has hostname \"sent.example\"; choose another one"
    );
    assert_eq!(
        answer.extensions.unwrap().get("code"),
        Some(&async_graphql::Value::from("HOSTNAME_TAKEN"))
    );
    let overlap = super::store_write(
        "cannot write traffic filter",
        EntryKind::TrafficFilter,
        &anyhow::Error::new(review_database::EntryError::Taken).context("private stored network"),
    );
    assert!(!overlap.message.contains("private"));
    assert!(overlap.message.contains("overlaps"));
    assert_eq!(events.messages(), Vec::<String>::new());
}

#[test]
fn untyped_writes_and_bookkeeping_refusals_are_logged_failures() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "untyped_writes_and_bookkeeping_refusals_are_logged_failures",
    ) {
        return;
    }
    for bookkeeping in [false, true] {
        let (events, _guard) = CapturedEvents::start();
        let error = if bookkeeping {
            anyhow::Error::new(review_database::EntryError::Changed).context("private bookkeeping")
        } else {
            anyhow!("private disk failure").context("private table")
        };
        let expected = format!("cannot update bookkeeping: {error:#}");
        let answer = if bookkeeping {
            Err::<(), _>(error)
                .map_store_failure("cannot update bookkeeping")
                .unwrap_err()
        } else {
            Err::<(), _>(error)
                .map_store_write("cannot update bookkeeping", EntryKind::Network)
                .unwrap_err()
        };
        assert_store_failure(&answered(answer), &events, "cannot update bookkeeping");
        assert_eq!(events.errors(), [expected]);
    }
}

#[tokio::test]
async fn unreadable_category_page_returns_one_logged_failure() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "unreadable_category_page_returns_one_logged_failure",
    ) {
        return;
    }
    let schema = schema_with(
        |store| {
            store.category_map().insert("private category").unwrap();
        },
        |db| {
            db.put_cf(
                db.cf_handle("category").unwrap(),
                b"private category",
                UNDECODABLE,
            )
            .unwrap();
        },
    )
    .await;
    assert_query_fails(
        &schema,
        "cannot read the categories",
        "{ categories { edges { node { name } } } }",
    )
    .await;
}

#[tokio::test]
async fn unreadable_network_write_returns_one_logged_failure() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "unreadable_network_write_returns_one_logged_failure",
    ) {
        return;
    }
    let schema = schema_with(
        |store| {
            store
                .network_map()
                .insert(review_database::Network::new(
                    "private".into(),
                    "description".into(),
                    review_database::HostNetworkGroup::default(),
                ))
                .unwrap();
        },
        |db| {
            db.put_cf(db.cf_handle("networks").unwrap(), b"private", UNDECODABLE)
                .unwrap();
        },
    )
    .await;
    assert_query_fails(&schema, "cannot update a network", r#"mutation { updateNetwork(id: "0", old: {name: "private", description: "description", networks: {hosts: [], networks: [], ranges: []}}, new: {name: "next", description: "description", networks: {hosts: [], networks: [], ranges: []}}) }"#).await;
}

#[tokio::test]
async fn data_store_read_failures_preserve_deletion_stop_text() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "data_store_read_failures_preserve_deletion_stop_text",
    ) {
        return;
    }
    let schema = schema_with(
        |store| {
            store
                .node_map()
                .put(&review_database::Node {
                    id: u32::MAX,
                    name: "private-node".into(),
                    name_draft: None,
                    profile: None,
                    profile_draft: None,
                    agents: vec![],
                    external_services: vec![],
                    creation_time: jiff::Timestamp::now(),
                    host_address: None,
                })
                .unwrap();
        },
        |db| {
            db.put_cf(db.cf_handle("nodes").unwrap(), b"private-node", UNDECODABLE)
                .unwrap();
        },
    )
    .await;
    let cause = crate::graphql::node::read_listed_rows(&schema.store())
        .err()
        .expect("the damaged node must fail to decode");
    let (events, guard) = CapturedEvents::start();
    let Err(error) = crate::graphql::node::listed_rows(&schema.store()) else {
        panic!("the damaged node must refuse the read");
    };
    assert_eq!(error.message, "invalid value in database");
    assert!(error.extensions.is_none());
    let logged = events.errors();
    let [message] = logged.as_slice() else {
        panic!("one log entry expected: {logged:?}");
    };
    assert!(message.starts_with("cannot read the nodes to list Data Stores: "));
    assert_eq!(
        message,
        &format!("cannot read the nodes to list Data Stores: {cause:#}")
    );
    drop(guard);
    // The request cannot reach this second scan with a damaged node: its
    // earlier node scan fails first. Exercise the shared listing boundary
    // directly, including the GraphQL mapping used by deleteCustomerData.
    let (events, guard) = CapturedEvents::start();
    let error = crate::graphql::node::deletion_rows(&schema.store())
        .err()
        .unwrap();
    assert_eq!(
        format!("{error:#}"),
        "listing the Data Stores: invalid value in database"
    );
    let answer = store_failure("cannot start customer data deletion", &error);
    assert_store_failure(
        &answered(answer),
        &events,
        "cannot read the nodes to list Data Stores",
    );
    assert_eq!(
        events.errors(),
        [format!(
            "cannot read the nodes to list Data Stores: {cause:#}"
        )]
    );
    drop(guard);
    assert_read_fails(&schema, "cannot list Data Stores", |store| {
        crate::graphql::unsupervised::data_store_retention(store, "001.giganto.sent.example")
    });
}

async fn successful_data(schema: &TestSchema, query: &str) -> serde_json::Value {
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{query}: {:?}", response.errors);
    response.data.into_json().unwrap()
}

#[tokio::test]
async fn shared_metadata_writes_remain_readable_after_renaming() {
    let schema = TestSchema::new().await;
    for (kind, list, field) in [
        ("Category", "categories", "name"),
        ("Qualifier", "qualifiers", "description"),
        ("Status", "statuses", "description"),
    ] {
        let add = format!("add{kind}");
        let data = successful_data(
            &schema,
            &format!(r#"mutation {{ {add}({field}: "original") }}"#),
        )
        .await;
        let id = data.get(&add).unwrap().as_str().unwrap();
        let updated = successful_data(
            &schema,
            &format!(r#"mutation {{ update{kind}(id: "{id}", {field}: "renamed") }}"#),
        )
        .await;
        assert_eq!(updated.get(format!("update{kind}")).unwrap(), id);
        let data = successful_data(
            &schema,
            &format!("{{ {list} {{ totalCount nodes {{ id {field} }} }} }}"),
        )
        .await;
        let connection = data.get(list).unwrap();
        assert!(
            connection["totalCount"]
                .as_str()
                .unwrap()
                .parse::<usize>()
                .unwrap()
                > 0
        );
        assert!(
            connection["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|node| { node["id"] == id && node.get(field).unwrap() == "renamed" })
        );
    }
}

#[tokio::test]
async fn workflow_tag_writes_round_trip_through_the_list() {
    let schema = TestSchema::new().await;
    let added = successful_data(
        &schema,
        r#"mutation { insertWorkflowTag(name: "original") }"#,
    )
    .await;
    let id = added["insertWorkflowTag"].as_str().unwrap();
    let updated = successful_data(
        &schema,
        &format!(
            r#"mutation {{ updateWorkflowTag(id: "{id}", old: "original", new: "renamed") }}"#
        ),
    )
    .await;
    assert_eq!(updated["updateWorkflowTag"], true);
    let listed = successful_data(&schema, "{ workflowTagList { id name } }").await;
    assert_eq!(
        listed["workflowTagList"],
        serde_json::json!([{"id": id, "name": "renamed"}])
    );
    let removed = successful_data(
        &schema,
        &format!(r#"mutation {{ removeWorkflowTag(id: "{id}") }}"#),
    )
    .await;
    assert_eq!(removed["removeWorkflowTag"], "renamed");
}

#[tokio::test]
async fn trusted_user_agent_writes_preserve_the_agent_refusal_after_persisting() {
    let schema = TestSchema::new().await;
    for query in [
        r#"mutation { insertTrustedUserAgents(userAgents: ["original"]) }"#,
        r#"mutation { updateTrustedUserAgent(old: "original", new: "renamed") }"#,
    ] {
        let response = schema.execute_as_system_admin(query).await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(response.errors[0].message, "Not supported");
        assert!(response.errors[0].extensions.is_none());
    }
    let data = successful_data(&schema, "{ trustedUserAgentList { nodes { userAgent } } }").await;
    assert_eq!(
        data["trustedUserAgentList"]["nodes"],
        serde_json::json!([{"userAgent": "renamed"}])
    );
}

#[tokio::test]
async fn label_database_writes_preserve_the_encoded_input_contract() {
    use std::io::Write;

    use base64::Engine;
    use bincode::Options;
    use flate2::{Compression, write::GzEncoder};

    let schema = TestSchema::new().await;
    for version in ["1", "2"] {
        let entry = review_database::LabelDb {
            id: 1,
            name: "labels".into(),
            description: None,
            kind: review_database::LabelDbKind::Regex,
            category: review_database::EventCategory::Reconnaissance,
            version: version.into(),
            patterns: vec![],
        };
        let mut compressor = GzEncoder::new(Vec::new(), Compression::default());
        compressor
            .write_all(&bincode::DefaultOptions::new().serialize(&entry).unwrap())
            .unwrap();
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(compressor.finish().unwrap());
        let mutation = if version == "1" {
            format!(r#"mutation {{ insertLabelDb(dbfile: "{encoded}") {{ name version }} }}"#)
        } else {
            format!(
                r#"mutation {{ updateLabelDb(name: "labels", new: "{encoded}") {{ name version }} }}"#
            )
        };
        let written = successful_data(&schema, &mutation).await;
        assert_eq!(
            written.as_object().unwrap().values().next().unwrap(),
            &serde_json::json!({"name": "labels", "version": version})
        );
        let data = successful_data(&schema, r#"{ labelDb(name: "labels") { name version } labelDbRule(name: "labels", ruleId: "1") { name } }"#).await;
        assert_eq!(
            data["labelDb"],
            serde_json::json!({"name": "labels", "version": version})
        );
        assert_eq!(data["labelDbRule"], serde_json::Value::Null);
    }
}

#[test]
fn every_entry_kind_has_safe_actionable_refusals() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "every_entry_kind_has_safe_actionable_refusals",
    ) {
        return;
    }
    let (events, _guard) = CapturedEvents::start();
    for (kind, noun) in [
        (EntryKind::CsvColumnExtra, "CSV column extra"),
        (EntryKind::Category, "category"),
        (EntryKind::Cluster, "cluster"),
        (EntryKind::CustomerNetwork, "customer network"),
        (EntryKind::LabelDb, "label db"),
        (EntryKind::Network, "network"),
        (EntryKind::NetworkList, "network list"),
        (EntryKind::Node, "node"),
        (EntryKind::Outlier, "outlier"),
        (EntryKind::Qualifier, "qualifier"),
        (EntryKind::Status, "status"),
        (EntryKind::Template, "template"),
        (EntryKind::TrafficFilter, "traffic filter"),
        (EntryKind::TrustedDomain, "trusted domain"),
        (EntryKind::TrustedUserAgent, "trusted user agent"),
        (EntryKind::WorkflowTag, "workflow tag"),
    ] {
        let taken = match noun {
            "CSV column extra" => {
                "the model already has CSV column extras; update them instead".to_owned()
            }
            "traffic filter" => {
                "the network equals or overlaps that of a rule of the host; choose another network"
                    .to_owned()
            }
            _ => format!("the {noun} name is used already; choose another one"),
        };
        for (cause, code, sentence) in [
            (review_database::EntryError::Taken, "NAME_TAKEN", taken),
            (
                review_database::EntryError::Empty,
                "NAME_INVALID",
                format!("the {noun} name must not be empty"),
            ),
            (
                review_database::EntryError::Changed,
                "ENTRY_CHANGED",
                format!("somebody changed the {noun} in the meantime; read it again"),
            ),
            (
                review_database::EntryError::NotFound,
                "NOT_FOUND",
                format!("there is no such {noun}"),
            ),
        ] {
            // Context may describe somebody else's entry. Neither the response
            // nor the logs may expose it for any caller-selected entry kind.
            let error = anyhow::Error::new(cause).context("private entry of another customer");
            let answer = Err::<(), _>(error)
                .map_store_write("write shared entry", kind)
                .unwrap_err();
            assert_eq!(answer.message, sentence, "{noun}: {code}");
            assert_eq!(
                serde_json::to_value(answer.extensions.unwrap()).unwrap(),
                serde_json::json!({"code": code}),
                "{noun}: {code}",
            );
        }
    }
    assert_eq!(events.messages(), Vec::<String>::new());
}

#[tokio::test]
async fn unreadable_collector_keeps_install_query_private() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "unreadable_collector_keeps_install_query_private",
    ) {
        return;
    }
    let schema = schema_with(
        |_| {},
        |db| {
            db.put_cf(
                db.cf_handle("system log collectors").unwrap(),
                HOST.as_bytes(),
                UNDECODABLE,
            )
            .unwrap();
        },
    )
    .await;
    assert_query_fails(
        &schema,
        "cannot read the operator install attempts",
        &format!("{{ inFlightInstalls(host: \"{HOST}\", target: \"hog\") {{ id }} }}"),
    )
    .await;
}

fn put_move_node(store: &Store) {
    store
        .node_map()
        .put(&review_database::Node {
            id: u32::MAX,
            name: "moving".into(),
            name_draft: Some("moving".into()),
            profile: Some(review_database::NodeProfile {
                customer_id: 6,
                description: String::new(),
                hostname: HOST.into(),
            }),
            profile_draft: Some(review_database::NodeProfile {
                customer_id: CUSTOMER,
                description: String::new(),
                hostname: HOST.into(),
            }),
            agents: vec![],
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
            host_address: None,
        })
        .unwrap();
}

#[tokio::test]
async fn apply_logs_each_failed_side_effect_read_once() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "apply_logs_each_failed_side_effect_read_once",
    ) {
        return;
    }
    for (table, prefix) in [
        (
            "time series generation policy",
            "Failed to find the Time Series Generators of node 0",
        ),
        (
            "customer networks",
            "Failed to broadcast customer change for customer ID 7 on node 0",
        ),
        (
            "network lists",
            "Failed to broadcast customer change for customer ID 7 on node 0",
        ),
    ] {
        let schema = schema_with(put_move_node, |db| {
            db.put_cf(
                db.cf_handle(table).unwrap(),
                CUSTOMER.to_be_bytes(),
                UNDECODABLE,
            )
            .unwrap();
        })
        .await;
        let cause = {
            let store = schema.store();
            match table {
                "time series generation policy" => store
                    .time_series_generation_policy_map()
                    .iter(Direction::Forward, None)
                    .next()
                    .unwrap()
                    .unwrap_err(),
                "customer networks" => store.customer_networks_map().get(CUSTOMER).unwrap_err(),
                "network lists" => store
                    .network_lists_map()
                    .exclusion_list_items(CUSTOMER)
                    .unwrap_err(),
                _ => unreachable!(),
            }
        };
        let (events, _guard) = CapturedEvents::start();
        let response = schema.execute_as_system_admin_with_data(&format!(r#"mutation {{ applyNode(id: "0", node: {{ name: "moving", nameDraft: "moving", profile: {{customerId: "6", description: "", hostname: "{HOST}"}}, profileDraft: {{customerId: "7", description: "", hostname: "{HOST}"}}, agents: [], externalServices: [] }}) }}"#), crate::graphql::logging_test_support::identity("operator")).await;
        assert!(response.errors.is_empty(), "{table}: {:?}", response.errors);
        assert_eq!(
            schema
                .store()
                .node_map()
                .get_by_id(0)
                .unwrap()
                .unwrap()
                .0
                .profile
                .unwrap()
                .customer_id,
            CUSTOMER
        );
        let errors = events.errors();
        assert_eq!(errors.len(), 1, "{table}: {errors:?}");
        let message = errors.first().unwrap();
        assert!(message.starts_with(prefix), "{message}");
        assert!(message.ends_with(&format!(": {cause:#}")), "{message}");
        assert!(!message.contains(STORE_FAILURE), "{message}");
        events.assert_fields(
            prefix,
            "operator.web-app.node-01.customer.internal",
            Some("SystemAdministrator"),
        );
    }
}

#[tokio::test]
async fn network_replacements_log_failed_node_reads_once() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "network_replacements_log_failed_node_reads_once",
    ) {
        return;
    }
    for query in [
        r#"mutation { replaceCustomerNetworks(customerId: "7", revision: "1", networks: [{name: "office", networkType: INTRANET, networkGroup: {hosts: ["192.0.2.1"], networks: [], ranges: []}}]) }"#,
        r#"mutation { replaceNetworkLists(customerId: "7", revision: "1", exclusionList: [{id: "1", name: "office", networkGroup: {hosts: ["192.0.2.1"], networks: [], ranges: []}}], watchlist: []) }"#,
    ] {
        let schema = schema_with(
            |_| {},
            |db| {
                db.put_cf(db.cf_handle("nodes").unwrap(), b"broken", UNDECODABLE)
                    .unwrap();
            },
        )
        .await;
        let cause = schema
            .store()
            .node_map()
            .iter(Direction::Forward, None)
            .next()
            .unwrap()
            .unwrap_err();
        let (events, _guard) = CapturedEvents::start();
        let response = schema
            .execute_as_system_admin_with_data(
                query,
                crate::graphql::logging_test_support::identity("operator"),
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let errors = events.errors();
        assert_eq!(errors.len(), 1, "{errors:?}");
        let message = errors.first().unwrap();
        assert!(
            message.starts_with("Failed to find the agents of customer 7 to send its "),
            "{message}"
        );
        assert!(message.ends_with(&format!(": {cause:#}")), "{message}");
        assert!(!message.contains(STORE_FAILURE));
        events.assert_fields(
            "Failed to find the agents of customer 7",
            "operator.web-app.node-01.customer.internal",
            Some("SystemAdministrator"),
        );
    }
}

#[tokio::test]
async fn deletion_node_read_logs_once() {
    if CapturedEvents::run_isolated(module_path!(), "deletion_node_read_logs_once") {
        return;
    }
    let schema = schema_with(
        |_| {},
        |db| {
            db.put_cf(db.cf_handle("nodes").unwrap(), b"broken", UNDECODABLE)
                .unwrap();
        },
    )
    .await;
    assert_query_fails(
        &schema,
        "cannot start customer data deletion",
        r#"mutation { deleteCustomerData(customerId: "7") }"#,
    )
    .await;
}
