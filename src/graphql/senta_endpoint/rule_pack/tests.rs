use std::sync::Arc;

use async_graphql::Value;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use review_database::{
    AgentKind, DroppedEndpointRule, EndpointPackMarker, EndpointRule as StoredRule,
    EndpointTargetResult as StoredResult, ModelInstance, NewSignatureVersion, NodeUpdate, Role,
    SignatureOrderKey, SignatureOrigin, Store,
};
use review_protocol::types::{SignatureSource as Source, SignatureStatusReport};
use serde_json::json;

use super::marker_error;
use crate::graphql::TestSchema;
use crate::graphql::customer_deletion_guard::test_support::{put_completed_job, put_running_job};
use crate::graphql::logging_test_support::CapturedEvents;
use crate::graphql::store_failure::test_support::assert_store_failure;
use crate::graphql::time_series_generation_test_support::insert_generator_node;

const READ_ROLES: [Role; 4] = [
    Role::SystemAdministrator,
    Role::SecurityAdministrator,
    Role::SecurityManager,
    Role::SecurityMonitor,
];
const OTHER_ROLES: [Role; 3] = [
    Role::SecurityAdministrator,
    Role::SecurityManager,
    Role::SecurityMonitor,
];
const RULES: &str = "{ endpointRules { endpointRevision signatureRevision sources { source versionId sourceVersion converterVersion appliedAt result { summary rules { ruleId kind sentaKind title severity disabled } dropped { ruleId kind reason title severity } } } } }";
const EIGHT_MIB: usize = 8 * 1024 * 1024;

fn at(second: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(second).unwrap()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    crate::graphql::hex(bytes)
}

fn code(response: &async_graphql::Response) -> Option<Value> {
    response
        .errors
        .first()
        .and_then(|error| error.extensions.as_ref())
        .and_then(|extensions| extensions.get("code"))
        .cloned()
}

fn stored_rule(rule_id: &str, senta_kind: u16, severity: &str) -> StoredRule {
    StoredRule {
        rule_id: rule_id.to_string(),
        kind: format!("kind_{senta_kind}"),
        senta_kind,
        title: format!("title of {rule_id}"),
        severity: severity.to_string(),
        rule: vec![0xde, 0xad],
    }
}

fn endpoint_result() -> StoredResult {
    StoredResult {
        rules: vec![
            stored_rule("r1", 1, "high"),
            stored_rule("r1", 10, "high"),
            stored_rule("r2", 1, "urgent"),
        ],
        dropped: vec![
            DroppedEndpointRule {
                rule_id: "d1".to_string(),
                kind: "kind_5".to_string(),
                reason: "unsupported modifier".to_string(),
                title: "title of d1".to_string(),
                severity: Some("low".to_string()),
            },
            DroppedEndpointRule {
                rule_id: "d2".to_string(),
                kind: "kind_6".to_string(),
                reason: "no field".to_string(),
                title: "title of d2".to_string(),
                severity: None,
            },
        ],
        summary: "3 rules, 2 dropped".to_string(),
    }
}

/// Stores a staged version of `source` converted with `endpoint_target`, and
/// returns its id.
fn stage(store: &Store, source: Source, number: u8, endpoint_target: Option<&StoredResult>) -> u64 {
    let id = store
        .ingest_signature_version(&NewSignatureVersion {
            source,
            source_version: &format!("v{number}"),
            order_key: SignatureOrderKey {
                date: "2026-01-01".parse().unwrap(),
                number: Some(u64::from(number)),
            },
            fetch_label: None,
            origin: SignatureOrigin::Fetch,
            fetched_url: None,
            archive_sha256: [number; 32],
            content_digest: &[number],
            received_at: at(1_700_000_000),
            archive: b"archive",
        })
        .unwrap();
    store
        .complete_signature_conversion(
            id,
            &format!("conv-{number}"),
            b"rules",
            "summary",
            endpoint_target,
        )
        .unwrap();
    id
}

/// The review-database table names the raw edits below write to.
const NODES_TABLE: &str = "nodes";
const PACKS_TABLE: &str = "endpoint packs";
const PACK_BYTES_TABLE: &str = "endpoint pack bytes";
const PACK_MARKERS_TABLE: &str = "endpoint pack markers";

type RawDb = rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>;

/// Builds a schema on a store that `fill` populates and whose rows `edit`
/// then rewrites straight through the raw database, so the store holds what
/// review-database's own writes never leave behind.
async fn schema_with_raw_edits(fill: impl FnOnce(&Store), edit: impl FnOnce(&RawDb)) -> TestSchema {
    const STATES_DIRECTORY: &str = "states.db";

    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    fill(&Store::new(dir.path(), backup.path(), None).unwrap());
    {
        // Every column family of an existing database has to be opened with
        // it.
        let path = dir.path().join(STATES_DIRECTORY);
        let options = rocksdb::Options::default();
        let families = rocksdb::DB::list_cf(&options, &path).unwrap();
        edit(&RawDb::open_cf(&options, &path, families).unwrap());
    }
    TestSchema::new_in(Arc::new(crate::graphql::MockAgentManager {}), dir).await
}

/// The key review-database stores a customer's pack and marker rows under.
fn customer_key(customer: u32, suffix: &[u8]) -> Vec<u8> {
    let mut key = customer.to_be_bytes().to_vec();
    key.extend_from_slice(suffix);
    key
}

fn sources(response: &async_graphql::Response) -> serde_json::Value {
    response.data.clone().into_json().unwrap()["endpointRules"]["sources"].clone()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture walks a source through every listing state.
async fn endpoint_rules_list_the_applied_results_of_enabled_sigma_sources() {
    let schema = TestSchema::new().await;
    let sigma = {
        let store = schema.store();
        // ET Open is applied and enabled but is not a Sigma source.
        let et = stage(&store, Source::EtOpen, 1, None);
        store.apply_signature_version(et, at(1)).unwrap();
        store
            .set_signature_source_enabled(Source::EtOpen, true)
            .unwrap();
        // SigmaHQ is enabled but only staged.
        store
            .set_signature_source_enabled(Source::SigmaHq, true)
            .unwrap();
        stage(&store, Source::SigmaHq, 2, Some(&endpoint_result()))
    };
    let response = schema.execute_as_system_admin(RULES).await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(sources(&response), json!([]));

    let emerging = {
        let store = schema.store();
        store
            .apply_signature_version(sigma, at(1_700_000_100))
            .unwrap();
        // SigmaHQ Emerging is applied, without an endpoint result, but off.
        let emerging = stage(&store, Source::SigmaHqEmerging, 3, None);
        store
            .apply_signature_version(emerging, at(1_700_000_200))
            .unwrap();
        store
            .disable_signature_rule(Source::SigmaHq, "r1", "admin", at(5))
            .unwrap();
        // The same rule id of another source does not disable SigmaHQ's.
        store
            .disable_signature_rule(Source::SigmaHqEmerging, "r2", "admin", at(5))
            .unwrap();
        emerging
    };
    let rule = |rule_id: &str, senta_kind: u16, severity: &str, disabled: bool| {
        json!({
            "ruleId": rule_id,
            "kind": format!("kind_{senta_kind}"),
            "sentaKind": senta_kind,
            "title": format!("title of {rule_id}"),
            "severity": severity,
            "disabled": disabled,
        })
    };
    let sigma_entry = json!({
        "source": "SIGMA_HQ",
        "versionId": sigma.to_string(),
        "sourceVersion": "v2",
        "converterVersion": "conv-2",
        "appliedAt": at(1_700_000_100).to_string(),
        "result": {
            "summary": "3 rules, 2 dropped",
            "rules": [
                rule("r1", 1, "high", true),
                rule("r1", 10, "high", true),
                rule("r2", 1, "urgent", false),
            ],
            "dropped": [
                {"ruleId": "d1", "kind": "kind_5", "reason": "unsupported modifier", "title": "title of d1", "severity": "low"},
                {"ruleId": "d2", "kind": "kind_6", "reason": "no field", "title": "title of d2", "severity": null},
            ],
        },
    });
    let response = schema.execute_as_system_admin(RULES).await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(sources(&response), json!([sigma_entry]));

    schema
        .store()
        .set_signature_source_enabled(Source::SigmaHqEmerging, true)
        .unwrap();
    let (endpoint_revision, signature_revision) = {
        let store = schema.store();
        (
            store.endpoint_target_revision().unwrap(),
            store.signature_push_revision().unwrap(),
        )
    };
    assert_ne!(endpoint_revision, 0);
    for role in READ_ROLES {
        let response = schema
            .execute_as_scoped_user(RULES, role, Some(vec![1]))
            .await;
        assert!(response.errors.is_empty(), "{role:?}: {response:?}");
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"endpointRules": {
                "endpointRevision": endpoint_revision.to_string(),
                "signatureRevision": signature_revision.to_string(),
                "sources": [
                    sigma_entry,
                    {
                        "source": "SIGMA_HQ_EMERGING",
                        "versionId": emerging.to_string(),
                        "sourceVersion": "v3",
                        "converterVersion": "conv-3",
                        "appliedAt": at(1_700_000_200).to_string(),
                        "result": null,
                    },
                ],
            }}),
            "{role:?}"
        );
        let response = schema
            .execute_as_scoped_user("{ endpointRulePackRevision }", role, Some(vec![1]))
            .await;
        assert!(response.errors.is_empty(), "{role:?}: {response:?}");
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"endpointRulePackRevision": endpoint_revision.to_string()})
        );
    }
    for query in [RULES, "{ endpointRulePackRevision }"] {
        let response = schema
            .schema
            .execute(async_graphql::Request::new(query))
            .await;
        assert!(!response.errors.is_empty(), "{query}");
    }
}

/// Stores a node whose applied profile is of `customer`, or which has only
/// a draft profile of it, with a Semi-supervised Engine reporting
/// `applied_revision`, and returns the engine.
fn engine(
    store: &Store,
    host: &str,
    customer: u32,
    applied_profile: bool,
    applied_revision: Option<u64>,
) -> ModelInstance {
    let instance = insert_generator_node(store, host, customer);
    let mut map = store.node_map();
    let (mut node, _, _) = map.get_by_id(instance.node_id).unwrap().unwrap();
    let old = NodeUpdate::from(node.clone());
    for agent in &mut node.agents {
        if agent.key == instance.agent_key {
            agent.kind = AgentKind::SemiSupervised;
        }
    }
    if !applied_profile {
        node.profile = None;
    }
    map.update(instance.node_id, &old, &NodeUpdate::from(node))
        .unwrap();
    store
        .set_signature_status_report(
            &instance,
            &SignatureStatusReport {
                loaded: Vec::new(),
                truncated: Vec::new(),
                truncated_overflow: 0,
                os_gated_skipped: Vec::new(),
                home_net_fallback: false,
                indicator_lists: Vec::new(),
                applied_revision,
                first_seen_binary: None,
                kerberoasting: None,
                listed_address_logon: None,
                roasted_account_logon: None,
                dropped_records: Vec::new(),
                script_content: None,
                yara: None,
            },
            at(1_700_000_000 + i64::from(instance.node_id)),
        )
        .unwrap();
    instance
}

#[tokio::test]
async fn applied_revisions_list_the_engines_of_the_customers_nodes() {
    let schema = TestSchema::new().await;
    let (first, second) = {
        let store = schema.store();
        let first = engine(&store, "a.example.com", 1, true, Some(u64::MAX));
        engine(&store, "b.example.com", 2, true, Some(3));
        let second = engine(&store, "c.example.com", 1, true, None);
        engine(&store, "d.example.com", 1, false, Some(4));
        (first, second)
    };
    let query = |customer: &str| {
        format!(
            r#"{{ endpointSignatureAppliedRevisions(customerId: "{customer}") {{ nodeId agentKey appliedRevision receivedAt }} }}"#
        )
    };
    let row = |instance: &ModelInstance, revision: Option<u64>| {
        json!({
            "nodeId": instance.node_id.to_string(),
            "agentKey": instance.agent_key,
            "appliedRevision": revision.map(|revision| revision.to_string()),
            "receivedAt": at(1_700_000_000 + i64::from(instance.node_id)).to_string(),
        })
    };
    assert!(first.node_id < second.node_id);
    for (role, scope) in [
        (Role::SystemAdministrator, None),
        (Role::SecurityAdministrator, Some(vec![1])),
        (Role::SecurityManager, Some(vec![1, 2])),
        (Role::SecurityMonitor, Some(vec![1])),
    ] {
        let response = schema
            .execute_as_scoped_user(&query("1"), role, scope.clone())
            .await;
        assert!(response.errors.is_empty(), "{role:?}: {response:?}");
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"endpointSignatureAppliedRevisions": [
                row(&first, Some(u64::MAX)),
                row(&second, None),
            ]}),
            "{role:?} {scope:?}"
        );
    }
    let response = schema.execute_as_system_admin(&query("9")).await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"endpointSignatureAppliedRevisions": []})
    );
    for role in OTHER_ROLES {
        let response = schema
            .execute_as_scoped_user(&query("1"), role, Some(vec![2]))
            .await;
        assert_eq!(
            response
                .errors
                .iter()
                .map(|error| error.message.as_str())
                .collect::<Vec<_>>(),
            ["Forbidden"],
            "{role:?}"
        );
    }
    for customer in ["x", "-1", ""] {
        let response = schema.execute_as_system_admin(&query(customer)).await;
        assert!(!response.errors.is_empty(), "{customer:?}");
    }
}

fn messages(response: &async_graphql::Response) -> Vec<&str> {
    response
        .errors
        .iter()
        .map(|error| error.message.as_str())
        .collect()
}

#[tokio::test]
async fn applied_revisions_fail_naming_a_node_that_cannot_be_read() {
    const HOST: &str = "a.example.com";

    let schema = schema_with_raw_edits(
        |store| {
            engine(store, HOST, 1, true, Some(3));
        },
        |db| {
            db.put_cf(db.cf_handle(NODES_TABLE).unwrap(), HOST, [0xff])
                .unwrap();
        },
    )
    .await;
    let response = schema
        .execute_as_system_admin(
            r#"{ endpointSignatureAppliedRevisions(customerId: "1") { nodeId } }"#,
        )
        .await;
    assert_eq!(
        messages(&response),
        [crate::graphql::store_failure::STORE_FAILURE]
    );
    assert_eq!(response.data, Value::Null);
}

fn pack_query(customer: &str, hash: &str) -> String {
    format!(r#"{{ endpointRulePack(customerId: "{customer}", packSha256: "{hash}") }}"#)
}

/// Stores `bytes` as a pack of `customer` and returns its SHA-256.
fn put_pack(store: &Store, customer: u32, bytes: &[u8]) -> [u8; 32] {
    let hash = sha256(bytes);
    store
        .write_endpoint_pack(customer, hash, bytes, 1, &[], at(1))
        .unwrap();
    hash
}

#[tokio::test]
async fn a_pack_is_served_whole_up_to_eight_mib() {
    let schema = TestSchema::new().await;
    let bytes: Vec<u8> = (0..EIGHT_MIB)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let too_large = vec![7_u8; EIGHT_MIB + 1];
    let (hash, large_hash) = {
        let store = schema.store();
        (put_pack(&store, 1, &bytes), put_pack(&store, 1, &too_large))
    };

    let response = schema
        .execute_as_system_admin(&pack_query("1", &hex(&hash)))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let served = STANDARD
        .decode(data["endpointRulePack"].as_str().unwrap())
        .unwrap();
    assert_eq!(served, bytes);

    // Another customer's pack and an unknown hash are null.
    for (customer, hash) in [("2", hash), ("1", [9; 32])] {
        let response = schema
            .execute_as_system_admin(&pack_query(customer, &hex(&hash)))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"endpointRulePack": null})
        );
    }

    let response = schema
        .execute_as_system_admin(&pack_query("1", &hex(&large_hash)))
        .await;
    assert_eq!(
        code(&response),
        Some(Value::from("ENDPOINT_RULE_PACK_TOO_LARGE"))
    );

    for (customer, hash) in [
        ("x", hex(&hash)),
        ("1", hex(&hash).to_uppercase()),
        ("1", hex(&hash)[..62].to_string()),
    ] {
        let response = schema
            .execute_as_system_admin(&pack_query(customer, &hash))
            .await;
        assert!(!response.errors.is_empty(), "{customer} {hash}");
    }
    for role in OTHER_ROLES {
        let response = schema
            .execute_as_scoped_user(&pack_query("1", &hex(&hash)), role, None)
            .await;
        assert_eq!(response.errors.len(), 1, "{role:?}");
        assert_eq!(response.errors[0].message, "Forbidden", "{role:?}");
    }
}

#[tokio::test]
async fn a_pack_whose_stored_records_disagree_is_not_served() {
    let undecodable = [5_u8; 32];
    let (missing_bytes, grown) = (sha256(b"pruned"), sha256(b"grown"));
    let schema = schema_with_raw_edits(
        |store| {
            assert_eq!(put_pack(store, 1, b"pruned"), missing_bytes);
            assert_eq!(put_pack(store, 1, b"grown"), grown);
        },
        |db| {
            let bytes = db.cf_handle(PACK_BYTES_TABLE).unwrap();
            // Metadata without bytes, as a prune racing the read leaves it.
            db.delete_cf(bytes, customer_key(1, &missing_bytes))
                .unwrap();
            // Bytes past the limit under metadata that records a small pack.
            db.put_cf(bytes, customer_key(1, &grown), vec![7_u8; EIGHT_MIB + 1])
                .unwrap();
            db.put_cf(
                db.cf_handle(PACKS_TABLE).unwrap(),
                customer_key(1, &undecodable),
                [0xff],
            )
            .unwrap();
        },
    )
    .await;

    let response = schema
        .execute_as_system_admin(&pack_query("1", &hex(&missing_bytes)))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"endpointRulePack": null})
    );

    let response = schema
        .execute_as_system_admin(&pack_query("1", &hex(&grown)))
        .await;
    assert_eq!(
        code(&response),
        Some(Value::from("ENDPOINT_RULE_PACK_TOO_LARGE"))
    );

    let response = schema
        .execute_as_system_admin(&pack_query("1", &hex(&undecodable)))
        .await;
    assert_eq!(
        messages(&response),
        [crate::graphql::store_failure::STORE_FAILURE]
    );
    assert_eq!(code(&response), None);
}

fn record(customer: &str, epoch: &str, version: &str, hash: Option<&str>) -> String {
    let hash = hash.map_or_else(|| "null".to_string(), |hash| format!("\"{hash}\""));
    format!(
        r#"mutation {{ recordSignedEndpointRulePack(customerId: "{customer}", target: "group-a", recoveryEpoch: "{epoch}", version: "{version}", packSha256: {hash}) }}"#
    )
}

#[tokio::test]
async fn a_signed_pack_record_is_written_only_for_a_newer_document() {
    let schema = TestSchema::new().await;
    let (hash, other) = {
        let store = schema.store();
        (put_pack(&store, 1, b"pack"), put_pack(&store, 2, b"other"))
    };
    let hash_hex = hex(&hash);
    for (epoch, version, pack, written) in [
        ("0", "5", Some(hash_hex.as_str()), true),
        ("0", "5", Some(hash_hex.as_str()), false),
        ("0", "4", Some(hash_hex.as_str()), false),
        ("1", "0", Some(hash_hex.as_str()), true),
        ("1", "1", None, true),
        ("1", "1", Some(hash_hex.as_str()), false),
    ] {
        let response = schema
            .execute_as_system_admin(&record("1", epoch, version, pack))
            .await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"recordSignedEndpointRulePack": written}),
            "({epoch}, {version})"
        );
    }
    assert_eq!(
        schema
            .store()
            .endpoint_pack_marker(1, "group-a")
            .unwrap()
            .unwrap(),
        EndpointPackMarker {
            recovery_epoch: 1,
            version: 1,
            pack_sha256: None,
        }
    );

    // A pack the customer does not have, including another customer's.
    for unknown in [[3_u8; 32], other] {
        let response = schema
            .execute_as_system_admin(&record("1", "9", "9", Some(&hex(&unknown))))
            .await;
        assert_eq!(
            code(&response),
            Some(Value::from("UNKNOWN_ENDPOINT_RULE_PACK"))
        );
    }
    assert_eq!(
        schema
            .store()
            .endpoint_pack_marker(1, "group-a")
            .unwrap()
            .unwrap()
            .version,
        1
    );

    for query in [
        record("x", "0", "1", None),
        record("1", "-1", "1", None),
        record("1", "0", "18446744073709551616", None),
        record("1", "0", "1", Some("not a hash")),
    ] {
        let response = schema.execute_as_system_admin(&query).await;
        assert!(!response.errors.is_empty(), "{query}");
    }
    for role in OTHER_ROLES {
        let response = schema
            .execute_as_scoped_user(&record("1", "5", "5", None), role, None)
            .await;
        assert_eq!(response.errors.len(), 1, "{role:?}");
        assert_eq!(response.errors[0].message, "Forbidden", "{role:?}");
    }
}

#[tokio::test]
async fn a_signed_pack_record_of_a_customer_with_a_deletion_job_is_refused() {
    type PutJob = fn(&Store, u32, &[&str]);
    let jobs: [(PutJob, &str); 2] = [
        (put_running_job, "CUSTOMER_DELETION_IN_PROGRESS"),
        (put_completed_job, "CUSTOMER_DATA_ALREADY_DELETED"),
    ];
    for (put_job, expected) in jobs {
        let schema = TestSchema::new().await;
        let hash = put_pack(&schema.store(), 1, b"pack");
        put_job(&schema.store(), 1, &["a.example.com"]);
        for pack in [Some(hex(&hash)), None] {
            let response = schema
                .execute_as_system_admin(&record("1", "0", "1", pack.as_deref()))
                .await;
            assert_eq!(code(&response), Some(Value::from(expected)), "{response:?}");
        }
        assert!(
            schema
                .store()
                .endpoint_pack_marker(1, "group-a")
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn a_signed_pack_record_over_an_unreadable_marker_fails_without_a_code() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "a_signed_pack_record_over_an_unreadable_marker_fails_without_a_code",
    ) {
        return;
    }
    let schema = schema_with_raw_edits(
        |_| {},
        |db| {
            db.put_cf(
                db.cf_handle(PACK_MARKERS_TABLE).unwrap(),
                customer_key(1, b"group-a"),
                [0xff],
            )
            .unwrap();
        },
    )
    .await;
    let (events, _guard) = CapturedEvents::start();
    let response = schema
        .execute_as_system_admin(&record("1", "9", "9", None))
        .await;
    assert_store_failure(
        &response.errors,
        &events,
        "cannot record the signed endpoint rule pack",
    );
    assert_eq!(response.data, Value::Null);
    // A marker of another group is still written.
    let response = schema
        .execute_as_system_admin(&record("1", "9", "9", None).replace("group-a", "group-b"))
        .await;
    assert!(response.errors.is_empty(), "{response:?}");
}

#[tokio::test]
async fn a_typed_refusal_of_no_code_keeps_its_text() {
    let schema = TestSchema::new().await;
    let error = marker_error(
        &schema.store(),
        1,
        &review_database::EndpointPackError::HashMismatch.into(),
    );
    assert_eq!(
        error.message,
        "endpoint pack bytes do not match the supplied SHA-256"
    );
    assert!(error.extensions.is_none(), "{error:?}");
}
