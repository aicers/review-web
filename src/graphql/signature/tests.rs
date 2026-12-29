use std::sync::{Arc, Mutex, OnceLock, RwLock};

use review_database::{
    NewSignatureVersion, SignatureOrderKey, SignatureOrigin, SignatureReconversionSuccess,
};
use review_protocol::types::{DetectionModel as Model, SignatureSource as Source};
use serde_json::{Value, json};

use super::*;
use crate::backend::{SignatureRule as BackendRule, SignatureRulePage};
use crate::graphql::TestSchema;

#[derive(Default)]
struct Manager {
    store: OnceLock<Arc<RwLock<Store>>>,
    committed_revision: Mutex<Option<u64>>,
    pushes: Mutex<Vec<Vec<String>>>,
    listings: Mutex<Vec<(SignatureRuleFilter, usize, usize)>>,
    indicator_pushes: Mutex<usize>,
    fail: bool,
    reject_mutation: bool,
}

impl_test_agent_manager! { Manager {
    async fn apply_signature_mutation(
        &self,
        mutation: SignatureSnapshotMutation<'_>,
    ) -> anyhow::Result<bool> {
        let store = self.store.get().unwrap().try_write().unwrap();
        if self.reject_mutation {
            return Err(crate::backend::BackendMutationRefusal::SignatureSnapshotTooLarge.into());
        }
        let revision = match mutation {
            SignatureSnapshotMutation::ApplySourceVersion { version_id } => {
                Some(store.apply_signature_version(version_id, jiff::Timestamp::UNIX_EPOCH)?)
            }
            SignatureSnapshotMutation::SetSourceEnabled { source, enabled } => {
                store.set_signature_source_enabled(source, enabled)?
            }
            SignatureSnapshotMutation::SetRuleEnabled { source, rule_id, enabled: true, .. } => {
                store.enable_signature_rule(source, rule_id)?
            }
            SignatureSnapshotMutation::SetRuleEnabled { source, rule_id, enabled: false, account } => {
                store.disable_signature_rule(source, rule_id, account, jiff::Timestamp::now())?
            }
        };
        drop(store);
        *self.committed_revision.lock().unwrap() = revision;
        Ok(revision.is_some())
    }

    async fn send_signature_rules(&self, keys: &[String]) -> anyhow::Result<Vec<String>> {
        let store = self.store.get().unwrap().try_write().unwrap();
        assert_eq!(
            *self.committed_revision.lock().unwrap(),
            Some(store.signature_push_revision().unwrap())
        );
        self.pushes.lock().unwrap().push(keys.to_vec());
        if self.fail {
            anyhow::bail!("push failed");
        }
        Ok(Vec::new())
    }
    async fn send_indicator_lists(&self, _keys: &[String]) -> anyhow::Result<Vec<String>> {
        *self.indicator_pushes.lock().unwrap() += 1;
        Ok(Vec::new())
    }
    async fn signature_rules(
        &self,
        filter: &SignatureRuleFilter,
        offset: usize,
        limit: usize,
    ) -> anyhow::Result<SignatureRulePage> {
        self.listings.lock().unwrap().push((filter.clone(), offset, limit));
        if self.fail {
            anyhow::bail!("listing failed");
        }
        Ok(SignatureRulePage {
            rules: vec![
                BackendRule {
                    source: Source::EtOpen,
                    detection_model: Model::EtSignature,
                    rule_id: "one".into(),
                    title: "Title".into(),
                    classification: Some("class".into()),
                    severity: "High".into(),
                },
                BackendRule {
                    source: Source::SigmaHq,
                    detection_model: Model::SigmaSignature,
                    rule_id: "one".into(),
                    title: "Other".into(),
                    classification: None,
                    severity: "medium".into(),
                },
            ],
            total_count: 1234,
        })
    }
} }

async fn fixture(fail: bool) -> (TestSchema, Arc<Manager>) {
    fixture_with_manager(Manager {
        fail,
        ..Manager::default()
    })
    .await
}

async fn fixture_with_manager(manager: Manager) -> (TestSchema, Arc<Manager>) {
    let manager = Arc::new(manager);
    let schema = TestSchema::new_with_params(manager.clone(), None).await;
    assert!(manager.store.set(Arc::clone(&schema.store)).is_ok());
    (schema, manager)
}

async fn data(schema: &TestSchema, query: &str) -> Value {
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{query}: {:?}", response.errors);
    response.data.into_json().unwrap()
}

#[tokio::test]
async fn default_manager_refuses_listings_and_snapshot_mutations() {
    let schema = TestSchema::new().await;
    let response = schema.execute_as_system_admin(RULES).await;
    assert_eq!(response.errors.len(), 1);
    assert_eq!(response.errors[0].message, "Not supported");

    let response = schema
        .execute_as_system_admin(
            "mutation {setSignatureSourceEnabled(source:ET_OPEN,enabled:true)}",
        )
        .await;
    assert_eq!(response.errors.len(), 1);
    assert_eq!(response.errors[0].message, "Not supported");
    assert!(
        !schema
            .store()
            .signature_source(Source::EtOpen)
            .unwrap()
            .enabled
    );
    assert_eq!(schema.store().signature_push_revision().unwrap(), 0);
}

#[test]
fn unrelated_store_errors_return_fixed_text_without_signature_codes() {
    let error = store_error(
        anyhow::anyhow!("disk full").context("writing signature versions"),
        "cannot apply a signature mutation",
    );
    assert_eq!(error.message, crate::graphql::store_failure::STORE_FAILURE);
    assert!(error.extensions.is_none());
}

fn ingest(store: &Store, number: u8) -> u64 {
    ingest_source(store, Source::EtOpen, number)
}

fn ingest_source(store: &Store, source: Source, number: u8) -> u64 {
    store
        .ingest_signature_version(&NewSignatureVersion {
            source,
            source_version: &number.to_string(),
            order_key: SignatureOrderKey {
                date: "2026-01-01".parse().unwrap(),
                number: Some(u64::from(number)),
            },
            fetch_label: Some("fetch-label"),
            origin: SignatureOrigin::Fetch,
            fetched_url: Some("a URL"),
            archive_sha256: [number; 32],
            content_digest: &[number, 0xab],
            received_at: jiff::Timestamp::from_second(1_700_000_000).unwrap(),
            archive: b"archive",
        })
        .unwrap()
}

fn stage(store: &Store, number: u8) -> u64 {
    let id = ingest(store, number);
    store
        .complete_signature_conversion(id, "converter", b"opaque rule set", "stored summary", None)
        .unwrap();
    id
}

const SOURCES: &str = "{ signatureSources { source enabled applied { id } staged { id } kept { id } versions { id state } lastReconversion { versionId } } }";
const VERSION_FIELDS: &str = "id source sourceVersion fetchLabel converterVersion origin fetchedUrl archiveSha256 contentDigest receivedAt state failureReason summary";

#[tokio::test]
async fn empty_sources_and_all_role_guards() {
    let protocol_sources: Vec<_> = (0_u32..)
        .map_while(|number| Source::try_from(number).ok())
        .collect();
    assert_eq!(super::SOURCES.as_slice(), protocol_sources);
    let (schema, manager) = fixture(false).await;
    assert_eq!(
        data(&schema, SOURCES).await,
        json!({"signatureSources": (["ET_OPEN", "SIGMA_HQ", "SIGMA_HQ_EMERGING", "AGENTIC_ATTACK_DETECTIONS", "SNORT_COMMUNITY", "YARA_FORGE"].map(|source| json!({"source":source,"enabled":false,"applied":null,"staged":null,"kept":[],"versions":[],"lastReconversion":null})))})
    );
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for query in [
            SOURCES,
            "{signatureSourceVersion(id:\"999\"){id}}",
            "{signatureRules {totalCount}}",
            "{signatureStatus {reports {nodeId} truncationDailySums(date:\"2026-01-01\"){count}}}",
        ] {
            let response = schema.execute_as_scoped_user(query, role, None).await;
            assert_eq!(
                response.errors.is_empty(),
                matches!(
                    role,
                    Role::SystemAdministrator | Role::SecurityAdministrator
                ),
                "{role:?}: {query}: {:?}",
                response.errors
            );
        }
        for query in [
            "mutation {applySignatureSourceVersion(id:\"999\")}",
            "mutation {discardSignatureSourceVersion(id:\"999\")}",
            "mutation {setSignatureSourceEnabled(source:ET_OPEN,enabled:false)}",
            "mutation {setSignatureRuleEnabled(source:ET_OPEN,ruleId:\"one\",enabled:true,account:\"admin\")}",
        ] {
            let response = schema.execute_as_scoped_user(query, role, None).await;
            if role != Role::SystemAdministrator {
                assert_eq!(response.errors.len(), 1);
                assert_eq!(response.errors[0].message, "Forbidden");
            } else if query.contains("Version") {
                assert_eq!(
                    response.errors[0].extensions.as_ref().unwrap().get("code"),
                    Some(&async_graphql::Value::from("UNKNOWN_SIGNATURE_VERSION"))
                );
            } else {
                assert!(response.errors.is_empty(), "{:?}", response.errors);
            }
        }
    }
    assert_eq!(manager.pushes.lock().unwrap().len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One lifecycle covers the related version states and push counts.
async fn versions_apply_rollback_discard_and_error_codes() {
    let (schema, manager) = fixture(false).await;
    let a = stage(&schema.store(), 1);
    let response = data(
        &schema,
        &format!("{{signatureSourceVersion(id:\"{a}\"){{{VERSION_FIELDS}}}}}"),
    )
    .await;
    assert_eq!(
        response["signatureSourceVersion"],
        json!({"id":a.to_string(),"source":"ET_OPEN","sourceVersion":"1","fetchLabel":"fetch-label","converterVersion":"converter","origin":"FETCH","fetchedUrl":"a URL","archiveSha256":"01".repeat(32),"contentDigest":"01ab","receivedAt":"2023-11-14T22:13:20Z","state":"STAGED","failureReason":null,"summary":"stored summary"})
    );
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{a}\")}}"),
    )
    .await;
    let b = stage(&schema.store(), 2);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{b}\")}}"),
    )
    .await;
    let c = stage(&schema.store(), 3);
    let state = data(&schema, SOURCES).await;
    let row = &state["signatureSources"][0];
    assert_eq!(row["applied"]["id"], (a + 1).to_string());
    assert_eq!(row["kept"], json!([{"id":a.to_string()}]));
    assert_eq!(row["staged"]["id"], c.to_string());
    assert_eq!(
        row["versions"],
        json!([{"id":c.to_string(),"state":"STAGED"},{"id":(a+1).to_string(),"state":"APPLIED"},{"id":a.to_string(),"state":"KEPT"}])
    );
    for (verb, id, code, state) in [
        ("apply", 999, "UNKNOWN_SIGNATURE_VERSION", None),
        ("discard", 999, "UNKNOWN_SIGNATURE_VERSION", None),
        (
            "apply",
            a + 1,
            "INVALID_SIGNATURE_VERSION_STATE",
            Some("APPLIED"),
        ),
        (
            "discard",
            a,
            "INVALID_SIGNATURE_VERSION_STATE",
            Some("KEPT"),
        ),
    ] {
        let response = schema
            .execute_as_system_admin(&format!(
                "mutation {{{verb}SignatureSourceVersion(id:\"{id}\")}}"
            ))
            .await;
        assert_eq!(response.errors.len(), 1);
        let extensions = response.errors[0].extensions.as_ref().unwrap();
        assert_eq!(
            extensions.get("code"),
            Some(&async_graphql::Value::from(code))
        );
        assert_eq!(
            extensions.get("versionId"),
            Some(&async_graphql::Value::from(id.to_string()))
        );
        if let Some(state) = state {
            assert_eq!(
                extensions
                    .get("state")
                    .unwrap()
                    .clone()
                    .into_json()
                    .unwrap(),
                json!(state)
            );
        }
    }
    assert_eq!(manager.pushes.lock().unwrap().len(), 2);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{a}\")}}"),
    )
    .await;
    assert_eq!(
        data(
            &schema,
            &format!("mutation {{discardSignatureSourceVersion(id:\"{c}\")}}"),
        )
        .await,
        json!({"discardSignatureSourceVersion":c.to_string()})
    );
    assert_eq!(
        manager.pushes.lock().unwrap().as_slice(),
        &[Vec::<String>::new(), vec![], vec![]]
    );
    assert_eq!(
        schema.store().signature_version(c).unwrap().unwrap().state,
        database::SignatureVersionState::Discarded
    );
    assert_eq!(
        data(&schema, "{signatureSourceVersion(id:\"999\"){id}}").await,
        json!({"signatureSourceVersion":null})
    );
    for id in ["abc", "-1", "+1", "18446744073709551616"] {
        assert_eq!(
            schema
                .execute_as_system_admin(&format!("{{signatureSourceVersion(id:\"{id}\"){{id}}}}"))
                .await
                .errors
                .len(),
            1
        );
    }
    // Each remaining persisted state is returned without reinterpretation.
    let converting = ingest(&schema.store(), 4);
    assert_eq!(
        data(
            &schema,
            &format!("{{signatureSourceVersion(id:\"{converting}\"){{state}}}}")
        )
        .await["signatureSourceVersion"]["state"],
        "CONVERTING"
    );
    schema
        .store()
        .fail_signature_conversion(converting, "failed conversion")
        .unwrap();
    assert_eq!(
        data(
            &schema,
            &format!("{{signatureSourceVersion(id:\"{converting}\"){{state failureReason}}}}")
        )
        .await["signatureSourceVersion"],
        json!({"state":"FAILED","failureReason":"failed conversion"})
    );
}

#[tokio::test]
async fn discard_converting_version_preserves_staged_version() {
    for with_staged in [false, true] {
        let (schema, manager) = fixture(false).await;
        let staged = with_staged.then(|| stage(&schema.store(), 1));
        let staged_query =
            staged.map(|id| format!("{{signatureSourceVersion(id:\"{id}\"){{{VERSION_FIELDS}}}}}"));
        let staged_before = if let Some(query) = &staged_query {
            Some(data(&schema, query).await)
        } else {
            None
        };
        let converting = ingest(&schema.store(), 2);
        let version_query = format!("{{signatureSourceVersion(id:\"{converting}\"){{id state}}}}");
        assert_eq!(
            data(&schema, &version_query).await,
            json!({"signatureSourceVersion":{"id":converting.to_string(),"state":"CONVERTING"}})
        );

        assert_eq!(
            data(
                &schema,
                &format!("mutation {{discardSignatureSourceVersion(id:\"{converting}\")}}"),
            )
            .await,
            json!({"discardSignatureSourceVersion":converting.to_string()})
        );
        assert_eq!(
            data(&schema, &version_query).await,
            json!({"signatureSourceVersion":{"id":converting.to_string(),"state":"DISCARDED"}})
        );
        let sources = data(&schema, SOURCES).await;
        let source = sources["signatureSources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["source"] == "ET_OPEN")
            .unwrap();
        assert_eq!(
            source["staged"],
            staged.map_or(Value::Null, |id| json!({"id":id.to_string()}))
        );
        if let Some(query) = &staged_query {
            assert_eq!(Some(data(&schema, query).await), staged_before);
        }
        assert!(manager.pushes.lock().unwrap().is_empty());
        assert_eq!(schema.store().signature_push_revision().unwrap(), 0);
    }
}

#[tokio::test]
async fn discard_refuses_other_states_without_changing_versions_or_source() {
    let (schema, manager) = fixture(false).await;
    let kept = stage(&schema.store(), 1);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{kept}\")}}"),
    )
    .await;
    let applied = stage(&schema.store(), 2);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{applied}\")}}"),
    )
    .await;
    let failed = ingest(&schema.store(), 3);
    schema
        .store()
        .fail_signature_conversion(failed, "failed conversion")
        .unwrap();
    let discarded = ingest(&schema.store(), 4);
    data(
        &schema,
        &format!("mutation {{discardSignatureSourceVersion(id:\"{discarded}\")}}"),
    )
    .await;
    stage(&schema.store(), 5);
    let sources_before = data(&schema, SOURCES).await;
    let revision_before = schema.store().signature_push_revision().unwrap();
    let pushes_before = manager.pushes.lock().unwrap().clone();

    for (id, state) in [
        (applied, "APPLIED"),
        (kept, "KEPT"),
        (failed, "FAILED"),
        (discarded, "DISCARDED"),
    ] {
        let query = format!("{{signatureSourceVersion(id:\"{id}\"){{{VERSION_FIELDS}}}}}");
        let version_before = data(&schema, &query).await;
        assert_eq!(version_before["signatureSourceVersion"]["state"], state);
        let response = schema
            .execute_as_system_admin(&format!(
                "mutation {{discardSignatureSourceVersion(id:\"{id}\")}}"
            ))
            .await;
        assert_eq!(response.errors.len(), 1);
        let extensions = response.errors[0].extensions.as_ref().unwrap();
        for (key, value) in [
            ("code", "INVALID_SIGNATURE_VERSION_STATE".to_owned()),
            ("versionId", id.to_string()),
            ("state", state.to_owned()),
        ] {
            assert_eq!(
                extensions.get(key),
                Some(&async_graphql::Value::from(value))
            );
        }
        assert_eq!(data(&schema, &query).await, version_before);
        assert_eq!(data(&schema, SOURCES).await, sources_before);
        assert_eq!(
            schema.store().signature_push_revision().unwrap(),
            revision_before
        );
        assert_eq!(*manager.pushes.lock().unwrap(), pushes_before);
    }
}

#[tokio::test]
async fn source_history_keeps_newest_first_and_version_queries_preserve_states() {
    let (schema, manager) = fixture(false).await;
    let mut applied = Vec::new();
    for number in 1..=3 {
        let id = stage(&schema.store(), number);
        data(
            &schema,
            &format!("mutation {{applySignatureSourceVersion(id:\"{id}\")}}"),
        )
        .await;
        applied.push(id);
    }
    let staged = stage(&schema.store(), 4);
    let sources = data(&schema, SOURCES).await;
    let row = &sources["signatureSources"][0];
    assert_eq!(row["applied"]["id"], applied[2].to_string());
    assert_eq!(
        row["kept"],
        json!([{"id":applied[1].to_string()},{"id":applied[0].to_string()}])
    );
    assert_eq!(row["staged"]["id"], staged.to_string());
    assert_eq!(
        row["versions"],
        json!([
            {"id":staged.to_string(),"state":"STAGED"},
            {"id":applied[2].to_string(),"state":"APPLIED"},
            {"id":applied[1].to_string(),"state":"KEPT"},
            {"id":applied[0].to_string(),"state":"KEPT"}
        ])
    );
    data(
        &schema,
        &format!("mutation {{discardSignatureSourceVersion(id:\"{staged}\")}}"),
    )
    .await;
    for (id, state) in [
        (applied[0], "KEPT"),
        (applied[2], "APPLIED"),
        (staged, "DISCARDED"),
    ] {
        assert_eq!(
            data(
                &schema,
                &format!("{{signatureSourceVersion(id:\"{id}\"){{id state}}}}")
            )
            .await["signatureSourceVersion"],
            json!({"id":id.to_string(),"state":state})
        );
    }
    assert_eq!(manager.pushes.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn source_references_to_missing_versions_are_errors() {
    for missing in ["applied", "staged", "kept"] {
        let dir = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let missing_id = {
            let store = Store::new(dir.path(), backup.path(), None).unwrap();
            let kept = stage(&store, 1);
            store
                .apply_signature_version(kept, jiff::Timestamp::UNIX_EPOCH)
                .unwrap();
            let applied = stage(&store, 2);
            store
                .apply_signature_version(applied, jiff::Timestamp::UNIX_EPOCH)
                .unwrap();
            let staged = stage(&store, 3);
            match missing {
                "applied" => applied,
                "staged" => staged,
                "kept" => kept,
                _ => unreachable!(),
            }
        };
        {
            // Simulate an inconsistent store without changing the source row.
            let path = dir.path().join("states.db");
            let options = rocksdb::Options::default();
            let families = rocksdb::DB::list_cf(&options, &path).unwrap();
            let db = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_cf(
                &options, &path, families,
            )
            .unwrap();
            let versions = db.cf_handle("signature source versions").unwrap();
            db.delete_cf(versions, missing_id.to_be_bytes()).unwrap();
        }
        let manager = Arc::new(Manager::default());
        let schema = TestSchema::new_in(manager.clone(), dir).await;
        let response = schema.execute_as_system_admin(SOURCES).await;
        assert_eq!(response.errors.len(), 1, "{missing}");
        assert_eq!(
            response.errors[0].message, "a signature source names a missing version",
            "{missing}"
        );
        assert_eq!(
            data(
                &schema,
                &format!("{{signatureSourceVersion(id:\"{missing_id}\"){{id}}}}")
            )
            .await,
            json!({"signatureSourceVersion":null})
        );
        assert!(manager.pushes.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn reconversion_success_and_failure() {
    let (schema, _) = fixture(false).await;
    let id = stage(&schema.store(), 1);
    let time = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    schema
        .store()
        .complete_signature_reconversion(
            id,
            &SignatureReconversionSuccess {
                converter_version: "new converter",
                rule_set: b"new rules",
                summary: "new summary",
                previous_rule_count: Some(u64::MAX),
                rule_count: 42,
                time,
                endpoint_target: None,
            },
        )
        .unwrap();
    let query = "{signatureSources {lastReconversion {time versionId previousConverterVersion attemptedConverterVersion succeeded previousRuleCount ruleCount failureReason}}}";
    assert_eq!(
        data(&schema, query).await["signatureSources"][0]["lastReconversion"],
        json!({"time":time.to_string(),"versionId":id.to_string(),"previousConverterVersion":"converter","attemptedConverterVersion":"new converter","succeeded":true,"previousRuleCount":u64::MAX.to_string(),"ruleCount":"42","failureReason":null})
    );
    schema
        .store()
        .complete_signature_reconversion(
            id,
            &SignatureReconversionSuccess {
                converter_version: "new converter",
                rule_set: b"new rules",
                summary: "new summary",
                previous_rule_count: None,
                rule_count: 42,
                time,
                endpoint_target: None,
            },
        )
        .unwrap();
    let reconversion = data(&schema, query).await;
    let reconversion = &reconversion["signatureSources"][0]["lastReconversion"];
    assert_eq!(reconversion["succeeded"], true);
    assert_eq!(reconversion["previousRuleCount"], Value::Null);
    assert_eq!(reconversion["ruleCount"], "42");
    schema
        .store()
        .fail_signature_reconversion(id, "broken converter", "failure reason", time)
        .unwrap();
    assert_eq!(
        data(&schema, query).await["signatureSources"][0]["lastReconversion"],
        json!({"time":time.to_string(),"versionId":id.to_string(),"previousConverterVersion":"new converter","attemptedConverterVersion":"broken converter","succeeded":false,"previousRuleCount":null,"ruleCount":null,"failureReason":"failure reason"})
    );
}

const RULES: &str = "{signatureRules {rules {source detectionModel ruleId title classification severity disabled} totalCount}}";
const OFF: &str = "mutation {setSignatureRuleEnabled(source:ET_OPEN,ruleId:\"one\",enabled:false,account:\"  operator  \")}";
const ON: &str = "mutation {setSignatureRuleEnabled(source:ET_OPEN,ruleId:\"one\",enabled:true,account:\"operator\")}";
const ENABLE_SOURCE: &str = "mutation {setSignatureSourceEnabled(source:ET_OPEN,enabled:true)}";

#[tokio::test]
async fn rejected_mutations_preserve_state_and_revision_without_delivery() {
    let (schema, manager) = fixture_with_manager(Manager {
        reject_mutation: true,
        ..Manager::default()
    })
    .await;
    let id = stage(&schema.store(), 1);
    schema
        .store()
        .disable_signature_rule(Source::EtOpen, "one", "operator", jiff::Timestamp::now())
        .unwrap();
    let original_sources = data(&schema, SOURCES).await;
    let original_overrides = schema.store().signature_rule_overrides().unwrap();
    let revision = schema.store().signature_push_revision().unwrap();

    let apply = format!("mutation {{applySignatureSourceVersion(id:\"{id}\")}}");
    let disable_another_rule = OFF.replace("ruleId:\"one\"", "ruleId:\"two\"");
    for query in [apply.as_str(), ENABLE_SOURCE, &disable_another_rule, ON] {
        let response = schema.execute_as_system_admin(query).await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(
            response.errors[0].message,
            "signature snapshot exceeds the unary budget"
        );
        assert_eq!(data(&schema, SOURCES).await, original_sources);
        let store = schema.store();
        assert_eq!(
            store.signature_rule_overrides().unwrap(),
            original_overrides
        );
        assert_eq!(store.signature_push_revision().unwrap(), revision);
        assert!(manager.pushes.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn changed_mutations_request_delivery_once_after_commit_and_guard_release() {
    let (schema, manager) = fixture(false).await;
    let id = stage(&schema.store(), 1);
    let apply = format!("mutation {{applySignatureSourceVersion(id:\"{id}\")}}");
    for (query, expected) in [
        (
            apply.as_str(),
            json!({"applySignatureSourceVersion": id.to_string()}),
        ),
        (ENABLE_SOURCE, json!({"setSignatureSourceEnabled": true})),
        (OFF, json!({"setSignatureRuleEnabled": true})),
    ] {
        let deliveries_before = manager.pushes.lock().unwrap().len();
        let revision_before = schema.store().signature_push_revision().unwrap();
        assert_eq!(data(&schema, query).await, expected);
        assert_eq!(manager.pushes.lock().unwrap().len(), deliveries_before + 1);
        assert_eq!(
            schema.store().signature_push_revision().unwrap(),
            revision_before + 1
        );
    }
}

#[tokio::test]
async fn setters_push_on_changes_only_and_rule_overrides_are_reflected() {
    let (schema, manager) = fixture(false).await;
    let original_revision = schema.store().signature_push_revision().unwrap();
    for (enabled, changed) in [(true, true), (true, false), (false, true), (false, false)] {
        let result = data(
            &schema,
            &format!("mutation {{setSignatureSourceEnabled(source:ET_OPEN,enabled:{enabled})}}"),
        )
        .await;
        assert_eq!(result["setSignatureSourceEnabled"], changed);
    }
    assert_eq!(manager.pushes.lock().unwrap().len(), 2);
    for (query, changed) in [(OFF, true), (OFF, false), (ON, true), (ON, false)] {
        assert_eq!(
            data(&schema, query).await["setSignatureRuleEnabled"],
            changed
        );
        let disabled = query == OFF;
        let rules = data(&schema, RULES).await;
        assert_eq!(rules["signatureRules"]["totalCount"], "1234");
        assert_eq!(
            rules["signatureRules"]["rules"][0],
            json!({"source":"ET_OPEN","detectionModel":"ET_SIGNATURE","ruleId":"one","title":"Title","classification":"class","severity":"High","disabled":disabled})
        );
        assert_eq!(rules["signatureRules"]["rules"][1]["disabled"], false);
        if disabled {
            assert_eq!(
                schema.store().signature_rule_overrides().unwrap()[0].account,
                "operator"
            );
        }
    }
    assert_eq!(manager.pushes.lock().unwrap().len(), 4);
    for query in [
        OFF.replace("  operator  ", "  "),
        OFF.replace("ruleId:\"one\"", "ruleId:\"\""),
        ON.replace("operator", " "),
    ] {
        assert_eq!(schema.execute_as_system_admin(&query).await.errors.len(), 1);
    }
    assert_eq!(schema.store().signature_rule_overrides().unwrap().len(), 0);
    assert_eq!(manager.pushes.lock().unwrap().len(), 4);
    assert!(manager.pushes.lock().unwrap().iter().all(Vec::is_empty));
    assert_eq!(
        schema.store().signature_push_revision().unwrap(),
        original_revision + 4
    );
}

#[tokio::test]
async fn failed_push_still_succeeds_and_listing_errors_propagate() {
    let (schema, manager) = fixture(true).await;
    let id = stage(&schema.store(), 1);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{id}\")}}"),
    )
    .await;
    data(
        &schema,
        "mutation {setSignatureSourceEnabled(source:ET_OPEN,enabled:true)}",
    )
    .await;
    data(&schema, OFF).await;
    data(&schema, ON).await;
    assert_eq!(manager.pushes.lock().unwrap().len(), 4);
    let result = schema.execute_as_system_admin(RULES).await;
    assert_eq!(result.errors[0].message, "listing failed");
}

#[tokio::test]
async fn rule_filter_paging_and_boundaries() {
    let (schema, manager) = fixture(false).await;
    data(&schema, "{signatureRules(filter:{sources:[SIGMA_HQ],models:[ET_POLICY_SIGNATURE],ruleId:\"id\",text:\"Text\"},offset:5,limit:1000){totalCount}}").await;
    assert_eq!(
        manager.listings.lock().unwrap().as_slice(),
        &[(
            SignatureRuleFilter {
                sources: vec![Source::SigmaHq],
                models: vec![Model::EtPolicySignature],
                rule_id: Some("id".into()),
                text: Some("Text".into())
            },
            5,
            1000
        )]
    );
    data(&schema, RULES).await;
    data(
        &schema,
        "{signatureRules(filter:{},offset:2147483647,limit:1){totalCount}}",
    )
    .await;
    assert_eq!(
        manager.listings.lock().unwrap()[1],
        (SignatureRuleFilter::default(), 0, 100)
    );
    assert_eq!(
        manager.listings.lock().unwrap()[2],
        (SignatureRuleFilter::default(), 2_147_483_647, 1)
    );
    for args in ["offset:-1", "limit:0", "limit:-1", "limit:1001"] {
        assert_eq!(
            schema
                .execute_as_system_admin(&format!("{{signatureRules({args}){{totalCount}}}}"))
                .await
                .errors
                .len(),
            1
        );
    }
    assert_eq!(manager.listings.lock().unwrap().len(), 3);
    data(
        &schema,
        "{signatureRules(offset:null,limit:null){totalCount}}",
    )
    .await;
    assert_eq!(
        manager.listings.lock().unwrap()[3],
        (SignatureRuleFilter::default(), 0, 100)
    );
}

fn rule_key(rule_id: &str) -> protocol::TruncationKey {
    protocol::TruncationKey::Rule {
        source: Source::EtOpen,
        rule_id: rule_id.into(),
    }
}

fn indicator_key(indicator_kind: protocol::IndicatorKind) -> protocol::TruncationKey {
    protocol::TruncationKey::Indicator {
        list_id: "feed".into(),
        indicator_kind,
        indicator: "evil.example".into(),
    }
}

#[tokio::test]
async fn daily_sums_keep_the_stored_customer_after_the_node_moves_or_is_removed() {
    let (schema, _) = fixture(false).await;
    let time = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let instance = {
        let store = schema.store();
        crate::graphql::run_test_support::insert_agent_node(
            &store,
            7,
            "moving.example.com",
            "001.hog",
            database::AgentKind::SemiSupervised,
            None,
        )
    };
    for (customer, count) in [(7, 3), (8, 11)] {
        let store = schema.store();
        let (node, _, _) = store
            .node_map()
            .get_by_id(instance.node_id)
            .unwrap()
            .unwrap();
        let old = database::NodeUpdate::from(node.clone());
        let mut new = database::NodeUpdate::from(node);
        new.profile.as_mut().unwrap().customer_id = customer;
        store
            .node_map()
            .update(instance.node_id, &old, &new)
            .unwrap();
        store
            .set_signature_status_report(
                &instance,
                &protocol::SignatureStatusReport {
                    loaded: vec![],
                    truncated: vec![protocol::TruncatedCount {
                        detection_model: Model::ThreatFeedMatch,
                        key: indicator_key(protocol::IndicatorKind::Domain),
                        origin: protocol::TruncationOrigin::Addr(
                            format!("10.0.0.{customer}").parse().unwrap(),
                        ),
                        window_start: time.as_nanosecond().try_into().unwrap(),
                        count,
                    }],
                    truncated_overflow: 0,
                    os_gated_skipped: vec![],
                    home_net_fallback: false,
                    indicator_lists: vec![],
                    applied_revision: None,
                    first_seen_binary: None,
                    kerberoasting: None,
                    listed_address_logon: None,
                    roasted_account_logon: None,
                    dropped_records: Vec::new(),
                    script_content: None,
                    yara: None,
                },
                time,
            )
            .unwrap();
    }
    for removed in [false, true] {
        if removed {
            schema.store().node_map().remove(instance.node_id).unwrap();
        }
        for (customers, count) in [
            (Some(vec![7]), 3),
            (Some(vec![8]), 11),
            (Some(vec![7, 8]), 14),
            (None, 14),
        ] {
            let res = schema
                .execute_as_scoped_user(
                    "{ signatureStatus { truncationDailySums(date: \"2023-11-14\") { count } } }",
                    Role::SecurityAdministrator,
                    customers,
                )
                .await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            assert_eq!(
                res.data.into_json().unwrap()["signatureStatus"]["truncationDailySums"],
                json!([{ "count": count.to_string() }])
            );
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture covers mixed rule and indicator status.
async fn status_reports_and_daily_sums_respect_customer_scope() {
    use protocol::{
        IndicatorKind, LoadedIndicatorList, LoadedSignatureSet as Loaded, SignatureStatusReport,
        TruncatedCount, TruncationOrigin,
    };

    use crate::graphql::time_series_generation_test_support::insert_generator_node;

    let (schema, _) = fixture(false).await;
    let time = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let mut instances = Vec::new();
    let applied_revisions = [None, Some(7)];
    for ((host, customer), applied_revision) in [("a.example.com", 7), ("b.example.com", 8)]
        .into_iter()
        .zip(applied_revisions)
    {
        let store = schema.store();
        let instance = insert_generator_node(&store, host, customer);
        let mut map = store.node_map();
        let (mut node, _, _) = map.get_by_id(instance.node_id).unwrap().unwrap();
        let old = database::NodeUpdate::from(node.clone());
        for agent in &mut node.agents {
            if agent.key == instance.agent_key {
                agent.kind = database::AgentKind::SemiSupervised;
            }
        }
        map.update(instance.node_id, &old, &database::NodeUpdate::from(node))
            .unwrap();
        store
            .set_signature_status_report(
                &instance,
                &SignatureStatusReport {
                    loaded: vec![
                        Loaded {
                            source: Source::EtOpen,
                            source_version: "release".into(),
                            converter_version: "converter".into(),
                            rules: u64::MAX,
                            failed_compile: 2,
                            load_error: Some("load error".into()),
                        },
                        Loaded {
                            source: Source::YaraForge,
                            source_version: "yara-release".into(),
                            converter_version: "yara-converter".into(),
                            rules: 19,
                            failed_compile: 1,
                            load_error: None,
                        },
                        Loaded {
                            source: Source::SnortCommunity,
                            source_version: "snort-release".into(),
                            converter_version: "snort-converter".into(),
                            rules: 17,
                            failed_compile: 0,
                            load_error: None,
                        },
                    ],
                    truncated: [
                        (Model::EtSignature, rule_key("one"), 7),
                        (
                            Model::SnortSignature,
                            protocol::TruncationKey::Rule {
                                source: Source::SnortCommunity,
                                rule_id: "sid".into(),
                            },
                            11,
                        ),
                        (
                            Model::YaraSignature,
                            protocol::TruncationKey::Rule {
                                source: Source::YaraForge,
                                rule_id: "invented_rule".into(),
                            },
                            13,
                        ),
                        (Model::EtSignature, rule_key("big"), u64::MAX),
                        (
                            Model::ThreatFeedMatch,
                            indicator_key(IndicatorKind::Domain),
                            3,
                        ),
                        (
                            Model::ThreatFeedMatch,
                            indicator_key(IndicatorKind::UserAgent),
                            5,
                        ),
                    ]
                    .into_iter()
                    .map(|(detection_model, key, count)| TruncatedCount {
                        detection_model,
                        key,
                        origin: TruncationOrigin::Addr("10.0.0.1".parse().unwrap()),
                        window_start: time.as_nanosecond().try_into().unwrap(),
                        count,
                    })
                    .collect(),
                    truncated_overflow: 42,
                    os_gated_skipped: vec![(protocol::RawEventKind::WindowsEventLog, 3)],
                    home_net_fallback: true,
                    indicator_lists: vec![
                        LoadedIndicatorList {
                            list_id: "feed".into(),
                            version_id: u64::MAX,
                            indicators: u64::MAX,
                            load_error: None,
                        },
                        LoadedIndicatorList {
                            list_id: "broken".into(),
                            version_id: 9,
                            indicators: 0,
                            load_error: Some("unreadable bundle".into()),
                        },
                    ],
                    applied_revision,
                    first_seen_binary: None,
                    kerberoasting: None,
                    listed_address_logon: None,
                    roasted_account_logon: None,
                    dropped_records: Vec::new(),
                    script_content: None,
                    yara: None,
                },
                time,
            )
            .unwrap();
        instances.push(instance);
    }
    let truncations = data(&schema, "{signatureStatus{reports{truncated{detectionModel key{... on RuleTruncationKey{source ruleId}}}}}}").await;
    for report in truncations["signatureStatus"]["reports"]
        .as_array()
        .unwrap()
    {
        for (model, source, rule_id) in [
            ("SNORT_SIGNATURE", "SNORT_COMMUNITY", "sid"),
            ("YARA_SIGNATURE", "YARA_FORGE", "invented_rule"),
        ] {
            assert!(report["truncated"].as_array().unwrap().contains(&json!({
                "detectionModel":model, "key":{"source":source,"ruleId":rule_id},
            })));
        }
    }
    let query = "{signatureStatus {reports {nodeId agentKey receivedAt loaded {source sourceVersion converterVersion rules failedCompile loadError} indicatorLists {listId versionId indicators loadError} osGatedSkipped {rawEventKind count} homeNetFallback truncatedOverflow appliedRevision} truncationDailySums(date:\"2023-11-14\"){detectionModel count key {__typename ... on RuleTruncationKey {source ruleId} ... on IndicatorTruncationKey {listId indicatorKind indicator}}}}}";
    for (role, customers, expected) in [
        (Role::SystemAdministrator, None, 2),
        (Role::SecurityAdministrator, None, 2),
        (Role::SecurityAdministrator, Some(vec![7]), 1),
        (Role::SecurityAdministrator, Some(vec![7, 8]), 2),
        (Role::SecurityAdministrator, Some(vec![]), 0),
        (Role::SecurityAdministrator, Some(vec![9]), 0),
    ] {
        let response = schema.execute_as_scoped_user(query, role, customers).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let result = response.data.into_json().unwrap();
        let reports = result["signatureStatus"]["reports"].as_array().unwrap();
        assert_eq!(reports.len(), expected);
        for ((row, instance), applied_revision) in
            reports.iter().zip(&instances).zip(applied_revisions)
        {
            assert_eq!(
                row["appliedRevision"],
                json!(applied_revision.map(|revision: u64| revision.to_string()))
            );
            let mut row = row.clone();
            row.as_object_mut().unwrap().remove("appliedRevision");
            assert_eq!(
                row,
                json!({"nodeId":instance.node_id.to_string(),"agentKey":instance.agent_key,"receivedAt":time.to_string(),"loaded":[{"source":"ET_OPEN","sourceVersion":"release","converterVersion":"converter","rules":u64::MAX.to_string(),"failedCompile":"2","loadError":"load error"},{"source":"YARA_FORGE","sourceVersion":"yara-release","converterVersion":"yara-converter","rules":"19","failedCompile":"1","loadError":null},{"source":"SNORT_COMMUNITY","sourceVersion":"snort-release","converterVersion":"snort-converter","rules":"17","failedCompile":"0","loadError":null}],"indicatorLists":[{"listId":"feed","versionId":u64::MAX.to_string(),"indicators":u64::MAX.to_string(),"loadError":null},{"listId":"broken","versionId":"9","indicators":"0","loadError":"unreadable bundle"}],"osGatedSkipped":[{"rawEventKind":"WINDOWS_EVENT_LOG","count":"3"}],"homeNetFallback":true,"truncatedOverflow":"42"})
            );
        }
        let mut sums = result["signatureStatus"]["truncationDailySums"]
            .as_array()
            .unwrap()
            .clone();
        sums.sort_unstable_by_key(ToString::to_string);
        let mut expected = if expected == 0 {
            vec![]
        } else {
            vec![
                json!({"detectionModel":"YARA_SIGNATURE","count":(13 * expected).to_string(),"key":{"__typename":"RuleTruncationKey","source":"YARA_FORGE","ruleId":"invented_rule"}}),
                json!({"detectionModel":"SNORT_SIGNATURE","count":(11 * expected).to_string(),"key":{"__typename":"RuleTruncationKey","source":"SNORT_COMMUNITY","ruleId":"sid"}}),
                json!({"detectionModel":"ET_SIGNATURE","count":(7 * expected).to_string(),"key":{"__typename":"RuleTruncationKey","source":"ET_OPEN","ruleId":"one"}}),
                json!({"detectionModel":"ET_SIGNATURE","count":u64::MAX.to_string(),"key":{"__typename":"RuleTruncationKey","source":"ET_OPEN","ruleId":"big"}}),
                // The same list and text in two kinds stay two keys.
                json!({"detectionModel":"THREAT_FEED_MATCH","count":(3 * expected).to_string(),"key":{"__typename":"IndicatorTruncationKey","listId":"feed","indicatorKind":"DOMAIN","indicator":"evil.example"}}),
                json!({"detectionModel":"THREAT_FEED_MATCH","count":(5 * expected).to_string(),"key":{"__typename":"IndicatorTruncationKey","listId":"feed","indicatorKind":"USER_AGENT","indicator":"evil.example"}}),
            ]
        };
        expected.sort_unstable_by_key(ToString::to_string);
        assert_eq!(sums, expected);
    }
    for date in [
        "20231114",
        "2023-2-14",
        "2023-02-29",
        "2023-11-14T00:00:00Z",
        "2023-11-14Z",
        " 2023-11-14",
    ] {
        assert!(
            !schema
                .execute_as_system_admin(&format!(
                    "{{signatureStatus{{truncationDailySums(date:\"{date}\"){{count}}}}}}"
                ))
                .await
                .errors
                .is_empty(),
            "{date}"
        );
    }
    assert_eq!(
        data(
            &schema,
            "{signatureStatus{truncationDailySums(date:\"2024-02-29\"){count}}}"
        )
        .await["signatureStatus"]["truncationDailySums"],
        json!([])
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture covers every truncation origin.
async fn status_reports_list_truncated_counts_with_their_origins_in_report_order() {
    use protocol::{
        IndicatorKind, SignatureStatusReport, TruncatedCount, TruncationOrigin as Origin,
    };

    use crate::graphql::time_series_generation_test_support::insert_generator_node;

    let (schema, _) = fixture(false).await;
    let time = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let endpoint = uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
    let window = time.as_nanosecond().try_into().unwrap();
    {
        let store = schema.store();
        let instance = insert_generator_node(&store, "a.example.com", 1);
        let mut map = store.node_map();
        let (mut node, _, _) = map.get_by_id(instance.node_id).unwrap().unwrap();
        let old = database::NodeUpdate::from(node.clone());
        for agent in &mut node.agents {
            if agent.key == instance.agent_key {
                agent.kind = database::AgentKind::SemiSupervised;
            }
        }
        map.update(instance.node_id, &old, &database::NodeUpdate::from(node))
            .unwrap();
        store
            .set_signature_status_report(
                &instance,
                &SignatureStatusReport {
                    loaded: Vec::new(),
                    truncated: vec![
                        TruncatedCount {
                            detection_model: Model::SigmaSignature,
                            key: rule_key("sigma"),
                            origin: Origin::Sensor("piglet.example.com".into()),
                            window_start: i64::MIN,
                            count: u64::MAX,
                        },
                        TruncatedCount {
                            detection_model: Model::EtSignature,
                            key: rule_key("et"),
                            origin: Origin::Addr("192.0.2.7".parse().unwrap()),
                            window_start: window,
                            count: 1,
                        },
                        TruncatedCount {
                            detection_model: Model::SigmaSignature,
                            key: rule_key("host"),
                            origin: Origin::Endpoint(endpoint),
                            window_start: window,
                            count: 2,
                        },
                        TruncatedCount {
                            detection_model: Model::ThreatFeedMatch,
                            key: indicator_key(IndicatorKind::Domain),
                            origin: Origin::Addr("2001:db8::7".parse().unwrap()),
                            window_start: i64::MAX,
                            count: 3,
                        },
                    ],
                    truncated_overflow: 5,
                    os_gated_skipped: Vec::new(),
                    home_net_fallback: false,
                    indicator_lists: Vec::new(),
                    applied_revision: None,
                    first_seen_binary: None,
                    kerberoasting: None,
                    listed_address_logon: None,
                    roasted_account_logon: None,
                    dropped_records: Vec::new(),
                    script_content: None,
                    yara: None,
                },
                time,
            )
            .unwrap();
    }

    let query = "{signatureStatus {reports {truncatedOverflow truncated {
        detectionModel windowStart count
        key {__typename ... on RuleTruncationKey {source ruleId} ... on IndicatorTruncationKey {listId indicatorKind indicator}}
        origin {__typename
            ... on AddrTruncationOrigin {addr}
            ... on EndpointTruncationOrigin {endpointId}
            ... on SensorTruncationOrigin {sensor}}
    }}}}";
    let rule = |rule_id: &str| json!({"__typename":"RuleTruncationKey","source":"ET_OPEN","ruleId":rule_id});
    assert_eq!(
        data(&schema, query).await,
        json!({"signatureStatus": {"reports": [{
            "truncatedOverflow": "5",
            "truncated": [
                {
                    "detectionModel": "SIGMA_SIGNATURE",
                    "windowStart": i64::MIN.to_string(),
                    "count": u64::MAX.to_string(),
                    "key": rule("sigma"),
                    "origin": {"__typename": "SensorTruncationOrigin", "sensor": "piglet.example.com"},
                },
                {
                    "detectionModel": "ET_SIGNATURE",
                    "windowStart": window.to_string(),
                    "count": "1",
                    "key": rule("et"),
                    "origin": {"__typename": "AddrTruncationOrigin", "addr": "192.0.2.7"},
                },
                {
                    "detectionModel": "SIGMA_SIGNATURE",
                    "windowStart": window.to_string(),
                    "count": "2",
                    "key": rule("host"),
                    "origin": {
                        "__typename": "EndpointTruncationOrigin",
                        "endpointId": "01234567-89ab-cdef-0123-456789abcdef",
                    },
                },
                {
                    "detectionModel": "THREAT_FEED_MATCH",
                    "windowStart": i64::MAX.to_string(),
                    "count": "3",
                    "key": {
                        "__typename": "IndicatorTruncationKey",
                        "listId": "feed",
                        "indicatorKind": "DOMAIN",
                        "indicator": "evil.example",
                    },
                    "origin": {"__typename": "AddrTruncationOrigin", "addr": "2001:db8::7"},
                },
            ],
        }]}})
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture covers full and empty reports in every scope.
async fn status_reports_return_dropped_records_and_script_content_in_customer_scope() {
    use protocol::{DroppedRecordOrigin, DroppedRecords, ScriptContentStatus};

    use crate::graphql::time_series_generation_test_support::insert_generator_node;

    const ABOVE_2_53: u64 = (1 << 53) + 1;

    let (schema, _) = fixture(false).await;
    let time = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let endpoints = [
        uuid::Uuid::from_u128(0xffff_4567_89ab_cdef_0123_4567_89ab_cdef),
        uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef),
    ];
    // Not in the order producers send, to show that the order is kept.
    let dropped_records = vec![
        DroppedRecords {
            origin: DroppedRecordOrigin::Network,
            queue: "http".into(),
            count: ABOVE_2_53,
            last_dropped_at: 1_700_000_000_123_456_789,
        },
        DroppedRecords {
            origin: DroppedRecordOrigin::Host,
            queue: "sigma_signature".into(),
            count: u64::MAX,
            last_dropped_at: i64::MIN,
        },
        DroppedRecords {
            origin: DroppedRecordOrigin::Host,
            queue: "kerberoasting".into(),
            count: 1,
            last_dropped_at: i64::MAX,
        },
    ];
    let script_content = ScriptContentStatus {
        rate_limited: ABOVE_2_53,
        suppressed: u64::MAX,
        provider_dropped: 3,
        cut_text: 4,
        cut_binary: 0,
        endpoints: vec![(endpoints[0], ABOVE_2_53), (endpoints[1], 2)],
    };
    for (host, customer, dropped_records, script_content) in [
        ("a.example.com", 7, dropped_records, Some(script_content)),
        ("b.example.com", 8, Vec::new(), None),
    ] {
        let store = schema.store();
        let instance = insert_generator_node(&store, host, customer);
        let mut map = store.node_map();
        let (mut node, _, _) = map.get_by_id(instance.node_id).unwrap().unwrap();
        let old = database::NodeUpdate::from(node.clone());
        for agent in &mut node.agents {
            if agent.key == instance.agent_key {
                agent.kind = database::AgentKind::SemiSupervised;
            }
        }
        map.update(instance.node_id, &old, &database::NodeUpdate::from(node))
            .unwrap();
        store
            .set_signature_status_report(
                &instance,
                &protocol::SignatureStatusReport {
                    loaded: Vec::new(),
                    truncated: Vec::new(),
                    truncated_overflow: 0,
                    os_gated_skipped: Vec::new(),
                    home_net_fallback: false,
                    indicator_lists: Vec::new(),
                    applied_revision: None,
                    first_seen_binary: None,
                    kerberoasting: None,
                    listed_address_logon: None,
                    roasted_account_logon: None,
                    dropped_records,
                    script_content,
                    yara: None,
                },
                time,
            )
            .unwrap();
    }

    let full = json!({
        "droppedRecords": [
            {
                "origin": "NETWORK",
                "queue": "http",
                "count": "9007199254740993",
                "lastDroppedAt": "2023-11-14T22:13:20.123456789Z",
            },
            {
                "origin": "HOST",
                "queue": "sigma_signature",
                "count": u64::MAX.to_string(),
                "lastDroppedAt": "1677-09-21T00:12:43.145224192Z",
            },
            {
                "origin": "HOST",
                "queue": "kerberoasting",
                "count": "1",
                "lastDroppedAt": "2262-04-11T23:47:16.854775807Z",
            },
        ],
        "scriptContent": {
            "rateLimited": "9007199254740993",
            "suppressed": u64::MAX.to_string(),
            "providerDropped": "3",
            "cutText": "4",
            "cutBinary": "0",
            "endpoints": [
                {"endpointId": "ffff4567-89ab-cdef-0123-456789abcdef", "count": "9007199254740993"},
                {"endpointId": "01234567-89ab-cdef-0123-456789abcdef", "count": "2"},
            ],
        },
    });
    let empty = json!({"droppedRecords": [], "scriptContent": null});
    let query = "{signatureStatus {reports {
        droppedRecords {origin queue count lastDroppedAt}
        scriptContent {rateLimited suppressed providerDropped cutText cutBinary endpoints {endpointId count}}
    }}}";
    for (customers, expected) in [
        (None, json!([full, empty])),
        (Some(vec![7]), json!([full])),
        (Some(vec![8]), json!([empty])),
        (Some(vec![9]), json!([])),
    ] {
        let response = schema
            .execute_as_scoped_user(query, Role::SecurityAdministrator, customers)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"signatureStatus": {"reports": expected}})
        );
    }
    for role in [Role::SecurityManager, Role::SecurityMonitor] {
        let response = schema.execute_as_scoped_user(query, role, None).await;
        assert!(!response.errors.is_empty(), "{role:?}");
    }
}

/// A manager recording the agentic attack source hook, the signature path the
/// other sources take, and both deliveries.
#[derive(Default)]
struct AgenticManager {
    enabled_calls: Mutex<Vec<bool>>,
    signature_mutations: Mutex<Vec<String>>,
    signature_pushes: Mutex<Vec<Vec<String>>>,
    indicator_pushes: Mutex<Vec<Vec<String>>>,
    result: Mutex<Option<Result<bool, crate::backend::IndicatorListMutationError>>>,
    fail_signature_push: bool,
    fail_indicator_push: bool,
}

impl_test_agent_manager! { AgenticManager {
    async fn apply_signature_mutation(
        &self,
        mutation: SignatureSnapshotMutation<'_>,
    ) -> anyhow::Result<bool> {
        self.signature_mutations.lock().unwrap().push(format!("{mutation:?}"));
        Ok(true)
    }

    async fn set_agentic_attack_source_enabled(
        &self,
        enabled: bool,
    ) -> Result<bool, crate::backend::IndicatorListMutationError> {
        self.enabled_calls.lock().unwrap().push(enabled);
        self.result.lock().unwrap().unwrap_or(Ok(true))
    }

    async fn send_signature_rules(&self, keys: &[String]) -> anyhow::Result<Vec<String>> {
        self.signature_pushes.lock().unwrap().push(keys.to_vec());
        if self.fail_signature_push {
            anyhow::bail!("signature push failed");
        }
        Ok(Vec::new())
    }

    async fn send_indicator_lists(&self, keys: &[String]) -> anyhow::Result<Vec<String>> {
        self.indicator_pushes.lock().unwrap().push(keys.to_vec());
        if self.fail_indicator_push {
            anyhow::bail!("indicator push failed");
        }
        Ok(Vec::new())
    }
} }

fn agentic_query(enabled: bool) -> String {
    format!(
        "mutation {{setSignatureSourceEnabled(source:AGENTIC_ATTACK_DETECTIONS,enabled:{enabled})}}"
    )
}

#[tokio::test]
async fn agentic_source_enablement_uses_its_hook_and_requests_both_deliveries_on_change() {
    for (fail_signature_push, fail_indicator_push) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let manager = Arc::new(AgenticManager {
            fail_signature_push,
            fail_indicator_push,
            ..AgenticManager::default()
        });
        let schema = TestSchema::new_with_params(manager.clone(), None).await;
        for (enabled, changed) in [(true, true), (false, false), (false, true)] {
            *manager.result.lock().unwrap() = Some(Ok(changed));
            let pushes = manager.signature_pushes.lock().unwrap().len();
            let response = schema
                .execute_as_system_admin(&agentic_query(enabled))
                .await;
            // A failed delivery does not fail the committed change.
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({"setSignatureSourceEnabled": changed})
            );
            assert_eq!(manager.enabled_calls.lock().unwrap().last(), Some(&enabled));
            let expected = pushes + usize::from(changed);
            assert_eq!(manager.signature_pushes.lock().unwrap().len(), expected);
            assert_eq!(manager.indicator_pushes.lock().unwrap().len(), expected);
        }
        assert_eq!(*manager.enabled_calls.lock().unwrap(), [true, false, false]);
        assert!(
            manager
                .signature_pushes
                .lock()
                .unwrap()
                .iter()
                .chain(manager.indicator_pushes.lock().unwrap().iter())
                .all(Vec::is_empty)
        );
        // The hook owns the writes; the store path is not taken.
        assert!(manager.signature_mutations.lock().unwrap().is_empty());
        assert!(
            !schema
                .store()
                .signature_source(Source::AgenticAttackDetections)
                .unwrap()
                .enabled
        );
        assert_eq!(schema.store().signature_push_revision().unwrap(), 0);
        assert_eq!(schema.store().indicator_push_revision().unwrap(), 0);
    }
}

#[tokio::test]
async fn agentic_source_refusals_map_codes_and_deliver_nothing() {
    use crate::backend::IndicatorListMutationError as E;

    let manager = Arc::new(AgenticManager::default());
    let schema = TestSchema::new_with_params(manager.clone(), None).await;
    for (error, code) in [
        (E::UnknownList, "UNKNOWN_INDICATOR_LIST"),
        (E::UnknownVersion, "UNKNOWN_INDICATOR_VERSION"),
        (E::InvalidState, "INVALID_INDICATOR_STATE"),
        (E::InvalidDefinition, "INVALID_INDICATOR_DEFINITION"),
        (E::ProtectedList, "PROTECTED_INDICATOR_LIST"),
        (E::Unavailable, "INDICATOR_BACKEND_UNAVAILABLE"),
    ] {
        *manager.result.lock().unwrap() = Some(Err(error));
        let response = schema.execute_as_system_admin(&agentic_query(true)).await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(response.errors[0].message, error.to_string());
        assert_eq!(
            response.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from(code))
        );
    }
    assert!(manager.signature_pushes.lock().unwrap().is_empty());
    assert!(manager.indicator_pushes.lock().unwrap().is_empty());

    // The default hook refuses explicitly.
    let schema = TestSchema::new().await;
    let response = schema.execute_as_system_admin(&agentic_query(true)).await;
    assert_eq!(
        response.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from("INDICATOR_BACKEND_UNAVAILABLE"))
    );
}

#[tokio::test]
async fn earlier_sources_keep_the_signature_mutation_path() {
    let manager = Arc::new(AgenticManager::default());
    let schema = TestSchema::new_with_params(manager.clone(), None).await;
    for source in [
        "ET_OPEN",
        "SIGMA_HQ",
        "SIGMA_HQ_EMERGING",
        "SNORT_COMMUNITY",
        "YARA_FORGE",
    ] {
        data(
            &schema,
            &format!("mutation {{setSignatureSourceEnabled(source:{source},enabled:true)}}"),
        )
        .await;
    }
    assert_eq!(
        *manager.signature_mutations.lock().unwrap(),
        [
            Source::EtOpen,
            Source::SigmaHq,
            Source::SigmaHqEmerging,
            Source::SnortCommunity,
            Source::YaraForge
        ]
        .map(|source| format!(
            "{:?}",
            SignatureSnapshotMutation::SetSourceEnabled {
                source,
                enabled: true
            }
        ))
    );
    assert!(manager.enabled_calls.lock().unwrap().is_empty());
    assert_eq!(manager.signature_pushes.lock().unwrap().len(), 5);
    assert!(manager.indicator_pushes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_agentic_source_takes_the_other_signature_operations() {
    let (schema, manager) = fixture(false).await;
    let id = schema
        .store()
        .ingest_signature_version(&NewSignatureVersion {
            source: Source::AgenticAttackDetections,
            source_version: "release",
            order_key: SignatureOrderKey {
                date: "2026-01-01".parse().unwrap(),
                number: None,
            },
            fetch_label: None,
            origin: SignatureOrigin::Upload,
            fetched_url: None,
            archive_sha256: [9; 32],
            content_digest: &[9],
            received_at: jiff::Timestamp::from_second(1_700_000_000).unwrap(),
            archive: b"archive",
        })
        .unwrap();
    schema
        .store()
        .complete_signature_conversion(id, "converter", b"rules", "summary", None)
        .unwrap();
    assert_eq!(
        data(
            &schema,
            &format!("{{signatureSourceVersion(id:\"{id}\"){{source state}}}}")
        )
        .await,
        json!({"signatureSourceVersion":{"source":"AGENTIC_ATTACK_DETECTIONS","state":"STAGED"}})
    );
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{id}\")}}"),
    )
    .await;
    data(
        &schema,
        "mutation {setSignatureRuleEnabled(source:AGENTIC_ATTACK_DETECTIONS,ruleId:\"r\",enabled:false,account:\"operator\")}",
    )
    .await;
    let sources = data(&schema, SOURCES).await;
    let row = &sources["signatureSources"][3];
    assert_eq!(row["source"], "AGENTIC_ATTACK_DETECTIONS");
    // Disabled by default; applying a version does not enable it.
    assert_eq!(row["enabled"], false);
    assert_eq!(row["applied"]["id"], id.to_string());
    assert_eq!(
        schema.store().signature_disabled_rules().unwrap(),
        vec![(Source::AgenticAttackDetections, "r".to_owned())]
    );
    data(
        &schema,
        "{signatureRules(filter:{sources:[AGENTIC_ATTACK_DETECTIONS],models:[AGENTIC_ATTACK_SIGNATURE]}){totalCount}}",
    )
    .await;
    assert_eq!(
        manager.listings.lock().unwrap()[0].0,
        SignatureRuleFilter {
            sources: vec![Source::AgenticAttackDetections],
            models: vec![Model::AgenticAttackSignature],
            rule_id: None,
            text: None,
        }
    );
    assert_eq!(manager.pushes.lock().unwrap().len(), 2);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Tests every status block and customer scope together.
async fn logon_status_counts_preserve_optional_blocks_values_and_customer_scope() {
    let (schema, _) = fixture(false).await;
    let time = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let instances: Vec<_> = [(7, "a.example.com"), (8, "b.example.com")]
        .into_iter()
        .map(|(customer, host)| {
            crate::graphql::run_test_support::insert_agent_node(
                &schema.store(),
                customer,
                host,
                "001.hog",
                database::AgentKind::SemiSupervised,
                None,
            )
        })
        .collect();
    let query = "{ signatureStatus { reports { nodeId agentKey kerberoasting { reportedServicesEvicted } listedAddressLogon { reportedSourcesEvicted droppedQueueFull droppedExpired } roastedAccountLogon { addressesEvicted accountMarksEvicted addressDetailsEvicted settledAddressesEvicted watchedAccountsEvicted ticketRequestersEvicted logonsWithoutHostName droppedQueueFull droppedExpired } } } }";
    // Every combination of optional blocks, followed by a present block of zeros.
    for case in 0..=8 {
        let mask = if case == 8 { 7 } else { case };
        let mut expected = Vec::new();
        for (index, instance) in instances.iter().enumerate() {
            let base = if case == 8 && index == 0 {
                0
            } else if index == 0 {
                u64::MAX
            } else {
                (1 << 53) + 1
            };
            let count = |offset| if base == 0 { 0 } else { base - offset };
            let report = protocol::SignatureStatusReport {
                loaded: vec![],
                truncated: vec![],
                truncated_overflow: 0,
                os_gated_skipped: vec![],
                home_net_fallback: false,
                indicator_lists: vec![],
                applied_revision: None,
                first_seen_binary: None,
                kerberoasting: (mask & 1 != 0).then_some(protocol::KerberoastingStatus {
                    reported_services_evicted: count(0),
                }),
                listed_address_logon: (mask & 2 != 0).then_some(
                    protocol::ListedAddressLogonStatus {
                        reported_sources_evicted: count(1),
                        dropped_queue_full: count(2),
                        dropped_expired: count(3),
                    },
                ),
                roasted_account_logon: (mask & 4 != 0).then_some(
                    protocol::RoastedAccountLogonStatus {
                        addresses_evicted: count(4),
                        account_marks_evicted: count(5),
                        address_details_evicted: count(6),
                        settled_addresses_evicted: count(7),
                        watched_accounts_evicted: count(8),
                        ticket_requesters_evicted: count(9),
                        logons_without_host_name: count(10),
                        dropped_queue_full: count(11),
                        dropped_expired: count(12),
                    },
                ),
                dropped_records: Vec::new(),
                script_content: None,
                yara: None,
            };
            schema
                .store()
                .set_signature_status_report(instance, &report, time)
                .unwrap();
            expected.push(json!({
                "nodeId": instance.node_id.to_string(), "agentKey": instance.agent_key,
                "kerberoasting": (mask & 1 != 0).then(|| json!({"reportedServicesEvicted": count(0).to_string()})),
                "listedAddressLogon": (mask & 2 != 0).then(|| json!({
                    "reportedSourcesEvicted": count(1).to_string(), "droppedQueueFull": count(2).to_string(), "droppedExpired": count(3).to_string(),
                })),
                "roastedAccountLogon": (mask & 4 != 0).then(|| json!({
                    "addressesEvicted": count(4).to_string(), "accountMarksEvicted": count(5).to_string(), "addressDetailsEvicted": count(6).to_string(),
                    "settledAddressesEvicted": count(7).to_string(), "watchedAccountsEvicted": count(8).to_string(), "ticketRequestersEvicted": count(9).to_string(),
                    "logonsWithoutHostName": count(10).to_string(), "droppedQueueFull": count(11).to_string(), "droppedExpired": count(12).to_string(),
                })),
            }));
        }
        for (role, customers, indexes) in [
            (Role::SystemAdministrator, None, vec![0, 1]),
            (Role::SecurityAdministrator, None, vec![0, 1]),
            (Role::SecurityAdministrator, Some(vec![7]), vec![0]),
            (Role::SecurityAdministrator, Some(vec![8]), vec![1]),
            (Role::SecurityAdministrator, Some(vec![9]), vec![]),
            (Role::SecurityAdministrator, Some(vec![]), vec![]),
        ] {
            let response = schema.execute_as_scoped_user(query, role, customers).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let rows: Vec<_> = indexes
                .into_iter()
                .map(|index| expected[index].clone())
                .collect();
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({"signatureStatus": {"reports": rows}}),
                "case {case}"
            );
        }
    }
    for role in [Role::SecurityManager, Role::SecurityMonitor] {
        let response = schema.execute_as_scoped_user(query, role, None).await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(response.errors[0].message, "Forbidden");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // A lifecycle checks isolation and delivery after every mutation.
async fn snort_versions_rules_and_enablement_use_only_signature_delivery() {
    let (schema, manager) = fixture(false).await;
    let other = stage(&schema.store(), 9);
    schema
        .store()
        .apply_signature_version(other, jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
    schema
        .store()
        .set_signature_source_enabled(Source::EtOpen, true)
        .unwrap();
    schema
        .store()
        .disable_signature_rule(Source::EtOpen, "r", "other", jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
    let before: Vec<_> = data(&schema, SOURCES).await["signatureSources"]
        .as_array()
        .unwrap()
        .iter()
        .take(4)
        .cloned()
        .collect();
    let indicator_revision = schema.store().indicator_push_revision().unwrap();
    let stage_snort = |number| {
        let id = ingest_source(&schema.store(), Source::SnortCommunity, number);
        schema
            .store()
            .complete_signature_conversion(id, "converter", b"rules", "summary", None)
            .unwrap();
        id
    };
    let a = stage_snort(1);
    let version = data(
        &schema,
        &format!("{{signatureSourceVersion(id:\"{a}\"){{source state}}}}"),
    )
    .await;
    assert_eq!(
        version,
        json!({"signatureSourceVersion":{"source":"SNORT_COMMUNITY","state":"STAGED"}})
    );
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{a}\")}}"),
    )
    .await;
    assert_eq!(manager.pushes.lock().unwrap().len(), 1);
    let b = stage_snort(2);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{b}\")}}"),
    )
    .await;
    assert_eq!(manager.pushes.lock().unwrap().len(), 2);
    let c = stage_snort(3);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{a}\")}}"),
    )
    .await;
    assert_eq!(manager.pushes.lock().unwrap().len(), 3);
    let row = data(&schema, SOURCES).await["signatureSources"][4].clone();
    assert_eq!(row["enabled"], false);
    assert_eq!(row["applied"]["id"], a.to_string());
    assert_eq!(row["kept"], json!([{"id":b.to_string()}]));
    assert_eq!(row["staged"]["id"], c.to_string());
    assert_eq!(
        row["versions"],
        json!([
            {"id":c.to_string(),"state":"STAGED"},
            {"id":b.to_string(),"state":"KEPT"},
            {"id":a.to_string(),"state":"APPLIED"},
        ])
    );
    data(
        &schema,
        &format!("mutation {{discardSignatureSourceVersion(id:\"{c}\")}}"),
    )
    .await;
    assert_eq!(
        schema.store().signature_version(c).unwrap().unwrap().state,
        database::SignatureVersionState::Discarded
    );
    assert_eq!(manager.pushes.lock().unwrap().len(), 3);
    for (enabled, changed) in [(true, true), (true, false), (false, true), (false, false)] {
        let pushes = manager.pushes.lock().unwrap().len();
        assert_eq!(data(&schema, &format!("mutation {{setSignatureSourceEnabled(source:SNORT_COMMUNITY,enabled:{enabled})}}")).await,
            json!({"setSignatureSourceEnabled":changed}));
        assert_eq!(
            schema
                .store()
                .signature_source(Source::SnortCommunity)
                .unwrap()
                .enabled,
            enabled
        );
        assert_eq!(
            manager.pushes.lock().unwrap().len(),
            pushes + usize::from(changed)
        );
    }
    for (enabled, changed) in [(false, true), (false, false), (true, true), (true, false)] {
        let pushes = manager.pushes.lock().unwrap().len();
        assert_eq!(data(&schema, &format!("mutation {{setSignatureRuleEnabled(source:SNORT_COMMUNITY,ruleId:\"r\",enabled:{enabled},account:\"operator\")}}")).await,
            json!({"setSignatureRuleEnabled":changed}));
        assert_eq!(
            schema
                .store()
                .signature_disabled_rules()
                .unwrap()
                .contains(&(Source::SnortCommunity, "r".to_owned())),
            !enabled
        );
        assert_eq!(
            manager.pushes.lock().unwrap().len(),
            pushes + usize::from(changed)
        );
    }
    assert_eq!(manager.pushes.lock().unwrap().len(), 7);
    assert_eq!(*manager.indicator_pushes.lock().unwrap(), 0);
    assert_eq!(
        schema.store().indicator_push_revision().unwrap(),
        indicator_revision
    );
    assert_eq!(
        data(&schema, SOURCES).await["signatureSources"]
            .as_array()
            .unwrap()
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>(),
        before
    );
    assert_eq!(
        schema.store().signature_disabled_rules().unwrap(),
        [(Source::EtOpen, "r".to_owned())]
    );
    data(
        &schema,
        "{signatureRules(filter:{sources:[SNORT_COMMUNITY],models:[SNORT_SIGNATURE]}){totalCount}}",
    )
    .await;
    assert_eq!(
        manager.listings.lock().unwrap().first().unwrap().0,
        SignatureRuleFilter {
            sources: vec![Source::SnortCommunity],
            models: vec![Model::SnortSignature],
            rule_id: None,
            text: None,
        }
    );
}

#[tokio::test]
async fn snort_rule_list_preserves_metadata_and_accepts_each_filter_independently() {
    #[derive(Default)]
    struct SnortRulesManager {
        filters: Mutex<Vec<SignatureRuleFilter>>,
    }

    impl_test_agent_manager! { SnortRulesManager {
        async fn signature_rules(
            &self,
            filter: &SignatureRuleFilter,
            _offset: usize,
            _limit: usize,
        ) -> anyhow::Result<SignatureRulePage> {
            self.filters.lock().unwrap().push(filter.clone());
            Ok(SignatureRulePage {
                rules: vec![BackendRule {
                    source: Source::SnortCommunity,
                    detection_model: Model::SnortSignature,
                    rule_id: "0001000001".into(),
                    title: "Stored Snort title".into(),
                    classification: Some("stored classification".into()),
                    severity: "Informational".into(),
                }],
                total_count: 1,
            })
        }
    } }

    let manager = Arc::new(SnortRulesManager::default());
    let schema = TestSchema::new_with_params(manager.clone(), None).await;
    // An override for the same rule id in ET must not disable the Snort rule.
    schema
        .store()
        .disable_signature_rule(
            Source::EtOpen,
            "0001000001",
            "operator",
            jiff::Timestamp::UNIX_EPOCH,
        )
        .unwrap();
    for disabled in [false, true] {
        if disabled {
            schema
                .store()
                .disable_signature_rule(
                    Source::SnortCommunity,
                    "0001000001",
                    "operator",
                    jiff::Timestamp::UNIX_EPOCH,
                )
                .unwrap();
        }
        for filter in ["sources:[SNORT_COMMUNITY]", "models:[SNORT_SIGNATURE]"] {
            let result = data(&schema, &format!(
                "{{signatureRules(filter:{{{filter}}}){{totalCount rules{{source detectionModel ruleId title classification severity disabled}}}}}}"
            )).await;
            assert_eq!(
                result,
                json!({"signatureRules": {
                    "totalCount":"1", "rules":[{
                        "source":"SNORT_COMMUNITY", "detectionModel":"SNORT_SIGNATURE",
                        "ruleId":"0001000001", "title":"Stored Snort title",
                        "classification":"stored classification", "severity":"Informational",
                        "disabled":disabled,
                    }],
                }})
            );
        }
    }
    let expected = [
        SignatureRuleFilter {
            sources: vec![Source::SnortCommunity],
            ..SignatureRuleFilter::default()
        },
        SignatureRuleFilter {
            models: vec![Model::SnortSignature],
            ..SignatureRuleFilter::default()
        },
    ];
    let filters = manager.filters.lock().unwrap();
    assert_eq!(filters.len(), 4);
    for actual in filters.as_chunks::<2>().0 {
        assert_eq!(actual, &expected);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // A lifecycle checks isolation and delivery after every mutation.
async fn yara_versions_rules_and_enablement_use_only_signature_delivery() {
    let (schema, manager) = fixture(false).await;
    let other = stage(&schema.store(), 9);
    schema
        .store()
        .apply_signature_version(other, jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
    schema
        .store()
        .set_signature_source_enabled(Source::EtOpen, true)
        .unwrap();
    schema
        .store()
        .disable_signature_rule(Source::EtOpen, "r", "other", jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
    let before: Vec<_> = data(&schema, SOURCES).await["signatureSources"]
        .as_array()
        .unwrap()
        .iter()
        .take(5)
        .cloned()
        .collect();
    let indicator_revision = schema.store().indicator_push_revision().unwrap();
    let stage_yara = |number| {
        let id = ingest_source(&schema.store(), Source::YaraForge, number);
        schema
            .store()
            .complete_signature_conversion(id, "converter", b"rules", "summary", None)
            .unwrap();
        id
    };
    let a = stage_yara(1);
    let version = data(
        &schema,
        &format!("{{signatureSourceVersion(id:\"{a}\"){{source state}}}}"),
    )
    .await;
    assert_eq!(
        version,
        json!({"signatureSourceVersion":{"source":"YARA_FORGE","state":"STAGED"}})
    );
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{a}\")}}"),
    )
    .await;
    assert_eq!(manager.pushes.lock().unwrap().len(), 1);
    let b = stage_yara(2);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{b}\")}}"),
    )
    .await;
    assert_eq!(manager.pushes.lock().unwrap().len(), 2);
    let c = stage_yara(3);
    data(
        &schema,
        &format!("mutation {{applySignatureSourceVersion(id:\"{a}\")}}"),
    )
    .await;
    assert_eq!(manager.pushes.lock().unwrap().len(), 3);
    let row = data(&schema, SOURCES).await["signatureSources"][5].clone();
    assert_eq!(row["enabled"], false);
    assert_eq!(row["applied"]["id"], a.to_string());
    assert_eq!(row["kept"], json!([{"id":b.to_string()}]));
    assert_eq!(row["staged"]["id"], c.to_string());
    assert_eq!(
        row["versions"],
        json!([
            {"id":c.to_string(),"state":"STAGED"},
            {"id":b.to_string(),"state":"KEPT"},
            {"id":a.to_string(),"state":"APPLIED"},
        ])
    );
    data(
        &schema,
        &format!("mutation {{discardSignatureSourceVersion(id:\"{c}\")}}"),
    )
    .await;
    assert_eq!(
        schema.store().signature_version(c).unwrap().unwrap().state,
        database::SignatureVersionState::Discarded
    );
    assert_eq!(manager.pushes.lock().unwrap().len(), 3);
    for (enabled, changed) in [(true, true), (true, false), (false, true), (false, false)] {
        let pushes = manager.pushes.lock().unwrap().len();
        assert_eq!(
            data(
                &schema,
                &format!(
                    "mutation {{setSignatureSourceEnabled(source:YARA_FORGE,enabled:{enabled})}}"
                )
            )
            .await,
            json!({"setSignatureSourceEnabled":changed})
        );
        assert_eq!(
            schema
                .store()
                .signature_source(Source::YaraForge)
                .unwrap()
                .enabled,
            enabled
        );
        assert_eq!(
            manager.pushes.lock().unwrap().len(),
            pushes + usize::from(changed)
        );
    }
    for (enabled, changed) in [(false, true), (false, false), (true, true), (true, false)] {
        let pushes = manager.pushes.lock().unwrap().len();
        assert_eq!(data(&schema, &format!("mutation {{setSignatureRuleEnabled(source:YARA_FORGE,ruleId:\"r\",enabled:{enabled},account:\"operator\")}}")).await,
            json!({"setSignatureRuleEnabled":changed}));
        assert_eq!(
            schema
                .store()
                .signature_disabled_rules()
                .unwrap()
                .contains(&(Source::YaraForge, "r".to_owned())),
            !enabled
        );
        assert_eq!(
            manager.pushes.lock().unwrap().len(),
            pushes + usize::from(changed)
        );
    }
    assert_eq!(manager.pushes.lock().unwrap().len(), 7);
    assert_eq!(*manager.indicator_pushes.lock().unwrap(), 0);
    assert_eq!(
        schema.store().indicator_push_revision().unwrap(),
        indicator_revision
    );
    assert_eq!(
        data(&schema, SOURCES).await["signatureSources"]
            .as_array()
            .unwrap()
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>(),
        before
    );
    assert_eq!(
        schema.store().signature_disabled_rules().unwrap(),
        [(Source::EtOpen, "r".to_owned())]
    );
    data(
        &schema,
        "{signatureRules(filter:{sources:[YARA_FORGE],models:[YARA_SIGNATURE]}){totalCount}}",
    )
    .await;
    assert_eq!(
        manager.listings.lock().unwrap().first().unwrap().0,
        SignatureRuleFilter {
            sources: vec![Source::YaraForge],
            models: vec![Model::YaraSignature],
            rule_id: None,
            text: None,
        }
    );
}

#[tokio::test]
async fn yara_rule_list_preserves_metadata_and_accepts_each_filter_independently() {
    #[derive(Default)]
    struct YaraRulesManager {
        filters: Mutex<Vec<SignatureRuleFilter>>,
    }

    impl_test_agent_manager! { YaraRulesManager {
        async fn signature_rules(
            &self,
            filter: &SignatureRuleFilter,
            _offset: usize,
            _limit: usize,
        ) -> anyhow::Result<SignatureRulePage> {
            self.filters.lock().unwrap().push(filter.clone());
            Ok(SignatureRulePage {
                rules: vec![BackendRule {
                    source: Source::YaraForge,
                    detection_model: Model::YaraSignature,
                    rule_id: "0001000001".into(),
                    title: "Stored Yara title".into(),
                    classification: Some("stored classification".into()),
                    severity: "Informational".into(),
                }],
                total_count: 1,
            })
        }
    } }

    let manager = Arc::new(YaraRulesManager::default());
    let schema = TestSchema::new_with_params(manager.clone(), None).await;
    // An override for the same rule id in ET must not disable the Yara rule.
    schema
        .store()
        .disable_signature_rule(
            Source::EtOpen,
            "0001000001",
            "operator",
            jiff::Timestamp::UNIX_EPOCH,
        )
        .unwrap();
    for disabled in [false, true] {
        if disabled {
            schema
                .store()
                .disable_signature_rule(
                    Source::YaraForge,
                    "0001000001",
                    "operator",
                    jiff::Timestamp::UNIX_EPOCH,
                )
                .unwrap();
        }
        for filter in ["sources:[YARA_FORGE]", "models:[YARA_SIGNATURE]"] {
            let result = data(&schema, &format!(
                "{{signatureRules(filter:{{{filter}}}){{totalCount rules{{source detectionModel ruleId title classification severity disabled}}}}}}"
            )).await;
            assert_eq!(
                result,
                json!({"signatureRules": {
                    "totalCount":"1", "rules":[{
                        "source":"YARA_FORGE", "detectionModel":"YARA_SIGNATURE",
                        "ruleId":"0001000001", "title":"Stored Yara title",
                        "classification":"stored classification", "severity":"Informational",
                        "disabled":disabled,
                    }],
                }})
            );
        }
    }
    let expected = [
        SignatureRuleFilter {
            sources: vec![Source::YaraForge],
            ..SignatureRuleFilter::default()
        },
        SignatureRuleFilter {
            models: vec![Model::YaraSignature],
            ..SignatureRuleFilter::default()
        },
    ];
    let filters = manager.filters.lock().unwrap();
    assert_eq!(filters.len(), 4);
    for actual in filters.as_chunks::<2>().0 {
        assert_eq!(actual, &expected);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Exact counts, ordering, nullability and access share four reports.
async fn yara_scan_status_preserves_counts_order_and_customer_scope() {
    use crate::graphql::time_series_generation_test_support::insert_generator_node;

    let (schema, _) = fixture(false).await;
    let full = protocol::YaraScanStatus {
        scanned: u64::MAX,
        dropped_queue_full: (1 << 53) + 1,
        dropped_timeout: u64::MAX,
        dropped_reload: u64::MAX,
        dropped_error: u64::MAX,
        detections_over_cap: u64::MAX,
        // Deliberately keep the report order, including counts out of order.
        affected: (1..=16)
            .map(|id| (uuid::Uuid::from_u128(id), u64::try_from(id).unwrap()))
            .collect(),
        affected_others: (u64::MAX, (1 << 53) + 1),
    };
    let zero = protocol::YaraScanStatus {
        scanned: 0,
        dropped_queue_full: 0,
        dropped_timeout: 0,
        dropped_reload: 0,
        dropped_error: 0,
        detections_over_cap: 0,
        affected: Vec::new(),
        affected_others: (0, 0),
    };
    let distinct = protocol::YaraScanStatus {
        scanned: 1,
        dropped_queue_full: 2,
        dropped_timeout: 3,
        dropped_reload: 4,
        dropped_error: 5,
        detections_over_cap: 6,
        affected: vec![(uuid::Uuid::from_u128(17), 9)],
        affected_others: (7, 8),
    };
    for (host, customer, yara) in [
        ("full.example.com", 7, Some(full)),
        ("zero.example.com", 8, Some(zero)),
        ("missing.example.com", 9, None),
        ("distinct.example.com", 10, Some(distinct)),
    ] {
        let store = schema.store();
        let instance = insert_generator_node(&store, host, customer);
        let mut map = store.node_map();
        let (mut node, _, _) = map.get_by_id(instance.node_id).unwrap().unwrap();
        let old = database::NodeUpdate::from(node.clone());
        for agent in &mut node.agents {
            if agent.key == instance.agent_key {
                agent.kind = database::AgentKind::SemiSupervised;
            }
        }
        map.update(instance.node_id, &old, &database::NodeUpdate::from(node))
            .unwrap();
        store
            .set_signature_status_report(
                &instance,
                &protocol::SignatureStatusReport {
                    loaded: Vec::new(),
                    truncated: Vec::new(),
                    truncated_overflow: 0,
                    os_gated_skipped: Vec::new(),
                    home_net_fallback: false,
                    indicator_lists: Vec::new(),
                    applied_revision: None,
                    first_seen_binary: None,
                    kerberoasting: None,
                    listed_address_logon: None,
                    roasted_account_logon: None,
                    dropped_records: Vec::new(),
                    script_content: None,
                    yara,
                },
                jiff::Timestamp::UNIX_EPOCH,
            )
            .unwrap();
    }
    let full = json!({"yara":{
        "scanned":u64::MAX.to_string(), "droppedQueueFull":"9007199254740993",
        "droppedTimeout":u64::MAX.to_string(), "droppedReload":u64::MAX.to_string(), "droppedError":u64::MAX.to_string(), "detectionsOverCap":u64::MAX.to_string(),
        "affected":(1..=16).map(|id| json!({"endpointId":uuid::Uuid::from_u128(id).to_string(),"count":id.to_string()})).collect::<Vec<_>>(),
        "affectedOthers":{"endpoints":u64::MAX.to_string(),"count":"9007199254740993"},
    }});
    let zero = json!({"yara":{
        "scanned":"0", "droppedQueueFull":"0", "droppedTimeout":"0", "droppedReload":"0",
        "droppedError":"0", "detectionsOverCap":"0", "affected":[],
        "affectedOthers":{"endpoints":"0","count":"0"},
    }});
    let missing = json!({"yara":null});
    let distinct = json!({"yara":{
        "scanned":"1", "droppedQueueFull":"2", "droppedTimeout":"3", "droppedReload":"4",
        "droppedError":"5", "detectionsOverCap":"6",
        "affected":[{"endpointId":uuid::Uuid::from_u128(17).to_string(),"count":"9"}],
        "affectedOthers":{"endpoints":"7","count":"8"},
    }});
    let query = "{signatureStatus{reports{yara{scanned droppedQueueFull droppedTimeout droppedReload droppedError detectionsOverCap affected{endpointId count} affectedOthers{endpoints count}}}}}";
    for (customers, expected) in [
        (None, json!([full, zero, missing, distinct])),
        (Some(vec![7]), json!([full])),
        (Some(vec![8]), json!([zero])),
        (Some(vec![9]), json!([missing])),
        (Some(vec![10]), json!([distinct])),
        (Some(vec![]), json!([])),
        (Some(vec![11]), json!([])),
    ] {
        let response = schema
            .execute_as_scoped_user(query, Role::SecurityAdministrator, customers)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()["signatureStatus"]["reports"],
            expected
        );
    }
    assert_eq!(
        data(&schema, query).await["signatureStatus"]["reports"],
        json!([full, zero, missing, distinct])
    );
    for role in [Role::SecurityManager, Role::SecurityMonitor] {
        let response = schema.execute_as_scoped_user(query, role, None).await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
    }
}
