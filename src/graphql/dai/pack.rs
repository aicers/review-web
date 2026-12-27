//! Classification pack metadata and manager-mediated operations.

use async_graphql::{
    Context, Enum, ErrorExtensions, ID, Object, Result, SimpleObject, StringNumber,
};
use review_database::{self as database, ClassificationPackError, PackVersion};

use crate::backend::SharedAgentManager;
use crate::graphql::store_failure::StoreResultExt;
use crate::graphql::{Role, RoleGuard, customer_access, get_store, timestamp::Timestamp};

/// The lifecycle state of a classification pack version.
#[derive(Clone, Copy, Eq, PartialEq, Enum)]
#[graphql(remote = "database::ClassificationPackState")]
enum DaiClassificationPackState {
    /// Stored for preview and available to apply or discard.
    Staged,
    /// Currently applied to device classification.
    Applied,
    /// Previously applied and retained for rollback or discard.
    Kept,
    /// Discarded and no longer available to apply.
    Discarded,
}

/// How a classification pack entered the installation.
#[derive(Clone, Copy, Eq, PartialEq, Enum)]
#[graphql(remote = "database::ClassificationPackOrigin")]
enum DaiClassificationPackOrigin {
    /// Fetched from an external address.
    Fetch,
    /// Uploaded directly by an administrator.
    Upload,
    /// Bundled with the application.
    Bundled,
}

/// An upstream rule source declared by a classification pack.
#[derive(SimpleObject)]
struct DaiClassificationPackSource {
    /// The source name.
    name: String,
    /// The upstream source version.
    version: String,
    /// The source license.
    license: String,
    /// The source URL declared in the manifest.
    url: String,
}

/// A change to an upstream source between classification pack versions.
#[derive(SimpleObject)]
struct DaiClassificationPackSourceChange {
    /// The source name.
    name: String,
    /// The previous source version, or null for an added source.
    from: Option<String>,
    /// The new source version, or null for a removed source.
    to: Option<String>,
}

/// Rule and source changes declared by a classification pack.
#[derive(SimpleObject)]
struct DaiClassificationPackChanges {
    /// The comparison pack version in `YYYYMMDD.N` form, or null if absent.
    previous_version: Option<String>,
    /// Identifiers of added rules.
    added_rules: Vec<String>,
    /// Identifiers of changed rules.
    changed_rules: Vec<String>,
    /// Identifiers of removed rules.
    removed_rules: Vec<String>,
    /// Changes to upstream source versions.
    sources: Vec<DaiClassificationPackSourceChange>,
}

impl From<database::PackChanges> for DaiClassificationPackChanges {
    fn from(changes: database::PackChanges) -> Self {
        Self {
            previous_version: changes.previous_version.map(|v| v.to_string()),
            added_rules: changes.rules.added,
            changed_rules: changes.rules.changed,
            removed_rules: changes.rules.removed,
            sources: changes
                .sources
                .into_iter()
                .map(|s| DaiClassificationPackSourceChange {
                    name: s.name,
                    from: s.from,
                    to: s.to,
                })
                .collect(),
        }
    }
}

/// A customer's device-change count for a classification pack preview.
#[derive(SimpleObject)]
struct DaiClassificationPackPreview {
    /// The customer identifier.
    customer_id: ID,
    /// The number of devices whose classification would change.
    changed_devices: StringNumber<u64>,
}

struct DaiClassificationPack(database::ClassificationPackRecord);

/// A recorded classification pack version and its preview.
#[Object]
impl DaiClassificationPack {
    /// Returns the pack version in `YYYYMMDD.N` form.
    async fn version(&self) -> String {
        self.0.version().to_string()
    }
    /// Returns the lifecycle state of this version.
    async fn state(&self) -> DaiClassificationPackState {
        self.0.state.into()
    }
    /// Returns how this version entered the installation.
    async fn origin(&self) -> DaiClassificationPackOrigin {
        self.0.origin.into()
    }
    /// Returns the fetched address, or null when no fetched URL was recorded.
    async fn fetched_url(&self) -> Option<&str> {
        self.0.fetched_url.as_deref()
    }
    /// Returns when this version was received.
    async fn received_at(&self) -> Timestamp {
        self.0.received_at.into()
    }
    /// Returns the latest apply time, or null if never applied.
    async fn applied_at(&self) -> Option<Timestamp> {
        self.0.applied_at.map(Into::into)
    }
    /// Returns the upstream sources declared in the pack manifest.
    async fn sources(&self) -> Vec<DaiClassificationPackSource> {
        self.0
            .manifest
            .sources
            .iter()
            .map(|s| DaiClassificationPackSource {
                name: s.name.clone(),
                version: s.version.clone(),
                license: s.license.clone(),
                url: s.url.clone(),
            })
            .collect()
    }
    /// Returns the declared rule and source changes, or null for DISCARDED.
    async fn changes(&self, ctx: &Context<'_>) -> Result<Option<DaiClassificationPackChanges>> {
        Ok(get_store(ctx)?
            .classification_pack_notes(self.0.version())
            .map_store_failure("cannot read classification pack notes")?
            .map(|n| n.changes.into()))
    }
    /// Returns the pack notice, or null for DISCARDED.
    async fn notice(&self, ctx: &Context<'_>) -> Result<Option<String>> {
        Ok(get_store(ctx)?
            .classification_pack_notes(self.0.version())
            .map_store_failure("cannot read classification pack notes")?
            .map(|n| n.notice))
    }
    /// Returns device-change counts in customer ID order, limited to the caller's customers.
    async fn preview(&self, ctx: &Context<'_>) -> Result<Vec<DaiClassificationPackPreview>> {
        let customers = customer_access::users_customers(ctx)?;
        Ok(self
            .0
            .preview
            .changed_devices
            .iter()
            .filter(|(id, _)| customer_access::is_member(customers.as_deref(), **id))
            .map(|(id, count)| DaiClassificationPackPreview {
                customer_id: ID(id.to_string()),
                changed_devices: StringNumber(*count),
            })
            .collect())
    }
    /// Returns whether preview counting has finished, even if few entries are visible.
    async fn preview_finished(&self) -> bool {
        self.0.preview.finished
    }
}

/// Installation-wide progress of the recompute following a pack apply.
#[derive(SimpleObject)]
struct DaiClassificationRecompute {
    /// The applied target pack version in `YYYYMMDD.N` form.
    target_version: String,
    /// When the recompute started.
    started_at: Timestamp,
    /// The installation-wide number of customers already recomputed.
    finished_customers: StringNumber<usize>,
    /// The installation-wide number of customers to recompute.
    total_customers: StringNumber<usize>,
}

#[derive(Default)]
pub(super) struct DaiPackQuery;

#[Object]
impl DaiPackQuery {
    /// Returns every recorded pack version, newest first.
    ///
    /// Available to System Administrators and Security Administrators.
    /// Selecting neither changes nor notice reads no pack archive.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn dai_classification_packs(
        &self,
        ctx: &Context<'_>,
    ) -> Result<Vec<DaiClassificationPack>> {
        let mut records = get_store(ctx)?
            .classification_packs()
            .map_store_failure("cannot read classification packs")?;
        records.sort_unstable_by_key(|r| std::cmp::Reverse(r.version()));
        Ok(records.into_iter().map(DaiClassificationPack).collect())
    }

    /// Returns installation-wide recompute progress, or null before the first apply.
    ///
    /// Available to System Administrators and Security Administrators. Customer
    /// scope does not restrict the recompute counts.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn dai_classification_recompute(
        &self,
        ctx: &Context<'_>,
    ) -> Result<Option<DaiClassificationRecompute>> {
        Ok(get_store(ctx)?
            .dai_recompute_state()
            .map_store_failure("cannot read classification recompute state")?
            .map(|s| DaiClassificationRecompute {
                target_version: s.target.to_string(),
                started_at: s.started_at.into(),
                finished_customers: StringNumber(s.finished_customers),
                total_customers: StringNumber(s.customers),
            }))
    }
}

// Result::map_err adapters take ownership of their errors.
#[allow(clippy::needless_pass_by_value)]
fn store_error(error: anyhow::Error, operation: &'static str) -> async_graphql::Error {
    if let Some(refused) = error.downcast_ref::<crate::backend::BackendMutationRefusal>() {
        return async_graphql::Error::new(refused.to_string());
    }
    match error.downcast_ref::<ClassificationPackError>() {
        Some(ClassificationPackError::UnknownVersion { version }) => {
            async_graphql::Error::new(error.to_string()).extend_with(|_, e| {
                e.set("code", "UNKNOWN_DAI_CLASSIFICATION_PACK");
                e.set("version", version.to_string());
            })
        }
        Some(ClassificationPackError::InvalidState { version, state }) => {
            async_graphql::Error::new(error.to_string()).extend_with(|_, e| {
                e.set("code", "INVALID_DAI_CLASSIFICATION_PACK_STATE");
                e.set("version", version.to_string());
                e.set(
                    "state",
                    async_graphql::Value::from(DaiClassificationPackState::from(*state)),
                );
            })
        }
        _ => crate::graphql::store_failure::store_failure(operation, &error),
    }
}

#[derive(Default)]
pub(super) struct DaiPackMutation;

#[Object]
impl DaiPackMutation {
    /// Applies a STAGED or KEPT version and returns its version in `YYYYMMDD.N` form.
    ///
    /// System Administrator only. A malformed version is refused before the
    /// manager is called. Store refusals carry `UNKNOWN_DAI_CLASSIFICATION_PACK`
    /// with version, or `INVALID_DAI_CLASSIFICATION_PACK_STATE` with version and
    /// state, in the error extensions.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn apply_dai_classification_pack(
        &self,
        ctx: &Context<'_>,
        version: String,
    ) -> Result<String> {
        let version: PackVersion = version.parse()?;
        ctx.data::<SharedAgentManager>()?
            .apply_dai_classification_pack(version)
            .await
            .map_err(|error| store_error(error, "cannot apply classification pack"))?;
        Ok(version.to_string())
    }

    /// Discards a STAGED or KEPT version and returns its version in `YYYYMMDD.N` form.
    ///
    /// System Administrator only. A malformed version is refused before the
    /// manager is called. Store refusals carry `UNKNOWN_DAI_CLASSIFICATION_PACK`
    /// with version, or `INVALID_DAI_CLASSIFICATION_PACK_STATE` with version and
    /// state, in the error extensions.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn discard_dai_classification_pack(
        &self,
        ctx: &Context<'_>,
        version: String,
    ) -> Result<String> {
        let version: PackVersion = version.parse()?;
        ctx.data::<SharedAgentManager>()?
            .discard_dai_classification_pack(version)
            .await
            .map_err(|error| store_error(error, "cannot discard classification pack"))?;
        Ok(version.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    };

    use review_database::{
        ClassificationPack, ClassificationPackOrigin, ClassificationPackPreview,
        NewClassificationPack, Store,
    };
    use serde_json::json;

    use super::*;
    use crate::graphql::TestSchema;

    fn stage(store: &Store, n: u8) -> PackVersion {
        stage_from(store, n, ClassificationPackOrigin::Upload, None)
    }

    fn stage_from(
        store: &Store,
        n: u8,
        origin: ClassificationPackOrigin,
        fetched_url: Option<&str>,
    ) -> PackVersion {
        let version = format!("20261218.{n}");
        let mut pack: ClassificationPack = serde_json::from_value(json!({
            "manifest": {"format":2, "version":version, "built_at":"2026-12-18T00:00:00Z", "sources":[{"name":"test", "version":"one", "license":"MIT", "url":"https://example.test"}], "files":{}},
            "changes":{"previous_version":"20261217.1","rules":{"added":["rule"],"changed":["changed-rule"],"removed":["removed-rule"]},"sources":[{"name":"test","from":"zero","to":"one"}]},
            "notice":"Test notice", "eol":[], "oui":[], "dhcp":[], "dhcp_vendor_class":[], "mdns":[], "syn":[], "ssh":[], "ssdp":[], "ua_regexes":{"user_agent_parsers":[],"os_parsers":[],"device_parsers":[]}, "ua_map":[], "roles":[], "normalize":[], "products":[]
        })).unwrap();
        pack.normalize = [
            "windows", "macos", "ios", "android", "linux", "bsd", "chromeos", "embedded",
        ]
        .into_iter()
        .map(|name| database::PackNormalizeRow {
            kind: database::PackNormalizeKind::OsFamily,
            value: name.to_owned(),
            family: None,
            os_name: None,
            display: Some(name.to_owned()),
        })
        .collect();
        store
            .stage_classification_pack(&NewClassificationPack {
                pack: &pack,
                archive: b"archive",
                archive_sha256: [0; 32],
                origin,
                fetched_url,
                received_at: "2026-12-18T00:00:00Z".parse().unwrap(),
            })
            .unwrap();
        pack.manifest.version
    }

    const QUERY: &str = "{ daiClassificationPacks { version state origin fetchedUrl receivedAt appliedAt sources { name version license url } changes { previousVersion addedRules changedRules removedRules sources { name from to } } notice preview { customerId changedDevices } previewFinished } daiClassificationRecompute { targetVersion startedAt finishedCustomers totalCustomers } }";

    // Keep the pack lifecycle and scoped views of the same records together.
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn records_scope_and_recompute() {
        let schema = TestSchema::new().await;
        let before = schema.execute_as_system_admin(QUERY).await;
        assert!(before.errors.is_empty(), "{:?}", before.errors);
        assert_eq!(
            before.data.into_json().unwrap()["daiClassificationRecompute"],
            json!(null)
        );
        {
            let store = schema.store.read().unwrap();
            super::super::tests::enable(&store, 1);
            super::super::tests::enable(&store, 2);
            let first = stage(&store, 1);
            store.discard_classification_pack(first).unwrap();
            let second = stage(&store, 2);
            store
                .apply_classification_pack(second, jiff::Timestamp::UNIX_EPOCH)
                .unwrap();
            let third = stage_from(&store, 3, ClassificationPackOrigin::Bundled, None);
            store
                .apply_classification_pack(third, jiff::Timestamp::UNIX_EPOCH)
                .unwrap();
            assert!(store.recompute_dai_customer(1, 0).unwrap());
            let fourth = stage_from(
                &store,
                4,
                ClassificationPackOrigin::Fetch,
                Some("https://example.test/pack?revision=4"),
            );
            store
                .set_classification_pack_preview(
                    fourth,
                    Some(third),
                    &ClassificationPackPreview {
                        changed_devices: [(1, 9_007_199_254_740_993), (2, 7)].into(),
                        finished: false,
                    },
                )
                .unwrap();
        }
        let response = schema.execute_as_system_admin(QUERY).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let packs = data["daiClassificationPacks"].as_array().unwrap();
        assert_eq!(
            packs
                .iter()
                .map(|p| p["state"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["STAGED", "APPLIED", "KEPT", "DISCARDED"]
        );
        assert_eq!(
            packs[0]["preview"],
            json!([{"customerId":"1","changedDevices":"9007199254740993"},{"customerId":"2","changedDevices":"7"}])
        );
        assert_eq!(
            packs[0],
            json!({
                "version": "20261218.4",
                "state": "STAGED",
                "origin": "FETCH",
                "fetchedUrl": "https://example.test/pack?revision=4",
                "receivedAt": "2026-12-18T00:00:00Z",
                "appliedAt": null,
                "sources": [{"name":"test", "version":"one", "license":"MIT", "url":"https://example.test"}],
                "changes": {"previousVersion":"20261217.1", "addedRules":["rule"], "changedRules":["changed-rule"], "removedRules":["removed-rule"], "sources":[{"name":"test", "from":"zero", "to":"one"}]},
                "notice": "Test notice",
                "preview": [{"customerId":"1","changedDevices":"9007199254740993"},{"customerId":"2","changedDevices":"7"}],
                "previewFinished": false,
            })
        );
        assert_eq!(packs[1]["origin"], "BUNDLED");
        assert_eq!(packs[1]["fetchedUrl"], json!(null));
        assert_eq!(packs[1]["appliedAt"], "1970-01-01T00:00:00Z");
        assert_eq!(packs[2]["version"], "20261218.2");
        assert_eq!(packs[2]["origin"], "UPLOAD");
        assert_eq!(packs[3]["version"], "20261218.1");
        assert_eq!(packs[3]["notice"], json!(null));
        assert_eq!(packs[3]["changes"], json!(null));
        assert_eq!(
            data["daiClassificationRecompute"]["targetVersion"],
            "20261218.3"
        );
        for scope in [None, Some(vec![2]), Some(vec![])] {
            let res = schema
                .execute_as_scoped_user(QUERY, Role::SecurityAdministrator, scope.clone())
                .await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            let data = res.data.into_json().unwrap();
            let expected_preview = match scope {
                None => packs[0]["preview"].clone(),
                Some(ids) if ids.is_empty() => json!([]),
                Some(_) => json!([{"customerId":"2","changedDevices":"7"}]),
            };
            assert_eq!(
                data["daiClassificationPacks"][0]["preview"],
                expected_preview
            );
            assert_eq!(data["daiClassificationRecompute"]["totalCustomers"], "2");
            assert_eq!(data["daiClassificationRecompute"]["finishedCustomers"], "1");
            assert_eq!(
                data["daiClassificationRecompute"]["startedAt"],
                "1970-01-01T00:00:00Z"
            );
        }
        {
            let store = schema.store.read().unwrap();
            store
                .set_classification_pack_preview(
                    "20261218.4".parse().unwrap(),
                    Some("20261218.3".parse().unwrap()),
                    &ClassificationPackPreview {
                        changed_devices: [(2, 7)].into(),
                        finished: true,
                    },
                )
                .unwrap();
        }
        let res = schema
            .execute_as_system_admin("{ daiClassificationPacks { previewFinished } }")
            .await;
        assert_eq!(
            res.data.into_json().unwrap()["daiClassificationPacks"][0]["previewFinished"],
            true
        );
        for role in [Role::SecurityManager, Role::SecurityMonitor] {
            for query in [
                "{ daiClassificationPacks { version } }",
                "{ daiClassificationRecompute { targetVersion } }",
            ] {
                let response = schema.execute_as_scoped_user(query, role, None).await;
                assert_eq!(response.errors.len(), 1);
                assert_eq!(response.errors[0].message, "Forbidden");
            }
        }
    }

    #[tokio::test]
    async fn metadata_poll_does_not_read_archive() {
        let schema = TestSchema::new().await;
        stage(&schema.store.read().unwrap(), 1);
        let TestSchema {
            dir, store, schema, ..
        } = schema;
        drop(schema);
        drop(store);
        {
            let path = dir.path().join("states.db");
            let options = rocksdb::Options::default();
            let families = rocksdb::DB::list_cf(&options, &path).unwrap();
            let db = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_cf(
                &options, path, families,
            )
            .unwrap();
            let archives = db.cf_handle("dai classification pack archives").unwrap();
            let keys = db
                .iterator_cf(archives, rocksdb::IteratorMode::Start)
                .map(|row| row.unwrap().0)
                .collect::<Vec<_>>();
            for key in keys {
                db.put_cf(archives, key, b"unreadable archive row").unwrap();
            }
        }
        let schema = TestSchema::new_in(Arc::new(crate::graphql::MockAgentManager {}), dir).await;
        let response = schema
            .execute_as_system_admin("{ daiClassificationPacks { version previewFinished } }")
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        for field in ["changes { addedRules }", "notice"] {
            let response = schema
                .execute_as_system_admin(&format!("{{ daiClassificationPacks {{ {field} }} }}"))
                .await;
            assert_eq!(response.errors.len(), 1);
        }
    }

    struct Manager(Arc<RwLock<Store>>, Arc<AtomicUsize>);
    impl_test_agent_manager! { Manager {
        async fn apply_dai_classification_pack(&self, version: PackVersion) -> anyhow::Result<()> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.read().unwrap().apply_classification_pack(version, jiff::Timestamp::UNIX_EPOCH)
        }
        async fn discard_dai_classification_pack(&self, version: PackVersion) -> anyhow::Result<()> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.read().unwrap().discard_classification_pack(version)
        }
    } }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // Exercise rollback, refusals and authorization on one lifecycle.
    async fn mutations_roles_defaults_and_store_errors() {
        let schema = TestSchema::new().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let manager: SharedAgentManager = Arc::new(Manager(schema.store.clone(), calls.clone()));
        {
            let store = schema.store.read().unwrap();
            stage(&store, 1);
        }
        for (field, version, invalid) in [
            ("applyDaiClassificationPack", "20261218.1", false),
            ("applyDaiClassificationPack", "20261218.1", true),
            ("discardDaiClassificationPack", "20261218.2", false),
        ] {
            if version.ends_with('2') {
                stage(&schema.store.read().unwrap(), 2);
            }
            let query = format!("mutation {{ {field}(version: \"{version}\") }}");
            let res = schema
                .execute_as_system_admin_with_data(&query, manager.clone())
                .await;
            if invalid {
                assert_eq!(
                    res.errors[0].extensions.as_ref().unwrap().get("code"),
                    Some(&async_graphql::Value::from(
                        "INVALID_DAI_CLASSIFICATION_PACK_STATE"
                    ))
                );
            } else {
                assert!(res.errors.is_empty(), "{:?}", res.errors);
                assert_eq!(res.data.into_json().unwrap()[field], version);
            }
        }
        stage(&schema.store.read().unwrap(), 3);
        for version in ["20261218.3", "20261218.1"] {
            let res = schema
                .execute_as_system_admin_with_data(
                    &format!("mutation {{ applyDaiClassificationPack(version: \"{version}\") }}"),
                    manager.clone(),
                )
                .await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
        }
        for field in ["applyDaiClassificationPack", "discardDaiClassificationPack"] {
            let unknown = format!("mutation {{ {field}(version: \"20261218.99\") }}");
            let res = schema
                .execute_as_system_admin_with_data(&unknown, manager.clone())
                .await;
            let ext = res.errors[0].extensions.as_ref().unwrap();
            assert_eq!(
                ext.get("code"),
                Some(&async_graphql::Value::from(
                    "UNKNOWN_DAI_CLASSIFICATION_PACK"
                ))
            );
            assert_eq!(
                ext.get("version"),
                Some(&async_graphql::Value::from("20261218.99"))
            );
            assert_eq!(
                schema.execute_as_system_admin(&unknown).await.errors.len(),
                1
            );
            let before = calls.load(Ordering::SeqCst);
            for text in ["bad", "20260230.1", "20261218.01", "20261218.65536"] {
                let malformed = format!("mutation {{ {field}(version: \"{text}\") }}");
                let res = schema
                    .execute_as_system_admin_with_data(&malformed, manager.clone())
                    .await;
                assert_eq!(res.errors.len(), 1);
                assert!(res.errors[0].extensions.is_none());
            }
            assert_eq!(calls.load(Ordering::SeqCst), before);
            for role in [
                Role::SecurityAdministrator,
                Role::SecurityManager,
                Role::SecurityMonitor,
            ] {
                let res = schema
                    .execute_as_scoped_user_with_data(&unknown, role, None, manager.clone())
                    .await;
                assert_eq!(res.errors[0].message, "Forbidden");
            }
            assert_eq!(calls.load(Ordering::SeqCst), before);
        }
        let res = schema
            .execute_as_system_admin_with_data(
                "mutation { discardDaiClassificationPack(version: \"20261218.1\") }",
                manager.clone(),
            )
            .await;
        let ext = res.errors[0].extensions.as_ref().unwrap();
        assert_eq!(
            ext.get("code"),
            Some(&async_graphql::Value::from(
                "INVALID_DAI_CLASSIFICATION_PACK_STATE"
            ))
        );
        assert_eq!(
            ext.get("version"),
            Some(&async_graphql::Value::from("20261218.1"))
        );
        assert_eq!(
            ext.get("state"),
            Some(&async_graphql::Value::from("APPLIED"))
        );
        let res = schema
            .execute_as_system_admin_with_data(
                "mutation { discardDaiClassificationPack(version: \"20261218.3\") }",
                manager,
            )
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap()["discardDaiClassificationPack"],
            "20261218.3"
        );
        assert_eq!(
            schema
                .store
                .read()
                .unwrap()
                .classification_pack("20261218.3".parse().unwrap())
                .unwrap()
                .unwrap()
                .state,
            database::ClassificationPackState::Discarded
        );
    }
}
