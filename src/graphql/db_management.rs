use std::sync::Arc;

use async_graphql::{Context, ID, Object, Result, SimpleObject, StringNumber};
use review_database::{Store, backup};
use tracing::{error, info};

use super::{Role, RoleGuard};
use crate::graphql::store_failure::StoreResultExt;
use crate::graphql::timestamp::Timestamp;
use crate::info_with_caller;

#[derive(SimpleObject)]
pub struct BackupInfo {
    pub id: ID,
    pub timestamp: Timestamp,
    pub size: StringNumber<u64>,
}

#[derive(Default)]
pub(super) struct DbManagementQuery;

#[Object]
impl DbManagementQuery {
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn backups(&self, ctx: &Context<'_>) -> Result<Vec<BackupInfo>> {
        let store = ctx.data::<Arc<std::sync::RwLock<Store>>>()?;
        info_with_caller!(ctx, "Database backup list is being fetched");
        let backup_infos = backup::list(store).map_store_failure("cannot list database backups")?;

        // Convert from review_database::backup::BackupInfo to our GraphQL BackupInfo
        // Sort by timestamp in descending order (latest first)
        let mut result: Vec<BackupInfo> = backup_infos
            .into_iter()
            .map(|info| BackupInfo {
                id: ID::from(info.id),
                timestamp: info.timestamp.into(),
                size: StringNumber(info.size),
            })
            .collect();

        result.sort_unstable_by_key(|b| std::cmp::Reverse(b.timestamp));

        Ok(result)
    }

    /// Returns the stored installation backup state as of one moment, without
    /// asking any host. Null until `REview` stores the anchor host's first answer;
    /// setUp false instead means the operator has not set up backups.
    /// Only System Administrators may read it.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn installation_backup(
        &self,
        ctx: &Context<'_>,
    ) -> Result<Option<super::installation_backup::InstallationBackup>> {
        let store = crate::graphql::get_store(ctx)?;
        let state = store
            .installation_backups()
            .state()
            .map_store_failure("cannot read the installation backup state")?;
        Ok(super::installation_backup::InstallationBackup::from_state(
            state,
        ))
    }
}

#[derive(Default)]
pub(super) struct DbManagementMutation;

#[Object]
impl DbManagementMutation {
    /// Makes a backup of the database now, which holds every change made before.
    ///
    /// `numOfBackupsToKeep` is how many backups are kept, with the new one, and at
    /// least 1. The oldest ones beyond that are deleted once the new one is made.
    ///
    /// `false` means that something failed. The log of the server has the cause,
    /// and `backups` shows whether the new one was made. If it was not, the earlier
    /// ones are all still there.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn backup(
        &self,
        ctx: &Context<'_>,
        #[graphql(validator(minimum = 1))] num_of_backups_to_keep: u32,
    ) -> Result<bool> {
        let store = ctx.data::<Arc<std::sync::RwLock<Store>>>()?;
        info_with_caller!(ctx, "Database backup is being executed");
        // The tables are written out first, so that the backup holds no copy of
        // the journals and the store can delete its own.
        if let Err(e) = backup::create(store, true, num_of_backups_to_keep) {
            error!("cannot back up the database: {e:#}");
            return Ok(false);
        }
        Ok(true)
    }

    /// Restores the database from the latest backup. Changes made after that
    /// backup are gone.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no backup or the restore fails.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn restore_from_latest_backup(&self, ctx: &Context<'_>) -> Result<bool> {
        let store = ctx.data::<Arc<std::sync::RwLock<Store>>>()?;
        info_with_caller!(ctx, "Database is being restored from the latest backup");
        let _send = ctx
            .data::<crate::active_query::ActiveQuerySendGate>()?
            .write()
            .await;
        if backup::list(store)
            .map_store_failure("cannot restore a backup")?
            .is_empty()
        {
            return Err("there is no backup; nothing was restored".into());
        }
        backup::restore(store, None).map_store_failure("cannot restore a backup")?;
        Ok(true)
    }

    /// Restores the database from a specific backup by ID. Changes made after that
    /// backup are gone.
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    /// * The backup ID does not exist
    /// * The restore operation fails (e.g., corrupted backup, I/O errors)
    /// * Database is locked by another operation
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn restore_from_backup(&self, ctx: &Context<'_>, id: ID) -> Result<bool> {
        let id = id.as_str().parse::<u32>().map_err(|_| "invalid ID")?;
        let store = ctx.data::<Arc<std::sync::RwLock<Store>>>()?;
        info_with_caller!(ctx, "Database is being restored from backup {}", id);
        let _send = ctx
            .data::<crate::active_query::ActiveQuerySendGate>()?
            .write()
            .await;
        if !backup::list(store)
            .map_store_failure("cannot restore a backup")?
            .iter()
            .any(|backup| backup.id == id)
        {
            return Err("there is no backup with this ID; nothing was restored".into());
        }
        backup::restore(store, Some(id)).map_store_failure("cannot restore a backup")?;
        info_with_caller!(ctx, "Database successfully restored from backup {}", id);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use assert_json_diff::assert_json_eq;
    use review_database::Role;
    use serde_json::json;

    use crate::graphql::{RoleGuard, TestSchema};

    async fn assert_forbidden(schema: &TestSchema, role: Role, query: &str) {
        let res = schema
            .execute_with_guard(query, RoleGuard::Role(role))
            .await;
        assert!(
            !res.errors.is_empty(),
            "Role {role:?} should be forbidden for query: {query}"
        );
        assert_eq!(res.errors[0].message, "Forbidden");
    }

    #[tokio::test]
    async fn test_backups_query_success() {
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin(r"{ backups { id timestamp size } }")
            .await;

        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_eq!(res.data.to_string(), r"{backups: []}");
    }

    #[tokio::test]
    async fn test_backups_query_sorted_by_timestamp_desc() {
        let schema = TestSchema::new().await;

        for _ in 0..3 {
            let res = schema
                .execute_as_system_admin(r"mutation { backup(numOfBackupsToKeep: 5) }")
                .await;
            assert!(
                res.errors.is_empty(),
                "Backup mutation failed unexpectedly: {:?}",
                res.errors
            );
            assert_eq!(res.data.to_string(), r"{backup: true}");
            tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        }

        let res = schema
            .execute_as_system_admin(r"{ backups { id timestamp } }")
            .await;
        assert!(
            res.errors.is_empty(),
            "Backups query failed unexpectedly: {:?}",
            res.errors
        );

        let json = res.data.into_json().unwrap();
        let timestamps = json["backups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                v["timestamp"]
                    .as_str()
                    .unwrap()
                    .parse::<jiff::Timestamp>()
                    .unwrap()
            })
            .collect::<Vec<_>>();

        assert!(
            timestamps.len() >= 3,
            "At least three backups are expected: {timestamps:?}"
        );

        for w in timestamps.windows(2) {
            assert!(
                w[0] >= w[1],
                "Timestamps must be in descending order: {timestamps:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_backup_and_restore_security_admin_denied() {
        let schema = TestSchema::new().await;

        assert_forbidden(
            &schema,
            Role::SecurityAdministrator,
            r"{ backups { id timestamp size } }",
        )
        .await;

        assert_forbidden(
            &schema,
            Role::SecurityAdministrator,
            r"mutation { backup(numOfBackupsToKeep: 5) }",
        )
        .await;

        assert_forbidden(
            &schema,
            Role::SecurityAdministrator,
            r"mutation { restoreFromLatestBackup }",
        )
        .await;

        assert_forbidden(
            &schema,
            Role::SecurityAdministrator,
            r#"mutation { restoreFromBackup(id: "1") }"#,
        )
        .await;
    }

    #[tokio::test]
    async fn test_restore_mutations_system_admin_success() {
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin(r"mutation { backup(numOfBackupsToKeep: 5) }")
            .await;
        assert!(
            res.errors.is_empty(),
            "Backup mutation failed: {:?}",
            res.errors
        );
        assert_eq!(res.data.to_string(), r"{backup: true}");

        let res = schema.execute_as_system_admin(r"{ backups { id } }").await;
        assert!(
            res.errors.is_empty(),
            "Backups query failed: {:?}",
            res.errors
        );
        let json = res.data.into_json().unwrap();
        let id = json["backups"]
            .as_array()
            .and_then(|items| items.first())
            .and_then(|item| item.get("id"))
            .and_then(|v| v.as_str())
            .expect("Expected at least one backup id after backup mutation");

        let res = schema
            .execute_as_system_admin(r"mutation { restoreFromLatestBackup }")
            .await;
        assert!(
            res.errors.is_empty(),
            "restoreFromLatestBackup failed: {:?}",
            res.errors
        );
        assert_eq!(res.data.to_string(), r"{restoreFromLatestBackup: true}");

        let res = schema
            .execute_as_system_admin(&format!(r#"mutation {{ restoreFromBackup(id: "{id}") }}"#))
            .await;
        assert!(
            res.errors.is_empty(),
            "restoreFromBackup failed: {:?}",
            res.errors
        );
        assert_eq!(res.data.to_string(), r"{restoreFromBackup: true}");
    }

    #[tokio::test]
    async fn test_restore_from_backup_invalid_id_fails() {
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin(r#"mutation { restoreFromBackup(id: "not-a-number") }"#)
            .await;
        assert!(
            !res.errors.is_empty(),
            "Expected restoreFromBackup to fail with invalid ID"
        );
        assert_eq!(res.errors[0].message, "invalid ID");
    }

    #[tokio::test]
    async fn test_refused_restore_keeps_database_open() {
        use crate::graphql::logging_test_support::CapturedEvents;

        if CapturedEvents::run_isolated(module_path!(), "test_refused_restore_keeps_database_open")
        {
            return;
        }
        let schema = TestSchema::new().await;
        schema
            .store()
            .config_map()
            .init("restore-check", "retained")
            .unwrap();

        let (events, _guard) = CapturedEvents::start();
        let res = schema
            .execute_as_system_admin(r#"mutation { restoreFromBackup(id: "1") }"#)
            .await;
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
        assert_eq!(
            res.errors[0].message,
            "there is no backup with this ID; nothing was restored"
        );

        assert!(res.errors[0].extensions.is_none());
        assert_eq!(events.errors(), Vec::<String>::new());

        let res = schema
            .execute_as_system_admin(r"mutation { restoreFromLatestBackup }")
            .await;
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
        assert_eq!(
            res.errors[0].message,
            "there is no backup; nothing was restored"
        );

        assert!(res.errors[0].extensions.is_none());
        assert_eq!(events.errors(), Vec::<String>::new());

        assert_eq!(
            schema
                .store()
                .config_map()
                .current("restore-check")
                .unwrap()
                .as_deref(),
            Some("retained")
        );
    }

    /// Returns the bytes of all journals (WAL) of the database in `states`.
    fn journals(states: &std::path::Path) -> Vec<u8> {
        std::fs::read_dir(states)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
            // The database can delete a journal after it was listed.
            .filter_map(|path| std::fs::read(path).ok())
            .flatten()
            .collect()
    }

    #[tokio::test]
    async fn a_backup_holds_the_rows_and_leaves_no_journals_of_them() {
        const MARK: &str = "row-right-before-the-backup";
        let has = |bytes: &[u8]| {
            bytes
                .windows(MARK.len())
                .any(|part| part == MARK.as_bytes())
        };

        let schema = TestSchema::new().await;
        {
            let store = schema.store.read().unwrap();
            store.config_map().init(MARK, "before").unwrap();
        }
        let states = schema.dir.path().join("states.db");
        assert!(has(&journals(&states)));

        let response = schema
            .execute_as_system_admin("mutation { backup(numOfBackupsToKeep: 2) }")
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_json_eq!(response.data.into_json().unwrap(), json!({"backup": true}));
        let private = schema.backup_dir.path().join("states.db/private/1");
        assert!(!has(&journals(&private)));
        // The database deletes its journal in the background.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while has(&journals(&states)) {
            assert!(std::time::Instant::now() < deadline, "the journal stays");
            tokio::task::yield_now().await;
        }

        {
            let store = schema.store.read().unwrap();
            store.config_map().delete(MARK).unwrap();
        }
        let response = schema
            .execute_as_system_admin(r#"mutation { restoreFromBackup(id: "1") }"#)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let store = schema.store.read().unwrap();
        assert_eq!(
            store.config_map().current(MARK).unwrap().as_deref(),
            Some("before")
        );
    }

    #[tokio::test]
    async fn a_failed_backup_is_logged_and_leaves_the_earlier_ones() {
        use crate::graphql::logging_test_support::CapturedEvents;

        const BACKUP: &str = "mutation { backup(numOfBackupsToKeep: 1) }";

        if CapturedEvents::run_isolated(
            module_path!(),
            "a_failed_backup_is_logged_and_leaves_the_earlier_ones",
        ) {
            return;
        }
        let schema = TestSchema::new().await;
        let response = schema.execute_as_system_admin(BACKUP).await;
        assert_json_eq!(response.data.into_json().unwrap(), json!({"backup": true}));

        // A file stands where the engine makes the directory of the next backup.
        let private = schema.backup_dir.path().join("states.db/private");
        std::fs::write(private.join("2"), b"not a directory").unwrap();
        let (events, _guard) = CapturedEvents::start();
        let response = schema.execute_as_system_admin(BACKUP).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_json_eq!(response.data.into_json().unwrap(), json!({"backup": false}));
        let errors = events.errors();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].starts_with("cannot back up the database: "),
            "{errors:?}"
        );

        let response = schema.execute_as_system_admin("{ backups { id } }").await;
        assert_json_eq!(
            response.data.into_json().unwrap(),
            json!({"backups": [{"id": "1"}]})
        );
    }

    #[tokio::test]
    async fn a_backup_that_would_keep_none_is_refused() {
        let schema = TestSchema::new().await;
        for (keep, is_refused) in [(1, false), (0, true)] {
            let response = schema
                .execute_as_system_admin(&format!(
                    "mutation {{ backup(numOfBackupsToKeep: {keep}) }}"
                ))
                .await;
            assert_eq!(response.errors.len(), usize::from(is_refused));
            let response = schema.execute_as_system_admin("{ backups { id } }").await;
            assert_json_eq!(
                response.data.into_json().unwrap(),
                json!({"backups": [{"id": "1"}]})
            );
        }
    }

    #[tokio::test]
    async fn restore_listing_failures_are_logged_once() {
        use crate::graphql::{
            logging_test_support::CapturedEvents, store_failure::test_support::assert_store_failure,
        };

        if CapturedEvents::run_isolated(module_path!(), "restore_listing_failures_are_logged_once")
        {
            return;
        }
        let schema = TestSchema::new().await;
        let path = schema.backup_dir.path().join("states.db");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::write(&path, b"not a directory").unwrap();
        // RocksDB's filesystem error wording differs between platforms.
        let cause = review_database::backup::list(&schema.store)
            .err()
            .expect("the backup path is a file, so listing must fail");
        for query in [
            r#"mutation { restoreFromBackup(id: "1") }"#,
            "mutation { restoreFromLatestBackup }",
        ] {
            let (events, _guard) = CapturedEvents::start();
            let response = schema.execute_as_system_admin(query).await;
            assert_store_failure(&response.errors, &events, "cannot restore a backup");
            assert_eq!(
                events.errors(),
                [format!("cannot restore a backup: {cause:#}")]
            );
        }
    }

    #[tokio::test]
    async fn restore_format_refusals_are_logged_once_and_keep_database_open() {
        use crate::graphql::{
            logging_test_support::CapturedEvents, store_failure::test_support::assert_store_failure,
        };

        if CapturedEvents::run_isolated(
            module_path!(),
            "restore_format_refusals_are_logged_once_and_keep_database_open",
        ) {
            return;
        }
        let schema = TestSchema::new().await;
        schema
            .store()
            .config_map()
            .init("restore-check", "retained")
            .unwrap();
        // A database with only the default column family is a different format.
        let source = tempfile::tempdir().unwrap();
        let db = rocksdb::DB::open_default(source.path()).unwrap();
        let path = schema.backup_dir.path().join("states.db");
        let options = rocksdb::backup::BackupEngineOptions::new(&path).unwrap();
        let mut engine =
            rocksdb::backup::BackupEngine::open(&options, &rocksdb::Env::new().unwrap()).unwrap();
        engine.create_new_backup(&db).unwrap();
        drop(engine);
        for query in [
            r#"mutation { restoreFromBackup(id: "1") }"#,
            "mutation { restoreFromLatestBackup }",
        ] {
            let (events, _guard) = CapturedEvents::start();
            let response = schema.execute_as_system_admin(query).await;
            assert_store_failure(&response.errors, &events, "cannot restore a backup");
            assert!(events.errors()[0].contains("is not in database format"));
            assert_eq!(
                schema
                    .store()
                    .config_map()
                    .current("restore-check")
                    .unwrap()
                    .as_deref(),
                Some("retained")
            );
        }
    }
}
