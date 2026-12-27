use std::sync::Arc;

use async_graphql::{
    Context, CustomValidator, ID, InputObject, InputValueError, Object, Result, SimpleObject,
    StringNumber,
};
use review_database::{BackupConfig as DbBackupConfig, BackupConfigUpdate, Store, backup};
use tracing::{error, info};

use super::{Role, RoleGuard};
use crate::graphql::store_failure::{EntryKind, StoreResultExt};
use crate::graphql::timestamp::Timestamp;
use crate::info_with_caller;

#[derive(SimpleObject)]
pub struct BackupInfo {
    pub id: ID,
    pub timestamp: Timestamp,
    pub size: StringNumber<u64>,
}

/// GraphQL output type for backup configuration settings.
///
/// This type represents the current backup configuration including:
/// - `backup_duration`: Interval between backups in days (minimum: 1)
/// - `backup_time`: Scheduled backup execution time in HH:MM:SS UTC format
/// - `num_of_backups_to_keep`: Maximum number of retained backup snapshots (minimum: 1)
#[derive(SimpleObject)]
pub struct BackupConfig {
    /// Interval between backups in days. Minimum value is 1.
    pub backup_duration: u16,
    /// Scheduled backup execution time in HH:MM:SS UTC format.
    pub backup_time: String,
    /// Maximum number of retained backup snapshots. Minimum value is 1.
    pub num_of_backups_to_keep: u16,
}

impl From<DbBackupConfig> for BackupConfig {
    fn from(config: DbBackupConfig) -> Self {
        Self {
            backup_duration: config.backup_duration,
            backup_time: config.backup_time,
            num_of_backups_to_keep: config.num_of_backups_to_keep,
        }
    }
}

/// Custom validator for backup time format (HH:MM:SS).
struct BackupTimeValidator;

impl CustomValidator<String> for BackupTimeValidator {
    fn check(&self, value: &String) -> std::result::Result<(), InputValueError<String>> {
        let parts: Vec<&str> = value.split(':').collect();
        if parts.len() != 3 {
            return Err(InputValueError::custom(
                "invalid backup_time: must be in HH:MM:SS format",
            ));
        }

        // Enforce exactly two digits for each component (zero-padded HH:MM:SS).
        for (i, label) in [(0, "hour"), (1, "minute"), (2, "second")] {
            if parts[i].len() != 2 {
                return Err(InputValueError::custom(format!(
                    "invalid backup_time: {label} must be exactly two digits"
                )));
            }
        }

        let hour: u8 = parts[0]
            .parse()
            .map_err(|_| InputValueError::custom("invalid backup_time: hour must be a number"))?;
        let minute: u8 = parts[1]
            .parse()
            .map_err(|_| InputValueError::custom("invalid backup_time: minute must be a number"))?;
        let second: u8 = parts[2]
            .parse()
            .map_err(|_| InputValueError::custom("invalid backup_time: second must be a number"))?;

        if hour > 23 {
            return Err(InputValueError::custom(
                "invalid backup_time: hour must be 0-23",
            ));
        }
        if minute > 59 {
            return Err(InputValueError::custom(
                "invalid backup_time: minute must be 0-59",
            ));
        }
        if second > 59 {
            return Err(InputValueError::custom(
                "invalid backup_time: second must be 0-59",
            ));
        }

        Ok(())
    }
}

/// GraphQL input type for creating or updating backup configuration.
///
/// All fields are required:
/// - `backup_duration`: Interval between backups in days (must be >= 1)
/// - `backup_time`: Scheduled backup execution time in HH:MM:SS UTC format
/// - `num_of_backups_to_keep`: Maximum number of retained backup snapshots (must be >= 1)
#[derive(InputObject)]
pub struct BackupConfigInput {
    /// Interval between backups in days. Must be >= 1.
    #[graphql(validator(minimum = 1))]
    pub backup_duration: u16,
    /// Scheduled backup execution time in HH:MM:SS UTC format (e.g., "23:59:59").
    #[graphql(validator(custom = "BackupTimeValidator"))]
    pub backup_time: String,
    /// Maximum number of retained backup snapshots. Must be >= 1.
    #[graphql(validator(minimum = 1))]
    pub num_of_backups_to_keep: u16,
}

impl From<BackupConfigInput> for DbBackupConfig {
    fn from(input: BackupConfigInput) -> Self {
        Self {
            backup_duration: input.backup_duration,
            backup_time: input.backup_time,
            num_of_backups_to_keep: input.num_of_backups_to_keep,
        }
    }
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

    /// Retrieves the current backup configuration.
    ///
    /// Returns the stored configuration if one exists, otherwise returns `None`.
    ///
    /// Accessible to `SystemAdministrator` only.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn backup_config(&self, ctx: &Context<'_>) -> Result<Option<BackupConfig>> {
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .backup_config()
            .map_store_failure("cannot read the backup configuration")?
            .map(BackupConfig::from))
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

    /// Sets or creates a new backup configuration.
    ///
    /// This mutation creates or overwrites the backup configuration with the
    /// provided values. Only `SystemAdministrator` can modify the backup
    /// configuration.
    ///
    /// # Arguments
    ///
    /// * `input` - The backup configuration input containing:
    ///   - `backup_duration`: Interval between backups in days (must be >= 1)
    ///   - `backup_time`: Scheduled backup time in HH:MM:SS UTC format
    ///   - `num_of_backups_to_keep`: Maximum retained backup snapshots (must be >= 1)
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// * The user is not a `SystemAdministrator`
    /// * Input validation fails (e.g., invalid time format, zero values)
    /// * Database operation fails
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn set_backup_config(
        &self,
        ctx: &Context<'_>,
        input: BackupConfigInput,
    ) -> Result<BackupConfig> {
        let store = crate::graphql::get_store(ctx)?;
        let config: DbBackupConfig = input.into();
        match store
            .backup_config()
            .map_store_failure("cannot read the backup configuration")?
        {
            Some(old) => {
                let update = BackupConfigUpdate {
                    backup_duration: Some(config.backup_duration),
                    backup_time: Some(config.backup_time.clone()),
                    num_of_backups_to_keep: Some(config.num_of_backups_to_keep),
                };
                store.update_backup_config(&old, &update).map_store_write(
                    "cannot write the backup configuration",
                    EntryKind::BackupConfiguration,
                )?;
            }
            None => {
                store
                    .init_backup_config(&config)
                    .map_store_failure("cannot initialize the backup configuration")?;
            }
        }
        info_with_caller!(ctx, "Backup configuration has been set");
        Ok(config.into())
    }

    /// Updates the existing backup configuration.
    ///
    /// This mutation updates the backup configuration from the old values to
    /// new values. Both old and new configurations must be provided for
    /// optimistic concurrency control. Only `SystemAdministrator` can modify
    /// the backup configuration.
    ///
    /// # Arguments
    ///
    /// * `old` - The current backup configuration (for verification)
    /// * `new` - The new backup configuration to apply
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// * The user is not a `SystemAdministrator`
    /// * The old configuration doesn't match the current stored configuration
    /// * Input validation fails (e.g., invalid time format, zero values)
    /// * Database operation fails
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn update_backup_config(
        &self,
        ctx: &Context<'_>,
        old: BackupConfigInput,
        new: BackupConfigInput,
    ) -> Result<BackupConfig> {
        let store = crate::graphql::get_store(ctx)?;
        let old_config: DbBackupConfig = old.into();
        let update = BackupConfigUpdate {
            backup_duration: Some(new.backup_duration),
            backup_time: Some(new.backup_time.clone()),
            num_of_backups_to_keep: Some(new.num_of_backups_to_keep),
        };
        store
            .update_backup_config(&old_config, &update)
            .map_store_write(
                "cannot write the backup configuration",
                EntryKind::BackupConfiguration,
            )?;
        info_with_caller!(ctx, "Backup configuration has been updated");
        Ok(BackupConfig {
            backup_duration: new.backup_duration,
            backup_time: new.backup_time,
            num_of_backups_to_keep: new.num_of_backups_to_keep,
        })
    }
}

#[cfg(test)]
mod tests {
    use assert_json_diff::assert_json_eq;
    use review_database::Role;
    use serde_json::json;

    use crate::graphql::{RoleGuard, TestSchema};

    const BACKUP_CONFIG_QUERY: &str =
        r"{ backupConfig { backupDuration backupTime numOfBackupsToKeep } }";

    fn set_backup_config_mutation(
        backup_duration: u16,
        backup_time: &str,
        num_of_backups_to_keep: u16,
    ) -> String {
        format!(
            r#"
            mutation {{
                setBackupConfig(input: {{
                    backupDuration: {backup_duration}
                    backupTime: "{backup_time}"
                    numOfBackupsToKeep: {num_of_backups_to_keep}
                }}) {{
                    backupDuration
                    backupTime
                    numOfBackupsToKeep
                }}
            }}
        "#
        )
    }

    fn update_backup_config_mutation(
        old_backup_duration: u16,
        old_backup_time: &str,
        old_num_of_backups_to_keep: u16,
        new_backup_duration: u16,
        new_backup_time: &str,
        new_num_of_backups_to_keep: u16,
    ) -> String {
        format!(
            r#"
            mutation {{
                updateBackupConfig(
                    old: {{
                        backupDuration: {old_backup_duration}
                        backupTime: "{old_backup_time}"
                        numOfBackupsToKeep: {old_num_of_backups_to_keep}
                    }}
                    new: {{
                        backupDuration: {new_backup_duration}
                        backupTime: "{new_backup_time}"
                        numOfBackupsToKeep: {new_num_of_backups_to_keep}
                    }}
                ) {{
                    backupDuration
                    backupTime
                    numOfBackupsToKeep
                }}
            }}
        "#
        )
    }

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

    /// Sets up a backup config and asserts success. Returns the mutation string
    /// used, so callers can reference the same values for update tests.
    async fn set_initial_config(schema: &TestSchema) -> String {
        let mutation = set_backup_config_mutation(1, "23:59:59", 5);
        let res = schema.execute_as_system_admin(&mutation).await;
        assert!(res.errors.is_empty(), "Setup failed: {:?}", res.errors);
        mutation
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
    async fn test_backup_config_query_returns_none_when_uninitialized() {
        let schema = TestSchema::new().await;

        let res = schema.execute_as_system_admin(BACKUP_CONFIG_QUERY).await;

        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "backupConfig": null
            })
        );
    }

    #[tokio::test]
    async fn test_backup_config_query_system_admin_only() {
        let schema = TestSchema::new().await;

        let res = schema
            .execute_with_guard(
                BACKUP_CONFIG_QUERY,
                RoleGuard::Role(Role::SystemAdministrator),
            )
            .await;

        assert!(
            res.errors.is_empty(),
            "Role SystemAdministrator should have access. Errors: {:?}",
            res.errors
        );

        assert_forbidden(&schema, Role::SecurityAdministrator, BACKUP_CONFIG_QUERY).await;

        for role in [Role::SecurityManager, Role::SecurityMonitor] {
            assert_forbidden(&schema, role, BACKUP_CONFIG_QUERY).await;
        }
    }

    #[tokio::test]
    async fn test_set_backup_config_system_admin_only() {
        let schema = TestSchema::new().await;

        let mutation = set_backup_config_mutation(7, "03:00:00", 10);

        let res = schema.execute_as_system_admin(&mutation).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "setBackupConfig": {
                    "backupDuration": 7,
                    "backupTime": "03:00:00",
                    "numOfBackupsToKeep": 10
                }
            })
        );

        assert_forbidden(&schema, Role::SecurityAdministrator, &mutation).await;

        for role in [Role::SecurityManager, Role::SecurityMonitor] {
            assert_forbidden(&schema, role, &mutation).await;
        }
    }

    #[tokio::test]
    async fn test_set_backup_config_overwrites_existing() {
        let schema = TestSchema::new().await;

        // First call: create config
        let first = set_backup_config_mutation(1, "23:59:59", 5);
        let res = schema.execute_as_system_admin(&first).await;
        assert!(res.errors.is_empty(), "First set failed: {:?}", res.errors);

        // Second call: overwrite with different values
        let second = set_backup_config_mutation(14, "06:30:00", 20);
        let res = schema.execute_as_system_admin(&second).await;
        assert!(
            res.errors.is_empty(),
            "Second set (overwrite) failed: {:?}",
            res.errors
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "setBackupConfig": {
                    "backupDuration": 14,
                    "backupTime": "06:30:00",
                    "numOfBackupsToKeep": 20
                }
            })
        );

        // Verify the overwrite persisted by reading back
        let res = schema.execute_as_system_admin(BACKUP_CONFIG_QUERY).await;
        assert!(res.errors.is_empty(), "Read failed: {:?}", res.errors);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "backupConfig": {
                    "backupDuration": 14,
                    "backupTime": "06:30:00",
                    "numOfBackupsToKeep": 20
                }
            })
        );
    }

    #[tokio::test]
    async fn test_update_backup_config_system_admin_only() {
        let schema = TestSchema::new().await;

        set_initial_config(&schema).await;

        let update_mutation = update_backup_config_mutation(1, "23:59:59", 5, 14, "02:30:00", 7);

        let res = schema.execute_as_system_admin(&update_mutation).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "updateBackupConfig": {
                    "backupDuration": 14,
                    "backupTime": "02:30:00",
                    "numOfBackupsToKeep": 7
                }
            })
        );

        // Reset config for SecurityAdministrator test
        set_initial_config(&schema).await;

        assert_forbidden(&schema, Role::SecurityAdministrator, &update_mutation).await;

        for role in [Role::SecurityManager, Role::SecurityMonitor] {
            assert_forbidden(&schema, role, &update_mutation).await;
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
    async fn test_update_backup_config_old_mismatch_fails() {
        let schema = TestSchema::new().await;

        set_initial_config(&schema).await;

        let update_mutation = update_backup_config_mutation(2, "23:59:59", 5, 3, "02:30:00", 7);
        let res = schema.execute_as_system_admin(&update_mutation).await;
        assert!(
            !res.errors.is_empty(),
            "Expected updateBackupConfig to fail when old config mismatches"
        );
        assert_eq!(
            res.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from("ENTRY_CHANGED"))
        );
    }

    #[tokio::test]
    async fn test_update_backup_config_validation_time_format() {
        let schema = TestSchema::new().await;

        set_initial_config(&schema).await;

        let update_mutation = update_backup_config_mutation(1, "23:59:59", 5, 1, "25:00:00", 5);
        let res = schema.execute_as_system_admin(&update_mutation).await;
        assert!(!res.errors.is_empty(), "Expected validation error");
        assert!(
            res.errors[0].message.contains("hour must be 0-23"),
            "Expected time format validation error, got: {}",
            res.errors[0].message
        );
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
        set_initial_config(&schema).await;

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

        let res = schema.execute_as_system_admin(BACKUP_CONFIG_QUERY).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "backupConfig": {
                    "backupDuration": 1,
                    "backupTime": "23:59:59",
                    "numOfBackupsToKeep": 5
                }
            })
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
        set_initial_config(&schema).await;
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
            let response = schema.execute_as_system_admin(BACKUP_CONFIG_QUERY).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
        }
    }

    #[tokio::test]
    async fn test_set_backup_config_validation_backup_duration() {
        let schema = TestSchema::new().await;

        let mutation = set_backup_config_mutation(0, "03:00:00", 5);
        let res = schema.execute_as_system_admin(&mutation).await;
        assert!(!res.errors.is_empty(), "Expected validation error");
        assert!(
            res.errors[0]
                .message
                .contains("must be greater than or equal to 1"),
            "Expected error message about minimum value, got: {}",
            res.errors[0].message
        );
    }

    #[tokio::test]
    async fn test_set_backup_config_validation_num_of_backups() {
        let schema = TestSchema::new().await;

        let mutation = set_backup_config_mutation(1, "03:00:00", 0);
        let res = schema.execute_as_system_admin(&mutation).await;
        assert!(!res.errors.is_empty(), "Expected validation error");
        assert!(
            res.errors[0]
                .message
                .contains("must be greater than or equal to 1"),
            "Expected error message about minimum value, got: {}",
            res.errors[0].message
        );
    }

    #[tokio::test]
    async fn test_set_backup_config_validation_time_format() {
        let schema = TestSchema::new().await;

        let invalid_times = [
            ("25:00:00", "hour must be 0-23"),
            ("12:60:00", "minute must be 0-59"),
            ("12:00:60", "second must be 0-59"),
            ("12:00", "must be in HH:MM:SS format"),
            ("invalid", "must be in HH:MM:SS format"),
            ("ab:cd:ef", "hour must be a number"),
        ];

        for (time, expected_error) in invalid_times {
            let mutation = set_backup_config_mutation(1, time, 5);
            let res = schema.execute_as_system_admin(&mutation).await;
            assert!(
                !res.errors.is_empty(),
                "Expected validation error for time '{time}'"
            );
            assert!(
                res.errors[0].message.contains(expected_error),
                "Time '{time}': expected error containing '{expected_error}', got: {}",
                res.errors[0].message
            );
        }
    }

    #[tokio::test]
    async fn test_set_backup_config_validation_time_two_digit_format() {
        let schema = TestSchema::new().await;

        // Non-zero-padded inputs must be rejected (e.g. "2:03:04" instead of "02:03:04")
        let non_padded_times = [
            ("2:03:04", "hour must be exactly two digits"),
            ("02:3:04", "minute must be exactly two digits"),
            ("02:03:4", "second must be exactly two digits"),
        ];

        for (time, expected_error) in non_padded_times {
            let mutation = set_backup_config_mutation(1, time, 5);
            let res = schema.execute_as_system_admin(&mutation).await;
            assert!(
                !res.errors.is_empty(),
                "Expected validation error for non-padded time '{time}'"
            );
            assert!(
                res.errors[0].message.contains(expected_error),
                "Time '{time}': expected error containing '{expected_error}', got: {}",
                res.errors[0].message
            );
        }
    }

    #[tokio::test]
    async fn test_backup_config_set_and_read_roundtrip() {
        let schema = TestSchema::new().await;

        let mutation = set_backup_config_mutation(30, "04:15:30", 20);
        let res = schema.execute_as_system_admin(&mutation).await;
        assert!(res.errors.is_empty(), "Set failed: {:?}", res.errors);

        let res = schema.execute_as_system_admin(BACKUP_CONFIG_QUERY).await;
        assert!(res.errors.is_empty(), "Read failed: {:?}", res.errors);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "backupConfig": {
                    "backupDuration": 30,
                    "backupTime": "04:15:30",
                    "numOfBackupsToKeep": 20
                }
            })
        );
    }
}
