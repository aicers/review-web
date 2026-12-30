//! Read-only view of the installation's backup state.

#[cfg(test)]
mod tests;

use async_graphql::{Enum, SimpleObject, StringNumber};
use review_database::{
    BackupFailureCause, BackupLargeData, CompletedBackup, FailedBackup, InstallationBackupState,
};
use review_protocol::types::node::{BackupData, BackupFailure, BackupKind, BackupRefusal};

/// A full daily backup or a small backup between sets. Both share one ascending
/// sequence of backup numbers.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "BackupKind")]
pub(super) enum InstallationBackupKind {
    /// A full daily backup of the installation.
    Set,
    /// A small backup between sets.
    Delta,
}

/// Large data of a host that a completed set can name as missing.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "BackupData")]
pub(super) enum InstallationBackupData {
    /// Evidence data.
    Evidence,
    /// The investigation agent's data.
    InvestigationAgent,
}

/// The last stored answer of the anchor host and the backups of its generation,
/// as of one moment. All times are exact nanoseconds since the Unix epoch.
#[derive(SimpleObject)]
pub(super) struct InstallationBackup {
    /// When `REview` observed the anchor host's answer.
    observed: StringNumber<i64>,
    /// Whether the operator has set up backups. False differs from a null query
    /// result, which means no answer has been stored yet.
    set_up: bool,
    /// Why the anchor host would refuse a backup now, or null if it would not.
    /// After a restore this is `CONFIRMATION_MODE`.
    refusal: Option<InstallationBackupReason>,
    /// The generation: all backups that one recovery file opens. Null when
    /// backups are not set up.
    generation: Option<String>,
    /// When the generation started. Null when backups are not set up.
    generation_started: Option<StringNumber<i64>>,
    /// Whether the generation's recovery file was confirmed. Null when backups
    /// are not set up.
    recovery_file_confirmed: Option<bool>,
    /// The backup directory. Null when backups are not set up.
    directory: Option<String>,
    /// Free bytes in the directory, or null when unknown; unknown is never 0.
    free_bytes: Option<StringNumber<u64>>,
    /// The last completed full daily backup, or null if none exists.
    last_set: Option<InstallationBackupCompletion>,
    /// The last completed small backup, or null if none exists.
    last_delta: Option<InstallationBackupCompletion>,
    /// The last failure of a set, or null if none exists.
    last_set_failure: Option<InstallationBackupFailure>,
    /// The last failure of a delta, or null if none exists.
    last_delta_failure: Option<InstallationBackupFailure>,
    /// True while the last completed set was signed without waiting for large
    /// data. Another set follows at once, so missing data in this one is expected.
    follow_up_due: bool,
}

impl InstallationBackup {
    pub(super) fn from_state(state: InstallationBackupState) -> Option<Self> {
        let follow_up_due = state.is_follow_up_set_due();
        let observation = state.observation?;
        let setup = observation.setup;
        let set_up = setup.is_some();
        let generation_started = setup
            .as_ref()
            .map(|s| StringNumber(s.generation_started_at));
        let recovery_file_confirmed = setup.as_ref().map(|s| s.recovery_confirmed);
        let (generation, directory) =
            setup.map_or((None, None), |s| (Some(s.generation), Some(s.directory)));
        Some(Self {
            observed: StringNumber(observation.observed_at),
            set_up,
            refusal: observation.refusal.map(Into::into),
            generation_started,
            recovery_file_confirmed,
            directory,
            generation,
            free_bytes: observation.free_bytes.map(StringNumber),
            last_set: state
                .set
                .last_completed
                .map(|b| InstallationBackupCompletion::new(b, &state.large_data)),
            last_delta: state
                .delta
                .last_completed
                .map(|b| InstallationBackupCompletion::new(b, &state.large_data)),
            last_set_failure: state.set.last_failure.map(Into::into),
            last_delta_failure: state.delta.last_failure.map(Into::into),
            follow_up_due,
        })
    }
}

/// A completed backup. All times are exact nanoseconds since the Unix epoch.
#[derive(SimpleObject)]
struct InstallationBackupCompletion {
    /// Its number in the ascending sequence shared by sets and deltas.
    number: StringNumber<u64>,
    /// When copying started.
    copy_started: StringNumber<i64>,
    /// When the backup was completed.
    completed: StringNumber<i64>,
    /// Large data missing from this backup. A set can complete without it.
    missing: Vec<InstallationBackupMissingData>,
}

impl InstallationBackupCompletion {
    fn new(backup: CompletedBackup, large_data: &[BackupLargeData]) -> Self {
        Self {
            number: StringNumber(backup.list.number),
            copy_started: StringNumber(backup.copying_started_at),
            completed: StringNumber(backup.completed_at),
            missing: backup
                .missing
                .into_iter()
                .map(|missing| {
                    let last_complete = large_data
                        .iter()
                        .find(|entry| entry.host == missing.host && entry.data == missing.data)
                        .and_then(|entry| entry.age.last_complete())
                        .map(StringNumber);
                    InstallationBackupMissingData {
                        host: missing.host,
                        data: missing.data.into(),
                        last_complete,
                    }
                })
                .collect(),
        }
    }
}

/// Large data missing from a completed backup.
#[derive(SimpleObject)]
struct InstallationBackupMissingData {
    /// The host of the data.
    host: String,
    /// The missing data.
    data: InstallationBackupData,
    /// When a completed set last held this data whole, in exact nanoseconds
    /// since the Unix epoch, or null if none did.
    last_complete: Option<StringNumber<i64>>,
}

/// A failed backup attempt. Times are exact nanoseconds since the Unix epoch.
#[derive(SimpleObject)]
struct InstallationBackupFailure {
    /// When it failed.
    time: StringNumber<i64>,
    /// Its backup number, or null if it had none.
    number: Option<StringNumber<u64>>,
    /// Why it failed or was refused.
    reason: InstallationBackupReason,
    /// The host on which it failed, or null when unknown.
    host: Option<String>,
    /// The text the host sent, unchanged, or empty if there was none.
    detail: String,
}

impl From<FailedBackup> for InstallationBackupFailure {
    fn from(failure: FailedBackup) -> Self {
        Self {
            time: StringNumber(failure.failed_at),
            number: failure.number.map(StringNumber),
            reason: match failure.cause {
                BackupFailureCause::Failed(reason) => reason.into(),
                BackupFailureCause::Refused(reason) => reason.into(),
            },
            host: failure.host,
            detail: failure.detail,
        }
    }
}

/// Why a backup is refused or fails, with the protocol reason names.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum InstallationBackupReason {
    /// Setup has not completed; does not count as a failed backup.
    NotSetUp,
    /// The request belongs to another generation.
    OtherGeneration,
    /// Post-restore confirmation mode; makes no backups and does not count as failure.
    ConfirmationMode,
    /// Restore state cannot be read; counts as a failed backup.
    RestoreStateUnreadable,
    /// An installation, update or removal is running; counts as a failed backup.
    InstallationRunning,
    /// The host is busy.
    Busy,
    /// This request requires the anchor host.
    NotAnchor,
    /// The run is unknown.
    UnknownRun,
    /// All key numbers have been allocated.
    NoKeyLeft,
    /// Storage was not prepared.
    StorageNotPrepared,
    /// Storage does not answer.
    StorageUnavailable,
    /// Storage has no room left.
    StorageFull,
    /// The work timed out.
    TimedOut,
    /// Installation, update or removal started during the step.
    InstallationStarted,
    /// The process or host died during the step.
    Interrupted,
    /// An installed version changed.
    VersionChanged,
    /// A host did not answer.
    HostUnavailable,
    /// Another failure, explained in operator-facing detail when available.
    Other,
}

impl From<BackupRefusal> for InstallationBackupReason {
    fn from(reason: BackupRefusal) -> Self {
        match reason {
            BackupRefusal::NotSetUp => Self::NotSetUp,
            BackupRefusal::OtherGeneration => Self::OtherGeneration,
            BackupRefusal::ConfirmationMode => Self::ConfirmationMode,
            BackupRefusal::RestoreStateUnreadable => Self::RestoreStateUnreadable,
            BackupRefusal::InstallationRunning => Self::InstallationRunning,
            BackupRefusal::Busy => Self::Busy,
            BackupRefusal::NotAnchor => Self::NotAnchor,
            BackupRefusal::UnknownRun => Self::UnknownRun,
            BackupRefusal::NoKeyLeft => Self::NoKeyLeft,
        }
    }
}

impl From<BackupFailure> for InstallationBackupReason {
    fn from(reason: BackupFailure) -> Self {
        match reason {
            BackupFailure::StorageNotPrepared => Self::StorageNotPrepared,
            BackupFailure::StorageUnavailable => Self::StorageUnavailable,
            BackupFailure::StorageFull => Self::StorageFull,
            BackupFailure::TimedOut => Self::TimedOut,
            BackupFailure::InstallationStarted => Self::InstallationStarted,
            BackupFailure::Interrupted => Self::Interrupted,
            BackupFailure::VersionChanged => Self::VersionChanged,
            BackupFailure::HostUnavailable => Self::HostUnavailable,
            BackupFailure::Other => Self::Other,
        }
    }
}
