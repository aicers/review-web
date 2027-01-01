use std::sync::Arc;
use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    time::Duration,
};

use anyhow::anyhow;
use async_trait::async_trait;
use axum::body::Bytes;
use futures::Stream;
use ipnet::IpNet;
// `review_database::Lifecycle` and `review_protocol::types::node::Lifecycle` are
// two distinct types with the same name, so nothing here glob-imports either
// module and neither `Lifecycle` is brought into scope.
use review_database::{
    BuildSelector, CustomerDataDeletionStatus, ListenerBinding, ListenerTransport, ModelInstance,
    PortOwner, RunId, SentaEndpointDeletionState, SentaEndpointError,
};
pub use review_protocol::types::ResourceUsage;
use review_protocol::types::{
    PacketStorageStatus,
    node::{BootstrapMaterial, DeliveryMode, FailurePolicy, PackageState},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::customer_data_deletion::{
    CustomerDataDeletionTarget, DataStoreDeletionTarget, DataStoreRequestAnswer,
};
use crate::graphql::customer::{
    NetworkListItemsTargetAgentLookupKeysPair, NetworksTargetAgentLookupKeysPair,
};
pub use crate::graphql::{ParsedCertificate, TimeSeriesGenerationPolicy};

/// The manager's view of the installation's host table.
#[derive(Clone, Debug)]
pub struct EtcHostsView {
    /// True only when the installer's host table is usable and management is on.
    pub managed: bool,
    /// One entry per requested hostname, keyed by that hostname. May be empty
    /// when `managed` is false.
    pub hosts: HashMap<String, EtcHostsHost>,
}

/// The host table state of one host.
#[derive(Clone, Debug)]
pub struct EtcHostsHost {
    /// The hostname is an installer host's first name, so its address is fixed
    /// by the installer.
    pub installer: bool,
    /// The address the table currently gives this host, or `None` when unknown.
    pub address: Option<IpAddr>,
    /// The origin of the address currently in the table.
    pub source: HostAddressSource,
    /// The IP this host's Host Agent is connected from, or `None` when disconnected.
    pub connection_address: Option<IpAddr>,
    /// The last answer to `node.hosts` from this host's Host Agent, or `None`.
    pub last_result: Option<HostsBlockOutcome>,
}

/// The origin of a host's address in the host table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostAddressSource {
    /// An address fixed by the installer.
    Installer,
    /// The IP the Host Agent connects from.
    Connection,
    /// An address set by an operator.
    Operator,
}

/// The last outcome of sending the host table to one Host Agent.
#[derive(Clone, Debug)]
pub struct HostsBlockOutcome {
    /// The time of the last answer or timeout.
    pub at: jiff::Timestamp,
    /// `Ok` with conflicts for `Done`; `Err` with the refusal, error or timeout
    /// message otherwise.
    pub result: Result<Vec<review_protocol::types::node::NodeHostsConflict>, String>,
}

/// The source archive and its provenance supplied by an uploader.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureSourceUpload {
    pub source: review_protocol::types::SignatureSource,
    pub origin: review_database::SignatureOrigin,
    pub fetch_label: Option<String>,
    pub fetched_url: Option<String>,
}

/// A failure to ingest a signature source archive.
#[derive(Debug, thiserror::Error)]
pub enum SignatureIngestError {
    #[error("the source archive is unreadable: {reason}")]
    Unreadable { reason: String },
    #[error("the source version is already present")]
    AlreadyPresent { existing_version_id: u64 },
    #[error("the source version is older than the applied version")]
    OlderThanApplied { applied_version_id: u64 },
    #[error("the source archive exceeded the configured maximum size")]
    TooLarge,
    #[error("reading the source archive failed")]
    Transport,
    #[error("the source archive receiver is unavailable")]
    Unavailable,
}

/// A deliberate refusal before committing a manager-mediated mutation.
///
/// Backends return this inside `anyhow::Error` so resolvers can preserve
/// actionable refusals while hiding untyped storage failures.
#[derive(Debug, thiserror::Error)]
pub enum BackendMutationRefusal {
    /// The backend does not implement signature snapshot mutations.
    #[error("Not supported")]
    Unsupported,
    /// The prospective snapshot exceeds the transport's unary budget.
    #[error("signature snapshot exceeds the unary budget")]
    SignatureSnapshotTooLarge,
    /// The backend cannot apply a classification pack.
    #[error("classification pack apply is unavailable")]
    PackApplyUnavailable,
    /// The backend cannot discard a classification pack.
    #[error("classification pack discard is unavailable")]
    PackDiscardUnavailable,
}

/// The origin of an uploaded classification pack.
pub use review_database::ClassificationPackOrigin as DaiPackOrigin;

/// A refusal to ingest a classification pack.
#[derive(Debug, thiserror::Error)]
pub enum DaiClassificationPackIngestError {
    /// A failure while reading the upload stream; maps to `TRANSPORT` (400).
    #[error("reading the classification pack failed")]
    Transport,
    /// A signature, unpacking, format, hash, vocabulary or regex refusal.
    /// Maps to `UNREADABLE` (400), with reason in the response only.
    #[error("the classification pack is unreadable")]
    Unreadable {
        /// The refusal detail returned to the caller; never logged.
        reason: String,
    },
    /// A version already stored in the installation.
    /// Maps to `ALREADY_PRESENT` (409), with the existing version.
    #[error("the classification pack is already present")]
    AlreadyPresent {
        /// The version already present.
        version: review_database::PackVersion,
    },
    /// A version that is not newer than the applied or staged version.
    /// Maps to `NOT_NEWER` (409), with `appliedVersion` and `stagedVersion`; each
    /// is null when that version does not exist.
    #[error("the classification pack is not newer")]
    NotNewer {
        /// The applied version, or None when none exists.
        applied_version: Option<review_database::PackVersion>,
        /// The staged version, or None when none exists.
        staged_version: Option<review_database::PackVersion>,
    },
    /// A stream exceeding the configured inclusive byte limit.
    /// Maps to `TOO_LARGE` (413).
    #[error("the classification pack exceeded the configured maximum size")]
    TooLarge,
    /// An unavailable receiver, including the default manager implementation.
    /// Maps to `UNAVAILABLE` (503).
    #[error("the classification pack receiver is unavailable")]
    Unavailable,
}

/// An edit that may change the signature snapshot delivered to engines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureSnapshotMutation<'a> {
    ApplySourceVersion {
        version_id: u64,
    },
    SetSourceEnabled {
        source: review_protocol::types::SignatureSource,
        enabled: bool,
    },
    SetRuleEnabled {
        source: review_protocol::types::SignatureSource,
        rule_id: &'a str,
        enabled: bool,
        /// Account to record when disabling the rule.
        account: &'a str,
    },
}

/// Filters on the rules of applied source versions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SignatureRuleFilter {
    pub sources: Vec<review_protocol::types::SignatureSource>,
    pub models: Vec<review_protocol::types::DetectionModel>,
    pub rule_id: Option<String>,
    pub text: Option<String>,
}

/// A rule from an applied signature source version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureRule {
    pub source: review_protocol::types::SignatureSource,
    pub detection_model: review_protocol::types::DetectionModel,
    pub rule_id: String,
    pub title: String,
    pub classification: Option<String>,
    pub severity: String,
}

/// A page of signature rules and its match count before paging.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureRulePage {
    pub rules: Vec<SignatureRule>,
    pub total_count: usize,
}

/// The id of the list `REview` keeps for the agentic attack indicators it
/// extracts from the `AgenticAttackDetections` signature source.
///
/// The list is source-owned: its definition cannot be replaced, it cannot be
/// removed, and its state follows the source's enablement rather than
/// `setIndicatorListEnabled`.
pub const AGENTIC_ATTACK_INDICATOR_LIST_ID: &str = "agentic_attack_indicators";

/// The installation-wide list of manually entered `ThreatFeedMatch` indicators.
///
/// `REview` registers this list under this ID. Its name, score and enablement
/// can change, but its definition, removal, rollback and file ingestion are
/// protected, even before it is registered.
pub const MANUAL_INDICATOR_LIST_ID: &str = "manual_indicators";

/// A problem in a detection scenario's rule, returned without storing it.
#[derive(Clone, PartialEq, Eq)]
pub struct DetectionScenarioProblem {
    /// The rule location, such as `detection.c2`, or none for a general problem.
    pub location: Option<String>,
    /// The reason the rule cannot be used. May contain customer data.
    pub message: String,
}

/// A scenario refused before replacing any part of a customer's list.
#[derive(Clone, PartialEq, Eq)]
pub struct DetectionScenarioRefusal {
    /// The writer's scenario ID.
    pub id: Uuid,
    /// Every problem found in the rule. Never logged.
    pub problems: Vec<DetectionScenarioProblem>,
}

/// The outcome of replacing a customer's complete detection scenario list.
pub enum DetectionScenariosReplaceOutcome {
    /// The whole list was stored at this revision.
    Stored { revision: u64 },
    /// Nothing changed because the stored revision is higher.
    Stale { stored: u64 },
    /// Nothing changed because these scenarios have problems.
    Refused {
        scenarios: Vec<DetectionScenarioRefusal>,
    },
}

/// An administrator's indicator, whose ID detections return as the reference.
#[derive(Clone, PartialEq, Eq)]
pub struct ManualIndicator {
    pub id: String,
    pub kind: review_protocol::types::IndicatorKind,
    pub value: String,
}

/// One indicator to check without storing it.
#[derive(Clone, PartialEq, Eq)]
pub struct IndicatorCheckInput {
    pub kind: review_protocol::types::IndicatorKind,
    pub value: String,
}

/// Why an indicator input cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndicatorCheckRefusal {
    KindMismatch,
    TooBroad,
    ForbiddenNetwork,
    ForbiddenDomain,
}

/// The result of checking one indicator input.
#[derive(Clone, PartialEq, Eq)]
pub struct IndicatorCheck {
    /// Normalized values; a range can produce several networks. Empty on refusal.
    pub values: Vec<String>,
    /// None when accepted. If any normalized value is refused, all are refused.
    pub refusal: Option<IndicatorCheckRefusal>,
}

/// The outcome of replacing the installation's manual indicators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualIndicatorsReplaceOutcome {
    /// The version and writer revision were stored together.
    Stored { revision: u64 },
    /// Nothing changed because the stored revision is higher.
    Stale { stored: u64 },
}

/// An indicator list file and its provenance supplied by an uploader.
///
/// No field carries a credential. `fetched_url` is the sanitized address the
/// caller made from the list's address template, with `{key}` replaced by
/// `***`; it is never a redirected final URL and never carries user
/// information in its authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndicatorListUpload {
    /// The id of the list the file is a version of.
    pub list_id: String,
    /// Whether the file was fetched from the list's feed or uploaded by an
    /// operator.
    pub origin: review_database::IndicatorOrigin,
    /// The feed's `Last-Modified` time, when a fetch got one; `None` for an
    /// upload.
    ///
    /// The receiver keeps it in the version's
    /// [`IndicatorVersionSummary::source_modified_at`]; it is not the
    /// version time.
    pub source_modified_at: Option<jiff::Timestamp>,
    /// The sanitized address a fetch read the file from; `None` for an
    /// upload.
    pub fetched_url: Option<String>,
}

/// A failure to ingest an indicator list file.
///
/// No variant carries text, so nothing the receiver knows about the file or
/// its feed reaches the response.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum IndicatorListIngestError {
    /// No list has the id.
    #[error("the indicator list does not exist")]
    UnknownList,
    /// The list is off, so it takes no new version.
    #[error("the indicator list is off")]
    ListOff,
    /// The stream ended with [`IngressStreamError::TooLarge`].
    #[error("the indicator list file exceeded the configured maximum size")]
    TooLarge,
    /// The stream ended with [`IngressStreamError::Transport`].
    #[error("reading the indicator list file failed")]
    Transport,
    /// The receiver cannot take the file now, or is not implemented.
    #[error("the indicator list receiver is unavailable")]
    Unavailable,
}

/// The compression of an indicator list file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndicatorCompression {
    /// Uncompressed UTF-8 bytes.
    None,
    /// A gzip stream.
    Gzip,
    /// A zip archive holding exactly one file.
    Zip,
}

/// A CSV column or a JSON-lines field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IndicatorColumn {
    /// A CSV header name or a top-level JSON field name.
    Name(String),
    /// A CSV column number, starting at one.
    Number(usize),
}

/// Where a CSV file's column names come from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndicatorCsvHeader {
    /// Every row carries values; columns are selected by number.
    None,
    /// The first row carries the column names.
    FirstRow,
}

/// The row format of an indicator list file and the value it selects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IndicatorFormat {
    /// One value per line; blank lines and lines starting with `#` are
    /// ignored.
    Lines,
    /// CSV with a one-byte ASCII delimiter.
    Csv {
        /// The delimiter: an ASCII byte other than NUL, `"`, CR, LF and `#`.
        delimiter: u8,
        /// Where column names come from.
        header: IndicatorCsvHeader,
        /// The column holding the indicator value.
        value: IndicatorColumn,
    },
    /// One JSON object per line.
    JsonLines {
        /// The top-level field holding the indicator value.
        value: String,
    },
}

/// How the kind of each indicator in a file is decided.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IndicatorKindSelection {
    /// Every row has this kind.
    Fixed(review_protocol::types::IndicatorKind),
    /// A column or field holds a source type, mapped exactly to a kind; a
    /// row whose type is not in the map is discarded.
    Mapping {
        /// The type column or field.
        column: IndicatorColumn,
        /// The source types and their kinds.
        values: std::collections::BTreeMap<String, review_protocol::types::IndicatorKind>,
    },
}

/// Rows dropped because one column holds one of the given values exactly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndicatorRowFilter {
    /// The column or field to compare.
    pub column: IndicatorColumn,
    /// The case-sensitive values whose rows are dropped.
    pub exclude: BTreeSet<String>,
}

/// The parsing definition of a general (operator-registered) indicator list.
///
/// It is the part of `rulec`'s definition schema 1 a general registration
/// may use, narrowed to at most one row filter. `REview` converts it one to
/// one into a `rulec::indicator::Definition` that
/// `Definition::validate_registration` accepts: the same compression,
/// format, kind selection and filter, no reference column, no metadata
/// check, no last-comment header and no quote spacing.
///
/// A value of this type may still be one `rulec` refuses;
/// [`validate`](Self::validate) checks it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndicatorListDefinition {
    pub compression: IndicatorCompression,
    pub format: IndicatorFormat,
    pub kind: IndicatorKindSelection,
    pub row_filter: Option<IndicatorRowFilter>,
}

/// Why an indicator list definition or registration is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{reason}")]
pub struct InvalidIndicatorDefinition {
    /// What is wrong, in a fixed English sentence fragment.
    pub reason: &'static str,
}

impl IndicatorListDefinition {
    /// Checks the definition against what a general registration may use.
    ///
    /// It refuses every structure `rulec`'s `Definition::validate` refuses —
    /// a column selected on a lines list, a numbered column on a JSON-lines
    /// list, column number 0, a named column on a header-less CSV, an empty
    /// name, an invalid delimiter and an empty kind mapping — and, as
    /// `Definition::validate_registration` does, the User-Agent kind,
    /// whether fixed or mapped.
    ///
    /// # Errors
    ///
    /// Returns the first problem found.
    pub fn validate(&self) -> Result<(), InvalidIndicatorDefinition> {
        use review_protocol::types::IndicatorKind;

        let invalid = |reason| Err(InvalidIndicatorDefinition { reason });
        let mut columns = Vec::new();
        match &self.format {
            IndicatorFormat::Lines => {}
            IndicatorFormat::Csv {
                delimiter, value, ..
            } => {
                if !delimiter.is_ascii() || matches!(*delimiter, 0 | b'"' | b'\r' | b'\n' | b'#') {
                    return invalid("the CSV delimiter is not an allowed ASCII byte");
                }
                columns.push(value);
            }
            IndicatorFormat::JsonLines { value } => {
                if value.is_empty() {
                    return invalid("the JSON value field is empty");
                }
            }
        }
        match &self.kind {
            IndicatorKindSelection::Fixed(kind) => {
                if *kind == IndicatorKind::UserAgent {
                    return invalid("a general list cannot hold User-Agent indicators");
                }
            }
            IndicatorKindSelection::Mapping { column, values } => {
                if values.is_empty() {
                    return invalid("the kind mapping is empty");
                }
                if values
                    .values()
                    .any(|kind| *kind == IndicatorKind::UserAgent)
                {
                    return invalid("a general list cannot hold User-Agent indicators");
                }
                columns.push(column);
            }
        }
        columns.extend(self.row_filter.iter().map(|filter| &filter.column));
        for column in columns {
            match (&self.format, column) {
                (IndicatorFormat::Lines, _) => {
                    return invalid("a lines list cannot select a column");
                }
                (_, IndicatorColumn::Name(name)) if name.is_empty() => {
                    return invalid("a column name is empty");
                }
                (IndicatorFormat::JsonLines { .. }, IndicatorColumn::Number(_)) => {
                    return invalid("a JSON-lines list selects fields by name");
                }
                (_, IndicatorColumn::Number(0)) => {
                    return invalid("CSV column numbers start at one");
                }
                (
                    IndicatorFormat::Csv {
                        header: IndicatorCsvHeader::None,
                        ..
                    },
                    IndicatorColumn::Name(_),
                ) => {
                    return invalid("a CSV list without a header selects columns by number");
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// A registration of a general indicator list, or a change of an existing
/// list.
#[derive(Clone, Debug, PartialEq)]
pub struct IndicatorListUpsert {
    /// The list's id; not empty.
    pub list_id: String,
    /// The list's name; not empty.
    pub name: String,
    /// The score given to an indicator without its own: finite, in
    /// `[0, 1]`.
    pub score: f32,
    /// The parsing definition. Required to register a general list; `None`
    /// on a change keeps the current one. It is never accepted for a
    /// prefilled, source-owned or manual list, even before registration.
    pub definition: Option<IndicatorListDefinition>,
}

impl IndicatorListUpsert {
    /// Checks the fields a caller can check without reading any state: a
    /// nonempty id and name, a finite score in `[0, 1]`, and a valid
    /// definition when one is given.
    ///
    /// # Errors
    ///
    /// Returns the first problem found.
    pub fn validate(&self) -> Result<(), InvalidIndicatorDefinition> {
        if self.list_id.is_empty() {
            return Err(InvalidIndicatorDefinition {
                reason: "the list id is empty",
            });
        }
        if self.name.is_empty() {
            return Err(InvalidIndicatorDefinition {
                reason: "the list name is empty",
            });
        }
        if !self.score.is_finite() || !(0.0..=1.0).contains(&self.score) {
            return Err(InvalidIndicatorDefinition {
                reason: "the score is not a finite number from 0 to 1",
            });
        }
        self.definition
            .as_ref()
            .map_or(Ok(()), IndicatorListDefinition::validate)
    }
}

/// A command that changes indicator lists, executed by
/// [`AgentManager::mutate_indicator_list`].
///
/// Every variant states what `REview` guarantees when the command succeeds.
/// Shared by all of them:
///
/// - The manager validates the command against the current state again when
///   it executes it, whatever the caller checked before.
/// - A changed list's state, name, score or published content, or its
///   removal, commits in one transaction together with the increment of
///   the installation-wide indicator push revision, before the command
///   returns success. A command that changes nothing (a no-op) leaves the
///   revision unchanged.
/// - Registering a list, which starts off and publishes nothing, raises no
///   revision.
/// - Work scheduled for later — parsing, reparsing, applying — raises the
///   revision atomically with the published content it changes, when it
///   changes it.
/// - A refused command changes no list, version, definition or revision.
#[derive(Clone, Debug, PartialEq)]
pub enum IndicatorListCommand {
    /// Registers a general list, or changes an existing list.
    ///
    /// A new list is a general list for `ThreatFeedMatch`; it starts off,
    /// with the definition as its current, unapproved one, and needs one.
    /// A prefilled or source-owned list takes only name and score changes; a
    /// definition for one, or for the manual list even before registration,
    /// is refused with
    /// [`IndicatorListMutationError::ProtectedList`], and no change turns a
    /// general list into a prefilled or source-owned one.
    ///
    /// A changed general definition — format, value selection, kinds or
    /// mapping, or row filter — becomes the list's current definition under
    /// a new definition revision; a name or score change alone advances no
    /// definition revision. A changed definition pauses automatic
    /// application and schedules a reparse of the retained applied archive
    /// under the new definition into a pending version. The applied version
    /// keeps its content and its approved definition until an operator
    /// approves the pending version. Without an applied archive, the list
    /// waits for the next ingestion.
    Upsert { definition: IndicatorListUpsert },
    /// Removes a general list with all its versions, archives, bundles and
    /// definitions, withdrawing it from the engines.
    ///
    /// A prefilled, source-owned or manual list (even before registration) is
    /// refused with [`IndicatorListMutationError::ProtectedList`].
    Remove { list_id: String },
    /// Turns a list on for approval, or off.
    ///
    /// Enabling an off list puts it in `pending_approval` and immediately
    /// makes its retained applied version, or else its retained previous
    /// version, the pending version; with neither, the list waits for the
    /// next ingestion. Enabling a list that is pending approval or on is a
    /// no-op. Disabling from any state turns the list off, keeps its
    /// versions and withdraws it from the engines.
    ///
    /// The list `agentic_attack_indicators` is refused in both directions;
    /// its state follows the `AgenticAttackDetections` signature source.
    /// The manual list turns on immediately without approval and can be
    /// turned off; its applied version is retained.
    SetEnabled { list_id: String, enabled: bool },
    /// Approves a version: a pending first version, a version the safety
    /// check rejected (forcing it), or a pending version while automatic
    /// application is paused.
    ///
    /// On success the version is applied, its definition becomes the list's
    /// approved one, and automatic application resumes. A `parsing` or
    /// `failed` version cannot be approved.
    ApproveVersion { version_id: u64 },
    /// Restores the previous version as the applied one, removes the version
    /// rolled back from and clears the previous slot, and pauses automatic
    /// application.
    ///
    /// Refused when the list has no previous version, and always refused for
    /// the manual list, even before it is registered.
    Rollback { list_id: String },
    /// Resumes automatic application after a pause.
    ///
    /// Refused while the list's current definition is not approved.
    ResumeAutoApply { list_id: String },
}

/// A refused indicator list command.
///
/// No variant carries text, so nothing internal to the manager reaches the
/// response. Every refusal leaves list state and the push revision exactly
/// as they were.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IndicatorListMutationError {
    /// No list has the id.
    #[error("the indicator list does not exist")]
    UnknownList,
    /// No version has the id.
    #[error("the indicator list version does not exist")]
    UnknownVersion,
    /// The list or version is in a state the command does not take.
    #[error("the indicator list or version is in a state the command does not take")]
    InvalidState,
    /// The registration or definition is invalid.
    #[error("the indicator list definition is invalid")]
    InvalidDefinition,
    /// The list is prefilled, source-owned or manual, and the command would change
    /// what only `REview` may.
    #[error("the indicator list is protected")]
    ProtectedList,
    /// The manager cannot execute the command now, or does not implement it.
    #[error("the indicator list manager is unavailable")]
    Unavailable,
}

/// How a version's safety check ended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum IndicatorSafetyCheck {
    /// The version needs an operator's approval: it is the list's first, or
    /// automatic application is paused.
    ManualApprovalRequired,
    /// The version passed.
    Passed,
    /// The version passed with a warning about how much it grew.
    IncreaseWarning,
    /// The version was rejected.
    Rejected,
    /// No check ran: the version comes from the daily re-filtering of an
    /// applied version or is a manually entered version.
    Skipped,
}

/// How a sampled indicator differs from the applied version.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum IndicatorSampleDisposition {
    /// Accepted, when there was no applied version to compare with.
    Accepted,
    /// Present only in this version.
    Added,
    /// Present only in the applied version.
    Removed,
}

/// One sampled indicator of a version.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IndicatorSample {
    pub kind: review_protocol::types::IndicatorKind,
    /// The normalized value.
    pub value: String,
    pub disposition: IndicatorSampleDisposition,
}

/// The summary of a parsed indicator list version.
///
/// `REview` stores the UTF-8 JSON (`serde_json`) of this type as the opaque
/// summary bytes of `review_database::IndicatorListVersion`, written from
/// `rulec`'s result summary and its own safety check; the GraphQL API reads
/// it back. A version still parsing or whose parse failed has no summary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IndicatorVersionSummary {
    /// The upload's `source_modified_at`; `None` for an upload without one
    /// and for `agentic_attack_indicators`, whose version time is the
    /// source release's commit date.
    pub source_modified_at: Option<jiff::Timestamp>,
    /// The unique indicators accepted, counted per kind.
    pub accepted: Vec<(review_protocol::types::IndicatorKind, u64)>,
    /// The rows discarded, counted per reason: the `Display` text of
    /// `rulec`'s discard reason, a value-bearing reason included.
    pub discarded: Vec<(String, u64)>,
    /// The indicators not in the applied version, or all accepted ones
    /// without an applied version.
    pub added: u64,
    /// The indicators of the applied version not in this one.
    pub removed: u64,
    /// At most 20 sampled indicators.
    pub samples: Vec<IndicatorSample>,
    pub safety: IndicatorSafetyCheck,
    /// Why the safety check ended as it did, when it says.
    pub safety_reason: Option<String>,
}

/// The cached connection state of one host. No host is queried to produce it.
#[derive(Clone, Debug, Default)]
pub struct HostLiveState {
    /// Whether the Host Agent is connected now.
    pub host_agent_connected: bool,
    /// Connected agent keys and whether their configuration is accepted.
    pub agents: HashMap<String, AgentConnectionState>,
    /// Last lifecycle read, in nanoseconds since the Unix epoch, or unknown.
    pub lifecycles_read: Option<i64>,
}

/// The connection state of an agent connected to the server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentConnectionState {
    /// The agent accepted its configuration.
    Ready,
    /// The agent is waiting for a configuration it can accept.
    Waiting,
}

#[async_trait]
pub trait AgentManager: Send + Sync {
    /// Returns cached live states by hostname without asking any host.
    ///
    /// # Errors
    /// Returns an error if cached live states are unavailable or unsupported.
    async fn host_live_states(&self) -> anyhow::Result<HashMap<String, HostLiveState>> {
        Err(anyhow!("host live states are not supported"))
    }

    /// Checks a scenario rule without storing anything, returning every
    /// problem, or an empty list when the rule can be used.
    ///
    /// Rules and problems may hold customer data and must never be logged.
    ///
    /// # Errors
    ///
    /// Returns an error when checking is unavailable or unsupported.
    async fn check_detection_scenario(
        &self,
        _rule: &str,
    ) -> anyhow::Result<Vec<DetectionScenarioProblem>> {
        Err(anyhow!("Not supported"))
    }

    /// Checks and replaces a customer's whole scenario list atomically.
    ///
    /// Checks every rule before storing anything. A lower revision returns
    /// `Stale`; an equal one is written again. A refusal returns all problems
    /// of each refused scenario. Both outcomes leave everything unchanged.
    /// Rules and problems must never be logged. After storing, sends the list
    /// to the connected engines of this customer and no other; a failed send
    /// does not undo the write. Delivery is ordered as in
    /// [`send_detection_scenarios`](Self::send_detection_scenarios).
    ///
    /// # Errors
    ///
    /// Returns an error when the operation is unavailable or unsupported.
    async fn replace_detection_scenarios(
        &self,
        _customer_id: u32,
        _revision: u64,
        _scenarios: &[review_protocol::types::DetectionScenario],
    ) -> anyhow::Result<DetectionScenariosReplaceOutcome> {
        Err(anyhow!("Not supported"))
    }

    /// Removes a customer's scenario list and returns whether one was stored.
    ///
    /// Sends an empty list to this customer's connected engines, including
    /// when no list was stored. A failed send does not undo the removal.
    /// Delivery is ordered as in
    /// [`send_detection_scenarios`](Self::send_detection_scenarios).
    ///
    /// # Errors
    ///
    /// Returns an error when removal is unavailable or unsupported.
    async fn remove_detection_scenarios(&self, _customer_id: u32) -> anyhow::Result<bool> {
        Err(anyhow!("Not supported"))
    }

    /// Sends scenarios to the given engine lookup keys, returning those sent.
    ///
    /// Each engine receives the list of the customer its node belongs to at
    /// send time, or an empty list when none is stored. Orders all delivery
    /// paths, including replacement, removal and node moves, so that sends of
    /// older and newer lists to one engine never end with the older one.
    ///
    /// # Errors
    ///
    /// Returns an error when delivery fails or is unsupported.
    async fn send_detection_scenarios(
        &self,
        _agent_lookup_keys: &[String],
    ) -> anyhow::Result<Vec<String>> {
        Err(anyhow!("Not supported"))
    }

    /// Checks indicators without storing anything, one answer per input in
    /// input order, independently of the other inputs.
    ///
    /// Normalizes each accepted input into one or more values. If any value
    /// is refused, the entire input is refused with no values. `UserAgent`
    /// is not supported.
    ///
    /// # Errors
    ///
    /// Returns an error when checking is unavailable or unsupported.
    async fn check_indicators(
        &self,
        _indicators: &[IndicatorCheckInput],
    ) -> anyhow::Result<Vec<IndicatorCheck>> {
        Err(anyhow!("Not supported"))
    }

    /// Replaces all entries of [`MANUAL_INDICATOR_LIST_ID`].
    ///
    /// Stores the version and writer revision together or not at all. A lower
    /// revision returns `Stale`; an equal revision is accepted. An empty list
    /// is valid. Checks every entry, leaving refused values out and counting
    /// them in the version summary as discarded file rows. `UserAgent` is not
    /// supported. The version needs no approval, regardless of size, and is
    /// used immediately, or when the list is turned on if it is off. The
    /// caller requests indicator list delivery after success.
    ///
    /// # Errors
    ///
    /// Returns an error when replacement is unavailable or unsupported.
    async fn replace_manual_indicators(
        &self,
        _revision: u64,
        _entries: &[ManualIndicator],
    ) -> anyhow::Result<ManualIndicatorsReplaceOutcome> {
        Err(anyhow!("Not supported"))
    }

    /// Validates and commits a signature edit as one operation.
    ///
    /// Use the exclusive store guard shared with reconversion to check the
    /// edit, including whether it is a no-op. For a change, check the complete
    /// prospective snapshot, including all rulesets and disabled rule IDs
    /// that would be delivered, against the backend's encoded-size and
    /// decode-allocation limits. Hold the same guard through commit and release
    /// it before returning. Only a committed change advances the signature push
    /// revision.
    ///
    /// Returns `true` after committing a change and `false` when a source or
    /// rule already has the requested setting. Preserve the existing version
    /// state checks and record the account and time when disabling a rule.
    /// The caller requests delivery after a successful change.
    ///
    /// # Errors
    ///
    /// Returns an error if the edit is unsupported, fails validation, or
    /// cannot be committed. Signature state and push revision are preserved
    /// on error. Version errors retain their `review_database::SignatureError`
    /// so the caller can report the existing GraphQL error codes. Deliberate
    /// preflight refusals carry [`BackendMutationRefusal`].
    async fn apply_signature_mutation(
        &self,
        _mutation: SignatureSnapshotMutation<'_>,
    ) -> Result<bool, anyhow::Error> {
        Err(BackendMutationRefusal::Unsupported.into())
    }

    /// Sends the current signature rule sets to the given engine lookup keys.
    ///
    /// An empty slice targets every connected Semi-supervised Engine. Returns
    /// the lookup keys that received the rule sets.
    ///
    /// # Errors
    ///
    /// Returns an error when sending fails or is unsupported.
    async fn send_signature_rules(
        &self,
        _agent_lookup_keys: &[String],
    ) -> Result<Vec<String>, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Accepts a source archive and returns its stored version id.
    ///
    /// Returns once the version is stored as converting; conversion continues
    /// in the background. Like [`PackageStoreReceiver::accept_package`], the
    /// receiver must store nothing on the stream's single error item. Map
    /// [`IngressStreamError::TooLarge`] to [`SignatureIngestError::TooLarge`]
    /// and [`IngressStreamError::Transport`] to [`SignatureIngestError::Transport`].
    ///
    /// # Errors
    ///
    /// Returns the ingestion failure, or `Unavailable` by default.
    async fn ingest_signature_source(
        &self,
        _upload: SignatureSourceUpload,
        _body: IngressStream,
    ) -> Result<u64, SignatureIngestError> {
        Err(SignatureIngestError::Unavailable)
    }

    /// Ingests a pack, returning once its version is stored as `Staged`.
    ///
    /// Stores nothing on refusal or when the stream ends in an error item.
    /// Maps stream errors to `TooLarge` or `Transport`, respectively.
    ///
    /// # Errors
    /// Returns the ingestion refusal, or `Unavailable` by default.
    async fn ingest_dai_classification_pack(
        &self,
        _origin: DaiPackOrigin,
        _fetched_url: Option<String>,
        _signature: String,
        _body: IngressStream,
    ) -> Result<review_database::PackVersion, DaiClassificationPackIngestError> {
        Err(DaiClassificationPackIngestError::Unavailable)
    }

    /// Applies a `Staged` or `Kept` pack; applying `Kept` is a rollback.
    ///
    /// # Errors
    /// Preserves `review_database::ClassificationPackError` inside the error
    /// on a store refusal. Returns an error by default.
    async fn apply_dai_classification_pack(
        &self,
        _version: review_database::PackVersion,
    ) -> Result<(), anyhow::Error> {
        Err(BackendMutationRefusal::PackApplyUnavailable.into())
    }

    /// Discards a `Staged` or `Kept` pack.
    ///
    /// # Errors
    /// Preserves `review_database::ClassificationPackError` inside the error
    /// on a store refusal. Returns an error by default.
    async fn discard_dai_classification_pack(
        &self,
        _version: review_database::PackVersion,
    ) -> Result<(), anyhow::Error> {
        Err(BackendMutationRefusal::PackDiscardUnavailable.into())
    }

    /// Returns rules of applied source versions, including disabled sources.
    ///
    /// Orders matches by source number then rule id before paging. Empty
    /// source or model lists mean all; rule ids match exactly, and text
    /// matches title or classification as a case-insensitive substring.
    /// `total_count` counts all matches before paging.
    ///
    /// # Errors
    ///
    /// Returns an error when listing fails or is unsupported.
    async fn signature_rules(
        &self,
        _filter: &SignatureRuleFilter,
        _offset: usize,
        _limit: usize,
    ) -> Result<SignatureRulePage, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Accepts an indicator list file and returns its stored version id.
    ///
    /// Check the list's current state first: refuse an unknown list with
    /// [`IndicatorListIngestError::UnknownList`] and a list that is off with
    /// [`IndicatorListIngestError::ListOff`]; a list pending approval or on
    /// takes the file. Read the stream to its end, store the file as a
    /// `parsing` version of the list — its version time when it was
    /// received, except for `agentic_attack_indicators`, whose version time
    /// is the source release's commit date — and return the version's id
    /// before parsing it in the background. Acceptance means stored for
    /// parsing, not approved or applied. Keep `upload.source_modified_at` for
    /// the version's [`IndicatorVersionSummary`] and `upload.fetched_url` as
    /// its received address.
    ///
    /// Like [`PackageStoreReceiver::accept_package`], the receiver must store
    /// nothing on the stream's single error item: no archive and no version
    /// remains after [`IngressStreamError::TooLarge`], which maps to
    /// [`IndicatorListIngestError::TooLarge`], or
    /// [`IngressStreamError::Transport`], which maps to
    /// [`IndicatorListIngestError::Transport`].
    ///
    /// # Errors
    ///
    /// Returns the ingestion failure, or `Unavailable` by default.
    async fn ingest_indicator_list(
        &self,
        _upload: IndicatorListUpload,
        _body: IngressStream,
    ) -> Result<u64, IndicatorListIngestError> {
        Err(IndicatorListIngestError::Unavailable)
    }

    /// Validates and executes an indicator list command, returning the id
    /// of the list it affected — including a list it removed.
    ///
    /// The manager owns every write the command makes: list records,
    /// versions, archives, bundles, definitions, retention cleanup and the
    /// installation-wide indicator push revision. It checks the command
    /// against the current state again when it executes it, and enforces
    /// the protections the caller already applied: no definition for and
    /// no removal of a prefilled, source-owned or manual list, no rollback of
    /// the manual list (its protections also apply before registration), no
    /// `SetEnabled` for `agentic_attack_indicators`, and no User-Agent kind,
    /// fixed or mapped,
    /// in a general definition.
    ///
    /// A changed list's state, name, score or published content, or its
    /// removal, commits atomically with the increment of the push revision
    /// before this returns `Ok`. A no-op command, and registering a list,
    /// leave the revision unchanged. Background work the command schedules
    /// (reparsing under a changed definition, extraction, application)
    /// raises the revision atomically with any published content it later
    /// changes. Each [`IndicatorListCommand`] variant states its own
    /// guarantees, among them that enabling an off list immediately makes
    /// its retained applied, or else previous, version pending, except the
    /// manual list which turns on without approval, and that a
    /// changed definition is reparsed into a pending version while the
    /// applied version keeps its content and approved definition until
    /// approval.
    ///
    /// The caller requests delivery with
    /// [`send_indicator_lists`](Self::send_indicator_lists) after a
    /// successful command; a delivery failure does not undo the command.
    ///
    /// # Errors
    ///
    /// Returns the refusal, or `Unavailable` by default. A refused command
    /// changes no state and no revision.
    async fn mutate_indicator_list(
        &self,
        _command: IndicatorListCommand,
    ) -> Result<String, IndicatorListMutationError> {
        Err(IndicatorListMutationError::Unavailable)
    }

    /// Sends the current indicator lists to the given engine lookup keys.
    ///
    /// An empty slice targets every connected Semi-supervised Engine (Hog).
    /// Returns the lookup keys whose delivery was initiated.
    ///
    /// # Errors
    ///
    /// Returns an error when sending fails or is unsupported.
    async fn send_indicator_lists(
        &self,
        _agent_lookup_keys: &[String],
    ) -> Result<Vec<String>, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Turns the `AgenticAttackDetections` signature source on or off,
    /// returning whether anything changed.
    ///
    /// The manager owns the source and list writes. Disabling the source
    /// also turns `agentic_attack_indicators` off. Enabling it puts the list
    /// in `pending_approval` and schedules extraction from the latest
    /// retained source archive to supply a pending version, or waits for
    /// the next ingestion when there is no archive. The source and list
    /// state changes and the indicator push revision increment commit
    /// atomically before this returns `Ok(true)`; extraction publishes the
    /// pending content afterwards. Requesting the current setting is a
    /// no-op that returns `Ok(false)` and changes no revision.
    ///
    /// The caller requests both signature rule and indicator list delivery
    /// after a change.
    ///
    /// # Errors
    ///
    /// Returns the refusal, or `Unavailable` by default. A refusal changes
    /// no state and no revision.
    async fn set_agentic_attack_source_enabled(
        &self,
        _enabled: bool,
    ) -> Result<bool, IndicatorListMutationError> {
        Err(IndicatorListMutationError::Unavailable)
    }

    async fn request_customer_data_deletion(
        &self,
        targets: &[CustomerDataDeletionTarget],
    ) -> Result<(), anyhow::Error>;

    /// Asks one Data Store to delete a customer's records and returns its answer.
    ///
    /// An implementor forwards all of the target's `sensor_periods`, with
    /// their time bounds, separately from its `reproduce_fqdns`, whose log
    /// collector records have no time bounds, and forwards the periodic time
    /// series and endpoint IDs. Despite its name, `sensor_periods` also carries
    /// `reproduce.<host>` entries for preserved nodes marked for this customer:
    /// delete those collector records only within the given periods, keeping
    /// later records. Their bounds are copied from the job's saved sensor
    /// ownership periods and must not be rebuilt from current ownership.
    /// Nodes targeted before marking retain only their unbounded collector
    /// names in `reproduce_fqdns`.
    ///
    /// The deletion supervisor records the Data Store's result as
    /// `InProgress` before it calls this, and polls
    /// [`data_store_customer_deletion_result`] after an answer that leaves
    /// the deletion running, so an implementor sends one request and returns;
    /// it runs no task of its own. A request for a customer whose deletion
    /// the Data Store already runs or has finished is answered as such, so a
    /// request sent again after a restart is harmless.
    ///
    /// [`data_store_customer_deletion_result`]: Self::data_store_customer_deletion_result
    ///
    /// # Errors
    ///
    /// Returns an error if the request cannot be sent or the Data Store
    /// refuses it; the supervisor then records the result `Failed` with the
    /// error. The default implementation always returns an error.
    async fn request_data_store_customer_deletion(
        &self,
        _target: &DataStoreDeletionTarget,
    ) -> Result<DataStoreRequestAnswer, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Returns the state of the customer deletion a Data Store runs, or
    /// `None` if it has no deletion job for the customer.
    ///
    /// # Errors
    ///
    /// Returns an error if the Data Store cannot be reached or does not
    /// answer; the supervisor asks again, and records the result `Failed`
    /// after ten minutes of errors. The default implementation always
    /// returns an error.
    async fn data_store_customer_deletion_result(
        &self,
        _target: &DataStoreDeletionTarget,
    ) -> Result<Option<CustomerDataDeletionStatus>, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    async fn broadcast_trusted_domains(&self) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Sends the stored Tor exit node list to every connected Hog.
    ///
    /// An implementor is expected to start the send and return without
    /// waiting for every Hog to receive the list, so a caller's latency does
    /// not grow with the number of connected Hogs.
    ///
    /// # Errors
    ///
    /// Returns an error if the send cannot be started. The default
    /// implementation always returns an error, for an embedding application
    /// that does not support the broadcast.
    async fn broadcast_tor_exit_node_list(&self) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    async fn send_agent_specific_internal_networks(
        &self,
        networks: &[NetworksTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error>;

    /// Sends each pair's exclusion list items, in their stored order, to the
    /// agents of its target lookup keys, and returns the lookup keys of the
    /// agents that received them.
    ///
    /// # Errors
    ///
    /// Returns an error if the items could not be sent.
    async fn send_agent_specific_exclusion_list(
        &self,
        items: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error>;

    /// Sends each pair's watchlist items, in their stored order, to the agents
    /// of its target lookup keys, and returns the lookup keys of the agents
    /// that received them.
    ///
    /// # Errors
    ///
    /// Returns an error if the items could not be sent.
    async fn send_agent_specific_watchlist(
        &self,
        items: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error>;

    async fn broadcast_trusted_user_agent_list(
        &self,
        _list: &[String],
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Returns a list of online applications grouped by host ID.
    ///
    /// The result is a `HashMap` where the key is the hostname and the value is a list of tuples.
    /// Each tuple contains the key of the agent and the name of the application.
    async fn online_apps_by_host_id(
        &self,
    ) -> Result<HashMap<String, Vec<(String, String)>>, anyhow::Error>; // (hostname, (agent_key, app_name))

    /// Tells the given Time Series Generators that the time series generation
    /// policies they pull have changed.
    ///
    /// It is called after a change is stored, with every generator whose
    /// list [`time_series_generation_policies_for_generator`] returns may
    /// differ. An implementor delivers the new lists and logs a failure to
    /// reach a generator rather than returning it: the change is already
    /// stored, and a generator pulls its list again when it reconnects.
    ///
    /// [`time_series_generation_policies_for_generator`]: crate::graphql::time_series_generation_policies_for_generator
    async fn time_series_generation_policies_changed(&self, generators: &[ModelInstance]);

    /// Returns the capability tags the given host advertises.
    ///
    /// The whole advertised set crosses unfiltered and untranslated, so a
    /// caller asking whether one tag is present asks it of this set. The tags
    /// are advertised rather than authoritative, and an empty set is what a
    /// host that advertised nothing answers with, including one too old to
    /// send the field at all.
    ///
    /// # Errors
    ///
    /// Returns an error if the host's capability set cannot be read.
    async fn capabilities(&self, hostname: &str) -> Result<BTreeSet<String>, anyhow::Error>;

    /// Returns the resource usage of the given host.
    async fn get_resource_usage(&self, _hostname: &str) -> Result<ResourceUsage, anyhow::Error>;

    /// Halts the node with the given hostname.
    async fn halt(&self, _hostname: &str) -> Result<(), anyhow::Error>;

    /// Sends a ping message to the given host and waits for a response. Returns
    /// the round-trip time.
    async fn ping(&self, _hostname: &str) -> Result<Duration, anyhow::Error>;

    /// Returns the time synchronization status the given host's Host Agent
    /// reports.
    ///
    /// # Errors
    ///
    /// Returns an error if the host's Host Agent is not connected, refuses or
    /// fails the request, or answers with anything but a status. The default
    /// implementation always returns an error.
    async fn time_sync_status(&self, _hostname: &str) -> Result<TimeSyncStatus, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Returns the upstream NTP servers configured on the given host, in the
    /// order of its configuration file.
    ///
    /// # Errors
    ///
    /// Returns an error if the host's Host Agent is not connected, refuses or
    /// fails the request, or answers with anything but a server list. The
    /// default implementation always returns an error.
    async fn time_sources(&self, _hostname: &str) -> Result<Vec<String>, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Replaces the upstream NTP servers configured on the given host with
    /// `servers`, written in that order.
    ///
    /// # Errors
    ///
    /// Returns an error if the host's Host Agent is not connected, refuses or
    /// fails the request, or does not confirm it. A refusal's message is the
    /// error's message, unchanged. The default implementation always returns
    /// an error.
    async fn set_time_sources(
        &self,
        _hostname: &str,
        _servers: &[String],
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Requests a host table distribution and waits for a distribution that
    /// starts after this request to finish: every connected Host Agent has
    /// answered, or 10 seconds have passed. Returns at once when the table is
    /// not managed.
    /// A Host Agent's failure is not this call's failure; no per-host result is
    /// returned.
    ///
    /// # Errors
    ///
    /// Returns an error if the manager cannot request or await distribution.
    /// The default implementation always returns an unsupported error.
    async fn distribute_etc_hosts(&self) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Reports whether the host table is managed and the state of each
    /// requested hostname, matched byte-exactly.
    ///
    /// # Errors
    ///
    /// Returns an error if the manager cannot read the host table state.
    /// The default implementation always returns an unsupported error.
    async fn etc_hosts_view(&self, _hostnames: &[String]) -> Result<EtcHostsView, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Reboots the node with the given hostname.
    async fn reboot(&self, _hostname: &str) -> Result<(), anyhow::Error>;

    /// Notifies the agent identified by the runtime lookup key to update its configuration.
    ///
    /// The key may also name a Giganto external service's instance (built by
    /// `gen_agent_lookup_key` from `ExternalService.key`), in which case the manager applies that
    /// service's stored configuration (`ExternalService.draft`).
    async fn update_config(&self, _agent_lookup_key: &str) -> Result<(), anyhow::Error>;

    /// Returns the endpoint `REview`'s configuration plane dials to reach the
    /// given Data Store (Giganto) instance on the given host.
    ///
    /// The endpoint is the certificate name the plane verifies, the GraphQL
    /// port allocated to the instance, and the addresses the plane resolves
    /// for `hostname` on `REview`'s host. It is never derived from the
    /// instance's bound addresses or from a draft.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint cannot be computed, for example when
    /// the hostname is not under the placement domain, no GraphQL port is
    /// allocated to the instance, or the hostname does not resolve. The
    /// default implementation always returns an error, for an embedding
    /// application without a Data Store configuration plane.
    async fn data_store_read_endpoint(
        &self,
        _hostname: &str,
        _instance: u32,
    ) -> Result<DataStoreReadEndpoint, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Returns the addresses `REview` stored for the node whose hostname is
    /// `hostname`, in the order it stored them; the first is the node's
    /// representative address.
    ///
    /// `externalServiceEndpoints` lists them as the addresses at which a Siro
    /// or `flared` instance on that node is reached.
    ///
    /// # Errors
    ///
    /// Returns an error if the node's addresses cannot be read. The default
    /// implementation always returns an error, for an embedding application
    /// that keeps no node addresses.
    async fn node_addrs(&self, _hostname: &str) -> Result<Vec<IpAddr>, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Updates the traffic filter rules for the given host.
    async fn update_traffic_filter_rules(
        &self,
        _host: &str,
        _rules: &[(IpNet, Option<Vec<u16>>, Option<Vec<u16>>)],
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Asks the Unsupervised Engine instance identified by the runtime lookup
    /// key to start the training run `run_id`, which creates or replaces the
    /// model `model` from `definition`, a training definition in TOML.
    ///
    /// The request is review-protocol's `TrainModel`. `definition` is relayed
    /// verbatim.
    ///
    /// # Errors
    ///
    /// Returns an error wrapping [`EngineRefused`], built with
    /// `anyhow::Error::new`, exactly when the instance received the request
    /// and refused it, with the engine's reason. Any other error means the
    /// request did not reach the instance: it has no live connection, or the
    /// send or the answer failed. On either error the implementation ends the
    /// run as failed with its reason before returning. The default
    /// implementation always returns an error that is not [`EngineRefused`],
    /// for an embedding application without an engine relay.
    async fn train_model(
        &self,
        _agent_lookup_key: &str,
        _run_id: RunId,
        _model: &str,
        _definition: &str,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Asks the Unsupervised Engine instance identified by the runtime lookup
    /// key, the instance of the model `source`, to start the clone run
    /// `run_id`, which copies `source` into the new model `target_name`.
    ///
    /// The request is review-protocol's `CloneModel`. `strip_events` tells the
    /// engine to drop every stored event from the clone, as it must for a
    /// clone to another customer.
    ///
    /// # Errors
    ///
    /// Returns an error wrapping [`EngineRefused`], built with
    /// `anyhow::Error::new`, exactly when the instance received the request
    /// and refused it, with the engine's reason. Any other error means the
    /// request did not reach the instance: it has no live connection, or the
    /// send or the answer failed. On either error the implementation ends the
    /// run as failed with its reason before returning. The default
    /// implementation always returns an error that is not [`EngineRefused`],
    /// for an embedding application without an engine relay.
    async fn clone_model(
        &self,
        _agent_lookup_key: &str,
        _run_id: RunId,
        _source: &str,
        _target_name: &str,
        _strip_events: bool,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Asks the Unsupervised Engine instance identified by the runtime lookup
    /// key, the instance performing the run, to cancel the run `run_id`.
    ///
    /// The request is review-protocol's `CancelRun`. The engine reports the
    /// cancellation as a run state; a successful return means only that the
    /// instance accepted the request.
    ///
    /// # Errors
    ///
    /// Returns an error wrapping [`EngineRefused`], built with
    /// `anyhow::Error::new`, exactly when the instance received the request
    /// and refused it, with the engine's reason. Any other error means the
    /// request did not reach the instance: it has no live connection, or the
    /// send or the answer failed. On either error the implementation ends the
    /// run as failed with its reason before returning. The default
    /// implementation always returns an error that is not [`EngineRefused`],
    /// for an embedding application without an engine relay.
    async fn cancel_run(
        &self,
        _agent_lookup_key: &str,
        _run_id: RunId,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Asks the Unsupervised Engine instance identified by the runtime lookup
    /// key to run one round of its detector `detector_id` now.
    ///
    /// The request is review-protocol's `RunDetectorOnce`. `detector_id` is
    /// relayed unchanged. A successful return means only that the instance
    /// accepted the request; the round's result arrives as the detector's
    /// status.
    ///
    /// # Errors
    ///
    /// Returns an error wrapping [`EngineRefused`], built with
    /// `anyhow::Error::new`, exactly when the instance received the request
    /// and refused it, with the engine's reason: a round of the detector is
    /// running, or the detector is paused for a training or clone run. Any
    /// other error means the request did not reach the instance: it has no
    /// live connection, the send or the answer failed, or the instance is
    /// recorded as stopped. The default implementation always returns an
    /// error that is not [`EngineRefused`], for an embedding application
    /// without an engine relay.
    async fn run_detector_once(
        &self,
        _agent_lookup_key: &str,
        _detector_id: i32,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Starts the unit of the Unsupervised Engine instance `agent_key` of
    /// node `node_id`, through the node's Host Agent, and records the
    /// instance as not stopped once the Host Agent confirms.
    ///
    /// The implementation checks that the target is an installed
    /// Unsupervised Engine instance, builds the `service` value
    /// `reconverge/<instance:03>` from the agent's instance number, and
    /// relays review-protocol's `NodeServiceRequest::Start` to the node's
    /// Host Agent. It is the only writer of the instance's stopped state,
    /// which it records with `Store::set_engine_instance_stopped` after the
    /// Host Agent confirms. The engine fetches its document itself when it
    /// starts.
    ///
    /// # Errors
    ///
    /// Returns an error, and records nothing, if the target is not an
    /// installed Unsupervised Engine instance, if the relay fails, or if the
    /// Host Agent refuses the request; the error carries the Host Agent's
    /// error text unchanged, which names the unit's observed enablement and
    /// running state. The default implementation always returns an error,
    /// for an embedding application without a Host Agent relay.
    async fn start_engine_instance(
        &self,
        _node_id: u32,
        _agent_key: &str,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Stops and disables the unit of the Unsupervised Engine instance
    /// `agent_key` of node `node_id`, through the node's Host Agent, and
    /// records the instance as stopped once the Host Agent confirms.
    ///
    /// The implementation checks that the target is an installed
    /// Unsupervised Engine instance, builds the `service` value
    /// `reconverge/<instance:03>` from the agent's instance number, and
    /// relays review-protocol's `NodeServiceRequest::Stop` to the node's
    /// Host Agent, which also disables the unit so that it stays stopped
    /// across reboots. It is the only writer of the instance's stopped
    /// state, which it records with `Store::set_engine_instance_stopped`
    /// after the Host Agent confirms; that write also fails the instance's
    /// active runs.
    ///
    /// # Errors
    ///
    /// Returns an error, and records nothing, if the target is not an
    /// installed Unsupervised Engine instance, if the relay fails, or if the
    /// Host Agent refuses the request; the error carries the Host Agent's
    /// error text unchanged, which names the unit's observed enablement and
    /// running state. The default implementation always returns an error,
    /// for an embedding application without a Host Agent relay.
    async fn stop_engine_instance(
        &self,
        _node_id: u32,
        _agent_key: &str,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Asks one sensor to hold the packets of `range`: not to delete them
    /// until the hold `id` is released.
    ///
    /// `sensor` is the sensor name that events carry, such as
    /// `piglet.sensor.example.com`. The hold is not in the `packet_holds`
    /// table yet. It is stored only once every sensor it lists accepted it;
    /// otherwise [`release_packets`](Self::release_packets) is called for each
    /// sensor that accepted it or whose answer is not known.
    ///
    /// **From this call on, `id` and `range` must be in every list of holds
    /// sent to the sensor, until the hold is stored or its release is asked
    /// for.** A sensor replaces its holds with the list it is sent, so a list
    /// read from the table alone would let it drop a hold it accepted. This
    /// applies also when the sensor connects again meanwhile and is sent its
    /// list for that reason.
    ///
    /// The answer's `remaining` holds the parts of `range` for which the
    /// sensor still has packets: the time for which it still stores the
    /// packets of at least one channel, without time in which the sensor was
    /// stopped. An implementation finds them in the times the sensor reports
    /// to have stored: it takes those in which the packets of at least one
    /// channel were stored, whether all of them or only the ones the sensor
    /// parsed, leaves out those in which the sensor was stopped, cuts them to
    /// `range` and joins those that touch. It returns them in order of time,
    /// to the nanosecond.
    ///
    /// The caller waits 10 seconds for the answer, then drops the returned
    /// future and takes the answer for [`PacketHoldFailure::NoAnswer`]. It
    /// asks all sensors of a hold at the same time.
    ///
    /// # Errors
    ///
    /// Returns the [`PacketHoldFailure`] that tells why the sensor did not
    /// accept the hold. The default implementation always returns
    /// [`PacketHoldFailure::Unsupported`].
    async fn hold_packets(
        &self,
        _sensor: &str,
        _id: Uuid,
        _range: &PacketTimeRange,
    ) -> Result<AcceptedPacketHold, PacketHoldFailure> {
        Err(PacketHoldFailure::Unsupported)
    }

    /// Asks one sensor to release the hold `id`, so that it may delete the
    /// packets only that hold keeps.
    ///
    /// It is called for a hold that was removed from the `packet_holds` table,
    /// and for one that was not stored after
    /// [`hold_packets`](Self::hold_packets). From this call on, the hold must
    /// not be in a list sent to the sensor any more, also if the release does
    /// not arrive. A sensor does not release a hold at once that is only
    /// missing from the list it is sent: it keeps it for 24 more hours in
    /// which it is connected. A hold the sensor does not know is a success.
    ///
    /// The caller waits 10 seconds, then drops the returned future.
    ///
    /// # Errors
    ///
    /// Returns an error if the sensor could not be asked or did not confirm
    /// the release. The caller logs it. The default implementation always
    /// returns an error.
    async fn release_packets(&self, _sensor: &str, _id: Uuid) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Tells the manager that the holds of `sensors` changed in the
    /// `packet_holds` table: one was stored or removed, or the deletion of a
    /// customer's data removed all of the customer's.
    ///
    /// The implementation sends each connected one its complete list of holds
    /// from the table, whichever customer they are of, with those
    /// [`hold_packets`](Self::hold_packets) says must stay in it. It starts
    /// the sending and returns without waiting for the sensors. A sensor also
    /// gets its list when it connects, so one that is not connected is left
    /// out.
    ///
    /// # Errors
    ///
    /// Returns an error if the sending cannot be started. The caller logs it;
    /// the change is already stored. The default implementation always returns
    /// an error.
    async fn packet_holds_changed(&self, _sensors: &[String]) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Tells the manager that the rules `sensors` store packets by may have
    /// changed in the `channels` table: the members or `store_all` of a
    /// channel.
    ///
    /// The implementation sends each connected one its complete list of rules
    /// from the channels. It starts the sending and returns without waiting
    /// for the sensors. A sensor also gets its list when it connects, so one
    /// that is not connected is left out.
    ///
    /// # Errors
    ///
    /// Returns an error if the sending cannot be started. The caller logs it;
    /// the change is already stored. The default implementation always returns
    /// an error.
    async fn packet_storage_rules_changed(&self, _sensors: &[String]) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Asks one sensor for the state of its packet store: which times it
    /// stored and still has, how full its disk is, how much is held, and which
    /// extractions are unfinished.
    ///
    /// `sensor` is the sensor name that events carry, such as
    /// `piglet.sensor.example.com`. The implementation returns the status as
    /// the sensor sent it. It can tell of packets, holds and extractions of a
    /// customer the sensor belonged to earlier; the caller leaves those out
    /// before it shows the status to anyone.
    ///
    /// The caller waits 10 seconds for the answer, then drops the returned
    /// future and takes the answer for [`PacketStorageFailure::NoAnswer`]. It
    /// asks several sensors at the same time.
    ///
    /// # Errors
    ///
    /// Returns the [`PacketStorageFailure`] that tells why there is no status.
    /// The default implementation always returns
    /// [`PacketStorageFailure::Unsupported`].
    async fn packet_storage_status(
        &self,
        _sensor: &str,
    ) -> Result<PacketStorageStatus, PacketStorageFailure> {
        Err(PacketStorageFailure::Unsupported)
    }

    /// Starts one sensor job with the caller's UUID and unchanged conditions.
    ///
    /// Repeating an existing ID starts nothing new. The caller waits 10 seconds
    /// and may drop the future without knowing whether the sensor accepted it.
    /// Implementations must not log part URLs, including in errors.
    ///
    /// # Errors
    ///
    /// Returns why the sensor did not accept the request. The default returns
    /// [`PacketStorageFailure::Unsupported`].
    async fn start_packet_extraction(
        &self,
        _sensor: &str,
        _request: &review_protocol::types::PacketExtractionRequest,
    ) -> Result<(), PacketStorageFailure> {
        Err(PacketStorageFailure::Unsupported)
    }

    /// Reads one sensor job's status without storing or retrying it.
    ///
    /// The caller waits 10 seconds and may drop the future. Implementations
    /// must not log part URLs or include them in error messages.
    ///
    /// # Errors
    ///
    /// Returns why no status could be read. The default returns
    /// [`PacketStorageFailure::Unsupported`]. Unknown jobs return `Unknown`.
    async fn packet_extraction_status(
        &self,
        _sensor: &str,
        _id: Uuid,
    ) -> Result<review_protocol::types::PacketJobStatus, PacketStorageFailure> {
        Err(PacketStorageFailure::Unsupported)
    }

    /// Requests an upload with the store, addresses and URLs unchanged.
    ///
    /// Implementations must never log part URLs, including on failure, or
    /// include them in error messages. The caller waits 10 seconds and may
    /// drop the future; the sensor may have accepted the request nevertheless.
    /// Repeating the request replaces the URLs for the remaining parts.
    ///
    /// # Errors
    ///
    /// Returns why the upload was not accepted. The default returns
    /// [`PacketStorageFailure::Unsupported`].
    async fn upload_packet_extraction(
        &self,
        _sensor: &str,
        _request: &review_protocol::types::PacketUploadRequest,
    ) -> Result<(), PacketStorageFailure> {
        Err(PacketStorageFailure::Unsupported)
    }

    /// Cancels and discards one sensor job, succeeding also for an unknown ID.
    ///
    /// The caller waits 10 seconds and may drop the future. Requests may be
    /// repeated with the same ID. Implementations must not log part URLs,
    /// including in errors.
    ///
    /// # Errors
    ///
    /// Returns why the cancellation was not accepted. The default returns
    /// [`PacketStorageFailure::Unsupported`].
    async fn cancel_packet_extraction(
        &self,
        _sensor: &str,
        _id: Uuid,
    ) -> Result<(), PacketStorageFailure> {
        Err(PacketStorageFailure::Unsupported)
    }
}

/// A range of time of the packets a sensor stores.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketTimeRange {
    /// The start, which is in the range.
    pub start: jiff::Timestamp,
    /// The end, which is not in the range.
    pub end: jiff::Timestamp,
}

/// The answer of a sensor that accepted a packet hold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedPacketHold {
    /// All bytes the sensor now holds, those of its other holds included.
    pub held_bytes: u64,
    /// The parts of the hold's range for which the sensor still has packets;
    /// see [`AgentManager::hold_packets`].
    pub remaining: Vec<PacketTimeRange>,
}

/// Why a sensor did not accept a packet hold.
#[derive(Debug, thiserror::Error)]
pub enum PacketHoldFailure {
    /// The hold would exceed the sensor's limit. The sensor did not take it.
    #[error(
        "the hold needs {required_bytes} bytes held, more than the limit of {limit_bytes}; \
         {held_bytes} are held now, {unlisted_bytes} of them only by unlisted holds"
    )]
    LimitExceeded {
        /// The bytes held now.
        held_bytes: u64,
        /// The bytes that would be held with this hold.
        required_bytes: u64,
        /// The most bytes the sensor holds.
        limit_bytes: u64,
        /// How many of `held_bytes` only unlisted holds keep: those the
        /// sensor still has although the list it was sent lacks them.
        unlisted_bytes: u64,
    },
    /// The sensor is not connected, so nothing was sent to it.
    #[error("the sensor is not connected")]
    NotConnected,
    /// The sensor was asked and did not answer in time. It may have taken the
    /// hold.
    #[error("the sensor did not answer")]
    NoAnswer,
    /// The sensor or the manager does not support holds. The sensor did not
    /// take it.
    #[error("packet holds are not supported")]
    Unsupported,
    /// Anything else, such as a connection lost after the request was sent.
    /// The sensor may have taken the hold. The text is shown to the user who
    /// makes the hold.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Why a sensor's packet storage status could not be read.
#[derive(Debug, thiserror::Error)]
pub enum PacketStorageFailure {
    /// The sensor is not connected, so nothing was sent to it.
    #[error("the sensor is not connected")]
    NotConnected,
    /// The sensor was asked and did not answer in time.
    #[error("the sensor did not answer")]
    NoAnswer,
    /// The sensor or the manager does not support the request.
    #[error("the packet storage status is not supported")]
    Unsupported,
    /// Anything else, such as a connection lost after the request was sent.
    /// The text is shown to the user who asks for the status.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// The refusal of a run or run once request an Unsupervised Engine instance
/// received.
///
/// An [`AgentManager`] relay method (`train_model`, `clone_model`,
/// `cancel_run` or `run_detector_once`) returns it inside its `anyhow::Error`,
/// built with `anyhow::Error::new`, when the instance answered the request
/// with a refusal, so a caller can tell a refusal from a request that never
/// reached the instance with `downcast_ref`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EngineRefused {
    /// The reason the engine gave.
    pub reason: String,
}

impl fmt::Display for EngineRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the engine refused the request: {}", self.reason)
    }
}

impl std::error::Error for EngineRefused {}

/// The endpoint at which `REview`'s configuration plane reaches one Data Store
/// (Giganto) instance's GraphQL API.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataStoreReadEndpoint {
    /// The certificate name the plane verifies,
    /// `<instance:03>.giganto.<hostname>`.
    pub server_name: String,
    /// The GraphQL port allocated to the instance.
    pub port: u16,
    /// The addresses the plane resolves for the instance's host.
    pub addrs: Vec<IpAddr>,
}

/// The time synchronization state a host's Host Agent reports.
///
/// The fields are those of review-protocol's
/// `NodeTimeSyncResponse::Status`, which is an enum variant and not a type
/// of its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeSyncStatus {
    /// The host's time synchronization service is enabled.
    pub enabled: bool,
    /// The host's clock is synchronized to the source it is meant to follow,
    /// as of a recent measurement.
    pub synchronized: bool,
    /// The source in use; none when there is none or it is the host's own
    /// clock.
    pub server: Option<String>,
    /// The host's clock minus its source's at the last measurement, in
    /// microseconds; none when unknown.
    pub offset_micros: Option<i64>,
}

/// An agent manager that can be owned by background tasks.
pub type SharedAgentManager = Arc<dyn AgentManager>;

/// A package deployer that can be owned by background tasks.
pub type SharedPackageDeployer = Arc<dyn PackageDeployer>;

pub trait CertManager: Send + Sync {
    /// Returns the certificate path.
    ///
    /// # Errors
    ///
    /// Returns an error if the certificate path cannot be determined.
    fn cert_path(&self) -> Result<PathBuf, anyhow::Error>;

    /// Returns the key path.
    ///
    /// # Errors
    ///
    /// Returns an error if the key path cannot be determined.
    fn key_path(&self) -> Result<PathBuf, anyhow::Error>;

    /// Updates the certificate and key.
    ///
    /// # Errors
    ///
    /// Returns an error if the certificate and key cannot be updated.
    fn update_certificate(
        &self,
        cert: String,
        key: String,
    ) -> Result<Vec<ParsedCertificate>, anyhow::Error>;
}

/// The canonical package-ids of the module packages.
///
/// A module runs as one or more numbered instances of a host, so every
/// operation on one carries an instance number. The list is declared here and
/// nowhere else: five call sites classify a free-form `target` string by
/// package class, and a second copy of the list would be a second answer to
/// the same question.
///
/// The strings are the canonical package-id registry's literals, the same ones
/// [`review_database::AgentKind::package_id`] and
/// [`review_database::ExternalServiceKind::package_id`] return. This is not a
/// mapping from those enums and must never become one: a `target` here is a
/// free `String` off a GraphQL argument or a ledger row, with no variant set
/// to enumerate.
// The list is declared here because every call site that classifies a target
// by package class depends on it; the tests below assert its membership.
pub(crate) const MODULE_PACKAGE_IDS: [&str; 8] = [
    "piglet",
    "giganto",
    "hog",
    "reconverge",
    "crusher",
    "reproduce",
    "siro",
    "flared",
];

/// The canonical package-ids of the core-component packages.
///
/// A core component is single-instance on a host, so an operation on one
/// carries no instance number. `review` and `aice-web-next` are platform
/// singletons; `roxyd`, `bootroot-agent`, `bootroot-remote` and
/// `bootler-security` are the programs an operator places on every host
/// onboarded with `roxyd join`, and each is updated host-scoped.
///
/// `bootroot` is a core package and is deliberately absent: it is
/// installer-managed and no operation in this product targets it. Every
/// consumer of these lists treats an unrecognised target as the stricter case,
/// so leaving `bootroot` out gives it the right answer by the stricter route
/// rather than by a listing that invites someone to offer it an action.
// Declared here for the same reason as `MODULE_PACKAGE_IDS`.
pub(crate) const CORE_PACKAGE_IDS: [&str; 6] = [
    "review",
    "aice-web-next",
    "roxyd",
    "bootroot-agent",
    "bootroot-remote",
    "bootler-security",
];

// Upstream type-surface check for the nine local types declared below.
//
// Each of `BuildId`, `OperationId`, `DeployOutcome`, `JoinToken`,
// `HostOnboardingTicket`, `DeployError`, `ConfigTemplateCatalog`,
// `ConfigTemplateSummary` and `LocalizedText` is declared here only because
// neither pinned upstream defines it. The surfaces checked, at the exact
// revisions this crate pins in `Cargo.toml`:
//
// - `review-database` at `a8ca8e8` (tag `0.53.0`) — the `pub use` surface of
//   its `lib.rs`, its three public modules `types`, `event` and `backup`,
//   which together are every name this crate can import from it, and behind
//   the re-exports the private `tables::operation_attempt` and
//   `tables::port_allocation` modules that hold the deployment types.
// - `review-protocol` at `aae234f` (tag `0.23.0`) — the `types::node` module,
//   which carries the package (`NodePackageRequest`/`NodePackageResponse`/
//   `NodePackageError`) and enrollment (`NodeEnrollRequest`/
//   `NodeEnrollResponse`/`NodeEnrollError`) surfaces, and the rest of its
//   public surface: the remainder of `types`, including its `capability`
//   submodule and its `structured::ColumnStatistics` re-export, the `lib.rs`
//   re-exports, and the `auth`, `client`, `frame`, `protocol_error`,
//   `request`, `server`, `service_id` and `test` modules, of which
//   `server::node` is the one that also carries node deployment types.
//   Several are feature-gated, so the check read the tree rather than a built
//   rustdoc, which would show only the features that happened to be on.
//
// None of the nine names exists anywhere in either tree. What is there instead,
// and why it is not the same type:
//
// - `ConfigTemplateCatalog`, `ConfigTemplateSummary` and `LocalizedText` —
//   neither pinned upstream declares them. The catalog's own types live in
//   deploy-core, which this crate does not link. The upstream
//   `config_template` id fields are not catalog types.
// - `BuildId` — `review_database::BuildSelector` asks for a build by version
//   *or* commit, so it is a request and not an identity, and this crate
//   already imports it. `review_protocol::types::node::PackageIdentity` pairs
//   `version` and `commit` but adds `target`, making it a package identity
//   rather than a build identity, and it is a wire type. The persisted form
//   upstream keeps is `OperationAttempt::resolved_version` and
//   `resolved_commit`, two independent `String` fields with nothing tying
//   them together.
// - `OperationId` — upstream keys the ledger on
//   `OperationAttempt::idempotency_key`, a bare `String`. There is no newtype
//   over it; `review-database` exports `OperationAction`, `OperationAttempt`,
//   `OperationCleanupState`, `OperationFailureKind`, `OperationOnFailure`,
//   `OperationOutcome`, `OperationPhase`, `OperationRetentionBound` and
//   `OperationRetryPolicy`, and no `OperationId`.
// - `DeployOutcome` — `review_database::OperationOutcome`, which is
//   `tables::operation_attempt::Outcome` under its re-export name, is the
//   *terminal* result of an apply as persisted (`Succeeded`, `Failed`,
//   `RolledBack`, `Cancelled`). This enum answers a different question —
//   whether the call returned a terminal outcome at all, or only an
//   acknowledgement that an update answered before its outcome was known owes
//   a later reconciliation — so it is not that type under another name. On
//   the protocol side `review_protocol::server::node::InstallOutcome` is the
//   closest name, and it answers a third question: which branch of one install
//   exchange terminated, a preflight refusal or a streamed apply. Its
//   `Applied` says the agent returned a `NodePackageResponse` rather than
//   refusing before the bytes moved, which is not the
//   terminal-versus-acknowledged distinction this enum draws.
// - `JoinToken` and `HostOnboardingTicket` — the nearest upstream surface is
//   `review_protocol::types::node::BootstrapMaterial`, which this crate
//   imports. `NodeEnrollRequest::Register` does cover new-host onboarding as
//   well as a per-service install, but what it returns is the wrapped
//   credential the *enrolling target* consumes to obtain its certificate —
//   `role_id`, `wrapped_secret_id`, `ca_anchor`, `expires_at`, and
//   bootroot's own `bootstrap_artifact` carried verbatim — travelling
//   agent-to-registrar. What these two types carry is the other half: the
//   one-time secret an *operator* is handed for a host that cannot yet speak
//   the protocol, and the command they paste on it. No type in either tree
//   models that, and none wraps a secret with the consuming-`expose`,
//   no-`Display`, no-`Clone` discipline `JoinToken` needs:
//   `BootstrapMaterial` derives `Clone` and exposes its secret as a
//   `pub String` field.
// - `DeployError` — upstream carries typed failures, but none of them is this
//   type. `review-database` raises `AddressAllocationError`,
//   `InstanceAllocationError`, `PortAllocationError` and `RequestKeyError`,
//   each scoped to one table's operation; `review-protocol` carries
//   `NodePackageError` and `NodeEnrollError`, which are wire *data* and
//   implement neither `std::error::Error` nor `Display` by design. This enum
//   is the union those leave open at this crate's trait boundary, and it
//   composes them rather than restating them — `RequestKey` is `#[from]`
//   `review_database::RequestKeyError`, and `PortAllocationConflict` carries
//   `review_database::PortOwner` whole.
//
// This is a different finding from the `BindAddrInput` note below, which
// records a type that upstream *does* define — `ListenerBinding` — and that
// this crate deliberately does not use for operator input. It is different
// again from `BuildSelector`, `ListenerBinding`, `ListenerTransport`,
// `PortOwner`, `FailurePolicy`, `DeliveryMode`, `PackageState` and
// `BootstrapMaterial`, which are imported from upstream at the top of this
// file and must stay imports rather than becoming local mirrors.
//
// Re-run this check whenever either pin moves: an upstream that grows one of
// these types makes the local declaration a duplicate rather than a gap.

/// A full build identity: the version and the commit that together name one
/// build.
///
/// Both parts are always present. An absent installed build is expressed by
/// `Option<BuildId>` at the call site, never by an empty or placeholder
/// `version` or `commit` — the rest of the system is required to refuse an
/// empty build identity, and a placeholder is that value arriving somewhere
/// nothing will refuse it.
///
/// It carries no package-id. Every method returning one is already keyed on a
/// package-id the caller passed in — [`PackageDeployer::update_target`],
/// [`PackageDeployer::read_version`] — where a field would repeat that
/// argument and could contradict it. The one caller that learns a package-id
/// instead of supplying it, [`PackageStoreReceiver::accept_package`], is
/// handed it beside the build identity in an [`AcceptedPackage`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildId {
    /// The version the host reports, an opaque display label that is not
    /// required to be semver.
    pub version: String,
    /// The commit the build was made from.
    pub commit: String,
}

/// One build the store serves, with whether it is a release build.
///
/// A *release build* is a build made from the commit that the package's
/// version tag points at, where the tag name equals the build's version and
/// has the form `MAJOR.MINOR.PATCH`. The tool that builds the package decides
/// this and records it in the package's signed manifest; a package without
/// the record is a test build. Every build that is not a release build is a
/// *test build*, and a build marked as a release whose version does not have
/// the `MAJOR.MINOR.PATCH` form is read as a test build.
///
/// Like [`BuildId`], it carries no package-id: it is returned by
/// [`PackageDeployer::servable_builds`], which is keyed on one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServableBuild {
    /// The build's identity.
    pub build: BuildId,
    /// Whether the build is a release build rather than a test build.
    pub release: bool,
}

/// The identity of one operation in the attempt ledger.
///
/// It is the `operation_attempt.idempotency_key` the ledger keys on; for an
/// install it is the client's own `request_key`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationId(String);

impl OperationId {
    /// Wraps a ledger idempotency key.
    #[must_use]
    pub fn new(key: String) -> Self {
        Self(key)
    }

    /// Borrows the key, for rendering or for reading the attempt it names.
    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Yields the key without copying, for a resolver returning it as an owned
    /// `String!`.
    #[must_use]
    pub(crate) fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What became of a deployment operation by the time the call returned.
///
/// This is a disposition and carries no identity: every operation returns its
/// [`OperationId`] paired with whatever else it returns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeployOutcome {
    /// The agent finished the apply and reported a terminal outcome.
    Applied,
    /// An update of `REview`, roxyd or aice-web-next, answered as soon as it
    /// was sent because the response path does not survive the update, so the
    /// true outcome is read from the operation later; or a re-apply whose
    /// outcome review had not settled when it answered, read the same way.
    ///
    /// A resolver must not report this as done.
    Accepted,
}

/// One bind address as it arrives from a GraphQL input list.
///
/// It carries two fields and never a transport, because transport is never
/// operator input: it comes from review's own catalog. That is why this is not
/// [`review_database::ListenerBinding`], which carries all three.
///
/// `listener_key` is not validated here. `addr` is a `SocketAddr`, so a
/// syntactically invalid address fails at parse.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindAddrInput {
    /// The name the component knows the listener by.
    pub listener_key: String,
    /// The address the operator submitted for it.
    pub addr: SocketAddr,
}

/// A one-time host-onboarding token.
///
/// [`Debug`] is hand-written and prints `<redacted>`, so a derived `Debug` on
/// an enclosing struct cannot leak the token. There is deliberately no
/// `Display`, `as_str`, `Deref` or `AsRef<str>`: each would make interpolating
/// a live credential into a log line or an error message the path of least
/// resistance. The only reader is the crate-private consuming `expose`.
///
/// It derives neither `Clone` nor `PartialEq`. A derived `PartialEq` on a
/// secret-bearing type is a timing oracle — a token is compared, if at all, in
/// constant time by whoever holds the other copy — and a `Clone` would make
/// the consuming `expose` below a formality, since a call site could leave a
/// copy behind before disclosing.
pub struct JoinToken(String);

impl JoinToken {
    /// Wraps a one-time onboarding token.
    #[must_use]
    pub fn new(token: String) -> Self {
        Self(token)
    }

    /// Consumes the wrapper and yields the secret, for the one GraphQL field
    /// that must carry it to the operator.
    ///
    /// It consumes rather than borrows so that a call site reads as a
    /// deliberate one-time disclosure and cannot leave a copy behind.
    #[must_use]
    pub(crate) fn expose(self) -> String {
        self.0
    }
}

impl fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinToken(<redacted>)")
    }
}

/// What an operator pastes on a host being onboarded.
///
/// It carries a [`JoinToken`], so it derives neither `Clone` nor `PartialEq`
/// either; `Debug` is derived and redacts the token through the token's own.
#[derive(Debug)]
pub struct HostOnboardingTicket {
    /// The one-time token, disclosed on its own.
    token: JoinToken,
    /// The command the operator runs on the host, which must not carry the
    /// token. The redaction above reaches the token's own field and nothing
    /// else, so a token interpolated into this string is printed in full by
    /// the derived `Debug`.
    command: String,
    /// The granted absolute deadline the ticket stops being usable at.
    expires_at: jiff::Timestamp,
    /// The product namespace the host passes as `roxyd join --namespace`,
    /// which every managed path on it derives from.
    ///
    /// It is not secret and is an ordinary field: `Debug` prints it. It is
    /// supplied as the deployment configures it, never composed or defaulted
    /// here, and it is not folded into `command`, so the operator is shown it
    /// as its own value.
    namespace: String,
    /// The SHA-256 of the build's roxyd executable, as 64 lowercase hex
    /// digits, for the operator's `sha256sum -c` check.
    ///
    /// It is not secret, and it is not validated here: the implementor
    /// supplies it from the verified package, as it supplies `namespace`.
    binary_sha256: String,
}

impl HostOnboardingTicket {
    /// Creates a ticket from the token, the command that consumes it, the
    /// deadline it stops being usable at, the product namespace the host
    /// joins under and the SHA-256 of the build's roxyd executable.
    #[must_use]
    pub fn new(
        token: JoinToken,
        command: String,
        expires_at: jiff::Timestamp,
        namespace: String,
        binary_sha256: String,
    ) -> Self {
        Self {
            token,
            command,
            expires_at,
            namespace,
            binary_sha256,
        }
    }

    /// Returns the product namespace the host joins under.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Consumes the ticket and yields its five parts, so a resolver moves the
    /// token out rather than borrowing around it.
    #[must_use]
    pub(crate) fn into_parts(self) -> (JoinToken, String, jiff::Timestamp, String, String) {
        (
            self.token,
            self.command,
            self.expires_at,
            self.namespace,
            self.binary_sha256,
        )
    }
}

/// A connected host and the roxyd build it reports running.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunningRoxydBuild {
    /// The host that answered.
    pub host: String,
    /// The roxyd build that host reports running.
    pub build: BuildId,
}

/// One system log collector as review reports it: its row, whether its
/// instance is connected, and its newest operation attempt.
#[derive(Clone, Debug)]
pub struct SystemLogCollectorState {
    /// The collector's row.
    pub collector: review_database::SystemLogCollector,
    /// Whether `REview`'s agent registry holds a live connection under the
    /// instance's key `<instance:03>.reproduce.<host>`; `false` for a row
    /// with no instance.
    pub connected: bool,
    /// For a row with an instance, the current attempt of
    /// `(host, "reproduce", Some(instance))` as `latest_attempt` answers it;
    /// for a row without one, the attempt under its newest install key, if
    /// the ledger holds it.
    pub latest_attempt: Option<review_database::OperationAttempt>,
}

/// The closed set of reasons a managed configuration may be refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedConfigRefusal {
    /// The `no_applied_config` refusal.
    NoAppliedConfig,
    /// The `managed_secrets_lost` refusal.
    ManagedSecretsLost,
    /// The `managed_config_unsupported` refusal.
    ManagedConfigUnsupported,
    /// The `managed_config_invalid` refusal.
    ManagedConfigInvalid,
    /// The `port_in_use` refusal.
    PortInUse,
    /// The `service_account_conflict` refusal.
    ServiceAccountConflict,
    /// The `namespace_root_unexpected` refusal.
    NamespaceRootUnexpected,
    /// The `platform_mismatch` refusal.
    PlatformMismatch,
    /// The `unsupported_on_platform` refusal.
    UnsupportedOnPlatform,
    /// The `not_installed` refusal.
    NotInstalled,
    /// The `other` refusal.
    Other,
}

impl ManagedConfigRefusal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NoAppliedConfig => "no_applied_config",
            Self::ManagedSecretsLost => "managed_secrets_lost",
            Self::ManagedConfigUnsupported => "managed_config_unsupported",
            Self::ManagedConfigInvalid => "managed_config_invalid",
            Self::PortInUse => "port_in_use",
            Self::ServiceAccountConflict => "service_account_conflict",
            Self::NamespaceRootUnexpected => "namespace_root_unexpected",
            Self::PlatformMismatch => "platform_mismatch",
            Self::UnsupportedOnPlatform => "unsupported_on_platform",
            Self::NotInstalled => "not_installed",
            Self::Other => "other",
        }
    }
}

/// The result of applying managed configuration, including the deployer's digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagedConfigApplyOutcome {
    /// The service accepted the configuration.
    Applied {
        /// The digest reported by the deployer, when available.
        digest: Option<String>,
    },
    /// The recorded digest already matches and no secrets need sending.
    Unchanged {
        /// The digest reported by the deployer, when available.
        digest: Option<String>,
    },
    /// The configuration was refused before applying it.
    Refused {
        /// The reason the configuration was refused.
        reason: ManagedConfigRefusal,
        /// The digest reported by the deployer, when available.
        digest: Option<String>,
    },
    /// The health check failed and the previous configuration was restored.
    UnhealthyRestored {
        /// The service's last exit status, when available.
        last_exit_status: Option<i32>,
        /// The digest reported by the deployer, when available.
        digest: Option<String>,
    },
    /// The health check failed and the previous configuration was not restored.
    UnhealthyNotRestored {
        /// The service's last exit status, when available.
        last_exit_status: Option<i32>,
        /// The digest reported by the deployer, when available.
        digest: Option<String>,
    },
    /// The outcome could not be determined.
    Indeterminate {
        /// The digest reported by the deployer, when available.
        digest: Option<String>,
    },
}

/// Why a deployment operation could not be carried out.
///
/// Named variants let a resolver select a result-payload union member or an
/// ordinary error code by kind rather than by message. An upstream wording
/// change therefore cannot silently reclassify a failure. Anything else review
/// reports arrives as [`Other`](DeployError::Other), rendered as an ordinary
/// GraphQL error, keeping this enum from copying review's internals.
///
/// Every field is `pub` because [`aicers/review`] constructs the named
/// variants from outside this crate; this crate only matches on them.
///
/// [`aicers/review`]: https://github.com/aicers/review
#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    /// The host does not support managed configuration.
    #[error("managed configuration is not supported on {host}")]
    ManagedConfigUnsupported {
        /// The host that lacks support.
        host: String,
    },
    /// The managed configuration or secret files are invalid.
    #[error("managed configuration is invalid: {reason}")]
    ManagedConfigInvalid {
        /// A diagnostic that must never contain secret content.
        reason: String,
    },
    /// Another instance already holds `(host, transport, port)` in the
    /// allocation table.
    ///
    /// It mirrors
    /// [`review_database::PortAllocationError::PortAllocationConflict`]
    /// field-for-field, and carries [`review_database::PortOwner`] whole
    /// rather than flattened, so the conflict this crate renders and the row
    /// upstream refused describe the same holder by construction.
    #[error("port {port} is allocated to another instance on {host}")]
    PortAllocationConflict {
        /// The host the contended address is bound on.
        host: String,
        /// The transport the contended address is bound on.
        transport: ListenerTransport,
        /// The contended port.
        port: u16,
        /// Who holds it.
        owner: PortOwner,
    },
    /// The port is in use on the host by something the allocation table does
    /// not know about.
    #[error("port {port} on the host is occupied by something unidentifiable")]
    HostPortOccupied {
        /// The listener the port was wanted for.
        listener_key: String,
        /// The transport the port was wanted on.
        transport: ListenerTransport,
        /// The occupied port.
        port: u16,
    },
    /// The host could not be asked what it already has bound.
    #[error("the host's occupancy could not be read")]
    HostOccupancyUnavailable {
        /// The host that could not be read.
        host: String,
        /// Why it could not be read.
        reason: String,
    },
    /// The submitted request key is malformed, or names an attempt that was
    /// submitted with a different request.
    #[error(transparent)]
    RequestKey(#[from] review_database::RequestKeyError),
    /// A teardown is still owed on this target, so a new operation on it
    /// cannot start.
    ///
    /// `instance` is `Option<u32>` because an install that never allocated one
    /// still has a teardown owed against the target.
    #[error("a teardown is still owed on this target")]
    CleanupPending {
        /// The host the teardown is owed on.
        host: String,
        /// The package-id the teardown is owed for.
        target: String,
        /// The instance the teardown is owed for, if one was allocated.
        instance: Option<u32>,
        /// The operation that owes it.
        operation_id: OperationId,
    },
    /// The store will not serve the build the request selected.
    ///
    /// It applies when no accepted build of `target` matches the selector, or
    /// when the matching build is withdrawn, unverified, changed since
    /// verification, or gone. It is raised before any attempt is recorded,
    /// and the remedy is to choose another build.
    ///
    /// A store, index or trust read that is unavailable or still verifying is
    /// not this variant but [`Other`](DeployError::Other): the operator
    /// retries those rather than choosing another build.
    #[error("the selected build of {target} cannot be served")]
    BuildNotServable {
        /// The package-id the selection was for.
        target: String,
    },
    /// The target requires a configuration template but none was submitted.
    ///
    /// This also applies while its catalog is empty. Choose a template.
    #[error("{target} requires a configuration template")]
    ConfigTemplateRequired {
        /// The package-id that requires a template.
        target: String,
    },
    /// The target takes no configuration template. Drop the field.
    #[error("{target} takes no configuration template")]
    ConfigTemplateNotApplicable {
        /// The package-id that takes no template.
        target: String,
    },
    /// The id is absent from the target's catalog. Refresh the template list.
    #[error("{config_template} is not a configuration template of {target}")]
    UnknownConfigTemplate {
        /// The package-id whose catalog was checked.
        target: String,
        /// The unknown configuration template id.
        config_template: String,
    },
    /// The target host's Host Agent cannot read the package's manifest
    /// format.
    ///
    /// It is raised before the package is sent, and the remedy is to update
    /// the host's Host Agent or to choose a build whose format it reads.
    #[error(
        "the Host Agent on {host} reads manifest formats {min} through {max}, not {format_version}"
    )]
    ManifestFormatUnsupported {
        /// The host whose Host Agent cannot read the package.
        host: String,
        /// The format version of the package's manifest.
        format_version: u32,
        /// The lowest manifest format version the host last reported reading.
        min: u32,
        /// The highest manifest format version the host last reported reading.
        max: u32,
    },
    /// The placement is the host's operational log collector, which node
    /// operations do not update or remove.
    #[error(
        "this is the host's operational log collector; update it from Operational log collectors"
    )]
    SystemInstance {
        /// The host the refused placement is on.
        host: String,
    },
    /// The build does not declare the privilege profile the request needs.
    #[error("the build of {target} does not declare the privilege profile {profile}")]
    PrivilegeProfileNotDeclared {
        /// The package-id of the build.
        target: String,
        /// The privilege profile it does not declare.
        profile: String,
    },
    /// The host did not apply the new profile: the re-apply rolled back after
    /// its health gate, the host refused it before changing anything, or its
    /// single send never arrived.
    #[error("the host did not apply the new privilege profile; the Sensor keeps its previous unit")]
    ReapplyRolledBack {
        /// The operation that did not apply the profile.
        operation_id: OperationId,
    },
    /// `REview`'s maintenance gate is closed, so nothing was sent to the
    /// host. The same call may be made again once the gate opens.
    #[error("REview is under maintenance; nothing was sent")]
    UnderMaintenance,
    /// Any other failure, rendered as an ordinary GraphQL error.
    ///
    /// [`review_database::PortAllocationError::Database`] arrives here: it is
    /// not a bind-address conflict.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// What a target's configuration-template catalog holds, without any body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigTemplateCatalog {
    /// Whether an install requires a template.
    pub required: bool,
    /// The summaries in the catalog's declared order.
    pub templates: Vec<ConfigTemplateSummary>,
}

/// A named configuration template's metadata, without its body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigTemplateSummary {
    /// The template's catalog id.
    pub id: String,
    /// The template's localized name.
    pub name: LocalizedText,
    /// The template's localized description.
    pub description: LocalizedText,
}

/// Text in English and Korean.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalizedText {
    /// The English text.
    pub en: String,
    /// The Korean text.
    pub ko: String,
}

/// Installs, updates, removes and reads packages on a host through roxyd.
///
/// The surface is keyed on a **package-id**, not on an agent: it covers
/// agents, external services such as Giganto, and core components alike, all
/// driven through roxyd rather than through the installed thing dialling in to
/// `REview`. That is why it is its own trait rather than more methods on
/// [`AgentManager`].
///
/// No method of this crate resolves a [`BuildSelector`]: the implementer,
/// which owns the store index, does. A [`BuildSelector::Version`] resolves to
/// a release build of that version (see [`ServableBuild`]), never to a test
/// build; if the store holds two release builds of one version, because the
/// tag was moved and the package rebuilt, it resolves to the more recently
/// accepted one, and a version with no servable release build is refused as a
/// version the store does not serve is. A [`BuildSelector::Commit`] names one
/// build exactly, release or test, and is the only way to select a test
/// build.
///
/// # Build order
///
/// The builds of one package are ordered by a position `(L, kind,
/// acceptance)`, compared in that order:
///
/// - `L` is the build's version when it has the form `MAJOR.MINOR.PATCH`,
///   compared numerically field by field (so `0.30.1` is above `0.30.0` and
///   `0.10.0` above `0.9.0`). A test build whose label has another form (such
///   as a short commit) takes as `L` the highest version among the release
///   builds of the package that the store holds and accepted before it; with
///   none, it sorts below every build that has an `L`.
/// - `kind` places a release build below a test build of the same `L`.
/// - `acceptance` is the store's acceptance order, earlier below later.
///
/// So, for one package: release `L` < test builds labelled `L`, in
/// acceptance order < release `L+1`. A build is *newer* than another when its
/// position is higher. The *latest* build of a package is its servable
/// release build with the highest position; test builds are never latest, and
/// a store serving no release build of a package has no latest build of it.
///
/// Deciding which builds are release builds, ordering them and answering
/// [`update_target`](PackageDeployer::update_target) are the implementer's;
/// this crate carries the answers and does not re-check them.
#[async_trait]
pub trait PackageDeployer: Send + Sync {
    /// Installs `target` on `host` as a newly allocated instance, and returns
    /// how the apply ended paired with the operation's identity.
    ///
    /// `install` and [`update`](PackageDeployer::update) are separate methods
    /// because only this one allocates. It takes no `instance` — that is what
    /// it produces — and it is the only one carrying `bind_addrs`,
    /// `config_template` and `request_key`.
    ///
    /// `config_template` is the id of a configuration template in `target`'s
    /// catalog. `None` means no template. It is passed through unchanged and
    /// validated by the implementation.
    ///
    /// It takes **no** `bootstrap_material` parameter: the implementation
    /// mints the identity itself, because the mint needs the instance number
    /// this call allocates and the owed teardown must be armed before the
    /// mint, so no caller can produce the material in advance.
    ///
    /// `bind_addrs` is a `Vec` and never a map all the way to this boundary:
    /// the implementation refuses a duplicate listener key at its own
    /// boundary and can only refuse what reaches it, so folding the list into
    /// a map here would turn a refusal into a silent last-wins merge.
    ///
    /// `run_as_root` is whether the operator asked for the instance to run as
    /// root. For a build that declares privilege profiles the implementation
    /// sends `root` when it is set and `replay` when it is not; for a build
    /// that declares none it refuses it set.
    ///
    /// For `siro` and `flared`, the implementation reads the row's draft,
    /// checks it, and sends it with `secrets` as the install's managed config.
    /// The caller never passes draft text; other targets carry no secrets.
    ///
    /// # Errors
    ///
    /// Returns [`DeployError::PortAllocationConflict`] or
    /// [`DeployError::HostPortOccupied`] if a submitted address is already
    /// taken, [`DeployError::HostOccupancyUnavailable`] if the host could not
    /// be asked, [`DeployError::RequestKey`] if `request_key` is malformed or
    /// was reused for a different request, [`DeployError::CleanupPending`] if
    /// a teardown is still owed on the target,
    /// [`DeployError::BuildNotServable`] if the store will not serve the
    /// selected build, [`DeployError::ConfigTemplateRequired`] if a required
    /// template was omitted, [`DeployError::ConfigTemplateNotApplicable`] if
    /// the target takes no template, [`DeployError::UnknownConfigTemplate`]
    /// if the id is absent from the target's catalog,
    /// [`DeployError::ManifestFormatUnsupported`] if the target host's Host
    /// Agent cannot read the package's manifest format,
    /// [`DeployError::PrivilegeProfileNotDeclared`] if `run_as_root` is set on
    /// a build that declares no profiles or the build does not declare the
    /// profile this call selects (`root` or `replay`),
    /// [`DeployError::ManagedConfigUnsupported`] if the host lacks support,
    /// [`DeployError::ManagedConfigInvalid`] if the draft or secrets are invalid,
    /// [`DeployError::UnderMaintenance`] if `REview`'s maintenance gate is
    /// closed, and [`DeployError::Other`] for any other failure.
    // The public install contract keeps these independent arguments, as the
    // GraphQL mutation does; grouping them would change the implementer API.
    #[allow(clippy::too_many_arguments)]
    async fn install(
        &self,
        host: &str,
        target: &str,
        selector: BuildSelector,
        on_failure: FailurePolicy,
        bind_addrs: Option<Vec<BindAddrInput>>,
        config_template: Option<String>,
        request_key: &str,
        run_as_root: bool,
        secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(DeployOutcome, OperationId), DeployError>;

    /// Updates the build of an existing placement, and returns how the apply
    /// ended paired with the operation's identity.
    ///
    /// `instance` names the placement — `None` for a single-instance core
    /// component, `Some(n)` for one of a module's instances — because a host
    /// may run two instances of one module at once and `(host, target)` alone
    /// is ambiguous.
    ///
    /// For `siro` and `flared`, the implementation reads the row's draft,
    /// checks it, and sends it with `secrets` as the install's managed config.
    /// The caller never passes draft text; other targets carry no secrets.
    ///
    /// # Errors
    ///
    /// Returns [`DeployError::CleanupPending`] if a teardown is still owed on
    /// the target, [`DeployError::BuildNotServable`] if the store will not
    /// serve the selected build, [`DeployError::ManifestFormatUnsupported`]
    /// if the target host's Host Agent cannot read the package's manifest
    /// format, [`DeployError::SystemInstance`] if `(host, target, instance)`
    /// is the host's system log collector, which is updated through
    /// [`update_system_log_collector`](PackageDeployer::update_system_log_collector)
    /// instead, [`DeployError::ManagedConfigUnsupported`] if the host lacks support,
    /// [`DeployError::ManagedConfigInvalid`] if the draft or secrets are invalid,
    /// [`DeployError::UnderMaintenance`] if `REview`'s maintenance
    /// gate is closed, and [`DeployError::Other`] for any other failure. It
    /// allocates nothing, so it produces no bind-address or request-key
    /// variant.
    async fn update(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
        selector: BuildSelector,
        on_failure: FailurePolicy,
        secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(DeployOutcome, OperationId), DeployError>;

    /// Applies the saved managed configuration and secret files to an instance.
    ///
    /// A repeat with the same `request_key` answers the first call's result.
    /// `secrets_only` sends no draft text. The implementation answers
    /// `Unchanged` without sending when the draft digest equals the recorded
    /// one and no secrets are carried.
    ///
    /// # Errors
    ///
    /// Returns a deployment error if the request cannot be completed, including
    /// a reused request key with different arguments or a maintenance gate.
    async fn apply_managed_config(
        &self,
        host: &str,
        target: &str,
        instance: u32,
        secrets: Vec<review_protocol::types::node::ManagedSecret>,
        secrets_only: bool,
        request_key: &str,
    ) -> Result<ManagedConfigApplyOutcome, DeployError>;

    /// Re-applies the build installed at `(host, target, instance)` with the
    /// privilege profile `profile`, as an update to the same build with
    /// `ROLLBACK` on failure, and returns as
    /// [`update`](PackageDeployer::update) does: [`DeployOutcome::Applied`]
    /// when the re-apply finished, [`DeployOutcome::Accepted`] when review
    /// could not settle its outcome before answering. The outcome is then read
    /// from the operation later, and `Agent.privilegeProfile` shows it once
    /// review records it.
    ///
    /// # Errors
    ///
    /// Returns [`DeployError::BuildNotServable`] if the installed build is
    /// withdrawn or otherwise not served,
    /// [`DeployError::PrivilegeProfileNotDeclared`] if the build does not
    /// declare `profile`, [`DeployError::ReapplyRolledBack`] if the host did
    /// not apply the new profile and the Sensor keeps its previous unit,
    /// because the re-apply rolled back after its health gate, the host
    /// refused it before changing anything, or its single send never arrived,
    /// [`DeployError::CleanupPending`] if a teardown is still owed on the
    /// target, [`DeployError::ManifestFormatUnsupported`] if the target host's
    /// Host Agent cannot read the package's manifest format,
    /// [`DeployError::UnderMaintenance`] if `REview`'s maintenance gate is
    /// closed, and [`DeployError::Other`] for any other failure.
    async fn reapply(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
        profile: String,
    ) -> Result<(DeployOutcome, OperationId), DeployError>;

    /// Removes an existing placement and returns the operation's identity.
    ///
    /// It returns the id rather than `()` because it has no disposition to
    /// pair one with.
    ///
    /// # Errors
    ///
    /// Returns [`DeployError::CleanupPending`] if a teardown is already owed
    /// on the target, [`DeployError::SystemInstance`] if
    /// `(host, target, instance)` is the host's system log collector, which a
    /// node operation never removes, [`DeployError::UnderMaintenance`] if
    /// `REview`'s maintenance gate is closed, and [`DeployError::Other`] for
    /// any other failure.
    async fn remove(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<OperationId, DeployError>;

    /// Gives up the placement `(host, target, instance)` of customer
    /// `customer_id`'s deletion, without reaching the host.
    ///
    /// It drops the row, deregisters the module's identity and frees the
    /// instance number. A customer deletion calls it for a host a System
    /// Administrator gave up, which may never return. A repeated call only
    /// finishes the work an earlier one began.
    ///
    /// # Errors
    ///
    /// Returns [`DeployError::UnderMaintenance`] if `REview`'s maintenance
    /// gate is closed, and [`DeployError::Other`] for any other failure. The
    /// default implementation always returns [`DeployError::Other`].
    async fn give_up_removal(
        &self,
        _customer_id: u32,
        _host: &str,
        _target: &str,
        _instance: u32,
    ) -> Result<(), DeployError> {
        Err(DeployError::Other(anyhow!("Not supported")))
    }

    /// Recommends an address for each listener `target` binds on `host`.
    ///
    /// It takes no `instance` — the instance being recommended for does not
    /// exist yet — and it holds nothing: a hold at read time would strand
    /// addresses behind abandoned screens.
    ///
    /// # Errors
    ///
    /// Returns [`DeployError::PortAllocationConflict`] or
    /// [`DeployError::HostPortOccupied`] if no free address could be offered
    /// for a listener, [`DeployError::HostOccupancyUnavailable`] if the host's
    /// occupancy could not be read, and [`DeployError::Other`] for any other
    /// failure.
    async fn recommend_bind_addrs(
        &self,
        host: &str,
        target: &str,
    ) -> Result<Vec<ListenerBinding>, DeployError>;

    /// Returns the build of `target` an update of `installed` would offer, or
    /// the latest build of `target` when nothing is installed.
    ///
    /// With `installed` `None`, it is the latest build (the servable release
    /// build with the highest position in the [build order]), or `None` when
    /// the store serves no release build of `target`.
    ///
    /// With `installed` `Some(build)`, it is the build an update of `build`
    /// would offer, or `None` when there is none:
    ///
    /// - For a release build the store serves, only a newer release build
    ///   counts: the answer is the latest build when it is newer than
    ///   `build`. A test build of the same version is therefore not an update
    ///   of the release build.
    /// - Otherwise any newer build counts, release or test: the answer is the
    ///   newest servable build when it is newer than `build`. That covers a
    ///   test build, and an installed build the store holds but does not
    ///   serve (withdrawn, or failed verification), which counts as a test
    ///   build positioned by its label — so a withdrawn release build is a
    ///   test build here. It also covers a build the store does not index at
    ///   all (never uploaded to this store, or pruned): it has no acceptance,
    ///   its `L` is its label when that has the `MAJOR.MINOR.PATCH` form, and
    ///   otherwise it has none, so every servable build is newer than it.
    ///   Among builds of the same `L` and kind it sorts below every build the
    ///   store indexes.
    ///
    /// It is never `build` itself and never an older build: a downgrade can
    /// be selected but is never reported as an update.
    ///
    /// It is keyed on the package-id and the installed build only, because
    /// package identity is host-agnostic and the store index is per
    /// component; a caller asks once per `(target, installed)` and reuses the
    /// answer across the rows that run that build.
    ///
    /// # Errors
    ///
    /// Returns an error if the build store could not be read, or if any build
    /// of `target` is still pending verification, as for
    /// [`servable_builds`](PackageDeployer::servable_builds).
    ///
    /// [build order]: PackageDeployer#build-order
    async fn update_target(
        &self,
        target: &str,
        installed: Option<&BuildId>,
    ) -> Result<Option<BuildId>, anyhow::Error>;

    /// Returns every build of `target` the store serves, release and test
    /// alike, newest first in the [build order].
    ///
    /// The list holds every build the store would resolve for `target`
    /// through a [`BuildSelector`], and no other: what is unverified,
    /// withdrawn or changed since verification is absent. It is ordered by
    /// position `(L, kind, acceptance)`, highest first: a build's `L` is its
    /// `MAJOR.MINOR.PATCH` version, or for a test build labelled otherwise the
    /// highest release version accepted before it; a test build sits above
    /// a release build of the same `L`; and a later acceptance sits above
    /// an earlier one. Each `(version, commit)` pair is its own entry: two
    /// commits of one version are two entries.
    ///
    /// The first entry overall is the newest build, and the first entry with
    /// [`release`](ServableBuild::release) set is the latest build, the one
    /// [`update_target`](PackageDeployer::update_target) returns when nothing
    /// is installed.
    ///
    /// It is keyed on the package-id alone, because the store is
    /// host-agnostic.
    ///
    /// An empty list means the store holds no servable build of `target`, and
    /// nothing else: an implementation must never answer an empty list for a
    /// read it could not complete.
    ///
    /// # Errors
    ///
    /// Returns an error if the build store could not be read, or if any build
    /// of `target` is still pending verification.
    ///
    /// [build order]: PackageDeployer#build-order
    async fn servable_builds(&self, target: &str) -> Result<Vec<ServableBuild>, anyhow::Error>;

    /// Returns the configuration-template catalog for `target`.
    ///
    /// It is keyed on the package-id alone: the catalog is host-agnostic, as
    /// the store is for [`servable_builds`](PackageDeployer::servable_builds).
    /// One call answers both `required` and the list from one catalog read.
    /// `templates` is in the catalog's declared order and is empty for a
    /// component that has none or a required component whose catalog is still
    /// empty. It never carries a template's body. An implementation must
    /// never answer an empty list for a read it could not complete.
    ///
    /// # Errors
    ///
    /// Returns an error if the catalog could not be read.
    async fn config_templates(&self, target: &str) -> Result<ConfigTemplateCatalog, anyhow::Error>;

    /// Returns whether the trust generation active when it is called
    /// withdraws `build` of package `target`.
    ///
    /// `Ok(false)` means that generation does not withdraw the build, and
    /// nothing else: an implementation must never answer `Ok(false)` for a
    /// read it could not complete. A build absent from
    /// [`servable_builds`](PackageDeployer::servable_builds) is not thereby
    /// withdrawn — that list also omits unverified and changed builds — so a
    /// caller asks this method rather than deriving the answer from it.
    ///
    /// It is keyed on the package-id and the build alone and takes no host or
    /// instance, because a withdrawal names a build, not a placement. A caller
    /// asks at most once per `(package-id, build)` per request and reuses the
    /// answer across every row carrying that build, and caches nothing beyond
    /// the request, so that the answer reflects a generation activated a
    /// moment earlier.
    ///
    /// # Errors
    ///
    /// Returns an error if the active trust generation could not be read,
    /// including when no trust tree is present.
    async fn is_build_withdrawn(
        &self,
        target: &str,
        build: &BuildId,
    ) -> Result<bool, anyhow::Error>;

    /// Returns the install and lifecycle state the host reports for one
    /// placement.
    ///
    /// # Errors
    ///
    /// Returns an error if the host could not be reached or answered
    /// unintelligibly.
    async fn package_status(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<PackageState, anyhow::Error>;

    /// Returns the build installed for one placement, or `None` if the host
    /// reports none.
    ///
    /// The `Option` is the point. `None` is an ordinary answer, not a failure:
    /// the identity comes from [`PackageState`], whose `version` and `commit`
    /// are non-optional strings beside a lifecycle that includes
    /// `NotInstalled`, so the wire cannot express "nothing installed" in those
    /// two fields. A method returning a bare [`BuildId`] would leave an
    /// implementation two bad choices — invent an identity out of whatever the
    /// agent put in those strings, or fail a read that did not fail — so the
    /// mapping sits at the seam that owns it.
    ///
    /// A caller must never substitute `""` or `"unknown"` for the absent
    /// identity. An empty version or commit is a value the rest of the system
    /// is required to refuse, and a placeholder is that value arriving where
    /// nothing will refuse it.
    ///
    /// # Errors
    ///
    /// Returns an error if the host could not be reached or answered
    /// unintelligibly. A host that answers "nothing installed" is `Ok(None)`.
    async fn read_version(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<Option<BuildId>, anyhow::Error>;

    /// Returns every system log collector, in host order.
    ///
    /// A system log collector is the `reproduce` instance `REview` installs
    /// on each host with a connected Host Agent to send Clumit Security's own
    /// logs to a Data Store. It belongs to the host, not to a node or a
    /// customer.
    ///
    /// # Errors
    ///
    /// Returns an error if the collectors could not be read. The default
    /// implementation always returns an error, for an embedding application
    /// without system log collectors.
    async fn system_log_collectors(&self) -> Result<Vec<SystemLogCollectorState>, anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Stores `server_name` as the Data Store of `host`'s system log
    /// collector and asks for the host's reconcile, which renders and pushes
    /// its configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if `host` has no system log collector, if
    /// `server_name` is not an installed Data Store, or if the choice could
    /// not be stored. The default implementation always returns an error.
    async fn set_system_log_collector_data_store(
        &self,
        _host: &str,
        _server_name: &str,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow!("Not supported"))
    }

    /// Updates the build of `host`'s system log collector, as
    /// [`update`](PackageDeployer::update) does for a module instance, and
    /// returns how the apply ended paired with the operation's identity.
    ///
    /// # Errors
    ///
    /// Returns [`DeployError::CleanupPending`] if a teardown is still owed on
    /// the target, [`DeployError::BuildNotServable`] if the store will not
    /// serve the selected build, [`DeployError::ManifestFormatUnsupported`]
    /// if the host's Host Agent cannot read the package's manifest format,
    /// [`DeployError::UnderMaintenance`] if `REview`'s maintenance gate is
    /// closed, and [`DeployError::Other`] for any other failure, including a host
    /// with no system log collector or one whose collector has no instance.
    /// It never returns [`DeployError::SystemInstance`]. The default
    /// implementation always returns [`DeployError::Other`].
    async fn update_system_log_collector(
        &self,
        _host: &str,
        _selector: BuildSelector,
        _on_failure: FailurePolicy,
    ) -> Result<(DeployOutcome, OperationId), DeployError> {
        Err(DeployError::Other(anyhow!("Not supported")))
    }

    /// Enrolls a service identity with the registrar and returns the material
    /// a first install needs.
    ///
    /// `service_name` is the component's plain keyword, never a composed
    /// `<target>-<host>` string. There is neither a registration spec nor an
    /// idempotency key, because the caller holds neither the signed package
    /// nor the ledger.
    ///
    /// # Errors
    ///
    /// Returns an error if the registrar refused the enrollment or could not
    /// be reached.
    async fn register(
        &self,
        service_name: &str,
        host: &str,
        instance: Option<u32>,
        mode: DeliveryMode,
    ) -> Result<BootstrapMaterial, anyhow::Error>;

    /// Withdraws a service identity from the registrar.
    ///
    /// # Errors
    ///
    /// Returns an error if the registrar refused the withdrawal or could not
    /// be reached.
    async fn deregister(
        &self,
        service_name: &str,
        host: &str,
        instance: Option<u32>,
    ) -> Result<(), anyhow::Error>;
}

/// A request body on its way to a store receiver, chunk by chunk.
///
/// It is boxed and pinned rather than generic because it crosses a trait
/// boundary into [`aicers/review`], which implements the receiver and cannot
/// name this crate's adapter type.
///
/// The stream is the whole cancellation protocol. It yields at most one
/// [`Err`] item and then ends, and that item is the only signal a receiver
/// gets that the upload must be thrown away — there is deliberately no
/// `cancel`, `abort` or `discard` method to forget on the one path where bytes
/// are already on disk.
///
/// [`aicers/review`]: https://github.com/aicers/review
pub type IngressStream = Pin<Box<dyn Stream<Item = Result<Bytes, IngressStreamError>> + Send>>;

/// Why an [`IngressStream`] ended early.
///
/// Both variants mean the same thing to a receiver — discard what has been
/// written and commit nothing — and differ only in what the caller reports to
/// the client.
#[derive(Debug, thiserror::Error)]
pub enum IngressStreamError {
    /// The body reached the route's configured maximum and was cut off there.
    ///
    /// The cap is inclusive: a body of exactly `limit` bytes streams through
    /// intact, and the first byte past it produces this.
    #[error("body exceeded the configured maximum of {limit} bytes")]
    TooLarge {
        /// The maximum, in bytes, that the body exceeded.
        limit: u64,
    },
    /// The body could not be read to its end — most often a client that
    /// disappeared mid-upload.
    #[error("reading the request body failed: {0}")]
    Transport(String),
}

/// Why a signed package could not be taken into the store.
///
/// No variant carries a free-form `String`, and that is deliberate. The body
/// of a rejected upload is attacker-supplied, and a message payload would be a
/// channel through which an implementation — which lives in [`aicers/review`],
/// outside this crate's reach — could put parser context, a key id or an
/// excerpt of the submitted bytes into a message the upload route renders
/// straight into an HTTP response. A variant with nowhere to put the text is
/// enforceable by the compiler where a rule saying "do not do that" is not.
///
/// [`PackageNotPermitted`](PackageIngestError::PackageNotPermitted) is the one
/// structured payload, and its `String` is **not** trusted on arrival: the
/// route looks it up in this crate's own package-id lists and renders the
/// `&'static str` it found there, never the value it received.
///
/// [`aicers/review`]: https://github.com/aicers/review
#[derive(Debug, thiserror::Error)]
pub enum PackageIngestError {
    /// The package's signature did not verify.
    #[error("package signature is invalid")]
    SignatureInvalid,
    /// The manifest is incomplete, or does not describe the payload that came
    /// with it.
    #[error("package manifest is incomplete or does not match the payload")]
    ManifestIncomplete,
    /// The verified package-id was not among the ones the caller permitted.
    #[error("uploading {package_id} is not permitted for this role")]
    PackageNotPermitted {
        /// The package-id the verified manifest declared.
        ///
        /// It is read from a manifest the caller never sees, so a caller
        /// treats it as untrusted right up to the point it is rendered.
        package_id: String,
    },
    /// The stream ended with [`IngressStreamError::TooLarge`].
    #[error("upload exceeded the configured maximum")]
    TooLarge,
    /// The stream ended with [`IngressStreamError::Transport`].
    #[error("reading the upload failed")]
    Transport,
    /// The store could not be written.
    #[error("the package store is unavailable")]
    Unavailable,
}

/// What one upload was accepted into the store as.
///
/// It pairs the package-id the receiver read out of the manifest it verified
/// with the build identity that manifest declared, and is the shape the upload
/// route's `200` body is rendered from.
///
/// The package-id sits here rather than on [`BuildId`] because this is the one
/// place it is learned rather than supplied. `BuildId`'s other uses are keyed
/// on a package-id the caller already passed as an argument, so a field there
/// would repeat that argument on every one of them and could disagree with it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedPackage {
    /// The canonical package-id the verified manifest declared.
    pub package_id: String,
    /// The version and commit that manifest declared.
    pub build: BuildId,
}

/// Takes signed packages into the build store.
///
/// It is a separate trait from the trust-plane manager rather than another
/// method on one: the separation is what makes "a trust generation never
/// reaches the package store" checkable rather than conventional.
#[async_trait]
pub trait PackageStoreReceiver: Send + Sync {
    /// Streams a signed package into the store and returns the package-id and
    /// build identity it was accepted as.
    ///
    /// The implementation verifies the signature, the hashes and the manifest,
    /// reads the package-id out of the manifest it verified, and commits only
    /// if that id is in `permitted_package_ids`. The permitted set travels
    /// **with** the upload precisely so that the check gates the commit: the
    /// class is known only once the signature verifies, and by the time this
    /// call returns the store has already been written or left alone, so a
    /// caller checking afterwards would be deciding after the fact.
    ///
    /// `body` yields at most one [`Err`] item and then ends, and that item is
    /// the only discard signal there is. On seeing one the implementation
    /// **must** discard whatever it has written under `pending/`, must not
    /// rename anything into `accepted/`, must not touch `index.json` or
    /// `latest_build`, and must return
    /// [`PackageIngestError::TooLarge`] for [`IngressStreamError::TooLarge`]
    /// or [`PackageIngestError::Transport`] for
    /// [`IngressStreamError::Transport`]. That mapping is not decoration: the
    /// upload route turns `TooLarge` into `413` and `Transport` into `400`, so
    /// a cap-truncated stream reported as `Transport` tells the client its
    /// package was malformed when it was merely too big.
    ///
    /// # Errors
    ///
    /// Returns an error if the signature or manifest does not verify, if the
    /// verified package-id is not in `permitted_package_ids`, if the stream
    /// yields an error item, or if the store cannot be written.
    async fn accept_package(
        &self,
        permitted_package_ids: &[&str],
        body: IngressStream,
    ) -> Result<AcceptedPackage, PackageIngestError>;
}

/// What the trust manager activated from a submitted generation.
pub struct TrustActivation {
    /// The release-ops-allocated sequence number from the signed generation.
    ///
    /// This is a `u64` because `aicers/bootler`
    /// `docs/rfcs/0004-module-packaging-and-core-extraction.md` section 5
    /// defines the trust-set epoch as one monotonic release-ops sequence.
    pub epoch: u64,
}

/// Why a release-signing trust-set generation was not activated.
///
/// No variant carries free text. The manager parses the highest-privilege
/// payload in the system, and leaving nowhere for parser context, a key id or
/// submitted bytes to be stored prevents that material from reaching this
/// crate's HTTP response or audit record. The epoch conflict is the sole
/// structured exception: its two bounded scalars are the operator-facing
/// reason that conflict differs from a malformed document.
#[derive(Debug, thiserror::Error)]
pub enum TrustIngestError {
    /// The generation's signature did not verify.
    #[error("trust generation signature is invalid")]
    SignatureInvalid,
    /// The generation's structure is malformed.
    #[error("trust generation is malformed")]
    Malformed,
    /// The submitted generation is not newer than the active generation.
    #[error("trust generation epoch {submitted} is not newer than the active epoch {active}")]
    EpochNotNewer {
        /// The release-ops-allocated sequence number that was submitted.
        submitted: u64,
        /// The release-ops-allocated sequence number that is active.
        active: u64,
    },
    /// The stream ended with [`IngressStreamError::TooLarge`].
    #[error("trust generation exceeded the configured maximum")]
    TooLarge,
    /// The stream ended with [`IngressStreamError::Transport`].
    #[error("reading the trust generation failed")]
    Transport,
    /// The trust manager could not accept a generation.
    #[error("the trust manager is unavailable")]
    Unavailable,
}

/// Verifies and activates release-signing trust-set generations.
///
/// This is separate from [`PackageStoreReceiver`]. That separation makes it
/// impossible for the trust ingress route to hand a generation to the module
/// store accidentally.
#[async_trait]
pub trait TrustManager: Send + Sync {
    /// Streams a signed release-signing trust-set generation to review, which
    /// verifies it, checks its epoch is strictly greater than the active one,
    /// and activates it.
    ///
    /// On an `Err` item from `body`, the implementation must activate nothing
    /// and leave the active generation in place, and must map that item
    /// faithfully: [`IngressStreamError::TooLarge`] becomes
    /// [`TrustIngestError::TooLarge`], and a transport failure becomes
    /// [`TrustIngestError::Transport`]. The two are not interchangeable — a
    /// cap-tripped stream reported as `Transport` reaches the client as `400`
    /// where the route owes it `413`, and once the stream has been handed over
    /// this crate has no way to tell the two apart.
    ///
    /// # Errors
    ///
    /// Returns an error if the generation's signature or structure does not
    /// verify, if its epoch is not strictly greater than the active epoch, if
    /// the stream yields an error item, or if the trust manager is unavailable.
    async fn accept_generation(
        &self,
        body: IngressStream,
    ) -> Result<TrustActivation, TrustIngestError>;
}

/// Brings a new host under management.
///
/// Onboarding installs nothing, so no [`PackageDeployer`] method represents
/// it. It is still a long-running host-scoped operation an operator starts and
/// then watches, so it yields an operation id like the rest.
#[async_trait]
pub trait HostOnboarder: Send + Sync {
    /// Returns the build every connected roxyd reports running, one entry per
    /// host that answered, sorted by host.
    ///
    /// A host that did not answer, or that reports no roxyd build, is left
    /// out. The list is a snapshot at read time, offered as copy candidates;
    /// it is not a set [`onboard_host`](Self::onboard_host) checks against.
    /// The implementor reads the hosts; it chooses nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the hosts could not be enumerated.
    async fn running_roxyd_builds(&self) -> Result<Vec<RunningRoxydBuild>, anyhow::Error>;

    /// Starts onboarding `host` with the roxyd `build` and returns the ticket
    /// an operator pastes on it, paired with the operation's identity.
    ///
    /// `build` is the roxyd build the operator confirmed for the host,
    /// normally one [`running_roxyd_builds`](Self::running_roxyd_builds)
    /// reported. The implementor re-verifies that exact build in its store,
    /// never substitutes another and never chooses one. It does not require a
    /// host to be running the build at issuance; the operator's
    /// `sha256sum -c` against the ticket's `binary_sha256` is what binds the
    /// copied bytes to it.
    ///
    /// # Errors
    ///
    /// Returns an error if the build cannot be served, if the ticket could
    /// not be minted or if the operation could not be recorded.
    async fn onboard_host(
        &self,
        host: &str,
        build: &BuildId,
    ) -> Result<(HostOnboardingTicket, OperationId), anyhow::Error>;
}

/// Why `REview` refused an active list update.
///
/// Each reason crosses GraphQL as the `extensions.code` its
/// [`code`](Self::code) names.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ActiveListRefusalReason {
    /// The update is a diff whose base version is not `REview`'s current one.
    VersionMismatch,
    /// The update's version is not greater than `REview`'s current one.
    VersionNotAdvanced,
    /// An entry of the update carries a reason `REview` does not know.
    UnknownReason,
    /// The update names one endpoint more than once.
    RepeatedEndpoint,
    /// Two endpoints of the update carry one SPKI hash.
    DuplicateSpki,
    /// A refusal reason `REview` does not recognise.
    Unknown,
}

impl ActiveListRefusalReason {
    /// Returns the upper snake case code of the reason.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::VersionMismatch => "VERSION_MISMATCH",
            Self::VersionNotAdvanced => "VERSION_NOT_ADVANCED",
            Self::UnknownReason => "UNKNOWN_REASON",
            Self::RepeatedEndpoint => "REPEATED_ENDPOINT",
            Self::DuplicateSpki => "DUPLICATE_SPKI",
            Self::Unknown => "UNKNOWN",
        }
    }
}

impl fmt::Display for ActiveListRefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// A refusal code `REview` gives in its own words, such as a document result
/// name (`EPOCH_MISMATCH`, `BAD_SIGNATURE`, `UNKNOWN_KID`).
///
/// It is upper snake case by construction — ASCII capital letters and digits
/// in words joined by single underscores, starting with a letter — because it
/// crosses GraphQL as an `extensions.code` and as a document's `reason`
/// unchanged.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct EndpointRefusalCode(String);

impl EndpointRefusalCode {
    /// Creates a refusal code from its upper snake case text.
    ///
    /// # Errors
    ///
    /// Returns an error if `code` is not upper snake case.
    pub fn new(code: impl Into<String>) -> Result<Self, InvalidEndpointRefusalCode> {
        let code = code.into();
        let starts_with_letter = code.chars().next().is_some_and(|c| c.is_ascii_uppercase());
        let words_are_valid = code.split('_').all(|word| {
            !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        });
        if starts_with_letter && words_are_valid {
            Ok(Self(code))
        } else {
            Err(InvalidEndpointRefusalCode(code))
        }
    }

    /// Returns the code's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EndpointRefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The text given to [`EndpointRefusalCode::new`] that is not upper snake
/// case.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{0:?} is not an upper snake case refusal code")]
pub struct InvalidEndpointRefusalCode(pub String);

/// A refusal of an [`EndpointManager`] call that is not about the active
/// list.
///
/// It is both what refuses a whole call, inside
/// [`EndpointManagerError::Refused`], and what refuses one document of
/// [`EndpointManager::put_documents`], inside
/// [`EndpointDocumentOutcome::Refused`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EndpointRefusal {
    /// The customer has a data deletion job with a result that is not
    /// `Succeeded`.
    #[error("the data deletion of customer {customer_id} is unfinished")]
    CustomerDeletionInProgress {
        /// The customer the refused request is of.
        customer_id: u32,
    },
    /// The customer has a data deletion job whose every result is
    /// `Succeeded`.
    #[error("the data of customer {customer_id} was already deleted")]
    CustomerDataAlreadyDeleted {
        /// The customer the refused request is of.
        customer_id: u32,
    },
    /// The customer's endpoint trust state cannot be read.
    #[error("the endpoint trust state of customer {customer_id} cannot be read")]
    TrustUnreadable {
        /// The customer whose trust state cannot be read.
        customer_id: u32,
    },
    /// `REview` refused the request with a code of its own.
    #[error("refused by REview: {0}")]
    Code(EndpointRefusalCode),
}

/// Why an [`EndpointManager`] call failed.
#[derive(Debug, thiserror::Error)]
pub enum EndpointManagerError {
    /// `REview` refused the active list update.
    #[error("the active list update was refused: {reason}")]
    ActiveListRefused {
        /// Why it was refused.
        reason: ActiveListRefusalReason,
        /// `REview`'s current active list version; none when it has none.
        current_version: Option<u64>,
    },
    /// The call was refused for a reason that is not about the active list.
    #[error(transparent)]
    Refused(#[from] EndpointRefusal),
    /// This `REview` does not support Clumit Endpoint.
    #[error("this REview does not support Clumit Endpoint")]
    NotSupported,
    /// Neither shell call found a session-table entry for the session id.
    #[error("the shell session is unknown")]
    ShellSessionUnknown,
    /// Sending frames failed because the session's endpoint control connection is gone.
    #[error("the shell endpoint is offline")]
    ShellEndpointOffline,
    /// A stream item or send exceeded the relay buffer; the session relay is over.
    #[error("the shell relay overflowed")]
    ShellRelayOverflow,
    /// The endpoint rule pack a selection gives exceeds
    /// [`MAX_ENDPOINT_RULE_PACK_RULES`] rules or
    /// [`MAX_ENDPOINT_RULE_PACK_BYTES`] bytes.
    #[error("the endpoint rule pack exceeds its rule count or size limit")]
    RulePackTooLarge,
    /// Any other failure. A typed refusal of `review-database` is rendered as
    /// an ordinary GraphQL error with its message; any other error is written
    /// to the log with its whole chain, and the caller gets a fixed text that
    /// holds no part of it.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<SentaEndpointError> for EndpointManagerError {
    /// Converts a refusal for a customer with a data deletion job into the
    /// deletion refusal its state names, and every other error into
    /// [`Other`](Self::Other).
    fn from(error: SentaEndpointError) -> Self {
        match error {
            SentaEndpointError::CustomerDeletion { customer_id, state } => match state {
                SentaEndpointDeletionState::InProgress => {
                    EndpointRefusal::CustomerDeletionInProgress { customer_id }.into()
                }
                SentaEndpointDeletionState::AlreadyDeleted => {
                    EndpointRefusal::CustomerDataAlreadyDeleted { customer_id }.into()
                }
            },
            // A later review-database release may add variants; none of them
            // is a refusal this crate renders with a code of its own.
            other => Self::Other(anyhow::Error::new(other)),
        }
    }
}

/// What became of one document of [`EndpointManager::put_documents`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointDocumentOutcome {
    /// The document was accepted.
    Accepted,
    /// The document was refused.
    Refused(EndpointRefusal),
}

/// The key of a Clumit Endpoint enrollment attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct EndpointEnrollmentAttemptKey {
    /// The SHA-256 hash of the enrolling endpoint's SPKI.
    pub spki_hash: [u8; 32],
    /// The attempt's id.
    pub attempt_id: Uuid,
}

/// How a Clumit Endpoint enrollment attempt is resolved.
///
/// The JWS and the reason tags are passed through unparsed: `REview` verifies
/// the JWS, and a reason tag is one of senta-protocol's snake case tags
/// (`awaiting_approval`, `license_pending`, `denied`, `bad_token`, …), which
/// this crate does not check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointEnrollmentResolution {
    /// Approves the attempt with the enrollment-result JWS.
    Approve(String),
    /// Leaves the attempt pending, with the reason tag.
    Pending(String),
    /// Rejects the attempt, with the reason tag.
    Reject(String),
}

/// One opaque event of a remote shell session, in relay order.
#[derive(Clone, Eq, PartialEq)]
pub enum EndpointShellEvent {
    /// The `open_shell` command's result.
    OpenResult {
        /// The command id.
        command_id: Uuid,
        /// The result bytes as stored in the command row.
        result: Vec<u8>,
    },
    /// A batch of `s2c` `shell_data` CBOR bodies, without envelopes or length prefixes.
    Frames(Vec<Vec<u8>>),
    /// The session closed.
    Closed {
        /// The unauthenticated outer reason.
        reason: String,
        /// The close statement JWS, as received.
        statement: String,
    },
}

// Shell payloads must never reach diagnostics through Debug.
impl fmt::Debug for EndpointShellEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenResult { command_id, .. } => f
                .debug_struct("OpenResult")
                .field("command_id", command_id)
                .finish_non_exhaustive(),
            Self::Frames(_) => f.write_str("Frames(<redacted>)"),
            Self::Closed { .. } => f.write_str("Closed(<redacted>)"),
        }
    }
}

/// A session's ordered relay events, ending when `REview` ends the stream.
pub type EndpointShellEvents =
    futures::stream::BoxStream<'static, Result<EndpointShellEvent, EndpointManagerError>>;

/// The most rules an endpoint rule pack may hold.
pub const MAX_ENDPOINT_RULE_PACK_RULES: u64 = 4_000;

/// The most bytes an endpoint rule pack may take: 8 MiB.
pub const MAX_ENDPOINT_RULE_PACK_BYTES: u64 = 8 * 1024 * 1024;

/// The severity of an endpoint rule, in ascending order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EndpointRuleSeverity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl EndpointRuleSeverity {
    /// Returns the severity a rule's stored severity text names, or `None`
    /// for a text outside `informational`, `low`, `medium`, `high` and
    /// `critical`, which is below every threshold.
    #[must_use]
    pub fn from_rule_severity(severity: &str) -> Option<Self> {
        match severity {
            "informational" => Some(Self::Informational),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// An endpoint rule, by its Sigma source and its rule id in that source.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct EndpointRuleKey {
    /// The rule's source.
    pub source: review_protocol::types::SignatureSource,
    /// The rule's id; never empty.
    pub rule_id: String,
}

/// A customer's selection of the endpoint rules its pack holds.
///
/// Every source in it is `SigmaHq` or `SigmaHqEmerging`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointRuleSelection {
    /// The sources whose rules at or above `severity_threshold` are kept.
    pub sources: Vec<review_protocol::types::SignatureSource>,
    /// The lowest severity a rule of `sources` is kept at.
    pub severity_threshold: EndpointRuleSeverity,
    /// Rules kept whatever their source and severity.
    pub included_rules: Vec<EndpointRuleKey>,
    /// Rules never kept; an exclusion wins over an inclusion.
    pub excluded_rules: Vec<EndpointRuleKey>,
}

/// An endpoint rule pack `REview` built and stored for a customer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointRulePack {
    /// The SHA-256 of the pack bytes.
    pub pack_sha256: [u8; 32],
    /// The length of the pack bytes.
    pub size: u64,
    /// The number of rules in the pack.
    pub rule_count: u64,
    /// The applied source versions the pack was built from.
    pub sources: Vec<review_database::EndpointPackSource>,
    /// The signature push revision of the snapshot the pack was built from,
    /// the document's `hog_revision`.
    pub signature_revision: u64,
    /// The endpoint target revision of the snapshot the pack was built
    /// from.
    pub endpoint_revision: u64,
}

/// Changes `REview`'s Clumit Endpoint (`senta`) state.
///
/// `REview` verifies every document, key and list update with senta-protocol;
/// this crate does not depend on it and passes them through as text or
/// bytes.
#[async_trait]
pub trait EndpointManager: Send + Sync {
    /// Registers a customer for Clumit Endpoint with its trust anchor: the
    /// customer endpoint id, the customer key name, the install the customer
    /// belongs to and the first keyset JWS.
    ///
    /// # Errors
    ///
    /// Returns an error if `REview` refuses the registration, does not support
    /// Clumit Endpoint, or fails to register it.
    async fn register_customer(
        &self,
        customer_id: u32,
        customer_endpoint_id: Uuid,
        key_name: &str,
        install_id: &str,
        keyset: &str,
    ) -> Result<(), EndpointManagerError>;

    /// Registers an install with its first recovery public key, a JWK as JSON
    /// text, and that key's version.
    ///
    /// # Errors
    ///
    /// Returns an error if `REview` refuses the registration, does not support
    /// Clumit Endpoint, or fails to register it.
    async fn register_install(
        &self,
        install_id: &str,
        recovery_key: &str,
        version: u64,
    ) -> Result<(), EndpointManagerError>;

    /// Applies an active list update, the CBOR bytes of senta-protocol's
    /// `ListUpdate::encode`, and returns the version `REview` applied.
    ///
    /// A full list and a diff are told apart inside the update.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointManagerError::ActiveListRefused`] if `REview` refuses
    /// the update, or another error if it does not support Clumit Endpoint or
    /// fails to apply it.
    async fn set_active_list(&self, update: Vec<u8>) -> Result<u64, EndpointManagerError>;

    /// Puts signed documents, and returns one outcome per document, in the
    /// order of `documents`.
    ///
    /// A refused document refuses neither the call nor another document.
    ///
    /// # Errors
    ///
    /// Returns an error of the whole call only if `REview` does not support
    /// Clumit Endpoint or fails internally; a refusal of one document is its
    /// outcome, not an error.
    async fn put_documents(
        &self,
        documents: Vec<String>,
    ) -> Result<Vec<EndpointDocumentOutcome>, EndpointManagerError>;

    /// Resolves an enrollment attempt.
    ///
    /// # Errors
    ///
    /// Returns an error if `REview` refuses the resolution, does not support
    /// Clumit Endpoint, or fails to record it.
    async fn resolve_enrollment(
        &self,
        attempt: EndpointEnrollmentAttemptKey,
        resolution: EndpointEnrollmentResolution,
    ) -> Result<(), EndpointManagerError>;

    /// Submits a signed command and returns its command id.
    ///
    /// # Errors
    ///
    /// Returns an error if `REview` refuses the command, does not support
    /// Clumit Endpoint, or fails to record it.
    async fn submit_command(&self, command: &str) -> Result<Uuid, EndpointManagerError>;

    /// Subscribes to a session's opaque events in delivery order.
    ///
    /// The command result is first, followed by frame batches and at most one
    /// close. A session closed without a stored result yields only its close.
    /// The stream ends after a close, an error, replacement by a newer
    /// subscription, or removal of the session entry.
    ///
    /// # Errors
    ///
    /// Returns `ShellSessionUnknown` for an absent session, or a support,
    /// refusal or internal error. A relay overflow is a stream error item.
    async fn subscribe_shell_session(
        &self,
        session_id: Uuid,
    ) -> Result<EndpointShellEvents, EndpointManagerError>;

    /// Accepts an ordered, non-empty batch of `c2s` `shell_data` CBOR bodies for relay.
    ///
    /// Bodies exclude the envelope and length prefix and pass through unparsed.
    ///
    /// # Errors
    ///
    /// Returns `ShellSessionUnknown`, `ShellEndpointOffline`, or
    /// `ShellRelayOverflow` when the session is absent, offline, or cannot
    /// buffer the frames; also returns support, refusal or internal errors.
    /// A body that is not `shell_data` is refused with `SCHEMA_ERROR`.
    async fn send_shell_frames(
        &self,
        session_id: Uuid,
        frames: Vec<Vec<u8>>,
    ) -> Result<(), EndpointManagerError>;

    /// Builds and stores a customer's endpoint rule pack from `selection`,
    /// and returns what it built.
    ///
    /// From one [`Store::endpoint_view`](review_database::Store::endpoint_view)
    /// snapshot, the pack holds every kept endpoint rule, all of its kinds,
    /// whose (`source`, `rule_id`) is not in `excluded_rules`, not disabled
    /// by the installation-wide overrides, and either is in
    /// `included_rules` or has its source in `sources` and a severity at or
    /// above `severity_threshold`, in the order of
    /// [`EndpointRuleSeverity`]. An exclusion wins over an inclusion; an
    /// entry naming no kept rule is ignored; a severity outside the five
    /// values is below every threshold (see
    /// [`EndpointRuleSeverity::from_rule_severity`]). Rules are ordered by
    /// (source, rule id, senta kind), so the same snapshot and selection
    /// give the same bytes.
    ///
    /// The pack is stored for the customer before this returns. aice-web-next
    /// reproduces this to check a pack before signing it.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointManagerError::RulePackTooLarge`] for a pack over
    /// [`MAX_ENDPOINT_RULE_PACK_RULES`] rules or
    /// [`MAX_ENDPOINT_RULE_PACK_BYTES`] bytes, the deletion refusals for a
    /// customer with a data deletion job, and another error if `REview` does
    /// not support Clumit Endpoint or fails to build or store the pack.
    async fn build_endpoint_rule_pack(
        &self,
        customer_id: u32,
        selection: EndpointRuleSelection,
    ) -> Result<EndpointRulePack, EndpointManagerError>;

    /// Drops `REview`'s in-memory Clumit Endpoint state of a customer.
    ///
    /// The customer data deletion supervisor calls it after its last stage
    /// removed the customer's endpoint rows.
    ///
    /// # Errors
    ///
    /// Returns an error if `REview` does not support Clumit Endpoint or fails
    /// to drop the state.
    async fn customer_endpoint_data_deleted(
        &self,
        customer_id: u32,
    ) -> Result<(), EndpointManagerError>;
}

/// An endpoint manager that can be shared by the schema and background tasks.
pub type SharedEndpointManager = Arc<dyn EndpointManager>;

#[cfg(test)]
mod tests {
    use review_database::{AgentKind, ExternalServiceKind};

    use super::{
        CORE_PACKAGE_IDS, HostOnboardingTicket, JoinToken, MODULE_PACKAGE_IDS, OperationId,
    };

    const TOKEN: &str = "s3cret-join-token";
    const NAMESPACE: &str = "clumit-security";
    const BINARY_SHA256: &str = "5e0c2b1f9a8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b";

    #[test]
    fn module_package_ids_are_the_eight_modules() {
        assert_eq!(
            MODULE_PACKAGE_IDS,
            [
                "piglet",
                "giganto",
                "hog",
                "reconverge",
                "crusher",
                "reproduce",
                "siro",
                "flared",
            ]
        );
    }

    #[test]
    fn core_package_ids_are_the_six_core_components() {
        assert_eq!(
            CORE_PACKAGE_IDS,
            [
                "review",
                "aice-web-next",
                "roxyd",
                "bootroot-agent",
                "bootroot-remote",
                "bootler-security",
            ]
        );
    }

    /// `bootroot` is installer-managed and no operation targets it, so it is in
    /// neither list and every consumer gives it the stricter answer.
    #[test]
    fn bootroot_is_in_neither_list() {
        assert!(!MODULE_PACKAGE_IDS.contains(&"bootroot"));
        assert!(!CORE_PACKAGE_IDS.contains(&"bootroot"));
    }

    #[test]
    fn the_two_lists_are_disjoint() {
        for module in MODULE_PACKAGE_IDS {
            assert!(!CORE_PACKAGE_IDS.contains(&module), "{module}");
        }
    }

    #[test]
    fn operation_id_reads_back_through_both_readers() {
        let key = "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e";
        let id = OperationId::new(key.to_string());
        assert_eq!(id.as_str(), key);
        assert_eq!(id.to_string(), key);
        assert_eq!(id.into_inner(), key);
    }

    #[test]
    fn join_token_reads_back_through_expose() {
        assert_eq!(JoinToken::new(TOKEN.to_string()).expose(), TOKEN);
    }

    #[test]
    fn host_onboarding_ticket_reads_back_through_into_parts() {
        let expires_at = jiff::Timestamp::from_second(1_700_000_000).unwrap();
        let ticket = HostOnboardingTicket::new(
            JoinToken::new(TOKEN.to_string()),
            "roxyd join --token <token>".to_string(),
            expires_at,
            NAMESPACE.to_string(),
            BINARY_SHA256.to_string(),
        );
        assert_eq!(ticket.namespace(), NAMESPACE);

        let (token, command, deadline, namespace, binary_sha256) = ticket.into_parts();
        assert_eq!(token.expose(), TOKEN);
        assert_eq!(command, "roxyd join --token <token>");
        assert_eq!(deadline, expires_at);
        assert_eq!(namespace, NAMESPACE);
        assert_eq!(binary_sha256, BINARY_SHA256);
    }

    /// Widening the ticket did not widen what its `Debug` discloses: the
    /// token is still redacted through `JoinToken`'s own `Debug`, while the
    /// namespace, which is not secret, is printed as the ordinary field it is.
    #[test]
    fn debug_of_the_ticket_redacts_the_token_and_prints_the_namespace() {
        let ticket = HostOnboardingTicket::new(
            JoinToken::new(TOKEN.to_string()),
            "roxyd join --token <token>".to_string(),
            jiff::Timestamp::from_second(1_700_000_000).unwrap(),
            NAMESPACE.to_string(),
            BINARY_SHA256.to_string(),
        );
        let rendered = format!("{ticket:?}");

        assert!(rendered.contains("JoinToken(<redacted>)"), "{rendered}");
        assert!(!rendered.contains(TOKEN), "{rendered}");
        assert!(
            rendered.contains(&format!("namespace: {NAMESPACE:?}")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("binary_sha256: {BINARY_SHA256:?}")),
            "{rendered}"
        );
    }

    /// A derived `Debug` on an enclosing struct must not be able to print the
    /// token, which is what `JoinToken`'s hand-written `Debug` is for.
    #[test]
    fn debug_of_an_enclosing_struct_redacts_the_token() {
        #[derive(Debug)]
        struct Enclosing {
            token: JoinToken,
            host: String,
        }

        let enclosing = Enclosing {
            token: JoinToken::new(TOKEN.to_string()),
            host: "host1".to_string(),
        };
        let rendered = format!("{enclosing:?}");

        assert!(!rendered.contains(TOKEN), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(rendered.contains("host1"), "{rendered}");

        // The redaction is in the rendering only: the value itself is intact.
        let Enclosing { token, host } = enclosing;
        assert_eq!(token.expose(), TOKEN);
        assert_eq!(host, "host1");
    }

    /// Proves the pinned `review-database` revision carries the package-id
    /// accessor, and that this crate reaches it rather than mapping the kinds
    /// to package-ids itself.
    #[test]
    fn the_pinned_revision_carries_the_package_id_accessor() {
        assert_eq!(AgentKind::Sensor.package_id(), Some("piglet"));
        assert_eq!(AgentKind::SemiSupervised.package_id(), Some("hog"));
        assert_eq!(AgentKind::Unsupervised.package_id(), Some("reconverge"));
        assert_eq!(AgentKind::TimeSeriesGenerator.package_id(), Some("crusher"));
        assert_eq!(AgentKind::LogCollector.package_id(), Some("reproduce"));
        assert_eq!(ExternalServiceKind::DataStore.package_id(), Some("giganto"));
        assert_eq!(ExternalServiceKind::TiContainer.package_id(), None);
        assert_eq!(ExternalServiceKind::Siro.package_id(), Some("siro"));
        assert_eq!(ExternalServiceKind::Flared.package_id(), Some("flared"));
    }

    /// Every package-id the accessor can return, other than the `None` the
    /// threat-intelligence container gives, is a module package-id here.
    #[test]
    fn every_kind_package_id_is_a_module_package_id() {
        let from_kinds = [
            AgentKind::Sensor.package_id(),
            AgentKind::SemiSupervised.package_id(),
            AgentKind::Unsupervised.package_id(),
            AgentKind::TimeSeriesGenerator.package_id(),
            AgentKind::LogCollector.package_id(),
            ExternalServiceKind::DataStore.package_id(),
            ExternalServiceKind::TiContainer.package_id(),
            ExternalServiceKind::Siro.package_id(),
            ExternalServiceKind::Flared.package_id(),
        ];
        for package_id in from_kinds.into_iter().flatten() {
            assert!(MODULE_PACKAGE_IDS.contains(&package_id), "{package_id}");
        }
    }
}
