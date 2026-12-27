//! Installation-wide indicator lists: their definitions' revisions, versions
//! and states, and the commands that change them.
//!
//! The lists belong to the `ThreatFeedMatch` and `AgenticAttackIndicator`
//! models; they are unrelated to the model indicators of
//! [`super::indicator`]. Queries read review-database directly. Commands go
//! to [`AgentManager::mutate_indicator_list`], except manual replacements,
//! which go to [`AgentManager::replace_manual_indicators`]. These methods
//! own every write; nothing here writes a list, a version or the push revision.
//!
//! [`AgentManager::mutate_indicator_list`]: crate::backend::AgentManager::mutate_indicator_list
//! [`AgentManager::replace_manual_indicators`]: crate::backend::AgentManager::replace_manual_indicators

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use async_graphql::{
    Context, Enum, ErrorExtensions, ID, InputObject, Object, OneofObject, Result, SimpleObject,
    StringNumber,
};
use review_database::{self as database, Store};
use tracing::warn;

use super::{
    Role, RoleGuard, SharedAgentManager,
    filter::{DetectionModel, IndicatorKind},
    get_store, hex,
    timestamp::Timestamp,
};
use crate::backend::{
    self, AGENTIC_ATTACK_INDICATOR_LIST_ID, IndicatorListCommand, IndicatorListMutationError,
    IndicatorListUpsert, InvalidIndicatorDefinition, MANUAL_INDICATOR_LIST_ID,
};
use crate::graphql::store_failure::StoreResultExt;

/// The most samples a version summary exposes.
const MAX_SAMPLES: usize = 20;

const CODE_UNKNOWN_LIST: &str = "UNKNOWN_INDICATOR_LIST";
const CODE_UNKNOWN_VERSION: &str = "UNKNOWN_INDICATOR_VERSION";
const CODE_INVALID_STATE: &str = "INVALID_INDICATOR_STATE";
const CODE_INVALID_DEFINITION: &str = "INVALID_INDICATOR_DEFINITION";
const CODE_PROTECTED_LIST: &str = "PROTECTED_INDICATOR_LIST";
const CODE_UNAVAILABLE: &str = "INDICATOR_BACKEND_UNAVAILABLE";

/// Whether an indicator list's indicators are matched.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::IndicatorListState")]
enum IndicatorListState {
    Off,
    /// Waiting for an operator to approve a version.
    PendingApproval,
    On,
}

/// The state of an indicator list version.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::IndicatorVersionState")]
enum IndicatorListVersionState {
    /// Received; its parse has not finished.
    Parsing,
    /// The list's pending version, waiting for approval.
    PendingApproval,
    /// The list's applied version.
    Applied,
    /// The list's previous version. Kept for rollback except for the manual
    /// list, which refuses rollback.
    Previous,
    /// The list's rejected version.
    Rejected,
    /// Its parse failed.
    Failed,
}

/// How an indicator list version was received.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::IndicatorOrigin")]
enum IndicatorListOrigin {
    /// Fetched from the list's feed.
    Fetch,
    /// Uploaded by an operator.
    Upload,
    /// Created manually.
    Manual,
}

/// How a version's safety check ended.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "backend::IndicatorSafetyCheck")]
enum IndicatorSafetyCheck {
    /// The version needs an operator's approval.
    ManualApprovalRequired,
    Passed,
    /// Passed with a warning about how much the list grew.
    IncreaseWarning,
    Rejected,
    /// No check ran: the version comes from the daily re-filtering of an
    /// applied version or from manually entered indicators.
    Skipped,
}

/// How a sampled indicator differs from the applied version.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "backend::IndicatorSampleDisposition")]
enum IndicatorSampleDisposition {
    /// Accepted, with no applied version to compare with.
    Accepted,
    Added,
    Removed,
}

#[derive(SimpleObject)]
struct IndicatorKindCount {
    kind: IndicatorKind,
    count: StringNumber<u64>,
}

#[derive(SimpleObject)]
struct IndicatorDiscardCount {
    /// The reason rows were discarded, as the parser states it.
    reason: String,
    count: StringNumber<u64>,
}

#[derive(SimpleObject)]
struct IndicatorSample {
    kind: IndicatorKind,
    /// The normalized value.
    value: String,
    disposition: IndicatorSampleDisposition,
}

/// What parsing a version found, and how it compares with the applied
/// version.
#[derive(SimpleObject)]
struct IndicatorVersionSummary {
    /// The feed's `Last-Modified` time, when the fetch got one.
    source_modified_at: Option<Timestamp>,
    /// The unique indicators accepted, counted per kind.
    accepted: Vec<IndicatorKindCount>,
    /// The rows discarded, counted per reason.
    discarded: Vec<IndicatorDiscardCount>,
    /// The indicators not in the applied version.
    added: StringNumber<u64>,
    /// The indicators of the applied version not in this one.
    removed: StringNumber<u64>,
    /// At most 20 sampled indicators.
    samples: Vec<IndicatorSample>,
    safety: IndicatorSafetyCheck,
    safety_reason: Option<String>,
}

impl From<backend::IndicatorVersionSummary> for IndicatorVersionSummary {
    fn from(value: backend::IndicatorVersionSummary) -> Self {
        Self {
            source_modified_at: value.source_modified_at.map(Into::into),
            accepted: value
                .accepted
                .into_iter()
                .map(|(kind, count)| IndicatorKindCount {
                    kind: kind.into(),
                    count: StringNumber(count),
                })
                .collect(),
            discarded: value
                .discarded
                .into_iter()
                .map(|(reason, count)| IndicatorDiscardCount {
                    reason,
                    count: StringNumber(count),
                })
                .collect(),
            added: StringNumber(value.added),
            removed: StringNumber(value.removed),
            samples: value
                .samples
                .into_iter()
                .take(MAX_SAMPLES)
                .map(|sample| IndicatorSample {
                    kind: sample.kind.into(),
                    value: sample.value,
                    disposition: sample.disposition.into(),
                })
                .collect(),
            safety: value.safety.into(),
            safety_reason: value.safety_reason,
        }
    }
}

/// A version of an indicator list: a received file or manually entered
/// indicators, and what checking them found.
struct IndicatorListVersion(Arc<database::IndicatorListVersion>);

#[Object]
impl IndicatorListVersion {
    async fn id(&self) -> ID {
        ID(self.0.id.to_string())
    }

    async fn list_id(&self) -> ID {
        ID(self.0.list_id.clone())
    }

    /// When `REview` received the file or manual indicators; for
    /// `agentic_attack_indicators`, the
    /// source release's commit date. Engines report it as the list version
    /// time of a detection.
    async fn version_time(&self) -> Timestamp {
        self.0.version_time.into()
    }

    async fn origin(&self) -> IndicatorListOrigin {
        self.0.origin.into()
    }

    /// The sanitized address the file was fetched from.
    async fn received_address(&self) -> Option<&str> {
        self.0.received_address.as_deref()
    }

    /// The SHA-256 digest of the version's original data, in lowercase
    /// hexadecimal. For fetched or uploaded versions this is the file as
    /// received; manual versions have no source file.
    async fn original_sha256(&self) -> String {
        hex(&self.0.original_sha256)
    }

    /// The revision of the list definition the version is parsed with.
    async fn definition_revision(&self) -> StringNumber<u64> {
        StringNumber(self.0.definition_revision)
    }

    /// The version of the parser that produced the indicator bundle from
    /// the file or manual entries; null until processing succeeds.
    async fn rulec_version(&self) -> Option<&str> {
        self.0.rulec_version.as_deref()
    }

    async fn state(&self) -> IndicatorListVersionState {
        self.0.state.into()
    }

    /// Why the parse failed.
    async fn failure_reason(&self) -> Option<&str> {
        self.0.failure_reason.as_deref()
    }

    /// What parsing found; null while parsing, after a failure, or when the
    /// stored summary cannot be read.
    async fn summary(&self) -> Option<IndicatorVersionSummary> {
        let bytes = self.0.summary.as_deref()?;
        let Ok(summary) = serde_json::from_slice::<backend::IndicatorVersionSummary>(bytes) else {
            // Neither the bytes nor the decoder's message, which may quote
            // them, are logged.
            warn!(
                list_id = self.0.list_id,
                version_id = self.0.id,
                "an indicator list version has an unreadable summary"
            );
            return None;
        };
        Some(summary.into())
    }
}

/// An installation-wide indicator list.
struct IndicatorList {
    list: database::IndicatorList,
    /// Every stored version of the list, by id.
    versions: HashMap<u64, Arc<database::IndicatorListVersion>>,
}

impl IndicatorList {
    fn read(store: &Store, list: database::IndicatorList) -> Result<Self> {
        let versions = store
            .indicator_list_versions(list.id())
            .map_store_failure("cannot read indicator list")?
            .into_iter()
            .map(|version| (version.id, Arc::new(version)))
            .collect();
        Ok(Self { list, versions })
    }

    fn version(&self, id: u64) -> Result<IndicatorListVersion> {
        self.versions
            .get(&id)
            .map(|version| IndicatorListVersion(Arc::clone(version)))
            .ok_or_else(|| "an indicator list names a missing version".into())
    }

    fn named(&self, id: Option<u64>) -> Result<Option<IndicatorListVersion>> {
        id.map(|id| self.version(id)).transpose()
    }
}

#[Object]
impl IndicatorList {
    async fn id(&self) -> ID {
        ID(self.list.id().to_owned())
    }

    async fn name(&self) -> &str {
        &self.list.fields.name
    }

    /// The model that matches the list's indicators.
    async fn model(&self) -> DetectionModel {
        self.list.fields.model.into()
    }

    /// The score given to an indicator without its own.
    async fn score(&self) -> f32 {
        self.list.fields.score
    }

    /// Whether the list was prefilled rather than registered by an operator.
    async fn prefilled(&self) -> bool {
        self.list.fields.prefilled
    }

    /// The revision of the definition new versions are parsed with.
    async fn current_definition_revision(&self) -> StringNumber<u64> {
        StringNumber(self.list.fields.current_definition_revision)
    }

    /// The revision of the definition an operator approved last.
    async fn approved_definition_revision(&self) -> Option<StringNumber<u64>> {
        self.list
            .fields
            .approved_definition_revision
            .map(StringNumber)
    }

    async fn state(&self) -> IndicatorListState {
        self.list.fields.state.into()
    }

    /// Whether new versions wait for approval instead of being applied.
    async fn auto_apply_paused(&self) -> bool {
        self.list.fields.auto_apply_paused
    }

    /// The version engines match against.
    async fn applied_version(&self) -> Result<Option<IndicatorListVersion>> {
        self.named(self.list.fields.applied_version)
    }

    /// The version applied before. Kept for rollback except for the manual
    /// list, which refuses rollback.
    async fn previous_version(&self) -> Result<Option<IndicatorListVersion>> {
        self.named(self.list.fields.previous_version)
    }

    /// The version waiting for approval.
    async fn pending_version(&self) -> Result<Option<IndicatorListVersion>> {
        self.named(self.list.fields.pending_version)
    }

    /// The version rejected last.
    async fn rejected_version(&self) -> Result<Option<IndicatorListVersion>> {
        self.named(self.list.fields.rejected_version)
    }

    /// When the current streak of rejections began; null without one.
    async fn first_rejection_at(&self) -> Option<Timestamp> {
        self.list.fields.first_rejection_at.map(Into::into)
    }

    /// The versions still being parsed, oldest first.
    async fn parsing_versions(&self) -> Result<Vec<IndicatorListVersion>> {
        self.list
            .parsing_versions()
            .iter()
            .map(|id| self.version(*id))
            .collect()
    }

    /// The version whose parse failed last.
    async fn failed_version(&self) -> Result<Option<IndicatorListVersion>> {
        self.named(self.list.failed_version())
    }

    /// Every stored version, newest first.
    async fn versions(&self) -> Vec<IndicatorListVersion> {
        let mut versions: Vec<_> = self.versions.values().collect();
        versions.sort_unstable_by_key(|version| std::cmp::Reverse(version.id));
        versions
            .into_iter()
            .map(|version| IndicatorListVersion(Arc::clone(version)))
            .collect()
    }
}

/// One manually entered indicator; its writer ID is returned as the detection reference.
#[derive(InputObject)]
struct ManualIndicatorInput {
    id: ID,
    kind: IndicatorKind,
    value: String,
}

/// One indicator to normalize and check without storing it.
#[derive(InputObject)]
struct IndicatorCheckInput {
    kind: IndicatorKind,
    value: String,
}

/// The result of checking one input, in the input's position.
#[derive(SimpleObject)]
struct IndicatorCheck {
    /// Normalized values, possibly several networks for an IP range; empty on refusal.
    values: Vec<String>,
    /// Null when the input is accepted.
    refusal: Option<IndicatorCheckRefusal>,
}

/// Why an indicator input was refused.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "backend::IndicatorCheckRefusal")]
enum IndicatorCheckRefusal {
    KindMismatch,
    TooBroad,
    ForbiddenNetwork,
    ForbiddenDomain,
}

fn refuse_user_agent(kind: IndicatorKind) -> Result<()> {
    if kind == IndicatorKind::UserAgent {
        return Err(coded_error(
            "INVALID_PARAMETER",
            "USER_AGENT indicators are not supported",
        ));
    }
    Ok(())
}

fn indicator_unavailable(_: anyhow::Error) -> async_graphql::Error {
    // Backend errors can contain indicator values; log only a fixed message.
    warn!("the indicator backend is unavailable");
    coded_error(CODE_UNAVAILABLE, "the indicator backend is unavailable")
}

#[derive(Default)]
pub(super) struct IndicatorListQuery;

#[Object]
impl IndicatorListQuery {
    /// The last writer revision of `manual_indicators`; null if none is recorded.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn manual_indicators_revision(
        &self,
        ctx: &Context<'_>,
    ) -> Result<Option<StringNumber<u64>>> {
        Ok(get_store(ctx)?
            .indicator_list(MANUAL_INDICATOR_LIST_ID)
            .map_store_failure("cannot read manual indicators revision")?
            .and_then(|list| list.manual_revision())
            .map(StringNumber))
    }

    /// Checks each input independently without storing anything, in input order.
    /// Normalized ranges can have several values. If any is refused, the input
    /// has no values. `USER_AGENT` is refused. An unavailable `REview` returns
    /// `INDICATOR_BACKEND_UNAVAILABLE`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn check_indicators(
        &self,
        ctx: &Context<'_>,
        indicators: Vec<IndicatorCheckInput>,
    ) -> Result<Vec<IndicatorCheck>> {
        let indicators = indicators
            .into_iter()
            .map(|input| {
                refuse_user_agent(input.kind)?;
                Ok(backend::IndicatorCheckInput {
                    kind: input.kind.into(),
                    value: input.value,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ctx
            .data::<SharedAgentManager>()?
            .check_indicators(&indicators)
            .await
            .map_err(indicator_unavailable)?
            .into_iter()
            .map(|result| IndicatorCheck {
                values: result.values,
                refusal: result.refusal.map(Into::into),
            })
            .collect())
    }

    /// Every indicator list, ordered by id.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn indicator_lists(&self, ctx: &Context<'_>) -> Result<Vec<IndicatorList>> {
        let store = get_store(ctx)?;
        store
            .indicator_lists()
            .map_store_failure("cannot read indicator list")?
            .into_iter()
            .map(|list| IndicatorList::read(&store, list))
            .collect()
    }

    /// An indicator list version; null if none has the id.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn indicator_list_version(
        &self,
        ctx: &Context<'_>,
        id: ID,
    ) -> Result<Option<IndicatorListVersion>> {
        let id = parse_version_id(&id).ok_or("invalid indicator list version ID")?;
        Ok(get_store(ctx)?
            .indicator_list_version(id)
            .map_store_failure("cannot read indicator list")?
            .map(|version| IndicatorListVersion(Arc::new(version))))
    }
}

/// The compression of an indicator list file.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "backend::IndicatorCompression")]
enum IndicatorCompression {
    None,
    Gzip,
    /// A zip archive holding exactly one file.
    Zip,
}

/// The row format of an indicator list file.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum IndicatorFormat {
    /// One value per line; blank lines and `#` comments are ignored. Selects
    /// no column.
    Lines,
    /// CSV: takes `csvDelimiter`, `csvHeader` and `valueColumn`.
    Csv,
    /// One JSON object per line: takes `valueColumn` by name.
    JsonLines,
}

/// Where a CSV file's column names come from.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "backend::IndicatorCsvHeader")]
enum IndicatorCsvHeader {
    /// No header: columns are selected by number.
    None,
    /// The first row holds the column names.
    FirstRow,
}

/// A CSV column, by header name or by number from 1, or a JSON-lines field
/// by name.
#[derive(Debug, OneofObject)]
enum IndicatorColumnInput {
    Name(String),
    Number(i32),
}

/// One source type of a kind mapping and the kind it maps to.
#[derive(Debug, InputObject)]
struct IndicatorKindMappingEntryInput {
    /// The exact, case-sensitive type value.
    source_type: String,
    kind: IndicatorKind,
}

/// A column or field holding each row's type, and the types accepted; a row
/// of any other type is discarded.
#[derive(Debug, InputObject)]
struct IndicatorKindMappingInput {
    column: IndicatorColumnInput,
    values: Vec<IndicatorKindMappingEntryInput>,
}

/// Rows dropped because one column holds one of the given values exactly.
#[derive(Debug, InputObject)]
struct IndicatorRowFilterInput {
    column: IndicatorColumnInput,
    /// The exact, case-sensitive values whose rows are dropped.
    exclude: Vec<String>,
}

/// The parsing definition of a general indicator list.
///
/// Exactly one of `kind` and `kindMapping` is given. General lists hold IP
/// networks, domains, URLs, JA3 fingerprints and file SHA-256 hashes;
/// `USER_AGENT` is refused, fixed or mapped.
#[derive(Debug, InputObject)]
struct IndicatorListDefinitionInput {
    compression: IndicatorCompression,
    format: IndicatorFormat,
    /// The CSV delimiter: one ASCII character other than NUL, `"`, CR, LF
    /// and `#`. CSV only.
    csv_delimiter: Option<String>,
    /// CSV only.
    csv_header: Option<IndicatorCsvHeader>,
    /// The column or field holding the value. Required for CSV and JSON
    /// lines; refused for lines.
    value_column: Option<IndicatorColumnInput>,
    /// The kind of every indicator.
    kind: Option<IndicatorKind>,
    /// The column or field mapping each row's type to a kind.
    kind_mapping: Option<IndicatorKindMappingInput>,
    /// At most one row filter.
    row_filter: Option<IndicatorRowFilterInput>,
}

/// A registration of a general indicator list, or a change of an existing
/// list.
#[derive(Debug, InputObject)]
struct IndicatorListUpsertInput {
    list_id: ID,
    name: String,
    /// The score given to an indicator without its own, from 0 to 1.
    score: f64,
    /// The parsing definition. Required to register a list; omitted on a
    /// change, the current one is kept. Refused for a prefilled list and for
    /// `agentic_attack_indicators` or `manual_indicators`.
    definition: Option<IndicatorListDefinitionInput>,
}

fn invalid(reason: &'static str) -> InvalidIndicatorDefinition {
    InvalidIndicatorDefinition { reason }
}

impl TryFrom<IndicatorColumnInput> for backend::IndicatorColumn {
    type Error = InvalidIndicatorDefinition;

    fn try_from(value: IndicatorColumnInput) -> Result<Self, Self::Error> {
        match value {
            IndicatorColumnInput::Name(name) => Ok(Self::Name(name)),
            IndicatorColumnInput::Number(number) => usize::try_from(number)
                .map(Self::Number)
                .map_err(|_| invalid("CSV column numbers start at one")),
        }
    }
}

impl TryFrom<IndicatorListDefinitionInput> for backend::IndicatorListDefinition {
    type Error = InvalidIndicatorDefinition;

    fn try_from(value: IndicatorListDefinitionInput) -> Result<Self, Self::Error> {
        let csv = value.csv_delimiter.is_some() || value.csv_header.is_some();
        let format = match value.format {
            IndicatorFormat::Lines => {
                if csv {
                    return Err(invalid("CSV settings apply only to a CSV list"));
                }
                if value.value_column.is_some() {
                    return Err(invalid("a lines list cannot select a column"));
                }
                backend::IndicatorFormat::Lines
            }
            IndicatorFormat::Csv => {
                let delimiter = match value.csv_delimiter.as_deref().map(str::as_bytes) {
                    Some([delimiter]) => *delimiter,
                    Some(_) => return Err(invalid("the CSV delimiter is not one ASCII byte")),
                    None => return Err(invalid("a CSV list needs a delimiter")),
                };
                let header = value
                    .csv_header
                    .ok_or_else(|| invalid("a CSV list needs a header setting"))?;
                let column = value
                    .value_column
                    .ok_or_else(|| invalid("a CSV list needs a value column"))?;
                backend::IndicatorFormat::Csv {
                    delimiter,
                    header: header.into(),
                    value: column.try_into()?,
                }
            }
            IndicatorFormat::JsonLines => {
                if csv {
                    return Err(invalid("CSV settings apply only to a CSV list"));
                }
                match value.value_column {
                    Some(IndicatorColumnInput::Name(value)) => {
                        backend::IndicatorFormat::JsonLines { value }
                    }
                    Some(IndicatorColumnInput::Number(_)) => {
                        return Err(invalid("a JSON-lines list selects fields by name"));
                    }
                    None => return Err(invalid("a JSON-lines list needs a value field")),
                }
            }
        };
        let kind = match (value.kind, value.kind_mapping) {
            (Some(kind), None) => backend::IndicatorKindSelection::Fixed(kind.into()),
            (None, Some(mapping)) => {
                let mut values = BTreeMap::new();
                for entry in mapping.values {
                    if values
                        .insert(entry.source_type, entry.kind.into())
                        .is_some()
                    {
                        return Err(invalid("the kind mapping repeats a source type"));
                    }
                }
                backend::IndicatorKindSelection::Mapping {
                    column: mapping.column.try_into()?,
                    values,
                }
            }
            _ => return Err(invalid("exactly one of kind and kindMapping is required")),
        };
        let row_filter = value
            .row_filter
            .map(|filter| {
                Ok::<_, InvalidIndicatorDefinition>(backend::IndicatorRowFilter {
                    column: filter.column.try_into()?,
                    exclude: filter.exclude.into_iter().collect(),
                })
            })
            .transpose()?;
        let definition = Self {
            compression: value.compression.into(),
            format,
            kind,
            row_filter,
        };
        definition.validate()?;
        Ok(definition)
    }
}

impl TryFrom<IndicatorListUpsertInput> for IndicatorListUpsert {
    type Error = InvalidIndicatorDefinition;

    fn try_from(value: IndicatorListUpsertInput) -> Result<Self, Self::Error> {
        // Checked as an `f64` so a value just outside the range cannot round
        // onto its edge; inside it, the nearest `f32` is precise enough for a
        // score.
        if !value.score.is_finite() || !(0.0..=1.0).contains(&value.score) {
            return Err(invalid("the score is not a finite number from 0 to 1"));
        }
        #[allow(clippy::cast_possible_truncation)] // Range checked above.
        let score = value.score as f32;
        let upsert = Self {
            list_id: value.list_id.0,
            name: value.name,
            score,
            definition: value.definition.map(TryInto::try_into).transpose()?,
        };
        upsert.validate()?;
        Ok(upsert)
    }
}

/// Returns a decimal version id, refusing signs, spaces and empty input.
fn parse_version_id(id: &str) -> Option<u64> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    id.parse().ok()
}

fn coded_error(code: &'static str, message: impl Into<String>) -> async_graphql::Error {
    async_graphql::Error::new(message).extend_with(|_, extensions| extensions.set("code", code))
}

/// Returns the GraphQL error for a refused indicator list command, carrying
/// its extension code and the error's fixed message.
pub(super) fn mutation_error(error: IndicatorListMutationError) -> async_graphql::Error {
    let code = match error {
        IndicatorListMutationError::UnknownList => CODE_UNKNOWN_LIST,
        IndicatorListMutationError::UnknownVersion => CODE_UNKNOWN_VERSION,
        IndicatorListMutationError::InvalidState => CODE_INVALID_STATE,
        IndicatorListMutationError::InvalidDefinition => CODE_INVALID_DEFINITION,
        IndicatorListMutationError::ProtectedList => CODE_PROTECTED_LIST,
        IndicatorListMutationError::Unavailable => CODE_UNAVAILABLE,
    };
    coded_error(code, error.to_string())
}

fn definition_error(error: InvalidIndicatorDefinition) -> async_graphql::Error {
    coded_error(
        CODE_INVALID_DEFINITION,
        format!("the indicator list definition is invalid: {error}"),
    )
}

fn protected_error() -> async_graphql::Error {
    mutation_error(IndicatorListMutationError::ProtectedList)
}

/// Returns whether a list is prefilled, source-owned or manual.
///
/// The source-owned and manual list IDs are protected even before storage.
fn is_protected(ctx: &Context<'_>, list_id: &str) -> Result<bool> {
    if matches!(
        list_id,
        AGENTIC_ATTACK_INDICATOR_LIST_ID | MANUAL_INDICATOR_LIST_ID
    ) {
        return Ok(true);
    }
    Ok(get_store(ctx)?
        .indicator_list(list_id)
        .map_store_failure("cannot read indicator list")?
        .is_some_and(|list| list.fields.prefilled))
}

/// Executes a command through the manager and, once it succeeded, requests
/// delivery of the indicator lists to every engine.
///
/// A delivery failure is logged and does not fail the command, which is
/// already committed.
async fn execute(ctx: &Context<'_>, command: IndicatorListCommand) -> Result<ID> {
    let manager = ctx.data::<SharedAgentManager>()?;
    let list_id = manager
        .mutate_indicator_list(command)
        .await
        .map_err(mutation_error)?;
    if let Err(error) = manager.send_indicator_lists(&[]).await {
        warn!("cannot send indicator lists: {error:#}");
    }
    Ok(ID(list_id))
}

#[derive(Default)]
pub(super) struct IndicatorListMutation;

#[Object]
impl IndicatorListMutation {
    /// Replaces all manually entered indicators, returning the stored revision.
    /// An empty list is valid and equal revisions are accepted. A lower revision
    /// returns `STALE_REVISION` with storedRevision. Refused values are discarded
    /// and counted in the version summary; they do not refuse the list.
    /// `USER_AGENT` is refused. The version needs no approval, regardless of size.
    /// An unavailable `REview` returns `INDICATOR_BACKEND_UNAVAILABLE`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn replace_manual_indicators(
        &self,
        ctx: &Context<'_>,
        revision: StringNumber<u64>,
        entries: Vec<ManualIndicatorInput>,
    ) -> Result<StringNumber<u64>> {
        let entries = entries
            .into_iter()
            .map(|entry| {
                refuse_user_agent(entry.kind)?;
                Ok(backend::ManualIndicator {
                    id: entry.id.0,
                    kind: entry.kind.into(),
                    value: entry.value,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let manager = ctx.data::<SharedAgentManager>()?;
        match manager
            .replace_manual_indicators(revision.0, &entries)
            .await
            .map_err(indicator_unavailable)?
        {
            backend::ManualIndicatorsReplaceOutcome::Stale { stored } => {
                Err(super::customer_network::stale_revision(stored))
            }
            backend::ManualIndicatorsReplaceOutcome::Stored { revision } => {
                if let Err(error) = manager.send_indicator_lists(&[]).await {
                    warn!("cannot send indicator lists: {error:#}");
                }
                Ok(StringNumber(revision))
            }
        }
    }

    /// Registers a general indicator list or changes a list, returning its
    /// id.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn upsert_indicator_list(
        &self,
        ctx: &Context<'_>,
        definition: IndicatorListUpsertInput,
    ) -> Result<ID> {
        if definition.list_id.as_str() == MANUAL_INDICATOR_LIST_ID
            && definition.definition.is_some()
        {
            return Err(protected_error());
        }
        let upsert = IndicatorListUpsert::try_from(definition).map_err(definition_error)?;
        if upsert.definition.is_some() && is_protected(ctx, &upsert.list_id)? {
            return Err(protected_error());
        }
        execute(ctx, IndicatorListCommand::Upsert { definition: upsert }).await
    }

    /// Removes a general indicator list with its versions, returning its id.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn remove_indicator_list(&self, ctx: &Context<'_>, list: ID) -> Result<ID> {
        if is_protected(ctx, &list)? {
            return Err(protected_error());
        }
        execute(ctx, IndicatorListCommand::Remove { list_id: list.0 }).await
    }

    /// Turns a list on for approval, or off, returning its id. The manual list
    /// turns on immediately without approval.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn set_indicator_list_enabled(
        &self,
        ctx: &Context<'_>,
        list: ID,
        enabled: bool,
    ) -> Result<ID> {
        // The source-owned list follows its signature source instead.
        if list.0 == AGENTIC_ATTACK_INDICATOR_LIST_ID {
            return Err(protected_error());
        }
        execute(
            ctx,
            IndicatorListCommand::SetEnabled {
                list_id: list.0,
                enabled,
            },
        )
        .await
    }

    /// Approves a pending or rejected version, returning its list's id.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn approve_indicator_list_version(
        &self,
        ctx: &Context<'_>,
        version_id: ID,
    ) -> Result<ID> {
        let version_id = parse_version_id(&version_id).ok_or_else(|| {
            coded_error(CODE_UNKNOWN_VERSION, "invalid indicator list version ID")
        })?;
        execute(ctx, IndicatorListCommand::ApproveVersion { version_id }).await
    }

    /// Restores a list's previous version, returning the list's id.
    /// The manual list refuses rollback with `PROTECTED_INDICATOR_LIST`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn rollback_indicator_list(&self, ctx: &Context<'_>, list: ID) -> Result<ID> {
        if list.as_str() == MANUAL_INDICATOR_LIST_ID {
            return Err(protected_error());
        }
        execute(ctx, IndicatorListCommand::Rollback { list_id: list.0 }).await
    }

    /// Resumes automatic application of a list's new versions, returning its
    /// id.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn resume_indicator_list_auto_apply(&self, ctx: &Context<'_>, list: ID) -> Result<ID> {
        execute(
            ctx,
            IndicatorListCommand::ResumeAutoApply { list_id: list.0 },
        )
        .await
    }
}

#[cfg(test)]
mod tests;
