//! The immediate package-deployment and host-onboarding mutations and the
//! queries that list the roxyd builds onboarding can name, the builds the
//! store serves for a package, and its configuration templates.
//!
//! These are immediate actions and never ride the configuration draft: the
//! resolver authorizes, validates the shape of what was submitted, makes one
//! call through [`PackageDeployer`](crate::backend::PackageDeployer) or
//! [`HostOnboarder`](crate::backend::HostOnboarder), and renders what comes
//! back.
//!
//! Managed-config requests check the saved rows and capabilities before the
//! deployer call. Repeated request keys bypass those state checks so review
//! can answer from its durable attempt ledger.

use async_graphql::{
    Context, Enum, ErrorExtensions, Guard, InputObject, InputValueError, InputValueResult, Object,
    Result, Scalar, ScalarType, SimpleObject, StringNumber, Union, Value,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use review_database::{BuildSelector, ExternalServiceKind, RequestKeyError, event::Direction};
use review_protocol::types::{
    capability::{MANAGED_CONFIG, PLATFORM_MACOS_AARCH64, ROLLBACK_SUPERVISOR},
    node::ManagedSecret,
};
use tracing::info;

use super::{
    super::{
        BoxedHostOnboarder, Role, RoleGuard, SharedAgentManager, SharedPackageDeployer,
        customer_access, customer_deletion_guard, get_store, timestamp::Timestamp,
    },
    DeployMutation, OnboardingQuery,
    bind_addr::{
        BindAddrInput, HostOccupancyUnavailable, HostPortOccupied, PortAllocationConflict,
        host_occupancy_unavailable, host_port_occupied, port_allocation_conflict,
    },
};
use crate::{
    backend::{
        self, BindAddrInput as BackendBindAddrInput, BuildId, CORE_PACKAGE_IDS,
        ConfigTemplateCatalog, ConfigTemplateSummary, DeployError,
        HostOnboardingTicket as BackendHostOnboardingTicket, LocalizedText as BackendLocalizedText,
        MODULE_PACKAGE_IDS, ManagedConfigApplyOutcome, ManagedConfigRefusal, OperationId,
        RunningRoxydBuild as BackendRunningRoxydBuild, ServableBuild,
    },
    info_with_caller,
    maintenance::maintenance_refusal,
};

/// The byte length of a `UUIDv4` in canonical hyphenated form.
const UUID_LEN: usize = 36;

const MANAGED_CONFIG_TARGET: &str = "MANAGED_CONFIG_TARGET";
const RUN_AS_ROOT_NOT_ALLOWED: &str = "RUN_AS_ROOT_NOT_ALLOWED";
const MANAGED_CONFIG_DRAFT_MISSING: &str = "MANAGED_CONFIG_DRAFT_MISSING";
const SIRO_ALREADY_INSTALLED: &str = "SIRO_ALREADY_INSTALLED";
const FLARED_ALREADY_ON_HOST: &str = "FLARED_ALREADY_ON_HOST";
const PLATFORM_NOT_SUPPORTED: &str = "PLATFORM_NOT_SUPPORTED";
const MANAGED_CONFIG_UNSUPPORTED: &str = "MANAGED_CONFIG_UNSUPPORTED";
const SECRET_FILES_NOT_APPLICABLE: &str = "SECRET_FILES_NOT_APPLICABLE";
const SECRET_FILES_REQUIRED: &str = "SECRET_FILES_REQUIRED";
const INVALID_SECRET_FILE: &str = "INVALID_SECRET_FILE";
const SERVICE_NOT_INSTALLED: &str = "SERVICE_NOT_INSTALLED";
const MANAGED_CONFIG_INVALID: &str = "MANAGED_CONFIG_INVALID";

/// What an apply does with a host it could not finish.
//
// It exists solely to reach the SDL.
// `review_protocol::types::node::FailurePolicy` is the type
// `crate::backend::PackageDeployer` accepts, and it is foreign, so the orphan
// rule bars an `async_graphql::Enum` derive on it; this declaration carries no
// variant it does not and no behaviour beyond the total two-arm conversion into
// it. That conversion is the one the `remote` attribute derives, so a variant
// added upstream stops this compiling rather than silently going unmapped.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_protocol::types::node::FailurePolicy")]
pub(crate) enum FailurePolicy {
    /// Put the build that was there back.
    Rollback,
    /// Leave the failure standing for an operator to look at.
    Hold,
}

/// Whether the apply finished or was accepted for later reconciliation.
///
/// A client must not read `ACCEPTED` as done: it means the update was answered
/// before its outcome was known and the true outcome is reconciled later, which
/// is what an operation query is for.
// It mirrors `crate::backend::DeployOutcome` through the derived conversion, for
// the same reason as `FailurePolicy` above.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "crate::backend::DeployOutcome")]
pub(crate) enum DeployDisposition {
    /// The agent finished the apply and reported a terminal outcome.
    Applied,
    /// An update of `REview`, roxyd or aice-web-next, answered as soon as it
    /// was sent because the response path does not survive the update, so the
    /// true outcome is read from the operation later.
    Accepted,
}

/// The build the operator asked for: exactly one field is set.
///
/// GraphQL has no input union, so the two alternatives cross as nullable
/// fields and a submission setting both or neither is refused.
// [`build_selector`] is what enforces that rule, and past that conversion no
// representation carrying both or neither exists.
#[derive(InputObject)]
pub(crate) struct BuildSelectorInput {
    /// A version, which resolves to the release build of that version (the
    /// more recently accepted one if the store holds two), never to a test
    /// build. A version with no servable release build is refused.
    version: Option<String>,
    /// An exact commit, naming one build, release or test. It is the only way
    /// to select a test build.
    commit: Option<String>,
}

/// The roxyd build the new host joins with, as the operator confirmed it.
#[derive(InputObject)]
pub(crate) struct OnboardBuildInput {
    /// The build's version.
    version: String,
    /// The commit the build was made from.
    commit: String,
}

/// A connected host and the roxyd build it reports running.
#[derive(SimpleObject)]
pub(crate) struct RunningRoxydBuild {
    /// The host that answered.
    host: String,
    /// The version of the roxyd build it runs.
    version: String,
    /// The commit that roxyd build was made from.
    commit: String,
}

impl From<BackendRunningRoxydBuild> for RunningRoxydBuild {
    fn from(running: BackendRunningRoxydBuild) -> Self {
        Self {
            host: running.host,
            version: running.build.version,
            commit: running.build.commit,
        }
    }
}

/// A build the store serves for a package, which a build selector may name.
#[derive(SimpleObject)]
pub(crate) struct StoreBuild {
    /// The build's version.
    version: String,
    /// The commit the build was made from.
    commit: String,
    /// Whether this is a release build, one made from the commit its
    /// `MAJOR.MINOR.PATCH` version tag points at, as its signed package
    /// records. Every other build is a test build.
    release: bool,
}

impl From<ServableBuild> for StoreBuild {
    fn from(servable: ServableBuild) -> Self {
        Self {
            version: servable.build.version,
            commit: servable.build.commit,
            release: servable.release,
        }
    }
}

/// A target's requirement and configuration-template summaries.
#[derive(SimpleObject)]
pub(crate) struct ConfigTemplateList {
    required: bool,
    templates: Vec<ConfigTemplate>,
}

impl From<ConfigTemplateCatalog> for ConfigTemplateList {
    fn from(catalog: ConfigTemplateCatalog) -> Self {
        Self {
            required: catalog.required,
            templates: catalog
                .templates
                .into_iter()
                .map(ConfigTemplate::from)
                .collect(),
        }
    }
}

/// A named configuration template's metadata.
#[derive(SimpleObject)]
pub(crate) struct ConfigTemplate {
    id: String,
    name: LocalizedText,
    description: LocalizedText,
}

impl From<ConfigTemplateSummary> for ConfigTemplate {
    fn from(template: ConfigTemplateSummary) -> Self {
        Self {
            id: template.id,
            name: template.name.into(),
            description: template.description.into(),
        }
    }
}

/// Text in English and Korean.
#[derive(SimpleObject)]
pub(crate) struct LocalizedText {
    en: String,
    ko: String,
}

impl From<BackendLocalizedText> for LocalizedText {
    fn from(text: BackendLocalizedText) -> Self {
        Self {
            en: text.en,
            ko: text.ko,
        }
    }
}

/// The install was accepted, and this is the operation to poll.
#[derive(SimpleObject)]
pub(crate) struct InstallServiceSuccess {
    /// The attempt's durable identity, which for an install is the submitted
    /// `requestKey`.
    operation_id: String,
    /// Whether the apply finished or was accepted for later reconciliation.
    disposition: DeployDisposition,
}

/// The update was accepted, and this is the operation to poll.
#[derive(SimpleObject)]
pub(crate) struct UpdateServiceSuccess {
    /// The attempt's durable identity.
    operation_id: String,
    /// Whether the apply finished or was accepted for later reconciliation.
    disposition: DeployDisposition,
}

/// The removal was accepted, and this is the operation to poll.
///
/// It carries no disposition because `remove` returns only an id.
#[derive(SimpleObject)]
pub(crate) struct RemoveServiceSuccess {
    /// The attempt's durable identity.
    operation_id: String,
}

/// A core-component update was accepted, and this is the operation to poll.
#[derive(SimpleObject)]
pub(crate) struct UpdateCoreComponentSuccess {
    /// The attempt's durable identity.
    operation_id: String,
    /// Whether the apply finished or was accepted for later reconciliation.
    disposition: DeployDisposition,
}

/// What `updateCoreComponent` answers with.
#[derive(Union)]
pub(crate) enum UpdateCoreComponentResult {
    Success(UpdateCoreComponentSuccess),
    CleanupPending(CleanupPending),
    RollbackUnsupported(RollbackUnsupported),
    BuildNotServable(BuildNotServable),
    ManifestFormatUnsupported(ManifestFormatUnsupported),
}

/// The one-time credential and command for bringing a host under management.
#[derive(SimpleObject)]
pub(crate) struct HostOnboardingTicket {
    /// The onboarding operation to poll.
    operation_id: String,
    /// The live one-time credential the operator supplies to the host.
    token: String,
    /// The one-liner the operator runs on the host.
    command: String,
    /// The granted absolute deadline at which the token expires.
    expires_at: Timestamp,
    /// The product namespace the operator passes to the host's join command
    /// as `--namespace`. It is not secret and is not part of `command`.
    namespace: String,
    /// The SHA-256 of the build's roxyd executable, for a `sha256sum -c`
    /// line. It is not secret.
    binary_sha256: String,
}

/// The request key already names an attempt submitted with a different
/// request.
///
/// It is non-retryable: the same submission produces the same refusal. A
/// repeat carrying the *same* request is not this — it is a success carrying
/// the first call's operation id.
#[derive(SimpleObject)]
pub(crate) struct RequestKeyReused {
    /// The key as submitted.
    request_key: String,
}

/// A teardown is still owed on the target, so a new operation on it cannot
/// start.
///
/// It is a mutation result rather than a read field because a client that read
/// the owed cleanup a moment earlier can still lose the race, and the
/// operation id is what lets a screen point at the cleanup instead of saying
/// "try again later".
#[derive(SimpleObject)]
pub(crate) struct CleanupPending {
    /// The host the teardown is owed on.
    host: String,
    /// The package-id the teardown is owed for.
    target: String,
    /// The instance the teardown is owed for. It is null when the refused
    /// install never allocated one.
    instance: Option<StringNumber<u32>>,
    /// The operation that owes it.
    operation_id: String,
}

/// The host advertises no rollback supervisor, so `ROLLBACK` cannot be
/// honoured on it.
///
/// It is a mutation result rather than an ordinary error because it is the one
/// pre-backend refusal the operator can act on from the form they submitted:
/// the remedy is to resubmit the same request with `HOLD`. A host that could
/// not be *asked* what it advertises is not this — that is an ordinary GraphQL
/// error, so a host that answered nothing and a host that answered nothing
/// legible never render alike.
#[derive(SimpleObject)]
pub(crate) struct RollbackUnsupported {
    /// The host whose advertised set lacks the capability.
    host: String,
    /// The capability tag the host does not advertise, so a client names what
    /// is missing rather than restating it.
    capability: String,
}

/// The store will not serve the build the request selected.
///
/// It typically means the build was withdrawn between reading the build list
/// and submitting, though a build that no longer matches the selector, or one
/// that is unverified or changed, is refused the same way. The remedy is to
/// refresh the build list and choose another build. A store that could not be
/// read is not this: that is an ordinary GraphQL error, retried as submitted.
#[derive(SimpleObject)]
pub(crate) struct BuildNotServable {
    /// The package-id the selection was for.
    pub(crate) target: String,
}

/// The target host's Host Agent cannot read the package's manifest format, so
/// the package was not sent.
///
/// The remedy is to update the host's Host Agent (roxyd) or to choose a build
/// whose manifest format it reads.
#[derive(SimpleObject)]
pub(crate) struct ManifestFormatUnsupported {
    /// The host whose Host Agent cannot read the package.
    pub(crate) host: String,
    /// The format version of the package's manifest.
    pub(crate) format_version: u32,
    /// The lowest manifest format version the host last reported reading.
    pub(crate) min: u32,
    /// The highest manifest format version the host last reported reading.
    pub(crate) max: u32,
}

/// The placement is the host's operational log collector, which node
/// operations do not update or remove.
///
/// The remedy is to update it from Operational log collectors, through
/// `updateSystemLogCollector`.
#[derive(SimpleObject)]
pub(crate) struct SystemInstance {
    /// The host the refused placement is on.
    host: String,
}

/// The target requires a configuration template. Choose a template.
#[derive(SimpleObject)]
pub(crate) struct ConfigTemplateRequired {
    target: String,
}

/// The target takes no configuration template. Drop the field.
#[derive(SimpleObject)]
pub(crate) struct ConfigTemplateNotApplicable {
    target: String,
}

/// The id is absent from the target's catalog. Refresh the template list.
#[derive(SimpleObject)]
pub(crate) struct UnknownConfigTemplate {
    target: String,
    config_template: String,
}

/// What `installService` answers with.
// Every other refusal — the guard, the per-host check, the class binding, a
// malformed request key, a malformed selector, an unparseable bind address, a
// capability set that could not be read, and every `DeployError` variant
// outside this list — is an ordinary GraphQL error. None of them is a state
// the install form renders.
#[derive(Union)]
pub(crate) enum InstallServiceResult {
    Success(InstallServiceSuccess),
    PortAllocationConflict(PortAllocationConflict),
    HostPortOccupied(HostPortOccupied),
    HostOccupancyUnavailable(HostOccupancyUnavailable),
    RequestKeyReused(RequestKeyReused),
    CleanupPending(CleanupPending),
    RollbackUnsupported(RollbackUnsupported),
    BuildNotServable(BuildNotServable),
    ConfigTemplateRequired(ConfigTemplateRequired),
    ConfigTemplateNotApplicable(ConfigTemplateNotApplicable),
    UnknownConfigTemplate(UnknownConfigTemplate),
    ManifestFormatUnsupported(ManifestFormatUnsupported),
}

/// What `updateService` answers with.
///
/// An update allocates nothing, so neither bind-address conflict and no
/// request-key refusal is reachable from it.
#[derive(Union)]
pub(crate) enum UpdateServiceResult {
    Success(UpdateServiceSuccess),
    CleanupPending(CleanupPending),
    RollbackUnsupported(RollbackUnsupported),
    BuildNotServable(BuildNotServable),
    ManifestFormatUnsupported(ManifestFormatUnsupported),
    SystemInstance(SystemInstance),
}

/// What `removeService` answers with.
///
/// A removal resolves no build, so no build-not-servable refusal is reachable
/// from it.
#[derive(Union)]
pub(crate) enum RemoveServiceResult {
    Success(RemoveServiceSuccess),
    CleanupPending(CleanupPending),
    SystemInstance(SystemInstance),
}

/// Refuses a target outside `permitted`, naming it, as an ordinary GraphQL
/// error.
///
/// The permitted set is a parameter rather than a hard-wired constant because
/// the guard tier and the package class are bound together at the resolver:
/// the module mutations pass [`MODULE_PACKAGE_IDS`] and the core-component
/// mutations pass `CORE_PACKAGE_IDS`, so one comparison site answers for both
/// tiers. A second site is how one target comes to have two classes.
///
/// `bootroot` is in neither list and is therefore refused everywhere.
///
/// # Errors
///
/// Returns an error naming `target` if `permitted` does not contain it.
pub(crate) fn bind_package_class(target: &str, permitted: &[&str]) -> Result<()> {
    if permitted.contains(&target) {
        Ok(())
    } else {
        Err(format!("{target} is not one of the package-ids this operation accepts").into())
    }
}

/// A secret file carried only for the duration of this request.
pub(crate) struct SecretFileInput {
    /// The file name, checked by the deployer.
    name: String,
    /// Standard base64 with padding. Never logged or included in diagnostics.
    content_base64: String,
}

impl std::fmt::Debug for SecretFileInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretFileInput")
            .field("name", &self.name)
            .field("content_base64", &"<redacted>")
            .finish()
    }
}

/// Holds secret files parsed without echoing malformed input values.
#[derive(Debug)]
pub(crate) struct SecretFilesInput(Vec<SecretFileInput>);

/// A list of secret-file objects with exactly two string fields: `name` and
/// `contentBase64` (standard base64 with padding). Omitted, null and empty lists
/// carry no secrets. Malformed shapes are rejected without displaying values.
#[Scalar]
impl ScalarType for SecretFilesInput {
    fn parse(value: Value) -> InputValueResult<Self> {
        // Typed list/input-object conversion can echo the entire secret-bearing
        // value on failure, even with `#[graphql(secret)]` on the argument.
        let invalid = || InputValueError::custom("invalid secretFiles shape");
        let Value::List(values) = value else {
            return Err(invalid());
        };
        let inputs = values
            .into_iter()
            .map(|value| {
                let Value::Object(mut fields) = value else {
                    return Err(invalid());
                };
                if fields.len() != 2 {
                    return Err(invalid());
                }
                let Some(Value::String(name)) = fields.shift_remove("name") else {
                    return Err(invalid());
                };
                let Some(Value::String(content_base64)) = fields.shift_remove("contentBase64")
                else {
                    return Err(invalid());
                };
                Ok(SecretFileInput {
                    name,
                    content_base64,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(inputs))
    }

    fn to_value(&self) -> Value {
        // This scalar is used only for input. Keep generic value rendering
        // redacted as well as Debug and request logging.
        Value::List(
            self.0
                .iter()
                .map(|input| {
                    async_graphql::value!({
                        "name": input.name,
                        "contentBase64": "<redacted>",
                    })
                })
                .collect(),
        )
    }
}

/// How applying a managed configuration ended.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(crate) enum ManagedConfigOutcome {
    Applied,
    Unchanged,
    Refused,
    UnhealthyRestored,
    UnhealthyNotRestored,
    Indeterminate,
}

/// The deployer's managed-config answer.
#[derive(SimpleObject)]
pub(crate) struct ApplyManagedConfigResult {
    outcome: ManagedConfigOutcome,
    digest: Option<String>,
    reason: Option<String>,
    last_exit_status: Option<i32>,
}

impl From<ManagedConfigApplyOutcome> for ApplyManagedConfigResult {
    fn from(answer: ManagedConfigApplyOutcome) -> Self {
        use ManagedConfigApplyOutcome as Answer;
        let (outcome, digest, reason, last_exit_status) = match answer {
            Answer::Applied { digest } => (ManagedConfigOutcome::Applied, digest, None, None),
            Answer::Unchanged { digest } => (ManagedConfigOutcome::Unchanged, digest, None, None),
            Answer::Refused { reason, digest } => (
                ManagedConfigOutcome::Refused,
                digest,
                Some(reason.as_str().to_string()),
                None,
            ),
            Answer::UnhealthyRestored {
                last_exit_status,
                digest,
            } => (
                ManagedConfigOutcome::UnhealthyRestored,
                digest,
                None,
                last_exit_status,
            ),
            Answer::UnhealthyNotRestored {
                last_exit_status,
                digest,
            } => (
                ManagedConfigOutcome::UnhealthyNotRestored,
                digest,
                None,
                last_exit_status,
            ),
            Answer::Indeterminate { digest } => {
                (ManagedConfigOutcome::Indeterminate, digest, None, None)
            }
        };
        Self {
            outcome,
            digest,
            reason,
            last_exit_status,
        }
    }
}

fn refusal(code: &'static str, message: impl Into<String>) -> async_graphql::Error {
    async_graphql::Error::new(message).extend_with(|_, extensions| extensions.set("code", code))
}

fn deploy_error(error: DeployError) -> async_graphql::Error {
    let code = match &error {
        DeployError::ManagedConfigUnsupported { .. } => MANAGED_CONFIG_UNSUPPORTED,
        DeployError::ManagedConfigInvalid { .. } => MANAGED_CONFIG_INVALID,
        DeployError::UnderMaintenance => return maintenance_refusal(),
        _ => return error.into(),
    };
    refusal(code, error.to_string())
}

fn managed_kind(target: &str) -> Option<ExternalServiceKind> {
    match target {
        "siro" => Some(ExternalServiceKind::Siro),
        "flared" => Some(ExternalServiceKind::Flared),
        _ => None,
    }
}

fn decode_secrets(target: &str, inputs: Option<SecretFilesInput>) -> Result<Vec<ManagedSecret>> {
    let inputs = inputs.map_or_else(Vec::new, |inputs| inputs.0);
    if managed_kind(target).is_none() && !inputs.is_empty() {
        return Err(refusal(
            SECRET_FILES_NOT_APPLICABLE,
            "secret files require siro or flared",
        ));
    }
    inputs
        .into_iter()
        .map(|input| {
            let content = STANDARD.decode(&input.content_base64).map_err(|_| {
                refusal(
                    INVALID_SECRET_FILE,
                    format!("invalid base64 for secret file {}", input.name),
                )
            })?;
            Ok(ManagedSecret {
                name: input.name,
                content,
            })
        })
        .collect()
}

fn managed_node(ctx: &Context<'_>, host: &str) -> Result<Option<review_database::Node>> {
    let store = get_store(ctx)?;
    for entry in store.node_map().iter(Direction::Forward, None) {
        let node = entry
            .map_err(|e| crate::graphql::store_failure::store_failure("cannot read deploy", &e))?;
        if node.profile.as_ref().is_some_and(|p| p.hostname == host) {
            return Ok(Some(node));
        }
    }
    Ok(None)
}

fn check_draft(row: Option<&review_database::ExternalService>) -> Result<()> {
    if row
        .and_then(|r| r.draft.as_ref())
        .is_none_or(|draft| draft.as_ref().is_empty())
    {
        return Err(refusal(
            MANAGED_CONFIG_DRAFT_MISSING,
            "managed configuration draft is missing",
        ));
    }
    Ok(())
}

fn check_managed_install(ctx: &Context<'_>, host: &str, kind: ExternalServiceKind) -> Result<()> {
    let node = managed_node(ctx, host)?;
    let mut rows = node
        .as_ref()
        .into_iter()
        .flat_map(|n| &n.external_services)
        .filter(|r| r.kind == kind);
    let row = rows.next();
    if rows.next().is_some() {
        return Err(refusal(
            MANAGED_CONFIG_DRAFT_MISSING,
            "managed configuration requires exactly one row",
        ));
    }
    check_draft(row)?;
    if kind == ExternalServiceKind::Siro {
        for entry in get_store(ctx)?.node_map().iter(Direction::Forward, None) {
            if entry
                .map_err(|e| {
                    crate::graphql::store_failure::store_failure("cannot read deploy", &e)
                })?
                .external_services
                .iter()
                .any(|r| r.kind == kind && r.instance.is_some())
            {
                return Err(refusal(SIRO_ALREADY_INSTALLED, "Siro is already installed"));
            }
        }
    } else if row.is_some_and(|r| r.instance.is_some()) {
        return Err(refusal(
            FLARED_ALREADY_ON_HOST,
            "flared is already installed on this host",
        ));
    }
    Ok(())
}

async fn check_managed_support(
    ctx: &Context<'_>,
    host: &str,
    install_kind: Option<ExternalServiceKind>,
) -> Result<bool> {
    let caps = ctx.data::<SharedAgentManager>()?.capabilities(host).await?;
    if let Some(kind) = install_kind {
        let macos = caps.contains(PLATFORM_MACOS_AARCH64);
        if (kind == ExternalServiceKind::Flared) != macos {
            return Err(refusal(
                PLATFORM_NOT_SUPPORTED,
                "managed service is not supported on this platform",
            ));
        }
    }
    Ok(caps.contains(MANAGED_CONFIG))
}

/// Refuses both-set and neither-set, as an ordinary GraphQL error.
///
/// This is the only [`BuildSelectorInput`] conversion in the crate, so the
/// "exactly one field set" rule has exactly one enforcement point and nothing
/// downstream can hold a selector that breaks it.
///
/// # Errors
///
/// Returns an error if both `version` and `commit` are set, or neither is.
pub(crate) fn build_selector(input: BuildSelectorInput) -> Result<BuildSelector> {
    match (input.version, input.commit) {
        (Some(version), None) => Ok(BuildSelector::Version(version)),
        (None, Some(commit)) => Ok(BuildSelector::Commit(commit)),
        (Some(_), Some(_)) => {
            Err("buildSelector sets both version and commit; exactly one is required".into())
        }
        (None, None) => {
            Err("buildSelector sets neither version nor commit; exactly one is required".into())
        }
    }
}

/// Returns whether `key` is a `UUIDv4` in canonical hyphenated form, which is
/// lowercase.
///
/// Lowercase is part of the rule rather than a nicety: review keys the attempt
/// ledger on the submitted byte string, so accepting uppercase would let one
/// UUID arrive as two request keys, each finding no row under the other and
/// each starting its own install.
//
// This restates `review-database`'s private `fn is_uuid_v4` — `d220eb9`,
// `src/tables/operation_attempt.rs:521`, which is the same rule at the same
// line under the `698254e` revision this crate pins — rule for rule, so the
// two can be compared side by side. It is restated rather than called because
// upstream declares it without `pub` and leaves it out of the `src/tables.rs`
// re-export list; its public callers, `Table::resolve_request_key` and
// `Table::create_or_resolve`, each read or write the ledger, and this layer
// does not cross that boundary.
fn is_uuid_v4(key: &str) -> bool {
    if key.len() != UUID_LEN {
        return false;
    }
    let bytes = key.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return false;
            }
        } else if !matches!(byte, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    // The version nibble is `4`, and the variant nibble is one of `8`, `9`,
    // `a` or `b`.
    bytes.get(14) == Some(&b'4') && matches!(bytes.get(19), Some(b'8' | b'9' | b'a' | b'b'))
}

/// Refuses a request key that is not a canonical `UUIDv4`, in the ledger's own
/// words.
///
/// A missing or malformed key is refused and never defaulted: a default would
/// silently restore the collision the key exists to prevent. The refusal is an
/// ordinary GraphQL error rather than a union member because malformedness is
/// decidable here from the string alone, before anything is attempted, while
/// reuse is review's answer about its own ledger.
fn check_request_key(request_key: &str) -> Result<()> {
    if is_uuid_v4(request_key) {
        Ok(())
    } else {
        Err(RequestKeyError::MalformedRequestKey {
            request_key: request_key.to_string(),
        }
        .to_string()
        .into())
    }
}

/// Converts the submitted bind addresses, parsing each address.
///
/// The list is preserved in order and multiplicity, with each `listener_key`
/// byte for byte: review refuses a duplicate listener key at its own boundary
/// and can only refuse what reaches it, so nothing here sorts, deduplicates or
/// folds the list into a map. What the parse does not preserve is the textual
/// spelling of an address, because `[::1]:80` and `[0:0:0:0:0:0:0:1]:80` are
/// one `SocketAddr` and only one spelling can come back out.
fn bind_addrs(submitted: Option<Vec<BindAddrInput>>) -> Result<Option<Vec<BackendBindAddrInput>>> {
    submitted
        .map(|list| {
            list.into_iter()
                .map(|entry| BackendBindAddrInput::try_from(entry).map_err(Into::into))
                .collect::<Result<Vec<_>>>()
        })
        .transpose()
}

/// Builds the [`CleanupPending`] member from the payload of
/// [`DeployError::CleanupPending`].
///
/// The parameter list is that variant's payload verbatim, so a field added to
/// the variant stops the call sites compiling rather than being dropped.
pub(crate) fn cleanup_pending(
    host: String,
    target: String,
    instance: Option<u32>,
    operation_id: OperationId,
) -> CleanupPending {
    CleanupPending {
        host,
        target,
        instance: instance.map(StringNumber),
        operation_id: operation_id.into_inner(),
    }
}

/// Answers whether the submitted failure policy may go to `host`, refusing
/// `ROLLBACK` on a host that advertises no rollback supervisor.
///
/// `Ok(None)` means the operation proceeds. `Ok(Some(_))` is the refusal, which
/// each caller renders as its own union's [`RollbackUnsupported`] member.
///
/// The set is read here, on every invocation that asks for a rollback, and
/// never cached: it is live state that stops being true the moment the
/// supervisor stops answering. `HOLD` reads nothing at all, because nothing
/// about it turns on the answer.
///
/// An empty set is refused exactly as a non-empty one lacking the tag is.
/// `review-protocol` documents an empty set as the agent having advertised
/// nothing, the peer too old to send the field included, and a host that
/// cannot say it has a rollback supervisor is a host whose rollback nothing
/// can rely on.
///
/// # Errors
///
/// Returns an error if the capability set cannot be read. A host that could
/// not be asked is never reported as a host that answered no, and a failed
/// read is never an implicit grant.
pub(crate) async fn check_rollback_support(
    ctx: &Context<'_>,
    host: &str,
    on_failure: FailurePolicy,
) -> Result<Option<RollbackUnsupported>> {
    if !matches!(on_failure, FailurePolicy::Rollback) {
        return Ok(None);
    }
    let agents = ctx.data::<SharedAgentManager>()?;
    if agents
        .capabilities(host)
        .await?
        .contains(ROLLBACK_SUPERVISOR)
    {
        Ok(None)
    } else {
        Ok(Some(RollbackUnsupported {
            host: host.to_string(),
            capability: ROLLBACK_SUPERVISOR.to_string(),
        }))
    }
}

#[Object]
impl OnboardingQuery {
    /// Returns the roxyd build each connected host reports running, offered as
    /// copy candidates for `onboardHost`.
    ///
    /// It is a snapshot at read time, which `onboardHost` does not check
    /// against.
    ///
    /// # Errors
    ///
    /// Returns an error if the hosts could not be enumerated.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn running_roxyd_builds(&self, ctx: &Context<'_>) -> Result<Vec<RunningRoxydBuild>> {
        info_with_caller!(ctx, "Running roxyd builds requested");
        let onboarder = ctx.data::<BoxedHostOnboarder>()?;
        let running = onboarder.running_roxyd_builds().await?;
        Ok(running.into_iter().map(RunningRoxydBuild::from).collect())
    }

    /// Returns the builds the store serves for `packageId`, release and test
    /// alike, offered as the choices a build selector may name.
    ///
    /// The list is newest first in the release order: by version
    /// (`MAJOR.MINOR.PATCH`, compared numerically; a test build labelled
    /// otherwise takes the highest release version accepted before it), then
    /// a test build above a release build of the same version, then later
    /// acceptance above earlier. So the test builds labelled with a version
    /// come, newest first, after the next release build and before that
    /// version's own release build. The first entry with `release` set is the
    /// latest build; test builds are never latest.
    ///
    /// Only a module or core-component package-id is accepted. A core
    /// package-id additionally requires a System Administrator, as updating
    /// one does; a Security Administrator asking for one is refused with the
    /// same `Forbidden` the field guard gives, so the refusal reveals nothing
    /// about the store. An empty list means the store serves no build of the
    /// package.
    ///
    /// # Errors
    ///
    /// Returns an error if `packageId` is not a module or core-component
    /// package-id, if the caller may not list it, or if the store could not
    /// be read or still has a build of the package pending verification.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn store_build_list(
        &self,
        ctx: &Context<'_>,
        package_id: String,
    ) -> Result<Vec<StoreBuild>> {
        // Both classes are bound through `bind_package_class`, so a target
        // outside both is refused by it, naming the target, before the
        // core-only role check or the backend. A core package-id then needs
        // the guard `updateCoreComponent` carries.
        if bind_package_class(&package_id, &MODULE_PACKAGE_IDS).is_err() {
            bind_package_class(&package_id, &CORE_PACKAGE_IDS)?;
            RoleGuard::new(Role::SystemAdministrator).check(ctx).await?;
        }

        info_with_caller!(ctx, "Store build list of {package_id} requested");
        let deployer = ctx.data::<SharedPackageDeployer>()?;
        let builds = deployer.servable_builds(&package_id).await?;
        Ok(builds.into_iter().map(StoreBuild::from).collect())
    }

    /// Returns the configuration templates for a module package-id.
    ///
    /// `required` means an install must name a template. `templates` is in
    /// the catalog's declared order and may be empty; a required target with
    /// an empty list cannot be installed yet. No template body is ever returned.
    ///
    /// # Errors
    ///
    /// Returns an error if the target is not a module package-id, the caller
    /// may not list it, or the catalog could not be read.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn config_templates(
        &self,
        ctx: &Context<'_>,
        target: String,
    ) -> Result<ConfigTemplateList> {
        bind_package_class(&target, &MODULE_PACKAGE_IDS)?;
        info_with_caller!(ctx, "Configuration templates of {target} requested");
        let deployer = ctx.data::<SharedPackageDeployer>()?;
        Ok(deployer.config_templates(&target).await?.into())
    }
}

#[Object]
impl DeployMutation {
    /// Installs `target` on `host` as a newly allocated instance and returns
    /// the operation to poll.
    ///
    /// It takes no `instance`: review picks the next free instance number and
    /// this instance's addresses, which is why the mutation instead carries a
    /// client-minted `requestKey` that becomes the attempt's durable
    /// idempotency key. The client generates that key once per install the
    /// operator initiated, so a double-click carries the same value — and
    /// comes back as the same success — while a deliberate "add another
    /// instance" carries a new one.
    ///
    /// `bindAddrs` is optional. Absent means "no listening addresses to set",
    /// which is every component review's catalog does not list.
    ///
    /// `configTemplate` names the first-install configuration template from
    /// `configTemplates(target)`. Absent means none; review decides whether
    /// the target requires one and whether the id exists.
    ///
    /// `runAsRoot` asks for the instance to run as root. Whether the build
    /// accepts it is review's answer; a refusal is an ordinary GraphQL error.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer of the node whose applied hostname is `host` is unfinished,
    /// also while it is stopped.
    ///
    /// Managed services use the saved draft and optional secret files. A repeated
    /// request key bypasses node-state checks and is resolved by the deployer.
    // The argument list is the mutation's published contract, so it is not a
    // parameter count to reduce: folding the arguments into an input object would
    // change the schema. The length is one arm per member of the install
    // union, each mapping a `DeployError` variant to its object; splitting
    // the match would scatter that one-to-one mapping.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn install_service(
        &self,
        ctx: &Context<'_>,
        host: String,
        target: String,
        build_selector: BuildSelectorInput,
        #[graphql(default_with = "FailurePolicy::Rollback")] on_failure: FailurePolicy,
        bind_addrs: Option<Vec<BindAddrInput>>,
        config_template: Option<String>,
        request_key: String,
        #[graphql(default)] run_as_root: bool,
        #[graphql(secret)] secret_files: Option<SecretFilesInput>,
    ) -> Result<InstallServiceResult> {
        customer_access::check_hostname_access(ctx, &host)?;
        customer_deletion_guard::check_host(&*get_store(ctx)?, &host)?;
        bind_package_class(&target, &MODULE_PACKAGE_IDS)?;
        check_request_key(&request_key)?;
        let kind = managed_kind(&target);
        if kind.is_some() {
            if bind_addrs.is_some() || config_template.is_some() {
                return Err(refusal(
                    MANAGED_CONFIG_TARGET,
                    "managed services take no bindAddrs or configTemplate",
                ));
            }
            if run_as_root {
                return Err(refusal(
                    RUN_AS_ROOT_NOT_ALLOWED,
                    "managed services cannot run as root",
                ));
            }
        }
        let secrets = decode_secrets(&target, secret_files)?;
        let repeated = kind.is_some()
            && get_store(ctx)?
                .operation_attempt_map()
                .get(&request_key)
                .map_err(|e| {
                    crate::graphql::store_failure::store_failure("cannot read deploy", &e)
                })?
                .is_some();
        if let Some(kind) = kind.filter(|_| !repeated) {
            check_managed_install(ctx, &host, kind)?;
            if !check_managed_support(ctx, &host, Some(kind)).await? {
                return Err(refusal(
                    MANAGED_CONFIG_UNSUPPORTED,
                    "host does not support managed configuration",
                ));
            }
        }
        let selector = self::build_selector(build_selector)?;
        let addrs = self::bind_addrs(bind_addrs)?;
        if !repeated && let Some(refusal) = check_rollback_support(ctx, &host, on_failure).await? {
            return Ok(InstallServiceResult::RollbackUnsupported(refusal));
        }

        let deployer = ctx.data::<SharedPackageDeployer>()?;
        // The request is recorded before the call rather than after it, so a
        // privileged operation a scoped operator asked for is in the log
        // whatever review answers: a refusal is exactly the case an audit
        // reads back.
        if run_as_root {
            info_with_caller!(ctx, "Install of {target} as root requested on {host}");
        } else {
            info_with_caller!(ctx, "Install of {target} requested on {host}");
        }
        match deployer
            .install(
                &host,
                &target,
                selector,
                on_failure.into(),
                addrs,
                config_template,
                &request_key,
                run_as_root,
                secrets,
            )
            .await
        {
            Ok((outcome, operation_id)) => {
                Ok(InstallServiceResult::Success(InstallServiceSuccess {
                    operation_id: operation_id.into_inner(),
                    disposition: outcome.into(),
                }))
            }
            Err(DeployError::PortAllocationConflict {
                host,
                transport,
                port,
                owner,
            }) => Ok(InstallServiceResult::PortAllocationConflict(
                port_allocation_conflict(host, transport, port, owner),
            )),
            Err(DeployError::HostPortOccupied {
                listener_key,
                transport,
                port,
            }) => Ok(InstallServiceResult::HostPortOccupied(host_port_occupied(
                listener_key,
                transport,
                port,
            ))),
            Err(DeployError::HostOccupancyUnavailable { host, reason }) => {
                Ok(InstallServiceResult::HostOccupancyUnavailable(
                    host_occupancy_unavailable(host, reason),
                ))
            }
            Err(DeployError::RequestKey(RequestKeyError::RequestKeyReused { request_key })) => {
                Ok(InstallServiceResult::RequestKeyReused(RequestKeyReused {
                    request_key,
                }))
            }
            Err(DeployError::CleanupPending {
                host,
                target,
                instance,
                operation_id,
            }) => Ok(InstallServiceResult::CleanupPending(cleanup_pending(
                host,
                target,
                instance,
                operation_id,
            ))),
            Err(DeployError::BuildNotServable { target }) => {
                Ok(InstallServiceResult::BuildNotServable(BuildNotServable {
                    target,
                }))
            }
            Err(DeployError::ConfigTemplateRequired { target }) => Ok(
                InstallServiceResult::ConfigTemplateRequired(ConfigTemplateRequired { target }),
            ),
            Err(DeployError::ConfigTemplateNotApplicable { target }) => {
                Ok(InstallServiceResult::ConfigTemplateNotApplicable(
                    ConfigTemplateNotApplicable { target },
                ))
            }
            Err(DeployError::UnknownConfigTemplate {
                target,
                config_template,
            }) => Ok(InstallServiceResult::UnknownConfigTemplate(
                UnknownConfigTemplate {
                    target,
                    config_template,
                },
            )),
            Err(DeployError::ManifestFormatUnsupported {
                host,
                format_version,
                min,
                max,
            }) => Ok(InstallServiceResult::ManifestFormatUnsupported(
                ManifestFormatUnsupported {
                    host,
                    format_version,
                    min,
                    max,
                },
            )),
            Err(DeployError::UnderMaintenance) => Err(maintenance_refusal()),
            Err(e) => Err(deploy_error(e)),
        }
    }

    /// Updates the build of an existing instance and returns the operation to
    /// poll.
    ///
    /// The identity already exists, so nothing is allocated or registered
    /// here. `instance` is the number the UI read from the row it acted on,
    /// never typed by an operator; whether it names an instance that exists is
    /// review's answer for other targets. Managed services must have a matching
    /// saved row and a nonempty draft.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer of the node whose applied hostname is `host` is unfinished,
    /// also while it is stopped.
    ///
    /// Managed services require a saved draft for this instance and a host
    /// advertising managed-config support, and may carry new secret files.
    // These independent arguments are the published GraphQL contract; grouping
    // them into an input object would change that contract.
    #[allow(clippy::too_many_arguments)]
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_service(
        &self,
        ctx: &Context<'_>,
        host: String,
        target: String,
        instance: StringNumber<u32>,
        build_selector: BuildSelectorInput,
        #[graphql(default_with = "FailurePolicy::Rollback")] on_failure: FailurePolicy,
        #[graphql(secret)] secret_files: Option<SecretFilesInput>,
    ) -> Result<UpdateServiceResult> {
        customer_access::check_hostname_access(ctx, &host)?;
        customer_deletion_guard::check_host(&*get_store(ctx)?, &host)?;
        bind_package_class(&target, &MODULE_PACKAGE_IDS)?;
        let secrets = decode_secrets(&target, secret_files)?;
        if let Some(kind) = managed_kind(&target) {
            let node = managed_node(ctx, &host)?;
            check_draft(node.as_ref().and_then(|n| {
                n.external_services
                    .iter()
                    .find(|r| r.kind == kind && r.instance == Some(instance.0))
            }))?;
            if !check_managed_support(ctx, &host, None).await? {
                return Err(refusal(
                    MANAGED_CONFIG_UNSUPPORTED,
                    "host does not support managed configuration",
                ));
            }
        }
        let selector = self::build_selector(build_selector)?;
        if let Some(refusal) = check_rollback_support(ctx, &host, on_failure).await? {
            return Ok(UpdateServiceResult::RollbackUnsupported(refusal));
        }

        let deployer = ctx.data::<SharedPackageDeployer>()?;
        // Logged before the call, for the same reason as in `install_service`.
        info_with_caller!(ctx, "Update of {target} requested on {host}");
        match deployer
            .update(
                &host,
                &target,
                Some(instance.0),
                selector,
                on_failure.into(),
                secrets,
            )
            .await
        {
            Ok((outcome, operation_id)) => Ok(UpdateServiceResult::Success(UpdateServiceSuccess {
                operation_id: operation_id.into_inner(),
                disposition: outcome.into(),
            })),
            Err(DeployError::CleanupPending {
                host,
                target,
                instance,
                operation_id,
            }) => Ok(UpdateServiceResult::CleanupPending(cleanup_pending(
                host,
                target,
                instance,
                operation_id,
            ))),
            Err(DeployError::BuildNotServable { target }) => {
                Ok(UpdateServiceResult::BuildNotServable(BuildNotServable {
                    target,
                }))
            }
            Err(DeployError::ManifestFormatUnsupported {
                host,
                format_version,
                min,
                max,
            }) => Ok(UpdateServiceResult::ManifestFormatUnsupported(
                ManifestFormatUnsupported {
                    host,
                    format_version,
                    min,
                    max,
                },
            )),
            Err(DeployError::SystemInstance { host }) => {
                Ok(UpdateServiceResult::SystemInstance(SystemInstance { host }))
            }
            Err(DeployError::UnderMaintenance) => Err(maintenance_refusal()),
            Err(e) => Err(deploy_error(e)),
        }
    }

    /// Applies a managed service's saved draft, or rotates only its secret files.
    /// Repeated request keys are resolved by the deployer without node-state
    /// checks. Customer access and deletion guards still apply to every request.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn apply_managed_config(
        &self,
        ctx: &Context<'_>,
        host: String,
        target: String,
        #[graphql(secret)] secret_files: Option<SecretFilesInput>,
        #[graphql(default_with = "Some(false)")] secrets_only: Option<bool>,
        request_key: String,
    ) -> Result<ApplyManagedConfigResult> {
        let secrets_only = secrets_only.unwrap_or(false);
        customer_access::check_hostname_access(ctx, &host)?;
        customer_deletion_guard::check_host(&*get_store(ctx)?, &host)?;
        let kind = managed_kind(&target).ok_or("target must be siro or flared")?;
        check_request_key(&request_key)?;
        let secrets = decode_secrets(&target, secret_files)?;
        if secrets_only && secrets.is_empty() {
            return Err(refusal(
                SECRET_FILES_REQUIRED,
                "secrets-only apply requires secret files",
            ));
        }
        let attempt = get_store(ctx)?
            .operation_attempt_map()
            .get(&request_key)
            .map_err(|e| crate::graphql::store_failure::store_failure("cannot read deploy", &e))?;
        let instance = if let Some(attempt) = attempt {
            attempt.instance.unwrap_or(0)
        } else {
            let node = managed_node(ctx, &host)?;
            let row = node.as_ref().and_then(|n| {
                n.external_services
                    .iter()
                    .find(|r| r.kind == kind && r.instance.is_some())
            });
            let instance = row.and_then(|r| r.instance).ok_or_else(|| {
                refusal(SERVICE_NOT_INSTALLED, "managed service is not installed")
            })?;
            if !secrets_only {
                check_draft(row)?;
            }
            if !check_managed_support(ctx, &host, None).await? {
                return Ok(ManagedConfigApplyOutcome::Refused {
                    reason: ManagedConfigRefusal::ManagedConfigUnsupported,
                    digest: None,
                }
                .into());
            }
            instance
        };
        info_with_caller!(
            ctx,
            "Managed configuration apply of {target} requested on {host}"
        );
        ctx.data::<SharedPackageDeployer>()?
            .apply_managed_config(
                &host,
                &target,
                instance,
                secrets,
                secrets_only,
                &request_key,
            )
            .await
            .map(Into::into)
            .map_err(deploy_error)
    }

    /// Removes an existing instance and returns the operation to poll.
    ///
    /// Confirming the removal with the operator is a UI concern.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer of the node whose applied hostname is `host` is unfinished,
    /// also while it is stopped.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_service(
        &self,
        ctx: &Context<'_>,
        host: String,
        target: String,
        instance: StringNumber<u32>,
    ) -> Result<RemoveServiceResult> {
        customer_access::check_hostname_access(ctx, &host)?;
        customer_deletion_guard::check_host(&*get_store(ctx)?, &host)?;
        bind_package_class(&target, &MODULE_PACKAGE_IDS)?;

        let deployer = ctx.data::<SharedPackageDeployer>()?;
        // Logged before the call, for the same reason as in `install_service`.
        info_with_caller!(ctx, "Removal of {target} requested on {host}");
        match deployer.remove(&host, &target, Some(instance.0)).await {
            Ok(operation_id) => Ok(RemoveServiceResult::Success(RemoveServiceSuccess {
                operation_id: operation_id.into_inner(),
            })),
            Err(DeployError::CleanupPending {
                host,
                target,
                instance,
                operation_id,
            }) => Ok(RemoveServiceResult::CleanupPending(cleanup_pending(
                host,
                target,
                instance,
                operation_id,
            ))),
            Err(DeployError::SystemInstance { host }) => {
                Ok(RemoveServiceResult::SystemInstance(SystemInstance { host }))
            }
            Err(DeployError::UnderMaintenance) => Err(maintenance_refusal()),
            Err(e) => Err(e.into()),
        }
    }

    /// Updates a control-plane component and returns the operation to poll.
    ///
    /// Core components have no instance dimension. Registry existence and a
    /// singleton component's fixed host are review's answers, reached through
    /// the one backend call rather than checked against a second source here.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn update_core_component(
        &self,
        ctx: &Context<'_>,
        component: String,
        host: String,
        build_selector: BuildSelectorInput,
        #[graphql(default_with = "FailurePolicy::Rollback")] on_failure: FailurePolicy,
    ) -> Result<UpdateCoreComponentResult> {
        bind_package_class(&component, &backend::CORE_PACKAGE_IDS)?;
        let selector = self::build_selector(build_selector)?;
        if let Some(refusal) = check_rollback_support(ctx, &host, on_failure).await? {
            return Ok(UpdateCoreComponentResult::RollbackUnsupported(refusal));
        }

        let deployer = ctx.data::<SharedPackageDeployer>()?;
        info_with_caller!(ctx, "Update of {component} requested on {host}");
        match deployer
            .update(
                &host,
                &component,
                None,
                selector,
                on_failure.into(),
                Vec::new(),
            )
            .await
        {
            Ok((outcome, operation_id)) => Ok(UpdateCoreComponentResult::Success(
                UpdateCoreComponentSuccess {
                    operation_id: operation_id.into_inner(),
                    disposition: outcome.into(),
                },
            )),
            Err(DeployError::CleanupPending {
                host,
                target,
                instance,
                operation_id,
            }) => Ok(UpdateCoreComponentResult::CleanupPending(cleanup_pending(
                host,
                target,
                instance,
                operation_id,
            ))),
            Err(DeployError::BuildNotServable { target }) => Ok(
                UpdateCoreComponentResult::BuildNotServable(BuildNotServable { target }),
            ),
            Err(DeployError::ManifestFormatUnsupported {
                host,
                format_version,
                min,
                max,
            }) => Ok(UpdateCoreComponentResult::ManifestFormatUnsupported(
                ManifestFormatUnsupported {
                    host,
                    format_version,
                    min,
                    max,
                },
            )),
            Err(DeployError::UnderMaintenance) => Err(maintenance_refusal()),
            Err(e) => Err(e.into()),
        }
    }

    /// Starts onboarding a host with the roxyd build the operator confirmed
    /// and returns its one-time ticket.
    ///
    /// The build is passed through unchanged, never chosen or defaulted here;
    /// `runningRoxydBuilds` lists the builds on offer.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn onboard_host(
        &self,
        ctx: &Context<'_>,
        host: String,
        build: OnboardBuildInput,
    ) -> Result<HostOnboardingTicket> {
        let OnboardBuildInput { version, commit } = build;
        if version.is_empty() {
            return Err("build.version is empty".into());
        }
        if commit.is_empty() {
            return Err("build.commit is empty".into());
        }
        let onboarder = ctx.data::<BoxedHostOnboarder>()?;
        // Logged before the call, for the same reason as in `install_service`,
        // and the reason weighs most here: this is the only one of the five
        // that mints a bootroot identity and the only one with no customer
        // scoping, so a refused attempt is the record an audit comes looking
        // for. The token does not exist yet at this point, which is how the
        // line stays free of it.
        info_with_caller!(
            ctx,
            "Onboarding of {host} with roxyd {version} ({commit}) requested"
        );
        let build = BuildId { version, commit };
        let (ticket, operation_id): (BackendHostOnboardingTicket, OperationId) =
            onboarder.onboard_host(&host, &build).await?;
        let (token, command, expires_at, namespace, binary_sha256) = ticket.into_parts();
        Ok(HostOnboardingTicket {
            operation_id: operation_id.into_inner(),
            token: token.expose(),
            command,
            expires_at: expires_at.into(),
            namespace,
            binary_sha256,
        })
    }
}

#[cfg(test)]
mod tests;
