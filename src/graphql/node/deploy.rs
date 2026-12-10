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
//! Nothing here reads a store or the attempt ledger. Which instance an install
//! allocates, whether an instance exists, how single-flight derives its key and
//! what a repeated request key resolves to are all review's answers, reached
//! through that one call.

use async_graphql::{
    Context, Enum, ErrorExtensions, Guard, InputObject, Object, Result, SimpleObject, StringNumber,
    Union,
};
use review_database::{BuildSelector, RequestKeyError};
use review_protocol::types::capability::ROLLBACK_SUPERVISOR;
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
        MODULE_PACKAGE_IDS, OperationId, RunningRoxydBuild as BackendRunningRoxydBuild,
        ServableBuild,
    },
    info_with_caller,
    maintenance::maintenance_refusal,
};

/// The byte length of a `UUIDv4` in canonical hyphenated form.
const UUID_LEN: usize = 36;

/// The `extensions.code` of an install or update of a managed-config target
/// refused because this build cannot send a managed config yet.
const MANAGED_CONFIG_UNSUPPORTED: &str = "MANAGED_CONFIG_UNSUPPORTED";

/// The module package-ids whose configuration is a managed config, which an
/// install or update has to carry and this build cannot send yet.
const MANAGED_CONFIG_PACKAGE_IDS: [&str; 2] = ["siro", "flared"];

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

/// Refuses an install or update of a managed-config target, `siro` or
/// `flared`, with `MANAGED_CONFIG_UNSUPPORTED`.
///
/// Installing or updating one sends its managed config, which this build
/// cannot send yet, so the request is refused before anything reaches review.
/// A removal sends no config and is not refused.
///
/// # Errors
///
/// Returns an error if `target` is a managed-config target.
fn check_managed_config_target(target: &str) -> Result<()> {
    if MANAGED_CONFIG_PACKAGE_IDS.contains(&target) {
        Err(async_graphql::Error::new(format!(
            "managed-config install of {target} is not supported yet"
        ))
        .extend_with(|_, extensions| extensions.set("code", MANAGED_CONFIG_UNSUPPORTED)))
    } else {
        Ok(())
    }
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
    /// Refused with `MANAGED_CONFIG_UNSUPPORTED`, before anything is sent to
    /// review, when `target` is `siro` or `flared`: installing either carries
    /// a managed config, which this build cannot send yet.
    // The argument list is the mutation's published contract, so it is not a
    // parameter count to reduce: folding the eight into an input object would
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
    ) -> Result<InstallServiceResult> {
        customer_access::check_hostname_access(ctx, &host)?;
        customer_deletion_guard::check_host(&*get_store(ctx)?, &host)?;
        bind_package_class(&target, &MODULE_PACKAGE_IDS)?;
        check_managed_config_target(&target)?;
        check_request_key(&request_key)?;
        let selector = self::build_selector(build_selector)?;
        let addrs = self::bind_addrs(bind_addrs)?;
        if let Some(refusal) = check_rollback_support(ctx, &host, on_failure).await? {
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
            Err(e) => Err(e.into()),
        }
    }

    /// Updates the build of an existing instance and returns the operation to
    /// poll.
    ///
    /// The identity already exists, so nothing is allocated or registered
    /// here. `instance` is the number the UI read from the row it acted on,
    /// never typed by an operator; whether it names an instance that exists is
    /// review's answer, and this resolver performs no existence check of its
    /// own.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer of the node whose applied hostname is `host` is unfinished,
    /// also while it is stopped.
    ///
    /// Refused with `MANAGED_CONFIG_UNSUPPORTED`, before anything is sent to
    /// review, when `target` is `siro` or `flared`, as `installService` is.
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
    ) -> Result<UpdateServiceResult> {
        customer_access::check_hostname_access(ctx, &host)?;
        customer_deletion_guard::check_host(&*get_store(ctx)?, &host)?;
        bind_package_class(&target, &MODULE_PACKAGE_IDS)?;
        check_managed_config_target(&target)?;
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
            Err(e) => Err(e.into()),
        }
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
            .update(&host, &component, None, selector, on_failure.into())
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
mod tests {
    use std::{
        io::{self, Write},
        net::SocketAddr,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use assert_json_diff::assert_json_eq;
    use review_database::{
        Agent, AgentKind, AgentStatus, BuildSelector, Lifecycle, ListenerBinding,
        ListenerTransport, Node, NodeProfile, PortOwner, RequestKeyError, Role,
    };
    use review_protocol::types::{
        capability::{NODE_PACKAGE, ROLLBACK_SUPERVISOR},
        node::{
            BootstrapMaterial, DeliveryMode, FailurePolicy as BackendFailurePolicy, PackageState,
        },
    };
    use serde_json::json;
    use tracing_subscriber::fmt::MakeWriter;

    use super::{BuildSelectorInput, bind_package_class, build_selector, is_uuid_v4};
    use crate::{
        backend::{
            BindAddrInput as BackendBindAddrInput, BuildId, CORE_PACKAGE_IDS,
            ConfigTemplateCatalog, ConfigTemplateSummary, DeployError, DeployOutcome,
            HostOnboarder, HostOnboardingTicket as BackendHostOnboardingTicket, JoinToken,
            LocalizedText as BackendLocalizedText, MODULE_PACKAGE_IDS, OperationId,
            PackageDeployer, RunningRoxydBuild as BackendRunningRoxydBuild, ServableBuild,
        },
        graphql::{
            BoxedHostOnboarder, Mutation, Query, RoleGuard, Schema, SharedAgentManager,
            SharedPackageDeployer, Subscription, TestSchema,
        },
    };

    /// A canonical `UUIDv4`, which is what a client mints per install.
    const REQUEST_KEY: &str = "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e";

    /// The operation id the stub answers an update or a removal with. An
    /// install answers with the submitted key instead, which is what review
    /// does.
    const OPERATION_ID: &str = "11111111-2222-4333-8444-555555555555";

    const ONBOARD_OPERATION_ID: &str = "99999999-8888-4777-8666-555555555555";
    const JOIN_TOKEN: &str = "one-time-token-that-must-stay-secret";
    const ONBOARD_COMMAND: &str = "roxyd join --token-file /run/review/token";
    const EXPIRES_AT_SECOND: i64 = 1_700_000_123;
    /// Deliberately not a value this crate could have produced itself, so a
    /// resolver that composed or defaulted a namespace would not match it.
    const ONBOARD_NAMESPACE: &str = "onboarder-supplied-namespace";
    /// The executable hash a successful ticket carries, which the resolver
    /// must pass through as it arrived.
    const ONBOARD_BINARY_SHA256: &str =
        "a3f1c2d4e5b6a7980f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a6978";
    /// The roxyd build the existing onboarding tests submit.
    const ONBOARD_VERSION: &str = "0.9.1";
    const ONBOARD_COMMIT: &str = "4ffc661e0b2d3c4a5f6e7d8c9b0a1f2e3d4c5b6a";

    /// The key a `RequestKeyReused` refusal carries. It is deliberately not
    /// [`REQUEST_KEY`], so a resolver that rendered its own argument instead of
    /// the variant's field would fail the assertion.
    const REUSED_KEY: &str = "cccccccc-dddd-4eee-8fff-000000000001";

    /// Backend error fields deliberately distinct from every submitted value.
    const TEMPLATE_TARGET: &str = "backend-template-target";
    const UNKNOWN_TEMPLATE: &str = "backend-unknown-template";

    /// The target a `BuildNotServable` refusal carries. It is deliberately not
    /// a target any test submits, so a resolver that rendered its own argument
    /// instead of the variant's field would fail the assertion.
    const UNSERVABLE_TARGET: &str = "unservable-target";

    /// The host a `SystemInstance` refusal carries. It is deliberately not a
    /// host any test submits, so a resolver that rendered its own argument
    /// instead of the variant's field would fail the assertion.
    const SYSTEM_INSTANCE_HOST: &str = "system-instance-host";

    /// The targets outside the module class every mutation must refuse.
    const FOREIGN_TARGETS: [&str; 7] = [
        "roxyd",
        "review",
        "aice-web-next",
        "bootroot-agent",
        "bootroot-remote",
        "bootler-security",
        "bootroot",
    ];

    /// The programs an operator places on a host onboarded with `roxyd join`,
    /// each a host-scoped core component.
    const JOIN_HOST_PROGRAMS: [&str; 3] = ["bootroot-agent", "bootroot-remote", "bootler-security"];

    #[derive(Clone, Debug, PartialEq)]
    struct InstallCall {
        host: String,
        target: String,
        selector: BuildSelector,
        on_failure: BackendFailurePolicy,
        bind_addrs: Option<Vec<BackendBindAddrInput>>,
        config_template: Option<String>,
        request_key: String,
        run_as_root: bool,
    }

    #[derive(Clone, Debug, PartialEq)]
    struct UpdateCall {
        host: String,
        target: String,
        instance: Option<u32>,
        selector: BuildSelector,
        on_failure: BackendFailurePolicy,
    }

    #[derive(Clone, Debug, PartialEq)]
    struct RemoveCall {
        host: String,
        target: String,
        instance: Option<u32>,
    }

    /// Every deployment call the stub was asked to make, in order.
    #[derive(Default)]
    struct Calls {
        installs: Mutex<Vec<InstallCall>>,
        updates: Mutex<Vec<UpdateCall>>,
        removes: Mutex<Vec<RemoveCall>>,
        /// The package-ids `servable_builds` was asked about, in order.
        servable_builds: Mutex<Vec<String>>,
        /// The package-ids `config_templates` was asked about, in order.
        config_templates: Mutex<Vec<String>>,
    }

    impl Calls {
        fn config_templates(&self) -> Vec<String> {
            self.config_templates.lock().unwrap().clone()
        }

        fn servable_builds(&self) -> Vec<String> {
            self.servable_builds.lock().unwrap().clone()
        }

        fn installs(&self) -> Vec<InstallCall> {
            self.installs.lock().unwrap().clone()
        }

        fn updates(&self) -> Vec<UpdateCall> {
            self.updates.lock().unwrap().clone()
        }

        fn removes(&self) -> Vec<RemoveCall> {
            self.removes.lock().unwrap().clone()
        }

        /// How many deployment calls were made in all, which is what a
        /// pre-backend refusal has to leave at zero.
        fn total(&self) -> usize {
            self.installs.lock().unwrap().len()
                + self.updates.lock().unwrap().len()
                + self.removes.lock().unwrap().len()
        }

        /// The one install the stub was asked to make.
        fn only_install(&self) -> InstallCall {
            let installs = self.installs();
            assert_eq!(installs.len(), 1, "exactly one install is expected");
            installs.into_iter().next().expect("the length is one")
        }

        /// The one update the stub was asked to make.
        fn only_update(&self) -> UpdateCall {
            let updates = self.updates();
            assert_eq!(updates.len(), 1, "exactly one update is expected");
            assert_eq!(self.total(), 1, "no other deployment call is expected");
            updates.into_iter().next().expect("the length is one")
        }
    }

    /// Which `DeployError` variant the stub fails with.
    ///
    /// The error is built on demand because `DeployError` is not `Clone`.
    #[derive(Clone, Copy)]
    enum Failure {
        PortAllocationConflict,
        HostPortOccupied,
        HostOccupancyUnavailable,
        RequestKeyReused,
        MalformedRequestKey,
        RequestKeyRead,
        CleanupPending(Option<u32>),
        BuildNotServable,
        ConfigTemplateRequired,
        ConfigTemplateNotApplicable,
        UnknownConfigTemplate,
        ManifestFormatUnsupported,
        SystemInstance,
        PrivilegeProfileNotDeclared,
        UnderMaintenance,
        Other,
    }

    impl Failure {
        fn error(self) -> DeployError {
            match self {
                Self::PrivilegeProfileNotDeclared => DeployError::PrivilegeProfileNotDeclared {
                    target: "giganto".to_string(),
                    profile: "root".to_string(),
                },
                Self::PortAllocationConflict => DeployError::PortAllocationConflict {
                    host: "giganto-host-7".to_string(),
                    transport: ListenerTransport::Udp,
                    port: u16::MAX,
                    owner: PortOwner {
                        component: "giganto".to_string(),
                        // Above `i32::MAX`, so `Int` could not carry it.
                        instance: 3_000_000_000,
                        listener_key: "publish".to_string(),
                    },
                },
                Self::HostPortOccupied => DeployError::HostPortOccupied {
                    listener_key: "ingest".to_string(),
                    transport: ListenerTransport::Tcp,
                    port: 38_371,
                },
                Self::HostOccupancyUnavailable => DeployError::HostOccupancyUnavailable {
                    host: "giganto-host-7".to_string(),
                    reason: "the host did not answer".to_string(),
                },
                Self::RequestKeyReused => {
                    DeployError::RequestKey(RequestKeyError::RequestKeyReused {
                        request_key: REUSED_KEY.to_string(),
                    })
                }
                Self::MalformedRequestKey => {
                    DeployError::RequestKey(RequestKeyError::MalformedRequestKey {
                        request_key: REUSED_KEY.to_string(),
                    })
                }
                Self::RequestKeyRead => DeployError::RequestKey(RequestKeyError::Read(
                    anyhow::anyhow!("the ledger could not be read"),
                )),
                Self::CleanupPending(instance) => DeployError::CleanupPending {
                    host: "giganto-host-7".to_string(),
                    target: "giganto".to_string(),
                    instance,
                    operation_id: OperationId::new(OPERATION_ID.to_string()),
                },
                Self::BuildNotServable => DeployError::BuildNotServable {
                    target: UNSERVABLE_TARGET.to_string(),
                },
                Self::ConfigTemplateRequired => DeployError::ConfigTemplateRequired {
                    target: TEMPLATE_TARGET.to_string(),
                },
                Self::ConfigTemplateNotApplicable => DeployError::ConfigTemplateNotApplicable {
                    target: TEMPLATE_TARGET.to_string(),
                },
                Self::UnknownConfigTemplate => DeployError::UnknownConfigTemplate {
                    target: TEMPLATE_TARGET.to_string(),
                    config_template: UNKNOWN_TEMPLATE.to_string(),
                },
                Self::ManifestFormatUnsupported => DeployError::ManifestFormatUnsupported {
                    host: "giganto-host-7".to_string(),
                    format_version: 9,
                    min: 3,
                    max: 8,
                },
                Self::SystemInstance => DeployError::SystemInstance {
                    host: SYSTEM_INSTANCE_HOST.to_string(),
                },
                Self::UnderMaintenance => DeployError::UnderMaintenance,
                Self::Other => {
                    DeployError::Other(anyhow::anyhow!("review answered something unmodelled"))
                }
            }
        }
    }

    /// What the stub answers every deployment call with.
    enum Answer {
        /// Succeeds. An install answers with the submitted request key as its
        /// operation id, which is what review does for an install; an update
        /// or a removal answers with [`OPERATION_ID`].
        Succeed(DeployOutcome),
        /// Succeeds with a fixed operation id whatever the request key was,
        /// which is how review answers a repeat carrying the same request.
        SucceedWith(&'static str, DeployOutcome),
        /// Fails with the named variant.
        Fail(Failure),
    }

    /// What the stub answers `servable_builds` with.
    #[derive(Clone)]
    enum StoreBuildsAnswer {
        List(Vec<ServableBuild>),
        Fail,
    }

    /// What the stub answers `config_templates` with.
    enum ConfigTemplatesAnswer {
        Catalog(ConfigTemplateCatalog),
        Fail,
    }

    /// Records deployment and catalog lookups and answers from a fixed script.
    ///
    /// The other read methods panic when a test reaches them.
    struct RecordingDeployer {
        calls: Arc<Calls>,
        answer: Answer,
        store_builds: StoreBuildsAnswer,
        config_templates: ConfigTemplatesAnswer,
    }

    impl RecordingDeployer {
        fn boxed(answer: Answer) -> (SharedPackageDeployer, Arc<Calls>) {
            Self::with_store_builds(answer, StoreBuildsAnswer::List(Vec::new()))
        }

        fn with_store_builds(
            answer: Answer,
            store_builds: StoreBuildsAnswer,
        ) -> (SharedPackageDeployer, Arc<Calls>) {
            let calls = Arc::<Calls>::default();
            let deployer = Self {
                calls: Arc::clone(&calls),
                answer,
                store_builds,
                config_templates: ConfigTemplatesAnswer::Catalog(ConfigTemplateCatalog {
                    required: false,
                    templates: vec![],
                }),
            };
            (Arc::new(deployer), calls)
        }

        fn with_templates(
            config_templates: ConfigTemplatesAnswer,
        ) -> (SharedPackageDeployer, Arc<Calls>) {
            let calls = Arc::<Calls>::default();
            let deployer = Self {
                calls: Arc::clone(&calls),
                answer: Answer::Succeed(DeployOutcome::Applied),
                store_builds: StoreBuildsAnswer::List(vec![]),
                config_templates,
            };
            (Arc::new(deployer), calls)
        }

        /// A stub whose `servable_builds` answers with `store_builds`.
        fn serving(store_builds: StoreBuildsAnswer) -> (SharedPackageDeployer, Arc<Calls>) {
            Self::with_store_builds(Answer::Succeed(DeployOutcome::Applied), store_builds)
        }

        /// A stub that succeeds with `Applied`, for every test whose
        /// assertion is about what reached the backend — the recorded call,
        /// or the absence of one.
        fn applying() -> (SharedPackageDeployer, Arc<Calls>) {
            Self::boxed(Answer::Succeed(DeployOutcome::Applied))
        }

        fn answer_with(
            &self,
            operation_id: &str,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            match &self.answer {
                Answer::Succeed(outcome) => {
                    Ok((*outcome, OperationId::new(operation_id.to_string())))
                }
                Answer::SucceedWith(id, outcome) => {
                    Ok((*outcome, OperationId::new((*id).to_string())))
                }
                Answer::Fail(failure) => Err(failure.error()),
            }
        }
    }

    #[async_trait::async_trait]
    impl PackageDeployer for RecordingDeployer {
        async fn install(
            &self,
            host: &str,
            target: &str,
            selector: BuildSelector,
            on_failure: BackendFailurePolicy,
            bind_addrs: Option<Vec<BackendBindAddrInput>>,
            config_template: Option<String>,
            request_key: &str,
            run_as_root: bool,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            self.calls.installs.lock().unwrap().push(InstallCall {
                host: host.to_string(),
                target: target.to_string(),
                selector,
                on_failure,
                bind_addrs,
                config_template,
                request_key: request_key.to_string(),
                run_as_root,
            });
            self.answer_with(request_key)
        }

        async fn update(
            &self,
            host: &str,
            target: &str,
            instance: Option<u32>,
            selector: BuildSelector,
            on_failure: BackendFailurePolicy,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            self.calls.updates.lock().unwrap().push(UpdateCall {
                host: host.to_string(),
                target: target.to_string(),
                instance,
                selector,
                on_failure,
            });
            self.answer_with(OPERATION_ID)
        }

        async fn reapply(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
            _profile: String,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            unimplemented!("this stub answers deployment calls and catalog lookups only")
        }

        async fn remove(
            &self,
            host: &str,
            target: &str,
            instance: Option<u32>,
        ) -> Result<OperationId, DeployError> {
            self.calls.removes.lock().unwrap().push(RemoveCall {
                host: host.to_string(),
                target: target.to_string(),
                instance,
            });
            self.answer_with(OPERATION_ID)
                .map(|(_outcome, operation_id)| operation_id)
        }

        async fn recommend_bind_addrs(
            &self,
            _host: &str,
            _target: &str,
        ) -> Result<Vec<ListenerBinding>, DeployError> {
            unimplemented!("this stub answers deployment calls and catalog lookups only")
        }

        async fn update_target(
            &self,
            _target: &str,
            _installed: Option<&BuildId>,
        ) -> Result<Option<BuildId>, anyhow::Error> {
            unimplemented!("this stub answers deployment calls and catalog lookups only")
        }

        async fn is_build_withdrawn(
            &self,
            _target: &str,
            _build: &BuildId,
        ) -> Result<bool, anyhow::Error> {
            unimplemented!("this stub answers deployment calls and catalog lookups only")
        }

        async fn config_templates(
            &self,
            target: &str,
        ) -> Result<ConfigTemplateCatalog, anyhow::Error> {
            self.calls
                .config_templates
                .lock()
                .unwrap()
                .push(target.to_string());
            match &self.config_templates {
                ConfigTemplatesAnswer::Catalog(catalog) => Ok(catalog.clone()),
                ConfigTemplatesAnswer::Fail => {
                    anyhow::bail!("configuration template catalog could not be read")
                }
            }
        }

        async fn servable_builds(&self, target: &str) -> Result<Vec<ServableBuild>, anyhow::Error> {
            self.calls
                .servable_builds
                .lock()
                .unwrap()
                .push(target.to_string());
            match &self.store_builds {
                StoreBuildsAnswer::List(builds) => Ok(builds.clone()),
                StoreBuildsAnswer::Fail => {
                    anyhow::bail!("a build of {target} is still pending verification")
                }
            }
        }

        async fn package_status(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
        ) -> Result<PackageState, anyhow::Error> {
            unimplemented!("this stub answers deployment calls and catalog lookups only")
        }

        async fn read_version(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
        ) -> Result<Option<BuildId>, anyhow::Error> {
            unimplemented!("this stub answers deployment calls and catalog lookups only")
        }

        async fn register(
            &self,
            _service_name: &str,
            _host: &str,
            _instance: Option<u32>,
            _mode: DeliveryMode,
        ) -> Result<BootstrapMaterial, anyhow::Error> {
            unimplemented!("this stub answers deployment calls and catalog lookups only")
        }

        async fn deregister(
            &self,
            _service_name: &str,
            _host: &str,
            _instance: Option<u32>,
        ) -> Result<(), anyhow::Error> {
            unimplemented!("this stub answers deployment calls and catalog lookups only")
        }
    }

    #[derive(Clone, Copy)]
    enum OnboardAnswer {
        Succeed,
        Fail,
    }

    /// What a [`RecordingOnboarder`] answers `running_roxyd_builds` with.
    #[derive(Clone)]
    enum RunningAnswer {
        List(Vec<BackendRunningRoxydBuild>),
        Fail,
    }

    #[derive(Default)]
    struct OnboardCalls {
        count: AtomicUsize,
        running_count: AtomicUsize,
        calls: Mutex<Vec<(String, BuildId)>>,
        ticket_debug: Mutex<Vec<String>>,
    }

    impl OnboardCalls {
        fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }

        fn running_count(&self) -> usize {
            self.running_count.load(Ordering::SeqCst)
        }

        fn only_call(&self) -> (String, BuildId) {
            let calls = self.calls.lock().unwrap();
            assert_eq!(calls.len(), 1, "exactly one onboarding call is expected");
            calls.first().expect("the length is one").clone()
        }

        fn only_ticket_debug(&self) -> String {
            let rendered = self.ticket_debug.lock().unwrap();
            assert_eq!(rendered.len(), 1, "exactly one ticket is expected");
            rendered.first().expect("the length is one").clone()
        }
    }

    struct RecordingOnboarder {
        calls: Arc<OnboardCalls>,
        answer: OnboardAnswer,
        running: RunningAnswer,
    }

    impl RecordingOnboarder {
        fn boxed(
            answer: OnboardAnswer,
            running: RunningAnswer,
        ) -> (BoxedHostOnboarder, Arc<OnboardCalls>) {
            let calls = Arc::<OnboardCalls>::default();
            (
                Box::new(Self {
                    calls: Arc::clone(&calls),
                    answer,
                    running,
                }),
                calls,
            )
        }
    }

    #[async_trait::async_trait]
    impl HostOnboarder for RecordingOnboarder {
        async fn running_roxyd_builds(
            &self,
        ) -> Result<Vec<BackendRunningRoxydBuild>, anyhow::Error> {
            self.calls.running_count.fetch_add(1, Ordering::SeqCst);
            match &self.running {
                RunningAnswer::List(list) => Ok(list.clone()),
                RunningAnswer::Fail => anyhow::bail!("review could not list running roxyd builds"),
            }
        }

        async fn onboard_host(
            &self,
            host: &str,
            build: &BuildId,
        ) -> Result<(BackendHostOnboardingTicket, OperationId), anyhow::Error> {
            self.calls.count.fetch_add(1, Ordering::SeqCst);
            self.calls
                .calls
                .lock()
                .unwrap()
                .push((host.to_string(), build.clone()));
            match self.answer {
                OnboardAnswer::Succeed => {
                    let ticket = BackendHostOnboardingTicket::new(
                        JoinToken::new(JOIN_TOKEN.to_string()),
                        ONBOARD_COMMAND.to_string(),
                        jiff::Timestamp::from_second(EXPIRES_AT_SECOND)?,
                        ONBOARD_NAMESPACE.to_string(),
                        ONBOARD_BINARY_SHA256.to_string(),
                    );
                    self.calls
                        .ticket_debug
                        .lock()
                        .unwrap()
                        .push(format!("{ticket:?}"));
                    Ok((ticket, OperationId::new(ONBOARD_OPERATION_ID.to_string())))
                }
                OnboardAnswer::Fail => anyhow::bail!("review could not mint a host ticket"),
            }
        }
    }

    /// The message a capability read that fails answers with, which the gate
    /// surfaces as an ordinary GraphQL error rather than as a union member.
    const CAPABILITY_READ_FAILURE: &str = "the host could not be asked what it advertises";

    /// What a [`CapabilityStub`] answers a capability read with.
    #[derive(Clone, Copy)]
    enum Advertised {
        /// The host advertises exactly these tags. An empty slice is a host
        /// that advertised nothing, which the wire does not tell apart from a
        /// peer too old to send the field.
        Tags(&'static [&'static str]),
        /// The read itself fails, which is not an answer about the host.
        Unreadable,
    }

    /// Every host a [`CapabilityStub`] was asked about, in order.
    ///
    /// A test reads it back to hold the gate to two promises the response
    /// alone cannot show: that an unauthorized caller never reaches the read,
    /// and that a `HOLD` does not make one.
    #[derive(Default)]
    struct CapabilityReads(Mutex<Vec<String>>);

    impl CapabilityReads {
        fn hosts(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }

        fn count(&self) -> usize {
            self.0.lock().unwrap().len()
        }
    }

    /// Answers the capability read from a fixed script and records every host
    /// it was asked about.
    ///
    /// Other required methods use the shared error stubs.
    struct CapabilityStub {
        reads: Arc<CapabilityReads>,
        advertised: Advertised,
    }

    impl CapabilityStub {
        fn boxed(advertised: Advertised) -> (SharedAgentManager, Arc<CapabilityReads>) {
            let reads = Arc::<CapabilityReads>::default();
            let stub = Self {
                reads: Arc::clone(&reads),
                advertised,
            };
            (Arc::new(stub), reads)
        }

        /// A host advertising exactly `tags`.
        fn advertising(
            tags: &'static [&'static str],
        ) -> (SharedAgentManager, Arc<CapabilityReads>) {
            Self::boxed(Advertised::Tags(tags))
        }
    }

    impl_test_agent_manager! { CapabilityStub {
        async fn capabilities(
            &self,
            hostname: &str,
        ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
            self.reads.0.lock().unwrap().push(hostname.to_string());
            match self.advertised {
                Advertised::Tags(tags) => Ok(tags.iter().map(|tag| (*tag).to_string()).collect()),
                Advertised::Unreadable => anyhow::bail!(CAPABILITY_READ_FAILURE),
            }
        }

    } }

    #[derive(Clone, Default)]
    struct LogCapture(Arc<Mutex<Vec<u8>>>);

    impl LogCapture {
        fn contents(&self) -> String {
            let buffer = self.0.lock().unwrap();
            String::from_utf8_lossy(&buffer).into_owned()
        }
    }

    impl Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for LogCapture {
        type Writer = Self;

        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    /// Runs `f` under an INFO-level subscriber writing into a fresh capture and
    /// returns its output next to the captured text. The subscriber is set on
    /// the calling thread alone, so the caller must be a `current_thread` test.
    /// Nothing buffers on the way: `LogCapture` appends each formatted event to
    /// the shared buffer as it is written, so the text is complete on return.
    async fn capturing_logs<F: Future>(f: F) -> (F::Output, String) {
        let logs = LogCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .finish();

        let output = {
            let _guard = tracing::subscriber::set_default(subscriber);
            f.await
        };

        (output, logs.contents())
    }

    const INSTALL_SELECTION: &str = "__typename
        ... on InstallServiceSuccess { operationId disposition }
        ... on PortAllocationConflict {
            listenerKey host transport port holder { component instance }
        }
        ... on HostPortOccupied { listenerKey transport port }
        ... on HostOccupancyUnavailable { host reason }
        ... on RequestKeyReused { requestKey }
        ... on CleanupPending { host target instance operationId }
        ... on RollbackUnsupported { host capability }
        ... on BuildNotServable { target }
        ... on ConfigTemplateRequired { target }
        ... on ConfigTemplateNotApplicable { target }
        ... on UnknownConfigTemplate { target configTemplate }
        ... on ManifestFormatUnsupported { host formatVersion min max }";

    const UPDATE_SELECTION: &str = "__typename
        ... on UpdateServiceSuccess { operationId disposition }
        ... on CleanupPending { host target instance operationId }
        ... on RollbackUnsupported { host capability }
        ... on BuildNotServable { target }
        ... on ManifestFormatUnsupported { host formatVersion min max }
        ... on SystemInstance { host }";

    const REMOVE_SELECTION: &str = "__typename
        ... on RemoveServiceSuccess { operationId }
        ... on CleanupPending { host target instance operationId }
        ... on SystemInstance { host }";

    const CORE_UPDATE_SELECTION: &str = "__typename
        ... on UpdateCoreComponentSuccess { operationId disposition }
        ... on CleanupPending { host target instance operationId }
        ... on RollbackUnsupported { host capability }
        ... on BuildNotServable { target }
        ... on ManifestFormatUnsupported { host formatVersion min max }";

    fn install_mutation(args: &str) -> String {
        format!("mutation {{ installService({args}) {{ {INSTALL_SELECTION} }} }}")
    }

    fn update_mutation(args: &str) -> String {
        format!("mutation {{ updateService({args}) {{ {UPDATE_SELECTION} }} }}")
    }

    fn remove_mutation(args: &str) -> String {
        format!("mutation {{ removeService({args}) {{ {REMOVE_SELECTION} }} }}")
    }

    fn core_update_mutation(args: &str) -> String {
        format!("mutation {{ updateCoreComponent({args}) {{ {CORE_UPDATE_SELECTION} }} }}")
    }

    fn core_update_args(component: &str, host: &str) -> String {
        format!(r#"component: "{component}", host: "{host}", buildSelector: {{version: "0.1.0"}}"#)
    }

    fn onboard_mutation(host: &str, version: &str, commit: &str) -> String {
        format!(
            r#"mutation {{ onboardHost(host: "{host}", build: {{version: "{version}", commit: "{commit}"}}) {{ operationId token command expiresAt namespace binarySha256 }} }}"#
        )
    }

    const RUNNING_ROXYD_BUILDS_QUERY: &str = "query { runningRoxydBuilds { host version commit } }";

    fn store_build_list_query(package_id: &str) -> String {
        format!(
            r#"query {{ storeBuildList(packageId: "{package_id}") {{ version commit release }} }}"#
        )
    }

    /// The build the existing onboarding tests submit, as the backend
    /// receives it.
    fn onboard_build() -> BuildId {
        BuildId {
            version: ONBOARD_VERSION.to_string(),
            commit: ONBOARD_COMMIT.to_string(),
        }
    }

    /// The request line `onboardHost` logs for `new-host` and the build the
    /// existing onboarding tests submit.
    fn onboard_request_line() -> String {
        format!("Onboarding of new-host with roxyd {ONBOARD_VERSION} ({ONBOARD_COMMIT}) requested")
    }

    /// A schema with no store, whose host advertises the rollback supervisor
    /// so that the default `ROLLBACK` is not what a test using it is
    /// measuring.
    fn schema_without_store(
        deployer: SharedPackageDeployer,
        onboarder: BoxedHostOnboarder,
    ) -> Schema {
        let (agents, _reads) = CapabilityStub::advertising(&[ROLLBACK_SUPERVISOR]);
        Schema::build(
            Query::default(),
            Mutation::default(),
            Subscription::default(),
        )
        .data(deployer)
        .data(onboarder)
        .data(agents)
        .finish()
    }

    async fn execute_without_store(schema: &Schema, query: &str) -> async_graphql::Response {
        schema
            .execute(
                async_graphql::Request::new(query).data(RoleGuard::Role(Role::SystemAdministrator)),
            )
            .await
    }

    /// A well-formed `installService` submission against `target`.
    fn install_args(target: &str) -> String {
        format!(
            r#"host: "host1", target: "{target}", buildSelector: {{version: "0.1.0"}}, requestKey: "{REQUEST_KEY}""#
        )
    }

    fn update_args(target: &str) -> String {
        format!(
            r#"host: "host1", target: "{target}", instance: "3", buildSelector: {{version: "0.1.0"}}"#
        )
    }

    fn remove_args(target: &str) -> String {
        format!(r#"host: "host1", target: "{target}", instance: "3""#)
    }

    /// The three well-formed submissions, one per mutation.
    fn every_mutation(target: &str) -> [String; 3] {
        [
            install_mutation(&install_args(target)),
            update_mutation(&update_args(target)),
            remove_mutation(&remove_args(target)),
        ]
    }

    fn malformed_message(request_key: &str) -> String {
        RequestKeyError::MalformedRequestKey {
            request_key: request_key.to_string(),
        }
        .to_string()
    }

    fn rendered_sdl() -> String {
        crate::graphql::Schema::build(
            Query::default(),
            Mutation::default(),
            Subscription::default(),
        )
        .finish()
        .sdl()
    }

    /// Returns the one SDL line declaring `name`.
    fn sdl_line(sdl: &str, name: &str) -> String {
        sdl.lines()
            .find(|line| line.trim_start().starts_with(name))
            .unwrap_or_else(|| panic!("the schema declares no {name}"))
            .trim()
            .to_string()
    }

    #[tokio::test]
    async fn core_and_onboarding_mutations_require_a_system_administrator() {
        for role in [
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            let (deployer, deploy_calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let query = core_update_mutation(&core_update_args("review", "control-host"));
            let response = schema
                .execute_with_guard_and_data(
                    &query,
                    RoleGuard::Role(role),
                    deployer as SharedPackageDeployer,
                )
                .await;
            assert_eq!(response.errors.len(), 1, "{role:?}");
            assert_eq!(response.errors[0].message, "Forbidden", "{role:?}");
            assert_eq!(deploy_calls.total(), 0, "{role:?}");

            let (onboarder, onboard_calls) =
                RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
            let response = schema
                .execute_with_guard_and_data(
                    &onboard_mutation("new-host", ONBOARD_VERSION, ONBOARD_COMMIT),
                    RoleGuard::Role(role),
                    onboarder,
                )
                .await;
            assert_eq!(response.errors.len(), 1, "{role:?}");
            assert_eq!(response.errors[0].message, "Forbidden", "{role:?}");
            assert_eq!(onboard_calls.count(), 0, "{role:?}");
        }
    }

    #[tokio::test]
    async fn only_core_package_ids_reach_the_core_update_backend() {
        for component in CORE_PACKAGE_IDS {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let query = core_update_mutation(&core_update_args(component, "control-host"));
            let response = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert!(
                response.errors.is_empty(),
                "{component}: {:?}",
                response.errors
            );
            let call = calls.only_update();
            assert_eq!(call.host, "control-host");
            assert_eq!(call.target, component);
            assert_eq!(call.instance, None);
        }

        for component in std::iter::once("bootroot").chain(MODULE_PACKAGE_IDS) {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let query = core_update_mutation(&core_update_args(component, "control-host"));
            let response = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert_eq!(response.errors.len(), 1, "{component}");
            assert!(
                response.errors[0].message.contains(component),
                "{component}: {}",
                response.errors[0].message
            );
            assert_eq!(calls.total(), 0, "{component}");
        }
    }

    #[tokio::test]
    async fn core_update_forwards_selector_policy_host_and_no_instance() {
        let cases = [
            (
                r#"{version: "0.1.0"}"#,
                None,
                BuildSelector::Version("0.1.0".to_string()),
                BackendFailurePolicy::Rollback,
            ),
            (
                r#"{commit: "0123456789abcdef"}"#,
                Some("HOLD"),
                BuildSelector::Commit("0123456789abcdef".to_string()),
                BackendFailurePolicy::Hold,
            ),
        ];

        for (selector, policy, expected_selector, expected_policy) in cases {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let policy = policy.map_or_else(String::new, |value| format!(", onFailure: {value}"));
            let args = format!(
                r#"component: "roxyd", host: "host byte-for-byte", buildSelector: {selector}{policy}"#
            );
            let response = schema
                .execute_as_system_admin_with_data(
                    &core_update_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let call = calls.only_update();
            assert_eq!(call.host, "host byte-for-byte");
            assert_eq!(call.target, "roxyd");
            assert_eq!(call.instance, None);
            assert_eq!(call.selector, expected_selector);
            assert_eq!(call.on_failure, expected_policy);
        }
    }

    #[tokio::test]
    async fn hold_is_forwarded_for_each_self_affecting_component() {
        for component in ["review", "aice-web-next"] {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let args = format!(
                r"{}, onFailure: HOLD",
                core_update_args(component, "control-host")
            );
            let response = schema
                .execute_as_system_admin_with_data(
                    &core_update_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(
                response.errors.is_empty(),
                "{component}: {:?}",
                response.errors
            );
            assert_eq!(calls.only_update().on_failure, BackendFailurePolicy::Hold);
        }
    }

    #[tokio::test]
    async fn malformed_core_selectors_are_refused_without_a_backend_call() {
        for selector in [r#"{version: "0.1.0", commit: "abcdef"}"#, "{}"] {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let args =
                format!(r#"component: "review", host: "control-host", buildSelector: {selector}"#);
            let response = schema
                .execute_as_system_admin_with_data(
                    &core_update_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(response.errors.len(), 1, "{selector}");
            assert!(response.errors[0].message.contains("buildSelector"));
            assert_eq!(calls.total(), 0, "{selector}");
        }
    }

    #[tokio::test]
    async fn core_update_has_no_instance_argument() {
        let (deployer, calls) = RecordingDeployer::applying();
        let schema = TestSchema::new().await;
        let args = format!(
            r#"{}, instance: "1""#,
            core_update_args("review", "control-host")
        );
        let response = schema
            .execute_as_system_admin_with_data(
                &core_update_mutation(&args),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert_eq!(response.errors.len(), 1);
        assert_eq!(calls.total(), 0);
    }

    #[tokio::test]
    async fn unknown_core_registry_keys_are_forwarded_without_a_store() {
        for (component, host) in [
            ("roxyd", "host-with-no-registry-entry"),
            ("review", "some-other-host"),
        ] {
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(Failure::Other));
            let (onboarder, _) =
                RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
            let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
            let query = core_update_mutation(&core_update_args(component, host));
            let response = execute_without_store(&schema, &query).await;

            assert_eq!(response.errors.len(), 1, "{component}@{host}");
            assert_eq!(
                response.errors[0].message,
                "review answered something unmodelled"
            );
            let call = calls.only_update();
            assert_eq!(call.host, host);
            assert_eq!(call.target, component);
            assert_eq!(call.instance, None);
        }
    }

    #[tokio::test]
    async fn core_update_renders_both_deploy_dispositions() {
        for (outcome, expected) in [
            (DeployOutcome::Applied, "APPLIED"),
            (DeployOutcome::Accepted, "ACCEPTED"),
        ] {
            let (deployer, _) = RecordingDeployer::boxed(Answer::Succeed(outcome));
            let schema = TestSchema::new().await;
            let response = schema
                .execute_as_system_admin_with_data(
                    &core_update_mutation(&core_update_args("review", "control-host")),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_json_eq!(
                response.data.into_json().unwrap(),
                json!({
                    "updateCoreComponent": {
                        "__typename": "UpdateCoreComponentSuccess",
                        "operationId": OPERATION_ID,
                        "disposition": expected,
                    }
                })
            );
        }
    }

    /// `CleanupPending`, `BuildNotServable` and `ManifestFormatUnsupported`
    /// are the only backend refusals a core update returns as a member; every
    /// other variant is an ordinary GraphQL error.
    #[tokio::test]
    async fn only_the_core_update_union_variants_are_returned_as_members() {
        let (deployer, _) = RecordingDeployer::boxed(Answer::Fail(Failure::CleanupPending(None)));
        let schema = TestSchema::new().await;
        let response = schema
            .execute_as_system_admin_with_data(
                &core_update_mutation(&core_update_args("review", "control-host")),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_json_eq!(
            response.data.into_json().unwrap(),
            json!({
                "updateCoreComponent": {
                    "__typename": "CleanupPending",
                    "host": "giganto-host-7",
                    "target": "giganto",
                    "instance": null,
                    "operationId": OPERATION_ID,
                }
            })
        );
        drop(schema);

        for failure in [
            Failure::PortAllocationConflict,
            Failure::HostPortOccupied,
            Failure::HostOccupancyUnavailable,
            Failure::RequestKeyReused,
            Failure::MalformedRequestKey,
            Failure::RequestKeyRead,
            Failure::Other,
        ] {
            let (deployer, _) = RecordingDeployer::boxed(Answer::Fail(failure));
            let schema = TestSchema::new().await;
            let response = schema
                .execute_as_system_admin_with_data(
                    &core_update_mutation(&core_update_args("review", "control-host")),
                    deployer as SharedPackageDeployer,
                )
                .await;
            assert_eq!(response.errors.len(), 1);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn onboarding_renders_the_ticket_without_logging_or_debugging_the_token() {
        let (deployer, _) = RecordingDeployer::applying();
        let (onboarder, calls) =
            RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
        let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
        let mutation = onboard_mutation("new-host", ONBOARD_VERSION, ONBOARD_COMMIT);
        let (response, logs) = capturing_logs(execute_without_store(&schema, &mutation)).await;

        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let token = data["onboardHost"]["token"]
            .as_str()
            .expect("the response carries a token string");
        // Stated on the response's own token rather than left to the exact
        // comparison below, which fails the same way for every wrong value and
        // so does not name the one this route exists to keep out. Containment
        // rather than equality against the bare placeholder, because
        // `JoinToken`'s `Debug` renders `JoinToken(<redacted>)` and a
        // comparison against `<redacted>` alone would pass on it.
        assert!(!token.contains("<redacted>"), "{token}");
        assert_json_eq!(
            data,
            json!({
                "onboardHost": {
                    "operationId": ONBOARD_OPERATION_ID,
                    "token": JOIN_TOKEN,
                    "command": ONBOARD_COMMAND,
                    "expiresAt": "2023-11-14T22:15:23Z",
                    "namespace": ONBOARD_NAMESPACE,
                    "binarySha256": ONBOARD_BINARY_SHA256,
                }
            })
        );
        assert_eq!(calls.count(), 1);
        assert_eq!(calls.only_call(), ("new-host".to_string(), onboard_build()));
        let debug = calls.only_ticket_debug();
        assert!(debug.contains("JoinToken(<redacted>)"), "{debug}");
        assert!(!debug.contains(JOIN_TOKEN), "{debug}");
        // The namespace is not secret, so the ticket's `Debug` prints it; what
        // it must not do is take the token's redaction with it.
        assert!(debug.contains(ONBOARD_NAMESPACE), "{debug}");
        assert!(debug.contains(ONBOARD_BINARY_SHA256), "{debug}");
        assert!(logs.contains(&onboard_request_line()), "{logs}");
        assert!(!logs.contains(JOIN_TOKEN), "{logs}");
        assert!(!logs.contains("<redacted>"), "{logs}");
        // The request line is the only one: the outcome is left to the
        // operation id the response carries, so a success emits nothing in
        // addition to what a failure already logged.
        assert_eq!(
            logs.lines()
                .filter(|line| line.contains("new-host"))
                .count(),
            1,
            "{logs}"
        );
    }

    /// The namespace is the onboarder's to supply: the resolver passes it
    /// through as it arrived, and neither folds it into `command` nor
    /// substitutes a value of its own.
    #[tokio::test(flavor = "current_thread")]
    async fn onboarding_passes_the_namespace_through_unchanged() {
        let (deployer, _) = RecordingDeployer::applying();
        let (onboarder, calls) =
            RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
        let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
        let response = execute_without_store(
            &schema,
            &onboard_mutation("new-host", ONBOARD_VERSION, ONBOARD_COMMIT),
        )
        .await;

        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        assert_eq!(data["onboardHost"]["namespace"], ONBOARD_NAMESPACE);
        assert_eq!(data["onboardHost"]["command"], ONBOARD_COMMAND);
        assert_eq!(calls.count(), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn onboarding_errors_are_ordinary_graphql_errors() {
        let (deployer, _) = RecordingDeployer::applying();
        let (onboarder, calls) =
            RecordingOnboarder::boxed(OnboardAnswer::Fail, RunningAnswer::List(vec![]));
        let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
        let mutation = onboard_mutation("new-host", ONBOARD_VERSION, ONBOARD_COMMIT);
        let (response, logs) = capturing_logs(execute_without_store(&schema, &mutation)).await;

        assert_eq!(response.errors.len(), 1);
        assert_eq!(
            response.errors[0].message,
            "review could not mint a host ticket"
        );
        assert_eq!(calls.count(), 1);
        assert_eq!(calls.only_call(), ("new-host".to_string(), onboard_build()));
        // The request is logged before the call, so the host is named even
        // though the call that follows it failed.
        assert!(logs.contains(&onboard_request_line()), "{logs}");
    }

    /// A host other than the one the existing onboarding tests submit, with a
    /// build of its own, so that nothing here can pass on a fixed value.
    const CONFIRMED_HOST: &str = "node1.example.com";
    const CONFIRMED_VERSION: &str = "1.2.3";
    const CONFIRMED_COMMIT: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c";

    fn running_build(host: &str, version: &str, commit: &str) -> BackendRunningRoxydBuild {
        BackendRunningRoxydBuild {
            host: host.to_string(),
            build: BuildId {
                version: version.to_string(),
                commit: commit.to_string(),
            },
        }
    }

    fn config_templates_query(target: &str) -> String {
        format!(
            r#"{{ configTemplates(target: "{target}") {{ required templates {{ id name {{ en ko }} description {{ en ko }} }} }} }}"#
        )
    }

    fn template_summary(id: &str) -> ConfigTemplateSummary {
        ConfigTemplateSummary {
            id: id.to_string(),
            name: BackendLocalizedText {
                en: format!("Name {id}"),
                ko: format!("이름 {id}"),
            },
            description: BackendLocalizedText {
                en: format!("Description {id}"),
                ko: format!("설명 {id}"),
            },
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn config_templates_returns_the_catalog_unchanged() {
        // Repeated ids and non-alphabetical order must survive the boundary.
        for (required, ids) in [(true, vec!["z", "a", "z"]), (true, vec![]), (false, vec![])] {
            let catalog = ConfigTemplateCatalog {
                required,
                templates: ids.iter().map(|id| template_summary(id)).collect(),
            };
            let expected: Vec<_> = ids.iter().map(|id| json!({
                "id": id,
                "name": { "en": format!("Name {id}"), "ko": format!("이름 {id}") },
                "description": { "en": format!("Description {id}"), "ko": format!("설명 {id}") },
            })).collect();
            let (deployer, calls) =
                RecordingDeployer::with_templates(ConfigTemplatesAnswer::Catalog(catalog));
            let (onboarder, _) =
                RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
            let schema = schema_without_store(deployer, onboarder);
            let (response, logs) = capturing_logs(execute_without_store(
                &schema,
                &config_templates_query("reconverge"),
            ))
            .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_json_eq!(
                response.data.into_json().unwrap(),
                json!({
                    "configTemplates": { "required": required, "templates": expected }
                })
            );
            assert_eq!(calls.config_templates(), vec!["reconverge"]);
            assert_eq!(calls.total(), 0);
            assert!(
                logs.contains("Configuration templates of reconverge requested"),
                "{logs}"
            );
        }
    }

    #[tokio::test]
    async fn a_failed_config_template_read_is_an_ordinary_graphql_error() {
        let (deployer, calls) = RecordingDeployer::with_templates(ConfigTemplatesAnswer::Fail);
        let schema = TestSchema::new().await;
        let response = schema
            .execute_as_system_admin_with_data(
                &config_templates_query("reconverge"),
                deployer as SharedPackageDeployer,
            )
            .await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(
            response.errors[0].message,
            "configuration template catalog could not be read"
        );
        assert_eq!(response.data, async_graphql::Value::Null);
        assert_eq!(calls.config_templates(), vec!["reconverge"]);
        assert_eq!(calls.total(), 0);
    }

    #[tokio::test]
    async fn config_templates_binds_roles_and_module_package_ids_before_the_backend() {
        let schema = TestSchema::new().await;
        for role in [
            Role::SystemAdministrator,
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            for target in MODULE_PACKAGE_IDS
                .into_iter()
                .chain(CORE_PACKAGE_IDS)
                .chain(["bootroot", "unknown-package"])
            {
                let (deployer, calls) = RecordingDeployer::applying();
                let response = schema
                    .execute_with_guard_and_data(
                        &config_templates_query(target),
                        RoleGuard::Role(role),
                        deployer as SharedPackageDeployer,
                    )
                    .await;
                if matches!(role, Role::SecurityManager | Role::SecurityMonitor) {
                    assert_eq!(response.errors.len(), 1, "{role:?} {target}");
                    assert_eq!(response.errors[0].message, "Forbidden");
                    assert_eq!(response.data, async_graphql::Value::Null);
                    assert_eq!(calls.config_templates(), Vec::<String>::new());
                } else if MODULE_PACKAGE_IDS.contains(&target) {
                    assert!(
                        response.errors.is_empty(),
                        "{role:?} {target}: {:?}",
                        response.errors
                    );
                    assert_eq!(calls.config_templates(), vec![target]);
                } else {
                    assert_eq!(response.errors.len(), 1, "{role:?} {target}");
                    assert_eq!(
                        response.errors[0].message,
                        format!("{target} is not one of the package-ids this operation accepts")
                    );
                    assert_eq!(response.data, async_graphql::Value::Null);
                    assert_eq!(calls.config_templates(), Vec::<String>::new());
                }
                assert_eq!(calls.total(), 0);
            }
        }
    }

    #[tokio::test]
    async fn a_customer_scoped_administrator_can_read_config_templates() {
        let (deployer, calls) = RecordingDeployer::applying();
        let schema = TestSchema::new().await;
        let response = schema
            .execute_as_scoped_user_with_data(
                &config_templates_query("reconverge"),
                Role::SecurityAdministrator,
                Some(vec![1]),
                deployer as SharedPackageDeployer,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(calls.config_templates(), vec!["reconverge"]);
        assert_eq!(calls.total(), 0);
    }

    #[tokio::test]
    async fn install_passes_config_template_byte_for_byte() {
        let schema = TestSchema::new().await;
        for target in ["reconverge", "giganto"] {
            for (argument, expected) in [
                (
                    r#", configTemplate: "  baseline-ü ""#,
                    Some("  baseline-ü "),
                ),
                (r#", configTemplate: """#, Some("")),
                ("", None),
                (", configTemplate: null", None),
            ] {
                let (deployer, calls) = RecordingDeployer::applying();
                let args = format!(
                    r#"{}{argument}, bindAddrs: [{{listenerKey: "ingest", addr: "127.0.0.1:38370"}}]"#,
                    install_args(target)
                );
                let response = schema
                    .execute_as_system_admin_with_data(
                        &install_mutation(&args),
                        deployer as SharedPackageDeployer,
                    )
                    .await;
                assert!(response.errors.is_empty(), "{args}: {:?}", response.errors);
                assert_eq!(calls.total(), 1);
                let call = calls.only_install();
                assert_eq!(call.config_template.as_deref(), expected);
                assert_eq!(call.request_key, REQUEST_KEY);
                assert_eq!(
                    call.bind_addrs,
                    Some(vec![BackendBindAddrInput {
                        listener_key: "ingest".to_string(),
                        addr: "127.0.0.1:38370".parse().unwrap()
                    }])
                );
            }
        }
    }

    #[tokio::test]
    async fn config_template_preserves_pre_backend_refusals() {
        let schema = TestSchema::new().await;
        let valid = install_args("giganto");
        for (args, message) in [
            (
                install_args("roxyd"),
                "roxyd is not one of the package-ids this operation accepts".to_string(),
            ),
            (
                valid.replace(REQUEST_KEY, "malformed"),
                malformed_message("malformed"),
            ),
            (
                valid.replace(r#"{version: "0.1.0"}"#, "{}"),
                "buildSelector sets neither version nor commit; exactly one is required"
                    .to_string(),
            ),
            (
                format!(r#"{valid}, bindAddrs: [{{listenerKey: "ingest", addr: "invalid"}}]"#),
                "parsing the bind address invalid".to_string(),
            ),
        ] {
            let (deployer, calls) = RecordingDeployer::applying();
            let query = install_mutation(&format!(r#"{args}, configTemplate: "  ü ""#));
            let response = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;
            assert_eq!(response.errors.len(), 1, "{query}");
            assert_eq!(response.errors[0].message, message, "{query}");
            assert_eq!(calls.total(), 0);
        }
        let query = install_mutation(&format!(r#"{valid}, configTemplate: """#));
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_with_guard_and_data(
                &query,
                RoleGuard::Role(Role::SecurityMonitor),
                deployer as SharedPackageDeployer,
            )
            .await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(response.errors[0].message, "Forbidden");
        assert_eq!(calls.total(), 0);

        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_scoped_user_with_data(
                &query,
                Role::SecurityAdministrator,
                Some(vec![1]),
                deployer as SharedPackageDeployer,
            )
            .await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(response.errors[0].message, "Forbidden");
        assert_eq!(calls.total(), 0);

        let (schema, reads) = schema_advertising(Advertised::Tags(&[])).await;
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()["installService"]["__typename"],
            "RollbackUnsupported"
        );
        assert_eq!(reads.hosts(), vec!["host1"]);
        assert_eq!(calls.total(), 0);
    }

    #[tokio::test]
    async fn config_template_refusals_are_install_members_only() {
        let schema = TestSchema::new().await;
        for (failure, expected) in [
            (
                Failure::ConfigTemplateRequired,
                json!({"__typename": "ConfigTemplateRequired", "target": TEMPLATE_TARGET}),
            ),
            (
                Failure::ConfigTemplateNotApplicable,
                json!({"__typename": "ConfigTemplateNotApplicable", "target": TEMPLATE_TARGET}),
            ),
            (
                Failure::UnknownConfigTemplate,
                json!({"__typename": "UnknownConfigTemplate", "target": TEMPLATE_TARGET, "configTemplate": UNKNOWN_TEMPLATE}),
            ),
        ] {
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(failure));
            let args = format!(
                r#"{}, configTemplate: "submitted-template""#,
                install_args("giganto")
            );
            let response = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_json_eq!(
                response.data.into_json().unwrap()["installService"].clone(),
                expected
            );
            assert_eq!(calls.total(), 1);
            for query in [
                update_mutation(&update_args("giganto")),
                remove_mutation(&remove_args("giganto")),
                core_update_mutation(&core_update_args("review", "control-host")),
            ] {
                let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(failure));
                let response = schema
                    .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                    .await;
                assert_eq!(response.errors.len(), 1, "{query}");
                assert_eq!(response.errors[0].message, failure.error().to_string());
                assert_eq!(response.data, async_graphql::Value::Null);
                assert_eq!(calls.total(), 1);
            }
        }
    }

    /// The list is the backend's, in the backend's order: the resolver neither
    /// sorts nor filters it, and a backend failure is an ordinary error.
    #[tokio::test(flavor = "current_thread")]
    async fn running_roxyd_builds_lists_the_backend_answer() {
        let (deployer, _) = RecordingDeployer::applying();
        let (onboarder, calls) = RecordingOnboarder::boxed(
            OnboardAnswer::Succeed,
            RunningAnswer::List(vec![
                running_build("b.example.com", "2.0.0", ONBOARD_COMMIT),
                running_build("a.example.com", CONFIRMED_VERSION, CONFIRMED_COMMIT),
            ]),
        );
        let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
        let (response, logs) =
            capturing_logs(execute_without_store(&schema, RUNNING_ROXYD_BUILDS_QUERY)).await;

        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_json_eq!(
            response.data.into_json().unwrap(),
            json!({
                "runningRoxydBuilds": [
                    {
                        "host": "b.example.com",
                        "version": "2.0.0",
                        "commit": ONBOARD_COMMIT,
                    },
                    {
                        "host": "a.example.com",
                        "version": CONFIRMED_VERSION,
                        "commit": CONFIRMED_COMMIT,
                    },
                ]
            })
        );
        assert_eq!(calls.running_count(), 1);
        assert_eq!(calls.count(), 0);
        assert!(logs.contains("Running roxyd builds requested"), "{logs}");

        let (deployer, _) = RecordingDeployer::applying();
        let (onboarder, calls) =
            RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::Fail);
        let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
        let response = execute_without_store(&schema, RUNNING_ROXYD_BUILDS_QUERY).await;

        assert_eq!(response.errors.len(), 1);
        assert_eq!(
            response.errors[0].message,
            "review could not list running roxyd builds"
        );
        assert_eq!(calls.running_count(), 1);
    }

    #[tokio::test]
    async fn running_roxyd_builds_requires_a_system_administrator() {
        for role in [
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            let schema = TestSchema::new().await;
            let (onboarder, calls) = RecordingOnboarder::boxed(
                OnboardAnswer::Succeed,
                RunningAnswer::List(vec![running_build(
                    CONFIRMED_HOST,
                    CONFIRMED_VERSION,
                    CONFIRMED_COMMIT,
                )]),
            );
            let response = schema
                .execute_with_guard_and_data(
                    RUNNING_ROXYD_BUILDS_QUERY,
                    RoleGuard::Role(role),
                    onboarder,
                )
                .await;

            assert_eq!(response.errors.len(), 1, "{role:?}");
            assert_eq!(response.errors[0].message, "Forbidden", "{role:?}");
            assert_eq!(calls.running_count(), 0, "{role:?}");
        }
    }

    fn store_build(version: &str, commit: &str, release: bool) -> ServableBuild {
        ServableBuild {
            build: BuildId {
                version: version.to_string(),
                commit: commit.to_string(),
            },
            release,
        }
    }

    /// The list is the backend's, in the backend's order, with each entry's
    /// `release`: the resolver neither sorts, filters nor collapses it, so a
    /// test build the backend placed between two release builds stays there,
    /// and two commits of one version stay two entries.
    #[tokio::test(flavor = "current_thread")]
    async fn store_build_list_lists_the_backend_answer_in_order() {
        let (deployer, calls) = RecordingDeployer::serving(StoreBuildsAnswer::List(vec![
            store_build("2.0.0", ONBOARD_COMMIT, true),
            store_build(CONFIRMED_VERSION, ONBOARD_COMMIT, false),
            store_build(CONFIRMED_VERSION, CONFIRMED_COMMIT, true),
        ]));
        let (onboarder, _) =
            RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
        let schema = schema_without_store(deployer, onboarder);
        let (response, logs) = capturing_logs(execute_without_store(
            &schema,
            &store_build_list_query("giganto"),
        ))
        .await;

        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_json_eq!(
            response.data.into_json().unwrap(),
            json!({
                "storeBuildList": [
                    { "version": "2.0.0", "commit": ONBOARD_COMMIT, "release": true },
                    { "version": CONFIRMED_VERSION, "commit": ONBOARD_COMMIT, "release": false },
                    { "version": CONFIRMED_VERSION, "commit": CONFIRMED_COMMIT, "release": true },
                ]
            })
        );
        assert_eq!(calls.servable_builds(), vec!["giganto".to_string()]);
        assert_eq!(calls.total(), 0);
        assert!(
            logs.contains("Store build list of giganto requested"),
            "{logs}"
        );
    }

    /// A store serving no build of the package is a successful empty answer.
    #[tokio::test]
    async fn store_build_list_answers_an_empty_store_with_an_empty_list() {
        let (deployer, calls) = RecordingDeployer::serving(StoreBuildsAnswer::List(vec![]));
        let schema = TestSchema::new().await;
        let response = schema
            .execute_as_system_admin_with_data(
                &store_build_list_query("review"),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_json_eq!(
            response.data.into_json().unwrap(),
            json!({ "storeBuildList": [] })
        );
        assert_eq!(calls.servable_builds(), vec!["review".to_string()]);
    }

    /// A failed read is an error, never an empty list.
    #[tokio::test]
    async fn a_failed_store_build_read_is_an_ordinary_graphql_error() {
        let (deployer, calls) = RecordingDeployer::serving(StoreBuildsAnswer::Fail);
        let schema = TestSchema::new().await;
        let response = schema
            .execute_as_system_admin_with_data(
                &store_build_list_query("hog"),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert_eq!(response.errors.len(), 1, "{:?}", response.errors);
        assert_eq!(
            response.errors[0].message,
            "a build of hog is still pending verification"
        );
        assert_eq!(response.data, async_graphql::Value::Null);
        assert_eq!(calls.servable_builds(), vec!["hog".to_string()]);
    }

    /// A System Administrator lists both classes; a Security Administrator
    /// lists a module and is refused a core component with the guard's own
    /// `Forbidden`; every other role is refused by the field guard. No refusal
    /// reaches the backend.
    #[tokio::test]
    async fn store_build_list_binds_the_role_to_the_package_class() {
        let cases = [
            (Role::SystemAdministrator, "giganto", true),
            (Role::SystemAdministrator, "roxyd", true),
            (Role::SecurityAdministrator, "giganto", true),
            (Role::SecurityAdministrator, "roxyd", false),
            (Role::SecurityManager, "giganto", false),
            (Role::SecurityManager, "roxyd", false),
            (Role::SecurityMonitor, "giganto", false),
            (Role::SecurityMonitor, "roxyd", false),
        ];
        for (role, package_id, allowed) in cases {
            let (deployer, calls) =
                RecordingDeployer::serving(StoreBuildsAnswer::List(vec![store_build(
                    CONFIRMED_VERSION,
                    CONFIRMED_COMMIT,
                    true,
                )]));
            let schema = TestSchema::new().await;
            let response = schema
                .execute_with_guard_and_data(
                    &store_build_list_query(package_id),
                    RoleGuard::Role(role),
                    deployer as SharedPackageDeployer,
                )
                .await;

            if allowed {
                assert!(
                    response.errors.is_empty(),
                    "{role:?} {package_id}: {:?}",
                    response.errors
                );
                assert_eq!(
                    calls.servable_builds(),
                    vec![package_id.to_string()],
                    "{role:?} {package_id}"
                );
            } else {
                assert_eq!(response.errors.len(), 1, "{role:?} {package_id}");
                assert_eq!(
                    response.errors[0].message, "Forbidden",
                    "{role:?} {package_id}"
                );
                assert!(calls.servable_builds().is_empty(), "{role:?} {package_id}");
            }
        }
    }

    /// Every module and core package-id is accepted, and nothing else is:
    /// `bootroot` and an unknown id are refused by the class binding, naming
    /// the id, before the backend is asked — whichever role asks.
    #[tokio::test]
    async fn store_build_list_accepts_only_module_and_core_package_ids() {
        for package_id in MODULE_PACKAGE_IDS.into_iter().chain(CORE_PACKAGE_IDS) {
            let (deployer, calls) = RecordingDeployer::serving(StoreBuildsAnswer::List(vec![]));
            let schema = TestSchema::new().await;
            let response = schema
                .execute_as_system_admin_with_data(
                    &store_build_list_query(package_id),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(
                response.errors.is_empty(),
                "{package_id}: {:?}",
                response.errors
            );
            assert_eq!(calls.servable_builds(), vec![package_id.to_string()]);
        }

        for role in [Role::SystemAdministrator, Role::SecurityAdministrator] {
            for package_id in ["bootroot", "unknown-package"] {
                let (deployer, calls) =
                    RecordingDeployer::serving(StoreBuildsAnswer::List(vec![store_build(
                        CONFIRMED_VERSION,
                        CONFIRMED_COMMIT,
                        true,
                    )]));
                let schema = TestSchema::new().await;
                let response = schema
                    .execute_with_guard_and_data(
                        &store_build_list_query(package_id),
                        RoleGuard::Role(role),
                        deployer as SharedPackageDeployer,
                    )
                    .await;

                assert_eq!(response.errors.len(), 1, "{role:?} {package_id}");
                assert_eq!(
                    response.errors[0].message,
                    format!("{package_id} is not one of the package-ids this operation accepts"),
                    "{role:?}"
                );
                assert!(calls.servable_builds().is_empty(), "{role:?} {package_id}");
            }
        }
    }

    /// The build reaches the backend exactly as submitted, and the hash comes
    /// back exactly as the backend supplied it.
    #[tokio::test]
    async fn onboard_host_passes_the_confirmed_build() {
        let (deployer, _) = RecordingDeployer::applying();
        let (onboarder, calls) =
            RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
        let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
        let mutation = onboard_mutation(CONFIRMED_HOST, CONFIRMED_VERSION, CONFIRMED_COMMIT);
        let response = execute_without_store(&schema, &mutation).await;

        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            calls.only_call(),
            (
                CONFIRMED_HOST.to_string(),
                BuildId {
                    version: CONFIRMED_VERSION.to_string(),
                    commit: CONFIRMED_COMMIT.to_string(),
                }
            )
        );
        assert_eq!(calls.running_count(), 0);
        let data = response.data.into_json().unwrap();
        assert_eq!(data["onboardHost"]["binarySha256"], ONBOARD_BINARY_SHA256);
    }

    /// An empty part is refused before anything else happens: the backend is
    /// not called and no request line is logged.
    #[tokio::test(flavor = "current_thread")]
    async fn onboard_host_refuses_an_empty_build_part() {
        for (version, commit, message) in [
            ("", CONFIRMED_COMMIT, "build.version is empty"),
            (CONFIRMED_VERSION, "", "build.commit is empty"),
        ] {
            let (deployer, _) = RecordingDeployer::applying();
            let (onboarder, calls) =
                RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
            let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
            let mutation = onboard_mutation(CONFIRMED_HOST, version, commit);
            let (response, logs) = capturing_logs(execute_without_store(&schema, &mutation)).await;

            assert_eq!(response.errors.len(), 1, "{message}");
            assert_eq!(response.errors[0].message, message);
            assert_eq!(calls.count(), 0, "{message}");
            assert!(!logs.contains("Onboarding of"), "{logs}");
        }
    }

    /// The request line names the host and the submitted build, is logged
    /// before the call so a failed call still leaves it, and carries no token.
    #[tokio::test(flavor = "current_thread")]
    async fn onboard_host_logs_the_build_before_the_call() {
        let expected = format!(
            "Onboarding of {CONFIRMED_HOST} with roxyd {CONFIRMED_VERSION} \
             ({CONFIRMED_COMMIT}) requested"
        );
        for answer in [OnboardAnswer::Succeed, OnboardAnswer::Fail] {
            let (deployer, _) = RecordingDeployer::applying();
            let (onboarder, calls) = RecordingOnboarder::boxed(answer, RunningAnswer::List(vec![]));
            let schema = schema_without_store(deployer as SharedPackageDeployer, onboarder);
            let mutation = onboard_mutation(CONFIRMED_HOST, CONFIRMED_VERSION, CONFIRMED_COMMIT);
            let (_response, logs) = capturing_logs(execute_without_store(&schema, &mutation)).await;

            assert_eq!(calls.count(), 1);
            let lines: Vec<&str> = logs
                .lines()
                .filter(|line| line.contains("Onboarding of"))
                .collect();
            assert_eq!(lines.len(), 1, "{logs}");
            assert!(
                lines
                    .first()
                    .expect("the length is one")
                    .contains(&expected),
                "{logs}"
            );
            assert!(!logs.contains(JOIN_TOKEN), "{logs}");
        }
    }

    #[tokio::test]
    async fn a_role_outside_the_guard_is_rejected_without_a_backend_call() {
        for query in every_mutation("giganto") {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;

            let res = schema
                .execute_with_guard_and_data(
                    &query,
                    RoleGuard::Role(Role::SecurityMonitor),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(res.errors.len(), 1, "{query}");
            assert_eq!(calls.total(), 0, "{query}");
        }
    }

    #[tokio::test]
    async fn a_scoped_user_on_a_foreign_host_is_rejected_without_a_backend_call() {
        for query in every_mutation("giganto") {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            super::super::test_support::insert_active_node(
                &schema.store(),
                "giganto_host",
                2,
                "host1",
            );

            let res = schema
                .execute_as_scoped_user_with_data(
                    &query,
                    Role::SecurityAdministrator,
                    Some(vec![1]),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(res.errors.len(), 1, "{query}");
            assert_eq!(res.errors[0].message, "Forbidden", "{query}");
            assert_eq!(calls.total(), 0, "{query}");
        }
    }

    /// The other side of the hostname check: without this, a
    /// `check_hostname_access` that refused everyone would still pass the test
    /// above, since the unscoped administrator the rest of them use bypasses
    /// the check.
    #[tokio::test]
    async fn a_scoped_user_whose_customer_owns_the_host_reaches_the_backend() {
        for query in every_mutation("giganto") {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            super::super::test_support::insert_active_node(
                &schema.store(),
                "giganto_host",
                1,
                "host1",
            );

            let res = schema
                .execute_as_scoped_user_with_data(
                    &query,
                    Role::SecurityAdministrator,
                    Some(vec![1]),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
            assert_eq!(calls.total(), 1, "{query}");
        }
    }

    /// The customer is derived from the host for every caller, a System
    /// Administrator, whom the hostname access check lets through without a
    /// lookup, included.
    #[tokio::test]
    async fn a_host_of_a_customer_being_deleted_is_refused_without_a_backend_call() {
        use crate::graphql::customer_deletion_guard::test_support::{
            assert_locked, put_completed_job, put_running_job, put_stopped_job,
        };

        for put_job in [put_running_job, put_stopped_job] {
            for query in every_mutation("giganto") {
                for scoped in [false, true] {
                    let (deployer, calls) = RecordingDeployer::applying();
                    let schema = TestSchema::new().await;
                    super::super::test_support::insert_active_node(
                        &schema.store(),
                        "giganto_host",
                        1,
                        "host1",
                    );
                    put_job(&schema.store(), 1, &["host1"]);

                    let res = if scoped {
                        schema
                            .execute_as_scoped_user_with_data(
                                &query,
                                Role::SecurityAdministrator,
                                Some(vec![1]),
                                deployer as SharedPackageDeployer,
                            )
                            .await
                    } else {
                        schema
                            .execute_as_system_admin_with_data(
                                &query,
                                deployer as SharedPackageDeployer,
                            )
                            .await
                    };

                    assert_locked(&res);
                    assert_eq!(calls.total(), 0, "{query}");
                }
            }
        }

        // Another customer's host, and the customer's once its deletion has
        // completed, reach the backend.
        for (customer_id, put_job) in [
            (
                2,
                put_running_job as fn(&review_database::Store, u32, &[&str]),
            ),
            (1, put_completed_job),
        ] {
            for query in every_mutation("giganto") {
                let (deployer, calls) = RecordingDeployer::applying();
                let schema = TestSchema::new().await;
                super::super::test_support::insert_active_node(
                    &schema.store(),
                    "giganto_host",
                    1,
                    "host1",
                );
                put_job(&schema.store(), customer_id, &["other-host"]);

                let res = schema
                    .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                    .await;

                assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
                assert_eq!(calls.total(), 1, "{query}");
            }
        }
    }

    #[tokio::test]
    async fn a_target_outside_the_module_class_is_rejected_without_a_backend_call() {
        for target in FOREIGN_TARGETS {
            for query in every_mutation(target) {
                let (deployer, calls) = RecordingDeployer::applying();
                let schema = TestSchema::new().await;

                let res = schema
                    .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                    .await;

                assert_eq!(res.errors.len(), 1, "{query}");
                assert!(
                    res.errors[0].message.contains(target),
                    "{query}: {}",
                    res.errors[0].message
                );
                assert_eq!(calls.total(), 0, "{query}");
            }
        }
    }

    /// `siro` and `flared` are module package-ids, but installing or updating
    /// one carries a managed config this build cannot send yet: both are
    /// refused with `MANAGED_CONFIG_UNSUPPORTED` before the deployer is asked,
    /// while a removal, which sends no config, reaches it.
    #[tokio::test]
    async fn a_managed_config_target_is_refused_install_and_update_but_not_removal() {
        for target in ["siro", "flared"] {
            assert!(MODULE_PACKAGE_IDS.contains(&target), "{target}");
            for (query, args) in [
                (install_mutation(&install_args(target)), "install"),
                (
                    install_mutation(&format!("{}, onFailure: HOLD", install_args(target))),
                    "install on hold",
                ),
                (update_mutation(&update_args(target)), "update"),
            ] {
                let (deployer, calls) = RecordingDeployer::applying();
                let schema = TestSchema::new().await;

                let res = schema
                    .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                    .await;

                assert_eq!(res.errors.len(), 1, "{target} {args}: {:?}", res.errors);
                assert_eq!(
                    res.errors[0].message,
                    format!("managed-config install of {target} is not supported yet"),
                    "{target} {args}"
                );
                assert_eq!(
                    res.errors[0]
                        .extensions
                        .as_ref()
                        .and_then(|extensions| extensions.get("code")),
                    Some(&async_graphql::Value::from("MANAGED_CONFIG_UNSUPPORTED")),
                    "{target} {args}"
                );
                assert_eq!(res.data, async_graphql::Value::Null, "{target} {args}");
                assert_eq!(calls.total(), 0, "{target} {args}");
            }

            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let res = schema
                .execute_as_system_admin_with_data(
                    &remove_mutation(&remove_args(target)),
                    deployer as SharedPackageDeployer,
                )
                .await;
            assert!(res.errors.is_empty(), "{target}: {:?}", res.errors);
            assert_eq!(calls.total(), 1, "{target}");
            assert_eq!(
                calls.removes(),
                vec![RemoveCall {
                    host: "host1".to_string(),
                    target: target.to_string(),
                    instance: Some(3),
                }],
                "{target}"
            );
        }
    }

    #[tokio::test]
    async fn install_passes_run_as_root_to_the_backend() {
        let schema = TestSchema::new().await;
        for (argument, expected) in [
            ("", false),
            (", runAsRoot: false", false),
            (", runAsRoot: true", true),
        ] {
            let (deployer, calls) = RecordingDeployer::applying();
            let args = format!("{}{argument}", install_args("giganto"));
            let res = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;
            assert!(res.errors.is_empty(), "{args}: {:?}", res.errors);
            assert_eq!(calls.only_install().run_as_root, expected, "{args}");
        }
    }

    /// The list reaches review in its submitted order and multiplicity, with a
    /// duplicate listener key intact and every address the value its spelling
    /// parses to.
    #[tokio::test]
    async fn the_bind_addresses_reach_the_backend_unchanged() {
        let (deployer, calls) = RecordingDeployer::applying();
        let schema = TestSchema::new().await;
        let args = format!(
            r#"{}, bindAddrs: [
                {{listenerKey: "publish", addr: "10.0.0.1:38372"}},
                {{listenerKey: "ingest", addr: "127.0.0.1:38370"}},
                {{listenerKey: "ingest", addr: "[0:0:0:0:0:0:0:1]:80"}}
            ]"#,
            install_args("giganto")
        );

        let res = schema
            .execute_as_system_admin_with_data(
                &install_mutation(&args),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        let call = calls.only_install();
        assert_eq!(call.host, "host1");
        assert_eq!(call.target, "giganto");
        // The third entry is asserted as the `SocketAddr` the submitted
        // spelling parses to, never as the spelling: `[::1]:80` and
        // `[0:0:0:0:0:0:0:1]:80` are one address and only one can come back
        // out.
        assert_eq!(
            call.bind_addrs,
            Some(vec![
                BackendBindAddrInput {
                    listener_key: "publish".to_string(),
                    addr: "10.0.0.1:38372".parse::<SocketAddr>().unwrap(),
                },
                BackendBindAddrInput {
                    listener_key: "ingest".to_string(),
                    addr: "127.0.0.1:38370".parse::<SocketAddr>().unwrap(),
                },
                BackendBindAddrInput {
                    listener_key: "ingest".to_string(),
                    addr: "[::1]:80".parse::<SocketAddr>().unwrap(),
                },
            ])
        );
    }

    /// Absent means "no listening addresses to set", which is a different
    /// request from an empty list and must not be defaulted into one.
    #[tokio::test]
    async fn an_absent_bind_address_list_reaches_the_backend_as_none() {
        let (deployer, calls) = RecordingDeployer::applying();
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin_with_data(
                &install_mutation(&install_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(calls.only_install().bind_addrs, None);
    }

    #[tokio::test]
    async fn an_empty_bind_address_list_reaches_the_backend_as_an_empty_list() {
        let (deployer, calls) = RecordingDeployer::applying();
        let schema = TestSchema::new().await;
        let args = format!("{}, bindAddrs: []", install_args("giganto"));

        let res = schema
            .execute_as_system_admin_with_data(
                &install_mutation(&args),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(calls.only_install().bind_addrs, Some(Vec::new()));
    }

    #[tokio::test]
    async fn an_unparseable_bind_address_is_refused_without_a_backend_call() {
        for addr in ["not-an-address", "127.0.0.1", "127.0.0.1:not-a-port"] {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let args = format!(
                r#"{}, bindAddrs: [{{listenerKey: "ingest", addr: "{addr}"}}]"#,
                install_args("giganto")
            );

            let res = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(res.errors.len(), 1, "{addr}");
            assert_eq!(
                res.errors[0].message,
                format!("parsing the bind address {addr}"),
                "{addr}"
            );
            assert_eq!(calls.total(), 0, "{addr}");
        }
    }

    /// The key crosses byte for byte, and the operation id a first use comes
    /// back with is that same key.
    #[tokio::test]
    async fn the_request_key_is_passed_through_and_is_the_operation_id() {
        let (deployer, calls) = RecordingDeployer::boxed(Answer::Succeed(DeployOutcome::Applied));
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin_with_data(
                &install_mutation(&install_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(calls.only_install().request_key, REQUEST_KEY);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "installService": {
                    "__typename": "InstallServiceSuccess",
                    "operationId": REQUEST_KEY,
                    "disposition": "APPLIED",
                }
            })
        );
    }

    /// A repeat carrying the same request is a success carrying the first
    /// call's id, not a refusal. This is the double-click case.
    #[tokio::test]
    async fn a_repeated_request_key_answering_with_the_first_id_is_a_success() {
        let (deployer, calls) =
            RecordingDeployer::boxed(Answer::SucceedWith(OPERATION_ID, DeployOutcome::Applied));
        let schema = TestSchema::new().await;
        let query = install_mutation(&install_args("giganto"));

        let first = schema
            .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
            .await;
        let (deployer, _second_calls) =
            RecordingDeployer::boxed(Answer::SucceedWith(OPERATION_ID, DeployOutcome::Applied));
        let second = schema
            .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
            .await;

        assert!(first.errors.is_empty(), "{:?}", first.errors);
        assert!(second.errors.is_empty(), "{:?}", second.errors);
        assert_eq!(calls.only_install().request_key, REQUEST_KEY);
        let expected = json!({
            "installService": {
                "__typename": "InstallServiceSuccess",
                "operationId": OPERATION_ID,
                "disposition": "APPLIED",
            }
        });
        assert_json_eq!(first.data.into_json().unwrap(), expected.clone());
        assert_json_eq!(second.data.into_json().unwrap(), expected);
    }

    /// A repeat carrying a *different* request is the union member, carrying
    /// the key the refusal names rather than the resolver's own argument.
    #[tokio::test]
    async fn a_reused_request_key_is_the_union_member() {
        let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(Failure::RequestKeyReused));
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin_with_data(
                &install_mutation(&install_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(calls.total(), 1);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "installService": {
                    "__typename": "RequestKeyReused",
                    "requestKey": REUSED_KEY,
                }
            })
        );
    }

    /// The shape check restates `review-database`'s private `is_uuid_v4`, so
    /// this table walks its five rules.
    #[test]
    fn the_request_key_shape_check_matches_the_ledgers_rule() {
        let accepted = [
            "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
            // Each of the four permitted variant nibbles.
            "b0a6f6aa-7f7a-4b7c-8a3f-3f9b1a2c4d5e",
            "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
            "b0a6f6aa-7f7a-4b7c-aa3f-3f9b1a2c4d5e",
            "b0a6f6aa-7f7a-4b7c-ba3f-3f9b1a2c4d5e",
            "00000000-0000-4000-8000-000000000000",
            "ffffffff-ffff-4fff-bfff-ffffffffffff",
        ];
        let rejected = [
            // Uppercase hex, which is a second spelling of one UUID.
            "B0A6F6AA-7F7A-4B7C-9A3F-3F9B1A2C4D5E",
            "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5E",
            // The version nibble is not `4`.
            "b0a6f6aa-7f7a-3b7c-9a3f-3f9b1a2c4d5e",
            // The variant nibble is not one of `8`, `9`, `a`, `b`.
            "b0a6f6aa-7f7a-4b7c-ca3f-3f9b1a2c4d5e",
            "b0a6f6aa-7f7a-4b7c-7a3f-3f9b1a2c4d5e",
            // Thirty-five and thirty-seven bytes.
            "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5",
            "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5ee",
            // Thirty-six bytes with no hyphen at all.
            "b0a6f6aa7f7a4b7c9a3f3f9b1a2c4d5e1234",
            // Thirty-six bytes with the hyphens one position early.
            "b0a6f6a-a7f7a-4b7c-9a3f-3f9b1a2c4d5e",
            // A non-hex ASCII character.
            "b0a6f6ag-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
            // A non-ASCII character, which the byte-length rule rejects rather
            // than letting it shift the positions the other rules index.
            "b0a6f6aé-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
            "",
        ];

        for key in accepted {
            assert!(is_uuid_v4(key), "{key}");
        }
        for key in rejected {
            assert!(!is_uuid_v4(key), "{key}");
        }
    }

    /// A present-but-malformed key is refused before any backend call, in the
    /// ledger's own words.
    #[tokio::test]
    async fn a_malformed_request_key_is_refused_without_a_backend_call() {
        for key in [
            "B0A6F6AA-7F7A-4B7C-9A3F-3F9B1A2C4D5E",
            "b0a6f6aa-7f7a-3b7c-9a3f-3f9b1a2c4d5e",
            "b0a6f6aa-7f7a-4b7c-ca3f-3f9b1a2c4d5e",
            "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5",
            "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5ee",
            "b0a6f6aa7f7a4b7c9a3f3f9b1a2c4d5e1234",
            "b0a6f6a-a7f7a-4b7c-9a3f-3f9b1a2c4d5e",
            "b0a6f6ag-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
            "b0a6f6aé-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
            "",
        ] {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let args = format!(
                r#"host: "host1", target: "giganto", buildSelector: {{version: "0.1.0"}}, requestKey: "{key}""#
            );

            let res = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(res.errors.len(), 1, "{key}");
            assert_eq!(res.errors[0].message, malformed_message(key), "{key}");
            assert_eq!(calls.total(), 0, "{key}");
        }
    }

    /// An omitted or explicitly null key is the schema's own refusal: the
    /// resolver body never runs, so no `RequestKeyError` is constructed.
    #[tokio::test]
    async fn an_omitted_or_null_request_key_is_refused_by_validation() {
        let omitted = r#"host: "host1", target: "giganto", buildSelector: {version: "0.1.0"}"#;
        let null = format!("{omitted}, requestKey: null");
        for args in [omitted.to_string(), null] {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(res.errors.len(), 1, "{args}");
            assert!(
                !res.errors[0].message.contains("UUIDv4"),
                "{args}: {}",
                res.errors[0].message
            );
            assert_eq!(calls.total(), 0, "{args}");
        }
    }

    #[tokio::test]
    async fn a_selector_reaches_the_trait_as_its_matching_variant() {
        let cases = [
            (
                r#"{version: "0.1.0"}"#,
                BuildSelector::Version("0.1.0".to_string()),
            ),
            (
                r#"{commit: "0123456789abcdef"}"#,
                BuildSelector::Commit("0123456789abcdef".to_string()),
            ),
        ];

        for (submitted, expected) in cases {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let args = format!(
                r#"host: "host1", target: "giganto", buildSelector: {submitted}, requestKey: "{REQUEST_KEY}""#
            );

            let res = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(res.errors.is_empty(), "{submitted}: {:?}", res.errors);
            assert_eq!(calls.only_install().selector, expected, "{submitted}");
        }
    }

    #[tokio::test]
    async fn a_selector_setting_both_or_neither_is_refused_without_a_backend_call() {
        for submitted in [r#"{version: "0.1.0", commit: "0123456789abcdef"}"#, "{}"] {
            let install = install_mutation(&format!(
                r#"host: "host1", target: "giganto", buildSelector: {submitted}, requestKey: "{REQUEST_KEY}""#
            ));
            let update = update_mutation(&format!(
                r#"host: "host1", target: "giganto", instance: "3", buildSelector: {submitted}"#
            ));

            for query in [install, update] {
                let (deployer, calls) = RecordingDeployer::applying();
                let schema = TestSchema::new().await;

                let res = schema
                    .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                    .await;

                assert_eq!(res.errors.len(), 1, "{query}");
                assert!(
                    res.errors[0].message.contains("buildSelector"),
                    "{query}: {}",
                    res.errors[0].message
                );
                assert_eq!(calls.total(), 0, "{query}");
            }
        }
    }

    #[tokio::test]
    async fn an_omitted_on_failure_reaches_the_trait_as_rollback() {
        let (deployer, calls) = RecordingDeployer::applying();
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin_with_data(
                &install_mutation(&install_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(
            calls.only_install().on_failure,
            BackendFailurePolicy::Rollback
        );
    }

    #[tokio::test]
    async fn each_failure_policy_reaches_the_trait_as_its_own_variant() {
        for (submitted, expected) in [
            ("ROLLBACK", BackendFailurePolicy::Rollback),
            ("HOLD", BackendFailurePolicy::Hold),
        ] {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let args = format!("{}, onFailure: {submitted}", install_args("giganto"));

            let res = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(res.errors.is_empty(), "{submitted}: {:?}", res.errors);
            assert_eq!(calls.only_install().on_failure, expected, "{submitted}");
            drop(schema);

            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let args = format!("{}, onFailure: {submitted}", update_args("giganto"));

            let res = schema
                .execute_as_system_admin_with_data(
                    &update_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(res.errors.is_empty(), "{submitted}: {:?}", res.errors);
            assert_eq!(calls.updates()[0].on_failure, expected, "{submitted}");
        }
    }

    /// An `ACCEPTED` disposition says the true outcome is reconciled later, so
    /// it must not be reported as done.
    #[tokio::test]
    async fn an_accepted_apply_renders_as_accepted() {
        for (query, field, success) in [
            (
                install_mutation(&install_args("giganto")),
                "installService",
                "InstallServiceSuccess",
            ),
            (
                update_mutation(&update_args("giganto")),
                "updateService",
                "UpdateServiceSuccess",
            ),
        ] {
            let (deployer, _calls) =
                RecordingDeployer::boxed(Answer::Succeed(DeployOutcome::Accepted));
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
            let data = res.data.into_json().unwrap();
            assert_eq!(data[field]["__typename"], success, "{query}");
            assert_eq!(data[field]["disposition"], "ACCEPTED", "{query}");
        }
    }

    #[tokio::test]
    async fn an_update_reaches_the_trait_with_its_instance_and_returns_the_id() {
        let (deployer, calls) = RecordingDeployer::applying();
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin_with_data(
                &update_mutation(&update_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(
            calls.updates(),
            vec![UpdateCall {
                host: "host1".to_string(),
                target: "giganto".to_string(),
                instance: Some(3),
                selector: BuildSelector::Version("0.1.0".to_string()),
                on_failure: BackendFailurePolicy::Rollback,
            }]
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "updateService": {
                    "__typename": "UpdateServiceSuccess",
                    "operationId": OPERATION_ID,
                    "disposition": "APPLIED",
                }
            })
        );
    }

    #[tokio::test]
    async fn a_removal_reaches_the_trait_with_its_instance_and_returns_the_id() {
        let (deployer, calls) = RecordingDeployer::applying();
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin_with_data(
                &remove_mutation(&remove_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(
            calls.removes(),
            vec![RemoveCall {
                host: "host1".to_string(),
                target: "giganto".to_string(),
                instance: Some(3),
            }]
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "removeService": {
                    "__typename": "RemoveServiceSuccess",
                    "operationId": OPERATION_ID,
                }
            })
        );
    }

    /// The whole point of the `StringNumber` scalar: what `Agent.instance`
    /// renders for a row is accepted verbatim as the argument, with no
    /// conversion in the client, including a value above `i32::MAX`.
    #[tokio::test]
    async fn an_instance_read_from_a_row_round_trips_into_the_mutation() {
        let schema = TestSchema::new().await;
        let node = Node {
            host_address: None,
            id: u32::MAX,
            name: "node1".to_string(),
            name_draft: Some("node1".to_string()),
            profile: Some(NodeProfile {
                customer_id: 1,
                description: String::new(),
                hostname: "host1".to_string(),
            }),
            profile_draft: None,
            agents: vec![Agent {
                node_id: u32::MAX,
                key: "001.hog".to_string(),
                kind: AgentKind::SemiSupervised,
                status: AgentStatus::Enabled,
                config: None,
                draft: None,
                installed_version: None,
                installed_commit: None,
                lifecycle: Lifecycle::Running,
                bound_addrs: Vec::new(),
                instance: Some(u32::MAX),
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            }],
            external_services: Vec::new(),
            creation_time: jiff::Timestamp::now(),
        };
        let id = schema.store().node_map().put(&node).expect("insert node");

        let read = schema
            .execute_as_system_admin(&format!(
                "{{ node(id: \"{id}\") {{ agents {{ instance }} }} }}"
            ))
            .await;
        assert!(
            read.errors.is_empty(),
            "unexpected errors: {:?}",
            read.errors
        );
        let rendered = read.data.into_json().unwrap()["node"]["agents"][0]["instance"]
            .as_str()
            .expect("the instance renders as a string")
            .to_string();
        assert_eq!(rendered, "4294967295");

        let (deployer, calls) = RecordingDeployer::applying();
        let args = format!(
            r#"host: "host1", target: "hog", instance: "{rendered}", buildSelector: {{version: "0.1.0"}}"#
        );

        let res = schema
            .execute_as_system_admin_with_data(
                &update_mutation(&args),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(calls.updates()[0].instance, Some(u32::MAX));
    }

    /// Every field of the variant survives onto the member, and `host` is the
    /// variant's own rather than the resolver's argument.
    #[tokio::test]
    async fn each_install_failure_variant_is_its_like_named_member() {
        let cases = [
            (
                Failure::PortAllocationConflict,
                json!({
                    "__typename": "PortAllocationConflict",
                    "listenerKey": "publish",
                    "host": "giganto-host-7",
                    "transport": "UDP",
                    "port": 65535,
                    "holder": {"component": "giganto", "instance": "3000000000"},
                }),
            ),
            (
                Failure::HostPortOccupied,
                json!({
                    "__typename": "HostPortOccupied",
                    "listenerKey": "ingest",
                    "transport": "TCP",
                    "port": 38371,
                }),
            ),
            (
                Failure::HostOccupancyUnavailable,
                json!({
                    "__typename": "HostOccupancyUnavailable",
                    "host": "giganto-host-7",
                    "reason": "the host did not answer",
                }),
            ),
        ];

        for (failure, expected) in cases {
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(failure));
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&install_args("giganto")),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
            assert_eq!(calls.total(), 1);
            assert_json_eq!(
                res.data.into_json().unwrap()["installService"].clone(),
                expected
            );
        }
    }

    /// `CleanupPending` arrives as its member on all three mutations, fields
    /// unchanged, and its `instance` is null when the refused install never
    /// allocated one.
    #[tokio::test]
    async fn a_pending_cleanup_is_the_union_member_on_every_mutation() {
        for (instance, rendered) in [(Some(7), json!("7")), (None, json!(null))] {
            for (query, field) in [
                (install_mutation(&install_args("giganto")), "installService"),
                (update_mutation(&update_args("giganto")), "updateService"),
                (remove_mutation(&remove_args("giganto")), "removeService"),
            ] {
                let (deployer, calls) =
                    RecordingDeployer::boxed(Answer::Fail(Failure::CleanupPending(instance)));
                let schema = TestSchema::new().await;

                let res = schema
                    .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                    .await;

                assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
                assert_eq!(calls.total(), 1, "{query}");
                assert_json_eq!(
                    res.data.into_json().unwrap()[field].clone(),
                    json!({
                        "__typename": "CleanupPending",
                        "host": "giganto-host-7",
                        "target": "giganto",
                        "instance": rendered,
                        "operationId": OPERATION_ID,
                    })
                );
            }
        }
    }

    /// `BuildNotServable` arrives as its member on the three mutations that
    /// resolve a build, carrying the variant's own `target` rather than the
    /// one the request submitted, after exactly one backend call.
    #[tokio::test]
    async fn an_unservable_build_is_the_union_member_on_every_build_mutation() {
        for (query, field) in [
            (install_mutation(&install_args("giganto")), "installService"),
            (update_mutation(&update_args("giganto")), "updateService"),
            (
                core_update_mutation(&core_update_args("review", "control-host")),
                "updateCoreComponent",
            ),
        ] {
            let (deployer, calls) =
                RecordingDeployer::boxed(Answer::Fail(Failure::BuildNotServable));
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
            assert_eq!(calls.total(), 1, "{query}");
            assert_json_eq!(
                res.data.into_json().unwrap()[field].clone(),
                json!({
                    "__typename": "BuildNotServable",
                    "target": UNSERVABLE_TARGET,
                })
            );
        }
    }

    /// `ManifestFormatUnsupported` arrives as its member, with its four fields,
    /// on the three mutations that send a package, after exactly one backend
    /// call.
    #[tokio::test]
    async fn an_unreadable_manifest_format_is_the_union_member_on_every_build_mutation() {
        for (query, field) in [
            (install_mutation(&install_args("giganto")), "installService"),
            (update_mutation(&update_args("giganto")), "updateService"),
            (
                core_update_mutation(&core_update_args("review", "control-host")),
                "updateCoreComponent",
            ),
        ] {
            let (deployer, calls) =
                RecordingDeployer::boxed(Answer::Fail(Failure::ManifestFormatUnsupported));
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
            assert_eq!(calls.total(), 1, "{query}");
            assert_json_eq!(
                res.data.into_json().unwrap()[field].clone(),
                json!({
                    "__typename": "ManifestFormatUnsupported",
                    "host": "giganto-host-7",
                    "formatVersion": 9,
                    "min": 3,
                    "max": 8,
                })
            );
        }
    }

    /// `SystemInstance` arrives as its member, with the host the backend
    /// named, on an update and a removal, after exactly one backend call.
    #[tokio::test]
    async fn a_system_instance_is_the_union_member_on_update_and_removal() {
        for (query, field) in [
            (update_mutation(&update_args("reproduce")), "updateService"),
            (remove_mutation(&remove_args("reproduce")), "removeService"),
        ] {
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(Failure::SystemInstance));
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
            assert_eq!(calls.total(), 1, "{query}");
            assert_json_eq!(
                res.data.into_json().unwrap()[field].clone(),
                json!({
                    "__typename": "SystemInstance",
                    "host": SYSTEM_INSTANCE_HOST,
                })
            );
        }
    }

    /// A deployer that finds `REview` under maintenance is answered as the
    /// closed gate answers, with `MAINTENANCE`, after exactly one call.
    #[tokio::test]
    async fn under_maintenance_is_answered_with_the_gate_s_code() {
        for query in [
            install_mutation(&install_args("giganto")),
            update_mutation(&update_args("giganto")),
            remove_mutation(&remove_args("giganto")),
            core_update_mutation(&core_update_args("review", "control-host")),
        ] {
            let (deployer, calls) =
                RecordingDeployer::boxed(Answer::Fail(Failure::UnderMaintenance));
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert_eq!(res.errors.len(), 1, "{query}");
            assert_eq!(
                res.errors[0].message,
                "REview is under maintenance; retry the request after the update completes",
                "{query}"
            );
            assert_eq!(
                res.errors[0]
                    .extensions
                    .as_ref()
                    .and_then(|extensions| extensions.get("code"))
                    .map(ToString::to_string)
                    .as_deref(),
                Some("\"MAINTENANCE\""),
                "{query}"
            );
            assert_eq!(calls.total(), 1, "{query}");
        }
    }

    /// An install and a core-component update cannot meet a system instance,
    /// so their unions leave `SystemInstance` out and the variant is an
    /// ordinary GraphQL error there.
    #[tokio::test]
    async fn a_system_instance_is_an_ordinary_error_on_install_and_core_update() {
        for query in [
            install_mutation(&install_args("reproduce")),
            core_update_mutation(&core_update_args("review", "control-host")),
        ] {
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(Failure::SystemInstance));
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert_eq!(res.errors.len(), 1, "{query}");
            assert_eq!(
                res.errors[0].message,
                "this is the host's operational log collector; update it from Operational log \
                 collectors",
                "{query}"
            );
            assert!(res.data.into_json().unwrap().is_null(), "{query}");
            assert_eq!(calls.total(), 1, "{query}");
        }
    }

    /// Every variant outside the operation's union is an ordinary GraphQL
    /// error rather than a member.
    #[tokio::test]
    async fn a_variant_outside_the_union_is_an_ordinary_graphql_error() {
        let install_only = [
            Failure::Other,
            Failure::MalformedRequestKey,
            Failure::RequestKeyRead,
            Failure::PrivilegeProfileNotDeclared,
        ];
        for failure in install_only {
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(failure));
            let schema = TestSchema::new().await;

            let res = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&install_args("giganto")),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(res.errors.len(), 1);
            assert!(res.data.into_json().unwrap().is_null());
            assert_eq!(calls.total(), 1);
        }

        // A removal resolves no build, so `BuildNotServable` is outside its
        // union though it is inside the install and update ones.
        let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(Failure::BuildNotServable));
        let schema = TestSchema::new().await;
        let res = schema
            .execute_as_system_admin_with_data(
                &remove_mutation(&remove_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(
            res.errors[0].message,
            format!("the selected build of {UNSERVABLE_TARGET} cannot be served")
        );
        assert!(res.data.into_json().unwrap().is_null());
        assert_eq!(calls.total(), 1);
        drop(schema);

        // A removal sends no package, so `ManifestFormatUnsupported` is
        // outside its union though it is inside the install and update ones.
        let (deployer, calls) =
            RecordingDeployer::boxed(Answer::Fail(Failure::ManifestFormatUnsupported));
        let schema = TestSchema::new().await;
        let res = schema
            .execute_as_system_admin_with_data(
                &remove_mutation(&remove_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(
            res.errors[0].message,
            "the Host Agent on giganto-host-7 reads manifest formats 3 through 8, not 9"
        );
        assert!(res.data.into_json().unwrap().is_null());
        assert_eq!(calls.total(), 1);
        drop(schema);

        // An update and a removal allocate nothing, so every variant but
        // `CleanupPending` and, for an update, `BuildNotServable` and
        // `ManifestFormatUnsupported` is outside their unions — the two
        // bind-address conflicts and the reuse refusal included.
        let outside = [
            Failure::Other,
            Failure::PortAllocationConflict,
            Failure::HostPortOccupied,
            Failure::HostOccupancyUnavailable,
            Failure::RequestKeyReused,
            Failure::MalformedRequestKey,
            Failure::RequestKeyRead,
        ];
        for failure in outside {
            for query in [
                update_mutation(&update_args("giganto")),
                remove_mutation(&remove_args("giganto")),
            ] {
                let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(failure));
                let schema = TestSchema::new().await;

                let res = schema
                    .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                    .await;

                assert_eq!(res.errors.len(), 1, "{query}");
                assert!(res.data.into_json().unwrap().is_null(), "{query}");
                assert_eq!(calls.total(), 1, "{query}");
            }
        }
    }

    #[test]
    fn the_class_binding_answers_from_the_package_id_lists() {
        for target in MODULE_PACKAGE_IDS {
            assert!(
                bind_package_class(target, &MODULE_PACKAGE_IDS).is_ok(),
                "{target}"
            );
            assert!(
                bind_package_class(target, &CORE_PACKAGE_IDS).is_err(),
                "{target}"
            );
        }
        for target in CORE_PACKAGE_IDS {
            assert!(
                bind_package_class(target, &CORE_PACKAGE_IDS).is_ok(),
                "{target}"
            );
            assert!(
                bind_package_class(target, &MODULE_PACKAGE_IDS).is_err(),
                "{target}"
            );
        }
        // `bootroot` is in neither list, so it is refused by both tiers.
        assert!(bind_package_class("bootroot", &MODULE_PACKAGE_IDS).is_err());
        assert!(bind_package_class("bootroot", &CORE_PACKAGE_IDS).is_err());

        let refusal = bind_package_class("roxyd", &MODULE_PACKAGE_IDS)
            .expect_err("a core package-id is outside the module class");
        assert!(refusal.message.contains("roxyd"), "{}", refusal.message);
    }

    /// The three gated submissions, one per mutation, each paired with the
    /// response field it answers under. `on_failure` is appended when it is
    /// given, and left to the schema's `ROLLBACK` default otherwise.
    ///
    /// Every one names `host1`; that the refusal carries the host the request
    /// gave rather than that one constant is what
    /// `the_refusal_names_the_host_the_request_gave` establishes.
    fn every_gated_mutation(on_failure: Option<&str>) -> [(String, &'static str); 3] {
        let policy = on_failure.map_or_else(String::new, |policy| format!(", onFailure: {policy}"));
        [
            (
                install_mutation(&format!("{}{policy}", install_args("giganto"))),
                "installService",
            ),
            (
                update_mutation(&format!("{}{policy}", update_args("giganto"))),
                "updateService",
            ),
            (
                core_update_mutation(&format!("{}{policy}", core_update_args("review", "host1"))),
                "updateCoreComponent",
            ),
        ]
    }

    /// A schema whose host answers the capability read as `advertised`.
    async fn schema_advertising(advertised: Advertised) -> (TestSchema, Arc<CapabilityReads>) {
        let (agents, reads) = CapabilityStub::boxed(advertised);
        (TestSchema::new_with_params(agents, None).await, reads)
    }

    /// A host advertising nothing and a host advertising other tags but not
    /// this one are refused identically: the gate turns on the tag's absence,
    /// never on the set being empty, and no absent-field exemption exists.
    ///
    /// A `ROLLBACK` the client spelled out and one it left to the schema's
    /// default are the same policy by the time the resolver sees it, so both
    /// spellings are held to the same refusal.
    #[tokio::test]
    async fn rollback_on_a_host_without_the_supervisor_is_the_union_member() {
        for advertised in [
            Advertised::Tags(&[]),
            Advertised::Tags(&[NODE_PACKAGE, "colocated:review"]),
        ] {
            for on_failure in [None, Some("ROLLBACK")] {
                for (query, field) in every_gated_mutation(on_failure) {
                    let (deployer, calls) = RecordingDeployer::applying();
                    let (schema, reads) = schema_advertising(advertised).await;

                    let res = schema
                        .execute_as_system_admin_with_data(
                            &query,
                            deployer as SharedPackageDeployer,
                        )
                        .await;

                    assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
                    let data = res.data.into_json().unwrap();
                    assert_eq!(data[field]["__typename"], "RollbackUnsupported", "{query}");
                    assert_eq!(data[field]["host"], "host1", "{query}");
                    // The value as it crosses the wire, spelled out here so a
                    // constant renamed upstream cannot make this pass silently.
                    assert_eq!(data[field]["capability"], "rollback-supervisor", "{query}");
                    assert_eq!(calls.total(), 0, "{query}");
                    assert_eq!(reads.hosts(), vec!["host1".to_string()], "{query}");
                }
            }
        }
    }

    /// Each program a join host's operator places is updated host-scoped by a
    /// System Administrator alone, and its `ROLLBACK` meets the same host-level
    /// gate as any other target.
    #[tokio::test]
    async fn join_host_programs_are_host_scoped_core_updates() {
        for component in JOIN_HOST_PROGRAMS {
            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let query = core_update_mutation(&core_update_args(component, "join-host"));
            let response = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;
            assert!(
                response.errors.is_empty(),
                "{component}: {:?}",
                response.errors
            );
            let call = calls.only_update();
            assert_eq!(call.host, "join-host", "{component}");
            assert_eq!(call.target, component);
            assert_eq!(call.instance, None, "{component}");
            // Release database file descriptors before opening the next schema.
            drop(schema);

            let (deployer, calls) = RecordingDeployer::applying();
            let schema = TestSchema::new().await;
            let response = schema
                .execute_with_guard_and_data(
                    &query,
                    RoleGuard::Role(Role::SecurityAdministrator),
                    deployer as SharedPackageDeployer,
                )
                .await;
            assert_eq!(response.errors.len(), 1, "{component}");
            assert_eq!(response.errors[0].message, "Forbidden", "{component}");
            assert_eq!(calls.total(), 0, "{component}");
            drop(schema);

            let (deployer, calls) = RecordingDeployer::applying();
            let (schema, reads) = schema_advertising(Advertised::Tags(&[NODE_PACKAGE])).await;
            let args = format!(
                "{}, onFailure: ROLLBACK",
                core_update_args(component, "join-host")
            );
            let res = schema
                .execute_as_system_admin_with_data(
                    &core_update_mutation(&args),
                    deployer as SharedPackageDeployer,
                )
                .await;
            assert!(res.errors.is_empty(), "{component}: {:?}", res.errors);
            assert_json_eq!(
                res.data.into_json().unwrap(),
                json!({
                    "updateCoreComponent": {
                        "__typename": "RollbackUnsupported",
                        "host": "join-host",
                        "capability": "rollback-supervisor",
                    }
                })
            );
            assert_eq!(calls.total(), 0, "{component}");
            assert_eq!(reads.hosts(), vec!["join-host".to_string()], "{component}");
        }
    }

    /// The refusal names the host the request gave, and the read asks about
    /// that same host, rather than either being the one host the other gate
    /// tests happen to name.
    #[tokio::test]
    async fn the_refusal_names_the_host_the_request_gave() {
        let (deployer, calls) = RecordingDeployer::applying();
        let (schema, reads) = schema_advertising(Advertised::Tags(&[])).await;
        let query = core_update_mutation(&core_update_args("review", "control-host"));

        let res = schema
            .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "updateCoreComponent": {
                    "__typename": "RollbackUnsupported",
                    "host": "control-host",
                    "capability": "rollback-supervisor",
                }
            })
        );
        assert_eq!(calls.total(), 0);
        assert_eq!(reads.hosts(), vec!["control-host".to_string()]);
    }

    /// The same request, against the same mock now advertising the tag,
    /// reaches the deployer.
    #[tokio::test]
    async fn the_advertised_supervisor_lets_each_gated_mutation_through() {
        for (query, field) in every_gated_mutation(None) {
            let (deployer, calls) = RecordingDeployer::applying();
            let (schema, reads) =
                schema_advertising(Advertised::Tags(&[NODE_PACKAGE, ROLLBACK_SUPERVISOR])).await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
            let data = res.data.into_json().unwrap();
            assert!(
                data[field]["__typename"]
                    .as_str()
                    .is_some_and(|name| name.ends_with("Success")),
                "{query}: {}",
                data[field]["__typename"]
            );
            assert_eq!(calls.total(), 1, "{query}");
            assert_eq!(reads.count(), 1, "{query}");
        }
    }

    /// `HOLD` turns on nothing the host advertises, so it is accepted against
    /// a host advertising nothing and the read is skipped entirely.
    #[tokio::test]
    async fn hold_is_accepted_without_a_capability_read() {
        for (query, field) in every_gated_mutation(Some("HOLD")) {
            let (deployer, calls) = RecordingDeployer::applying();
            let (schema, reads) = schema_advertising(Advertised::Tags(&[])).await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
            let data = res.data.into_json().unwrap();
            assert!(
                data[field]["__typename"]
                    .as_str()
                    .is_some_and(|name| name.ends_with("Success")),
                "{query}: {}",
                data[field]["__typename"]
            );
            assert_eq!(calls.total(), 1, "{query}");
            assert_eq!(reads.count(), 0, "{query}");
        }
    }

    /// A removal carries no failure policy, so nothing about it turns on the
    /// capability set.
    #[tokio::test]
    async fn remove_service_is_ungated() {
        let (deployer, calls) = RecordingDeployer::applying();
        let (schema, reads) = schema_advertising(Advertised::Tags(&[])).await;

        let res = schema
            .execute_as_system_admin_with_data(
                &remove_mutation(&remove_args("giganto")),
                deployer as SharedPackageDeployer,
            )
            .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "removeService": {
                    "__typename": "RemoveServiceSuccess",
                    "operationId": OPERATION_ID,
                }
            })
        );
        assert_eq!(calls.total(), 1);
        assert_eq!(reads.count(), 0);
    }

    /// Onboarding carries no failure policy either, and reaches its own
    /// backend without a capability read.
    #[tokio::test]
    async fn onboard_host_is_ungated() {
        let (deployer, _deploy_calls) = RecordingDeployer::applying();
        let (onboarder, onboard_calls) =
            RecordingOnboarder::boxed(OnboardAnswer::Succeed, RunningAnswer::List(vec![]));
        let (agents, reads) = CapabilityStub::advertising(&[]);
        let schema = Schema::build(
            Query::default(),
            Mutation::default(),
            Subscription::default(),
        )
        .data(deployer as SharedPackageDeployer)
        .data(onboarder)
        .data(agents)
        .finish();

        let res = execute_without_store(
            &schema,
            &onboard_mutation("new-host", ONBOARD_VERSION, ONBOARD_COMMIT),
        )
        .await;

        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(onboard_calls.count(), 1);
        assert_eq!(reads.count(), 0);
    }

    /// A host that could not be asked is never rendered as a host that
    /// answered no: the read failure is an ordinary GraphQL error, carrying
    /// the manager's own words, and grants nothing.
    #[tokio::test]
    async fn a_failed_capability_read_is_an_ordinary_graphql_error() {
        for (query, _field) in every_gated_mutation(None) {
            let (deployer, calls) = RecordingDeployer::applying();
            let (schema, reads) = schema_advertising(Advertised::Unreadable).await;

            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;

            assert_eq!(res.errors.len(), 1, "{query}");
            assert_eq!(res.errors[0].message, CAPABILITY_READ_FAILURE, "{query}");
            let rendered = res.data.into_json().unwrap().to_string();
            assert!(!rendered.contains("RollbackUnsupported"), "{query}");
            assert_eq!(calls.total(), 0, "{query}");
            assert_eq!(reads.count(), 1, "{query}");
        }
    }

    /// The gate runs after authorization, so a caller outside the guard
    /// cannot use it to probe what a host advertises.
    #[tokio::test]
    async fn an_unauthorized_caller_never_reaches_the_capability_read() {
        for (query, _field) in every_gated_mutation(None) {
            let (deployer, calls) = RecordingDeployer::applying();
            let (schema, reads) = schema_advertising(Advertised::Tags(&[])).await;

            let res = schema
                .execute_with_guard_and_data(
                    &query,
                    RoleGuard::Role(Role::SecurityMonitor),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(res.errors.len(), 1, "{query}");
            assert_eq!(res.errors[0].message, "Forbidden", "{query}");
            assert_eq!(calls.total(), 0, "{query}");
            assert_eq!(reads.count(), 0, "{query}");
        }
    }

    /// The per-host check is authorization too, so a scoped operator on a
    /// foreign host learns nothing about it either.
    #[tokio::test]
    async fn a_scoped_user_on_a_foreign_host_never_reaches_the_capability_read() {
        for query in [
            install_mutation(&install_args("giganto")),
            update_mutation(&update_args("giganto")),
        ] {
            let (deployer, calls) = RecordingDeployer::applying();
            let (schema, reads) = schema_advertising(Advertised::Tags(&[])).await;
            super::super::test_support::insert_active_node(
                &schema.store(),
                "giganto_host",
                2,
                "host1",
            );

            let res = schema
                .execute_as_scoped_user_with_data(
                    &query,
                    Role::SecurityAdministrator,
                    Some(vec![1]),
                    deployer as SharedPackageDeployer,
                )
                .await;

            assert_eq!(res.errors.len(), 1, "{query}");
            assert_eq!(res.errors[0].message, "Forbidden", "{query}");
            assert_eq!(calls.total(), 0, "{query}");
            assert_eq!(reads.count(), 0, "{query}");
        }
    }

    /// The set is live state, so it is read again on every invocation that
    /// asks for a rollback rather than remembered from the last one.
    #[tokio::test]
    async fn the_capability_set_is_read_on_every_invocation() {
        let (schema, reads) = schema_advertising(Advertised::Tags(&[ROLLBACK_SUPERVISOR])).await;
        let query = update_mutation(&update_args("giganto"));

        for _ in 0..2 {
            let (deployer, calls) = RecordingDeployer::applying();
            let res = schema
                .execute_as_system_admin_with_data(&query, deployer as SharedPackageDeployer)
                .await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            assert_eq!(calls.total(), 1);
        }

        assert_eq!(
            reads.hosts(),
            vec!["host1".to_string(), "host1".to_string()]
        );
    }

    /// The refusal carries the host and the missing tag, and nothing else.
    #[test]
    fn the_rollback_refusal_has_exactly_its_declared_fields() {
        let sdl = rendered_sdl();
        let body = sdl
            .split("type RollbackUnsupported {")
            .nth(1)
            .expect("the schema declares the refusal")
            .split("\n}")
            .next()
            .expect("the refusal body ends");
        let fields: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|line| line.contains(':'))
            .collect();

        assert_eq!(fields, vec!["host: String!", "capability: String!"]);
    }

    #[test]
    fn the_selector_conversion_refuses_both_and_neither() {
        assert_eq!(
            build_selector(BuildSelectorInput {
                version: Some("0.1.0".to_string()),
                commit: None,
            })
            .expect("a version alone is a selector"),
            BuildSelector::Version("0.1.0".to_string())
        );
        assert_eq!(
            build_selector(BuildSelectorInput {
                version: None,
                commit: Some("0123456789abcdef".to_string()),
            })
            .expect("a commit alone is a selector"),
            BuildSelector::Commit("0123456789abcdef".to_string())
        );
        assert!(
            build_selector(BuildSelectorInput {
                version: Some("0.1.0".to_string()),
                commit: Some("0123456789abcdef".to_string()),
            })
            .is_err()
        );
        assert!(
            build_selector(BuildSelectorInput {
                version: None,
                commit: None,
            })
            .is_err()
        );
    }

    /// The deployment and onboarding mutations carry exactly the arguments,
    /// nullability and types their contracts name.
    #[test]
    fn the_mutations_keep_their_signatures() {
        let sdl = rendered_sdl();

        let install = sdl_line(&sdl, "installService(");
        assert_eq!(
            install,
            "installService(host: String!, target: String!, buildSelector: BuildSelectorInput!, \
             onFailure: FailurePolicy! = ROLLBACK, bindAddrs: [BindAddrInput!], \
             configTemplate: String, requestKey: String!, runAsRoot: Boolean! = false): \
             InstallServiceResult!"
        );
        assert!(!install.contains("instance"), "{install}");

        assert_eq!(
            sdl_line(&sdl, "updateService("),
            "updateService(host: String!, target: String!, instance: StringNumber!, \
             buildSelector: BuildSelectorInput!, onFailure: FailurePolicy! = ROLLBACK): \
             UpdateServiceResult!"
        );
        assert_eq!(
            sdl_line(&sdl, "removeService("),
            "removeService(host: String!, target: String!, instance: StringNumber!): \
             RemoveServiceResult!"
        );
        let core_update = sdl_line(&sdl, "updateCoreComponent(");
        assert_eq!(
            core_update,
            "updateCoreComponent(component: String!, host: String!, buildSelector: \
             BuildSelectorInput!, onFailure: FailurePolicy! = ROLLBACK): \
             UpdateCoreComponentResult!"
        );
        assert!(!core_update.contains("instance"), "{core_update}");
        assert_eq!(
            sdl_line(&sdl, "onboardHost("),
            "onboardHost(host: String!, build: OnboardBuildInput!): HostOnboardingTicket!"
        );
    }

    /// Returns the field lines of the SDL block that opens with `header`.
    fn sdl_block_fields(sdl: &str, header: &str) -> Vec<String> {
        sdl.split(header)
            .nth(1)
            .unwrap_or_else(|| panic!("the schema declares no {header}"))
            .split("\n}")
            .next()
            .expect("the block body ends")
            .lines()
            .map(str::trim)
            .filter(|line| line.contains(':'))
            .map(str::to_string)
            .collect()
    }

    /// The onboarding query, the onboarding build input and the store build
    /// list carry exactly the shapes their contracts name.
    #[test]
    fn the_onboarding_build_types_keep_their_shapes() {
        let sdl = rendered_sdl();

        assert_eq!(
            sdl_line(&sdl, "configTemplates("),
            "configTemplates(target: String!): ConfigTemplateList!"
        );
        for (header, fields) in [
            (
                "type ConfigTemplateList {",
                vec!["required: Boolean!", "templates: [ConfigTemplate!]!"],
            ),
            (
                "type ConfigTemplate {",
                vec![
                    "id: String!",
                    "name: LocalizedText!",
                    "description: LocalizedText!",
                ],
            ),
            ("type LocalizedText {", vec!["en: String!", "ko: String!"]),
            ("type ConfigTemplateRequired {", vec!["target: String!"]),
            (
                "type ConfigTemplateNotApplicable {",
                vec!["target: String!"],
            ),
            (
                "type UnknownConfigTemplate {",
                vec!["target: String!", "configTemplate: String!"],
            ),
        ] {
            assert_eq!(sdl_block_fields(&sdl, header), fields, "{header}");
        }

        assert_eq!(
            sdl_line(&sdl, "runningRoxydBuilds"),
            "runningRoxydBuilds: [RunningRoxydBuild!]!"
        );
        assert_eq!(
            sdl_block_fields(&sdl, "input OnboardBuildInput {"),
            vec!["version: String!", "commit: String!"]
        );
        assert_eq!(
            sdl_block_fields(&sdl, "type RunningRoxydBuild {"),
            vec!["host: String!", "version: String!", "commit: String!"]
        );
        assert_eq!(
            sdl_line(&sdl, "storeBuildList"),
            "storeBuildList(packageId: String!): [StoreBuild!]!"
        );
        assert_eq!(
            sdl_block_fields(&sdl, "type StoreBuild {"),
            vec!["version: String!", "commit: String!", "release: Boolean!"]
        );
    }

    #[test]
    fn each_result_union_has_exactly_its_declared_members() {
        let sdl = rendered_sdl();

        assert_eq!(
            sdl_line(&sdl, "union InstallServiceResult"),
            "union InstallServiceResult = InstallServiceSuccess | PortAllocationConflict | \
             HostPortOccupied | HostOccupancyUnavailable | RequestKeyReused | CleanupPending | \
             RollbackUnsupported | BuildNotServable | ConfigTemplateRequired | \
             ConfigTemplateNotApplicable | UnknownConfigTemplate | ManifestFormatUnsupported"
        );
        assert_eq!(
            sdl_line(&sdl, "union UpdateServiceResult"),
            "union UpdateServiceResult = UpdateServiceSuccess | CleanupPending | \
             RollbackUnsupported | BuildNotServable | ManifestFormatUnsupported | SystemInstance"
        );
        assert_eq!(
            sdl_line(&sdl, "union RemoveServiceResult"),
            "union RemoveServiceResult = RemoveServiceSuccess | CleanupPending | SystemInstance"
        );
        assert_eq!(
            sdl_line(&sdl, "union UpdateCoreComponentResult"),
            "union UpdateCoreComponentResult = UpdateCoreComponentSuccess | CleanupPending | \
             RollbackUnsupported | BuildNotServable | ManifestFormatUnsupported"
        );
        assert_eq!(
            sdl_line(&sdl, "union UpdateSystemLogCollectorResult"),
            "union UpdateSystemLogCollectorResult = UpdateSystemLogCollectorSuccess | \
             CleanupPending | RollbackUnsupported | BuildNotServable | ManifestFormatUnsupported"
        );
        assert_eq!(
            sdl_block_fields(&sdl, "type SystemInstance {"),
            vec!["host: String!"]
        );
        assert!(!sdl.contains("union HostOnboardingTicket"));
    }

    /// `ManifestFormatUnsupported` carries the host and the three numbers as
    /// plain `Int`s, which clients compare numerically.
    #[test]
    fn the_manifest_format_refusal_keeps_its_shape() {
        let sdl = rendered_sdl();

        assert_eq!(
            sdl_block_fields(&sdl, "type ManifestFormatUnsupported {"),
            vec![
                "host: String!",
                "formatVersion: Int!",
                "min: Int!",
                "max: Int!",
            ]
        );
    }

    #[test]
    fn the_host_onboarding_ticket_has_exactly_its_declared_fields() {
        let sdl = rendered_sdl();

        assert_eq!(
            sdl_block_fields(&sdl, "type HostOnboardingTicket {"),
            vec![
                "operationId: String!",
                "token: String!",
                "command: String!",
                "expiresAt: DateTime!",
                "namespace: String!",
                "binarySha256: String!",
            ]
        );
    }

    /// `BindAddrInput` enters the schema here, with the argument that first
    /// makes it reachable, and carries no `transport`.
    #[test]
    fn the_bind_address_input_has_exactly_two_fields() {
        let sdl = rendered_sdl();
        let body = sdl
            .split("input BindAddrInput {")
            .nth(1)
            .expect("the schema declares the input")
            .split("\n}")
            .next()
            .expect("the input body ends");

        // The body is cut at the closing brace, so the last field carries no
        // trailing newline of its own.
        assert!(body.contains("\n\tlistenerKey: String!\n"), "{body}");
        assert!(body.contains("\n\taddr: String!"), "{body}");
        assert!(!body.contains("transport"), "{body}");
    }

    /// The two enums this issue declares carry exactly their two variants.
    #[test]
    fn the_two_enums_carry_exactly_their_variants() {
        let sdl = rendered_sdl();
        for (header, variants) in [
            ("enum FailurePolicy {", ["ROLLBACK", "HOLD"]),
            ("enum DeployDisposition {", ["APPLIED", "ACCEPTED"]),
        ] {
            let body = sdl
                .split(header)
                .nth(1)
                .expect("the schema declares the enum")
                .split("\n}")
                .next()
                .expect("the enum body ends");
            let rendered: Vec<&str> = body
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('"') && !line.starts_with('`'))
                .filter(|line| line.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                .collect();
            assert_eq!(rendered, variants.to_vec(), "{header}");
        }
    }

    /// The configuration draft-to-apply mutations are untouched: version and
    /// install never ride the draft.
    #[test]
    fn the_draft_mutations_are_unchanged() {
        let sdl = rendered_sdl();
        for declaration in [
            "applyNode(id: ID!, node: NodeInput!): ID!",
            "applyNodeDraft(id: ID!, node: NodeInput!): Node!",
            "updateNodeDraft(id: ID!, old: NodeInput!, new: NodeDraftInput!): ID!",
        ] {
            assert!(sdl.contains(declaration), "{declaration}");
        }
    }
}
