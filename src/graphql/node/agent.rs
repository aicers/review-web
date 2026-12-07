use super::{
    ComplexObject, Context, Cow, Deserialize, Enum, Lifecycle, OperationAttempt, Result, Serialize,
    SimpleObject, StringNumber, database, install_state, operation_attempt, privilege_profile,
};

#[derive(Clone, PartialEq, Deserialize, Serialize, Enum, Copy, Eq)]
#[graphql(remote = "database::AgentStatus")]
pub enum AgentStatus {
    Disabled,
    Enabled,
    ReloadFailed,
    Unknown,
}

#[derive(Clone, Deserialize, PartialEq, Serialize, Copy, Eq, Enum)]
#[graphql(remote = "database::AgentKind")]
pub enum AgentKind {
    Unsupervised,
    Sensor,
    SemiSupervised,
    TimeSeriesGenerator,
    LogCollector,
}

#[derive(Clone, Deserialize, Serialize, SimpleObject, PartialEq)]
#[graphql(complex)]
pub struct Agent {
    pub node_id: u32,
    pub key: String,
    pub kind: AgentKind,
    pub status: AgentStatus,
    pub config: Option<String>,
    pub draft: Option<String>,

    /// The instance number this entry is, or null for an entry with no
    /// instance dimension and for one written before any number was recorded.
    #[graphql(skip)]
    pub instance: Option<u32>,

    /// The version of the build installed on the host, as the host reports it.
    ///
    /// An opaque display label that is not required to be semver. It is null
    /// together with `installedCommit` or not at all: the two are one build
    /// identity, and half of one names no build. Null does not by itself mean
    /// nothing is installed — a row written before the field existed, or one
    /// whose host has not reported yet, carries null under any lifecycle.
    pub installed_version: Option<String>,

    /// The commit of the build installed on the host, as the host reports it.
    ///
    /// Null together with `installedVersion` or not at all.
    pub installed_commit: Option<String>,

    /// The install and run state of the build on the host, or null if the
    /// entry's kind maps to no package-id.
    ///
    /// That null is the discriminator between the two absences: a
    /// package-managed entry with nothing installed reports `NOT_INSTALLED`,
    /// which asserts that something *could* be installed here, while null says
    /// no package deploys this kind at all.
    pub lifecycle: Option<Lifecycle>,

    /// The applied "run as root" switch.
    pub run_as_root: bool,

    /// The unapplied "run as root" switch change, or null when there is none.
    pub run_as_root_draft: Option<bool>,

    /// The privilege profile the host last confirmed applying, or null for a
    /// Sensor whose build declares no profiles or that was never confirmed.
    pub privilege_profile: Option<String>,
}

#[ComplexObject]
impl Agent {
    /// The instance number this entry is, rendered as a decimal string.
    ///
    /// It is a `StringNumber` rather than an `Int` because the stored number
    /// is a `u32`, whose upper half has no valid `Int` representation. Null
    /// means the entry has no instance dimension or was written before any
    /// number was recorded.
    async fn instance(&self) -> Option<StringNumber<u32>> {
        self.instance.map(StringNumber)
    }

    /// The privilege profile the Sensor's stored configuration and stored "run
    /// as root" switch derive, which `applyAgentConfig` would re-apply when it
    /// differs from `privilegeProfile`.
    ///
    /// It reads `config` and `runAsRoot`, never `draft` or `runAsRootDraft`.
    /// A Sensor whose value is not null and differs from `privilegeProfile` is
    /// exactly one that the next `applyAgentConfig` naming it re-applies. Null
    /// for any agent other than a Sensor, for a Sensor whose `privilegeProfile`
    /// is null, and for a configuration that selects no single input mode.
    async fn desired_privilege_profile(&self) -> Option<&'static str> {
        if self.kind != AgentKind::Sensor || self.privilege_profile.is_none() {
            return None;
        }
        privilege_profile::derive(self.config.as_deref(), self.run_as_root).ok()
    }

    /// Whether the store holds a build newer than the one installed for this
    /// entry that counts as an update of it.
    ///
    /// With a release build installed, only a newer release build counts (a
    /// test build of the same version does not); with a test build
    /// installed, or a build the store does not serve, any newer build
    /// counts, release or test. An older build never does. It is `false`
    /// for an entry with nothing installed and for one whose kind maps to
    /// no package-id.
    ///
    /// A `false` here is only "up to date" when `updateCheckFailed` is
    /// `false`; the two must be read together.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context. A failed lookup is not an error: it is reported through
    /// `updateCheckFailed`.
    async fn update_available(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::update_state_for_row(ctx, self)
            .await?
            .available)
    }

    /// Whether this response's lookup of an update for the build installed for
    /// this entry failed.
    ///
    /// When it is `true`, `updateAvailable` is `false` because nothing was
    /// answered to compare against, and a client must not render that pair as
    /// "up to date". It is `false` for an entry that consulted no store at
    /// all: nothing was asked, so nothing failed.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context.
    async fn update_check_failed(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::update_state_for_row(ctx, self)
            .await?
            .check_failed)
    }

    /// Whether the trust generation active for this response withdraws the
    /// build installed for this entry.
    ///
    /// A withdrawn build is no longer served for new installs or updates, but
    /// stays installed where it already runs; the remedy is to update this
    /// entry to another build.
    ///
    /// A `false` here is "not withdrawn" only when `withdrawalCheckFailed` is
    /// `false`; the two must be read together. An entry with nothing installed
    /// and one whose kind maps to no package-id are both `false`, and consult
    /// nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context. A failed check is not an error: it is reported through
    /// `withdrawalCheckFailed`.
    async fn installed_build_withdrawn(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::withdrawal_state_for_row(ctx, self)
            .await?
            .withdrawn)
    }

    /// Whether this response's check of whether this entry's installed
    /// build is withdrawn failed.
    ///
    /// It is `true` only when the check failed, and `installedBuildWithdrawn`
    /// is then `false` because nothing was answered; a client must not render
    /// that pair as "not withdrawn". An entry with nothing installed and one
    /// whose kind maps to no package-id are both `false`: nothing was asked,
    /// so nothing failed.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context.
    async fn withdrawal_check_failed(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::withdrawal_state_for_row(ctx, self)
            .await?
            .check_failed)
    }

    /// The current operation attempt for this entry's own
    /// `(host, target, instance)`, or null if the triple has none.
    ///
    /// It is the running attempt where there is one, otherwise the attempt
    /// that still owes a compensation, otherwise the last one to finish. That
    /// ordering is `review-database`'s, not this crate's, so an attempt still
    /// owing a teardown is never hidden behind a newer one that finished.
    ///
    /// It is null for an entry whose kind maps to no package-id: there is no
    /// target to look an attempt up under.
    ///
    /// # Errors
    ///
    /// Returns an error if the node map or the ledger cannot be read.
    async fn latest_operation_attempt(
        &self,
        ctx: &Context<'_>,
    ) -> Result<Option<OperationAttempt>> {
        let kind = database::AgentKind::from(self.kind);
        operation_attempt::latest_attempt_for_node_entry(
            ctx,
            self.node_id,
            kind.package_id(),
            self.instance,
        )
    }
}

impl install_state::InstallStateRow for Agent {
    fn package_id(&self) -> Option<Cow<'_, str>> {
        database::AgentKind::from(self.kind)
            .package_id()
            .map(Cow::Borrowed)
    }

    fn installed_version(&self) -> Option<&str> {
        self.installed_version.as_deref()
    }
    fn installed_commit(&self) -> Option<&str> {
        self.installed_commit.as_deref()
    }
    fn lifecycle(&self) -> Option<Lifecycle> {
        self.lifecycle
    }
}

impl From<&database::Agent> for Agent {
    fn from(input: &database::Agent) -> Self {
        let state = install_state::projected_state(
            input.kind.package_id(),
            input.installed_version.as_deref(),
            input.installed_commit.as_deref(),
            input.lifecycle,
        );
        Self {
            node_id: input.node_id,
            key: input.key.clone(),
            kind: input.kind.into(),
            status: input.status.into(),
            config: input.config.as_ref().map(std::string::ToString::to_string),
            draft: input.draft.as_ref().map(std::string::ToString::to_string),
            instance: input.instance,
            installed_version: state.version,
            installed_commit: state.commit,
            lifecycle: state.lifecycle,
            run_as_root: input.run_as_root,
            run_as_root_draft: input.run_as_root_draft,
            privilege_profile: input.privilege_profile.clone(),
        }
    }
}
