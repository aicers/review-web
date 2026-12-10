mod bind_addr;
#[cfg(test)]
mod completion_tests;
mod control;
mod crud;
mod customer_sensor_list;
mod data_store_endpoint;
#[cfg(test)]
mod deletion_lock_tests;
mod engine_write;
mod external_service_endpoint;
// `pub(super)` so `graphql::operation_attempt` reaches `bind_package_class`:
// the class binding has one comparison site for the whole crate.
pub(super) mod deploy;
mod host_address;
mod input;
mod installed_guard;
#[cfg(test)]
mod managed_config_tests;
mod privilege_profile;
mod status;
#[cfg(test)]
pub(super) mod test_support;
#[cfg(test)]
mod time_series_generation_tests;
mod time_sync;

use std::{borrow::Cow, time::Duration};

use async_graphql::{
    ComplexObject, Context, Enum, Object, Result, SimpleObject, StringNumber, types::ID,
};
use bincode::Options;
#[allow(clippy::module_name_repetitions)]
pub use crud::agent_lookup_keys_by_customer_id;
pub(crate) use data_store_endpoint::listed_rows;
use database::{Indexable, event::Direction};
use input::NodeInput;
use review_database as database;
use serde::{Deserialize, Serialize};
use time_sync::NodeTimeSync;
use tracing::warn;

use super::{
    SharedAgentManager,
    install_state::{self, Lifecycle},
    operation_attempt::{self, OperationAttempt},
};

pub(super) const SEMI_SUPERVISED_AGENT: &str = "hog";

/// The prefix of the capability tag that names the platform a host agent runs
/// on, as in `platform:linux-x86_64`.
const PLATFORM_TAG_PREFIX: &str = "platform:";

#[derive(Default)]
pub(super) struct NodeQuery;

#[derive(Default)]
pub(super) struct NodeMutation;

#[derive(Default)]
pub(super) struct NodeStatusQuery;

#[derive(Default)]
pub(super) struct NodeControlMutation;

/// The root of the Central Manager time source query.
#[derive(Default)]
pub(super) struct TimeSyncQuery;

/// The root of the Central Manager time source mutation.
#[derive(Default)]
pub(super) struct TimeSyncMutation;

/// The root of the bind-address recommendation query.
#[derive(Default)]
pub(super) struct BindAddrQuery;

/// The root of the queries that prepare a host's onboarding.
#[derive(Default)]
pub(super) struct OnboardingQuery;

/// The root of the module install, update and removal mutations.
#[derive(Default)]
pub(super) struct DeployMutation;

#[derive(Clone, Deserialize, PartialEq, Serialize, Copy, Eq, Enum)]
#[graphql(remote = "database::AgentKind")]
pub enum AgentKind {
    Unsupervised,
    Sensor,
    SemiSupervised,
    TimeSeriesGenerator,
    LogCollector,
}

#[derive(Clone, Deserialize, PartialEq, Serialize, Copy, Eq, Enum)]
#[graphql(remote = "database::ExternalServiceKind")]
pub enum ExternalServiceKind {
    DataStore,
    TiContainer,
    /// Siro, deployed from the `siro` package, whose configuration is a
    /// managed config.
    Siro,
    /// `flared`, deployed from the `flared` package, whose configuration is a
    /// managed config.
    Flared,
}

#[derive(Clone, PartialEq, Deserialize, Serialize, Enum, Copy, Eq)]
#[graphql(remote = "database::AgentStatus")]
pub enum AgentStatus {
    Disabled,
    Enabled,
    ReloadFailed,
    Unknown,
}

#[derive(Clone, PartialEq, Deserialize, Serialize, Enum, Copy, Eq)]
#[graphql(remote = "database::ExternalServiceStatus")]
pub enum ExternalServiceStatus {
    Disabled,
    Enabled,
    ReloadFailed,
    Unknown,
}

/// An address a running instance reports it is bound to.
///
/// This is observed state, refreshed on every status report, so it stays
/// correct after an operator moves a port through the configuration plane. It
/// is deliberately not the shape a bind-address *proposal* takes: a proposal
/// is what `REview` would choose for an install that has not happened, and
/// nothing may assume the two key spaces coincide.
#[derive(Clone, Deserialize, Serialize, SimpleObject, PartialEq)]
pub struct BoundAddr {
    /// The configuration key of the listener.
    pub key: String,
    /// The `host:port` the listener is bound to.
    pub addr: String,
}

impl From<&(String, String)> for BoundAddr {
    fn from((key, addr): &(String, String)) -> Self {
        Self {
            key: key.clone(),
            addr: addr.clone(),
        }
    }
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

#[derive(Clone, Deserialize, Serialize, SimpleObject, PartialEq)]
#[graphql(complex)]
pub struct ExternalService {
    pub node_id: u32,
    pub key: String,
    pub kind: ExternalServiceKind,
    pub status: ExternalServiceStatus,
    pub draft: Option<String>,

    /// The instance number this entry is, or null for an entry with no
    /// instance dimension and for one written before any number was recorded.
    #[graphql(skip)]
    pub instance: Option<u32>,

    /// The version of the build installed on the host, as the host reports it.
    ///
    /// An opaque display label that is not required to be semver. It is null
    /// together with `installedCommit` or not at all.
    pub installed_version: Option<String>,

    /// The commit of the build installed on the host, as the host reports it.
    ///
    /// Null together with `installedVersion` or not at all.
    pub installed_commit: Option<String>,

    /// The install and run state of the build on the host, or null if the
    /// entry's kind maps to no package-id.
    ///
    /// `TI_CONTAINER` deploys from no package, so it reports null here rather
    /// than `NOT_INSTALLED`.
    pub lifecycle: Option<Lifecycle>,

    /// The addresses this instance is currently bound to.
    ///
    /// An instance that has bound nothing yields the empty list, never null:
    /// the record stores a plain list, so "bound nowhere" and "we do not know
    /// where it is bound" are not distinguished.
    pub bound_addrs: Vec<BoundAddr>,

    /// The digest of the managed config the host last applied and recorded,
    /// as the host reports it, or null when none is stored.
    ///
    /// It is the stored value verbatim. A `SIRO` or `FLARED` row whose
    /// `draftDigest` equals it has its draft applied; one whose `draftDigest`
    /// differs has a change pending.
    pub applied_config_digest: Option<String>,
}

/// Returns the managed-config digest of `draft`: the lowercase hexadecimal
/// SHA-256 of its UTF-8 bytes.
fn managed_config_digest(draft: &str) -> String {
    super::hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, draft.as_bytes()).as_ref())
}

#[ComplexObject]
impl ExternalService {
    /// The digest of this row's draft as a managed config, or null for a null
    /// draft and for a row of a kind other than `SIRO` or `FLARED`.
    ///
    /// It is the lowercase hexadecimal SHA-256 of the draft text's UTF-8
    /// bytes, as stored and without parsing it, the same rule the host and
    /// `REview` use for the managed-config digest; an empty draft has the
    /// digest of zero bytes. Comparing it with `appliedConfigDigest` tells
    /// whether the draft is applied.
    async fn draft_digest(&self) -> Option<String> {
        if !matches!(
            self.kind,
            ExternalServiceKind::Siro | ExternalServiceKind::Flared
        ) {
            return None;
        }
        self.draft.as_deref().map(managed_config_digest)
    }

    /// The instance number this entry is, rendered as a decimal string.
    ///
    /// It is a `StringNumber` rather than an `Int` because the stored number
    /// is a `u32`, whose upper half has no valid `Int` representation. Null
    /// means the entry has no instance dimension or was written before any
    /// number was recorded.
    async fn instance(&self) -> Option<StringNumber<u32>> {
        self.instance.map(StringNumber)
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
    /// It is null for an entry whose kind maps to no package-id, which
    /// `TI_CONTAINER` is: there is no target to look an attempt up under.
    ///
    /// # Errors
    ///
    /// Returns an error if the node map or the ledger cannot be read.
    async fn latest_operation_attempt(
        &self,
        ctx: &Context<'_>,
    ) -> Result<Option<OperationAttempt>> {
        let kind = database::ExternalServiceKind::from(self.kind);
        operation_attempt::latest_attempt_for_node_entry(
            ctx,
            self.node_id,
            kind.package_id(),
            self.instance,
        )
    }
}

impl install_state::InstallStateRow for ExternalService {
    fn package_id(&self) -> Option<Cow<'_, str>> {
        database::ExternalServiceKind::from(self.kind)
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

impl From<&database::ExternalService> for ExternalService {
    fn from(input: &database::ExternalService) -> Self {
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
            draft: input.draft.as_ref().map(std::string::ToString::to_string),
            instance: input.instance,
            installed_version: state.version,
            installed_commit: state.commit,
            lifecycle: state.lifecycle,
            bound_addrs: input.bound_addrs.iter().map(Into::into).collect(),
            applied_config_digest: input.applied_config_digest.clone(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Default)]
#[allow(clippy::module_name_repetitions)]
pub struct NodeProfile {
    pub inner: review_database::NodeProfile,
}

impl From<&review_database::NodeProfile> for NodeProfile {
    fn from(inner: &review_database::NodeProfile) -> Self {
        Self {
            inner: inner.clone(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub(super) struct Node {
    pub inner: review_database::Node,
}

impl From<review_database::Node> for Node {
    fn from(inner: review_database::Node) -> Self {
        Self { inner }
    }
}

#[Object]
impl Node {
    /// The host-to-host address and this Host Agent's last host table answer.
    async fn host_address(&self, ctx: &Context<'_>) -> Option<host_address::NodeHostAddress> {
        host_address::load(ctx, self.inner.profile.as_ref()).await
    }

    async fn id(&self) -> ID {
        ID(self.inner.id.to_string())
    }

    async fn name(&self) -> &str {
        &self.inner.name
    }

    async fn name_draft(&self) -> Option<&str> {
        self.inner.name_draft.as_deref()
    }

    async fn profile(&self) -> Option<NodeProfile> {
        self.inner.profile.as_ref().map(Into::into)
    }

    async fn profile_draft(&self) -> Option<NodeProfile> {
        self.inner.profile_draft.as_ref().map(Into::into)
    }

    async fn agents(&self) -> Vec<Agent> {
        self.inner.agents.iter().map(Into::into).collect()
    }

    async fn external_services(&self) -> Vec<ExternalService> {
        self.inner
            .external_services
            .iter()
            .map(Into::into)
            .collect()
    }

    /// The platform the node's Host Agent advertises, the value after
    /// `platform:` of its platform capability tag: for example
    /// `linux-x86_64`, `linux-aarch64` or `macos-aarch64`.
    ///
    /// Null means unknown, not Linux: it is null for a node without an applied
    /// profile, when the advertised set has no `platform:` tag or more than
    /// one, and when the capability set cannot be read, which is logged.
    ///
    /// # Errors
    ///
    /// Returns an error if the agent manager is missing from the GraphQL
    /// context.
    async fn platform(&self, ctx: &Context<'_>) -> Result<Option<String>> {
        let Some(profile) = self.inner.profile.as_ref() else {
            return Ok(None);
        };
        let agent_manager = ctx.data::<SharedAgentManager>()?;
        match agent_manager.capabilities(&profile.hostname).await {
            Ok(tags) => Ok(advertised_platform(&tags).map(str::to_owned)),
            Err(e) => {
                warn!(
                    "cannot read the capabilities of {} for its platform: {e:#}",
                    profile.hostname
                );
                Ok(None)
            }
        }
    }
}

/// Returns the value of the one `platform:` tag in `tags`, or `None` when
/// there is none or more than one.
fn advertised_platform(tags: &std::collections::BTreeSet<String>) -> Option<&str> {
    let mut platforms = tags
        .iter()
        .filter_map(|tag| tag.strip_prefix(PLATFORM_TAG_PREFIX));
    let platform = platforms.next()?;
    platforms.next().is_none().then_some(platform)
}

#[Object]
impl NodeProfile {
    async fn customer_id(&self) -> ID {
        ID(self.inner.customer_id.to_string())
    }

    async fn description(&self) -> &str {
        &self.inner.description
    }

    async fn hostname(&self) -> &str {
        &self.inner.hostname
    }
}

struct NodeTotalCount;

/// Refuses a write of node `current` that gives it `profile` as its new
/// profile or draft while a customer data deletion holds the customer of
/// `current`'s applied profile, the customer `profile` gives it, or
/// `profile`'s hostname.
fn check_node_write(
    ctx: &Context<'_>,
    current: &database::Node,
    profile: Option<&input::NodeProfileInput>,
) -> Result<()> {
    let new_customer = profile
        .map(|profile| {
            profile
                .customer_id
                .as_str()
                .parse::<u32>()
                .map_err(|_| "invalid customer ID")
        })
        .transpose()?;
    super::customer_deletion_guard::check_node_write(
        &*super::get_store(ctx)?,
        current
            .profile
            .as_ref()
            .map(|profile| profile.customer_id)
            .into_iter()
            .chain(new_customer),
        profile.map(|profile| profile.hostname.as_str()),
    )
}

fn scoped_node_count(ctx: &Context<'_>) -> Result<usize> {
    let users_customers = super::customer_access::users_customers(ctx)?;
    let store = crate::graphql::get_store(ctx)?;
    let map = store.node_map();

    match users_customers.as_deref() {
        None => Ok(map.count()?),
        Some(users_customers) => {
            let mut count = 0;
            for entry in map.iter(Direction::Forward, None) {
                let node = entry.map_err(|_| "invalid value in database")?;
                if super::customer_access::can_access_node(Some(users_customers), &node) {
                    count += 1;
                }
            }
            Ok(count)
        }
    }
}

#[Object]
impl NodeTotalCount {
    /// The total number of edges.
    async fn total_count(&self, ctx: &Context<'_>) -> Result<StringNumber<usize>> {
        Ok(StringNumber(scoped_node_count(ctx)?))
    }
}

/// One agent of a node, as the status read path renders it.
///
/// It carries the same install state `Agent` does, because `nodeStatusList` is
/// one of the two routes that state has to be readable on. It stays a
/// snapshot rather than becoming an `Agent`: the configuration payload and the
/// node identity belong to the list path, not to a status poll. `instance` is
/// what tells two rows of one kind on one host apart here, since a snapshot
/// carries no `key`.
#[derive(Clone, Deserialize, Serialize, SimpleObject, PartialEq)]
#[graphql(complex)]
pub struct AgentSnapshot {
    kind: AgentKind,
    stored_status: AgentStatus,

    /// Serialized TOML string containing the configuration of the agent.
    config: Option<String>,

    /// Serialized TOML string containing the draft configuration of the agent.
    draft: Option<String>,

    /// The instance number this entry is, or null for an entry with no
    /// instance dimension and for one written before any number was recorded.
    #[graphql(skip)]
    instance: Option<u32>,

    /// The version of the build installed on the host, as the host reports it.
    ///
    /// An opaque display label that is not required to be semver. It is null
    /// together with `installedCommit` or not at all.
    installed_version: Option<String>,

    /// The commit of the build installed on the host, as the host reports it.
    ///
    /// Null together with `installedVersion` or not at all.
    installed_commit: Option<String>,

    /// The install and run state of the build on the host, or null if the
    /// entry's kind maps to no package-id.
    lifecycle: Option<Lifecycle>,
}

#[ComplexObject]
impl AgentSnapshot {
    /// The instance number this entry is, rendered as a decimal string.
    ///
    /// It is a `StringNumber` rather than an `Int` because the stored number
    /// is a `u32`, whose upper half has no valid `Int` representation.
    async fn instance(&self) -> Option<StringNumber<u32>> {
        self.instance.map(StringNumber)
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
    /// When it is `true`, `updateAvailable` is `false`, and a client must not
    /// render that pair as "up to date".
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
}

impl install_state::InstallStateRow for AgentSnapshot {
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

/// One external service of a node, as the status read path renders it.
///
/// The counterpart of [`AgentSnapshot`], and a snapshot for the same reason.
#[derive(Clone, Deserialize, Serialize, SimpleObject, PartialEq)]
#[graphql(complex)]
pub struct ExternalServiceSnapshot {
    kind: ExternalServiceKind,
    stored_status: ExternalServiceStatus,

    /// Serialized TOML string containing the draft configuration of the external service.
    draft: Option<String>,

    /// The instance number this entry is, or null for an entry with no
    /// instance dimension and for one written before any number was recorded.
    #[graphql(skip)]
    instance: Option<u32>,

    /// The version of the build installed on the host, as the host reports it.
    ///
    /// An opaque display label that is not required to be semver. It is null
    /// together with `installedCommit` or not at all.
    installed_version: Option<String>,

    /// The commit of the build installed on the host, as the host reports it.
    ///
    /// Null together with `installedVersion` or not at all.
    installed_commit: Option<String>,

    /// The install and run state of the build on the host, or null if the
    /// entry's kind maps to no package-id.
    ///
    /// `TI_CONTAINER` deploys from no package, so it reports null here rather
    /// than `NOT_INSTALLED`.
    lifecycle: Option<Lifecycle>,

    /// The addresses this instance is currently bound to.
    ///
    /// An instance that has bound nothing yields the empty list, never null.
    bound_addrs: Vec<BoundAddr>,
}

#[ComplexObject]
impl ExternalServiceSnapshot {
    /// The instance number this entry is, rendered as a decimal string.
    ///
    /// It is a `StringNumber` rather than an `Int` because the stored number
    /// is a `u32`, whose upper half has no valid `Int` representation.
    async fn instance(&self) -> Option<StringNumber<u32>> {
        self.instance.map(StringNumber)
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
    /// When it is `true`, `updateAvailable` is `false`, and a client must not
    /// render that pair as "up to date".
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
}

impl install_state::InstallStateRow for ExternalServiceSnapshot {
    fn package_id(&self) -> Option<Cow<'_, str>> {
        database::ExternalServiceKind::from(self.kind)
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

#[derive(Clone, Deserialize, Serialize, SimpleObject)]
#[graphql(complex)]
pub(super) struct NodeStatus {
    #[graphql(skip)]
    id: u32,

    /// The name of the node.
    ///
    /// This is the user-defined name for the node, which may or may not be the same as the node's
    /// hostname. The name should not be confused with the node's hostname, even though they could
    /// be identical by coincidence.
    name: String,
    name_draft: Option<String>,

    profile: Option<NodeProfile>,
    profile_draft: Option<NodeProfile>,

    /// The average CPU usage in percent.
    cpu_usage: Option<f32>,

    /// The RAM size in bytes.
    #[graphql(skip)]
    total_memory: Option<u64>,

    /// The amount of used RAM in bytes.
    #[graphql(skip)]
    used_memory: Option<u64>,

    /// The total disk space in bytes.
    #[graphql(skip)]
    total_disk_space: Option<u64>,

    /// The total disk space in bytes that is currently used.
    #[graphql(skip)]
    used_disk_space: Option<u64>,

    /// The round-trip time to the node.
    #[graphql(skip)]
    ping: Option<Duration>,

    /// The node's time synchronization, as its Host Agent reports it. Null when the Host Agent is
    /// not connected, does not support the request, fails it, or does not answer within 6 seconds.
    time_sync: Option<NodeTimeSync>,

    /// Indicates whether the Manager server is running on this node or not.
    manager: bool,

    /// The list of agents running on the node. `AgentSnapshot` contains the agent's kind, stored
    /// status in the database, config and draft configurations, and the build state the host
    /// reports.
    agents: Vec<AgentSnapshot>,

    /// The list of external services running on the node. `ExternalServiceSnapshot` contains the
    /// external service's kind, stored status in the database, draft configurations, and the build
    /// state the host reports.
    external_services: Vec<ExternalServiceSnapshot>,
}

#[ComplexObject]
impl NodeStatus {
    /// The host-to-host address and this Host Agent's last host table answer.
    async fn host_address(&self, ctx: &Context<'_>) -> Option<host_address::NodeHostAddress> {
        host_address::load(ctx, self.profile.as_ref().map(|profile| &profile.inner)).await
    }

    async fn id(&self) -> ID {
        ID(self.id.to_string())
    }
    /// The RAM size in bytes within the range representable by a `u64`.
    async fn total_memory(&self) -> Option<StringNumber<u64>> {
        self.total_memory.map(StringNumber)
    }
    /// The amount of used RAM in bytes within the range representable by a `u64`.
    async fn used_memory(&self) -> Option<StringNumber<u64>> {
        self.used_memory.map(StringNumber)
    }
    /// The total disk space in bytes within the range representable by a `u64`.
    async fn total_disk_space(&self) -> Option<StringNumber<u64>> {
        self.total_disk_space.map(StringNumber)
    }
    /// The total disk space in bytes that is currently used within the range representable by a
    /// `u64`.
    async fn used_disk_space(&self) -> Option<StringNumber<u64>> {
        self.used_disk_space.map(StringNumber)
    }
    /// The round-trip time to the node in seconds.
    async fn ping(&self) -> Option<f64> {
        self.ping.map(|d| d.as_secs_f64())
    }
}

impl NodeStatus {
    fn new(
        node: database::Node,
        resource_usage: Option<&review_protocol::types::ResourceUsage>,
        ping: Option<Duration>,
        time_sync: Option<NodeTimeSync>,
        manager: bool,
    ) -> Self {
        let agents = node
            .agents
            .iter()
            .map(|agent| {
                let state = install_state::projected_state(
                    agent.kind.package_id(),
                    agent.installed_version.as_deref(),
                    agent.installed_commit.as_deref(),
                    agent.lifecycle,
                );
                AgentSnapshot {
                    kind: agent.kind.into(),
                    stored_status: agent.status.into(),
                    config: agent.config.as_ref().map(ToString::to_string),
                    draft: agent.draft.as_ref().map(ToString::to_string),
                    instance: agent.instance,
                    installed_version: state.version,
                    installed_commit: state.commit,
                    lifecycle: state.lifecycle,
                }
            })
            .collect();

        let external_services = node
            .external_services
            .iter()
            .map(|service| {
                let state = install_state::projected_state(
                    service.kind.package_id(),
                    service.installed_version.as_deref(),
                    service.installed_commit.as_deref(),
                    service.lifecycle,
                );
                ExternalServiceSnapshot {
                    kind: service.kind.into(),
                    stored_status: service.status.into(),
                    draft: service.draft.as_ref().map(ToString::to_string),
                    instance: service.instance,
                    installed_version: state.version,
                    installed_commit: state.commit,
                    lifecycle: state.lifecycle,
                    bound_addrs: service.bound_addrs.iter().map(Into::into).collect(),
                }
            })
            .collect();

        Self {
            id: node.id,
            name: node.name,
            name_draft: node.name_draft,
            profile: node.profile.as_ref().map(Into::into),
            profile_draft: node.profile_draft.as_ref().map(Into::into),
            cpu_usage: resource_usage.as_ref().map(|x| x.cpu_usage),
            total_memory: resource_usage.as_ref().map(|x| x.total_memory),
            used_memory: resource_usage.as_ref().map(|x| x.used_memory),
            total_disk_space: resource_usage
                .as_ref()
                .map(|x| x.disk_used_bytes + x.disk_available_bytes),
            used_disk_space: resource_usage.as_ref().map(|x| x.disk_used_bytes),
            ping,
            time_sync,
            manager,
            agents,
            external_services,
        }
    }
}

struct NodeStatusTotalCount;

#[Object]
impl NodeStatusTotalCount {
    /// The total number of edges.
    async fn total_count(&self, ctx: &Context<'_>) -> Result<StringNumber<usize>> {
        Ok(StringNumber(scoped_node_count(ctx)?))
    }
}

impl Indexable for NodeStatus {
    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.name.as_bytes())
    }

    fn index(&self) -> u32 {
        self.id
    }

    fn make_indexed_key(key: Cow<[u8]>, _index: u32) -> Cow<[u8]> {
        key
    }

    fn value(&self) -> Vec<u8> {
        bincode::DefaultOptions::new()
            .serialize(self)
            .expect("serializable")
    }

    fn set_index(&mut self, index: u32) {
        self.id = index;
    }
}

/// The hostname of the node for the host this server runs on, as the host
/// program supplies it in [`crate::ServerConfig::manager_node_hostname`].
///
/// `None` means the host program does not know it, and the Central Manager's
/// node is then found by the OS hostname.
#[derive(Debug)]
pub(crate) struct ManagerNodeHostname(pub(crate) Option<String>);

/// Returns whether a node whose applied profile hostname is `hostname` is the
/// Central Manager's node.
///
/// This code always runs on the Central Manager's host, so the node is the one
/// named by `configured` when the host program supplied a name, and the one
/// named by the host's OS hostname otherwise.
pub(crate) fn matches_manager_hostname(configured: &ManagerNodeHostname, hostname: &str) -> bool {
    names_manager(
        configured.0.as_deref(),
        || gethostname::gethostname().to_string_lossy().into_owned(),
        hostname,
    )
}

/// Returns whether a node profile's hostname, `profile`, names the Central
/// Manager's node.
///
/// With a `configured` name the two are compared byte for byte, and the OS
/// hostname is not read: review reaches a node's Host Agent only by the exact
/// name its certificate carries, so a case or trailing-dot variant must not be
/// taken for the Central Manager's node. An empty `configured` name matches no
/// node. Without one, `os_hostname` is read and compared by
/// [`hostname_matches_manager`].
fn names_manager(
    configured: Option<&str>,
    os_hostname: impl FnOnce() -> String,
    profile: &str,
) -> bool {
    match configured {
        Some(name) => !name.is_empty() && name == profile,
        None => hostname_matches_manager(&os_hostname(), profile),
    }
}

/// Returns whether a node profile's hostname names the Manager host, whose OS
/// hostname is `os`.
///
/// Both names are compared ASCII case-insensitively, after one trailing `.`
/// is stripped from each. A single-label OS hostname, such as `manager`, also
/// matches a profile hostname whose first DNS label it is, such as
/// `manager.example.com`, because a host is often configured with its short
/// name while its node is registered with the fully qualified one. A dotted OS
/// hostname must equal the profile hostname.
fn hostname_matches_manager(os: &str, profile: &str) -> bool {
    let os = os.strip_suffix('.').unwrap_or(os);
    let profile = profile.strip_suffix('.').unwrap_or(profile);
    if os.is_empty() || profile.is_empty() {
        return false;
    }
    if os.eq_ignore_ascii_case(profile) {
        return true;
    }
    // `os` is non-empty here, so an empty first label never equals it.
    !os.contains('.')
        && profile
            .split_once('.')
            .is_some_and(|(first_label, _)| first_label.eq_ignore_ascii_case(os))
}

/// Builds the runtime agent lookup key from an agent key and node hostname.
///
/// The key has the form `{instance}.{service}.{host}`: `agent_key` is the
/// certificate identity prefix (`{instance}.{service}`, e.g. `001.hog`), and
/// `host_fqdn` is the DNS SAN hostname that follows it.
#[must_use]
pub fn gen_agent_lookup_key(agent_key: &str, host_fqdn: &str) -> String {
    format!("{agent_key}.{host_fqdn}")
}

#[must_use]
pub fn agent_lookup_key_service_token(agent_lookup_key: &str) -> Option<&str> {
    agent_lookup_key.split('.').nth(1)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::test_support::{MockAgentManager, insert_active_node, installed_agent, put_node};
    use super::{hostname_matches_manager, names_manager};
    use crate::graphql::{
        CustomerIds, Role, RoleGuard, SharedAgentManager, TestSchema,
        agent_lookup_key_service_token, gen_agent_lookup_key,
    };

    #[test]
    fn short_os_hostname_matches_profile_with_domain() {
        assert!(hostname_matches_manager(
            "security-test",
            "security-test.example.com"
        ));
    }

    #[test]
    fn short_os_hostname_matches_equal_profile() {
        assert!(hostname_matches_manager("security-test", "security-test"));
    }

    #[test]
    fn dotted_os_hostname_matches_equal_profile() {
        assert!(hostname_matches_manager(
            "security-test.example.com",
            "security-test.example.com"
        ));
    }

    #[test]
    fn exact_match_ignores_case() {
        assert!(hostname_matches_manager(
            "Security-Test.Example.com",
            "security-test.example.com"
        ));
    }

    #[test]
    fn dotted_os_hostname_does_not_match_short_profile() {
        assert!(!hostname_matches_manager(
            "security-test.example.com",
            "security-test"
        ));
    }

    #[test]
    fn first_label_must_equal_not_start_with_os_hostname() {
        assert!(!hostname_matches_manager(
            "security-test",
            "security-test-2.example.com"
        ));
    }

    #[test]
    fn first_label_match_ignores_case_and_trailing_dot() {
        assert!(hostname_matches_manager(
            "Security-Test",
            "security-test.example.com."
        ));
    }

    #[test]
    fn trailing_dot_is_stripped_before_exact_match() {
        assert!(hostname_matches_manager("security-test", "security-test."));
    }

    #[test]
    fn empty_first_label_does_not_match() {
        assert!(!hostname_matches_manager("example", ".example.com"));
    }

    #[test]
    fn os_hostname_of_only_a_dot_matches_nothing() {
        for profile in [".", "", "example", ".example.com", "example.com."] {
            assert!(!hostname_matches_manager(".", profile), "{profile:?}");
        }
    }

    #[test]
    fn empty_os_hostname_matches_nothing() {
        for profile in ["", ".", "example", ".example.com", "example.com"] {
            assert!(!hostname_matches_manager("", profile), "{profile:?}");
        }
    }

    #[test]
    fn short_os_hostname_matches_every_domain() {
        assert!(hostname_matches_manager("manager", "manager.a.example"));
        assert!(hostname_matches_manager("manager", "manager.b.example"));
    }

    const CONFIGURED: &str = "analysis.customer.test";

    /// Applies the configured-name rule with an OS hostname that must not be
    /// read.
    fn configured_names(configured: &str, profile: &str) -> bool {
        names_manager(
            Some(configured),
            || panic!("the OS hostname is read with a configured name"),
            profile,
        )
    }

    #[test]
    fn configured_name_matches_equal_profile() {
        assert!(configured_names(CONFIGURED, CONFIGURED));
    }

    #[test]
    fn configured_name_does_not_match_case_variant() {
        assert!(!configured_names(CONFIGURED, "Analysis.Customer.Test"));
        assert!(!configured_names("Analysis.Customer.Test", CONFIGURED));
    }

    #[test]
    fn configured_name_does_not_match_trailing_dot_variant() {
        assert!(!configured_names(CONFIGURED, "analysis.customer.test."));
        assert!(!configured_names("analysis.customer.test.", CONFIGURED));
    }

    #[test]
    fn empty_configured_name_matches_nothing() {
        for profile in ["", ".", "analysis", CONFIGURED] {
            assert!(!configured_names("", profile), "{profile:?}");
        }
    }

    #[test]
    fn configured_name_does_not_match_same_label_in_other_domain() {
        assert!(!configured_names(CONFIGURED, "analysis.other.test"));
        assert!(!configured_names(CONFIGURED, "analysis"));
        assert!(!configured_names("analysis", CONFIGURED));
    }

    #[test]
    fn configured_name_ignores_os_hostname() {
        // A node named after the OS hostname is not the manager's, even where
        // the OS-hostname rule would accept it.
        for os in ["test-9", "test-9.customer.test"] {
            assert!(!names_manager(
                Some(CONFIGURED),
                || os.to_string(),
                "test-9.customer.test"
            ));
            assert!(names_manager(
                Some(CONFIGURED),
                || os.to_string(),
                CONFIGURED
            ));
        }
    }

    #[test]
    fn no_configured_name_uses_os_hostname_rule() {
        assert!(names_manager(
            None,
            || "test-9".to_string(),
            "test-9.customer.test"
        ));
        assert!(!names_manager(None, || "test-9".to_string(), CONFIGURED));
    }

    #[test]
    fn gen_agent_lookup_key_uses_mtls_separator() {
        assert_eq!(
            gen_agent_lookup_key("001.hog", "node-01.customer.internal"),
            "001.hog.node-01.customer.internal"
        );
    }

    #[test]
    fn agent_lookup_key_service_token_extracts_mtls_service_token() {
        assert_eq!(
            agent_lookup_key_service_token("001.hog.node-01.customer.internal"),
            Some("hog")
        );
    }

    async fn new_schema() -> TestSchema {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: std::collections::HashMap::default(),
        });
        TestSchema::new_with_params(agent_manager, None).await
    }

    #[tokio::test]
    async fn node_status_total_count_admin_allowed() {
        let schema = new_schema().await;

        let id0 = insert_active_node(
            &schema.store(),
            "status_count_customer_1",
            1,
            "host1.example.com",
        );
        let id1 = insert_active_node(
            &schema.store(),
            "status_count_customer_2",
            2,
            "host2.example.com",
        );
        assert_eq!(id0, 0);
        assert_eq!(id1, 1);

        let res = schema
            .execute_as_system_admin(r"{nodeStatusList(first: 10){totalCount edges{node{name}}}}")
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );

        let data = res.data.into_json().unwrap();
        let edges = data["nodeStatusList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(data["nodeStatusList"]["totalCount"], json!("2"));
    }

    #[tokio::test]
    async fn node_status_total_count_allowed() {
        let schema = new_schema().await;

        let id0 = insert_active_node(
            &schema.store(),
            "status_count_customer_1",
            1,
            "host1.example.com",
        );
        let id1 = insert_active_node(
            &schema.store(),
            "status_count_customer_2",
            2,
            "host2.example.com",
        );
        assert_eq!(id0, 0);
        assert_eq!(id1, 1);

        let res = schema
            .execute_with_guard_and_data(
                r"{nodeStatusList(first: 10){totalCount edges{node{name}}}}",
                RoleGuard::Role(Role::SecurityAdministrator),
                CustomerIds(Some(vec![1])),
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );

        let data = res.data.into_json().unwrap();
        let edges = data["nodeStatusList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["name"], "status_count_customer_1");
        assert_eq!(data["nodeStatusList"]["totalCount"], json!("1"));
    }

    #[tokio::test]
    async fn node_status_total_count_forbidden() {
        let schema = new_schema().await;

        let id0 = insert_active_node(
            &schema.store(),
            "status_count_customer_2",
            2,
            "host2.example.com",
        );
        assert_eq!(id0, 0);

        let res = schema
            .execute_with_guard_and_data(
                r"{nodeStatusList(first: 10){totalCount edges{node{name}}}}",
                RoleGuard::Role(Role::SecurityAdministrator),
                CustomerIds(Some(vec![1])),
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );

        let data = res.data.into_json().unwrap();
        let edges = data["nodeStatusList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 0);
        assert_eq!(data["nodeStatusList"]["totalCount"], json!("0"));
    }

    /// Returns `desiredPrivilegeProfile` of the only agent of a node holding `agent`.
    async fn desired_privilege_profile(agent: review_database::Agent) -> serde_json::Value {
        let schema = new_schema().await;
        let id = put_node(
            &schema.store(),
            "sensor-node",
            Some("sensor.example.com"),
            vec![agent],
            vec![],
        );

        let res = schema
            .execute_as_system_admin(&format!(
                r#"{{ node(id: "{id}") {{ agents {{ desiredPrivilegeProfile }} }} }}"#
            ))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        res.data.into_json().unwrap()["node"]["agents"][0]["desiredPrivilegeProfile"].clone()
    }

    fn profiled_sensor(config: Option<&str>, profile: Option<&str>) -> review_database::Agent {
        let mut agent = installed_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            config,
            Some(1),
        );
        agent.privilege_profile = profile.map(ToString::to_string);
        agent
    }

    const AF_PACKET_CONFIG: &str = r#"dpdk_args = "--vdev=net_af_packet0,iface=eth1""#;
    const PCAP_CONFIG: &str = r#"dpdk_args = "--vdev=net_pcap0,rx_pcap=a.pcap""#;

    #[tokio::test]
    async fn desired_privilege_profile_derives_from_the_stored_fields() {
        let unchanged = profiled_sensor(Some(AF_PACKET_CONFIG), Some("af-packet"));
        assert_eq!(
            desired_privilege_profile(unchanged).await,
            json!("af-packet")
        );

        let changed_mode = profiled_sensor(Some(AF_PACKET_CONFIG), Some("replay"));
        assert_eq!(
            desired_privilege_profile(changed_mode).await,
            json!("af-packet")
        );

        let no_config = profiled_sensor(None, Some("dpdk"));
        assert_eq!(desired_privilege_profile(no_config).await, json!("replay"));

        let mut switched_on = profiled_sensor(Some(AF_PACKET_CONFIG), Some("af-packet"));
        switched_on.run_as_root = true;
        assert_eq!(desired_privilege_profile(switched_on).await, json!("root"));
    }

    #[tokio::test]
    async fn desired_privilege_profile_ignores_the_drafts() {
        let mut agent = profiled_sensor(Some(PCAP_CONFIG), Some("replay"));
        agent.draft = Some(AF_PACKET_CONFIG.to_string().try_into().expect("valid toml"));
        agent.run_as_root_draft = Some(true);
        assert_eq!(desired_privilege_profile(agent).await, json!("replay"));
    }

    #[tokio::test]
    async fn desired_privilege_profile_is_null_when_nothing_is_derived() {
        let unclassifiable = profiled_sensor(Some("dpdk_args = 1"), Some("replay"));
        assert_eq!(desired_privilege_profile(unclassifiable).await, json!(null));

        let unprofiled = profiled_sensor(Some(AF_PACKET_CONFIG), None);
        assert_eq!(desired_privilege_profile(unprofiled).await, json!(null));

        let mut other_kind = profiled_sensor(Some(AF_PACKET_CONFIG), Some("replay"));
        other_kind.kind = review_database::AgentKind::SemiSupervised;
        assert_eq!(desired_privilege_profile(other_kind).await, json!(null));
    }
}
