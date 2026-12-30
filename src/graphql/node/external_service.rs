use super::{
    BoundAddr, ComplexObject, Context, Cow, Deserialize, Enum, Lifecycle, OperationAttempt, Result,
    Serialize, SimpleObject, StringNumber, database, install_state, operation_attempt,
};

#[derive(Clone, PartialEq, Deserialize, Serialize, Enum, Copy, Eq)]
#[graphql(remote = "database::ExternalServiceStatus")]
pub enum ExternalServiceStatus {
    Disabled,
    Enabled,
    ReloadFailed,
    Unknown,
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
    /// The Arc external service.
    Arc,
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
pub(super) fn managed_config_digest(draft: &str) -> String {
    super::super::hex(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, draft.as_bytes()).as_ref(),
    )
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
