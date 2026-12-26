//! The Clumit Endpoint (`senta`) rules, customer rule packs and signed-pack
//! records.
//!
//! `endpointRules`, `endpointRulePackRevision` and
//! `endpointSignatureAppliedRevisions` read review-database as the other
//! endpoint read queries do, for the same roles; the last is customer-bound
//! and refuses a scoped caller naming a customer outside its scope with
//! `Forbidden`. `endpointRulePack`, `buildEndpointRulePack` and
//! `recordSignedEndpointRulePack` are for a System Administrator only.
//!
//! review-web neither reads nor checks rule or pack bytes: `REview` builds
//! the packs, and this module only passes a selection to the
//! [`EndpointManager`](crate::backend::EndpointManager), serves the stored
//! bytes, and records the pack a signed document names.

use std::collections::HashSet;

use anyhow::Context as _;
use async_graphql::{
    Context, Enum, ErrorExtensions, ID, InputObject, InputType as _, Object, Result, SimpleObject,
    StringNumber,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use review_database::{self as database, Store};
use review_protocol::types as protocol;
use tracing::info;

use super::{
    graphql_error, manager, parse_customer_id, parse_hash, refuse_customer_with_deletion_job,
};
use crate::backend::{
    EndpointManagerError, EndpointRefusal, EndpointRuleKey, EndpointRuleSelection,
    MAX_ENDPOINT_RULE_PACK_BYTES,
};
use crate::graphql::customer_access::check_customer_membership;
use crate::graphql::customer_deletion_guard::unfinished;
use crate::graphql::store_failure::store_failure;
use crate::graphql::{
    Role, RoleGuard, get_store, hex, signature::SignatureSource, timestamp::Timestamp,
};
use crate::info_with_caller;

/// The `extensions.code` of a pack over the rule count or size limit.
pub(super) const ENDPOINT_RULE_PACK_TOO_LARGE: &str = "ENDPOINT_RULE_PACK_TOO_LARGE";
/// The `extensions.code` of a signed-pack record naming a pack the customer
/// does not have.
const UNKNOWN_ENDPOINT_RULE_PACK: &str = "UNKNOWN_ENDPOINT_RULE_PACK";

/// An endpoint rule a converter produced.
#[derive(SimpleObject)]
struct EndpointRule {
    /// The Sigma `id` of the rule.
    rule_id: String,
    /// The Giganto kind name the rule applies to, as stored.
    kind: String,
    /// The senta kind number the rule applies to.
    senta_kind: u16,
    title: String,
    /// The severity, as stored.
    severity: String,
    /// Whether the installation-wide rule overrides disable the rule.
    disabled: bool,
}

/// A rule the endpoint converter dropped.
#[derive(SimpleObject)]
struct EndpointDroppedRule {
    /// The Sigma `id` of the rule.
    rule_id: String,
    /// The Giganto kind name the rule applies to, as stored.
    kind: String,
    /// Why the converter dropped the rule, verbatim.
    reason: String,
    title: String,
    /// The severity, as stored; null when the rule has none.
    severity: Option<String>,
}

/// What the endpoint converter produced from a source version.
#[derive(SimpleObject)]
struct EndpointTargetResult {
    rules: Vec<EndpointRule>,
    dropped: Vec<EndpointDroppedRule>,
    /// The converter's summary, verbatim.
    summary: String,
}

/// The applied version of an enabled Sigma source and its endpoint rules.
#[derive(SimpleObject)]
struct EndpointRuleSource {
    source: SignatureSource,
    /// The id of the applied source version.
    version_id: ID,
    source_version: String,
    converter_version: String,
    /// When the version was last applied.
    applied_at: Timestamp,
    /// The endpoint rules of the version; null when it has none.
    result: Option<EndpointTargetResult>,
}

/// The endpoint rules of every enabled Sigma source with an applied
/// version, read from one snapshot.
#[derive(SimpleObject)]
struct EndpointRules {
    /// The endpoint target revision of the snapshot.
    endpoint_revision: StringNumber<u64>,
    /// The signature push revision of the snapshot.
    signature_revision: StringNumber<u64>,
    /// One entry per enabled Sigma source with an applied version, in
    /// source order.
    sources: Vec<EndpointRuleSource>,
}

impl EndpointRules {
    fn new(view: database::EndpointView) -> Self {
        let database::EndpointView {
            signature_push_revision,
            endpoint_target_revision,
            disabled_rules,
            sources,
            ..
        } = view;
        let disabled: HashSet<(protocol::SignatureSource, &str)> = disabled_rules
            .iter()
            .map(|(source, rule_id)| (*source, rule_id.as_str()))
            .collect();
        let sources = sources
            .into_iter()
            .map(|source| {
                let source_id = source.source;
                EndpointRuleSource {
                    source: source_id.into(),
                    version_id: ID(source.version_id.to_string()),
                    source_version: source.source_version,
                    converter_version: source.converter_version,
                    applied_at: source.applied_at.into(),
                    result: source.endpoint_target.map(|result| EndpointTargetResult {
                        rules: result
                            .rules
                            .into_iter()
                            .map(|rule| EndpointRule {
                                disabled: disabled.contains(&(source_id, rule.rule_id.as_str())),
                                rule_id: rule.rule_id,
                                kind: rule.kind,
                                senta_kind: rule.senta_kind,
                                title: rule.title,
                                severity: rule.severity,
                            })
                            .collect(),
                        dropped: result
                            .dropped
                            .into_iter()
                            .map(|rule| EndpointDroppedRule {
                                rule_id: rule.rule_id,
                                kind: rule.kind,
                                reason: rule.reason,
                                title: rule.title,
                                severity: rule.severity,
                            })
                            .collect(),
                        summary: result.summary,
                    }),
                }
            })
            .collect();
        Self {
            endpoint_revision: StringNumber(endpoint_target_revision),
            signature_revision: StringNumber(signature_push_revision),
            sources,
        }
    }
}

/// The signature rule revision a Semi-supervised Engine reported it has
/// applied.
#[derive(SimpleObject)]
struct EndpointSignatureAppliedRevision {
    node_id: ID,
    agent_key: String,
    /// The revision whose snapshot the engine has published; null before it
    /// publishes its first one.
    applied_revision: Option<StringNumber<u64>>,
    /// When the engine's status report was received.
    received_at: Timestamp,
}

/// The severity of an endpoint rule, in ascending order.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(
    name = "EndpointRuleSeverity",
    remote = "crate::backend::EndpointRuleSeverity"
)]
enum EndpointRuleSeverityInput {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

/// An endpoint rule, by its Sigma source and rule id.
#[derive(InputObject)]
struct EndpointRuleKeyInput {
    /// `SIGMA_HQ` or `SIGMA_HQ_EMERGING`.
    source: SignatureSource,
    /// The Sigma `id` of the rule; not empty.
    rule_id: String,
}

/// A customer's selection of the endpoint rules its pack holds.
#[derive(InputObject)]
struct EndpointRuleSelectionInput {
    /// The sources whose rules at or above `severityThreshold` are kept:
    /// `SIGMA_HQ` or `SIGMA_HQ_EMERGING`.
    sources: Vec<SignatureSource>,
    /// The lowest severity a rule of `sources` is kept at.
    severity_threshold: EndpointRuleSeverityInput,
    /// Rules kept whatever their source and severity.
    included_rules: Vec<EndpointRuleKeyInput>,
    /// Rules never kept; an exclusion wins over an inclusion.
    excluded_rules: Vec<EndpointRuleKeyInput>,
}

impl TryFrom<EndpointRuleSelectionInput> for EndpointRuleSelection {
    type Error = async_graphql::Error;

    fn try_from(input: EndpointRuleSelectionInput) -> Result<Self> {
        let keys = |rules: Vec<EndpointRuleKeyInput>, argument: &str| {
            rules
                .into_iter()
                .map(|rule| {
                    if rule.rule_id.is_empty() {
                        return Err(async_graphql::Error::new(format!(
                            "{argument} has an empty ruleId"
                        )));
                    }
                    Ok(EndpointRuleKey {
                        source: sigma_source(rule.source)?,
                        rule_id: rule.rule_id,
                    })
                })
                .collect::<Result<Vec<_>>>()
        };
        Ok(Self {
            sources: input
                .sources
                .into_iter()
                .map(sigma_source)
                .collect::<Result<_>>()?,
            severity_threshold: input.severity_threshold.into(),
            included_rules: keys(input.included_rules, "includedRules")?,
            excluded_rules: keys(input.excluded_rules, "excludedRules")?,
        })
    }
}

/// Returns the source `source` names if it is a Sigma source.
fn sigma_source(source: SignatureSource) -> Result<protocol::SignatureSource> {
    match source {
        SignatureSource::SigmaHq | SignatureSource::SigmaHqEmerging => Ok(source.into()),
        SignatureSource::EtOpen | SignatureSource::AgenticAttackDetections => Err(
            async_graphql::Error::new(format!("{} is not a Sigma source", source.to_value())),
        ),
    }
}

/// An applied source version an endpoint rule pack was built from.
#[derive(SimpleObject)]
struct EndpointRulePackSource {
    source: SignatureSource,
    source_version: String,
    converter_version: String,
    /// When the version was last applied.
    applied_at: Timestamp,
}

/// An endpoint rule pack `REview` built and stored for a customer.
#[derive(SimpleObject)]
struct EndpointRulePack {
    /// The SHA-256 of the pack, as 64 lowercase hexadecimal characters.
    pack_sha256: String,
    /// The length of the pack, in bytes.
    size: StringNumber<u64>,
    /// The number of rules in the pack.
    rule_count: StringNumber<u64>,
    /// The applied source versions the pack was built from.
    sources: Vec<EndpointRulePackSource>,
    /// The signature push revision of the snapshot the pack was built from,
    /// the document's `hog_revision`.
    signature_revision: StringNumber<u64>,
    /// The endpoint target revision of the snapshot the pack was built
    /// from.
    endpoint_revision: StringNumber<u64>,
}

impl From<crate::backend::EndpointRulePack> for EndpointRulePack {
    fn from(pack: crate::backend::EndpointRulePack) -> Self {
        Self {
            pack_sha256: hex(&pack.pack_sha256),
            size: StringNumber(pack.size),
            rule_count: StringNumber(pack.rule_count),
            sources: pack
                .sources
                .into_iter()
                .map(|source| EndpointRulePackSource {
                    source: source.source.into(),
                    source_version: source.source_version,
                    converter_version: source.converter_version,
                    applied_at: source.applied_at.into(),
                })
                .collect(),
            signature_revision: StringNumber(pack.signature_revision),
            endpoint_revision: StringNumber(pack.endpoint_revision),
        }
    }
}

#[derive(Default)]
pub(in crate::graphql) struct EndpointRulePackQuery;

#[Object]
impl EndpointRulePackQuery {
    /// The endpoint rules of every enabled Sigma source with an applied
    /// version, and the revisions of the snapshot they were read from. The
    /// rule bytes are not exposed.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn endpoint_rules(&self, ctx: &Context<'_>) -> Result<EndpointRules> {
        let view = get_store(ctx)?
            .endpoint_view()
            .context("reading the endpoint rules")
            .map_err(|e| {
                crate::graphql::store_failure::store_failure("cannot read rule pack", &e)
            })?;
        Ok(EndpointRules::new(view))
    }

    /// The endpoint target revision, raised by every change of the endpoint
    /// rules a pack is built from.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn endpoint_rule_pack_revision(&self, ctx: &Context<'_>) -> Result<StringNumber<u64>> {
        Ok(StringNumber(
            get_store(ctx)?
                .endpoint_target_revision()
                .context("reading the endpoint target revision")
                .map_err(|e| {
                    crate::graphql::store_failure::store_failure("cannot read rule pack", &e)
                })?,
        ))
    }

    /// Lists the signature rule revision every Semi-supervised Engine with a
    /// stored signature status reported it has applied, for the engines of
    /// the nodes whose applied profile has `customerId`, ordered by node id
    /// and agent key.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn endpoint_signature_applied_revisions(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Vec<EndpointSignatureAppliedRevision>> {
        let customer = parse_customer_id(&customer_id)?;
        check_customer_membership(ctx, &customer_id)?;
        let store = get_store(ctx)?;
        let nodes = store.node_map();
        let mut revisions = Vec::new();
        for (instance, status) in store
            .signature_statuses()
            .context("reading the signature statuses")
            .map_err(|e| {
                crate::graphql::store_failure::store_failure("cannot read endpoint store", &e)
            })?
        {
            let customer_of_node = nodes
                .get_by_id(instance.node_id)
                .with_context(|| format!("reading node {}", instance.node_id))
                .map_err(|e| {
                    crate::graphql::store_failure::store_failure("cannot read endpoint store", &e)
                })?
                .and_then(|(node, _, _)| node.profile.map(|profile| profile.customer_id));
            if customer_of_node != Some(customer) {
                continue;
            }
            revisions.push(EndpointSignatureAppliedRevision {
                node_id: ID(instance.node_id.to_string()),
                agent_key: instance.agent_key,
                applied_revision: status.report.applied_revision.map(StringNumber),
                received_at: status.received_at.into(),
            });
        }
        Ok(revisions)
    }

    /// The stored bytes of the customer's endpoint rule pack `packSha256`, as
    /// standard padded base64; null when the customer has no such pack.
    ///
    /// A pack over 8 MiB is refused with `ENDPOINT_RULE_PACK_TOO_LARGE`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn endpoint_rule_pack(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        pack_sha256: String,
    ) -> Result<Option<String>> {
        let customer_id = parse_customer_id(&customer_id)?;
        let pack_sha256 = parse_hash("packSha256", &pack_sha256)?;
        let store = get_store(ctx)?;
        let Some(metadata) = store
            .endpoint_pack_metadata(customer_id, pack_sha256)
            .with_context(|| format!("reading an endpoint rule pack of customer {customer_id}"))
            .map_err(|e| {
                crate::graphql::store_failure::store_failure("cannot read endpoint store", &e)
            })?
        else {
            return Ok(None);
        };
        if metadata.size > MAX_ENDPOINT_RULE_PACK_BYTES {
            return Err(graphql_error(EndpointManagerError::RulePackTooLarge));
        }
        let Some(bytes) = store
            .endpoint_pack(customer_id, pack_sha256)
            .with_context(|| format!("reading an endpoint rule pack of customer {customer_id}"))
            .map_err(|e| {
                crate::graphql::store_failure::store_failure("cannot read endpoint store", &e)
            })?
        else {
            return Ok(None);
        };
        if !u64::try_from(bytes.len()).is_ok_and(|size| size <= MAX_ENDPOINT_RULE_PACK_BYTES) {
            return Err(graphql_error(EndpointManagerError::RulePackTooLarge));
        }
        Ok(Some(STANDARD.encode(bytes)))
    }
}

#[derive(Default)]
pub(in crate::graphql) struct EndpointRulePackMutation;

#[Object]
impl EndpointRulePackMutation {
    /// Builds and stores the customer's endpoint rule pack from `selection`,
    /// and returns what was built.
    ///
    /// From one snapshot of the endpoint rules, the pack holds every kept
    /// rule, all of its kinds, that `excludedRules` does not name, the
    /// installation-wide overrides do not disable, and that either
    /// `includedRules` names or has its source in `sources` and a severity at
    /// or above `severityThreshold`, in the order `informational` < `low` <
    /// `medium` < `high` < `critical`. An exclusion wins over an inclusion,
    /// an entry naming no kept rule is ignored, and a severity outside the
    /// five values is below every threshold. Rules are ordered by source,
    /// rule id and senta kind, so the same snapshot and selection give the
    /// same bytes.
    ///
    /// A source other than `SIGMA_HQ` and `SIGMA_HQ_EMERGING`, or an empty
    /// `ruleId`, is refused. A pack over 4,000 rules or 8 MiB is refused with
    /// `ENDPOINT_RULE_PACK_TOO_LARGE`, a customer with a data deletion job
    /// with `CUSTOMER_DELETION_IN_PROGRESS` or `CUSTOMER_DATA_ALREADY_DELETED`,
    /// and a `REview` without Clumit Endpoint support with
    /// `ENDPOINT_NOT_SUPPORTED`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn build_endpoint_rule_pack(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        selection: EndpointRuleSelectionInput,
    ) -> Result<EndpointRulePack> {
        let customer_id = parse_customer_id(&customer_id)?;
        let selection = EndpointRuleSelection::try_from(selection)?;
        info_with_caller!(
            ctx,
            "Received a request to build an endpoint rule pack for customer {customer_id}"
        );
        refuse_customer_with_deletion_job(ctx, customer_id)?;
        let pack = manager(ctx)?
            .build_endpoint_rule_pack(customer_id, selection)
            .await
            .map_err(graphql_error)?;
        Ok(pack.into())
    }

    /// Records that the customer's latest signed document of `target`, at
    /// `recoveryEpoch` and `version`, names the endpoint rule pack
    /// `packSha256`, or no pack when it is null, and returns whether the
    /// record was written: only a (`recoveryEpoch`, `version`) above the
    /// stored one is.
    ///
    /// `target` is the target of the document, as in the current documents.
    /// A pack the customer does not have is refused with
    /// `UNKNOWN_ENDPOINT_RULE_PACK`, and a customer with a data deletion job
    /// with `CUSTOMER_DELETION_IN_PROGRESS` or `CUSTOMER_DATA_ALREADY_DELETED`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn record_signed_endpoint_rule_pack(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        target: String,
        recovery_epoch: StringNumber<u64>,
        version: StringNumber<u64>,
        pack_sha256: Option<String>,
    ) -> Result<bool> {
        let customer_id = parse_customer_id(&customer_id)?;
        let pack_sha256 = pack_sha256
            .map(|hash| parse_hash("packSha256", &hash))
            .transpose()?;
        info_with_caller!(
            ctx,
            "Received a request to record the signed endpoint rule pack of customer {customer_id}"
        );
        let store = get_store(ctx)?;
        store
            .write_endpoint_pack_marker(
                customer_id,
                &target,
                &database::EndpointPackMarker {
                    recovery_epoch: recovery_epoch.0,
                    version: version.0,
                    pack_sha256,
                },
            )
            .map_err(|error| marker_error(&store, customer_id, &error))
    }
}

/// Converts a refused signed-pack record into the error it crosses GraphQL
/// with, and any other error into the fixed text of [`store_failure`], which
/// logs it.
fn marker_error(store: &Store, customer_id: u32, error: &anyhow::Error) -> async_graphql::Error {
    match error.downcast_ref::<database::EndpointPackError>() {
        Some(database::EndpointPackError::PackNotFound { .. }) => {
            async_graphql::Error::new(error.to_string()).extend_with(|_, extensions| {
                extensions.set("code", UNKNOWN_ENDPOINT_RULE_PACK);
            })
        }
        Some(database::EndpointPackError::CustomerDeleted { .. }) => {
            // The store does not say whether the job finished; its results do.
            let finished = store
                .customer_data_deletion_map()
                .get(customer_id)
                .ok()
                .flatten()
                .is_some_and(|job| !unfinished(&job));
            let refusal = if finished {
                EndpointRefusal::CustomerDataAlreadyDeleted { customer_id }
            } else {
                EndpointRefusal::CustomerDeletionInProgress { customer_id }
            };
            graphql_error(refusal.into())
        }
        Some(database::EndpointPackError::HashMismatch) => {
            async_graphql::Error::new(format!("{error:#}"))
        }
        None => store_failure("cannot record the signed endpoint rule pack", error),
    }
}

#[cfg(test)]
mod tests;
