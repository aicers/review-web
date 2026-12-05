use std::collections::HashSet;

use async_graphql::{Context, Enum, ID, Object, Result, SimpleObject};
use futures::future::join_all;
use itertools::Itertools;
use review_database::AgentStatus;
use tracing::{error, info, warn};

use super::{
    super::{
        Role, RoleGuard, SharedAgentManager, customer_access, engine_config::lock_engine_config,
        time_series_generation,
    },
    AgentKind, Node, NodeControlMutation, SEMI_SUPERVISED_AGENT,
    deploy::{FailurePolicy, check_rollback_support},
    engine_write::{self, Slot},
    gen_agent_lookup_key, privilege_profile,
};
use crate::backend::{DeployError, DeployOutcome};
use crate::graphql::{
    SharedPackageDeployer,
    customer::{
        NetworkListItemsTargetAgentLookupKeysPair, NetworksTargetAgentLookupKeysPair,
        send_agent_specific_customer_networks, send_agent_specific_exclusion_list,
        send_agent_specific_watchlist,
    },
    customer_deletion_guard, get_customer_networks, get_exclusion_list, get_watchlist,
    network_list::lock_network_lists,
    node::input::NodeInput,
};
use crate::{error_with_caller, info_with_caller, warn_with_caller};

#[derive(SimpleObject)]
pub(super) struct AgentNotifyAttempt {
    /// The bare key of the agent (`Agent.key`) or of the Giganto external service
    /// (`ExternalService.key`).
    agent_key: String,
    /// `true` if the manager accepted the notify request. Does not imply that the agent has
    /// already applied the new config.
    ///
    /// For a re-applied Sensor, `true` means review accepted the re-apply and it either finished
    /// or is still settling; like a notification, it does not by itself mean the Sensor already
    /// runs with the new profile, which `Agent.privilegeProfile` shows once review records what the
    /// host confirmed.
    succeeded: bool,
    /// Populated only when `succeeded` is `false`.
    error: Option<String>,
    /// Set only when `succeeded` is `false` and retrying the same apply cannot succeed. Null for
    /// every other failure, which stays retryable.
    error_code: Option<AgentApplyErrorCode>,
}

impl AgentNotifyAttempt {
    fn ok(agent_key: &str) -> Self {
        Self {
            agent_key: agent_key.to_string(),
            succeeded: true,
            error: None,
            error_code: None,
        }
    }

    /// Returns a failed attempt that may be retried as it is.
    fn failed(agent_key: &str, error: String) -> Self {
        Self {
            agent_key: agent_key.to_string(),
            succeeded: false,
            error: Some(error),
            error_code: None,
        }
    }

    /// Returns a failed attempt that retrying cannot turn into a success.
    fn terminal(agent_key: &str, error_code: AgentApplyErrorCode, error: String) -> Self {
        Self {
            agent_key: agent_key.to_string(),
            succeeded: false,
            error: Some(error),
            error_code: Some(error_code),
        }
    }
}

/// Why a Sensor's privileges did not change. Each value is terminal: retrying the same apply cannot
/// succeed until the operator changes something.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
pub(super) enum AgentApplyErrorCode {
    /// The Sensor's input settings select no single privilege profile. Terminal: retrying the same
    /// apply cannot succeed until the operator changes something.
    ProfileClassification,
    /// The re-apply was refused before the host changed anything. Terminal: retrying the same apply
    /// cannot succeed until the operator changes something.
    ProfileRefused,
    /// The host did not apply the new privilege profile, and the Sensor keeps its previous unit.
    /// Terminal: retrying the same apply cannot succeed until the operator changes something.
    ReapplyRolledBack,
}

#[derive(Clone, Copy, Enum, Eq, PartialEq)]
pub(super) enum SkipReason {
    /// The entry's stored configuration is `None`: `Agent.config`, or for a Giganto service
    /// `ExternalService.draft` (a service marked for removal).
    NotConfigured,
    /// The agent's current DB `config` is `Some("")` (direct-setup magic-string marker).
    DirectSetup,
}

#[derive(SimpleObject)]
pub(super) struct SkippedAgent {
    /// The bare key of the agent (`Agent.key`) or of the Giganto external service
    /// (`ExternalService.key`).
    agent_key: String,
    reason: SkipReason,
}

#[derive(SimpleObject)]
pub(super) struct ApplyAgentConfigOutput {
    /// One entry per agent or Giganto service for which a notify or a re-apply was attempted.
    attempts: Vec<AgentNotifyAttempt>,
    /// One entry per agent or Giganto service in the target set that was not notified, with the
    /// reason.
    skipped: Vec<SkippedAgent>,
}

fn update_agent_status_to_unknown(ctx: &Context<'_>, hostname: &str) {
    let Ok(store) = crate::graphql::get_store(ctx) else {
        error!("Failed to get store to update agent status for {hostname}");
        return;
    };
    let mut map = store.node_map();
    let Some(agent_keys) = map
        .iter(review_database::event::Direction::Forward, None)
        .find_map(|result| {
            let node = result.ok()?;
            if node
                .profile
                .as_ref()
                .is_some_and(|p| p.hostname == hostname)
            {
                Some(
                    node.agents
                        .iter()
                        .map(|a| a.key.clone())
                        .collect::<Vec<String>>(),
                )
            } else {
                None
            }
        })
    else {
        error!("No node found for hostname: {hostname}");
        return;
    };
    for agent_key in &agent_keys {
        if let Err(e) =
            map.update_agent_status_by_hostname(hostname, agent_key, AgentStatus::Unknown)
        {
            error!("Failed to update agent status to Unknown for {hostname}/{agent_key}: {e}");
        }
    }
}

#[Object]
impl NodeControlMutation {
    /// Reboots the node with the given hostname as an argument.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn node_reboot(&self, ctx: &Context<'_>, hostname: String) -> Result<String> {
        customer_access::check_hostname_access(ctx, &hostname)?;

        let agents = ctx.data::<SharedAgentManager>()?;
        info_with_caller!(ctx, "Reboot request sent to {hostname}");
        agents.reboot(&hostname).await?;
        update_agent_status_to_unknown(ctx, &hostname);
        Ok(hostname)
    }

    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
    .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn node_shutdown(&self, ctx: &Context<'_>, hostname: String) -> Result<String> {
        customer_access::check_hostname_access(ctx, &hostname)?;

        let agents = ctx.data::<SharedAgentManager>()?;
        info_with_caller!(ctx, "Shutdown request sent to {hostname}");
        agents.halt(&hostname).await?;
        update_agent_status_to_unknown(ctx, &hostname);
        Ok(hostname)
    }

    /// Applies the draft configuration to the node with the given ID.
    ///
    /// This function updates the node's `name` with `name_draft`, `profile` with `profile_draft`,
    /// and `config` values of agents with their `draft` values. An agent's `runAsRootDraft`, when
    /// it is not null, becomes its `runAsRoot` and is cleared; that alone notifies no agent.
    ///
    /// Refuses the whole apply, before any write or agent notification, when an agent of kind
    /// `SENSOR` whose `draft` is not null has a recorded `privilegeProfile` and what the apply
    /// would store derives a different profile or none. This mutation cannot re-apply a Sensor: use
    /// `applyNodeDraft` followed by `applyAgentConfig`.
    ///
    /// Returns success as long as the database update is successful, regardless of the outcome of
    /// notifying agents or broadcasting customer ID changes.
    ///
    /// Refuses, before any write or agent notification, an apply that would delete an installed
    /// instance's row, change its kind, or change the hostname of the node that holds one; such an
    /// instance is removed only with `removeService`.
    ///
    /// Each Unsupervised Engine agent's document being applied that differs from its applied
    /// config is validated as an engine document (RFC 0006 §5.3) for the node's applied customer
    /// before this apply, and any refusal refuses the whole apply. Refusals carry
    /// `extensions.code`: `INVALID_DOCUMENT`, `UNKNOWN_FIELD`, `FIELD_NOT_ALLOWED`,
    /// `DUPLICATE_ENTRY`, `BOUND_VIOLATED`, `SOURCE_NOT_ALLOWED`, `SOURCES_INCOMPATIBLE`,
    /// `MODEL_NOT_OF_INSTANCE`, `NOT_FOUND`, `DATA_STORE_NOT_INSTALLED`, `ADDRESS_OVERRIDE_FORBIDDEN`
    /// and `INDICATOR_NOT_ALLOWED`, with `detectorId` for a detector's refusal; and
    /// `CUSTOMER_CHANGE_REFUSED` for a customer or hostname change the node guards of RFC 0006
    /// §5.11 refuse, which names another customer's detector or definition only to a System
    /// Administrator. A `node` whose Unsupervised Engine config or draft is not the stored one is
    /// refused with "the node changed since it was read; reload and retry".
    ///
    /// A detector's `detection_models` sections are checked against the detection model properties
    /// (`detectionModelProperties`) and the clustering model type of the detector's model. A
    /// section of a model that type does not allow is refused with `FIELD_NOT_ALLOWED`; a
    /// `label_db_match` column id that indexes no column of the model's trained format, with
    /// `BOUND_VIOLATED`; and a label DB that is not stored, with `NOT_FOUND`. A missing section of
    /// an allowed model, and a missing value that has a default, are accepted: Apply stores the
    /// document completed with them.
    ///
    /// A detector of a timeseries model reads time series generation policies of the customer of
    /// the shape of those its model was trained on. One whose model was trained as a time-series
    /// type, such as `server_daily_tls`, reads only policies made from that type at that version,
    /// and takes only the sections of the type's detection models; another policy, a custom one of
    /// the same shape included, is refused with `SOURCES_INCOMPATIBLE` at the source. Such a
    /// detector alone may have `source_sensors`, a table from source policy ids to sensor lists,
    /// which Apply fills in from the stored policies; on any other detector it is refused with
    /// `FIELD_NOT_ALLOWED`. Each of its entries must name one of the detector's sources and list
    /// that policy's sensors in their order, or it is refused with `SOURCES_INCOMPATIBLE` at
    /// `source_sensors`; a source with no entry gets one on Apply.
    ///
    /// Each Semi-supervised Engine agent's document being applied that differs from its stored
    /// config is completed with the defaults of the detection model properties
    /// (`detectionModelProperties`) and stored completed. If completion refuses one such
    /// document, the whole apply is refused before anything is stored or any agent, network or
    /// Time Series Generator is told. The refusal carries `extensions.code`:
    /// `INVALID_DOCUMENT` for a document that is not TOML, a `detection_models` or an entry under
    /// it that is not a table, or a value of the wrong type; `UNKNOWN_FIELD` for an unknown model,
    /// a model of another engine or a key that is not an operator value of the model; and
    /// `BOUND_VIOLATED` for a value outside its range. Its `field` is the dotted path of the
    /// offending part, empty for a document that does not parse; its `value` is the offending
    /// value as TOML, or the parser's message, or empty; and `agentKey` names the refused agent.
    ///
    /// A Semi-supervised Engine agent whose draft is empty is notified when the apply changes its
    /// stored completed config, since completion gives it a populated document.
    ///
    /// A change of a Time Series Generator's applied `giganto_name` is refused while a time
    /// series generation policy assigned to it is in use, naming the policies and their uses. It
    /// is also refused before anything is committed while a policy assigned to it, even an unused
    /// one, could not be assigned to that generator again once the apply is stored, naming each
    /// such policy and why. This includes an apply that also changes the node's customer away from
    /// the policy's customer, or removes any of the policy's sensor names from that customer's
    /// sensors; the sensor names are counted across all of the customer's nodes after the apply,
    /// so removing a name from this node refuses the change only if no other node of that customer
    /// still provides it. To make such a change, unassign the affected policy first, or apply the
    /// Data Store change with the profile unchanged and apply the profile change separately. Only
    /// once these checks permit the apply do the generator's policies record the new Data Store.
    /// When the apply changes the node's applied customer or hostname, every Time Series Generator
    /// holding a time series generation policy any of whose sensors or whose assignee is on the
    /// node is told that its policies changed.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of the node's applied
    /// customer, or of the customer the new profile gives it, is unfinished, also while it is
    /// stopped; and, while any customer's deletion is unfinished, when the new hostname is one
    /// that deletion saved.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn apply_node(&self, ctx: &Context<'_>, id: ID, node: NodeInput) -> Result<ID> {
        let i = id.as_str().parse::<u32>().map_err(|_| "invalid ID")?;

        // Check customer scoping
        let current = customer_access::load_accessible_node(ctx, &id)?;
        if let Some(profile_draft) = node.profile_draft.as_ref() {
            customer_access::check_customer_membership(ctx, &profile_draft.customer_id)?;
        }
        super::check_node_write(ctx, &current, node.profile_draft.as_ref())?;

        if node.name_draft.is_none() {
            // Since the `name` of the node is used as the key in the database, the `name_draft`
            // must be present to apply the node.
            return Err("Node is not valid for apply".into());
        }

        check_privilege_profiles(&current, &node)?;

        let apply_scope = node_apply_scope(&node);

        let applied = if apply_scope.db {
            let AppliedNode {
                node: updated_node,
                generators,
                completed_drafts,
            } = update_db(
                ctx,
                i,
                &node,
                apply_scope.agents.as_ref().map_or(&[], |a| &a.disables),
            )
            .await?;

            super::host_address::distribute(ctx).await;

            info_with_caller!(
                ctx,
                "[{}] Node ID {i} - Node's drafts are applied.\nName: {}, Name draft: {}\nProfile: {}, Profile draft: {}",
                jiff::Timestamp::now(),
                node.name,
                node.name_draft.as_ref().map_or_default(ToString::to_string),
                node.profile.as_ref().map_or_default(ToString::to_string),
                node.profile_draft
                    .as_ref()
                    .map_or_default(ToString::to_string),
            );

            send_customer_change_if_needed(ctx, i, &node).await;
            time_series_generation::notify_generators(ctx, generators).await;
            Some((updated_node, completed_drafts))
        } else {
            None
        };

        // `apply_scope.agents` is `Some` only when `is_any_agent_changed`, which also makes
        // `apply_scope.db` true, so `applied` is `Some` whenever there is anything to notify.
        let completed_drafts = applied
            .as_ref()
            .map_or(&[][..], |(_, keys)| keys.as_slice());
        if apply_scope.agents.is_some() || !completed_drafts.is_empty() {
            let hostname = applied
                .as_ref()
                .and_then(|(n, _)| n.profile.as_ref().map(|p| p.hostname.clone()))
                .unwrap_or_default();

            if hostname.is_empty() {
                info_with_caller!(
                    ctx,
                    "Node ID {i} - Node's agents are not notified because the hostname is empty.",
                );
            } else {
                let mut updates = apply_scope
                    .agents
                    .as_ref()
                    .map_or_else(Vec::new, |target| target.updates.clone());
                for key in completed_drafts {
                    if !updates.contains(&key.as_str()) {
                        updates.push(key.as_str());
                    }
                }
                let disables = apply_scope
                    .agents
                    .as_ref()
                    .map_or(&[][..], |target| target.disables.as_slice());
                let agent_manager = ctx.data::<SharedAgentManager>()?;
                if let Err(e) =
                    notify_agents(agent_manager, hostname.as_str(), &updates, disables).await
                {
                    warn_with_caller!(
                        ctx,
                        "Failed to notify agents for node {i} to be updated. This failure may impact configuration synchronization.\nDetails: {e:?}"
                    );
                }

                info_with_caller!(
                    ctx,
                    "[{}] Node ID {i} - Node's agents are notified to be updated. {:?}",
                    jiff::Timestamp::now(),
                    updates,
                );
            }
        }

        Ok(id)
    }

    /// Applies the draft configuration to the node with the given ID at the database layer.
    ///
    /// Performs the database promotions (name, profile, agent configs and "run as root" switches,
    /// external services) in a single atomic update, and broadcasts customer-specific networks
    /// when the node's `customer_id` changes. Does not send agent-config notifications and
    /// re-applies no Sensor — use `applyAgentConfig` for that.
    ///
    /// Refuses an apply that would delete an installed instance's row, change its kind, or change
    /// the hostname of the node that holds one; such an instance is removed only with
    /// `removeService`.
    ///
    /// Each Unsupervised Engine agent's document being applied that differs from its applied
    /// config is validated as an engine document (RFC 0006 §5.3) for the node's applied customer
    /// before this apply, and any refusal refuses the whole apply. Refusals carry
    /// `extensions.code`: `INVALID_DOCUMENT`, `UNKNOWN_FIELD`, `FIELD_NOT_ALLOWED`,
    /// `DUPLICATE_ENTRY`, `BOUND_VIOLATED`, `SOURCE_NOT_ALLOWED`, `SOURCES_INCOMPATIBLE`,
    /// `MODEL_NOT_OF_INSTANCE`, `NOT_FOUND`, `DATA_STORE_NOT_INSTALLED`, `ADDRESS_OVERRIDE_FORBIDDEN`
    /// and `INDICATOR_NOT_ALLOWED`, with `detectorId` for a detector's refusal; and
    /// `CUSTOMER_CHANGE_REFUSED` for a customer or hostname change the node guards of RFC 0006
    /// §5.11 refuse, which names another customer's detector or definition only to a System
    /// Administrator. A `node` whose Unsupervised Engine config or draft is not the stored one is
    /// refused with "the node changed since it was read; reload and retry".
    ///
    /// A detector's `detection_models` sections are checked against the detection model properties
    /// (`detectionModelProperties`) and the clustering model type of the detector's model. A
    /// section of a model that type does not allow is refused with `FIELD_NOT_ALLOWED`; a
    /// `label_db_match` column id that indexes no column of the model's trained format, with
    /// `BOUND_VIOLATED`; and a label DB that is not stored, with `NOT_FOUND`. A missing section of
    /// an allowed model, and a missing value that has a default, are accepted: Apply stores the
    /// document completed with them.
    ///
    /// A detector of a timeseries model reads time series generation policies of the customer of
    /// the shape of those its model was trained on. One whose model was trained as a time-series
    /// type, such as `server_daily_tls`, reads only policies made from that type at that version,
    /// and takes only the sections of the type's detection models; another policy, a custom one of
    /// the same shape included, is refused with `SOURCES_INCOMPATIBLE` at the source. Such a
    /// detector alone may have `source_sensors`, a table from source policy ids to sensor lists,
    /// which Apply fills in from the stored policies; on any other detector it is refused with
    /// `FIELD_NOT_ALLOWED`. Each of its entries must name one of the detector's sources and list
    /// that policy's sensors in their order, or it is refused with `SOURCES_INCOMPATIBLE` at
    /// `source_sensors`; a source with no entry gets one on Apply.
    ///
    /// Each Semi-supervised Engine agent's document being applied that differs from its stored
    /// config is completed with the defaults of the detection model properties
    /// (`detectionModelProperties`) and stored completed. If completion refuses one such
    /// document, the whole apply is refused before anything is stored or any agent, network or
    /// Time Series Generator is told. The refusal carries `extensions.code`:
    /// `INVALID_DOCUMENT` for a document that is not TOML, a `detection_models` or an entry under
    /// it that is not a table, or a value of the wrong type; `UNKNOWN_FIELD` for an unknown model,
    /// a model of another engine or a key that is not an operator value of the model; and
    /// `BOUND_VIOLATED` for a value outside its range. Its `field` is the dotted path of the
    /// offending part, empty for a document that does not parse; its `value` is the offending
    /// value as TOML, or the parser's message, or empty; and `agentKey` names the refused agent.
    ///
    /// A change of a Time Series Generator's applied `giganto_name` is refused while a time
    /// series generation policy assigned to it is in use, naming the policies and their uses. It
    /// is also refused before anything is committed while a policy assigned to it, even an unused
    /// one, could not be assigned to that generator again once the apply is stored, naming each
    /// such policy and why. This includes an apply that also changes the node's customer away from
    /// the policy's customer, or removes any of the policy's sensor names from that customer's
    /// sensors; the sensor names are counted across all of the customer's nodes after the apply,
    /// so removing a name from this node refuses the change only if no other node of that customer
    /// still provides it. To make such a change, unassign the affected policy first, or apply the
    /// Data Store change with the profile unchanged and apply the profile change separately. Only
    /// once these checks permit the apply do the generator's policies record the new Data Store.
    /// When the apply changes the node's applied customer or hostname, every Time Series Generator
    /// holding a time series generation policy any of whose sensors or whose assignee is on the
    /// node is told that its policies changed.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of the node's applied
    /// customer, or of the customer the new profile gives it, is unfinished, also while it is
    /// stopped; and, while any customer's deletion is unfinished, when the new hostname is one
    /// that deletion saved.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn apply_node_draft(&self, ctx: &Context<'_>, id: ID, node: NodeInput) -> Result<Node> {
        let i = id.as_str().parse::<u32>().map_err(|_| "invalid ID")?;

        let current_node = customer_access::load_accessible_node(ctx, &id)?;
        if let Some(profile_draft) = node.profile_draft.as_ref() {
            customer_access::check_customer_membership(ctx, &profile_draft.customer_id)?;
        }
        super::check_node_write(ctx, &current_node, node.profile_draft.as_ref())?;

        if node.name_draft.is_none() {
            return Err("Node is not valid for apply".into());
        }

        let apply_scope = node_apply_scope(&node);

        if apply_scope.db {
            let updated = update_db(
                ctx,
                i,
                &node,
                apply_scope.agents.as_ref().map_or(&[], |a| &a.disables),
            )
            .await?;

            super::host_address::distribute(ctx).await;

            let now = jiff::Timestamp::now();
            let name = node.name.as_str();
            let name_draft = node.name_draft.as_ref().map_or_default(ToString::to_string);
            let profile = node.profile.as_ref().map_or_default(ToString::to_string);
            let profile_draft = node
                .profile_draft
                .as_ref()
                .map_or_default(ToString::to_string);
            info_with_caller!(
                ctx,
                "[{now}] Node ID {i} - Node's drafts are applied.\nName: {name}, Name draft: {name_draft}\nProfile: {profile}, Profile draft: {profile_draft}",
            );

            send_customer_change_if_needed(ctx, i, &node).await;
            time_series_generation::notify_generators(ctx, updated.generators).await;
            Ok(updated.node.into())
        } else {
            Ok(current_node.into())
        }
    }

    /// Notifies the agents and Giganto services of a node that their configuration has changed, and
    /// re-applies a Sensor whose privilege profile changed.
    ///
    /// Reads the current DB state of the node. The target set is the node's agents followed by its
    /// external services of kind `DATA_STORE` (Giganto); `TI_CONTAINER` services are never
    /// targeted. An agent is notified when its current DB `config` is `Some(non-empty)`. A Giganto
    /// service is notified when its `draft` is `Some`, including `Some("")`, and the manager then
    /// applies that draft to the instance. Skips with reason otherwise.
    ///
    /// A Sensor with a recorded `privilegeProfile` whose stored configuration and "run as root"
    /// switch derive a different profile (`Agent.desiredPrivilegeProfile`) is instead re-applied
    /// through review with the derived profile, whatever its `config` is, and is not notified: the
    /// restarted Sensor fetches the stored configuration itself. A failed re-apply is not retried,
    /// and a Sensor whose configuration selects no single input mode is reported without one.
    ///
    /// The resolver itself performs no DB writes; the manager it notifies may update a Giganto
    /// service's row (its status, and its draft when it adopts the live configuration), and review
    /// records the operation of a re-apply.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn apply_agent_config(
        &self,
        ctx: &Context<'_>,
        node_id: ID,
        agent_keys: Option<Vec<String>>,
    ) -> Result<ApplyAgentConfigOutput> {
        let node = customer_access::load_accessible_node(ctx, &node_id)?;

        let hostname = node
            .profile
            .as_ref()
            .map_or_default(|p| p.hostname.as_str());
        if hostname.is_empty() {
            return Err("Node hostname is unavailable".into());
        }

        let candidates: Vec<ApplyTarget<'_>> = node
            .agents
            .iter()
            .map(ApplyTarget::agent)
            .chain(
                node.external_services
                    .iter()
                    .filter(|service| {
                        service.kind == review_database::ExternalServiceKind::DataStore
                    })
                    .map(ApplyTarget::giganto),
            )
            .collect();

        let targets: Vec<&ApplyTarget<'_>> = match agent_keys.as_ref() {
            None => candidates.iter().collect(),
            Some(keys) if keys.is_empty() => Vec::new(),
            Some(keys) => {
                let mut seen: HashSet<&str> = HashSet::new();
                for key in keys {
                    if !seen.insert(key.as_str()) {
                        return Err(format!("Duplicate agent key: {key}").into());
                    }
                }
                let mut candidate_index: std::collections::HashMap<&str, &ApplyTarget<'_>> =
                    std::collections::HashMap::with_capacity(candidates.len());
                for candidate in &candidates {
                    candidate_index.entry(candidate.key).or_insert(candidate);
                }
                let mut selected = Vec::with_capacity(keys.len());
                for key in keys {
                    let Some(candidate) = candidate_index.get(key.as_str()) else {
                        return Err(format!(
                            "Agent key {key} does not belong to node {}",
                            node_id.as_str()
                        )
                        .into());
                    };
                    selected.push(*candidate);
                }
                selected
            }
        };

        let agent_manager = ctx.data::<SharedAgentManager>()?;
        let mut attempts = Vec::new();
        let mut skipped = Vec::new();

        for target in targets {
            if let Some(attempt) = reapply_if_profile_changed(ctx, hostname, target).await {
                attempts.push(attempt);
                continue;
            }
            match target.config {
                None => skipped.push(SkippedAgent {
                    agent_key: target.key.to_string(),
                    reason: SkipReason::NotConfigured,
                }),
                Some("") if target.empty_is_direct_setup => skipped.push(SkippedAgent {
                    agent_key: target.key.to_string(),
                    reason: SkipReason::DirectSetup,
                }),
                Some(_) => {
                    let agent_lookup_key = gen_agent_lookup_key(target.key, hostname);
                    match agent_manager.update_config(agent_lookup_key.as_str()).await {
                        Ok(()) => attempts.push(AgentNotifyAttempt::ok(target.key)),
                        Err(e) => {
                            attempts.push(AgentNotifyAttempt::failed(target.key, format!("{e:#}")));
                        }
                    }
                }
            }
        }

        Ok(ApplyAgentConfigOutput { attempts, skipped })
    }
}

/// An entry `applyAgentConfig` may notify: an agent, or a Giganto (`DATA_STORE`) external service.
struct ApplyTarget<'a> {
    /// `Agent.key` or `ExternalService.key`.
    key: &'a str,
    /// `Agent.config`, or `ExternalService.draft` for a Giganto service.
    config: Option<&'a str>,
    /// Whether `Some("")` means the entry is configured outside `REview`. It does for an agent; for
    /// a Giganto service an empty draft is an installed but not yet configured instance, which the
    /// manager adopts the live configuration into.
    empty_is_direct_setup: bool,
    /// The stored row of an agent, `None` for a Giganto service.
    agent: Option<&'a review_database::Agent>,
}

impl<'a> ApplyTarget<'a> {
    fn agent(agent: &'a review_database::Agent) -> Self {
        Self {
            key: &agent.key,
            config: agent.config.as_ref().map(AsRef::as_ref),
            empty_is_direct_setup: true,
            agent: Some(agent),
        }
    }

    fn giganto(service: &'a review_database::ExternalService) -> Self {
        Self {
            key: &service.key,
            config: service.draft.as_ref().map(AsRef::as_ref),
            empty_is_direct_setup: false,
            agent: None,
        }
    }
}

/// Returns the profile recorded for `agent` if it is a profiled Sensor: one of kind `SENSOR` whose
/// host confirmed a profile. Nothing about privilege profiles applies to any other agent.
fn recorded_profile(agent: &review_database::Agent) -> Option<&str> {
    if agent.kind == review_database::AgentKind::Sensor {
        agent.privilege_profile.as_deref()
    } else {
        None
    }
}

/// Re-applies `target` if it is a profiled Sensor whose derived privilege profile differs from its
/// recorded one, and returns the attempt. `None` means it is to be handled as any other target.
async fn reapply_if_profile_changed(
    ctx: &Context<'_>,
    hostname: &str,
    target: &ApplyTarget<'_>,
) -> Option<AgentNotifyAttempt> {
    let agent = target.agent?;
    let recorded = recorded_profile(agent)?;
    match privilege_profile::derive(target.config, agent.run_as_root) {
        Ok(derived) if derived == recorded => None,
        Ok(derived) => Some(reapply_sensor(ctx, hostname, agent, recorded, derived).await),
        Err(e) => Some(AgentNotifyAttempt::terminal(
            &agent.key,
            AgentApplyErrorCode::ProfileClassification,
            format!(
                "Cannot derive the privilege profile of Sensor {}: {e}. Fix its input settings \
                 and apply again.",
                agent.key
            ),
        )),
    }
}

/// Re-applies the installed build of the Sensor `agent` with the profile `derived`, after the
/// guards `updateService` runs. Customer access is already enforced by the caller's read of the
/// node, and the package class is fixed.
async fn reapply_sensor(
    ctx: &Context<'_>,
    hostname: &str,
    agent: &review_database::Agent,
    recorded: &str,
    derived: &'static str,
) -> AgentNotifyAttempt {
    let key = agent.key.as_str();
    let Some(instance) = agent.instance else {
        return AgentNotifyAttempt::terminal(
            key,
            AgentApplyErrorCode::ProfileRefused,
            format!("Sensor {key} has no instance number, so its privileges cannot change."),
        );
    };
    let checked_host = crate::graphql::get_store(ctx)
        .and_then(|store| customer_deletion_guard::check_host(&store, hostname));
    if let Err(e) = checked_host {
        return host_check_failure(key, e);
    }
    match check_rollback_support(ctx, hostname, FailurePolicy::Rollback).await {
        Ok(None) => {}
        Ok(Some(_)) => {
            return AgentNotifyAttempt::terminal(
                key,
                AgentApplyErrorCode::ProfileRefused,
                format!(
                    "Host {hostname} does not advertise the rollback supervisor a re-apply of \
                     Sensor {key} needs."
                ),
            );
        }
        Err(e) => return AgentNotifyAttempt::failed(key, e.message),
    }
    let deployer = match ctx.data::<SharedPackageDeployer>() {
        Ok(deployer) => deployer,
        Err(e) => return AgentNotifyAttempt::failed(key, e.message),
    };
    let target = review_database::AgentKind::Sensor
        .package_id()
        .expect("the Sensor kind always maps to a package-id");

    // Logged before the call, as the deploy mutations log theirs, so a change to or from `root` is
    // in the log whatever review answers.
    info_with_caller!(
        ctx,
        "Re-apply of {target} instance {instance} on {hostname} as {derived} (was {recorded}) requested"
    );
    match deployer
        .reapply(hostname, target, Some(instance), derived.to_string())
        .await
    {
        Ok((DeployOutcome::Applied, _)) => AgentNotifyAttempt::ok(key),
        Ok((DeployOutcome::Accepted, _)) => {
            info_with_caller!(
                ctx,
                "Re-apply of {target} instance {instance} on {hostname} as {derived} dispatched; its outcome is pending"
            );
            AgentNotifyAttempt::ok(key)
        }
        Err(e) => reapply_failure(key, derived, &e),
    }
}

/// Renders a failed `customer_deletion_guard::check_host` for the Sensor `key`.
fn host_check_failure(key: &str, e: async_graphql::Error) -> AgentNotifyAttempt {
    if customer_deletion_guard::is_in_progress(&e) {
        AgentNotifyAttempt::terminal(key, AgentApplyErrorCode::ProfileRefused, e.message)
    } else {
        AgentNotifyAttempt::failed(key, e.message)
    }
}

/// Renders an error `PackageDeployer::reapply` returned for the Sensor `key`.
fn reapply_failure(key: &str, profile: &str, e: &DeployError) -> AgentNotifyAttempt {
    match e {
        DeployError::BuildNotServable { .. } => AgentNotifyAttempt::terminal(
            key,
            AgentApplyErrorCode::ProfileRefused,
            format!(
                "The installed build of Sensor {key} is no longer served, so its privileges \
                 cannot change. Update the Sensor to a served build, then apply again."
            ),
        ),
        DeployError::PrivilegeProfileNotDeclared { .. }
        | DeployError::ManifestFormatUnsupported { .. } => {
            AgentNotifyAttempt::terminal(key, AgentApplyErrorCode::ProfileRefused, e.to_string())
        }
        DeployError::ReapplyRolledBack { .. } => AgentNotifyAttempt::terminal(
            key,
            AgentApplyErrorCode::ReapplyRolledBack,
            format!(
                "The configuration of Sensor {key} is stored, but its privileges could not be \
                 changed to {profile} on its host, and it runs with its previous ones. The \
                 Central Manager log and the Sensor's log name the cause; fix it, then apply \
                 again."
            ),
        ),
        _ => AgentNotifyAttempt::failed(key, format!("{e:#}")),
    }
}

/// Refuses an `applyNode` of `input` that would change the privilege profile of a profiled Sensor
/// of the stored node `stored`, or leave it with none: `applyNode` notifies agents directly and
/// cannot re-apply one.
///
/// It derives from what the apply is about to store, so it also refuses an apply that keeps a
/// Sensor still owed a re-apply.
fn check_privilege_profiles(stored: &review_database::Node, input: &NodeInput) -> Result<()> {
    const REMEDY: &str =
        "apply it with applyNodeDraft followed by applyAgentConfig, which re-applies the Sensor";

    for agent in input.agents.iter().filter(|a| a.kind == AgentKind::Sensor) {
        let Some(draft) = agent.draft.as_deref() else {
            continue;
        };
        let Some(recorded) = stored
            .agents
            .iter()
            .find(|row| row.key == agent.key)
            .and_then(recorded_profile)
        else {
            continue;
        };
        let run_as_root = agent.run_as_root_draft.unwrap_or(agent.run_as_root);
        let key = &agent.key;
        match privilege_profile::derive(Some(draft), run_as_root) {
            Ok(derived) if derived == recorded => {}
            Ok(derived) => {
                return Err(format!(
                    "This apply would change the privilege profile of Sensor {key} from \
                     {recorded} to {derived}; {REMEDY}."
                )
                .into());
            }
            Err(e) => {
                return Err(format!(
                    "Cannot derive the privilege profile of Sensor {key}, recorded as \
                     {recorded}: {e}; {REMEDY}."
                )
                .into());
            }
        }
    }
    Ok(())
}

async fn notify_agents(
    agent_manager: &SharedAgentManager,
    hostname: &str,
    update_agent_keys: &[&str],
    disable_agent_keys: &[&str],
) -> Result<()> {
    let update_futures = update_agent_keys.iter().map(|agent_key| async move {
        let agent_lookup_key = gen_agent_lookup_key(agent_key, hostname);
        agent_manager
            .update_config(agent_lookup_key.as_str())
            .await
            .map_err(|e| {
                async_graphql::Error::new(format!(
                    "Failed to notify agent for config update {agent_lookup_key}: {e}"
                ))
            })
    });

    // TODO: #281
    info!("Agents {disable_agent_keys:?} need to be notified to be disabled");

    let notification_results: Vec<Result<_>> = join_all(update_futures).await;

    let error_msg = notification_results
        .into_iter()
        .filter_map(|result| result.err().map(|e| e.message))
        .join("\n");

    if error_msg.is_empty() {
        Ok(())
    } else {
        Err(async_graphql::Error::new(error_msg))
    }
}

struct NodeApplyScope<'a> {
    db: bool,
    agents: Option<NotificationTarget<'a>>,
}

struct NotificationTarget<'a> {
    pub updates: Vec<&'a str>,
    pub disables: Vec<&'a str>,
}

fn node_apply_scope(node: &NodeInput) -> NodeApplyScope<'_> {
    let is_name_changed = node.name_draft.as_ref() != Some(&node.name);
    let is_profile_changed = node.profile_draft != node.profile;
    let is_any_agent_changed = node.agents.iter().any(|agent| agent.draft != agent.config);
    // Not an agent change: a notification cannot change a running Sensor's privileges, and
    // counting it would compute `disables` and remove the agents whose draft is null.
    let is_any_switch_changed = node
        .agents
        .iter()
        .any(|agent| agent.run_as_root_draft.is_some());
    let is_any_external_service_removed = node
        .external_services
        .iter()
        .any(|service| service.draft.is_none());

    let target_agents = if is_any_agent_changed {
        let (disables, updates) = node.agents.iter().fold(
            (Vec::new(), Vec::new()),
            |(mut disables, mut updates), agent| {
                match (&agent.draft, &agent.config) {
                    (None, _) => disables.push(agent.key.as_str()),
                    (Some(draft), _)
                        if Some(draft) != agent.config.as_ref() && !draft.is_empty() =>
                    {
                        updates.push(agent.key.as_str());
                    }
                    _ => {}
                }
                (disables, updates)
            },
        );
        Some(NotificationTarget { updates, disables })
    } else {
        None
    };

    NodeApplyScope {
        db: is_name_changed
            || is_profile_changed
            || is_any_agent_changed
            || is_any_switch_changed
            || is_any_external_service_removed,
        agents: target_agents,
    }
}

async fn update_db(
    ctx: &Context<'_>,
    i: u32,
    node: &NodeInput,
    disable_agent_keys: &[&str],
) -> Result<AppliedNode> {
    let mut update = node.clone();
    update
        .name
        .clone_from(update.name_draft.as_ref().ok_or("Name draft must exist")?);

    update.profile.clone_from(&update.profile_draft);

    // Update agents, removing those whose keys are in `disable_agent_keys`
    update.agents = update
        .agents
        .into_iter()
        .filter_map(|mut agent| {
            if disable_agent_keys.contains(&agent.key.as_str()) {
                None
            } else {
                agent.config.clone_from(&agent.draft);
                if let Some(run_as_root) = agent.run_as_root_draft.take() {
                    agent.run_as_root = run_as_root;
                }
                Some(agent)
            }
        })
        .collect();

    // Update external services, removing those whose draft is set to None
    update
        .external_services
        .retain(|service| service.draft.is_some());

    let mut old = node.clone().try_into()?;
    let mut new = update.try_into()?;
    engine_write::check_agent_keys(&old, &new)?;
    let addrs = engine_write::lookup_addrs(ctx, &old, &new, Slot::Config).await;

    // Held from the checks below through the store write, and released before the caller notifies
    // any agent.
    let _lock = lock_engine_config(ctx).await?;
    let system_admin = customer_access::is_system_admin(ctx);
    let store = crate::graphql::get_store(ctx)?;
    let mut map = store.node_map();
    let (stored, _, _) = map.get_by_id(i)?.ok_or("no such node")?;
    super::crud::merge_installation_state(&stored, &mut old);
    super::crud::merge_installation_state(&stored, &mut new);
    // Checked here rather than in the callers so that `applyNode` notifies no agent of a refused
    // apply.
    super::installed_guard::check_update(i, &stored.name, &old, &new)?;
    let changed = engine_write::changed_agents(&stored, &old, &new, Slot::Config)?;
    let documents = engine_write::validate_documents(
        &store,
        i,
        &stored,
        &changed,
        Slot::Config,
        &addrs,
        system_admin,
    )?;
    engine_write::check_node_guards(
        &store,
        Some(i),
        &engine_write::engine_keys(&new),
        stored.profile.as_ref(),
        new.profile.as_ref(),
        system_admin,
    )?;
    let data_store_changes =
        time_series_generation::check_data_store_changes(&store, i, &stored, &new)?;
    let updated = map
        .update_with_engine_documents(
            i,
            &old,
            &new,
            &engine_write::document_writes(&documents, Slot::Config),
        )
        .map_err(|e| {
            engine_write::completion_refusal(&e, &store, &stored, &new)
                .unwrap_or_else(|| engine_write::store_refusal(e, &old, &documents))
        })?;
    let completed_drafts = completed_empty_drafts(node, &stored, &updated);

    // Still under the lock: an assignment checks the policy's uses.
    time_series_generation::refresh_data_stores(&store, &data_store_changes);
    let generators = if applied_customer_and_hostname(&stored)
        == applied_customer_and_hostname(&updated)
    {
        Vec::new()
    } else {
        let mut sensor_names = customer_access::event_sensor_names(&stored);
        sensor_names.extend(customer_access::event_sensor_names(&updated));
        time_series_generation::generators_of_node(&store, i, &sensor_names).unwrap_or_else(|e| {
            error_with_caller!(
                ctx,
                "Failed to find the Time Series Generators of node {i} to tell of its customer or hostname change: {}",
                e.message
            );
            Vec::new()
        })
    };
    Ok(AppliedNode {
        node: updated,
        generators,
        completed_drafts,
    })
}

/// Returns the keys of the Semi-supervised Engine agents of `input` whose draft is empty and whose
/// stored `config` differs between `stored`, read before the apply, and `updated`, the node the
/// apply stored.
///
/// Completion turns an empty draft into a populated document, which the engine has to receive,
/// although the draft alone looks like nothing to notify.
fn completed_empty_drafts(
    input: &NodeInput,
    stored: &review_database::Node,
    updated: &review_database::Node,
) -> Vec<String> {
    fn config_of<'a>(
        node: &'a review_database::Node,
        key: &str,
    ) -> Option<&'a review_database::AgentConfig> {
        node.agents
            .iter()
            .find(|agent| agent.key == key)
            .and_then(|agent| agent.config.as_ref())
    }

    input
        .agents
        .iter()
        .filter(|agent| {
            agent.kind == AgentKind::SemiSupervised && agent.draft.as_deref() == Some("")
        })
        .filter(|agent| config_of(stored, &agent.key) != config_of(updated, &agent.key))
        .map(|agent| agent.key.clone())
        .collect()
}

/// A node an apply stored.
struct AppliedNode {
    node: review_database::Node,
    /// The Time Series Generators whose time series generation policies the apply changed: those
    /// that hold a policy any of whose sensors or whose assignee is on the node, if the apply
    /// changed its applied customer or hostname.
    generators: Vec<review_database::ModelInstance>,
    /// The keys of the Semi-supervised Engine agents whose empty draft the apply stored as a
    /// completed `config` that differs from the stored one.
    completed_drafts: Vec<String>,
}

/// Returns the customer and the hostname of `node`'s applied profile.
fn applied_customer_and_hostname(node: &review_database::Node) -> Option<(u32, &str)> {
    node.profile
        .as_ref()
        .map(|profile| (profile.customer_id, profile.hostname.as_str()))
}

async fn send_customer_change_if_needed(ctx: &Context<'_>, i: u32, node: &NodeInput) {
    if let Some(customer_id) = customer_id_to_send(node) {
        let hostname = node
            .profile_draft
            .as_ref()
            .expect("When customer_id exists, `nodeInput.profile_draft` means Some, which means that the values of the other fields in the `NodeProfileInput` also exist. Therefore, their values are always valid.")
            .hostname.as_str();
        let agent_lookup_keys = node
            .agents
            .iter()
            .map(|agent| gen_agent_lookup_key(&agent.key, hostname))
            .collect::<Vec<String>>();
        let Ok(customer_id) = customer_id.parse::<u32>() else {
            error_with_caller!(
                ctx,
                "Failed to parse customer ID from node {i} for broadcasting customer change"
            );
            return;
        };
        if let Err(e) = send_customer_change(ctx, i, customer_id, agent_lookup_keys).await {
            error_with_caller!(
                ctx,
                "Failed to broadcast customer change for customer ID {customer_id} on node {i}. The failure did not affect the node application operation. Error: {e:?}",
            );
        }
    }
}

fn customer_id_to_send(node: &NodeInput) -> Option<&str> {
    let old_customer_id = node.profile.as_ref().map(|s| s.customer_id.as_str());
    let new_customer_id = node.profile_draft.as_ref().map(|s| s.customer_id.as_str());

    if old_customer_id == new_customer_id {
        None
    } else {
        new_customer_id
    }
}

async fn send_customer_change(
    ctx: &Context<'_>,
    node_id: u32,
    customer_id: u32,
    agent_lookup_keys: Vec<String>,
) -> Result<()> {
    let network_list = {
        let store = crate::graphql::get_store(ctx)?;
        NetworksTargetAgentLookupKeysPair::new(
            get_customer_networks(&store, customer_id)?,
            agent_lookup_keys.clone(),
            SEMI_SUPERVISED_AGENT,
        )
    };
    if let Err(e) = send_agent_specific_customer_networks(ctx, &[network_list]).await {
        error_with_caller!(ctx, "Failed to broadcast internal networks: {e:?}");
    }

    // hog pulls its exclusion list and watchlist only when it connects, so a
    // node that changes customers is sent the new customer's lists, even empty
    // ones. They are read and sent under the network lists lock, so that they
    // reach the node after any push read before this move was stored, whichever
    // customer it was read for, and in order with the new customer's replaces.
    let _lock = lock_network_lists(ctx).await?;
    let lists = {
        let store = crate::graphql::get_store(ctx)?;
        // A later move of the node away from this customer is stored before
        // it takes the lock and sends its own customer's lists. If it has been
        // stored by now, sending this customer's lists could overtake those
        // and leave the node with them; otherwise it waits for these to be
        // sent.
        let stored_customer_id = store
            .node_map()
            .get_by_id(node_id)?
            .and_then(|(node, _, _)| node.profile)
            .map(|profile| profile.customer_id);
        if stored_customer_id == Some(customer_id) {
            let pair = |items| {
                NetworkListItemsTargetAgentLookupKeysPair::new(
                    items,
                    agent_lookup_keys.clone(),
                    SEMI_SUPERVISED_AGENT,
                )
            };
            Some((
                pair(get_exclusion_list(&store, customer_id)?),
                pair(get_watchlist(&store, customer_id)?),
            ))
        } else {
            None
        }
    };
    let Some((exclusion_list, watchlist)) = lists else {
        info_with_caller!(
            ctx,
            "Node {node_id} no longer belongs to customer {customer_id}; its exclusion list and watchlist are left to the later change"
        );
        return Ok(());
    };
    if let Err(e) = send_agent_specific_exclusion_list(ctx, &[exclusion_list]).await {
        error_with_caller!(ctx, "Failed to broadcast exclusion list: {e:?}");
    }
    if let Err(e) = send_agent_specific_watchlist(ctx, &[watchlist]).await {
        error_with_caller!(ctx, "Failed to broadcast watchlist: {e:?}");
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::await_holding_lock)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use assert_json_diff::assert_json_eq;
    use async_trait::async_trait;
    use ipnet::IpNet;
    use review_database::{AgentStatus, ModelInstance};
    use serde_json::json;

    use super::super::test_support::{
        insert_active_node, insert_apps, installed_agent, installed_service, node_draft_input,
        node_input, put_node, stored_node,
    };
    use crate::graphql::{
        AgentManager, Role, SharedAgentManager, TestSchema,
        customer::{NetworkListItemsTargetAgentLookupKeysPair, NetworksTargetAgentLookupKeysPair},
        gen_agent_lookup_key,
        push_test_support::{
            ItemsPush, PushKind, RecordingAgentManager as PushRecordingAgentManager, group,
            paused_schema,
        },
    };

    fn test_agent_lookup_key(agent_key: &str, hostname: &str) -> String {
        gen_agent_lookup_key(agent_key, hostname)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn test_apply_node() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![
                test_agent_lookup_key("unsupervised", "all-in-one"),
                test_agent_lookup_key("sensor", "all-in-one"),
            ],
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // check empty
        let res = schema
            .execute_as_system_admin(r"{nodeList{totalCount}}")
            .await;
        assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "0"}}"#);

        // insert node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "admin node",
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "all-in-one",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: "detectors = []"
                        },
                        {
                            key: "sensor"
                            kind: SENSOR
                            status: ENABLED
                            draft: "test = 'toml'"
                        }],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // check node list after insert
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                      totalCount
                      edges {
                        node {
                            id
                            name
                            nameDraft
                            profile {
                                customerId
                                description
                                hostname
                            }
                            profileDraft {
                                customerId
                                description
                                hostname
                            }
                            agents {
                                nodeId
                                key
                                kind
                                status
                                config
                                draft
                            }
                            externalServices {
                                nodeId
                                key
                                kind
                                status
                                draft
                            }
                        }
                      }
                    }
                  }",
            )
            .await;
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node",
                                "nameDraft": "admin node",
                                "profile": null,
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                      "nodeId": 0,
                                      "key": "unsupervised",
                                      "kind": "UNSUPERVISED",
                                      "status": "ENABLED",
                                      "config": null,
                                      "draft": "detectors = []"
                                    },
                                    {
                                      "nodeId": 0,
                                      "key": "sensor",
                                      "kind": "SENSOR",
                                      "status": "ENABLED",
                                      "config": null,
                                      "draft": "test = 'toml'"
                                    }
                                  ],
                                "externalServices": []
                            }
                        }
                    ]
                }
            })
        );

        // apply node - expected to update db and notify agent
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: null,
                            profileDraft: {
                                customerId: "0",
                                description: "This is the admin node running review.",
                                hostname: "all-in-one"
                            },
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    config: null,
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    config: null,
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // check node list after apply
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                      totalCount
                      edges {
                        node {
                            id
                            name
                            nameDraft
                            profile {
                                customerId
                                description
                                hostname
                            }
                            profileDraft {
                                customerId
                                description
                                hostname
                            }
                            agents {
                                nodeId
                                key
                                kind
                                status
                                config
                                draft
                            }
                            externalServices {
                                nodeId
                                key
                                kind
                                status
                                draft
                            }
                        }
                      }
                    }
                  }",
            )
            .await;
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node",
                                "nameDraft": "admin node",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                      "nodeId": 0,
                                      "key": "unsupervised",
                                      "kind": "UNSUPERVISED",
                                      "status": "ENABLED",
                                      "config": "detectors = []",
                                      "draft": "detectors = []"
                                    },
                                    {
                                      "nodeId": 0,
                                      "key": "sensor",
                                      "kind": "SENSOR",
                                      "status": "ENABLED",
                                      "config": "test = 'toml'",
                                      "draft": "test = 'toml'"
                                    }
                                  ],
                                "externalServices": []
                            }
                        }
                    ]
                }
            })
        );

        // update node with name change
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    updateNodeDraft(
                        id: "0"
                        old: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    config: "detectors = []",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    config: "test = 'toml'",
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: [],
                        },
                        new: {
                            nameDraft: "admin node with new name",
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: null,
                        }
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

        // check node list after update
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                      totalCount
                      edges {
                        node {
                            id
                            name
                            nameDraft
                            profile {
                                customerId
                                description
                                hostname
                            }
                            profileDraft {
                                customerId
                                description
                                hostname
                            }
                            agents {
                                nodeId
                                key
                                kind
                                status
                                config
                                draft
                            }
                            externalServices {
                                nodeId
                                key
                                kind
                                status
                                draft
                            }
                        }
                      }
                    }
                  }",
            )
            .await;

        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node",
                                "nameDraft": "admin node with new name",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                      "nodeId": 0,
                                      "key": "unsupervised",
                                      "kind": "UNSUPERVISED",
                                      "status": "ENABLED",
                                      "config": "detectors = []",
                                      "draft": "detectors = []"
                                    },
                                    {
                                      "nodeId": 0,
                                      "key": "sensor",
                                      "kind": "SENSOR",
                                      "status": "ENABLED",
                                      "config": "test = 'toml'",
                                      "draft": "test = 'toml'"
                                    }
                                  ],
                                "externalServices": []
                            }
                        }
                    ]
                }
            })
        );

        // apply node - expected to update db
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node with new name",
                            profile: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    config: "detectors = []",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    config: "test = 'toml'",
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // check node list after apply
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                      totalCount
                      edges {
                        node {
                            id
                            name
                            nameDraft
                            profile {
                                customerId
                                description
                                hostname
                            }
                            profileDraft {
                                customerId
                                description
                                hostname
                            }
                            agents {
                                nodeId
                                key
                                kind
                                status
                                config
                                draft
                            }
                            externalServices {
                                nodeId
                                key
                                kind
                                status
                                draft
                            }
                        }
                      }
                    }
                  }",
            )
            .await;
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node with new name",
                                "nameDraft": "admin node with new name",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                      "nodeId": 0,
                                      "key": "unsupervised",
                                      "kind": "UNSUPERVISED",
                                      "status": "ENABLED",
                                      "config": "detectors = []",
                                      "draft": "detectors = []"
                                    },
                                    {
                                      "nodeId": 0,
                                      "key": "sensor",
                                      "kind": "SENSOR",
                                      "status": "ENABLED",
                                      "config": "test = 'toml'",
                                      "draft": "test = 'toml'"
                                    }
                                ],
                                "externalServices": []
                            }
                        }
                    ]
                }
            })
        );

        // update data store draft
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    updateNodeDraft(
                        id: "0"
                        old: {
                            name: "admin node with new name",
                            nameDraft: "admin node with new name",
                            profile: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    config: "detectors = []",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    config: "test = 'toml'",
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: []
                        },
                        new: {
                            nameDraft: "admin node with new name",
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: [
                                {
                                    key: "data_store",
                                    kind: DATA_STORE,
                                    status: ENABLED,
                                    draft: "test = 'data_store_toml'"
                                }
                            ]
                        }
                    )
                }"#,
            )
            .await;

        assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

        // apply node - expected to neither update nor notify agent
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node with new name",
                            nameDraft: "admin node with new name",
                            profile: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    config: "detectors = []",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    config: "test = 'toml'",
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: [
                                {
                                    key: "data_store",
                                    kind: DATA_STORE,
                                    status: ENABLED,
                                    draft: "test = 'data_store_toml'"
                                }
                            ]
                        }
                    )
                }"#,
            )
            .await;

        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // check node list after apply
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                        totalCount
                        edges {
                            node {
                                id
                                name
                                nameDraft
                                profile {
                                    customerId
                                    description
                                    hostname
                                }
                                profileDraft {
                                    customerId
                                    description
                                    hostname
                                }
                                agents {
                                    nodeId
                                    key
                                    kind
                                    status
                                    config
                                    draft
                                }
                                externalServices {
                                    nodeId
                                    key
                                    kind
                                    status
                                    draft
                                }
                            }
                        }
                    }
                }",
            )
            .await;

        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node with new name",
                                "nameDraft": "admin node with new name",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                        "nodeId": 0,
                                        "key": "unsupervised",
                                        "kind": "UNSUPERVISED",
                                        "status": "ENABLED",
                                        "config": "detectors = []",
                                        "draft": "detectors = []"
                                    },
                                    {
                                        "nodeId": 0,
                                        "key": "sensor",
                                        "kind": "SENSOR",
                                        "status": "ENABLED",
                                        "config": "test = 'toml'",
                                        "draft": "test = 'toml'"
                                    }
                                ],
                                "externalServices": [
                                    {
                                        "nodeId": 0,
                                        "key": "data_store",
                                        "kind": "DATA_STORE",
                                        "status": "ENABLED",
                                        "draft": "test = 'data_store_toml'"
                                    }
                                ]
                            }
                        }
                    ]
                }
            })
        );

        // update sensor draft
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    updateNodeDraft(
                        id: "0"
                        old: {
                            name: "admin node with new name",
                            nameDraft: "admin node with new name",
                            profile: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    config: "detectors = []",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    config: "test = 'toml'",
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: [
                                {
                                    key: "data_store",
                                    kind: DATA_STORE,
                                    status: ENABLED,
                                    draft: "test = 'data_store_toml'"
                                }
                            ],
                        },
                        new: {
                            nameDraft: "admin node with new name",
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: UNSUPERVISED,
                                    status: ENABLED,
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: SENSOR,
                                    status: ENABLED,
                                    draft: "test = 'changed_toml'"
                                }
                            ],
                            externalServices: [
                                {
                                    key: "data_store",
                                    kind: DATA_STORE,
                                    status: ENABLED,
                                    draft: "test = 'data_store_toml'"
                                }
                            ],
                        }
                    )
                }"#,
            )
            .await;

        assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

        // check node list after update
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                      totalCount
                      edges {
                        node {
                            id
                            name
                            nameDraft
                            profile {
                                customerId
                                description
                                hostname
                            }
                            profileDraft {
                                customerId
                                description
                                hostname
                            }
                            agents {
                                nodeId
                                key
                                kind
                                status
                                config
                                draft
                            }
                            externalServices {
                                nodeId
                                key
                                kind
                                status
                                draft
                            }
                        }
                      }
                    }
                  }",
            )
            .await;

        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node with new name",
                                "nameDraft": "admin node with new name",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                      "nodeId": 0,
                                      "key": "unsupervised",
                                      "kind": "UNSUPERVISED",
                                      "status": "ENABLED",
                                      "config": "detectors = []",
                                      "draft": "detectors = []"
                                    },
                                    {
                                      "nodeId": 0,
                                      "key": "sensor",
                                      "kind": "SENSOR",
                                      "status": "ENABLED",
                                      "config": "test = 'toml'",
                                      "draft": "test = 'changed_toml'"
                                    }
                                  ],
                                "externalServices": [
                                    {
                                        "nodeId": 0,
                                        "key": "data_store",
                                        "kind": "DATA_STORE",
                                        "status": "ENABLED",
                                        "draft": "test = 'data_store_toml'"
                                    }
                                ]
                            }
                        }
                    ]
                }
            })
        );

        // apply node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node with new name",
                            nameDraft: "admin node with new name",
                            profile: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    config: "detectors = []",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: "SENSOR",
                                    status: "ENABLED",
                                    config: "test = 'toml'",
                                    draft: "test = 'changed_toml'"
                                }
                            ],
                            externalServices: [
                                {
                                    key: "data_store",
                                    kind: DATA_STORE,
                                    status: ENABLED,
                                    draft: "test = 'data_store_toml'"
                                }
                            ]
                        }
                    )
                }"#,
            )
            .await;

        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // check node list after apply
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                        totalCount
                        edges {
                            node {
                                id
                                name
                                nameDraft
                                profile {
                                    customerId
                                    description
                                    hostname
                                }
                                profileDraft {
                                    customerId
                                    description
                                    hostname
                                }
                                agents {
                                    nodeId
                                    key
                                    kind
                                    status
                                    config
                                    draft
                                }
                                externalServices {
                                    nodeId
                                    key
                                    kind
                                    status
                                    draft
                                }
                            }
                        }
                    }
                }",
            )
            .await;

        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node with new name",
                                "nameDraft": "admin node with new name",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                        "nodeId": 0,
                                        "key": "unsupervised",
                                        "kind": "UNSUPERVISED",
                                        "status": "ENABLED",
                                        "config": "detectors = []",
                                        "draft": "detectors = []"
                                    },
                                    {
                                        "nodeId": 0,
                                        "key": "sensor",
                                        "kind": "SENSOR",
                                        "status": "ENABLED",
                                        "config": "test = 'changed_toml'",
                                        "draft": "test = 'changed_toml'"
                                    }
                                ],
                                "externalServices": [
                                    {
                                        "nodeId": 0,
                                        "key": "data_store",
                                        "kind": "DATA_STORE",
                                        "status": "ENABLED",
                                        "draft": "test = 'data_store_toml'"
                                    }
                                ]
                            }
                        }
                    ]
                }
            })
        );

        // update node to disable one of the agents (sensor@all-in-one) in next apply
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    updateNodeDraft(
                        id: "0"
                        old: {
                            name: "admin node with new name",
                            nameDraft: "admin node with new name",
                            profile: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    config: "detectors = []",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: "SENSOR",
                                    status: "ENABLED",
                                    config: "test = 'changed_toml'",
                                    draft: "test = 'changed_toml'"
                                }
                            ],
                            externalServices: [
                                {
                                    key: "data_store",
                                    kind: DATA_STORE,
                                    status: ENABLED,
                                    draft: "test = 'data_store_toml'"
                                }
                            ]
                        },
                        new: {
                            nameDraft: "admin node with new name",
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: "SENSOR",
                                    status: "ENABLED",
                                    draft: null
                                }
                            ],
                            externalServices: [
                                {
                                    key: "data_store",
                                    kind: DATA_STORE,
                                    status: ENABLED,
                                    draft: "test = 'data_store_toml'"
                                }
                            ]
                        }
                    )
                }"#,
            )
            .await;

        assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

        // check node list after update
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                      totalCount
                      edges {
                        node {
                            id
                            name
                            nameDraft
                            profile {
                                customerId
                                description
                                hostname
                            }
                            profileDraft {
                                customerId
                                description
                                hostname
                            }
                            agents {
                                nodeId
                                key
                                kind
                                status
                                config
                                draft
                            }
                            externalServices {
                                nodeId
                                key
                                kind
                                status
                                draft
                            }
                        }
                      }
                    }
                  }",
            )
            .await;

        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node with new name",
                                "nameDraft": "admin node with new name",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                      "nodeId": 0,
                                      "key": "unsupervised",
                                      "kind": "UNSUPERVISED",
                                      "status": "ENABLED",
                                      "config": "detectors = []",
                                      "draft": "detectors = []"
                                    },
                                    {
                                      "nodeId": 0,
                                      "key": "sensor",
                                      "kind": "SENSOR",
                                      "status": "ENABLED",
                                      "config": "test = 'changed_toml'",
                                      "draft": null
                                    }
                                  ],
                                "externalServices": [
                                    {
                                        "nodeId": 0,
                                        "key": "data_store",
                                        "kind": "DATA_STORE",
                                        "status": "ENABLED",
                                        "draft": "test = 'data_store_toml'"
                                    }
                                ]
                            }
                        }
                    ]
                }
            })
        );

        // apply node - expected to update db and notify agent, and also sensor is expected to be
        // removed from the `agents` vector.
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                        applyNode(
                            id: "0"
                            node: {
                                name: "admin node with new name",
                                nameDraft: "admin node with new name",
                                profile: {
                                    customerId: 0,
                                    description: "This is the admin node running review.",
                                    hostname: "all-in-one",
                                }
                                profileDraft: {
                                    customerId: 0,
                                    description: "This is the admin node running review.",
                                    hostname: "all-in-one",
                                }
                                agents: [
                                    {
                                        key: "unsupervised",
                                        kind: "UNSUPERVISED",
                                        status: "ENABLED",
                                        config: "detectors = []",
                                        draft: "detectors = []"
                                    },
                                    {
                                        key: "sensor",
                                        kind: "SENSOR",
                                        status: "ENABLED",
                                        config: "test = 'changed_toml'",
                                        draft: null
                                    }
                                ],
                                externalServices: [
                                    {
                                        key: "data_store",
                                        kind: DATA_STORE,
                                        status: ENABLED,
                                        draft: "test = 'data_store_toml'"
                                    }
                                ]
                            }
                        )
                    }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // check node list after apply
        let res = schema
            .execute_as_system_admin(
                r"query {
                        nodeList(first: 10) {
                          totalCount
                          edges {
                            node {
                                id
                                name
                                nameDraft
                                profile {
                                    customerId
                                    description
                                    hostname
                                }
                                profileDraft {
                                    customerId
                                    description
                                    hostname
                                }
                                agents {
                                    nodeId
                                    key
                                    kind
                                    status
                                    config
                                    draft
                                }
                                externalServices {
                                    nodeId
                                    key
                                    kind
                                    status
                                    draft
                                }
                            }
                          }
                        }
                      }",
            )
            .await;

        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node with new name",
                                "nameDraft": "admin node with new name",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                      "nodeId": 0,
                                      "key": "unsupervised",
                                      "kind": "UNSUPERVISED",
                                      "status": "ENABLED",
                                      "config": "detectors = []",
                                      "draft": "detectors = []"
                                    }
                                ],
                                "externalServices": [
                                    {
                                        "nodeId": 0,
                                        "key": "data_store",
                                        "kind": "DATA_STORE",
                                        "status": "ENABLED",
                                        "draft": "test = 'data_store_toml'"
                                    }
                                ]
                            }
                        }
                    ]
                }
            })
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn test_apply_node_empty_draft() {
        // This test ensures that the `applyNode` GraphQL API doesn't notify agents when the agent's
        // draft is empty. `FailingMockAgentManager` is designed to fail if notifications are
        // triggered, so we can confirm no notifications occur if the test passes.
        let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
            online_apps_by_host_id: HashMap::new(),
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // insert node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "admin node",
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "all-in-one",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: ""
                        }]
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // apply node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                        applyNode(
                            id: "0"
                            node: {
                                name: "admin node",
                                nameDraft: "admin node",
                                profile: null,
                                profileDraft: {
                                    customerId: "0",
                                    description: "This is the admin node running review.",
                                    hostname: "all-in-one"
                                },
                                agents: [
                                    {
                                        key: "unsupervised",
                                        kind: "UNSUPERVISED",
                                        status: "ENABLED",
                                        config: null,
                                        draft: ""
                                    }
                                ],
                                externalServices: []
                            }
                        )
                    }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // check node list after apply
        let res = schema
            .execute_as_system_admin(
                r"query {
                        nodeList(first: 10) {
                          totalCount
                          edges {
                            node {
                                id
                                name
                                nameDraft
                                profile {
                                    customerId
                                    description
                                    hostname
                                }
                                profileDraft {
                                    customerId
                                    description
                                    hostname
                                }
                                agents {
                                    nodeId
                                    key
                                    kind
                                    status
                                    config
                                    draft
                                }
                                externalServices {
                                    nodeId
                                    key
                                    kind
                                    status
                                    draft
                                }
                            }
                          }
                        }
                      }",
            )
            .await;
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "totalCount": "1",
                    "edges": [
                        {
                            "node": {
                                "id": "0",
                                "name": "admin node",
                                "nameDraft": "admin node",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the admin node running review.",
                                    "hostname": "all-in-one",
                                },
                                "agents": [
                                    {
                                      "nodeId": 0,
                                      "key": "unsupervised",
                                      "kind": "UNSUPERVISED",
                                      "status": "ENABLED",
                                      "config": "",
                                      "draft": ""
                                    }
                                  ],
                                "externalServices": []
                            }
                        }
                    ]
                }
            })
        );
    }

    #[tokio::test]
    async fn test_apply_node_error_due_to_invalid_drafts() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![
                test_agent_lookup_key("unsupervised", "all-in-one"),
                test_agent_lookup_key("sensor", "all-in-one"),
            ],
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // insert node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "admin node",
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "all-in-one",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: "detectors = []"
                        },
                        {
                            key: "sensor"
                            kind: SENSOR
                            status: ENABLED
                            draft: "test = 'toml'"
                        }]
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // Simulate a situation where `name_draft` is set to `None`
        let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
        let mut update = node.clone();
        update.name_draft = None;

        let old = node.clone().into();
        let new = update.into();
        let _ = schema.store().node_map().update(node.id, &old, &new);

        // Apply node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: null,
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    config: null,
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: "SENSOR",
                                    status: "ENABLED",
                                    config: null,
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;

        // Check that the operation failed
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_apply_node_error_due_to_different_node_input() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![
                test_agent_lookup_key("unsupervised", "all-in-one"),
                test_agent_lookup_key("sensor", "all-in-one"),
            ],
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // insert node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "admin node",
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "all-in-one",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: "detectors = []"
                        },
                        {
                            key: "sensor"
                            kind: SENSOR
                            status: ENABLED
                            draft: "test = 'toml'"
                        }]
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // Apply node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: null,
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    config: null,
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: "SENSOR",
                                    status: "ENABLED",
                                    config: null,
                                    draft: "test = 'different_toml'"
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;

        // Check that the operation failed
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_apply_node_empty_hostname() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![
                test_agent_lookup_key("unsupervised", "all-in-one"),
                test_agent_lookup_key("sensor", "all-in-one"),
            ],
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // insert node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "admin node",
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: "detectors = []"
                        },
                        {
                            key: "sensor"
                            kind: SENSOR
                            status: ENABLED
                            draft: "test = 'toml'"
                        }]
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // Apply node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: null,
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    config: null,
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: "SENSOR",
                                    status: "ENABLED",
                                    config: null,
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;

        // Check that the operation succeeds
        assert!(res.is_ok());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn test_apply_node_external_service_removal() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![test_agent_lookup_key("unsupervised", "all-in-one")],
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // insert node with external service
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "admin node",
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "all-in-one",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: "detectors = []"
                        }]
                        externalServices: [{
                            key: "data_store"
                            kind: DATA_STORE
                            status: ENABLED
                            draft: "test = 'data_store_toml'"
                        }]
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // apply node to save the initial state
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: null,
                            profileDraft: {
                                customerId: "0",
                                description: "This is the admin node running review.",
                                hostname: "all-in-one"
                            },
                            agents: [{
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: null,
                                draft: "detectors = []"
                            }],
                            externalServices: [{
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: "test = 'data_store_toml'"
                            }]
                        }
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // verify external service is present
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                        edges {
                            node {
                                externalServices {
                                    key
                                    kind
                                    status
                                    draft
                                }
                            }
                        }
                    }
                }",
            )
            .await;
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "edges": [
                        {
                            "node": {
                                "externalServices": [
                                    {
                                        "key": "data_store",
                                        "kind": "DATA_STORE",
                                        "status": "ENABLED",
                                        "draft": "test = 'data_store_toml'"
                                    }
                                ]
                            }
                        }
                    ]
                }
            })
        );

        // apply node with external service draft set to null (should remove it)
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: {
                                customerId: "0",
                                description: "This is the admin node running review.",
                                hostname: "all-in-one"
                            },
                            profileDraft: {
                                customerId: "0",
                                description: "This is the admin node running review.",
                                hostname: "all-in-one"
                            },
                            agents: [{
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: "detectors = []",
                                draft: "detectors = []"
                            }],
                            externalServices: [{
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: null
                            }]
                        }
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // verify external service is removed
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeList(first: 10) {
                        edges {
                            node {
                                externalServices {
                                    key
                                    kind
                                    status
                                    draft
                                }
                            }
                        }
                    }
                }",
            )
            .await;
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeList": {
                    "edges": [
                        {
                            "node": {
                                "externalServices": []
                            }
                        }
                    ]
                }
            })
        );
    }

    #[tokio::test]
    async fn test_apply_node_with_agent_manager_failures() {
        let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
            online_apps_by_host_id: HashMap::new(),
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // insert node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "admin node",
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "all-in-one",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: "detectors = []"
                        },
                        {
                            key: "sensor"
                            kind: SENSOR
                            status: ENABLED
                            draft: "test = 'toml'"
                        }]
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // Apply node
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: null
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    config: null,
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: "SENSOR",
                                    status: "ENABLED",
                                    config: null,
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;

        // Check that the operation succeeds
        assert!(res.is_ok());
    }

    struct MockAgentManager {
        pub online_apps_by_host_id: HashMap<String, Vec<(String, String)>>,
        pub available_agents: Vec<String>,
    }

    #[async_trait]
    impl AgentManager for MockAgentManager {
        async fn request_customer_data_deletion(
            &self,
            _targets: &[crate::customer_data_deletion::CustomerDataDeletionTarget],
        ) -> Result<(), anyhow::Error> {
            unimplemented!()
        }

        async fn broadcast_trusted_domains(&self) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }
        async fn broadcast_trusted_user_agent_list(
            &self,
            _list: &[String],
        ) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }
        async fn send_agent_specific_internal_networks(
            &self,
            _networks: &[NetworksTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            Ok(vec![test_agent_lookup_key("semi-supervised", "hostA")])
        }

        async fn send_agent_specific_exclusion_list(
            &self,
            _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            Ok(vec![])
        }

        async fn send_agent_specific_watchlist(
            &self,
            _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            Ok(vec![])
        }

        async fn online_apps_by_host_id(
            &self,
        ) -> Result<HashMap<String, Vec<(String, String)>>, anyhow::Error> {
            Ok(self.online_apps_by_host_id.clone())
        }

        async fn time_series_generation_policies_changed(&self, _generators: &[ModelInstance]) {}

        async fn capabilities(
            &self,
            hostname: &str,
        ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn get_resource_usage(
            &self,
            hostname: &str,
        ) -> Result<review_protocol::types::ResourceUsage, anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn halt(&self, _hostname: &str) -> Result<(), anyhow::Error> {
            Ok(())
        }

        async fn ping(&self, hostname: &str) -> Result<Duration, anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn reboot(&self, _hostname: &str) -> Result<(), anyhow::Error> {
            Ok(())
        }

        async fn update_config(&self, agent_lookup_key: &str) -> Result<(), anyhow::Error> {
            if self
                .available_agents
                .iter()
                .any(|available_agent| available_agent == agent_lookup_key)
            {
                Ok(())
            } else {
                anyhow::bail!("Notifying agent {agent_lookup_key} to update config failed")
            }
        }

        async fn update_traffic_filter_rules(
            &self,
            _key: &str,
            _rules: &[(IpNet, Option<Vec<u16>>, Option<Vec<u16>>)],
        ) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }
    }

    struct FailingMockAgentManager {
        pub online_apps_by_host_id: HashMap<String, Vec<(String, String)>>,
    }

    #[async_trait]
    impl AgentManager for FailingMockAgentManager {
        async fn request_customer_data_deletion(
            &self,
            _targets: &[crate::customer_data_deletion::CustomerDataDeletionTarget],
        ) -> Result<(), anyhow::Error> {
            unimplemented!()
        }

        async fn broadcast_trusted_domains(&self) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }
        async fn broadcast_trusted_user_agent_list(
            &self,
            _list: &[String],
        ) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }
        async fn send_agent_specific_internal_networks(
            &self,
            _networks: &[NetworksTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            anyhow::bail!("Failed to broadcast internal networks")
        }

        async fn send_agent_specific_exclusion_list(
            &self,
            _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            anyhow::bail!("Failed to broadcast exclusion list")
        }

        async fn send_agent_specific_watchlist(
            &self,
            _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            anyhow::bail!("Failed to broadcast watchlist")
        }

        async fn online_apps_by_host_id(
            &self,
        ) -> Result<HashMap<String, Vec<(String, String)>>, anyhow::Error> {
            Ok(self.online_apps_by_host_id.clone())
        }

        async fn time_series_generation_policies_changed(&self, _generators: &[ModelInstance]) {}

        async fn capabilities(
            &self,
            hostname: &str,
        ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn get_resource_usage(
            &self,
            hostname: &str,
        ) -> Result<review_protocol::types::ResourceUsage, anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn halt(&self, _hostname: &str) -> Result<(), anyhow::Error> {
            anyhow::bail!("Failed to halt")
        }

        async fn ping(&self, hostname: &str) -> Result<Duration, anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn reboot(&self, hostname: &str) -> Result<(), anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn update_config(&self, agent_lookup_key: &str) -> Result<(), anyhow::Error> {
            anyhow::bail!("Notifying agent {agent_lookup_key} to update config failed")
        }

        async fn update_traffic_filter_rules(
            &self,
            _key: &str,
            _rules: &[(IpNet, Option<Vec<u16>>, Option<Vec<u16>>)],
        ) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }
    }

    #[tokio::test]
    async fn test_node_reboot() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps(
            "analysis",
            &["semi-supervised"],
            &mut online_apps_by_host_id,
        );

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
            available_agents: vec![test_agent_lookup_key("semi-supervised", "analysis")],
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // Insert a node with hostname "analysis" and an agent with ENABLED status
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "analysis node",
                        customerId: 0,
                        description: "Analysis node for testing reboot.",
                        hostname: "analysis",
                        agents: [{
                            key: "semi-supervised"
                            kind: SEMI_SUPERVISED
                            status: ENABLED
                            draft: "test = 'toml'"
                        }],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // Apply the node so that profile (with hostname) is set from profile_draft
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "analysis node",
                            nameDraft: "analysis node",
                            profile: null,
                            profileDraft: {
                                customerId: "0",
                                description: "Analysis node for testing reboot.",
                                hostname: "analysis"
                            },
                            agents: [
                                {
                                    key: "semi-supervised",
                                    kind: SEMI_SUPERVISED,
                                    status: ENABLED,
                                    config: null,
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // Verify the agent status is ENABLED before reboot
        let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
        assert_eq!(node.agents.len(), 1);
        assert_eq!(node.agents[0].status, AgentStatus::Enabled);

        // node_reboot
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                nodeReboot(hostname:"analysis")
            }"#,
            )
            .await;

        assert_eq!(res.data.to_string(), r#"{nodeReboot: "analysis"}"#);

        // Verify the agent status is updated to Unknown after reboot
        let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
        assert_eq!(node.agents[0].status, AgentStatus::Unknown);
    }

    #[tokio::test]
    async fn node_shutdown_customer_scoping_admin_allowed() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps(
            "analysis",
            &["semi-supervised"],
            &mut online_apps_by_host_id,
        );

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
            available_agents: vec![test_agent_lookup_key("semi-supervised", "analysis")],
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // Insert a node with hostname "analysis" and an agent with ENABLED status
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "analysis node",
                        customerId: 0,
                        description: "Analysis node for testing shutdown.",
                        hostname: "analysis",
                        agents: [{
                            key: "semi-supervised"
                            kind: SEMI_SUPERVISED
                            status: ENABLED
                            draft: "test = 'toml'"
                        }],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        // Apply the node so that profile (with hostname) is set from profile_draft
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "analysis node",
                            nameDraft: "analysis node",
                            profile: null,
                            profileDraft: {
                                customerId: "0",
                                description: "Analysis node for testing shutdown.",
                                hostname: "analysis"
                            },
                            agents: [
                                {
                                    key: "semi-supervised",
                                    kind: SEMI_SUPERVISED,
                                    status: ENABLED,
                                    config: null,
                                    draft: "test = 'toml'"
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        // Verify the agent status is ENABLED before shutdown
        let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
        assert_eq!(node.agents.len(), 1);
        assert_eq!(node.agents[0].status, AgentStatus::Enabled);

        // node_shutdown
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                nodeShutdown(hostname:"analysis")
            }"#,
            )
            .await;

        assert_eq!(res.data.to_string(), r#"{nodeShutdown: "analysis"}"#);

        // Verify the agent status is updated to Unknown after shutdown
        let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
        assert_eq!(node.agents[0].status, AgentStatus::Unknown);
    }

    #[tokio::test]
    async fn node_shutdown_customer_scoping_allowed() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps(
            "host-customer-1",
            &["semi-supervised"],
            &mut online_apps_by_host_id,
        );

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
            available_agents: vec![test_agent_lookup_key("semi-supervised", "host-customer-1")],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id0 = insert_active_node(&schema.store(), "shutdown_target", 1, "host-customer-1");
        assert_eq!(id0, 0);

        let res = schema
            .execute_as_scoped_user(
                r#"mutation { nodeShutdown(hostname: "host-customer-1") }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(res.data.to_string(), r#"{nodeShutdown: "host-customer-1"}"#);
    }

    #[tokio::test]
    async fn node_shutdown_customer_scoping_forbidden() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps(
            "host-customer-2",
            &["semi-supervised"],
            &mut online_apps_by_host_id,
        );

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
            available_agents: vec![test_agent_lookup_key("semi-supervised", "host-customer-2")],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id0 = insert_active_node(&schema.store(), "shutdown_target", 2, "host-customer-2");
        assert_eq!(id0, 0);

        // Scoped user with customer 1 cannot shutdown customer 2 node.
        let res = schema
            .execute_as_scoped_user(
                r#"mutation { nodeShutdown(hostname: "host-customer-2") }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Forbidden");
    }

    #[tokio::test]
    async fn node_reboot_customer_scoping_admin_allowed() {
        let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
            online_apps_by_host_id: HashMap::new(),
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    nodeReboot(hostname:"analysis")
                }"#,
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "analysis is unreachable");
    }

    #[tokio::test]
    async fn node_reboot_manager_hostname_reaches_agent_manager() {
        let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
            online_apps_by_host_id: HashMap::new(),
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let hostname = gethostname::gethostname().to_string_lossy().into_owned();
        assert_ne!(hostname, "");

        let res = schema
            .execute_as_system_admin(&format!(
                r#"mutation {{ nodeReboot(hostname: "{hostname}") }}"#
            ))
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, format!("{hostname} is unreachable"));
    }

    #[tokio::test]
    async fn node_shutdown_manager_hostname_reaches_agent_manager() {
        let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
            online_apps_by_host_id: HashMap::new(),
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let hostname = gethostname::gethostname().to_string_lossy().into_owned();
        assert_ne!(hostname, "");

        let res = schema
            .execute_as_system_admin(&format!(
                r#"mutation {{ nodeShutdown(hostname: "{hostname}") }}"#
            ))
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Failed to halt");
    }

    #[tokio::test]
    async fn manager_power_operations_preserve_access_checks_and_update_status() {
        let hostname = gethostname::gethostname().to_string_lossy().into_owned();
        assert_ne!(hostname, "");

        for operation in ["nodeReboot", "nodeShutdown"] {
            let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
                online_apps_by_host_id: HashMap::new(),
                available_agents: vec![],
            });
            let schema = TestSchema::new_with_params(agent_manager, None).await;
            let id = put_node_with_agents(
                &schema.store(),
                "manager",
                1,
                &hostname,
                vec![installed_agent(
                    "sensor",
                    review_database::AgentKind::Sensor,
                    Some("test = 'toml'"),
                    Some(1),
                )],
            );
            let query = format!(
                "mutation {{ {operation}(hostname: {}) }}",
                serde_json::to_string(&hostname).unwrap()
            );

            for (role, customers) in [
                (Role::SecurityMonitor, vec![1]),
                (Role::SecurityAdministrator, vec![2]),
            ] {
                let res = schema
                    .execute_as_scoped_user(&query, role, Some(customers))
                    .await;
                assert_eq!(res.errors.len(), 1, "{operation}: {:?}", res.errors);
                assert_eq!(res.errors[0].message, "Forbidden");
                assert_eq!(
                    stored_node(&schema.store(), id)
                        .agents
                        .first()
                        .unwrap()
                        .status,
                    AgentStatus::Enabled
                );
            }

            let res = schema
                .execute_as_scoped_user(&query, Role::SecurityAdministrator, Some(vec![1]))
                .await;
            assert!(res.errors.is_empty(), "{operation}: {:?}", res.errors);
            assert_eq!(res.data.into_json().unwrap(), json!({operation: hostname}));
            assert_eq!(
                stored_node(&schema.store(), id)
                    .agents
                    .first()
                    .unwrap()
                    .status,
                AgentStatus::Unknown
            );
        }
    }

    #[tokio::test]
    async fn node_reboot_customer_scoping_allowed() {
        let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
            online_apps_by_host_id: HashMap::new(),
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id0 = insert_active_node(&schema.store(), "reboot_target", 1, "host-customer-1");
        assert_eq!(id0, 0);

        let res = schema
            .execute_as_scoped_user(
                r#"mutation { nodeReboot(hostname: "host-customer-1") }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "host-customer-1 is unreachable");
    }

    #[tokio::test]
    async fn node_reboot_customer_scoping_forbidden() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps(
            "host-customer-2",
            &["semi-supervised"],
            &mut online_apps_by_host_id,
        );

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
            available_agents: vec![test_agent_lookup_key("semi-supervised", "host-customer-2")],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id0 = insert_active_node(&schema.store(), "reboot_target", 2, "host-customer-2");
        assert_eq!(id0, 0);

        // Scoped user with customer 1 cannot reboot customer 2 node.
        let res = schema
            .execute_as_scoped_user(
                r#"mutation { nodeReboot(hostname: "host-customer-2") }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Forbidden");
    }

    #[tokio::test]
    async fn apply_node_customer_scoping_admin_allowed() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "apply_target",
                        customerId: 2,
                        description: "Target node",
                        hostname: "host-customer-2",
                        agents: [],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "apply_target",
                            nameDraft: "apply_target",
                            profile: null,
                            profileDraft: {
                                customerId: 2,
                                description: "Target node",
                                hostname: "host-customer-2",
                            },
                            agents: [],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);
    }

    #[tokio::test]
    async fn apply_node_customer_scoping_allowed() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "apply_target",
                        customerId: 1,
                        description: "Target node",
                        hostname: "host-customer-1",
                        agents: [],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        let res = schema
            .execute_as_scoped_user(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "apply_target",
                            nameDraft: "apply_target",
                            profile: null,
                            profileDraft: {
                                customerId: 1,
                                description: "Target node",
                                hostname: "host-customer-1",
                            },
                            agents: [],
                            externalServices: []
                        }
                    )
                }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);
    }

    #[tokio::test]
    async fn apply_node_customer_scoping_forbidden() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "apply_target",
                        customerId: 2,
                        description: "Target node",
                        hostname: "host-customer-2",
                        agents: [],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        let res = schema
            .execute_as_scoped_user(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "apply_target",
                            nameDraft: "apply_target",
                            profile: null,
                            profileDraft: {
                                customerId: 2,
                                description: "Target node",
                                hostname: "host-customer-2",
                            },
                            agents: [],
                            externalServices: []
                        }
                    )
                }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Forbidden");
    }

    #[tokio::test]
    async fn apply_node_customer_scoping_profile_draft_customer_change_forbidden() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "apply_target",
                        customerId: 1,
                        description: "Target node",
                        hostname: "host-customer-1",
                        agents: [],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        let res = schema
            .execute_as_scoped_user(
                r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "apply_target",
                            nameDraft: "apply_target",
                            profile: null,
                            profileDraft: {
                                customerId: 2,
                                description: "Target node",
                                hostname: "host-customer-2",
                            },
                            agents: [],
                            externalServices: []
                        }
                    )
                }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Forbidden");
    }

    fn put_node_with_agents(
        store: &review_database::Store,
        name: &str,
        customer_id: u32,
        hostname: &str,
        agents: Vec<review_database::Agent>,
    ) -> u32 {
        put_node_with_services(store, name, customer_id, hostname, agents, vec![])
    }

    fn put_node_with_services(
        store: &review_database::Store,
        name: &str,
        customer_id: u32,
        hostname: &str,
        agents: Vec<review_database::Agent>,
        external_services: Vec<review_database::ExternalService>,
    ) -> u32 {
        let node = review_database::Node {
            host_address: None,
            id: u32::MAX,
            name: name.to_string(),
            name_draft: Some(name.to_string()),
            profile: Some(review_database::NodeProfile {
                customer_id,
                description: format!("Node for customer {customer_id}"),
                hostname: hostname.to_string(),
            }),
            profile_draft: Some(review_database::NodeProfile {
                customer_id,
                description: format!("Node for customer {customer_id}"),
                hostname: hostname.to_string(),
            }),
            agents,
            external_services,
            creation_time: jiff::Timestamp::now(),
        };
        store.node_map().put(&node).expect("insert node")
    }

    fn make_external_service(
        key: &str,
        kind: review_database::ExternalServiceKind,
        draft: Option<&str>,
    ) -> review_database::ExternalService {
        review_database::ExternalService::new(
            u32::MAX,
            key.to_string(),
            kind,
            review_database::ExternalServiceStatus::Unknown,
            draft.map(str::to_owned),
        )
        .expect("valid toml draft")
    }

    fn make_agent(
        key: &str,
        kind: review_database::AgentKind,
        config: Option<&str>,
    ) -> review_database::Agent {
        review_database::Agent {
            node_id: u32::MAX,
            key: key.to_string(),
            kind,
            status: AgentStatus::Enabled,
            config: config.map(|c| c.to_string().try_into().expect("valid toml")),
            draft: config.map(|c| c.to_string().try_into().expect("valid toml")),
            installed_version: None,
            installed_commit: None,
            lifecycle: review_database::Lifecycle::NotInstalled,
            bound_addrs: vec![],
            instance: None,
            run_as_root: false,
            run_as_root_draft: None,
            privilege_profile: None,
        }
    }

    #[tokio::test]
    async fn test_apply_node_draft_db_only() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![test_agent_lookup_key("unsupervised", "all-in-one")],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "admin node",
                        customerId: 0,
                        description: "Description.",
                        hostname: "all-in-one",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: "detectors = []"
                        }],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNodeDraft(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: null,
                            profileDraft: {
                                customerId: "0",
                                description: "Description.",
                                hostname: "all-in-one"
                            },
                            agents: [{
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: null,
                                draft: "detectors = []"
                            }],
                            externalServices: []
                        }
                    ) {
                        id
                        name
                        profile { hostname customerId }
                        agents { key config draft }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyNodeDraft": {
                    "id": "0",
                    "name": "admin node",
                    "profile": {
                        "hostname": "all-in-one",
                        "customerId": "0",
                    },
                    "agents": [
                        {
                            "key": "unsupervised",
                            "config": "detectors = []",
                            "draft": "detectors = []",
                        }
                    ],
                }
            })
        );
    }

    #[tokio::test]
    async fn test_apply_node_draft_missing_name_draft_errors() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "no-name-draft",
            0,
            "no-name-draft-host",
            vec![make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            )],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNodeDraft(
                        id: "0"
                        node: {
                            name: "no-name-draft",
                            nameDraft: null,
                            profile: {
                                customerId: "0",
                                description: "Node for customer 0",
                                hostname: "no-name-draft-host"
                            },
                            profileDraft: {
                                customerId: "0",
                                description: "Node for customer 0",
                                hostname: "no-name-draft-host"
                            },
                            agents: [{
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: "detectors = []",
                                draft: "detectors = []"
                            }],
                            externalServices: []
                        }
                    ) {
                        id
                    }
                }"#,
            )
            .await;
        assert!(
            !res.errors.is_empty(),
            "Expected an error when name_draft is null"
        );
        assert!(
            res.errors
                .iter()
                .any(|e| e.message.contains("Node is not valid for apply")),
            "Expected 'Node is not valid for apply' error, got: {:?}",
            res.errors
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // two nodes and the three pushes each receives
    async fn test_apply_node_draft_customer_change() {
        let (agent_manager, pushes) = PushRecordingAgentManager::boxed();
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // Customer 1 has internal networks, an exclusion list and a watchlist;
        // customer 2 has none.
        let exclusion_list = vec![
            review_database::NetworkListEntry {
                id: (1 << 53) + 1,
                name: "partner".to_string(),
                group: group(&["198.51.100.1"], &[], &[]),
            },
            review_database::NetworkListEntry {
                id: 1,
                name: "office".to_string(),
                group: group(&[], &["10.0.0.0/8"], &[]),
            },
        ];
        let watchlist = vec![review_database::NetworkListEntry {
            id: 1,
            name: "scanner".to_string(),
            group: group(&["192.0.2.1"], &[], &[]),
        }];
        schema
            .store()
            .network_lists_map()
            .replace(1, 1, exclusion_list.clone(), watchlist.clone())
            .unwrap();
        schema
            .store()
            .customer_networks_map()
            .replace(
                1,
                1,
                vec![
                    review_database::OwnedNetwork {
                        name: "lab".to_string(),
                        network_type: review_database::event::NetworkType::Intranet,
                        group: group(&["192.168.0.1"], &["172.16.0.0/12"], &[]),
                    },
                    review_database::OwnedNetwork {
                        name: "dmz".to_string(),
                        network_type: review_database::event::NetworkType::Gateway,
                        group: group(&[], &["10.0.0.0/8"], &[("10.1.0.1", "10.1.0.9")]),
                    },
                    review_database::OwnedNetwork {
                        name: "partner".to_string(),
                        network_type: review_database::event::NetworkType::Extranet,
                        group: group(&["198.51.100.1"], &["10.200.0.0/16"], &[]),
                    },
                ],
            )
            .unwrap();
        let internal = schema
            .store()
            .customer_networks_map()
            .get(1)
            .unwrap()
            .unwrap()
            .internal_group();

        // Seed nodes whose profile (customer 0) differs from their profile_draft (customers 1
        // and 2) so that applyNodeDraft promotes a customer_id change and broadcasts the new
        // customer's networks, exclusion list and watchlist.
        for (name, hostname, customer_id) in [("node-a", "host-a", 1), ("node-b", "host-b", 2)] {
            let node = review_database::Node {
                host_address: None,
                id: u32::MAX,
                name: name.to_string(),
                name_draft: Some(name.to_string()),
                profile: Some(review_database::NodeProfile {
                    customer_id: 0,
                    description: "desc".to_string(),
                    hostname: hostname.to_string(),
                }),
                profile_draft: Some(review_database::NodeProfile {
                    customer_id,
                    description: "desc".to_string(),
                    hostname: hostname.to_string(),
                }),
                agents: vec![make_agent(
                    "001.hog",
                    review_database::AgentKind::SemiSupervised,
                    Some("test = 'toml'"),
                )],
                external_services: vec![],
                creation_time: jiff::Timestamp::now(),
            };
            schema.store().node_map().put(&node).expect("insert node");
        }

        for (id, name, hostname, customer_id) in [
            ("0", "node-a", "host-a", "1"),
            ("1", "node-b", "host-b", "2"),
        ] {
            let res = schema
                .execute_as_system_admin(&format!(
                    r#"mutation {{
                        applyNodeDraft(
                            id: "{id}"
                            node: {{
                                name: "{name}",
                                nameDraft: "{name}",
                                profile: {{
                                    customerId: "0",
                                    description: "desc",
                                    hostname: "{hostname}"
                                }},
                                profileDraft: {{
                                    customerId: "{customer_id}",
                                    description: "desc",
                                    hostname: "{hostname}"
                                }},
                                agents: [{{
                                    key: "001.hog",
                                    kind: SEMI_SUPERVISED,
                                    status: ENABLED,
                                    config: "test = 'toml'",
                                    draft: "test = 'toml'"
                                }}],
                                externalServices: []
                            }}
                        ) {{
                            id
                            profile {{ customerId }}
                        }}
                    }}"#
                ))
                .await;
            assert!(
                res.errors.is_empty(),
                "Expected no errors: {:?}",
                res.errors
            );
            assert_json_eq!(
                res.data.into_json().unwrap(),
                json!({
                    "applyNodeDraft": {
                        "id": id,
                        "profile": { "customerId": customer_id }
                    }
                })
            );
        }

        let host_a = vec!["001.hog.host-a".to_string()];
        let host_b = vec!["001.hog.host-b".to_string()];
        // The internal networks leave out the Extranet network, also where
        // it is nested inside the Gateway network.
        assert_eq!(
            internal,
            group(
                &["192.168.0.1"],
                &["172.16.0.0/12"],
                &[
                    ("10.0.0.0", "10.199.255.255"),
                    ("10.1.0.1", "10.1.0.9"),
                    ("10.201.0.0", "10.255.255.255"),
                ]
            )
        );
        assert_eq!(
            pushes.internal(),
            vec![
                vec![(host_a.clone(), internal)],
                vec![(host_b.clone(), review_database::HostNetworkGroup::default())],
            ]
        );
        // The exclusion list and watchlist are their stored items, in stored
        // order.
        assert_eq!(
            pushes.exclusion_list(),
            vec![
                vec![(host_a.clone(), exclusion_list)],
                vec![(host_b.clone(), Vec::new())],
            ]
        );
        assert_eq!(
            pushes.watchlist(),
            vec![vec![(host_a, watchlist)], vec![(host_b, Vec::new())]]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn customer_change_waits_for_lists_pushed_as_the_previous_customer() {
        const PREVIOUS: u32 = 4343;
        const NEXT: u32 = 4344;
        let (schema, pushes, pause) = paused_schema(PushKind::ExclusionList).await;
        let entry = |name: &str, group| review_database::NetworkListEntry {
            id: 1,
            name: name.to_string(),
            group,
        };
        let next_exclusion_list = vec![entry("partner", group(&["198.51.100.1"], &[], &[]))];
        let next_watchlist = vec![entry("botnet", group(&[], &["172.16.0.0/12"], &[]))];
        schema
            .store()
            .network_lists_map()
            .replace(NEXT, 1, next_exclusion_list.clone(), next_watchlist.clone())
            .unwrap();
        let profile = |customer_id| review_database::NodeProfile {
            customer_id,
            description: "desc".to_string(),
            hostname: "host-a".to_string(),
        };
        let node = review_database::Node {
            host_address: None,
            id: u32::MAX,
            name: "node-a".to_string(),
            name_draft: Some("node-a".to_string()),
            profile: Some(profile(PREVIOUS)),
            profile_draft: Some(profile(NEXT)),
            agents: vec![make_agent(
                "001.hog",
                review_database::AgentKind::SemiSupervised,
                Some("test = 'toml'"),
            )],
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        };
        schema.store().node_map().put(&node).expect("insert node");

        let replace = format!(
            r#"mutation {{ replaceNetworkLists(customerId: "{PREVIOUS}", revision: "1",
                exclusionList: [{{ id: "1", name: "office", networkGroup: {{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }} }}],
                watchlist: [{{ id: "1", name: "scanner", networkGroup: {{ hosts: ["192.0.2.1"], networks: [], ranges: [] }} }}]) }}"#
        );
        let apply = format!(
            r#"mutation {{
                applyNodeDraft(
                    id: "0"
                    node: {{
                        name: "node-a",
                        nameDraft: "node-a",
                        profile: {{ customerId: "{PREVIOUS}", description: "desc", hostname: "host-a" }},
                        profileDraft: {{ customerId: "{NEXT}", description: "desc", hostname: "host-a" }},
                        agents: [{{
                            key: "001.hog",
                            kind: SEMI_SUPERVISED,
                            status: ENABLED,
                            config: "test = 'toml'",
                            draft: "test = 'toml'"
                        }}],
                        externalServices: []
                    }}
                ) {{ profile {{ customerId }} }}
            }}"#
        );
        let target = vec!["001.hog.host-a".to_string()];
        let previous_exclusion_list = vec![entry("office", group(&[], &["10.0.0.0/8"], &[]))];
        let previous_watchlist = vec![entry("scanner", group(&["192.0.2.1"], &[], &[]))];
        let apply_done = AtomicBool::new(false);

        let (replace_res, apply_res, ()) = tokio::join!(
            // Captures the node as the previous customer's and pauses in its
            // exclusion list push.
            schema.execute_as_system_admin(&replace),
            async {
                // Moves the node once the replace is paused.
                pause.entered.notified().await;
                let res = schema.execute_as_system_admin(&apply).await;
                apply_done.store(true, Ordering::SeqCst);
                res
            },
            async {
                // Waits until the move waits for the lock, or has finished
                // without waiting for it.
                while schema.network_lists_lock_users() < 2 && !apply_done.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
                assert_eq!(
                    pushes.exclusion_list(),
                    vec![vec![(target.clone(), previous_exclusion_list.clone())]]
                );
                assert_eq!(pushes.watchlist(), Vec::<ItemsPush>::new());
                pause.release.notify_one();
            },
        );

        assert!(
            replace_res.errors.is_empty(),
            "errors: {:?}",
            replace_res.errors
        );
        assert!(
            apply_res.errors.is_empty(),
            "errors: {:?}",
            apply_res.errors
        );
        assert_json_eq!(
            apply_res.data.into_json().unwrap(),
            json!({ "applyNodeDraft": { "profile": { "customerId": NEXT.to_string() } } })
        );
        // The node ends with the new customer's lists.
        assert_eq!(
            pushes.exclusion_list(),
            vec![
                vec![(target.clone(), previous_exclusion_list)],
                vec![(target.clone(), next_exclusion_list)],
            ]
        );
        assert_eq!(
            pushes.watchlist(),
            vec![
                vec![(target.clone(), previous_watchlist)],
                vec![(target, next_watchlist)],
            ]
        );
        assert_eq!(schema.network_lists_lock_users(), 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn superseded_customer_change_sends_no_lists() {
        const FIRST: u32 = 4345;
        const SECOND: u32 = 4346;
        const THIRD: u32 = 4347;
        let (schema, pushes, pause) = paused_schema(PushKind::Internal).await;
        let entry = |name: &str, group| review_database::NetworkListEntry {
            id: 1,
            name: name.to_string(),
            group,
        };
        let second_exclusion_list = vec![entry("partner", group(&["198.51.100.1"], &[], &[]))];
        let second_watchlist = vec![entry("botnet", group(&[], &["172.16.0.0/12"], &[]))];
        let third_exclusion_list = vec![entry("partner", group(&["203.0.113.7"], &[], &[]))];
        let third_watchlist = vec![entry("botnet", group(&[], &["192.168.0.0/16"], &[]))];
        for (customer_id, exclusion_list, watchlist) in [
            (SECOND, &second_exclusion_list, &second_watchlist),
            (THIRD, &third_exclusion_list, &third_watchlist),
        ] {
            schema
                .store()
                .network_lists_map()
                .replace(customer_id, 1, exclusion_list.clone(), watchlist.clone())
                .unwrap();
        }
        let profile = |customer_id| review_database::NodeProfile {
            customer_id,
            description: "desc".to_string(),
            hostname: "host-a".to_string(),
        };
        let node = review_database::Node {
            host_address: None,
            id: u32::MAX,
            name: "node-a".to_string(),
            name_draft: Some("node-a".to_string()),
            profile: Some(profile(FIRST)),
            profile_draft: Some(profile(SECOND)),
            agents: vec![make_agent(
                "001.hog",
                review_database::AgentKind::SemiSupervised,
                Some("test = 'toml'"),
            )],
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        };
        schema.store().node_map().put(&node).expect("insert node");

        let agents = r#"agents: [{
            key: "001.hog",
            kind: SEMI_SUPERVISED,
            status: ENABLED,
            config: "test = 'toml'",
            draft: "test = 'toml'"
        }],
        externalServices: []"#;
        let apply = |from: u32, to: u32| {
            format!(
                r#"mutation {{
                    applyNodeDraft(
                        id: "0"
                        node: {{
                            name: "node-a",
                            nameDraft: "node-a",
                            profile: {{ customerId: "{from}", description: "desc", hostname: "host-a" }},
                            profileDraft: {{ customerId: "{to}", description: "desc", hostname: "host-a" }},
                            {agents}
                        }}
                    ) {{ profile {{ customerId }} }}
                }}"#
            )
        };
        let draft_third = format!(
            r#"mutation {{
                updateNodeDraft(
                    id: "0"
                    old: {{
                        name: "node-a",
                        nameDraft: "node-a",
                        profile: {{ customerId: "{SECOND}", description: "desc", hostname: "host-a" }},
                        profileDraft: {{ customerId: "{SECOND}", description: "desc", hostname: "host-a" }},
                        {agents}
                    }},
                    new: {{
                        nameDraft: "node-a",
                        profileDraft: {{ customerId: "{THIRD}", description: "desc", hostname: "host-a" }},
                        agents: [{{ key: "001.hog", kind: SEMI_SUPERVISED, status: ENABLED, draft: "test = 'toml'" }}],
                        externalServices: []
                    }}
                )
            }}"#
        );
        let target = vec!["001.hog.host-a".to_string()];
        let to_second = apply(FIRST, SECOND);

        let (first_res, ()) = tokio::join!(
            // Stores the move to the second customer and pauses in its
            // internal network push, before it takes the network lists lock.
            schema.execute_as_system_admin(&to_second),
            async {
                pause.entered.notified().await;
                // Moves the node on to the third customer meanwhile.
                let res = schema.execute_as_system_admin(&draft_third).await;
                assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
                let res = schema.execute_as_system_admin(&apply(SECOND, THIRD)).await;
                assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
                assert_eq!(
                    pushes.exclusion_list(),
                    vec![vec![(target.clone(), third_exclusion_list.clone())]]
                );
                assert_eq!(
                    pushes.watchlist(),
                    vec![vec![(target.clone(), third_watchlist.clone())]]
                );
                pause.release.notify_one();
            },
        );

        assert!(
            first_res.errors.is_empty(),
            "errors: {:?}",
            first_res.errors
        );
        // The superseded move sends no lists, so the node keeps the third
        // customer's.
        assert_eq!(pushes.internal().len(), 2);
        assert_eq!(
            pushes.exclusion_list(),
            vec![vec![(target.clone(), third_exclusion_list)]]
        );
        assert_eq!(pushes.watchlist(), vec![vec![(target, third_watchlist)]]);
        let (stored, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
        assert_eq!(stored.profile.map(|p| p.customer_id), Some(THIRD));
        assert_eq!(schema.network_lists_lock_users(), 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn successive_customer_changes_wait_for_lists_pushed_before_them() {
        const FIRST: u32 = 4348;
        const SECOND: u32 = 4349;
        const THIRD: u32 = 4350;
        let (schema, pushes, pause) = paused_schema(PushKind::ExclusionList).await;
        let entry = |name: &str, group| review_database::NetworkListEntry {
            id: 1,
            name: name.to_string(),
            group,
        };
        let second_exclusion_list = vec![entry("partner", group(&["198.51.100.1"], &[], &[]))];
        let second_watchlist = vec![entry("botnet", group(&[], &["172.16.0.0/12"], &[]))];
        let third_exclusion_list = vec![entry("partner", group(&["203.0.113.7"], &[], &[]))];
        let third_watchlist = vec![entry("botnet", group(&[], &["192.168.0.0/16"], &[]))];
        for (customer_id, exclusion_list, watchlist) in [
            (SECOND, &second_exclusion_list, &second_watchlist),
            (THIRD, &third_exclusion_list, &third_watchlist),
        ] {
            schema
                .store()
                .network_lists_map()
                .replace(customer_id, 1, exclusion_list.clone(), watchlist.clone())
                .unwrap();
        }
        let profile = |customer_id| review_database::NodeProfile {
            customer_id,
            description: "desc".to_string(),
            hostname: "host-a".to_string(),
        };
        let node = review_database::Node {
            host_address: None,
            id: u32::MAX,
            name: "node-a".to_string(),
            name_draft: Some("node-a".to_string()),
            profile: Some(profile(FIRST)),
            profile_draft: Some(profile(SECOND)),
            agents: vec![make_agent(
                "001.hog",
                review_database::AgentKind::SemiSupervised,
                Some("test = 'toml'"),
            )],
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        };
        schema.store().node_map().put(&node).expect("insert node");

        let replace_first = format!(
            r#"mutation {{ replaceNetworkLists(customerId: "{FIRST}", revision: "1",
                exclusionList: [{{ id: "1", name: "office", networkGroup: {{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }} }}],
                watchlist: [{{ id: "1", name: "scanner", networkGroup: {{ hosts: ["192.0.2.1"], networks: [], ranges: [] }} }}]) }}"#
        );
        let agents = r#"agents: [{
            key: "001.hog",
            kind: SEMI_SUPERVISED,
            status: ENABLED,
            config: "test = 'toml'",
            draft: "test = 'toml'"
        }],
        externalServices: []"#;
        let apply = |from: u32, to: u32| {
            format!(
                r#"mutation {{
                    applyNodeDraft(
                        id: "0"
                        node: {{
                            name: "node-a",
                            nameDraft: "node-a",
                            profile: {{ customerId: "{from}", description: "desc", hostname: "host-a" }},
                            profileDraft: {{ customerId: "{to}", description: "desc", hostname: "host-a" }},
                            {agents}
                        }}
                    ) {{ profile {{ customerId }} }}
                }}"#
            )
        };
        let draft_third = format!(
            r#"mutation {{
                updateNodeDraft(
                    id: "0"
                    old: {{
                        name: "node-a",
                        nameDraft: "node-a",
                        profile: {{ customerId: "{SECOND}", description: "desc", hostname: "host-a" }},
                        profileDraft: {{ customerId: "{SECOND}", description: "desc", hostname: "host-a" }},
                        {agents}
                    }},
                    new: {{
                        nameDraft: "node-a",
                        profileDraft: {{ customerId: "{THIRD}", description: "desc", hostname: "host-a" }},
                        agents: [{{ key: "001.hog", kind: SEMI_SUPERVISED, status: ENABLED, draft: "test = 'toml'" }}],
                        externalServices: []
                    }}
                )
            }}"#
        );
        let target = vec!["001.hog.host-a".to_string()];
        let first_exclusion_list = vec![entry("office", group(&[], &["10.0.0.0/8"], &[]))];
        let first_watchlist = vec![entry("scanner", group(&["192.0.2.1"], &[], &[]))];
        let to_second = apply(FIRST, SECOND);
        let to_third = apply(SECOND, THIRD);
        let moves_done = AtomicUsize::new(0);

        let (replace_res, (second_res, third_res), ()) = tokio::join!(
            // Captures the node as the first customer's and pauses in its
            // exclusion list push.
            schema.execute_as_system_admin(&replace_first),
            async {
                pause.entered.notified().await;
                tokio::join!(
                    async {
                        let res = schema.execute_as_system_admin(&to_second).await;
                        moves_done.fetch_add(1, Ordering::SeqCst);
                        res
                    },
                    async {
                        // Moves the node on to the third customer once the
                        // move to the second is stored and waits for the lock.
                        while schema.network_lists_lock_users() < 2
                            && moves_done.load(Ordering::SeqCst) == 0
                        {
                            tokio::task::yield_now().await;
                        }
                        let res = schema.execute_as_system_admin(&draft_third).await;
                        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
                        let res = schema.execute_as_system_admin(&to_third).await;
                        moves_done.fetch_add(1, Ordering::SeqCst);
                        res
                    },
                )
            },
            async {
                // Waits until both moves wait for the lock, or one of them has
                // finished without waiting for it.
                while schema.network_lists_lock_users() < 3
                    && moves_done.load(Ordering::SeqCst) == 0
                {
                    tokio::task::yield_now().await;
                }
                assert_eq!(
                    pushes.exclusion_list(),
                    vec![vec![(target.clone(), first_exclusion_list.clone())]]
                );
                assert_eq!(pushes.watchlist(), Vec::<ItemsPush>::new());
                pause.release.notify_one();
            },
        );

        for res in [replace_res, second_res, third_res] {
            assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        }
        // The first customer's lists arrive before the third customer's, and
        // the superseded move to the second customer sends none.
        assert_eq!(
            pushes.exclusion_list(),
            vec![
                vec![(target.clone(), first_exclusion_list)],
                vec![(target.clone(), third_exclusion_list)],
            ]
        );
        assert_eq!(
            pushes.watchlist(),
            vec![
                vec![(target.clone(), first_watchlist)],
                vec![(target, third_watchlist)],
            ]
        );
        let (stored, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
        assert_eq!(stored.profile.map(|p| p.customer_id), Some(THIRD));
        assert_eq!(schema.network_lists_lock_users(), 0);
    }

    #[tokio::test]
    async fn test_apply_node_draft_no_op_short_circuit() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "noop-node",
            7,
            "noop-host",
            vec![make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            )],
        );
        let (existing, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
        let creation_time = existing.creation_time;

        // Apply with input that exactly matches the current state — should short-circuit.
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNodeDraft(
                        id: "0"
                        node: {
                            name: "noop-node",
                            nameDraft: "noop-node",
                            profile: {
                                customerId: "7",
                                description: "Node for customer 7",
                                hostname: "noop-host"
                            },
                            profileDraft: {
                                customerId: "7",
                                description: "Node for customer 7",
                                hostname: "noop-host"
                            },
                            agents: [{
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: "detectors = []",
                                draft: "detectors = []"
                            }],
                            externalServices: []
                        }
                    ) {
                        id
                        name
                        profile { hostname customerId }
                        agents { key config draft }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyNodeDraft": {
                    "id": "0",
                    "name": "noop-node",
                    "profile": { "hostname": "noop-host", "customerId": "7" },
                    "agents": [{
                        "key": "unsupervised",
                        "config": "test = 'toml'",
                        "draft": "test = 'toml'",
                    }],
                }
            })
        );

        // creation_time remains unchanged, demonstrating that the no-op path returned the DB Node
        // (a reconstruction from `NodeInput` would not preserve `creation_time`).
        let (after, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
        assert_eq!(after.creation_time, creation_time);
    }

    #[tokio::test]
    async fn test_apply_agent_config_null_keys_mixed_states() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![
                test_agent_lookup_key("unsupervised", "mixed"),
                test_agent_lookup_key("sensor", "mixed"),
                test_agent_lookup_key("hog", "mixed"),
            ],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "mixed-node",
            0,
            "mixed",
            vec![
                make_agent(
                    "unsupervised",
                    review_database::AgentKind::Unsupervised,
                    Some("test = 'toml'"),
                ),
                make_agent("sensor", review_database::AgentKind::Sensor, Some("")),
                make_agent("hog", review_database::AgentKind::SemiSupervised, None),
            ],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey succeeded error }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [
                        { "agentKey": "unsupervised", "succeeded": true, "error": null }
                    ],
                    "skipped": [
                        { "agentKey": "sensor", "reason": "DIRECT_SETUP" },
                        { "agentKey": "hog", "reason": "NOT_CONFIGURED" }
                    ]
                }
            })
        );
    }

    #[tokio::test]
    async fn test_apply_agent_config_explicit_subset() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![
                test_agent_lookup_key("unsupervised", "subset"),
                test_agent_lookup_key("sensor", "subset"),
            ],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "subset-node",
            0,
            "subset",
            vec![
                make_agent(
                    "unsupervised",
                    review_database::AgentKind::Unsupervised,
                    Some("test = 'toml'"),
                ),
                make_agent(
                    "sensor",
                    review_database::AgentKind::Sensor,
                    Some("test = 'toml'"),
                ),
            ],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["sensor"]) {
                        attempts { agentKey succeeded }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [{ "agentKey": "sensor", "succeeded": true }],
                    "skipped": []
                }
            })
        );
    }

    #[tokio::test]
    async fn test_apply_agent_config_empty_array() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![test_agent_lookup_key("unsupervised", "empty")],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "empty-node",
            0,
            "empty",
            vec![make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            )],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: []) {
                        attempts { agentKey succeeded }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [],
                    "skipped": []
                }
            })
        );
    }

    #[tokio::test]
    async fn test_apply_agent_config_duplicate_keys() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![test_agent_lookup_key("unsupervised", "dup")],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "dup-node",
            0,
            "dup",
            vec![make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            )],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["unsupervised", "unsupervised"]) {
                        attempts { agentKey }
                        skipped { agentKey }
                    }
                }"#,
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert!(
            res.errors[0].message.contains("Duplicate agent key"),
            "unexpected error: {}",
            res.errors[0].message
        );
    }

    #[tokio::test]
    async fn test_apply_agent_config_unknown_key_rejected() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![test_agent_lookup_key("unsupervised", "unk")],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "unk-node",
            0,
            "unk",
            vec![make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            )],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["nope"]) {
                        attempts { agentKey }
                        skipped { agentKey }
                    }
                }"#,
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert!(
            res.errors[0].message.contains("does not belong to node"),
            "unexpected error: {}",
            res.errors[0].message
        );
    }

    #[tokio::test]
    async fn test_apply_agent_config_ordering() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![
                test_agent_lookup_key("unsupervised", "order"),
                test_agent_lookup_key("sensor", "order"),
                test_agent_lookup_key("hog", "order"),
            ],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        // DB order is unsupervised, sensor, hog.
        let id = put_node_with_agents(
            &store,
            "order-node",
            0,
            "order",
            vec![
                make_agent(
                    "unsupervised",
                    review_database::AgentKind::Unsupervised,
                    Some("test = 'toml'"),
                ),
                make_agent("sensor", review_database::AgentKind::Sensor, Some("")),
                make_agent(
                    "hog",
                    review_database::AgentKind::SemiSupervised,
                    Some("test = 'toml'"),
                ),
            ],
        );
        assert_eq!(id, 0);

        // With agentKeys absent, ordering follows DB agent order — across `attempts` and `skipped`
        // the agent set is covered exactly once. `attempts` in DB-order: unsupervised, hog;
        // `skipped` in DB-order: sensor.
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [
                        { "agentKey": "unsupervised" },
                        { "agentKey": "hog" }
                    ],
                    "skipped": [
                        { "agentKey": "sensor", "reason": "DIRECT_SETUP" }
                    ]
                }
            })
        );

        // With agentKeys provided, ordering follows the supplied order.
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["hog", "sensor", "unsupervised"]) {
                        attempts { agentKey }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [
                        { "agentKey": "hog" },
                        { "agentKey": "unsupervised" }
                    ],
                    "skipped": [
                        { "agentKey": "sensor", "reason": "DIRECT_SETUP" }
                    ]
                }
            })
        );
    }

    #[tokio::test]
    async fn test_apply_agent_config_missing_hostname_errors() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let node = review_database::Node {
            host_address: None,
            id: u32::MAX,
            name: "no-host".to_string(),
            name_draft: Some("no-host".to_string()),
            profile: None,
            profile_draft: Some(review_database::NodeProfile {
                customer_id: 0,
                description: String::new(),
                hostname: "x".to_string(),
            }),
            agents: vec![make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            )],
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        };
        let id = store.node_map().put(&node).expect("insert node");
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey }
                        skipped { agentKey }
                    }
                }"#,
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert!(
            res.errors[0].message.contains("hostname"),
            "unexpected error: {}",
            res.errors[0].message
        );
    }

    #[tokio::test]
    async fn test_apply_agent_config_mixed_outcomes() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            // Only the unsupervised lookup key succeeds; the sensor lookup key will fail.
            available_agents: vec![test_agent_lookup_key("unsupervised", "mixfail")],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "mixfail-node",
            0,
            "mixfail",
            vec![
                make_agent(
                    "unsupervised",
                    review_database::AgentKind::Unsupervised,
                    Some("test = 'toml'"),
                ),
                make_agent(
                    "sensor",
                    review_database::AgentKind::Sensor,
                    Some("test = 'toml'"),
                ),
            ],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey succeeded }
                        skipped { agentKey }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        let data = res.data.into_json().unwrap();
        let attempts = data["applyAgentConfig"]["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0]["agentKey"], "unsupervised");
        assert_eq!(attempts[0]["succeeded"], true);
        assert_eq!(attempts[1]["agentKey"], "sensor");
        assert_eq!(attempts[1]["succeeded"], false);
    }

    #[tokio::test]
    async fn test_apply_agent_config_multi_instance_lookup_keys() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![
                test_agent_lookup_key("001.hog", "multi-instance"),
                test_agent_lookup_key("002.hog", "multi-instance"),
            ],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let store = schema.store();
        let id = put_node_with_agents(
            &store,
            "multi-instance-node",
            0,
            "multi-instance",
            vec![
                make_agent(
                    "001.hog",
                    review_database::AgentKind::SemiSupervised,
                    Some("test = 'toml'"),
                ),
                make_agent(
                    "002.hog",
                    review_database::AgentKind::SemiSupervised,
                    Some("test = 'toml'"),
                ),
            ],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey succeeded error }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );

        let data = res.data.into_json().unwrap();
        let attempts = data["applyAgentConfig"]["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0]["agentKey"], "001.hog");
        assert_eq!(attempts[0]["succeeded"], true);
        assert_eq!(attempts[1]["agentKey"], "002.hog");
        assert_eq!(attempts[1]["succeeded"], true);
        assert!(attempts[1]["error"].is_null());
        assert_eq!(
            data["applyAgentConfig"]["skipped"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn apply_node_draft_customer_scoping_forbidden() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id = put_node_with_agents(&schema.store(), "scoped-node", 2, "host-customer-2", vec![]);
        assert_eq!(id, 0);

        let res = schema
            .execute_as_scoped_user(
                r#"mutation {
                    applyNodeDraft(
                        id: "0"
                        node: {
                            name: "scoped-node",
                            nameDraft: "scoped-node",
                            profile: {
                                customerId: "2",
                                description: "Node for customer 2",
                                hostname: "host-customer-2"
                            },
                            profileDraft: {
                                customerId: "2",
                                description: "Node for customer 2",
                                hostname: "host-customer-2"
                            },
                            agents: [],
                            externalServices: []
                        }
                    ) { id }
                }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Forbidden");
    }

    #[tokio::test]
    async fn apply_agent_config_customer_scoping_forbidden() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id = put_node_with_agents(&schema.store(), "scoped-node", 2, "host-customer-2", vec![]);
        assert_eq!(id, 0);

        let res = schema
            .execute_as_scoped_user(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey }
                        skipped { agentKey }
                    }
                }"#,
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Forbidden");
    }

    #[tokio::test]
    async fn apply_node_draft_customer_scoping_admin_allowed() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "apply_target",
                        customerId: 2,
                        description: "Target node",
                        hostname: "host-customer-2",
                        agents: [],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyNodeDraft(
                        id: "0"
                        node: {
                            name: "apply_target",
                            nameDraft: "apply_target",
                            profile: null,
                            profileDraft: {
                                customerId: 2,
                                description: "Target node",
                                hostname: "host-customer-2",
                            },
                            agents: [],
                            externalServices: []
                        }
                    ) { id }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
    }

    /// An `AgentManager` that records every `update_config` key, and fails the keys in `failing`
    /// the way `REview` reports a Giganto apply failure. `capabilities` is the set the host
    /// advertises, and `None` is a host whose set cannot be read.
    struct RecordingAgentManager {
        calls: Arc<Mutex<Vec<String>>>,
        failing: Vec<String>,
        capabilities: Option<std::collections::BTreeSet<String>>,
    }

    impl RecordingAgentManager {
        fn boxed(failing: Vec<String>) -> (SharedAgentManager, Arc<Mutex<Vec<String>>>) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let manager = Self {
                calls: Arc::clone(&calls),
                failing,
                capabilities: None,
            };
            (Arc::new(manager), calls)
        }

        fn advertising(tags: &[&str]) -> (SharedAgentManager, Arc<Mutex<Vec<String>>>) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let manager = Self {
                calls: Arc::clone(&calls),
                failing: vec![],
                capabilities: Some(tags.iter().map(ToString::to_string).collect()),
            };
            (Arc::new(manager), calls)
        }
    }

    #[async_trait]
    impl AgentManager for RecordingAgentManager {
        async fn request_customer_data_deletion(
            &self,
            _targets: &[crate::customer_data_deletion::CustomerDataDeletionTarget],
        ) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }

        async fn send_agent_specific_internal_networks(
            &self,
            _networks: &[NetworksTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }

        async fn send_agent_specific_exclusion_list(
            &self,
            _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }

        async fn send_agent_specific_watchlist(
            &self,
            _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }

        async fn online_apps_by_host_id(
            &self,
        ) -> Result<HashMap<String, Vec<(String, String)>>, anyhow::Error> {
            Ok(HashMap::new())
        }

        async fn time_series_generation_policies_changed(&self, _generators: &[ModelInstance]) {}

        async fn capabilities(
            &self,
            hostname: &str,
        ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
            match &self.capabilities {
                Some(capabilities) => Ok(capabilities.clone()),
                None => anyhow::bail!("{hostname} is unreachable"),
            }
        }

        async fn get_resource_usage(
            &self,
            hostname: &str,
        ) -> Result<review_protocol::types::ResourceUsage, anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn halt(&self, _hostname: &str) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }

        async fn ping(&self, hostname: &str) -> Result<Duration, anyhow::Error> {
            anyhow::bail!("{hostname} is unreachable")
        }

        async fn reboot(&self, _hostname: &str) -> Result<(), anyhow::Error> {
            anyhow::bail!("not expected to be called")
        }

        async fn update_config(&self, agent_lookup_key: &str) -> Result<(), anyhow::Error> {
            self.calls
                .lock()
                .expect("no test thread panics while holding the lock")
                .push(agent_lookup_key.to_string());
            if self.failing.iter().any(|key| key == agent_lookup_key) {
                Err(anyhow::anyhow!("listener mismatch").context(format!(
                    "cannot apply the stored configuration to {agent_lookup_key}"
                )))
            } else {
                Ok(())
            }
        }
    }

    const GIGANTO_HOST: &str = "node1.example.com";

    /// Stores the node of `apply_agent_config_includes_giganto_services`: agent `001.hog` with a
    /// config, and Giganto services `001.giganto` (non-empty draft) and `002.giganto` (empty
    /// draft).
    fn put_giganto_node(store: &review_database::Store) -> u32 {
        put_node_with_services(
            store,
            "giganto-node",
            0,
            GIGANTO_HOST,
            vec![make_agent(
                "001.hog",
                review_database::AgentKind::SemiSupervised,
                Some("test = 'toml'"),
            )],
            vec![
                make_external_service(
                    "001.giganto",
                    review_database::ExternalServiceKind::DataStore,
                    Some("retention = \"30d\""),
                ),
                make_external_service(
                    "002.giganto",
                    review_database::ExternalServiceKind::DataStore,
                    Some(""),
                ),
            ],
        )
    }

    fn recorded(calls: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        calls
            .lock()
            .expect("no test thread panics while holding the lock")
            .clone()
    }

    /// Stores a node of a configured Sensor and of an agent with neither a config nor a draft,
    /// which an apply that computed `disables` would remove.
    fn put_switch_node(store: &review_database::Store) -> u32 {
        let mut sensor = make_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            Some("a = 1"),
        );
        sensor.run_as_root_draft = Some(true);
        sensor.privilege_profile = Some("replay".to_string());
        put_node(
            store,
            "switch-node",
            Some(GIGANTO_HOST),
            vec![
                sensor,
                make_agent("hog", review_database::AgentKind::SemiSupervised, None),
            ],
            vec![],
        )
    }

    fn apply_mutation(mutation: &str, id: u32, node: &review_database::Node) -> String {
        let selection = if mutation == "applyNodeDraft" {
            " { id }"
        } else {
            ""
        };
        format!(
            "mutation {{ {mutation}(id: \"{id}\", node: {}){selection} }}",
            node_input(node)
        )
    }

    #[tokio::test]
    async fn switch_only_apply_stores_the_switch_and_notifies_no_agent() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_switch_node(&schema.store());
        let before = stored_node(&schema.store(), id);

        let res = schema
            .execute_as_system_admin(&apply_mutation("applyNodeDraft", id, &before))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);

        let after = stored_node(&schema.store(), id);
        assert_eq!(after.agents.len(), 2, "applyNodeDraft removed an agent");
        let sensor = after.agents.first().unwrap();
        assert!(sensor.run_as_root);
        assert_eq!(sensor.run_as_root_draft, None);
        assert_eq!(sensor.privilege_profile.as_deref(), Some("replay"));
        assert_eq!(sensor.config, before.agents[0].config);
        assert!(recorded(&calls).is_empty(), "applyNodeDraft notified");
    }

    #[tokio::test]
    async fn apply_node_refuses_a_switch_change_that_changes_the_profile() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_switch_node(&schema.store());
        let before = stored_node(&schema.store(), id);

        let res = schema
            .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
            .await;

        let message = only_error(&res);
        for expected in [
            "001.piglet",
            "replay",
            "root",
            "applyNodeDraft",
            "applyAgentConfig",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert_eq!(stored_node(&schema.store(), id), before);
        assert!(recorded(&calls).is_empty(), "applyNode notified an agent");
    }

    #[tokio::test]
    async fn apply_with_a_stale_switch_is_refused_as_a_store_mismatch() {
        for mutation in ["applyNodeDraft", "applyNode"] {
            for (run_as_root, run_as_root_draft) in [(false, Some(true)), (true, Some(false))] {
                let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
                let schema = TestSchema::new_with_params(agent_manager, None).await;
                let id = put_node(
                    &schema.store(),
                    "switch-node",
                    Some(GIGANTO_HOST),
                    vec![make_agent(
                        "001.piglet",
                        review_database::AgentKind::Sensor,
                        Some("a = 1"),
                    )],
                    vec![],
                );
                let stored = stored_node(&schema.store(), id);

                let mut stale = stored.clone();
                stale.agents[0].run_as_root = run_as_root;
                stale.agents[0].run_as_root_draft = run_as_root_draft;
                let res = schema
                    .execute_as_system_admin(&apply_mutation(mutation, id, &stale))
                    .await;

                assert_eq!(only_error(&res), "old value mismatch", "{mutation}");
                assert_eq!(stored_node(&schema.store(), id), stored, "{mutation}");
                assert!(recorded(&calls).is_empty(), "{mutation} notified an agent");
            }
        }
    }

    #[tokio::test]
    async fn apply_with_a_stale_snapshot_that_changes_no_agent_is_not_refused() {
        let schema = TestSchema::new().await;
        let id = put_node(
            &schema.store(),
            "switch-node",
            Some(GIGANTO_HOST),
            vec![make_agent(
                "001.piglet",
                review_database::AgentKind::Sensor,
                Some("a = 1"),
            )],
            vec![],
        );
        let stored = stored_node(&schema.store(), id);

        let mut stale = stored.clone();
        stale.agents[0].run_as_root = true;
        let res = schema
            .execute_as_system_admin(&apply_mutation("applyNodeDraft", id, &stale))
            .await;

        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(stored_node(&schema.store(), id), stored);
    }

    #[tokio::test]
    async fn a_no_op_switch_draft_is_applied_and_cleared() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let mut sensor = make_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            Some("a = 1"),
        );
        sensor.run_as_root_draft = Some(false);
        let id = put_node(
            &schema.store(),
            "switch-node",
            Some(GIGANTO_HOST),
            vec![sensor],
            vec![],
        );
        let before = stored_node(&schema.store(), id);

        let res = schema
            .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
            .await;

        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let after = stored_node(&schema.store(), id);
        assert!(!after.agents[0].run_as_root);
        assert_eq!(after.agents[0].run_as_root_draft, None);
        assert_eq!(recorded(&calls), Vec::<String>::new());
    }

    #[tokio::test]
    async fn an_installed_sensor_never_configured_applies_a_switch_draft() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let mut sensor = installed_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            None,
            Some(1),
        );
        sensor.draft = Some(String::new().try_into().expect("valid toml"));
        sensor.run_as_root_draft = Some(true);
        let id = put_node(
            &schema.store(),
            "switch-node",
            Some(GIGANTO_HOST),
            vec![sensor],
            vec![],
        );
        let before = stored_node(&schema.store(), id);

        let res = schema
            .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
            .await;

        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let after = stored_node(&schema.store(), id);
        assert!(after.agents[0].run_as_root);
        assert_eq!(after.agents[0].run_as_root_draft, None);
        assert_eq!(after.agents[0].instance, Some(1));
        assert_eq!(recorded(&calls), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_switch_change_beside_a_config_change_notifies_only_the_changed_config() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let mut sensor = make_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            Some("a = 1"),
        );
        sensor.draft = Some("a = 2".to_string().try_into().expect("valid toml"));
        sensor.run_as_root_draft = Some(true);
        let mut other = make_agent(
            "002.piglet",
            review_database::AgentKind::Sensor,
            Some("b = 1"),
        );
        other.run_as_root_draft = Some(true);
        let id = put_node(
            &schema.store(),
            "switch-node",
            Some(GIGANTO_HOST),
            vec![sensor, other],
            vec![],
        );
        let before = stored_node(&schema.store(), id);

        let res = schema
            .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
            .await;

        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let after = stored_node(&schema.store(), id);
        assert!(after.agents.iter().all(|agent| agent.run_as_root));
        assert_eq!(
            recorded(&calls),
            vec![test_agent_lookup_key("001.piglet", GIGANTO_HOST)]
        );
    }

    #[tokio::test]
    async fn apply_agent_config_includes_giganto_services() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_giganto_node(&schema.store());
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: null) {
                        attempts { agentKey succeeded error }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(
            recorded(&calls),
            vec![
                test_agent_lookup_key("001.hog", GIGANTO_HOST),
                test_agent_lookup_key("001.giganto", GIGANTO_HOST),
                test_agent_lookup_key("002.giganto", GIGANTO_HOST),
            ]
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [
                        { "agentKey": "001.hog", "succeeded": true, "error": null },
                        { "agentKey": "001.giganto", "succeeded": true, "error": null },
                        { "agentKey": "002.giganto", "succeeded": true, "error": null }
                    ],
                    "skipped": []
                }
            })
        );
    }

    #[tokio::test]
    async fn apply_agent_config_skips_giganto_without_draft() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_node_with_services(
            &schema.store(),
            "giganto-node",
            0,
            GIGANTO_HOST,
            vec![],
            vec![make_external_service(
                "001.giganto",
                review_database::ExternalServiceKind::DataStore,
                None,
            )],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey succeeded error }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(recorded(&calls).len(), 0);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [],
                    "skipped": [
                        { "agentKey": "001.giganto", "reason": "NOT_CONFIGURED" }
                    ]
                }
            })
        );
    }

    #[tokio::test]
    async fn apply_agent_config_ignores_ti_container() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_node_with_services(
            &schema.store(),
            "ti-node",
            0,
            GIGANTO_HOST,
            vec![],
            vec![make_external_service(
                "tivan",
                review_database::ExternalServiceKind::TiContainer,
                Some("test = 'toml'"),
            )],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey succeeded error }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(recorded(&calls).len(), 0);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({ "applyAgentConfig": { "attempts": [], "skipped": [] } })
        );

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["tivan"]) {
                        attempts { agentKey }
                        skipped { agentKey }
                    }
                }"#,
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(
            res.errors[0].message,
            "Agent key tivan does not belong to node 0"
        );
        assert_eq!(recorded(&calls).len(), 0);
    }

    #[tokio::test]
    async fn apply_agent_config_explicit_giganto_key() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_giganto_node(&schema.store());
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["002.giganto"]) {
                        attempts { agentKey succeeded error }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(
            recorded(&calls),
            vec![test_agent_lookup_key("002.giganto", GIGANTO_HOST)]
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [
                        { "agentKey": "002.giganto", "succeeded": true, "error": null }
                    ],
                    "skipped": []
                }
            })
        );
    }

    #[tokio::test]
    async fn apply_agent_config_explicit_keys_keep_caller_order_across_kinds() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_giganto_node(&schema.store());
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["002.giganto", "001.hog"]) {
                        attempts { agentKey }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(
            recorded(&calls),
            vec![
                test_agent_lookup_key("002.giganto", GIGANTO_HOST),
                test_agent_lookup_key("001.hog", GIGANTO_HOST),
            ]
        );

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["001.giganto", "001.giganto"]) {
                        attempts { agentKey }
                    }
                }"#,
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Duplicate agent key: 001.giganto");
        assert_eq!(recorded(&calls).len(), 2);
    }

    #[tokio::test]
    async fn apply_agent_config_reports_the_giganto_cause_chain() {
        let failing_key = test_agent_lookup_key("001.giganto", GIGANTO_HOST);
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![failing_key.clone()]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_giganto_node(&schema.store());
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0") {
                        attempts { agentKey succeeded error }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(recorded(&calls).len(), 3);
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [
                        { "agentKey": "001.hog", "succeeded": true, "error": null },
                        {
                            "agentKey": "001.giganto",
                            "succeeded": false,
                            "error": format!(
                                "cannot apply the stored configuration to {failing_key}: \
                                 listener mismatch"
                            ),
                        },
                        { "agentKey": "002.giganto", "succeeded": true, "error": null }
                    ],
                    "skipped": []
                }
            })
        );
    }

    #[tokio::test]
    async fn apply_agent_config_lookup_key_per_build() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_giganto_node(&schema.store());
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["001.giganto"]) {
                        attempts { agentKey succeeded }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(recorded(&calls), vec!["001.giganto.node1.example.com"]);
    }

    #[tokio::test]
    async fn apply_agent_config_explicit_key_resolves_to_the_first_entry() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_node_with_services(
            &schema.store(),
            "shared-key-node",
            0,
            GIGANTO_HOST,
            vec![make_agent(
                "shared",
                review_database::AgentKind::SemiSupervised,
                Some("test = 'toml'"),
            )],
            vec![make_external_service(
                "shared",
                review_database::ExternalServiceKind::DataStore,
                None,
            )],
        );
        assert_eq!(id, 0);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    applyAgentConfig(nodeId: "0", agentKeys: ["shared"]) {
                        attempts { agentKey succeeded error }
                        skipped { agentKey reason }
                    }
                }"#,
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );
        assert_eq!(
            recorded(&calls),
            vec![test_agent_lookup_key("shared", GIGANTO_HOST)]
        );
        assert_json_eq!(
            res.data.into_json().unwrap(),
            json!({
                "applyAgentConfig": {
                    "attempts": [
                        { "agentKey": "shared", "succeeded": true, "error": null }
                    ],
                    "skipped": []
                }
            })
        );
    }

    const INSTALLED_HOST: &str = "host1.example.com";

    /// Stores a node holding numbered agent `001.piglet` and numbered Giganto
    /// service `002.giganto`, next to unnumbered agent `hog` and unnumbered
    /// Giganto service `giganto`.
    fn put_installed_node(store: &review_database::Store, hostname: Option<&str>) -> u32 {
        put_node(
            store,
            "installed",
            hostname,
            vec![
                installed_agent(
                    "001.piglet",
                    review_database::AgentKind::Sensor,
                    Some("a = 1"),
                    Some(1),
                ),
                installed_agent(
                    "hog",
                    review_database::AgentKind::SemiSupervised,
                    Some("b = 1"),
                    None,
                ),
            ],
            vec![
                installed_service(
                    "002.giganto",
                    review_database::ExternalServiceKind::DataStore,
                    Some(""),
                    Some(2),
                ),
                installed_service(
                    "giganto",
                    review_database::ExternalServiceKind::DataStore,
                    Some("c = 1"),
                    None,
                ),
            ],
        )
    }

    fn toml(value: &str) -> review_database::AgentConfig {
        value.to_string().try_into().expect("valid toml")
    }

    fn profile(hostname: &str) -> review_database::NodeProfile {
        review_database::NodeProfile {
            customer_id: 0,
            description: "description".to_string(),
            hostname: hostname.to_string(),
        }
    }

    async fn apply(
        schema: &TestSchema,
        mutation: &str,
        id: u32,
        node: &review_database::Node,
    ) -> async_graphql::Response {
        let selection = if mutation == "applyNodeDraft" {
            " { id }"
        } else {
            ""
        };
        schema
            .execute_as_system_admin(&format!(
                "mutation {{ {mutation}(id: \"{id}\", node: {}){selection} }}",
                node_input(node)
            ))
            .await
    }

    fn only_error(res: &async_graphql::Response) -> &str {
        assert_eq!(res.errors.len(), 1, "expected one error: {:?}", res.errors);
        &res.errors[0].message
    }

    /// Edits the stored node's drafts through `updateNodeDraft`, as the node
    /// dialog does before an apply, and returns the node it stored.
    async fn stage(
        schema: &TestSchema,
        id: u32,
        edit: impl FnOnce(&mut review_database::Node),
    ) -> review_database::Node {
        let stored = stored_node(&schema.store(), id);
        let mut draft = stored.clone();
        edit(&mut draft);
        let res = schema
            .execute_as_system_admin(&format!(
                "mutation {{ updateNodeDraft(id: \"{id}\", old: {}, new: {}) }}",
                node_input(&stored),
                node_draft_input(&draft, true, true)
            ))
            .await;
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        stored_node(&schema.store(), id)
    }

    #[tokio::test]
    async fn apply_node_draft_refuses_dropping_a_numbered_agent() {
        let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));

        let node = stage(&schema, id, |n| {
            n.agents[0].draft = None;
            n.agents[1].draft = Some(toml("b = 2"));
        })
        .await;
        let res = apply(&schema, "applyNodeDraft", id, &node).await;
        let err = only_error(&res);
        assert!(
            err.contains("delete installed instance rows 001.piglet"),
            "{err}"
        );
        assert!(err.contains("removeService"), "{err}");
        let after = stored_node(&schema.store(), id);
        assert_eq!(after, node);
        assert_eq!(after.agents[0].instance, Some(1));
    }

    #[tokio::test]
    async fn apply_node_draft_refuses_dropping_a_numbered_external_service() {
        let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));

        let node = stage(&schema, id, |n| {
            n.external_services[0].draft = None;
        })
        .await;
        let res = apply(&schema, "applyNodeDraft", id, &node).await;
        let err = only_error(&res);
        assert!(
            err.contains("delete installed instance rows 002.giganto"),
            "{err}"
        );
        let after = stored_node(&schema.store(), id);
        assert_eq!(after, node);
        assert_eq!(after.external_services[0].instance, Some(2));
    }

    #[tokio::test]
    async fn apply_node_refuses_dropping_a_numbered_agent_and_notifies_nothing() {
        let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));

        let node = stage(&schema, id, |n| {
            n.agents[0].draft = None;
            n.agents[1].draft = Some(toml("b = 2"));
        })
        .await;
        let res = apply(&schema, "applyNode", id, &node).await;
        let err = only_error(&res);
        assert!(
            err.contains("delete installed instance rows 001.piglet"),
            "{err}"
        );
        assert!(recorded(&calls).is_empty(), "{:?}", recorded(&calls));
        assert_eq!(stored_node(&schema.store(), id), node);

        // With the numbered agent's draft restored the same apply goes
        // through and notifies the agent whose draft changed.
        let node = stage(&schema, id, |n| {
            n.agents[0].draft = Some(toml("a = 1"));
        })
        .await;
        let res = apply(&schema, "applyNode", id, &node).await;
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(
            recorded(&calls),
            vec![test_agent_lookup_key("hog", INSTALLED_HOST)]
        );
    }

    #[tokio::test]
    async fn apply_node_draft_refuses_changing_a_numbered_nodes_hostname() {
        let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));

        for profile_draft in [Some(profile("host2.example.com")), None] {
            let node = stage(&schema, id, |n| n.profile_draft = profile_draft).await;
            let res = apply(&schema, "applyNodeDraft", id, &node).await;
            let err = only_error(&res);
            assert!(
                err.contains(
                    "change the active hostname of the node, which holds installed instance \
                     rows 001.piglet, 002.giganto"
                ),
                "{err}"
            );
            assert!(err.contains("removeService"), "{err}");
            assert_eq!(stored_node(&schema.store(), id), node);
        }

        // Other profile fields stay editable.
        let mut described = profile(INSTALLED_HOST);
        described.description = "moved rack".to_string();
        let node = stage(&schema, id, |n| n.profile_draft = Some(described.clone())).await;
        let res = apply(&schema, "applyNodeDraft", id, &node).await;
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        assert_eq!(stored_node(&schema.store(), id).profile, Some(described));
    }

    #[tokio::test]
    async fn apply_node_draft_on_numbered_node_without_hostname_reports_inconsistent_state() {
        let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_installed_node(&schema.store(), None);
        let stored = stored_node(&schema.store(), id);

        let set_hostname = |n: &mut review_database::Node| {
            n.profile_draft = Some(profile(INSTALLED_HOST));
        };
        let drop_service = |n: &mut review_database::Node| {
            n.profile_draft = None;
            n.external_services[0].draft = None;
        };
        let edits: [&dyn Fn(&mut review_database::Node); 2] = [&set_hostname, &drop_service];
        for edit in edits {
            let node = stage(&schema, id, edit).await;
            let res = apply(&schema, "applyNodeDraft", id, &node).await;
            let err = only_error(&res);
            assert!(
                err.contains("001.piglet (instance 1), 002.giganto (instance 2)"),
                "{err}"
            );
            assert!(err.contains("has no active hostname"), "{err}");
            assert!(err.contains("operator must investigate"), "{err}");
            assert!(!err.contains("removeService"), "{err}");
            let after = stored_node(&schema.store(), id);
            assert_eq!(after, node);
            assert_eq!(after.profile, stored.profile);
        }
    }

    #[tokio::test]
    async fn apply_node_draft_rehosts_and_drops_unnumbered_rows() {
        let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_node(
            &schema.store(),
            "plain",
            Some(INSTALLED_HOST),
            vec![
                installed_agent(
                    "hog",
                    review_database::AgentKind::SemiSupervised,
                    Some("b = 1"),
                    None,
                ),
                installed_agent(
                    "piglet",
                    review_database::AgentKind::Sensor,
                    Some("a = 1"),
                    None,
                ),
            ],
            vec![installed_service(
                "giganto",
                review_database::ExternalServiceKind::DataStore,
                Some("c = 1"),
                None,
            )],
        );

        let node = stage(&schema, id, |n| {
            n.profile_draft = Some(profile("host2.example.com"));
            n.agents[0].draft = None;
            n.agents[1].draft = Some(toml("a = 2"));
            n.external_services[0].draft = None;
        })
        .await;
        let res = apply(&schema, "applyNodeDraft", id, &node).await;
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);

        let after = stored_node(&schema.store(), id);
        assert_eq!(after.profile, Some(profile("host2.example.com")));
        assert_eq!(
            after
                .agents
                .iter()
                .map(|a| a.key.as_str())
                .collect::<Vec<_>>(),
            vec!["piglet"]
        );
        assert_eq!(after.external_services.len(), 0);
    }

    #[tokio::test]
    async fn apply_node_draft_keeps_numbered_rows_while_dropping_unnumbered_ones() {
        let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));
        let stored = stored_node(&schema.store(), id);

        let node = stage(&schema, id, |n| {
            n.agents[0].draft = Some(toml("a = 2"));
            n.agents[1].draft = None;
            n.external_services[1].draft = None;
        })
        .await;
        let res = apply(&schema, "applyNodeDraft", id, &node).await;
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);

        let after = stored_node(&schema.store(), id);
        assert_eq!(after.agents.len(), 1);
        let agent = &after.agents[0];
        assert_eq!(agent.key, "001.piglet");
        assert_eq!(agent.config.as_ref().map(AsRef::as_ref), Some("a = 2"));
        assert_eq!(agent.instance, stored.agents[0].instance);
        assert_eq!(agent.installed_version, stored.agents[0].installed_version);
        assert_eq!(agent.installed_commit, stored.agents[0].installed_commit);
        assert_eq!(agent.lifecycle, stored.agents[0].lifecycle);
        assert_eq!(
            after
                .external_services
                .iter()
                .map(|s| (s.key.as_str(), s.instance))
                .collect::<Vec<_>>(),
            vec![("002.giganto", Some(2))]
        );
    }

    #[tokio::test]
    async fn apply_node_draft_keeps_a_numbered_agent_without_draft_when_no_agent_changed() {
        let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_node(
            &schema.store(),
            "unconfigured",
            Some(INSTALLED_HOST),
            vec![installed_agent(
                "001.piglet",
                review_database::AgentKind::Sensor,
                None,
                Some(1),
            )],
            vec![],
        );
        let stored = stored_node(&schema.store(), id);

        let node = stage(&schema, id, |n| {
            n.name_draft = Some("renamed".to_string());
        })
        .await;
        let res = apply(&schema, "applyNodeDraft", id, &node).await;
        assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
        let after = stored_node(&schema.store(), id);
        assert_eq!(after.name, "renamed");
        assert_eq!(after.agents, stored.agents);
    }

    /// Tests of how `applyAgentConfig` and `applyNode` treat a Sensor's privilege profile.
    mod privilege_profile {
        use std::collections::VecDeque;

        use review_database::{BuildSelector, ListenerBinding};
        use review_protocol::types::{
            capability::ROLLBACK_SUPERVISOR,
            node::{BootstrapMaterial, DeliveryMode, FailurePolicy, PackageState},
        };

        use super::*;
        use crate::{
            backend::{
                BindAddrInput, BuildId, ConfigTemplateCatalog, DeployError, DeployOutcome,
                OperationId, PackageDeployer, ServableBuild,
            },
            graphql::customer_deletion_guard::test_support::put_running_job,
        };

        const HOST: &str = "sensor.example.com";
        const PCAP_CONFIG: &str = r#"dpdk_args = "--vdev=net_pcap0,rx_pcap=../input.pcap""#;
        const AF_PACKET_CONFIG: &str = r#"dpdk_args = "--vdev=net_af_packet0,iface=eth1""#;
        const UNCLASSIFIABLE_CONFIG: &str = r#"dpdk_args = "--vdev=net_null0""#;

        type Answer = Box<dyn FnOnce() -> Result<(DeployOutcome, OperationId), DeployError> + Send>;
        type ReapplyCall = (String, String, Option<u32>, String);

        fn operation_id() -> OperationId {
            OperationId::new("operation".to_string())
        }

        fn answering(outcome: DeployOutcome) -> Answer {
            Box::new(move || Ok((outcome, operation_id())))
        }

        fn failing(error: fn() -> DeployError) -> Answer {
            Box::new(move || Err(error()))
        }

        /// A deployer that records each `reapply` and answers it with the next scripted answer.
        struct ScriptedDeployer {
            calls: Arc<Mutex<Vec<ReapplyCall>>>,
            answers: Mutex<VecDeque<Answer>>,
        }

        fn unsupported() -> anyhow::Error {
            anyhow::anyhow!("this stub answers reapply only")
        }

        #[async_trait]
        impl PackageDeployer for ScriptedDeployer {
            async fn install(
                &self,
                _host: &str,
                _target: &str,
                _selector: BuildSelector,
                _on_failure: FailurePolicy,
                _bind_addrs: Option<Vec<BindAddrInput>>,
                _config_template: Option<String>,
                _request_key: &str,
                _run_as_root: bool,
            ) -> Result<(DeployOutcome, OperationId), DeployError> {
                Err(DeployError::Other(unsupported()))
            }

            async fn update(
                &self,
                _host: &str,
                _target: &str,
                _instance: Option<u32>,
                _selector: BuildSelector,
                _on_failure: FailurePolicy,
            ) -> Result<(DeployOutcome, OperationId), DeployError> {
                Err(DeployError::Other(unsupported()))
            }

            async fn reapply(
                &self,
                host: &str,
                target: &str,
                instance: Option<u32>,
                profile: String,
            ) -> Result<(DeployOutcome, OperationId), DeployError> {
                self.calls.lock().unwrap().push((
                    host.to_string(),
                    target.to_string(),
                    instance,
                    profile,
                ));
                let answer = self
                    .answers
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("the test scripts every reapply it expects");
                answer()
            }

            async fn remove(
                &self,
                _host: &str,
                _target: &str,
                _instance: Option<u32>,
            ) -> Result<OperationId, DeployError> {
                Err(DeployError::Other(unsupported()))
            }

            async fn recommend_bind_addrs(
                &self,
                _host: &str,
                _target: &str,
            ) -> Result<Vec<ListenerBinding>, DeployError> {
                Err(DeployError::Other(unsupported()))
            }

            async fn update_target(
                &self,
                _target: &str,
                _installed: Option<&BuildId>,
            ) -> Result<Option<BuildId>, anyhow::Error> {
                Err(unsupported())
            }

            async fn config_templates(
                &self,
                _target: &str,
            ) -> Result<ConfigTemplateCatalog, anyhow::Error> {
                Err(unsupported())
            }

            async fn servable_builds(
                &self,
                _target: &str,
            ) -> Result<Vec<ServableBuild>, anyhow::Error> {
                Err(unsupported())
            }

            async fn is_build_withdrawn(
                &self,
                _target: &str,
                _build: &BuildId,
            ) -> Result<bool, anyhow::Error> {
                Err(unsupported())
            }

            async fn package_status(
                &self,
                _host: &str,
                _target: &str,
                _instance: Option<u32>,
            ) -> Result<PackageState, anyhow::Error> {
                Err(unsupported())
            }

            async fn read_version(
                &self,
                _host: &str,
                _target: &str,
                _instance: Option<u32>,
            ) -> Result<Option<BuildId>, anyhow::Error> {
                Err(unsupported())
            }

            async fn register(
                &self,
                _service_name: &str,
                _host: &str,
                _instance: Option<u32>,
                _mode: DeliveryMode,
            ) -> Result<BootstrapMaterial, anyhow::Error> {
                Err(unsupported())
            }

            async fn deregister(
                &self,
                _service_name: &str,
                _host: &str,
                _instance: Option<u32>,
            ) -> Result<(), anyhow::Error> {
                Err(unsupported())
            }
        }

        struct Harness {
            schema: TestSchema,
            notified: Arc<Mutex<Vec<String>>>,
            reapplies: Arc<Mutex<Vec<ReapplyCall>>>,
        }

        impl Harness {
            /// A schema over a host that advertises the rollback supervisor.
            async fn new(answers: Vec<Answer>) -> Self {
                let (manager, notified) =
                    RecordingAgentManager::advertising(&[ROLLBACK_SUPERVISOR]);
                Self::with_manager(manager, notified, answers).await
            }

            async fn with_manager(
                manager: SharedAgentManager,
                notified: Arc<Mutex<Vec<String>>>,
                answers: Vec<Answer>,
            ) -> Self {
                let reapplies = Arc::new(Mutex::new(Vec::new()));
                let deployer = ScriptedDeployer {
                    calls: Arc::clone(&reapplies),
                    answers: Mutex::new(answers.into()),
                };
                let schema =
                    TestSchema::new_with_all(manager, Arc::new(deployer), None, None).await;
                Self {
                    schema,
                    notified,
                    reapplies,
                }
            }

            fn put(&self, agents: Vec<review_database::Agent>) -> u32 {
                put_node(
                    &self.schema.store(),
                    "sensor-node",
                    Some(HOST),
                    agents,
                    vec![],
                )
            }

            /// Runs `applyAgentConfig` and returns its output.
            async fn apply_agent_config(&self, id: u32) -> serde_json::Value {
                let res = self
                    .schema
                    .execute_as_system_admin(&format!(
                        r#"mutation {{
                            applyAgentConfig(nodeId: "{id}") {{
                                attempts {{ agentKey succeeded errorCode error }}
                                skipped {{ agentKey reason }}
                            }}
                        }}"#
                    ))
                    .await;
                assert!(res.errors.is_empty(), "{:?}", res.errors);
                res.data.into_json().unwrap()["applyAgentConfig"].clone()
            }

            fn reapplies(&self) -> Vec<ReapplyCall> {
                self.reapplies.lock().unwrap().clone()
            }

            fn notified(&self) -> Vec<String> {
                recorded(&self.notified)
            }
        }

        fn sensor(
            key: &str,
            config: Option<&str>,
            profile: &str,
            instance: u32,
        ) -> review_database::Agent {
            let mut agent = installed_agent(
                key,
                review_database::AgentKind::Sensor,
                config,
                Some(instance),
            );
            agent.privilege_profile = Some(profile.to_string());
            agent
        }

        fn reapply_call(instance: u32, profile: &str) -> ReapplyCall {
            (
                HOST.to_string(),
                "piglet".to_string(),
                Some(instance),
                profile.to_string(),
            )
        }

        fn only_attempt(output: &serde_json::Value) -> &serde_json::Value {
            let attempts = output["attempts"].as_array().unwrap();
            assert_eq!(attempts.len(), 1, "{output}");
            &attempts[0]
        }

        fn assert_success(output: &serde_json::Value) {
            assert_json_eq!(
                only_attempt(output),
                json!({
                    "agentKey": "001.piglet",
                    "succeeded": true,
                    "errorCode": null,
                    "error": null,
                })
            );
        }

        #[tokio::test]
        async fn an_unchanged_profile_notifies_and_does_not_reapply() {
            let harness = Harness::new(vec![]).await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(AF_PACKET_CONFIG),
                "af-packet",
                1,
            )]);

            assert_success(&harness.apply_agent_config(id).await);

            assert_eq!(
                harness.notified(),
                vec![test_agent_lookup_key("001.piglet", HOST)]
            );
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        }

        #[tokio::test]
        async fn a_changed_profile_reapplies_and_does_not_notify() {
            for outcome in [DeployOutcome::Applied, DeployOutcome::Accepted] {
                let harness = Harness::new(vec![answering(outcome)]).await;
                let id = harness.put(vec![sensor(
                    "001.piglet",
                    Some(AF_PACKET_CONFIG),
                    "replay",
                    7,
                )]);

                assert_success(&harness.apply_agent_config(id).await);

                assert_eq!(harness.reapplies(), vec![reapply_call(7, "af-packet")]);
                assert_eq!(harness.notified(), Vec::<String>::new());
            }
        }

        #[tokio::test]
        async fn a_switch_turned_on_reapplies_a_sensor_with_no_config_as_root() {
            let harness = Harness::new(vec![answering(DeployOutcome::Applied)]).await;
            let mut agent = sensor("001.piglet", None, "replay", 1);
            agent.run_as_root = true;
            let id = harness.put(vec![agent]);

            assert_success(&harness.apply_agent_config(id).await);

            assert_eq!(harness.reapplies(), vec![reapply_call(1, "root")]);
            assert_eq!(harness.notified(), Vec::<String>::new());
        }

        #[tokio::test]
        async fn a_config_and_switch_change_together_reapply_once() {
            let harness = Harness::new(vec![answering(DeployOutcome::Applied)]).await;
            let mut agent = sensor("001.piglet", Some(AF_PACKET_CONFIG), "replay", 1);
            agent.run_as_root = true;
            let id = harness.put(vec![agent]);

            assert_success(&harness.apply_agent_config(id).await);

            assert_eq!(harness.reapplies(), vec![reapply_call(1, "root")]);
            assert_eq!(harness.notified(), Vec::<String>::new());
        }

        #[tokio::test]
        async fn an_unchanged_profile_keeps_todays_skip_reasons() {
            let harness = Harness::new(vec![]).await;
            let id = harness.put(vec![
                sensor("001.piglet", None, "replay", 1),
                sensor("002.piglet", Some(""), "replay", 2),
            ]);

            let output = harness.apply_agent_config(id).await;

            assert_json_eq!(
                output,
                json!({
                    "attempts": [],
                    "skipped": [
                        { "agentKey": "001.piglet", "reason": "NOT_CONFIGURED" },
                        { "agentKey": "002.piglet", "reason": "DIRECT_SETUP" },
                    ],
                })
            );
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
            assert_eq!(harness.notified(), Vec::<String>::new());
        }

        #[tokio::test]
        async fn direct_setup_is_profiled_like_any_other() {
            let harness = Harness::new(vec![answering(DeployOutcome::Applied)]).await;
            let id = harness.put(vec![sensor("001.piglet", Some(""), "dpdk", 1)]);

            assert_success(&harness.apply_agent_config(id).await);

            assert_eq!(harness.reapplies(), vec![reapply_call(1, "replay")]);
        }

        #[tokio::test]
        async fn an_unprofiled_sensor_and_other_kinds_are_only_notified() {
            let harness = Harness::new(vec![]).await;
            let mut other_kind = installed_agent(
                "001.hog",
                review_database::AgentKind::SemiSupervised,
                Some(AF_PACKET_CONFIG),
                Some(1),
            );
            other_kind.privilege_profile = Some("replay".to_string());
            let id = harness.put(vec![
                installed_agent(
                    "001.piglet",
                    review_database::AgentKind::Sensor,
                    Some(UNCLASSIFIABLE_CONFIG),
                    Some(1),
                ),
                other_kind,
            ]);

            let output = harness.apply_agent_config(id).await;

            assert_eq!(output["attempts"].as_array().unwrap().len(), 2, "{output}");
            assert_eq!(
                harness.notified(),
                vec![
                    test_agent_lookup_key("001.piglet", HOST),
                    test_agent_lookup_key("001.hog", HOST),
                ]
            );
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        }

        #[tokio::test]
        async fn a_classification_error_is_terminal_and_makes_no_call() {
            let harness = Harness::new(vec![]).await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(UNCLASSIFIABLE_CONFIG),
                "replay",
                1,
            )]);

            let output = harness.apply_agent_config(id).await;

            assert_json_eq!(
                only_attempt(&output),
                json!({
                    "agentKey": "001.piglet",
                    "succeeded": false,
                    "errorCode": "PROFILE_CLASSIFICATION",
                    "error": "Cannot derive the privilege profile of Sensor 001.piglet: \
                              dpdk_args names an unsupported virtual device --vdev=net_null0. \
                              Fix its input settings and apply again.",
                })
            );
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
            assert_eq!(harness.notified(), Vec::<String>::new());
        }

        #[tokio::test]
        async fn a_row_with_no_instance_is_refused_naming_the_key() {
            let harness = Harness::new(vec![]).await;
            let mut agent = sensor("001.piglet", Some(AF_PACKET_CONFIG), "replay", 1);
            agent.instance = None;
            let id = harness.put(vec![agent]);

            let output = harness.apply_agent_config(id).await;

            let attempt = only_attempt(&output);
            assert_eq!(attempt["succeeded"], false);
            assert_eq!(attempt["errorCode"], "PROFILE_REFUSED");
            assert!(attempt["error"].as_str().unwrap().contains("001.piglet"));
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        }

        #[tokio::test]
        async fn an_unfinished_customer_deletion_refuses_the_reapply() {
            let harness = Harness::new(vec![]).await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(AF_PACKET_CONFIG),
                "replay",
                1,
            )]);
            put_running_job(&harness.schema.store(), 0, &[HOST]);

            let output = harness.apply_agent_config(id).await;

            let attempt = only_attempt(&output);
            assert_eq!(attempt["succeeded"], false);
            assert_eq!(attempt["errorCode"], "PROFILE_REFUSED");
            assert!(
                attempt["error"]
                    .as_str()
                    .unwrap()
                    .contains("is being deleted"),
                "{attempt}"
            );
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        }

        #[test]
        fn a_host_check_that_failed_otherwise_stays_retryable() {
            let attempt = super::super::host_check_failure(
                "001.piglet",
                async_graphql::Error::new("cannot read"),
            );
            assert!(!attempt.succeeded);
            assert!(attempt.error_code.is_none());
            assert_eq!(attempt.error.as_deref(), Some("cannot read"));
        }

        #[tokio::test]
        async fn a_host_without_the_rollback_supervisor_refuses_the_reapply() {
            let (manager, notified) = RecordingAgentManager::advertising(&[]);
            let harness = Harness::with_manager(manager, notified, vec![]).await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(AF_PACKET_CONFIG),
                "replay",
                1,
            )]);

            let output = harness.apply_agent_config(id).await;

            let attempt = only_attempt(&output);
            assert_eq!(attempt["succeeded"], false);
            assert_eq!(attempt["errorCode"], "PROFILE_REFUSED");
            assert!(
                attempt["error"]
                    .as_str()
                    .unwrap()
                    .contains("rollback supervisor"),
                "{attempt}"
            );
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        }

        #[tokio::test]
        async fn capabilities_that_cannot_be_read_stay_retryable() {
            let (manager, notified) = RecordingAgentManager::boxed(vec![]);
            let harness = Harness::with_manager(manager, notified, vec![]).await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(AF_PACKET_CONFIG),
                "replay",
                1,
            )]);

            let output = harness.apply_agent_config(id).await;

            assert_json_eq!(
                only_attempt(&output),
                json!({
                    "agentKey": "001.piglet",
                    "succeeded": false,
                    "errorCode": null,
                    "error": format!("{HOST} is unreachable"),
                })
            );
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        }

        /// Asserts how one error `reapply` returns is reported.
        async fn assert_reapply_error(
            error: fn() -> DeployError,
            error_code: Option<&str>,
            message: &str,
        ) {
            let harness = Harness::new(vec![failing(error)]).await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(AF_PACKET_CONFIG),
                "replay",
                1,
            )]);

            let output = harness.apply_agent_config(id).await;

            assert_json_eq!(
                only_attempt(&output),
                json!({
                    "agentKey": "001.piglet",
                    "succeeded": false,
                    "errorCode": error_code,
                    "error": message,
                })
            );
            assert_eq!(harness.reapplies().len(), 1);
            assert_eq!(harness.notified(), Vec::<String>::new());
        }

        #[tokio::test]
        async fn terminal_reapply_errors_carry_their_code() {
            assert_reapply_error(
                || DeployError::BuildNotServable {
                    target: "piglet".to_string(),
                },
                Some("PROFILE_REFUSED"),
                "The installed build of Sensor 001.piglet is no longer served, so its privileges \
                 cannot change. Update the Sensor to a served build, then apply again.",
            )
            .await;
            assert_reapply_error(
                || DeployError::PrivilegeProfileNotDeclared {
                    target: "piglet".to_string(),
                    profile: "af-packet".to_string(),
                },
                Some("PROFILE_REFUSED"),
                "the build of piglet does not declare the privilege profile af-packet",
            )
            .await;
            assert_reapply_error(
                || DeployError::ManifestFormatUnsupported {
                    host: HOST.to_string(),
                    format_version: 9,
                    min: 3,
                    max: 8,
                },
                Some("PROFILE_REFUSED"),
                "the Host Agent on sensor.example.com reads manifest formats 3 through 8, not 9",
            )
            .await;
            assert_reapply_error(
                || DeployError::ReapplyRolledBack {
                    operation_id: operation_id(),
                },
                Some("REAPPLY_ROLLED_BACK"),
                "The configuration of Sensor 001.piglet is stored, but its privileges could not \
                 be changed to af-packet on its host, and it runs with its previous ones. The \
                 Central Manager log and the Sensor's log name the cause; fix it, then apply \
                 again.",
            )
            .await;
        }

        #[tokio::test]
        async fn other_reapply_errors_stay_retryable() {
            assert_reapply_error(
                || DeployError::CleanupPending {
                    host: HOST.to_string(),
                    target: "piglet".to_string(),
                    instance: Some(1),
                    operation_id: operation_id(),
                },
                None,
                "a teardown is still owed on this target",
            )
            .await;
            assert_reapply_error(
                || DeployError::UnderMaintenance,
                None,
                "REview is under maintenance; nothing was sent",
            )
            .await;
            assert_reapply_error(
                || DeployError::Other(anyhow::anyhow!("in flight").context("re-applying")),
                None,
                "re-applying: in flight",
            )
            .await;
            assert_reapply_error(
                || DeployError::SystemInstance {
                    host: HOST.to_string(),
                },
                None,
                "this is the host's operational log collector; update it from Operational log \
                 collectors",
            )
            .await;
        }

        #[tokio::test]
        async fn one_sensors_failure_does_not_stop_the_others() {
            let harness = Harness::new(vec![
                failing(|| DeployError::ReapplyRolledBack {
                    operation_id: operation_id(),
                }),
                answering(DeployOutcome::Accepted),
            ])
            .await;
            let id = harness.put(vec![
                sensor("001.piglet", Some(AF_PACKET_CONFIG), "replay", 1),
                sensor("002.piglet", Some(UNCLASSIFIABLE_CONFIG), "replay", 2),
                sensor("003.piglet", Some(PCAP_CONFIG), "dpdk", 3),
                sensor("004.piglet", Some(PCAP_CONFIG), "replay", 4),
                make_agent(
                    "001.hog",
                    review_database::AgentKind::SemiSupervised,
                    Some("a = 1"),
                ),
            ]);

            let output = harness.apply_agent_config(id).await;

            let summary: Vec<_> = output["attempts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|attempt| {
                    (
                        attempt["agentKey"].as_str().unwrap(),
                        attempt["succeeded"].as_bool().unwrap(),
                        attempt["errorCode"].as_str(),
                    )
                })
                .collect();
            assert_eq!(
                summary,
                vec![
                    ("001.piglet", false, Some("REAPPLY_ROLLED_BACK")),
                    ("002.piglet", false, Some("PROFILE_CLASSIFICATION")),
                    ("003.piglet", true, None),
                    ("004.piglet", true, None),
                    ("001.hog", true, None),
                ]
            );
            assert_eq!(
                harness.reapplies(),
                vec![reapply_call(1, "af-packet"), reapply_call(3, "replay")]
            );
            assert_eq!(
                harness.notified(),
                vec![
                    test_agent_lookup_key("004.piglet", HOST),
                    test_agent_lookup_key("001.hog", HOST),
                ]
            );
        }

        #[tokio::test]
        async fn a_failed_reapply_leaves_the_sensor_to_reapply_next_time() {
            let harness = Harness::new(vec![
                failing(|| DeployError::ReapplyRolledBack {
                    operation_id: operation_id(),
                }),
                answering(DeployOutcome::Applied),
            ])
            .await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(AF_PACKET_CONFIG),
                "replay",
                1,
            )]);
            let stored = stored_node(&harness.schema.store(), id);

            let output = harness.apply_agent_config(id).await;
            assert_eq!(only_attempt(&output)["errorCode"], "REAPPLY_ROLLED_BACK");
            assert_eq!(stored_node(&harness.schema.store(), id), stored);

            assert_success(&harness.apply_agent_config(id).await);
            assert_eq!(
                harness.reapplies(),
                vec![reapply_call(1, "af-packet"), reapply_call(1, "af-packet")]
            );
        }

        #[tokio::test]
        async fn a_switch_stored_by_apply_node_draft_is_reapplied_by_apply_agent_config() {
            let harness = Harness::new(vec![answering(DeployOutcome::Applied)]).await;
            let mut agent = sensor("001.piglet", Some(PCAP_CONFIG), "replay", 1);
            agent.run_as_root_draft = Some(true);
            let id = harness.put(vec![agent]);
            let before = stored_node(&harness.schema.store(), id);

            let res = harness
                .schema
                .execute_as_system_admin(&apply_mutation("applyNodeDraft", id, &before))
                .await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());

            assert_success(&harness.apply_agent_config(id).await);
            assert_eq!(harness.reapplies(), vec![reapply_call(1, "root")]);
            assert_eq!(harness.notified(), Vec::<String>::new());
        }

        /// Stores a Sensor recorded as `replay`, with `draft` staged, and runs `applyNode`.
        async fn apply_node_with_draft(
            harness: &Harness,
            draft: &str,
        ) -> (u32, review_database::Node, async_graphql::Response) {
            let mut agent = sensor("001.piglet", Some(PCAP_CONFIG), "replay", 1);
            agent.draft = Some(draft.to_string().try_into().expect("valid toml"));
            let id = harness.put(vec![agent]);
            let before = stored_node(&harness.schema.store(), id);
            let res = harness
                .schema
                .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
                .await;
            (id, before, res)
        }

        #[tokio::test]
        async fn apply_node_refuses_a_profile_change() {
            let harness = Harness::new(vec![]).await;

            let (id, before, res) = apply_node_with_draft(&harness, AF_PACKET_CONFIG).await;

            let message = only_error(&res);
            for expected in [
                "001.piglet",
                "replay",
                "af-packet",
                "applyNodeDraft",
                "applyAgentConfig",
            ] {
                assert!(message.contains(expected), "{message}");
            }
            assert_eq!(stored_node(&harness.schema.store(), id), before);
            assert_eq!(harness.notified(), Vec::<String>::new());
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        }

        #[tokio::test]
        async fn apply_node_refuses_a_classification_error() {
            let harness = Harness::new(vec![]).await;

            let (id, before, res) = apply_node_with_draft(&harness, UNCLASSIFIABLE_CONFIG).await;

            let message = only_error(&res);
            for expected in [
                "001.piglet",
                "--vdev=net_null0",
                "applyNodeDraft",
                "applyAgentConfig",
            ] {
                assert!(message.contains(expected), "{message}");
            }
            assert_eq!(stored_node(&harness.schema.store(), id), before);
            assert_eq!(harness.notified(), Vec::<String>::new());
        }

        #[tokio::test]
        async fn apply_node_applies_and_notifies_an_unchanged_profile() {
            let harness = Harness::new(vec![]).await;
            let draft = r#"dpdk_args = "--vdev=net_pcap0,rx_pcap=../other.pcap""#;

            let (id, _, res) = apply_node_with_draft(&harness, draft).await;

            assert!(res.errors.is_empty(), "{:?}", res.errors);
            let after = stored_node(&harness.schema.store(), id);
            assert_eq!(
                after.agents[0].config.as_ref().map(AsRef::<str>::as_ref),
                Some(draft)
            );
            assert_eq!(
                harness.notified(),
                vec![test_agent_lookup_key("001.piglet", HOST)]
            );
            assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        }

        #[tokio::test]
        async fn apply_node_refuses_while_a_sensor_is_owed_a_reapply() {
            let harness = Harness::new(vec![]).await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(AF_PACKET_CONFIG),
                "replay",
                1,
            )]);
            let before = stored_node(&harness.schema.store(), id);

            let res = harness
                .schema
                .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
                .await;

            assert!(only_error(&res).contains("001.piglet"));
            assert_eq!(stored_node(&harness.schema.store(), id), before);
        }

        #[tokio::test]
        async fn apply_node_ignores_a_sensor_it_does_not_profile() {
            let harness = Harness::new(vec![]).await;
            let mut removed = make_agent(
                "001.piglet",
                review_database::AgentKind::Sensor,
                Some(AF_PACKET_CONFIG),
            );
            removed.draft = None;
            removed.privilege_profile = Some("replay".to_string());
            let mut unprofiled = make_agent(
                "002.piglet",
                review_database::AgentKind::Sensor,
                Some(PCAP_CONFIG),
            );
            unprofiled.draft = Some(UNCLASSIFIABLE_CONFIG.to_string().try_into().expect("valid"));
            let mut other_kind = make_agent(
                "001.hog",
                review_database::AgentKind::SemiSupervised,
                Some(PCAP_CONFIG),
            );
            other_kind.draft = Some(UNCLASSIFIABLE_CONFIG.to_string().try_into().expect("valid"));
            other_kind.privilege_profile = Some("replay".to_string());
            let id = harness.put(vec![removed, unprofiled, other_kind]);
            let before = stored_node(&harness.schema.store(), id);

            let res = harness
                .schema
                .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
                .await;

            assert!(res.errors.is_empty(), "{:?}", res.errors);
            let after = stored_node(&harness.schema.store(), id);
            assert_eq!(after.agents.len(), 2, "the draftless Sensor is removed");
        }
    }
}
