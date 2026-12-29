use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use async_graphql::{Context, Enum, ID, Object, Result, SimpleObject};
use futures::future::join_all;
use itertools::Itertools;
use review_database::AgentStatus;
use tracing::{error, info, warn};

use super::{
    super::{
        Role, RoleGuard, SharedAgentManager, customer_access, engine_config::lock_engine_config,
        health_alert, time_series_generation, traffic_filter,
    },
    AgentKind, Node, NodeControlMutation, SEMI_SUPERVISED_AGENT,
    deploy::{FailurePolicy, check_rollback_support},
    engine_write::{self, Slot},
    gen_agent_lookup_key, privilege_profile,
};
use crate::backend::{DeployError, DeployOutcome};
use crate::graphql::store_failure::StoreResultExt;
use crate::graphql::{
    SharedPackageDeployer,
    customer::read_customer_networks,
    customer::{
        NetworkListItemsTargetAgentLookupKeysPair, NetworksTargetAgentLookupKeysPair,
        send_agent_specific_customer_networks, send_agent_specific_exclusion_list,
        send_agent_specific_watchlist,
    },
    customer_deletion_guard,
    network_list::lock_network_lists,
    network_list::{read_exclusion_list, read_watchlist},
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
    /// managed config: use applyManagedConfig
    ManagedConfig,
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
    /// One entry per agent or external service in the target set that was not notified, with the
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
    /// `DUPLICATE_ENTRY`, `BOUND_VIOLATED`, `SOURCE_NOT_ALLOWED`, `SOURCE_OF_ANOTHER_CUSTOMER`,
    /// `SOURCES_INCOMPATIBLE`, `MODEL_NOT_OF_INSTANCE`, `NOT_FOUND`, `DATA_STORE_NOT_INSTALLED`,
    /// `ADDRESS_OVERRIDE_FORBIDDEN` and `INDICATOR_NOT_ALLOWED`, with `detectorId` for a
    /// detector's refusal; and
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
    /// A detector, enabled or not, is refused with `SOURCE_OF_ANOTHER_CUSTOMER` if one of its
    /// sources is a network sensor that belonged to another customer at or after the detector's
    /// `start`. Time before the sensor was registered counts as such time unless the customer had
    /// the sensor first. `field` and `value` are those of the first source concerned, and
    /// `extensions.sources` lists every one of that detector, in the order of the document, each
    /// with `source`, its name, and `earliestStart`, the earliest `start` allowed for it, as RFC
    /// 3339 to the nanosecond, or null if there is none. The latest `earliestStart` is accepted for
    /// all of them.
    ///
    /// A detector of a timeseries model reads assigned time series generation policies of the
    /// customer. After ownership and assignment are checked, a policy that splits its series
    /// by customer network, on which no model is trained, is refused with
    /// `SOURCES_INCOMPATIBLE` at the first such source, with `detectorId`, whatever the
    /// clustering model type. Every source must have the shape of those its model was trained
    /// on. One whose model was trained as a time-series type, such as `server_daily_tls`,
    /// reads only policies made from that type at that version, and takes only the sections
    /// of the type's detection models; another policy, a custom one of the same shape
    /// included, is refused with `SOURCES_INCOMPATIBLE` at the source. Such a detector alone
    /// may have `source_sensors`, a table from source policy ids to sensor lists, which Apply
    /// fills in from the stored policies; on any other detector it is refused with
    /// `FIELD_NOT_ALLOWED`. Each of its entries must name one of the detector's sources and
    /// list that policy's sensors in their order, or it is refused with
    /// `SOURCES_INCOMPATIBLE` at `source_sensors`; a source with no entry gets one on Apply.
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
    /// The time series generation policies each Semi-supervised Engine agent's document being
    /// applied selects in its `time_series_sources` are checked when the document differs from its
    /// stored config, for the node's applied customer. Each refusal carries `agentKey`, and they
    /// come in this order: a `time_series_sources` that is not an array or has an entry that is not
    /// a string, or a `time_series_policies` that is not a table, with `INVALID_DOCUMENT` at that
    /// key or entry; then, entry by entry, one that is not the decimal id of an assigned policy of
    /// the customer with `SOURCE_NOT_ALLOWED` (any entry of a node with no applied profile), one
    /// repeating an earlier entry with `DUPLICATE_ENTRY`, and one of a policy whose time-series
    /// type has no detection model of the Semi-supervised Engine, a custom policy included, with
    /// `SOURCES_INCOMPATIBLE`, each at `time_series_sources[<j>]`; then, with any entry, a policy
    /// whose Time Series Generator has no applied `giganto_name` with `DATA_STORE_NOT_INSTALLED`,
    /// and one not kept in the document's `giganto_name` with `SOURCES_INCOMPATIBLE`, both at
    /// `giganto_name`; and last a `time_series_policies` other than the one Apply fills in with
    /// `SOURCES_INCOMPATIBLE` at `time_series_policies`. A customer change is refused with
    /// `CUSTOMER_CHANGE_REFUSED` at `customer_id` while, after the write, a Semi-supervised Engine
    /// agent's config or draft selects a stored policy. A document whose `detection_models` Apply
    /// refuses and whose selection is malformed is refused as Apply refuses it, for the section.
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
    /// When the apply changes the node's applied customer or hostname, the traffic filter rules
    /// stored for the earlier hostname and for the new one are deleted, and the Sensor the node had
    /// is sent an empty list of rules. A failure of either is logged and does not fail the apply.
    ///
    /// When the apply changes the node's applied hostname, the host with the earlier hostname is
    /// removed as by `removeHost`: its entry in the list of hosts, the record of the components it
    /// has run, its own alert thresholds and its alert pause. Its alerts and stored health values
    /// stay. The host is left alone if another node has the hostname by then. When the apply
    /// changes the applied customer or hostname, an alert pause of the host that started before
    /// the change ends, because its reason was written when the host had another customer or none;
    /// nothing else of the host is removed. A failure of either is logged and does not fail the
    /// apply.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of the node's applied
    /// customer, or of the customer the new profile gives it, is unfinished, also while it is
    /// stopped; and, while any customer's deletion is unfinished, when the new hostname is one
    /// that deletion saved or holds in a sensor period without an end. A rename that would
    /// carry sensor history of a customer with an unfinished deletion to the new name is also
    /// refused, even when that customer no longer owns the sensor and the new name is unused.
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
    /// `DUPLICATE_ENTRY`, `BOUND_VIOLATED`, `SOURCE_NOT_ALLOWED`, `SOURCE_OF_ANOTHER_CUSTOMER`,
    /// `SOURCES_INCOMPATIBLE`, `MODEL_NOT_OF_INSTANCE`, `NOT_FOUND`, `DATA_STORE_NOT_INSTALLED`,
    /// `ADDRESS_OVERRIDE_FORBIDDEN` and `INDICATOR_NOT_ALLOWED`, with `detectorId` for a
    /// detector's refusal; and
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
    /// A detector, enabled or not, is refused with `SOURCE_OF_ANOTHER_CUSTOMER` if one of its
    /// sources is a network sensor that belonged to another customer at or after the detector's
    /// `start`. Time before the sensor was registered counts as such time unless the customer had
    /// the sensor first. `field` and `value` are those of the first source concerned, and
    /// `extensions.sources` lists every one of that detector, in the order of the document, each
    /// with `source`, its name, and `earliestStart`, the earliest `start` allowed for it, as RFC
    /// 3339 to the nanosecond, or null if there is none. The latest `earliestStart` is accepted for
    /// all of them.
    ///
    /// A detector of a timeseries model reads assigned time series generation policies of the
    /// customer. After ownership and assignment are checked, a policy that splits its series
    /// by customer network, on which no model is trained, is refused with
    /// `SOURCES_INCOMPATIBLE` at the first such source, with `detectorId`, whatever the
    /// clustering model type. Every source must have the shape of those its model was trained
    /// on. One whose model was trained as a time-series type, such as `server_daily_tls`,
    /// reads only policies made from that type at that version, and takes only the sections
    /// of the type's detection models; another policy, a custom one of the same shape
    /// included, is refused with `SOURCES_INCOMPATIBLE` at the source. Such a detector alone
    /// may have `source_sensors`, a table from source policy ids to sensor lists, which Apply
    /// fills in from the stored policies; on any other detector it is refused with
    /// `FIELD_NOT_ALLOWED`. Each of its entries must name one of the detector's sources and
    /// list that policy's sensors in their order, or it is refused with
    /// `SOURCES_INCOMPATIBLE` at `source_sensors`; a source with no entry gets one on Apply.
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
    /// The time series generation policies each Semi-supervised Engine agent's document being
    /// applied selects in its `time_series_sources` are checked when the document differs from its
    /// stored config, for the node's applied customer. Each refusal carries `agentKey`, and they
    /// come in this order: a `time_series_sources` that is not an array or has an entry that is not
    /// a string, or a `time_series_policies` that is not a table, with `INVALID_DOCUMENT` at that
    /// key or entry; then, entry by entry, one that is not the decimal id of an assigned policy of
    /// the customer with `SOURCE_NOT_ALLOWED` (any entry of a node with no applied profile), one
    /// repeating an earlier entry with `DUPLICATE_ENTRY`, and one of a policy whose time-series
    /// type has no detection model of the Semi-supervised Engine, a custom policy included, with
    /// `SOURCES_INCOMPATIBLE`, each at `time_series_sources[<j>]`; then, with any entry, a policy
    /// whose Time Series Generator has no applied `giganto_name` with `DATA_STORE_NOT_INSTALLED`,
    /// and one not kept in the document's `giganto_name` with `SOURCES_INCOMPATIBLE`, both at
    /// `giganto_name`; and last a `time_series_policies` other than the one Apply fills in with
    /// `SOURCES_INCOMPATIBLE` at `time_series_policies`. A customer change is refused with
    /// `CUSTOMER_CHANGE_REFUSED` at `customer_id` while, after the write, a Semi-supervised Engine
    /// agent's config or draft selects a stored policy. A document whose `detection_models` Apply
    /// refuses and whose selection is malformed is refused as Apply refuses it, for the section.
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
    /// When the apply changes the node's applied customer or hostname, the traffic filter rules
    /// stored for the earlier hostname and for the new one are deleted, and the Sensor the node had
    /// is sent an empty list of rules. A failure of either is logged and does not fail the apply.
    ///
    /// When the apply changes the node's applied hostname, the host with the earlier hostname is
    /// removed as by `removeHost`: its entry in the list of hosts, the record of the components it
    /// has run, its own alert thresholds and its alert pause. Its alerts and stored health values
    /// stay. The host is left alone if another node has the hostname by then. When the apply
    /// changes the applied customer or hostname, an alert pause of the host that started before
    /// the change ends, because its reason was written when the host had another customer or none;
    /// nothing else of the host is removed. A failure of either is logged and does not fail the
    /// apply.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of the node's applied
    /// customer, or of the customer the new profile gives it, is unfinished, also while it is
    /// stopped; and, while any customer's deletion is unfinished, when the new hostname is one
    /// that deletion saved or holds in a sensor period without an end. A rename that would
    /// carry sensor history of a customer with an unfinished deletion to the new name is also
    /// refused, even when that customer no longer owns the sensor and the new name is unused.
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
    /// external services except `TI_CONTAINER`. `SIRO` and `FLARED` services are skipped
    /// with `MANAGED_CONFIG`; `TI_CONTAINER` services are never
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
                        service.kind != review_database::ExternalServiceKind::TiContainer
                    })
                    .map(ApplyTarget::external_service),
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
                let mut candidate_index: HashMap<&str, &ApplyTarget<'_>> =
                    HashMap::with_capacity(candidates.len());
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
            if target.managed_config {
                skipped.push(SkippedAgent {
                    agent_key: target.key.to_string(),
                    reason: SkipReason::ManagedConfig,
                });
                continue;
            }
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

/// An entry `applyAgentConfig` may notify or skip: an agent or an external service.
struct ApplyTarget<'a> {
    /// `Agent.key` or `ExternalService.key`.
    key: &'a str,
    /// Whether only `applyManagedConfig` may apply this entry.
    managed_config: bool,
    /// `Agent.config`, or `ExternalService.draft` for a Giganto service.
    config: Option<&'a str>,
    /// Whether `Some("")` means the entry is configured outside `REview`. It does for an agent; for
    /// a Giganto service an empty draft is an installed but not yet configured instance, which the
    /// manager adopts the live configuration into.
    empty_is_direct_setup: bool,
    /// The stored row of an agent, `None` for an external service.
    agent: Option<&'a review_database::Agent>,
}

impl<'a> ApplyTarget<'a> {
    fn agent(agent: &'a review_database::Agent) -> Self {
        Self {
            key: &agent.key,
            managed_config: false,
            config: agent.config.as_ref().map(AsRef::as_ref),
            empty_is_direct_setup: true,
            agent: Some(agent),
        }
    }

    fn external_service(service: &'a review_database::ExternalService) -> Self {
        Self {
            key: &service.key,
            managed_config: matches!(
                service.kind,
                review_database::ExternalServiceKind::Siro
                    | review_database::ExternalServiceKind::Flared
            ),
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

    let old = node.clone().try_into()?;
    let new = update.try_into()?;
    engine_write::check_agent_keys(&old, &new)?;
    let addrs = engine_write::lookup_addrs(ctx, &old, &new, Slot::Config).await;

    // Held from the checks below through the store write, and released before the caller notifies
    // any agent.
    let engine_config = lock_engine_config(ctx).await?;
    // Held from before the write until the Sensor has been sent its empty list, so that no rules
    // are added or sent in between.
    let traffic_filters = traffic_filter::lock_traffic_filters(ctx).await?;
    let (applied, sensor_host) =
        store_applied_node(ctx, &traffic_filters, i, node, old, new, &addrs)?;
    drop(engine_config);
    traffic_filter::send_empty_rules(ctx, &traffic_filters, sensor_host.as_slice()).await;
    Ok(applied)
}

/// Checks the apply of `input` that updates node `i` from `old` to `new`, stores it, and deletes the
/// traffic filter rules and the host settings it leaves behind.
///
/// Returns the node it stored, and the hostname whose Sensor is to be sent an empty list of traffic
/// filter rules, if any. The caller holds the engine configuration lock.
fn store_applied_node(
    ctx: &Context<'_>,
    traffic_filters: &traffic_filter::TrafficFiltersGuard<'_>,
    i: u32,
    input: &NodeInput,
    mut old: review_database::NodeUpdate,
    mut new: review_database::NodeUpdate,
    addrs: &HashMap<String, Vec<IpAddr>>,
) -> Result<(AppliedNode, Option<String>)> {
    let system_admin = customer_access::is_system_admin(ctx);
    let store = crate::graphql::get_store(ctx)?;
    let mut map = store.node_map();
    let (stored, _, _) = map
        .get_by_id(i)
        .map_store_failure("cannot read a node")?
        .ok_or("no such node")?;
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
        addrs,
        system_admin,
    )?;
    engine_write::validate_hog_documents(
        &store,
        stored.profile.as_ref().map(|profile| profile.customer_id),
        engine_write::changed_hogs(&stored, &new, Slot::Config),
        Slot::Config,
    )?;
    engine_write::check_node_guards(
        &store,
        Some(i),
        &new.agents,
        stored.profile.as_ref(),
        new.profile.as_ref(),
        system_admin,
    )?;
    let data_store_changes =
        time_series_generation::check_data_store_changes(&store, i, &stored, &new)?;
    // Held until the pause of the host has ended, so that the new customer cannot read its reason.
    let pause_reasons = health_alert::lock_pause_reasons(ctx)?;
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
    let sensor_host = traffic_filter::delete_rules_of_changed_node(
        ctx,
        traffic_filters,
        &store,
        &stored,
        Some(&updated),
    );
    health_alert::follow_changed_node(ctx, &store, &stored, &updated);
    drop(pause_reasons);
    let completed_drafts = completed_empty_drafts(input, &stored, &updated);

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
            let message = format!(
                "Failed to find the Time Series Generators of node {i} to tell of its customer or hostname change: {e:#}"
            );
            error_with_caller!(ctx, "{message}");
            Vec::new()
        })
    };
    Ok((
        AppliedNode {
            node: updated,
            generators,
            completed_drafts,
        },
        sensor_host,
    ))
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
pub(in crate::graphql) fn applied_customer_and_hostname(
    node: &review_database::Node,
) -> Option<(u32, &str)> {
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
        let engines = node
            .agents
            .iter()
            .filter(|agent| agent.kind == super::AgentKind::SemiSupervised)
            .map(|agent| gen_agent_lookup_key(&agent.key, hostname))
            .collect::<Vec<_>>();
        if let Err(e) = send_customer_change(ctx, i, customer_id, agent_lookup_keys, &engines).await
        {
            let message = format!(
                "Failed to broadcast customer change for customer ID {customer_id} on node {i}. The failure did not affect the node application operation. Error: {e:#}"
            );
            error_with_caller!(ctx, "{message}");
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
    engines: &[String],
) -> anyhow::Result<()> {
    // The manager resolves current customer ownership and orders these sends
    // with replacements and removals. A failure must not prevent network sends.
    if !engines.is_empty() {
        let manager = ctx
            .data::<crate::backend::SharedAgentManager>()
            .map_err(|e| anyhow::anyhow!(e.message))?;
        if manager.send_detection_scenarios(engines).await.is_err() {
            // Backend errors may carry a customer's rule, so never log them.
            error_with_caller!(
                ctx,
                "Failed to broadcast detection scenarios for node {node_id}"
            );
        }
    }
    let network_list = {
        let store = crate::graphql::get_store(ctx).map_err(|e| anyhow::anyhow!(e.message))?;
        NetworksTargetAgentLookupKeysPair::new(
            read_customer_networks(&store, customer_id)?,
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
    let _lock = lock_network_lists(ctx)
        .await
        .map_err(|e| anyhow::anyhow!(e.message))?;
    let lists = {
        let store = crate::graphql::get_store(ctx).map_err(|e| anyhow::anyhow!(e.message))?;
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
                pair(read_exclusion_list(&store, customer_id)?),
                pair(read_watchlist(&store, customer_id)?),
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
mod tests;
