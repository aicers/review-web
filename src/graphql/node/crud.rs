#![allow(clippy::fn_params_excessive_bools)]

use std::collections::HashMap;

use async_graphql::{
    Context, Error, Object, Result,
    connection::{Connection, Edge, EmptyFields, OpaqueCursor},
    types::ID,
};
use review_database::{Store, UniqueKey, event::Direction};
use tracing::info;

use super::{
    super::{
        Role, RoleGuard, customer_access, customer_deletion_guard,
        engine_config::lock_engine_config, health_alert, traffic_filter,
    },
    ExternalServiceKind, Node, NodeInput, NodeMutation, NodeQuery, NodeTotalCount,
    customer_sensor_list,
    customer_sensor_list::{Sensor, SensorTotalCount},
    customer_sensor_times::{self, CustomerSensorTimes},
    data_store_endpoint::{self, DataStoreEndpoint},
    engine_write::{self, Slot},
    external_service_endpoint::{self, ExternalServiceEndpoint},
    gen_agent_lookup_key,
    input::{
        AgentDraftInput, ExternalServiceInput, NodeDraftInput, agent_draft, check_run_as_root_draft,
    },
    installed_guard,
};
use crate::graphql::store_failure::{EntryKind, StoreResultExt};
use crate::{graphql::query_with_constraints, info_with_caller};

#[Object]
impl NodeQuery {
    /// Whether the installer's host table is usable and managed.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn etc_hosts_managed(&self, ctx: &Context<'_>) -> Result<bool> {
        let manager = ctx.data::<super::super::SharedAgentManager>()?;
        Ok(manager.etc_hosts_view(&[]).await?.managed)
    }

    /// A list of nodes.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn node_list(
        &self,
        ctx: &Context<'_>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, Node, NodeTotalCount, EmptyFields>> {
        info_with_caller!(ctx, "Node list requested");
        query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move { load(ctx, after, before, first, last).await },
        )
        .await
    }

    /// A node for the given ID.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn node(&self, ctx: &Context<'_>, id: ID) -> Result<Node> {
        let node = customer_access::load_accessible_node(ctx, &id)?;

        Ok(node.into())
    }

    /// A list of nodes that have at least one deployed sensor agent
    /// (`SENSOR`-kind agent with `config` set), scoped to customers the caller
    /// can access. Nodes whose `profile` is `None` are excluded. A sensor
    /// marked as moved after a restore has no current customer and is left
    /// out for every caller, including System Administrators.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn customer_sensor_list(
        &self,
        ctx: &Context<'_>,
        customer_ids: Option<Vec<i32>>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, Sensor, SensorTotalCount, EmptyFields>> {
        info_with_caller!(ctx, "Customer sensor list requested");
        query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                customer_sensor_list::load(ctx, customer_ids, after, before, first, last).await
            },
        )
        .await
    }

    /// The sensors each customer has or had, with the periods whose traffic
    /// records, statistics and detections it may see. Packets are not covered;
    /// use `packetClosedTimes` for their separate restrictions.
    ///
    /// One entry per customer and sensor, in the order of the customers given
    /// and then by sensor name. A customer named twice counts once. An empty
    /// list gives an empty answer. A customer outside the caller's scope
    /// refuses the whole query. The answer never says who else had a sensor.
    ///
    /// The periods include time before registration only for the customer
    /// that had the sensor first. If that customer's data was deleted, no
    /// caller limited to customers can see that time. A sensor marked as
    /// moved after a restore is not current; the earlier customer's periods
    /// end at the move. Giving its node to another customer opens that
    /// customer's periods at the time its history records.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn customer_sensor_times(
        &self,
        ctx: &Context<'_>,
        customer_ids: Vec<ID>,
    ) -> Result<Vec<CustomerSensorTimes>> {
        customer_sensor_times::load(ctx, &customer_ids)
    }

    /// A list of the endpoints at which `REview` reaches every installed Data
    /// Store (Giganto) instance, sorted by `serverName`.
    ///
    /// An instance is listed when its node has an applied profile, it has an
    /// instance number and an installed version, and its lifecycle is neither
    /// `NOT_INSTALLED` nor `REMOVING`. A listed instance may still be
    /// unreachable; that is decided by dialing it. The list is not filtered by
    /// customer, since a Data Store is shared across customers.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn data_store_endpoints(&self, ctx: &Context<'_>) -> Result<Vec<DataStoreEndpoint>> {
        info_with_caller!(ctx, "Data Store endpoints requested");
        data_store_endpoint::load(ctx).await
    }

    /// A list of the endpoints of every Siro or every `flared` instance,
    /// sorted by `serverName`.
    ///
    /// `kind` is `SIRO` or `FLARED`; any other kind is refused with an error.
    /// An instance is listed when its row is of `kind`, it has an instance
    /// number and its node has an applied profile, whatever its lifecycle.
    /// `port` is the listen port the host last reported healthy, so a row the
    /// host has not reported one for is listed with `port` null. The list is
    /// not filtered by customer, since Siro and `flared` are shared across
    /// customers.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn external_service_endpoints(
        &self,
        ctx: &Context<'_>,
        kind: ExternalServiceKind,
    ) -> Result<Vec<ExternalServiceEndpoint>> {
        info_with_caller!(ctx, "External service endpoints requested");
        external_service_endpoint::load(ctx, kind).await
    }
}

#[Object]
impl NodeMutation {
    /// Sets the operator's host-to-host address, or clears it for automatic selection.
    /// `old` is the operator-set value read by the caller, or null when none.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_node_host_address(
        &self,
        ctx: &Context<'_>,
        id: ID,
        old: Option<String>,
        new: Option<String>,
    ) -> Result<ID> {
        super::host_address::update(ctx, id, old.as_deref(), new.as_deref()).await
    }

    /// Inserts a new node, returning the ID of the new node.
    ///
    /// A `runAsRootDraft` that is not null on an agent whose kind is not `SENSOR` is refused, naming
    /// the agent.
    ///
    /// The draft of each Unsupervised Engine agent is validated as an engine document (RFC 0006
    /// §5.3). A new node has no applied profile, so a document with any detector is refused with
    /// `SOURCE_NOT_ALLOWED`. Refusals carry `extensions.code`: `INVALID_DOCUMENT`,
    /// `UNKNOWN_FIELD`, `DUPLICATE_ENTRY`, `BOUND_VIOLATED` and `SOURCE_NOT_ALLOWED`, with
    /// `detectorId` for a detector's refusal; and `CUSTOMER_CHANGE_REFUSED` for a hostname whose
    /// `piglet.` or `reproduce.` name an engine document or training definition of another
    /// customer lists (RFC 0006 §5.11), which names that detector or definition only to a System
    /// Administrator. An Unsupervised Engine agent key listed more than once is refused.
    ///
    /// A Semi-supervised Engine agent's draft that selects time series generation policies in its
    /// `time_series_sources` is refused, since a new node has no applied profile: any entry with
    /// `SOURCE_NOT_ALLOWED` at `time_series_sources[0]`, carrying `agentKey`. A
    /// `time_series_sources` that is not an array or has an entry that is not a string, or a
    /// `time_series_policies` that is not a table, is refused with `INVALID_DOCUMENT` at that key
    /// or entry, and a `time_series_policies` that is not empty with `SOURCES_INCOMPATIBLE` at
    /// `time_series_policies`.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of `customerId` is
    /// unfinished, also while it is stopped, and while any unfinished deletion saved `hostname`
    /// or holds it in a sensor period without an end.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    async fn insert_node(
        &self,
        ctx: &Context<'_>,
        name: String,
        customer_id: ID,
        description: String,
        hostname: String,
        agents: Vec<AgentDraftInput>,
        external_services: Vec<ExternalServiceInput>,
    ) -> Result<ID> {
        let system_admin = customer_access::is_system_admin(ctx);
        let users_customers = customer_access::users_customers(ctx)?;
        let customer_id = customer_id
            .as_str()
            .parse::<u32>()
            .map_err(|_| "invalid customer ID")?;

        // Check customer scoping - non-admin users can only create nodes for their customers
        if !customer_access::is_member(users_customers.as_deref(), customer_id) {
            return Err("Forbidden".into());
        }
        customer_deletion_guard::check_node_write(
            &*crate::graphql::get_store(ctx)?,
            [customer_id],
            [hostname.as_str()],
        )?;

        let agents: Vec<review_database::Agent> = agents
            .into_iter()
            .map(|new_agent| {
                check_run_as_root_draft(
                    new_agent.kind,
                    &new_agent.key,
                    new_agent.run_as_root_draft,
                )?;
                let draft = agent_draft(new_agent.kind, &new_agent.key, new_agent.draft)?;

                Ok::<_, Error>(review_database::Agent {
                    node_id: u32::MAX,
                    key: new_agent.key,
                    kind: new_agent.kind.into(),
                    status: new_agent.status.into(),
                    config: None,
                    draft,
                    installed_version: None,
                    installed_commit: None,
                    lifecycle: review_database::Lifecycle::NotInstalled,
                    bound_addrs: vec![],
                    instance: None,
                    run_as_root: false,
                    run_as_root_draft: new_agent.run_as_root_draft,
                    privilege_profile: None,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let external_services: Vec<review_database::ExternalService> = external_services
            .into_iter()
            .map(|new_external_service| {
                let draft = match new_external_service.draft {
                    Some(draft) => Some(draft.try_into().map_err(|_| {
                        Error::new(format!(
                            "Failed to convert the draft to TOML for the external service: {}",
                            new_external_service.key
                        ))
                    })?),
                    None => None,
                };

                Ok::<_, Error>(review_database::ExternalService {
                    node_id: u32::MAX,
                    key: new_external_service.key,
                    kind: new_external_service.kind.into(),
                    status: new_external_service.status.into(),
                    draft,
                    installed_version: None,
                    installed_commit: None,
                    lifecycle: review_database::Lifecycle::NotInstalled,
                    bound_addrs: vec![],
                    instance: None,
                    applied_config_digest: None,
                    applied_listen_port: None,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        engine_write::check_duplicate_keys(&agents)?;

        let _lock = lock_engine_config(ctx).await?;
        let store = crate::graphql::get_store(ctx)?;
        let map = store.node_map();
        let value = review_database::Node {
            host_address: None,
            id: u32::MAX,
            name: name.clone(),
            name_draft: Some(name),
            profile: None,
            profile_draft: Some(review_database::NodeProfile {
                customer_id,
                description,
                hostname: hostname.clone(),
            }),
            agents,
            external_services,
            creation_time: jiff::Timestamp::now(),
        };
        engine_write::validate_new_node_documents(&store, &value.agents)?;
        engine_write::validate_hog_documents(
            &store,
            None,
            value
                .agents
                .iter()
                .filter(|agent| agent.kind == review_database::AgentKind::SemiSupervised),
            Slot::Draft,
        )?;
        engine_write::check_node_guards(
            &store,
            None,
            &value.agents,
            None,
            value.profile_draft.as_ref(),
            system_admin,
        )?;
        let id = map
            .put(&value)
            .map_err(customer_deletion_guard::node_write_error)?;
        info_with_caller!(ctx, "Node {} has been registered", value.name);
        Ok(ID(id.to_string()))
    }

    /// Removes nodes, returning the node keys that no longer exist.
    ///
    /// Validates all requested nodes before deleting any of them. Refuses the whole request when
    /// any requested node holds an installed instance, which only `removeService` removes, or
    /// lists a row that cannot be found.
    ///
    /// The traffic filter rules stored for the applied hostname of each removed node are deleted,
    /// and the Sensor the node had is sent an empty list of rules, also when a later removal of the
    /// request fails. A failure of either is logged and does not fail the removal.
    ///
    /// The host of each removed node is removed too, as by `removeHost`, also when a later removal
    /// of the request fails: its entry in the list of hosts, the record of the components it has
    /// run, its own alert thresholds and its alert pause. Its alerts and stored health values stay.
    /// The host is left alone if another node has the hostname by then. A failure is logged and
    /// does not fail the removal.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of the applied customer
    /// of any requested node is unfinished, also while it is stopped.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_nodes(
        &self,
        ctx: &Context<'_>,
        #[graphql(validator(min_items = 1))] ids: Vec<ID>,
    ) -> Result<Vec<String>> {
        // Held from before the removals until the Sensors have been sent their empty lists, so that
        // no rules are added or sent in between.
        let traffic_filters = traffic_filter::lock_traffic_filters(ctx).await?;
        let (removed, sensor_hosts) = {
            let store = crate::graphql::get_store(ctx)?;
            let users_customers = customer_access::users_customers(ctx)?;
            let map = store.node_map();
            let ids = ids
                .into_iter()
                .map(|id| id.as_str().parse::<u32>().map_err(|_| "invalid ID".into()))
                .collect::<Result<Vec<u32>>>()?;

            let mut nodes = Vec::with_capacity(ids.len());
            for id in ids {
                // Check customer scoping before removing
                let Some(entry) = map.get_by_id(id).map_store_failure("cannot read a node")? else {
                    return Err("no such node".into());
                };
                if !customer_access::can_access_node(users_customers.as_deref(), &entry.0) {
                    return Err("Forbidden".into());
                }
                nodes.push(entry);
            }
            customer_deletion_guard::check_customers(
                &store,
                nodes
                    .iter()
                    .filter_map(|(node, _, _)| node.profile.as_ref())
                    .map(|profile| profile.customer_id),
            )?;
            // Only `removeService` removes an installed instance. Refuse a node that
            // holds one or whose rows cannot all be read.
            installed_guard::check_removal(
                nodes
                    .iter()
                    .map(|(node, agents, services)| (node, agents.as_slice(), services.as_slice())),
            )?;

            let mut sensor_hosts = Vec::new();
            let removed = nodes
                .iter()
                .map(|(node, _, _)| {
                    // Held until the host of the node is removed.
                    let pause_reasons = health_alert::lock_pause_reasons(ctx)?;
                    let (key, _invalid_agents, _invalid_external_services) = map
                        .remove(node.id)
                        .map_store_write("cannot remove a node", EntryKind::Node)?;
                    sensor_hosts.extend(traffic_filter::delete_rules_of_changed_node(
                        ctx,
                        &traffic_filters,
                        &store,
                        node,
                        None,
                    ));
                    health_alert::remove_host_of_deleted_node(ctx, &store, node);
                    drop(pause_reasons);

                    let name = match String::from_utf8(key) {
                        Ok(key) => key,
                        Err(e) => String::from_utf8_lossy(e.as_bytes()).into(),
                    };
                    info_with_caller!(ctx, "Node {name} has been deleted");
                    Ok(name)
                })
                .collect::<Result<Vec<String>>>();
            (removed, sensor_hosts)
        };
        // Also when a removal failed: the nodes before it are gone.
        traffic_filter::send_empty_rules(ctx, &traffic_filters, &sensor_hosts).await;
        drop(traffic_filters);
        let removed = removed?;
        super::host_address::distribute(ctx).await;
        Ok(removed)
    }

    /// Updates the given node, returning the node ID that was updated.
    ///
    /// Refuses an update that would delete an installed instance's row or change its kind; such an
    /// instance is removed only with `removeService`.
    ///
    /// A `runAsRootDraft` that is not null on an agent whose kind is not `SENSOR` is refused, naming
    /// the agent.
    ///
    /// An Unsupervised Engine agent's draft that differs from its stored draft is validated as an
    /// engine document (RFC 0006 §5.3) for the node's applied customer; one left unchanged is not.
    /// Refusals carry `extensions.code`: `INVALID_DOCUMENT`, `UNKNOWN_FIELD`, `FIELD_NOT_ALLOWED`,
    /// `DUPLICATE_ENTRY`, `BOUND_VIOLATED`, `SOURCE_NOT_ALLOWED`, `SOURCE_OF_ANOTHER_CUSTOMER`,
    /// `SOURCES_INCOMPATIBLE`, `MODEL_NOT_OF_INSTANCE`, `NOT_FOUND`, `DATA_STORE_NOT_INSTALLED`,
    /// `ADDRESS_OVERRIDE_FORBIDDEN` and `INDICATOR_NOT_ALLOWED`, with `detectorId` for a
    /// detector's refusal; and
    /// `CUSTOMER_CHANGE_REFUSED` for a customer or hostname change the node guards of RFC 0006
    /// §5.11 refuse, which names another customer's detector or definition only to a System
    /// Administrator. An `old` Unsupervised Engine draft that is not the stored one is refused with
    /// "the node changed since it was read; reload and retry".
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
    /// The time series generation policies a Semi-supervised Engine agent's draft selects in its
    /// `time_series_sources` are checked when the draft differs from its stored draft, for the
    /// node's applied customer. Each refusal carries `agentKey`, and they come in this order: a
    /// `time_series_sources` that is not an array or has an entry that is not a string, or a
    /// `time_series_policies` that is not a table, with `INVALID_DOCUMENT` at that key or entry;
    /// then, entry by entry, one that is not the decimal id of an assigned policy of the customer
    /// with `SOURCE_NOT_ALLOWED` (any entry of a node with no applied profile), one repeating an
    /// earlier entry with `DUPLICATE_ENTRY`, and one of a policy whose time-series type has no
    /// detection model of the Semi-supervised Engine, a custom policy included, with
    /// `SOURCES_INCOMPATIBLE`, each at `time_series_sources[<j>]`; then, with any entry, a policy
    /// whose Time Series Generator has no applied `giganto_name` with `DATA_STORE_NOT_INSTALLED`,
    /// and one not kept in the document's `giganto_name` with `SOURCES_INCOMPATIBLE`, both at
    /// `giganto_name`; and last a `time_series_policies` other than the one Apply fills in with
    /// `SOURCES_INCOMPATIBLE` at `time_series_policies`. A customer change is refused with
    /// `CUSTOMER_CHANGE_REFUSED` at `customer_id` while, after the write, a Semi-supervised Engine
    /// agent's config or draft selects a stored policy. A document whose `detection_models` Apply
    /// refuses and whose selection is malformed is refused as Apply refuses it, for the section.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of the node's applied
    /// customer, or of the customer the new profile gives it, is unfinished, also while it is
    /// stopped; and, while any customer's deletion is unfinished, when the new hostname is one
    /// that deletion saved or holds in a sensor period without an end.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_node_draft(
        &self,
        ctx: &Context<'_>,
        id: ID,
        old: NodeInput,
        new: NodeDraftInput,
    ) -> Result<ID> {
        let current = customer_access::load_accessible_node(ctx, &id)?;
        if let Some(profile_draft) = new.profile_draft.as_ref() {
            customer_access::check_customer_membership(ctx, &profile_draft.customer_id)?;
        }
        super::check_node_write(ctx, &current, new.profile_draft.as_ref())?;
        let i = id.as_str().parse::<u32>().map_err(|_| "invalid ID")?;

        let (mut new, not_toml) = super::input::create_draft_update(&old, new)?;
        let mut old = old.try_into()?;
        engine_write::check_agent_keys(&old, &new)?;
        let addrs = engine_write::lookup_addrs(ctx, &old, &new, Slot::Draft).await;

        let _lock = lock_engine_config(ctx).await?;
        let system_admin = customer_access::is_system_admin(ctx);
        let store = crate::graphql::get_store(ctx)?;
        let mut map = store.node_map();
        let (stored, _, _) = map
            .get_by_id(i)
            .map_store_failure("cannot read a node")?
            .ok_or("no such node")?;
        merge_installation_state(&stored, &mut old);
        merge_installation_state(&stored, &mut new);
        installed_guard::check_update(i, &stored.name, &old, &new)?;
        let changed = engine_write::changed_agents(&stored, &old, &new, Slot::Draft)?;
        engine_write::check_not_toml(&stored, &old, not_toml)?;
        let documents = engine_write::validate_documents(
            &store,
            i,
            &stored,
            &changed,
            Slot::Draft,
            &addrs,
            system_admin,
        )?;
        engine_write::validate_hog_documents(
            &store,
            stored.profile.as_ref().map(|profile| profile.customer_id),
            engine_write::changed_hogs(&stored, &new, Slot::Draft),
            Slot::Draft,
        )?;
        engine_write::check_node_guards(
            &store,
            Some(i),
            &new.agents,
            stored.profile.as_ref(),
            new.profile_draft.as_ref(),
            system_admin,
        )?;
        map.update_with_engine_documents(
            i,
            &old,
            &new,
            &engine_write::document_writes(&documents, Slot::Draft),
        )
        .map_err(|e| engine_write::store_refusal(e, &old, &documents))?;
        info_with_caller!(ctx, "Node {:?} has been modified", old.name);
        Ok(id)
    }
}

pub(super) fn merge_installation_state(
    stored: &review_database::Node,
    update: &mut review_database::NodeUpdate,
) {
    for agent in &mut update.agents {
        if let Some(stored_agent) = stored.agents.iter().find(|stored| stored.key == agent.key) {
            agent.installed_version = stored_agent.installed_version.clone();
            agent.installed_commit = stored_agent.installed_commit.clone();
            agent.lifecycle = stored_agent.lifecycle;
            agent.bound_addrs.clone_from(&stored_agent.bound_addrs);
            agent.instance = stored_agent.instance;
            agent
                .privilege_profile
                .clone_from(&stored_agent.privilege_profile);
        } else {
            agent.installed_version = None;
            agent.installed_commit = None;
            agent.lifecycle = review_database::Lifecycle::NotInstalled;
            agent.bound_addrs.clear();
            agent.instance = None;
            agent.privilege_profile = None;
        }
    }

    for service in &mut update.external_services {
        if let Some(stored_service) = stored
            .external_services
            .iter()
            .find(|stored| stored.key == service.key)
        {
            service.installed_version = stored_service.installed_version.clone();
            service.installed_commit = stored_service.installed_commit.clone();
            service.lifecycle = stored_service.lifecycle;
            service.bound_addrs.clone_from(&stored_service.bound_addrs);
            service.instance = stored_service.instance;
            // The host reports both; this crate never writes them, so a
            // rebuilt row keeps what is stored, whatever its draft became.
            service
                .applied_config_digest
                .clone_from(&stored_service.applied_config_digest);
            service.applied_listen_port = stored_service.applied_listen_port;
        } else {
            service.installed_version = None;
            service.installed_commit = None;
            service.lifecycle = review_database::Lifecycle::NotInstalled;
            service.bound_addrs.clear();
            service.instance = None;
            service.applied_config_digest = None;
            service.applied_listen_port = None;
        }
    }
}

async fn load(
    ctx: &Context<'_>,
    after: Option<OpaqueCursor<Vec<u8>>>,
    before: Option<OpaqueCursor<Vec<u8>>>,
    first: Option<usize>,
    last: Option<usize>,
) -> Result<Connection<OpaqueCursor<Vec<u8>>, Node, NodeTotalCount, EmptyFields>> {
    let store = crate::graphql::get_store(ctx)?;
    let users_customers = customer_access::users_customers(ctx)?;
    let map = store.node_map();
    let users_customers = users_customers.as_deref();

    // Apply customer filtering while collecting edges to keep pagination metadata consistent.
    let (nodes, has_previous, has_next) =
        super::super::process_load_edges(&map, after, before, first, last, None, |node| {
            customer_access::can_access_node(users_customers, node)
        });

    let nodes = nodes
        .into_iter()
        .map(|res| res.map_store_failure("cannot read node row"))
        .collect::<Result<Vec<_>>>()?;

    let mut connection = Connection::with_additional_fields(has_previous, has_next, NodeTotalCount);
    for node in nodes {
        let key = node.unique_key();
        connection
            .edges
            .push(Edge::new(OpaqueCursor(key.to_vec()), node.into()));
    }
    Ok(connection)
}

/// Returns a customer id and agent lookup keys for the node corresponding to that customer id.
///
/// # Errors
///
/// Returns an error if the node profile could not be retrieved.
pub fn agent_lookup_keys_by_customer_id(db: &Store) -> Result<HashMap<u32, Vec<String>>> {
    read_agent_lookup_keys_by_customer_id(db).map_store_failure("cannot read node row")
}

/// Reads agent keys, retaining the store cause for side-effect logging.
pub(in crate::graphql) fn read_agent_lookup_keys_by_customer_id(
    db: &Store,
) -> anyhow::Result<HashMap<u32, Vec<String>>> {
    let map = db.node_map();
    let mut customer_id_hash = HashMap::new();

    for entry in map.iter(Direction::Forward, None) {
        let node = entry?;

        if let Some(node_profile) = &node.profile {
            let agent_lookup_keys = node
                .agents
                .iter()
                .map(|agent| gen_agent_lookup_key(&agent.key, &node_profile.hostname))
                .collect::<Vec<String>>();
            customer_id_hash
                .entry(node_profile.customer_id)
                .or_insert_with(Vec::new)
                .extend_from_slice(&agent_lookup_keys);
        }
    }
    Ok(customer_id_hash)
}

#[cfg(test)]
mod tests;
