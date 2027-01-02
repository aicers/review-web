use std::collections::BTreeSet;

use review_database::{
    CustomerReferences,
    event::{ArrivalKey, EventDb, EventFilter, InvalidEvent},
};
use review_protocol::types::DetectionModel;

use super::*;

/// The number of arrival index rows read at a time while looking for events
/// that the store's reads leave out.
const ARRIVAL_ROWS_PER_READ: usize = 1000;
/// The context of an error of the search for the customer's events.
const COLLECTING_EVENTS: &str = "collecting customer deletion detection events";

/// Returns the plan of the first deletion of customer `customer_id`, or
/// `None` if nothing of the customer is stored.
///
/// It changes nothing: what it finds is deleted only once the job is recorded,
/// so a request that fails in between can be made again.
///
/// # Errors
///
/// Returns an error if the store cannot be read, or if nothing of the
/// customer was found but a stored detection event may be the customer's, see
/// [`has_detection_events`].
#[allow(clippy::too_many_lines)] // Keep the read-only initial ownership plan together.
pub(super) fn collect_initial_plan(
    store: &RwLock<Store>,
    customer_id: u32,
) -> anyhow::Result<Option<CustomerDataDeletionExecutionPlan>> {
    let health_hosts = health_customer_hosts(store, customer_id)?;
    let has_health_hosts = !health_hosts.is_empty();
    let store = read_store(store)?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::CollectNodes, customer_id)?;
    let mut node_ids = Vec::new();
    let mut host_fqdns = health_hosts;
    let mut module_hosts = Vec::new();
    let mut remote_targets = Vec::new();

    let preserved = preserved_node_hosts(&store, customer_id)?;
    let node_map = store.node_map();
    for candidate in store.node_map().iter(Direction::Forward, None) {
        let candidate = candidate.context("collecting customer deletion nodes")?;
        let Some(profile) = candidate.profile.as_ref() else {
            continue;
        };
        if profile.customer_id != customer_id || preserved.contains(&profile.hostname) {
            // Historical ownership is not authority over the current node.
            host_fqdns.retain(|host| *host != profile.hostname);
            continue;
        }
        let node_id = candidate.id;

        // The node_map iterator silently skips missing or unreadable Agent and
        // ExternalService records. Re-read the target Node to propagate lookup
        // errors and reject missing associations before persisting the job.
        let Some((node, missing_agents, missing_external_services)) =
            node_map
                .get_by_id(node_id)
                .with_context(|| format!("retrieving customer deletion node {node_id}"))?
        else {
            bail!("customer deletion node {node_id} no longer exists");
        };
        if !missing_agents.is_empty() || !missing_external_services.is_empty() {
            bail!(
                "retrieving connected records for node {node_id} failed (agents: {missing_agents:?}, external services: {missing_external_services:?})"
            );
        }
        let profile = node
            .profile
            .as_ref()
            .ok_or_else(|| anyhow!("customer deletion node {node_id} no longer has a profile"))?;
        node_ids.push(node.id);
        host_fqdns.push(profile.hostname.clone());
        module_hosts.push(profile.hostname.clone());
        for agent in &node.agents {
            let service = match agent.kind {
                AgentKind::Sensor => Some("piglet"),
                AgentKind::SemiSupervised => Some("hog"),
                _ => None,
            };
            if let Some(service) = service {
                remote_targets.push(CustomerDataDeletionTarget::new(
                    customer_id,
                    profile.hostname.clone(),
                    service_fqdn(service, &profile.hostname),
                ));
            }
        }
    }
    sort_dedup(&mut node_ids);
    sort_dedup(&mut host_fqdns);
    sort_dedup(&mut module_hosts);
    remote_targets.sort_unstable_by(|a, b| a.target_service_key.cmp(&b.target_service_key));
    remote_targets.dedup_by(|a, b| a.target_service_key == b.target_service_key);

    let mut policy_ids = Vec::new();
    for policy in store
        .time_series_generation_policy_map()
        .iter(Direction::Forward, None)
    {
        let policy =
            policy.context("collecting customer deletion time series generation policies")?;
        if policy.customer_id == customer_id {
            policy_ids.push(policy.id);
        }
    }
    sort_dedup(&mut policy_ids);
    let has_sensors = !store
        .sensors_of_customer(customer_id)
        .with_context(|| format!("collecting customer deletion sensors for {customer_id}"))?
        .is_empty();
    let holds_data = has_sensors || holds_row(&store, customer_id, &node_ids, &policy_ids)?;
    // The events can be very many, so they are read only if nothing else of
    // the customer was found.
    if !holds_data
        && !has_health_hosts
        && store
            .alerts_map()
            .list(
                &review_database::AlertFilter::new(review_database::AlertScope::of([customer_id])),
                Direction::Forward,
                None,
                1,
            )
            .context("checking customer alerts")?
            .is_empty()
        && !has_detection_events(&store, customer_id)?
    {
        return Ok(None);
    }
    Ok(Some(CustomerDataDeletionExecutionPlan {
        customer_id,
        module_hosts: module_hosts.clone(),
        review_targets: Some(ReviewDeletionTargets {
            node_hosts: module_hosts,
            node_ids,
            host_fqdns,
        }),
        remote_targets,
        periodic_time_series_ids: policy_ids.iter().map(ToString::to_string).collect(),
    }))
}

/// Returns whether the customer holds a row of one of [`DataTable::ALL`],
/// reading no table after the first with one. `node_ids` and `policy_ids` are
/// the customer's nodes and time series generation policies, already read.
fn holds_row(
    store: &Store,
    customer_id: u32,
    node_ids: &[u32],
    policy_ids: &[u32],
) -> anyhow::Result<bool> {
    for table in DataTable::ALL {
        let held = match table {
            DataTable::Nodes => !node_ids.is_empty(),
            DataTable::TimeSeriesGenerationPolicies => !policy_ids.is_empty(),
            DataTable::Models => any(store.model_map().iter(Direction::Forward, None), |model| {
                model.customer_id == customer_id
            })
            .context("collecting customer deletion models")?,
            DataTable::TrainingDefinitions => store
                .training_definitions()
                .context("collecting customer deletion training definitions")?
                .iter()
                .any(|definition| definition.customer_id == customer_id),
            // The table is keyed by the customer, so another customer's
            // unreadable row does not stop this one's deletion.
            DataTable::EndpointCustomers => store
                .senta_endpoint_customer_map()
                .get(customer_id)
                .context("collecting customer deletion endpoint customers")?
                .is_some(),
            DataTable::Endpoints => store
                .senta_endpoint_map()
                .all()
                .context("collecting customer deletion endpoints")?
                .iter()
                .any(|endpoint| endpoint.customer_id == customer_id),
        };
        if held {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A table whose rows are data of a customer.
///
/// Apart from sensor history and detection events, this is the shared
/// definition of what an initial deletion finds to delete and what
/// `customerNumbers` returns as `withData`. [`collect_initial_plan`] also
/// creates a plan for a customer that has sensor history or for which
/// [`has_detection_events`] finds an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DataTable {
    /// An unmarked node is data of the customer of its applied profile only.
    Nodes,
    TimeSeriesGenerationPolicies,
    Models,
    TrainingDefinitions,
    EndpointCustomers,
    Endpoints,
}

impl DataTable {
    /// Every table, in the order an initial plan looks at them.
    pub(super) const ALL: [Self; 6] = [
        Self::Nodes,
        Self::TimeSeriesGenerationPolicies,
        Self::Models,
        Self::TrainingDefinitions,
        Self::EndpointCustomers,
        Self::Endpoints,
    ];

    /// Returns the customers whose data a row of the table is.
    pub(super) fn holders(self, references: &CustomerReferences) -> &BTreeSet<u32> {
        match self {
            Self::Nodes => &references.applied_profiles,
            Self::TimeSeriesGenerationPolicies => &references.time_series_generation_policies,
            Self::Models => &references.models,
            Self::TrainingDefinitions => &references.training_definitions,
            Self::EndpointCustomers => &references.endpoint_customers,
            Self::Endpoints => &references.endpoints,
        }
    }
}

/// Returns whether one of `rows` satisfies `matches`, reading no row after it.
fn any<R>(
    rows: impl Iterator<Item = anyhow::Result<R>>,
    matches: impl Fn(&R) -> bool,
) -> anyhow::Result<bool> {
    for row in rows {
        if matches(&row?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns whether a detection event of the customer is stored.
///
/// It reads the stored events until it finds one of the customer, all of them
/// if there is none.
///
/// # Errors
///
/// Returns an error if none was found but whose a stored event is cannot be
/// told, since it may be the customer's. That is an event that cannot be
/// decoded, and one whose detection model the store does not know: the
/// store's reads leave it out, and nothing the store offers tells its
/// customer without deleting it. Neither answer would do for such an event:
/// `false` would leave the customer's data behind, and `true` would record a
/// deletion of a customer that may have nothing, which refuses its first real
/// one later.
fn has_detection_events(store: &Store, customer_id: u32) -> anyhow::Result<bool> {
    let events = store.events();
    for item in events.iter_forward() {
        let (_, event) = item.map_err(|error| match error {
            InvalidEvent::Iteration(error) => anyhow!(error).context(COLLECTING_EVENTS),
            InvalidEvent::Key(_) | InvalidEvent::Value(_) => {
                anyhow!("a stored detection event cannot be decoded").context(COLLECTING_EVENTS)
            }
        })?;
        if event.stamp().customer_id == customer_id {
            return Ok(true);
        }
    }
    #[cfg(test)]
    tests::checkpoint(store, tests::Stage::UnknownModelEvents, customer_id)?;
    if let Some(row) = event_of_unknown_model(&events).context(COLLECTING_EVENTS)? {
        return Err(anyhow!(
            "the customer of the stored detection event {} cannot be told, since its detection \
             model is unknown",
            row.event_key()
        )
        .context(COLLECTING_EVENTS));
    }
    Ok(false)
}

/// Returns the arrival index row of a stored event whose detection model is
/// unknown, which the store's reads leave out, or `None` if there is none.
///
/// The arrival index has a row for every stored event, and a read of it
/// returns the last row it went past, whose key holds the detection model. A
/// read that returns an event for each of its rows left none out, so only the
/// rows of the others are looked at one by one.
fn event_of_unknown_model(events: &EventDb<'_>) -> anyhow::Result<Option<ArrivalKey>> {
    let every_event = EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    );
    let read = |after, rows| events.read_by_arrival(&every_event, after, usize::MAX, rows);

    let mut after = None;
    loop {
        let page = read(after, ARRIVAL_ROWS_PER_READ)?;
        let Some(last) = page.last_scanned else {
            return Ok(None);
        };
        if page.events.len() < ARRIVAL_ROWS_PER_READ {
            let mut before = after;
            while let Some(row) = read(before, 1)?.last_scanned {
                // The bytes of the keys sort as the rows do. The row `last`
                // itself may have been removed since the page was read.
                if row.to_bytes() > last.to_bytes() {
                    break;
                }
                if has_unknown_model(row) {
                    return Ok(Some(row));
                }
                before = Some(row);
            }
        }
        if !page.has_more {
            return Ok(None);
        }
        after = Some(last);
    }
}

/// Returns whether the event of an arrival index row has a detection model
/// that `review-protocol` does not know. An event key holds the model's
/// number in bits 32 to 63.
fn has_unknown_model(row: ArrivalKey) -> bool {
    let [_, _, _, _, _, _, _, _, a, b, c, d, ..] = row.event_key().to_be_bytes();
    DetectionModel::try_from(u32::from_be_bytes([a, b, c, d])).is_err()
}

pub(super) fn sort_dedup<T: Ord>(values: &mut Vec<T>) {
    values.sort_unstable();
    values.dedup();
}

/// Removes nodes marked since the initial scan before a new job fixes its targets.
/// The caller excludes store writers through this check and job creation.
///
/// # Errors
///
/// Returns an error if marks, nodes or the saved deletion cannot be read.
pub(super) fn exclude_marked_nodes(
    store: &Store,
    plan: &mut CustomerDataDeletionExecutionPlan,
) -> anyhow::Result<()> {
    let preserved = preserved_node_hosts(store, plan.customer_id)?;
    if preserved.is_empty() {
        return Ok(());
    }
    plan.module_hosts.retain(|host| !preserved.contains(host));
    plan.remote_targets
        .retain(|target| !preserved.contains(target.host_fqdn()));
    if let Some(targets) = &mut plan.review_targets {
        targets.node_hosts.retain(|host| !preserved.contains(host));
        targets.host_fqdns.retain(|host| !preserved.contains(host));
        let mut excluded_ids = HashSet::new();
        for node in store.node_map().iter(Direction::Forward, None) {
            let node = node.context("checking marked nodes before saving deletion targets")?;
            if node
                .profile
                .as_ref()
                .is_some_and(|profile| preserved.contains(&profile.hostname))
            {
                excluded_ids.insert(node.id);
            }
        }
        targets.node_ids.retain(|id| !excluded_ids.contains(id));
    }
    Ok(())
}

pub(super) fn initial_job(
    plan: &CustomerDataDeletionExecutionPlan,
    requested_at: i64,
) -> CustomerDataDeletionJob {
    let review_targets = plan
        .review_targets
        .as_ref()
        .expect("an initial plan always contains Review targets");
    let mut service_results = vec![service_result(
        CustomerDataDeletionService::Review,
        review_targets.host_fqdns.clone(),
        requested_at,
    )];
    for target in &plan.remote_targets {
        let service = if target.target_service_key.starts_with("piglet.") {
            CustomerDataDeletionService::Sensor
        } else {
            CustomerDataDeletionService::SemiSupervised
        };
        service_results.push(service_result(
            service,
            vec![target.host_fqdn.clone()],
            requested_at,
        ));
    }
    // Historical health hosts have no modules belonging to this deletion.
    if !review_targets.node_ids.is_empty() {
        for host in &plan.module_hosts {
            service_results.push(service_result(
                CustomerDataDeletionService::ModuleRemoval,
                vec![host.clone()],
                requested_at,
            ));
        }
    }
    let mut job = CustomerDataDeletionJob::new(plan.customer_id, service_results);
    job.periodic_time_series_ids
        .clone_from(&plan.periodic_time_series_ids);
    job
}

pub(super) fn service_result(
    service: CustomerDataDeletionService,
    host_fqdns: Vec<String>,
    requested_at: i64,
) -> CustomerDataDeletionServiceResult {
    CustomerDataDeletionServiceResult {
        service,
        host_fqdns,
        status: CustomerDataDeletionStatus::InProgress,
        requested_at,
        completed_at: None,
        error: None,
    }
}

pub(super) fn retry_plan(
    store: &RwLock<Store>,
    job: &CustomerDataDeletionJob,
) -> anyhow::Result<CustomerDataDeletionExecutionPlan> {
    plan_from_results(store, job, CustomerDataDeletionStatus::Failed)
}

pub(super) fn plan_from_results(
    store: &RwLock<Store>,
    job: &CustomerDataDeletionJob,
    selected_status: CustomerDataDeletionStatus,
) -> anyhow::Result<CustomerDataDeletionExecutionPlan> {
    let mut review_targets = None;
    let mut remote_targets = Vec::new();
    for result in job
        .service_results
        .iter()
        .filter(|result| result.status == selected_status)
    {
        let service = match result.service {
            CustomerDataDeletionService::Review => {
                if review_targets.is_some() {
                    bail!(
                        "customer deletion job {} has duplicate Review results",
                        job.customer_id
                    );
                }

                review_targets = Some(restore_review_targets(
                    store,
                    job.customer_id,
                    &result.host_fqdns,
                )?);
                continue;
            }
            CustomerDataDeletionService::Sensor => "piglet",
            CustomerDataDeletionService::SemiSupervised => "hog",
            // The Data Store step computes its targets itself, and the
            // stages read the `ModuleRemoval` results from the stored job.
            CustomerDataDeletionService::DataStore | CustomerDataDeletionService::ModuleRemoval => {
                continue;
            }
        };
        let host_fqdn = result
            .host_fqdns
            .first()
            .ok_or_else(|| anyhow!("remote deletion result has no host FQDN"))?;
        // Nothing is sent to a given-up host.
        if job.abandoned_hosts.contains(host_fqdn) {
            continue;
        }
        remote_targets.push(CustomerDataDeletionTarget::new(
            job.customer_id,
            host_fqdn.clone(),
            service_fqdn(service, host_fqdn),
        ));
    }
    remote_targets.sort_unstable_by(|a, b| a.target_service_key.cmp(&b.target_service_key));
    remote_targets.dedup_by(|a, b| a.target_service_key == b.target_service_key);
    Ok(CustomerDataDeletionExecutionPlan {
        customer_id: job.customer_id,
        module_hosts: Vec::new(),
        review_targets,
        remote_targets,
        periodic_time_series_ids: Vec::new(),
    })
}

pub(super) fn restore_review_targets(
    store: &RwLock<Store>,
    customer_id: u32,
    persisted_host_fqdns: &[String],
) -> anyhow::Result<ReviewDeletionTargets> {
    let store = read_store(store)?;
    let preserved = preserved_node_hosts(&store, customer_id)?;
    let mut node_ids = store
        .node_map()
        .iter(Direction::Forward, None)
        .filter_map(|node| match node {
            Ok(node)
                if node.profile.as_ref().is_some_and(|profile| {
                    profile.customer_id == customer_id && !preserved.contains(&profile.hostname)
                }) =>
            {
                Some(Ok(node.id))
            }
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    sort_dedup(&mut node_ids);
    let mut host_fqdns = persisted_host_fqdns.to_vec();
    sort_dedup(&mut host_fqdns);
    // Module-removal results preserve the initial node hosts after nodes disappear.
    let mut node_hosts = store
        .customer_data_deletion_map()
        .get(customer_id)
        .context("restoring customer deletion node hosts")?
        .map_or_else(Vec::new, |job| deletion_node_hosts(&job));
    for id in &node_ids {
        if let Some((node, _, _)) = store
            .node_map()
            .get_by_id(*id)
            .with_context(|| format!("restoring customer deletion node {id}"))?
            && let Some(profile) = node.profile
        {
            node_hosts.push(profile.hostname);
        }
    }
    sort_dedup(&mut node_hosts);
    Ok(ReviewDeletionTargets {
        node_hosts,
        node_ids,
        host_fqdns,
    })
}

/// Collects hosts from retained rows even after their nodes and sensor history are gone.
/// Releases the outer store guard between bounded reads.
// Keep the bounded scans of both row resolutions and alerts together.
#[allow(clippy::too_many_lines)]
fn health_customer_hosts(
    store_lock: &RwLock<Store>,
    customer_id: u32,
) -> anyhow::Result<Vec<String>> {
    const BATCH: usize = 128;
    let sources = {
        let store = read_store(store_lock)?;
        let table = store.metrics_map();
        let mut sources = table
            .hour_sources(None)
            .context("collecting hourly health sources")?;
        sources.extend(
            table
                .minute_sources(None)
                .context("collecting minute health sources")?,
        );
        sources.sort_unstable();
        sources.dedup();
        sources
    };
    let mut hosts = Vec::new();
    let filter = review_database::AlertFilter::new(review_database::AlertScope::of([customer_id]));
    let mut after = None;
    loop {
        let alerts = read_store(store_lock)?
            .alerts_map()
            .list(&filter, Direction::Forward, after, BATCH)
            .context("collecting alert hosts for deletion")?;
        let count = alerts.len();
        after = alerts.last().map(|alert| review_database::AlertPosition {
            opened: alert.opened,
            number: alert.number,
        });
        hosts.extend(
            alerts
                .iter()
                .filter_map(|alert| alert.condition.host().map(str::to_owned)),
        );
        if count < BATCH {
            break;
        }
    }
    for source in sources {
        if matches!(source.kind, review_database::MetricSourceKind::Sensor(_)) {
            continue;
        }
        let mut found = false;
        for hourly in [true, false] {
            let mut cursor = i64::MIN;
            loop {
                let (count, end, matches) = if hourly {
                    let rows = read_store(store_lock)?
                        .metrics_map()
                        .hours(&source, cursor, i64::MAX, Direction::Forward, Some(BATCH))
                        .context("checking hourly health owners")?;
                    (
                        rows.len(),
                        rows.last().map(|row| row.end),
                        rows.iter().any(|row| match &row.values {
                            review_database::MetricHourValues::Host(value) => {
                                value.customer_id == Some(customer_id)
                            }
                            review_database::MetricHourValues::DataStore(value) => {
                                value.customer_id == Some(customer_id)
                            }
                            review_database::MetricHourValues::Sensor(_) => false,
                        }),
                    )
                } else {
                    let rows = read_store(store_lock)?
                        .metrics_map()
                        .minutes(&source, cursor, i64::MAX, Direction::Forward, Some(BATCH))
                        .context("checking minute health owners")?;
                    (
                        rows.len(),
                        rows.last().map(|row| row.end),
                        rows.iter().any(|row| match &row.values {
                            review_database::MetricMinuteValues::Host(value) => {
                                value.customer_id == Some(customer_id)
                            }
                            review_database::MetricMinuteValues::DataStore(value) => {
                                value.customer_id == Some(customer_id)
                            }
                            review_database::MetricMinuteValues::Sensor(_) => false,
                        }),
                    )
                };
                if matches {
                    found = true;
                    break;
                }
                if count < BATCH {
                    break;
                }
                let Some(end) = end else {
                    break;
                };
                cursor = end;
            }
            if found {
                break;
            }
        }
        if found {
            hosts.push(source.host);
        }
    }
    sort_dedup(&mut hosts);
    Ok(hosts)
}
