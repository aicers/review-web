use super::*;

pub(super) fn collect_initial_plan(
    store: &RwLock<Store>,
    customer_id: u32,
) -> anyhow::Result<Option<CustomerDataDeletionExecutionPlan>> {
    let store = read_store(store)?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::CollectNodes, customer_id)?;
    let mut node_ids = Vec::new();
    let mut host_fqdns = Vec::new();
    let mut event_service_fqdns = Vec::new();
    let mut remote_targets = Vec::new();

    let node_map = store.node_map();
    for candidate in store.node_map().iter(Direction::Forward, None) {
        let candidate = candidate.context("collecting customer deletion nodes")?;
        let Some(profile) = candidate.profile.as_ref() else {
            continue;
        };
        if profile.customer_id != customer_id {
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
        for agent in &node.agents {
            if agent_has_service(&agent.key, "piglet") {
                event_service_fqdns.push(service_fqdn("piglet", &profile.hostname));
            }
            // Reproduce registration and sysmon ingestion are not supported
            // yet; retain this key shape for that future event source.
            if agent_has_service(&agent.key, "reproduce") {
                event_service_fqdns.push(service_fqdn("reproduce", &profile.hostname));
            }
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
    sort_dedup(&mut event_service_fqdns);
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
    let mut holds_data = false;
    for table in DataTable::ALL {
        holds_data = match table {
            // Read above.
            DataTable::Nodes => !node_ids.is_empty(),
            DataTable::TimeSeriesGenerationPolicies => !policy_ids.is_empty(),
            _ => table.holds(&store, customer_id)?,
        };
        if holds_data {
            break;
        }
    }
    if !holds_data {
        return Ok(None);
    }
    Ok(Some(CustomerDataDeletionExecutionPlan {
        customer_id,
        review_targets: Some(ReviewDeletionTargets {
            node_ids,
            host_fqdns,
            event_service_fqdns,
        }),
        remote_targets,
        periodic_time_series_ids: policy_ids.iter().map(ToString::to_string).collect(),
    }))
}

/// A table whose rows are data of a customer.
///
/// This is the one definition of what a customer data deletion without an
/// earlier job finds to delete: [`collect_initial_plan`] makes a plan exactly
/// for a customer that holds a row of one of [`DataTable::ALL`], and
/// `customerNumbers` returns exactly those customers as `withData`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DataTable {
    /// A node is data of the customer of its applied profile only.
    Nodes,
    TimeSeriesGenerationPolicies,
    Models,
    TrainingDefinitions,
    EndpointCustomers,
    Endpoints,
}

/// The customers one row of a [`DataTable`] names.
#[derive(Clone, Copy, Debug)]
pub(super) struct RowCustomers {
    /// The customer whose data the row is.
    pub(super) holder: Option<u32>,
    /// The customer of a node's draft profile, whose data the node is not.
    pub(super) draft: Option<u32>,
}

impl RowCustomers {
    fn holder(customer_id: u32) -> Self {
        Self {
            holder: Some(customer_id),
            draft: None,
        }
    }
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

    /// Returns what the rows of the table are, for the context of an error.
    pub(super) fn rows_name(self) -> &'static str {
        match self {
            // The store reads them together, and its error does not say which
            // of them is unreadable.
            Self::Nodes => "nodes with their agents and external services",
            Self::TimeSeriesGenerationPolicies => "time series generation policies",
            Self::Models => "models",
            Self::TrainingDefinitions => "training definitions",
            Self::EndpointCustomers => "endpoint customers",
            Self::Endpoints => "endpoints",
        }
    }

    /// Returns whether a row of the table is data of `customer_id`.
    fn holds(self, store: &Store, customer_id: u32) -> anyhow::Result<bool> {
        let held = if self == Self::EndpointCustomers {
            // The table is keyed by the customer, so another customer's
            // unreadable row does not stop this one's deletion.
            store
                .senta_endpoint_customer_map()
                .get(customer_id)
                .map(|row| row.is_some())
        } else {
            self.any_row(store, |row| row.holder == Some(customer_id))
        };
        held.with_context(|| format!("collecting customer deletion {}", self.rows_name()))
    }

    /// Reads the table once, up to the first row whose customers satisfy
    /// `matches`, and returns whether there is one.
    ///
    /// # Errors
    ///
    /// Returns an error, whose context the caller adds, if a row before that
    /// one cannot be read. The store returns the training definitions and the
    /// endpoints as a whole, so any unreadable row of those is an error. It
    /// returns a node with its agents and external services, so an unreadable
    /// one of those is an error as well; a missing one is not.
    pub(super) fn any_row(
        self,
        store: &Store,
        matches: impl FnMut(RowCustomers) -> bool,
    ) -> anyhow::Result<bool> {
        match self {
            Self::Nodes => any(
                store.node_map().iter(Direction::Forward, None),
                |node| RowCustomers {
                    holder: node.profile.as_ref().map(|profile| profile.customer_id),
                    draft: node
                        .profile_draft
                        .as_ref()
                        .map(|profile| profile.customer_id),
                },
                matches,
            ),
            Self::TimeSeriesGenerationPolicies => any(
                store
                    .time_series_generation_policy_map()
                    .iter(Direction::Forward, None),
                |policy| RowCustomers::holder(policy.customer_id),
                matches,
            ),
            Self::Models => any(
                store.model_map().iter(Direction::Forward, None),
                |model| RowCustomers::holder(model.customer_id),
                matches,
            ),
            Self::TrainingDefinitions => any(
                store.training_definitions()?.into_iter().map(Ok),
                |definition| RowCustomers::holder(definition.customer_id),
                matches,
            ),
            Self::EndpointCustomers => any(
                store
                    .senta_endpoint_customer_map()
                    .iter(Direction::Forward, None),
                |customer| RowCustomers::holder(customer.customer_id),
                matches,
            ),
            Self::Endpoints => any(
                store.senta_endpoint_map().all()?.into_iter().map(Ok),
                |endpoint| RowCustomers::holder(endpoint.customer_id),
                matches,
            ),
        }
    }
}

/// Returns whether the customers of one of `rows` satisfy `matches`, reading
/// no row after it.
fn any<R>(
    rows: impl Iterator<Item = anyhow::Result<R>>,
    customers: impl Fn(&R) -> RowCustomers,
    mut matches: impl FnMut(RowCustomers) -> bool,
) -> anyhow::Result<bool> {
    for row in rows {
        if matches(customers(&row?)) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn sort_dedup<T: Ord>(values: &mut Vec<T>) {
    values.sort_unstable();
    values.dedup();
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
    // A plan with no node has no host and nothing to uninstall.
    if !review_targets.node_ids.is_empty() {
        for host in &review_targets.host_fqdns {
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
    let mut node_ids = store
        .node_map()
        .iter(Direction::Forward, None)
        .filter_map(|node| match node {
            Ok(node)
                if node
                    .profile
                    .as_ref()
                    .is_some_and(|profile| profile.customer_id == customer_id) =>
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
    let mut event_service_fqdns = Vec::with_capacity(host_fqdns.len() * 2);
    for host in &host_fqdns {
        event_service_fqdns.push(service_fqdn("piglet", host));
        // Prepared now for future reproduce-windows registration and events.
        event_service_fqdns.push(service_fqdn("reproduce", host));
    }
    sort_dedup(&mut event_service_fqdns);
    Ok(ReviewDeletionTargets {
        node_ids,
        host_fqdns,
        event_service_fqdns,
    })
}
