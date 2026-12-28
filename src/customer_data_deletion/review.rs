use super::*;

/// Runs the Review stage's worker, and records its result.
///
/// Once the worker has deleted everything, and before the Review result is
/// recorded `Succeeded`, `agent_manager` is told of the sensors whose packet
/// holds were removed, and `endpoint_manager` that the customer's endpoint
/// data is deleted. An error either returns, including that it does not
/// support this, is logged and fails nothing. A Review stage resumed after a
/// restart tells `endpoint_manager` again. It no longer finds the holds, but
/// every sensor is sent its list when it connects after the restart.
pub(super) async fn run_review_worker_and_persist(
    store: Arc<RwLock<Store>>,
    policies_lock: Arc<TimeSeriesGenerationPoliciesLock>,
    packet_holds: Arc<PacketHoldOperations>,
    agent_manager: SharedAgentManager,
    endpoint_manager: SharedEndpointManager,
    customer_id: u32,
    targets: ReviewDeletionTargets,
) {
    let worker_store = Arc::clone(&store);
    let outcome = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        tests::checkpoint(
            &*read_store(&worker_store)?,
            tests::Stage::Worker,
            customer_id,
        )?;
        delete_review_data(
            &worker_store,
            &policies_lock,
            &packet_holds,
            customer_id,
            &targets,
        )
    })
    .await;
    if let Ok(Ok(held_sensors)) = &outcome {
        if !held_sensors.is_empty() {
            tell_packet_holds_changed(&agent_manager, held_sensors).await;
        }
        if let Err(notify_error) = endpoint_manager
            .customer_endpoint_data_deleted(customer_id)
            .await
        {
            warn!(
                customer_id,
                "failed to tell REview that the customer's endpoint data is deleted: \
                 {notify_error:#}"
            );
        }
    }
    let (status, error_message) = match outcome {
        Ok(Ok(_)) => (CustomerDataDeletionStatus::Succeeded, None),
        Ok(Err(worker_error)) => (
            CustomerDataDeletionStatus::Failed,
            Some(format!("{worker_error:#}")),
        ),
        Err(join_error) => (
            CustomerDataDeletionStatus::Failed,
            Some(format!(
                "Review deletion worker failed to join: {join_error}"
            )),
        ),
    };
    if let Err(persist_error) =
        persist_review_terminal(&store, customer_id, status, error_message.as_deref())
    {
        error!(
            customer_id,
            "failed to persist Review deletion result: {persist_error:#}"
        );
    }
}

/// Deletes the Review data of customer `customer_id`, and returns the names of
/// the sensors whose packet holds it removed, sorted and without duplicates.
/// They include sensors that moved to another customer.
///
/// It refuses before touching anything while one of the customer's nodes
/// still holds a row with an instance number, what the Central Manager
/// installed and the earlier stages uninstall, or a Siro or `flared` row,
/// which every customer shares and the deletion never removes. Any other row
/// without an instance number, registered by hand, is removed from the
/// records only, and its removal is logged.
///
/// It runs on a blocking worker: it waits for `policies_lock` there, and for
/// the running changes of the customer's `packet_holds`.
// The steps are one sequence of stages, each with its test checkpoint, and read best in order.
#[allow(clippy::too_many_lines)]
pub(super) fn delete_review_data(
    store_lock: &RwLock<Store>,
    policies_lock: &TimeSeriesGenerationPoliciesLock,
    packet_holds: &PacketHoldOperations,
    customer_id: u32,
    targets: &ReviewDeletionTargets,
) -> anyhow::Result<Vec<String>> {
    let store = read_store(store_lock)?;
    refuse_installed_modules(&store, &targets.node_ids)?;
    // The earlier stages uninstalled the customer's sensors, so the node
    // table no longer names them; their names are passed instead. This runs
    // before the nodes are removed, and again on a retry, which changes
    // nothing once it succeeded.
    let dai_sensors: Vec<String> = targets
        .node_hosts
        .iter()
        .map(|host_fqdn| service_fqdn("piglet", host_fqdn))
        .collect();
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::Dai, customer_id).with_context(|| {
        format!("deleting device identification data for customer {customer_id}")
    })?;
    store
        .delete_dai_customer(customer_id, &dai_sensors)
        .with_context(|| {
            format!("deleting device identification data for customer {customer_id}")
        })?;
    for host_fqdn in &targets.node_hosts {
        #[cfg(test)]
        tests::checkpoint(&store, tests::Stage::TrafficFilters, customer_id)?;
        store
            .traffic_filter_map()
            .remove(host_fqdn)
            .with_context(|| format!("deleting traffic filter rules for {host_fqdn}"))?;
    }
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::CustomerNetworks, customer_id)
        .with_context(|| format!("deleting customer networks for customer {customer_id}"))?;
    store
        .customer_networks_map()
        .remove(customer_id)
        .with_context(|| format!("deleting customer networks for customer {customer_id}"))?;
    // Removing the networks records changes too. Forget their times afterwards,
    // even when no networks remain, as on a resumed deletion.
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::NetworkChanges, customer_id)
        .with_context(|| format!("deleting customer network changes for customer {customer_id}"))?;
    store
        .customer_networks_map()
        .forget_changes(customer_id)
        .with_context(|| format!("deleting customer network changes for customer {customer_id}"))?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::NetworkLists, customer_id)
        .with_context(|| format!("deleting network lists for customer {customer_id}"))?;
    store
        .network_lists_map()
        .remove(customer_id)
        .with_context(|| format!("deleting network lists for customer {customer_id}"))?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::Channels, customer_id)
        .with_context(|| format!("deleting channels for customer {customer_id}"))?;
    store
        .channels_map()
        .remove_all(customer_id)
        .with_context(|| format!("deleting channels for customer {customer_id}"))?;
    for node_id in &targets.node_ids {
        #[cfg(test)]
        tests::checkpoint(&store, tests::Stage::Nodes, customer_id)?;
        let Some((node, _, _)) = store.node_map().get_by_id(*node_id)? else {
            continue;
        };
        let host = node_host(&node);
        for agent in &node.agents {
            warn!(
                node_id,
                host,
                kind = ?agent.kind,
                "removing an agent registered by hand from the records only; it keeps running"
            );
        }
        for service in &node.external_services {
            warn!(
                node_id,
                host,
                kind = ?service.kind,
                "removing an external service registered by hand from the records only; it keeps running"
            );
        }
        let (_, invalid_agents, invalid_external_services) = store
            .node_map()
            .remove(*node_id)
            .with_context(|| format!("deleting node {node_id}"))?;
        #[cfg(test)]
        let (invalid_agents, invalid_external_services) =
            tests::injected_associated_deletion_failures(&store, *node_id)
                .unwrap_or((invalid_agents, invalid_external_services));
        retry_failed_associated_deletions(
            &store,
            *node_id,
            &invalid_agents,
            &invalid_external_services,
        )?;
    }
    drop(store);
    delete_health_data(store_lock, customer_id, &targets.host_fqdns)?;
    let store = read_store(store_lock)?;
    // A node is removed before these rows, so its late reports cannot recreate them.
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::Scenarios, customer_id)
        .with_context(|| format!("deleting detection scenarios for customer {customer_id}"))?;
    store
        .remove_customer_scenarios(customer_id)
        .with_context(|| format!("deleting detection scenarios for customer {customer_id}"))?;
    // An engine registered by hand can report until its node is removed.
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::EngineCounts, customer_id).with_context(|| {
        format!("deleting engine truncation sums and exclusion reports for customer {customer_id}")
    })?;
    store
        .remove_customer_engine_counts(customer_id)
        .with_context(|| {
            format!(
                "deleting engine truncation sums and exclusion reports for customer {customer_id}"
            )
        })?;
    // An engine registered by hand keeps running, and `REview` stores its
    // events until its node is removed, so they are deleted only now.
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::Events, customer_id)
        .with_context(|| format!("deleting detection events for customer {customer_id}"))?;
    store
        .events()
        .remove_by_customer(customer_id)
        .with_context(|| format!("deleting detection events for customer {customer_id}"))?;
    // While a node of the customer gives a sensor name, the next write of the
    // node would give the customer an entry again, so this runs once they are
    // gone. The customer's time stays closed to the customers that get its
    // sensors.
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::SensorCustomers, customer_id)
        .with_context(|| format!("forgetting customer {customer_id} in the sensor history"))?;
    store
        .sensor_customers_map()
        .forget_customer(customer_id)
        .with_context(|| format!("forgetting customer {customer_id} in the sensor history"))?;
    // The history rows carry the customer id they were recorded under, so
    // this also removes those of the customer's nodes removed before the
    // deletion.
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::ConfigHistory, customer_id)
        .with_context(|| format!("deleting configuration history for customer {customer_id}"))?;
    store
        .remove_customer_config_history(customer_id)
        .with_context(|| format!("deleting configuration history for customer {customer_id}"))?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::Unsupervised, customer_id).with_context(|| {
        format!("deleting Unsupervised Engine records for customer {customer_id}")
    })?;
    store
        .remove_customer_unsupervised_records(customer_id)
        .with_context(|| {
            format!("deleting Unsupervised Engine records for customer {customer_id}")
        })?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::Endpoints, customer_id)
        .with_context(|| format!("deleting the endpoint rows of customer {customer_id}"))?;
    delete_endpoint_rows(&store, customer_id)
        .with_context(|| format!("deleting the endpoint rows of customer {customer_id}"))?;
    // Removing the nodes detached the customer's engine instances and
    // cleared every assignment of its generators, so no generator is told.
    // The customer's models and definitions, which may have named these
    // policies, are already gone. The lock keeps a
    // `removeTimeSeriesGenerationPolicies` from finding a policy it checked
    // gone; it is taken before the store, as a removal takes it.
    drop(store);
    {
        let _policies = policies_lock.blocking_lock();
        read_store(store_lock)?
            .time_series_generation_policy_map()
            .remove_customer_policies(customer_id)
            .with_context(|| {
                format!("deleting time series generation policies for customer {customer_id}")
            })?;
    }
    // An addition that began before the deletion may still be asking sensors.
    // With the lock, it has stored its hold or given up, and any later one is
    // refused while this deletion is unfinished. The lock is taken before the
    // store, as an addition takes it.
    let _holds = packet_holds.blocking_lock(customer_id);
    let store = read_store(store_lock)?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::PacketHolds, customer_id)
        .with_context(|| format!("deleting packet holds for customer {customer_id}"))?;
    // A hold that cannot be read is removed all the same, so this fails
    // nothing.
    let mut held_sensors: Vec<String> = match store.packet_holds_map().list(customer_id) {
        Ok(holds) => holds.into_iter().flat_map(|hold| hold.sensors).collect(),
        Err(error) => {
            error!(
                customer_id,
                "cannot tell which sensors' packet holds are deleted: {error:#}"
            );
            Vec::new()
        }
    };
    sort_dedup(&mut held_sensors);
    store
        .packet_holds_map()
        .remove_all(customer_id)
        .with_context(|| format!("deleting packet holds for customer {customer_id}"))?;
    Ok(held_sensors)
}

/// Returns the endpoint IDs of customer `customer_id` a deletion deletes the
/// data of, sorted and without duplicates.
///
/// They are those the stored job lists and that of every endpoint row of the
/// customer: the job may list an endpoint whose row is already gone, and an
/// endpoint row may have been written without the job listing it.
pub(super) fn customer_endpoint_ids(store: &Store, customer_id: u32) -> anyhow::Result<Vec<Uuid>> {
    let mut endpoint_ids = store
        .customer_data_deletion_map()
        .get(customer_id)
        .context("reading the deletion job")?
        .map_or_else(Vec::new, |job| job.endpoint_ids);
    endpoint_ids.extend(
        store
            .senta_endpoint_map()
            .of_customer(customer_id)
            .context("reading the endpoints")?
            .into_iter()
            .map(|endpoint| endpoint.endpoint_id),
    );
    sort_dedup(&mut endpoint_ids);
    Ok(endpoint_ids)
}

/// Deletes the Clumit Endpoint rows of customer `customer_id`.
///
/// Its endpoints are those the stored job lists and any endpoint row of the
/// customer. Per endpoint, it deletes the unenroll request, the document
/// results, the commands, the shell close statements, the status report, the
/// endpoint events, the Giganto losses and Giganto last-received rows, and
/// then the endpoint row.
/// It then deletes all of the customer's IP history, its enrollment attempts,
/// keyset documents, current documents, address-document roots, rule packs
/// and signed-pack markers, and last its endpoint-customer row. What is
/// already gone is skipped, so a resumed Review stage deletes whatever is
/// left.
///
/// The install rows, the recovery-key documents, the active list and the
/// Giganto entry rows are not the customer's alone, and are left.
pub(super) fn delete_endpoint_rows(store: &Store, customer_id: u32) -> anyhow::Result<()> {
    let endpoint_ids = customer_endpoint_ids(store, customer_id)?;
    let endpoints = store.senta_endpoint_map();
    let commands = store.senta_endpoint_command_map();
    for endpoint_id in endpoint_ids {
        let context = |table: &str| format!("deleting the {table} of endpoint {endpoint_id}");
        store
            .senta_endpoint_unenroll_request_map()
            .delete_endpoint(endpoint_id)
            .with_context(|| context("unenroll request"))?;
        store
            .senta_endpoint_document_result_map()
            .delete_endpoint(endpoint_id)
            .with_context(|| context("document results"))?;
        for command in commands
            .of_endpoint(endpoint_id)
            .with_context(|| context("commands"))?
        {
            commands
                .delete(command.command_id)
                .with_context(|| context("commands"))?;
        }
        store
            .senta_endpoint_status_report_map()
            .delete_endpoint(endpoint_id)
            .with_context(|| context("status report"))?;
        store
            .senta_endpoint_event_map()
            .delete_endpoint(endpoint_id)
            .with_context(|| context("events"))?;
        store
            .senta_endpoint_giganto_loss_map()
            .delete_endpoint(endpoint_id)
            .with_context(|| context("Giganto losses"))?;
        store
            .senta_endpoint_giganto_last_received_map()
            .delete_endpoint(endpoint_id)
            .with_context(|| context("Giganto last-received rows"))?;
        store
            .senta_endpoint_shell_close_statement_map()
            .delete_endpoint(customer_id, endpoint_id)
            .with_context(|| context("shell close statements"))?;
        endpoints
            .delete(endpoint_id)
            .with_context(|| context("row"))?;
    }
    store
        .senta_endpoint_ip_history_map()
        .delete_customer(customer_id)
        .with_context(|| format!("deleting the IP history of customer {customer_id}"))?;
    let attempts = store.senta_endpoint_enrollment_attempt_map();
    for attempt in attempts
        .of_customer(customer_id)
        .context("reading the enrollment attempts")?
    {
        attempts
            .delete(&attempt.spki_hash, attempt.attempt_id)
            .with_context(|| format!("deleting enrollment attempt {}", attempt.attempt_id))?;
    }
    store
        .senta_endpoint_keyset_document_map()
        .delete_customer(customer_id)
        .context("deleting the keyset documents")?;
    store
        .senta_endpoint_current_document_map()
        .delete_customer(customer_id)
        .context("deleting the current documents")?;
    store
        .senta_endpoint_address_root_map()
        .delete_customer(customer_id)
        .context("deleting the address-document roots")?;
    store
        .remove_customer_endpoint_packs(customer_id)
        .context("deleting the endpoint rule packs and signed-pack markers")?;
    store
        .senta_endpoint_customer_map()
        .delete(customer_id)
        .context("deleting the endpoint registration")
}

/// Refuses while one of `node_ids` holds a row with an instance number, or a
/// Siro or `flared` row without one.
///
/// This is the numbered half of the check `removeNodes` applies; a row whose
/// record is missing is left to `retry_failed_associated_deletions`. Siro and
/// `flared` are shared by every customer, so a node carrying either is kept
/// even when its row was registered by hand: a deletion created before the
/// row was added is not refused when it is requested again, and this is what
/// keeps the node.
pub(super) fn refuse_installed_modules(store: &Store, node_ids: &[u32]) -> anyhow::Result<()> {
    let mut installed = Vec::new();
    for node_id in node_ids {
        if let Some((node, _, _)) = store
            .node_map()
            .get_by_id(*node_id)
            .with_context(|| format!("retrieving node {node_id}"))?
        {
            let host = node_host(&node);
            installed.extend(
                node_numbered_rows(&node, host)
                    .into_iter()
                    .map(|row| format!("{} {}", row.host, row.name())),
            );
            installed.extend(
                node.external_services
                    .iter()
                    .filter(|service| {
                        service.instance.is_none() && SHARED_SERVICE_KINDS.contains(&service.kind)
                    })
                    .map(|service| {
                        let package_id = service
                            .kind
                            .package_id()
                            .map_or_else(|| format!("{:?}", service.kind), str::to_owned);
                        format!("{host} {package_id} without an instance number")
                    }),
            );
        }
    }
    if installed.is_empty() {
        Ok(())
    } else {
        bail!("{}", installed_modules_message(&installed))
    }
}

/// Returns the host name of `node`'s applied profile, or its name without
/// one.
pub(super) fn node_host(node: &Node) -> &str {
    node.profile
        .as_ref()
        .map_or(node.name.as_str(), |profile| profile.hostname.as_str())
}

pub(super) fn retry_failed_associated_deletions(
    store: &Store,
    node_id: u32,
    invalid_agents: &[String],
    invalid_external_services: &[String],
) -> anyhow::Result<()> {
    let mut failed_agents = Vec::new();
    for agent_key in invalid_agents {
        let result = retry_agent_deletion(store, node_id, agent_key);
        if let Err(error) = result {
            error!(
                node_id,
                agent_key, "retrying connected agent deletion failed: {error:#}"
            );
            failed_agents.push(format!("{agent_key}: {error:#}"));
        }
    }

    let mut failed_external_services = Vec::new();
    for external_service_key in invalid_external_services {
        let result = retry_external_service_deletion(store, node_id, external_service_key);
        if let Err(error) = result {
            error!(
                node_id,
                external_service_key,
                "retrying connected external service deletion failed: {error:#}"
            );
            failed_external_services.push(format!("{external_service_key}: {error:#}"));
        }
    }

    if failed_agents.is_empty() && failed_external_services.is_empty() {
        return Ok(());
    }
    bail!(
        "deleting connected records for node {node_id} failed after retry (agents: {failed_agents:?}, external services: {failed_external_services:?})"
    )
}

pub(super) fn retry_agent_deletion(
    store: &Store,
    node_id: u32,
    agent_key: &str,
) -> anyhow::Result<()> {
    #[cfg(test)]
    tests::checkpoint(store, tests::Stage::RetryAgent, node_id)?;
    store.agents_map().delete(node_id, agent_key)
}

pub(super) fn retry_external_service_deletion(
    store: &Store,
    node_id: u32,
    external_service_key: &str,
) -> anyhow::Result<()> {
    #[cfg(test)]
    tests::checkpoint(store, tests::Stage::RetryExternalService, node_id)?;
    store
        .external_service_map()
        .delete(node_id, external_service_key)
}

/// Deletes health rows in bounded steps and removes settings only for unclaimed hosts.
#[allow(clippy::too_many_lines)] // Keep the ordered, retryable health cleanup steps together.
fn delete_health_data(
    store_lock: &RwLock<Store>,
    customer_id: u32,
    hosts: &[String],
) -> anyhow::Result<()> {
    let periods = {
        let store = read_store(store_lock)?;
        if let Some(job) = store
            .customer_data_deletion_map()
            .get(customer_id)
            .context("reading the health deletion job")?
        {
            job.sensor_periods
        } else {
            // Direct worker calls have no persisted job. Normal deletion and
            // restart recovery always use the periods captured in the job.
            store
                .sensors_of_customer(customer_id)
                .context("reading sensor deletion periods")?
                .into_iter()
                .filter_map(|sensor| {
                    let mut periods = sensor.parts;
                    let first = periods.first_mut()?;
                    if first.start == sensor.registered {
                        first.start = None;
                    }
                    Some(review_database::CustomerSensorPeriods {
                        sensor: sensor.sensor,
                        periods,
                    })
                })
                .collect()
        }
    };
    let mut run = review_database::MetricCustomerDeletionRun::new(customer_id, &periods)
        .context("planning customer health metric deletion")?;
    loop {
        #[cfg(test)]
        tests::checkpoint(
            &*read_store(store_lock)?,
            tests::Stage::HealthMetrics,
            customer_id,
        )?;
        let finished = read_store(store_lock)?
            .metrics_map()
            .customer_deletion_step(&mut run)
            .with_context(|| format!("deleting health metrics for customer {customer_id}"))?;
        if finished {
            break;
        }
    }
    loop {
        #[cfg(test)]
        tests::checkpoint(
            &*read_store(store_lock)?,
            tests::Stage::HealthAlerts,
            customer_id,
        )?;
        let finished = read_store(store_lock)?
            .alerts_map()
            .customer_deletion_step(customer_id)
            .with_context(|| format!("deleting alerts for customer {customer_id}"))?;
        if finished {
            break;
        }
    }
    let mut hosts = hosts.to_vec();
    hosts.extend(
        periods
            .iter()
            .filter_map(|period| period.sensor.strip_prefix("piglet.").map(str::to_owned)),
    );
    sort_dedup(&mut hosts);
    {
        let store = read_store(store_lock)?;
        for node in store.node_map().iter(Direction::Forward, None) {
            let node = node.context("collecting claimed health hosts")?;
            if let Some(profile) = node.profile {
                hosts.retain(|host| *host != profile.hostname);
            }
        }
    }
    for host in &hosts {
        #[cfg(test)]
        tests::checkpoint(
            &*read_store(store_lock)?,
            tests::Stage::HealthHosts,
            customer_id,
        )?;
        // Node operations take the outer read guard. Keep the claim check and
        // removal atomic against a hostname being registered again, releasing
        // the exclusive guard before moving on to the next host.
        let store = store_lock.write().map_err(|_| {
            anyhow!("locking health settings for host {host}: database store lock poisoned")
        })?;
        let mut claimed = false;
        for node in store.node_map().iter(Direction::Forward, None) {
            let node = node.context("checking whether a deleted host has a node again")?;
            if node
                .profile
                .as_ref()
                .is_some_and(|profile| profile.hostname == *host)
            {
                claimed = true;
                break;
            }
        }
        if !claimed {
            store
                .monitored_hosts_map()
                .remove_host(host, timestamp_nanos()?)
                .with_context(|| format!("removing health settings for host {host}"))?;
        }
    }
    Ok(())
}
