use super::*;

/// How the Data Store step ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DataStoreStepOutcome {
    /// Every Data Store result is `Succeeded`.
    Completed,
    /// A Data Store result is `Failed`, or the step itself failed.
    Stopped {
        reason: String,
        /// The server names of the Data Stores this run sent to or waited
        /// for.
        dispatched: Vec<String>,
    },
    /// Shutdown ended the step's waits; the results it sent stay
    /// `InProgress`.
    ShutDown,
}

/// Where the Data Store step starts with one Data Store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DataStoreNext {
    Send,
    /// Reads the result, after the poll interval when `delayed`.
    Read {
        delayed: bool,
    },
}

/// Asks every listed Data Store to delete the customer's events, its time
/// series generation policies' periodic time series and its endpoints' data,
/// and waits until each one's result is terminal.
///
/// The targets are computed when the step runs: one per listed Data Store,
/// with all of the job's sensor ownership periods and, for each preserved node
/// marked for this customer, the same saved periods under `reproduce.<host>`.
/// Each original node host saved in its `ModuleRemoval` results instead supplies
/// an unbounded `reproduce.<host>` target, even if marked after the job began.
/// Targets also include its periodic time series IDs and endpoint IDs. Sensor
/// and log collector names with fewer than three non-empty labels are left out
/// with a warning; the Data Store accepts no records under them.
/// With no accepted name, periodic time series ID or
/// endpoint ID, no Data Store is asked. The periods come only from the job,
/// even after the Review stage removed the customer's sensor history.
///
/// A Data Store with no result or a `Failed` one has its result recorded
/// `InProgress` and is sent to; one with an `InProgress` result, sent before
/// a restart, is waited for. A Data Store no longer listed whose result is
/// not `Succeeded` can never be reached again, and is recorded `Succeeded`
/// with an error text saying nothing was deleted in it.
pub(super) async fn data_store_step(
    store: &RwLock<Store>,
    agent_manager: &SharedAgentManager,
    shutdown: &mut watch::Receiver<bool>,
    customer_id: u32,
) -> DataStoreStepOutcome {
    drive_data_stores(store, agent_manager, shutdown, customer_id, None).await
}

/// Waits until the result of every Data Store already sent to is terminal,
/// for a deletion stopping with `reason`, and sends to none.
///
/// Only an `InProgress` result is waited for. One whose Data Store answers
/// it has no job was never sent, and is set `Failed` with "stopped before
/// this part: `reason`"; one no longer listed is recorded `Succeeded` as in
/// [`data_store_step`].
pub(super) async fn settle_sent_data_stores(
    store: &RwLock<Store>,
    agent_manager: &SharedAgentManager,
    shutdown: &mut watch::Receiver<bool>,
    customer_id: u32,
    reason: &str,
) -> DataStoreStepOutcome {
    drive_data_stores(store, agent_manager, shutdown, customer_id, Some(reason)).await
}

/// Runs [`data_store_step`], or [`settle_sent_data_stores`] when
/// `stop_reason` is given.
pub(super) async fn drive_data_stores(
    store: &RwLock<Store>,
    agent_manager: &SharedAgentManager,
    shutdown: &mut watch::Receiver<bool>,
    customer_id: u32,
    stop_reason: Option<&str>,
) -> DataStoreStepOutcome {
    let starts = match data_store_starts(store, shutdown, customer_id, stop_reason.is_none()) {
        Ok(Some(starts)) => starts,
        Ok(None) => return DataStoreStepOutcome::ShutDown,
        Err(error) => {
            return DataStoreStepOutcome::Stopped {
                reason: format!("{error:#}"),
                dispatched: Vec::new(),
            };
        }
    };
    if starts.is_empty() {
        return DataStoreStepOutcome::Completed;
    }
    let dispatched: Vec<String> = starts
        .iter()
        .map(|start| start.target.server_name.clone())
        .collect();
    let drive = join_all(
        starts
            .iter()
            .map(|start| drive_data_store(store, agent_manager, start, stop_reason)),
    );
    // Dropping `drive` on shutdown drops each Data Store's work at an await,
    // a sleep or an agent manager call, never inside a store write. Its
    // result is `InProgress` from before the send, and the next start reads
    // it again, sending again if the Data Store has no job.
    let outcomes = tokio::select! {
        outcomes = drive => outcomes,
        () = wait_for_shutdown(shutdown) => return DataStoreStepOutcome::ShutDown,
    };
    match outcomes.into_iter().find_map(Result::err) {
        None => DataStoreStepOutcome::Completed,
        Some(reason) => DataStoreStepOutcome::Stopped { reason, dispatched },
    }
}

pub(super) async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if shutdown.wait_for(|stopping| *stopping).await.is_err() {
        // The task manager is gone, and nothing can shut the step down.
        std::future::pending::<()>().await;
    }
}

/// One Data Store the step drives, and where it starts.
pub(super) struct DataStoreStart {
    target: DataStoreDeletionTarget,
    /// The `requested_at` of the Data Store's stored result, or the time to
    /// record it with.
    requested_at: i64,
    /// Whether no result is stored for the Data Store yet.
    new: bool,
    next: DataStoreNext,
}

/// Computes the Data Store targets and settles the results of Data Stores no
/// longer listed.
///
/// Unless `sending`, only the Data Stores with an `InProgress` result are
/// considered. Returns `None`, before recording a given-up Data Store, once
/// shutdown has started.
// One pass over the listed Data Stores, which reads best in one piece.
#[allow(clippy::too_many_lines)]
pub(super) fn data_store_starts(
    store: &RwLock<Store>,
    shutdown: &watch::Receiver<bool>,
    customer_id: u32,
    sending: bool,
) -> anyhow::Result<Option<Vec<DataStoreStart>>> {
    let job = read_job(store, customer_id)?;
    let reproduce_fqdns = data_store_reproduce_fqdns(&deletion_node_hosts(&job));
    let sensor_periods = data_store_sensor_periods(&*read_store(store)?, &job)?;
    if sensor_periods.is_empty()
        && reproduce_fqdns.is_empty()
        && job.periodic_time_series_ids.is_empty()
        && job.endpoint_ids.is_empty()
    {
        return Ok(Some(Vec::new()));
    }
    let mut rows = deletion_rows(&*read_store(store)?)?;
    rows.sort_unstable_by(|a, b| (&a.hostname, a.instance).cmp(&(&b.hostname, b.instance)));
    rows.dedup_by(|a, b| a.hostname == b.hostname && a.instance == b.instance);

    let existing: Vec<_> = job
        .service_results
        .iter()
        .filter(|result| result.service == CustomerDataDeletionService::DataStore)
        .collect();
    for result in &existing {
        let Some(server_name) = result.host_fqdns.first() else {
            continue;
        };
        if result.status == CustomerDataDeletionStatus::Succeeded
            || (!sending && result.status == CustomerDataDeletionStatus::Failed)
            || rows.iter().any(|row| row.server_name() == *server_name)
        {
            continue;
        }
        warn!(
            customer_id,
            server_name, "a Data Store to delete the customer's data in is no longer registered"
        );
        persist_terminal(
            store,
            customer_id,
            CustomerDataDeletionService::DataStore,
            Some(server_name),
            CustomerDataDeletionStatus::Succeeded,
            Some(DATA_STORE_NOT_REGISTERED),
        )?;
    }

    let now = timestamp_nanos()?;
    let mut starts = Vec::new();
    for row in rows {
        // A Data Store on a given-up host is never sent to. Its result, if
        // any, was recorded `Succeeded` when the host was given up.
        if job.abandoned_hosts.contains(&row.hostname) {
            let server_name = row.server_name();
            if sending
                && !existing
                    .iter()
                    .any(|result| result.host_fqdns.first() == Some(&server_name))
            {
                let mut result = service_result(
                    CustomerDataDeletionService::DataStore,
                    vec![server_name.clone()],
                    now,
                );
                result.status = CustomerDataDeletionStatus::Succeeded;
                result.completed_at = Some(now);
                result.error = Some(abandoned_host_data_store(&row.hostname, &server_name));
                if *shutdown.borrow() {
                    return Ok(None);
                }
                read_store(store)?
                    .customer_data_deletion_map()
                    .add_service(customer_id, &result)
                    .with_context(|| format!("recording the given-up Data Store {server_name}"))?;
            }
            continue;
        }
        let target = DataStoreDeletionTarget::new(
            customer_id,
            row.hostname,
            row.instance,
            sensor_periods.clone(),
            reproduce_fqdns.clone(),
            job.periodic_time_series_ids.clone(),
            job.endpoint_ids.clone(),
        );
        let stored = existing
            .iter()
            .find(|result| result.host_fqdns.first() == Some(&target.server_name));
        let (requested_at, new, next) = match stored {
            None if sending => (now, true, DataStoreNext::Send),
            None => continue,
            Some(result) => match result.status {
                CustomerDataDeletionStatus::Failed if sending => (now, false, DataStoreNext::Send),
                CustomerDataDeletionStatus::Succeeded | CustomerDataDeletionStatus::Failed => {
                    continue;
                }
                CustomerDataDeletionStatus::InProgress => (
                    result.requested_at,
                    false,
                    DataStoreNext::Read { delayed: false },
                ),
            },
        };
        starts.push(DataStoreStart {
            target,
            requested_at,
            new,
            next,
        });
    }
    Ok(Some(starts))
}

/// Adds bounded collector targets for this customer's preserved marked nodes
/// without changing the job's immutable sensor periods.
fn data_store_sensor_periods(
    store: &Store,
    job: &CustomerDataDeletionJob,
) -> anyhow::Result<Vec<CustomerSensorPeriods>> {
    let mut periods: Vec<_> = job
        .sensor_periods
        .iter()
        .filter(|of| accepted_service_fqdn(&of.sensor))
        .cloned()
        .collect();
    let preserved = preserved_node_hosts(store, job.customer_id)?;
    let marked: HashSet<_> = store
        .marked_sensors()
        .context("reading marked sensors for Data Store deletion")?
        .into_iter()
        .filter(|mark| mark.customer_id == job.customer_id)
        .map(|mark| mark.sensor)
        .collect();
    // Reuse the hosts already validated by `preserved_node_hosts` and keep
    // request ordering stable across restarts.
    let mut hosts: Vec<_> = preserved.into_iter().collect();
    hosts.sort_unstable();
    for host in hosts {
        let sensor = service_fqdn("piglet", &host);
        if !marked.contains(&sensor) {
            continue;
        }
        let collector = service_fqdn("reproduce", &host);
        if let Some(saved) = job
            .sensor_periods
            .iter()
            .find(|of| of.sensor == sensor)
            .filter(|_| accepted_service_fqdn(&collector))
        {
            periods.push(CustomerSensorPeriods {
                sensor: collector,
                periods: saved.periods.clone(),
            });
        }
    }
    Ok(periods)
}

/// Returns whether the Data Store accepts `name`, warning when it is too short.
fn accepted_service_fqdn(name: &str) -> bool {
    if name.split('.').filter(|label| !label.is_empty()).count() < MIN_SERVICE_FQDN_LABELS {
        warn!(
            name,
            "service name is too short for the Data Store; it is left out"
        );
        return false;
    }
    true
}

/// Returns the sorted log collector FQDNs of `hosts` the Data Store accepts.
pub(super) fn data_store_reproduce_fqdns(hosts: &[String]) -> Vec<String> {
    let mut fqdns: Vec<_> = hosts
        .iter()
        .map(|host| service_fqdn("reproduce", host))
        .filter(|name| accepted_service_fqdn(name))
        .collect();
    sort_dedup(&mut fqdns);
    fqdns
}

/// Sends to and waits for one Data Store until its result is terminal, and
/// returns the result's error if it ended `Failed`, or if a store write
/// failed.
pub(super) async fn drive_data_store(
    store: &RwLock<Store>,
    agent_manager: &SharedAgentManager,
    start: &DataStoreStart,
    stop_reason: Option<&str>,
) -> Result<(), String> {
    let target = &start.target;
    let customer_id = target.customer_id;
    if start.next == DataStoreNext::Send {
        record_data_store_request(store, customer_id, start)
            .map_err(|error| format!("{error:#}"))?;
    }
    let (status, error) = wait_for_data_store(agent_manager, start, stop_reason)
        .await
        .map_err(|error| format!("{error:#}"))?;
    persist_terminal(
        store,
        customer_id,
        CustomerDataDeletionService::DataStore,
        Some(&target.server_name),
        status,
        error.as_deref(),
    )
    .map_err(|error| format!("{error:#}"))?;
    match error {
        Some(error) if status == CustomerDataDeletionStatus::Failed => Err(error),
        _ => Ok(()),
    }
}

/// Records a Data Store's result `InProgress` before it is sent to.
pub(super) fn record_data_store_request(
    store: &RwLock<Store>,
    customer_id: u32,
    start: &DataStoreStart,
) -> anyhow::Result<()> {
    let result = service_result(
        CustomerDataDeletionService::DataStore,
        vec![start.target.server_name.clone()],
        start.requested_at,
    );
    let store = read_store(store)?;
    let map = store.customer_data_deletion_map();
    if start.new {
        map.add_service(customer_id, &result)
    } else {
        map.update_service(customer_id, &result)
    }
    .with_context(|| {
        format!(
            "recording the Data Store deletion request to {}",
            start.target.server_name
        )
    })?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::DataStoreRecorded, customer_id)?;
    Ok(())
}

/// Sends to and reads one Data Store until it is done, and returns the
/// terminal status and error to record.
///
/// The deadlines bound the agent manager's calls too: a send that has not
/// returned by the 24-hour deadline ends there, and a read that has not
/// returned counts as a transport error from when it was made. With
/// `stop_reason`, a Data Store with no job is not sent to; its result is
/// set `Failed` with "stopped before this part: `stop_reason`".
#[allow(clippy::too_many_lines)]
pub(super) async fn wait_for_data_store(
    agent_manager: &SharedAgentManager,
    start: &DataStoreStart,
    stop_reason: Option<&str>,
) -> anyhow::Result<(CustomerDataDeletionStatus, Option<String>)> {
    let target = &start.target;
    let deadline = start
        .requested_at
        .saturating_add(DATA_STORE_RESULT_DEADLINE_NANOS);
    let no_result = || {
        (
            CustomerDataDeletionStatus::Failed,
            Some(format!(
                "no result from {} within 24 hours",
                target.server_name
            )),
        )
    };
    let mut next = start.next;
    let mut failing_since: Option<tokio::time::Instant> = None;
    loop {
        if let DataStoreNext::Read { delayed: true } = next {
            tokio::time::sleep(DATA_STORE_POLL_INTERVAL).await;
        }
        let now = timestamp_nanos()?;
        if now >= deadline {
            return Ok(no_result());
        }
        let until_deadline =
            Duration::from_nanos(u64::try_from(deadline.saturating_sub(now)).unwrap_or_default());
        next = match next {
            DataStoreNext::Send => {
                let Ok(answer) = tokio::time::timeout(
                    until_deadline,
                    agent_manager.request_data_store_customer_deletion(target),
                )
                .await
                else {
                    return Ok(no_result());
                };
                match answer {
                    Ok(DataStoreRequestAnswer::Accepted | DataStoreRequestAnswer::InProgress) => {
                        DataStoreNext::Read { delayed: true }
                    }
                    Ok(
                        DataStoreRequestAnswer::AlreadyCompleted
                        | DataStoreRequestAnswer::NoLocalTarget,
                    ) => return Ok((CustomerDataDeletionStatus::Succeeded, None)),
                    Ok(DataStoreRequestAnswer::Blocked) => {
                        tokio::time::sleep(DATA_STORE_BLOCKED_RETRY_INTERVAL).await;
                        DataStoreNext::Send
                    }
                    Err(error) => {
                        return Ok((
                            CustomerDataDeletionStatus::Failed,
                            Some(format!("{error:#}")),
                        ));
                    }
                }
            }
            DataStoreNext::Read { .. } => {
                let read_at = tokio::time::Instant::now();
                let since = failing_since.unwrap_or(read_at);
                let until_error_limit =
                    (since + DATA_STORE_TRANSPORT_ERROR_LIMIT).saturating_duration_since(read_at);
                let Ok(read) = tokio::time::timeout(
                    until_deadline.min(until_error_limit),
                    agent_manager.data_store_customer_deletion_result(target),
                )
                .await
                else {
                    if until_deadline <= until_error_limit {
                        return Ok(no_result());
                    }
                    return Ok((
                        CustomerDataDeletionStatus::Failed,
                        Some(format!(
                            "no answer from {} for 10 minutes: the result query did not return",
                            target.server_name
                        )),
                    ));
                };
                match read {
                    Ok(Some(CustomerDataDeletionStatus::Succeeded)) => {
                        return Ok((CustomerDataDeletionStatus::Succeeded, None));
                    }
                    Ok(Some(CustomerDataDeletionStatus::Failed)) => {
                        return Ok((
                            CustomerDataDeletionStatus::Failed,
                            Some(format!(
                                "{} reported that the deletion failed",
                                target.server_name
                            )),
                        ));
                    }
                    Ok(Some(CustomerDataDeletionStatus::InProgress)) => {
                        failing_since = None;
                        DataStoreNext::Read { delayed: true }
                    }
                    // The request was recorded but never reached the Data
                    // Store: it is sent again, unless the deletion is
                    // stopping.
                    Ok(None) => match stop_reason {
                        None => {
                            failing_since = None;
                            DataStoreNext::Send
                        }
                        Some(reason) => {
                            return Ok((
                                CustomerDataDeletionStatus::Failed,
                                Some(format!("stopped before this part: {reason}")),
                            ));
                        }
                    },
                    Err(error) => {
                        failing_since = Some(since);
                        if since.elapsed() >= DATA_STORE_TRANSPORT_ERROR_LIMIT {
                            return Ok((
                                CustomerDataDeletionStatus::Failed,
                                Some(format!(
                                    "no answer from {} for 10 minutes: {error:#}",
                                    target.server_name
                                )),
                            ));
                        }
                        DataStoreNext::Read { delayed: true }
                    }
                }
            }
        };
    }
}
