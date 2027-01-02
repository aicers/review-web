use super::{
    ABANDONED_PREFIX, BTreeMap, CustomerDataDeletionService, CustomerDataDeletionServiceResult,
    CustomerDataDeletionStatus, DataStoreInUseError, DeployError, FuturesUnordered,
    GIVE_UP_MAINTENANCE_LIMIT, Halt, HashMap, HostProgress, NumberedRow, OperationAction,
    OperationAttempt, OperationOutcome, REMOVE_REFUSAL_LIMIT, ROW_FINALIZE_LIMIT, Stop, StreamExt,
    Supervisor, check_data_stores_in_use, data_store_host, failed_removal,
    installed_modules_message, is_abandoned, is_remote_service, live_module_attempts,
    module_removal_hosts, numbered_rows, persist_terminal, read_job, read_store, record_called,
    record_removed, removed_by,
};

impl Supervisor {
    /// Stage 2: uninstalls every module the Central Manager installed on the
    /// customer's nodes, other than its Data Stores and its Siro and `flared`
    /// rows, which every customer shares.
    ///
    /// Live attempts of the customer's modules on its hosts are waited for
    /// before the stage starts and again before it ends, since an install
    /// that has not yet succeeded has no row. The stage ends only on a pass
    /// that finds neither a live attempt nor a sender row, so an install that
    /// ended while another row was being removed has its row removed too. A
    /// host left with no row with an instance number has its `ModuleRemoval`
    /// result recorded `Succeeded`.
    pub(super) async fn remove_senders(&self, customer_id: u32) -> Result<(), Halt> {
        let job = read_job(&self.store, customer_id).map_err(|error| Halt::stop(&error))?;
        let abandoned = &job.abandoned_hosts;
        let review_hosts: Vec<String> = module_removal_hosts(&job)
            .into_iter()
            .map(|(host, _)| host)
            .filter(|host| !abandoned.contains(host))
            .collect();
        let hosts = module_removal_hosts(&job);
        let progress = std::sync::Mutex::default();
        let removal = async {
            let mut closing = false;
            loop {
                let found = self.wait_for_module_attempts(&review_hosts).await?;
                let rows: Vec<_> = numbered_rows(&self.store, customer_id)
                    .map_err(|error| Halt::stop(&error))?
                    .into_iter()
                    .filter(|row| !row.data_store && !abandoned.contains(&row.host))
                    .collect();
                if closing && !found && rows.is_empty() {
                    return Ok(());
                }
                closing = true;
                self.remove_rows(customer_id, rows, &hosts, &progress, false)
                    .await?;
            }
        };
        removal
            .await
            .map_err(|halt: Halt| halt.after_removals(&progress))?;
        self.finish_hosts(customer_id, &hosts, false)
    }

    /// Stage 4: uninstalls the customer's own Data Stores, each only while no
    /// one else uses one of them, then gives up every row on the given-up
    /// hosts.
    pub(super) async fn remove_data_stores(&self, customer_id: u32) -> Result<(), Halt> {
        let job = read_job(&self.store, customer_id).map_err(|error| Halt::stop(&error))?;
        let abandoned = &job.abandoned_hosts;
        let hosts = module_removal_hosts(&job);
        let rows = numbered_rows(&self.store, customer_id)
            .map_err(|error| Halt::stop(&error))?
            .into_iter()
            .filter(|row| row.data_store && !abandoned.contains(&row.host))
            .collect();
        let progress = std::sync::Mutex::default();
        let removal = async {
            self.remove_rows(customer_id, rows, &hosts, &progress, true)
                .await?;
            for host in abandoned {
                self.give_up_host(customer_id, host, &progress).await?;
            }
            Ok(())
        };
        removal
            .await
            .map_err(|halt: Halt| halt.after_removals(&progress))?;
        self.finish_hosts(customer_id, &hosts, true)
    }

    /// Records `Succeeded` the `ModuleRemoval` result of every host among
    /// `hosts` still `InProgress` that holds no row with an instance number.
    ///
    /// Until `last`, a host still holding one waits for a later stage. In the
    /// last, it stops the deletion, naming the rows: the Review stage would
    /// refuse them.
    fn finish_hosts(
        &self,
        customer_id: u32,
        hosts: &[(String, bool)],
        last: bool,
    ) -> Result<(), Halt> {
        let rows = numbered_rows(&self.store, customer_id).map_err(|error| Halt::stop(&error))?;
        let mut left = Vec::new();
        for (host, in_progress) in hosts {
            if !in_progress {
                continue;
            }
            let held: Vec<_> = rows.iter().filter(|row| row.host == *host).collect();
            if !held.is_empty() {
                left.extend(
                    held.into_iter()
                        .map(|row| format!("{} {}", row.host, row.name())),
                );
                continue;
            }
            if self.shutting_down() {
                return Err(Halt::ShutDown);
            }
            persist_terminal(
                &self.store,
                customer_id,
                CustomerDataDeletionService::ModuleRemoval,
                Some(host),
                CustomerDataDeletionStatus::Succeeded,
                None,
            )
            .map_err(|error| Halt::stop(&error))?;
        }
        if last && !left.is_empty() {
            return Err(Stop::new(installed_modules_message(&left)).into());
        }
        Ok(())
    }

    /// Uninstalls `rows`, the hosts concurrently and each host's rows one at
    /// a time.
    ///
    /// When one host stops the deletion, the other hosts' calls in flight
    /// are dropped and none is issued. Dropping one is safe: the embedding
    /// application runs every apply in a task of its own, and a later run
    /// waits for the attempt it left live.
    async fn remove_rows(
        &self,
        customer_id: u32,
        rows: Vec<NumberedRow>,
        hosts: &[(String, bool)],
        progress: &std::sync::Mutex<HashMap<String, HostProgress>>,
        check_in_use: bool,
    ) -> Result<(), Halt> {
        let mut by_host: BTreeMap<String, Vec<NumberedRow>> = BTreeMap::new();
        for row in rows {
            if !hosts.iter().any(|(host, _)| *host == row.host) {
                return Err(Stop::new(format!(
                    "{} belongs to the customer, but the deletion has no MODULE_REMOVAL result for {}",
                    row.on_host(),
                    row.host
                ))
                .into());
            }
            by_host.entry(row.host.clone()).or_default().push(row);
        }
        let mut running: FuturesUnordered<_> = by_host
            .into_values()
            .map(|rows| async move {
                for row in &rows {
                    self.remove_row(customer_id, row, progress, check_in_use)
                        .await?;
                }
                Ok::<(), Halt>(())
            })
            .collect();
        while let Some(outcome) = running.next().await {
            outcome?;
        }
        Ok(())
    }

    /// Uninstalls one row, and returns once it is gone.
    ///
    /// A live attempt on the row is waited for first. With `check_in_use`,
    /// each call is preceded by the check that no one else uses the
    /// customer's Data Stores.
    #[allow(clippy::too_many_lines)]
    async fn remove_row(
        &self,
        customer_id: u32,
        row: &NumberedRow,
        progress: &std::sync::Mutex<HashMap<String, HostProgress>>,
        check_in_use: bool,
    ) -> Result<(), Halt> {
        let mut cleanup_pending_since = None;
        let mut under_maintenance_since = None;
        let mut called = false;
        loop {
            if self.shutting_down() {
                return Err(Halt::ShutDown);
            }
            let (live, latest) = self.read_attempts(row)?;
            if let Some(attempt) = live {
                self.wait_for_attempt(attempt).await?;
                continue;
            }
            // A removal that succeeded leaves the row to review's finalizer,
            // also one waited for before a restart or by the scan for live
            // attempts; calling `remove` again before the row is gone would
            // start a second removal of the same instance.
            if latest.is_some_and(|attempt| removed_by(&attempt)) {
                self.wait_until_gone(customer_id, row).await?;
                record_removed(progress, row, called);
                return Ok(());
            }
            if !self.row_present(customer_id, row)? {
                record_removed(progress, row, called);
                return Ok(());
            }
            if check_in_use {
                self.refuse_data_stores_in_use(customer_id)?;
            }
            record_called(progress, row);
            called = true;
            let removal = self
                .deployer
                .remove(&row.host, &row.package_id, Some(row.instance));
            let Some(answer) = self.unless_shutdown(removal).await else {
                return Err(Halt::ShutDown);
            };
            let (refused, since) = match answer {
                Ok(operation_id) => {
                    let attempt = read_store(&self.store)
                        .and_then(|store| store.operation_attempt_map().get(operation_id.as_str()))
                        .map_err(|error| {
                            Stop::on_host(
                                &row.host,
                                format!(
                                    "reading the attempt removing {}: {error:#}",
                                    row.on_host()
                                ),
                            )
                        })?;
                    let Some(attempt) = attempt else {
                        return Err(Stop::on_host(
                            &row.host,
                            format!(
                                "removing {} failed: the attempt {operation_id} is not in the ledger",
                                row.on_host()
                            ),
                        )
                        .into());
                    };
                    // A removal that succeeded is waited for to its row's
                    // end at the top of the loop.
                    self.wait_for_attempt(attempt).await?;
                    cleanup_pending_since = None;
                    under_maintenance_since = None;
                    continue;
                }
                // Each refusal's hour runs from its first answer, and the
                // other refusal does not restart it, so answers alternating
                // between them still end within two hours.
                Err(DeployError::CleanupPending { .. }) => (
                    "a teardown was still owed after 1 hour",
                    *cleanup_pending_since.get_or_insert_with(tokio::time::Instant::now),
                ),
                Err(DeployError::UnderMaintenance) => (
                    "REview stayed under maintenance for 1 hour",
                    *under_maintenance_since.get_or_insert_with(tokio::time::Instant::now),
                ),
                Err(DeployError::SystemInstance { .. }) => {
                    return Err(Stop::on_host(
                        &row.host,
                        format!(
                            "removing {}: REview reports this row as the host's system log collector; the records disagree",
                            row.on_host()
                        ),
                    )
                    .into());
                }
                Err(error) => {
                    // An apply aborted by the embedding application's
                    // shutdown fails this way; its attempt stays live for the
                    // next start to wait for.
                    if self.shutting_down() {
                        return Err(Halt::ShutDown);
                    }
                    return Err(Stop::on_host(
                        &row.host,
                        format!("removing {} failed: {error:#}", row.on_host()),
                    )
                    .into());
                }
            };
            if since.elapsed() >= REMOVE_REFUSAL_LIMIT {
                return Err(Stop::on_host(
                    &row.host,
                    format!("removing {}: {refused}", row.on_host()),
                )
                .into());
            }
            self.pause().await?;
        }
    }

    /// Returns the live attempt on `row`, or, without one, its latest
    /// attempt.
    fn read_attempts(
        &self,
        row: &NumberedRow,
    ) -> Result<(Option<OperationAttempt>, Option<OperationAttempt>), Halt> {
        read_store(&self.store)
            .and_then(|store| {
                let map = store.operation_attempt_map();
                let live = map.live_attempt(&row.host, &row.package_id, Some(row.instance))?;
                let latest = if live.is_none() {
                    map.latest_attempt(&row.host, &row.package_id, Some(row.instance))?
                } else {
                    None
                };
                Ok((live, latest))
            })
            .map_err(|error| {
                Stop::on_host(
                    &row.host,
                    format!("reading the attempts of {}: {error:#}", row.on_host()),
                )
                .into()
            })
    }

    /// Stops the deletion while someone else uses one of the customer's Data
    /// Stores, which a user added since the request may.
    fn refuse_data_stores_in_use(&self, customer_id: u32) -> Result<(), Halt> {
        read_store(&self.store)
            .and_then(|store| check_data_stores_in_use(&store, customer_id, false))
            .map_err(|error| {
                let reason = match error.downcast_ref::<DataStoreInUseError>() {
                    Some(DataStoreInUseError(message)) => message.clone(),
                    None => format!("{error:#}"),
                };
                Stop::new(reason).into()
            })
    }

    /// Gives up every row with an instance number on the given-up `host`, one
    /// at a time in node order, then records its `ModuleRemoval` result, if
    /// it is `InProgress`, `Succeeded` with what is left on the host.
    async fn give_up_host(
        &self,
        customer_id: u32,
        host: &str,
        progress: &std::sync::Mutex<HashMap<String, HostProgress>>,
    ) -> Result<(), Halt> {
        let rows: Vec<_> = numbered_rows(&self.store, customer_id)
            .map_err(|error| Halt::stop(&error))?
            .into_iter()
            .filter(|row| row.host == host)
            .collect();
        for row in &rows {
            self.give_up_row(customer_id, row, progress).await?;
        }
        let job = read_job(&self.store, customer_id).map_err(|error| Halt::stop(&error))?;
        let on_host = |result: &&CustomerDataDeletionServiceResult| {
            result.host_fqdns.first().map(String::as_str) == Some(host)
        };
        if !job.service_results.iter().filter(on_host).any(|result| {
            result.service == CustomerDataDeletionService::ModuleRemoval
                && result.status == CustomerDataDeletionStatus::InProgress
        }) {
            return Ok(());
        }
        let mut left = progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(host)
            .map_or_default(|host_progress| host_progress.removed.clone());
        if job
            .service_results
            .iter()
            .filter(on_host)
            .any(|result| is_remote_service(result.service) && is_abandoned(result))
        {
            left.push("the customer's files".to_string());
        }
        for result in &job.service_results {
            if let Some(server_name) = result.host_fqdns.first()
                && result.service == CustomerDataDeletionService::DataStore
                && data_store_host(server_name) == Some(host)
                && is_abandoned(result)
            {
                left.push(format!("the customer's data in {server_name}"));
            }
        }
        let left = if left.is_empty() {
            "nothing the Central Manager recorded".to_string()
        } else {
            left.join(", ")
        };
        if self.shutting_down() {
            return Err(Halt::ShutDown);
        }
        persist_terminal(
            &self.store,
            customer_id,
            CustomerDataDeletionService::ModuleRemoval,
            Some(host),
            CustomerDataDeletionStatus::Succeeded,
            Some(&format!(
                "{ABANDONED_PREFIX}host {host} was given up; left on the host: {left}"
            )),
        )
        .map_err(|error| Halt::stop(&error))
    }

    /// Gives up one row on a given-up host, without reaching the host, and
    /// returns once it is gone.
    ///
    /// A live attempt on the row is waited for until it ends, whatever its
    /// outcome; review bounds it by its deadline. Each call for a Data
    /// Store's row is preceded by the check that no one else uses the
    /// customer's Data Stores.
    async fn give_up_row(
        &self,
        customer_id: u32,
        row: &NumberedRow,
        progress: &std::sync::Mutex<HashMap<String, HostProgress>>,
    ) -> Result<(), Halt> {
        let mut under_maintenance_since = None;
        let mut called = false;
        loop {
            if self.shutting_down() {
                return Err(Halt::ShutDown);
            }
            let (live, latest) = self.read_attempts(row)?;
            if let Some(attempt) = live {
                self.wait_until_ended(attempt).await?;
                continue;
            }
            if latest.is_some_and(|attempt| removed_by(&attempt)) {
                self.wait_until_gone(customer_id, row).await?;
                record_removed(progress, row, called);
                return Ok(());
            }
            if !self.row_present(customer_id, row)? {
                record_removed(progress, row, called);
                return Ok(());
            }
            if row.data_store {
                self.refuse_data_stores_in_use(customer_id)?;
            }
            record_called(progress, row);
            called = true;
            let give_up = self.deployer.give_up_removal(
                customer_id,
                &row.host,
                &row.package_id,
                row.instance,
            );
            let Some(answer) = self.unless_shutdown(give_up).await else {
                return Err(Halt::ShutDown);
            };
            match answer {
                Ok(()) => {
                    if self.row_present(customer_id, row)? {
                        return Err(Stop::on_host(
                            &row.host,
                            format!("giving up {}: the row is still recorded", row.on_host()),
                        )
                        .into());
                    }
                    record_removed(progress, row, called);
                    return Ok(());
                }
                Err(DeployError::UnderMaintenance) => {
                    let since =
                        *under_maintenance_since.get_or_insert_with(tokio::time::Instant::now);
                    if since.elapsed() >= GIVE_UP_MAINTENANCE_LIMIT {
                        return Err(Stop::on_host(
                            &row.host,
                            format!(
                                "giving up {}: REview stayed under maintenance for 1 hour",
                                row.on_host()
                            ),
                        )
                        .into());
                    }
                }
                Err(error) => {
                    if self.shutting_down() {
                        return Err(Halt::ShutDown);
                    }
                    return Err(Stop::on_host(
                        &row.host,
                        format!("giving up {} failed: {error:#}", row.on_host()),
                    )
                    .into());
                }
            }
            self.pause().await?;
        }
    }

    /// Returns whether `row` is still on one of the customer's nodes.
    fn row_present(&self, customer_id: u32, row: &NumberedRow) -> Result<bool, Halt> {
        Ok(numbered_rows(&self.store, customer_id)
            .map_err(|error| Stop::on_host(&row.host, format!("{error:#}")))?
            .contains(row))
    }

    /// Waits until review's finalizer has dropped `row`, re-reading it every
    /// poll interval, and stops the deletion on its host if it is still
    /// recorded 1 hour after the call started.
    ///
    /// review leaves the row when it cannot write the removal to the node
    /// record, and nothing drops it later; a restart starts a new hour.
    async fn wait_until_gone(&self, customer_id: u32, row: &NumberedRow) -> Result<(), Halt> {
        let since = tokio::time::Instant::now();
        while self.row_present(customer_id, row)? {
            if since.elapsed() >= ROW_FINALIZE_LIMIT {
                return Err(Stop::on_host(
                    &row.host,
                    format!(
                        "removing {}: the removal succeeded but the row is still recorded after \
                         1 hour; REview logged why it cannot drop the row",
                        row.on_host()
                    ),
                )
                .into());
            }
            self.pause().await?;
        }
        Ok(())
    }

    /// Waits until `attempt` is terminal, re-reading it every poll interval,
    /// and returns it as it ended, or `None` if the ledger no longer holds
    /// it.
    ///
    /// A `Remove` that ends `Failed`, `RolledBack` or `Cancelled` stops the
    /// deletion. The wait has no bound of its own: review ends every attempt
    /// by its deadline.
    async fn wait_for_attempt(
        &self,
        attempt: OperationAttempt,
    ) -> Result<Option<OperationAttempt>, Halt> {
        let ended = self.wait_until_ended(attempt).await?;
        if let Some(attempt) = &ended
            && attempt.action == OperationAction::Remove
            && attempt.outcome != Some(OperationOutcome::Succeeded)
        {
            return Err(failed_removal(attempt).into());
        }
        Ok(ended)
    }

    /// Waits until `attempt` is terminal, whatever its outcome, re-reading it
    /// every poll interval, and returns it as it ended, or `None` if the
    /// ledger no longer holds it.
    async fn wait_until_ended(
        &self,
        mut attempt: OperationAttempt,
    ) -> Result<Option<OperationAttempt>, Halt> {
        loop {
            if attempt.is_terminal() {
                return Ok(Some(attempt));
            }
            self.pause().await?;
            let read = read_store(&self.store)
                .and_then(|store| store.operation_attempt_map().get(&attempt.idempotency_key));
            attempt = match read {
                Ok(Some(attempt)) => attempt,
                Ok(None) => return Ok(None),
                Err(error) => {
                    return Err(Stop::on_host(
                        &attempt.host,
                        format!(
                            "reading the attempt {} on {}: {error:#}",
                            attempt.idempotency_key, attempt.host
                        ),
                    )
                    .into());
                }
            };
        }
    }

    /// Waits until no live attempt of a customer module exists on `hosts`,
    /// and returns whether it found one.
    async fn wait_for_module_attempts(&self, hosts: &[String]) -> Result<bool, Halt> {
        if hosts.is_empty() {
            return Ok(false);
        }
        let attempts =
            live_module_attempts(&self.store, hosts).map_err(|error| Halt::stop(&error))?;
        let found = !attempts.is_empty();
        for attempt in attempts {
            self.wait_for_attempt(attempt).await?;
        }
        Ok(found)
    }
}
