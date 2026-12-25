use super::*;

/// The customer deletions found unfinished at startup.
///
/// The embedding application dispatches the remote targets when their
/// agents connect, and calls [`start`](Self::start) to resume the jobs.
pub struct RecoveredDeletions {
    store: Arc<RwLock<Store>>,
    remote_targets: Vec<CustomerDataDeletionTarget>,
    jobs: Vec<CustomerDataDeletionExecutionPlan>,
}

impl RecoveredDeletions {
    /// Returns the `InProgress` Sensor and Semi-supervised targets, to
    /// dispatch when their agents connect.
    #[must_use]
    pub fn remote_targets(&self) -> &[CustomerDataDeletionTarget] {
        &self.remote_targets
    }

    /// Takes the targets [`remote_targets`](Self::remote_targets) returns,
    /// leaving none.
    pub fn take_remote_targets(&mut self) -> Vec<CustomerDataDeletionTarget> {
        std::mem::take(&mut self.remote_targets)
    }

    /// Returns the customers whose jobs [`start`](Self::start) resumes, in
    /// the order it resumes them.
    #[must_use]
    pub fn resumed_customer_ids(&self) -> Vec<u32> {
        self.jobs.iter().map(|job| job.customer_id).collect()
    }

    /// Spawns the supervisor that resumes each job, one after another, from
    /// its persisted state.
    ///
    /// A job resumes at its first stage, and each stage skips what is done:
    /// it sends no Sensor or Semi-supervised target, which the embedding
    /// application sends itself, but waits for their results; it waits for a
    /// live attempt rather than removing a module again; it waits for the
    /// Data Stores it sent to, after its senders are uninstalled, and sends
    /// to those it has not; and it runs its Review stage if its Review result
    /// is `InProgress`. A stopped job, whose Review result is not
    /// `InProgress`, only waits for its Sensor and Semi-supervised results.
    ///
    /// `deployer` uninstalls the customer's modules, and `endpoint_manager`
    /// is told when a Review stage deleted a customer's endpoint rows; each is
    /// the one the GraphQL schema holds.
    ///
    /// # Errors
    ///
    /// Returns an error if shutdown has started or a deletion supervisor is
    /// already active.
    pub async fn start(
        self,
        deployer: SharedPackageDeployer,
        agent_manager: SharedAgentManager,
        endpoint_manager: SharedEndpointManager,
        task_manager: Arc<CustomerDataDeletionTaskManager>,
    ) -> anyhow::Result<()> {
        let Some(first_customer_id) = self.jobs.first().map(|job| job.customer_id) else {
            return Ok(());
        };
        let mut state = task_manager.state.lock().await;
        if state.shutting_down {
            bail!("cannot start customer data deletion recovery during shutdown");
        }
        if state
            .active
            .as_ref()
            .is_some_and(|(_, handle)| !handle.is_finished())
        {
            bail!("a customer data deletion supervisor is already active");
        }
        _ = state.active.take();
        let jobs = self.jobs;
        let supervisor_manager = Arc::clone(&task_manager);
        let deletion = Supervisor {
            store: self.store,
            agent_manager,
            endpoint_manager,
            deployer,
            policies_lock: Arc::clone(task_manager.time_series_generation_policies_lock()),
            packet_holds: Arc::clone(task_manager.packet_hold_operations()),
            shutdown: task_manager.shutdown.subscribe(),
        };
        let supervisor = tokio::spawn(async move {
            for job in jobs {
                {
                    let mut state = supervisor_manager.state.lock().await;
                    if state.shutting_down {
                        break;
                    }
                    if let Some((active_customer_id, _)) = state.active.as_mut() {
                        *active_customer_id = job.customer_id;
                    }
                }
                deletion.run(job, Start::Resume).await;
            }
        });
        // Do not yield between creating and publishing the outer supervisor.
        state.active = Some((first_customer_id, supervisor));
        Ok(())
    }
}

/// Scans the persisted customer deletions for unfinished work.
///
/// It only reads: the returned [`RecoveredDeletions`] holds the remote
/// targets to dispatch, and resumes the jobs once started. A job is resumed
/// when any of its results is `InProgress`.
///
/// # Errors
///
/// Returns an error if the job table cannot be scanned or a persisted
/// deletion result is invalid.
pub fn recover_customer_data_deletion_on_startup(
    store: Arc<RwLock<Store>>,
) -> anyhow::Result<RecoveredDeletions> {
    let jobs = {
        let store_guard = read_store(&store)?;
        let mut jobs = Vec::new();
        for job in store_guard
            .customer_data_deletion_map()
            .iter(Direction::Forward, None)
        {
            let job = job.context("scanning customer data deletion jobs for recovery")?;
            if job
                .service_results
                .iter()
                .any(|result| result.status == CustomerDataDeletionStatus::InProgress)
            {
                jobs.push(job);
            }
        }
        jobs
    };
    let mut plans = Vec::with_capacity(jobs.len());
    for job in &jobs {
        plans.push(plan_from_results(
            &store,
            job,
            CustomerDataDeletionStatus::InProgress,
        )?);
    }
    plans.sort_unstable_by_key(|plan| plan.customer_id);
    if plans.len() > 1 {
        let customer_ids: Vec<_> = plans.iter().map(|plan| plan.customer_id).collect();
        error!(
            count = plans.len(),
            ?customer_ids,
            "multiple customer deletion jobs require startup recovery"
        );
    }
    let mut remote_targets = Vec::new();
    for plan in &mut plans {
        remote_targets.append(&mut plan.remote_targets);
    }
    Ok(RecoveredDeletions {
        store,
        remote_targets,
        jobs: plans,
    })
}
