use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_graphql::{EmptySubscription, Request, Schema};
use async_trait::async_trait;
use ipnet::IpNet;
use review_database::{
    Agent, AgentStatus, Channel, ChannelFields, ChannelMember, ChannelSegment, ExternalService,
    ExternalServiceStatus, HostNetworkGroup, NetworkListEntry, NodeProfile, OperationFailureKind,
    OperationPhase, OperationRetryPolicy, OwnedNetwork, PacketHold, SentaEndpointIpHistory,
    event::NetworkType,
};
use rocksdb::{OptimisticTransactionDB, Options, SingleThreaded};

use super::data_store::data_store_reproduce_fqdns;
use super::planning::restore_review_targets;
use super::review::{delete_review_data, retry_failed_associated_deletions};
use super::*;
use crate::backend::{PackageDeployer, ResourceUsage};
use crate::graphql::model_test_support::{
    TestModel, insert_definition, insert_engine_node, insert_indicator, name_in_applied_document,
};
use crate::graphql::{
    NetworkListItemsTargetAgentLookupKeysPair, NetworksTargetAgentLookupKeysPair,
};

const RECOVERY_TIMEOUT: Duration = Duration::from_secs(10);

static TEST_DB_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct TestStore {
    _permit: std::sync::MutexGuard<'static, ()>,
    _db_dir: tempfile::TempDir,
    _backup_dir: tempfile::TempDir,
    store: Arc<RwLock<Store>>,
}

struct TestQuery;

#[Object]
impl TestQuery {
    async fn api_version(&self) -> &str {
        "test"
    }
}

impl TestStore {
    fn new() -> Self {
        let permit = TEST_DB_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
        Self {
            _permit: permit,
            _db_dir: db_dir,
            _backup_dir: backup_dir,
            store: Arc::new(RwLock::new(store)),
        }
    }
}

type DataStoreRead = Result<Option<CustomerDataDeletionStatus>, String>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DataStoreCall {
    Send,
    Read,
}

#[derive(Default)]
struct RecordingAgentManager {
    targets: std::sync::Mutex<Vec<CustomerDataDeletionTarget>>,
    fail_delivery: bool,
    /// The targets, by service key, whose agents report that the
    /// deletion failed.
    fail_reports: Vec<String>,
    /// Returns an error and leaves every target `InProgress`, as a
    /// closed maintenance gate does. Otherwise a delivery that does not
    /// fail records every target `Succeeded` when the manager has a
    /// store, as the agents' reports would.
    hold_delivery: bool,
    delivery_gate: Option<Arc<tokio::sync::Semaphore>>,
    delivery_started: tokio::sync::Notify,
    /// The store a failed delivery records its targets `Failed` in, and
    /// the job is read from when a Data Store is sent to.
    store: Option<Arc<RwLock<Store>>>,
    /// The answers to Data Store requests, in order; after them,
    /// `default_answer`, or `Accepted`.
    answers: std::sync::Mutex<VecDeque<Result<DataStoreRequestAnswer, String>>>,
    default_answer: Option<DataStoreRequestAnswer>,
    /// The answers to Data Store result reads, in order; after them,
    /// `default_read`, or `Succeeded`.
    reads: std::sync::Mutex<VecDeque<DataStoreRead>>,
    default_read: Option<DataStoreRead>,
    /// The Data Store call that never returns once `answers` or `reads`
    /// run out.
    hang: Option<DataStoreCall>,
    /// Every Data Store request, when it was made, and the job then.
    sent: std::sync::Mutex<Vec<(DataStoreDeletionTarget, tokio::time::Instant)>>,
    jobs_at_send: std::sync::Mutex<Vec<CustomerDataDeletionJob>>,
    /// Every Data Store result read, and when it was made.
    read_at: std::sync::Mutex<Vec<(String, tokio::time::Instant)>>,
    /// Every call that told of changed packet holds: the sensors, and how many
    /// holds and which Review status customer 1 had then.
    holds_changed: std::sync::Mutex<Vec<(Vec<String>, usize, CustomerDataDeletionStatus)>>,
    /// Whether that call fails.
    fail_holds_changed: bool,
    /// The order of the dispatch and the Data Store requests.
    log: Arc<std::sync::Mutex<Vec<String>>>,
}

impl RecordingAgentManager {
    fn with_store(store: &Arc<RwLock<Store>>) -> Self {
        Self {
            store: Some(Arc::clone(store)),
            ..Self::default()
        }
    }

    fn answers(self, answers: impl IntoIterator<Item = DataStoreRequestAnswer>) -> Self {
        *self.answers.lock().unwrap() = answers.into_iter().map(Ok).collect();
        self
    }

    fn reads(self, reads: impl IntoIterator<Item = DataStoreRead>) -> Self {
        *self.reads.lock().unwrap() = reads.into_iter().collect();
        self
    }

    /// Returns whether no Sensor or Semi-supervised target was sent.
    fn dispatched_nothing(&self) -> bool {
        self.targets.lock().unwrap().is_empty()
            && !self
                .log
                .lock()
                .unwrap()
                .iter()
                .any(|entry| entry == "dispatch")
    }

    fn sent_server_names(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|(target, _)| target.server_name().to_string())
            .collect()
    }
}

/// Records the result of `target` `Failed` with `error`, as the agent
/// manager does for a target it cannot deliver.
fn fail_target(store: &RwLock<Store>, target: &CustomerDataDeletionTarget, error: &str) {
    report_target(
        store,
        target,
        CustomerDataDeletionStatus::Failed,
        Some(error),
    );
}

/// Records the result of `target` `status`, as a report does.
fn report_target(
    store: &RwLock<Store>,
    target: &CustomerDataDeletionTarget,
    status: CustomerDataDeletionStatus,
    error: Option<&str>,
) {
    let service = if target.target_service_key().starts_with("piglet.") {
        CustomerDataDeletionService::Sensor
    } else {
        CustomerDataDeletionService::SemiSupervised
    };
    persist_terminal(
        store,
        target.customer_id(),
        service,
        Some(target.host_fqdn()),
        status,
        error,
    )
    .unwrap();
}

impl_test_agent_manager! { RecordingAgentManager {
    async fn request_customer_data_deletion(
        &self,
        targets: &[CustomerDataDeletionTarget],
    ) -> anyhow::Result<()> {
        self.targets.lock().unwrap().extend_from_slice(targets);
        self.log.lock().unwrap().push("dispatch".to_string());
        self.delivery_started.notify_one();
        if let Some(gate) = &self.delivery_gate {
            gate.acquire().await.unwrap().forget();
        }
        if self.fail_delivery {
            if let Some(store) = &self.store {
                for target in targets {
                    fail_target(store, target, "delivery failed");
                }
            }
            bail!("delivery failed");
        }
        if self.hold_delivery {
            bail!("held by the closed maintenance gate");
        }
        if let Some(store) = &self.store {
            for target in targets {
                if self
                    .fail_reports
                    .iter()
                    .any(|key| key == target.target_service_key())
                {
                    report_target(
                        store,
                        target,
                        CustomerDataDeletionStatus::Failed,
                        Some("the deletion failed on the host"),
                    );
                } else {
                    report_target(store, target, CustomerDataDeletionStatus::Succeeded, None);
                }
            }
        }
        Ok(())
    }

    async fn request_data_store_customer_deletion(
        &self,
        target: &DataStoreDeletionTarget,
    ) -> anyhow::Result<DataStoreRequestAnswer> {
        self.sent
            .lock()
            .unwrap()
            .push((target.clone(), tokio::time::Instant::now()));
        self.log
            .lock()
            .unwrap()
            .push(format!("send {}", target.server_name()));
        if let Some(store) = &self.store {
            let job = job(store, target.customer_id());
            self.jobs_at_send.lock().unwrap().push(job);
        }
        // Giganto refuses the whole request over one such name.
        if target
            .sensor_periods()
            .iter()
            .any(|of| !of.sensor.starts_with("piglet."))
        {
            bail!("the sensor must begin with \"piglet.\"");
        }
        let answer = self.answers.lock().unwrap().pop_front();
        match answer {
            Some(answer) => answer.map_err(|error| anyhow!(error)),
            None if self.hang == Some(DataStoreCall::Send) => std::future::pending().await,
            None => Ok(self
                .default_answer
                .unwrap_or(DataStoreRequestAnswer::Accepted)),
        }
    }

    async fn data_store_customer_deletion_result(
        &self,
        target: &DataStoreDeletionTarget,
    ) -> anyhow::Result<Option<CustomerDataDeletionStatus>> {
        self.read_at.lock().unwrap().push((
            target.server_name().to_string(),
            tokio::time::Instant::now(),
        ));
        let read = self.reads.lock().unwrap().pop_front();
        if read.is_none() && self.hang == Some(DataStoreCall::Read) {
            return std::future::pending().await;
        }
        read.or_else(|| self.default_read.clone())
            .unwrap_or(Ok(Some(CustomerDataDeletionStatus::Succeeded)))
            .map_err(|error| anyhow!(error))
    }

    async fn packet_holds_changed(&self, sensors: &[String]) -> anyhow::Result<()> {
        if let Some(store) = &self.store {
            let left = packet_holds(&read_store(store).unwrap(), 1).len();
            let review = review_of(&job(store, 1)).status;
            self.holds_changed
                .lock()
                .unwrap()
                .push((sensors.to_vec(), left, review));
        }
        if self.fail_holds_changed {
            bail!("cannot start sending");
        }
        Ok(())
    }

    async fn send_agent_specific_internal_networks(
        &self,
        _networks: &[NetworksTargetAgentLookupKeysPair],
    ) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }

    async fn send_agent_specific_exclusion_list(
        &self,
        _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }

    async fn send_agent_specific_watchlist(
        &self,
        _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }

    async fn online_apps_by_host_id(
        &self,
    ) -> anyhow::Result<HashMap<String, Vec<(String, String)>>> {
        Ok(HashMap::new())
    }

    async fn capabilities(&self, _hostname: &str) -> anyhow::Result<BTreeSet<String>> {
        Ok(BTreeSet::new())
    }

    async fn get_resource_usage(&self, _hostname: &str) -> anyhow::Result<ResourceUsage> {
        bail!("not used")
    }

    async fn halt(&self, _hostname: &str) -> anyhow::Result<()> {
        Ok(())
    }

    async fn ping(&self, _hostname: &str) -> anyhow::Result<Duration> {
        Ok(Duration::ZERO)
    }

    async fn reboot(&self, _hostname: &str) -> anyhow::Result<()> {
        Ok(())
    }

    async fn update_config(&self, _agent_lookup_key: &str) -> anyhow::Result<()> {
        Ok(())
    }

    async fn update_traffic_filter_rules(
        &self,
        _host: &str,
        _rules: &[(IpNet, Option<Vec<u16>>, Option<Vec<u16>>)],
    ) -> anyhow::Result<()> {
        Ok(())
    }
} }

/// What [`RecordingDeployer`] does with one `remove` call.
#[derive(Clone, Debug)]
enum RemoveAnswer {
    /// Records a `Remove` attempt `Succeeded` and drops the row, as
    /// review's finalizer does.
    Succeed,
    /// Records a `Remove` attempt `Succeeded` but leaves the row, as
    /// review's finalizer does when it cannot write the removal to the
    /// node record.
    SucceedKeepRow,
    /// Records a live `Remove` attempt and returns its id; the test ends
    /// it.
    Live,
    CleanupPending,
    UnderMaintenance,
    SystemInstance,
    Other,
    /// Records a live `Remove` attempt and never returns. The apply goes
    /// on in a task of the deployer's own, as review's does, and ends
    /// `Succeeded` when `release` is notified.
    Hang,
}

/// What [`RecordingDeployer`] does with one `give_up_removal` call.
#[derive(Clone, Debug)]
enum GiveUpAnswer {
    /// Drops the row, as review does.
    Succeed,
    /// Answers `Ok` but leaves the row.
    KeepRow,
    UnderMaintenance,
    /// Never returns.
    Hang,
}

/// A `remove` call: the host, the package-id and the instance.
type RemoveCall = (String, String, u32);

fn remove_call(host: &str, target: &str, instance: u32) -> RemoveCall {
    (host.to_string(), target.to_string(), instance)
}

/// Records `remove` calls and answers them as review would, writing the
/// attempts to the ledger and dropping the rows it removes.
struct RecordingDeployer {
    store: Arc<RwLock<Store>>,
    /// The answers to the calls for one row, in order; after them,
    /// `Succeed`.
    answers: std::sync::Mutex<HashMap<RemoveCall, VecDeque<RemoveAnswer>>>,
    removes: std::sync::Mutex<Vec<RemoveCall>>,
    /// The answers to the `give_up_removal` calls for one row, in order;
    /// after them, `Succeed`.
    give_up_answers: std::sync::Mutex<HashMap<RemoveCall, VecDeque<GiveUpAnswer>>>,
    give_ups: std::sync::Mutex<Vec<RemoveCall>>,
    give_up_started: tokio::sync::Notify,
    /// Every job when a call was made.
    jobs_at_remove: std::sync::Mutex<Vec<CustomerDataDeletionJob>>,
    /// The order of the calls, shared with an agent manager's.
    log: Arc<std::sync::Mutex<Vec<String>>>,
    remove_started: tokio::sync::Notify,
    /// The task manager whose shutdown starts when a call is made, as
    /// the embedding application's shutdown would.
    shut_down_on_remove: Option<Arc<CustomerDataDeletionTaskManager>>,
    /// Ends a `Hang` call's apply.
    release: Arc<tokio::sync::Notify>,
    /// Runs when the first `remove` or `give_up_removal` call is made.
    on_remove: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    applies: std::sync::Mutex<Vec<JoinHandle<()>>>,
    next_key: AtomicUsize,
}

impl RecordingDeployer {
    fn new(store: &Arc<RwLock<Store>>) -> Self {
        Self {
            store: Arc::clone(store),
            answers: std::sync::Mutex::default(),
            removes: std::sync::Mutex::default(),
            give_up_answers: std::sync::Mutex::default(),
            give_ups: std::sync::Mutex::default(),
            give_up_started: tokio::sync::Notify::new(),
            jobs_at_remove: std::sync::Mutex::default(),
            log: Arc::default(),
            remove_started: tokio::sync::Notify::new(),
            shut_down_on_remove: None,
            release: Arc::new(tokio::sync::Notify::new()),
            on_remove: std::sync::Mutex::default(),
            applies: std::sync::Mutex::default(),
            next_key: AtomicUsize::new(0),
        }
    }

    /// Shares `agent_manager`'s log, so the calls of both are in order.
    fn logging_with(mut self, agent_manager: &RecordingAgentManager) -> Self {
        self.log = Arc::clone(&agent_manager.log);
        self
    }

    fn answer(self, call: RemoveCall, answers: impl IntoIterator<Item = RemoveAnswer>) -> Self {
        self.answers
            .lock()
            .unwrap()
            .entry(call)
            .or_default()
            .extend(answers);
        self
    }

    fn removes(&self) -> Vec<RemoveCall> {
        self.removes.lock().unwrap().clone()
    }

    fn give_up_answer(
        self,
        call: RemoveCall,
        answers: impl IntoIterator<Item = GiveUpAnswer>,
    ) -> Self {
        self.give_up_answers
            .lock()
            .unwrap()
            .entry(call)
            .or_default()
            .extend(answers);
        self
    }

    fn give_ups(&self) -> Vec<RemoveCall> {
        self.give_ups.lock().unwrap().clone()
    }
}

/// The `expires_at` of every attempt the tests write: far enough that
/// nothing in this module sweeps it.
fn attempt_deadline() -> jiff::Timestamp {
    jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_hours(24))
        .expect("a day from now is representable")
}

/// Returns a live attempt of `action` on `(host, target, instance)`.
fn live_attempt(
    key: &str,
    action: OperationAction,
    host: &str,
    target: &str,
    instance: Option<u32>,
) -> OperationAttempt {
    OperationAttempt {
        idempotency_key: key.to_string(),
        host: host.to_string(),
        target: target.to_string(),
        instance,
        action,
        install_intent: (action == OperationAction::Install).then_some([7; 32]),
        config_template: None,
        package_digest: "digest".to_string(),
        resolved_version: "1.0.0".to_string(),
        resolved_commit: "abcdef".to_string(),
        phase: OperationPhase::Dispatched,
        cleanup_state: None,
        started_at: jiff::Timestamp::now(),
        retry_policy: OperationRetryPolicy {
            max_attempts: 3,
            attempts_made: 0,
            backoff_seconds: 1,
        },
        outcome: None,
        failure_kind: None,
        finalized_at: None,
        expires_at: attempt_deadline(),
        backup_id: None,
        pre_update_version: None,
        privilege_profile: None,
        managed_secrets: Vec::new(),
        managed_config_digest: None,
        apply_result: None,
    }
}

/// Returns `attempt` ended with `outcome`; a `Failed` one with `kind`.
fn ended(
    mut attempt: OperationAttempt,
    outcome: OperationOutcome,
    kind: OperationFailureKind,
) -> OperationAttempt {
    attempt.phase = OperationPhase::Completed;
    attempt.outcome = Some(outcome);
    attempt.failure_kind = (outcome == OperationOutcome::Failed).then_some(kind);
    attempt.finalized_at = Some(jiff::Timestamp::now());
    attempt
}

/// Writes `attempt` to the ledger, creating an install under its request
/// key.
fn write_attempt(store: &RwLock<Store>, attempt: &OperationAttempt) {
    let store = read_store(store).unwrap();
    let map = store.operation_attempt_map();
    if attempt.install_intent.is_some() && map.get(&attempt.idempotency_key).unwrap().is_none() {
        map.create_or_resolve(attempt).unwrap();
    } else {
        map.upsert(attempt).unwrap();
    }
}

/// Drops the row of `(host, target, instance)` from its node, as review's
/// finalizer does once a removal succeeded.
fn drop_row(store: &RwLock<Store>, host: &str, target: &str, instance: u32) {
    let store = read_store(store).unwrap();
    let node = store
        .node_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.profile.as_ref().is_some_and(|p| p.hostname == host))
        .unwrap_or_else(|| panic!("no node on {host}"));
    let old = review_database::NodeUpdate::from(node.clone());
    let mut new = review_database::NodeUpdate::from(node.clone());
    new.agents.retain(|agent| {
        !(agent.instance == Some(instance) && agent.kind.package_id() == Some(target))
    });
    new.external_services.retain(|service| {
        !(service.instance == Some(instance) && service.kind.package_id() == Some(target))
    });
    store.node_map().update(node.id, &old, &new).unwrap();
}

#[async_trait]
impl PackageDeployer for RecordingDeployer {
    async fn apply_managed_config(
        &self,
        _host: &str,
        _target: &str,
        _instance: u32,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
        _secrets_only: bool,
        _request_key: &str,
    ) -> Result<crate::backend::ManagedConfigApplyOutcome, DeployError> {
        unimplemented!("managed config is not used by this stub")
    }

    async fn install(
        &self,
        _host: &str,
        _target: &str,
        _selector: review_database::BuildSelector,
        _on_failure: review_protocol::types::node::FailurePolicy,
        _bind_addrs: Option<Vec<crate::backend::BindAddrInput>>,
        _config_template: Option<String>,
        _request_key: &str,
        _run_as_root: bool,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(crate::backend::DeployOutcome, crate::backend::OperationId), DeployError> {
        unimplemented!("a customer deletion only removes")
    }

    async fn update(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
        _selector: review_database::BuildSelector,
        _on_failure: review_protocol::types::node::FailurePolicy,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(crate::backend::DeployOutcome, crate::backend::OperationId), DeployError> {
        unimplemented!("a customer deletion only removes")
    }

    async fn reapply(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
        _profile: String,
    ) -> Result<(crate::backend::DeployOutcome, crate::backend::OperationId), DeployError> {
        unimplemented!("a customer deletion only removes")
    }

    async fn remove(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<crate::backend::OperationId, DeployError> {
        let instance = instance.expect("a customer deletion removes numbered rows");
        let call = remove_call(host, target, instance);
        self.removes.lock().unwrap().push(call.clone());
        self.log
            .lock()
            .unwrap()
            .push(format!("remove {target} {instance} on {host}"));
        {
            let store = read_store(&self.store).unwrap();
            let map = store.customer_data_deletion_map();
            let jobs = map.iter(Direction::Forward, None).map(Result::unwrap);
            self.jobs_at_remove.lock().unwrap().extend(jobs);
        }
        self.remove_started.notify_one();
        let on_remove = self.on_remove.lock().unwrap().take();
        if let Some(on_remove) = on_remove {
            on_remove();
        }
        if let Some(manager) = &self.shut_down_on_remove {
            manager.begin_shutdown().await;
        }
        let answer = self
            .answers
            .lock()
            .unwrap()
            .get_mut(&call)
            .and_then(VecDeque::pop_front)
            .unwrap_or(RemoveAnswer::Succeed);
        let key = format!("remove-{}", self.next_key.fetch_add(1, Ordering::SeqCst));
        let attempt = live_attempt(&key, OperationAction::Remove, host, target, Some(instance));
        let operation_id = crate::backend::OperationId::new(key);
        match answer {
            RemoveAnswer::Succeed => {
                write_attempt(
                    &self.store,
                    &ended(
                        attempt,
                        OperationOutcome::Succeeded,
                        OperationFailureKind::Other,
                    ),
                );
                drop_row(&self.store, host, target, instance);
                Ok(operation_id)
            }
            RemoveAnswer::SucceedKeepRow => {
                write_attempt(
                    &self.store,
                    &ended(
                        attempt,
                        OperationOutcome::Succeeded,
                        OperationFailureKind::Other,
                    ),
                );
                Ok(operation_id)
            }
            RemoveAnswer::Live => {
                write_attempt(&self.store, &attempt);
                Ok(operation_id)
            }
            RemoveAnswer::CleanupPending => Err(DeployError::CleanupPending {
                host: host.to_string(),
                target: target.to_string(),
                instance: Some(instance),
                operation_id,
            }),
            RemoveAnswer::UnderMaintenance => Err(DeployError::UnderMaintenance),
            RemoveAnswer::SystemInstance => Err(DeployError::SystemInstance {
                host: host.to_string(),
            }),
            RemoveAnswer::Other => Err(DeployError::Other(anyhow!("the apply was aborted"))),
            RemoveAnswer::Hang => {
                write_attempt(&self.store, &attempt);
                let store = Arc::clone(&self.store);
                let release = Arc::clone(&self.release);
                let (host, target) = (host.to_string(), target.to_string());
                let apply = tokio::spawn(async move {
                    release.notified().await;
                    write_attempt(
                        &store,
                        &ended(
                            attempt,
                            OperationOutcome::Succeeded,
                            OperationFailureKind::Other,
                        ),
                    );
                    drop_row(&store, &host, &target, instance);
                });
                self.applies.lock().unwrap().push(apply);
                std::future::pending().await
            }
        }
    }

    async fn give_up_removal(
        &self,
        customer_id: u32,
        host: &str,
        target: &str,
        instance: u32,
    ) -> Result<(), DeployError> {
        assert_eq!(customer_id, 7, "the give-up tests delete customer 7");
        let call = remove_call(host, target, instance);
        self.give_ups.lock().unwrap().push(call.clone());
        self.log
            .lock()
            .unwrap()
            .push(format!("give up {target} {instance} on {host}"));
        self.give_up_started.notify_one();
        let on_remove = self.on_remove.lock().unwrap().take();
        if let Some(on_remove) = on_remove {
            on_remove();
        }
        let answer = self
            .give_up_answers
            .lock()
            .unwrap()
            .get_mut(&call)
            .and_then(VecDeque::pop_front)
            .unwrap_or(GiveUpAnswer::Succeed);
        match answer {
            GiveUpAnswer::Succeed => {
                drop_row(&self.store, host, target, instance);
                Ok(())
            }
            GiveUpAnswer::KeepRow => Ok(()),
            GiveUpAnswer::UnderMaintenance => Err(DeployError::UnderMaintenance),
            GiveUpAnswer::Hang => std::future::pending().await,
        }
    }

    async fn recommend_bind_addrs(
        &self,
        _host: &str,
        _target: &str,
    ) -> Result<Vec<review_database::ListenerBinding>, DeployError> {
        unimplemented!("a customer deletion only removes")
    }

    async fn update_target(
        &self,
        _target: &str,
        _installed: Option<&crate::backend::BuildId>,
    ) -> anyhow::Result<Option<crate::backend::BuildId>> {
        unimplemented!("a customer deletion only removes")
    }

    async fn servable_builds(
        &self,
        _target: &str,
    ) -> anyhow::Result<Vec<crate::backend::ServableBuild>> {
        unimplemented!("a customer deletion only removes")
    }

    async fn config_templates(
        &self,
        _target: &str,
    ) -> anyhow::Result<crate::backend::ConfigTemplateCatalog> {
        unimplemented!("a customer deletion only removes")
    }

    async fn is_build_withdrawn(
        &self,
        _target: &str,
        _build: &crate::backend::BuildId,
    ) -> anyhow::Result<bool> {
        unimplemented!("a customer deletion only removes")
    }

    async fn package_status(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
    ) -> anyhow::Result<review_protocol::types::node::PackageState> {
        unimplemented!("a customer deletion only removes")
    }

    async fn read_version(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
    ) -> anyhow::Result<Option<crate::backend::BuildId>> {
        unimplemented!("a customer deletion only removes")
    }

    async fn register(
        &self,
        _service_name: &str,
        _host: &str,
        _instance: Option<u32>,
        _mode: review_protocol::types::node::DeliveryMode,
    ) -> anyhow::Result<review_protocol::types::node::BootstrapMaterial> {
        unimplemented!("a customer deletion only removes")
    }

    async fn deregister(
        &self,
        _service_name: &str,
        _host: &str,
        _instance: Option<u32>,
    ) -> anyhow::Result<()> {
        unimplemented!("a customer deletion only removes")
    }
}

/// Returns a deployer that removes every row it is asked to.
fn deployer(test_store: &TestStore) -> SharedPackageDeployer {
    Arc::new(RecordingDeployer::new(&test_store.store))
}

/// What the endpoint manager saw when it was told that a customer's
/// endpoint data is deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EndpointDataDeleted {
    customer_id: u32,
    /// How many endpoint rows of the customer were left.
    endpoints_left: usize,
    /// Whether the customer's endpoint-customer row was left.
    registration_left: bool,
    /// How many endpoint rule packs and signed-pack markers of the customer
    /// were left.
    packs_left: usize,
    /// The status of the customer's Review result.
    review: Option<CustomerDataDeletionStatus>,
}

/// An endpoint manager that records every customer it is told the
/// endpoint data of is deleted, with what the store held then, and
/// answers that call with `error`, or succeeds when there is none.
/// Every other method is not supported.
#[derive(Default)]
struct RecordingEndpointManager {
    store: Option<Arc<RwLock<Store>>>,
    error: Option<fn() -> crate::backend::EndpointManagerError>,
    deleted: std::sync::Mutex<Vec<EndpointDataDeleted>>,
}

impl RecordingEndpointManager {
    fn with_store(store: &Arc<RwLock<Store>>) -> Self {
        Self {
            store: Some(Arc::clone(store)),
            ..Self::default()
        }
    }

    fn deleted(&self) -> Vec<EndpointDataDeleted> {
        self.deleted.lock().unwrap().clone()
    }
}

#[async_trait]
impl crate::backend::EndpointManager for RecordingEndpointManager {
    async fn register_customer(
        &self,
        _customer_id: u32,
        _customer_endpoint_id: Uuid,
        _key_name: &str,
        _install_id: &str,
        _keyset: &str,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn register_install(
        &self,
        _install_id: &str,
        _recovery_key: &str,
        _version: u64,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn set_active_list(
        &self,
        _update: Vec<u8>,
    ) -> Result<u64, crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn put_documents(
        &self,
        _documents: Vec<String>,
    ) -> Result<Vec<crate::backend::EndpointDocumentOutcome>, crate::backend::EndpointManagerError>
    {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn resolve_enrollment(
        &self,
        _attempt: crate::backend::EndpointEnrollmentAttemptKey,
        _resolution: crate::backend::EndpointEnrollmentResolution,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn submit_command(
        &self,
        _command: &str,
    ) -> Result<Uuid, crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn subscribe_shell_session(
        &self,
        _session_id: uuid::Uuid,
    ) -> Result<crate::backend::EndpointShellEvents, crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn send_shell_frames(
        &self,
        _session_id: uuid::Uuid,
        _frames: Vec<Vec<u8>>,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn build_endpoint_rule_pack(
        &self,
        _customer_id: u32,
        _selection: crate::backend::EndpointRuleSelection,
    ) -> Result<crate::backend::EndpointRulePack, crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn customer_endpoint_data_deleted(
        &self,
        customer_id: u32,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        let (endpoints_left, registration_left, packs_left, review) = match &self.store {
            Some(store) => {
                let store = read_store(store).unwrap();
                let review = store
                    .customer_data_deletion_map()
                    .get(customer_id)
                    .unwrap()
                    .and_then(|job| {
                        job.service_results
                            .iter()
                            .find(|result| result.service == CustomerDataDeletionService::Review)
                            .map(|result| result.status)
                    });
                (
                    store
                        .senta_endpoint_map()
                        .of_customer(customer_id)
                        .unwrap()
                        .len(),
                    store
                        .senta_endpoint_customer_map()
                        .get(customer_id)
                        .unwrap()
                        .is_some(),
                    endpoint_pack_rows(&store, customer_id),
                    review,
                )
            }
            None => (0, false, 0, None),
        };
        self.deleted.lock().unwrap().push(EndpointDataDeleted {
            customer_id,
            endpoints_left,
            registration_left,
            packs_left,
            review,
        });
        match self.error {
            Some(error) => Err(error()),
            None => Ok(()),
        }
    }
}

/// Returns an agent manager for a Review stage that removes no packet hold.
fn agents() -> SharedAgentManager {
    Arc::new(RecordingAgentManager::default())
}

/// Returns an endpoint manager that succeeds every time it is told a
/// customer's endpoint data is deleted.
fn endpoints() -> SharedEndpointManager {
    Arc::new(RecordingEndpointManager::default())
}

fn test_schema(
    test_store: &TestStore,
    agent_manager: SharedAgentManager,
    task_manager: Arc<CustomerDataDeletionTaskManager>,
) -> Schema<TestQuery, CustomerDataDeletionMutation, EmptySubscription> {
    Schema::build(TestQuery, CustomerDataDeletionMutation, EmptySubscription)
        .data(Arc::clone(&test_store.store))
        .data(agent_manager)
        .data(endpoints())
        .data(deployer(test_store))
        .data(task_manager)
        .finish()
}

fn pending_result(
    service: CustomerDataDeletionService,
    hosts: &[&str],
) -> CustomerDataDeletionServiceResult {
    service_result(
        service,
        hosts.iter().map(|host| (*host).to_string()).collect(),
        123,
    )
}

fn put_active_node(test_store: &TestStore, customer_id: u32, hostname: &str) -> u32 {
    let sensor = Agent::new(
        0,
        "001.piglet".to_string(),
        AgentKind::Sensor,
        AgentStatus::Enabled,
        None,
        None,
    )
    .unwrap();
    let semi_supervised = Agent::new(
        0,
        "001.hog".to_string(),
        AgentKind::SemiSupervised,
        AgentStatus::Enabled,
        None,
        None,
    )
    .unwrap();
    let duplicate_sensor_instance = Agent::new(
        0,
        "002.piglet".to_string(),
        AgentKind::Sensor,
        AgentStatus::Enabled,
        None,
        None,
    )
    .unwrap();
    let external_service = ExternalService::new(
        0,
        "001.giganto".to_string(),
        ExternalServiceKind::DataStore,
        ExternalServiceStatus::Enabled,
        None,
    )
    .unwrap();
    let node = Node {
        host_address: None,
        id: 0,
        name: hostname.to_string(),
        name_draft: None,
        profile: Some(NodeProfile {
            customer_id,
            description: String::new(),
            hostname: hostname.to_string(),
        }),
        profile_draft: None,
        agents: vec![sensor, semi_supervised, duplicate_sensor_instance],
        external_services: vec![external_service],
        creation_time: jiff::Timestamp::now(),
    };
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .put(&node)
        .unwrap()
}

fn put_customer_network_data(test_store: &TestStore, customer_id: u32) {
    let store = read_store(&test_store.store).unwrap();
    let group = HostNetworkGroup::new(
        vec!["192.0.2.1".parse().unwrap()],
        vec!["192.0.2.0/24".parse().unwrap()],
        vec![],
    );
    store
        .customer_networks_map()
        .replace(
            customer_id,
            1,
            vec![OwnedNetwork {
                name: "office".to_string(),
                network_type: NetworkType::Intranet,
                group: group.clone(),
            }],
        )
        .unwrap();
    store
        .network_lists_map()
        .replace(
            customer_id,
            1,
            vec![NetworkListEntry {
                id: 1,
                name: "allowed".to_string(),
                group,
            }],
            vec![NetworkListEntry {
                id: 1,
                name: "blocked".to_string(),
                group: HostNetworkGroup::new(vec!["198.51.100.1".parse().unwrap()], vec![], vec![]),
            }],
        )
        .unwrap();
}

/// Gives `customer_id` a channel with a tagged and an untagged member, and one
/// without members. The names and members are the same for every customer.
fn put_channels(test_store: &TestStore, customer_id: u32) {
    let store = read_store(&test_store.store).unwrap();
    let member = |channel_vlan| ChannelMember {
        sensor: "piglet.one.example".to_string(),
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan,
    };
    for (name, segment, members) in [
        (
            "inside",
            ChannelSegment::Decrypted,
            vec![member(Some(300)), member(None)],
        ),
        ("planned", ChannelSegment::Unspecified, Vec::new()),
    ] {
        store
            .channels_map()
            .add(
                customer_id,
                &ChannelFields {
                    name: name.to_string(),
                    segment,
                    members,
                    store_all: None,
                },
            )
            .unwrap();
    }
}

/// Returns the channels of `customer_id`.
fn channels(store: &Store, customer_id: u32) -> Vec<Channel> {
    store.channels_map().list(customer_id).unwrap()
}

/// Gives `customer_id` two packet holds. Their IDs and sensor are the same for
/// every customer.
fn put_packet_holds(test_store: &TestStore, customer_id: u32) {
    let store = read_store(&test_store.store).unwrap();
    for id in [1, 2] {
        store
            .packet_holds_map()
            .add(
                customer_id,
                &PacketHold {
                    id: Uuid::from_u128(id),
                    sensors: vec!["piglet.one.example".to_string()],
                    start: jiff::Timestamp::from_second(1).unwrap(),
                    end: jiff::Timestamp::from_second(2).unwrap(),
                    memo: String::new(),
                    marked_by: "alice".to_string(),
                    marked_at: jiff::Timestamp::from_second(3).unwrap(),
                },
            )
            .unwrap();
    }
}

/// Returns the packet holds of `customer_id`.
fn packet_holds(store: &Store, customer_id: u32) -> Vec<PacketHold> {
    store.packet_holds_map().list(customer_id).unwrap()
}

/// The length of a device identification slot, in nanoseconds.
const DAI_SLOT_NANOS: i64 = 300 * 1_000_000_000;
/// The DHCP server of the DHCP ACK [`seed_dai`] stores.
const DAI_DHCP_SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 254);

/// Seeds device identification rows of `customer_id`, whose nodes give
/// it the sensors `sensors`, and returns the time they were seeded at.
///
/// Device identification is turned on, which writes its settings and its
/// default site, and a site lists the first sensor, which writes its
/// sensor site history; the other sensors are in no site. Every sensor
/// gets its cursors and sensor state. The last sensor sees a DHCP ACK
/// giving `ip` to a MAC, stored as an observation and then applied,
/// which creates a device and its binding at `ip`.
fn seed_dai(store: &Store, customer_id: u32, sensors: &[&str], ip: Ipv4Addr) -> i64 {
    use review_protocol::types::{
        DaiDhcpMsg, DaiObservation, DaiObservationBatch, DaiObservationBody, DaiObservationKind,
    };

    let settings = store.dai_settings(customer_id).unwrap();
    store
        .set_dai_settings(
            customer_id,
            settings.revision,
            &review_database::DaiSettingsUpdate {
                observation_kinds: review_database::DaiSettings::default()
                    .enabled_observation_kinds(),
                device_account_identification: true,
                inactivity_multiplier: 2,
                no_lease_inactivity_secs: 3600,
                evidence_aging_secs: 180 * 86_400,
                kerberos_preauth_realms: Vec::new(),
                coverage_alert_percent: None,
                history_retention_days: None,
                host_kinds: None,
            },
        )
        .unwrap();
    let (site_sensor, _) = sensors.split_first().unwrap();
    store
        .create_dai_site(
            customer_id,
            &format!("site of {customer_id}"),
            &[(*site_sensor).to_string()],
            &[],
        )
        .unwrap();
    // An hour after the writes above, which take the real clock, so the
    // cursors start after the settings were turned on.
    let now =
        i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap() + 3_600 * 1_000_000_000;
    let slot = now - now.rem_euclid(DAI_SLOT_NANOS);
    let names: Vec<String> = sensors.iter().map(ToString::to_string).collect();
    store.dai_cursors(&names, now).unwrap();

    let sensor = sensors.last().unwrap();
    let seen = slot + 1_000_000_000;
    let networks = store.customer_networks_map().get(customer_id).unwrap();
    let batch = DaiObservationBatch {
        restore_generation: store.dai_restore_generation().unwrap(),
        config_epoch: store.dai_sensor_config_epoch(sensor).unwrap(),
        network_digest: review_database::dai_network_digest(networks.as_ref())
            .unwrap()
            .digest,
        sensor: (*sensor).to_string(),
        kind: DaiObservationKind::DhcpLease,
        slot_start: slot,
        slot_len_secs: 300,
        send_id: 1,
        part: 0,
        part_count: 1,
        observations: vec![DaiObservation {
            first_seen: seen,
            last_seen: seen,
            count: 1,
            channel: None,
            body: DaiObservationBody::DhcpLease {
                time: seen,
                msg: DaiDhcpMsg::Ack,
                ip: ip.into(),
                chaddr: vec![0x02, 0, 0, 0, 0, u8::try_from(customer_id).unwrap()],
                xid: 1,
                server_ip: DAI_DHCP_SERVER.into(),
                server_id: Some(DAI_DHCP_SERVER.into()),
                giaddr: Ipv4Addr::UNSPECIFIED.into(),
                client_id: None,
                hostname: None,
                lease_secs: Some(300),
                subnet_mask: None,
                routers: Vec::new(),
            },
        }],
        last_record_time: None,
        late_slots: Vec::new(),
        reextract_mark: None,
        lost_before: None,
        counted_from: slot,
        left_out: 0,
        left_out_one_device: 0,
    };
    let outcome = store.store_dai_observations(&batch, now).unwrap();
    assert!(
        matches!(outcome, review_database::DaiStoreOutcome::Stored { .. }),
        "{outcome:?}"
    );
    assert_eq!(
        store
            .apply_dai_slot(
                sensor,
                slot,
                review_database::DAI_APPLY_DEFAULT_MAX_COUNT,
                now
            )
            .unwrap(),
        None
    );
    now
}

/// Returns, by name, whether `customer_id` holds each kind of device
/// identification row [`seed_dai`] writes for it and its `sensors`, other
/// than the cursors, as read at `now`.
fn dai_rows(
    store: &Store,
    customer_id: u32,
    sensors: &[&str],
    ip: Ipv4Addr,
    now: i64,
) -> Vec<(String, bool)> {
    let settings = store.dai_settings(customer_id).unwrap();
    let devices = store
        .dai_devices(
            customer_id,
            &review_database::DaiDeviceFilter::default(),
            &review_database::DaiPageRequest {
                from: None,
                direction: review_database::DaiPageDirection::Forward,
                limit: 10,
            },
            now,
        )
        .unwrap();
    let bound = devices.rows.iter().any(|row| {
        store
            .dai_device(customer_id, row.device, now)
            .unwrap()
            .is_some_and(|device| {
                device
                    .ip_history
                    .iter()
                    .any(|binding| binding.ip == IpAddr::from(ip))
            })
    });
    let found = !store
        .dai_search(customer_id, &ip.to_string(), false, now)
        .unwrap()
        .matches
        .is_empty();
    let mut rows = vec![
        (
            "settings".to_string(),
            settings != review_database::DaiSettings::default(),
        ),
        (
            "sites".to_string(),
            !store.dai_sites(customer_id).unwrap().is_empty(),
        ),
        ("device".to_string(), devices.total > 0),
        ("binding".to_string(), bound),
        ("device found by its IP".to_string(), found),
    ];
    for sensor in sensors {
        rows.push((
            format!("sensor site of {sensor}"),
            store
                .dai_sensor_site(customer_id, sensor, now)
                .unwrap()
                .is_some(),
        ));
        rows.push((
            format!("sensor state of {sensor}"),
            store.dai_sensor_config_epoch(sensor).unwrap() > 0
                || store.dai_first_cursor_time(sensor).unwrap().is_some(),
        ));
    }
    rows
}

/// Returns the sensors of `customer_id`, per the node table, that hold a
/// device identification cursor at `now`.
fn dai_cursor_sensors(store: &Store, customer_id: u32, now: i64) -> Vec<String> {
    store
        .dai_collection_status(customer_id, now)
        .unwrap()
        .sensors
        .into_iter()
        .filter(|sensor| !sensor.cursors.is_empty())
        .map(|sensor| sensor.sensor)
        .collect()
}

/// Asserts that every row of `rows` is held if `held`, and none
/// otherwise.
fn assert_dai_rows(rows: &[(String, bool)], held: bool) {
    let wrong: Vec<&str> = rows
        .iter()
        .filter(|(_, is_held)| *is_held != held)
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(wrong.is_empty(), "held is not {held}: {wrong:?}");
}

fn put_dns_event(test_store: &TestStore, customer_id: u32, sensor: &str, second: i64) {
    put_detection_event(test_store, customer_id, Some(sensor), second);
}

/// Stores `event` for `customer_id`.
fn store_event(
    test_store: &TestStore,
    customer_id: u32,
    event: &review_protocol::types::DetectionEvent,
) {
    read_store(&test_store.store)
        .unwrap()
        .events()
        .put(
            event,
            &review_database::DetectionEventStamp {
                customer_id,
                ..crate::graphql::event_test_support::stamp()
            },
        )
        .unwrap();
}

/// Stores a detection event of `customer_id` about `sensor`, or without a
/// sensor, at `second`.
fn put_detection_event(
    test_store: &TestStore,
    customer_id: u32,
    sensor: Option<&str>,
    second: i64,
) {
    let mut event = crate::graphql::event_test_support::dns_event(
        jiff::Timestamp::from_second(second).unwrap(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        Some(review_protocol::types::EventCategory::CommandAndControl),
        sensor.unwrap_or_default(),
    );
    event.sensor = sensor.map(ToString::to_string);
    store_event(test_store, customer_id, &event);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    ScanJobs,
    CollectNodes,
    /// Before the search for events of an unknown detection model, once no
    /// other event of the customer was found.
    UnknownModelEvents,
    PersistRequest,
    Worker,
    Events,
    /// Before the deletion of the customer's device identification rows.
    Dai,
    TrafficFilters,
    CustomerNetworks,
    NetworkChanges,
    NetworkLists,
    Channels,
    Nodes,
    EngineCounts,
    HealthMetrics,
    HealthAlerts,
    HealthHosts,
    Scenarios,
    /// Before the customer is forgotten in the history of the sensors.
    SensorCustomers,
    ConfigHistory,
    Unsupervised,
    /// Before the deletion of the customer's endpoint rows.
    Endpoints,
    /// Before the deletion of the customer's packet holds, whose lock is held.
    PacketHolds,
    DataStoreRecorded,
    /// Before the write recording overdue Sensor and Semi-supervised
    /// results `Failed`.
    ReportTimeout,
    RetryAgent,
    RetryExternalService,
    PersistTerminal,
}

type Hook = Arc<dyn Fn(Stage, u32) -> anyhow::Result<()> + Send + Sync>;
static HOOK: std::sync::Mutex<Option<(usize, Hook)>> = std::sync::Mutex::new(None);
type AssociatedFailures = (usize, u32, Vec<String>, Vec<String>);
static ASSOCIATED_FAILURES: std::sync::Mutex<Option<AssociatedFailures>> =
    std::sync::Mutex::new(None);

// Hooks are scoped to a particular Store, never to a thread: the worker runs
// on Tokio's blocking pool. Other modules' concurrently running tests cannot
// hit this Store's hook, and a guard clears it even after a failed assertion.
struct HookGuard;

impl HookGuard {
    fn install(store: &RwLock<Store>, hook: Hook) -> Self {
        let address = std::ptr::from_ref(&*read_store(store).unwrap()).addr();
        *HOOK.lock().unwrap() = Some((address, hook));
        Self
    }
}

impl Drop for HookGuard {
    fn drop(&mut self) {
        *HOOK.lock().unwrap() = None;
    }
}

struct AssociatedFailureGuard;

impl AssociatedFailureGuard {
    fn install(
        store: &RwLock<Store>,
        node_id: u32,
        agents: Vec<String>,
        external_services: Vec<String>,
    ) -> Self {
        let address = std::ptr::from_ref(&*read_store(store).unwrap()).addr();
        *ASSOCIATED_FAILURES.lock().unwrap() = Some((address, node_id, agents, external_services));
        Self
    }
}

impl Drop for AssociatedFailureGuard {
    fn drop(&mut self) {
        *ASSOCIATED_FAILURES.lock().unwrap() = None;
    }
}

pub(super) fn injected_associated_deletion_failures(
    store: &Store,
    node_id: u32,
) -> Option<(Vec<String>, Vec<String>)> {
    ASSOCIATED_FAILURES.lock().unwrap().as_ref().and_then(
        |(address, injected_node_id, agents, external_services)| {
            (*address == std::ptr::from_ref(store).addr() && *injected_node_id == node_id)
                .then(|| (agents.clone(), external_services.clone()))
        },
    )
}

/// The mocked wall clock: the time it was installed at, in nanoseconds,
/// and Tokio's instant then. It follows Tokio's clock, so a test with
/// paused time drives `timestamp_nanos` and the sleeps together.
static CLOCK: std::sync::Mutex<Option<(i64, tokio::time::Instant)>> = std::sync::Mutex::new(None);
/// The mocked clock's start, 2023-11-14T22:13:20Z.
const CLOCK_START: i64 = 1_700_000_000_000_000_000;

/// Mocks `timestamp_nanos` while it lives. Only tests holding a
/// `TestStore`, which serializes them, install it.
struct ClockGuard;

impl ClockGuard {
    fn install(_test_store: &TestStore) -> Self {
        *CLOCK.lock().unwrap() = Some((CLOCK_START, tokio::time::Instant::now()));
        Self
    }
}

impl Drop for ClockGuard {
    fn drop(&mut self) {
        *CLOCK.lock().unwrap() = None;
    }
}

pub(super) fn mocked_now() -> Option<i64> {
    CLOCK.lock().unwrap().map(|(start, at)| {
        start + i64::try_from(at.elapsed().as_nanos()).expect("a test runs for under 292 years")
    })
}

pub(crate) fn checkpoint(store: &Store, stage: Stage, customer_id: u32) -> anyhow::Result<()> {
    let hook = HOOK.lock().unwrap().as_ref().and_then(|(address, hook)| {
        (*address == std::ptr::from_ref(store).addr()).then(|| Arc::clone(hook))
    });
    if let Some(hook) = hook {
        hook(stage, customer_id)?;
    }
    Ok(())
}

fn job(store: &RwLock<Store>, customer_id: u32) -> CustomerDataDeletionJob {
    read_store(store)
        .unwrap()
        .customer_data_deletion_map()
        .get(customer_id)
        .unwrap()
        .unwrap()
}

fn put_job(
    store: &RwLock<Store>,
    customer_id: u32,
    results: Vec<CustomerDataDeletionServiceResult>,
) {
    read_store(store)
        .unwrap()
        .customer_data_deletion_map()
        .put(&CustomerDataDeletionJob::new(customer_id, results))
        .unwrap();
}

fn terminal_result(
    service: CustomerDataDeletionService,
    host: &str,
    status: CustomerDataDeletionStatus,
) -> CustomerDataDeletionServiceResult {
    CustomerDataDeletionServiceResult {
        status,
        completed_at: Some(456),
        error: (status == CustomerDataDeletionStatus::Failed).then(|| "old failure".to_string()),
        ..pending_result(service, &[host])
    }
}

/// Scans for unfinished deletions, starts resuming them with an agent
/// manager that answers every Data Store request, and returns the remote
/// targets.
///
/// The targets are dispatched as the embedding application does, and
/// each one's report, `Succeeded`, is recorded before the resume starts.
async fn recover_and_start(
    store: &Arc<RwLock<Store>>,
    manager: &Arc<CustomerDataDeletionTaskManager>,
) -> Vec<CustomerDataDeletionTarget> {
    let mut recovered = recover_customer_data_deletion_on_startup(Arc::clone(store)).unwrap();
    let targets = recovered.take_remote_targets();
    for target in &targets {
        report_target(store, target, CustomerDataDeletionStatus::Succeeded, None);
    }
    recovered
        .start(
            Arc::new(RecordingDeployer::new(store)),
            Arc::new(RecordingAgentManager::with_store(store)),
            endpoints(),
            Arc::clone(manager),
        )
        .await
        .unwrap();
    targets
}

async fn wait_for_recovery(manager: &CustomerDataDeletionTaskManager) {
    // Keep the supervisor registered, and release the state lock before yielding.
    tokio::time::timeout(RECOVERY_TIMEOUT, async {
        loop {
            let finished = {
                let state = manager.state.lock().await;
                state
                    .active
                    .as_ref()
                    .expect("startup recovery registers a supervisor for pending Review results")
                    .1
                    .is_finished()
            };
            if finished {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("customer deletion recovery did not finish within 10 seconds");
}

const RESULT_QUERY: &str = r#"{
        customerDataDeletionResult(customerId: "7") {
            customerId
            serviceResults { service hostFqdns status requestedAt completedAt error }
        }
    }"#;

fn result_schema(
    test_store: &TestStore,
) -> Schema<CustomerDataDeletionQuery, CustomerDataDeletionMutation, EmptySubscription> {
    // Deliberately omit the agent and task managers: reading results must
    // not require any orchestration dependencies.
    Schema::build(
        CustomerDataDeletionQuery,
        CustomerDataDeletionMutation,
        EmptySubscription,
    )
    .data(Arc::clone(&test_store.store))
    .finish()
}

fn admin_request(query: &str) -> Request {
    Request::new(query).data(RoleGuard::new(Role::SystemAdministrator))
}

async fn result_query_data(
    schema: &Schema<CustomerDataDeletionQuery, CustomerDataDeletionMutation, EmptySubscription>,
) -> serde_json::Value {
    let response = schema.execute(admin_request(RESULT_QUERY)).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    response.data.into_json().unwrap()
}

/// Stores a draft time series generation policy `name` of `customer_id`
/// reading `sensor`, and returns its ID.
fn put_policy(store: &Store, name: &str, customer_id: u32, sensor: &str) -> u32 {
    put_policy_over(store, name, customer_id, &[sensor])
}

/// Stores a draft time series generation policy `name` of `customer_id`
/// reading `sensors`, and returns its ID.
fn put_policy_over(store: &Store, name: &str, customer_id: u32, sensors: &[&str]) -> u32 {
    store
        .time_series_generation_policy_map()
        .insert(review_database::NewTimeSeriesGenerationPolicy {
            name: name.to_string(),
            raw_event_kind: review_database::RawEventKind::Conn,
            measure: review_database::Measure::Count,
            group_by: None,
            group_by_unit: review_database::GroupByUnit::Ip,
            counterpart_scope: review_database::CounterpartScope::Any,
            slot_size: review_database::SlotSize::FifteenMinutes,
            window_size: review_database::WindowSize::OneDay,
            utc_offset: 0,
            src_ip: None,
            dst_ip: None,
            sensors: sensors.iter().map(ToString::to_string).collect(),
            time_series_type: None,
            customer_id,
            site: None,
        })
        .unwrap()
}

/// Stores the timeseries training definition `name` of `customer_id` on
/// `instance`, reading the time series generation policy `policy`.
fn put_timeseries_definition(
    store: &Store,
    name: &str,
    customer_id: u32,
    instance: &review_database::ModelInstance,
    policy: u32,
) {
    store
        .insert_training_definition(review_database::NewTrainingDefinition {
            name: name.to_string(),
            customer_id,
            instance: instance.clone(),
            method: review_database::ModelMethod::Timeseries,
            raw_event_kind: "conn".to_string(),
            log_kind: None,
            sources: vec![policy.to_string()],
            indicator: None,
            clustering_model_type: review_database::ClusteringModelTypeRef::Custom,
            definition: String::new(),
        })
        .unwrap();
}

/// Returns the names of the models of `customer_id`, from the table
/// `models` lists.
fn customer_models(store: &Store, customer_id: u32) -> Vec<String> {
    store
        .model_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .filter(|model| model.customer_id == customer_id)
        .map(|model| model.name)
        .collect()
}

/// Returns the training definitions of `customer_id`, as
/// `trainingDefinitions` reads them.
fn customer_definitions(
    store: &Store,
    customer_id: u32,
) -> Vec<review_database::TrainingDefinition> {
    store
        .training_definitions()
        .unwrap()
        .into_iter()
        .filter(|definition| definition.customer_id == customer_id)
        .collect()
}

/// Returns the ids of the time series generation policies of `customer_id`,
/// from the table `timeSeriesGenerationPolicyList` lists.
fn customer_policies(store: &Store, customer_id: u32) -> Vec<u32> {
    store
        .time_series_generation_policy_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .filter(|policy| policy.customer_id == customer_id)
        .map(|policy| policy.id)
        .collect()
}

/// Requests the deletion of `customer_id` through `deleteCustomerData`,
/// waits for the work it starts, and returns the mutation's status.
async fn delete_customer_data(test_store: &TestStore, customer_id: u32) -> String {
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let schema = test_schema(
        test_store,
        Arc::new(RecordingAgentManager::with_store(&test_store.store)),
        Arc::clone(&manager),
    );
    let response = schema
        .execute(admin_request(&format!(
            r#"mutation {{ deleteCustomerData(customerId: "{customer_id}") }}"#
        )))
        .await;
    assert!(response.errors.is_empty(), "{response:?}");
    let supervisor = manager.state.lock().await.active.take();
    if let Some((_, supervisor)) = supervisor {
        supervisor.await.unwrap();
    }
    response.data.into_json().unwrap()["deleteCustomerData"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Returns the job's Review result, the only result other than its
/// hosts' `ModuleRemoval` results.
fn review_result(store: &RwLock<Store>, customer_id: u32) -> CustomerDataDeletionServiceResult {
    let job = job(store, customer_id);
    let mut others = job
        .service_results
        .iter()
        .filter(|result| result.service != CustomerDataDeletionService::ModuleRemoval);
    let review = others.next().cloned();
    assert!(others.next().is_none(), "{job:?}");
    review
        .filter(|result| result.service == CustomerDataDeletionService::Review)
        .unwrap_or_else(|| panic!("no Review result: {job:?}"))
}

/// Stores a node of `customer_id` with a Semi-supervised Engine agent whose applied document
/// records revision 1, and returns the agent's instance.
fn put_hog_node(
    test_store: &TestStore,
    customer_id: u32,
    hostname: &str,
) -> review_database::ModelInstance {
    let agent = Agent::new(
        0,
        "001.hog".to_string(),
        AgentKind::SemiSupervised,
        AgentStatus::Enabled,
        Some("[detection_models.port_scan]\nenabled = false\n".to_string()),
        None,
    )
    .unwrap();
    let node = Node {
        host_address: None,
        id: 0,
        name: hostname.to_string(),
        name_draft: None,
        profile: Some(NodeProfile {
            customer_id,
            description: String::new(),
            hostname: hostname.to_string(),
        }),
        profile_draft: None,
        agents: vec![agent],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    let node_id = read_store(&test_store.store)
        .unwrap()
        .node_map()
        .put(&node)
        .unwrap();
    review_database::ModelInstance {
        node_id,
        agent_key: "001.hog".to_string(),
    }
}

fn has_revision(test_store: &TestStore, instance: &review_database::ModelInstance) -> bool {
    read_store(&test_store.store)
        .unwrap()
        .config_revision_record(instance, 1)
        .unwrap()
        .is_some()
}

const DATA_STORE: &str = "001.giganto.ds.example";
/// A Data Store no longer listed.
const GONE: &str = "001.giganto.gone.example";

fn sensor_agent() -> Agent {
    Agent::new(
        0,
        "001.piglet".to_string(),
        AgentKind::Sensor,
        AgentStatus::Enabled,
        None,
        None,
    )
    .unwrap()
}

/// Returns an agent of `kind` the Central Manager installed as instance
/// `instance`.
fn numbered_agent(kind: AgentKind, instance: u32) -> Agent {
    let package_id = kind.package_id().unwrap();
    let mut agent = Agent::new(
        0,
        format!("{instance:03}.{package_id}"),
        kind,
        AgentStatus::Enabled,
        None,
        None,
    )
    .unwrap();
    agent.instance = Some(instance);
    agent
}

fn sorted<T: Ord>(mut values: Vec<T>) -> Vec<T> {
    values.sort_unstable();
    values
}

/// Stores a node of `customer_id` on `hostname` running `agents`.
fn put_customer_node(
    test_store: &TestStore,
    customer_id: u32,
    hostname: &str,
    agents: Vec<Agent>,
) -> u32 {
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .put(&Node {
            host_address: None,
            id: 0,
            name: hostname.to_string(),
            name_draft: None,
            profile: Some(NodeProfile {
                customer_id,
                description: String::new(),
                hostname: hostname.to_string(),
            }),
            profile_draft: None,
            agents,
            external_services: Vec::new(),
            creation_time: jiff::Timestamp::now(),
        })
        .unwrap()
}

/// Stores a listed Data Store, installed, `RUNNING` and numbered
/// `instance`, on a node of the platform's customer 0 on `hostname`.
fn put_data_store(test_store: &TestStore, hostname: &str, instance: u32) {
    put_customer_data_store(test_store, 0, hostname, instance, Vec::new());
}

/// Stores a listed Data Store, installed, `RUNNING` and numbered
/// `instance`, on a node of `customer_id` on `hostname` running `agents`.
fn put_customer_data_store(
    test_store: &TestStore,
    customer_id: u32,
    hostname: &str,
    instance: u32,
    agents: Vec<Agent>,
) {
    let service = ExternalService {
        node_id: u32::MAX,
        key: format!("{instance:03}.giganto"),
        kind: ExternalServiceKind::DataStore,
        status: ExternalServiceStatus::Enabled,
        draft: None,
        installed_version: Some("1.0.0".to_string()),
        installed_commit: Some("abcdef".to_string()),
        lifecycle: review_database::Lifecycle::Running,
        bound_addrs: Vec::new(),
        instance: Some(instance),
        applied_config_digest: None,
        applied_listen_port: None,
    };
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .put(&Node {
            host_address: None,
            id: 0,
            name: hostname.to_string(),
            name_draft: None,
            profile: Some(NodeProfile {
                customer_id,
                description: String::new(),
                hostname: hostname.to_string(),
            }),
            profile_draft: None,
            agents,
            external_services: vec![service],
            creation_time: jiff::Timestamp::now(),
        })
        .unwrap();
}

/// Awaits the registered supervisor, which a test with paused time cannot
/// poll for without stopping its clock.
async fn finish_supervisor(manager: &CustomerDataDeletionTaskManager) {
    let supervisor = manager.state.lock().await.active.take();
    supervisor
        .expect("a supervisor is registered")
        .1
        .await
        .unwrap();
}

fn services(job: &CustomerDataDeletionJob) -> Vec<CustomerDataDeletionService> {
    job.service_results
        .iter()
        .map(|result| result.service)
        .collect()
}

fn service_of<'a>(
    job: &'a CustomerDataDeletionJob,
    service: CustomerDataDeletionService,
    host: &str,
) -> Option<&'a CustomerDataDeletionServiceResult> {
    job.service_results.iter().find(|result| {
        result.service == service && result.host_fqdns.first().map(String::as_str) == Some(host)
    })
}

fn data_store_result(
    job: &CustomerDataDeletionJob,
    server_name: &str,
) -> CustomerDataDeletionServiceResult {
    service_of(job, CustomerDataDeletionService::DataStore, server_name)
        .unwrap_or_else(|| panic!("no Data Store result for {server_name}: {job:?}"))
        .clone()
}

/// Deletes customer 7, with the node `a.example` and the Data Store
/// `001.giganto.ds.example`, through `agent`, and returns the job.
async fn delete_with_one_data_store(
    test_store: &TestStore,
    agent: &Arc<RecordingAgentManager>,
) -> CustomerDataDeletionJob {
    put_customer_node(test_store, 7, "a.example", Vec::new());
    put_data_store(test_store, "ds.example", 1);
    let shared: SharedAgentManager = agent.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_deletion(
            7,
            &test_store.store,
            &shared,
            &endpoints(),
            &deployer(test_store),
            &manager,
            GiveUp::default(),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;
    job(&test_store.store, 7)
}

fn gaps(times: &[tokio::time::Instant]) -> Vec<Duration> {
    times
        .windows(2)
        .map(|pair| *pair.last().unwrap() - *pair.first().unwrap())
        .collect()
}

/// Stores customer 7's job as a restart finds it after its Sensor
/// reported a failure while `DATA_STORE` and the unlisted `GONE` were
/// still being waited for, with a second Data Store listed and never
/// sent to, and resumes it through `agent`.
async fn resume_after_a_failed_sensor(
    test_store: &TestStore,
    agent: &Arc<RecordingAgentManager>,
) -> CustomerDataDeletionJob {
    put_customer_node(test_store, 7, "a.example", Vec::new());
    put_data_store(test_store, "ds.example", 1);
    put_data_store(test_store, "unsent.example", 1);
    let sensor = CustomerDataDeletionServiceResult {
        error: Some("sensor failed".to_string()),
        ..terminal_result(
            CustomerDataDeletionService::Sensor,
            "a.example",
            CustomerDataDeletionStatus::Failed,
        )
    };
    let sent = |server_name| CustomerDataDeletionServiceResult {
        requested_at: CLOCK_START,
        ..pending_result(CustomerDataDeletionService::DataStore, &[server_name])
    };
    put_job(
        &test_store.store,
        7,
        vec![
            pending_result(CustomerDataDeletionService::Review, &["a.example"]),
            sensor,
            sent(DATA_STORE),
            sent(GONE),
            terminal_result(
                CustomerDataDeletionService::ModuleRemoval,
                "a.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
        ],
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let recovered =
        recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store)).unwrap();
    assert_eq!(recovered.remote_targets(), []);
    assert_eq!(recovered.resumed_customer_ids(), [7]);
    recovered
        .start(
            deployer(test_store),
            agent.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    job(&test_store.store, 7)
}

/// The server name of the Data Store customer 1's node holds in the
/// in-use tests.
const OWN_DATA_STORE: &str = "001.giganto.store.example";

fn agent_naming(
    key: &str,
    kind: AgentKind,
    config: Option<String>,
    draft: Option<String>,
) -> Agent {
    Agent::new(
        0,
        key.to_string(),
        kind,
        AgentStatus::Enabled,
        config,
        draft,
    )
    .unwrap()
}

fn giganto_name(server_name: &str) -> String {
    format!("giganto_name = \"{server_name}\"\n")
}

fn engine_document(server_name: &str) -> String {
    format!(
        r#"[[detectors]]
id = 1
enabled = true
model = "m"
sources = ["piglet.other.example"]
period = "1m"
start = "2026-10-14T00:00:00Z"
batch_size = 100
read_lag = "0s"
stats = false
timeseries = false
[detectors.data_store]
address = "10.0.0.5:38371"
server_name = "{server_name}"
"#
    )
}

/// Requests the deletion of customer 1 and returns the response.
async fn request_customer_1(
    test_store: &TestStore,
    manager: &Arc<CustomerDataDeletionTaskManager>,
) -> async_graphql::Response {
    test_schema(
        test_store,
        Arc::new(RecordingAgentManager::with_store(&test_store.store)),
        Arc::clone(manager),
    )
    .execute(admin_request(
        r#"mutation { deleteCustomerData(customerId: "1") }"#,
    ))
    .await
}

/// Returns the code and message of the single error of `response`.
fn refusal(response: &async_graphql::Response) -> (String, String) {
    assert_eq!(response.errors.len(), 1, "{response:?}");
    let error = &response.errors[0];
    let code = error
        .extensions
        .as_ref()
        .and_then(|extensions| extensions.get("code"))
        .map_or_default(ToString::to_string);
    (code, error.message.clone())
}

fn job_of(test_store: &TestStore, customer_id: u32) -> Option<CustomerDataDeletionJob> {
    read_store(&test_store.store)
        .unwrap()
        .customer_data_deletion_map()
        .get(customer_id)
        .unwrap()
}

// The stages of K2b: the own files, the senders, the Data Store, the
// customer's own Data Stores, and the Review stage.

const A: &str = "a.example";
const B: &str = "b.example";
const C: &str = "c.example";
const B_DATA_STORE: &str = "001.giganto.b.example";
/// The longest a test waits for the deletion to reach a state, in
/// seconds of paused time.
const EVENTUALLY_LIMIT_SECS: u32 = 4 * 60 * 60;

/// Stores customer 7's nodes: a Sensor, a Time Series Generator and an
/// Unsupervised Engine on `a.example`, and a Data Store nothing else uses
/// on `b.example`.
fn put_stage_fixture(test_store: &TestStore) {
    put_customer_node(
        test_store,
        7,
        A,
        vec![
            numbered_agent(AgentKind::Sensor, 1),
            numbered_agent(AgentKind::TimeSeriesGenerator, 1),
            numbered_agent(AgentKind::Unsupervised, 1),
        ],
    );
    put_customer_data_store(test_store, 7, B, 1, Vec::new());
}

/// Requests the deletion of `customer_id` with `agent` and `deployer`.
async fn request_with(
    test_store: &TestStore,
    customer_id: u32,
    agent: &Arc<RecordingAgentManager>,
    deployer: &Arc<RecordingDeployer>,
    manager: &Arc<CustomerDataDeletionTaskManager>,
) -> CustomerDataDeletionRequestStatus {
    let shared: SharedAgentManager = agent.clone();
    let deployer: SharedPackageDeployer = deployer.clone();
    request_deletion(
        customer_id,
        &test_store.store,
        &shared,
        &endpoints(),
        &deployer,
        manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap()
}

/// Lets paused time run, a second at a time, until `condition` holds.
async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..EVENTUALLY_LIMIT_SECS {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("{what} did not happen");
}

fn status_of(
    job: &CustomerDataDeletionJob,
    service: CustomerDataDeletionService,
    host: &str,
) -> CustomerDataDeletionStatus {
    service_of(job, service, host)
        .unwrap_or_else(|| panic!("no {service:?} result for {host}: {job:?}"))
        .status
}

fn error_of(
    job: &CustomerDataDeletionJob,
    service: CustomerDataDeletionService,
    host: &str,
) -> String {
    service_of(job, service, host)
        .and_then(|result| result.error.clone())
        .unwrap_or_else(|| panic!("no {service:?} error for {host}: {job:?}"))
}

fn review_of(job: &CustomerDataDeletionJob) -> &CustomerDataDeletionServiceResult {
    job.service_results
        .iter()
        .find(|result| result.service == CustomerDataDeletionService::Review)
        .unwrap()
}

fn in_progress(job: &CustomerDataDeletionJob) -> bool {
    job.service_results
        .iter()
        .any(|result| result.status == CustomerDataDeletionStatus::InProgress)
}

fn nodes_of(test_store: &TestStore, customer_id: u32) -> usize {
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .filter(|node| {
            node.profile
                .as_ref()
                .is_some_and(|profile| profile.customer_id == customer_id)
        })
        .count()
}

fn live_on(
    test_store: &TestStore,
    host: &str,
    target: &str,
    instance: u32,
) -> Option<OperationAttempt> {
    read_store(&test_store.store)
        .unwrap()
        .operation_attempt_map()
        .live_attempt(host, target, Some(instance))
        .unwrap()
}

/// Requests another customer's deletion, which nothing blocks once no
/// result of customer 7 is `InProgress`.
async fn another_customer_is_accepted(test_store: &TestStore) {
    let policy = put_policy(&read_store(&test_store.store).unwrap(), "other", 9, "x");
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    assert_eq!(
        request_with(test_store, 9, &agent, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .time_series_generation_policy_map()
            .get_by_id(policy)
            .unwrap()
            .is_none()
    );
}

/// Requests customer 7's deletion of a Sensor on `a.example`, whose
/// removal `deployer` answers, and returns the job once the supervisor
/// is done.
async fn delete_sensor_with(
    test_store: &TestStore,
    deployer: RecordingDeployer,
) -> (CustomerDataDeletionJob, Arc<RecordingDeployer>) {
    put_customer_node(test_store, 7, A, vec![numbered_agent(AgentKind::Sensor, 1)]);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(deployer);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    (job(&test_store.store, 7), deployer)
}

/// The stop of a row whose removal succeeded and that stayed recorded.
const ROW_LEFT_RECORDED: &str = "removing piglet 1 on a.example: the removal succeeded but \
         the row is still recorded after 1 hour; REview logged why it cannot drop the row";

/// Requests customer 7's deletion of a Sensor on `a.example`, whose
/// removal succeeds but leaves the row, and returns once `remove` is
/// called.
async fn delete_sensor_leaving_its_row(
    test_store: &TestStore,
) -> (
    Arc<RecordingDeployer>,
    Arc<RecordingAgentManager>,
    Arc<CustomerDataDeletionTaskManager>,
) {
    put_customer_node(test_store, 7, A, vec![numbered_agent(AgentKind::Sensor, 1)]);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(
        RecordingDeployer::new(&test_store.store)
            .answer(remove_call(A, "piglet", 1), [RemoveAnswer::SucceedKeepRow]),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(test_store, 7, &agent, &deployer, &manager).await;
    deployer.remove_started.notified().await;
    (deployer, agent, manager)
}

/// Adds `agent` to the node on `host`, as an install that succeeded does.
fn push_agent(store: &RwLock<Store>, host: &str, agent: Agent) {
    let store = read_store(store).unwrap();
    let node = store
        .node_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == host)
        .unwrap_or_else(|| panic!("no node on {host}"));
    let old = review_database::NodeUpdate::from(node.clone());
    let mut new = review_database::NodeUpdate::from(node.clone());
    new.agents.push(agent);
    store.node_map().update(node.id, &old, &new).unwrap();
}

/// Stores customer 7's job as stage 2 left it before a restart: its
/// Sensor reported, and each host's uninstall unfinished.
fn put_job_in_stage_2(test_store: &TestStore) {
    let plan = collect_initial_plan(&test_store.store, 7).unwrap().unwrap();
    let mut stored = initial_job(&plan, CLOCK_START);
    for result in &mut stored.service_results {
        if result.service == CustomerDataDeletionService::Sensor {
            result.status = CustomerDataDeletionStatus::Succeeded;
            result.completed_at = Some(CLOCK_START);
        }
    }
    read_store(&test_store.store)
        .unwrap()
        .customer_data_deletion_map()
        .put(&stored)
        .unwrap();
}

/// Stores a job of customer 7 whose Sensor result on `a.example` was
/// requested two hours before the mocked clock starts.
fn put_job_with_old_sensor_request(test_store: &TestStore, review: CustomerDataDeletionStatus) {
    let requested_at = CLOCK_START - 2 * REPORT_DEADLINE_NANOS;
    let mut sensor = pending_result(CustomerDataDeletionService::Sensor, &[A]);
    sensor.requested_at = requested_at;
    let mut review = CustomerDataDeletionServiceResult {
        status: review,
        ..pending_result(CustomerDataDeletionService::Review, &[A])
    };
    let mut module_removal = pending_result(CustomerDataDeletionService::ModuleRemoval, &[A]);
    if review.status == CustomerDataDeletionStatus::Failed {
        review.completed_at = Some(requested_at);
        review.error = Some("old failure".to_string());
        module_removal.status = CustomerDataDeletionStatus::Failed;
        module_removal.completed_at = Some(requested_at);
        module_removal.error = Some("old failure".to_string());
    }
    put_job(&test_store.store, 7, vec![review, sensor, module_removal]);
}

const A_DATA_STORE: &str = "001.giganto.a.example";

/// Answers as `RecordingDeployer` does, except that `give_up_removal`
/// keeps the trait's default.
struct WithoutGiveUp(Arc<RecordingDeployer>);

#[async_trait]
impl PackageDeployer for WithoutGiveUp {
    async fn apply_managed_config(
        &self,
        _host: &str,
        _target: &str,
        _instance: u32,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
        _secrets_only: bool,
        _request_key: &str,
    ) -> Result<crate::backend::ManagedConfigApplyOutcome, DeployError> {
        unimplemented!("managed config is not used by this stub")
    }

    async fn install(
        &self,
        host: &str,
        target: &str,
        selector: review_database::BuildSelector,
        on_failure: review_protocol::types::node::FailurePolicy,
        bind_addrs: Option<Vec<crate::backend::BindAddrInput>>,
        config_template: Option<String>,
        request_key: &str,
        run_as_root: bool,
        secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(crate::backend::DeployOutcome, crate::backend::OperationId), DeployError> {
        self.0
            .install(
                host,
                target,
                selector,
                on_failure,
                bind_addrs,
                config_template,
                request_key,
                run_as_root,
                secrets,
            )
            .await
    }

    async fn update(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
        selector: review_database::BuildSelector,
        on_failure: review_protocol::types::node::FailurePolicy,
        secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(crate::backend::DeployOutcome, crate::backend::OperationId), DeployError> {
        self.0
            .update(host, target, instance, selector, on_failure, secrets)
            .await
    }

    async fn reapply(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
        profile: String,
    ) -> Result<(crate::backend::DeployOutcome, crate::backend::OperationId), DeployError> {
        self.0.reapply(host, target, instance, profile).await
    }

    async fn remove(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<crate::backend::OperationId, DeployError> {
        self.0.remove(host, target, instance).await
    }

    async fn recommend_bind_addrs(
        &self,
        host: &str,
        target: &str,
    ) -> Result<Vec<review_database::ListenerBinding>, DeployError> {
        self.0.recommend_bind_addrs(host, target).await
    }

    async fn update_target(
        &self,
        target: &str,
        installed: Option<&crate::backend::BuildId>,
    ) -> anyhow::Result<Option<crate::backend::BuildId>> {
        self.0.update_target(target, installed).await
    }

    async fn servable_builds(
        &self,
        target: &str,
    ) -> anyhow::Result<Vec<crate::backend::ServableBuild>> {
        self.0.servable_builds(target).await
    }

    async fn config_templates(
        &self,
        target: &str,
    ) -> anyhow::Result<crate::backend::ConfigTemplateCatalog> {
        self.0.config_templates(target).await
    }

    async fn is_build_withdrawn(
        &self,
        target: &str,
        build: &crate::backend::BuildId,
    ) -> anyhow::Result<bool> {
        self.0.is_build_withdrawn(target, build).await
    }

    async fn package_status(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> anyhow::Result<review_protocol::types::node::PackageState> {
        self.0.package_status(host, target, instance).await
    }

    async fn read_version(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> anyhow::Result<Option<crate::backend::BuildId>> {
        self.0.read_version(host, target, instance).await
    }

    async fn register(
        &self,
        service_name: &str,
        host: &str,
        instance: Option<u32>,
        mode: review_protocol::types::node::DeliveryMode,
    ) -> anyhow::Result<review_protocol::types::node::BootstrapMaterial> {
        self.0.register(service_name, host, instance, mode).await
    }

    async fn deregister(
        &self,
        service_name: &str,
        host: &str,
        instance: Option<u32>,
    ) -> anyhow::Result<()> {
        self.0.deregister(service_name, host, instance).await
    }
}

/// Stores customer 7's nodes for a give-up: a Sensor and a Data Store
/// nothing else uses on `a.example`, and a Time Series Generator on
/// `c.example`.
fn put_give_up_fixture(test_store: &TestStore) {
    put_customer_data_store(
        test_store,
        7,
        A,
        1,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_customer_node(
        test_store,
        7,
        C,
        vec![numbered_agent(AgentKind::TimeSeriesGenerator, 1)],
    );
}

/// Requests customer 7's deletion of the give-up fixture, which stops in
/// stage 2 when the removal of the Sensor on `a.example` fails, and
/// returns the deployer.
async fn stop_in_stage_2_on_a(test_store: &TestStore) -> Arc<RecordingDeployer> {
    put_give_up_fixture(test_store);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(
        RecordingDeployer::new(&test_store.store)
            .answer(remove_call(A, "piglet", 1), [RemoveAnswer::Other]),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        "removing piglet 1 on a.example failed: the apply was aborted"
    );
    assert!(!in_progress(&stopped));
    deployer
}

/// Requests a retry of customer 7's deletion that gives up `hosts` and
/// `data_stores`.
async fn give_up_with(
    test_store: &TestStore,
    hosts: &[&str],
    data_stores: &[&str],
    agent: &Arc<RecordingAgentManager>,
    deployer: SharedPackageDeployer,
    manager: &Arc<CustomerDataDeletionTaskManager>,
) -> anyhow::Result<CustomerDataDeletionRequestStatus> {
    let shared: SharedAgentManager = agent.clone();
    let names = |names: &[&str]| names.iter().map(ToString::to_string).collect();
    request_deletion(
        7,
        &test_store.store,
        &shared,
        &endpoints(),
        &deployer,
        manager,
        GiveUp::new(names(hosts), names(data_stores)),
        None,
    )
    .await
}

fn removes_on(deployer: &RecordingDeployer, host: &str) -> usize {
    deployer
        .removes()
        .iter()
        .filter(|(on, _, _)| on == host)
        .count()
}

fn all_succeeded(job: &CustomerDataDeletionJob) -> bool {
    job.service_results
        .iter()
        .all(|result| result.status == CustomerDataDeletionStatus::Succeeded)
}

/// Asks the schema to give up `arguments` of customer 7's deletion, and
/// returns the refusal's code and message.
async fn give_up_refusal(
    schema: &Schema<TestQuery, CustomerDataDeletionMutation, EmptySubscription>,
    arguments: &str,
) -> (String, String) {
    let response = schema
        .execute(admin_request(&format!(
            r#"mutation {{ deleteCustomerData(customerId: "7", {arguments}) }}"#
        )))
        .await;
    refusal(&response)
}

/// The install every Clumit Endpoint customer of these tests belongs to.
const ENDPOINT_INSTALL: &str = "install-1";

/// Registers the install, and rotates its recovery key once so that it
/// holds a recovery-key document.
fn put_endpoint_install(store: &Store) {
    store
        .senta_endpoint_install_map()
        .register(ENDPOINT_INSTALL, "{\"k\":1}", 1)
        .unwrap();
    store
        .rotate_senta_endpoint_recovery_key(
            &review_database::SentaEndpointRecoveryKeyDocument {
                install_id: ENDPOINT_INSTALL.to_string(),
                recovery_key_version: 2,
                jws: "r.k.d".to_string(),
            },
            "{\"k\":2}",
            &[],
        )
        .unwrap();
}

/// Returns the install's rows: its own and its recovery-key documents.
fn endpoint_install_rows(store: &Store) -> (bool, usize) {
    (
        store
            .senta_endpoint_install_map()
            .get(ENDPOINT_INSTALL)
            .unwrap()
            .is_some(),
        store
            .senta_endpoint_recovery_key_document_map()
            .of_install(ENDPOINT_INSTALL)
            .unwrap()
            .len(),
    )
}

fn endpoint_spki_hash(endpoint_id: Uuid) -> [u8; 32] {
    let mut hash = [0xff_u8; 32];
    for (byte, value) in hash.iter_mut().zip(endpoint_id.as_bytes()) {
        *byte = *value;
    }
    hash
}

fn endpoint_node(host: &str, instance: u32) -> review_database::SentaEndpointGigantoNode {
    review_database::SentaEndpointGigantoNode {
        host: host.to_string(),
        instance,
    }
}

fn pending_attempt(
    customer_id: u32,
    spki_hash: [u8; 32],
    attempt_id: Uuid,
) -> review_database::SentaEndpointEnrollmentAttempt {
    review_database::SentaEndpointEnrollmentAttempt {
        spki_hash,
        attempt_id,
        customer_id,
        request: vec![1],
        source_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        received_at: 1,
        result: review_database::SentaEndpointEnrollmentResult::Pending {
            reason: "awaiting_approval".to_string(),
        },
    }
}

/// Registers customer `customer_id` for Clumit Endpoint, with a keyset
/// document, a current document naming an address root and a pending
/// enrollment attempt, and enrolls `endpoint_ids`, each with a command
/// and the rows [`put_endpoint_observations`] writes on `node`.
// The fixture populates every endpoint table before a deletion job exists.
#[allow(clippy::too_many_lines)]
fn put_endpoint_customer(
    store: &Store,
    customer_id: u32,
    endpoint_ids: &[Uuid],
    node: &review_database::SentaEndpointGigantoNode,
) {
    let customer_endpoint_id = Uuid::from_u128(u128::from(customer_id) << 64);
    let recovery_key_version = store
        .senta_endpoint_install_map()
        .get(ENDPOINT_INSTALL)
        .unwrap()
        .unwrap()
        .current_recovery_key_version;
    store
        .register_senta_endpoint_customer(
            &review_database::SentaEndpointCustomer {
                customer_id,
                trust_state: vec![1],
                customer_endpoint_id,
                customer_key_name: "customer-key".to_string(),
                install_id: ENDPOINT_INSTALL.to_string(),
                last_keyset: review_database::SentaEndpointKeysetVersion::default(),
                recovery_key_version,
            },
            &review_database::SentaEndpointKeysetDocument {
                customer_id,
                recovery_epoch: 0,
                keyset_version: 1,
                signing_kid: "kid".to_string(),
                jws: "k.s.d".to_string(),
            },
        )
        .unwrap();
    store
        .write_senta_endpoint_current_document(
            &review_database::SentaEndpointCurrentDocument {
                customer_id,
                typ: "address".to_string(),
                target: "all".to_string(),
                recovery_epoch: 0,
                version: 1,
                jws: "a.d.d".to_string(),
                put_at: 1,
            },
            &[[7_u8; 32]],
        )
        .unwrap();
    let attempts = store.senta_endpoint_enrollment_attempt_map();
    attempts
        .insert(&pending_attempt(
            customer_id,
            [0xaa_u8; 32],
            Uuid::from_u128(customer_endpoint_id.as_u128() | 1),
        ))
        .unwrap();
    for &endpoint_id in endpoint_ids {
        let spki_hash = endpoint_spki_hash(endpoint_id);
        let attempt_id = Uuid::from_u128(!endpoint_id.as_u128());
        attempts
            .insert(&pending_attempt(customer_id, spki_hash, attempt_id))
            .unwrap();
        store
            .approve_senta_endpoint_enrollment(
                &spki_hash,
                attempt_id,
                "e.r.j",
                &review_database::SentaEndpoint {
                    endpoint_id,
                    customer_id,
                    customer_endpoint_id,
                    spki_hash,
                    standing: "active".to_string(),
                    host_name: "pc.example".to_string(),
                    os: "linux".to_string(),
                    senta_version: "1.0.0".to_string(),
                    bundle: "bundle".to_string(),
                    enrolled_at: 1,
                    last_connected_at: 1,
                    connected: true,
                },
                false,
            )
            .unwrap();
        store
            .insert_senta_endpoint_command(
                customer_id,
                &review_database::SentaEndpointCommand {
                    command_id: Uuid::from_u128(endpoint_id.as_u128() ^ (0xc0 << 96)),
                    endpoint_id,
                    sequence: 1,
                    jws: "c.m.d".to_string(),
                    expires_at: 1,
                    state: review_database::SentaEndpointCommandState::Pending,
                    result: None,
                },
            )
            .unwrap();
        store
            .insert_senta_endpoint_shell_close_statement(
                &review_database::SentaEndpointShellCloseStatement {
                    customer_id,
                    endpoint_id,
                    command_id: Uuid::from_u128(endpoint_id.as_u128() ^ (0xc0 << 96)),
                    session_id: Uuid::nil(),
                    reason: "done".to_string(),
                    statement: "close.statement.jws".to_string(),
                    received_at: 1,
                    expires_at: 1,
                },
            )
            .unwrap();
        put_endpoint_observations(store, endpoint_id, node);
    }
    put_endpoint_pack(store, customer_id);
}

/// Stores an endpoint rule pack of customer `customer_id` and a signed-pack
/// marker naming it.
fn put_endpoint_pack(store: &Store, customer_id: u32) {
    let bytes = format!("pack of {customer_id}").into_bytes();
    let pack_sha256: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes)
        .as_ref()
        .try_into()
        .unwrap();
    store
        .write_endpoint_pack(
            customer_id,
            pack_sha256,
            &bytes,
            1,
            &[],
            jiff::Timestamp::UNIX_EPOCH,
        )
        .unwrap();
    assert!(
        store
            .write_endpoint_pack_marker(
                customer_id,
                "all",
                &review_database::EndpointPackMarker {
                    recovery_epoch: 0,
                    version: 1,
                    pack_sha256: Some(pack_sha256),
                },
            )
            .unwrap()
    );
}

/// Returns how many endpoint rule packs and signed-pack markers customer
/// `customer_id` has.
fn endpoint_pack_rows(store: &Store, customer_id: u32) -> usize {
    store.endpoint_packs(customer_id).unwrap().len()
        + store.endpoint_pack_markers(customer_id).unwrap().len()
}

/// Writes an unenroll request, a document result, a status report, an
/// event, a Giganto loss and a Giganto last-received row of `endpoint_id`
/// on `node`.
fn put_endpoint_observations(
    store: &Store,
    endpoint_id: Uuid,
    node: &review_database::SentaEndpointGigantoNode,
) {
    store
        .senta_endpoint_unenroll_request_map()
        .put(&review_database::SentaEndpointUnenrollRequest {
            endpoint_id,
            received_at: 1,
        })
        .unwrap();
    store
        .senta_endpoint_document_result_map()
        .put(&review_database::SentaEndpointDocumentResult {
            key: review_database::SentaEndpointDocumentResultKey {
                endpoint_id,
                typ: "address".to_string(),
                target: "all".to_string(),
            },
            version: Some(1),
            result: "applied".to_string(),
            at: 1,
        })
        .unwrap();
    store
        .senta_endpoint_status_report_map()
        .put(&review_database::SentaEndpointStatusReport {
            endpoint_id,
            report: "{}".to_string(),
            received_at: 1,
            address_document_slot: None,
        })
        .unwrap();
    store
        .senta_endpoint_event_map()
        .insert(&review_database::SentaEndpointEvent {
            key: review_database::SentaEndpointEventKey {
                endpoint_id,
                at: 1,
                source: review_database::SentaEndpointEventSource::Node(node.clone()),
                sequence: 1,
            },
            spki_hash: endpoint_spki_hash(endpoint_id),
            addresses: vec!["10.0.0.1".to_string()],
            replacement_count: 1,
            fetched_at: Some(2),
        })
        .unwrap();
    store
        .senta_endpoint_giganto_loss_map()
        .insert(&review_database::SentaEndpointGigantoLoss {
            key: review_database::SentaEndpointGigantoLossKey {
                endpoint_id,
                received_at: 1,
                node: node.clone(),
                stream_id: Uuid::from_u128(5),
                range_from: 1,
                range_to: 2,
                reason_code: "dropped".to_string(),
            },
            reason_detail: "dropped".to_string(),
            fetched_at: 2,
        })
        .unwrap();
    put_last_received(store, endpoint_id, node);
}

/// Writes the Giganto last-received row of `endpoint_id` on `node`.
fn put_last_received(
    store: &Store,
    endpoint_id: Uuid,
    node: &review_database::SentaEndpointGigantoNode,
) {
    store
        .senta_endpoint_giganto_last_received_map()
        .put(&review_database::SentaEndpointGigantoLastReceived {
            key: review_database::SentaEndpointGigantoLastReceivedKey {
                endpoint_id,
                node: node.clone(),
            },
            last_received_at: 1,
            fetched_at: 2,
        })
        .unwrap();
}

/// Stores the active list with an entry for each of `endpoint_ids`.
fn put_active_list(store: &Store, endpoint_ids: &[Uuid]) {
    store
        .senta_endpoint_active_list_map()
        .put(&review_database::SentaEndpointActiveList {
            version: 1,
            entries: endpoint_ids
                .iter()
                .map(
                    |&endpoint_id| review_database::SentaEndpointActiveListEntry {
                        endpoint_id,
                        spki_hash: endpoint_spki_hash(endpoint_id),
                        customer_endpoint_id: Uuid::nil(),
                        state: "suspended:operator".to_string(),
                    },
                )
                .collect(),
        })
        .unwrap();
}

/// Returns how many rows each Clumit Endpoint table holds of customer
/// `customer_id` and its endpoints `endpoint_ids`.
// One count per table, which reads best as one list.
#[allow(clippy::too_many_lines)]
fn endpoint_rows(
    store: &Store,
    customer_id: u32,
    endpoint_ids: &[Uuid],
) -> BTreeMap<&'static str, usize> {
    let per_endpoint = |count: &dyn Fn(Uuid) -> usize| -> usize {
        endpoint_ids
            .iter()
            .map(|&endpoint_id| count(endpoint_id))
            .sum()
    };
    BTreeMap::from([
        (
            "endpoint",
            per_endpoint(&|id| usize::from(store.senta_endpoint_map().get(id).unwrap().is_some())),
        ),
        (
            "unenroll request",
            per_endpoint(&|id| {
                usize::from(
                    store
                        .senta_endpoint_unenroll_request_map()
                        .get(id)
                        .unwrap()
                        .is_some(),
                )
            }),
        ),
        (
            "document result",
            per_endpoint(&|id| {
                store
                    .senta_endpoint_document_result_map()
                    .iter_endpoint(id)
                    .count()
            }),
        ),
        (
            "command",
            per_endpoint(&|id| {
                store
                    .senta_endpoint_command_map()
                    .of_endpoint(id)
                    .unwrap()
                    .len()
            }),
        ),
        (
            "shell close statement",
            per_endpoint(&|id| {
                store
                    .senta_endpoint_shell_close_statement_map()
                    .of_endpoint(customer_id, id)
                    .unwrap()
                    .len()
            }),
        ),
        (
            "status report",
            per_endpoint(&|id| {
                usize::from(
                    store
                        .senta_endpoint_status_report_map()
                        .get(id)
                        .unwrap()
                        .is_some(),
                )
            }),
        ),
        (
            "event",
            per_endpoint(&|id| store.senta_endpoint_event_map().iter_endpoint(id).count()),
        ),
        (
            "Giganto loss",
            per_endpoint(&|id| {
                store
                    .senta_endpoint_giganto_loss_map()
                    .iter_endpoint(id)
                    .count()
            }),
        ),
        (
            "Giganto last received",
            per_endpoint(&|id| {
                store
                    .senta_endpoint_giganto_last_received_map()
                    .iter_endpoint(id)
                    .count()
            }),
        ),
        (
            "enrollment attempt",
            store
                .senta_endpoint_enrollment_attempt_map()
                .of_customer(customer_id)
                .unwrap()
                .len(),
        ),
        (
            "keyset document",
            store
                .senta_endpoint_keyset_document_map()
                .of_customer(customer_id)
                .unwrap()
                .len(),
        ),
        (
            "current document",
            store
                .senta_endpoint_current_document_map()
                .of_customer(customer_id)
                .unwrap()
                .len(),
        ),
        (
            "address root",
            store
                .senta_endpoint_address_root_map()
                .of_customer(customer_id)
                .unwrap()
                .len(),
        ),
        (
            "customer",
            usize::from(
                store
                    .senta_endpoint_customer_map()
                    .get(customer_id)
                    .unwrap()
                    .is_some(),
            ),
        ),
        (
            "rule pack",
            store.endpoint_packs(customer_id).unwrap().len(),
        ),
        (
            "signed-pack marker",
            store.endpoint_pack_markers(customer_id).unwrap().len(),
        ),
    ])
}

/// Returns what [`endpoint_rows`] counts for a customer
/// [`put_endpoint_customer`] wrote with `endpoints` endpoints.
fn all_endpoint_rows(endpoints: usize) -> BTreeMap<&'static str, usize> {
    BTreeMap::from([
        ("endpoint", endpoints),
        ("unenroll request", endpoints),
        ("document result", endpoints),
        ("command", endpoints),
        ("shell close statement", endpoints),
        ("status report", endpoints),
        ("event", endpoints),
        ("Giganto loss", endpoints),
        ("Giganto last received", endpoints),
        ("enrollment attempt", endpoints + 1),
        ("keyset document", 1),
        ("current document", 1),
        ("address root", 1),
        ("customer", 1),
        ("rule pack", 1),
        ("signed-pack marker", 1),
    ])
}

fn no_endpoint_rows() -> BTreeMap<&'static str, usize> {
    all_endpoint_rows(0)
        .into_keys()
        .map(|table| (table, 0))
        .collect()
}

/// Requests, through `deleteCustomerData`, the deletion of `customer_id`,
/// giving up `abandon_data_stores`, with `agent` and `endpoints`.
async fn request_through_graphql(
    test_store: &TestStore,
    manager: &Arc<CustomerDataDeletionTaskManager>,
    agent: SharedAgentManager,
    endpoints: SharedEndpointManager,
    customer_id: u32,
    abandon_data_stores: &[&str],
) -> async_graphql::Response {
    let abandon: Vec<String> = abandon_data_stores
        .iter()
        .map(|name| format!("{name:?}"))
        .collect();
    Schema::build(TestQuery, CustomerDataDeletionMutation, EmptySubscription)
            .data(Arc::clone(&test_store.store))
            .data(agent)
            .data(endpoints)
            .data(deployer(test_store))
            .data(Arc::clone(manager))
            .finish()
            .execute(admin_request(&format!(
                r#"mutation {{ deleteCustomerData(customerId: "{customer_id}", abandonDataStores: [{}]) }}"#,
                abandon.join(", ")
            )))
            .await
}

fn accepted(response: &async_graphql::Response) {
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
}

/// Requests the deletion of customer 7, giving up what `give_up` names,
/// through `agent` and `notified`, and waits for the supervisor.
async fn delete_endpoint_customer(
    test_store: &TestStore,
    agent: &Arc<RecordingAgentManager>,
    notified: &Arc<RecordingEndpointManager>,
    give_up: GiveUp,
) -> CustomerDataDeletionRequestStatus {
    let shared: SharedAgentManager = agent.clone();
    let shared_endpoints: SharedEndpointManager = notified.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let status = request_deletion(
        7,
        &test_store.store,
        &shared,
        &shared_endpoints,
        &deployer(test_store),
        &manager,
        give_up,
        None,
    )
    .await
    .unwrap();
    finish_supervisor(&manager).await;
    status
}

/// An endpoint of customer 7 the job lists and that has a row.
const LISTED_WITH_ROW: Uuid = Uuid::from_u128(0x71);
/// An endpoint of customer 7 the job lists and whose row is gone.
const LISTED_ONLY: Uuid = Uuid::from_u128(0x72);
/// An endpoint of customer 7 with a row the job does not list.
const ROW_ONLY: Uuid = Uuid::from_u128(0x73);
/// An endpoint of customer 8.
const OTHER_ENDPOINT: Uuid = Uuid::from_u128(0x81);
const OWN_ENDPOINTS: [Uuid; 3] = [LISTED_WITH_ROW, LISTED_ONLY, ROW_ONLY];
const OWN_NODE_SENSORS: [&str; 2] = ["piglet.one.example", "reproduce.one.example"];
const OTHER_NODE_SENSOR: &str = "piglet.other.example";
/// The sensor of a node of customer 7 that was removed before the deletion.
const REMOVED_NODE_SENSOR: &str = "piglet.removed.example";

/// Stores customer 7 with the endpoints [`OWN_ENDPOINTS`] name, its
/// Review stage job and, with `with_node`, a node on `one.example`, and
/// customer 8 with [`OTHER_ENDPOINT`] and a node on `other.example`, each
/// with a detection event of every sensor and endpoint and one without a
/// sensor. Customer 7 also has one of [`REMOVED_NODE_SENSOR`], and customer 8
/// one of a sensor whose name customer 7 uses now. Returns the hosts the job
/// records.
fn put_endpoint_detection_customers(test_store: &TestStore, with_node: bool) -> Vec<String> {
    let hosts: &[&str] = if with_node { &["one.example"] } else { &[] };
    if with_node {
        put_customer_node(test_store, 7, "one.example", Vec::new());
    }
    put_customer_node(test_store, 8, "other.example", Vec::new());
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        let node = endpoint_node("ds.example", 1);
        put_endpoint_customer(&store, 7, &[LISTED_WITH_ROW, ROW_ONLY], &node);
        put_endpoint_customer(&store, 8, &[OTHER_ENDPOINT], &node);
        let mut job = CustomerDataDeletionJob::new(
            7,
            vec![pending_result(CustomerDataDeletionService::Review, hosts)],
        );
        job.endpoint_ids = vec![LISTED_WITH_ROW, LISTED_ONLY];
        store.customer_data_deletion_map().put(&job).unwrap();
    }
    let mut events: Vec<(u32, Option<String>)> = OWN_ENDPOINTS
        .iter()
        .map(|endpoint_id| (7, Some(endpoint_id.to_string())))
        .chain([(7, None), (7, Some(REMOVED_NODE_SENSOR.to_string()))])
        .chain(events_kept())
        .collect();
    if with_node {
        events.extend(OWN_NODE_SENSORS.map(|sensor| (7, Some(sensor.to_string()))));
    }
    for (second, (customer_id, sensor)) in (100..).zip(&events) {
        put_detection_event(test_store, *customer_id, sensor.as_deref(), second);
    }
    hosts.iter().map(ToString::to_string).collect()
}

/// Returns the customer and the sensor of each stored detection event,
/// sorted.
fn detection_events(store: &RwLock<Store>) -> Vec<(u32, Option<String>)> {
    let mut events: Vec<_> = read_store(store)
        .unwrap()
        .events()
        .iter_forward()
        .map(|entry| {
            let (_, event) = entry.unwrap();
            (event.stamp().customer_id, event.event().sensor.clone())
        })
        .collect();
    events.sort_unstable();
    events
}

/// Returns the number of stored detection events of `customer_id`.
fn events_of(test_store: &TestStore, customer_id: u32) -> usize {
    detection_events(&test_store.store)
        .iter()
        .filter(|(customer, _)| *customer == customer_id)
        .count()
}

/// Returns the detection events left after customer 7 is deleted, all of
/// customer 8, as [`detection_events`] does.
fn events_kept() -> Vec<(u32, Option<String>)> {
    let [reused, _] = OWN_NODE_SENSORS;
    let mut kept = vec![
        (8, None),
        (8, Some(OTHER_ENDPOINT.to_string())),
        (8, Some(OTHER_NODE_SENSOR.to_string())),
        (8, Some(reused.to_string())),
    ];
    kept.sort_unstable();
    kept
}

/// Runs customer 7's Review stage over the job's `hosts`, and returns
/// the Review result's status.
async fn run_customer_7_review_stage(
    test_store: &TestStore,
    hosts: &[String],
) -> CustomerDataDeletionStatus {
    let targets = restore_review_targets(&test_store.store, 7, hosts).unwrap();
    run_review_worker_and_persist(
        Arc::clone(&test_store.store),
        Arc::default(),
        Arc::default(),
        agents(),
        Arc::new(RecordingEndpointManager::with_store(&test_store.store)),
        7,
        targets,
    )
    .await;
    review_of(&job(&test_store.store, 7)).status
}

/// What customer data deletion leaves in the store: the detection events, the
/// endpoint rows of each customer, the node names and the job's Review status
/// and error.
type EndpointDeletionState = (
    Vec<(u32, Option<String>)>,
    BTreeMap<&'static str, usize>,
    BTreeMap<&'static str, usize>,
    Vec<String>,
    CustomerDataDeletionStatus,
    Option<String>,
);

fn endpoint_deletion_state(test_store: &TestStore) -> EndpointDeletionState {
    let store = read_store(&test_store.store).unwrap();
    let mut nodes: Vec<String> = store
        .node_map()
        .iter(Direction::Forward, None)
        .map(|node| node.unwrap().name)
        .collect();
    nodes.sort_unstable();
    let review = review_of(&store.customer_data_deletion_map().get(7).unwrap().unwrap()).clone();
    (
        detection_events(&test_store.store),
        endpoint_rows(&store, 7, &OWN_ENDPOINTS),
        endpoint_rows(&store, 8, &[OTHER_ENDPOINT]),
        nodes,
        review.status,
        review.error,
    )
}

/// Seeds IP history including an endpoint absent from both the job and
/// the endpoint table, and other-customer rows sharing endpoint ids.
fn put_ip_history(test_store: &TestStore) {
    const HISTORY_ONLY: Uuid = Uuid::from_u128(0x74);
    let store = read_store(&test_store.store).unwrap();
    let history = store.senta_endpoint_ip_history_map();
    let addresses = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    for (customer, endpoints) in [
        (
            7,
            vec![LISTED_WITH_ROW, LISTED_ONLY, ROW_ONLY, HISTORY_ONLY],
        ),
        (8, vec![OTHER_ENDPOINT, LISTED_WITH_ROW, HISTORY_ONLY]),
    ] {
        for endpoint in endpoints {
            for seen_at in [0, 1, 1_000_000_000_000] {
                history
                    .record(customer, endpoint, &addresses, seen_at)
                    .unwrap();
            }
        }
    }
    assert!(
        store
            .senta_endpoint_map()
            .get(HISTORY_ONLY)
            .unwrap()
            .is_none()
    );
    assert!(
        !store
            .customer_data_deletion_map()
            .get(7)
            .unwrap()
            .unwrap()
            .endpoint_ids
            .contains(&HISTORY_ONLY)
    );
    assert_eq!(ip_history(&store, 7).len(), 16);
    assert_eq!(ip_history(&store, 8).len(), 12);
}

fn ip_history(store: &Store, customer_id: u32) -> Vec<SentaEndpointIpHistory> {
    store
        .senta_endpoint_ip_history_map()
        .iter()
        .map(Result::unwrap)
        .filter(|row| row.customer_id == customer_id)
        .collect()
}

mod customer_numbers;
mod data_store;
mod health;
mod marked_sensors;
mod module_removal;
mod packet_holds;
mod planning;
mod recovery;
mod review;
mod sensor_periods;
mod workflow;

/// Returns a Siro or `flared` row the Central Manager installed as
/// `instance`, or registered by hand without one.
fn shared_service(kind: ExternalServiceKind, instance: Option<u32>) -> ExternalService {
    let package_id = kind.package_id().unwrap();
    ExternalService {
        node_id: u32::MAX,
        key: format!("{:03}.{package_id}", instance.unwrap_or_default()),
        kind,
        status: ExternalServiceStatus::Enabled,
        draft: Some("a = 1\n".to_string().try_into().unwrap()),
        installed_version: instance.map(|_| "1.0.0".to_string()),
        installed_commit: instance.map(|_| "abcdef".to_string()),
        lifecycle: if instance.is_some() {
            review_database::Lifecycle::Running
        } else {
            review_database::Lifecycle::NotInstalled
        },
        bound_addrs: Vec::new(),
        instance,
        applied_config_digest: None,
        applied_listen_port: instance.map(|_| 38380),
    }
}

/// Stores a node of `customer_id` on `hostname` running `agents` and
/// `external_services`.
fn put_customer_node_with(
    test_store: &TestStore,
    customer_id: u32,
    hostname: &str,
    agents: Vec<Agent>,
    external_services: Vec<ExternalService>,
) -> u32 {
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .put(&Node {
            host_address: None,
            id: 0,
            name: hostname.to_string(),
            name_draft: None,
            profile: Some(NodeProfile {
                customer_id,
                description: String::new(),
                hostname: hostname.to_string(),
            }),
            profile_draft: None,
            agents,
            external_services,
            creation_time: jiff::Timestamp::now(),
        })
        .unwrap()
}

#[test]
fn unreadable_collector_preserves_the_persisted_stop_reason() {
    use crate::graphql::logging_test_support::CapturedEvents;
    if CapturedEvents::run_isolated(
        module_path!(),
        "unreadable_collector_preserves_the_persisted_stop_reason",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    drop(Store::new(dir.path(), backup.path(), None).unwrap());
    {
        let path = dir.path().join("states.db");
        let options = rocksdb::Options::default();
        let families = rocksdb::DB::list_cf(&options, &path).unwrap();
        let db = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_cf(
            &options, &path, families,
        )
        .unwrap();
        db.put_cf(
            db.cf_handle("system log collectors").unwrap(),
            b"broken.example",
            [0xff],
        )
        .unwrap();
    }
    let store = RwLock::new(Store::new(dir.path(), backup.path(), None).unwrap());
    put_job(
        &store,
        7,
        vec![pending_result(CustomerDataDeletionService::Review, &[])],
    );
    let cause = read_store(&store)
        .unwrap()
        .system_log_collector_map()
        .install_keys()
        .unwrap_err();
    let (events, _guard) = CapturedEvents::start();
    let error = live_module_attempts(&store, &["broken.example".into()]).unwrap_err();
    let expected = "reading the operation attempts: failed to decode system log collector of host \"broken.example\"";
    assert_eq!(error.to_string(), expected);
    persist_stop(&store, 7, &Stop::new(error.to_string()), &[]).unwrap();
    assert_eq!(
        job(&store, 7)
            .service_results
            .first()
            .unwrap()
            .error
            .as_deref(),
        Some(format!("stopped before this part: {expected}").as_str())
    );
    assert_eq!(
        events.errors(),
        [format!(
            "cannot read the operator install attempts: {cause:#}"
        )]
    );
}
