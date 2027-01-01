//! Customer data deletion results, orchestration, and startup recovery.
//!
//! A deletion runs in stages:
//!
//! 1. The customer's Sensors and Semi-supervised Engines delete their files,
//!    and every one of their results is waited for until it is terminal.
//! 2. Every module the Central Manager installed on the customer's nodes,
//!    other than its Data Stores and the Siro and `flared` instances every
//!    customer shares, is uninstalled, so that nothing sends the customer's
//!    data any more.
//! 3. The Data Store step asks every listed Data Store to delete the
//!    customer's sensor records by the ownership periods captured in the job,
//!    its log collector records by host name, its time series generation
//!    policies' periodic time series and its endpoints' data. Each Data Store
//!    receives every sensor period, including those of nodes already removed.
//! 4. The Data Stores on the customer's nodes are uninstalled.
//! 5. The Review stage deletes what the Central Manager keeps, its device
//!    identification data, traffic filter rules, customer networks and then
//!    their recorded change times, network lists, channels, nodes, detection
//!    scenario lists and every scenario status stored for the customer, engine
//!    truncation sums and exclusion reports, detection events, sensor customer
//!    history, configuration history, Unsupervised Engine records, Clumit
//!    Endpoint rows, time series generation policies and packet holds. It
//!    then tells the agent manager which sensors' packet holds changed, and
//!    `REview` that the customer's endpoint data is deleted.
//!
//! Scenario lists and statuses are deleted after nodes, so no late engine
//! report leaves a row. The installation-wide manual indicator list stays.
//!
//! Sensor periods include their start and exclude their end. Time before a
//! sensor was registered is deleted with its first customer's data. A session
//! open while a sensor changed customers is recorded at its end and belongs
//! to that time. Time belonging to no customer is deleted with none. Log
//! collectors go by host name. For a preserved marked node of the customer,
//! the collector uses the sensor's saved ownership periods; other deletion
//! targets use unbounded collector names.
//!
//! A new deletion treats a node with a marked sensor as another customer's
//! node, even after its sensor agent is removed. It preserves the node, all
//! its modules, traffic filter rules and files (including pre-move packets),
//! sends no file-deletion request to it and saves none of its hosts. Data
//! Stores delete sensor and log collector records only within the sensor's
//! saved periods before the move. Post-move records and sensor metrics stay,
//! and so does the mark. Host metrics still go by the
//! customer they were stored for. Shared Data Store and Siro/flared checks use the same
//! node boundary. A new deletion is refused before any write while such a
//! node has an applied or draft reference to the customer's models or
//! indicators, an active training run for it, or an assigned generation
//! policy of it; the refusal names the hosts as `MARKED_NODE_IN_USE`.
//!
//! An existing deletion whose saved Review hosts include a marked node keeps
//! its original targets, including that node and the sensor's later data.
//! Restarting or retrying never reinterprets those targets from the mark.
//!
//! Only the Review stage forgets the customer in the sensor history, after
//! the Data Stores have answered. All later attempts use the periods saved
//! in the job, even for a Data Store registered between attempts. An
//! unreachable Data Store fails within the existing time limits and stops
//! the deletion before Review; retrying it keeps the same periods.
//!
//! The detection events it deletes are those stored for the customer: the
//! stamp of each names the customer of the engine that sent it, recorded when
//! the event was received. So an event without a sensor is found too, as are
//! those of a sensor, a policy or an endpoint that is gone, and an event of
//! another customer that used the same sensor name before is not. It deletes
//! them right after the customer's nodes and before the endpoint rows: an
//! engine registered by hand keeps running, and `REview` stores its events
//! until its node is removed. `REview` stores a detection event about an
//! endpoint only through review-database's
//! `Store::put_endpoint_detection_event` and
//! `Store::put_endpoint_detection_event_unless_stored`, which refuse an event
//! of a customer with a deletion job in the same transaction conflict
//! boundary as the job's creation. An endpoint detection event stored before
//! the job was created is deleted here, and one stored after it is refused,
//! so none of the customer's is left once the deletion succeeds.
//!
//! A customer of which only detection events are left is deleted as well. The
//! store does not tell whose an event is that it cannot decode or whose
//! detection model it does not know, so a request that finds nothing else of
//! the customer fails while such an event is stored, and changes nothing.
//!
//! Each stage decides from the job and the store, so a deletion resumed after
//! a restart skips what is done. A deletion that stops leaves no result it
//! did not dispatch `InProgress`.
//!
//! A retry may give up hosts and Data Stores that are gone for good. Every
//! stage skips a given-up host: nothing is sent to it or to its Data Stores,
//! and its rows are given up, without reaching it, before stage 5. The work
//! given up is recorded `Succeeded` with an error text naming what is left.
//!
//! What a deletion leaves behind:
//!
//! - The post-move log collector records of a marked node preserved by a new
//!   deletion stay in the Data Stores. Its pre-move records are deleted using
//!   the sensor's saved periods, even though the collector remains a current
//!   source of the earlier customer.
//! - Log collector records under an earlier host name of a renamed node stay:
//!   collectors have no host-name history. This also applies to marked nodes;
//!   only their current marked name supplies bounded collector targets.
//! - A time series generation policy ID recycled before the store's policy IDs became
//!   unique names the periodic time series of every policy that held it;
//!   deleting the customer of the last holder deletes all of them.
//! - A log collector host name used earlier by another customer's node names
//!   that customer's older log records too; deleting by the name deletes them.
//! - A Data Store without an instance number, registered by hand, is not
//!   listed, so it is never asked, and the customer's data in it stays.
//! - The log collector records of a node removed before the deletion stay:
//!   its host name is no longer recorded. So do the device identification
//!   rows kept per sensor, such as its cursors, of a sensor on such a node
//!   that no site of the customer lists.
//! - A sensor that moved to another customer is sent its list of packet holds
//!   without those of the deleted one, but is not asked to release them. It
//!   keeps them until it was connected for 24 hours after that.
//! - A module registered by hand, with no instance number, is removed from the
//!   records only, and keeps running. Siro and `flared` are the exception,
//!   below.
//! - A Data Store uninstalled with the customer leaves its data directory on
//!   the host.
//! - A Siro or `flared` instance is never uninstalled. A new deletion is
//!   refused while one is on the customer's nodes, with or without an
//!   instance number; on a deletion created before, its node keeps it, and
//!   the Review stage refuses to delete that node.
//! - The modules on a given-up host keep running and writing until their
//!   current certificates expire, and are no longer renewed. The customer's
//!   data in a given-up Data Store stays in it.
//! - A Data Store given up with `abandonDataStores` or `abandonHosts` was not
//!   asked to block or delete the customer's endpoints, and their data in it
//!   stays. The removal of the endpoints from the active list and the expiry
//!   of their leases end that node's intake of them, so nothing new is
//!   written there.
#![allow(clippy::unused_async_trait_impl)]

mod customer_numbers;
mod data_store;
use data_store::{
    DataStoreStepOutcome, data_store_step, settle_sent_data_stores, wait_for_shutdown,
};

mod recovery;
pub use recovery::{RecoveredDeletions, recover_customer_data_deletion_on_startup};
mod review;
use review::run_review_worker_and_persist;

mod graphql;
pub use graphql::CustomerDataDeletionMutation;
pub(crate) use graphql::CustomerDataDeletionQuery;
mod module_removal;
mod planning;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use async_graphql::{
    Context, Enum, ErrorExtensions, ID, Object, Result as GraphqlResult, SimpleObject,
};
use futures::{
    future::join_all,
    stream::{FuturesUnordered, StreamExt},
};
use planning::{
    collect_initial_plan, initial_job, plan_from_results, retry_plan, service_result, sort_dedup,
};
use review_database::Role;
use review_database::{
    AgentKind, CustomerDataDeletionJob, CustomerDataDeletionService,
    CustomerDataDeletionServiceResult, CustomerDataDeletionStatus, CustomerSensorPeriods,
    ExternalServiceKind, Iterable, Node, OperationAction, OperationAttempt, OperationOutcome,
    Store, event::Direction,
};
use tokio::{
    sync::{Mutex, watch},
    task::JoinHandle,
};
use tracing::{error, warn};
use uuid::Uuid;

use crate::{
    auth::MtlsIdentity,
    backend::{
        DeployError, MODULE_PACKAGE_IDS, SharedAgentManager, SharedEndpointManager,
        SharedPackageDeployer,
    },
    graphql::{
        PacketHoldOperations, RoleGuard, TimeSeriesGenerationPoliciesLock,
        data_store_in_use_message, data_stores_in_use, deletion_rows, store_failure::store_failure,
        tell_packet_holds_changed, timestamp::Timestamp,
    },
};

const TERMINAL_STATUS_UPDATE_ATTEMPTS: usize = 2;
/// How often the Data Store step reads a Data Store's result.
const DATA_STORE_POLL_INTERVAL: Duration = Duration::from_secs(30);
/// How long the Data Store step waits before it sends again to a Data Store
/// that answered `Blocked`.
const DATA_STORE_BLOCKED_RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// How long a Data Store's result may fail to be read before it is `Failed`.
const DATA_STORE_TRANSPORT_ERROR_LIMIT: Duration = Duration::from_mins(10);
/// How long after its request a Data Store's result may stay unfinished, in
/// nanoseconds.
const DATA_STORE_RESULT_DEADLINE_NANOS: i64 = 24 * 60 * 60 * 1_000_000_000;
/// The error text of a Data Store result recorded `Succeeded` because the
/// Data Store is no longer listed.
const DATA_STORE_NOT_REGISTERED: &str =
    "the Data Store is no longer registered with the Central Manager; nothing was deleted in it";
/// The fewest non-empty labels the Data Store accepts in a service FQDN.
const MIN_SERVICE_FQDN_LABELS: usize = 3;
/// The `extensions.code` of a deletion refused while a Data Store on the
/// customer's nodes is used by others.
const DATA_STORE_IN_USE: &str = "DATA_STORE_IN_USE";
/// The `extensions.code` of a request refused because the customer's data
/// was already deleted and it holds records created since.
pub(crate) const CUSTOMER_DATA_ALREADY_DELETED: &str = "CUSTOMER_DATA_ALREADY_DELETED";
/// The `extensions.code` of a deletion refused while an endpoint of the
/// customer is in the active list.
const ENDPOINTS_ACTIVE: &str = "ENDPOINTS_ACTIVE";
/// The `extensions.code` of a new deletion refused while a retained marked
/// node still runs workloads for the customer.
const MARKED_NODE_IN_USE: &str = "MARKED_NODE_IN_USE";
/// The `extensions.code` of a new deletion refused while one of the
/// customer's nodes has a Siro or `flared` row.
const SIRO_OR_FLARED_ON_CUSTOMER_NODES: &str = "SIRO_OR_FLARED_ON_CUSTOMER_NODES";
/// The kinds of the external services every customer shares, Siro and
/// `flared`, which a customer deletion never removes.
const SHARED_SERVICE_KINDS: [ExternalServiceKind; 2] =
    [ExternalServiceKind::Siro, ExternalServiceKind::Flared];
/// How often a stage re-reads the job, an attempt or a row it waits for.
const STAGE_POLL_INTERVAL: Duration = Duration::from_secs(10);
/// How long a Sensor or Semi-supervised result may stay unreported, from the
/// later of its request and the start of the supervisor waiting for it, in
/// nanoseconds.
const REPORT_DEADLINE_NANOS: i64 = 60 * 60 * 1_000_000_000;
/// How long `remove` may keep answering, for one row, that a teardown is
/// still owed or that `REview` is under maintenance.
const REMOVE_REFUSAL_LIMIT: Duration = Duration::from_hours(1);
/// How long `give_up_removal` may keep answering, for one row, that `REview`
/// is under maintenance.
const GIVE_UP_MAINTENANCE_LIMIT: Duration = Duration::from_hours(1);
/// How long a row may stay recorded after its `Remove` succeeded.
const ROW_FINALIZE_LIMIT: Duration = Duration::from_hours(1);
/// The refusal of a give-up while the customer's deletion runs.
const GIVE_UP_STILL_RUNNING: &str =
    "the deletion is still running; give up hosts or Data Stores only once it has stopped";
/// The refusal of a give-up that is not a retry of a failed deletion, or
/// that names a host or a Data Store outside it.
const GIVE_UP_INVALID: &str = "abandonHosts and abandonDataStores apply only to retrying a failed \
                               deletion, and only to its hosts and failed Data Stores";
/// The prefix of the error text of a result recorded `Succeeded` because
/// its host or its Data Store was given up.
const ABANDONED_PREFIX: &str = "abandoned: ";

/// A deletion refused, before anything is written, because a Data Store on
/// the customer's nodes is used by another customer or by a system log
/// collector. The message names each such Data Store, its users, and how to
/// free it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct DataStoreInUseError(String);

/// A request refused, before anything is written, because the customer's
/// data was already deleted and it holds records created since. The message
/// says when, and what it holds.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct CustomerDataAlreadyDeletedError(String);

/// A give-up refused before anything is written, with
/// [`GIVE_UP_STILL_RUNNING`] or [`GIVE_UP_INVALID`]. It crosses GraphQL with
/// no `extensions.code`.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct GiveUpError(&'static str);

/// A deletion refused, before anything is written, because an endpoint of
/// the customer is in the stored active list. The message names those
/// endpoints.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct EndpointsActiveError(String);

/// A request that would create a new deletion job refused, before anything
/// is written, because Siro or `flared`, which every customer shares, runs on
/// one of the customer's nodes. The message names those nodes' hostnames.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct SiroOrFlaredOnCustomerNodesError(String);

/// A new deletion refused because a module on a retained marked node still
/// works for the customer.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct MarkedNodeInUseError(String);

/// Returns marked hosts a deletion must preserve. An existing job's saved
/// Review hosts fix its targets and take precedence over a later mark.
///
/// The sensor name, rather than the current agent list, identifies the node:
/// removing the sensor agent must not put its other modules in the deletion.
///
/// # Errors
/// Returns an error if marks or the saved deletion job cannot be read.
pub(crate) fn preserved_node_hosts(
    store: &Store,
    customer_id: u32,
) -> anyhow::Result<HashSet<String>> {
    let mut hosts: HashSet<_> = store
        .marked_sensors()
        .context("reading marked sensors for customer deletion")?
        .into_iter()
        .map(|mark| {
            mark.sensor
                .strip_prefix("piglet.")
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("marked sensor has no sensor service prefix"))
        })
        .collect::<anyhow::Result<_>>()?;
    if let Some(job) = store
        .customer_data_deletion_map()
        .get(customer_id)
        .context("reading saved customer deletion hosts")?
    {
        for result in job.service_results {
            if result.service == CustomerDataDeletionService::Review {
                for host in result.host_fqdns {
                    hosts.remove(&host);
                }
            }
        }
    }
    Ok(hosts)
}

/// A remote service that must delete data belonging to a customer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomerDataDeletionTarget {
    customer_id: u32,
    host_fqdn: String,
    target_service_key: String,
}

impl CustomerDataDeletionTarget {
    #[must_use]
    pub fn new(customer_id: u32, host_fqdn: String, target_service_key: String) -> Self {
        Self {
            customer_id,
            host_fqdn,
            target_service_key,
        }
    }

    #[must_use]
    pub fn customer_id(&self) -> u32 {
        self.customer_id
    }

    #[must_use]
    pub fn host_fqdn(&self) -> &str {
        &self.host_fqdn
    }

    #[must_use]
    pub fn target_service_key(&self) -> &str {
        &self.target_service_key
    }
}

/// A Data Store that must delete a customer's events, the periodic time
/// series of its time series generation policies and its endpoints' data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataStoreDeletionTarget {
    customer_id: u32,
    server_name: String,
    hostname: String,
    instance: u32,
    sensor_periods: Vec<CustomerSensorPeriods>,
    reproduce_fqdns: Vec<String>,
    periodic_time_series_ids: Vec<String>,
    endpoint_ids: Vec<Uuid>,
}

impl DataStoreDeletionTarget {
    /// Creates a Data Store request with bounded service periods and other targets.
    #[must_use]
    pub fn new(
        customer_id: u32,
        hostname: String,
        instance: u32,
        sensor_periods: Vec<CustomerSensorPeriods>,
        reproduce_fqdns: Vec<String>,
        periodic_time_series_ids: Vec<String>,
        endpoint_ids: Vec<Uuid>,
    ) -> Self {
        Self {
            customer_id,
            server_name: data_store_server_name(instance, &hostname),
            hostname,
            instance,
            sensor_periods,
            reproduce_fqdns,
            periodic_time_series_ids,
            endpoint_ids,
        }
    }

    #[must_use]
    pub fn customer_id(&self) -> u32 {
        self.customer_id
    }

    /// Returns the Data Store's server name, `<instance:03>.giganto.<hostname>`.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Returns the host name of the Data Store's node.
    #[must_use]
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Returns the Data Store's instance number on its host.
    #[must_use]
    pub fn instance(&self) -> u32 {
        self.instance
    }

    /// Returns the service names and periods accepted by the Data Store.
    ///
    /// These include the job's saved sensor ownership periods and, for each
    /// preserved node marked for this customer, those same periods under its
    /// `reproduce.<host>` collector name. The job itself keeps only sensors.
    ///
    /// Times are nanoseconds since 1970 (UTC), with each start included and
    /// each end excluded. A missing bound extends to the beginning or end of
    /// time. Only the first customer's first period has no start. Every Data
    /// Store receives the same periods, including on retry or after a restart.
    #[must_use]
    pub fn sensor_periods(&self) -> &[CustomerSensorPeriods] {
        &self.sensor_periods
    }

    /// Returns the sorted `reproduce.<host>` names whose log collector
    /// records the Data Store deletes without time limits. These are the job's
    /// original node hosts, including nodes marked after the job began.
    /// Preserved marked nodes instead have bounded entries in `sensor_periods`.
    #[must_use]
    pub fn reproduce_fqdns(&self) -> &[String] {
        &self.reproduce_fqdns
    }

    /// Returns the decimal time series generation policy IDs, ascending, whose
    /// periodic time series the Data Store deletes.
    #[must_use]
    pub fn periodic_time_series_ids(&self) -> &[String] {
        &self.periodic_time_series_ids
    }

    /// Returns the IDs of the customer's endpoints, as the deletion job lists
    /// them, whose data the Data Store blocks and deletes. It may be empty.
    #[must_use]
    pub fn endpoint_ids(&self) -> &[Uuid] {
        &self.endpoint_ids
    }
}

/// A Data Store's answer to a request to delete a customer's data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataStoreRequestAnswer {
    /// The Data Store started the deletion.
    Accepted,
    /// The Data Store already runs a deletion of the customer.
    InProgress,
    /// The Data Store already finished a deletion of the customer.
    AlreadyCompleted,
    /// The Data Store has nothing of the customer to delete.
    NoLocalTarget,
    /// The request could not start now, because the Data Store runs another
    /// customer's deletion, applies its retention or shuts down, or because
    /// nothing was sent while `REview`'s maintenance gate is closed. It is
    /// sent again later.
    Blocked,
}

/// Result of requesting customer data deletion.
#[allow(clippy::unused_async_trait_impl)]
#[derive(Clone, Copy, Debug, Eq, Enum, PartialEq)]
pub enum CustomerDataDeletionRequestStatus {
    Accepted,
    AlreadyCompleted,
    DeletionInProgress,
    BlockedByAnotherDeletion,
    BlockedByShutdown,
    NoTarget,
}

/// Owns the deletion supervisor so application shutdown can await it.
#[derive(Default)]
pub struct CustomerDataDeletionTaskManager {
    state: Mutex<CustomerDataDeletionTaskState>,
    /// The lock `removeTimeSeriesGenerationPolicies` takes, which the deletion
    /// takes around its removal of the customer's time series generation
    /// policies. The GraphQL schema is given this one, so the two share it.
    time_series_generation_policies_lock: Arc<TimeSeriesGenerationPoliciesLock>,
    /// The additions and removals of packet holds, whose lock of the customer
    /// the deletion takes around its removal of the customer's holds. The
    /// GraphQL schema is given this one, so the two share it.
    packet_hold_operations: Arc<PacketHoldOperations>,
    /// Set when shutdown starts, which ends the supervisor's waits.
    shutdown: watch::Sender<bool>,
}

#[derive(Default)]
struct CustomerDataDeletionTaskState {
    shutting_down: bool,
    active: Option<(u32, JoinHandle<()>)>,
}

impl CustomerDataDeletionTaskManager {
    /// Returns the lock that orders the removals of time series generation
    /// policies.
    pub(crate) fn time_series_generation_policies_lock(
        &self,
    ) -> &Arc<TimeSeriesGenerationPoliciesLock> {
        &self.time_series_generation_policies_lock
    }

    /// Returns the running additions and removals of packet holds.
    pub(crate) fn packet_hold_operations(&self) -> &Arc<PacketHoldOperations> {
        &self.packet_hold_operations
    }

    /// Blocks new deletion requests and tells the active supervisor to stop,
    /// without waiting for it.
    ///
    /// The supervisor stops waiting, drops a `remove` call in flight, and
    /// returns without recording anything more, so the next start resumes
    /// the deletion; a Review stage already running finishes first. The
    /// embedding application calls this before it stops the applies a
    /// deletion waits for, so that an apply ended by that stop is not taken
    /// for the deletion's failure, and then
    /// [`shutdown_and_wait`](Self::shutdown_and_wait).
    pub async fn begin_shutdown(&self) {
        let mut state = self.state.lock().await;
        state.shutting_down = true;
        self.shutdown.send_replace(true);
    }

    /// Blocks new deletion requests, and waits for the active supervisor and
    /// for the running additions and removals of packet holds.
    ///
    /// The supervisor stops as [`begin_shutdown`](Self::begin_shutdown)
    /// describes, and leaves its unfinished results `InProgress` for the next
    /// start to resume. A change of packet holds goes on after its caller
    /// disconnected, so stopping the web server does not end it; each takes
    /// at most 20 seconds once it runs. The embedding application keeps its
    /// agent manager working until this returns, so that sensors are still
    /// asked to release what was not stored.
    pub async fn shutdown_and_wait(&self) {
        let active = {
            let mut state = self.state.lock().await;
            state.shutting_down = true;
            self.shutdown.send_replace(true);
            state.active.take()
        };
        if let Some((customer_id, supervisor)) = active
            && let Err(join_error) = supervisor.await
        {
            error!(
                customer_id,
                "Customer data deletion supervisor failed: {join_error}"
            );
        }
        self.packet_hold_operations.finish().await;
    }
}

#[derive(Debug)]
struct ReviewDeletionTargets {
    /// Node hosts only, persisted by the job's `ModuleRemoval` results.
    node_hosts: Vec<String>,
    node_ids: Vec<u32>,
    host_fqdns: Vec<String>,
}

#[derive(Debug)]
struct CustomerDataDeletionExecutionPlan {
    /// Node hosts for the initial module-removal results; retries use the saved results.
    module_hosts: Vec<String>,
    customer_id: u32,
    review_targets: Option<ReviewDeletionTargets>,
    remote_targets: Vec<CustomerDataDeletionTarget>,
    /// The customer's time series generation policy IDs, read for an initial
    /// plan only; a retry or a resume keeps the ones stored with the job.
    periodic_time_series_ids: Vec<String>,
}

#[derive(Enum, Copy, Clone, Eq, PartialEq)]
#[graphql(
    name = "CustomerDataDeletionService",
    remote = "review_database::CustomerDataDeletionService"
)]
enum DeletionService {
    Review,
    Sensor,
    SemiSupervised,
    DataStore,
    ModuleRemoval,
}

#[derive(Enum, Copy, Clone, Eq, PartialEq)]
#[graphql(
    name = "CustomerDataDeletionStatus",
    remote = "review_database::CustomerDataDeletionStatus"
)]
enum DeletionStatus {
    InProgress,
    Succeeded,
    Failed,
}

#[derive(SimpleObject)]
#[graphql(name = "CustomerDataDeletionServiceResult")]
struct DeletionServiceResult {
    service: DeletionService,
    host_fqdns: Vec<String>,
    status: DeletionStatus,
    requested_at: Timestamp,
    completed_at: Option<Timestamp>,
    error: Option<String>,
}

impl TryFrom<CustomerDataDeletionServiceResult> for DeletionServiceResult {
    type Error = anyhow::Error;

    fn try_from(result: CustomerDataDeletionServiceResult) -> anyhow::Result<Self> {
        Ok(Self {
            service: result.service.into(),
            host_fqdns: result.host_fqdns,
            status: result.status.into(),
            requested_at: jiff::Timestamp::from_nanosecond(i128::from(result.requested_at))
                .context("converting deletion result request timestamp")?
                .into(),
            completed_at: result
                .completed_at
                .map(|value| jiff::Timestamp::from_nanosecond(i128::from(value)).map(Into::into))
                .transpose()
                .context("converting deletion result completion timestamp")?,
            error: result.error,
        })
    }
}

#[derive(SimpleObject)]
#[graphql(name = "CustomerDataDeletionResult")]
struct DeletionResult {
    customer_id: ID,
    service_results: Vec<DeletionServiceResult>,
}

/// The hosts and Data Stores a retry gives up, each sorted and without
/// duplicates.
#[derive(Debug, Default)]
struct GiveUp {
    hosts: Vec<String>,
    data_stores: Vec<String>,
}

impl GiveUp {
    fn new(mut hosts: Vec<String>, mut data_stores: Vec<String>) -> Self {
        sort_dedup(&mut hosts);
        sort_dedup(&mut data_stores);
        Self { hosts, data_stores }
    }

    /// Returns whether the request gives up anything; with both lists empty
    /// it is a plain request.
    fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.data_stores.is_empty()
    }

    /// Refuses the give-up unless `job` is a stopped deletion whose hosts
    /// and `Failed` Data Stores hold every one named.
    fn check(&self, job: Option<&CustomerDataDeletionJob>) -> anyhow::Result<()> {
        let Some(job) = job.filter(|job| {
            !job.service_results
                .iter()
                .all(|result| result.status == CustomerDataDeletionStatus::Succeeded)
        }) else {
            return Err(GiveUpError(GIVE_UP_INVALID).into());
        };
        if job
            .service_results
            .iter()
            .any(|result| result.status == CustomerDataDeletionStatus::InProgress)
        {
            return Err(GiveUpError(GIVE_UP_STILL_RUNNING).into());
        }
        let review_hosts = review_hosts(job);
        let failed_data_store = |server_name: &String| {
            job.service_results.iter().any(|result| {
                result.service == CustomerDataDeletionService::DataStore
                    && result.status == CustomerDataDeletionStatus::Failed
                    && result.host_fqdns.first() == Some(server_name)
            })
        };
        if !self.hosts.iter().all(|host| review_hosts.contains(host))
            || !self.data_stores.iter().all(failed_data_store)
        {
            return Err(GiveUpError(GIVE_UP_INVALID).into());
        }
        Ok(())
    }
}

/// Returns the original node hosts, even after node removal or giving up a host.
/// Review hosts also include health-only hosts and must not authorize unbounded deletion.
fn deletion_node_hosts(job: &CustomerDataDeletionJob) -> Vec<String> {
    let mut hosts: Vec<_> = job
        .service_results
        .iter()
        .filter(|result| result.service == CustomerDataDeletionService::ModuleRemoval)
        .flat_map(|result| result.host_fqdns.iter().cloned())
        .collect();
    sort_dedup(&mut hosts);
    hosts
}

/// Returns the host FQDNs of `job`'s Review result.
fn review_hosts(job: &CustomerDataDeletionJob) -> &[String] {
    job.service_results
        .iter()
        .find(|result| result.service == CustomerDataDeletionService::Review)
        .map_or(&[][..], |result| result.host_fqdns.as_slice())
}

/// Returns the host of the Data Store named `server_name`,
/// `<instance:03>.giganto.<host>`, or `None` for another name.
fn data_store_host(server_name: &str) -> Option<&str> {
    let (instance, host) = server_name.split_once(".giganto.")?;
    (!instance.is_empty() && instance.bytes().all(|byte| byte.is_ascii_digit())).then_some(host)
}

/// Returns the error text of a Data Store result on `host` given up with it.
fn abandoned_host_data_store(host: &str, server_name: &str) -> String {
    format!(
        "{ABANDONED_PREFIX}host {host} was given up; left on the host: the customer's data in \
         {server_name}"
    )
}

/// Requests the deletion of customer `customer_id`, or a retry of its
/// stopped deletion that gives up what `give_up` names, on behalf of
/// `caller`.
// The managers and locks are the schema's, each passed on to the supervisor.
#[allow(clippy::too_many_arguments)]
async fn request_deletion(
    customer_id: u32,
    store: &Arc<RwLock<Store>>,
    agent_manager: &SharedAgentManager,
    endpoint_manager: &SharedEndpointManager,
    deployer: &SharedPackageDeployer,
    task_manager: &Arc<CustomerDataDeletionTaskManager>,
    give_up: GiveUp,
    caller: Option<&MtlsIdentity>,
) -> anyhow::Result<CustomerDataDeletionRequestStatus> {
    let mut state = task_manager.state.lock().await;
    if state.shutting_down {
        return Ok(CustomerDataDeletionRequestStatus::BlockedByShutdown);
    }
    if let Some((active_customer_id, supervisor)) = state.active.as_ref() {
        if !supervisor.is_finished() {
            if *active_customer_id != customer_id {
                return Ok(CustomerDataDeletionRequestStatus::BlockedByAnotherDeletion);
            }
            if !give_up.is_empty() {
                return Err(GiveUpError(GIVE_UP_STILL_RUNNING).into());
            }
            return Ok(CustomerDataDeletionRequestStatus::DeletionInProgress);
        }
        // A finished handle owns no live work. The persisted state below is
        // authoritative even if the completed task panicked after persisting.
        _ = state.active.take();
    }

    let existing = {
        let store = read_store(store)?;
        #[cfg(test)]
        tests::checkpoint(&store, tests::Stage::ScanJobs, customer_id)?;
        let mut existing = None;
        for job in store
            .customer_data_deletion_map()
            .iter(Direction::Forward, None)
        {
            let job = job.context("scanning customer data deletion jobs")?;
            if job.customer_id == customer_id {
                existing = Some(job);
            } else if job
                .service_results
                .iter()
                .any(|result| result.status == CustomerDataDeletionStatus::InProgress)
            {
                return Ok(CustomerDataDeletionRequestStatus::BlockedByAnotherDeletion);
            }
        }
        existing
    };

    if !give_up.is_empty() {
        give_up.check(existing.as_ref())?;
    }
    let plan = if let Some(job) = existing {
        if job
            .service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded)
        {
            // A completed job is never replaced: each Data Store keeps its
            // own completed deletion of the customer and would delete
            // nothing again.
            if let Some(message) = already_deleted_refusal(store, &job)? {
                return Err(CustomerDataAlreadyDeletedError(message).into());
            }
            return Ok(CustomerDataDeletionRequestStatus::AlreadyCompleted);
        }
        if job
            .service_results
            .iter()
            .any(|result| result.status == CustomerDataDeletionStatus::InProgress)
        {
            return Ok(CustomerDataDeletionRequestStatus::DeletionInProgress);
        }
        {
            let store = read_store(store)?;
            check_endpoints_active(&store, customer_id, &job.endpoint_ids)?;
            // A job exists, so the customer's nodes can no longer leave it.
            check_data_stores_in_use(&store, customer_id, false)?;
        }
        retry(store, &job, &give_up, caller)?
    } else {
        let planning_store = Arc::clone(store);
        let worker =
            tokio::task::spawn_blocking(move || collect_initial_plan(&planning_store, customer_id));
        let Some(mut plan) = worker
            .await
            .context("joining customer deletion planning worker")??
        else {
            return Ok(CustomerDataDeletionRequestStatus::NoTarget);
        };
        persist_request(
            store,
            task_manager.packet_hold_operations(),
            &mut plan,
            timestamp_nanos()?,
        )?;
        plan
    };

    let supervisor = Supervisor {
        store: Arc::clone(store),
        agent_manager: Arc::clone(agent_manager),
        endpoint_manager: Arc::clone(endpoint_manager),
        deployer: Arc::clone(deployer),
        policies_lock: Arc::clone(task_manager.time_series_generation_policies_lock()),
        packet_holds: Arc::clone(task_manager.packet_hold_operations()),
        shutdown: task_manager.shutdown.subscribe(),
    };
    let supervisor = tokio::spawn(async move { supervisor.run(plan, Start::Request).await });
    // There is deliberately no await between spawn and registration. The
    // task-manager mutex decides the ordering against shutdown.
    state.active = Some((customer_id, supervisor));
    Ok(CustomerDataDeletionRequestStatus::Accepted)
}

/// Refuses the deletion of customer `customer_id` with a
/// [`DataStoreInUseError`] while a Data Store on its nodes is used by others.
///
/// `node_may_move` is whether no job of the customer exists yet, so that the
/// node holding the Data Store may still move to another customer.
fn check_data_stores_in_use(
    store: &Store,
    customer_id: u32,
    node_may_move: bool,
) -> anyhow::Result<()> {
    let in_use = data_stores_in_use(store, customer_id)
        .with_context(|| format!("checking the Data Stores of customer {customer_id}"))?;
    if in_use.is_empty() {
        return Ok(());
    }
    Err(DataStoreInUseError(data_store_in_use_message(&in_use, node_may_move)).into())
}

/// Refuses a new deletion of customer `customer_id` with a
/// [`SiroOrFlaredOnCustomerNodesError`] while a node whose applied profile is
/// the customer's has a Siro or `flared` row, with or without an instance
/// number, naming each such node's hostname once.
fn check_siro_or_flared_on_customer_nodes(store: &Store, customer_id: u32) -> anyhow::Result<()> {
    let preserved = preserved_node_hosts(store, customer_id)?;
    let mut hosts = Vec::new();
    for node in store.node_map().iter(Direction::Forward, None) {
        let node = node.context("reading the customer's nodes")?;
        let Some(profile) = node.profile.as_ref().filter(|profile| {
            profile.customer_id == customer_id && !preserved.contains(&profile.hostname)
        }) else {
            continue;
        };
        if node
            .external_services
            .iter()
            .any(|service| SHARED_SERVICE_KINDS.contains(&service.kind))
        {
            hosts.push(profile.hostname.clone());
        }
    }
    sort_dedup(&mut hosts);
    if hosts.is_empty() {
        return Ok(());
    }
    Err(SiroOrFlaredOnCustomerNodesError(format!(
        "Siro or flared, which every customer shares, is on the customer's {}: {}; remove it \
         from {} or move {} to another customer, then retry",
        if hosts.len() == 1 { "node" } else { "nodes" },
        hosts.join(", "),
        if hosts.len() == 1 {
            "that node"
        } else {
            "those nodes"
        },
        if hosts.len() == 1 { "the node" } else { "them" },
    ))
    .into())
}

/// Refuses the deletion of customer `customer_id` with an
/// [`EndpointsActiveError`] while an entry of the stored active list,
/// whatever its state, is one of the customer's endpoints: an endpoint whose
/// endpoint row is the customer's, or one of `job_endpoint_ids`, the
/// endpoints a retried job lists.
fn check_endpoints_active(
    store: &Store,
    customer_id: u32,
    job_endpoint_ids: &[Uuid],
) -> anyhow::Result<()> {
    let Some(list) = store
        .senta_endpoint_active_list_map()
        .get()
        .context("reading the endpoint active list")?
    else {
        return Ok(());
    };
    let mut endpoint_ids: Vec<Uuid> = store
        .senta_endpoint_map()
        .of_customer(customer_id)
        .with_context(|| format!("reading the endpoints of customer {customer_id}"))?
        .into_iter()
        .map(|endpoint| endpoint.endpoint_id)
        .collect();
    endpoint_ids.extend_from_slice(job_endpoint_ids);
    sort_dedup(&mut endpoint_ids);
    let mut active: Vec<Uuid> = list
        .entries
        .iter()
        .map(|entry| entry.endpoint_id)
        .filter(|endpoint_id| endpoint_ids.binary_search(endpoint_id).is_ok())
        .collect();
    sort_dedup(&mut active);
    if active.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = active.iter().map(ToString::to_string).collect();
    Err(EndpointsActiveError(format!(
        "the active list holds {} of customer {customer_id}: {}; remove {} from the active \
         list, then retry",
        if active.len() == 1 {
            "an endpoint"
        } else {
            "endpoints"
        },
        names.join(", "),
        if active.len() == 1 { "it" } else { "them" },
    ))
    .into())
}

/// Refuses a new deletion before it writes a job when a retained node still
/// runs a detector, training run or generation policy for the customer.
fn check_marked_nodes_in_use(store: &Store, customer_id: u32) -> anyhow::Result<()> {
    let preserved = preserved_node_hosts(store, customer_id)?;
    if preserved.is_empty() {
        return Ok(());
    }
    let mut nodes = HashMap::new();
    for node in store.node_map().iter(Direction::Forward, None) {
        let node = node.context("reading marked nodes")?;
        if let Some(profile) = node.profile
            && preserved.contains(&profile.hostname)
        {
            nodes.insert(node.id, profile.hostname);
        }
    }
    let mut model_names = HashSet::new();
    let mut model_ids = HashSet::new();
    for model in store.model_map().iter(Direction::Forward, None) {
        let model = model.context("reading customer models")?;
        if model.customer_id == customer_id {
            model_ids.insert(model.id);
            model_names.insert(model.name);
        }
    }
    let mut indicators = HashSet::new();
    for indicator in store.model_indicator_map().iter(Direction::Forward, None) {
        let indicator = indicator.context("reading customer model indicators")?;
        if model_ids.contains(&indicator.model_id) {
            indicators.insert(indicator.name);
        }
    }
    let mut hosts = Vec::new();
    for state in store
        .engine_instance_states()
        .context("reading engine document references")?
    {
        if let Some(host) = nodes.get(&state.instance.node_id)
            && state
                .applied
                .detectors
                .iter()
                .chain(&state.pending.detectors)
                .any(|detector| {
                    model_names.contains(&detector.model)
                        || detector
                            .indicator
                            .as_ref()
                            .is_some_and(|name| indicators.contains(name))
                })
        {
            hosts.push(host.clone());
        }
    }
    for definition in store
        .training_definitions()
        .context("reading customer training definitions")?
    {
        if definition.customer_id == customer_id {
            model_names.insert(definition.name);
        }
    }
    for name in model_names {
        if let Some(run) = store
            .active_run(&name)
            .with_context(|| format!("reading the active training run for {name:?}"))?
            && let Some(host) = nodes.get(&run.instance.node_id)
        {
            hosts.push(host.clone());
        }
    }
    for policy in store
        .time_series_generation_policy_map()
        .iter(Direction::Forward, None)
    {
        let policy = policy.context("reading customer generation policies")?;
        if policy.customer_id == customer_id
            && let Some(instance) = policy.assignee
            && let Some(host) = nodes.get(&instance.node_id)
        {
            hosts.push(host.clone());
        }
    }
    sort_dedup(&mut hosts);
    if hosts.is_empty() {
        return Ok(());
    }
    Err(MarkedNodeInUseError(format!(
        "modules on marked nodes still work for customer {customer_id}: {}; remove their \
         applied and draft model or indicator references, finish their training runs and \
         unassign their time series generation policies before deleting the customer",
        hosts.join(", ")
    ))
    .into())
}

/// Returns the refusal of a request for a customer whose deletion `job` is
/// complete, when the customer again holds what an initial plan collects, or
/// `None` when it holds nothing.
fn already_deleted_refusal(
    store: &RwLock<Store>,
    job: &CustomerDataDeletionJob,
) -> anyhow::Result<Option<String>> {
    let customer_id = job.customer_id;
    let store = read_store(store)?;
    let preserved = preserved_node_hosts(&store, customer_id)?;
    let mut nodes = 0_usize;
    for node in store.node_map().iter(Direction::Forward, None) {
        let node = node.context("reading the customer's nodes")?;
        if node.profile.as_ref().is_some_and(|profile| {
            profile.customer_id == customer_id && !preserved.contains(&profile.hostname)
        }) {
            nodes += 1;
        }
    }
    let mut policies = 0_usize;
    for policy in store
        .time_series_generation_policy_map()
        .iter(Direction::Forward, None)
    {
        let policy = policy.context("reading the time series generation policies")?;
        if policy.customer_id == customer_id {
            policies += 1;
        }
    }
    let mut models = 0_usize;
    for model in store.model_map().iter(Direction::Forward, None) {
        if model.context("reading the models")?.customer_id == customer_id {
            models += 1;
        }
    }
    let definitions = store
        .training_definitions()
        .context("reading the training definitions")?
        .iter()
        .filter(|definition| definition.customer_id == customer_id)
        .count();
    let sensors = store
        .sensors_of_customer(customer_id)
        .with_context(|| format!("reading the sensors of customer {customer_id}"))?
        .into_iter()
        .filter(|sensor| {
            // The store keeps an empty historical label for a marked node
            // even after forgetting the customer's periods.
            !sensor.parts.is_empty()
                || !sensor
                    .sensor
                    .strip_prefix("piglet.")
                    .is_some_and(|host| preserved.contains(host))
        })
        .count();
    let held: Vec<String> = [
        (nodes, "node", "nodes"),
        (
            policies,
            "time series generation policy",
            "time series generation policies",
        ),
        (models, "model", "models"),
        (definitions, "training definition", "training definitions"),
    ]
    .into_iter()
    .filter(|(count, _, _)| *count > 0)
    .map(|(count, one, many)| format!("{count} {}", if count == 1 { one } else { many }))
    .collect();
    if held.is_empty() && sensors == 0 {
        return Ok(None);
    }
    let deleted_at = job
        .service_results
        .iter()
        .map(|result| result.completed_at.unwrap_or(result.requested_at))
        .max()
        .unwrap_or_default();
    let deleted_at = jiff::Timestamp::from_nanosecond(i128::from(deleted_at))
        .context("converting the deletion's completion timestamp")?;
    let mut messages = vec![format!("the customer's data was deleted on {deleted_at}")];
    if !held.is_empty() {
        messages.push(format!(
            "it now holds {}, created since; remove them{}",
            held.join(", "),
            if sensors == 0 { ", then retry" } else { "" }
        ));
    }
    if sensors > 0 {
        messages.push(format!(
            "it holds history for {sensors} {}, created since; sensor history cannot be \
             removed and keeps this request refused, even after nodes are removed or sensors \
             move to another customer",
            if sensors == 1 { "sensor" } else { "sensors" }
        ));
    }
    Ok(Some(messages.join("; ")))
}

/// Writes the first deletion job of a customer from a plan. The store fills
/// its `endpoint_ids` with the IDs of the customer's endpoint rows, and its
/// `sensor_periods` it captures from the sensor customer history.
///
/// The store refuses if the customer already has a job; the supervisor lock
/// orders the requests, so that is an internal error here.
///
/// No change of `packet_holds` is between its check for a deletion and its
/// write meanwhile.
fn persist_request(
    store: &RwLock<Store>,
    packet_holds: &PacketHoldOperations,
    plan: &mut CustomerDataDeletionExecutionPlan,
    requested_at: i64,
) -> anyhow::Result<()> {
    let _no_hold_is_written = packet_holds.block_deletion_start();
    #[cfg(test)]
    tests::checkpoint(
        &*read_store(store)?,
        tests::Stage::PersistRequest,
        plan.customer_id,
    )?;
    // Node documents, training runs and assignments write under the outer
    // read guard. Keep them outside the preflight and job creation together:
    // a workload committed between those steps would strand this deletion.
    let store = store
        .write()
        .map_err(|_| anyhow!("locking customer deletion creation: store lock poisoned"))?;
    // A restore release can mark a sensor after the initial scan. Exclude it
    // from both the saved job and the supervisor's plan before fixing targets.
    planning::exclude_marked_nodes(&store, plan)?;
    check_endpoints_active(&store, plan.customer_id, &[])?;
    check_data_stores_in_use(&store, plan.customer_id, true)?;
    check_siro_or_flared_on_customer_nodes(&store, plan.customer_id)?;
    check_marked_nodes_in_use(&store, plan.customer_id)?;
    let job = initial_job(plan, requested_at);
    store
        .create_customer_data_deletion_job(&job)
        .context("persisting initial customer data deletion job")?;
    Ok(())
}

fn persist_retry_request(
    store: &RwLock<Store>,
    old: &CustomerDataDeletionJob,
    new: &CustomerDataDeletionJob,
) -> anyhow::Result<()> {
    let store = read_store(store)?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::PersistRequest, old.customer_id)?;
    // Preserve service reports received after the job was read.
    store
        .customer_data_deletion_map()
        .update(old, new)
        .with_context(|| {
            format!(
                "persisting customer data deletion retry for customer {}",
                old.customer_id
            )
        })
}

/// Records a retry of the stopped deletion `job`, giving up what `give_up`
/// names on behalf of `caller`, and returns its plan.
fn retry(
    store: &RwLock<Store>,
    job: &CustomerDataDeletionJob,
    give_up: &GiveUp,
    caller: Option<&MtlsIdentity>,
) -> anyhow::Result<CustomerDataDeletionExecutionPlan> {
    let mut plan = retry_plan(store, job)?;
    let updated_job = retry_job(job, give_up, timestamp_nanos()?);
    plan.remote_targets
        .retain(|target| !updated_job.abandoned_hosts.contains(&target.host_fqdn));
    if give_up.is_empty() {
        persist_retry_request(store, job, &updated_job)?;
    } else {
        warn!(
            customer_id = job.customer_id,
            hosts = ?give_up.hosts,
            data_stores = ?give_up.data_stores,
            caller = %crate::auth::Caller(caller),
            "giving up hosts and Data Stores of a customer deletion"
        );
        persist_give_up(store, job, &updated_job)?;
    }
    Ok(plan)
}

/// Returns the job a retry of `job` at `requested_at` writes, giving up what
/// `give_up` names.
///
/// The given-up hosts join the job's. Every `Failed` result whose work was
/// given up is recorded `Succeeded` with the text [`abandoned_error`] gives
/// it. Every other `Failed` result is reset `InProgress`, except a Data Store
/// result: it stays `Failed` until the Data Store step sends to it again,
/// which sets it `InProgress` itself.
fn retry_job(
    job: &CustomerDataDeletionJob,
    give_up: &GiveUp,
    requested_at: i64,
) -> CustomerDataDeletionJob {
    let mut new = job.clone();
    new.abandoned_hosts.extend(give_up.hosts.iter().cloned());
    sort_dedup(&mut new.abandoned_hosts);
    for result in &mut new.service_results {
        if result.status != CustomerDataDeletionStatus::Failed {
            continue;
        }
        if let Some(error) = abandoned_error(result, &new.abandoned_hosts, &give_up.data_stores) {
            result.status = CustomerDataDeletionStatus::Succeeded;
            result.completed_at = Some(requested_at);
            result.error = Some(error);
        } else if result.service != CustomerDataDeletionService::DataStore {
            result.status = CustomerDataDeletionStatus::InProgress;
            result.requested_at = requested_at;
            result.completed_at = None;
            result.error = None;
        }
    }
    new
}

/// Returns the error text of `result` if its work was given up, naming what
/// is left on the host: a Sensor or Semi-supervised result on one of the
/// given-up `hosts`, or a Data Store result of a Data Store on one of them
/// or among the given-up `data_stores`.
fn abandoned_error(
    result: &CustomerDataDeletionServiceResult,
    hosts: &[String],
    data_stores: &[String],
) -> Option<String> {
    let name = result.host_fqdns.first()?;
    let given_up = |host: &&str| hosts.iter().any(|given_up| given_up == host);
    match result.service {
        CustomerDataDeletionService::Sensor | CustomerDataDeletionService::SemiSupervised => {
            given_up(&name.as_str()).then(|| {
                format!(
                    "{ABANDONED_PREFIX}host {name} was given up; left on the host: the \
                     customer's files"
                )
            })
        }
        CustomerDataDeletionService::DataStore => {
            if let Some(host) = data_store_host(name).filter(given_up) {
                Some(abandoned_host_data_store(host, name))
            } else {
                data_stores.contains(name).then(|| {
                    format!(
                        "{ABANDONED_PREFIX}the Data Store {name} was given up; left on the \
                         host: the customer's data in {name}"
                    )
                })
            }
        }
        CustomerDataDeletionService::Review | CustomerDataDeletionService::ModuleRemoval => None,
    }
}

/// Writes the retry `new` of `old` that gives up hosts or Data Stores, the
/// whole job at once, unless `old` is no longer what is stored.
fn persist_give_up(
    store: &RwLock<Store>,
    old: &CustomerDataDeletionJob,
    new: &CustomerDataDeletionJob,
) -> anyhow::Result<()> {
    let store = read_store(store)?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::PersistRequest, old.customer_id)?;
    store
        .customer_data_deletion_map()
        .give_up(old, new)
        .with_context(|| {
            format!(
                "persisting customer data deletion give-up for customer {}",
                old.customer_id
            )
        })
}

fn timestamp_nanos() -> anyhow::Result<i64> {
    #[cfg(test)]
    if let Some(now) = tests::mocked_now() {
        return Ok(now);
    }
    review_database::timestamp::to_i64_nanos(jiff::Timestamp::now())
        .map_err(|_| anyhow!("current UTC time is outside the i64 nanosecond range"))
}

fn read_store(store: &RwLock<Store>) -> anyhow::Result<std::sync::RwLockReadGuard<'_, Store>> {
    store
        .read()
        .map_err(|_| anyhow!("database store lock poisoned"))
}

fn service_fqdn(service: &str, host_fqdn: &str) -> String {
    format!("{service}.{host_fqdn}")
}

pub(crate) fn data_store_server_name(instance: u32, hostname: &str) -> String {
    format!("{instance:03}.giganto.{hostname}")
}

/// How a supervisor starts with a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    /// A request or a retry: the plan's Sensor and Semi-supervised targets
    /// are sent first.
    Request,
    /// A resume at startup: nothing is sent, since the embedding application
    /// holds the job's unreported targets and sends them itself.
    Resume,
}

/// Why a stage did not let the deletion go on.
#[derive(Debug)]
enum Halt {
    /// Shutdown started. Nothing more is recorded; the next start resumes.
    ShutDown,
    /// The deletion stops.
    Stop(Stop),
}

/// A deletion that stops, and how its unfinished results are recorded.
#[derive(Debug)]
struct Stop {
    reason: String,
    /// The text of each host's `ModuleRemoval` result not yet terminal that
    /// is not recorded with the stage's default text, by host.
    hosts: HashMap<String, String>,
    /// Whether the hosts not in `hosts` were waiting on the Data Store step,
    /// rather than not yet started.
    waiting_for_data_store: bool,
    /// The server names of the Data Stores the Data Store step sent to or
    /// waited for, when the stop came from that step; `None` when the Data
    /// Stores sent before a restart are still to be waited for.
    dispatched: Option<Vec<String>>,
}

impl Stop {
    fn new(reason: String) -> Self {
        Self {
            reason,
            hosts: HashMap::new(),
            waiting_for_data_store: false,
            dispatched: None,
        }
    }

    /// Stops the deletion with `error` as the error of `host`'s
    /// `ModuleRemoval` result.
    fn on_host(host: &str, error: String) -> Self {
        let mut stop = Self::new(error.clone());
        stop.hosts.insert(host.to_string(), error);
        stop
    }

    /// Returns the text a `ModuleRemoval` result of `host` not yet terminal
    /// is recorded with.
    fn module_removal_error(&self, host: &str) -> String {
        if let Some(error) = self.hosts.get(host) {
            error.clone()
        } else if self.waiting_for_data_store {
            format!(
                "stopped while waiting for the Data Store deletion: {}",
                self.reason
            )
        } else {
            format!("stopped before this part: {}", self.reason)
        }
    }
}

impl From<Stop> for Halt {
    fn from(stop: Stop) -> Self {
        Self::Stop(stop)
    }
}

impl Halt {
    /// Stops the deletion with `error`, which no host's result carries as its
    /// own.
    fn stop(error: &anyhow::Error) -> Self {
        Self::Stop(Stop::new(format!("{error:#}")))
    }

    /// Names, for each host `remove` was called on in this stage, what was
    /// removed there before another host stopped the deletion.
    fn after_removals(self, progress: &std::sync::Mutex<HashMap<String, HostProgress>>) -> Self {
        let Self::Stop(mut stop) = self else {
            return self;
        };
        let progress = progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (host, host_progress) in progress.iter() {
            if !host_progress.remove_called || stop.hosts.contains_key(host) {
                continue;
            }
            let removed = if host_progress.removed.is_empty() {
                "none".to_string()
            } else {
                host_progress.removed.join(", ")
            };
            let error = format!(
                "stopped while another host's removal failed: {}; removed here so far: {removed}",
                stop.reason
            );
            stop.hosts.insert(host.clone(), error);
        }
        Self::Stop(stop)
    }
}

/// Where the Sensor and Semi-supervised results of a job stand.
enum Reports {
    /// One is still `InProgress`.
    Waiting,
    /// Every one is terminal; the error of the first `Failed` one, if any.
    Done(Option<String>),
}

/// What one host's uninstall has done in the current stage.
#[derive(Debug, Default)]
struct HostProgress {
    /// Whether `remove` or `give_up_removal` was called for any of the
    /// host's rows.
    remove_called: bool,
    /// The rows `remove` or `give_up_removal` was called for that are gone,
    /// as `<package_id> <instance>`.
    removed: Vec<String>,
}

/// A row with an instance number on one of a customer's nodes: what the
/// Central Manager installed there.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NumberedRow {
    host: String,
    /// The package-id `remove` takes, or, for a kind nothing deploys, the
    /// kind's name.
    package_id: String,
    instance: u32,
    /// Whether the row is a Data Store's, which is uninstalled after the
    /// Data Store step rather than before it.
    data_store: bool,
    /// Whether the row is a Siro or `flared` row, which every customer shares
    /// and the deletion never uninstalls.
    shared: bool,
}

impl NumberedRow {
    fn name(&self) -> String {
        format!("{} {}", self.package_id, self.instance)
    }

    fn on_host(&self) -> String {
        format!("{} {} on {}", self.package_id, self.instance, self.host)
    }
}

/// Returns the rows with an instance number of `node`, whose host is `host`,
/// in the order of its agents, then of its external services.
fn node_numbered_rows(node: &Node, host: &str) -> Vec<NumberedRow> {
    let agents = node.agents.iter().filter_map(|agent| {
        Some(NumberedRow {
            host: host.to_string(),
            package_id: agent
                .kind
                .package_id()
                .map_or_else(|| format!("{:?}", agent.kind), str::to_owned),
            instance: agent.instance?,
            data_store: false,
            shared: false,
        })
    });
    let external_services = node.external_services.iter().filter_map(|service| {
        Some(NumberedRow {
            host: host.to_string(),
            package_id: service
                .kind
                .package_id()
                .map_or_else(|| format!("{:?}", service.kind), str::to_owned),
            instance: service.instance?,
            data_store: service.kind == ExternalServiceKind::DataStore,
            shared: SHARED_SERVICE_KINDS.contains(&service.kind),
        })
    });
    agents.chain(external_services).collect()
}

/// Returns every row with an instance number on the nodes whose applied
/// profile is customer `customer_id`'s, other than Siro and `flared` rows.
///
/// Siro and `flared` are shared by every customer, so the deletion never
/// removes, gives up or waits for one; a node still running one is refused
/// deletion by the Review stage instead.
fn numbered_rows(store: &RwLock<Store>, customer_id: u32) -> anyhow::Result<Vec<NumberedRow>> {
    let store = read_store(store)?;
    let preserved = preserved_node_hosts(&store, customer_id)?;
    let mut rows = Vec::new();
    for node in store.node_map().iter(Direction::Forward, None) {
        let node = node.context("reading the customer's nodes")?;
        let Some(profile) = node.profile.as_ref().filter(|profile| {
            profile.customer_id == customer_id && !preserved.contains(&profile.hostname)
        }) else {
            continue;
        };
        rows.extend(
            node_numbered_rows(&node, &profile.hostname)
                .into_iter()
                .filter(|row| !row.shared),
        );
    }
    Ok(rows)
}

/// Returns the host FQDN of each `ModuleRemoval` result of `job` whose host
/// was not given up, and whether that result is `InProgress`.
fn module_removal_hosts(job: &CustomerDataDeletionJob) -> Vec<(String, bool)> {
    job.service_results
        .iter()
        .filter(|result| result.service == CustomerDataDeletionService::ModuleRemoval)
        .filter_map(|result| {
            let host = result.host_fqdns.first()?;
            if job.abandoned_hosts.contains(host) {
                return None;
            }
            Some((
                host.clone(),
                result.status == CustomerDataDeletionStatus::InProgress,
            ))
        })
        .collect()
}

/// Returns the error of an attempt that removed nothing.
fn failed_removal(attempt: &OperationAttempt) -> Stop {
    let failure = match (attempt.failure_kind, attempt.outcome) {
        (Some(kind), _) => format!("{kind:?}"),
        (None, Some(outcome)) => format!("{outcome:?}"),
        (None, None) => "not finished".to_string(),
    };
    let instance = attempt
        .instance
        .map_or_else(|| "-".to_string(), |instance| instance.to_string());
    Stop::on_host(
        &attempt.host,
        format!(
            "removing {} {instance} on {} failed: {failure}",
            attempt.target, attempt.host
        ),
    )
}

/// Runs one customer's deletion, stage after stage, deciding each from the
/// job and the store, so that a resumed deletion skips what is done.
struct Supervisor {
    store: Arc<RwLock<Store>>,
    agent_manager: SharedAgentManager,
    /// Told, once the Review stage deleted the customer's endpoint rows, that
    /// the customer's endpoint data is deleted.
    endpoint_manager: SharedEndpointManager,
    deployer: SharedPackageDeployer,
    policies_lock: Arc<TimeSeriesGenerationPoliciesLock>,
    packet_holds: Arc<PacketHoldOperations>,
    /// Turns `true` when shutdown starts. Once it has, the supervisor records
    /// nothing more, except a Review stage already running.
    shutdown: watch::Receiver<bool>,
}

impl Supervisor {
    /// Runs the deletion of `plan`'s customer.
    ///
    /// 1. Its Sensors and Semi-supervised Engines delete their files: the
    ///    plan's targets are sent, unless the job is resumed, and every result
    ///    is waited for until it is terminal.
    /// 2. Every module installed on its nodes, other than its Data Stores, is
    ///    uninstalled.
    /// 3. Every listed Data Store deletes its data.
    /// 4. Its own Data Stores are uninstalled.
    /// 5. The Review stage deletes what the Central Manager keeps, when the
    ///    plan has Review targets, and then tells the agent manager which
    ///    sensors' packet holds changed, and the endpoint manager that the
    ///    customer's endpoint data is deleted.
    ///
    /// A resumed job whose Review result is not `InProgress` was stopped; only
    /// the wait of stage 1 runs for it.
    async fn run(&self, plan: CustomerDataDeletionExecutionPlan, start: Start) {
        let customer_id = plan.customer_id;
        let started_at = match timestamp_nanos() {
            Ok(now) => now,
            Err(error) => {
                error!(
                    customer_id,
                    "cannot start customer data deletion: {error:#}"
                );
                return;
            }
        };
        if start == Start::Request && !plan.remote_targets.is_empty() {
            // The agent manager records `Failed` every target it could not
            // deliver, and keeps the ones it holds `InProgress` to send later.
            // Its error only sums those up; the stored results decide what
            // happens next.
            let delivery = self
                .agent_manager
                .request_customer_data_deletion(&plan.remote_targets);
            match self.unless_shutdown(delivery).await {
                None => return,
                Some(Err(delivery_error)) => warn!(
                    customer_id,
                    "remote customer data deletion dispatch reported an error: {delivery_error:#}"
                ),
                Some(Ok(())) => {}
            }
        }
        let Ok(remote_failure) = self.wait_for_reports(customer_id, started_at).await else {
            return;
        };
        if start == Start::Resume && plan.review_targets.is_none() {
            return;
        }
        let outcome = match remote_failure {
            Some(reason) => Err(Halt::Stop(Stop::new(reason))),
            None => self.uninstall_and_delete(customer_id).await,
        };
        match outcome {
            Ok(()) => {}
            Err(Halt::ShutDown) => return,
            Err(Halt::Stop(stop)) => {
                self.persist_stop(customer_id, stop).await;
                return;
            }
        }
        if let Some(targets) = plan.review_targets {
            // Once spawned, the Review stage's blocking worker is awaited to
            // its end: a deletion half done is worse than a late shutdown.
            if self.shutting_down() {
                return;
            }
            run_review_worker_and_persist(
                Arc::clone(&self.store),
                Arc::clone(&self.policies_lock),
                Arc::clone(&self.packet_holds),
                Arc::clone(&self.agent_manager),
                Arc::clone(&self.endpoint_manager),
                customer_id,
                targets,
            )
            .await;
        }
    }

    /// Runs stages 2 to 4: uninstalls the senders, runs the Data Store step,
    /// and uninstalls the customer's own Data Stores.
    async fn uninstall_and_delete(&self, customer_id: u32) -> Result<(), Halt> {
        self.remove_senders(customer_id).await?;
        let mut shutdown = self.shutdown.clone();
        match data_store_step(&self.store, &self.agent_manager, &mut shutdown, customer_id).await {
            DataStoreStepOutcome::Completed => {}
            DataStoreStepOutcome::ShutDown => return Err(Halt::ShutDown),
            DataStoreStepOutcome::Stopped { reason, dispatched } => {
                let mut stop = Stop::new(reason);
                stop.waiting_for_data_store = true;
                stop.dispatched = Some(dispatched);
                return Err(stop.into());
            }
        }
        self.remove_data_stores(customer_id).await
    }

    /// Records the stop of the deletion, after waiting for the Data Stores
    /// sent to before a restart, since nothing else reads their results.
    async fn persist_stop(&self, customer_id: u32, stop: Stop) {
        // Settling the sent Data Stores may record results too.
        if self.shutting_down() {
            return;
        }
        let dispatched = if let Some(dispatched) = &stop.dispatched {
            dispatched.clone()
        } else {
            let mut shutdown = self.shutdown.clone();
            match settle_sent_data_stores(
                &self.store,
                &self.agent_manager,
                &mut shutdown,
                customer_id,
                &stop.reason,
            )
            .await
            {
                DataStoreStepOutcome::Completed => Vec::new(),
                DataStoreStepOutcome::ShutDown => return,
                DataStoreStepOutcome::Stopped { dispatched, .. } => dispatched,
            }
        };
        if self.shutting_down() {
            return;
        }
        if let Err(persist_error) = persist_stop(&self.store, customer_id, &stop, &dispatched) {
            error!(
                customer_id,
                "failed to persist the stop of customer data deletion: {persist_error:#}"
            );
        }
    }

    fn shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Runs `future` unless shutdown starts first, and returns its output, or
    /// `None` if shutdown started.
    async fn unless_shutdown<F: Future>(&self, future: F) -> Option<F::Output> {
        let mut shutdown = self.shutdown.clone();
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => None,
            output = future => Some(output),
        }
    }

    /// Waits one poll interval, or until shutdown starts.
    async fn pause(&self) -> Result<(), Halt> {
        self.unless_shutdown(tokio::time::sleep(STAGE_POLL_INTERVAL))
            .await
            .ok_or(Halt::ShutDown)
    }

    /// Stage 1: waits until every Sensor and Semi-supervised result of the
    /// job is terminal, and returns the error of the first `Failed` one.
    ///
    /// A result still `InProgress` one hour after the later of its
    /// `requested_at` and `started_at` is recorded `Failed`. Only shutdown
    /// ends the wait early.
    async fn wait_for_reports(
        &self,
        customer_id: u32,
        started_at: i64,
    ) -> Result<Option<String>, Halt> {
        loop {
            if self.shutting_down() {
                return Err(Halt::ShutDown);
            }
            match self.end_overdue_reports(customer_id, started_at) {
                Ok(Reports::Done(failure)) => return Ok(failure),
                Ok(Reports::Waiting) => {}
                Err(error) => warn!(
                    customer_id,
                    "reading the Sensor and Semi-supervised deletion results failed: {error:#}"
                ),
            }
            self.pause().await?;
        }
    }

    /// Records `Failed` every Sensor and Semi-supervised result past its
    /// hour, and returns whether every one is terminal.
    ///
    /// The write is a compare-and-swap against the job just read, so a
    /// report written in between is never overwritten; the write is then
    /// refused, and the next pass decides again.
    fn end_overdue_reports(&self, customer_id: u32, started_at: i64) -> anyhow::Result<Reports> {
        let store = read_store(&self.store)?;
        let map = store.customer_data_deletion_map();
        let old = map
            .get(customer_id)
            .with_context(|| format!("retrieving customer data deletion job {customer_id}"))?
            .ok_or_else(|| anyhow!("customer deletion job {customer_id} does not exist"))?;
        let now = timestamp_nanos()?;
        let mut new = old.clone();
        let mut overdue = false;
        for result in new.service_results.iter_mut().filter(|result| {
            is_remote_service(result.service)
                && result.status == CustomerDataDeletionStatus::InProgress
        }) {
            if result
                .requested_at
                .max(started_at)
                .saturating_add(REPORT_DEADLINE_NANOS)
                > now
            {
                continue;
            }
            let host = result.host_fqdns.first().map_or("", String::as_str);
            result.status = CustomerDataDeletionStatus::Failed;
            result.completed_at = Some(now);
            result.error = Some(format!("no deletion report from {host} within 1 hour"));
            overdue = true;
        }
        if overdue {
            if self.shutting_down() {
                return Ok(Reports::Waiting);
            }
            #[cfg(test)]
            tests::checkpoint(&store, tests::Stage::ReportTimeout, customer_id)?;
            map.update(&old, &new).with_context(|| {
                format!("recording the overdue deletion reports of customer {customer_id}")
            })?;
        }
        if new.service_results.iter().any(|result| {
            is_remote_service(result.service)
                && result.status == CustomerDataDeletionStatus::InProgress
        }) {
            return Ok(Reports::Waiting);
        }
        Ok(Reports::Done(first_failed_remote_result(&new)))
    }
}

/// Returns whether `target` is the package-id of Siro or `flared`, which every
/// customer shares.
fn is_shared_service_target(target: &str) -> bool {
    SHARED_SERVICE_KINDS
        .iter()
        .any(|kind| kind.package_id() == Some(target))
}

/// Returns the live attempts of customer modules on `hosts`: those whose
/// target is a module, other than Siro and `flared`, which every customer
/// shares and the deletion leaves in place, and the hosts' own system log
/// collectors.
///
/// No index of the ledger is keyed by host alone, so the records are
/// scanned, as `inFlightInstalls` scans them.
fn live_module_attempts(
    store: &RwLock<Store>,
    hosts: &[String],
) -> anyhow::Result<Vec<OperationAttempt>> {
    let store = read_store(store)?;
    let keep = |attempt: &OperationAttempt| {
        !attempt.is_terminal()
            && hosts.contains(&attempt.host)
            && MODULE_PACKAGE_IDS.contains(&attempt.target.as_str())
            && !is_shared_service_target(&attempt.target)
    };
    let mut candidates = Vec::new();
    for attempt in store.operation_attempt_map().iter(Direction::Forward, None) {
        let attempt = attempt.context("scanning the operation attempts")?;
        if keep(&attempt) {
            candidates.push(attempt);
        }
    }
    let candidates =
        crate::graphql::read_operator_installs(&store, candidates, keep).map_err(|error| {
            error!("cannot read the operator install attempts: {error:#}");
            anyhow!("reading the operation attempts: {error}")
        })?;
    let collectors = store.system_log_collector_map();
    let mut attempts = Vec::new();
    for attempt in candidates {
        if Some(attempt.target.as_str()) == AgentKind::LogCollector.package_id()
            && let Some(instance) = attempt.instance
            && collectors
                .get_by_instance(&attempt.host, instance)
                .context("reading the system log collectors")?
                .is_some()
        {
            continue;
        }
        attempts.push(attempt);
    }
    Ok(attempts)
}

/// Returns whether `attempt` is a removal that succeeded, whose row review's
/// finalizer drops.
fn removed_by(attempt: &OperationAttempt) -> bool {
    attempt.action == OperationAction::Remove
        && attempt.outcome == Some(OperationOutcome::Succeeded)
}

/// Returns whether `result` was recorded `Succeeded` because its host or its
/// Data Store was given up.
fn is_abandoned(result: &CustomerDataDeletionServiceResult) -> bool {
    result.status == CustomerDataDeletionStatus::Succeeded
        && result
            .error
            .as_deref()
            .is_some_and(|error| error.starts_with(ABANDONED_PREFIX))
}

/// Records in its host's progress that a call was made for `row`.
fn record_called(progress: &std::sync::Mutex<HashMap<String, HostProgress>>, row: &NumberedRow) {
    progress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(row.host.clone())
        .or_default()
        .remove_called = true;
}

/// Records `row` removed in its host's progress, if `remove` or
/// `give_up_removal` was called for it.
fn record_removed(
    progress: &std::sync::Mutex<HashMap<String, HostProgress>>,
    row: &NumberedRow,
    called: bool,
) {
    if called {
        progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(row.host.clone())
            .or_default()
            .removed
            .push(row.name());
    }
}

/// Returns the refusal of the Review stage while the customer's nodes still
/// hold the rows named in `rows`, each as `<host> <package_id> <instance>`.
fn installed_modules_message(rows: &[String]) -> String {
    format!(
        "the customer's nodes still hold installed modules: {}",
        rows.join(", ")
    )
}

fn is_remote_service(service: CustomerDataDeletionService) -> bool {
    matches!(
        service,
        CustomerDataDeletionService::Sensor | CustomerDataDeletionService::SemiSupervised
    )
}

/// Returns the error of the job's first `Failed` Sensor or Semi-supervised
/// result, if there is one.
fn first_failed_remote_result(job: &CustomerDataDeletionJob) -> Option<String> {
    job.service_results
        .iter()
        .find(|result| {
            is_remote_service(result.service) && result.status == CustomerDataDeletionStatus::Failed
        })
        .map(|result| {
            result
                .error
                .clone()
                .unwrap_or_else(|| format!("{:?} deletion failed", result.service))
        })
}

fn read_job(store: &RwLock<Store>, customer_id: u32) -> anyhow::Result<CustomerDataDeletionJob> {
    read_store(store)?
        .customer_data_deletion_map()
        .get(customer_id)
        .with_context(|| format!("retrieving customer data deletion job {customer_id}"))?
        .ok_or_else(|| anyhow!("customer deletion job {customer_id} does not exist"))
}

/// Records the stop of a deletion: sets `Failed` the job's `InProgress`
/// Review result and every `Failed` Data Store result not in `dispatched`,
/// with "stopped before this part: <the reason>", and every `ModuleRemoval`
/// result not yet terminal, with the text `stop` gives its host.
///
/// Results already dispatched keep their state until reported: an
/// `InProgress` Data Store result was sent before it was recorded so.
fn persist_stop(
    store: &RwLock<Store>,
    customer_id: u32,
    stop: &Stop,
    dispatched: &[String],
) -> anyhow::Result<()> {
    let job = read_job(store, customer_id)?;
    let message = format!("stopped before this part: {}", stop.reason);
    let mut failures = Vec::new();
    for result in &job.service_results {
        let (host, error) = match (result.service, result.status) {
            (CustomerDataDeletionService::Review, CustomerDataDeletionStatus::InProgress) => {
                (None, message.clone())
            }
            (CustomerDataDeletionService::DataStore, CustomerDataDeletionStatus::Failed) => {
                match result.host_fqdns.first() {
                    Some(server_name) if !dispatched.contains(server_name) => {
                        (Some(server_name.as_str()), message.clone())
                    }
                    _ => continue,
                }
            }
            (
                CustomerDataDeletionService::ModuleRemoval,
                CustomerDataDeletionStatus::InProgress,
            ) => {
                let Some(host) = result.host_fqdns.first() else {
                    continue;
                };
                (Some(host.as_str()), stop.module_removal_error(host))
            }
            _ => continue,
        };
        if let Err(error) = persist_terminal(
            store,
            customer_id,
            result.service,
            host,
            CustomerDataDeletionStatus::Failed,
            Some(&error),
        ) {
            failures.push(format!("{:?}: {error:#}", result.service));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!("{}", failures.join("; "))
    }
}

fn persist_review_terminal(
    store: &RwLock<Store>,
    customer_id: u32,
    status: CustomerDataDeletionStatus,
    error_message: Option<&str>,
) -> anyhow::Result<()> {
    persist_terminal(
        store,
        customer_id,
        CustomerDataDeletionService::Review,
        None,
        status,
        error_message,
    )
}

/// Records a terminal `status` on one result of the job, keeping its
/// `requested_at`, and tries once more if that fails.
///
/// `host` names the result's only host FQDN; the Review result, of which a
/// job has one, is found without it.
fn persist_terminal(
    store: &RwLock<Store>,
    customer_id: u32,
    service: CustomerDataDeletionService,
    host: Option<&str>,
    status: CustomerDataDeletionStatus,
    error_message: Option<&str>,
) -> anyhow::Result<()> {
    let completed_at = timestamp_nanos()?;
    let mut last_error = None;
    for _ in 1..=TERMINAL_STATUS_UPDATE_ATTEMPTS {
        match persist_terminal_once(
            store,
            customer_id,
            service,
            host,
            status,
            completed_at,
            error_message,
        ) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.expect("two terminal persistence attempts always produce an error"))
}

fn persist_terminal_once(
    store: &RwLock<Store>,
    customer_id: u32,
    service: CustomerDataDeletionService,
    host: Option<&str>,
    status: CustomerDataDeletionStatus,
    completed_at: i64,
    error_message: Option<&str>,
) -> anyhow::Result<()> {
    let store = read_store(store)?;
    #[cfg(test)]
    tests::checkpoint(&store, tests::Stage::PersistTerminal, customer_id)?;
    let job = store
        .customer_data_deletion_map()
        .get(customer_id)?
        .ok_or_else(|| anyhow!("customer deletion job {customer_id} does not exist"))?;
    let mut result = job
        .service_results
        .into_iter()
        .find(|result| {
            result.service == service
                && host
                    .is_none_or(|host| result.host_fqdns.first().map(String::as_str) == Some(host))
        })
        .ok_or_else(|| {
            anyhow!("customer deletion job {customer_id} has no {service:?} result for {host:?}")
        })?;
    result.status = status;
    result.completed_at = Some(completed_at);
    result.error = error_message.map(str::to_owned);
    store
        .customer_data_deletion_map()
        .update_service(customer_id, &result)
        .with_context(|| format!("updating {service:?} customer deletion result"))
}

#[cfg(test)]
mod tests;
