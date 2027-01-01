//! The packet holds of each customer, keyed by customer ID.
//!
//! A hold marks a time range whose packets the listed sensors must not delete,
//! until someone removes it. A sensor accepts holds only up to a limit, so
//! every listed sensor is asked before a hold is stored, and one that took a
//! hold that is not stored is asked to release it.
//!
//! The `packet_holds` table is authoritative: after a change, the agent
//! manager is told to send each sensor of the hold its complete list. The
//! table checks neither whose a sensor is nor whether the end has passed;
//! that is done here.

use std::{
    collections::HashSet,
    ops::Range,
    sync::{Arc, RwLock},
    time::Duration,
};

use async_graphql::{
    Context, ErrorExtensions, InputObject, Object, Result, SimpleObject, StringNumber, Value,
    types::ID,
};
use futures::future::join_all;
use review_database::{self as database, PacketHoldError, SensorCustomerParts, Store};
use tokio::time::timeout;
use tracing::{error, info, warn};
use uuid::Uuid;

use super::customer_access::{check_customer_membership, customer_sensor_names};
use super::customer_deletion_guard;
use super::customer_network::parse_customer_id;
use super::dai::{coded, object};
use super::store_failure::store_failure;
use super::timestamp::Timestamp;
use super::{Role, RoleGuard};
use crate::auth::{Caller, MtlsIdentity};
use crate::backend::{self, AcceptedPacketHold, PacketHoldFailure, SharedAgentManager};
use crate::maintenance::MutationAdmission;

mod closed_times;
mod extraction;
mod operations;
mod storage_status;

pub(super) use closed_times::{PacketClosedTimeQuery, UnreadableTime, unreadable_times};
pub(super) use extraction::part_urls_default_is_valid;
pub(super) use extraction::{PacketExtractionMutation, PacketExtractionQuery};
pub(crate) use operations::PacketHoldOperations;
pub(super) use storage_status::PacketStorageStatusQuery;

const PACKET_HOLD_SENSORS_EMPTY: &str = "PACKET_HOLD_SENSORS_EMPTY";
const PACKET_HOLD_SENSOR_DUPLICATED: &str = "PACKET_HOLD_SENSOR_DUPLICATED";
const PACKET_HOLD_RANGE_INVALID: &str = "PACKET_HOLD_RANGE_INVALID";
const PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER: &str = "PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER";
const PACKET_HOLD_RANGE_NOT_OWNED: &str = "PACKET_HOLD_RANGE_NOT_OWNED";
const PACKET_HOLD_FAILED: &str = "PACKET_HOLD_FAILED";
const PACKET_HOLD_NOT_FOUND: &str = "PACKET_HOLD_NOT_FOUND";

/// How long a sensor has to answer a request. The agent manager gets as long
/// to start sending changed lists.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(super) struct PacketHoldQuery;

#[Object]
impl PacketHoldQuery {
    /// All packet holds of the customer, the latest mark first, or an empty
    /// list if it has none.
    ///
    /// System Administrators, Security Administrators, Security Managers and
    /// Security Monitors can use the query.
    ///
    /// A caller scoped to customers may read only those of a customer in
    /// scope.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn packet_holds(&self, ctx: &Context<'_>, customer_id: ID) -> Result<Vec<PacketHold>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        let mut holds = store
            .packet_holds_map()
            .list(customer_id)
            .map_err(|e| store_failure("cannot read the packet holds", &e))?;
        // Stable, so that marks of the same time keep the order of their IDs.
        holds.sort_by_key(|hold| std::cmp::Reverse(hold.marked_at));
        Ok(holds.into_iter().map(Into::into).collect())
    }
}

#[derive(Default)]
pub(super) struct PacketHoldMutation;

#[Object]
impl PacketHoldMutation {
    /// Marks a time range whose packets the listed sensors must not delete,
    /// until the hold is removed, and returns the hold and the answer of each
    /// sensor.
    ///
    /// Every listed sensor is asked at the same time to hold the range, and
    /// the hold is stored only if all accept. Otherwise nothing is stored, and
    /// each sensor that accepted, or whose answer is not known, is asked to
    /// release it. The hold is stored also when a sensor lacks packets of a
    /// part of the range; `remaining` tells which parts it still has.
    ///
    /// `account` is the account name of the user who makes the hold, as the
    /// caller knows it; it is stored trimmed as `markedBy`, and an empty one
    /// is refused.
    ///
    /// Additions and removals of one customer's holds run one at a time, so a
    /// call may wait for others. A call goes on to its end if its caller
    /// disconnects. A caller scoped to customers may add a hold only to a
    /// customer in scope.
    ///
    /// A refused call stores nothing and has one of these error codes in
    /// `extensions.code`; if several apply, any one of them is returned:
    ///
    /// - `PACKET_HOLD_SENSORS_EMPTY`: no sensor is listed.
    /// - `PACKET_HOLD_SENSOR_DUPLICATED`: a sensor is listed twice. The
    ///   `sensor` extension holds it.
    /// - `PACKET_HOLD_RANGE_INVALID`: the start is not before the end, the end
    ///   is later than now, or the start is before 1970.
    /// - `PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER`: a sensor is not a sensor name
    ///   of the customer: one that a node whose applied profile belongs to the
    ///   customer gives to its events, excluding sensors marked as moved after
    ///   a restore. The `sensor` extension holds it.
    /// - `PACKET_HOLD_RANGE_NOT_OWNED`: a sensor did not belong to the
    ///   customer for the whole range, because it belonged to another customer
    ///   or was not registered yet. The `sensor` extension holds it, the first
    ///   such sensor in the order given, and `parts` the parts of the range in
    ///   which it belonged to the customer, each as `{ start, end }`, empty if
    ///   there is none.
    /// - `PACKET_HOLD_FAILED`: a sensor did not accept the hold. The `sensors`
    ///   extension lists each sensor that failed as `{ sensor, reason }`, with
    ///   further values for some reasons, which are listed below.
    /// - `CUSTOMER_DELETION_IN_PROGRESS`: a data deletion of the customer is
    ///   unfinished, also while it is stopped, or started while the sensors
    ///   were asked, whatever they answered.
    ///
    /// With `PACKET_HOLD_FAILED`, the `reason` of a sensor is one of these:
    ///
    /// - `LIMIT_EXCEEDED`: the hold would exceed the sensor's limit. The entry
    ///   also has four sizes in bytes, as decimal strings: `heldBytes`, held
    ///   now; `requiredBytes`, held with this hold; `limitBytes`; and
    ///   `unlistedBytes`, how much of `heldBytes` only unlisted holds keep,
    ///   which the sensor still has although the list it was sent lacks them.
    /// - `NOT_CONNECTED`: the sensor is not connected.
    /// - `NO_ANSWER`: the sensor did not answer within 10 seconds.
    /// - `UNSUPPORTED`: the sensor or the manager does not support holds.
    /// - `ERROR`: anything else. The entry also has the text in `message`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn insert_packet_hold(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        hold: PacketHoldInput,
        account: String,
    ) -> Result<InsertPacketHoldResult> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let account = account.trim();
        if account.is_empty() {
            return Err("the account that makes the hold must not be empty".into());
        }
        let range = hold.check()?;
        let addition = Addition {
            customer_id,
            hold,
            range,
            account: account.to_string(),
        };
        run(ctx, |change| change.add(addition)).await
    }

    /// Removes a packet hold of the customer, and returns the removed hold's
    /// ID.
    ///
    /// The hold is removed whether or not its sensors are connected or still
    /// belong to the customer. Each of them is then asked to release it. A
    /// sensor this does not reach keeps the hold for 24 more hours in which it
    /// is connected.
    ///
    /// Additions and removals of one customer's holds run one at a time, so a
    /// call may wait for others. A call goes on to its end if its caller
    /// disconnects. A caller scoped to customers may remove only a hold of a
    /// customer in scope.
    ///
    /// A refused call changes nothing and has one of these error codes in
    /// `extensions.code`; if several apply, any one of them is returned:
    ///
    /// - `PACKET_HOLD_NOT_FOUND`: the customer has no hold with this `id`,
    ///   also when another customer has one.
    /// - `CUSTOMER_DELETION_IN_PROGRESS`: a data deletion of the customer is
    ///   unfinished, also while it is stopped.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_packet_hold(&self, ctx: &Context<'_>, customer_id: ID, id: ID) -> Result<ID> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        // No customer has a hold whose ID is not a UUID.
        let id = Uuid::parse_str(id.as_str()).map_err(|_| not_found())?;
        run(ctx, move |change| change.remove(customer_id, id)).await?;
        Ok(ID(id.to_string()))
    }
}

/// A mark on a time range whose packets the listed sensors must not delete.
///
/// A sensor deletes its oldest packets when its disk fills up. It keeps those
/// of a hold until the hold is removed.
#[derive(SimpleObject)]
struct PacketHold {
    /// The ID of the hold, a UUID.
    id: ID,
    /// The names of the sensors that keep the packets, in the order they were
    /// given: the sensor names that events carry, such as
    /// `piglet.sensor.example.com`. A sensor may since have been removed or
    /// moved to another customer.
    sensors: Vec<String>,
    /// The start of the time range, which is in the range.
    start: Timestamp,
    /// The end of the time range, which is not in the range.
    end: Timestamp,
    /// A text on the hold; may be empty.
    memo: String,
    /// The account that made the hold.
    marked_by: String,
    /// When the hold was made.
    marked_at: Timestamp,
}

impl From<database::PacketHold> for PacketHold {
    fn from(hold: database::PacketHold) -> Self {
        Self {
            id: ID(hold.id.to_string()),
            sensors: hold.sensors,
            start: hold.start.into(),
            end: hold.end.into(),
            memo: hold.memo,
            marked_by: hold.marked_by,
            marked_at: hold.marked_at.into(),
        }
    }
}

/// The sensors, the time range and the memo of a packet hold to add.
#[derive(InputObject)]
struct PacketHoldInput {
    /// The names of the sensors that must keep the packets, at least one and
    /// each once: the sensor names that events carry, such as
    /// `piglet.sensor.example.com`. A sensor of every role is accepted,
    /// because a collector that was an integrated sensor before may still
    /// have packets.
    sensors: Vec<String>,
    /// The start of the time range, which is in the range; not before 1970.
    start: Timestamp,
    /// The end of the time range, which is not in the range; not later than
    /// now.
    end: Timestamp,
    /// A text on the hold; may be empty.
    memo: String,
}

impl PacketHoldInput {
    /// Checks what can be checked without the store, and returns the time
    /// range in nanoseconds since 1970.
    ///
    /// # Errors
    ///
    /// Returns `PACKET_HOLD_SENSORS_EMPTY`, `PACKET_HOLD_SENSOR_DUPLICATED` or
    /// `PACKET_HOLD_RANGE_INVALID`.
    fn check(&self) -> Result<Range<i64>> {
        if self.sensors.is_empty() {
            return Err(coded(
                "a packet hold must list at least one sensor".to_string(),
                PACKET_HOLD_SENSORS_EMPTY,
            ));
        }
        let mut seen = HashSet::with_capacity(self.sensors.len());
        if let Some(sensor) = self.sensors.iter().find(|sensor| !seen.insert(*sensor)) {
            return Err(sensor_error(
                format!("the sensor {sensor:?} is listed twice"),
                PACKET_HOLD_SENSOR_DUPLICATED,
                sensor,
            ));
        }
        let (start, end) = (*self.start, *self.end);
        let invalid = |reason| Err(coded(reason, PACKET_HOLD_RANGE_INVALID));
        if start >= end {
            return invalid(format!("the start {start} is not before the end {end}"));
        }
        if end > jiff::Timestamp::now() {
            return invalid(format!("the end {end} is later than now"));
        }
        if start < jiff::Timestamp::UNIX_EPOCH {
            return invalid(format!("the start {start} is before 1970"));
        }
        Ok(to_nanos(start)?..to_nanos(end)?)
    }
}

/// The hold that was added, and the answer of each of its sensors.
#[derive(SimpleObject)]
struct InsertPacketHoldResult {
    /// The hold as it was stored.
    hold: PacketHold,
    /// The answer of each sensor of the hold, in the order they were given.
    sensors: Vec<PacketHoldSensor>,
}

/// The answer of a sensor that accepted a packet hold.
#[derive(SimpleObject)]
struct PacketHoldSensor {
    /// The sensor name.
    sensor: String,
    /// All bytes the sensor now holds, those of its other holds included.
    held_bytes: StringNumber<u64>,
    /// The parts of the hold's range for which the sensor still has packets,
    /// in order of time. The packets of a part of the range that is missing
    /// were already deleted or never stored. Time in which the sensor was
    /// stopped is missing too.
    remaining: Vec<PacketTimeRange>,
}

impl PacketHoldSensor {
    fn new(sensor: String, answer: AcceptedPacketHold) -> Self {
        Self {
            sensor,
            held_bytes: StringNumber(answer.held_bytes),
            remaining: answer
                .remaining
                .into_iter()
                .map(|range| PacketTimeRange {
                    start: range.start.into(),
                    end: range.end.into(),
                })
                .collect(),
        }
    }
}

/// A range of time.
#[derive(SimpleObject)]
struct PacketTimeRange {
    /// The start, which is in the range.
    start: Timestamp,
    /// The end, which is not in the range.
    end: Timestamp,
}

/// A hold to add, checked by [`PacketHoldInput::check`].
struct Addition {
    customer_id: u32,
    hold: PacketHoldInput,
    /// The time range of `hold`, in nanoseconds since 1970.
    range: Range<i64>,
    account: String,
}

/// Runs the change of packet holds `change` makes, to its end also if the
/// caller disconnects.
async fn run<T, F>(ctx: &Context<'_>, change: impl FnOnce(HoldChange) -> F) -> Result<T>
where
    T: Send + 'static,
    F: Future<Output = Result<T>> + Send + 'static,
{
    let operations = ctx.data::<Arc<PacketHoldOperations>>()?;
    let admission = ctx
        .data_opt::<MutationAdmission>()
        .and_then(MutationAdmission::share);
    let change = change(HoldChange {
        store: Arc::clone(ctx.data::<Arc<RwLock<Store>>>()?),
        manager: Arc::clone(ctx.data::<SharedAgentManager>()?),
        operations: Arc::clone(operations),
        caller: Caller(ctx.data_opt::<MtlsIdentity>()).to_string(),
        role: ctx
            .data_opt::<RoleGuard>()
            .map(|RoleGuard::Role(role)| *role),
    });
    operations
        .run(async move {
            // The mutation counts as running until the change is done.
            let _admission = admission;
            change.await
        })
        .await
        .unwrap_or_else(|| {
            Err(store_failure(
                "cannot change the packet holds",
                &anyhow::anyhow!("the change ended before it was done"),
            ))
        })
}

/// What an addition or a removal of a packet hold works with.
struct HoldChange {
    store: Arc<RwLock<Store>>,
    manager: SharedAgentManager,
    operations: Arc<PacketHoldOperations>,
    /// The caller and its role, for the log.
    caller: String,
    role: Option<Role>,
}

impl HoldChange {
    async fn add(self, addition: Addition) -> Result<InsertPacketHoldResult> {
        let customer_id = addition.customer_id;
        let _guard = self.operations.lock(customer_id).await;
        self.check_addition(&addition)?;

        // The sensors are told of the hold before it is stored, so its ID is
        // chosen here.
        let id = Uuid::new_v4();
        let range = backend::PacketTimeRange {
            start: *addition.hold.start,
            end: *addition.hold.end,
        };
        let answers = join_all(addition.hold.sensors.iter().map(async |sensor| {
            let answer = timeout(
                ANSWER_TIMEOUT,
                self.manager.hold_packets(sensor, id, &range),
            )
            .await
            .unwrap_or(Err(PacketHoldFailure::NoAnswer));
            (sensor.clone(), answer)
        }))
        .await;

        let mut accepted = Vec::new();
        let mut failures = Vec::new();
        for (sensor, answer) in answers {
            match answer {
                Ok(answer) => accepted.push((sensor, answer)),
                Err(failure) => failures.push((sensor, failure)),
            }
        }
        let stored = if failures.is_empty() {
            self.store_hold(id, addition)
        } else {
            Err(self.refusal_of_failures(customer_id, &failures))
        };
        let hold = match stored {
            Ok(hold) => hold,
            Err(refusal) => {
                let holders: Vec<&str> = accepted
                    .iter()
                    .map(|(sensor, _)| sensor)
                    .chain(
                        failures
                            .iter()
                            .filter(|(_, failure)| may_hold(failure))
                            .map(|(sensor, _)| sensor),
                    )
                    .map(String::as_str)
                    .collect();
                self.release(id, &holders).await;
                return Err(refusal);
            }
        };
        tell_packet_holds_changed(&self.manager, &hold.sensors).await;
        self.log(&format!(
            "Packet hold {id} of customer {customer_id} has been added"
        ));
        Ok(InsertPacketHoldResult {
            hold: hold.into(),
            sensors: accepted
                .into_iter()
                .map(|(sensor, answer)| PacketHoldSensor::new(sensor, answer))
                .collect(),
        })
    }

    async fn remove(self, customer_id: u32, id: Uuid) -> Result<()> {
        let _guard = self.operations.lock(customer_id).await;
        let hold = {
            let _no_deletion_starts = self.operations.block_deletion_start();
            let store = self.store();
            customer_deletion_guard::check_customers(&store, [customer_id])?;
            store
                .packet_holds_map()
                .remove(customer_id, id)
                .map_err(|e| match e.downcast_ref::<PacketHoldError>() {
                    Some(PacketHoldError::NotFound { .. }) => not_found(),
                    _ => store_failure("cannot remove a packet hold", &e),
                })?
        };
        let sensors: Vec<&str> = hold.sensors.iter().map(String::as_str).collect();
        self.release(id, &sensors).await;
        tell_packet_holds_changed(&self.manager, &hold.sensors).await;
        self.log(&format!(
            "Packet hold {id} of customer {customer_id} has been removed"
        ));
        Ok(())
    }

    /// Checks what an addition must fulfil before any sensor is asked.
    fn check_addition(&self, addition: &Addition) -> Result<()> {
        let customer_id = addition.customer_id;
        let store = self.store();
        customer_deletion_guard::check_customers(&store, [customer_id])?;
        check_sensors(
            &store,
            customer_id,
            &addition.hold.sensors,
            PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER,
        )?;
        for sensor in &addition.hold.sensors {
            let owned = sensor_parts(&store, customer_id, sensor, addition.range.clone())?;
            if owned.parts != [addition.range.clone()] {
                return Err(range_not_owned(customer_id, sensor, &owned.parts));
            }
        }
        Ok(())
    }

    /// Returns the refusal of an addition for which the sensors in `failures`
    /// did not accept the hold: that a deletion of the customer's data started
    /// while they were asked, or else which sensors failed.
    fn refusal_of_failures(
        &self,
        customer_id: u32,
        failures: &[(String, PacketHoldFailure)],
    ) -> async_graphql::Error {
        customer_deletion_guard::check_customers(&self.store(), [customer_id])
            .err()
            .unwrap_or_else(|| hold_failed(failures))
    }

    /// Stores the hold of `addition`, which every sensor accepted as `id`.
    fn store_hold(&self, id: Uuid, addition: Addition) -> Result<database::PacketHold> {
        let customer_id = addition.customer_id;
        let hold = database::PacketHold {
            id,
            sensors: addition.hold.sensors,
            start: addition.hold.start.into(),
            end: addition.hold.end.into(),
            memo: addition.hold.memo,
            marked_by: addition.account,
            marked_at: jiff::Timestamp::now(),
        };
        // A deletion can start again only once the hold is stored. It removes
        // the hold when it gets the lock of the customer.
        let _no_deletion_starts = self.operations.block_deletion_start();
        let store = self.store();
        customer_deletion_guard::check_customers(&store, [customer_id])?;
        #[cfg(test)]
        self.operations.run_before_store();
        store
            .packet_holds_map()
            .add(customer_id, &hold)
            .map_err(|e| store_failure("cannot store a packet hold", &e))?;
        Ok(hold)
    }

    /// Asks each of `sensors`, at the same time, to release the hold `id`. A
    /// release that does not arrive is logged.
    async fn release(&self, id: Uuid, sensors: &[&str]) {
        join_all(sensors.iter().map(async |sensor| {
            match timeout(ANSWER_TIMEOUT, self.manager.release_packets(sensor, id)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!("cannot ask {sensor} to release packet hold {id}: {e:#}"),
                Err(_) => warn!("{sensor} did not answer the release of packet hold {id}"),
            }
        }))
        .await;
    }

    fn store(&self) -> std::sync::RwLockReadGuard<'_, Store> {
        self.store
            .read()
            .unwrap_or_else(|e| panic!("RwLock poisoned: {e}"))
    }

    fn log(&self, message: &str) {
        info!(
            caller = %self.caller,
            role = self.role.map(tracing::field::debug),
            "{message}"
        );
    }
}

/// Tells `manager` that the packet holds of `sensors` changed. The change is
/// stored, so a failure is logged only.
pub(crate) async fn tell_packet_holds_changed(manager: &SharedAgentManager, sensors: &[String]) {
    match timeout(ANSWER_TIMEOUT, manager.packet_holds_changed(sensors)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => error!("cannot send {sensors:?} their packet holds: {e:#}"),
        Err(_) => error!("cannot send {sensors:?} their packet holds: it took too long"),
    }
}

/// Returns whether a sensor whose answer was `failure` may have taken the
/// hold all the same.
fn may_hold(failure: &PacketHoldFailure) -> bool {
    match failure {
        PacketHoldFailure::NoAnswer | PacketHoldFailure::Other(_) => true,
        PacketHoldFailure::LimitExceeded { .. }
        | PacketHoldFailure::NotConnected
        | PacketHoldFailure::Unsupported => false,
    }
}

/// Checks that every entry of `sensors` is a sensor name of customer
/// `customer_id`, refusing the first that is not.
///
/// # Errors
///
/// Returns an error with `code` for that sensor, and one without if the nodes
/// cannot be read.
fn check_sensors(
    store: &Store,
    customer_id: u32,
    sensors: &[String],
    code: &'static str,
) -> Result<()> {
    if sensors.is_empty() {
        return Ok(());
    }
    let names = customer_sensor_names(store, customer_id)?;
    match sensors.iter().find(|sensor| !names.contains(*sensor)) {
        Some(sensor) => Err(sensor_error(
            format!("{sensor:?} is not a sensor name of customer {customer_id}"),
            code,
            sensor,
        )),
        None => Ok(()),
    }
}

/// Returns the parts of `range`, in nanoseconds since 1970, in which `sensor`
/// belonged to customer `customer_id`, and since when it is registered.
fn sensor_parts(
    store: &Store,
    customer_id: u32,
    sensor: &str,
    range: Range<i64>,
) -> Result<SensorCustomerParts> {
    store
        .sensor_customers_map()
        .parts(customer_id, sensor, range)
        .map_err(|e| store_failure("cannot read the customers of a sensor", &e))
}

fn to_nanos(time: jiff::Timestamp) -> Result<i64> {
    database::timestamp::to_i64_nanos(time)
        .map_err(|_| "the time is outside the supported range".into())
}

fn from_nanos(nanos: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_nanosecond(i128::from(nanos)).expect("jiff spans every `i64` nanosecond")
}

fn time_ranges(ranges: &[Range<i64>]) -> Vec<PacketTimeRange> {
    ranges
        .iter()
        .map(|range| PacketTimeRange {
            start: from_nanos(range.start).into(),
            end: from_nanos(range.end).into(),
        })
        .collect()
}

fn sensor_error(message: String, code: &'static str, sensor: &str) -> async_graphql::Error {
    coded(message, code).extend_with(|_, extensions| extensions.set("sensor", sensor))
}

fn not_found() -> async_graphql::Error {
    coded("no such packet hold".to_string(), PACKET_HOLD_NOT_FOUND)
}

fn range_not_owned(customer_id: u32, sensor: &str, parts: &[Range<i64>]) -> async_graphql::Error {
    let parts = parts
        .iter()
        .map(|part| {
            object([
                ("start", Value::from(from_nanos(part.start).to_string())),
                ("end", Value::from(from_nanos(part.end).to_string())),
            ])
        })
        .collect();
    sensor_error(
        format!("{sensor:?} did not belong to customer {customer_id} for the whole time range"),
        PACKET_HOLD_RANGE_NOT_OWNED,
        sensor,
    )
    .extend_with(|_, extensions| extensions.set("parts", Value::List(parts)))
}

/// Returns the `PACKET_HOLD_FAILED` refusal, whose `sensors` extension lists
/// each of `failures`.
fn hold_failed(failures: &[(String, PacketHoldFailure)]) -> async_graphql::Error {
    let names: Vec<&str> = failures.iter().map(|(name, _)| name.as_str()).collect();
    let message = format!(
        "the packet hold was not stored, because these sensors did not accept it: {}",
        names.join(", ")
    );
    let sensors = failures
        .iter()
        .map(|(sensor, failure)| failure_value(sensor, failure))
        .collect();
    coded(message, PACKET_HOLD_FAILED)
        .extend_with(|_, extensions| extensions.set("sensors", Value::List(sensors)))
}

/// Returns an entry of the `sensors` extension of [`hold_failed`].
fn failure_value(sensor: &str, failure: &PacketHoldFailure) -> Value {
    let entry = |reason: &str| [("sensor", Value::from(sensor)), ("reason", reason.into())];
    let bytes = |bytes: &u64| Value::from(bytes.to_string());
    match failure {
        PacketHoldFailure::LimitExceeded {
            held_bytes,
            required_bytes,
            limit_bytes,
            unlisted_bytes,
        } => {
            let [sensor, reason] = entry("LIMIT_EXCEEDED");
            object([
                sensor,
                reason,
                ("heldBytes", bytes(held_bytes)),
                ("requiredBytes", bytes(required_bytes)),
                ("limitBytes", bytes(limit_bytes)),
                ("unlistedBytes", bytes(unlisted_bytes)),
            ])
        }
        PacketHoldFailure::NotConnected => object(entry("NOT_CONNECTED")),
        PacketHoldFailure::NoAnswer => object(entry("NO_ANSWER")),
        PacketHoldFailure::Unsupported => object(entry("UNSUPPORTED")),
        PacketHoldFailure::Other(e) => {
            let [sensor, reason] = entry("ERROR");
            object([sensor, reason, ("message", Value::from(format!("{e:#}")))])
        }
    }
}

#[cfg(test)]
mod tests;
