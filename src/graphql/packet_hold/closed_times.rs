//! The times in which a sensor of a customer belonged to another one.

use std::{collections::HashSet, ops::Range};

use async_graphql::{Context, Object, Result, SimpleObject, types::ID};
use review_database::{SensorCustomerParts, Store};

use super::{
    PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER, PacketTimeRange, check_sensors, from_nanos, sensor_parts,
    time_ranges,
};
use crate::graphql::{
    Role, RoleGuard, customer_access::check_customer_membership,
    customer_network::parse_customer_id, timestamp::Timestamp,
};

/// All time a history of customers can tell of, in nanoseconds since 1970.
pub(super) const ALL_TIME: Range<i64> = i64::MIN..i64::MAX;

#[derive(Default)]
pub(in crate::graphql) struct PacketClosedTimeQuery;

#[Object]
impl PacketClosedTimeQuery {
    /// The times in which sensors that belong to the customer now belonged to
    /// another customer, whose packets this customer can't hold or extract.
    /// This query covers packets only. For traffic records, statistics and
    /// detections, use `customerSensorTimes`.
    ///
    /// The answer has one entry per sensor, in the order given, a sensor
    /// named twice once. An empty list gives an empty answer.
    ///
    /// The answer comes from the history of customers this server keeps. No
    /// sensor is asked, and it says neither whether a sensor has or had
    /// packets of such a time nor whose the time was.
    ///
    /// A caller scoped to customers may name only a customer in scope. For
    /// every caller, a sensor that is not a sensor name of the customer now
    /// refuses the whole query. A sensor name of the customer is one that a
    /// node whose applied profile belongs to the customer gives to its
    /// events, excluding sensors marked as moved after a restore. The refusal
    /// has this error code in `extensions.code`:
    ///
    /// - `PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER`: a sensor is not a sensor name
    ///   of the customer. The `sensor` extension holds it.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn packet_closed_times(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        sensors: Vec<String>,
    ) -> Result<Vec<SensorClosedTimes>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        check_sensors(
            &store,
            customer_id,
            &sensors,
            PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER,
        )?;

        let now = review_database::timestamp::to_i64_nanos(jiff::Timestamp::now())
            .map_err(|_| "the current time is outside the supported range")?;
        let mut seen = HashSet::new();
        sensors
            .iter()
            .filter(|sensor| seen.insert(sensor.as_str()))
            .map(|sensor| closed_times(&store, customer_id, sensor, now))
            .collect()
    }
}

/// The times in which a sensor belonged to another customer.
#[derive(SimpleObject)]
struct SensorClosedTimes {
    /// The sensor name that events carry, such as
    /// `piglet.sensor.example.com`.
    sensor: String,
    /// Since when this server knows the sensor name. Packets from before
    /// can't be held or extracted by anyone, because it is not known whose
    /// they are. Null if there is no such limit.
    registered_at: Option<Timestamp>,
    /// From `registeredAt`, or from 1970 without it, until now, the ranges in
    /// which the sensor belonged to another customer, in order of time,
    /// joined where they touch. Empty for a sensor that never moved.
    closed: Vec<PacketTimeRange>,
}

/// Returns the times until `now` in which `sensor`, which belongs to customer
/// `customer_id` now, belonged to another customer.
fn closed_times(
    store: &Store,
    customer_id: u32,
    sensor: &str,
    now: i64,
) -> Result<SensorClosedTimes> {
    let owned = sensor_parts(store, customer_id, sensor, 0..now)?;
    Ok(SensorClosedTimes {
        sensor: sensor.to_string(),
        registered_at: owned.registered_since.map(|time| from_nanos(time).into()),
        closed: time_ranges(&closed(&owned, &(0..now))),
    })
}

/// Returns the ranges of `range` from the registration on that are not in the
/// parts of `owned`, which are those of `range`.
pub(super) fn closed(owned: &SensorCustomerParts, range: &Range<i64>) -> Vec<Range<i64>> {
    let mut start = owned
        .registered_since
        .map_or(range.start, |since| since.max(range.start));
    let mut closed = Vec::new();
    for part in &owned.parts {
        if start < part.start {
            closed.push(start..part.start);
        }
        start = part.end;
    }
    if start < range.end {
        closed.push(start..range.end);
    }
    closed
}

/// A time whose records of a sensor the customer that has the sensor now may
/// not read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::graphql) struct UnreadableTime {
    /// The first nanosecond, or `None` if the time has no beginning.
    pub(in crate::graphql) start: Option<jiff::Timestamp>,
    /// The nanosecond after the last, or `None` if the time has no end.
    pub(in crate::graphql) end: Option<jiff::Timestamp>,
}

/// Returns, in order of time, the times whose records of `sensor`, which
/// belongs to customer `customer_id` now, the customer may not read.
///
/// They are the times in which the sensor belonged to another customer. The
/// time before its registration is one of them unless the customer had the
/// sensor first.
///
/// # Errors
///
/// Returns an error if the history of the sensor cannot be read.
pub(in crate::graphql) fn unreadable_times(
    store: &Store,
    customer_id: u32,
    sensor: &str,
) -> Result<Vec<UnreadableTime>> {
    let owned = sensor_parts(store, customer_id, sensor, ALL_TIME)?;
    let mut closed = closed(&owned, &ALL_TIME);
    // A closed time that starts with the registration is that of another first
    // customer.
    if let Some(first) = closed.first_mut()
        && owned.registered_since == Some(first.start)
    {
        first.start = ALL_TIME.start;
    }
    Ok(closed
        .into_iter()
        .map(|range| UnreadableTime {
            start: (range.start != ALL_TIME.start).then(|| from_nanos(range.start)),
            end: (range.end != ALL_TIME.end).then(|| from_nanos(range.end)),
        })
        .collect())
}
