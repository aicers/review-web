//! The sensors a customer has or had, with the times whose records it may see.

use std::collections::HashSet;

use anyhow::Context as _;
use async_graphql::{Context, ID, Result, SimpleObject};
use review_database::CustomerSensor;

use crate::graphql::store_failure::StoreResultExt;
use crate::graphql::{
    customer_access::{is_member, users_customers},
    timestamp::Timestamp,
};

#[cfg(test)]
mod tests;

/// A sensor a customer has or had, and the times whose records it may see.
#[derive(SimpleObject)]
pub(super) struct CustomerSensorTimes {
    /// One of the customers asked for.
    customer_id: ID,
    /// The sensor name, as events and records carry it.
    sensor: String,
    /// Whether the sensor belongs to the customer now.
    current: bool,
    /// The times whose records this customer may see, in order of time and
    /// joined where they touch. The time before registration belongs only to
    /// the customer that had the sensor first. Empty if the customer's data
    /// was deleted while one of its nodes still has the sensor's name: none
    /// of the records may be seen then. A marked sensor keeps `current` false
    /// even when this empty historical label remains.
    periods: Vec<SensorPeriod>,
}

/// A period whose traffic records, statistics and detections a customer may
/// see. Packets are not covered.
#[derive(SimpleObject)]
struct SensorPeriod {
    /// The start, included, or null for no limit.
    start: Option<Timestamp>,
    /// The end, excluded, or null if the period goes on.
    end: Option<Timestamp>,
}

impl CustomerSensorTimes {
    fn new(customer_id: u32, mut sensor: CustomerSensor) -> anyhow::Result<Self> {
        // Only the first owner gets records from before registration. A
        // forgotten first owner leaves no part starting at registration.
        if let Some(first) = sensor.parts.first_mut()
            && first.start == sensor.registered
        {
            first.start = None;
        }
        let timestamp =
            |nanos| review_database::timestamp::from_i64_nanos(nanos).map(Timestamp::from);
        let periods = sensor
            .parts
            .into_iter()
            .map(|part| {
                Ok(SensorPeriod {
                    start: part.start.map(timestamp).transpose()?,
                    end: part.end.map(timestamp).transpose()?,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            customer_id: ID(customer_id.to_string()),
            sensor: sensor.sensor,
            current: sensor.current,
            periods,
        })
    }
}

/// Returns the sensors and periods of the requested customers in input order.
///
/// # Errors
///
/// Returns an error for an invalid customer ID, a customer outside the
/// caller's scope, missing request context, or unreadable sensor history.
pub(super) fn load(ctx: &Context<'_>, customer_ids: &[ID]) -> Result<Vec<CustomerSensorTimes>> {
    let scope = users_customers(ctx)?;
    let mut seen = HashSet::new();
    let mut customers = Vec::with_capacity(customer_ids.len());
    for id in customer_ids {
        let customer_id = id
            .as_str()
            .parse::<u32>()
            .map_err(|_| "invalid customer ID")?;
        if !is_member(scope.as_deref(), customer_id) {
            return Err("Forbidden".into());
        }
        if seen.insert(customer_id) {
            customers.push(customer_id);
        }
    }
    let store = crate::graphql::get_store(ctx)?;
    let mut result = Vec::new();
    for customer_id in customers {
        let sensors = store
            .sensors_of_customer(customer_id)
            .with_context(|| format!("reading sensor history for customer {customer_id}"))
            .map_store_failure("cannot read sensor history")?;
        for sensor in sensors {
            result.push(CustomerSensorTimes::new(customer_id, sensor)?);
        }
    }
    Ok(result)
}
