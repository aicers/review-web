//! The conditions of an event read that go by the customer a sensor belongs
//! to now.
//!
//! review-database's [`EventFilter`] takes every sensor a policy names,
//! whoever has it now, and looks the networks of a direction up by the
//! customer stored with the event. The reads here find a customer's events
//! through the sensors and policies it has, so these two conditions are
//! evaluated here.

use std::collections::{HashMap, HashSet};

use anyhow::anyhow;
use review_database::{
    Iterable, Store, StoredDetectionEvent,
    event::{Direction, EventFilter, FlowKind, InternalNetworks},
    types::HostNetworkGroup,
};
use review_protocol::types::DetectionEvent;

use crate::graphql::customer_access::sensor_names_by_customer;

/// The time series generation policies through which a list of sensors
/// selects an event without a `sensor`: those with a listed sensor that
/// belongs to the policy's customer.
pub(super) struct SelectingPolicies(HashSet<u32>);

impl SelectingPolicies {
    /// Returns the policies `sensors` select through, as the policies and
    /// nodes are now.
    pub(super) fn new(store: &Store, sensors: &[String]) -> anyhow::Result<Self> {
        let sensors: HashSet<&str> = sensors.iter().map(String::as_str).collect();
        let owned = sensor_names_by_customer(store).map_err(|e| anyhow!("{}", e.message))?;
        let mut policies = HashSet::new();
        for policy in store
            .time_series_generation_policy_map()
            .iter(Direction::Forward, None)
        {
            let policy = policy?;
            let selects = owned.get(&policy.customer_id).is_some_and(|owned| {
                policy
                    .sensors
                    .iter()
                    .any(|sensor| sensors.contains(sensor.as_str()) && owned.contains(sensor))
            });
            if selects {
                policies.insert(policy.id);
            }
        }
        Ok(Self(policies))
    }

    /// Returns whether `event` has a `sensor`, which the [`EventFilter`]
    /// checks, or is of one of the policies.
    pub(super) fn select(&self, event: &DetectionEvent) -> bool {
        event.sensor.is_some()
            || event.detail.time_series_id().is_some_and(|id| {
                // A time-series id is the policy id, or starts with it and
                // a `/`.
                id.split('/')
                    .next()
                    .and_then(|policy| policy.parse().ok())
                    .is_some_and(|policy: u32| self.0.contains(&policy))
            })
    }
}

/// The `directions` condition, which tests an event against the internal
/// networks of the customer its sensor belongs to now.
pub(super) struct Directions {
    kinds: Vec<FlowKind>,
    /// The internal networks of each sensor's customer.
    networks: HashMap<String, Vec<HostNetworkGroup>>,
}

impl Directions {
    pub(super) fn new(
        kinds: Vec<FlowKind>,
        networks: HashMap<String, Vec<HostNetworkGroup>>,
    ) -> Self {
        Self { kinds, networks }
    }

    /// Returns whether `event` flows in one of the directions. One whose
    /// sensor is not known, or that has none, never does.
    pub(super) fn match_event(&self, event: &StoredDetectionEvent) -> anyhow::Result<bool> {
        let Some(networks) = event
            .event()
            .sensor
            .as_ref()
            .and_then(|sensor| self.networks.get(sensor))
        else {
            return Ok(false);
        };
        // The networks are given as those of the customer stored with the
        // event, the one review-database looks up.
        let internal = InternalNetworks::PerCustomer(HashMap::from([(
            event.stamp().customer_id,
            networks.clone(),
        )]));
        let filter = EventFilter::new(
            None,
            Some((self.kinds.clone(), internal)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        Ok(event.matches(&filter)?.0)
    }
}
