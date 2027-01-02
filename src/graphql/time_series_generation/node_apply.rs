//! What an apply of a node does to the time series generation policies of its
//! Time Series Generators and sensors.

use std::collections::HashSet;

use async_graphql::Result;
use review_database::{AgentKind, Iterable, ModelInstance, Store, event::Direction};
use tracing::error;

use super::list_uses;
use crate::graphql::customer_access::event_sensor_names;
use crate::graphql::store_failure::StoreResultExt;

/// The key of the Data Store name in a Time Series Generator's configuration.
const GIGANTO_NAME: &str = "giganto_name";

/// Returns the `giganto_name` of a Time Series Generator's applied
/// configuration; `None` if it has none or an empty one, as review-database
/// records a policy's Data Store.
pub(in crate::graphql) fn generator_data_store(agent: &review_database::Agent) -> Option<String> {
    giganto_name(agent.config.as_ref()?)
}

/// Returns the top-level `giganto_name` of an agent's configuration text;
/// `None` if it has none, an empty one, or does not parse.
pub(in crate::graphql) fn giganto_name(config: &review_database::AgentConfig) -> Option<String> {
    let table = config.as_ref().parse::<toml::Table>().ok()?;
    table
        .get(GIGANTO_NAME)?
        .as_str()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

/// Returns the Time Series Generator agents of node `node_id` whose applied
/// Data Store an update from `stored` to `new` changes, refusing the update
/// while a policy assigned to one of them is in use, or could not be
/// assigned to it again once the update is stored.
///
/// A policy's series are kept in its Data Store, so a policy in use cannot
/// move to another one. An unused policy moves by being assigned to its
/// generator again after the update, which
/// [`refresh_data_stores`] does; that assignment checks the policy against
/// the node as updated, so an update that also moves the node to another
/// customer, or drops any sensor name the policy reads, is refused here
/// rather than leaving the policy's Data Store behind. The caller holds the
/// engine configuration lock from before this check until
/// [`refresh_data_stores`] returns, as every writer that checks uses does.
#[allow(clippy::too_many_lines)]
pub(in crate::graphql) fn check_data_store_changes(
    store: &Store,
    node_id: u32,
    stored: &review_database::Node,
    new: &review_database::NodeUpdate,
) -> Result<Vec<ModelInstance>> {
    let mut changed = Vec::new();
    let mut in_use = Vec::new();
    let mut unused = Vec::new();
    for agent in new
        .agents
        .iter()
        .filter(|agent| agent.kind == AgentKind::TimeSeriesGenerator)
    {
        let Some(applied) = stored
            .agents
            .iter()
            .find(|applied| applied.key == agent.key && applied.kind == agent.kind)
        else {
            continue;
        };
        if generator_data_store(applied) == generator_data_store(agent) {
            continue;
        }
        let instance = ModelInstance {
            node_id,
            agent_key: agent.key.clone(),
        };
        for policy in store
            .time_series_generation_policies_assigned_to(&instance)
            .map_store_failure("cannot read assigned time series generation policies")?
        {
            let uses = store
                .time_series_generation_policy_uses(policy.id)
                .map_store_failure("cannot read time series generation policy uses")?;
            if uses.is_empty() {
                unused.push((&agent.key, policy));
            } else {
                in_use.push(format!(
                    "time series generation policy {:?} of agent {:?} is in use by {}",
                    policy.name,
                    agent.key,
                    list_uses(&uses)
                ));
            }
        }
        changed.push(instance);
    }
    if !in_use.is_empty() {
        return Err(format!(
            "the Data Store of a Time Series Generator cannot change while a time series \
             generation policy assigned to it is in use: {}",
            in_use.join("; ")
        )
        .into());
    }
    if unused.is_empty() {
        return Ok(changed);
    }

    let customer_id = new.profile.as_ref().map(|profile| profile.customer_id);
    let sensors = match customer_id {
        Some(customer_id) => sensor_names_after(store, stored, new, customer_id)?,
        None => HashSet::new(),
    };
    let unassignable: Vec<_> = unused
        .iter()
        .filter_map(|(agent_key, policy)| {
            let policy_customer = policy.customer_id;
            let reason = match customer_id {
                None => format!(
                    "belongs to customer {policy_customer}, and the node has no customer after \
                     this change"
                ),
                Some(node_customer) if policy_customer != node_customer => format!(
                    "belongs to customer {policy_customer}, and the node's customer becomes \
                     {node_customer}"
                ),
                Some(_) => {
                    let sensor = policy
                        .sensors
                        .iter()
                        .find(|sensor| !sensors.contains(sensor.as_str()))?;
                    format!(
                        "reads {sensor:?}, which is not a sensor name of customer \
                         {policy_customer} after this change"
                    )
                }
            };
            Some(format!(
                "time series generation policy {:?} of agent {agent_key:?} {reason}",
                policy.name
            ))
        })
        .collect();
    if unassignable.is_empty() {
        Ok(changed)
    } else {
        Err(format!(
            "the Data Store of a Time Series Generator cannot change while a time series \
             generation policy assigned to it could not be assigned to it again to record the \
             new Data Store: {}; unassign the policy first, or change the Data Store in an apply \
             that leaves the profile as it is",
            unassignable.join("; ")
        )
        .into())
    }
}

/// Returns the current sensor names of `customer_id` after updating `stored`
/// to `new`, keeping a marked sensor out until its node changes customer.
fn sensor_names_after(
    store: &Store,
    stored: &review_database::Node,
    new: &review_database::NodeUpdate,
    customer_id: u32,
) -> Result<HashSet<String>> {
    let mut names = crate::graphql::customer_access::customer_sensor_names(store, customer_id)?;
    for name in event_sensor_names(stored) {
        names.remove(&name);
    }
    if new
        .profile
        .as_ref()
        .is_some_and(|profile| profile.customer_id == customer_id)
    {
        // A mark follows the node across renames and sensor-agent removal.
        // Only a change of customer ends it, as the store's node write does.
        let marked = store
            .marked_sensors()
            .map_store_failure("cannot read marked sensors")?
            .iter()
            .any(|mark| {
                stored
                    .profile
                    .as_ref()
                    .is_some_and(|profile| mark.sensor == format!("piglet.{}", profile.hostname))
            });
        let same_customer = stored.profile.as_ref().map(|profile| profile.customer_id)
            == new.profile.as_ref().map(|profile| profile.customer_id);
        if !marked || !same_customer {
            let mut updated = stored.clone();
            updated.profile.clone_from(&new.profile);
            updated.agents.clone_from(&new.agents);
            names.extend(event_sensor_names(&updated));
        }
    }
    Ok(names)
}

/// Assigns each policy of each generator in `generators` to it again, which
/// records the generator's new Data Store as the policy's.
///
/// It runs after the node update that changed the Data Stores is stored, so
/// a failure is logged rather than returned. [`check_data_store_changes`]
/// has already refused every update an assignment here would refuse, so
/// only a storage failure is left; assigning the policy to the same agent
/// with `assignTimeSeriesGenerationPolicy` records the Data Store then.
pub(in crate::graphql) fn refresh_data_stores(store: &Store, generators: &[ModelInstance]) {
    let map = store.time_series_generation_policy_map();
    for generator in generators {
        let policies = match store.time_series_generation_policies_assigned_to(generator) {
            Ok(policies) => policies,
            Err(e) => {
                error!(
                    "cannot read the time series generation policies of agent {:?} of node {} to \
                     record its new Data Store; assign each policy to the agent again to record \
                     it: {e:#}",
                    generator.agent_key, generator.node_id
                );
                continue;
            }
        };
        for policy in policies {
            if let Err(e) = map.assign(policy.id, Some(generator), false) {
                error!(
                    "cannot record the new Data Store of agent {:?} of node {} for time series \
                     generation policy {:?}; assign the policy to the agent again to record it: \
                     {e:#}",
                    generator.agent_key, generator.node_id, policy.name
                );
            }
        }
    }
}

/// Returns the generators that hold a policy any of whose `sensors` is one
/// of `sensor_names`, or that is assigned to an agent of node `node_id`.
///
/// # Errors
///
/// Returns an error if the time series generation policy database could not
/// be read.
pub(in crate::graphql) fn generators_of_node(
    store: &Store,
    node_id: u32,
    sensor_names: &[String],
) -> anyhow::Result<Vec<ModelInstance>> {
    let mut generators = Vec::new();
    for entry in store
        .time_series_generation_policy_map()
        .iter(Direction::Forward, None)
    {
        let policy = entry?;
        let Some(assignee) = policy.assignee else {
            continue;
        };
        let reads_node = policy
            .sensors
            .iter()
            .any(|sensor| sensor_names.contains(sensor));
        if (reads_node || assignee.node_id == node_id) && !generators.contains(&assignee) {
            generators.push(assignee);
        }
    }
    Ok(generators)
}

#[cfg(test)]
mod marked_tests {
    use review_database::NodeUpdate;

    use super::*;
    use crate::graphql::{
        run_test_support::mark_restored_sensor,
        time_series_generation_test_support::{insert_generator_node, sensor_name},
    };

    #[test]
    fn a_mark_follows_settings_agent_removal_and_renames_until_the_customer_changes() {
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        let instance = insert_generator_node(&store, "marked.example", 1);
        insert_generator_node(&store, "ordinary.example", 1);
        let sensor_agent = store
            .node_map()
            .get_by_id(instance.node_id)
            .unwrap()
            .unwrap()
            .0
            .agents
            .into_iter()
            .find(|agent| agent.kind == AgentKind::Sensor)
            .unwrap();
        mark_restored_sensor(&store, &sensor_name("marked.example"), None);
        for change in 0..5 {
            let (stored, _, _) = store
                .node_map()
                .get_by_id(instance.node_id)
                .unwrap()
                .unwrap();
            let old = NodeUpdate::from(stored.clone());
            let mut new = NodeUpdate::from(stored.clone());
            match change {
                0 => new.profile.as_mut().unwrap().description = "changed".into(),
                1 => {
                    new.name = Some("renamed".into());
                    new.profile.as_mut().unwrap().hostname = "renamed.example".into();
                }
                2 => new.agents.retain(|agent| agent.kind != AgentKind::Sensor),
                3 => new.agents.push(sensor_agent.clone()),
                4 => new.profile.as_mut().unwrap().customer_id = 2,
                _ => unreachable!(),
            }
            let before: Vec<_> = [1, 2]
                .into_iter()
                .map(|customer| sensor_names_after(&store, &stored, &new, customer).unwrap())
                .collect();
            store.node_map().update(stored.id, &old, &new).unwrap();
            for (customer, predicted) in [1, 2].into_iter().zip(before) {
                assert_eq!(
                    predicted,
                    crate::graphql::customer_access::customer_sensor_names(&store, customer)
                        .unwrap()
                );
            }
            assert_eq!(
                crate::graphql::customer_access::customer_sensor_names(&store, 1).unwrap(),
                HashSet::from([sensor_name("ordinary.example")])
            );
        }
    }
}
