//! Mapping between nodes and the sensor names their events carry.
//!
//! Under bootroot, Giganto names an event's sensor after the sensor's
//! service FQDN, `<service>.<hostname>.<domain>`, which is the node's
//! `profile.hostname` prefixed with the service name of its sensor agent
//! (for example `piglet.sensor.example.com`). The node hostname alone never
//! matches `Event.sensor`.

use std::collections::HashSet;

use async_graphql::Result;
use review_database::{AgentKind, Node, Store, event::Direction};

use crate::graphql::store_failure::StoreResultExt;

/// Returns the sensor names events emitted by the sensor agents of `node`
/// carry.
///
/// The names are derived from the applied profile only; a node without one,
/// or with an empty hostname, has none. A node with at least one
/// `Sensor`-kind agent, configured or not, yields
/// `<package id>.<hostname>`; several sensor instances on one node still
/// share that one name. `Agent.key` has no defined format and is not parsed.
#[must_use]
pub(crate) fn event_sensor_names(node: &Node) -> Vec<String> {
    let Some(profile) = node.profile.as_ref() else {
        return Vec::new();
    };
    if profile.hostname.is_empty() {
        return Vec::new();
    }
    let has_sensor = node
        .agents
        .iter()
        .any(|agent| agent.kind == AgentKind::Sensor);
    if !has_sensor {
        return Vec::new();
    }
    AgentKind::Sensor
        .package_id()
        .map_or_default(|service| vec![format!("{service}.{}", profile.hostname)])
}

/// Returns the source names of `node`: the names a training definition or an
/// engine document may list in its `sources` (RFC 0006 §4 "Source name").
///
/// They are the node's [`event_sensor_names`], plus
/// `<Log Collector package id>.<hostname>` when the node has an applied
/// profile with a non-empty hostname and at least one `LogCollector`-kind
/// agent, configured or not.
#[must_use]
pub(crate) fn source_names(node: &Node) -> Vec<String> {
    let mut names = event_sensor_names(node);
    let Some(profile) = node.profile.as_ref() else {
        return names;
    };
    if profile.hostname.is_empty() {
        return names;
    }
    let has_log_collector = node
        .agents
        .iter()
        .any(|agent| agent.kind == AgentKind::LogCollector);
    if has_log_collector && let Some(service) = AgentKind::LogCollector.package_id() {
        names.push(format!("{service}.{}", profile.hostname));
    }
    names
}

/// Returns current sensors from the store and the log collectors of nodes
/// whose applied profile belongs to `customer_id`. Marks affect only sensors.
///
/// # Errors
///
/// Returns an error if the node or mark data cannot be read.
pub(crate) fn customer_source_names(store: &Store, customer_id: u32) -> Result<HashSet<String>> {
    let map = store.node_map();
    let mut names = customer_sensor_names(store, customer_id)?;
    for entry in map.iter(Direction::Forward, None) {
        let node = entry.map_store_failure("cannot read a node")?;
        if node
            .profile
            .as_ref()
            .is_some_and(|profile| profile.customer_id == customer_id)
        {
            let sensors = event_sensor_names(&node);
            names.extend(
                source_names(&node)
                    .into_iter()
                    .filter(|name| !sensors.contains(name)),
            );
        }
    }
    Ok(names)
}

/// Returns the store's current sensor names for `customer_id`, excluding marks.
///
/// # Errors
///
/// Returns an error if the node or mark data cannot be read.
pub(crate) fn customer_sensor_names(store: &Store, customer_id: u32) -> Result<HashSet<String>> {
    store
        .current_sensors_of_customer(customer_id)
        .map(|names| names.into_iter().collect())
        .map_store_failure("cannot read current customer sensors")
}

#[cfg(test)]
mod tests {
    use review_database::{Agent, AgentStatus, Lifecycle, NodeProfile};

    use super::*;

    fn agent(kind: AgentKind, key: &str, config: Option<&str>) -> Agent {
        Agent {
            node_id: u32::MAX,
            key: key.to_string(),
            kind,
            status: AgentStatus::Enabled,
            config: config.and_then(|c| c.to_string().try_into().ok()),
            draft: None,
            installed_version: None,
            installed_commit: None,
            lifecycle: Lifecycle::NotInstalled,
            bound_addrs: vec![],
            instance: None,
            run_as_root: false,
            run_as_root_draft: None,
            privilege_profile: None,
        }
    }

    fn profile(customer_id: u32, hostname: &str) -> NodeProfile {
        NodeProfile {
            customer_id,
            description: String::new(),
            hostname: hostname.to_string(),
        }
    }

    fn node(
        name: &str,
        profile: Option<NodeProfile>,
        profile_draft: Option<NodeProfile>,
        agents: Vec<Agent>,
    ) -> Node {
        Node {
            host_address: None,
            id: u32::MAX,
            name: name.to_string(),
            name_draft: Some(name.to_string()),
            profile,
            profile_draft,
            agents,
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        }
    }

    #[test]
    fn sensor_agent_yields_service_fqdn() {
        let node = node(
            "sensor",
            Some(profile(1, "sensor.example.com")),
            None,
            vec![
                agent(AgentKind::Sensor, "001.piglet", Some("")),
                agent(AgentKind::SemiSupervised, "001.hog", Some("")),
            ],
        );
        assert_eq!(event_sensor_names(&node), vec!["piglet.sensor.example.com"]);
    }

    #[test]
    fn node_without_sensor_agent_yields_nothing() {
        let node = node(
            "hog-only",
            Some(profile(1, "sensor.example.com")),
            None,
            vec![agent(AgentKind::SemiSupervised, "001.hog", Some(""))],
        );
        assert_eq!(event_sensor_names(&node), Vec::<String>::new());
    }

    #[test]
    fn several_sensor_agents_yield_one_name() {
        let node = node(
            "dual",
            Some(profile(1, "dual.example.com")),
            None,
            vec![
                agent(AgentKind::Sensor, "001.piglet", Some("")),
                agent(AgentKind::Sensor, "002.piglet", Some("")),
            ],
        );
        assert_eq!(event_sensor_names(&node), vec!["piglet.dual.example.com"]);
    }

    #[test]
    fn agent_key_is_not_parsed() {
        let node = node(
            "odd-key",
            Some(profile(1, "odd.example.com")),
            None,
            vec![agent(AgentKind::Sensor, "sensor", Some(""))],
        );
        assert_eq!(event_sensor_names(&node), vec!["piglet.odd.example.com"]);
    }

    #[test]
    fn unconfigured_sensor_agent_still_yields_name() {
        let node = node(
            "no-config",
            Some(profile(1, "noconf.example.com")),
            None,
            vec![agent(AgentKind::Sensor, "001.piglet", None)],
        );
        assert_eq!(event_sensor_names(&node), vec!["piglet.noconf.example.com"]);
    }

    #[test]
    fn draft_only_profile_yields_nothing() {
        let node = node(
            "draft",
            None,
            Some(profile(1, "draft.example.com")),
            vec![agent(AgentKind::Sensor, "001.piglet", Some(""))],
        );
        assert_eq!(event_sensor_names(&node), Vec::<String>::new());
    }

    #[test]
    fn empty_hostname_yields_nothing() {
        let node = node(
            "empty",
            Some(profile(1, "")),
            None,
            vec![agent(AgentKind::Sensor, "001.piglet", Some(""))],
        );
        assert_eq!(event_sensor_names(&node), Vec::<String>::new());
    }

    #[test]
    fn hostname_case_is_preserved() {
        let node = node(
            "upper",
            Some(profile(1, "Sensor.Example.com")),
            None,
            vec![agent(AgentKind::Sensor, "001.piglet", Some(""))],
        );
        assert_eq!(event_sensor_names(&node), vec!["piglet.Sensor.Example.com"]);
    }

    #[test]
    fn source_names_of_a_sensor_node() {
        let node = node(
            "sensor",
            Some(profile(1, "sensor.example.com")),
            None,
            vec![agent(AgentKind::Sensor, "001.piglet", Some(""))],
        );
        assert_eq!(source_names(&node), vec!["piglet.sensor.example.com"]);
    }

    #[test]
    fn source_names_of_a_log_collector_node() {
        let node = node(
            "collector",
            Some(profile(1, "logs.example.com")),
            None,
            vec![
                agent(AgentKind::LogCollector, "001.reproduce", None),
                agent(AgentKind::LogCollector, "002.reproduce", Some("")),
            ],
        );
        assert_eq!(source_names(&node), vec!["reproduce.logs.example.com"]);
    }

    #[test]
    fn source_names_of_a_node_with_both() {
        let node = node(
            "both",
            Some(profile(1, "both.example.com")),
            None,
            vec![
                agent(AgentKind::LogCollector, "001.reproduce", Some("")),
                agent(AgentKind::Sensor, "001.piglet", None),
            ],
        );
        assert_eq!(
            source_names(&node),
            vec!["piglet.both.example.com", "reproduce.both.example.com"]
        );
    }

    #[test]
    fn source_names_need_an_applied_hostname() {
        let agents = vec![
            agent(AgentKind::LogCollector, "001.reproduce", Some("")),
            agent(AgentKind::Sensor, "001.piglet", Some("")),
        ];
        let empty = node("empty", Some(profile(1, "")), None, agents.clone());
        assert_eq!(source_names(&empty), Vec::<String>::new());
        let draft = node("draft", None, Some(profile(1, "draft.example.com")), agents);
        assert_eq!(source_names(&draft), Vec::<String>::new());
    }

    #[test]
    fn event_sensor_names_leave_out_log_collectors() {
        let node = node(
            "collector",
            Some(profile(1, "logs.example.com")),
            None,
            vec![agent(AgentKind::LogCollector, "001.reproduce", Some(""))],
        );
        assert_eq!(event_sensor_names(&node), Vec::<String>::new());
    }

    #[test]
    fn customer_source_names_cover_applied_nodes_of_the_customer() {
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
        let nodes = [
            node(
                "a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(AgentKind::Sensor, "001.piglet", Some(""))],
            ),
            node(
                "a-logs",
                Some(profile(1, "a-logs.example.com")),
                None,
                vec![agent(AgentKind::LogCollector, "001.reproduce", None)],
            ),
            node(
                "b",
                Some(profile(2, "b.example.com")),
                None,
                vec![
                    agent(AgentKind::Sensor, "001.piglet", Some("")),
                    agent(AgentKind::LogCollector, "001.reproduce", Some("")),
                ],
            ),
            node(
                "draft",
                None,
                Some(profile(1, "draft.example.com")),
                vec![agent(AgentKind::Sensor, "001.piglet", Some(""))],
            ),
        ];
        for node in &nodes {
            store.node_map().put(node).unwrap();
        }

        assert_eq!(
            customer_source_names(&store, 1).unwrap(),
            HashSet::from([
                "piglet.a.example.com".to_string(),
                "reproduce.a-logs.example.com".to_string(),
            ])
        );
        assert_eq!(
            customer_source_names(&store, 2).unwrap(),
            HashSet::from([
                "piglet.b.example.com".to_string(),
                "reproduce.b.example.com".to_string(),
            ])
        );
        assert!(customer_source_names(&store, 3).unwrap().is_empty());
    }

    #[test]
    fn customer_sensor_names_cover_applied_sensor_nodes_only() {
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
        let nodes = [
            node(
                "a",
                Some(profile(1, "a.example.com")),
                None,
                vec![
                    agent(AgentKind::Sensor, "001.piglet", Some("")),
                    agent(AgentKind::Sensor, "002.piglet", Some("")),
                ],
            ),
            node(
                "b",
                Some(profile(2, "b.example.com")),
                Some(profile(3, "b-next.example.com")),
                vec![agent(AgentKind::Sensor, "001.piglet", None)],
            ),
            node(
                "draft",
                None,
                Some(profile(4, "draft.example.com")),
                vec![agent(AgentKind::Sensor, "001.piglet", Some(""))],
            ),
            node(
                "hog-only",
                Some(profile(5, "hog.example.com")),
                None,
                vec![agent(AgentKind::SemiSupervised, "001.hog", Some(""))],
            ),
        ];
        for node in &nodes {
            store.node_map().put(node).unwrap();
        }

        for (customer_id, expected) in [
            (1, vec!["piglet.a.example.com".to_string()]),
            (2, vec!["piglet.b.example.com".to_string()]),
            (3, Vec::new()),
            (4, Vec::new()),
            (5, Vec::new()),
        ] {
            assert_eq!(
                customer_sensor_names(&store, customer_id).unwrap(),
                HashSet::from_iter(expected),
                "customer {customer_id}"
            );
        }
    }

    #[test]
    fn marked_sensors_are_not_current_sources_but_their_log_collectors_stay() {
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        for host in ["marked.example", "ordinary.example"] {
            store
                .node_map()
                .put(&node(
                    host,
                    Some(profile(1, host)),
                    None,
                    vec![
                        agent(AgentKind::Sensor, "001.piglet", Some("")),
                        agent(AgentKind::LogCollector, "001.reproduce", Some("")),
                    ],
                ))
                .unwrap();
        }
        crate::graphql::run_test_support::mark_restored_sensor(
            &store,
            "piglet.marked.example",
            None,
        );
        assert_eq!(
            customer_sensor_names(&store, 1).unwrap(),
            HashSet::from(["piglet.ordinary.example".to_owned()])
        );
        assert_eq!(
            customer_source_names(&store, 1).unwrap(),
            HashSet::from([
                "piglet.ordinary.example".to_owned(),
                "reproduce.ordinary.example".to_owned(),
                "reproduce.marked.example".to_owned(),
            ])
        );
    }
}
