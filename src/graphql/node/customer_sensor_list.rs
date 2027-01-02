use async_graphql::{
    Context, Enum, ID, Object, Result, SimpleObject, StringNumber,
    connection::{Connection, Edge, EmptyFields, OpaqueCursor},
};
use review_database::{AgentKind, Node, event::Direction, sensor_role};

use super::super::customer_access::{is_member, users_customers};
use crate::graphql::store_failure::StoreResultExt;

/// A node belonging to a customer that has at least one deployed sensor agent
/// (a `SENSOR`-kind agent whose `config` is set).
#[derive(SimpleObject)]
pub(super) struct Sensor {
    /// The ID of the owning customer.
    customer_id: i32,

    /// The ID of the node this sensor runs on. Substitute directly into
    /// `EventListFilterInput.sensors`.
    node_id: ID,

    /// The fully-qualified hostname of the host on which the sensor runs.
    /// Not the name events carry in `Event.sensor`; see `eventSensorNames`.
    host_fqdn: String,

    /// The sensor names events emitted by this node's sensors carry in
    /// `Event.sensor`, each `<service>.<hostFqdn>`.
    event_sensor_names: Vec<String>,

    /// What the node's sensor agents do with the packets they receive: their
    /// common role, or `INTEGRATED` if they differ.
    role: SensorRole,
}

/// What a sensor does with the packets it receives: the `role` in its applied
/// configuration. A role that is only in a draft has no effect.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::SensorRole")]
enum SensorRole {
    /// It makes traffic records and stores no packets.
    Collector,
    /// It makes traffic records and stores packets. This is also the role of
    /// a sensor whose configuration names none or an unknown one.
    Integrated,
    /// It stores packets and makes no traffic records.
    Storage,
}

/// Returns the common role of the sensor agents of `node`, or `Integrated` if
/// they differ or it has none.
fn node_role(node: &Node) -> review_database::SensorRole {
    let mut roles = node
        .agents
        .iter()
        .filter(|agent| agent.kind == AgentKind::Sensor)
        .map(sensor_role);
    let first = roles.next().unwrap_or_default();
    if roles.all(|role| role == first) {
        first
    } else {
        review_database::SensorRole::Integrated
    }
}

pub(super) struct SensorTotalCount {
    count: usize,
}

#[Object]
impl SensorTotalCount {
    /// The total number of edges.
    async fn total_count(&self) -> StringNumber<usize> {
        StringNumber(self.count)
    }
}

/// Validates an optional list of `customerIds` against the caller's accessible
/// scope.
///
/// Returns:
/// - `Ok(None)` if the caller is unscoped (admin) and no filter was provided.
/// - `Ok(Some(ids))` with the deduplicated, sorted list of accessible
///   customer IDs to filter by.
///
/// # Errors
///
/// Returns an error if any provided ID does not fit in `u32`, the list is
/// empty, the user's customer scope cannot be determined, or any provided ID
/// falls outside the caller's accessible scope.
fn validate_customer_ids(
    ctx: &Context<'_>,
    customer_ids: Option<Vec<i32>>,
) -> Result<Option<Vec<u32>>> {
    let users_customers = users_customers(ctx)?;
    let Some(ids) = customer_ids else {
        return Ok(users_customers);
    };
    if ids.is_empty() {
        return Err("at least one ID value must be provided".into());
    }
    let mut parsed: Vec<u32> = Vec::with_capacity(ids.len());
    for id in ids {
        let id = u32::try_from(id).map_err(|_| "invalid customer ID")?;
        parsed.push(id);
    }
    parsed.sort_unstable();
    parsed.dedup();
    let scope = users_customers.as_deref();
    for id in &parsed {
        if !is_member(scope, *id) {
            return Err("Forbidden".into());
        }
    }
    Ok(Some(parsed))
}

/// Builds a pagination cursor whose bytewise ordering matches the
/// `(host_fqdn, node_id)` tuple ordering.
///
/// The terminator byte `0x00` separates the hostname from the big-endian
/// node ID. Because hostnames per RFC 1123 are restricted to letters,
/// digits, `-`, and `.` (none of which is `0x00`), the terminator never
/// occurs inside `host_fqdn` and is strictly less than every byte that
/// can. This makes the cursor of `("a", _)` sort before `("aa", _)`
/// regardless of node ID — matching the documented sort order — and
/// keeps `after`/`before` window filtering consistent with that order.
fn cursor_for(host_fqdn: &str, node_id: u32) -> Vec<u8> {
    const TERMINATOR: u8 = 0x00;
    let host_bytes = host_fqdn.as_bytes();
    let mut cursor = Vec::with_capacity(host_bytes.len() + 1 + 4);
    cursor.extend_from_slice(host_bytes);
    cursor.push(TERMINATOR);
    cursor.extend_from_slice(&node_id.to_be_bytes());
    cursor
}

fn collect_sensors(
    ctx: &Context<'_>,
    customer_ids: Option<&[u32]>,
) -> Result<Vec<(Vec<u8>, Sensor)>> {
    let store = crate::graphql::get_store(ctx)?;
    let mut current = std::collections::HashMap::new();
    let map = store.node_map();
    let mut sensors: Vec<(Vec<u8>, Sensor)> = Vec::new();
    for entry in map.iter(Direction::Forward, None) {
        let node = entry.map_store_failure("cannot read node row")?;
        let Some(profile) = node.profile.as_ref() else {
            continue;
        };
        if let Some(allowed) = customer_ids
            && !allowed.contains(&profile.customer_id)
        {
            continue;
        }
        let has_configured_sensor = node.agents.iter().any(|agent| {
            agent.kind == review_database::AgentKind::Sensor && agent.config.is_some()
        });
        if !has_configured_sensor {
            continue;
        }
        let names = match current.entry(profile.customer_id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => entry.insert(
                super::super::customer_access::customer_sensor_names(&store, profile.customer_id)?,
            ),
        };
        if super::super::customer_access::event_sensor_names(&node)
            .iter()
            .any(|sensor| !names.contains(sensor))
        {
            continue;
        }
        let customer_id =
            i32::try_from(profile.customer_id).map_err(|_| "customer ID exceeds Int range")?;
        let cursor = cursor_for(&profile.hostname, node.id);
        sensors.push((
            cursor,
            Sensor {
                customer_id,
                node_id: ID(node.id.to_string()),
                host_fqdn: profile.hostname.clone(),
                event_sensor_names: super::super::customer_access::event_sensor_names(&node),
                role: node_role(&node).into(),
            },
        ));
    }
    sensors.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(sensors)
}

pub(super) async fn load(
    ctx: &Context<'_>,
    customer_ids: Option<Vec<i32>>,
    after: Option<OpaqueCursor<Vec<u8>>>,
    before: Option<OpaqueCursor<Vec<u8>>>,
    first: Option<usize>,
    last: Option<usize>,
) -> Result<Connection<OpaqueCursor<Vec<u8>>, Sensor, SensorTotalCount, EmptyFields>> {
    let scope = validate_customer_ids(ctx, customer_ids)?;
    let sensors = collect_sensors(ctx, scope.as_deref())?;
    let total = sensors.len();

    let after_bytes = after.as_ref().map(|c| c.0.as_slice());
    let before_bytes = before.as_ref().map(|c| c.0.as_slice());
    let mut window: Vec<(Vec<u8>, Sensor)> = sensors
        .into_iter()
        .filter(|(key, _)| {
            if let Some(after) = after_bytes
                && key.as_slice() <= after
            {
                return false;
            }
            if let Some(before) = before_bytes
                && key.as_slice() >= before
            {
                return false;
            }
            true
        })
        .collect();

    let (has_previous, has_next, edges) = if let Some(first) = first {
        let has_next = window.len() > first;
        if has_next {
            window.truncate(first);
        }
        (false, has_next, window)
    } else if let Some(last) = last {
        let has_previous = window.len() > last;
        let drop = window.len().saturating_sub(last);
        let edges: Vec<_> = window.drain(drop..).collect();
        (has_previous, false, edges)
    } else {
        (false, false, window)
    };

    let mut connection = Connection::with_additional_fields(
        has_previous,
        has_next,
        SensorTotalCount { count: total },
    );
    for (key, sensor) in edges {
        connection.edges.push(Edge::new(OpaqueCursor(key), sensor));
    }
    Ok(connection)
}

#[cfg(test)]
mod tests {
    use review_database::{Agent, AgentKind, AgentStatus, Node, NodeProfile, Store};
    use serde_json::json;

    use crate::graphql::{Role, TestSchema};

    fn agent(kind: AgentKind, key: &str, config: Option<&str>, draft: Option<&str>) -> Agent {
        Agent {
            node_id: u32::MAX,
            key: key.to_string(),
            kind,
            status: AgentStatus::Enabled,
            config: config.and_then(|c| c.to_string().try_into().ok()),
            draft: draft.and_then(|d| d.to_string().try_into().ok()),
            installed_version: None,
            installed_commit: None,
            lifecycle: review_database::Lifecycle::NotInstalled,
            bound_addrs: vec![],
            instance: None,
            run_as_root: false,
            run_as_root_draft: None,
            privilege_profile: None,
        }
    }

    fn insert_node(
        store: &Store,
        name: &str,
        profile: Option<NodeProfile>,
        profile_draft: Option<NodeProfile>,
        agents: Vec<Agent>,
    ) -> u32 {
        let node = Node {
            host_address: None,
            id: u32::MAX,
            name: name.to_string(),
            name_draft: Some(name.to_string()),
            profile,
            profile_draft,
            agents,
            external_services: vec![],
            creation_time: jiff::Timestamp::now(),
        };
        store.node_map().put(&node).expect("insert node")
    }

    fn profile(customer_id: u32, hostname: &str) -> NodeProfile {
        NodeProfile {
            customer_id,
            description: String::new(),
            hostname: hostname.to_string(),
        }
    }

    const QUERY: &str = r"{customerSensorList(first: 10) { totalCount edges { node { customerId nodeId hostFqdn } } } }";

    #[tokio::test]
    async fn admin_sees_all_sensors() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            // Sensor for customer 1, with config -> included.
            insert_node(
                &store,
                "node-1",
                Some(profile(1, "host1.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@host1.example.com",
                    Some(""),
                    Some("draft = 1"),
                )],
            );
            // Sensor for customer 2, with config -> included.
            insert_node(
                &store,
                "node-2",
                Some(profile(2, "host2.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@host2.example.com",
                    Some("k = 1"),
                    None,
                )],
            );
        }

        let res = schema.execute_as_system_admin(QUERY).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(data["customerSensorList"]["totalCount"], json!("2"));
    }

    #[tokio::test]
    async fn excludes_sensor_without_config() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            // Sensor with config = None but draft = Some: must be excluded.
            insert_node(
                &store,
                "draft-only",
                Some(profile(1, "draft.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@draft.example.com",
                    None,
                    Some("draft = 1"),
                )],
            );
        }

        let res = schema.execute_as_system_admin(QUERY).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 0);
        assert_eq!(data["customerSensorList"]["totalCount"], json!("0"));
    }

    #[tokio::test]
    async fn includes_sensor_with_empty_config() {
        let schema = TestSchema::new().await;
        let node_id = {
            let store = schema.store();
            // Sensor with config = Some(""): must be included (empty TOML is valid).
            insert_node(
                &store,
                "empty-config",
                Some(profile(7, "empty.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@empty.example.com",
                    Some(""),
                    None,
                )],
            )
        };

        let res = schema.execute_as_system_admin(QUERY).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["nodeId"], json!(node_id.to_string()));
        assert_eq!(edges[0]["node"]["customerId"], json!(7));
        assert_eq!(edges[0]["node"]["hostFqdn"], "empty.example.com");
    }

    #[tokio::test]
    async fn excludes_node_with_only_profile_draft() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            // profile = None, profile_draft = Some: must be excluded.
            insert_node(
                &store,
                "draft-profile",
                None,
                Some(profile(1, "draft-profile.example.com")),
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@draft-profile.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema.execute_as_system_admin(QUERY).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 0);
    }

    #[tokio::test]
    async fn excludes_non_sensor_agents() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "mixed",
                Some(profile(1, "mixed.example.com")),
                None,
                vec![
                    agent(
                        AgentKind::Unsupervised,
                        "reconverge@mixed.example.com",
                        Some(""),
                        None,
                    ),
                    agent(
                        AgentKind::Sensor,
                        "piglet@mixed.example.com",
                        Some(""),
                        None,
                    ),
                ],
            );
        }

        let res = schema.execute_as_system_admin(QUERY).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "mixed.example.com");
    }

    #[tokio::test]
    async fn collapses_multiple_sensor_agents_to_one_row() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "dual-sensor",
                Some(profile(1, "dual.example.com")),
                None,
                vec![
                    agent(
                        AgentKind::Sensor,
                        "piglet-a@dual.example.com",
                        Some(""),
                        None,
                    ),
                    agent(
                        AgentKind::Sensor,
                        "piglet-b@dual.example.com",
                        Some(""),
                        None,
                    ),
                ],
            );
        }

        let res = schema.execute_as_system_admin(QUERY).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "dual.example.com");
        assert_eq!(data["customerSensorList"]["totalCount"], json!("1"));
    }

    #[tokio::test]
    async fn scoped_user_sees_only_accessible_customers() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@a.example.com",
                    Some(""),
                    None,
                )],
            );
            insert_node(
                &store,
                "node-b",
                Some(profile(2, "b.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@b.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema
            .execute_as_scoped_user(QUERY, Role::SecurityAdministrator, Some(vec![1]))
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "a.example.com");
        assert_eq!(edges[0]["node"]["customerId"], json!(1));
    }

    #[tokio::test]
    async fn security_manager_can_call_customer_sensor_list() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@a.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema
            .execute_as_scoped_user(QUERY, Role::SecurityManager, Some(vec![1]))
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "a.example.com");
    }

    #[tokio::test]
    async fn security_monitor_can_call_customer_sensor_list() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@a.example.com",
                    Some(""),
                    None,
                )],
            );
            insert_node(
                &store,
                "node-b",
                Some(profile(2, "b.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@b.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema
            .execute_as_scoped_user(QUERY, Role::SecurityMonitor, Some(vec![1]))
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "a.example.com");
        assert_eq!(edges[0]["node"]["customerId"], json!(1));
    }

    #[tokio::test]
    async fn scoped_user_with_inaccessible_customer_id_is_forbidden() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@a.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema
            .execute_as_scoped_user(
                r"{customerSensorList(customerIds: [1, 2], first: 10) { totalCount edges { node { nodeId } } } }",
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "Forbidden");
    }

    #[tokio::test]
    async fn scoped_user_with_accessible_customer_ids_filter() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@a.example.com",
                    Some(""),
                    None,
                )],
            );
            insert_node(
                &store,
                "node-b",
                Some(profile(2, "b.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@b.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema
            .execute_as_scoped_user(
                r"{customerSensorList(customerIds: [2], first: 10) { totalCount edges { node { hostFqdn customerId } } } }",
                Role::SecurityAdministrator,
                Some(vec![1, 2]),
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "b.example.com");
        assert_eq!(edges[0]["node"]["customerId"], json!(2));
    }

    #[tokio::test]
    async fn admin_with_customer_ids_filter() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@a.example.com",
                    Some(""),
                    None,
                )],
            );
            insert_node(
                &store,
                "node-b",
                Some(profile(2, "b.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@b.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema
            .execute_as_system_admin(
                r"{customerSensorList(customerIds: [1], first: 10) { totalCount edges { node { hostFqdn } } } }",
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "a.example.com");
    }

    #[tokio::test]
    async fn node_id_round_trips_to_u32() {
        let schema = TestSchema::new().await;
        let inserted_id = {
            let store = schema.store();
            insert_node(
                &store,
                "node-rt",
                Some(profile(1, "rt.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@rt.example.com",
                    Some(""),
                    None,
                )],
            )
        };

        let res = schema.execute_as_system_admin(QUERY).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        let node_id_str = edges[0]["node"]["nodeId"].as_str().expect("nodeId string");
        let parsed: u32 = node_id_str.parse().expect("nodeId must parse as u32");
        assert_eq!(parsed, inserted_id);
    }

    fn seed_three_sensors(schema: &TestSchema) {
        let store = schema.store();
        for (name, host) in [
            ("node-a", "a.example.com"),
            ("node-b", "b.example.com"),
            ("node-c", "c.example.com"),
        ] {
            insert_node(
                &store,
                name,
                Some(profile(1, host)),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    &format!("piglet@{host}"),
                    Some(""),
                    None,
                )],
            );
        }
    }

    #[tokio::test]
    async fn first_paginates_with_after_cursor() {
        let schema = TestSchema::new().await;
        seed_three_sensors(&schema);

        let res = schema
            .execute_as_system_admin(
                r"{customerSensorList(first: 2) { totalCount edges { cursor node { hostFqdn } } pageInfo { endCursor hasNextPage hasPreviousPage } } }",
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0]["node"]["hostFqdn"], "a.example.com");
        assert_eq!(edges[1]["node"]["hostFqdn"], "b.example.com");
        assert_eq!(data["customerSensorList"]["totalCount"], json!("3"));
        assert_eq!(
            data["customerSensorList"]["pageInfo"]["hasNextPage"],
            json!(true)
        );
        assert_eq!(
            data["customerSensorList"]["pageInfo"]["hasPreviousPage"],
            json!(false)
        );

        let end_cursor = data["customerSensorList"]["pageInfo"]["endCursor"]
            .as_str()
            .expect("endCursor")
            .to_string();
        let res = schema
            .execute_as_system_admin(&format!(
                r#"{{customerSensorList(first: 2, after: "{end_cursor}") {{ edges {{ node {{ hostFqdn }} }} pageInfo {{ hasNextPage }} }} }}"#
            ))
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "c.example.com");
        assert_eq!(
            data["customerSensorList"]["pageInfo"]["hasNextPage"],
            json!(false)
        );
    }

    #[tokio::test]
    async fn last_returns_trailing_edges() {
        let schema = TestSchema::new().await;
        seed_three_sensors(&schema);

        let res = schema
            .execute_as_system_admin(
                r"{customerSensorList(last: 2) { edges { node { hostFqdn } } pageInfo { hasNextPage hasPreviousPage } } }",
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0]["node"]["hostFqdn"], "b.example.com");
        assert_eq!(edges[1]["node"]["hostFqdn"], "c.example.com");
        assert_eq!(
            data["customerSensorList"]["pageInfo"]["hasPreviousPage"],
            json!(true)
        );
        assert_eq!(
            data["customerSensorList"]["pageInfo"]["hasNextPage"],
            json!(false)
        );
    }

    #[tokio::test]
    async fn prefix_hostnames_preserve_sort_order() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            // "a" is a strict prefix of "aa". Tuple ordering requires the row
            // for "a" to sort before any row for "aa", regardless of node ID.
            // Insert "aa" first so its node ID is smaller than the one for
            // "a"; this catches a regression where the cursor concatenated the
            // hostname bytes with node_id.to_be_bytes() and let the first byte
            // of the node ID be compared against the next hostname byte.
            insert_node(
                &store,
                "node-aa",
                Some(profile(1, "aa.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@aa.example.com",
                    Some(""),
                    None,
                )],
            );
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@a.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema
            .execute_as_system_admin(
                r"{customerSensorList(first: 10) { edges { node { hostFqdn } } } }",
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0]["node"]["hostFqdn"], "a.example.com");
        assert_eq!(edges[1]["node"]["hostFqdn"], "aa.example.com");
    }

    #[tokio::test]
    async fn prefix_hostnames_paginate_with_after_cursor() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "node-aa",
                Some(profile(1, "aa.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@aa.example.com",
                    Some(""),
                    None,
                )],
            );
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![agent(
                    AgentKind::Sensor,
                    "piglet@a.example.com",
                    Some(""),
                    None,
                )],
            );
        }

        let res = schema
            .execute_as_system_admin(
                r"{customerSensorList(first: 1) { edges { cursor node { hostFqdn } } pageInfo { endCursor hasNextPage } } }",
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "a.example.com");
        let end_cursor = data["customerSensorList"]["pageInfo"]["endCursor"]
            .as_str()
            .expect("endCursor")
            .to_string();

        let res = schema
            .execute_as_system_admin(&format!(
                r#"{{customerSensorList(first: 10, after: "{end_cursor}") {{ edges {{ node {{ hostFqdn }} }} }} }}"#
            ))
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let edges = data["customerSensorList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["hostFqdn"], "aa.example.com");
    }

    #[tokio::test]
    async fn schema_does_not_expose_agent_key_on_sensor() {
        let schema = TestSchema::new().await;
        let res = schema
            .execute_as_system_admin(r#"{ __type(name: "Sensor") { fields { name } } }"#)
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let fields = data["__type"]["fields"].as_array().expect("fields array");
        let names: Vec<&str> = fields.iter().filter_map(|f| f["name"].as_str()).collect();
        assert!(names.contains(&"customerId"));
        assert!(names.contains(&"nodeId"));
        assert!(names.contains(&"hostFqdn"));
        assert!(!names.contains(&"agentKey"));
    }

    #[tokio::test]
    async fn rows_carry_event_sensor_names() {
        let schema = TestSchema::new().await;
        {
            let store = schema.store();
            insert_node(
                &store,
                "node-a",
                Some(profile(1, "a.example.com")),
                None,
                vec![
                    agent(AgentKind::Sensor, "001.piglet", Some(""), None),
                    agent(AgentKind::Sensor, "002.piglet", Some(""), None),
                    agent(AgentKind::SemiSupervised, "001.hog", Some(""), None),
                ],
            );
            insert_node(
                &store,
                "node-b",
                Some(profile(2, "b.example.com")),
                None,
                vec![agent(AgentKind::Sensor, "001.piglet", Some(""), None)],
            );
        }

        let res = schema
            .execute_as_system_admin(
                r"{customerSensorList(first: 10) { edges { node { hostFqdn eventSensorNames } } } }",
            )
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        assert_eq!(
            data["customerSensorList"]["edges"],
            json!([
                { "node": { "hostFqdn": "a.example.com", "eventSensorNames": ["piglet.a.example.com"] } },
                { "node": { "hostFqdn": "b.example.com", "eventSensorNames": ["piglet.b.example.com"] } },
            ])
        );
    }

    /// The applied configuration and the draft of a sensor agent.
    type Configs = (Option<&'static str>, Option<&'static str>);

    #[tokio::test]
    async fn returns_the_applied_role_of_each_sensor() {
        const ROLES: &str = r"{ customerSensorList(first: 100) {
            edges { node { hostFqdn eventSensorNames role } }
        } }";

        let storage = Some(r#"role = "storage""#);
        let collector = Some(r#"role = "collector""#);
        let integrated = Some(r#"role = "integrated""#);
        let cases: [(&[Configs], &str); 12] = [
            (&[(collector, None)], "COLLECTOR"),
            (&[(integrated, None)], "INTEGRATED"),
            (&[(storage, None)], "STORAGE"),
            (&[(Some(""), None)], "INTEGRATED"),
            (&[(Some(r#"role = "recorder""#), None)], "INTEGRATED"),
            (&[(Some("role = 1"), None)], "INTEGRATED"),
            // Only the draft has another role.
            (&[(Some(""), storage)], "INTEGRATED"),
            (&[(storage, collector)], "STORAGE"),
            // Several agents.
            (&[(storage, None), (storage, collector)], "STORAGE"),
            (&[(storage, None), (collector, None)], "INTEGRATED"),
            (&[(collector, None), (integrated, None)], "INTEGRATED"),
            (&[(storage, None), (None, storage)], "INTEGRATED"),
        ];
        let schema = TestSchema::new().await;
        for (index, (agents, _)) in cases.iter().enumerate() {
            let mut agents: Vec<_> = agents
                .iter()
                .zip(1..)
                .map(|((config, draft), instance)| {
                    let key = format!("{instance:03}.piglet");
                    agent(AgentKind::Sensor, &key, *config, *draft)
                })
                .collect();
            // The configuration of an agent of another kind has no role.
            agents.push(agent(
                AgentKind::Unsupervised,
                "001.reconverge",
                collector,
                None,
            ));
            insert_node(
                &schema.store(),
                &format!("node-{index}"),
                Some(profile(1, &format!("host{index:02}.example.com"))),
                None,
                agents,
            );
        }

        let res = schema.execute_as_system_admin(ROLES).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let expected: Vec<_> = cases
            .iter()
            .enumerate()
            .map(|(index, (_, role))| {
                let host = format!("host{index:02}.example.com");
                json!({ "node": {
                    "hostFqdn": host,
                    "eventSensorNames": [format!("piglet.{host}")],
                    "role": role,
                } })
            })
            .collect();
        assert_eq!(
            res.data.into_json().unwrap()["customerSensorList"]["edges"],
            json!(expected)
        );
    }
}

#[cfg(test)]
mod marked_tests {
    use super::super::super::{
        Role, TestSchema, run_test_support::mark_restored_sensor,
        time_series_generation_test_support::insert_generator_node,
    };

    #[tokio::test]
    async fn every_caller_gets_only_unmarked_sensors() {
        let schema = TestSchema::new().await;
        insert_generator_node(&schema.store(), "marked.example", 1);
        insert_generator_node(&schema.store(), "ordinary.example", 1);
        mark_restored_sensor(&schema.store(), "piglet.marked.example", None);
        let query = "{customerSensorList(first: 10) { edges { node { hostFqdn } } }}";
        for (role, customers) in [
            (Role::SystemAdministrator, None),
            (Role::SecurityAdministrator, Some(vec![1])),
            (Role::SecurityManager, Some(vec![1, 2])),
            (Role::SecurityMonitor, Some(vec![2])),
        ] {
            let response = schema
                .execute_as_scoped_user(query, role, customers.clone())
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let rows = response.data.into_json().unwrap()["customerSensorList"]["edges"].clone();
            let expected = if customers == Some(vec![2]) {
                serde_json::json!([])
            } else {
                serde_json::json!([{ "node": { "hostFqdn": "ordinary.example" }}])
            };
            assert_eq!(rows, expected);
        }
    }
}
