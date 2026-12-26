use std::time::Duration;

use async_graphql::connection::OpaqueCursor;
use async_graphql::{
    Context, Object, Result,
    connection::{Connection, Edge, EmptyFields},
};
use review_database::UniqueKey;
use review_protocol::types::ResourceUsage;
use tracing::info;

use super::{
    super::{Role, RoleGuard, SharedAgentManager, customer_access},
    ManagerNodeHostname, NodeStatusQuery, matches_manager_hostname,
    time_sync::NodeTimeSync,
};
use super::{
    AgentKind, AgentStatus, BoundAddr, ComplexObject, Cow, Deserialize, ExternalServiceKind,
    ExternalServiceStatus, ID, Indexable, Lifecycle, NodeProfile, Options, Serialize, SimpleObject,
    StringNumber, database, host_address, install_state, scoped_node_count,
};
use crate::graphql::query_with_constraints;
use crate::info_with_caller;

/// How long a node's Host Agent is given to report its time synchronization.
///
/// The Host Agent bounds its own handling to 5 seconds.
const TIME_SYNC_TIMEOUT: Duration = Duration::from_secs(6);

#[Object]
impl NodeStatusQuery {
    /// A list of status of nodes.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn node_status_list(
        &self,
        ctx: &Context<'_>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, NodeStatus, NodeStatusTotalCount, EmptyFields>>
    {
        info_with_caller!(ctx, "Node status lookup requested");
        query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move { load(ctx, after, before, first, last).await },
        )
        .await
    }
}

async fn load(
    ctx: &Context<'_>,
    after: Option<OpaqueCursor<Vec<u8>>>,
    before: Option<OpaqueCursor<Vec<u8>>>,
    first: Option<usize>,
    last: Option<usize>,
) -> Result<Connection<OpaqueCursor<Vec<u8>>, NodeStatus, NodeStatusTotalCount, EmptyFields>> {
    let users_customers = customer_access::users_customers(ctx)?;
    let users_customers = users_customers.as_deref();
    let (node_list, has_previous, has_next) = {
        let store = crate::graphql::get_store(ctx)?;
        let map = store.node_map();
        // Apply customer filtering while collecting edges to keep pagination metadata consistent.
        let (node_list, has_previous, has_next) =
            super::super::process_load_edges(&map, after, before, first, last, None, |node| {
                customer_access::can_access_node(users_customers, node)
            });
        let node_list = node_list
            .into_iter()
            .map(|res| {
                res.map_err(|e| {
                    crate::graphql::store_failure::store_failure("cannot read status row", &e)
                })
            })
            .collect::<Result<Vec<_>>>()?;
        (node_list, has_previous, has_next)
    };

    let agent_manager = ctx.data::<SharedAgentManager>()?;
    let manager_node_hostname = ctx.data::<ManagerNodeHostname>()?;

    let mut connection =
        Connection::with_additional_fields(has_previous, has_next, NodeStatusTotalCount);

    for node in node_list {
        let hostname = node
            .profile
            .as_ref()
            .map_or_default(|profile| profile.hostname.as_str());

        let is_manager = matches_manager_hostname(manager_node_hostname, hostname);

        let (resource_usage, ping, time_sync) = fetch_runtime_status(agent_manager, hostname).await;

        let key = node.unique_key();
        connection.edges.push(Edge::new(
            OpaqueCursor(key.to_vec()),
            NodeStatus::new(node, resource_usage.as_ref(), ping, time_sync, is_manager),
        ));
    }
    Ok(connection)
}

// Returns the resource usage, ping time and time synchronization of the given hostname, asking
// for all three at once. Only the time synchronization request is bounded by a timeout.
async fn fetch_runtime_status(
    agent_manager: &SharedAgentManager,
    hostname: &str,
) -> (
    Option<ResourceUsage>,
    Option<Duration>,
    Option<NodeTimeSync>,
) {
    let (resource_usage, ping, time_sync) = tokio::join!(
        agent_manager.get_resource_usage(hostname),
        agent_manager.ping(hostname),
        tokio::time::timeout(TIME_SYNC_TIMEOUT, agent_manager.time_sync_status(hostname)),
    );
    (
        resource_usage.ok(),
        ping.ok(),
        time_sync.ok().and_then(Result::ok).map(Into::into),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use assert_json_diff::assert_json_include;
    use serde_json::json;

    use super::super::test_support::{MockAgentManager, insert_active_node, insert_apps, put_node};
    use crate::graphql::{Role, SharedAgentManager, TestSchema};

    #[tokio::test]
    async fn unreachable_manager_host_has_no_resource_usage_or_ping() {
        let schema = TestSchema::new().await;
        let hostname = gethostname::gethostname().to_string_lossy().into_owned();
        assert_ne!(hostname, "");
        insert_active_node(&schema.store(), "manager", 1, &hostname);

        let res = schema
            .execute_as_system_admin(
                r"{nodeStatusList{edges{node{manager cpuUsage totalMemory usedMemory
                    totalDiskSpace usedDiskSpace ping timeSync{enabled}}}}}",
            )
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeStatusList": {
                    "edges": [{"node": {
                        "manager": true,
                        "cpuUsage": null,
                        "totalMemory": null,
                        "usedMemory": null,
                        "totalDiskSpace": null,
                        "usedDiskSpace": null,
                        "ping": null,
                        "timeSync": null
                    }}]
                }
            })
        );
    }

    #[tokio::test]
    async fn manager_is_the_node_the_host_program_names() {
        const CONFIGURED: &str = "analysis.customer.test";
        let os = gethostname::gethostname().to_string_lossy().into_owned();
        assert_ne!(os, "");
        assert_ne!(os, CONFIGURED);
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
        });
        let schema =
            TestSchema::new_with_manager_node_hostname(agent_manager, Some(CONFIGURED.to_string()))
                .await;
        insert_active_node(&schema.store(), "os-host", 1, &os);
        insert_active_node(&schema.store(), "analysis", 1, CONFIGURED);

        let res = schema
            .execute_as_system_admin(r"{nodeStatusList{edges{node{name manager}}}}")
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeStatusList": {
                    "edges": [
                        {"node": {"name": "analysis", "manager": true}},
                        {"node": {"name": "os-host", "manager": false}}
                    ]
                }
            })
        );
    }

    #[tokio::test]
    async fn manager_is_recognized_by_profile_hostname_with_domain() {
        let schema = TestSchema::new().await;
        let os = gethostname::gethostname().to_string_lossy().into_owned();
        assert_ne!(os, "");
        let hostname = format!("{os}.example.com");
        insert_active_node(&schema.store(), "manager", 1, &hostname);

        let res = schema
            .execute_as_system_admin(r"{nodeStatusList{edges{node{manager profile{hostname}}}}}")
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        // A dotted OS hostname is compared exactly, so only a single-label one
        // is recognized as the first label of the profile hostname.
        let manager = !os.contains('.');
        assert_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeStatusList": {
                    "edges": [{"node": {
                        "manager": manager,
                        "profile": {"hostname": hostname}
                    }}]
                }
            })
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn test_node_status_list() {
        let mut online_apps_by_host_id = HashMap::new();

        let manager_hostname = gethostname::gethostname().to_string_lossy().into_owned();
        insert_apps(
            manager_hostname.as_str(),
            &["sensor"],
            &mut online_apps_by_host_id,
        );
        insert_apps(
            "analysis",
            &["semi-supervised", "unsupervised"],
            &mut online_apps_by_host_id,
        );

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // check empty
        let res = schema
            .execute_as_system_admin(r"{nodeList{totalCount}}")
            .await;
        assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "0"}}"#);

        // insert 2 nodes
        let mutation = format!(
            r#"
            mutation {{
                insertNode(
                    name: "node1",
                    customerId: 0,
                    description: "This node has the Manager.",
                    hostname: "{manager_hostname}",
                    agents: [
                        {{
                            key: "sensor"
                            kind: SENSOR
                            status: ENABLED
                            draft: "my_val=1"
                        }}
                    ],
                    externalServices: []
                )
            }}"#
        );
        let res = schema.execute_as_system_admin(&mutation).await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        let res = schema
            .execute_as_system_admin(
                format!(
                    r#"mutation {{
                        applyNode(
                            id: "0"
                            node: {{
                                name: "node1",
                                nameDraft: "node1",
                                profile: null,
                                profileDraft: {{
                                    customerId: 0,
                                    description: "This node has the Manager.",
                                    hostname: "{manager_hostname}"
                                }},
                                agents: [
                                    {{
                                        key: "sensor"
                                        kind: SENSOR
                                        status: ENABLED
                                        config: null
                                        draft: "my_val=1"
                                    }}],
                                externalServices: []
                            }}
                        )
                    }}"#
                )
                .as_str(),
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

        let res = schema.execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "node2",
                        customerId: 0,
                        description: "This is the node for the Unsupervised and the Semi-supervised module.",
                        hostname: "analysis",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                            draft: "cpus = 2"
                        },
                        {
                            key: "semi-supervised"
                            kind: SEMI_SUPERVISED
                            status: ENABLED
                            draft: "my_val=2"
                        }],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "1"}"#);

        let res = schema.execute_as_system_admin(
                r#"mutation {
                    applyNode(
                        id: "1"
                        node: {
                            name: "node2",
                            nameDraft: "node2",
                            profile: null,
                            profileDraft: {
                                customerId: 0,
                                description: "This is the node for the Unsupervised and the Semi-supervised module.",
                                hostname: "analysis"
                            },
                            agents: [{
                                key: "unsupervised"
                                kind: UNSUPERVISED
                                status: ENABLED
                                config: null
                                draft: "cpus = 2"
                            },
                            {
                                key: "semi-supervised"
                                kind: SEMI_SUPERVISED
                                status: ENABLED
                                config: null
                                draft: "my_val=2"
                            }],
                            externalServices: []
                        }
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{applyNode: "1"}"#);

        // check node status list
        let res = schema
            .execute_as_system_admin(
                r"query {
                    nodeStatusList(first: 10) {
                        edges {
                            node {
                                name
                                nameDraft
                                profile {
                                    customerId
                                    description
                                    hostname
                                }
                                profileDraft {
                                    customerId
                                    description
                                    hostname
                                }
                                cpuUsage
                                totalMemory
                                usedMemory
                                totalDiskSpace
                                usedDiskSpace
                                ping
                                manager
                                agents {
                                    kind
                                    storedStatus
                                    config
                                    draft
                                }
                                externalServices {
                                    kind
                                    storedStatus
                                    draft
                                }
                            }
                        }
                    }
                  }",
            )
            .await;

        assert_json_include!(
            actual: res.data.into_json().unwrap(),
            expected: json!({
                "nodeStatusList": {
                    "edges": [
                        {
                            "node": {
                                "name": "node1",
                                "nameDraft": "node1",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This node has the Manager.",
                                    "hostname": manager_hostname
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This node has the Manager.",
                                    "hostname": manager_hostname
                                },
                                "cpuUsage": 20.0,
                                "totalMemory": "1000",
                                "usedMemory": "100",
                                "totalDiskSpace": "1000",
                                "usedDiskSpace": "100",
                                "ping": 0.00001,
                                "manager": true,
                                "agents": [
                                    {
                                        "kind": "SENSOR",
                                        "storedStatus": "ENABLED",
                                        "config": "my_val=1",
                                        "draft": "my_val=1",
                                    }
                                ],
                                "externalServices": [],
                            }
                        },
                        {
                            "node": {
                                "name": "node2",
                                "nameDraft": "node2",
                                "profile": {
                                    "customerId": "0",
                                    "description": "This is the node for the Unsupervised and the Semi-supervised module.",
                                    "hostname": "analysis"
                                },
                                "profileDraft": {
                                    "customerId": "0",
                                    "description": "This is the node for the Unsupervised and the Semi-supervised module.",
                                    "hostname": "analysis"
                                },
                                "cpuUsage": 20.0,
                                "totalMemory": "1000",
                                "usedMemory": "100",
                                "totalDiskSpace": "1000",
                                "usedDiskSpace": "100",
                                "ping": 0.00001,
                                "manager": false,
                                "agents": [
                                    {
                                        "kind": "UNSUPERVISED",
                                        "storedStatus": "ENABLED",
                                        "config": "cpus = 2",
                                        "draft": "cpus = 2"
                                    },
                                    {
                                        "kind": "SEMI_SUPERVISED",
                                        "storedStatus": "ENABLED",
                                        // review-database completes the
                                        // stored engine configuration with a
                                        // section per detection model.
                                        "config": review_database::complete_engine_document(
                                            review_database::AgentKind::SemiSupervised,
                                            "my_val=2",
                                            &|_| None,
                                            &|_| None,
                                            review_database::CompletionMode::Apply,
                                        )
                                        .unwrap(),
                                        "draft": "my_val=2"
                                    }
                                ],
                                "externalServices": [],
                            }
                        }
                    ]
                }
            })
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn check_node_status_list_ordering() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps("collector", &["sensor1"], &mut online_apps_by_host_id);
        insert_apps(
            "analysis",
            &["semi-supervised", "unsupervised"],
            &mut online_apps_by_host_id,
        );

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
        });

        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // Insert 5 nodes
        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "test1",
                        customerId: 0,
                        description: "This node has the Unsupervised and the Semi-supervised.",
                        hostname: "admin.aice-security.com",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                        },
                        {
                            key: "semi-supervised"
                            kind: SEMI_SUPERVISED
                            status: ENABLED
                        }],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "test2",
                        customerId: 0,
                        description: "This node has the Unsupervised and the Semi-supervised.",
                        hostname: "admin.aice-security.com",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                        },
                        {
                            key: "semi-supervised"
                            kind: SEMI_SUPERVISED
                            status: ENABLED
                        }],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), "null");

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "test3",
                        customerId: 0,
                        description: "This node has the Unsupervised and the Semi-supervised.",
                        hostname: "admin3.aice-security.com",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                        },
                        {
                            key: "semi-supervised"
                            kind: SEMI_SUPERVISED
                            status: ENABLED
                        }],
                        externalServices: []
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "1"}"#);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "test4",
                        customerId: 0,
                        description: "This node has the Unsupervised and the Semi-supervised.",
                        hostname: "admin4.aice-security.com",
                        agents: [{
                            key: "unsupervised"
                            kind: UNSUPERVISED
                            status: ENABLED
                        },
                        {
                            key: "semi-supervised"
                            kind: SEMI_SUPERVISED
                            status: ENABLED
                        }],
                        externalServices: []
                        )
                    }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "2"}"#);

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertNode(
                        name: "test5",
                        customerId: 0,
                        description: "This node has the Sensor.",
                        hostname: "admin5.aice-security.com",
                        agents: [{
                            key: "sensor1@collector"
                            kind: SENSOR
                            status: ENABLED
                        }],
                        externalServices: []
                    )
            }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r#"{insertNode: "3"}"#);

        let res = schema
            .execute_as_system_admin(r"{nodeStatusList(first:5){edges{node{name}}}}")
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{nodeStatusList: {edges: [{node: {name: "test1"}}, {node: {name: "test3"}}, {node: {name: "test4"}}, {node: {name: "test5"}}]}}"#
        );

        let res = schema
            .execute_as_system_admin(
                r"{nodeStatusList(last:5){edges{node{name}},pageInfo{endCursor}}}",
            )
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{nodeStatusList: {edges: [{node: {name: "test1"}}, {node: {name: "test3"}}, {node: {name: "test4"}}, {node: {name: "test5"}}], pageInfo: {endCursor: "WzExNiwxMDEsMTE1LDExNiw1M10"}}}"#
        );

        let res = schema.execute_as_system_admin(r#"{nodeStatusList(last:3,before:"WzExNiwxMDEsMTE1LDExNiw1MV0"){edges{node{name}},pageInfo{startCursor}}}"#)
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{nodeStatusList: {edges: [{node: {name: "test1"}}], pageInfo: {startCursor: "WzExNiwxMDEsMTE1LDExNiw0OV0"}}}"#
        );

        let res = schema.execute_as_system_admin(r#"{nodeStatusList(first:3,after:"WzExNiwxMDEsMTE1LDExNiw1MV0"){edges{node{name}},pageInfo{endCursor}}}"#)
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{nodeStatusList: {edges: [{node: {name: "test4"}}, {node: {name: "test5"}}], pageInfo: {endCursor: "WzExNiwxMDEsMTE1LDExNiw1M10"}}}"#
        );

        let res = schema.execute_as_system_admin(r#"{nodeStatusList(last:2, after:"WzExNiwxMDEsMTE1LDExNiw1M10"){edges{node{name}}}}"#)
            .await;
        assert!(res.is_err());

        let res = schema.execute_as_system_admin(r#"{nodeStatusList(first:2, before:"WzExNiwxMDEsMTE1LDExNiw1M10"){edges{node{name}}}}"#)
            .await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn node_status_customer_scoping_pagination_admin_allowed() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps("allowed-host", &["sensor"], &mut online_apps_by_host_id);
        insert_apps("customer2-host", &["sensor"], &mut online_apps_by_host_id);

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id0 = insert_active_node(&schema.store(), "a_customer2_status", 2, "customer2-host");
        let id1 = insert_active_node(&schema.store(), "b_customer1_status", 1, "allowed-host");
        assert_eq!(id0, 0);
        assert_eq!(id1, 1);

        let res = schema
            .execute_as_system_admin(
                r"{nodeStatusList(first: 1){edges{node{name}} pageInfo{hasNextPage hasPreviousPage}}}",
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );

        let data = res.data.into_json().unwrap();
        let edges = data["nodeStatusList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["name"], "a_customer2_status");
        assert_eq!(
            data["nodeStatusList"]["pageInfo"]["hasNextPage"],
            json!(true)
        );
        assert_eq!(
            data["nodeStatusList"]["pageInfo"]["hasPreviousPage"],
            json!(false)
        );
    }

    #[tokio::test]
    async fn node_status_customer_scoping_pagination_allowed() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps("allowed-host", &["sensor"], &mut online_apps_by_host_id);
        insert_apps("forbidden-host", &["sensor"], &mut online_apps_by_host_id);

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id0 = insert_active_node(&schema.store(), "a_forbidden_status", 2, "forbidden-host");
        let id1 = insert_active_node(&schema.store(), "b_allowed_status", 1, "allowed-host");
        assert_eq!(id0, 0);
        assert_eq!(id1, 1);

        let res = schema
            .execute_as_scoped_user(
                r"{nodeStatusList(first: 1){edges{node{name}} pageInfo{hasNextPage hasPreviousPage}}}",
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );

        let data = res.data.into_json().unwrap();
        let edges = data["nodeStatusList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["node"]["name"], "b_allowed_status");
        assert_eq!(
            data["nodeStatusList"]["pageInfo"]["hasNextPage"],
            json!(false)
        );
        assert_eq!(
            data["nodeStatusList"]["pageInfo"]["hasPreviousPage"],
            json!(false)
        );
    }

    #[tokio::test]
    async fn node_status_customer_scoping_pagination_forbidden() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps("forbidden-host", &["sensor"], &mut online_apps_by_host_id);

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id0 = insert_active_node(&schema.store(), "a_forbidden_status", 2, "forbidden-host");
        assert_eq!(id0, 0);

        let res = schema
            .execute_as_scoped_user(
                r"{nodeStatusList(first: 1){edges{node{name}} pageInfo{hasNextPage hasPreviousPage}}}",
                Role::SecurityAdministrator,
                Some(vec![1]),
            )
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );

        let data = res.data.into_json().unwrap();
        let edges = data["nodeStatusList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 0);
        assert_eq!(
            data["nodeStatusList"]["pageInfo"]["hasNextPage"],
            json!(false)
        );
        assert_eq!(
            data["nodeStatusList"]["pageInfo"]["hasPreviousPage"],
            json!(false)
        );
    }

    /// A Security Monitor polls the status of only its own customers' nodes.
    #[tokio::test]
    async fn security_monitor_lists_only_its_customers_node_status() {
        let mut online_apps_by_host_id = HashMap::new();
        insert_apps(
            "host1.example.com",
            &["sensor"],
            &mut online_apps_by_host_id,
        );
        insert_apps(
            "host2.example.com",
            &["sensor"],
            &mut online_apps_by_host_id,
        );

        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id,
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        let id0 = insert_active_node(&schema.store(), "node_customer_1", 1, "host1.example.com");
        let id1 = insert_active_node(&schema.store(), "node_customer_2", 2, "host2.example.com");
        let id2 = put_node(&schema.store(), "node_no_customer", None, vec![], vec![]);
        assert_eq!((id0, id1, id2), (0, 1, 2));

        let res = schema
            .execute_as_scoped_user(
                r"{nodeStatusList{totalCount edges{node{id name}}}}",
                Role::SecurityMonitor,
                Some(vec![1]),
            )
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap(),
            json!({
                "nodeStatusList": {
                    "totalCount": "1",
                    "edges": [{"node": {"id": "0", "name": "node_customer_1"}}]
                }
            })
        );
    }
}

/// One agent of a node, as the status read path renders it.
///
/// It carries the same install state `Agent` does, because `nodeStatusList` is
/// one of the two routes that state has to be readable on. It stays a
/// snapshot rather than becoming an `Agent`: the configuration payload and the
/// node identity belong to the list path, not to a status poll. `instance` is
/// what tells two rows of one kind on one host apart here, since a snapshot
/// carries no `key`.
#[derive(Clone, Deserialize, Serialize, SimpleObject, PartialEq)]
#[graphql(complex)]
pub struct AgentSnapshot {
    kind: AgentKind,
    stored_status: AgentStatus,

    /// Serialized TOML string containing the configuration of the agent.
    config: Option<String>,

    /// Serialized TOML string containing the draft configuration of the agent.
    draft: Option<String>,

    /// The instance number this entry is, or null for an entry with no
    /// instance dimension and for one written before any number was recorded.
    #[graphql(skip)]
    instance: Option<u32>,

    /// The version of the build installed on the host, as the host reports it.
    ///
    /// An opaque display label that is not required to be semver. It is null
    /// together with `installedCommit` or not at all.
    installed_version: Option<String>,

    /// The commit of the build installed on the host, as the host reports it.
    ///
    /// Null together with `installedVersion` or not at all.
    installed_commit: Option<String>,

    /// The install and run state of the build on the host, or null if the
    /// entry's kind maps to no package-id.
    lifecycle: Option<Lifecycle>,
}

#[ComplexObject]
impl AgentSnapshot {
    /// The instance number this entry is, rendered as a decimal string.
    ///
    /// It is a `StringNumber` rather than an `Int` because the stored number
    /// is a `u32`, whose upper half has no valid `Int` representation.
    async fn instance(&self) -> Option<StringNumber<u32>> {
        self.instance.map(StringNumber)
    }

    /// Whether the store holds a build newer than the one installed for this
    /// entry that counts as an update of it.
    ///
    /// With a release build installed, only a newer release build counts (a
    /// test build of the same version does not); with a test build
    /// installed, or a build the store does not serve, any newer build
    /// counts, release or test. An older build never does. It is `false`
    /// for an entry with nothing installed and for one whose kind maps to
    /// no package-id.
    ///
    /// A `false` here is only "up to date" when `updateCheckFailed` is
    /// `false`; the two must be read together.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context. A failed lookup is not an error: it is reported through
    /// `updateCheckFailed`.
    async fn update_available(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::update_state_for_row(ctx, self)
            .await?
            .available)
    }

    /// Whether this response's lookup of an update for the build installed for
    /// this entry failed.
    ///
    /// When it is `true`, `updateAvailable` is `false`, and a client must not
    /// render that pair as "up to date".
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context.
    async fn update_check_failed(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::update_state_for_row(ctx, self)
            .await?
            .check_failed)
    }

    /// Whether the trust generation active for this response withdraws the
    /// build installed for this entry.
    ///
    /// A withdrawn build is no longer served for new installs or updates, but
    /// stays installed where it already runs; the remedy is to update this
    /// entry to another build.
    ///
    /// A `false` here is "not withdrawn" only when `withdrawalCheckFailed` is
    /// `false`; the two must be read together. An entry with nothing installed
    /// and one whose kind maps to no package-id are both `false`, and consult
    /// nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context. A failed check is not an error: it is reported through
    /// `withdrawalCheckFailed`.
    async fn installed_build_withdrawn(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::withdrawal_state_for_row(ctx, self)
            .await?
            .withdrawn)
    }

    /// Whether this response's check of whether this entry's installed
    /// build is withdrawn failed.
    ///
    /// It is `true` only when the check failed, and `installedBuildWithdrawn`
    /// is then `false` because nothing was answered; a client must not render
    /// that pair as "not withdrawn". An entry with nothing installed and one
    /// whose kind maps to no package-id are both `false`: nothing was asked,
    /// so nothing failed.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context.
    async fn withdrawal_check_failed(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::withdrawal_state_for_row(ctx, self)
            .await?
            .check_failed)
    }
}

impl install_state::InstallStateRow for AgentSnapshot {
    fn package_id(&self) -> Option<Cow<'_, str>> {
        database::AgentKind::from(self.kind)
            .package_id()
            .map(Cow::Borrowed)
    }

    fn installed_version(&self) -> Option<&str> {
        self.installed_version.as_deref()
    }
    fn installed_commit(&self) -> Option<&str> {
        self.installed_commit.as_deref()
    }
    fn lifecycle(&self) -> Option<Lifecycle> {
        self.lifecycle
    }
}

/// One external service of a node, as the status read path renders it.
///
/// The counterpart of [`AgentSnapshot`], and a snapshot for the same reason.
#[derive(Clone, Deserialize, Serialize, SimpleObject, PartialEq)]
#[graphql(complex)]
pub struct ExternalServiceSnapshot {
    kind: ExternalServiceKind,
    stored_status: ExternalServiceStatus,

    /// Serialized TOML string containing the draft configuration of the external service.
    draft: Option<String>,

    /// The instance number this entry is, or null for an entry with no
    /// instance dimension and for one written before any number was recorded.
    #[graphql(skip)]
    instance: Option<u32>,

    /// The version of the build installed on the host, as the host reports it.
    ///
    /// An opaque display label that is not required to be semver. It is null
    /// together with `installedCommit` or not at all.
    installed_version: Option<String>,

    /// The commit of the build installed on the host, as the host reports it.
    ///
    /// Null together with `installedVersion` or not at all.
    installed_commit: Option<String>,

    /// The install and run state of the build on the host, or null if the
    /// entry's kind maps to no package-id.
    ///
    /// `TI_CONTAINER` deploys from no package, so it reports null here rather
    /// than `NOT_INSTALLED`.
    lifecycle: Option<Lifecycle>,

    /// The addresses this instance is currently bound to.
    ///
    /// An instance that has bound nothing yields the empty list, never null.
    bound_addrs: Vec<BoundAddr>,
}

#[ComplexObject]
impl ExternalServiceSnapshot {
    /// The instance number this entry is, rendered as a decimal string.
    ///
    /// It is a `StringNumber` rather than an `Int` because the stored number
    /// is a `u32`, whose upper half has no valid `Int` representation.
    async fn instance(&self) -> Option<StringNumber<u32>> {
        self.instance.map(StringNumber)
    }

    /// Whether the store holds a build newer than the one installed for this
    /// entry that counts as an update of it.
    ///
    /// With a release build installed, only a newer release build counts (a
    /// test build of the same version does not); with a test build
    /// installed, or a build the store does not serve, any newer build
    /// counts, release or test. An older build never does. It is `false`
    /// for an entry with nothing installed and for one whose kind maps to
    /// no package-id.
    ///
    /// A `false` here is only "up to date" when `updateCheckFailed` is
    /// `false`; the two must be read together.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context. A failed lookup is not an error: it is reported through
    /// `updateCheckFailed`.
    async fn update_available(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::update_state_for_row(ctx, self)
            .await?
            .available)
    }

    /// Whether this response's lookup of an update for the build installed for
    /// this entry failed.
    ///
    /// When it is `true`, `updateAvailable` is `false`, and a client must not
    /// render that pair as "up to date".
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context.
    async fn update_check_failed(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::update_state_for_row(ctx, self)
            .await?
            .check_failed)
    }

    /// Whether the trust generation active for this response withdraws the
    /// build installed for this entry.
    ///
    /// A withdrawn build is no longer served for new installs or updates, but
    /// stays installed where it already runs; the remedy is to update this
    /// entry to another build.
    ///
    /// A `false` here is "not withdrawn" only when `withdrawalCheckFailed` is
    /// `false`; the two must be read together. An entry with nothing installed
    /// and one whose kind maps to no package-id are both `false`, and consult
    /// nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context. A failed check is not an error: it is reported through
    /// `withdrawalCheckFailed`.
    async fn installed_build_withdrawn(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::withdrawal_state_for_row(ctx, self)
            .await?
            .withdrawn)
    }

    /// Whether this response's check of whether this entry's installed
    /// build is withdrawn failed.
    ///
    /// It is `true` only when the check failed, and `installedBuildWithdrawn`
    /// is then `false` because nothing was answered; a client must not render
    /// that pair as "not withdrawn". An entry with nothing installed and one
    /// whose kind maps to no package-id are both `false`: nothing was asked,
    /// so nothing failed.
    ///
    /// # Errors
    ///
    /// Returns an error if the package deployer is missing from the GraphQL
    /// context.
    async fn withdrawal_check_failed(&self, ctx: &Context<'_>) -> Result<bool> {
        Ok(install_state::withdrawal_state_for_row(ctx, self)
            .await?
            .check_failed)
    }
}

impl install_state::InstallStateRow for ExternalServiceSnapshot {
    fn package_id(&self) -> Option<Cow<'_, str>> {
        database::ExternalServiceKind::from(self.kind)
            .package_id()
            .map(Cow::Borrowed)
    }

    fn installed_version(&self) -> Option<&str> {
        self.installed_version.as_deref()
    }
    fn installed_commit(&self) -> Option<&str> {
        self.installed_commit.as_deref()
    }
    fn lifecycle(&self) -> Option<Lifecycle> {
        self.lifecycle
    }
}

#[derive(Clone, Deserialize, Serialize, SimpleObject)]
#[graphql(complex)]
pub(super) struct NodeStatus {
    #[graphql(skip)]
    id: u32,

    /// The name of the node.
    ///
    /// This is the user-defined name for the node, which may or may not be the same as the node's
    /// hostname. The name should not be confused with the node's hostname, even though they could
    /// be identical by coincidence.
    name: String,
    name_draft: Option<String>,

    profile: Option<NodeProfile>,
    profile_draft: Option<NodeProfile>,

    /// The average CPU usage in percent.
    cpu_usage: Option<f32>,

    /// The RAM size in bytes.
    #[graphql(skip)]
    total_memory: Option<u64>,

    /// The amount of used RAM in bytes.
    #[graphql(skip)]
    used_memory: Option<u64>,

    /// The total disk space in bytes.
    #[graphql(skip)]
    total_disk_space: Option<u64>,

    /// The total disk space in bytes that is currently used.
    #[graphql(skip)]
    used_disk_space: Option<u64>,

    /// The round-trip time to the node.
    #[graphql(skip)]
    ping: Option<Duration>,

    /// The node's time synchronization, as its Host Agent reports it. Null when the Host Agent is
    /// not connected, does not support the request, fails it, or does not answer within 6 seconds.
    time_sync: Option<NodeTimeSync>,

    /// Indicates whether the Manager server is running on this node or not.
    manager: bool,

    /// The list of agents running on the node. `AgentSnapshot` contains the agent's kind, stored
    /// status in the database, config and draft configurations, and the build state the host
    /// reports.
    agents: Vec<AgentSnapshot>,

    /// The list of external services running on the node. `ExternalServiceSnapshot` contains the
    /// external service's kind, stored status in the database, draft configurations, and the build
    /// state the host reports.
    external_services: Vec<ExternalServiceSnapshot>,
}

#[ComplexObject]
impl NodeStatus {
    /// The host-to-host address and this Host Agent's last host table answer.
    async fn host_address(&self, ctx: &Context<'_>) -> Option<host_address::NodeHostAddress> {
        host_address::load(ctx, self.profile.as_ref().map(|profile| &profile.inner)).await
    }

    async fn id(&self) -> ID {
        ID(self.id.to_string())
    }
    /// The RAM size in bytes within the range representable by a `u64`.
    async fn total_memory(&self) -> Option<StringNumber<u64>> {
        self.total_memory.map(StringNumber)
    }
    /// The amount of used RAM in bytes within the range representable by a `u64`.
    async fn used_memory(&self) -> Option<StringNumber<u64>> {
        self.used_memory.map(StringNumber)
    }
    /// The total disk space in bytes within the range representable by a `u64`.
    async fn total_disk_space(&self) -> Option<StringNumber<u64>> {
        self.total_disk_space.map(StringNumber)
    }
    /// The total disk space in bytes that is currently used within the range representable by a
    /// `u64`.
    async fn used_disk_space(&self) -> Option<StringNumber<u64>> {
        self.used_disk_space.map(StringNumber)
    }
    /// The round-trip time to the node in seconds.
    async fn ping(&self) -> Option<f64> {
        self.ping.map(|d| d.as_secs_f64())
    }
}

impl NodeStatus {
    fn new(
        node: database::Node,
        resource_usage: Option<&review_protocol::types::ResourceUsage>,
        ping: Option<Duration>,
        time_sync: Option<NodeTimeSync>,
        manager: bool,
    ) -> Self {
        let agents = node
            .agents
            .iter()
            .map(|agent| {
                let state = install_state::projected_state(
                    agent.kind.package_id(),
                    agent.installed_version.as_deref(),
                    agent.installed_commit.as_deref(),
                    agent.lifecycle,
                );
                AgentSnapshot {
                    kind: agent.kind.into(),
                    stored_status: agent.status.into(),
                    config: agent.config.as_ref().map(ToString::to_string),
                    draft: agent.draft.as_ref().map(ToString::to_string),
                    instance: agent.instance,
                    installed_version: state.version,
                    installed_commit: state.commit,
                    lifecycle: state.lifecycle,
                }
            })
            .collect();

        let external_services = node
            .external_services
            .iter()
            .map(|service| {
                let state = install_state::projected_state(
                    service.kind.package_id(),
                    service.installed_version.as_deref(),
                    service.installed_commit.as_deref(),
                    service.lifecycle,
                );
                ExternalServiceSnapshot {
                    kind: service.kind.into(),
                    stored_status: service.status.into(),
                    draft: service.draft.as_ref().map(ToString::to_string),
                    instance: service.instance,
                    installed_version: state.version,
                    installed_commit: state.commit,
                    lifecycle: state.lifecycle,
                    bound_addrs: service.bound_addrs.iter().map(Into::into).collect(),
                }
            })
            .collect();

        Self {
            id: node.id,
            name: node.name,
            name_draft: node.name_draft,
            profile: node.profile.as_ref().map(Into::into),
            profile_draft: node.profile_draft.as_ref().map(Into::into),
            cpu_usage: resource_usage.as_ref().map(|x| x.cpu_usage),
            total_memory: resource_usage.as_ref().map(|x| x.total_memory),
            used_memory: resource_usage.as_ref().map(|x| x.used_memory),
            total_disk_space: resource_usage
                .as_ref()
                .map(|x| x.disk_used_bytes + x.disk_available_bytes),
            used_disk_space: resource_usage.as_ref().map(|x| x.disk_used_bytes),
            ping,
            time_sync,
            manager,
            agents,
            external_services,
        }
    }
}

struct NodeStatusTotalCount;

#[Object]
impl NodeStatusTotalCount {
    /// The total number of edges.
    async fn total_count(&self, ctx: &Context<'_>) -> Result<StringNumber<usize>> {
        Ok(StringNumber(scoped_node_count(ctx)?))
    }
}

impl Indexable for NodeStatus {
    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.name.as_bytes())
    }

    fn index(&self) -> u32 {
        self.id
    }

    fn make_indexed_key(key: Cow<[u8]>, _index: u32) -> Cow<[u8]> {
        key
    }

    fn value(&self) -> Vec<u8> {
        bincode::DefaultOptions::new()
            .serialize(self)
            .expect("serializable")
    }

    fn set_index(&mut self, index: u32) {
        self.id = index;
    }
}
