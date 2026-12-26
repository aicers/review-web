use assert_json_diff::assert_json_eq;
use review_database as database;
use serde_json::json;

use super::super::test_support::{
    insert_active_node, installed_agent, installed_service, node_draft_input, node_input, put_node,
    stored_node,
};
use super::{agent_lookup_keys_by_customer_id, merge_installation_state};
use crate::graphql::{Role, TestSchema};

#[tokio::test]
async fn agent_lookup_keys_by_customer_id_keeps_mtls_instances() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let node = database::Node {
        host_address: None,
        id: u32::MAX,
        name: "multi-instance".to_string(),
        name_draft: Some("multi-instance".to_string()),
        profile: Some(database::NodeProfile {
            customer_id: 7,
            description: String::new(),
            hostname: "node-01.customer.internal".to_string(),
        }),
        profile_draft: None,
        agents: vec![
            database::Agent {
                node_id: u32::MAX,
                key: "001.hog".to_string(),
                kind: database::AgentKind::SemiSupervised,
                status: database::AgentStatus::Enabled,
                config: None,
                draft: None,
                installed_version: None,
                installed_commit: None,
                lifecycle: database::Lifecycle::NotInstalled,
                bound_addrs: vec![],
                instance: None,
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            },
            database::Agent {
                node_id: u32::MAX,
                key: "002.hog".to_string(),
                kind: database::AgentKind::SemiSupervised,
                status: database::AgentStatus::Enabled,
                config: None,
                draft: None,
                installed_version: None,
                installed_commit: None,
                lifecycle: database::Lifecycle::NotInstalled,
                bound_addrs: vec![],
                instance: None,
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            },
            database::Agent {
                node_id: u32::MAX,
                key: "001.piglet".to_string(),
                kind: database::AgentKind::Sensor,
                status: database::AgentStatus::Enabled,
                config: None,
                draft: None,
                installed_version: None,
                installed_commit: None,
                lifecycle: database::Lifecycle::NotInstalled,
                bound_addrs: vec![],
                instance: None,
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            },
        ],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    store.node_map().put(&node).expect("insert node");

    let mut lookup_keys = agent_lookup_keys_by_customer_id(&store)
        .expect("lookup keys")
        .remove(&7)
        .expect("customer lookup keys");
    lookup_keys.sort();

    assert_eq!(
        lookup_keys,
        vec![
            "001.hog.node-01.customer.internal",
            "001.piglet.node-01.customer.internal",
            "002.hog.node-01.customer.internal",
        ]
    );
}

// test scenario : insert node -> update node with different name -> remove node
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn node_crud() {
    let schema = TestSchema::new().await;

    // check empty
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "0"}}"#);

    // insert node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "admin.aice-security.com",
                    agents: [{
                        key: "unsupervised"
                        kind: UNSUPERVISED
                        status: ENABLED
                        draft: "detectors = []"
                    },
                    {
                        key: "sensor"
                        kind: SENSOR
                        status: ENABLED
                        draft: "test = 'toml'"
                    }],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // check node count after insert
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "1"}}"#);

    // check inserted node
    let res = schema
        .execute_as_system_admin(
            r#"{node(id: "0") {
                id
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
                agents {
                    key
                    kind
                    status
                    config
                    draft
                }
                externalServices {
                    nodeId
                    key
                    kind
                    status
                    draft
                }
            }}"#,
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "node": {
                "id": "0",
                "name": "admin node",
                "nameDraft": "admin node",
                "profile": null,
                "profileDraft": {
                    "customerId": "0",
                    "description": "This is the admin node running review.",
                    "hostname": "admin.aice-security.com",
                },
                "agents": [{
                    "key": "unsupervised",
                    "kind": "UNSUPERVISED",
                    "status": "ENABLED",
                    "config": null,
                    "draft": "detectors = []"
                },
                {
                    "key": "sensor",
                    "kind": "SENSOR",
                    "status": "ENABLED",
                    "config": null,
                    "draft": "test = 'toml'"
                }],
                "externalServices": [],
            }
        })
    );

    // update node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "admin.aice-security.com",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: "UNSUPERVISED",
                                status: "ENABLED",
                                config: null,
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED",
                                config: null,
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: []
                    },
                    new: {
                        nameDraft: "AdminNode",
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "admin.aice-security.com",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: "UNSUPERVISED",
                                status: "ENABLED",
                                draft: "cpus = 2"
                            },
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED",
                                draft: "test = 'changed_toml'"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // check node count after update
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "1"}}"#);

    // check updated node
    let res = schema
        .execute_as_system_admin(
            r#"{node(id: "0") {
                id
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
                agents {
                    key
                    kind
                    status
                    config
                    draft
                }
                externalServices {
                    nodeId
                    key
                    kind
                    status
                    draft
                }
            }}"#,
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "node": {
                "id": "0",
                "name": "admin node", // stays the same
                "nameDraft": "AdminNode", // updated
                "profile": null,
                "profileDraft": {
                    "customerId": "0",
                    "description": "This is the admin node running review.",
                    "hostname": "admin.aice-security.com",
                },
                "agents": [{
                    "key": "unsupervised",
                    "kind": "UNSUPERVISED",
                    "status": "ENABLED",
                    "config": null,
                    "draft": "cpus = 2"
                },
                {
                    "key": "sensor",
                    "kind": "SENSOR",
                    "status": "ENABLED",
                    "config": null,
                    "draft": "test = 'changed_toml'"
                }],
                "externalServices": [],
            }
        })
    );

    // try reverting node, but it should succeed even though the node is an initial draft
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
            updateNodeDraft(
                id: "0"
                old: {
                    name: "admin node",
                    nameDraft: "AdminNode",
                    profile: null
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    }
                    agents: [
                        {
                            key: "unsupervised",
                            kind: "UNSUPERVISED",
                            status: "ENABLED",
                            config: null,
                            draft: null
                        },
                        {
                            key: "sensor",
                            kind: "SENSOR",
                            status: "ENABLED",
                            config: null,
                            draft: null
                        }
                    ],
                    externalServices: []
                },
                new: {
                    nameDraft: "admin node",
                    profileDraft: null,
                    agents: null,
                    externalServices: null,
                }
            )
        }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // remove node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                removeNodes(ids: ["0"])
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{removeNodes: ["admin node"]}"#);

    // check node count after remove
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "0"}}"#);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn node_installation_state_defaults_and_is_preserved_by_draft_updates() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node"
                    customerId: 0
                    description: "description"
                    hostname: "node.example.com"
                    agents: [{ key: "agent", kind: SENSOR, status: ENABLED, draft: "value = 'old'" }]
                    externalServices: [{
                        key: "service", kind: DATA_STORE, status: ENABLED, draft: "value = 'old'"
                    }]
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // REView records an installed instance only on a node with an active
    // profile, so the profile is promoted before the install state is
    // seeded.
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNodeDraft(
                    id: "0"
                    node: {
                        name: "node"
                        nameDraft: "node"
                        profile: null
                        profileDraft: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        agents: [{
                            key: "agent", kind: SENSOR, status: ENABLED,
                            config: null, draft: "value = 'old'"
                        }]
                        externalServices: [{
                            key: "service", kind: DATA_STORE, status: ENABLED, draft: "value = 'old'"
                        }]
                    }
                ) { id }
            }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);

    let (installed_agent, installed_service) = {
        let store = schema.store();
        let (node, _, _) = store
            .node_map()
            .get_by_id(0)
            .expect("read inserted node")
            .expect("inserted node exists");
        let agent = node.agents.first().expect("one agent was inserted");
        assert_eq!(agent.installed_version, None);
        assert_eq!(agent.installed_commit, None);
        assert_eq!(agent.lifecycle, review_database::Lifecycle::NotInstalled);
        assert_eq!(agent.bound_addrs.len(), 0);
        assert_eq!(agent.instance, None);
        let service = node
            .external_services
            .first()
            .expect("one external service was inserted");
        assert_eq!(service.installed_version, None);
        assert_eq!(service.installed_commit, None);
        assert_eq!(service.lifecycle, review_database::Lifecycle::NotInstalled);
        assert_eq!(service.bound_addrs.len(), 0);
        assert_eq!(service.instance, None);

        let mut installed_agent = agent.clone();
        installed_agent.installed_version = Some("v1".to_string());
        installed_agent.installed_commit = Some("abcdef".to_string());
        installed_agent.lifecycle = review_database::Lifecycle::Running;
        installed_agent.bound_addrs = vec![("api".to_string(), "127.0.0.1:1000".to_string())];
        installed_agent.instance = Some(1);
        store
            .agents_map()
            .update(agent, &installed_agent)
            .expect("set agent installation state");

        let mut installed_service = service.clone();
        installed_service.installed_version = Some("v2".to_string());
        installed_service.installed_commit = Some("fedcba".to_string());
        installed_service.lifecycle = review_database::Lifecycle::Stopped;
        installed_service.bound_addrs = vec![("rpc".to_string(), "127.0.0.1:2000".to_string())];
        installed_service.instance = Some(2);
        store
            .external_service_map()
            .update(service, &installed_service)
            .expect("set external service installation state");
        (installed_agent, installed_service)
    };

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "node"
                        nameDraft: "node"
                        profile: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        profileDraft: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        agents: [{
                            key: "agent", kind: SENSOR, status: ENABLED,
                            config: "value = 'old'", draft: "value = 'old'"
                        }]
                        externalServices: [{
                            key: "service", kind: DATA_STORE, status: ENABLED, draft: "value = 'old'"
                        }]
                    }
                    new: {
                        nameDraft: "node"
                        profileDraft: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        agents: [{
                            key: "agent", kind: SENSOR, status: ENABLED, draft: "value = 'new'"
                        }]
                        externalServices: [{
                            key: "service", kind: DATA_STORE, status: ENABLED, draft: "value = 'new'"
                        }]
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    {
        let store = schema.store();
        let (updated, _, _) = store
            .node_map()
            .get_by_id(0)
            .expect("read updated node")
            .expect("updated node exists");
        let updated_agent = updated.agents.first().expect("agent remains installed");
        assert_eq!(
            updated_agent.installed_version,
            installed_agent.installed_version
        );
        assert_eq!(
            updated_agent.installed_commit,
            installed_agent.installed_commit
        );
        assert_eq!(updated_agent.lifecycle, installed_agent.lifecycle);
        assert_eq!(updated_agent.bound_addrs, installed_agent.bound_addrs);
        assert_eq!(updated_agent.instance, installed_agent.instance);
        let updated_service = updated
            .external_services
            .first()
            .expect("external service remains installed");
        assert_eq!(
            updated_service.installed_version,
            installed_service.installed_version
        );
        assert_eq!(
            updated_service.installed_commit,
            installed_service.installed_commit
        );
        assert_eq!(updated_service.lifecycle, installed_service.lifecycle);
        assert_eq!(updated_service.bound_addrs, installed_service.bound_addrs);
        assert_eq!(updated_service.instance, installed_service.instance);
    }

    // An entry added alongside stored ones takes the defaults while the
    // stored entries keep what the host reported. The added entry is
    // listed FIRST on purpose: matching stored state by position rather
    // than by key would then hand the stored agent's installed build to
    // the entry that was just added, which is what these assertions catch.
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "node"
                        nameDraft: "node"
                        profile: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        profileDraft: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        agents: [{
                            key: "agent", kind: SENSOR, status: ENABLED,
                            config: "value = 'old'", draft: "value = 'new'"
                        }]
                        externalServices: [{
                            key: "service", kind: DATA_STORE, status: ENABLED, draft: "value = 'new'"
                        }]
                    }
                    new: {
                        nameDraft: "node"
                        profileDraft: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        agents: [
                            { key: "added", kind: SENSOR, status: ENABLED, draft: "value = 'added'" },
                            { key: "agent", kind: SENSOR, status: ENABLED, draft: "value = 'new'" }
                        ]
                        externalServices: [
                            {
                                key: "added", kind: DATA_STORE, status: ENABLED,
                                draft: "value = 'added'"
                            },
                            {
                                key: "service", kind: DATA_STORE, status: ENABLED,
                                draft: "value = 'new'"
                            }
                        ]
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    {
        let store = schema.store();
        let (mixed, _, _) = store
            .node_map()
            .get_by_id(0)
            .expect("read node carrying both a stored and an added entry")
            .expect("node exists");

        let kept_agent = mixed
            .agents
            .iter()
            .find(|agent| agent.key == "agent")
            .expect("the installed agent survives the addition");
        assert_eq!(
            kept_agent.installed_version,
            installed_agent.installed_version
        );
        assert_eq!(
            kept_agent.installed_commit,
            installed_agent.installed_commit
        );
        assert_eq!(kept_agent.lifecycle, installed_agent.lifecycle);
        assert_eq!(kept_agent.bound_addrs, installed_agent.bound_addrs);
        assert_eq!(kept_agent.instance, installed_agent.instance);

        let added_agent = mixed
            .agents
            .iter()
            .find(|agent| agent.key == "added")
            .expect("the added agent is stored");
        assert_eq!(added_agent.installed_version, None);
        assert_eq!(added_agent.installed_commit, None);
        assert_eq!(
            added_agent.lifecycle,
            review_database::Lifecycle::NotInstalled
        );
        assert_eq!(added_agent.bound_addrs.len(), 0);
        assert_eq!(added_agent.instance, None);

        let kept_service = mixed
            .external_services
            .iter()
            .find(|service| service.key == "service")
            .expect("the installed external service survives the addition");
        assert_eq!(
            kept_service.installed_version,
            installed_service.installed_version
        );
        assert_eq!(
            kept_service.installed_commit,
            installed_service.installed_commit
        );
        assert_eq!(kept_service.lifecycle, installed_service.lifecycle);
        assert_eq!(kept_service.bound_addrs, installed_service.bound_addrs);
        assert_eq!(kept_service.instance, installed_service.instance);

        let added_service = mixed
            .external_services
            .iter()
            .find(|service| service.key == "added")
            .expect("the added external service is stored");
        assert_eq!(added_service.installed_version, None);
        assert_eq!(added_service.installed_commit, None);
        assert_eq!(
            added_service.lifecycle,
            review_database::Lifecycle::NotInstalled
        );
        assert_eq!(added_service.bound_addrs.len(), 0);
        assert_eq!(added_service.instance, None);
    }

    // Removing an entry leaves the installation state of the entries that
    // remain untouched.
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "node"
                        nameDraft: "node"
                        profile: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        profileDraft: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        agents: [
                            {
                                key: "added", kind: SENSOR, status: ENABLED,
                                config: null, draft: "value = 'added'"
                            },
                            {
                                key: "agent", kind: SENSOR, status: ENABLED,
                                config: "value = 'old'", draft: "value = 'new'"
                            }
                        ]
                        externalServices: [
                            {
                                key: "added", kind: DATA_STORE, status: ENABLED,
                                draft: "value = 'added'"
                            },
                            {
                                key: "service", kind: DATA_STORE, status: ENABLED,
                                draft: "value = 'new'"
                            }
                        ]
                    }
                    new: {
                        nameDraft: "node"
                        profileDraft: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        agents: [{
                            key: "agent", kind: SENSOR, status: ENABLED, draft: "value = 'new'"
                        }]
                        externalServices: [{
                            key: "service", kind: DATA_STORE, status: ENABLED, draft: "value = 'new'"
                        }]
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    {
        let store = schema.store();
        let (reduced, _, _) = store
            .node_map()
            .get_by_id(0)
            .expect("read node after the removal")
            .expect("node exists");

        assert_eq!(reduced.agents.len(), 1);
        assert_eq!(reduced.external_services.len(), 1);

        let remaining_agent = reduced.agents.first().expect("one agent remains");
        assert_eq!(remaining_agent.key, "agent");
        assert_eq!(
            remaining_agent.installed_version,
            installed_agent.installed_version
        );
        assert_eq!(
            remaining_agent.installed_commit,
            installed_agent.installed_commit
        );
        assert_eq!(remaining_agent.lifecycle, installed_agent.lifecycle);
        assert_eq!(remaining_agent.bound_addrs, installed_agent.bound_addrs);
        assert_eq!(remaining_agent.instance, installed_agent.instance);

        let remaining_service = reduced
            .external_services
            .first()
            .expect("one external service remains");
        assert_eq!(remaining_service.key, "service");
        assert_eq!(
            remaining_service.installed_version,
            installed_service.installed_version
        );
        assert_eq!(
            remaining_service.installed_commit,
            installed_service.installed_commit
        );
        assert_eq!(remaining_service.lifecycle, installed_service.lifecycle);
        assert_eq!(remaining_service.bound_addrs, installed_service.bound_addrs);
        assert_eq!(remaining_service.instance, installed_service.instance);
    }

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNodeDraft(
                    id: "0"
                    node: {
                        name: "node"
                        nameDraft: "node"
                        profile: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        profileDraft: {
                            customerId: 0, description: "description", hostname: "node.example.com"
                        }
                        agents: [{
                            key: "agent", kind: SENSOR, status: ENABLED,
                            config: "value = 'old'", draft: "value = 'new'"
                        }]
                        externalServices: [{
                            key: "service", kind: DATA_STORE, status: ENABLED, draft: "value = 'new'"
                        }]
                    }
                ) { id }
            }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);

    let store = schema.store();
    let (applied, _, _) = store
        .node_map()
        .get_by_id(0)
        .expect("read applied node")
        .expect("applied node exists");
    let applied_agent = applied.agents.first().expect("agent remains installed");
    assert_eq!(
        applied_agent.installed_version,
        installed_agent.installed_version
    );
    assert_eq!(
        applied_agent.installed_commit,
        installed_agent.installed_commit
    );
    assert_eq!(applied_agent.lifecycle, installed_agent.lifecycle);
    assert_eq!(applied_agent.bound_addrs, installed_agent.bound_addrs);
    assert_eq!(applied_agent.instance, installed_agent.instance);
    let applied_service = applied
        .external_services
        .first()
        .expect("external service remains installed");
    assert_eq!(
        applied_service.installed_version,
        installed_service.installed_version
    );
    assert_eq!(
        applied_service.installed_commit,
        installed_service.installed_commit
    );
    assert_eq!(applied_service.lifecycle, installed_service.lifecycle);
    assert_eq!(applied_service.bound_addrs, installed_service.bound_addrs);
    assert_eq!(applied_service.instance, installed_service.instance);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn update_node_name() {
    let schema = TestSchema::new().await;

    // check empty
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "0"}}"#);

    // insert node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "admin.aice-security.com",
                    agents: [{
                        key: "unsupervised"
                        kind: UNSUPERVISED
                        status: ENABLED
                    },
                    {
                        key: "sensor"
                        kind: SENSOR
                        status: ENABLED
                    }],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // check node count after insert
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "1"}}"#);

    // check inserted node
    let res = schema
        .execute_as_system_admin(
            r#"{node(id: "0") {
                id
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
                agents {
                    key
                    kind
                    status
                }
                externalServices {
                    nodeId
                    key
                    kind
                    status
                    draft
                }
            }}"#,
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "node": {
                "id": "0",
                "name": "admin node",
                "nameDraft": "admin node",
                "profile": null,
                "profileDraft": {
                    "customerId": "0",
                    "description": "This is the admin node running review.",
                    "hostname": "admin.aice-security.com",
                },
                "agents": [{
                    "key": "unsupervised",
                    "kind": "UNSUPERVISED",
                    "status": "ENABLED",
                },
                {
                    "key": "sensor",
                    "kind": "SENSOR",
                    "status": "ENABLED",
                }],
                "externalServices": [],
            }
        })
    );

    // update node (update name, update profile_draft to null)
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "admin.aice-security.com",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: "UNSUPERVISED",
                                status: "ENABLED",
                                config: null,
                                draft: null
                            },
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED",
                                config: null,
                                draft: null
                            }
                        ],
                        externalServices: []
                    },
                    new: {
                        nameDraft: "AdminNode",
                        agents: [
                            {
                                key: "unsupervised",
                                kind: "UNSUPERVISED",
                                status: "ENABLED",
                                draft: null
                            },
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED",
                                draft: null
                            }
                        ],
                        externalServices: null
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // check node count after update
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "1"}}"#);

    // check updated node
    let res = schema
        .execute_as_system_admin(
            r#"{node(id: "0") {
                id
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

            }}"#,
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "node": {
                "id": "0",
                "name": "admin node", // stays the same
                "nameDraft": "AdminNode", // updated
                "profile": null,
                "profileDraft": null, // updated
            }
        })
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn update_node_agents() {
    let schema = TestSchema::new().await;

    // Check initial node list (should be empty)
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "0"}}"#);

    // Insert node with unsupervised and semi-supervised agents
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "admin.aice-security.com",
                    agents: [{
                        key: "unsupervised",
                        kind: UNSUPERVISED,
                        status: ENABLED,
                        draft: ""
                    },
                    {
                        key: "semi-supervised",
                        kind: SEMI_SUPERVISED,
                        status: ENABLED,
                        draft: ""
                    }],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Check node count after insert
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "1"}}"#);

    // Remove the unsupervised agent
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
            updateNodeDraft(
                id: "0",
                old: {
                    name: "admin node",
                    nameDraft: "admin node",
                    profile: null,
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    },
                    agents: [
                        {
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: ENABLED,
                            draft: ""
                        },
                        {
                            key: "semi-supervised",
                            kind: SEMI_SUPERVISED,
                            status: ENABLED,
                            draft: ""
                        }
                    ],
                    externalServices: []
                },
                new: {
                    nameDraft: "admin node",
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    },
                    agents: [
                        {
                            key: "semi-supervised",
                            kind: SEMI_SUPERVISED,
                            status: ENABLED,
                            draft: ""
                        }
                    ],
                    externalServices: null
                }
            )
        }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // Add a sensor agent
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
            updateNodeDraft(
                id: "0",
                old: {
                    name: "admin node",
                    nameDraft: "admin node",
                    profile: null,
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    },
                    agents: [
                        {
                            key: "semi-supervised",
                            kind: SEMI_SUPERVISED,
                            status: ENABLED,
                            draft: ""
                        }
                    ],
                    externalServices: []
                },
                new: {
                    nameDraft: "admin node",
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    },
                    agents: [
                        {
                            key: "semi-supervised",
                            kind: SEMI_SUPERVISED,
                            status: ENABLED,
                            draft: ""
                        },
                        {
                            key: "sensor",
                            kind: SENSOR,
                            status: ENABLED,
                            draft: ""
                        }
                    ],
                    externalServices: null
                }
            )
        }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // Check final node state
    let res = schema
        .execute_as_system_admin(
            r#"{node(id: "0") {
                id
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
                agents {
                    key
                    kind
                    status
                    config
                    draft
                }
                externalServices {
                    nodeId
                    key
                    kind
                    status
                    draft
                }
            }
        }"#,
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "node": {
                "id": "0",
                "name": "admin node",
                "nameDraft": "admin node",
                "profile": null,
                "profileDraft": {
                    "customerId": "0",
                    "description": "This is the admin node running review.",
                    "hostname": "admin.aice-security.com",
                },
                "agents": [
                    {
                        "key": "semi-supervised",
                        "kind": "SEMI_SUPERVISED",
                        "status": "ENABLED",
                        "config": null,
                        "draft": ""
                    },
                    {
                        "key": "sensor",
                        "kind": "SENSOR",
                        "status": "ENABLED",
                        "config": null,
                        "draft": ""
                    }
                ],
                "externalServices": [],
            }
        })
    );
}

/// A Log Collector agent is set in a draft, applied, and read back through
/// both `node` and `nodeList` with its kind intact.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn log_collector_agent_round_trips_through_draft_and_apply() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "collector node"
                    customerId: 0
                    description: "description"
                    hostname: "collector.example.com"
                    agents: []
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "collector node"
                        nameDraft: "collector node"
                        profile: null
                        profileDraft: {
                            customerId: 0, description: "description",
                            hostname: "collector.example.com"
                        }
                        agents: []
                        externalServices: []
                    }
                    new: {
                        nameDraft: "collector node"
                        profileDraft: {
                            customerId: 0, description: "description",
                            hostname: "collector.example.com"
                        }
                        agents: [{
                            key: "reproduce", kind: LOG_COLLECTOR, status: ENABLED,
                            draft: "value = 'draft'"
                        }]
                        externalServices: null
                    }
                )
            }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNodeDraft(
                    id: "0"
                    node: {
                        name: "collector node"
                        nameDraft: "collector node"
                        profile: null
                        profileDraft: {
                            customerId: 0, description: "description",
                            hostname: "collector.example.com"
                        }
                        agents: [{
                            key: "reproduce", kind: LOG_COLLECTOR, status: ENABLED,
                            config: null, draft: "value = 'draft'"
                        }]
                        externalServices: []
                    }
                ) { id }
            }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);

    let expected_agents = json!([{
        "key": "reproduce",
        "kind": "LOG_COLLECTOR",
        "status": "ENABLED",
        "config": "value = 'draft'",
        "draft": "value = 'draft'",
    }]);

    let res = schema
        .execute_as_system_admin(r#"{ node(id: "0") { agents { key kind status config draft } } }"#)
        .await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({ "node": { "agents": expected_agents.clone() } })
    );

    let res = schema
        .execute_as_system_admin(
            r"{ nodeList { edges { node { agents { key kind status config draft } } } } }",
        )
        .await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({ "nodeList": { "edges": [{ "node": { "agents": expected_agents } }] } })
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn update_node_agents_with_outdated_old_value() {
    let schema = TestSchema::new().await;

    // Check initial node list (should be empty)
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "0"}}"#);

    // Insert node with unsupervised and semi-supervised agents
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "admin.aice-security.com",
                    agents: [{
                        key: "unsupervised",
                        kind: UNSUPERVISED,
                        status: ENABLED,
                        draft: ""
                    },
                    {
                        key: "semi-supervised",
                        kind: SEMI_SUPERVISED,
                        status: ENABLED,
                        draft: ""
                    }],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Check node count after insert
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount}}")
        .await;
    assert_eq!(res.data.to_string(), r#"{nodeList: {totalCount: "1"}}"#);

    // update node with an outdated agent old value
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
            updateNodeDraft(
                id: "0",
                old: {
                    name: "admin node",
                    nameDraft: "admin node",
                    profile: null,
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    },
                    agents: [
                        {
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: ENABLED,
                            draft: ""
                        },
                        {
                            key: "semi-supervised",
                            kind: SEMI_SUPERVISED,
                            status: ENABLED,
                            draft: "test=0"
                        }
                    ],
                    externalServices: []
                },
                new: {
                    nameDraft: "admin node",
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    },
                    agents: [
                        {
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: ENABLED,
                            draft: ""
                        },
                        {
                            key: "semi-supervised",
                            kind: SEMI_SUPERVISED,
                            status: ENABLED,
                            draft: "test=1"
                        }
                    ],
                    externalServices: null
                }
            )
        }"#,
        )
        .await;

    // assert error occurs
    assert_ne!(res.errors, Vec::new());

    // Check node state
    let res = schema
        .execute_as_system_admin(
            r#"{node(id: "0") {
                id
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
                agents {
                    key
                    kind
                    status
                    config
                    draft
                }
                externalServices {
                    nodeId
                    key
                    kind
                    status
                    draft
                }
            }
        }"#,
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "node": {
                "id": "0",
                "name": "admin node",
                "nameDraft": "admin node",
                "profile": null,
                "profileDraft": {
                    "customerId": "0",
                    "description": "This is the admin node running review.",
                    "hostname": "admin.aice-security.com",
                },
                "agents": [
                    {
                        "key": "unsupervised",
                        "kind": "UNSUPERVISED",
                        "status": "ENABLED",
                        "config": null,
                        "draft": ""
                    },
                    {
                        "key": "semi-supervised",
                        "kind": "SEMI_SUPERVISED",
                        "status": "ENABLED",
                        "config": null,
                        "draft": ""
                    }
                ],
                "externalServices": [],
            }
        })
    );

    // update node with an outdated agent old value
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
            updateNodeDraft(
                id: "0",
                old: {
                    name: "admin node",
                    nameDraft: "admin node",
                    profile: null,
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    },
                    agents: [
                        {
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: UNKNOWN,
                            draft: ""
                        },
                        {
                            key: "semi-supervised",
                            kind: SEMI_SUPERVISED,
                            status: DISABLED,
                            draft: ""
                        }
                    ],
                    externalServices: []
                },
                new: {
                    nameDraft: "admin node",
                    profileDraft: {
                        customerId: 0,
                        description: "This is the admin node running review.",
                        hostname: "admin.aice-security.com",
                    },
                    agents: [
                        {
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: RELOAD_FAILED,
                            draft: ""
                        },
                        {
                            key: "semi-supervised",
                            kind: SEMI_SUPERVISED,
                            status: RELOAD_FAILED,
                            draft: ""
                        }
                    ],
                    externalServices: null
                }
            )
        }"#,
        )
        .await;

    // assert error occurs
    assert_ne!(res.errors, Vec::new());

    // Check node state
    let res = schema
        .execute_as_system_admin(
            r#"{node(id: "0") {
                id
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
                agents {
                    key
                    kind
                    status
                    config
                    draft
                }
                externalServices {
                    nodeId
                    key
                    kind
                    status
                    draft
                }
            }
        }"#,
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "node": {
                "id": "0",
                "name": "admin node",
                "nameDraft": "admin node",
                "profile": null,
                "profileDraft": {
                    "customerId": "0",
                    "description": "This is the admin node running review.",
                    "hostname": "admin.aice-security.com",
                },
                "agents": [
                    {
                        "key": "unsupervised",
                        "kind": "UNSUPERVISED",
                        "status": "ENABLED",
                        "config": null,
                        "draft": ""
                    },
                    {
                        "key": "semi-supervised",
                        "kind": "SEMI_SUPERVISED",
                        "status": "ENABLED",
                        "config": null,
                        "draft": ""
                    }
                ],
                "externalServices": [],
            }
        })
    );
}

/// Test that admin users (`customer_ids` = None) can access all nodes
#[tokio::test]
async fn node_customer_scoping_read_admin_allowed() {
    let schema = TestSchema::new().await;

    // Insert nodes with different customer_ids
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_1",
                    customerId: 1,
                    description: "Node for customer 1",
                    hostname: "host1.example.com",
                    agents: [],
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
                    name: "node_customer_2",
                    customerId: 2,
                    description: "Node for customer 2",
                    hostname: "host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "1"}"#);

    // Admin can read any node
    let res = schema
        .execute_as_system_admin(r#"{node(id: "0") { id name }}"#)
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({"node": {"id": "0", "name": "node_customer_1"}})
    );

    let res = schema
        .execute_as_system_admin(r#"{node(id: "1") { id name }}"#)
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({"node": {"id": "1", "name": "node_customer_2"}})
    );

    // Admin can list all nodes
    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount edges{node{name}}}}")
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    let data = res.data.into_json().unwrap();
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
}

/// Test that scoped users can only access nodes matching their `customer_ids`
#[tokio::test]
async fn node_customer_scoping_read_allowed() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(&schema.store(), "node_customer_1", 1, "host1.example.com");
    let id1 = insert_active_node(&schema.store(), "node_customer_2", 2, "host2.example.com");
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);

    // Scoped user can read node with matching customer_id
    let res = schema
        .execute_as_scoped_user(
            r#"{node(id: "0") { id name }}"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({"node": {"id": "0", "name": "node_customer_1"}})
    );
}

/// Test that scoped users are denied access to nodes not matching their `customer_ids`
#[tokio::test]
async fn node_customer_scoping_read_forbidden() {
    let schema = TestSchema::new().await;

    // Insert node with customer_id 2 (as admin)
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_2",
                    customerId: 2,
                    description: "Node for customer 2",
                    hostname: "host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Scoped user is denied read access to non-matching customer_id
    let res = schema
        .execute_as_scoped_user(
            r#"{node(id: "0") { id name }}"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

/// Test that admin users can read draft-only nodes.
#[tokio::test]
async fn node_customer_scoping_draft_profile_read_admin_allowed() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_2_draft_only",
                    customerId: 2,
                    description: "Draft-only node for customer 2",
                    hostname: "draft-host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let res = schema
        .execute_as_system_admin(r#"{node(id: "0") { id name }}"#)
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({"node": {"id": "0", "name": "node_customer_2_draft_only"}})
    );
}

/// Test that scoped users can access draft-only nodes matching their `customer_ids`.
#[tokio::test]
async fn node_customer_scoping_draft_profile_read_allowed() {
    let schema = TestSchema::new().await;

    // Insert node first; inserted nodes start as draft-only (`profile` = null).
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_1_draft_only",
                    customerId: 1,
                    description: "Draft-only node for customer 1",
                    hostname: "draft-host1.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Scoped user should be able to read a draft-only node for their customer.
    let res = schema
        .execute_as_scoped_user(
            r#"{node(id: "0") { id name }}"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({"node": {"id": "0", "name": "node_customer_1_draft_only"}})
    );
}

/// Test that scoped users cannot access draft-only nodes for other customers.
#[tokio::test]
async fn node_customer_scoping_draft_profile_read_forbidden() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_2_draft_only",
                    customerId: 2,
                    description: "Draft-only node for customer 2",
                    hostname: "draft-host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let res = schema
        .execute_as_scoped_user(
            r#"{node(id: "0") { id name }}"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

/// Test that admin users can list all nodes.
#[tokio::test]
async fn node_customer_scoping_list_admin_allowed() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(
        &schema.store(),
        "node_customer_1_a",
        1,
        "host1a.example.com",
    );
    let id1 = insert_active_node(&schema.store(), "node_customer_2", 2, "host2.example.com");
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);

    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount edges{node{name}}}}")
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    let data = res.data.into_json().unwrap();
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    assert_eq!(data["nodeList"]["totalCount"], json!("2"));
}

/// Test that node list returns only matching nodes for scoped users
#[tokio::test]
async fn node_customer_scoping_list_allowed() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(
        &schema.store(),
        "node_customer_1_a",
        1,
        "host1a.example.com",
    );
    let id1 = insert_active_node(&schema.store(), "node_customer_2", 2, "host2.example.com");
    let id2 = insert_active_node(
        &schema.store(),
        "node_customer_1_b",
        1,
        "host1b.example.com",
    );
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);
    assert_eq!(id2, 2);

    // Scoped user list only sees nodes with matching customer_id
    let res = schema
        .execute_as_scoped_user(
            r"{nodeList{edges{node{name}}}}",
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
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    // Should only see 2 nodes (both for customer 1)
    assert_eq!(edges.len(), 2);
    let names: Vec<&str> = edges
        .iter()
        .map(|e| e["node"]["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"node_customer_1_a"));
    assert!(names.contains(&"node_customer_1_b"));
    assert!(!names.contains(&"node_customer_2"));
}

/// Test that scoped users get an empty list when all nodes are out of scope.
#[tokio::test]
async fn node_customer_scoping_list_forbidden() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(&schema.store(), "node_customer_2", 2, "host2.example.com");
    assert_eq!(id0, 0);

    let res = schema
        .execute_as_scoped_user(
            r"{nodeList{totalCount edges{node{name}}}}",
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
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 0);
    assert_eq!(data["nodeList"]["totalCount"], json!("0"));
}

/// Tests that admin users can paginate over all nodes.
#[tokio::test]
async fn node_customer_scoping_pagination_admin_allowed() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(
        &schema.store(),
        "a_customer_2_node",
        2,
        "customer2.example.com",
    );
    let id1 = insert_active_node(
        &schema.store(),
        "b_customer_1_node",
        1,
        "customer1.example.com",
    );
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);

    let res = schema
        .execute_as_system_admin(
            r"{nodeList(first: 1){edges{node{name}} pageInfo{hasNextPage hasPreviousPage}}}",
        )
        .await;

    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    let data = res.data.into_json().unwrap();
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["node"]["name"], "a_customer_2_node");
    assert_eq!(data["nodeList"]["pageInfo"]["hasNextPage"], json!(true));
    assert_eq!(
        data["nodeList"]["pageInfo"]["hasPreviousPage"],
        json!(false)
    );
}

/// Tests that pagination skips inaccessible nodes when fetching the first page.
#[tokio::test]
async fn node_customer_scoping_pagination_allowed() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(
        &schema.store(),
        "a_forbidden_node",
        2,
        "forbidden.example.com",
    );
    let id1 = insert_active_node(&schema.store(), "b_allowed_node", 1, "allowed.example.com");
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);

    // Scope the user to customer 1 only.
    let res = schema
        .execute_as_scoped_user(
            r"{nodeList(first: 1){edges{node{name}} pageInfo{hasNextPage hasPreviousPage}}}",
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
    let edges = data["nodeList"]["edges"].as_array().unwrap();

    // The first page must contain the first accessible node, not an empty page.
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["node"]["name"], "b_allowed_node");
    assert_eq!(data["nodeList"]["pageInfo"]["hasNextPage"], json!(false));
    assert_eq!(
        data["nodeList"]["pageInfo"]["hasPreviousPage"],
        json!(false)
    );
}

/// Tests that pagination returns no nodes when all nodes are inaccessible.
#[tokio::test]
async fn node_customer_scoping_pagination_forbidden() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(
        &schema.store(),
        "a_forbidden_node",
        2,
        "forbidden.example.com",
    );
    assert_eq!(id0, 0);

    let res = schema
        .execute_as_scoped_user(
            r"{nodeList(first: 1){edges{node{name}} pageInfo{hasNextPage hasPreviousPage}}}",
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
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 0);
    assert_eq!(data["nodeList"]["pageInfo"]["hasNextPage"], json!(false));
    assert_eq!(
        data["nodeList"]["pageInfo"]["hasPreviousPage"],
        json!(false)
    );
}

/// Test insert allowed for system administrators regardless of `customer_id`.
#[tokio::test]
async fn node_customer_scoping_insert_admin_allowed() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_2",
                    customerId: 2,
                    description: "Node for customer 2",
                    hostname: "host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);
}

/// Test insert allowed for matching `customer_id`.
#[tokio::test]
async fn node_customer_scoping_insert_allowed() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_scoped_user(
            r#"mutation {
                insertNode(
                    name: "node_customer_1",
                    customerId: 1,
                    description: "Node for customer 1",
                    hostname: "host1.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);
}

/// Test insert denied for non-matching `customer_id`
#[tokio::test]
async fn node_customer_scoping_insert_forbidden() {
    let schema = TestSchema::new().await;

    // Scoped user cannot insert node for customer 2
    let res = schema
        .execute_as_scoped_user(
            r#"mutation {
                insertNode(
                    name: "node_customer_2",
                    customerId: 2,
                    description: "Node for customer 2",
                    hostname: "host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

/// Tests that totalCount includes all nodes for system administrators.
#[tokio::test]
async fn node_customer_scoping_total_count_admin_allowed() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(
        &schema.store(),
        "count_node_customer_1",
        1,
        "host1.example.com",
    );
    let id1 = insert_active_node(
        &schema.store(),
        "count_node_customer_2",
        2,
        "host2.example.com",
    );
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);

    let res = schema
        .execute_as_system_admin(r"{nodeList(first: 10){totalCount edges{node{name}}}}")
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );

    let data = res.data.into_json().unwrap();
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    assert_eq!(data["nodeList"]["totalCount"], json!("2"));
}

/// Tests that totalCount is scoped to accessible customers.
#[tokio::test]
async fn node_customer_scoping_total_count_allowed() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(
        &schema.store(),
        "count_node_customer_1",
        1,
        "host1.example.com",
    );
    let id1 = insert_active_node(
        &schema.store(),
        "count_node_customer_2",
        2,
        "host2.example.com",
    );
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);

    let res = schema
        .execute_as_scoped_user(
            r"{nodeList(first: 10){totalCount edges{node{name}}}}",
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
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["node"]["name"], "count_node_customer_1");
    assert_eq!(data["nodeList"]["totalCount"], json!("1"));
}

/// Tests that totalCount is zero when all nodes are inaccessible.
#[tokio::test]
async fn node_customer_scoping_total_count_forbidden() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(
        &schema.store(),
        "count_node_customer_2",
        2,
        "host2.example.com",
    );
    assert_eq!(id0, 0);

    let res = schema
        .execute_as_scoped_user(
            r"{nodeList(first: 10){totalCount edges{node{name}}}}",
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
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 0);
    assert_eq!(data["nodeList"]["totalCount"], json!("0"));
}

/// Test update allowed for system administrators regardless of `customer_id`.
#[tokio::test]
async fn node_customer_scoping_update_admin_allowed() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_2",
                    customerId: 2,
                    description: "Node for customer 2",
                    hostname: "host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "node_customer_2",
                        nameDraft: "node_customer_2",
                        profile: null,
                        profileDraft: {
                            customerId: 2,
                            description: "Node for customer 2",
                            hostname: "host2.example.com",
                        },
                        agents: [],
                        externalServices: []
                    },
                    new: {
                        nameDraft: "updated_by_admin",
                        profileDraft: null,
                        agents: null,
                        externalServices: null
                    }
                )
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);
}

/// Test update allowed for matching `customer_id`.
#[tokio::test]
async fn node_customer_scoping_update_allowed() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_1",
                    customerId: 1,
                    description: "Node for customer 1",
                    hostname: "host1.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let res = schema
        .execute_as_scoped_user(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "node_customer_1",
                        nameDraft: "node_customer_1",
                        profile: null,
                        profileDraft: {
                            customerId: 1,
                            description: "Node for customer 1",
                            hostname: "host1.example.com",
                        },
                        agents: [],
                        externalServices: []
                    },
                    new: {
                        nameDraft: "updated_name",
                        profileDraft: null,
                        agents: null,
                        externalServices: null
                    }
                )
            }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);
}

/// Test update denied for non-matching `customer_id`
#[tokio::test]
async fn node_customer_scoping_update_forbidden() {
    let schema = TestSchema::new().await;

    // Insert node with customer 2 (as admin)
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_2",
                    customerId: 2,
                    description: "Node for customer 2",
                    hostname: "host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Scoped user cannot update node with non-matching customer_id
    let res = schema
        .execute_as_scoped_user(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "node_customer_2",
                        nameDraft: "node_customer_2",
                        profile: null,
                        profileDraft: {
                            customerId: 2,
                            description: "Node for customer 2",
                            hostname: "host2.example.com",
                        },
                        agents: [],
                        externalServices: []
                    },
                    new: {
                        nameDraft: "updated_name",
                        profileDraft: null,
                        agents: null,
                        externalServices: null
                    }
                )
            }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

/// Test update denied when a scoped user changes the draft customer to an inaccessible one.
#[tokio::test]
async fn node_customer_scoping_update_draft_customer_change_forbidden() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_1",
                    customerId: 1,
                    description: "Node for customer 1",
                    hostname: "host1.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let res = schema
        .execute_as_scoped_user(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "node_customer_1",
                        nameDraft: "node_customer_1",
                        profile: null,
                        profileDraft: {
                            customerId: 1,
                            description: "Node for customer 1",
                            hostname: "host1.example.com",
                        },
                        agents: [],
                        externalServices: []
                    },
                    new: {
                        nameDraft: "updated_name",
                        profileDraft: {
                            customerId: 2,
                            description: "Moved to customer 2",
                            hostname: "host2.example.com",
                        },
                        agents: null,
                        externalServices: null
                    }
                )
            }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

/// Test remove allowed for system administrators regardless of `customer_id`.
#[tokio::test]
async fn node_customer_scoping_remove_admin_allowed() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_2",
                    customerId: 2,
                    description: "Node for customer 2",
                    hostname: "host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let res = schema
        .execute_as_system_admin(r#"mutation { removeNodes(ids: ["0"]) }"#)
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(
        res.data.to_string(),
        r#"{removeNodes: ["node_customer_2"]}"#
    );
}

/// Test remove allowed for matching `customer_id`.
#[tokio::test]
async fn node_customer_scoping_remove_allowed() {
    let schema = TestSchema::new().await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_1",
                    customerId: 1,
                    description: "Node for customer 1",
                    hostname: "host1.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let res = schema
        .execute_as_scoped_user(
            r#"mutation { removeNodes(ids: ["0"]) }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(
        res.data.to_string(),
        r#"{removeNodes: ["node_customer_1"]}"#
    );
}

/// Test remove denied for non-matching `customer_id`
#[tokio::test]
async fn node_customer_scoping_remove_forbidden() {
    let schema = TestSchema::new().await;

    // Insert node with customer 2 (as admin)
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node_customer_2",
                    customerId: 2,
                    description: "Node for customer 2",
                    hostname: "host2.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Scoped user cannot remove node with non-matching customer_id
    let res = schema
        .execute_as_scoped_user(
            r#"mutation { removeNodes(ids: ["0"]) }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

/// Test remove validates all IDs before deleting any nodes for scoped users.
#[tokio::test]
async fn node_customer_scoping_remove_forbidden_keeps_all_nodes() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(&schema.store(), "node_customer_1", 1, "host1.example.com");
    let id1 = insert_active_node(&schema.store(), "node_customer_2", 2, "host2.example.com");
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);

    let res = schema
        .execute_as_scoped_user(
            r#"mutation { removeNodes(ids: ["0", "1"]) }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");

    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount edges{node{id name}}}}")
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "2",
                "edges": [
                    {"node": {"id": "0", "name": "node_customer_1"}},
                    {"node": {"id": "1", "name": "node_customer_2"}}
                ]
            }
        })
    );
}

/// Test remove validates all IDs before deleting any nodes when a later ID is missing.
#[tokio::test]
async fn node_remove_missing_id_keeps_existing_nodes() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(&schema.store(), "node_customer_1", 1, "host1.example.com");
    assert_eq!(id0, 0);

    let res = schema
        .execute_as_system_admin(r#"mutation { removeNodes(ids: ["0", "999"]) }"#)
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "no such node");

    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount edges{node{id name}}}}")
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {"node": {"id": "0", "name": "node_customer_1"}}
                ]
            }
        })
    );
}

/// Test that system administrators remain unscoped even when the request
/// carries empty `customer_ids`.
#[tokio::test]
async fn node_customer_scoping_empty_customers_admin_allowed() {
    let schema = TestSchema::new().await;

    let id0 = insert_active_node(&schema.store(), "some_node", 1, "host.example.com");
    assert_eq!(id0, 0);

    let res = schema
        .execute_as_scoped_user(
            r#"{node(id: "0") { id name }}"#,
            Role::SystemAdministrator,
            Some(vec![]),
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({"node": {"id": "0", "name": "some_node"}})
    );
}

/// Test that empty `customer_ids` means no access to any node
#[tokio::test]
async fn node_customer_scoping_empty_customers_forbidden() {
    let schema = TestSchema::new().await;

    // Insert node (as admin)
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "some_node",
                    customerId: 1,
                    description: "A node",
                    hostname: "host.example.com",
                    agents: [],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Scoped user with empty customers cannot read any node
    let res = schema
        .execute_as_scoped_user(
            r#"{node(id: "0") { id name }}"#,
            Role::SecurityAdministrator,
            Some(vec![]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");

    // List should be empty
    let res = schema
        .execute_as_scoped_user(
            r"{nodeList{edges{node{name}}}}",
            Role::SecurityAdministrator,
            Some(vec![]),
        )
        .await;
    assert_eq!(res.errors, Vec::new());
    let data = res.data.into_json().unwrap();
    let edges = data["nodeList"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 0);
}

/// Stores a node for customer 1, one for customer 2, and one with no
/// customer at all, in that order, so their IDs are 0, 1 and 2.
fn put_nodes_of_two_customers_and_none(store: &review_database::Store) {
    let id0 = insert_active_node(store, "node_customer_1", 1, "host1.example.com");
    let id1 = insert_active_node(store, "node_customer_2", 2, "host2.example.com");
    let id2 = put_node(store, "node_no_customer", None, vec![], vec![]);
    assert_eq!((id0, id1, id2), (0, 1, 2));
}

/// A Security Monitor lists only the nodes of its own customers.
#[tokio::test]
async fn security_monitor_lists_only_its_customers_nodes() {
    let schema = TestSchema::new().await;
    put_nodes_of_two_customers_and_none(&schema.store());

    let res = schema
        .execute_as_scoped_user(
            r"{nodeList{totalCount edges{node{id name}}}}",
            Role::SecurityMonitor,
            Some(vec![1]),
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [{"node": {"id": "0", "name": "node_customer_1"}}]
            }
        })
    );
}

/// A Security Monitor reads a node of its own customer, and is refused one
/// of another customer and one with no customer.
#[tokio::test]
async fn security_monitor_reads_only_its_customers_node() {
    let schema = TestSchema::new().await;
    put_nodes_of_two_customers_and_none(&schema.store());

    let res = schema
        .execute_as_scoped_user(
            r#"{node(id: "0") { id name }}"#,
            Role::SecurityMonitor,
            Some(vec![1]),
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({"node": {"id": "0", "name": "node_customer_1"}})
    );

    for id in ["1", "2"] {
        let res = schema
            .execute_as_scoped_user(
                &format!(r#"{{node(id: "{id}") {{ id name }}}}"#),
                Role::SecurityMonitor,
                Some(vec![1]),
            )
            .await;
        assert_eq!(res.errors.len(), 1, "node {id}: {:?}", res.errors);
        assert_eq!(res.errors[0].message, "Forbidden", "node {id}");
    }
}

/// A Security Monitor reads nodes but does not remove them, even one of
/// its own customer.
#[tokio::test]
async fn security_monitor_cannot_remove_nodes() {
    let schema = TestSchema::new().await;
    put_nodes_of_two_customers_and_none(&schema.store());

    let res = schema
        .execute_as_scoped_user(
            r#"mutation { removeNodes(ids: ["0"]) }"#,
            Role::SecurityMonitor,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    assert_eq!(res.errors[0].message, "Forbidden");

    let res = schema
        .execute_as_system_admin(r"{nodeList{totalCount edges{node{id name}}}}")
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "3",
                "edges": [
                    {"node": {"id": "0", "name": "node_customer_1"}},
                    {"node": {"id": "1", "name": "node_customer_2"}},
                    {"node": {"id": "2", "name": "node_no_customer"}}
                ]
            }
        })
    );
}

/// A Security Manager is still refused the node list.
#[tokio::test]
async fn security_manager_cannot_list_nodes() {
    let schema = TestSchema::new().await;
    put_nodes_of_two_customers_and_none(&schema.store());

    let res = schema
        .execute_as_scoped_user(
            r"{nodeList{totalCount edges{node{name}}}}",
            Role::SecurityManager,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    assert_eq!(res.errors[0].message, "Forbidden");
}

const INSTALLED_HOST: &str = "host1.example.com";

/// Stores a node holding numbered agent `001.piglet` and numbered Giganto
/// service `002.giganto`, next to unnumbered agent `hog` and unnumbered
/// Giganto service `giganto`.
fn put_installed_node(store: &review_database::Store, name: &str) -> u32 {
    put_installed_node_on(store, name, Some(INSTALLED_HOST))
}

fn put_installed_node_on(
    store: &review_database::Store,
    name: &str,
    hostname: Option<&str>,
) -> u32 {
    put_node(
        store,
        name,
        hostname,
        vec![
            installed_agent(
                "001.piglet",
                review_database::AgentKind::Sensor,
                Some("a = 1"),
                Some(1),
            ),
            installed_agent(
                "hog",
                review_database::AgentKind::SemiSupervised,
                Some("b = 1"),
                None,
            ),
        ],
        vec![
            installed_service(
                "002.giganto",
                review_database::ExternalServiceKind::DataStore,
                Some(""),
                Some(2),
            ),
            installed_service(
                "giganto",
                review_database::ExternalServiceKind::DataStore,
                Some("c = 1"),
                None,
            ),
        ],
    )
}

async fn update_draft(
    schema: &TestSchema,
    id: u32,
    old: &review_database::Node,
    new: &str,
) -> async_graphql::Response {
    schema
        .execute_as_system_admin(&format!(
            "mutation {{ updateNodeDraft(id: \"{id}\", old: {}, new: {new}) }}",
            super::super::test_support::node_input(old)
        ))
        .await
}

fn only_error(res: &async_graphql::Response) -> &str {
    assert_eq!(res.errors.len(), 1, "expected one error: {:?}", res.errors);
    &res.errors[0].message
}

#[tokio::test]
async fn update_node_draft_refuses_dropping_a_numbered_row() {
    let schema = TestSchema::new().await;
    let id = put_installed_node(&schema.store(), "installed");
    let stored = stored_node(&schema.store(), id);

    let mut new = stored.clone();
    new.agents.retain(|a| a.key != "001.piglet");
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    let err = only_error(&res);
    assert!(err.contains("Node \"installed\" (ID 0)"), "{err}");
    assert!(
        err.contains("delete installed instance rows 001.piglet"),
        "{err}"
    );
    assert!(err.contains("removeService"), "{err}");
    assert_eq!(stored_node(&schema.store(), id), stored);

    let mut new = stored.clone();
    new.external_services.retain(|s| s.key != "002.giganto");
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    let err = only_error(&res);
    assert!(
        err.contains("delete installed instance rows 002.giganto"),
        "{err}"
    );
    assert_eq!(stored_node(&schema.store(), id), stored);
}

#[tokio::test]
async fn update_node_draft_refuses_omitting_a_list_with_a_numbered_row() {
    let schema = TestSchema::new().await;
    let id = put_installed_node(&schema.store(), "installed");
    let stored = stored_node(&schema.store(), id);

    let res = update_draft(
        &schema,
        id,
        &stored,
        &node_draft_input(&stored, false, true),
    )
    .await;
    let err = only_error(&res);
    assert!(
        err.contains("delete installed instance rows 001.piglet"),
        "{err}"
    );
    assert!(!err.contains("hog"), "{err}");
    assert_eq!(stored_node(&schema.store(), id), stored);

    let res = update_draft(
        &schema,
        id,
        &stored,
        &node_draft_input(&stored, true, false),
    )
    .await;
    let err = only_error(&res);
    assert!(
        err.contains("delete installed instance rows 002.giganto"),
        "{err}"
    );
    assert_eq!(stored_node(&schema.store(), id), stored);
}

#[tokio::test]
async fn update_node_draft_checks_each_list_on_its_own() {
    let schema = TestSchema::new().await;
    let id = put_node(
        &schema.store(),
        "service only",
        Some(INSTALLED_HOST),
        vec![installed_agent(
            "hog",
            review_database::AgentKind::SemiSupervised,
            Some("b = 1"),
            None,
        )],
        vec![installed_service(
            "002.giganto",
            review_database::ExternalServiceKind::DataStore,
            Some(""),
            Some(2),
        )],
    );
    let stored = stored_node(&schema.store(), id);

    let res = update_draft(
        &schema,
        id,
        &stored,
        &node_draft_input(&stored, false, true),
    )
    .await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    let updated = stored_node(&schema.store(), id);
    assert_eq!(updated.agents.len(), 0);
    assert_eq!(updated.external_services, stored.external_services);
}

#[tokio::test]
async fn update_node_draft_refuses_changing_a_numbered_rows_kind() {
    let schema = TestSchema::new().await;
    let id = put_installed_node(&schema.store(), "installed");
    let stored = stored_node(&schema.store(), id);

    // A change to or from Unsupervised is refused before this guard runs.
    let mut new = stored.clone();
    new.agents[0].kind = review_database::AgentKind::SemiSupervised;
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    let err = only_error(&res);
    assert!(
        err.contains("change the kind of installed instance rows 001.piglet"),
        "{err}"
    );
    assert!(err.contains("removeService"), "{err}");
    assert_eq!(stored_node(&schema.store(), id), stored);
}

#[tokio::test]
async fn update_node_draft_keeps_numbered_rows_and_deletes_unnumbered_ones() {
    let schema = TestSchema::new().await;
    let id = put_installed_node(&schema.store(), "installed");
    let stored = stored_node(&schema.store(), id);

    let mut new = stored.clone();
    new.name_draft = Some("renamed".to_string());
    new.agents.retain(|a| a.key != "hog");
    new.external_services.retain(|s| s.key != "giganto");
    new.agents[0].draft = Some("a = 2".to_string().try_into().expect("valid toml"));
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);

    let updated = stored_node(&schema.store(), id);
    assert_eq!(updated.name_draft.as_deref(), Some("renamed"));
    assert_eq!(updated.agents.len(), 1);
    let agent = &updated.agents[0];
    assert_eq!(agent.key, "001.piglet");
    assert_eq!(agent.instance, Some(1));
    assert_eq!(agent.installed_version, stored.agents[0].installed_version);
    assert_eq!(
        agent.draft.as_ref().map(AsRef::as_ref),
        Some("a = 2"),
        "the numbered row's draft is still editable"
    );
    assert_eq!(updated.external_services.len(), 1);
    assert_eq!(updated.external_services[0].key, "002.giganto");
    assert_eq!(updated.external_services[0].instance, Some(2));
}

#[tokio::test]
async fn update_node_draft_with_stale_old_reports_entry_changed() {
    let schema = TestSchema::new().await;
    let id = put_installed_node(&schema.store(), "installed");
    let stored = stored_node(&schema.store(), id);

    // `old` omits the numbered agent the store holds, so the check
    // cannot see it, and `new` leaves it out too.
    let mut stale = stored.clone();
    stale.agents.retain(|a| a.key != "001.piglet");
    let res = update_draft(&schema, id, &stale, &node_draft_input(&stale, true, true)).await;
    assert_eq!(
        res.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from("ENTRY_CHANGED"))
    );
    assert_eq!(stored_node(&schema.store(), id), stored);
}

/// Stores a node of one Sensor holding the given switch state and a
/// confirmed profile.
fn put_switch_node(store: &review_database::Store, run_as_root: bool) -> u32 {
    let mut sensor = installed_agent(
        "001.piglet",
        review_database::AgentKind::Sensor,
        Some("a = 1"),
        None,
    );
    sensor.run_as_root = run_as_root;
    sensor.privilege_profile = Some("replay".to_string());
    put_node(store, "switch", Some(INSTALLED_HOST), vec![sensor], vec![])
}

#[tokio::test]
async fn update_node_draft_stores_the_switch_draft_and_keeps_the_switch() {
    let schema = TestSchema::new().await;
    let id = put_switch_node(&schema.store(), true);
    let stored = stored_node(&schema.store(), id);

    let mut new = stored.clone();
    new.agents[0].run_as_root_draft = Some(false);
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    let updated = stored_node(&schema.store(), id);
    assert!(updated.agents[0].run_as_root, "the switch comes from `old`");
    assert_eq!(updated.agents[0].run_as_root_draft, Some(false));
    assert_eq!(
        updated.agents[0].privilege_profile.as_deref(),
        Some("replay")
    );

    // Every draft save carries the whole draft: leaving the field out
    // drops the pending change.
    let mut new = updated.clone();
    new.agents[0].run_as_root_draft = None;
    let res = update_draft(&schema, id, &updated, &node_draft_input(&new, true, true)).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let updated = stored_node(&schema.store(), id);
    assert!(updated.agents[0].run_as_root);
    assert_eq!(updated.agents[0].run_as_root_draft, None);
}

#[tokio::test]
async fn update_node_draft_with_a_stale_switch_is_refused_as_a_store_mismatch() {
    let schema = TestSchema::new().await;
    let id = put_switch_node(&schema.store(), false);
    let stored = stored_node(&schema.store(), id);

    for (run_as_root, run_as_root_draft) in [(true, None), (false, Some(false))] {
        let mut stale = stored.clone();
        stale.agents[0].run_as_root = run_as_root;
        stale.agents[0].run_as_root_draft = run_as_root_draft;
        let mut new = stale.clone();
        new.agents[0].run_as_root_draft = Some(true);

        let res = update_draft(&schema, id, &stale, &node_draft_input(&new, true, true)).await;

        assert_eq!(
            res.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from("ENTRY_CHANGED"))
        );
        assert_eq!(stored_node(&schema.store(), id), stored);
    }
}

#[tokio::test]
async fn update_node_draft_with_a_stale_snapshot_that_changes_no_agent_writes_nothing() {
    let schema = TestSchema::new().await;
    let id = put_switch_node(&schema.store(), false);
    let stored = stored_node(&schema.store(), id);

    let mut stale = stored.clone();
    stale.agents[0].run_as_root = true;
    let res = update_draft(&schema, id, &stale, &node_draft_input(&stale, true, true)).await;

    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(stored_node(&schema.store(), id), stored);
}

#[tokio::test]
async fn the_switch_draft_is_refused_on_an_agent_that_is_not_a_sensor() {
    let schema = TestSchema::new().await;
    for value in [true, false] {
        let res = schema
            .execute_as_system_admin(&format!(
                r#"mutation {{
                    insertNode(
                        name: "node"
                        customerId: 0
                        description: "description"
                        hostname: "node.example.com"
                        agents: [{{
                            key: "hog", kind: SEMI_SUPERVISED, status: ENABLED,
                            draft: "b = 1", runAsRootDraft: {value}
                        }}]
                        externalServices: []
                    )
                }}"#
            ))
            .await;
        let err = only_error(&res);
        assert!(err.contains("hog"), "{err}");
        assert!(err.contains("Sensor"), "{err}");
    }
    assert_eq!(
        schema
            .store()
            .node_map()
            .iter(review_database::event::Direction::Forward, None)
            .count(),
        0
    );

    let id = put_node(
        &schema.store(),
        "node",
        Some(INSTALLED_HOST),
        vec![installed_agent(
            "hog",
            review_database::AgentKind::SemiSupervised,
            Some("b = 1"),
            None,
        )],
        vec![],
    );
    let stored = stored_node(&schema.store(), id);
    let mut new = stored.clone();
    new.name_draft = Some("renamed".to_string());
    new.agents[0].run_as_root_draft = Some(true);
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    let err = only_error(&res);
    assert!(err.contains("hog"), "{err}");
    assert!(err.contains("Sensor"), "{err}");
    assert_eq!(stored_node(&schema.store(), id), stored);
}

#[tokio::test]
async fn insert_node_stores_the_switch_draft_with_the_switch_off() {
    let schema = TestSchema::new().await;
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "node"
                    customerId: 0
                    description: "description"
                    hostname: "node.example.com"
                    agents: [{
                        key: "001.piglet", kind: SENSOR, status: ENABLED,
                        draft: "a = 1", runAsRootDraft: true
                    }]
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    let stored = stored_node(&schema.store(), 0);
    assert!(!stored.agents[0].run_as_root);
    assert_eq!(stored.agents[0].run_as_root_draft, Some(true));
    assert_eq!(stored.agents[0].privilege_profile, None);
}

#[tokio::test]
async fn an_agent_added_by_a_draft_update_has_the_switch_off_and_no_profile() {
    let schema = TestSchema::new().await;
    let id = put_switch_node(&schema.store(), true);
    let stored = stored_node(&schema.store(), id);

    let mut new = stored.clone();
    let mut added = new.agents[0].clone();
    added.key = "002.piglet".to_string();
    new.agents.push(added);
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    let updated = stored_node(&schema.store(), id);
    let added = updated
        .agents
        .iter()
        .find(|agent| agent.key == "002.piglet")
        .expect("the agent was added");
    assert!(!added.run_as_root);
    assert_eq!(added.run_as_root_draft, None);
    assert_eq!(added.privilege_profile, None);
}

#[tokio::test]
async fn the_privilege_profile_survives_draft_updates_and_applies() {
    let schema = TestSchema::new().await;
    let id = put_switch_node(&schema.store(), false);
    let profile = |schema: &TestSchema| {
        stored_node(&schema.store(), id).agents[0]
            .privilege_profile
            .clone()
    };

    let stored = stored_node(&schema.store(), id);
    let mut new = stored.clone();
    new.agents[0].run_as_root_draft = Some(true);
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(profile(&schema).as_deref(), Some("replay"));

    let res = schema
        .execute_as_system_admin(&format!(
            "mutation {{ applyNodeDraft(id: \"{id}\", node: {}) {{ id }} }}",
            node_input(&stored_node(&schema.store(), id))
        ))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(profile(&schema).as_deref(), Some("replay"));

    let stored = stored_node(&schema.store(), id);
    let mut new = stored.clone();
    new.agents[0].run_as_root_draft = Some(false);
    let res = update_draft(&schema, id, &stored, &node_draft_input(&new, true, true)).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let res = schema
        .execute_as_system_admin(&format!(
            "mutation {{ applyNode(id: \"{id}\", node: {}) }}",
            node_input(&stored_node(&schema.store(), id))
        ))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert!(!stored_node(&schema.store(), id).agents[0].run_as_root);
    assert_eq!(profile(&schema).as_deref(), Some("replay"));
}

/// The profile is observed state and comes from the stored row, or is
/// `None` for a key with no stored row; the switch and its draft are the
/// operator's and stay as the snapshot has them.
#[tokio::test]
async fn merge_installation_state_takes_the_profile_and_not_the_switch() {
    let schema = TestSchema::new().await;
    let id = put_switch_node(&schema.store(), true);
    let stored = stored_node(&schema.store(), id);

    let mut update = review_database::NodeUpdate::from(stored.clone());
    update.agents[0].run_as_root = false;
    update.agents[0].run_as_root_draft = Some(true);
    update.agents[0].privilege_profile = None;
    let mut gone = update.agents[0].clone();
    gone.key = "002.piglet".to_string();
    gone.privilege_profile = Some("root".to_string());
    update.agents.push(gone);

    merge_installation_state(&stored, &mut update);

    assert!(!update.agents[0].run_as_root);
    assert_eq!(update.agents[0].run_as_root_draft, Some(true));
    assert_eq!(
        update.agents[0].privilege_profile.as_deref(),
        Some("replay")
    );
    assert_eq!(update.agents[1].privilege_profile, None);
}

#[tokio::test]
async fn node_returns_the_switch_and_the_profile_as_stored() {
    let schema = TestSchema::new().await;
    let mut sensor = installed_agent(
        "001.piglet",
        review_database::AgentKind::Sensor,
        Some("a = 1"),
        None,
    );
    sensor.run_as_root = true;
    sensor.run_as_root_draft = Some(false);
    sensor.privilege_profile = Some("root".to_string());
    let plain = installed_agent(
        "002.piglet",
        review_database::AgentKind::Sensor,
        Some("a = 1"),
        None,
    );
    let id = put_node(
        &schema.store(),
        "switch",
        Some(INSTALLED_HOST),
        vec![sensor, plain],
        vec![],
    );

    let res = schema
        .execute_as_system_admin(&format!(
            r#"{{node(id: "{id}") {{ agents {{ key runAsRoot runAsRootDraft privilegeProfile }} }} }}"#
        ))
        .await;

    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "node": {
                "agents": [
                    {
                        "key": "001.piglet",
                        "runAsRoot": true,
                        "runAsRootDraft": false,
                        "privilegeProfile": "root"
                    },
                    {
                        "key": "002.piglet",
                        "runAsRoot": false,
                        "runAsRootDraft": null,
                        "privilegeProfile": null
                    }
                ]
            }
        })
    );
}

#[tokio::test]
async fn remove_nodes_refuses_a_node_holding_a_numbered_row() {
    let schema = TestSchema::new().await;
    let a = put_node(
        &schema.store(),
        "plain",
        Some("host0.example.com"),
        vec![installed_agent(
            "hog",
            review_database::AgentKind::SemiSupervised,
            Some("b = 1"),
            None,
        )],
        vec![],
    );
    let b = put_installed_node(&schema.store(), "installed");

    let res = schema
        .execute_as_system_admin(&format!(
            r#"mutation {{ removeNodes(ids: ["{a}", "{b}"]) }}"#
        ))
        .await;
    let err = only_error(&res);
    assert!(err.contains("Node \"installed\" (ID 1)"), "{err}");
    assert!(
        err.contains("holds installed instance rows 001.piglet, 002.giganto"),
        "{err}"
    );
    assert!(err.contains("removeService"), "{err}");
    assert!(!err.contains("plain"), "{err}");
    assert!(schema.store().node_map().get_by_id(a).unwrap().is_some());
    assert!(schema.store().node_map().get_by_id(b).unwrap().is_some());

    let res = schema
        .execute_as_system_admin(&format!(
            r#"mutation {{ removeNodes(ids: ["{b}", "999"]) }}"#
        ))
        .await;
    assert_eq!(only_error(&res), "no such node");

    let res = schema
        .execute_as_system_admin(&format!(r#"mutation {{ removeNodes(ids: ["{a}"]) }}"#))
        .await;
    assert_eq!(res.data.to_string(), r#"{removeNodes: ["plain"]}"#);
    assert!(schema.store().node_map().get_by_id(a).unwrap().is_none());
}

#[tokio::test]
async fn remove_nodes_without_hostname_reports_inconsistent_state() {
    let schema = TestSchema::new().await;
    let id = put_installed_node_on(&schema.store(), "hostless", None);

    let res = schema
        .execute_as_system_admin(&format!(r#"mutation {{ removeNodes(ids: ["{id}"]) }}"#))
        .await;
    let err = only_error(&res);
    assert!(
        err.contains("001.piglet (instance 1), 002.giganto (instance 2)"),
        "{err}"
    );
    assert!(err.contains("has no active hostname"), "{err}");
    assert!(err.contains("operator must investigate"), "{err}");
    assert!(!err.contains("removeService"), "{err}");
    assert!(schema.store().node_map().get_by_id(id).unwrap().is_some());
}

#[tokio::test]
async fn remove_nodes_refuses_a_node_with_an_unreadable_row() {
    let schema = TestSchema::new().await;
    let id = put_node(
        &schema.store(),
        "unreadable",
        Some(INSTALLED_HOST),
        vec![
            installed_agent(
                "hog",
                review_database::AgentKind::SemiSupervised,
                Some("b = 1"),
                None,
            ),
            installed_agent(
                "piglet",
                review_database::AgentKind::Sensor,
                Some("a = 1"),
                None,
            ),
        ],
        vec![],
    );
    schema
        .store()
        .agents_map()
        .delete(id, "piglet")
        .expect("delete the agent row behind the node's back");
    let (_, invalid_agents, _) = schema.store().node_map().get_by_id(id).unwrap().unwrap();
    assert_eq!(invalid_agents, vec!["piglet".to_string()]);

    let res = schema
        .execute_as_system_admin(&format!(r#"mutation {{ removeNodes(ids: ["{id}"]) }}"#))
        .await;
    let err = only_error(&res);
    assert!(
        err.contains("Node \"unreadable\" (ID 0) is not removed"),
        "{err}"
    );
    assert!(err.contains("rows piglet that could not be found"), "{err}");
    assert!(err.contains("operator must investigate"), "{err}");
    assert!(!err.contains("removeService"), "{err}");
    assert!(!err.contains("holds installed"), "{err}");
    assert!(schema.store().node_map().get_by_id(id).unwrap().is_some());

    // A node that also holds a numbered row gets the actionable message,
    // listing the missing key as well.
    let installed = put_installed_node_on(&schema.store(), "installed", Some("host2.example.com"));
    schema
        .store()
        .agents_map()
        .delete(installed, "hog")
        .expect("delete the agent row behind the node's back");
    let res = schema
        .execute_as_system_admin(&format!(
            r#"mutation {{ removeNodes(ids: ["{installed}"]) }}"#
        ))
        .await;
    let err = only_error(&res);
    assert!(
        err.contains("holds installed instance rows 001.piglet"),
        "{err}"
    );
    assert!(err.contains("rows hog that could not be found"), "{err}");
    assert!(err.contains("removeService"), "{err}");
    assert!(
        schema
            .store()
            .node_map()
            .get_by_id(installed)
            .unwrap()
            .is_some()
    );
}
