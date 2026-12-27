use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use assert_json_diff::assert_json_eq;
use async_trait::async_trait;
use review_database::AgentStatus;
use serde_json::json;

use super::super::test_support::{
    insert_active_node, insert_apps, installed_agent, installed_service, node_draft_input,
    node_input, put_node, stored_node,
};
use crate::graphql::{
    Role, SharedAgentManager, TestSchema,
    customer::{NetworkListItemsTargetAgentLookupKeysPair, NetworksTargetAgentLookupKeysPair},
    gen_agent_lookup_key,
    push_test_support::{
        ItemsPush, PushKind, RecordingAgentManager as PushRecordingAgentManager, group,
        paused_schema,
    },
};

fn test_agent_lookup_key(agent_key: &str, hostname: &str) -> String {
    gen_agent_lookup_key(agent_key, hostname)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn test_apply_node() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![
            test_agent_lookup_key("unsupervised", "all-in-one"),
            test_agent_lookup_key("sensor", "all-in-one"),
        ],
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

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
                    hostname: "all-in-one",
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

    // check node list after insert
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                  totalCount
                  edges {
                    node {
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
                            nodeId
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
                  }
                }
              }",
        )
        .await;
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node",
                            "nameDraft": "admin node",
                            "profile": null,
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                  "nodeId": 0,
                                  "key": "unsupervised",
                                  "kind": "UNSUPERVISED",
                                  "status": "ENABLED",
                                  "config": null,
                                  "draft": "detectors = []"
                                },
                                {
                                  "nodeId": 0,
                                  "key": "sensor",
                                  "kind": "SENSOR",
                                  "status": "ENABLED",
                                  "config": null,
                                  "draft": "test = 'toml'"
                                }
                              ],
                            "externalServices": []
                        }
                    }
                ]
            }
        })
    );

    // apply node - expected to update db and notify agent
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null,
                        profileDraft: {
                            customerId: "0",
                            description: "This is the admin node running review.",
                            hostname: "all-in-one"
                        },
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: null,
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                config: null,
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // check node list after apply
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                  totalCount
                  edges {
                    node {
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
                            nodeId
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
                  }
                }
              }",
        )
        .await;
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node",
                            "nameDraft": "admin node",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                  "nodeId": 0,
                                  "key": "unsupervised",
                                  "kind": "UNSUPERVISED",
                                  "status": "ENABLED",
                                  "config": "detectors = []",
                                  "draft": "detectors = []"
                                },
                                {
                                  "nodeId": 0,
                                  "key": "sensor",
                                  "kind": "SENSOR",
                                  "status": "ENABLED",
                                  "config": "test = 'toml'",
                                  "draft": "test = 'toml'"
                                }
                              ],
                            "externalServices": []
                        }
                    }
                ]
            }
        })
    );

    // update node with name change
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: "detectors = []",
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                config: "test = 'toml'",
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: [],
                    },
                    new: {
                        nameDraft: "admin node with new name",
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: null,
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // check node list after update
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                  totalCount
                  edges {
                    node {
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
                            nodeId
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
                  }
                }
              }",
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node",
                            "nameDraft": "admin node with new name",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                  "nodeId": 0,
                                  "key": "unsupervised",
                                  "kind": "UNSUPERVISED",
                                  "status": "ENABLED",
                                  "config": "detectors = []",
                                  "draft": "detectors = []"
                                },
                                {
                                  "nodeId": 0,
                                  "key": "sensor",
                                  "kind": "SENSOR",
                                  "status": "ENABLED",
                                  "config": "test = 'toml'",
                                  "draft": "test = 'toml'"
                                }
                              ],
                            "externalServices": []
                        }
                    }
                ]
            }
        })
    );

    // apply node - expected to update db
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node with new name",
                        profile: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: "detectors = []",
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                config: "test = 'toml'",
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // check node list after apply
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                  totalCount
                  edges {
                    node {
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
                            nodeId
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
                  }
                }
              }",
        )
        .await;
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node with new name",
                            "nameDraft": "admin node with new name",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                  "nodeId": 0,
                                  "key": "unsupervised",
                                  "kind": "UNSUPERVISED",
                                  "status": "ENABLED",
                                  "config": "detectors = []",
                                  "draft": "detectors = []"
                                },
                                {
                                  "nodeId": 0,
                                  "key": "sensor",
                                  "kind": "SENSOR",
                                  "status": "ENABLED",
                                  "config": "test = 'toml'",
                                  "draft": "test = 'toml'"
                                }
                            ],
                            "externalServices": []
                        }
                    }
                ]
            }
        })
    );

    // update data store draft
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "admin node with new name",
                        nameDraft: "admin node with new name",
                        profile: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: "detectors = []",
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                config: "test = 'toml'",
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: []
                    },
                    new: {
                        nameDraft: "admin node with new name",
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: [
                            {
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: "test = 'data_store_toml'"
                            }
                        ]
                    }
                )
            }"#,
        )
        .await;

    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // apply node - expected to neither update nor notify agent
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node with new name",
                        nameDraft: "admin node with new name",
                        profile: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: "detectors = []",
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                config: "test = 'toml'",
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: [
                            {
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: "test = 'data_store_toml'"
                            }
                        ]
                    }
                )
            }"#,
        )
        .await;

    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // check node list after apply
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                    totalCount
                    edges {
                        node {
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
                                nodeId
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
                    }
                }
            }",
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node with new name",
                            "nameDraft": "admin node with new name",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                    "nodeId": 0,
                                    "key": "unsupervised",
                                    "kind": "UNSUPERVISED",
                                    "status": "ENABLED",
                                    "config": "detectors = []",
                                    "draft": "detectors = []"
                                },
                                {
                                    "nodeId": 0,
                                    "key": "sensor",
                                    "kind": "SENSOR",
                                    "status": "ENABLED",
                                    "config": "test = 'toml'",
                                    "draft": "test = 'toml'"
                                }
                            ],
                            "externalServices": [
                                {
                                    "nodeId": 0,
                                    "key": "data_store",
                                    "kind": "DATA_STORE",
                                    "status": "ENABLED",
                                    "draft": "test = 'data_store_toml'"
                                }
                            ]
                        }
                    }
                ]
            }
        })
    );

    // update sensor draft
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "admin node with new name",
                        nameDraft: "admin node with new name",
                        profile: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                config: "detectors = []",
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                config: "test = 'toml'",
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: [
                            {
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: "test = 'data_store_toml'"
                            }
                        ],
                    },
                    new: {
                        nameDraft: "admin node with new name",
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: UNSUPERVISED,
                                status: ENABLED,
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: SENSOR,
                                status: ENABLED,
                                draft: "test = 'changed_toml'"
                            }
                        ],
                        externalServices: [
                            {
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: "test = 'data_store_toml'"
                            }
                        ],
                    }
                )
            }"#,
        )
        .await;

    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // check node list after update
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                  totalCount
                  edges {
                    node {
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
                            nodeId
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
                  }
                }
              }",
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node with new name",
                            "nameDraft": "admin node with new name",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                  "nodeId": 0,
                                  "key": "unsupervised",
                                  "kind": "UNSUPERVISED",
                                  "status": "ENABLED",
                                  "config": "detectors = []",
                                  "draft": "detectors = []"
                                },
                                {
                                  "nodeId": 0,
                                  "key": "sensor",
                                  "kind": "SENSOR",
                                  "status": "ENABLED",
                                  "config": "test = 'toml'",
                                  "draft": "test = 'changed_toml'"
                                }
                              ],
                            "externalServices": [
                                {
                                    "nodeId": 0,
                                    "key": "data_store",
                                    "kind": "DATA_STORE",
                                    "status": "ENABLED",
                                    "draft": "test = 'data_store_toml'"
                                }
                            ]
                        }
                    }
                ]
            }
        })
    );

    // apply node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node with new name",
                        nameDraft: "admin node with new name",
                        profile: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: "UNSUPERVISED",
                                status: "ENABLED",
                                config: "detectors = []",
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED",
                                config: "test = 'toml'",
                                draft: "test = 'changed_toml'"
                            }
                        ],
                        externalServices: [
                            {
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: "test = 'data_store_toml'"
                            }
                        ]
                    }
                )
            }"#,
        )
        .await;

    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // check node list after apply
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                    totalCount
                    edges {
                        node {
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
                                nodeId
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
                    }
                }
            }",
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node with new name",
                            "nameDraft": "admin node with new name",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                    "nodeId": 0,
                                    "key": "unsupervised",
                                    "kind": "UNSUPERVISED",
                                    "status": "ENABLED",
                                    "config": "detectors = []",
                                    "draft": "detectors = []"
                                },
                                {
                                    "nodeId": 0,
                                    "key": "sensor",
                                    "kind": "SENSOR",
                                    "status": "ENABLED",
                                    "config": "test = 'changed_toml'",
                                    "draft": "test = 'changed_toml'"
                                }
                            ],
                            "externalServices": [
                                {
                                    "nodeId": 0,
                                    "key": "data_store",
                                    "kind": "DATA_STORE",
                                    "status": "ENABLED",
                                    "draft": "test = 'data_store_toml'"
                                }
                            ]
                        }
                    }
                ]
            }
        })
    );

    // update node to disable one of the agents (sensor@all-in-one) in next apply
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                updateNodeDraft(
                    id: "0"
                    old: {
                        name: "admin node with new name",
                        nameDraft: "admin node with new name",
                        profile: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: "UNSUPERVISED",
                                status: "ENABLED",
                                config: "detectors = []",
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED",
                                config: "test = 'changed_toml'",
                                draft: "test = 'changed_toml'"
                            }
                        ],
                        externalServices: [
                            {
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: "test = 'data_store_toml'"
                            }
                        ]
                    },
                    new: {
                        nameDraft: "admin node with new name",
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
                        }
                        agents: [
                            {
                                key: "unsupervised",
                                kind: "UNSUPERVISED",
                                status: "ENABLED",
                                draft: "detectors = []"
                            },
                            {
                                key: "sensor",
                                kind: "SENSOR",
                                status: "ENABLED",
                                draft: null
                            }
                        ],
                        externalServices: [
                            {
                                key: "data_store",
                                kind: DATA_STORE,
                                status: ENABLED,
                                draft: "test = 'data_store_toml'"
                            }
                        ]
                    }
                )
            }"#,
        )
        .await;

    assert_eq!(res.data.to_string(), r#"{updateNodeDraft: "0"}"#);

    // check node list after update
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                  totalCount
                  edges {
                    node {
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
                            nodeId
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
                  }
                }
              }",
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node with new name",
                            "nameDraft": "admin node with new name",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                  "nodeId": 0,
                                  "key": "unsupervised",
                                  "kind": "UNSUPERVISED",
                                  "status": "ENABLED",
                                  "config": "detectors = []",
                                  "draft": "detectors = []"
                                },
                                {
                                  "nodeId": 0,
                                  "key": "sensor",
                                  "kind": "SENSOR",
                                  "status": "ENABLED",
                                  "config": "test = 'changed_toml'",
                                  "draft": null
                                }
                              ],
                            "externalServices": [
                                {
                                    "nodeId": 0,
                                    "key": "data_store",
                                    "kind": "DATA_STORE",
                                    "status": "ENABLED",
                                    "draft": "test = 'data_store_toml'"
                                }
                            ]
                        }
                    }
                ]
            }
        })
    );

    // apply node - expected to update db and notify agent, and also sensor is expected to be
    // removed from the `agents` vector.
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node with new name",
                            nameDraft: "admin node with new name",
                            profile: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            profileDraft: {
                                customerId: 0,
                                description: "This is the admin node running review.",
                                hostname: "all-in-one",
                            }
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    config: "detectors = []",
                                    draft: "detectors = []"
                                },
                                {
                                    key: "sensor",
                                    kind: "SENSOR",
                                    status: "ENABLED",
                                    config: "test = 'changed_toml'",
                                    draft: null
                                }
                            ],
                            externalServices: [
                                {
                                    key: "data_store",
                                    kind: DATA_STORE,
                                    status: ENABLED,
                                    draft: "test = 'data_store_toml'"
                                }
                            ]
                        }
                    )
                }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // check node list after apply
    let res = schema
        .execute_as_system_admin(
            r"query {
                    nodeList(first: 10) {
                      totalCount
                      edges {
                        node {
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
                                nodeId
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
                      }
                    }
                  }",
        )
        .await;

    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node with new name",
                            "nameDraft": "admin node with new name",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                  "nodeId": 0,
                                  "key": "unsupervised",
                                  "kind": "UNSUPERVISED",
                                  "status": "ENABLED",
                                  "config": "detectors = []",
                                  "draft": "detectors = []"
                                }
                            ],
                            "externalServices": [
                                {
                                    "nodeId": 0,
                                    "key": "data_store",
                                    "kind": "DATA_STORE",
                                    "status": "ENABLED",
                                    "draft": "test = 'data_store_toml'"
                                }
                            ]
                        }
                    }
                ]
            }
        })
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn test_apply_node_empty_draft() {
    // This test ensures that the `applyNode` GraphQL API doesn't notify agents when the agent's
    // draft is empty. `FailingMockAgentManager` is designed to fail if notifications are
    // triggered, so we can confirm no notifications occur if the test passes.
    let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
        online_apps_by_host_id: HashMap::new(),
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    // insert node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "all-in-one",
                    agents: [{
                        key: "unsupervised"
                        kind: UNSUPERVISED
                        status: ENABLED
                        draft: ""
                    }]
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // apply node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                    applyNode(
                        id: "0"
                        node: {
                            name: "admin node",
                            nameDraft: "admin node",
                            profile: null,
                            profileDraft: {
                                customerId: "0",
                                description: "This is the admin node running review.",
                                hostname: "all-in-one"
                            },
                            agents: [
                                {
                                    key: "unsupervised",
                                    kind: "UNSUPERVISED",
                                    status: "ENABLED",
                                    config: null,
                                    draft: ""
                                }
                            ],
                            externalServices: []
                        }
                    )
                }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // check node list after apply
    let res = schema
        .execute_as_system_admin(
            r"query {
                    nodeList(first: 10) {
                      totalCount
                      edges {
                        node {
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
                                nodeId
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
                      }
                    }
                  }",
        )
        .await;
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "totalCount": "1",
                "edges": [
                    {
                        "node": {
                            "id": "0",
                            "name": "admin node",
                            "nameDraft": "admin node",
                            "profile": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "profileDraft": {
                                "customerId": "0",
                                "description": "This is the admin node running review.",
                                "hostname": "all-in-one",
                            },
                            "agents": [
                                {
                                  "nodeId": 0,
                                  "key": "unsupervised",
                                  "kind": "UNSUPERVISED",
                                  "status": "ENABLED",
                                  "config": "",
                                  "draft": ""
                                }
                              ],
                            "externalServices": []
                        }
                    }
                ]
            }
        })
    );
}

#[tokio::test]
async fn test_apply_node_error_due_to_invalid_drafts() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![
            test_agent_lookup_key("unsupervised", "all-in-one"),
            test_agent_lookup_key("sensor", "all-in-one"),
        ],
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    // insert node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "all-in-one",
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
                    }]
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Simulate a situation where `name_draft` is set to `None`
    let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
    let mut update = node.clone();
    update.name_draft = None;

    let old = node.clone().into();
    let new = update.into();
    let _ = schema.store().node_map().update(node.id, &old, &new);

    // Apply node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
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
                    }
                )
            }"#,
        )
        .await;

    // Check that the operation failed
    assert!(res.is_err());
}

#[tokio::test]
async fn test_apply_node_error_due_to_different_node_input() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![
            test_agent_lookup_key("unsupervised", "all-in-one"),
            test_agent_lookup_key("sensor", "all-in-one"),
        ],
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    // insert node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "all-in-one",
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
                    }]
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Apply node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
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
                                draft: "test = 'different_toml'"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;

    // Check that the operation failed
    assert!(res.is_err());
}

#[tokio::test]
async fn test_apply_node_empty_hostname() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![
            test_agent_lookup_key("unsupervised", "all-in-one"),
            test_agent_lookup_key("sensor", "all-in-one"),
        ],
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    // insert node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "",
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
                    }]
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Apply node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null,
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "",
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
                    }
                )
            }"#,
        )
        .await;

    // Check that the operation succeeds
    assert!(res.is_ok());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn test_apply_node_external_service_removal() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![test_agent_lookup_key("unsupervised", "all-in-one")],
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    // insert node with external service
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "all-in-one",
                    agents: [{
                        key: "unsupervised"
                        kind: UNSUPERVISED
                        status: ENABLED
                        draft: "detectors = []"
                    }]
                    externalServices: [{
                        key: "data_store"
                        kind: DATA_STORE
                        status: ENABLED
                        draft: "test = 'data_store_toml'"
                    }]
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // apply node to save the initial state
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null,
                        profileDraft: {
                            customerId: "0",
                            description: "This is the admin node running review.",
                            hostname: "all-in-one"
                        },
                        agents: [{
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: ENABLED,
                            config: null,
                            draft: "detectors = []"
                        }],
                        externalServices: [{
                            key: "data_store",
                            kind: DATA_STORE,
                            status: ENABLED,
                            draft: "test = 'data_store_toml'"
                        }]
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // verify external service is present
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                    edges {
                        node {
                            externalServices {
                                key
                                kind
                                status
                                draft
                            }
                        }
                    }
                }
            }",
        )
        .await;
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "edges": [
                    {
                        "node": {
                            "externalServices": [
                                {
                                    "key": "data_store",
                                    "kind": "DATA_STORE",
                                    "status": "ENABLED",
                                    "draft": "test = 'data_store_toml'"
                                }
                            ]
                        }
                    }
                ]
            }
        })
    );

    // apply node with external service draft set to null (should remove it)
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: {
                            customerId: "0",
                            description: "This is the admin node running review.",
                            hostname: "all-in-one"
                        },
                        profileDraft: {
                            customerId: "0",
                            description: "This is the admin node running review.",
                            hostname: "all-in-one"
                        },
                        agents: [{
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: ENABLED,
                            config: "detectors = []",
                            draft: "detectors = []"
                        }],
                        externalServices: [{
                            key: "data_store",
                            kind: DATA_STORE,
                            status: ENABLED,
                            draft: null
                        }]
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // verify external service is removed
    let res = schema
        .execute_as_system_admin(
            r"query {
                nodeList(first: 10) {
                    edges {
                        node {
                            externalServices {
                                key
                                kind
                                status
                                draft
                            }
                        }
                    }
                }
            }",
        )
        .await;
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "nodeList": {
                "edges": [
                    {
                        "node": {
                            "externalServices": []
                        }
                    }
                ]
            }
        })
    );
}

#[tokio::test]
async fn test_apply_node_with_agent_manager_failures() {
    let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
        online_apps_by_host_id: HashMap::new(),
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    // insert node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "This is the admin node running review.",
                    hostname: "all-in-one",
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
                    }]
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Apply node
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null
                        profileDraft: {
                            customerId: 0,
                            description: "This is the admin node running review.",
                            hostname: "all-in-one",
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
                    }
                )
            }"#,
        )
        .await;

    // Check that the operation succeeds
    assert!(res.is_ok());
}

struct MockAgentManager {
    pub online_apps_by_host_id: HashMap<String, Vec<(String, String)>>,
    pub available_agents: Vec<String>,
}

impl_test_agent_manager! { MockAgentManager {
    async fn send_agent_specific_internal_networks(
        &self,
        _networks: &[NetworksTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        Ok(vec![test_agent_lookup_key("semi-supervised", "hostA")])
    }

    async fn send_agent_specific_exclusion_list(
        &self,
        _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        Ok(vec![])
    }

    async fn send_agent_specific_watchlist(
        &self,
        _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        Ok(vec![])
    }

    async fn online_apps_by_host_id(
        &self,
    ) -> Result<HashMap<String, Vec<(String, String)>>, anyhow::Error> {
        Ok(self.online_apps_by_host_id.clone())
    }

    async fn capabilities(
        &self,
        hostname: &str,
    ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn get_resource_usage(
        &self,
        hostname: &str,
    ) -> Result<review_protocol::types::ResourceUsage, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn halt(&self, _hostname: &str) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn ping(&self, hostname: &str) -> Result<Duration, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn reboot(&self, _hostname: &str) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn update_config(&self, agent_lookup_key: &str) -> Result<(), anyhow::Error> {
        if self
            .available_agents
            .iter()
            .any(|available_agent| available_agent == agent_lookup_key)
        {
            Ok(())
        } else {
            anyhow::bail!("Notifying agent {agent_lookup_key} to update config failed")
        }
    }
} }

struct FailingMockAgentManager {
    pub online_apps_by_host_id: HashMap<String, Vec<(String, String)>>,
}

impl_test_agent_manager! { FailingMockAgentManager {
    async fn send_agent_specific_internal_networks(
        &self,
        _networks: &[NetworksTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        anyhow::bail!("Failed to broadcast internal networks")
    }

    async fn send_agent_specific_exclusion_list(
        &self,
        _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        anyhow::bail!("Failed to broadcast exclusion list")
    }

    async fn send_agent_specific_watchlist(
        &self,
        _networks: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        anyhow::bail!("Failed to broadcast watchlist")
    }

    async fn online_apps_by_host_id(
        &self,
    ) -> Result<HashMap<String, Vec<(String, String)>>, anyhow::Error> {
        Ok(self.online_apps_by_host_id.clone())
    }

    async fn capabilities(
        &self,
        hostname: &str,
    ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn get_resource_usage(
        &self,
        hostname: &str,
    ) -> Result<review_protocol::types::ResourceUsage, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn halt(&self, _hostname: &str) -> Result<(), anyhow::Error> {
        anyhow::bail!("Failed to halt")
    }

    async fn ping(&self, hostname: &str) -> Result<Duration, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn reboot(&self, hostname: &str) -> Result<(), anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn update_config(&self, agent_lookup_key: &str) -> Result<(), anyhow::Error> {
        anyhow::bail!("Notifying agent {agent_lookup_key} to update config failed")
    }
} }

#[tokio::test]
async fn test_node_reboot() {
    let mut online_apps_by_host_id = HashMap::new();
    insert_apps(
        "analysis",
        &["semi-supervised"],
        &mut online_apps_by_host_id,
    );

    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id,
        available_agents: vec![test_agent_lookup_key("semi-supervised", "analysis")],
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    // Insert a node with hostname "analysis" and an agent with ENABLED status
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "analysis node",
                    customerId: 0,
                    description: "Analysis node for testing reboot.",
                    hostname: "analysis",
                    agents: [{
                        key: "semi-supervised"
                        kind: SEMI_SUPERVISED
                        status: ENABLED
                        draft: "test = 'toml'"
                    }],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Apply the node so that profile (with hostname) is set from profile_draft
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "analysis node",
                        nameDraft: "analysis node",
                        profile: null,
                        profileDraft: {
                            customerId: "0",
                            description: "Analysis node for testing reboot.",
                            hostname: "analysis"
                        },
                        agents: [
                            {
                                key: "semi-supervised",
                                kind: SEMI_SUPERVISED,
                                status: ENABLED,
                                config: null,
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // Verify the agent status is ENABLED before reboot
    let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
    assert_eq!(node.agents.len(), 1);
    assert_eq!(node.agents[0].status, AgentStatus::Enabled);

    // node_reboot
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
            nodeReboot(hostname:"analysis")
        }"#,
        )
        .await;

    assert_eq!(res.data.to_string(), r#"{nodeReboot: "analysis"}"#);

    // Verify the agent status is updated to Unknown after reboot
    let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
    assert_eq!(node.agents[0].status, AgentStatus::Unknown);
}

#[tokio::test]
async fn node_shutdown_customer_scoping_admin_allowed() {
    let mut online_apps_by_host_id = HashMap::new();
    insert_apps(
        "analysis",
        &["semi-supervised"],
        &mut online_apps_by_host_id,
    );

    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id,
        available_agents: vec![test_agent_lookup_key("semi-supervised", "analysis")],
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    // Insert a node with hostname "analysis" and an agent with ENABLED status
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "analysis node",
                    customerId: 0,
                    description: "Analysis node for testing shutdown.",
                    hostname: "analysis",
                    agents: [{
                        key: "semi-supervised"
                        kind: SEMI_SUPERVISED
                        status: ENABLED
                        draft: "test = 'toml'"
                    }],
                    externalServices: []
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{insertNode: "0"}"#);

    // Apply the node so that profile (with hostname) is set from profile_draft
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNode(
                    id: "0"
                    node: {
                        name: "analysis node",
                        nameDraft: "analysis node",
                        profile: null,
                        profileDraft: {
                            customerId: "0",
                            description: "Analysis node for testing shutdown.",
                            hostname: "analysis"
                        },
                        agents: [
                            {
                                key: "semi-supervised",
                                kind: SEMI_SUPERVISED,
                                status: ENABLED,
                                config: null,
                                draft: "test = 'toml'"
                            }
                        ],
                        externalServices: []
                    }
                )
            }"#,
        )
        .await;
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);

    // Verify the agent status is ENABLED before shutdown
    let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
    assert_eq!(node.agents.len(), 1);
    assert_eq!(node.agents[0].status, AgentStatus::Enabled);

    // node_shutdown
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
            nodeShutdown(hostname:"analysis")
        }"#,
        )
        .await;

    assert_eq!(res.data.to_string(), r#"{nodeShutdown: "analysis"}"#);

    // Verify the agent status is updated to Unknown after shutdown
    let (node, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
    assert_eq!(node.agents[0].status, AgentStatus::Unknown);
}

#[tokio::test]
async fn node_shutdown_customer_scoping_allowed() {
    let mut online_apps_by_host_id = HashMap::new();
    insert_apps(
        "host-customer-1",
        &["semi-supervised"],
        &mut online_apps_by_host_id,
    );

    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id,
        available_agents: vec![test_agent_lookup_key("semi-supervised", "host-customer-1")],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let id0 = insert_active_node(&schema.store(), "shutdown_target", 1, "host-customer-1");
    assert_eq!(id0, 0);

    let res = schema
        .execute_as_scoped_user(
            r#"mutation { nodeShutdown(hostname: "host-customer-1") }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(res.data.to_string(), r#"{nodeShutdown: "host-customer-1"}"#);
}

#[tokio::test]
async fn node_shutdown_customer_scoping_forbidden() {
    let mut online_apps_by_host_id = HashMap::new();
    insert_apps(
        "host-customer-2",
        &["semi-supervised"],
        &mut online_apps_by_host_id,
    );

    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id,
        available_agents: vec![test_agent_lookup_key("semi-supervised", "host-customer-2")],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let id0 = insert_active_node(&schema.store(), "shutdown_target", 2, "host-customer-2");
    assert_eq!(id0, 0);

    // Scoped user with customer 1 cannot shutdown customer 2 node.
    let res = schema
        .execute_as_scoped_user(
            r#"mutation { nodeShutdown(hostname: "host-customer-2") }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

#[tokio::test]
async fn node_reboot_customer_scoping_admin_allowed() {
    let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
        online_apps_by_host_id: HashMap::new(),
    });

    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                nodeReboot(hostname:"analysis")
            }"#,
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "analysis is unreachable");
}

#[tokio::test]
async fn node_reboot_manager_hostname_reaches_agent_manager() {
    let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
        online_apps_by_host_id: HashMap::new(),
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let hostname = gethostname::gethostname().to_string_lossy().into_owned();
    assert_ne!(hostname, "");

    let res = schema
        .execute_as_system_admin(&format!(
            r#"mutation {{ nodeReboot(hostname: "{hostname}") }}"#
        ))
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, format!("{hostname} is unreachable"));
}

#[tokio::test]
async fn node_shutdown_manager_hostname_reaches_agent_manager() {
    let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
        online_apps_by_host_id: HashMap::new(),
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let hostname = gethostname::gethostname().to_string_lossy().into_owned();
    assert_ne!(hostname, "");

    let res = schema
        .execute_as_system_admin(&format!(
            r#"mutation {{ nodeShutdown(hostname: "{hostname}") }}"#
        ))
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Failed to halt");
}

#[tokio::test]
async fn manager_power_operations_preserve_access_checks_and_update_status() {
    let hostname = gethostname::gethostname().to_string_lossy().into_owned();
    assert_ne!(hostname, "");

    for operation in ["nodeReboot", "nodeShutdown"] {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: HashMap::new(),
            available_agents: vec![],
        });
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let id = put_node_with_agents(
            &schema.store(),
            "manager",
            1,
            &hostname,
            vec![installed_agent(
                "sensor",
                review_database::AgentKind::Sensor,
                Some("test = 'toml'"),
                Some(1),
            )],
        );
        let query = format!(
            "mutation {{ {operation}(hostname: {}) }}",
            serde_json::to_string(&hostname).unwrap()
        );

        for (role, customers) in [
            (Role::SecurityMonitor, vec![1]),
            (Role::SecurityAdministrator, vec![2]),
        ] {
            let res = schema
                .execute_as_scoped_user(&query, role, Some(customers))
                .await;
            assert_eq!(res.errors.len(), 1, "{operation}: {:?}", res.errors);
            assert_eq!(res.errors[0].message, "Forbidden");
            assert_eq!(
                stored_node(&schema.store(), id)
                    .agents
                    .first()
                    .unwrap()
                    .status,
                AgentStatus::Enabled
            );
        }

        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityAdministrator, Some(vec![1]))
            .await;
        assert!(res.errors.is_empty(), "{operation}: {:?}", res.errors);
        assert_eq!(res.data.into_json().unwrap(), json!({operation: hostname}));
        assert_eq!(
            stored_node(&schema.store(), id)
                .agents
                .first()
                .unwrap()
                .status,
            AgentStatus::Unknown
        );
    }
}

#[tokio::test]
async fn node_reboot_customer_scoping_allowed() {
    let agent_manager: SharedAgentManager = Arc::new(FailingMockAgentManager {
        online_apps_by_host_id: HashMap::new(),
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let id0 = insert_active_node(&schema.store(), "reboot_target", 1, "host-customer-1");
    assert_eq!(id0, 0);

    let res = schema
        .execute_as_scoped_user(
            r#"mutation { nodeReboot(hostname: "host-customer-1") }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "host-customer-1 is unreachable");
}

#[tokio::test]
async fn node_reboot_customer_scoping_forbidden() {
    let mut online_apps_by_host_id = HashMap::new();
    insert_apps(
        "host-customer-2",
        &["semi-supervised"],
        &mut online_apps_by_host_id,
    );

    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id,
        available_agents: vec![test_agent_lookup_key("semi-supervised", "host-customer-2")],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let id0 = insert_active_node(&schema.store(), "reboot_target", 2, "host-customer-2");
    assert_eq!(id0, 0);

    // Scoped user with customer 1 cannot reboot customer 2 node.
    let res = schema
        .execute_as_scoped_user(
            r#"mutation { nodeReboot(hostname: "host-customer-2") }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

#[tokio::test]
async fn apply_node_customer_scoping_admin_allowed() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "apply_target",
                    customerId: 2,
                    description: "Target node",
                    hostname: "host-customer-2",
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
                applyNode(
                    id: "0"
                    node: {
                        name: "apply_target",
                        nameDraft: "apply_target",
                        profile: null,
                        profileDraft: {
                            customerId: 2,
                            description: "Target node",
                            hostname: "host-customer-2",
                        },
                        agents: [],
                        externalServices: []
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
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);
}

#[tokio::test]
async fn apply_node_customer_scoping_allowed() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "apply_target",
                    customerId: 1,
                    description: "Target node",
                    hostname: "host-customer-1",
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
                applyNode(
                    id: "0"
                    node: {
                        name: "apply_target",
                        nameDraft: "apply_target",
                        profile: null,
                        profileDraft: {
                            customerId: 1,
                            description: "Target node",
                            hostname: "host-customer-1",
                        },
                        agents: [],
                        externalServices: []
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
    assert_eq!(res.data.to_string(), r#"{applyNode: "0"}"#);
}

#[tokio::test]
async fn apply_node_customer_scoping_forbidden() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "apply_target",
                    customerId: 2,
                    description: "Target node",
                    hostname: "host-customer-2",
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
                applyNode(
                    id: "0"
                    node: {
                        name: "apply_target",
                        nameDraft: "apply_target",
                        profile: null,
                        profileDraft: {
                            customerId: 2,
                            description: "Target node",
                            hostname: "host-customer-2",
                        },
                        agents: [],
                        externalServices: []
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

#[tokio::test]
async fn apply_node_customer_scoping_profile_draft_customer_change_forbidden() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "apply_target",
                    customerId: 1,
                    description: "Target node",
                    hostname: "host-customer-1",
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
                applyNode(
                    id: "0"
                    node: {
                        name: "apply_target",
                        nameDraft: "apply_target",
                        profile: null,
                        profileDraft: {
                            customerId: 2,
                            description: "Target node",
                            hostname: "host-customer-2",
                        },
                        agents: [],
                        externalServices: []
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

fn put_node_with_agents(
    store: &review_database::Store,
    name: &str,
    customer_id: u32,
    hostname: &str,
    agents: Vec<review_database::Agent>,
) -> u32 {
    put_node_with_services(store, name, customer_id, hostname, agents, vec![])
}

fn put_node_with_services(
    store: &review_database::Store,
    name: &str,
    customer_id: u32,
    hostname: &str,
    agents: Vec<review_database::Agent>,
    external_services: Vec<review_database::ExternalService>,
) -> u32 {
    let node = review_database::Node {
        host_address: None,
        id: u32::MAX,
        name: name.to_string(),
        name_draft: Some(name.to_string()),
        profile: Some(review_database::NodeProfile {
            customer_id,
            description: format!("Node for customer {customer_id}"),
            hostname: hostname.to_string(),
        }),
        profile_draft: Some(review_database::NodeProfile {
            customer_id,
            description: format!("Node for customer {customer_id}"),
            hostname: hostname.to_string(),
        }),
        agents,
        external_services,
        creation_time: jiff::Timestamp::now(),
    };
    store.node_map().put(&node).expect("insert node")
}

fn make_external_service(
    key: &str,
    kind: review_database::ExternalServiceKind,
    draft: Option<&str>,
) -> review_database::ExternalService {
    review_database::ExternalService::new(
        u32::MAX,
        key.to_string(),
        kind,
        review_database::ExternalServiceStatus::Unknown,
        draft.map(str::to_owned),
    )
    .expect("valid toml draft")
}

fn make_agent(
    key: &str,
    kind: review_database::AgentKind,
    config: Option<&str>,
) -> review_database::Agent {
    review_database::Agent {
        node_id: u32::MAX,
        key: key.to_string(),
        kind,
        status: AgentStatus::Enabled,
        config: config.map(|c| c.to_string().try_into().expect("valid toml")),
        draft: config.map(|c| c.to_string().try_into().expect("valid toml")),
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

#[tokio::test]
async fn test_apply_node_draft_db_only() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![test_agent_lookup_key("unsupervised", "all-in-one")],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "admin node",
                    customerId: 0,
                    description: "Description.",
                    hostname: "all-in-one",
                    agents: [{
                        key: "unsupervised"
                        kind: UNSUPERVISED
                        status: ENABLED
                        draft: "detectors = []"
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
                applyNodeDraft(
                    id: "0"
                    node: {
                        name: "admin node",
                        nameDraft: "admin node",
                        profile: null,
                        profileDraft: {
                            customerId: "0",
                            description: "Description.",
                            hostname: "all-in-one"
                        },
                        agents: [{
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: ENABLED,
                            config: null,
                            draft: "detectors = []"
                        }],
                        externalServices: []
                    }
                ) {
                    id
                    name
                    profile { hostname customerId }
                    agents { key config draft }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyNodeDraft": {
                "id": "0",
                "name": "admin node",
                "profile": {
                    "hostname": "all-in-one",
                    "customerId": "0",
                },
                "agents": [
                    {
                        "key": "unsupervised",
                        "config": "detectors = []",
                        "draft": "detectors = []",
                    }
                ],
            }
        })
    );
}

#[tokio::test]
async fn test_apply_node_draft_missing_name_draft_errors() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "no-name-draft",
        0,
        "no-name-draft-host",
        vec![make_agent(
            "unsupervised",
            review_database::AgentKind::Unsupervised,
            Some("test = 'toml'"),
        )],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNodeDraft(
                    id: "0"
                    node: {
                        name: "no-name-draft",
                        nameDraft: null,
                        profile: {
                            customerId: "0",
                            description: "Node for customer 0",
                            hostname: "no-name-draft-host"
                        },
                        profileDraft: {
                            customerId: "0",
                            description: "Node for customer 0",
                            hostname: "no-name-draft-host"
                        },
                        agents: [{
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: ENABLED,
                            config: "detectors = []",
                            draft: "detectors = []"
                        }],
                        externalServices: []
                    }
                ) {
                    id
                }
            }"#,
        )
        .await;
    assert!(
        !res.errors.is_empty(),
        "Expected an error when name_draft is null"
    );
    assert!(
        res.errors
            .iter()
            .any(|e| e.message.contains("Node is not valid for apply")),
        "Expected 'Node is not valid for apply' error, got: {:?}",
        res.errors
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Two nodes and the four pushes each receives.
async fn test_apply_node_draft_customer_change() {
    use crate::graphql::push_test_support::PushKind;

    for failing_kind in [
        None,
        Some(PushKind::Scenarios),
        Some(PushKind::Internal),
        Some(PushKind::ExclusionList),
        Some(PushKind::Watchlist),
    ] {
        let (agent_manager, pushes) = match failing_kind {
            Some(kind) => PushRecordingAgentManager::boxed_failing(kind),
            None => PushRecordingAgentManager::boxed(),
        };
        let schema = TestSchema::new_with_params(agent_manager, None).await;

        // Only customer 1 has a scenario list. Delivery is requested for
        // both nodes; the manager chooses the current customer's list.
        schema
            .store()
            .detection_scenarios_map()
            .replace(
                1,
                1,
                vec![review_protocol::types::DetectionScenario {
                    id: uuid::Uuid::from_u128(1),
                    revision: 1,
                    name: String::new(),
                    category: None,
                    state: review_protocol::types::ScenarioState::Trial,
                    rule: String::new(),
                }],
            )
            .unwrap();
        // Customer 1 has internal networks, an exclusion list and a watchlist;
        // customer 2 has none.
        let exclusion_list = vec![
            review_database::NetworkListEntry {
                id: (1 << 53) + 1,
                name: "partner".to_string(),
                group: group(&["198.51.100.1"], &[], &[]),
            },
            review_database::NetworkListEntry {
                id: 1,
                name: "office".to_string(),
                group: group(&[], &["10.0.0.0/8"], &[]),
            },
        ];
        let watchlist = vec![review_database::NetworkListEntry {
            id: 1,
            name: "scanner".to_string(),
            group: group(&["192.0.2.1"], &[], &[]),
        }];
        schema
            .store()
            .network_lists_map()
            .replace(1, 1, exclusion_list.clone(), watchlist.clone())
            .unwrap();
        schema
            .store()
            .customer_networks_map()
            .replace(
                1,
                1,
                vec![
                    review_database::OwnedNetwork {
                        name: "lab".to_string(),
                        network_type: review_database::event::NetworkType::Intranet,
                        group: group(&["192.168.0.1"], &["172.16.0.0/12"], &[]),
                    },
                    review_database::OwnedNetwork {
                        name: "dmz".to_string(),
                        network_type: review_database::event::NetworkType::Gateway,
                        group: group(&[], &["10.0.0.0/8"], &[("10.1.0.1", "10.1.0.9")]),
                    },
                    review_database::OwnedNetwork {
                        name: "partner".to_string(),
                        network_type: review_database::event::NetworkType::Extranet,
                        group: group(&["198.51.100.1"], &["10.200.0.0/16"], &[]),
                    },
                ],
            )
            .unwrap();
        let internal = schema
            .store()
            .customer_networks_map()
            .get(1)
            .unwrap()
            .unwrap()
            .internal_group();

        // Seed nodes whose profile (customer 0) differs from their profile_draft (customers 1
        // and 2) so that applyNodeDraft promotes a customer_id change and broadcasts the new
        // customer's networks, exclusion list and watchlist.
        for (name, hostname, customer_id) in [("node-a", "host-a", 1), ("node-b", "host-b", 2)] {
            let node = review_database::Node {
                host_address: None,
                id: u32::MAX,
                name: name.to_string(),
                name_draft: Some(name.to_string()),
                profile: Some(review_database::NodeProfile {
                    customer_id: 0,
                    description: "desc".to_string(),
                    hostname: hostname.to_string(),
                }),
                profile_draft: Some(review_database::NodeProfile {
                    customer_id,
                    description: "desc".to_string(),
                    hostname: hostname.to_string(),
                }),
                agents: vec![make_agent(
                    "001.hog",
                    review_database::AgentKind::SemiSupervised,
                    Some("test = 'toml'"),
                )],
                external_services: vec![],
                creation_time: jiff::Timestamp::now(),
            };
            schema.store().node_map().put(&node).expect("insert node");
        }

        for (id, name, hostname, customer_id) in [
            ("0", "node-a", "host-a", "1"),
            ("1", "node-b", "host-b", "2"),
        ] {
            let res = schema
                .execute_as_system_admin(&format!(
                    r#"mutation {{
                    applyNodeDraft(
                        id: "{id}"
                        node: {{
                            name: "{name}",
                            nameDraft: "{name}",
                            profile: {{
                                customerId: "0",
                                description: "desc",
                                hostname: "{hostname}"
                            }},
                            profileDraft: {{
                                customerId: "{customer_id}",
                                description: "desc",
                                hostname: "{hostname}"
                            }},
                            agents: [{{
                                key: "001.hog",
                                kind: SEMI_SUPERVISED,
                                status: ENABLED,
                                config: "test = 'toml'",
                                draft: "test = 'toml'"
                            }}],
                            externalServices: []
                        }}
                    ) {{
                        id
                        profile {{ customerId }}
                    }}
                }}"#
                ))
                .await;
            assert!(
                res.errors.is_empty(),
                "Expected no errors: {:?}",
                res.errors
            );
            assert_json_eq!(
                res.data.into_json().unwrap(),
                json!({
                    "applyNodeDraft": {
                        "id": id,
                        "profile": { "customerId": customer_id }
                    }
                })
            );
        }

        let host_a = vec!["001.hog.host-a".to_string()];
        let host_b = vec!["001.hog.host-b".to_string()];
        assert_eq!(pushes.scenarios(), vec![host_a.clone(), host_b.clone()]);
        // The internal networks leave out the Extranet network, also where
        // it is nested inside the Gateway network.
        assert_eq!(
            internal,
            group(
                &["192.168.0.1"],
                &["172.16.0.0/12"],
                &[
                    ("10.0.0.0", "10.199.255.255"),
                    ("10.1.0.1", "10.1.0.9"),
                    ("10.201.0.0", "10.255.255.255"),
                ]
            )
        );
        assert_eq!(
            pushes.internal(),
            vec![
                vec![(host_a.clone(), internal)],
                vec![(host_b.clone(), review_database::HostNetworkGroup::default())],
            ]
        );
        // The exclusion list and watchlist are their stored items, in stored
        // order.
        assert_eq!(
            pushes.exclusion_list(),
            vec![
                vec![(host_a.clone(), exclusion_list)],
                vec![(host_b.clone(), Vec::new())],
            ]
        );
        assert_eq!(
            pushes.watchlist(),
            vec![vec![(host_a, watchlist)], vec![(host_b, Vec::new())]]
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn customer_change_waits_for_lists_pushed_as_the_previous_customer() {
    const PREVIOUS: u32 = 4343;
    const NEXT: u32 = 4344;
    let (schema, pushes, pause) = paused_schema(PushKind::ExclusionList).await;
    let entry = |name: &str, group| review_database::NetworkListEntry {
        id: 1,
        name: name.to_string(),
        group,
    };
    let next_exclusion_list = vec![entry("partner", group(&["198.51.100.1"], &[], &[]))];
    let next_watchlist = vec![entry("botnet", group(&[], &["172.16.0.0/12"], &[]))];
    schema
        .store()
        .network_lists_map()
        .replace(NEXT, 1, next_exclusion_list.clone(), next_watchlist.clone())
        .unwrap();
    let profile = |customer_id| review_database::NodeProfile {
        customer_id,
        description: "desc".to_string(),
        hostname: "host-a".to_string(),
    };
    let node = review_database::Node {
        host_address: None,
        id: u32::MAX,
        name: "node-a".to_string(),
        name_draft: Some("node-a".to_string()),
        profile: Some(profile(PREVIOUS)),
        profile_draft: Some(profile(NEXT)),
        agents: vec![make_agent(
            "001.hog",
            review_database::AgentKind::SemiSupervised,
            Some("test = 'toml'"),
        )],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    schema.store().node_map().put(&node).expect("insert node");

    let replace = format!(
        r#"mutation {{ replaceNetworkLists(customerId: "{PREVIOUS}", revision: "1",
            exclusionList: [{{ id: "1", name: "office", networkGroup: {{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }} }}],
            watchlist: [{{ id: "1", name: "scanner", networkGroup: {{ hosts: ["192.0.2.1"], networks: [], ranges: [] }} }}]) }}"#
    );
    let apply = format!(
        r#"mutation {{
            applyNodeDraft(
                id: "0"
                node: {{
                    name: "node-a",
                    nameDraft: "node-a",
                    profile: {{ customerId: "{PREVIOUS}", description: "desc", hostname: "host-a" }},
                    profileDraft: {{ customerId: "{NEXT}", description: "desc", hostname: "host-a" }},
                    agents: [{{
                        key: "001.hog",
                        kind: SEMI_SUPERVISED,
                        status: ENABLED,
                        config: "test = 'toml'",
                        draft: "test = 'toml'"
                    }}],
                    externalServices: []
                }}
            ) {{ profile {{ customerId }} }}
        }}"#
    );
    let target = vec!["001.hog.host-a".to_string()];
    let previous_exclusion_list = vec![entry("office", group(&[], &["10.0.0.0/8"], &[]))];
    let previous_watchlist = vec![entry("scanner", group(&["192.0.2.1"], &[], &[]))];
    let apply_done = AtomicBool::new(false);

    let (replace_res, apply_res, ()) = tokio::join!(
        // Captures the node as the previous customer's and pauses in its
        // exclusion list push.
        schema.execute_as_system_admin(&replace),
        async {
            // Moves the node once the replace is paused.
            pause.entered.notified().await;
            let res = schema.execute_as_system_admin(&apply).await;
            apply_done.store(true, Ordering::SeqCst);
            res
        },
        async {
            // Waits until the move waits for the lock, or has finished
            // without waiting for it.
            while schema.network_lists_lock_users() < 2 && !apply_done.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                pushes.exclusion_list(),
                vec![vec![(target.clone(), previous_exclusion_list.clone())]]
            );
            assert_eq!(pushes.watchlist(), Vec::<ItemsPush>::new());
            pause.release.notify_one();
        },
    );

    assert!(
        replace_res.errors.is_empty(),
        "errors: {:?}",
        replace_res.errors
    );
    assert!(
        apply_res.errors.is_empty(),
        "errors: {:?}",
        apply_res.errors
    );
    assert_json_eq!(
        apply_res.data.into_json().unwrap(),
        json!({ "applyNodeDraft": { "profile": { "customerId": NEXT.to_string() } } })
    );
    // The node ends with the new customer's lists.
    assert_eq!(
        pushes.exclusion_list(),
        vec![
            vec![(target.clone(), previous_exclusion_list)],
            vec![(target.clone(), next_exclusion_list)],
        ]
    );
    assert_eq!(
        pushes.watchlist(),
        vec![
            vec![(target.clone(), previous_watchlist)],
            vec![(target, next_watchlist)],
        ]
    );
    assert_eq!(schema.network_lists_lock_users(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn superseded_customer_change_sends_no_lists() {
    const FIRST: u32 = 4345;
    const SECOND: u32 = 4346;
    const THIRD: u32 = 4347;
    let (schema, pushes, pause) = paused_schema(PushKind::Internal).await;
    let entry = |name: &str, group| review_database::NetworkListEntry {
        id: 1,
        name: name.to_string(),
        group,
    };
    let second_exclusion_list = vec![entry("partner", group(&["198.51.100.1"], &[], &[]))];
    let second_watchlist = vec![entry("botnet", group(&[], &["172.16.0.0/12"], &[]))];
    let third_exclusion_list = vec![entry("partner", group(&["203.0.113.7"], &[], &[]))];
    let third_watchlist = vec![entry("botnet", group(&[], &["192.168.0.0/16"], &[]))];
    for (customer_id, exclusion_list, watchlist) in [
        (SECOND, &second_exclusion_list, &second_watchlist),
        (THIRD, &third_exclusion_list, &third_watchlist),
    ] {
        schema
            .store()
            .network_lists_map()
            .replace(customer_id, 1, exclusion_list.clone(), watchlist.clone())
            .unwrap();
    }
    let profile = |customer_id| review_database::NodeProfile {
        customer_id,
        description: "desc".to_string(),
        hostname: "host-a".to_string(),
    };
    let node = review_database::Node {
        host_address: None,
        id: u32::MAX,
        name: "node-a".to_string(),
        name_draft: Some("node-a".to_string()),
        profile: Some(profile(FIRST)),
        profile_draft: Some(profile(SECOND)),
        agents: vec![make_agent(
            "001.hog",
            review_database::AgentKind::SemiSupervised,
            Some("test = 'toml'"),
        )],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    schema.store().node_map().put(&node).expect("insert node");

    let agents = r#"agents: [{
        key: "001.hog",
        kind: SEMI_SUPERVISED,
        status: ENABLED,
        config: "test = 'toml'",
        draft: "test = 'toml'"
    }],
    externalServices: []"#;
    let apply = |from: u32, to: u32| {
        format!(
            r#"mutation {{
                applyNodeDraft(
                    id: "0"
                    node: {{
                        name: "node-a",
                        nameDraft: "node-a",
                        profile: {{ customerId: "{from}", description: "desc", hostname: "host-a" }},
                        profileDraft: {{ customerId: "{to}", description: "desc", hostname: "host-a" }},
                        {agents}
                    }}
                ) {{ profile {{ customerId }} }}
            }}"#
        )
    };
    let draft_third = format!(
        r#"mutation {{
            updateNodeDraft(
                id: "0"
                old: {{
                    name: "node-a",
                    nameDraft: "node-a",
                    profile: {{ customerId: "{SECOND}", description: "desc", hostname: "host-a" }},
                    profileDraft: {{ customerId: "{SECOND}", description: "desc", hostname: "host-a" }},
                    {agents}
                }},
                new: {{
                    nameDraft: "node-a",
                    profileDraft: {{ customerId: "{THIRD}", description: "desc", hostname: "host-a" }},
                    agents: [{{ key: "001.hog", kind: SEMI_SUPERVISED, status: ENABLED, draft: "test = 'toml'" }}],
                    externalServices: []
                }}
            )
        }}"#
    );
    let target = vec!["001.hog.host-a".to_string()];
    let to_second = apply(FIRST, SECOND);

    let (first_res, ()) = tokio::join!(
        // Stores the move to the second customer and pauses in its
        // internal network push, before it takes the network lists lock.
        schema.execute_as_system_admin(&to_second),
        async {
            pause.entered.notified().await;
            // Moves the node on to the third customer meanwhile.
            let res = schema.execute_as_system_admin(&draft_third).await;
            assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
            let res = schema.execute_as_system_admin(&apply(SECOND, THIRD)).await;
            assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
            assert_eq!(
                pushes.exclusion_list(),
                vec![vec![(target.clone(), third_exclusion_list.clone())]]
            );
            assert_eq!(
                pushes.watchlist(),
                vec![vec![(target.clone(), third_watchlist.clone())]]
            );
            pause.release.notify_one();
        },
    );

    assert!(
        first_res.errors.is_empty(),
        "errors: {:?}",
        first_res.errors
    );
    // The superseded move sends no lists, so the node keeps the third
    // customer's.
    assert_eq!(pushes.internal().len(), 2);
    assert_eq!(
        pushes.exclusion_list(),
        vec![vec![(target.clone(), third_exclusion_list)]]
    );
    assert_eq!(pushes.watchlist(), vec![vec![(target, third_watchlist)]]);
    let (stored, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
    assert_eq!(stored.profile.map(|p| p.customer_id), Some(THIRD));
    assert_eq!(schema.network_lists_lock_users(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn successive_customer_changes_wait_for_lists_pushed_before_them() {
    const FIRST: u32 = 4348;
    const SECOND: u32 = 4349;
    const THIRD: u32 = 4350;
    let (schema, pushes, pause) = paused_schema(PushKind::ExclusionList).await;
    let entry = |name: &str, group| review_database::NetworkListEntry {
        id: 1,
        name: name.to_string(),
        group,
    };
    let second_exclusion_list = vec![entry("partner", group(&["198.51.100.1"], &[], &[]))];
    let second_watchlist = vec![entry("botnet", group(&[], &["172.16.0.0/12"], &[]))];
    let third_exclusion_list = vec![entry("partner", group(&["203.0.113.7"], &[], &[]))];
    let third_watchlist = vec![entry("botnet", group(&[], &["192.168.0.0/16"], &[]))];
    for (customer_id, exclusion_list, watchlist) in [
        (SECOND, &second_exclusion_list, &second_watchlist),
        (THIRD, &third_exclusion_list, &third_watchlist),
    ] {
        schema
            .store()
            .network_lists_map()
            .replace(customer_id, 1, exclusion_list.clone(), watchlist.clone())
            .unwrap();
    }
    let profile = |customer_id| review_database::NodeProfile {
        customer_id,
        description: "desc".to_string(),
        hostname: "host-a".to_string(),
    };
    let node = review_database::Node {
        host_address: None,
        id: u32::MAX,
        name: "node-a".to_string(),
        name_draft: Some("node-a".to_string()),
        profile: Some(profile(FIRST)),
        profile_draft: Some(profile(SECOND)),
        agents: vec![make_agent(
            "001.hog",
            review_database::AgentKind::SemiSupervised,
            Some("test = 'toml'"),
        )],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    schema.store().node_map().put(&node).expect("insert node");

    let replace_first = format!(
        r#"mutation {{ replaceNetworkLists(customerId: "{FIRST}", revision: "1",
            exclusionList: [{{ id: "1", name: "office", networkGroup: {{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }} }}],
            watchlist: [{{ id: "1", name: "scanner", networkGroup: {{ hosts: ["192.0.2.1"], networks: [], ranges: [] }} }}]) }}"#
    );
    let agents = r#"agents: [{
        key: "001.hog",
        kind: SEMI_SUPERVISED,
        status: ENABLED,
        config: "test = 'toml'",
        draft: "test = 'toml'"
    }],
    externalServices: []"#;
    let apply = |from: u32, to: u32| {
        format!(
            r#"mutation {{
                applyNodeDraft(
                    id: "0"
                    node: {{
                        name: "node-a",
                        nameDraft: "node-a",
                        profile: {{ customerId: "{from}", description: "desc", hostname: "host-a" }},
                        profileDraft: {{ customerId: "{to}", description: "desc", hostname: "host-a" }},
                        {agents}
                    }}
                ) {{ profile {{ customerId }} }}
            }}"#
        )
    };
    let draft_third = format!(
        r#"mutation {{
            updateNodeDraft(
                id: "0"
                old: {{
                    name: "node-a",
                    nameDraft: "node-a",
                    profile: {{ customerId: "{SECOND}", description: "desc", hostname: "host-a" }},
                    profileDraft: {{ customerId: "{SECOND}", description: "desc", hostname: "host-a" }},
                    {agents}
                }},
                new: {{
                    nameDraft: "node-a",
                    profileDraft: {{ customerId: "{THIRD}", description: "desc", hostname: "host-a" }},
                    agents: [{{ key: "001.hog", kind: SEMI_SUPERVISED, status: ENABLED, draft: "test = 'toml'" }}],
                    externalServices: []
                }}
            )
        }}"#
    );
    let target = vec!["001.hog.host-a".to_string()];
    let first_exclusion_list = vec![entry("office", group(&[], &["10.0.0.0/8"], &[]))];
    let first_watchlist = vec![entry("scanner", group(&["192.0.2.1"], &[], &[]))];
    let to_second = apply(FIRST, SECOND);
    let to_third = apply(SECOND, THIRD);
    let moves_done = AtomicUsize::new(0);

    let (replace_res, (second_res, third_res), ()) = tokio::join!(
        // Captures the node as the first customer's and pauses in its
        // exclusion list push.
        schema.execute_as_system_admin(&replace_first),
        async {
            pause.entered.notified().await;
            tokio::join!(
                async {
                    let res = schema.execute_as_system_admin(&to_second).await;
                    moves_done.fetch_add(1, Ordering::SeqCst);
                    res
                },
                async {
                    // Moves the node on to the third customer once the
                    // move to the second is stored and waits for the lock.
                    while schema.network_lists_lock_users() < 2
                        && moves_done.load(Ordering::SeqCst) == 0
                    {
                        tokio::task::yield_now().await;
                    }
                    let res = schema.execute_as_system_admin(&draft_third).await;
                    assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
                    let res = schema.execute_as_system_admin(&to_third).await;
                    moves_done.fetch_add(1, Ordering::SeqCst);
                    res
                },
            )
        },
        async {
            // Waits until both moves wait for the lock, or one of them has
            // finished without waiting for it.
            while schema.network_lists_lock_users() < 3 && moves_done.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                pushes.exclusion_list(),
                vec![vec![(target.clone(), first_exclusion_list.clone())]]
            );
            assert_eq!(pushes.watchlist(), Vec::<ItemsPush>::new());
            pause.release.notify_one();
        },
    );

    for res in [replace_res, second_res, third_res] {
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
    }
    // The first customer's lists arrive before the third customer's, and
    // the superseded move to the second customer sends none.
    assert_eq!(
        pushes.exclusion_list(),
        vec![
            vec![(target.clone(), first_exclusion_list)],
            vec![(target.clone(), third_exclusion_list)],
        ]
    );
    assert_eq!(
        pushes.watchlist(),
        vec![
            vec![(target.clone(), first_watchlist)],
            vec![(target, third_watchlist)],
        ]
    );
    let (stored, _, _) = schema.store().node_map().get_by_id(0).unwrap().unwrap();
    assert_eq!(stored.profile.map(|p| p.customer_id), Some(THIRD));
    assert_eq!(schema.network_lists_lock_users(), 0);
}

#[tokio::test]
async fn test_apply_node_draft_no_op_short_circuit() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "noop-node",
        7,
        "noop-host",
        vec![make_agent(
            "unsupervised",
            review_database::AgentKind::Unsupervised,
            Some("test = 'toml'"),
        )],
    );
    let (existing, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
    let creation_time = existing.creation_time;

    // Apply with input that exactly matches the current state — should short-circuit.
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyNodeDraft(
                    id: "0"
                    node: {
                        name: "noop-node",
                        nameDraft: "noop-node",
                        profile: {
                            customerId: "7",
                            description: "Node for customer 7",
                            hostname: "noop-host"
                        },
                        profileDraft: {
                            customerId: "7",
                            description: "Node for customer 7",
                            hostname: "noop-host"
                        },
                        agents: [{
                            key: "unsupervised",
                            kind: UNSUPERVISED,
                            status: ENABLED,
                            config: "detectors = []",
                            draft: "detectors = []"
                        }],
                        externalServices: []
                    }
                ) {
                    id
                    name
                    profile { hostname customerId }
                    agents { key config draft }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyNodeDraft": {
                "id": "0",
                "name": "noop-node",
                "profile": { "hostname": "noop-host", "customerId": "7" },
                "agents": [{
                    "key": "unsupervised",
                    "config": "test = 'toml'",
                    "draft": "test = 'toml'",
                }],
            }
        })
    );

    // creation_time remains unchanged, demonstrating that the no-op path returned the DB Node
    // (a reconstruction from `NodeInput` would not preserve `creation_time`).
    let (after, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
    assert_eq!(after.creation_time, creation_time);
}

#[tokio::test]
async fn test_apply_agent_config_null_keys_mixed_states() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![
            test_agent_lookup_key("unsupervised", "mixed"),
            test_agent_lookup_key("sensor", "mixed"),
            test_agent_lookup_key("hog", "mixed"),
        ],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "mixed-node",
        0,
        "mixed",
        vec![
            make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            ),
            make_agent("sensor", review_database::AgentKind::Sensor, Some("")),
            make_agent("hog", review_database::AgentKind::SemiSupervised, None),
        ],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey succeeded error }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [
                    { "agentKey": "unsupervised", "succeeded": true, "error": null }
                ],
                "skipped": [
                    { "agentKey": "sensor", "reason": "DIRECT_SETUP" },
                    { "agentKey": "hog", "reason": "NOT_CONFIGURED" }
                ]
            }
        })
    );
}

#[tokio::test]
async fn test_apply_agent_config_explicit_subset() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![
            test_agent_lookup_key("unsupervised", "subset"),
            test_agent_lookup_key("sensor", "subset"),
        ],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "subset-node",
        0,
        "subset",
        vec![
            make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            ),
            make_agent(
                "sensor",
                review_database::AgentKind::Sensor,
                Some("test = 'toml'"),
            ),
        ],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["sensor"]) {
                    attempts { agentKey succeeded }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [{ "agentKey": "sensor", "succeeded": true }],
                "skipped": []
            }
        })
    );
}

#[tokio::test]
async fn test_apply_agent_config_empty_array() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![test_agent_lookup_key("unsupervised", "empty")],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "empty-node",
        0,
        "empty",
        vec![make_agent(
            "unsupervised",
            review_database::AgentKind::Unsupervised,
            Some("test = 'toml'"),
        )],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: []) {
                    attempts { agentKey succeeded }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [],
                "skipped": []
            }
        })
    );
}

#[tokio::test]
async fn test_apply_agent_config_duplicate_keys() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![test_agent_lookup_key("unsupervised", "dup")],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "dup-node",
        0,
        "dup",
        vec![make_agent(
            "unsupervised",
            review_database::AgentKind::Unsupervised,
            Some("test = 'toml'"),
        )],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["unsupervised", "unsupervised"]) {
                    attempts { agentKey }
                    skipped { agentKey }
                }
            }"#,
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert!(
        res.errors[0].message.contains("Duplicate agent key"),
        "unexpected error: {}",
        res.errors[0].message
    );
}

#[tokio::test]
async fn test_apply_agent_config_unknown_key_rejected() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![test_agent_lookup_key("unsupervised", "unk")],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "unk-node",
        0,
        "unk",
        vec![make_agent(
            "unsupervised",
            review_database::AgentKind::Unsupervised,
            Some("test = 'toml'"),
        )],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["nope"]) {
                    attempts { agentKey }
                    skipped { agentKey }
                }
            }"#,
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert!(
        res.errors[0].message.contains("does not belong to node"),
        "unexpected error: {}",
        res.errors[0].message
    );
}

#[tokio::test]
async fn test_apply_agent_config_ordering() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![
            test_agent_lookup_key("unsupervised", "order"),
            test_agent_lookup_key("sensor", "order"),
            test_agent_lookup_key("hog", "order"),
        ],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    // DB order is unsupervised, sensor, hog.
    let id = put_node_with_agents(
        &store,
        "order-node",
        0,
        "order",
        vec![
            make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            ),
            make_agent("sensor", review_database::AgentKind::Sensor, Some("")),
            make_agent(
                "hog",
                review_database::AgentKind::SemiSupervised,
                Some("test = 'toml'"),
            ),
        ],
    );
    assert_eq!(id, 0);

    // With agentKeys absent, ordering follows DB agent order — across `attempts` and `skipped`
    // the agent set is covered exactly once. `attempts` in DB-order: unsupervised, hog;
    // `skipped` in DB-order: sensor.
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [
                    { "agentKey": "unsupervised" },
                    { "agentKey": "hog" }
                ],
                "skipped": [
                    { "agentKey": "sensor", "reason": "DIRECT_SETUP" }
                ]
            }
        })
    );

    // With agentKeys provided, ordering follows the supplied order.
    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["hog", "sensor", "unsupervised"]) {
                    attempts { agentKey }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [
                    { "agentKey": "hog" },
                    { "agentKey": "unsupervised" }
                ],
                "skipped": [
                    { "agentKey": "sensor", "reason": "DIRECT_SETUP" }
                ]
            }
        })
    );
}

#[tokio::test]
async fn test_apply_agent_config_missing_hostname_errors() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let node = review_database::Node {
        host_address: None,
        id: u32::MAX,
        name: "no-host".to_string(),
        name_draft: Some("no-host".to_string()),
        profile: None,
        profile_draft: Some(review_database::NodeProfile {
            customer_id: 0,
            description: String::new(),
            hostname: "x".to_string(),
        }),
        agents: vec![make_agent(
            "unsupervised",
            review_database::AgentKind::Unsupervised,
            Some("test = 'toml'"),
        )],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    let id = store.node_map().put(&node).expect("insert node");
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey }
                    skipped { agentKey }
                }
            }"#,
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert!(
        res.errors[0].message.contains("hostname"),
        "unexpected error: {}",
        res.errors[0].message
    );
}

#[tokio::test]
async fn test_apply_agent_config_mixed_outcomes() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        // Only the unsupervised lookup key succeeds; the sensor lookup key will fail.
        available_agents: vec![test_agent_lookup_key("unsupervised", "mixfail")],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "mixfail-node",
        0,
        "mixfail",
        vec![
            make_agent(
                "unsupervised",
                review_database::AgentKind::Unsupervised,
                Some("test = 'toml'"),
            ),
            make_agent(
                "sensor",
                review_database::AgentKind::Sensor,
                Some("test = 'toml'"),
            ),
        ],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey succeeded }
                    skipped { agentKey }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    let data = res.data.into_json().unwrap();
    let attempts = data["applyAgentConfig"]["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0]["agentKey"], "unsupervised");
    assert_eq!(attempts[0]["succeeded"], true);
    assert_eq!(attempts[1]["agentKey"], "sensor");
    assert_eq!(attempts[1]["succeeded"], false);
}

#[tokio::test]
async fn test_apply_agent_config_multi_instance_lookup_keys() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![
            test_agent_lookup_key("001.hog", "multi-instance"),
            test_agent_lookup_key("002.hog", "multi-instance"),
        ],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let store = schema.store();
    let id = put_node_with_agents(
        &store,
        "multi-instance-node",
        0,
        "multi-instance",
        vec![
            make_agent(
                "001.hog",
                review_database::AgentKind::SemiSupervised,
                Some("test = 'toml'"),
            ),
            make_agent(
                "002.hog",
                review_database::AgentKind::SemiSupervised,
                Some("test = 'toml'"),
            ),
        ],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey succeeded error }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );

    let data = res.data.into_json().unwrap();
    let attempts = data["applyAgentConfig"]["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0]["agentKey"], "001.hog");
    assert_eq!(attempts[0]["succeeded"], true);
    assert_eq!(attempts[1]["agentKey"], "002.hog");
    assert_eq!(attempts[1]["succeeded"], true);
    assert!(attempts[1]["error"].is_null());
    assert_eq!(
        data["applyAgentConfig"]["skipped"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test]
async fn apply_node_draft_customer_scoping_forbidden() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let id = put_node_with_agents(&schema.store(), "scoped-node", 2, "host-customer-2", vec![]);
    assert_eq!(id, 0);

    let res = schema
        .execute_as_scoped_user(
            r#"mutation {
                applyNodeDraft(
                    id: "0"
                    node: {
                        name: "scoped-node",
                        nameDraft: "scoped-node",
                        profile: {
                            customerId: "2",
                            description: "Node for customer 2",
                            hostname: "host-customer-2"
                        },
                        profileDraft: {
                            customerId: "2",
                            description: "Node for customer 2",
                            hostname: "host-customer-2"
                        },
                        agents: [],
                        externalServices: []
                    }
                ) { id }
            }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

#[tokio::test]
async fn apply_agent_config_customer_scoping_forbidden() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let id = put_node_with_agents(&schema.store(), "scoped-node", 2, "host-customer-2", vec![]);
    assert_eq!(id, 0);

    let res = schema
        .execute_as_scoped_user(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey }
                    skipped { agentKey }
                }
            }"#,
            Role::SecurityAdministrator,
            Some(vec![1]),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
}

#[tokio::test]
async fn apply_node_draft_customer_scoping_admin_allowed() {
    let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
        online_apps_by_host_id: HashMap::new(),
        available_agents: vec![],
    });
    let schema = TestSchema::new_with_params(agent_manager, None).await;

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                insertNode(
                    name: "apply_target",
                    customerId: 2,
                    description: "Target node",
                    hostname: "host-customer-2",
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
                applyNodeDraft(
                    id: "0"
                    node: {
                        name: "apply_target",
                        nameDraft: "apply_target",
                        profile: null,
                        profileDraft: {
                            customerId: 2,
                            description: "Target node",
                            hostname: "host-customer-2",
                        },
                        agents: [],
                        externalServices: []
                    }
                ) { id }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
}

/// An `AgentManager` that records every `update_config` key, and fails the keys in `failing`
/// the way `REview` reports a Giganto apply failure. `capabilities` is the set the host
/// advertises, and `None` is a host whose set cannot be read.
struct RecordingAgentManager {
    calls: Arc<Mutex<Vec<String>>>,
    failing: Vec<String>,
    capabilities: Option<std::collections::BTreeSet<String>>,
}

impl RecordingAgentManager {
    fn boxed(failing: Vec<String>) -> (SharedAgentManager, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let manager = Self {
            calls: Arc::clone(&calls),
            failing,
            capabilities: None,
        };
        (Arc::new(manager), calls)
    }

    fn advertising(tags: &[&str]) -> (SharedAgentManager, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let manager = Self {
            calls: Arc::clone(&calls),
            failing: vec![],
            capabilities: Some(tags.iter().map(ToString::to_string).collect()),
        };
        (Arc::new(manager), calls)
    }
}

impl_test_agent_manager! { RecordingAgentManager {
    async fn online_apps_by_host_id(
        &self,
    ) -> Result<HashMap<String, Vec<(String, String)>>, anyhow::Error> {
        Ok(HashMap::new())
    }

    async fn capabilities(
        &self,
        hostname: &str,
    ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
        match &self.capabilities {
            Some(capabilities) => Ok(capabilities.clone()),
            None => anyhow::bail!("{hostname} is unreachable"),
        }
    }

    async fn get_resource_usage(
        &self,
        hostname: &str,
    ) -> Result<review_protocol::types::ResourceUsage, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn ping(&self, hostname: &str) -> Result<Duration, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn update_config(&self, agent_lookup_key: &str) -> Result<(), anyhow::Error> {
        self.calls
            .lock()
            .expect("no test thread panics while holding the lock")
            .push(agent_lookup_key.to_string());
        if self.failing.iter().any(|key| key == agent_lookup_key) {
            Err(anyhow::anyhow!("listener mismatch").context(format!(
                "cannot apply the stored configuration to {agent_lookup_key}"
            )))
        } else {
            Ok(())
        }
    }
} }

const GIGANTO_HOST: &str = "node1.example.com";

/// Stores the node of `apply_agent_config_includes_giganto_services`: agent `001.hog` with a
/// config, and Giganto services `001.giganto` (non-empty draft) and `002.giganto` (empty
/// draft).
fn put_giganto_node(store: &review_database::Store) -> u32 {
    put_node_with_services(
        store,
        "giganto-node",
        0,
        GIGANTO_HOST,
        vec![make_agent(
            "001.hog",
            review_database::AgentKind::SemiSupervised,
            Some("test = 'toml'"),
        )],
        vec![
            make_external_service(
                "001.giganto",
                review_database::ExternalServiceKind::DataStore,
                Some("retention = \"30d\""),
            ),
            make_external_service(
                "002.giganto",
                review_database::ExternalServiceKind::DataStore,
                Some(""),
            ),
        ],
    )
}

fn recorded(calls: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    calls
        .lock()
        .expect("no test thread panics while holding the lock")
        .clone()
}

/// Stores a node of a configured Sensor and of an agent with neither a config nor a draft,
/// which an apply that computed `disables` would remove.
fn put_switch_node(store: &review_database::Store) -> u32 {
    let mut sensor = make_agent(
        "001.piglet",
        review_database::AgentKind::Sensor,
        Some("a = 1"),
    );
    sensor.run_as_root_draft = Some(true);
    sensor.privilege_profile = Some("replay".to_string());
    put_node(
        store,
        "switch-node",
        Some(GIGANTO_HOST),
        vec![
            sensor,
            make_agent("hog", review_database::AgentKind::SemiSupervised, None),
        ],
        vec![],
    )
}

fn apply_mutation(mutation: &str, id: u32, node: &review_database::Node) -> String {
    let selection = if mutation == "applyNodeDraft" {
        " { id }"
    } else {
        ""
    };
    format!(
        "mutation {{ {mutation}(id: \"{id}\", node: {}){selection} }}",
        node_input(node)
    )
}

#[tokio::test]
async fn switch_only_apply_stores_the_switch_and_notifies_no_agent() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_switch_node(&schema.store());
    let before = stored_node(&schema.store(), id);

    let res = schema
        .execute_as_system_admin(&apply_mutation("applyNodeDraft", id, &before))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    let after = stored_node(&schema.store(), id);
    assert_eq!(after.agents.len(), 2, "applyNodeDraft removed an agent");
    let sensor = after.agents.first().unwrap();
    assert!(sensor.run_as_root);
    assert_eq!(sensor.run_as_root_draft, None);
    assert_eq!(sensor.privilege_profile.as_deref(), Some("replay"));
    assert_eq!(sensor.config, before.agents[0].config);
    assert!(recorded(&calls).is_empty(), "applyNodeDraft notified");
}

#[tokio::test]
async fn apply_node_refuses_a_switch_change_that_changes_the_profile() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_switch_node(&schema.store());
    let before = stored_node(&schema.store(), id);

    let res = schema
        .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
        .await;

    let message = only_error(&res);
    for expected in [
        "001.piglet",
        "replay",
        "root",
        "applyNodeDraft",
        "applyAgentConfig",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    assert_eq!(stored_node(&schema.store(), id), before);
    assert!(recorded(&calls).is_empty(), "applyNode notified an agent");
}

#[tokio::test]
async fn apply_with_a_stale_switch_is_refused_as_a_store_mismatch() {
    for mutation in ["applyNodeDraft", "applyNode"] {
        for (run_as_root, run_as_root_draft) in [(false, Some(true)), (true, Some(false))] {
            let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
            let schema = TestSchema::new_with_params(agent_manager, None).await;
            let id = put_node(
                &schema.store(),
                "switch-node",
                Some(GIGANTO_HOST),
                vec![make_agent(
                    "001.piglet",
                    review_database::AgentKind::Sensor,
                    Some("a = 1"),
                )],
                vec![],
            );
            let stored = stored_node(&schema.store(), id);

            let mut stale = stored.clone();
            stale.agents[0].run_as_root = run_as_root;
            stale.agents[0].run_as_root_draft = run_as_root_draft;
            let res = schema
                .execute_as_system_admin(&apply_mutation(mutation, id, &stale))
                .await;

            assert_eq!(
                res.errors[0].extensions.as_ref().unwrap().get("code"),
                Some(&async_graphql::Value::from("ENTRY_CHANGED"))
            );
            assert_eq!(stored_node(&schema.store(), id), stored, "{mutation}");
            assert!(recorded(&calls).is_empty(), "{mutation} notified an agent");
        }
    }
}

#[tokio::test]
async fn apply_with_a_stale_snapshot_that_changes_no_agent_is_not_refused() {
    let schema = TestSchema::new().await;
    let id = put_node(
        &schema.store(),
        "switch-node",
        Some(GIGANTO_HOST),
        vec![make_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            Some("a = 1"),
        )],
        vec![],
    );
    let stored = stored_node(&schema.store(), id);

    let mut stale = stored.clone();
    stale.agents[0].run_as_root = true;
    let res = schema
        .execute_as_system_admin(&apply_mutation("applyNodeDraft", id, &stale))
        .await;

    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(stored_node(&schema.store(), id), stored);
}

#[tokio::test]
async fn a_no_op_switch_draft_is_applied_and_cleared() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let mut sensor = make_agent(
        "001.piglet",
        review_database::AgentKind::Sensor,
        Some("a = 1"),
    );
    sensor.run_as_root_draft = Some(false);
    let id = put_node(
        &schema.store(),
        "switch-node",
        Some(GIGANTO_HOST),
        vec![sensor],
        vec![],
    );
    let before = stored_node(&schema.store(), id);

    let res = schema
        .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
        .await;

    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let after = stored_node(&schema.store(), id);
    assert!(!after.agents[0].run_as_root);
    assert_eq!(after.agents[0].run_as_root_draft, None);
    assert_eq!(recorded(&calls), Vec::<String>::new());
}

#[tokio::test]
async fn an_installed_sensor_never_configured_applies_a_switch_draft() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let mut sensor = installed_agent(
        "001.piglet",
        review_database::AgentKind::Sensor,
        None,
        Some(1),
    );
    sensor.draft = Some(String::new().try_into().expect("valid toml"));
    sensor.run_as_root_draft = Some(true);
    let id = put_node(
        &schema.store(),
        "switch-node",
        Some(GIGANTO_HOST),
        vec![sensor],
        vec![],
    );
    let before = stored_node(&schema.store(), id);

    let res = schema
        .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
        .await;

    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let after = stored_node(&schema.store(), id);
    assert!(after.agents[0].run_as_root);
    assert_eq!(after.agents[0].run_as_root_draft, None);
    assert_eq!(after.agents[0].instance, Some(1));
    assert_eq!(recorded(&calls), Vec::<String>::new());
}

#[tokio::test]
async fn a_switch_change_beside_a_config_change_notifies_only_the_changed_config() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let mut sensor = make_agent(
        "001.piglet",
        review_database::AgentKind::Sensor,
        Some("a = 1"),
    );
    sensor.draft = Some("a = 2".to_string().try_into().expect("valid toml"));
    sensor.run_as_root_draft = Some(true);
    let mut other = make_agent(
        "002.piglet",
        review_database::AgentKind::Sensor,
        Some("b = 1"),
    );
    other.run_as_root_draft = Some(true);
    let id = put_node(
        &schema.store(),
        "switch-node",
        Some(GIGANTO_HOST),
        vec![sensor, other],
        vec![],
    );
    let before = stored_node(&schema.store(), id);

    let res = schema
        .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
        .await;

    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let after = stored_node(&schema.store(), id);
    assert!(after.agents.iter().all(|agent| agent.run_as_root));
    assert_eq!(
        recorded(&calls),
        vec![test_agent_lookup_key("001.piglet", GIGANTO_HOST)]
    );
}

#[tokio::test]
async fn apply_agent_config_includes_giganto_services() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_giganto_node(&schema.store());
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: null) {
                    attempts { agentKey succeeded error }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(
        recorded(&calls),
        vec![
            test_agent_lookup_key("001.hog", GIGANTO_HOST),
            test_agent_lookup_key("001.giganto", GIGANTO_HOST),
            test_agent_lookup_key("002.giganto", GIGANTO_HOST),
        ]
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [
                    { "agentKey": "001.hog", "succeeded": true, "error": null },
                    { "agentKey": "001.giganto", "succeeded": true, "error": null },
                    { "agentKey": "002.giganto", "succeeded": true, "error": null }
                ],
                "skipped": []
            }
        })
    );
}

#[tokio::test]
async fn apply_agent_config_skips_giganto_without_draft() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_node_with_services(
        &schema.store(),
        "giganto-node",
        0,
        GIGANTO_HOST,
        vec![],
        vec![make_external_service(
            "001.giganto",
            review_database::ExternalServiceKind::DataStore,
            None,
        )],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey succeeded error }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(recorded(&calls).len(), 0);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [],
                "skipped": [
                    { "agentKey": "001.giganto", "reason": "NOT_CONFIGURED" }
                ]
            }
        })
    );
}

#[tokio::test]
async fn apply_agent_config_ignores_ti_container() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_node_with_services(
        &schema.store(),
        "ti-node",
        0,
        GIGANTO_HOST,
        vec![],
        vec![make_external_service(
            "tivan",
            review_database::ExternalServiceKind::TiContainer,
            Some("test = 'toml'"),
        )],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey succeeded error }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(recorded(&calls).len(), 0);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({ "applyAgentConfig": { "attempts": [], "skipped": [] } })
    );

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["tivan"]) {
                    attempts { agentKey }
                    skipped { agentKey }
                }
            }"#,
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(
        res.errors[0].message,
        "Agent key tivan does not belong to node 0"
    );
    assert_eq!(recorded(&calls).len(), 0);
}

#[tokio::test]
async fn apply_agent_config_explicit_giganto_key() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_giganto_node(&schema.store());
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["002.giganto"]) {
                    attempts { agentKey succeeded error }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(
        recorded(&calls),
        vec![test_agent_lookup_key("002.giganto", GIGANTO_HOST)]
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [
                    { "agentKey": "002.giganto", "succeeded": true, "error": null }
                ],
                "skipped": []
            }
        })
    );
}

#[tokio::test]
async fn apply_agent_config_explicit_keys_keep_caller_order_across_kinds() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_giganto_node(&schema.store());
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["002.giganto", "001.hog"]) {
                    attempts { agentKey }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(
        recorded(&calls),
        vec![
            test_agent_lookup_key("002.giganto", GIGANTO_HOST),
            test_agent_lookup_key("001.hog", GIGANTO_HOST),
        ]
    );

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["001.giganto", "001.giganto"]) {
                    attempts { agentKey }
                }
            }"#,
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Duplicate agent key: 001.giganto");
    assert_eq!(recorded(&calls).len(), 2);
}

#[tokio::test]
async fn apply_agent_config_reports_the_giganto_cause_chain() {
    let failing_key = test_agent_lookup_key("001.giganto", GIGANTO_HOST);
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![failing_key.clone()]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_giganto_node(&schema.store());
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0") {
                    attempts { agentKey succeeded error }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(recorded(&calls).len(), 3);
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [
                    { "agentKey": "001.hog", "succeeded": true, "error": null },
                    {
                        "agentKey": "001.giganto",
                        "succeeded": false,
                        "error": format!(
                            "cannot apply the stored configuration to {failing_key}: \
                             listener mismatch"
                        ),
                    },
                    { "agentKey": "002.giganto", "succeeded": true, "error": null }
                ],
                "skipped": []
            }
        })
    );
}

#[tokio::test]
async fn apply_agent_config_lookup_key_per_build() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_giganto_node(&schema.store());
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["001.giganto"]) {
                    attempts { agentKey succeeded }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(recorded(&calls), vec!["001.giganto.node1.example.com"]);
}

#[tokio::test]
async fn apply_agent_config_explicit_key_resolves_to_the_first_entry() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_node_with_services(
        &schema.store(),
        "shared-key-node",
        0,
        GIGANTO_HOST,
        vec![make_agent(
            "shared",
            review_database::AgentKind::SemiSupervised,
            Some("test = 'toml'"),
        )],
        vec![make_external_service(
            "shared",
            review_database::ExternalServiceKind::DataStore,
            None,
        )],
    );
    assert_eq!(id, 0);

    let res = schema
        .execute_as_system_admin(
            r#"mutation {
                applyAgentConfig(nodeId: "0", agentKeys: ["shared"]) {
                    attempts { agentKey succeeded error }
                    skipped { agentKey reason }
                }
            }"#,
        )
        .await;
    assert!(
        res.errors.is_empty(),
        "Expected no errors: {:?}",
        res.errors
    );
    assert_eq!(
        recorded(&calls),
        vec![test_agent_lookup_key("shared", GIGANTO_HOST)]
    );
    assert_json_eq!(
        res.data.into_json().unwrap(),
        json!({
            "applyAgentConfig": {
                "attempts": [
                    { "agentKey": "shared", "succeeded": true, "error": null }
                ],
                "skipped": []
            }
        })
    );
}

const INSTALLED_HOST: &str = "host1.example.com";

/// Stores a node holding numbered agent `001.piglet` and numbered Giganto
/// service `002.giganto`, next to unnumbered agent `hog` and unnumbered
/// Giganto service `giganto`.
fn put_installed_node(store: &review_database::Store, hostname: Option<&str>) -> u32 {
    put_node(
        store,
        "installed",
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

fn toml(value: &str) -> review_database::AgentConfig {
    value.to_string().try_into().expect("valid toml")
}

fn profile(hostname: &str) -> review_database::NodeProfile {
    review_database::NodeProfile {
        customer_id: 0,
        description: "description".to_string(),
        hostname: hostname.to_string(),
    }
}

async fn apply(
    schema: &TestSchema,
    mutation: &str,
    id: u32,
    node: &review_database::Node,
) -> async_graphql::Response {
    let selection = if mutation == "applyNodeDraft" {
        " { id }"
    } else {
        ""
    };
    schema
        .execute_as_system_admin(&format!(
            "mutation {{ {mutation}(id: \"{id}\", node: {}){selection} }}",
            node_input(node)
        ))
        .await
}

fn only_error(res: &async_graphql::Response) -> &str {
    assert_eq!(res.errors.len(), 1, "expected one error: {:?}", res.errors);
    &res.errors[0].message
}

/// Edits the stored node's drafts through `updateNodeDraft`, as the node
/// dialog does before an apply, and returns the node it stored.
async fn stage(
    schema: &TestSchema,
    id: u32,
    edit: impl FnOnce(&mut review_database::Node),
) -> review_database::Node {
    let stored = stored_node(&schema.store(), id);
    let mut draft = stored.clone();
    edit(&mut draft);
    let res = schema
        .execute_as_system_admin(&format!(
            "mutation {{ updateNodeDraft(id: \"{id}\", old: {}, new: {}) }}",
            node_input(&stored),
            node_draft_input(&draft, true, true)
        ))
        .await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    stored_node(&schema.store(), id)
}

#[tokio::test]
async fn apply_node_draft_refuses_dropping_a_numbered_agent() {
    let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));

    let node = stage(&schema, id, |n| {
        n.agents[0].draft = None;
        n.agents[1].draft = Some(toml("b = 2"));
    })
    .await;
    let res = apply(&schema, "applyNodeDraft", id, &node).await;
    let err = only_error(&res);
    assert!(
        err.contains("delete installed instance rows 001.piglet"),
        "{err}"
    );
    assert!(err.contains("removeService"), "{err}");
    let after = stored_node(&schema.store(), id);
    assert_eq!(after, node);
    assert_eq!(after.agents[0].instance, Some(1));
}

#[tokio::test]
async fn apply_node_draft_refuses_dropping_a_numbered_external_service() {
    let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));

    let node = stage(&schema, id, |n| {
        n.external_services[0].draft = None;
    })
    .await;
    let res = apply(&schema, "applyNodeDraft", id, &node).await;
    let err = only_error(&res);
    assert!(
        err.contains("delete installed instance rows 002.giganto"),
        "{err}"
    );
    let after = stored_node(&schema.store(), id);
    assert_eq!(after, node);
    assert_eq!(after.external_services[0].instance, Some(2));
}

#[tokio::test]
async fn apply_node_refuses_dropping_a_numbered_agent_and_notifies_nothing() {
    let (agent_manager, calls) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));

    let node = stage(&schema, id, |n| {
        n.agents[0].draft = None;
        n.agents[1].draft = Some(toml("b = 2"));
    })
    .await;
    let res = apply(&schema, "applyNode", id, &node).await;
    let err = only_error(&res);
    assert!(
        err.contains("delete installed instance rows 001.piglet"),
        "{err}"
    );
    assert!(recorded(&calls).is_empty(), "{:?}", recorded(&calls));
    assert_eq!(stored_node(&schema.store(), id), node);

    // With the numbered agent's draft restored the same apply goes
    // through and notifies the agent whose draft changed.
    let node = stage(&schema, id, |n| {
        n.agents[0].draft = Some(toml("a = 1"));
    })
    .await;
    let res = apply(&schema, "applyNode", id, &node).await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_eq!(
        recorded(&calls),
        vec![test_agent_lookup_key("hog", INSTALLED_HOST)]
    );
}

#[tokio::test]
async fn apply_node_draft_refuses_changing_a_numbered_nodes_hostname() {
    let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));

    for profile_draft in [Some(profile("host2.example.com")), None] {
        let node = stage(&schema, id, |n| n.profile_draft = profile_draft).await;
        let res = apply(&schema, "applyNodeDraft", id, &node).await;
        let err = only_error(&res);
        assert!(
            err.contains(
                "change the active hostname of the node, which holds installed instance \
                 rows 001.piglet, 002.giganto"
            ),
            "{err}"
        );
        assert!(err.contains("removeService"), "{err}");
        assert_eq!(stored_node(&schema.store(), id), node);
    }

    // Other profile fields stay editable.
    let mut described = profile(INSTALLED_HOST);
    described.description = "moved rack".to_string();
    let node = stage(&schema, id, |n| n.profile_draft = Some(described.clone())).await;
    let res = apply(&schema, "applyNodeDraft", id, &node).await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    assert_eq!(stored_node(&schema.store(), id).profile, Some(described));
}

#[tokio::test]
async fn apply_node_draft_on_numbered_node_without_hostname_reports_inconsistent_state() {
    let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_installed_node(&schema.store(), None);
    let stored = stored_node(&schema.store(), id);

    let set_hostname = |n: &mut review_database::Node| {
        n.profile_draft = Some(profile(INSTALLED_HOST));
    };
    let drop_service = |n: &mut review_database::Node| {
        n.profile_draft = None;
        n.external_services[0].draft = None;
    };
    let edits: [&dyn Fn(&mut review_database::Node); 2] = [&set_hostname, &drop_service];
    for edit in edits {
        let node = stage(&schema, id, edit).await;
        let res = apply(&schema, "applyNodeDraft", id, &node).await;
        let err = only_error(&res);
        assert!(
            err.contains("001.piglet (instance 1), 002.giganto (instance 2)"),
            "{err}"
        );
        assert!(err.contains("has no active hostname"), "{err}");
        assert!(err.contains("operator must investigate"), "{err}");
        assert!(!err.contains("removeService"), "{err}");
        let after = stored_node(&schema.store(), id);
        assert_eq!(after, node);
        assert_eq!(after.profile, stored.profile);
    }
}

#[tokio::test]
async fn apply_node_draft_rehosts_and_drops_unnumbered_rows() {
    let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_node(
        &schema.store(),
        "plain",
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
        vec![installed_service(
            "giganto",
            review_database::ExternalServiceKind::DataStore,
            Some("c = 1"),
            None,
        )],
    );

    let node = stage(&schema, id, |n| {
        n.profile_draft = Some(profile("host2.example.com"));
        n.agents[0].draft = None;
        n.agents[1].draft = Some(toml("a = 2"));
        n.external_services[0].draft = None;
    })
    .await;
    let res = apply(&schema, "applyNodeDraft", id, &node).await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);

    let after = stored_node(&schema.store(), id);
    assert_eq!(after.profile, Some(profile("host2.example.com")));
    assert_eq!(
        after
            .agents
            .iter()
            .map(|a| a.key.as_str())
            .collect::<Vec<_>>(),
        vec!["piglet"]
    );
    assert_eq!(after.external_services.len(), 0);
}

#[tokio::test]
async fn apply_node_draft_keeps_numbered_rows_while_dropping_unnumbered_ones() {
    let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_installed_node(&schema.store(), Some(INSTALLED_HOST));
    let stored = stored_node(&schema.store(), id);

    let node = stage(&schema, id, |n| {
        n.agents[0].draft = Some(toml("a = 2"));
        n.agents[1].draft = None;
        n.external_services[1].draft = None;
    })
    .await;
    let res = apply(&schema, "applyNodeDraft", id, &node).await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);

    let after = stored_node(&schema.store(), id);
    assert_eq!(after.agents.len(), 1);
    let agent = &after.agents[0];
    assert_eq!(agent.key, "001.piglet");
    assert_eq!(agent.config.as_ref().map(AsRef::as_ref), Some("a = 2"));
    assert_eq!(agent.instance, stored.agents[0].instance);
    assert_eq!(agent.installed_version, stored.agents[0].installed_version);
    assert_eq!(agent.installed_commit, stored.agents[0].installed_commit);
    assert_eq!(agent.lifecycle, stored.agents[0].lifecycle);
    assert_eq!(
        after
            .external_services
            .iter()
            .map(|s| (s.key.as_str(), s.instance))
            .collect::<Vec<_>>(),
        vec![("002.giganto", Some(2))]
    );
}

#[tokio::test]
async fn apply_node_draft_keeps_a_numbered_agent_without_draft_when_no_agent_changed() {
    let (agent_manager, _) = RecordingAgentManager::boxed(vec![]);
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    let id = put_node(
        &schema.store(),
        "unconfigured",
        Some(INSTALLED_HOST),
        vec![installed_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            None,
            Some(1),
        )],
        vec![],
    );
    let stored = stored_node(&schema.store(), id);

    let node = stage(&schema, id, |n| {
        n.name_draft = Some("renamed".to_string());
    })
    .await;
    let res = apply(&schema, "applyNodeDraft", id, &node).await;
    assert!(res.errors.is_empty(), "unexpected errors: {:?}", res.errors);
    let after = stored_node(&schema.store(), id);
    assert_eq!(after.name, "renamed");
    assert_eq!(after.agents, stored.agents);
}

/// Tests of how `applyAgentConfig` and `applyNode` treat a Sensor's privilege profile.
mod privilege_profile {
    use std::collections::VecDeque;

    use review_database::{BuildSelector, ListenerBinding};
    use review_protocol::types::{
        capability::ROLLBACK_SUPERVISOR,
        node::{BootstrapMaterial, DeliveryMode, FailurePolicy, PackageState},
    };

    use super::*;
    use crate::{
        backend::{
            BindAddrInput, BuildId, ConfigTemplateCatalog, DeployError, DeployOutcome, OperationId,
            PackageDeployer, ServableBuild,
        },
        graphql::customer_deletion_guard::test_support::put_running_job,
    };

    const HOST: &str = "sensor.example.com";
    const PCAP_CONFIG: &str = r#"dpdk_args = "--vdev=net_pcap0,rx_pcap=../input.pcap""#;
    const AF_PACKET_CONFIG: &str = r#"dpdk_args = "--vdev=net_af_packet0,iface=eth1""#;
    const UNCLASSIFIABLE_CONFIG: &str = r#"dpdk_args = "--vdev=net_null0""#;

    type Answer = Box<dyn FnOnce() -> Result<(DeployOutcome, OperationId), DeployError> + Send>;
    type ReapplyCall = (String, String, Option<u32>, String);

    fn operation_id() -> OperationId {
        OperationId::new("operation".to_string())
    }

    fn answering(outcome: DeployOutcome) -> Answer {
        Box::new(move || Ok((outcome, operation_id())))
    }

    fn failing(error: fn() -> DeployError) -> Answer {
        Box::new(move || Err(error()))
    }

    /// A deployer that records each `reapply` and answers it with the next scripted answer.
    struct ScriptedDeployer {
        calls: Arc<Mutex<Vec<ReapplyCall>>>,
        answers: Mutex<VecDeque<Answer>>,
    }

    fn unsupported() -> anyhow::Error {
        anyhow::anyhow!("this stub answers reapply only")
    }

    #[async_trait]
    impl PackageDeployer for ScriptedDeployer {
        async fn apply_managed_config(
            &self,
            _host: &str,
            _target: &str,
            _instance: u32,
            _secrets: Vec<review_protocol::types::node::ManagedSecret>,
            _secrets_only: bool,
            _request_key: &str,
        ) -> Result<crate::backend::ManagedConfigApplyOutcome, DeployError> {
            unimplemented!("managed config is not used by this stub")
        }

        async fn install(
            &self,
            _host: &str,
            _target: &str,
            _selector: BuildSelector,
            _on_failure: FailurePolicy,
            _bind_addrs: Option<Vec<BindAddrInput>>,
            _config_template: Option<String>,
            _request_key: &str,
            _run_as_root: bool,
            _secrets: Vec<review_protocol::types::node::ManagedSecret>,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            Err(DeployError::Other(unsupported()))
        }

        async fn update(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
            _selector: BuildSelector,
            _on_failure: FailurePolicy,
            _secrets: Vec<review_protocol::types::node::ManagedSecret>,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            Err(DeployError::Other(unsupported()))
        }

        async fn reapply(
            &self,
            host: &str,
            target: &str,
            instance: Option<u32>,
            profile: String,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            self.calls.lock().unwrap().push((
                host.to_string(),
                target.to_string(),
                instance,
                profile,
            ));
            let answer = self
                .answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("the test scripts every reapply it expects");
            answer()
        }

        async fn remove(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
        ) -> Result<OperationId, DeployError> {
            Err(DeployError::Other(unsupported()))
        }

        async fn recommend_bind_addrs(
            &self,
            _host: &str,
            _target: &str,
        ) -> Result<Vec<ListenerBinding>, DeployError> {
            Err(DeployError::Other(unsupported()))
        }

        async fn update_target(
            &self,
            _target: &str,
            _installed: Option<&BuildId>,
        ) -> Result<Option<BuildId>, anyhow::Error> {
            Err(unsupported())
        }

        async fn config_templates(
            &self,
            _target: &str,
        ) -> Result<ConfigTemplateCatalog, anyhow::Error> {
            Err(unsupported())
        }

        async fn servable_builds(
            &self,
            _target: &str,
        ) -> Result<Vec<ServableBuild>, anyhow::Error> {
            Err(unsupported())
        }

        async fn is_build_withdrawn(
            &self,
            _target: &str,
            _build: &BuildId,
        ) -> Result<bool, anyhow::Error> {
            Err(unsupported())
        }

        async fn package_status(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
        ) -> Result<PackageState, anyhow::Error> {
            Err(unsupported())
        }

        async fn read_version(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
        ) -> Result<Option<BuildId>, anyhow::Error> {
            Err(unsupported())
        }

        async fn register(
            &self,
            _service_name: &str,
            _host: &str,
            _instance: Option<u32>,
            _mode: DeliveryMode,
        ) -> Result<BootstrapMaterial, anyhow::Error> {
            Err(unsupported())
        }

        async fn deregister(
            &self,
            _service_name: &str,
            _host: &str,
            _instance: Option<u32>,
        ) -> Result<(), anyhow::Error> {
            Err(unsupported())
        }
    }

    struct Harness {
        schema: TestSchema,
        notified: Arc<Mutex<Vec<String>>>,
        reapplies: Arc<Mutex<Vec<ReapplyCall>>>,
    }

    impl Harness {
        /// A schema over a host that advertises the rollback supervisor.
        async fn new(answers: Vec<Answer>) -> Self {
            let (manager, notified) = RecordingAgentManager::advertising(&[ROLLBACK_SUPERVISOR]);
            Self::with_manager(manager, notified, answers).await
        }

        async fn with_manager(
            manager: SharedAgentManager,
            notified: Arc<Mutex<Vec<String>>>,
            answers: Vec<Answer>,
        ) -> Self {
            let reapplies = Arc::new(Mutex::new(Vec::new()));
            let deployer = ScriptedDeployer {
                calls: Arc::clone(&reapplies),
                answers: Mutex::new(answers.into()),
            };
            let schema = TestSchema::new_with_all(manager, Arc::new(deployer), None, None).await;
            Self {
                schema,
                notified,
                reapplies,
            }
        }

        fn put(&self, agents: Vec<review_database::Agent>) -> u32 {
            put_node(
                &self.schema.store(),
                "sensor-node",
                Some(HOST),
                agents,
                vec![],
            )
        }

        /// Runs `applyAgentConfig` and returns its output.
        async fn apply_agent_config(&self, id: u32) -> serde_json::Value {
            let res = self
                .schema
                .execute_as_system_admin(&format!(
                    r#"mutation {{
                        applyAgentConfig(nodeId: "{id}") {{
                            attempts {{ agentKey succeeded errorCode error }}
                            skipped {{ agentKey reason }}
                        }}
                    }}"#
                ))
                .await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            res.data.into_json().unwrap()["applyAgentConfig"].clone()
        }

        fn reapplies(&self) -> Vec<ReapplyCall> {
            self.reapplies.lock().unwrap().clone()
        }

        fn notified(&self) -> Vec<String> {
            recorded(&self.notified)
        }
    }

    fn sensor(
        key: &str,
        config: Option<&str>,
        profile: &str,
        instance: u32,
    ) -> review_database::Agent {
        let mut agent = installed_agent(
            key,
            review_database::AgentKind::Sensor,
            config,
            Some(instance),
        );
        agent.privilege_profile = Some(profile.to_string());
        agent
    }

    fn reapply_call(instance: u32, profile: &str) -> ReapplyCall {
        (
            HOST.to_string(),
            "piglet".to_string(),
            Some(instance),
            profile.to_string(),
        )
    }

    fn only_attempt(output: &serde_json::Value) -> &serde_json::Value {
        let attempts = output["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1, "{output}");
        &attempts[0]
    }

    fn assert_success(output: &serde_json::Value) {
        assert_json_eq!(
            only_attempt(output),
            json!({
                "agentKey": "001.piglet",
                "succeeded": true,
                "errorCode": null,
                "error": null,
            })
        );
    }

    #[tokio::test]
    async fn an_unchanged_profile_notifies_and_does_not_reapply() {
        let harness = Harness::new(vec![]).await;
        let id = harness.put(vec![sensor(
            "001.piglet",
            Some(AF_PACKET_CONFIG),
            "af-packet",
            1,
        )]);

        assert_success(&harness.apply_agent_config(id).await);

        assert_eq!(
            harness.notified(),
            vec![test_agent_lookup_key("001.piglet", HOST)]
        );
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
    }

    #[tokio::test]
    async fn a_changed_profile_reapplies_and_does_not_notify() {
        for outcome in [DeployOutcome::Applied, DeployOutcome::Accepted] {
            let harness = Harness::new(vec![answering(outcome)]).await;
            let id = harness.put(vec![sensor(
                "001.piglet",
                Some(AF_PACKET_CONFIG),
                "replay",
                7,
            )]);

            assert_success(&harness.apply_agent_config(id).await);

            assert_eq!(harness.reapplies(), vec![reapply_call(7, "af-packet")]);
            assert_eq!(harness.notified(), Vec::<String>::new());
        }
    }

    #[tokio::test]
    async fn a_switch_turned_on_reapplies_a_sensor_with_no_config_as_root() {
        let harness = Harness::new(vec![answering(DeployOutcome::Applied)]).await;
        let mut agent = sensor("001.piglet", None, "replay", 1);
        agent.run_as_root = true;
        let id = harness.put(vec![agent]);

        assert_success(&harness.apply_agent_config(id).await);

        assert_eq!(harness.reapplies(), vec![reapply_call(1, "root")]);
        assert_eq!(harness.notified(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_config_and_switch_change_together_reapply_once() {
        let harness = Harness::new(vec![answering(DeployOutcome::Applied)]).await;
        let mut agent = sensor("001.piglet", Some(AF_PACKET_CONFIG), "replay", 1);
        agent.run_as_root = true;
        let id = harness.put(vec![agent]);

        assert_success(&harness.apply_agent_config(id).await);

        assert_eq!(harness.reapplies(), vec![reapply_call(1, "root")]);
        assert_eq!(harness.notified(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn an_unchanged_profile_keeps_todays_skip_reasons() {
        let harness = Harness::new(vec![]).await;
        let id = harness.put(vec![
            sensor("001.piglet", None, "replay", 1),
            sensor("002.piglet", Some(""), "replay", 2),
        ]);

        let output = harness.apply_agent_config(id).await;

        assert_json_eq!(
            output,
            json!({
                "attempts": [],
                "skipped": [
                    { "agentKey": "001.piglet", "reason": "NOT_CONFIGURED" },
                    { "agentKey": "002.piglet", "reason": "DIRECT_SETUP" },
                ],
            })
        );
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        assert_eq!(harness.notified(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn direct_setup_is_profiled_like_any_other() {
        let harness = Harness::new(vec![answering(DeployOutcome::Applied)]).await;
        let id = harness.put(vec![sensor("001.piglet", Some(""), "dpdk", 1)]);

        assert_success(&harness.apply_agent_config(id).await);

        assert_eq!(harness.reapplies(), vec![reapply_call(1, "replay")]);
    }

    #[tokio::test]
    async fn an_unprofiled_sensor_and_other_kinds_are_only_notified() {
        let harness = Harness::new(vec![]).await;
        let mut other_kind = installed_agent(
            "001.hog",
            review_database::AgentKind::SemiSupervised,
            Some(AF_PACKET_CONFIG),
            Some(1),
        );
        other_kind.privilege_profile = Some("replay".to_string());
        let id = harness.put(vec![
            installed_agent(
                "001.piglet",
                review_database::AgentKind::Sensor,
                Some(UNCLASSIFIABLE_CONFIG),
                Some(1),
            ),
            other_kind,
        ]);

        let output = harness.apply_agent_config(id).await;

        assert_eq!(output["attempts"].as_array().unwrap().len(), 2, "{output}");
        assert_eq!(
            harness.notified(),
            vec![
                test_agent_lookup_key("001.piglet", HOST),
                test_agent_lookup_key("001.hog", HOST),
            ]
        );
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
    }

    #[tokio::test]
    async fn a_classification_error_is_terminal_and_makes_no_call() {
        let harness = Harness::new(vec![]).await;
        let id = harness.put(vec![sensor(
            "001.piglet",
            Some(UNCLASSIFIABLE_CONFIG),
            "replay",
            1,
        )]);

        let output = harness.apply_agent_config(id).await;

        assert_json_eq!(
            only_attempt(&output),
            json!({
                "agentKey": "001.piglet",
                "succeeded": false,
                "errorCode": "PROFILE_CLASSIFICATION",
                "error": "Cannot derive the privilege profile of Sensor 001.piglet: \
                          dpdk_args names an unsupported virtual device --vdev=net_null0. \
                          Fix its input settings and apply again.",
            })
        );
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
        assert_eq!(harness.notified(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_row_with_no_instance_is_refused_naming_the_key() {
        let harness = Harness::new(vec![]).await;
        let mut agent = sensor("001.piglet", Some(AF_PACKET_CONFIG), "replay", 1);
        agent.instance = None;
        let id = harness.put(vec![agent]);

        let output = harness.apply_agent_config(id).await;

        let attempt = only_attempt(&output);
        assert_eq!(attempt["succeeded"], false);
        assert_eq!(attempt["errorCode"], "PROFILE_REFUSED");
        assert!(attempt["error"].as_str().unwrap().contains("001.piglet"));
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
    }

    #[tokio::test]
    async fn an_unfinished_customer_deletion_refuses_the_reapply() {
        let harness = Harness::new(vec![]).await;
        let id = harness.put(vec![sensor(
            "001.piglet",
            Some(AF_PACKET_CONFIG),
            "replay",
            1,
        )]);
        put_running_job(&harness.schema.store(), 0, &[HOST]);

        let output = harness.apply_agent_config(id).await;

        let attempt = only_attempt(&output);
        assert_eq!(attempt["succeeded"], false);
        assert_eq!(attempt["errorCode"], "PROFILE_REFUSED");
        assert!(
            attempt["error"]
                .as_str()
                .unwrap()
                .contains("is being deleted"),
            "{attempt}"
        );
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
    }

    #[test]
    fn a_host_check_that_failed_otherwise_stays_retryable() {
        let attempt = super::super::host_check_failure(
            "001.piglet",
            async_graphql::Error::new("cannot read"),
        );
        assert!(!attempt.succeeded);
        assert!(attempt.error_code.is_none());
        assert_eq!(attempt.error.as_deref(), Some("cannot read"));
    }

    #[tokio::test]
    async fn a_host_without_the_rollback_supervisor_refuses_the_reapply() {
        let (manager, notified) = RecordingAgentManager::advertising(&[]);
        let harness = Harness::with_manager(manager, notified, vec![]).await;
        let id = harness.put(vec![sensor(
            "001.piglet",
            Some(AF_PACKET_CONFIG),
            "replay",
            1,
        )]);

        let output = harness.apply_agent_config(id).await;

        let attempt = only_attempt(&output);
        assert_eq!(attempt["succeeded"], false);
        assert_eq!(attempt["errorCode"], "PROFILE_REFUSED");
        assert!(
            attempt["error"]
                .as_str()
                .unwrap()
                .contains("rollback supervisor"),
            "{attempt}"
        );
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
    }

    #[tokio::test]
    async fn capabilities_that_cannot_be_read_stay_retryable() {
        let (manager, notified) = RecordingAgentManager::boxed(vec![]);
        let harness = Harness::with_manager(manager, notified, vec![]).await;
        let id = harness.put(vec![sensor(
            "001.piglet",
            Some(AF_PACKET_CONFIG),
            "replay",
            1,
        )]);

        let output = harness.apply_agent_config(id).await;

        assert_json_eq!(
            only_attempt(&output),
            json!({
                "agentKey": "001.piglet",
                "succeeded": false,
                "errorCode": null,
                "error": format!("{HOST} is unreachable"),
            })
        );
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
    }

    /// Asserts how one error `reapply` returns is reported.
    async fn assert_reapply_error(
        error: fn() -> DeployError,
        error_code: Option<&str>,
        message: &str,
    ) {
        let harness = Harness::new(vec![failing(error)]).await;
        let id = harness.put(vec![sensor(
            "001.piglet",
            Some(AF_PACKET_CONFIG),
            "replay",
            1,
        )]);

        let output = harness.apply_agent_config(id).await;

        assert_json_eq!(
            only_attempt(&output),
            json!({
                "agentKey": "001.piglet",
                "succeeded": false,
                "errorCode": error_code,
                "error": message,
            })
        );
        assert_eq!(harness.reapplies().len(), 1);
        assert_eq!(harness.notified(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn terminal_reapply_errors_carry_their_code() {
        assert_reapply_error(
            || DeployError::BuildNotServable {
                target: "piglet".to_string(),
            },
            Some("PROFILE_REFUSED"),
            "The installed build of Sensor 001.piglet is no longer served, so its privileges \
             cannot change. Update the Sensor to a served build, then apply again.",
        )
        .await;
        assert_reapply_error(
            || DeployError::PrivilegeProfileNotDeclared {
                target: "piglet".to_string(),
                profile: "af-packet".to_string(),
            },
            Some("PROFILE_REFUSED"),
            "the build of piglet does not declare the privilege profile af-packet",
        )
        .await;
        assert_reapply_error(
            || DeployError::ManifestFormatUnsupported {
                host: HOST.to_string(),
                format_version: 9,
                min: 3,
                max: 8,
            },
            Some("PROFILE_REFUSED"),
            "the Host Agent on sensor.example.com reads manifest formats 3 through 8, not 9",
        )
        .await;
        assert_reapply_error(
            || DeployError::ReapplyRolledBack {
                operation_id: operation_id(),
            },
            Some("REAPPLY_ROLLED_BACK"),
            "The configuration of Sensor 001.piglet is stored, but its privileges could not \
             be changed to af-packet on its host, and it runs with its previous ones. The \
             Central Manager log and the Sensor's log name the cause; fix it, then apply \
             again.",
        )
        .await;
    }

    #[tokio::test]
    async fn other_reapply_errors_stay_retryable() {
        assert_reapply_error(
            || DeployError::CleanupPending {
                host: HOST.to_string(),
                target: "piglet".to_string(),
                instance: Some(1),
                operation_id: operation_id(),
            },
            None,
            "a teardown is still owed on this target",
        )
        .await;
        assert_reapply_error(
            || DeployError::UnderMaintenance,
            None,
            "REview is under maintenance; nothing was sent",
        )
        .await;
        assert_reapply_error(
            || DeployError::Other(anyhow::anyhow!("in flight").context("re-applying")),
            None,
            "re-applying: in flight",
        )
        .await;
        assert_reapply_error(
            || DeployError::SystemInstance {
                host: HOST.to_string(),
            },
            None,
            "this is the host's operational log collector; update it from Operational log \
             collectors",
        )
        .await;
    }

    #[tokio::test]
    async fn one_sensors_failure_does_not_stop_the_others() {
        let harness = Harness::new(vec![
            failing(|| DeployError::ReapplyRolledBack {
                operation_id: operation_id(),
            }),
            answering(DeployOutcome::Accepted),
        ])
        .await;
        let id = harness.put(vec![
            sensor("001.piglet", Some(AF_PACKET_CONFIG), "replay", 1),
            sensor("002.piglet", Some(UNCLASSIFIABLE_CONFIG), "replay", 2),
            sensor("003.piglet", Some(PCAP_CONFIG), "dpdk", 3),
            sensor("004.piglet", Some(PCAP_CONFIG), "replay", 4),
            make_agent(
                "001.hog",
                review_database::AgentKind::SemiSupervised,
                Some("a = 1"),
            ),
        ]);

        let output = harness.apply_agent_config(id).await;

        let summary: Vec<_> = output["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|attempt| {
                (
                    attempt["agentKey"].as_str().unwrap(),
                    attempt["succeeded"].as_bool().unwrap(),
                    attempt["errorCode"].as_str(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("001.piglet", false, Some("REAPPLY_ROLLED_BACK")),
                ("002.piglet", false, Some("PROFILE_CLASSIFICATION")),
                ("003.piglet", true, None),
                ("004.piglet", true, None),
                ("001.hog", true, None),
            ]
        );
        assert_eq!(
            harness.reapplies(),
            vec![reapply_call(1, "af-packet"), reapply_call(3, "replay")]
        );
        assert_eq!(
            harness.notified(),
            vec![
                test_agent_lookup_key("004.piglet", HOST),
                test_agent_lookup_key("001.hog", HOST),
            ]
        );
    }

    #[tokio::test]
    async fn a_failed_reapply_leaves_the_sensor_to_reapply_next_time() {
        let harness = Harness::new(vec![
            failing(|| DeployError::ReapplyRolledBack {
                operation_id: operation_id(),
            }),
            answering(DeployOutcome::Applied),
        ])
        .await;
        let id = harness.put(vec![sensor(
            "001.piglet",
            Some(AF_PACKET_CONFIG),
            "replay",
            1,
        )]);
        let stored = stored_node(&harness.schema.store(), id);

        let output = harness.apply_agent_config(id).await;
        assert_eq!(only_attempt(&output)["errorCode"], "REAPPLY_ROLLED_BACK");
        assert_eq!(stored_node(&harness.schema.store(), id), stored);

        assert_success(&harness.apply_agent_config(id).await);
        assert_eq!(
            harness.reapplies(),
            vec![reapply_call(1, "af-packet"), reapply_call(1, "af-packet")]
        );
    }

    #[tokio::test]
    async fn a_switch_stored_by_apply_node_draft_is_reapplied_by_apply_agent_config() {
        let harness = Harness::new(vec![answering(DeployOutcome::Applied)]).await;
        let mut agent = sensor("001.piglet", Some(PCAP_CONFIG), "replay", 1);
        agent.run_as_root_draft = Some(true);
        let id = harness.put(vec![agent]);
        let before = stored_node(&harness.schema.store(), id);

        let res = harness
            .schema
            .execute_as_system_admin(&apply_mutation("applyNodeDraft", id, &before))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());

        assert_success(&harness.apply_agent_config(id).await);
        assert_eq!(harness.reapplies(), vec![reapply_call(1, "root")]);
        assert_eq!(harness.notified(), Vec::<String>::new());
    }

    /// Stores a Sensor recorded as `replay`, with `draft` staged, and runs `applyNode`.
    async fn apply_node_with_draft(
        harness: &Harness,
        draft: &str,
    ) -> (u32, review_database::Node, async_graphql::Response) {
        let mut agent = sensor("001.piglet", Some(PCAP_CONFIG), "replay", 1);
        agent.draft = Some(draft.to_string().try_into().expect("valid toml"));
        let id = harness.put(vec![agent]);
        let before = stored_node(&harness.schema.store(), id);
        let res = harness
            .schema
            .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
            .await;
        (id, before, res)
    }

    #[tokio::test]
    async fn apply_node_refuses_a_profile_change() {
        let harness = Harness::new(vec![]).await;

        let (id, before, res) = apply_node_with_draft(&harness, AF_PACKET_CONFIG).await;

        let message = only_error(&res);
        for expected in [
            "001.piglet",
            "replay",
            "af-packet",
            "applyNodeDraft",
            "applyAgentConfig",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert_eq!(stored_node(&harness.schema.store(), id), before);
        assert_eq!(harness.notified(), Vec::<String>::new());
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
    }

    #[tokio::test]
    async fn apply_node_refuses_a_classification_error() {
        let harness = Harness::new(vec![]).await;

        let (id, before, res) = apply_node_with_draft(&harness, UNCLASSIFIABLE_CONFIG).await;

        let message = only_error(&res);
        for expected in [
            "001.piglet",
            "--vdev=net_null0",
            "applyNodeDraft",
            "applyAgentConfig",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert_eq!(stored_node(&harness.schema.store(), id), before);
        assert_eq!(harness.notified(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn apply_node_applies_and_notifies_an_unchanged_profile() {
        let harness = Harness::new(vec![]).await;
        let draft = r#"dpdk_args = "--vdev=net_pcap0,rx_pcap=../other.pcap""#;

        let (id, _, res) = apply_node_with_draft(&harness, draft).await;

        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let after = stored_node(&harness.schema.store(), id);
        assert_eq!(
            after.agents[0].config.as_ref().map(AsRef::<str>::as_ref),
            Some(draft)
        );
        assert_eq!(
            harness.notified(),
            vec![test_agent_lookup_key("001.piglet", HOST)]
        );
        assert_eq!(harness.reapplies(), Vec::<ReapplyCall>::new());
    }

    #[tokio::test]
    async fn apply_node_refuses_while_a_sensor_is_owed_a_reapply() {
        let harness = Harness::new(vec![]).await;
        let id = harness.put(vec![sensor(
            "001.piglet",
            Some(AF_PACKET_CONFIG),
            "replay",
            1,
        )]);
        let before = stored_node(&harness.schema.store(), id);

        let res = harness
            .schema
            .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
            .await;

        assert!(only_error(&res).contains("001.piglet"));
        assert_eq!(stored_node(&harness.schema.store(), id), before);
    }

    #[tokio::test]
    async fn apply_node_ignores_a_sensor_it_does_not_profile() {
        let harness = Harness::new(vec![]).await;
        let mut removed = make_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            Some(AF_PACKET_CONFIG),
        );
        removed.draft = None;
        removed.privilege_profile = Some("replay".to_string());
        let mut unprofiled = make_agent(
            "002.piglet",
            review_database::AgentKind::Sensor,
            Some(PCAP_CONFIG),
        );
        unprofiled.draft = Some(UNCLASSIFIABLE_CONFIG.to_string().try_into().expect("valid"));
        let mut other_kind = make_agent(
            "001.hog",
            review_database::AgentKind::SemiSupervised,
            Some(PCAP_CONFIG),
        );
        other_kind.draft = Some(UNCLASSIFIABLE_CONFIG.to_string().try_into().expect("valid"));
        other_kind.privilege_profile = Some("replay".to_string());
        let id = harness.put(vec![removed, unprofiled, other_kind]);
        let before = stored_node(&harness.schema.store(), id);

        let res = harness
            .schema
            .execute_as_system_admin(&apply_mutation("applyNode", id, &before))
            .await;

        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let after = stored_node(&harness.schema.store(), id);
        assert_eq!(after.agents.len(), 2, "the draftless Sensor is removed");
    }
}

#[tokio::test]
async fn managed_services_are_skipped_for_all_rows_and_named_keys() {
    use review_database::ExternalServiceKind::{Flared, Siro, TiContainer};

    for selection in ["", r#", agentKeys: ["001.siro", "001.flared"]"#] {
        let (manager, calls) = RecordingAgentManager::boxed(vec![]);
        let schema = TestSchema::new_with_params(manager, None).await;
        let id = put_node(
            &schema.store(),
            "managed-services-node",
            Some(GIGANTO_HOST),
            vec![],
            vec![
                make_external_service("001.siro", Siro, None),
                make_external_service("001.flared", Flared, Some("")),
                make_external_service("ti", TiContainer, Some("")),
            ],
        );
        let response = schema.execute_as_system_admin(&format!(
            r#"mutation {{ applyAgentConfig(nodeId: "{id}"{selection}) {{ attempts {{ agentKey succeeded }} skipped {{ agentKey reason }} }} }}"#,
        )).await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(
            response.data.into_json().unwrap()["applyAgentConfig"],
            json!({
                "attempts": [],
                "skipped": [
                    {"agentKey":"001.siro", "reason":"MANAGED_CONFIG"},
                    {"agentKey":"001.flared", "reason":"MANAGED_CONFIG"},
                ],
            })
        );
        assert_eq!(recorded(&calls), Vec::<String>::new());
    }
}

#[tokio::test]
async fn every_node_write_refuses_another_customers_applied_or_draft_hostname() {
    use crate::graphql::logging_test_support::CapturedEvents;

    if CapturedEvents::run_isolated(
        module_path!(),
        "every_node_write_refuses_another_customers_applied_or_draft_hostname",
    ) {
        return;
    }
    for draft in [false, true] {
        let schema = TestSchema::new().await;
        let holder_id = put_node(&schema.store(), "private-owner", None, vec![], vec![]);
        let holder = stored_node(&schema.store(), holder_id);
        let mut changed = holder.clone();
        let profile = review_database::NodeProfile {
            customer_id: 999,
            description: "private description".into(),
            hostname: "taken.example".into(),
        };
        if draft {
            changed.profile_draft = Some(profile);
        } else {
            changed.profile = Some(profile);
        }
        schema
            .store()
            .node_map()
            .update(holder_id, &holder.into(), &changed.into())
            .unwrap();
        let id = put_node(
            &schema.store(),
            "own-node",
            Some("own.example"),
            vec![],
            vec![],
        );
        let stored = stored_node(&schema.store(), id);
        let mut requested = stored.clone();
        requested.profile_draft.as_mut().unwrap().hostname = "taken.example".into();
        let requests = [
            "mutation { insertNode(name: \"new-node\", customerId: \"0\", description: \"\", hostname: \"taken.example\", agents: [], externalServices: []) }".to_owned(),
            format!("mutation {{ updateNodeDraft(id: \"{id}\", old: {}, new: {}) }}", node_input(&stored), node_draft_input(&requested, true, true)),
            apply_mutation("applyNode", id, &requested),
            apply_mutation("applyNodeDraft", id, &requested),
        ];
        for request in requests {
            let (events, _guard) = CapturedEvents::start();
            let response = schema.execute_as_system_admin(&request).await;
            assert_eq!(response.errors.len(), 1, "{request}: {response:?}");
            let error = &response.errors[0];
            assert_eq!(
                error.extensions.as_ref().and_then(|e| e.get("code")),
                Some(&async_graphql::Value::from("HOSTNAME_TAKEN")),
                "{request}: {error:?}"
            );
            assert_eq!(
                error.message,
                "another node has hostname \"taken.example\"; choose another one"
            );
            assert!(events.errors().is_empty(), "{:?}", events.errors());
            assert_eq!(stored_node(&schema.store(), id), stored);
        }
    }
}

/// Missing schema dependencies remain context errors rather than store errors.
#[tokio::test]
async fn customer_change_preserves_missing_context_errors() {
    use std::sync::RwLock;

    use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema};
    use review_database::Store;

    use crate::graphql::{MockAgentManager, network_list::NetworkListsLock};

    struct CustomerChangeQuery;

    #[Object]
    impl CustomerChangeQuery {
        async fn scenarios(&self, ctx: &Context<'_>) -> String {
            super::send_customer_change(ctx, 0, 7, vec![], &["001.hog@node".into()])
                .await
                .unwrap_err()
                .to_string()
        }
        async fn change(&self, ctx: &Context<'_>) -> String {
            super::send_customer_change(ctx, 0, 7, vec![], &[])
                .await
                .unwrap_err()
                .to_string()
        }
    }

    let missing = |name: &str| format!("Data `{name}` does not exist.");
    let schema = Schema::new(CustomerChangeQuery, EmptyMutation, EmptySubscription);
    let response = schema.execute("{ change }").await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap()["change"],
        missing(std::any::type_name::<Arc<RwLock<Store>>>())
    );

    let response = schema.execute("{ scenarios }").await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(
        response.data.into_json().unwrap()["scenarios"],
        missing(std::any::type_name::<SharedAgentManager>())
    );

    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path(), backup.path(), None).unwrap();
    let manager: SharedAgentManager = Arc::new(MockAgentManager {});
    let schema = Schema::build(CustomerChangeQuery, EmptyMutation, EmptySubscription)
        .data(Arc::new(RwLock::new(store)))
        .data(manager)
        .finish();
    // The manager predates scenario support. Its default unsupported reply
    // must still let the network sends reach their own context check.
    // This resolver stays on the test's current-thread runtime. A scoped
    // subscriber captures its failure without changing process-wide logging.
    let log = tempfile::NamedTempFile::new().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(Mutex::new(log.reopen().unwrap()))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    for field in ["change", "scenarios"] {
        let request = async_graphql::Request::new(format!("{{ {field} }}"))
            .data(crate::graphql::RoleGuard::Role(Role::SystemAdministrator))
            .data(crate::graphql::logging_test_support::identity("001"));
        let response = schema.execute(request).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()[field],
            missing(std::any::type_name::<Arc<NetworkListsLock>>())
        );
    }
    let logged = std::fs::read_to_string(log.path()).unwrap();
    assert!(logged.contains("Failed to broadcast detection scenarios for node 0"));
    assert!(logged.contains("001.web-app.node-01.customer.internal"));
    assert!(logged.contains("SystemAdministrator"));
    assert!(!logged.contains("Not supported"));
}
