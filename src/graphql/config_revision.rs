//! The configuration revisions of engine instances.

use async_graphql::{Context, ID, Object, Result, SimpleObject, StringNumber};
use review_database::ModelInstance;

use super::{Role, RoleGuard, customer_access, timestamp::Timestamp};

#[derive(Default)]
pub(super) struct ConfigRevisionQuery;

#[Object]
impl ConfigRevisionQuery {
    /// A configuration revision of the agent `agentKey` of node `nodeId`: the
    /// completed engine configuration document an apply stored, and when.
    ///
    /// Access follows the customer stored with the revision: the node's
    /// applied profile, or its draft if there was no applied profile, when
    /// the revision was stored. It survives a move or removal of the node.
    /// A caller limited to customers gets `Forbidden` for a revision stored
    /// for another customer or without a customer.
    ///
    /// Returns null if the revision was never issued or its history was
    /// removed by a customer data deletion. A caller limited to customers
    /// gets null only if they can access the node now, otherwise `Forbidden`.
    /// A caller without a limit gets null even for an unknown or removed node.
    /// Whether the agent still exists, or what kind it is now, is not checked.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn config_revision(
        &self,
        ctx: &Context<'_>,
        node_id: ID,
        agent_key: String,
        revision: StringNumber<u64>,
    ) -> Result<Option<ConfigRevision>> {
        let customers = customer_access::users_customers(ctx)?;
        let node_id = node_id.as_str().parse::<u32>().map_err(|_| "invalid ID")?;
        let instance = ModelInstance { node_id, agent_key };
        let store = super::get_store(ctx)?;
        let Some(record) = store
            .config_revision_record(&instance, revision.0)
            .map_err(|e| {
                crate::graphql::store_failure::store_failure("cannot read config revision", &e)
            })?
        else {
            if let Some(customers) = customers.as_deref() {
                let node = store.node_map().get_by_id(node_id).map_err(|e| {
                    crate::graphql::store_failure::store_failure("cannot read config revision", &e)
                })?;
                if !node.is_some_and(|(node, _, _)| {
                    customer_access::can_access_node(Some(customers), &node)
                }) {
                    return Err("Forbidden".into());
                }
            }
            return Ok(None);
        };
        if let Some(customers) = customers.as_deref()
            && !record
                .customer_id
                .is_some_and(|customer_id| customers.contains(&customer_id))
        {
            return Err("Forbidden".into());
        }
        Ok(Some(ConfigRevision {
            node_id: ID(node_id.to_string()),
            agent_key: instance.agent_key,
            revision,
            applied_at: record.applied_at.into(),
            document: record.document,
        }))
    }
}

/// A configuration revision of an engine instance, as its history records
/// it.
#[derive(SimpleObject)]
pub(super) struct ConfigRevision {
    /// The ID of the node the instance runs on.
    node_id: ID,
    /// The key of the instance's agent.
    agent_key: String,
    /// The revision number.
    revision: StringNumber<u64>,
    /// When the apply that stored the revision was written.
    applied_at: Timestamp,
    /// The completed engine configuration document the revision stored.
    document: String,
}

#[cfg(test)]
mod tests {
    use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema};
    use review_database::{
        Agent, AgentKind, AgentStatus, Lifecycle, Node, NodeProfile, NodeUpdate, Store,
        complete_engine_document,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::graphql::{Role, TestSchema};

    const KEY: &str = "001.hog";
    const FIRST: &str = "[detection_models.port_scan]\nenabled = false\n";
    const SECOND: &str = "[detection_models.port_scan]\nenabled = true\n";
    /// 2^53 + 1, the first integer a double cannot hold.
    const ABOVE_2_53: u64 = (1 << 53) + 1;

    fn agent(kind: AgentKind, config: Option<&str>) -> Agent {
        let config = config.map(|c| c.to_string().try_into().expect("valid TOML"));
        Agent {
            node_id: u32::MAX,
            key: KEY.to_string(),
            kind,
            status: AgentStatus::Enabled,
            config: config.clone(),
            draft: config,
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

    fn profile(customer_id: u32) -> NodeProfile {
        NodeProfile {
            customer_id,
            description: String::new(),
            hostname: "hog.example.com".to_string(),
        }
    }

    /// Stores a node of `customer_id` whose Semi-supervised Engine agent
    /// applied `FIRST`, recording revision 1, and returns its ID.
    fn put_node(store: &Store, customer_id: u32) -> u32 {
        put_named_node(store, customer_id, "hog")
    }

    fn put_named_node(store: &Store, customer_id: u32, name: &str) -> u32 {
        let profile = NodeProfile {
            hostname: format!("{name}.example.com"),
            ..profile(customer_id)
        };
        store
            .node_map()
            .put(&Node {
                host_address: None,
                id: u32::MAX,
                name: name.to_string(),
                name_draft: Some(name.to_string()),
                profile: Some(profile.clone()),
                profile_draft: Some(profile),
                agents: vec![agent(AgentKind::SemiSupervised, Some(FIRST))],
                external_services: vec![],
                creation_time: jiff::Timestamp::now(),
            })
            .expect("insert node")
    }

    /// Stores the node `id` as `edit` leaves it.
    fn update_node(store: &Store, id: u32, edit: impl FnOnce(&mut NodeUpdate)) {
        let mut map = store.node_map();
        let (node, _, _) = map.get_by_id(id).expect("read node").expect("node exists");
        let old = NodeUpdate::from(node.clone());
        let mut new = NodeUpdate::from(node);
        edit(&mut new);
        map.update(id, &old, &new).expect("update node");
    }

    fn query(node_id: u32, revision: &str) -> String {
        format!(
            "{{ configRevision(nodeId: \"{node_id}\", agentKey: \"{KEY}\", revision: \
             \"{revision}\") {{ nodeId agentKey revision appliedAt document }} }}"
        )
    }

    async fn read(
        schema: &TestSchema,
        node_id: u32,
        revision: &str,
        customers: Option<Vec<u32>>,
    ) -> async_graphql::Response {
        schema
            .execute_as_scoped_user(&query(node_id, revision), Role::SecurityMonitor, customers)
            .await
    }

    fn revision_of(res: async_graphql::Response) -> Value {
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        res.data.into_json().expect("JSON data")["configRevision"].clone()
    }

    fn refusal_of(res: &async_graphql::Response) -> String {
        assert_eq!(res.data, async_graphql::Value::Null, "{:?}", res.data);
        res.errors.first().expect("an error").message.clone()
    }

    fn completed(document: &str) -> String {
        complete_engine_document(
            AgentKind::SemiSupervised,
            document,
            &|_| None,
            &|_| None,
            review_database::CompletionMode::Apply,
        )
        .expect("completes")
    }

    /// Returns the `applied_at` of revision `revision` as GraphQL writes it.
    fn applied_at(schema: &TestSchema, id: u32, revision: u64) -> String {
        let instance = ModelInstance {
            node_id: id,
            agent_key: KEY.to_string(),
        };
        schema
            .store()
            .config_revision_record(&instance, revision)
            .expect("read history")
            .expect("revision exists")
            .applied_at
            .to_string()
    }

    #[tokio::test]
    async fn revisions_are_read_after_one_and_two_changing_applies() {
        let schema = TestSchema::new().await;
        let id = put_node(&schema.store(), 1);
        let first = json!({
            "nodeId": id.to_string(),
            "agentKey": KEY,
            "revision": "1",
            "appliedAt": applied_at(&schema, id, 1),
            "document": completed(FIRST),
        });
        assert_eq!(
            revision_of(read(&schema, id, "1", Some(vec![1])).await),
            first
        );
        assert_eq!(
            revision_of(read(&schema, id, "2", Some(vec![1])).await),
            Value::Null
        );

        update_node(&schema.store(), id, |node| {
            let config = Some(SECOND.to_string().try_into().expect("valid TOML"));
            node.agents.first_mut().expect("one agent").config = config;
        });
        assert_eq!(
            revision_of(read(&schema, id, "1", Some(vec![1])).await),
            first
        );
        assert_eq!(
            revision_of(read(&schema, id, "2", None).await),
            json!({
                "nodeId": id.to_string(),
                "agentKey": KEY,
                "revision": "2",
                "appliedAt": applied_at(&schema, id, 2),
                "document": completed(SECOND),
            })
        );
        assert_eq!(revision_of(read(&schema, id, "3", None).await), Value::Null);
        // A number above 2^53 is taken exactly, and was never issued.
        assert_eq!(
            revision_of(read(&schema, id, &ABOVE_2_53.to_string(), None).await),
            Value::Null
        );
        // A number that is not a u64 is refused as input.
        let res = read(&schema, id, "18446744073709551616", None).await;
        assert_eq!(res.data, async_graphql::Value::Null);
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    }

    struct RevisionQuery;

    #[Object]
    impl RevisionQuery {
        async fn revision(&self) -> ConfigRevision {
            ConfigRevision {
                node_id: ID("1".to_string()),
                agent_key: KEY.to_string(),
                revision: StringNumber(ABOVE_2_53),
                applied_at: jiff::Timestamp::UNIX_EPOCH.into(),
                document: String::new(),
            }
        }
    }

    #[tokio::test]
    async fn a_revision_above_2_53_is_written_exactly() {
        let schema = Schema::new(RevisionQuery, EmptyMutation, EmptySubscription);
        let res = schema.execute("{ revision { revision } }").await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().expect("JSON data"),
            json!({ "revision": { "revision": "9007199254740993" } })
        );
    }

    #[tokio::test]
    async fn the_guard_takes_the_node_roles() {
        let schema = TestSchema::new().await;
        let id = put_node(&schema.store(), 1);
        for role in [
            Role::SystemAdministrator,
            Role::SecurityAdministrator,
            Role::SecurityMonitor,
        ] {
            let res = schema
                .execute_as_scoped_user(&query(id, "1"), role, Some(vec![1]))
                .await;
            assert_eq!(revision_of(res)["revision"], "1", "{role:?}");
        }
        let res = schema
            .execute_as_scoped_user(&query(id, "1"), Role::SecurityManager, Some(vec![1]))
            .await;
        assert_eq!(refusal_of(&res), "Forbidden");
    }

    #[tokio::test]
    async fn stored_revisions_follow_the_customer_at_apply_after_a_move_and_removal() {
        let schema = TestSchema::new().await;
        let id = put_node(&schema.store(), 7);
        let event = crate::graphql::event_test_support::dns_event(
            jiff::Timestamp::UNIX_EPOCH,
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            None,
            "piglet.hog.example.com",
        );
        schema
            .store()
            .events()
            .put(
                &event,
                &review_database::DetectionEventStamp {
                    customer_id: 7,
                    engine_instance: ModelInstance {
                        node_id: id,
                        agent_key: KEY.to_string(),
                    },
                    config_revision: Some(1),
                    ..crate::graphql::event_test_support::stamp()
                },
            )
            .unwrap();
        // Moving alone does not issue a revision or change its owner.
        update_node(&schema.store(), id, |node| {
            node.profile = Some(profile(8));
            node.profile_draft = Some(profile(8));
        });
        assert_eq!(
            revision_of(read(&schema, id, "1", Some(vec![7])).await)["document"],
            completed(FIRST)
        );
        assert_eq!(
            refusal_of(&read(&schema, id, "1", Some(vec![8])).await),
            "Forbidden"
        );
        update_node(&schema.store(), id, |node| {
            node.agents.first_mut().unwrap().config = Some(SECOND.to_string().try_into().unwrap());
        });
        for removed in [false, true] {
            if removed {
                schema.store().node_map().remove(id).unwrap();
            }
            let detection = schema.execute_as_scoped_user(
                "{ eventList(filter: {}) { edges { node { engineInstance { nodeId agentKey } configRevision } } } }",
                Role::SecurityMonitor,
                Some(vec![7]),
            ).await;
            assert!(detection.errors.is_empty(), "{:?}", detection.errors);
            assert_eq!(
                detection.data.into_json().unwrap()["eventList"]["edges"],
                json!([{
                    "node": { "engineInstance": { "nodeId": id.to_string(), "agentKey": KEY }, "configRevision": "1" }
                }])
            );
            for customers in [None, Some(vec![7]), Some(vec![8]), Some(vec![7, 8])] {
                let allowed = customers
                    .as_ref()
                    .is_none_or(|ids| !removed && ids.contains(&8));
                let res = read(&schema, id, "3", customers).await;
                if allowed {
                    assert_eq!(revision_of(res), Value::Null);
                } else {
                    assert_eq!(refusal_of(&res), "Forbidden");
                }
            }
            for (revision, customer, other, document) in [("1", 7, 8, FIRST), ("2", 8, 7, SECOND)] {
                for customers in [None, Some(vec![customer]), Some(vec![7, 8])] {
                    let row = revision_of(read(&schema, id, revision, customers).await);
                    assert_eq!(row["document"], completed(document));
                }
                for customers in [vec![other], vec![9], vec![]] {
                    assert_eq!(
                        refusal_of(&read(&schema, id, revision, Some(customers)).await),
                        "Forbidden"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn missing_revisions_require_current_node_access_only_for_limited_callers() {
        let schema = TestSchema::new().await;
        let id = put_node(&schema.store(), 7);
        schema.store().remove_customer_config_history(7).unwrap();
        for removed in [false, true] {
            if removed {
                schema.store().node_map().remove(id).unwrap();
            }
            for node_id in [id, id + 1] {
                // Deleted, never issued, and a different agent's history.
                for revision in ["1", "2"] {
                    assert_eq!(
                        revision_of(read(&schema, node_id, revision, None).await),
                        Value::Null
                    );
                    for customers in [vec![7], vec![7, 8], vec![8], vec![9], vec![]] {
                        let allowed = !removed && node_id == id && customers.contains(&7);
                        let res = read(&schema, node_id, revision, Some(customers)).await;
                        if allowed {
                            assert_eq!(revision_of(res), Value::Null);
                        } else {
                            assert_eq!(refusal_of(&res), "Forbidden");
                        }
                    }
                }
                let other_agent = query(node_id, "1").replace(KEY, "002.hog");
                for customers in [None, Some(vec![7]), Some(vec![8]), Some(vec![7, 8])] {
                    let allowed = customers.is_none()
                        || (!removed && node_id == id && customers.as_ref().unwrap().contains(&7));
                    let res = schema
                        .execute_as_scoped_user(&other_agent, Role::SecurityMonitor, customers)
                        .await;
                    if allowed {
                        assert_eq!(revision_of(res), Value::Null);
                    } else {
                        assert_eq!(refusal_of(&res), "Forbidden");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn missing_revisions_use_the_current_applied_profile_then_the_draft() {
        let schema = TestSchema::new().await;
        for (index, (applied, draft, customer)) in [
            (Some(7), Some(8), Some(7)),
            (None, Some(8), Some(8)),
            (None, None, None),
        ]
        .into_iter()
        .enumerate()
        {
            let id = put_named_node(&schema.store(), 7, &format!("missing-{index}"));
            update_node(&schema.store(), id, |node| {
                node.profile = applied.map(profile);
                node.profile_draft = draft.map(profile);
                for profile in [&mut node.profile, &mut node.profile_draft]
                    .into_iter()
                    .flatten()
                {
                    profile.hostname = format!("missing-{index}.example.com");
                }
            });
            for customers in [
                None,
                Some(vec![7]),
                Some(vec![8]),
                Some(vec![7, 8]),
                Some(vec![9]),
                Some(vec![]),
            ] {
                let allowed = customers
                    .as_ref()
                    .is_none_or(|ids| customer.is_some_and(|id| ids.contains(&id)));
                let res = read(&schema, id, "99", customers).await;
                if allowed {
                    assert_eq!(revision_of(res), Value::Null);
                } else {
                    assert_eq!(refusal_of(&res), "Forbidden");
                }
            }
        }
    }

    #[tokio::test]
    async fn revision_customers_use_the_applied_profile_then_the_draft_or_no_customer() {
        let schema = TestSchema::new().await;
        for (index, (applied, draft, customer)) in [
            (Some(7), Some(8), Some(7)),
            (None, Some(8), Some(8)),
            (None, None, None),
        ]
        .into_iter()
        .enumerate()
        {
            let id = put_named_node(&schema.store(), 7, &format!("hog-{index}"));
            update_node(&schema.store(), id, |node| {
                node.profile = applied.map(profile);
                node.profile_draft = draft.map(profile);
                for profile in [&mut node.profile, &mut node.profile_draft]
                    .into_iter()
                    .flatten()
                {
                    profile.hostname = format!("profile-{index}.example.com");
                }
                node.agents.first_mut().unwrap().config =
                    Some(SECOND.to_string().try_into().unwrap());
            });
            for customers in [
                None,
                Some(vec![7]),
                Some(vec![8]),
                Some(vec![7, 8]),
                Some(vec![]),
            ] {
                let allowed = customers
                    .as_ref()
                    .is_none_or(|ids| customer.is_some_and(|id| ids.contains(&id)));
                let res = read(&schema, id, "2", customers).await;
                if allowed {
                    assert_eq!(revision_of(res)["document"], completed(SECOND));
                } else {
                    assert_eq!(refusal_of(&res), "Forbidden");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_revision_outlives_its_agent_and_its_kind() {
        let schema = TestSchema::new().await;
        let id = put_node(&schema.store(), 1);

        update_node(&schema.store(), id, |node| node.agents.clear());
        let revision = revision_of(read(&schema, id, "1", Some(vec![1])).await);
        assert_eq!(revision["document"], completed(FIRST));

        update_node(&schema.store(), id, |node| {
            node.agents = vec![agent(AgentKind::Sensor, Some("x = 1"))];
        });
        let revision = revision_of(read(&schema, id, "1", Some(vec![1])).await);
        assert_eq!(revision["document"], completed(FIRST));
    }
}
