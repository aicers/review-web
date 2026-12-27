use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use review_database::{Node, Store};
use review_protocol::types::{ResourceUsage, node::NodeHostsConflict};
use serde_json::{Value, json};

use crate::{
    backend::{AgentManager, EtcHostsHost, EtcHostsView, HostAddressSource, HostsBlockOutcome},
    graphql::{
        Role, TestSchema,
        customer::{NetworkListItemsTargetAgentLookupKeysPair, NetworksTargetAgentLookupKeysPair},
        logging_test_support::CapturedEvents,
        node::test_support::{installed_agent, node_input, put_node, stored_node},
    },
};

const FIELDS: &str = "address source connectionAddress hostsBlock { at applied error conflicts { name existing requested } }";

#[derive(Debug)]
enum Event {
    Distribution(Vec<Node>),
    Notify(String),
}

struct Manager {
    view: Mutex<Result<EtcHostsView, String>>,
    requests: Mutex<Vec<Vec<String>>>,
    events: Mutex<Vec<Event>>,
    store: Mutex<Option<Arc<RwLock<Store>>>>,
    remove_on_view: Mutex<Option<u32>>,
    fail_distribution: bool,
}

impl Manager {
    fn new(managed: bool, fail_distribution: bool) -> Arc<Self> {
        Arc::new(Self {
            view: Mutex::new(Ok(EtcHostsView {
                managed,
                hosts: HashMap::new(),
            })),
            requests: Mutex::new(vec![]),
            events: Mutex::new(vec![]),
            store: Mutex::new(None),
            remove_on_view: Mutex::new(None),
            fail_distribution,
        })
    }

    async fn schema(self: &Arc<Self>) -> TestSchema {
        let schema = TestSchema::new_with_params(self.clone(), None).await;
        *self.store.lock().unwrap() = Some(schema.store.clone());
        schema
    }

    fn distributions(&self) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Event::Distribution(_)))
            .count()
    }
}

impl_test_agent_manager! { Manager {
    async fn etc_hosts_view(&self, hostnames: &[String]) -> anyhow::Result<EtcHostsView> {
        self.requests.lock().unwrap().push(hostnames.to_vec());
        let mut view = self
            .view
            .lock()
            .unwrap()
            .clone()
            .map_err(anyhow::Error::msg)?;
        view.hosts
            .retain(|hostname, _| hostnames.contains(hostname));
        if let Some(id) = self.remove_on_view.lock().unwrap().take() {
            self.store
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .read()
                .unwrap()
                .node_map()
                .remove(id)?;
        }
        Ok(view)
    }

    async fn distribute_etc_hosts(&self) -> anyhow::Result<()> {
        let store = self.store.lock().unwrap().clone().unwrap();
        let nodes = store
            .read()
            .unwrap()
            .node_map()
            .iter(review_database::event::Direction::Forward, None)
            .map(Result::unwrap)
            .collect();
        self.events.lock().unwrap().push(Event::Distribution(nodes));
        if self.fail_distribution {
            anyhow::bail!("distribution failed");
        }
        Ok(())
    }

    async fn update_config(&self, key: &str) -> anyhow::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(Event::Notify(key.to_string()));
        Ok(())
    }

    async fn request_customer_data_deletion(
        &self,
        _: &[crate::customer_data_deletion::CustomerDataDeletionTarget],
    ) -> anyhow::Result<()> {
        Ok(())
    }
    async fn send_agent_specific_internal_networks(
        &self,
        _: &[NetworksTargetAgentLookupKeysPair],
    ) -> anyhow::Result<Vec<String>> {
        Ok(vec![])
    }
    async fn send_agent_specific_exclusion_list(
        &self,
        _: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> anyhow::Result<Vec<String>> {
        Ok(vec![])
    }
    async fn send_agent_specific_watchlist(
        &self,
        _: &[NetworkListItemsTargetAgentLookupKeysPair],
    ) -> anyhow::Result<Vec<String>> {
        Ok(vec![])
    }
    async fn online_apps_by_host_id(
        &self,
    ) -> anyhow::Result<HashMap<String, Vec<(String, String)>>> {
        Ok(HashMap::new())
    }
    async fn capabilities(&self, _: &str) -> anyhow::Result<BTreeSet<String>> {
        Ok(BTreeSet::new())
    }
    async fn get_resource_usage(&self, _: &str) -> anyhow::Result<ResourceUsage> {
        anyhow::bail!("offline")
    }
    async fn ping(&self, _: &str) -> anyhow::Result<Duration> {
        anyhow::bail!("offline")
    }
    async fn halt(&self, _: &str) -> anyhow::Result<()> {
        unreachable!()
    }
    async fn reboot(&self, _: &str) -> anyhow::Result<()> {
        unreachable!()
    }
} }

fn host(source: HostAddressSource) -> EtcHostsHost {
    EtcHostsHost {
        installer: matches!(source, HostAddressSource::Installer),
        address: Some("192.0.2.10".parse().unwrap()),
        source,
        connection_address: Some("2001:db8::10".parse().unwrap()),
        last_result: None,
    }
}

fn mutation(id: impl std::fmt::Display, old: Option<&str>, new: Option<&str>) -> String {
    format!(
        "mutation {{ updateNodeHostAddress(id: \"{id}\", old: {}, new: {}) }}",
        serde_json::to_string(&old).unwrap(),
        serde_json::to_string(&new).unwrap()
    )
}

fn assert_code(response: &async_graphql::Response, code: &str) {
    assert_eq!(response.errors.len(), 1, "{response:?}");
    assert_eq!(
        response.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from(code)),
        "{response:?}"
    );
}

#[tokio::test]
async fn update_stores_and_clears_before_distribution_even_when_distribution_fails() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "update_stores_and_clears_before_distribution_even_when_distribution_fails",
    ) {
        return;
    }
    for fail in [false, true] {
        let manager = Manager::new(true, fail);
        let schema = manager.schema().await;
        let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
        let mut old = None;
        for new in [Some("192.0.2.44"), Some("2001:db8::44"), None] {
            let (logs, _guard) = CapturedEvents::start();
            let response = schema
                .execute_as_scoped_user(
                    &mutation(id, old, new),
                    Role::SecurityAdministrator,
                    Some(vec![0]),
                )
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({"updateNodeHostAddress": id.to_string()})
            );
            let expected = new.map(|address| address.parse().unwrap());
            assert_eq!(stored_node(&schema.store(), id).host_address, expected);
            let events = manager.events.lock().unwrap();
            let Some(Event::Distribution(nodes)) = events.last() else {
                panic!("distribution missing");
            };
            assert_eq!(nodes.first().unwrap().host_address, expected);
            logs.assert_fields(
                &format!("Node {id} (node) host address changed: "),
                "an unauthenticated caller",
                Some("SecurityAdministrator"),
            );
            if fail {
                logs.assert_fields(
                    "Failed to distribute the host table: ",
                    "an unauthenticated caller",
                    Some("SecurityAdministrator"),
                );
                assert!(
                    logs.messages()
                        .iter()
                        .any(|message| message.contains("distribution failed"))
                );
            }
            old = new;
        }
        assert_eq!(manager.distributions(), 3);
    }
}

#[tokio::test]
async fn update_is_allowed_while_customer_deletion_is_running_or_stopped() {
    use crate::graphql::customer_deletion_guard::test_support::{put_running_job, put_stopped_job};

    let manager = Manager::new(true, false);
    let schema = manager.schema().await;
    let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
    let original = stored_node(&schema.store(), id);
    for (running, old, new) in [
        (true, None, Some("192.0.2.44")),
        (false, Some("192.0.2.44"), None),
    ] {
        if running {
            put_running_job(&schema.store(), 0, &["host"]);
        } else {
            put_stopped_job(&schema.store(), 0, &["host"]);
        }
        assert!(
            crate::graphql::customer_deletion_guard::customer_deletion_in_progress(
                &schema.store(),
                0,
            )
            .unwrap()
        );
        let response = schema
            .execute_as_scoped_user(
                &mutation(id, old, new),
                Role::SecurityAdministrator,
                Some(vec![0]),
            )
            .await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"updateNodeHostAddress": id.to_string()})
        );
        let mut expected = original.clone();
        expected.host_address = new.map(|address| address.parse().unwrap());
        assert_eq!(stored_node(&schema.store(), id), expected);
    }
    assert_eq!(manager.distributions(), 2);
}

#[tokio::test]
async fn old_addresses_are_parsed_without_new_address_restrictions() {
    let manager = Manager::new(true, false);
    let schema = manager.schema().await;
    let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
    for old in [
        "0.0.0.0",
        "::",
        "127.0.0.1",
        "::1",
        "224.0.0.1",
        "ff02::1",
        "::ffff:192.0.2.1",
        "2001:0DB8:0000:0000:0000:0000:0000:0044",
    ] {
        schema
            .store()
            .node_map()
            .update_host_address(id, None, Some(old.parse().unwrap()))
            .unwrap();
        let response = schema
            .execute_as_system_admin(&mutation(id, Some(old), None))
            .await;
        assert!(response.errors.is_empty(), "{old}: {response:?}");
        assert_eq!(stored_node(&schema.store(), id).host_address, None);
    }
    assert_eq!(manager.distributions(), 8);
}

#[tokio::test]
async fn update_refusals_follow_order_and_leave_the_stored_value_unchanged() {
    let manager = Manager::new(true, false);
    let schema = manager.schema().await;
    let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
    let initial = Some("192.0.2.55".parse().unwrap());
    schema
        .store()
        .node_map()
        .update_host_address(id, None, initial)
        .unwrap();
    for (old, new) in [
        (Some("bad"), Some("192.0.2.1")),
        (Some("192.0.2.55"), Some("bad")),
        (None, Some("0.0.0.0")),
        (None, Some("::")),
        (None, Some("127.3.2.1")),
        (None, Some("::1")),
        (None, Some("224.0.0.1")),
        (None, Some("ff02::1")),
        (None, Some("::ffff:192.0.2.1")),
    ] {
        let response = schema
            .execute_as_system_admin(&mutation(id, old, new))
            .await;
        assert_code(&response, "INVALID_HOST_ADDRESS");
        assert_eq!(stored_node(&schema.store(), id).host_address, initial);
    }
    let response = schema
        .execute_as_system_admin(&mutation(id, None, Some("192.0.2.1")))
        .await;
    assert_code(&response, "HOST_ADDRESS_CONFLICT");
    manager
        .view
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .hosts
        .insert("host".into(), host(HostAddressSource::Installer));
    let response = schema
        .execute_as_system_admin(&mutation(id, Some("bad"), Some("bad")))
        .await;
    assert_code(&response, "INSTALLER_HOST");
    let unapplied = put_node(&schema.store(), "draft", None, vec![], vec![]);
    let response = schema
        .execute_as_system_admin(&mutation(unapplied, None, Some("bad")))
        .await;
    assert_code(&response, "NODE_NOT_APPLIED");
    manager.view.lock().unwrap().as_mut().unwrap().managed = false;
    for node_id in [id, unapplied] {
        let response = schema
            .execute_as_system_admin(&mutation(node_id, Some("bad"), Some("bad")))
            .await;
        assert_code(&response, "ETC_HOSTS_UNMANAGED");
    }
    assert_eq!(stored_node(&schema.store(), id).host_address, initial);
    assert_eq!(manager.distributions(), 0);
}

#[tokio::test]
async fn access_and_identity_checks_precede_view_and_validation() {
    let manager = Manager::new(false, false);
    let schema = manager.schema().await;
    let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
    for (target, role, customers, message) in [
        (id.to_string(), Role::SecurityMonitor, vec![0], "Forbidden"),
        (
            id.to_string(),
            Role::SecurityAdministrator,
            vec![1],
            "Forbidden",
        ),
        (
            "bad".to_string(),
            Role::SecurityAdministrator,
            vec![0],
            "invalid ID",
        ),
        (
            "999".to_string(),
            Role::SecurityAdministrator,
            vec![0],
            "no such node",
        ),
    ] {
        let response = schema
            .execute_as_scoped_user(&mutation(target, None, Some("bad")), role, Some(customers))
            .await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
        assert_eq!(response.errors[0].message, message);
    }
    assert!(manager.requests.lock().unwrap().is_empty());
    assert_eq!(manager.distributions(), 0);
    assert_eq!(stored_node(&schema.store(), id).host_address, None);
}

#[tokio::test]
async fn update_storage_failure_has_no_refusal_code_or_distribution() {
    let manager = Manager::new(true, false);
    let schema = manager.schema().await;
    let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
    // Remove the node after access checks, while the manager supplies the view.
    *manager.remove_on_view.lock().unwrap() = Some(id);
    let response = schema
        .execute_as_system_admin(&mutation(id, None, Some("192.0.2.1")))
        .await;
    assert_eq!(response.errors.len(), 1, "{response:?}");
    assert_eq!(
        response.errors[0].message,
        crate::graphql::store_failure::STORE_FAILURE
    );
    assert!(response.errors[0].extensions.is_none());
    assert!(schema.store().node_map().get_by_id(id).unwrap().is_none());
    assert_eq!(manager.distributions(), 0);
}

#[tokio::test]
async fn invalid_removal_id_leaves_nodes_unchanged_without_distribution() {
    let manager = Manager::new(true, false);
    let schema = manager.schema().await;
    let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
    let original = stored_node(&schema.store(), id);
    let response = schema
        .execute_as_system_admin(&format!(
            "mutation {{ removeNodes(ids: [\"{id}\", \"bad\"]) }}"
        ))
        .await;
    assert_eq!(response.errors.len(), 1, "{response:?}");
    assert_eq!(response.errors[0].message, "invalid ID");
    assert_eq!(stored_node(&schema.store(), id), original);
    assert_eq!(manager.distributions(), 0);
}

#[test]
fn host_address_logs_without_a_tracing_subscriber() {
    const CHILD: &str = "REVIEW_WEB_HOST_ADDRESS_LOG_CHILD";
    struct Logs(Mutex<Vec<String>>);
    impl tracing::log::Log for Logs {
        fn enabled(&self, _: &tracing::log::Metadata<'_>) -> bool {
            true
        }

        fn log(&self, record: &tracing::log::Record<'_>) {
            self.0.lock().unwrap().push(record.args().to_string());
        }

        fn flush(&self) {}
    }
    static LOGS: Logs = Logs(Mutex::new(Vec::new()));
    if std::env::var_os(CHILD).is_none() {
        // The log facade and tracing's subscriber flag are process-wide state.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "graphql::node::host_address::tests::host_address_logs_without_a_tracing_subscriber",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("test result: ok. 1 passed; 0 failed;"),
            "{output:?}"
        );
        return;
    }

    tracing::log::set_logger(&LOGS).unwrap();
    tracing::log::set_max_level(tracing::log::LevelFilter::Info);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let manager = Manager::new(true, true);
            let schema = manager.schema().await;
            let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
            let response = schema
                .execute_as_system_admin(&mutation(id, None, Some("192.0.2.1")))
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            *manager.view.lock().unwrap() = Err("view unavailable".into());
            assert_address_null(&schema, id).await;
            let logs = LOGS.0.lock().unwrap();
            for message in [
                format!("Node {id} (node) host address changed: "),
                "Failed to distribute the host table: ".into(),
                "Failed to read host address for host: ".into(),
            ] {
                let matching: Vec<_> = logs
                    .iter()
                    .filter(|entry| entry.starts_with(&message))
                    .collect();
                assert!(!matching.is_empty(), "{logs:?}");
                for entry in matching {
                    assert!(
                        entry.contains("caller=an unauthenticated caller"),
                        "{entry}"
                    );
                    assert!(entry.contains("role=SystemAdministrator"), "{entry}");
                }
            }
        });
}

#[tokio::test]
async fn view_failure_refuses_update_and_managed_query_but_makes_address_fields_null() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "view_failure_refuses_update_and_managed_query_but_makes_address_fields_null",
    ) {
        return;
    }
    let manager = Manager::new(true, false);
    let schema = manager.schema().await;
    let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
    *manager.view.lock().unwrap() = Err("view unavailable".into());
    for query in [
        mutation(id, None, Some("192.0.2.1")),
        "{ etcHostsManaged }".to_string(),
    ] {
        let response = schema.execute_as_system_admin(&query).await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
        assert_eq!(response.errors[0].message, "view unavailable");
    }
    assert_eq!(stored_node(&schema.store(), id).host_address, None);
    assert_eq!(manager.distributions(), 0);
    for query in [
        format!("{{ node(id: \"{id}\") {{ hostAddress {{ {FIELDS} }} }} }}"),
        format!("{{ nodeStatusList(first: 10) {{ nodes {{ hostAddress {{ {FIELDS} }} }} }} }}"),
    ] {
        let (logs, _guard) = CapturedEvents::start();
        let response = schema.execute_as_system_admin(&query).await;
        assert!(response.errors.is_empty(), "{response:?}");
        let data = response.data.into_json().unwrap();
        let address = if data.get("node").is_some() {
            &data["node"]["hostAddress"]
        } else {
            &data["nodeStatusList"]["nodes"][0]["hostAddress"]
        };
        assert!(address.is_null(), "{data:?}");
        logs.assert_fields(
            "Failed to read host address for host: ",
            "an unauthenticated caller",
            Some("SystemAdministrator"),
        );
        assert!(
            logs.messages()
                .iter()
                .any(|message| message.contains("view unavailable"))
        );
    }
}

#[tokio::test]
async fn default_host_table_methods_report_unsupported() {
    let manager = crate::graphql::MockAgentManager {};
    assert_eq!(
        manager
            .etc_hosts_view(&["host".into()])
            .await
            .unwrap_err()
            .to_string(),
        "Not supported"
    );
    assert_eq!(
        manager
            .distribute_etc_hosts()
            .await
            .unwrap_err()
            .to_string(),
        "Not supported"
    );
}

async fn assert_address_null(schema: &TestSchema, id: u32) {
    let response = schema.execute_as_system_admin(&format!("{{ node(id: \"{id}\") {{ hostAddress {{ {FIELDS} }} }} nodeStatusList(first: 10) {{ nodes {{ hostAddress {{ {FIELDS} }} }} }} }}")).await;
    assert!(response.errors.is_empty(), "{response:?}");
    let data = response.data.into_json().unwrap();
    assert!(data["node"]["hostAddress"].is_null());
    for node in data["nodeStatusList"]["nodes"].as_array().unwrap() {
        assert!(node["hostAddress"].is_null());
    }
}

#[tokio::test]
async fn unmanaged_and_unapplied_addresses_are_null_and_managed_query_is_guarded() {
    let manager = Manager::new(false, false);
    let schema = manager.schema().await;
    let id = put_node(&schema.store(), "node", Some("host"), vec![], vec![]);
    manager
        .view
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .hosts
        .insert("host".into(), host(HostAddressSource::Installer));
    assert_address_null(&schema, id).await;
    for managed in [false, true] {
        manager.view.lock().unwrap().as_mut().unwrap().managed = managed;
        for role in [
            Role::SystemAdministrator,
            Role::SecurityAdministrator,
            Role::SecurityMonitor,
        ] {
            let response = schema
                .execute_as_scoped_user("{ etcHostsManaged }", role, Some(vec![0]))
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({"etcHostsManaged": managed})
            );
        }
    }
    let response = schema
        .execute_as_scoped_user("{ etcHostsManaged }", Role::SecurityManager, Some(vec![0]))
        .await;
    assert_eq!(response.errors.len(), 1);
    let unapplied = put_node(&schema.store(), "draft", None, vec![], vec![]);
    let response = schema
        .execute_as_system_admin(&format!(
            "{{ node(id: \"{unapplied}\") {{ hostAddress {{ address }} }} }}"
        ))
        .await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"node": {"hostAddress": null}})
    );
}

#[tokio::test]
async fn node_and_status_page_map_each_applied_hostname_and_both_block_outcomes() {
    let manager = Manager::new(true, false);
    let schema = manager.schema().await;
    let timestamp = "2026-12-05T01:02:03Z";
    let mut expected = HashMap::new();
    for (name, source, result) in [
        ("installer", HostAddressSource::Installer, None),
        (
            "connected",
            HostAddressSource::Connection,
            Some(Ok(vec![NodeHostsConflict {
                name: "alias".into(),
                existing: "2001:db8::1".parse().unwrap(),
                requested: "192.0.2.10".parse().unwrap(),
            }])),
        ),
        (
            "operator",
            HostAddressSource::Operator,
            Some(Err("host table timed out".into())),
        ),
        ("unknown", HostAddressSource::Connection, None),
    ] {
        let id = put_node(&schema.store(), name, Some(name), vec![], vec![]);
        let mut entry = host(source);
        entry.last_result = result.map(|result| HostsBlockOutcome {
            at: timestamp.parse().unwrap(),
            result,
        });
        if name == "unknown" {
            entry.address = None;
            entry.connection_address = None;
        }
        let block = match name {
            "connected" => {
                json!({"at": timestamp, "applied": true, "error": null, "conflicts": [{"name": "alias", "existing": "2001:db8::1", "requested": "192.0.2.10"}]})
            }
            "operator" => {
                json!({"at": timestamp, "applied": false, "error": "host table timed out", "conflicts": []})
            }
            _ => Value::Null,
        };
        let address = json!({"address": if name == "unknown" { None } else { Some("192.0.2.10") }, "source": name_to_source(source), "connectionAddress": if name == "unknown" { None } else { Some("2001:db8::10") }, "hostsBlock": block});
        expected.insert(id.to_string(), address.clone());
        manager
            .view
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .hosts
            .insert(name.into(), entry);
        let response = schema
            .execute_as_system_admin(&format!(
                "{{ node(id: \"{id}\") {{ hostAddress {{ {FIELDS} }} }} }}"
            ))
            .await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(
            response.data.into_json().unwrap()["node"]["hostAddress"],
            address
        );
    }
    // The case differs from the view's installer key, so byte-exact lookup misses it.
    let missing = put_node(
        &schema.store(),
        "missing",
        Some("Installer"),
        vec![],
        vec![],
    );
    let draft = put_node(&schema.store(), "draft", None, vec![], vec![]);
    expected.insert(missing.to_string(), Value::Null);
    expected.insert(draft.to_string(), Value::Null);
    let response = schema.execute_as_system_admin(&format!("{{ node(id: \"{missing}\") {{ hostAddress {{ {FIELDS} }} }} nodeStatusList(first: 10) {{ nodes {{ id hostAddress {{ {FIELDS} }} }} }} }}")).await;
    assert!(response.errors.is_empty(), "{response:?}");
    let data = response.data.into_json().unwrap();
    assert!(data["node"]["hostAddress"].is_null());
    let nodes = data["nodeStatusList"]["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), expected.len());
    for node in nodes {
        assert_eq!(
            &node["hostAddress"],
            expected.get(node["id"].as_str().unwrap()).unwrap()
        );
    }
}

fn name_to_source(source: HostAddressSource) -> &'static str {
    match source {
        HostAddressSource::Installer => "INSTALLER",
        HostAddressSource::Connection => "CONNECTION",
        HostAddressSource::Operator => "OPERATOR",
    }
}

#[tokio::test]
async fn apply_and_remove_distribute_after_writes_and_before_configuration_notifications() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "apply_and_remove_distribute_after_writes_and_before_configuration_notifications",
    ) {
        return;
    }
    for fail in [false, true] {
        let manager = Manager::new(true, fail);
        let schema = manager.schema().await;
        let mut ids = vec![];
        for apply in ["applyNode", "applyNodeDraft"] {
            let mut agent =
                installed_agent("sensor", review_database::AgentKind::Sensor, None, None);
            agent.draft = Some("value = 1".to_string().try_into().unwrap());
            let id = put_node(&schema.store(), apply, Some(apply), vec![agent], vec![]);
            ids.push(id);
            {
                let node = stored_node(&schema.store(), id);
                let old = review_database::NodeUpdate::from(node.clone());
                let mut draft = review_database::NodeUpdate::from(node);
                draft.profile = None;
                schema.store().node_map().update(id, &old, &draft).unwrap();
            }
            let node = stored_node(&schema.store(), id);
            let selection = if apply == "applyNodeDraft" {
                "{ id }"
            } else {
                ""
            };
            let response = schema
                .execute_as_system_admin(&format!(
                    "mutation {{ {apply}(id: \"{id}\", node: {}) {selection} }}",
                    node_input(&node)
                ))
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            {
                let events = manager.events.lock().unwrap();
                let index = if apply == "applyNode" { 0 } else { 2 };
                let Some(Event::Distribution(nodes)) = events.get(index) else {
                    panic!("distribution missing: {events:?}");
                };
                let stored = nodes.iter().find(|node| node.id == id).unwrap();
                assert_eq!(stored.profile.as_ref().unwrap().hostname, apply);
                assert_eq!(
                    stored
                        .agents
                        .first()
                        .unwrap()
                        .config
                        .as_ref()
                        .unwrap()
                        .to_string(),
                    "value = 1"
                );
                if apply == "applyNode" {
                    assert!(
                        matches!(events.get(1), Some(Event::Notify(key)) if key == "sensor.applyNode"),
                        "{events:?}"
                    );
                } else {
                    assert_eq!(events.len(), 3);
                }
            }
            let node = stored_node(&schema.store(), id);
            let before = manager.distributions();
            let response = schema
                .execute_as_system_admin(&format!(
                    "mutation {{ {apply}(id: \"{id}\", node: {}) {selection} }}",
                    node_input(&node)
                ))
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                manager.distributions(),
                before,
                "no-write apply distributed"
            );
        }
        let (logs, _guard) = CapturedEvents::start();
        let response = schema
            .execute_as_system_admin(&format!(
                "mutation {{ removeNodes(ids: [{}, {}]) }}",
                ids[0], ids[1]
            ))
            .await;
        assert!(response.errors.is_empty(), "{response:?}");
        for name in ["applyNode", "applyNodeDraft"] {
            logs.assert_fields(
                &format!("Node {name} has been deleted"),
                "an unauthenticated caller",
                Some("SystemAdministrator"),
            );
        }
        assert_eq!(manager.distributions(), 3);
        assert!(
            matches!(manager.events.lock().unwrap().last(), Some(Event::Distribution(nodes)) if nodes.is_empty())
        );
    }
}
