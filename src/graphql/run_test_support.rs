//! Test support for the Unsupervised Engine relay: an `AgentManager` that
//! records every train, clone, cancel, run once, start and stop request and
//! can be told to fail them, and the nodes a training definition names.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::Duration,
};

use review_database::{
    Agent, AgentKind, AgentStatus, ExternalService, ExternalServiceKind, ExternalServiceStatus,
    Lifecycle, ModelInstance, Node, NodeProfile, NodeUpdate, RunId, Store, event::Direction,
};
use tokio::sync::Notify;

use super::{TestSchema, customer_access::event_sensor_names};
use crate::backend::{DataStoreReadEndpoint, EngineRefused};

/// The port of `publish_srv_addr` in every test Data Store's draft.
pub(super) const PUBLISH_PORT: u16 = 38_371;

/// A request the relay received.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum RelayCall {
    Train {
        agent_lookup_key: String,
        run_id: RunId,
        model: String,
        definition: String,
    },
    Clone {
        agent_lookup_key: String,
        run_id: RunId,
        source: String,
        target_name: String,
        strip_events: bool,
    },
    Cancel {
        agent_lookup_key: String,
        run_id: RunId,
    },
    RunDetectorOnce {
        agent_lookup_key: String,
        detector_id: i32,
    },
    StartEngineInstance {
        node_id: u32,
        agent_key: String,
    },
    StopEngineInstance {
        node_id: u32,
        agent_key: String,
    },
}

/// How the relay answers a request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) enum RelayAnswer {
    /// The instance accepted the request.
    #[default]
    Accepted,
    /// The instance received the request and refused it with the reason.
    Refused(String),
    /// The request did not reach the instance.
    Unreachable,
}

/// A pause of the next Data Store endpoint lookup.
#[derive(Default)]
pub(super) struct Pause {
    /// Notified once the paused lookup has started.
    pub(super) entered: Notify,
    /// Notified to let the paused lookup return.
    pub(super) release: Notify,
}

/// The state a [`Relay`] shares with the test that drives it.
#[derive(Default)]
struct RelayState {
    calls: Mutex<Vec<RelayCall>>,
    answer: Mutex<RelayAnswer>,
    /// Whether a failed request is ended as failed by the relay itself, as
    /// aicers/review does, before it returns.
    ends_runs: Mutex<bool>,
    /// The addresses each `(hostname, instance)` Data Store resolves to.
    endpoints: Mutex<HashMap<(String, u32), Vec<IpAddr>>>,
    endpoint_pause: Mutex<Option<Arc<Pause>>>,
    /// The online agents `online_apps_by_host_id` returns.
    online_apps: Mutex<HashMap<String, Vec<(String, String)>>>,
    store: OnceLock<Arc<RwLock<Store>>>,
}

/// The handle a test drives a recording relay with.
#[derive(Clone, Default)]
pub(super) struct Relay(Arc<RelayState>);

impl Relay {
    /// Returns every request received, in order.
    pub(super) fn calls(&self) -> Vec<RelayCall> {
        lock(&self.0.calls).clone()
    }

    /// Makes every later request answer `answer`.
    pub(super) fn answer_with(&self, answer: RelayAnswer) {
        *lock(&self.0.answer) = answer;
    }

    /// Makes the relay end a failed run itself before returning.
    pub(super) fn end_failed_runs(&self) {
        *lock(&self.0.ends_runs) = true;
    }

    /// Makes `online_apps_by_host_id` list the agents of `instance` as online
    /// on `hostname`, keyed by their agent lookup keys.
    pub(super) fn set_online(&self, hostname: &str, instances: &[&ModelInstance]) {
        let apps = instances
            .iter()
            .map(|instance| {
                (
                    super::gen_agent_lookup_key(&instance.agent_key, hostname),
                    instance.agent_key.clone(),
                )
            })
            .collect();
        lock(&self.0.online_apps).insert(hostname.to_string(), apps);
    }

    /// Makes the Data Store `instance` on `hostname` resolve to `addrs`.
    pub(super) fn resolve(&self, hostname: &str, instance: u32, addrs: &[&str]) {
        lock(&self.0.endpoints).insert(
            (hostname.to_string(), instance),
            addrs
                .iter()
                .map(|addr| addr.parse().expect("a literal address"))
                .collect(),
        );
    }

    /// Holds the next Data Store endpoint lookup until `release` is notified.
    pub(super) fn pause_next_lookup(&self) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        *lock(&self.0.endpoint_pause) = Some(pause.clone());
        pause
    }

    /// Records `call` and answers it; a failed request of the run `run_id`
    /// is ended as failed first if the relay ends failed runs. A request that
    /// carries no run passes `None`.
    fn record(&self, call: RelayCall, run_id: Option<RunId>) -> Result<(), anyhow::Error> {
        lock(&self.0.calls).push(call);
        let answer = lock(&self.0.answer).clone();
        let error = match answer {
            RelayAnswer::Accepted => return Ok(()),
            RelayAnswer::Refused(reason) => anyhow::Error::new(EngineRefused { reason }),
            RelayAnswer::Unreachable => anyhow::anyhow!("no live connection"),
        };
        if let Some(run_id) = run_id
            && *lock(&self.0.ends_runs)
        {
            let store = self.0.store.get().expect("the store is set");
            store
                .read()
                .expect("not poisoned")
                .fail_run(run_id, &error.to_string())
                .expect("the relay ends an active run");
        }
        Err(error)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .expect("no test thread panics while holding the lock")
}

impl_test_agent_manager! { Relay {
    async fn online_apps_by_host_id(
        &self,
    ) -> Result<HashMap<String, Vec<(String, String)>>, anyhow::Error> {
        Ok(lock(&self.0.online_apps).clone())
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

    async fn ping(&self, hostname: &str) -> Result<Duration, anyhow::Error> {
        anyhow::bail!("{hostname} is unreachable")
    }

    async fn update_config(&self, agent_lookup_key: &str) -> Result<(), anyhow::Error> {
        anyhow::bail!("{agent_lookup_key} is unreachable")
    }

    async fn data_store_read_endpoint(
        &self,
        hostname: &str,
        instance: u32,
    ) -> Result<DataStoreReadEndpoint, anyhow::Error> {
        let pause = lock(&self.0.endpoint_pause).take();
        if let Some(pause) = pause {
            pause.entered.notify_one();
            pause.release.notified().await;
        }
        let addrs = lock(&self.0.endpoints)
            .get(&(hostname.to_string(), instance))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{hostname} does not resolve"))?;
        Ok(DataStoreReadEndpoint {
            server_name: format!("{instance:03}.giganto.{hostname}"),
            port: 8443,
            addrs,
        })
    }

    async fn train_model(
        &self,
        agent_lookup_key: &str,
        run_id: RunId,
        model: &str,
        definition: &str,
    ) -> Result<(), anyhow::Error> {
        self.record(
            RelayCall::Train {
                agent_lookup_key: agent_lookup_key.to_string(),
                run_id,
                model: model.to_string(),
                definition: definition.to_string(),
            },
            Some(run_id),
        )
    }

    async fn clone_model(
        &self,
        agent_lookup_key: &str,
        run_id: RunId,
        source: &str,
        target_name: &str,
        strip_events: bool,
    ) -> Result<(), anyhow::Error> {
        self.record(
            RelayCall::Clone {
                agent_lookup_key: agent_lookup_key.to_string(),
                run_id,
                source: source.to_string(),
                target_name: target_name.to_string(),
                strip_events,
            },
            Some(run_id),
        )
    }

    async fn cancel_run(&self, agent_lookup_key: &str, run_id: RunId) -> Result<(), anyhow::Error> {
        self.record(
            RelayCall::Cancel {
                agent_lookup_key: agent_lookup_key.to_string(),
                run_id,
            },
            Some(run_id),
        )
    }

    async fn run_detector_once(
        &self,
        agent_lookup_key: &str,
        detector_id: i32,
    ) -> Result<(), anyhow::Error> {
        self.record(
            RelayCall::RunDetectorOnce {
                agent_lookup_key: agent_lookup_key.to_string(),
                detector_id,
            },
            None,
        )
    }

    async fn start_engine_instance(
        &self,
        node_id: u32,
        agent_key: &str,
    ) -> Result<(), anyhow::Error> {
        self.record(
            RelayCall::StartEngineInstance {
                node_id,
                agent_key: agent_key.to_string(),
            },
            None,
        )
    }

    async fn stop_engine_instance(
        &self,
        node_id: u32,
        agent_key: &str,
    ) -> Result<(), anyhow::Error> {
        self.record(
            RelayCall::StopEngineInstance {
                node_id,
                agent_key: agent_key.to_string(),
            },
            None,
        )
    }
} }

/// Returns a schema whose agent manager is a recording relay, and the relay.
pub(super) async fn relay_schema() -> (TestSchema, Relay) {
    let relay = Relay::default();
    let schema = TestSchema::new_with_params(Arc::new(relay.clone()), None).await;
    relay
        .0
        .store
        .set(schema.store.clone())
        .unwrap_or_else(|_| panic!("the store is set once"));
    (schema, relay)
}

fn agent(key: &str, kind: AgentKind, instance: Option<u32>) -> Agent {
    Agent {
        node_id: u32::MAX,
        key: key.to_string(),
        kind,
        status: AgentStatus::Enabled,
        config: None,
        draft: None,
        installed_version: instance.map(|_| "1.0.0".to_string()),
        installed_commit: instance.map(|_| "abcdef".to_string()),
        lifecycle: if instance.is_some() {
            Lifecycle::Running
        } else {
            Lifecycle::NotInstalled
        },
        bound_addrs: vec![],
        instance,
        run_as_root: false,
        run_as_root_draft: None,
        privilege_profile: None,
    }
}

fn put_node(
    store: &Store,
    customer_id: u32,
    hostname: &str,
    agents: Vec<Agent>,
    external_services: Vec<ExternalService>,
) -> u32 {
    put_named_node(
        store,
        customer_id,
        hostname,
        hostname,
        agents,
        external_services,
    )
}

/// Stores a node named `name` whose applied hostname is `hostname`.
fn put_named_node(
    store: &Store,
    customer_id: u32,
    name: &str,
    hostname: &str,
    agents: Vec<Agent>,
    external_services: Vec<ExternalService>,
) -> u32 {
    let profile = NodeProfile {
        customer_id,
        description: String::new(),
        hostname: hostname.to_string(),
    };
    let node = Node {
        host_address: None,
        id: u32::MAX,
        name: name.to_string(),
        name_draft: Some(name.to_string()),
        profile: Some(profile.clone()),
        profile_draft: Some(profile),
        agents,
        external_services,
        creation_time: jiff::Timestamp::now(),
    };
    store.node_map().put(&node).expect("insert node")
}

/// Stores a node of `customer_id` at `hostname` running a sensor, and returns
/// its source name.
pub(super) fn insert_sensor_node(store: &Store, customer_id: u32, hostname: &str) -> String {
    put_node(
        store,
        customer_id,
        hostname,
        vec![agent("001.piglet", AgentKind::Sensor, None)],
        vec![],
    );
    format!("piglet.{hostname}")
}

/// Stores a node of `customer_id` at `hostname` running a Log Collector, and
/// returns its source name.
pub(super) fn insert_log_collector_node(store: &Store, customer_id: u32, hostname: &str) -> String {
    put_node(
        store,
        customer_id,
        hostname,
        vec![agent("001.reproduce", AgentKind::LogCollector, None)],
        vec![],
    );
    format!("reproduce.{hostname}")
}

/// Stores a node of `customer_id` at `hostname` running an installed Data
/// Store instance 1 that publishes on [`PUBLISH_PORT`], and returns the Data
/// Store's name.
pub(super) fn insert_data_store_node(store: &Store, customer_id: u32, hostname: &str) -> String {
    insert_named_data_store_node(store, customer_id, hostname, hostname)
}

/// Stores a node named `name` whose applied hostname is `hostname`, running
/// the Data Store [`insert_data_store_node`] stores, and returns the Data
/// Store's name.
pub(super) fn insert_named_data_store_node(
    store: &Store,
    customer_id: u32,
    name: &str,
    hostname: &str,
) -> String {
    let service = ExternalService {
        node_id: u32::MAX,
        key: format!("giganto1@{hostname}"),
        kind: ExternalServiceKind::DataStore,
        status: ExternalServiceStatus::Enabled,
        draft: Some(
            format!("publish_srv_addr = \"0.0.0.0:{PUBLISH_PORT}\"\n")
                .try_into()
                .expect("valid toml"),
        ),
        installed_version: Some("1.0.0".to_string()),
        installed_commit: Some("abcdef".to_string()),
        lifecycle: Lifecycle::Running,
        bound_addrs: vec![],
        instance: Some(1),
        applied_config_digest: None,
        applied_listen_port: None,
    };
    put_named_node(store, customer_id, name, hostname, vec![], vec![service]);
    format!("001.giganto.{hostname}")
}

/// Stores a node of `customer_id` at `hostname` with an installed
/// Unsupervised Engine instance `agent_key`, and returns the instance.
pub(super) fn insert_engine_instance(
    store: &Store,
    customer_id: u32,
    hostname: &str,
    agent_key: &str,
) -> ModelInstance {
    insert_agent_node(
        store,
        customer_id,
        hostname,
        agent_key,
        AgentKind::Unsupervised,
        Some(1),
    )
}

/// Stores a node of `customer_id` at `hostname` with one agent `agent_key`
/// of `kind`, installed as `instance` if that is `Some`, and returns the node
/// id and the agent key.
pub(super) fn insert_agent_node(
    store: &Store,
    customer_id: u32,
    hostname: &str,
    agent_key: &str,
    kind: AgentKind,
    instance: Option<u32>,
) -> ModelInstance {
    let node_id = put_node(
        store,
        customer_id,
        hostname,
        vec![agent(agent_key, kind, instance)],
        vec![],
    );
    ModelInstance {
        node_id,
        agent_key: agent_key.to_string(),
    }
}

/// Returns the node whose events carry the sensor name `sensor`.
fn sensor_node(store: &Store, sensor: &str) -> Node {
    store
        .node_map()
        .iter(Direction::Forward, None)
        .map(|node| node.expect("read node"))
        .find(|node| event_sensor_names(node).iter().any(|name| name == sensor))
        .expect("the sensor's node")
}

/// Returns since when `sensor` belongs to `customer_id`, which has it now.
fn belongs_since(store: &Store, sensor: &str, customer_id: u32) -> jiff::Timestamp {
    let owned = store
        .sensor_customers_map()
        .parts(customer_id, sensor, 0..i64::MAX)
        .expect("read the history of the sensor");
    let since = owned.parts.last().expect("the customer has it").start;
    jiff::Timestamp::from_nanosecond(since.into()).expect("a time")
}

/// Moves the node of `sensor` to `customer_id` through the store, which
/// refuses no move, and returns the time of the move.
pub(super) fn move_sensor_in_store(
    store: &Store,
    sensor: &str,
    customer_id: u32,
) -> jiff::Timestamp {
    let node = sensor_node(store, sensor);
    let old = NodeUpdate::from(node.clone());
    let mut new = NodeUpdate::from(node.clone());
    for profile in [&mut new.profile, &mut new.profile_draft]
        .into_iter()
        .flatten()
    {
        profile.customer_id = customer_id;
    }
    store
        .node_map()
        .update(node.id, &old, &new)
        .expect("move the node");
    belongs_since(store, sensor, customer_id)
}

/// Moves the node of `sensor`, stored by [`insert_sensor_node`], to
/// `customer_id` by saving and applying it as a System Administrator, and
/// returns the time of the move.
pub(super) async fn move_sensor(
    schema: &TestSchema,
    sensor: &str,
    customer_id: u32,
) -> jiff::Timestamp {
    let node = sensor_node(&schema.store(), sensor);
    let name = &node.name;
    let applied = node.profile.as_ref().expect("an applied profile");
    let hostname = &applied.hostname;
    let from = applied.customer_id;
    let text = |config: Option<&str>| config.map_or("null", |_| "\"\"");
    let agent = node.agents.first().expect("the sensor's agent");
    let config = text(agent.config.as_ref().map(AsRef::as_ref));
    let draft = text(agent.draft.as_ref().map(AsRef::as_ref));
    let profile = |customer_id: u32| {
        format!(r#"{{ customerId: "{customer_id}", description: "", hostname: "{hostname}" }}"#)
    };
    let input = |customer_id: u32, draft: &str| {
        format!(
            r#"{{ name: "{name}", nameDraft: "{name}", profile: {}, profileDraft: {},
                agents: [{{ kind: SENSOR, key: "001.piglet", status: ENABLED,
                    config: {config}, draft: {draft} }}],
                externalServices: [] }}"#,
            profile(from),
            profile(customer_id),
        )
    };
    // An agent without a draft would be removed by the apply.
    let save = format!(
        r#"mutation {{ updateNodeDraft(id: "{}", old: {}, new: {{
            nameDraft: "{name}", profileDraft: {},
            agents: [{{ kind: SENSOR, key: "001.piglet", status: ENABLED, draft: "" }}],
            externalServices: [] }}) }}"#,
        node.id,
        input(from, draft),
        profile(customer_id),
    );
    let apply = format!(
        r#"mutation {{ applyNodeDraft(id: "{}", node: {}) {{ id }} }}"#,
        node.id,
        input(customer_id, "\"\""),
    );
    for query in [save, apply] {
        let res = schema.execute_as_system_admin(&query).await;
        assert!(res.errors.is_empty(), "{query}: {res:?}");
    }
    belongs_since(&schema.store(), sensor, customer_id)
}

/// Marks a restored sensor through the public confirmation workflow, answering
/// all other sensors as correct. Returns the store's effective move boundary.
pub(crate) fn mark_restored_sensor(store: &Store, sensor: &str, moved: Option<i64>) -> i64 {
    let restored = jiff::Timestamp::now();
    let backup = moved.map_or(restored, |time| {
        review_database::timestamp::from_i64_nanos(time).unwrap()
    });
    store.record_restore(restored, backup).unwrap();
    for confirmation in store.sensor_confirmations().unwrap() {
        let answer = if confirmation.sensor == sensor {
            review_database::SensorAnswer::Moved(moved)
        } else {
            review_database::SensorAnswer::Correct
        };
        store.answer_sensor(&confirmation.sensor, answer).unwrap();
    }
    store.release_confirmation_mode().unwrap();
    store
        .marked_sensors()
        .unwrap()
        .into_iter()
        .find(|mark| mark.sensor == sensor)
        .unwrap()
        .since
}
