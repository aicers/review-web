//! Tests of who works with the traffic filter rules of a host, and of what
//! becomes of them when a write changes or removes the host's node.
//!
//! The Sensor rows have no instance number, so the installed-instance guard,
//! which refuses a hostname change or a removal of a node holding one, never
//! answers first unless a test asks for it.

use std::sync::{Arc, Mutex};

use ipnet::IpNet;
use review_database::{AgentKind, ExternalServiceKind, NodeProfile};
use tokio::sync::Notify;

use super::test_support::{
    installed_agent, installed_service, node_draft_input, node_input, stored_node,
};
use crate::graphql::{Role, TestSchema, logging_test_support::CapturedEvents};

const HOST_A: &str = "a.example.com";
const HOST_B: &str = "b.example.com";
/// A host name no applied profile has.
const UNUSED: &str = "unused.example.com";
const NETWORK: &str = "10.0.0.0/8";
/// The two ways of applying a node.
const APPLIES: [&str; 2] = ["applyNode", "applyNodeDraft"];

/// How the Sensors answer a list of rules.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sensor {
    Connected,
    NotConnected,
    Refusing,
}

const SENSORS: [Sensor; 3] = [Sensor::Connected, Sensor::NotConnected, Sensor::Refusing];

/// One list of rules sent: the host name and the networks, in no order.
type Sent = (String, Vec<IpNet>);

/// An `AgentManager` that records the lists of rules it was asked to send,
/// also those that then fail.
struct RulesManager {
    sensor: Sensor,
    sent: Arc<Mutex<Vec<Sent>>>,
    /// The pause of the first list, until that list takes it.
    pause: Mutex<Option<Arc<Pause>>>,
}

#[derive(Default)]
struct Pause {
    /// Notified once the paused list has been recorded.
    entered: Notify,
    /// Notified to let the paused sending return.
    release: Notify,
}

impl_test_agent_manager! { RulesManager {
    async fn update_traffic_filter_rules(
        &self,
        host: &str,
        rules: &[(IpNet, Option<Vec<u16>>, Option<Vec<u16>>)],
    ) -> Result<(), anyhow::Error> {
        self.sent
            .lock()
            .unwrap()
            .push((host.to_string(), rules.iter().map(|rule| rule.0).collect()));
        let pause = self.pause.lock().unwrap().take();
        if let Some(pause) = pause {
            pause.entered.notify_one();
            pause.release.notified().await;
        }
        match self.sensor {
            Sensor::Connected => Ok(()),
            Sensor::NotConnected => anyhow::bail!("{host} is not connected"),
            Sensor::Refusing => anyhow::bail!("{host} refused the rules"),
        }
    }
} }

struct Fixture {
    schema: TestSchema,
    sent: Arc<Mutex<Vec<Sent>>>,
}

impl Fixture {
    async fn new(sensor: Sensor) -> Self {
        Self::with_pause(sensor, None).await
    }

    /// Builds a schema whose first sending waits until it is released.
    async fn paused() -> (Self, Arc<Pause>) {
        let pause = Arc::new(Pause::default());
        let fixture = Self::with_pause(Sensor::Connected, Some(Arc::clone(&pause))).await;
        (fixture, pause)
    }

    async fn with_pause(sensor: Sensor, pause: Option<Arc<Pause>>) -> Self {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let manager = RulesManager {
            sensor,
            sent: Arc::clone(&sent),
            pause: Mutex::new(pause),
        };
        Self {
            schema: TestSchema::new_with_params(Arc::new(manager), None).await,
            sent,
        }
    }

    /// Stores a node with the applied `profile` and the draft `profile_draft`,
    /// holding `agents`.
    fn put(
        &self,
        name: &str,
        profile: Option<NodeProfile>,
        profile_draft: Option<NodeProfile>,
        agents: Vec<review_database::Agent>,
    ) -> u32 {
        let node = review_database::Node {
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
        self.schema.store().node_map().put(&node).unwrap()
    }

    /// Stores a node of `customer_id` at `hostname` with a Sensor.
    fn put_applied(&self, customer_id: u32, hostname: &str) -> u32 {
        let applied = Some(profile(customer_id, hostname));
        self.put(hostname, applied.clone(), applied, vec![sensor()])
    }

    /// Stores a rule for each of `hostnames`, whether or not it has a node.
    fn add_rules(&self, hostnames: &[&str]) {
        let store = self.schema.store();
        for hostname in hostnames {
            store
                .traffic_filter_map()
                .add_rules(hostname, NETWORK.parse().unwrap(), None, None, None)
                .unwrap();
        }
    }

    /// Returns the hosts with stored rules, each with its networks and whether
    /// the rules were marked as applied.
    fn stored(&self) -> Vec<(String, Vec<IpNet>, bool)> {
        self.schema
            .store()
            .traffic_filter_map()
            .get_list(&None::<Vec<String>>)
            .unwrap()
            .unwrap_or_default()
            .into_iter()
            .map(|filter| {
                let mut networks: Vec<_> = filter.rules.keys().copied().collect();
                networks.sort_unstable();
                (filter.host_fqdn, networks, filter.update_time.is_some())
            })
            .collect()
    }

    fn hosts_with_rules(&self) -> Vec<String> {
        self.stored().into_iter().map(|(host, _, _)| host).collect()
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }

    async fn execute(&self, query: &str, customers: Option<&[u32]>) -> async_graphql::Response {
        self.schema
            .execute_as_scoped_user(
                query,
                Role::SecurityAdministrator,
                customers.map(<[u32]>::to_vec),
            )
            .await
    }

    /// Applies the stored drafts of node `id` with `mutation`.
    async fn apply(&self, mutation: &str, id: u32) -> async_graphql::Response {
        let node = stored_node(&self.schema.store(), id);
        self.execute(&apply_query(mutation, id, &node), None).await
    }

    async fn remove(&self, ids: &[u32]) -> async_graphql::Response {
        self.execute(&remove_query(ids), None).await
    }

    /// Waits until `count` operations hold or wait for the traffic filters
    /// lock.
    async fn wait_for_lock_users(&self, count: usize) {
        while self.schema.traffic_filters_lock_users() < count {
            tokio::task::yield_now().await;
        }
    }
}

fn profile(customer_id: u32, hostname: &str) -> NodeProfile {
    NodeProfile {
        customer_id,
        description: String::new(),
        hostname: hostname.to_string(),
    }
}

fn sensor() -> review_database::Agent {
    installed_agent("001.piglet", AgentKind::Sensor, None, None)
}

fn empty_list(hostname: &str) -> Sent {
    (hostname.to_string(), vec![])
}

fn apply_query(mutation: &str, id: u32, node: &review_database::Node) -> String {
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

fn remove_query(ids: &[u32]) -> String {
    format!("mutation {{ removeNodes(ids: {ids:?}) }}")
}

fn insert_rule(hostname: &str, network: &str) -> String {
    format!(
        "mutation {{ insertTrafficFilterRules(hostFqdn: \"{hostname}\", network: \"{network}\") }}"
    )
}

fn apply_rules(hostnames: &[&str]) -> String {
    format!("mutation {{ applyTrafficFilterRules(hostFqdns: {hostnames:?}) }}")
}

/// Returns one request of each query and mutation for `hostname`, which the
/// caller may make one after the other once a rule for [`NETWORK`] is stored.
fn requests(hostname: &str) -> [String; 6] {
    [
        format!("{{ trafficFilterList(hostFqdns: [\"{hostname}\"]) {{ hostFqdn }} }}"),
        insert_rule(hostname, "192.168.0.0/16"),
        format!(
            "mutation {{ updateTrafficFilterRules(hostFqdn: \"{hostname}\", \
             network: \"{NETWORK}\", tcpPorts: [80]) }}"
        ),
        format!(
            "mutation {{ removeTrafficFilterRules(hostFqdn: \"{hostname}\", \
             networks: [\"192.168.0.0/16\"]) }}"
        ),
        apply_rules(&[hostname]),
        format!("mutation {{ clearTrafficFilterRules(hostFqdn: \"{hostname}\") }}"),
    ]
}

fn assert_ok(response: &async_graphql::Response) {
    assert!(response.errors.is_empty(), "{:?}", response.errors);
}

fn assert_forbidden(response: &async_graphql::Response) {
    assert_eq!(response.errors.len(), 1, "{response:?}");
    assert_eq!(response.errors[0].message, "Forbidden");
}

/// Asserts that a write was refused for an installed instance.
fn assert_installed(response: &async_graphql::Response) {
    assert_eq!(response.errors.len(), 1, "{response:?}");
    let message = &response.errors[0].message;
    assert!(message.contains("installed instance"), "{message}");
}

/// Returns a fixture with a host of customer 7, one of customer 8 and one only
/// a draft of customer 7 names, and with rules for each and for an unknown
/// host.
async fn two_customers() -> (Fixture, [&'static str; 4]) {
    const DRAFT: &str = "draft.example.com";
    let fixture = Fixture::new(Sensor::Connected).await;
    fixture.put_applied(7, HOST_A);
    fixture.put_applied(8, HOST_B);
    fixture.put("draft", None, Some(profile(7, DRAFT)), vec![sensor()]);
    let hosts = [HOST_A, HOST_B, DRAFT, UNUSED];
    fixture.add_rules(&hosts);
    (fixture, hosts)
}

#[tokio::test]
async fn each_request_is_answered_for_the_hosts_of_the_callers_customers_only() {
    let callers: [(Option<&[u32]>, &[&str]); 4] = [
        (Some(&[]), &[]),
        (Some(&[7]), &[HOST_A]),
        (Some(&[7, 8]), &[HOST_A, HOST_B]),
        (None, &[HOST_A, HOST_B, "draft.example.com", UNUSED]),
    ];
    for (customers, answered) in callers {
        let (fixture, hosts) = two_customers().await;
        let before = fixture.stored();
        for host in hosts.iter().filter(|host| !answered.contains(host)) {
            for request in requests(host) {
                assert_forbidden(&fixture.execute(&request, customers).await);
            }
        }
        assert_eq!(fixture.stored(), before, "{customers:?}");
        assert_eq!(fixture.sent(), []);

        for host in answered {
            for request in requests(host) {
                let response = fixture.execute(&request, customers).await;
                assert!(
                    response.errors.is_empty(),
                    "{customers:?} {request}: {:?}",
                    response.errors
                );
            }
        }
        let left: Vec<_> = before
            .into_iter()
            .filter(|(host, _, _)| !answered.contains(&host.as_str()))
            .collect();
        assert_eq!(fixture.stored(), left, "{customers:?}");
        let sent: Vec<_> = answered
            .iter()
            .map(|host| ((*host).to_string(), vec![NETWORK.parse().unwrap()]))
            .collect();
        assert_eq!(fixture.sent(), sent, "{customers:?}");
    }
}

#[tokio::test]
async fn the_list_without_host_names_holds_the_hosts_of_the_callers_customers_only() {
    const LIST: &str = "{ trafficFilterList { hostFqdn } }";
    let (fixture, _) = two_customers().await;
    // A host of customer 7 without rules is not listed.
    fixture.put_applied(7, "none.example.com");

    for (customers, expected) in [
        (
            Some(&[7][..]),
            r#"{trafficFilterList: [{hostFqdn: "a.example.com"}]}"#,
        ),
        (
            Some(&[7, 8]),
            r#"{trafficFilterList: [{hostFqdn: "a.example.com"}, {hostFqdn: "b.example.com"}]}"#,
        ),
        (Some(&[9]), "{trafficFilterList: null}"),
        (Some(&[]), "{trafficFilterList: null}"),
        (
            None,
            r#"{trafficFilterList: [{hostFqdn: "a.example.com"}, {hostFqdn: "b.example.com"}, {hostFqdn: "draft.example.com"}, {hostFqdn: "unused.example.com"}]}"#,
        ),
    ] {
        let response = fixture.execute(LIST, customers).await;
        assert_ok(&response);
        assert_eq!(response.data.to_string(), expected, "{customers:?}");
    }

    // One host that is not theirs refuses the whole request.
    let both =
        format!("{{ trafficFilterList(hostFqdns: [\"{HOST_A}\", \"{HOST_B}\"]) {{ hostFqdn }} }}");
    assert_forbidden(&fixture.execute(&both, Some(&[7])).await);
    assert_ok(&fixture.execute(&both, Some(&[7, 8])).await);

    // None of customer 7's hosts has any rules, while others do.
    fixture
        .schema
        .store()
        .traffic_filter_map()
        .remove(HOST_A)
        .unwrap();
    let response = fixture.execute(LIST, Some(&[7])).await;
    assert_ok(&response);
    assert_eq!(response.data.to_string(), "{trafficFilterList: null}");
}

#[tokio::test]
async fn applying_the_rules_of_several_hosts_sends_all_or_nothing() {
    let (fixture, _) = two_customers().await;
    let before = fixture.stored();
    assert_forbidden(
        &fixture
            .execute(&apply_rules(&[HOST_A, HOST_B]), Some(&[7]))
            .await,
    );
    assert_eq!(fixture.sent(), []);
    assert_eq!(fixture.stored(), before);

    assert_ok(
        &fixture
            .execute(&apply_rules(&[HOST_A, HOST_B]), Some(&[7, 8]))
            .await,
    );
    let network: IpNet = NETWORK.parse().unwrap();
    assert_eq!(
        fixture.sent(),
        [
            (HOST_A.to_string(), vec![network]),
            (HOST_B.to_string(), vec![network])
        ]
    );
}

#[tokio::test]
async fn a_node_that_changes_customers_leaves_its_rules() {
    for mutation in APPLIES {
        for sensor_state in SENSORS {
            let fixture = Fixture::new(sensor_state).await;
            let id = fixture.put(
                "a",
                Some(profile(7, HOST_A)),
                Some(profile(8, HOST_A)),
                vec![sensor()],
            );
            fixture.put_applied(7, HOST_B);
            fixture.add_rules(&[HOST_A, HOST_B]);

            assert_ok(&fixture.apply(mutation, id).await);
            assert_eq!(fixture.hosts_with_rules(), [HOST_B]);
            assert_eq!(
                fixture.sent(),
                [empty_list(HOST_A)],
                "{mutation} {sensor_state:?}"
            );

            // The host is the new customer's from here on.
            let insert = insert_rule(HOST_A, NETWORK);
            assert_forbidden(&fixture.execute(&insert, Some(&[7])).await);
            assert_ok(&fixture.execute(&insert, Some(&[8])).await);
            assert_eq!(fixture.hosts_with_rules(), [HOST_A, HOST_B]);
        }
    }
}

#[tokio::test]
async fn a_node_that_changes_host_names_leaves_the_rules_of_both() {
    for mutation in APPLIES {
        for sensor_state in SENSORS {
            let fixture = Fixture::new(sensor_state).await;
            let id = fixture.put(
                "a",
                Some(profile(7, HOST_A)),
                Some(profile(7, HOST_B)),
                vec![sensor()],
            );
            fixture.add_rules(&[HOST_A, HOST_B, UNUSED]);

            assert_ok(&fixture.apply(mutation, id).await);
            assert_eq!(fixture.hosts_with_rules(), [UNUSED]);
            assert_eq!(
                fixture.sent(),
                [empty_list(HOST_A)],
                "{mutation} {sensor_state:?}"
            );
            assert_ok(
                &fixture
                    .execute(&insert_rule(HOST_B, NETWORK), Some(&[7]))
                    .await,
            );
        }
    }
}

#[tokio::test]
async fn a_removed_node_leaves_its_rules() {
    for sensor_state in SENSORS {
        let fixture = Fixture::new(sensor_state).await;
        let a = fixture.put_applied(7, HOST_A);
        let b = fixture.put_applied(8, HOST_B);
        fixture.add_rules(&[HOST_A, UNUSED]);

        // Customer 8's Sensor is sent the list although it had no rules.
        assert_ok(&fixture.remove(&[a, b]).await);
        assert_eq!(fixture.hosts_with_rules(), [UNUSED]);
        assert_eq!(
            fixture.sent(),
            [empty_list(HOST_A), empty_list(HOST_B)],
            "{sensor_state:?}"
        );
    }
}

#[tokio::test]
async fn a_removal_that_stops_midway_handles_the_removed_nodes() {
    let fixture = Fixture::new(Sensor::Connected).await;
    let a = fixture.put_applied(7, HOST_A);
    let b = fixture.put_applied(7, HOST_B);
    fixture.add_rules(&[HOST_A, HOST_B]);

    // The second removal of the same node fails, before the third.
    let response = fixture.remove(&[a, a, b]).await;
    assert_eq!(response.errors.len(), 1);
    let store = fixture.schema.store();
    assert!(store.node_map().get_by_id(a).unwrap().is_none());
    assert!(store.node_map().get_by_id(b).unwrap().is_some());
    drop(store);
    assert_eq!(fixture.hosts_with_rules(), [HOST_B]);
    assert_eq!(fixture.sent(), [empty_list(HOST_A)]);
}

#[tokio::test]
async fn a_sensor_the_write_itself_removes_is_sent_the_empty_list() {
    let fixture = Fixture::new(Sensor::Connected).await;
    let mut agent = sensor();
    agent.config = Some("test = 'toml'".to_string().try_into().unwrap());
    let id = fixture.put(
        "a",
        Some(profile(7, HOST_A)),
        Some(profile(8, HOST_A)),
        vec![agent],
    );
    assert_ok(&fixture.apply("applyNode", id).await);
    assert_eq!(stored_node(&fixture.schema.store(), id).agents, []);
    assert_eq!(fixture.sent(), [empty_list(HOST_A)]);
}

#[tokio::test]
async fn a_node_that_takes_its_first_host_name_has_no_rules() {
    for (agents, sent) in [
        (vec![], vec![]),
        // The only name such a Sensor can be connected under.
        (vec![sensor()], vec![empty_list(HOST_A)]),
    ] {
        let fixture = Fixture::new(Sensor::Connected).await;
        let id = fixture.put("a", None, Some(profile(7, HOST_A)), agents);
        fixture.add_rules(&[HOST_A]);
        assert_ok(&fixture.apply("applyNode", id).await);
        assert_eq!(fixture.hosts_with_rules(), Vec::<String>::new());
        assert_eq!(fixture.sent(), sent);
    }
}

#[tokio::test]
async fn a_write_that_keeps_customer_and_host_name_keeps_the_rules() {
    let fixture = Fixture::new(Sensor::Connected).await;
    let id = fixture.put_applied(7, HOST_A);
    fixture.add_rules(&[HOST_A, HOST_B]);
    let before = fixture.stored();

    // Only the draft moves the node.
    let node = stored_node(&fixture.schema.store(), id);
    let mut draft = node.clone();
    draft.profile_draft = Some(profile(8, HOST_B));
    let update = |old: &review_database::Node, new: &review_database::Node| {
        format!(
            "mutation {{ updateNodeDraft(id: \"{id}\", old: {}, new: {}) }}",
            node_input(old),
            node_draft_input(new, true, true)
        )
    };
    assert_ok(&fixture.execute(&update(&node, &draft), None).await);

    // The name, the description and the services change, and are applied.
    let old = stored_node(&fixture.schema.store(), id);
    let mut draft = old.clone();
    draft.name_draft = Some("renamed".to_string());
    draft.profile_draft = Some(NodeProfile {
        description: "edited".to_string(),
        ..profile(7, HOST_A)
    });
    draft.external_services = vec![installed_service(
        "001.giganto",
        ExternalServiceKind::DataStore,
        Some(""),
        None,
    )];
    assert_ok(&fixture.execute(&update(&old, &draft), None).await);
    for mutation in APPLIES {
        assert_ok(&fixture.apply(mutation, id).await);
    }
    let applied = stored_node(&fixture.schema.store(), id);
    assert_eq!(applied.name, "renamed");
    assert_eq!(applied.external_services.len(), 1);

    assert_eq!(fixture.stored(), before);
    assert_eq!(fixture.sent(), []);
}

#[tokio::test]
async fn a_refused_write_keeps_the_rules() {
    let fixture = Fixture::new(Sensor::Connected).await;
    // Neither its host name nor the node goes while an instance is installed.
    let installed = fixture.put(
        "a",
        Some(profile(7, HOST_A)),
        Some(profile(7, UNUSED)),
        vec![installed_agent(
            "001.piglet",
            AgentKind::Sensor,
            None,
            Some(1),
        )],
    );
    let moving = fixture.put(
        "b",
        Some(profile(7, HOST_B)),
        Some(profile(8, HOST_B)),
        vec![sensor()],
    );
    fixture.add_rules(&[HOST_A, HOST_B, UNUSED]);
    let before = fixture.stored();

    let node = stored_node(&fixture.schema.store(), moving);
    let mut stale = node.clone();
    stale.name = "stale".to_string();
    for mutation in APPLIES {
        assert_installed(&fixture.apply(mutation, installed).await);
        // The store refuses a node that is not the stored one.
        let response = fixture
            .execute(&apply_query(mutation, moving, &stale), None)
            .await;
        assert_eq!(response.errors.len(), 1);
        assert_forbidden(
            &fixture
                .execute(&apply_query(mutation, moving, &node), Some(&[7]))
                .await,
        );
    }
    // One installed instance refuses the removal of both nodes.
    assert_installed(&fixture.remove(&[moving, installed]).await);
    assert_forbidden(&fixture.execute(&remove_query(&[moving]), Some(&[8])).await);

    assert_eq!(fixture.stored(), before);
    assert_eq!(fixture.sent(), []);
}

#[tokio::test]
async fn rules_applied_while_a_node_moves_are_overtaken_by_the_empty_list() {
    for write in ["applyNode", "applyNodeDraft", "removeNodes"] {
        let (fixture, pause) = Fixture::paused().await;
        let id = fixture.put(
            "a",
            Some(profile(7, HOST_A)),
            Some(profile(8, HOST_A)),
            vec![sensor()],
        );
        fixture.add_rules(&[HOST_A]);

        let apply = apply_rules(&[HOST_A]);
        let (applied, moved, ()) = tokio::join!(
            fixture.execute(&apply, Some(&[7])),
            async {
                pause.entered.notified().await;
                if write == "removeNodes" {
                    fixture.remove(&[id]).await
                } else {
                    fixture.apply(write, id).await
                }
            },
            async {
                // The write waits for the sending, and has stored nothing yet.
                fixture.wait_for_lock_users(2).await;
                assert_eq!(
                    stored_node(&fixture.schema.store(), id).profile,
                    Some(profile(7, HOST_A))
                );
                assert_eq!(fixture.sent().len(), 1);
                pause.release.notify_one();
            },
        );
        assert_ok(&applied);
        assert_ok(&moved);
        assert_eq!(
            fixture.sent(),
            [
                (HOST_A.to_string(), vec![NETWORK.parse().unwrap()]),
                empty_list(HOST_A)
            ],
            "{write}"
        );
        assert_eq!(fixture.stored(), []);
        assert_eq!(fixture.schema.traffic_filters_lock_users(), 0);
    }
}

#[tokio::test]
async fn rules_changed_after_a_move_was_stored_wait_and_are_refused() {
    let (fixture, pause) = Fixture::paused().await;
    let id = fixture.put(
        "a",
        Some(profile(7, HOST_A)),
        Some(profile(8, HOST_A)),
        vec![sensor()],
    );
    fixture.add_rules(&[HOST_A]);

    let insert = insert_rule(HOST_A, "192.168.0.0/16");
    let apply = apply_rules(&[HOST_A]);
    let (moved, inserted, applied, inserted_by_new, ()) = tokio::join!(
        fixture.apply("applyNode", id),
        async {
            pause.entered.notified().await;
            fixture.execute(&insert, Some(&[7])).await
        },
        async {
            fixture.wait_for_lock_users(2).await;
            fixture.execute(&apply, Some(&[7])).await
        },
        async {
            fixture.wait_for_lock_users(3).await;
            fixture.execute(&insert, Some(&[8])).await
        },
        async {
            fixture.wait_for_lock_users(4).await;
            // The move holds the lock while it sends the empty list.
            assert_eq!(fixture.stored(), []);
            assert_eq!(fixture.sent(), [empty_list(HOST_A)]);
            // It no longer holds the engine configuration lock.
            assert_eq!(fixture.schema.engine_config_lock_users(), 0);
            pause.release.notify_one();
        },
    );
    assert_ok(&moved);
    assert_forbidden(&inserted);
    assert_forbidden(&applied);
    assert_ok(&inserted_by_new);
    assert_eq!(
        fixture.stored(),
        [(
            HOST_A.to_string(),
            vec!["192.168.0.0/16".parse().unwrap()],
            false
        )]
    );
    assert_eq!(fixture.sent(), [empty_list(HOST_A)]);
}

#[tokio::test]
async fn a_list_requested_while_a_node_moves_waits_and_holds_no_rules_of_the_new_customer() {
    const LIST: &str = "{ trafficFilterList { rules } }";
    const OLD_RULES: &str = r#"{trafficFilterList: [{rules: ["10.0.0.0/8\t-\t-"]}]}"#;
    const NEW_RULES: &str = r#"{trafficFilterList: [{rules: ["192.168.0.0/16\t-\t-"]}]}"#;
    let (fixture, pause) = Fixture::paused().await;
    let id = fixture.put(
        "a",
        Some(profile(7, HOST_A)),
        Some(profile(8, HOST_A)),
        vec![sensor()],
    );
    fixture.add_rules(&[HOST_A]);

    let list_host = format!("{{ trafficFilterList(hostFqdns: [\"{HOST_A}\"]) {{ rules }} }}");
    let apply = apply_rules(&[HOST_A]);
    let insert = insert_rule(HOST_A, "192.168.0.0/16");
    // The sending of customer 7 holds the lock. The move, the new rule of
    // customer 8 and the lists wait for it, in this order.
    let (applied, moved, inserted, host_of_old, all_of_old, all_of_new, ()) = tokio::join!(
        fixture.execute(&apply, Some(&[7])),
        async {
            pause.entered.notified().await;
            fixture.apply("applyNode", id).await
        },
        async {
            fixture.wait_for_lock_users(2).await;
            fixture.execute(&insert, Some(&[8])).await
        },
        async {
            fixture.wait_for_lock_users(3).await;
            fixture.execute(&list_host, Some(&[7])).await
        },
        async {
            fixture.wait_for_lock_users(4).await;
            fixture.execute(LIST, Some(&[7])).await
        },
        async {
            fixture.wait_for_lock_users(5).await;
            fixture.execute(LIST, Some(&[8])).await
        },
        async {
            fixture.wait_for_lock_users(6).await;
            // The host is still customer 7's while the lists wait. A caller
            // without a limit doesn't wait.
            assert_eq!(
                stored_node(&fixture.schema.store(), id).profile,
                Some(profile(7, HOST_A))
            );
            for list in [LIST, &list_host] {
                let response = fixture.execute(list, None).await;
                assert_ok(&response);
                assert_eq!(response.data.to_string(), OLD_RULES);
            }
            pause.release.notify_one();
        },
    );
    assert_ok(&applied);
    assert_ok(&moved);
    assert_ok(&inserted);
    assert_forbidden(&host_of_old);
    assert_ok(&all_of_old);
    assert_eq!(all_of_old.data.to_string(), "{trafficFilterList: null}");
    assert_ok(&all_of_new);
    assert_eq!(all_of_new.data.to_string(), NEW_RULES);
    assert_eq!(fixture.schema.traffic_filters_lock_users(), 0);
}

/// Returns the captured messages about traffic filter rules.
fn rules_messages(events: &CapturedEvents) -> Vec<String> {
    events
        .messages()
        .into_iter()
        .filter(|message| message.contains("traffic filter"))
        .collect()
}

#[tokio::test]
async fn a_sensor_that_is_not_reached_is_logged() {
    if CapturedEvents::run_isolated(module_path!(), "a_sensor_that_is_not_reached_is_logged") {
        return;
    }
    for sensor_state in SENSORS {
        let fixture = Fixture::new(sensor_state).await;
        let a = fixture.put(
            "a",
            Some(profile(7, HOST_A)),
            Some(profile(8, HOST_A)),
            vec![sensor()],
        );
        let b = fixture.put_applied(7, HOST_B);
        let (events, _guard) = CapturedEvents::start();
        assert_ok(&fixture.apply("applyNode", a).await);
        assert_ok(&fixture.remove(&[b]).await);

        let messages = rules_messages(&events);
        if sensor_state == Sensor::Connected {
            assert_eq!(messages, Vec::<String>::new());
            continue;
        }
        assert_eq!(messages.len(), 2, "{messages:?}");
        for (message, host) in messages.iter().zip([HOST_A, HOST_B]) {
            assert!(message.contains(&format!("host {host} ")), "{message}");
            assert!(message.contains("when it is restarted"), "{message}");
        }
    }
}

#[tokio::test]
async fn a_node_without_a_sensor_causes_no_message_and_no_log() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "a_node_without_a_sensor_causes_no_message_and_no_log",
    ) {
        return;
    }
    let fixture = Fixture::new(Sensor::NotConnected).await;
    let id = fixture.put(
        "a",
        Some(profile(7, HOST_A)),
        Some(profile(8, HOST_B)),
        vec![installed_agent(
            "001.hog",
            AgentKind::SemiSupervised,
            None,
            None,
        )],
    );
    fixture.add_rules(&[HOST_A, HOST_B]);
    let (events, _guard) = CapturedEvents::start();
    assert_ok(&fixture.apply("applyNode", id).await);
    assert_eq!(fixture.stored(), []);
    fixture.add_rules(&[HOST_B]);
    assert_ok(&fixture.remove(&[id]).await);
    assert_eq!(fixture.stored(), []);
    assert_eq!(fixture.sent(), []);
    assert_eq!(rules_messages(&events), Vec::<String>::new());
}
