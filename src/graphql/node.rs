mod agent;
mod bind_addr;
#[cfg(test)]
mod completion_tests;
mod control;
mod crud;
mod customer_sensor_list;
mod customer_sensor_times;
mod data_store_endpoint;
#[cfg(test)]
mod deletion_lock_tests;
mod engine_write;
mod external_service;
mod external_service_endpoint;
// `pub(super)` so `graphql::operation_attempt` reaches `bind_package_class`:
// the class binding has one comparison site for the whole crate.
pub(super) mod deploy;
mod host_address;
#[cfg(test)]
mod host_settings_tests;
mod input;
mod installed_guard;
#[cfg(test)]
mod managed_config_tests;
mod privilege_profile;
mod status;
#[cfg(test)]
pub(super) mod test_support;
#[cfg(test)]
mod time_series_generation_tests;
mod time_sync;
#[cfg(test)]
mod traffic_filter_tests;

use std::borrow::Cow;

pub use agent::{Agent, AgentKind, AgentStatus};
use async_graphql::{
    ComplexObject, Context, Enum, Object, Result, SimpleObject, StringNumber, types::ID,
};
use bincode::Options;
pub(super) use control::applied_customer_and_hostname;
#[allow(clippy::module_name_repetitions)]
pub use crud::agent_lookup_keys_by_customer_id;
pub(super) use crud::read_agent_lookup_keys_by_customer_id;
#[cfg(test)]
pub(crate) use data_store_endpoint::listed_rows;
pub(crate) use data_store_endpoint::{deletion_rows, read_listed_rows};
use database::{Indexable, event::Direction};
#[cfg(test)]
use external_service::managed_config_digest;
pub use external_service::{ExternalService, ExternalServiceKind, ExternalServiceStatus};
use input::NodeInput;
use review_database as database;
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::{
    SharedAgentManager,
    install_state::{self, Lifecycle},
    operation_attempt::{self, OperationAttempt},
};
use crate::graphql::store_failure::StoreResultExt;

pub(super) const SEMI_SUPERVISED_AGENT: &str = "hog";

/// The prefix of the capability tag that names the platform a host agent runs
/// on, as in `platform:linux-x86_64`.
const PLATFORM_TAG_PREFIX: &str = "platform:";

#[derive(Default)]
pub(super) struct NodeQuery;

#[derive(Default)]
pub(super) struct NodeMutation;

#[derive(Default)]
pub(super) struct NodeStatusQuery;

#[derive(Default)]
pub(super) struct NodeControlMutation;

/// The root of the Central Manager time source query.
#[derive(Default)]
pub(super) struct TimeSyncQuery;

/// The root of the Central Manager time source mutation.
#[derive(Default)]
pub(super) struct TimeSyncMutation;

/// The root of the bind-address recommendation query.
#[derive(Default)]
pub(super) struct BindAddrQuery;

/// The root of the queries that prepare a host's onboarding.
#[derive(Default)]
pub(super) struct OnboardingQuery;

/// The root of the module install, update and removal mutations.
#[derive(Default)]
pub(super) struct DeployMutation;

/// An address a running instance reports it is bound to.
///
/// This is observed state, refreshed on every status report, so it stays
/// correct after an operator moves a port through the configuration plane. It
/// is deliberately not the shape a bind-address *proposal* takes: a proposal
/// is what `REview` would choose for an install that has not happened, and
/// nothing may assume the two key spaces coincide.
#[derive(Clone, Deserialize, Serialize, SimpleObject, PartialEq)]
pub struct BoundAddr {
    /// The configuration key of the listener.
    pub key: String,
    /// The `host:port` the listener is bound to.
    pub addr: String,
}

impl From<&(String, String)> for BoundAddr {
    fn from((key, addr): &(String, String)) -> Self {
        Self {
            key: key.clone(),
            addr: addr.clone(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Default)]
#[allow(clippy::module_name_repetitions)]
pub struct NodeProfile {
    pub inner: review_database::NodeProfile,
}

impl From<&review_database::NodeProfile> for NodeProfile {
    fn from(inner: &review_database::NodeProfile) -> Self {
        Self {
            inner: inner.clone(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub(super) struct Node {
    pub inner: review_database::Node,
}

impl From<review_database::Node> for Node {
    fn from(inner: review_database::Node) -> Self {
        Self { inner }
    }
}

#[Object]
impl Node {
    /// The host-to-host address and this Host Agent's last host table answer.
    async fn host_address(&self, ctx: &Context<'_>) -> Option<host_address::NodeHostAddress> {
        host_address::load(ctx, self.inner.profile.as_ref()).await
    }

    async fn id(&self) -> ID {
        ID(self.inner.id.to_string())
    }

    async fn name(&self) -> &str {
        &self.inner.name
    }

    async fn name_draft(&self) -> Option<&str> {
        self.inner.name_draft.as_deref()
    }

    async fn profile(&self) -> Option<NodeProfile> {
        self.inner.profile.as_ref().map(Into::into)
    }

    async fn profile_draft(&self) -> Option<NodeProfile> {
        self.inner.profile_draft.as_ref().map(Into::into)
    }

    async fn agents(&self) -> Vec<Agent> {
        self.inner.agents.iter().map(Into::into).collect()
    }

    async fn external_services(&self) -> Vec<ExternalService> {
        self.inner
            .external_services
            .iter()
            .map(Into::into)
            .collect()
    }

    /// The platform the node's Host Agent advertises, the value after
    /// `platform:` of its platform capability tag: for example
    /// `linux-x86_64`, `linux-aarch64` or `macos-aarch64`.
    ///
    /// Null means unknown, not Linux: it is null for a node without an applied
    /// profile, when the advertised set has no `platform:` tag or more than
    /// one, and when the capability set cannot be read, which is logged.
    ///
    /// # Errors
    ///
    /// Returns an error if the agent manager is missing from the GraphQL
    /// context.
    async fn platform(&self, ctx: &Context<'_>) -> Result<Option<String>> {
        let Some(profile) = self.inner.profile.as_ref() else {
            return Ok(None);
        };
        let agent_manager = ctx.data::<SharedAgentManager>()?;
        match agent_manager.capabilities(&profile.hostname).await {
            Ok(tags) => Ok(advertised_platform(&tags).map(str::to_owned)),
            Err(e) => {
                warn!(
                    "cannot read the capabilities of {} for its platform: {e:#}",
                    profile.hostname
                );
                Ok(None)
            }
        }
    }
}

/// Returns the value of the one `platform:` tag in `tags`, or `None` when
/// there is none or more than one.
fn advertised_platform(tags: &std::collections::BTreeSet<String>) -> Option<&str> {
    let mut platforms = tags
        .iter()
        .filter_map(|tag| tag.strip_prefix(PLATFORM_TAG_PREFIX));
    let platform = platforms.next()?;
    platforms.next().is_none().then_some(platform)
}

#[Object]
impl NodeProfile {
    async fn customer_id(&self) -> ID {
        ID(self.inner.customer_id.to_string())
    }

    async fn description(&self) -> &str {
        &self.inner.description
    }

    async fn hostname(&self) -> &str {
        &self.inner.hostname
    }
}

struct NodeTotalCount;

/// Refuses a write of node `current` that gives it `profile` as its new
/// profile or draft while a customer data deletion holds the customer of
/// `current`'s applied profile, the customer `profile` gives it, or
/// `profile`'s hostname.
fn check_node_write(
    ctx: &Context<'_>,
    current: &database::Node,
    profile: Option<&input::NodeProfileInput>,
) -> Result<()> {
    let new_customer = profile
        .map(|profile| {
            profile
                .customer_id
                .as_str()
                .parse::<u32>()
                .map_err(|_| "invalid customer ID")
        })
        .transpose()?;
    super::customer_deletion_guard::check_node_write(
        &*super::get_store(ctx)?,
        current
            .profile
            .as_ref()
            .map(|profile| profile.customer_id)
            .into_iter()
            .chain(new_customer),
        profile.map(|profile| profile.hostname.as_str()),
    )
}

fn scoped_node_count(ctx: &Context<'_>) -> Result<usize> {
    let users_customers = super::customer_access::users_customers(ctx)?;
    let store = crate::graphql::get_store(ctx)?;
    let map = store.node_map();

    match users_customers.as_deref() {
        None => Ok(map.count().map_store_failure("cannot count the nodes")?),
        Some(users_customers) => {
            let mut count = 0;
            for entry in map.iter(Direction::Forward, None) {
                let node = entry.map_store_failure("cannot read node row")?;
                if super::customer_access::can_access_node(Some(users_customers), &node) {
                    count += 1;
                }
            }
            Ok(count)
        }
    }
}

#[Object]
impl NodeTotalCount {
    /// The total number of edges.
    async fn total_count(&self, ctx: &Context<'_>) -> Result<StringNumber<usize>> {
        Ok(StringNumber(scoped_node_count(ctx)?))
    }
}

/// The hostname of the node for the host this server runs on, as the host
/// program supplies it in [`crate::ServerConfig::manager_node_hostname`].
///
/// `None` means the host program does not know it, and the Central Manager's
/// node is then found by the OS hostname.
#[derive(Debug)]
pub(crate) struct ManagerNodeHostname(pub(crate) Option<String>);

/// Returns whether a node whose applied profile hostname is `hostname` is the
/// Central Manager's node.
///
/// This code always runs on the Central Manager's host, so the node is the one
/// named by `configured` when the host program supplied a name, and the one
/// named by the host's OS hostname otherwise.
pub(crate) fn matches_manager_hostname(configured: &ManagerNodeHostname, hostname: &str) -> bool {
    names_manager(
        configured.0.as_deref(),
        || gethostname::gethostname().to_string_lossy().into_owned(),
        hostname,
    )
}

/// Returns whether a node profile's hostname, `profile`, names the Central
/// Manager's node.
///
/// With a `configured` name the two are compared byte for byte, and the OS
/// hostname is not read: review reaches a node's Host Agent only by the exact
/// name its certificate carries, so a case or trailing-dot variant must not be
/// taken for the Central Manager's node. An empty `configured` name matches no
/// node. Without one, `os_hostname` is read and compared by
/// [`hostname_matches_manager`].
fn names_manager(
    configured: Option<&str>,
    os_hostname: impl FnOnce() -> String,
    profile: &str,
) -> bool {
    match configured {
        Some(name) => !name.is_empty() && name == profile,
        None => hostname_matches_manager(&os_hostname(), profile),
    }
}

/// Returns whether a node profile's hostname names the Manager host, whose OS
/// hostname is `os`.
///
/// Both names are compared ASCII case-insensitively, after one trailing `.`
/// is stripped from each. A single-label OS hostname, such as `manager`, also
/// matches a profile hostname whose first DNS label it is, such as
/// `manager.example.com`, because a host is often configured with its short
/// name while its node is registered with the fully qualified one. A dotted OS
/// hostname must equal the profile hostname.
fn hostname_matches_manager(os: &str, profile: &str) -> bool {
    let os = os.strip_suffix('.').unwrap_or(os);
    let profile = profile.strip_suffix('.').unwrap_or(profile);
    if os.is_empty() || profile.is_empty() {
        return false;
    }
    if os.eq_ignore_ascii_case(profile) {
        return true;
    }
    // `os` is non-empty here, so an empty first label never equals it.
    !os.contains('.')
        && profile
            .split_once('.')
            .is_some_and(|(first_label, _)| first_label.eq_ignore_ascii_case(os))
}

/// Builds the runtime agent lookup key from an agent key and node hostname.
///
/// The key has the form `{instance}.{service}.{host}`: `agent_key` is the
/// certificate identity prefix (`{instance}.{service}`, e.g. `001.hog`), and
/// `host_fqdn` is the DNS SAN hostname that follows it.
#[must_use]
pub fn gen_agent_lookup_key(agent_key: &str, host_fqdn: &str) -> String {
    format!("{agent_key}.{host_fqdn}")
}

#[must_use]
pub fn agent_lookup_key_service_token(agent_lookup_key: &str) -> Option<&str> {
    agent_lookup_key.split('.').nth(1)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::test_support::{MockAgentManager, insert_active_node, installed_agent, put_node};
    use super::{hostname_matches_manager, names_manager};
    use crate::graphql::{
        CustomerIds, Role, RoleGuard, SharedAgentManager, TestSchema,
        agent_lookup_key_service_token, gen_agent_lookup_key,
    };

    #[test]
    fn short_os_hostname_matches_profile_with_domain() {
        assert!(hostname_matches_manager(
            "security-test",
            "security-test.example.com"
        ));
    }

    #[test]
    fn short_os_hostname_matches_equal_profile() {
        assert!(hostname_matches_manager("security-test", "security-test"));
    }

    #[test]
    fn dotted_os_hostname_matches_equal_profile() {
        assert!(hostname_matches_manager(
            "security-test.example.com",
            "security-test.example.com"
        ));
    }

    #[test]
    fn exact_match_ignores_case() {
        assert!(hostname_matches_manager(
            "Security-Test.Example.com",
            "security-test.example.com"
        ));
    }

    #[test]
    fn dotted_os_hostname_does_not_match_short_profile() {
        assert!(!hostname_matches_manager(
            "security-test.example.com",
            "security-test"
        ));
    }

    #[test]
    fn first_label_must_equal_not_start_with_os_hostname() {
        assert!(!hostname_matches_manager(
            "security-test",
            "security-test-2.example.com"
        ));
    }

    #[test]
    fn first_label_match_ignores_case_and_trailing_dot() {
        assert!(hostname_matches_manager(
            "Security-Test",
            "security-test.example.com."
        ));
    }

    #[test]
    fn trailing_dot_is_stripped_before_exact_match() {
        assert!(hostname_matches_manager("security-test", "security-test."));
    }

    #[test]
    fn empty_first_label_does_not_match() {
        assert!(!hostname_matches_manager("example", ".example.com"));
    }

    #[test]
    fn os_hostname_of_only_a_dot_matches_nothing() {
        for profile in [".", "", "example", ".example.com", "example.com."] {
            assert!(!hostname_matches_manager(".", profile), "{profile:?}");
        }
    }

    #[test]
    fn empty_os_hostname_matches_nothing() {
        for profile in ["", ".", "example", ".example.com", "example.com"] {
            assert!(!hostname_matches_manager("", profile), "{profile:?}");
        }
    }

    #[test]
    fn short_os_hostname_matches_every_domain() {
        assert!(hostname_matches_manager("manager", "manager.a.example"));
        assert!(hostname_matches_manager("manager", "manager.b.example"));
    }

    const CONFIGURED: &str = "analysis.customer.test";

    /// Applies the configured-name rule with an OS hostname that must not be
    /// read.
    fn configured_names(configured: &str, profile: &str) -> bool {
        names_manager(
            Some(configured),
            || panic!("the OS hostname is read with a configured name"),
            profile,
        )
    }

    #[test]
    fn configured_name_matches_equal_profile() {
        assert!(configured_names(CONFIGURED, CONFIGURED));
    }

    #[test]
    fn configured_name_does_not_match_case_variant() {
        assert!(!configured_names(CONFIGURED, "Analysis.Customer.Test"));
        assert!(!configured_names("Analysis.Customer.Test", CONFIGURED));
    }

    #[test]
    fn configured_name_does_not_match_trailing_dot_variant() {
        assert!(!configured_names(CONFIGURED, "analysis.customer.test."));
        assert!(!configured_names("analysis.customer.test.", CONFIGURED));
    }

    #[test]
    fn empty_configured_name_matches_nothing() {
        for profile in ["", ".", "analysis", CONFIGURED] {
            assert!(!configured_names("", profile), "{profile:?}");
        }
    }

    #[test]
    fn configured_name_does_not_match_same_label_in_other_domain() {
        assert!(!configured_names(CONFIGURED, "analysis.other.test"));
        assert!(!configured_names(CONFIGURED, "analysis"));
        assert!(!configured_names("analysis", CONFIGURED));
    }

    #[test]
    fn configured_name_ignores_os_hostname() {
        // A node named after the OS hostname is not the manager's, even where
        // the OS-hostname rule would accept it.
        for os in ["test-9", "test-9.customer.test"] {
            assert!(!names_manager(
                Some(CONFIGURED),
                || os.to_string(),
                "test-9.customer.test"
            ));
            assert!(names_manager(
                Some(CONFIGURED),
                || os.to_string(),
                CONFIGURED
            ));
        }
    }

    #[test]
    fn no_configured_name_uses_os_hostname_rule() {
        assert!(names_manager(
            None,
            || "test-9".to_string(),
            "test-9.customer.test"
        ));
        assert!(!names_manager(None, || "test-9".to_string(), CONFIGURED));
    }

    #[test]
    fn gen_agent_lookup_key_uses_mtls_separator() {
        assert_eq!(
            gen_agent_lookup_key("001.hog", "node-01.customer.internal"),
            "001.hog.node-01.customer.internal"
        );
    }

    #[test]
    fn agent_lookup_key_service_token_extracts_mtls_service_token() {
        assert_eq!(
            agent_lookup_key_service_token("001.hog.node-01.customer.internal"),
            Some("hog")
        );
    }

    async fn new_schema() -> TestSchema {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {
            online_apps_by_host_id: std::collections::HashMap::default(),
        });
        TestSchema::new_with_params(agent_manager, None).await
    }

    #[tokio::test]
    async fn node_status_total_count_admin_allowed() {
        let schema = new_schema().await;

        let id0 = insert_active_node(
            &schema.store(),
            "status_count_customer_1",
            1,
            "host1.example.com",
        );
        let id1 = insert_active_node(
            &schema.store(),
            "status_count_customer_2",
            2,
            "host2.example.com",
        );
        assert_eq!(id0, 0);
        assert_eq!(id1, 1);

        let res = schema
            .execute_as_system_admin(r"{nodeStatusList(first: 10){totalCount edges{node{name}}}}")
            .await;
        assert!(
            res.errors.is_empty(),
            "Expected no errors: {:?}",
            res.errors
        );

        let data = res.data.into_json().unwrap();
        let edges = data["nodeStatusList"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(data["nodeStatusList"]["totalCount"], json!("2"));
    }

    #[tokio::test]
    async fn node_status_total_count_allowed() {
        let schema = new_schema().await;

        let id0 = insert_active_node(
            &schema.store(),
            "status_count_customer_1",
            1,
            "host1.example.com",
        );
        let id1 = insert_active_node(
            &schema.store(),
            "status_count_customer_2",
            2,
            "host2.example.com",
        );
        assert_eq!(id0, 0);
        assert_eq!(id1, 1);

        let res = schema
            .execute_with_guard_and_data(
                r"{nodeStatusList(first: 10){totalCount edges{node{name}}}}",
                RoleGuard::Role(Role::SecurityAdministrator),
                CustomerIds(Some(vec![1])),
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
        assert_eq!(edges[0]["node"]["name"], "status_count_customer_1");
        assert_eq!(data["nodeStatusList"]["totalCount"], json!("1"));
    }

    #[tokio::test]
    async fn node_status_total_count_forbidden() {
        let schema = new_schema().await;

        let id0 = insert_active_node(
            &schema.store(),
            "status_count_customer_2",
            2,
            "host2.example.com",
        );
        assert_eq!(id0, 0);

        let res = schema
            .execute_with_guard_and_data(
                r"{nodeStatusList(first: 10){totalCount edges{node{name}}}}",
                RoleGuard::Role(Role::SecurityAdministrator),
                CustomerIds(Some(vec![1])),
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
        assert_eq!(data["nodeStatusList"]["totalCount"], json!("0"));
    }

    /// Returns `desiredPrivilegeProfile` of the only agent of a node holding `agent`.
    async fn desired_privilege_profile(agent: review_database::Agent) -> serde_json::Value {
        let schema = new_schema().await;
        let id = put_node(
            &schema.store(),
            "sensor-node",
            Some("sensor.example.com"),
            vec![agent],
            vec![],
        );

        let res = schema
            .execute_as_system_admin(&format!(
                r#"{{ node(id: "{id}") {{ agents {{ desiredPrivilegeProfile }} }} }}"#
            ))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        res.data.into_json().unwrap()["node"]["agents"][0]["desiredPrivilegeProfile"].clone()
    }

    fn profiled_sensor(config: Option<&str>, profile: Option<&str>) -> review_database::Agent {
        let mut agent = installed_agent(
            "001.piglet",
            review_database::AgentKind::Sensor,
            config,
            Some(1),
        );
        agent.privilege_profile = profile.map(ToString::to_string);
        agent
    }

    const AF_PACKET_CONFIG: &str = r#"dpdk_args = "--vdev=net_af_packet0,iface=eth1""#;
    const PCAP_CONFIG: &str = r#"dpdk_args = "--vdev=net_pcap0,rx_pcap=a.pcap""#;

    #[tokio::test]
    async fn desired_privilege_profile_derives_from_the_stored_fields() {
        let unchanged = profiled_sensor(Some(AF_PACKET_CONFIG), Some("af-packet"));
        assert_eq!(
            desired_privilege_profile(unchanged).await,
            json!("af-packet")
        );

        let changed_mode = profiled_sensor(Some(AF_PACKET_CONFIG), Some("replay"));
        assert_eq!(
            desired_privilege_profile(changed_mode).await,
            json!("af-packet")
        );

        let no_config = profiled_sensor(None, Some("dpdk"));
        assert_eq!(desired_privilege_profile(no_config).await, json!("replay"));

        let mut switched_on = profiled_sensor(Some(AF_PACKET_CONFIG), Some("af-packet"));
        switched_on.run_as_root = true;
        assert_eq!(desired_privilege_profile(switched_on).await, json!("root"));
    }

    #[tokio::test]
    async fn desired_privilege_profile_ignores_the_drafts() {
        let mut agent = profiled_sensor(Some(PCAP_CONFIG), Some("replay"));
        agent.draft = Some(AF_PACKET_CONFIG.to_string().try_into().expect("valid toml"));
        agent.run_as_root_draft = Some(true);
        assert_eq!(desired_privilege_profile(agent).await, json!("replay"));
    }

    #[tokio::test]
    async fn desired_privilege_profile_is_null_when_nothing_is_derived() {
        let unclassifiable = profiled_sensor(Some("dpdk_args = 1"), Some("replay"));
        assert_eq!(desired_privilege_profile(unclassifiable).await, json!(null));

        let unprofiled = profiled_sensor(Some(AF_PACKET_CONFIG), None);
        assert_eq!(desired_privilege_profile(unprofiled).await, json!(null));

        let mut other_kind = profiled_sensor(Some(AF_PACKET_CONFIG), Some("replay"));
        other_kind.kind = review_database::AgentKind::SemiSupervised;
        assert_eq!(desired_privilege_profile(other_kind).await, json!(null));
    }
}
