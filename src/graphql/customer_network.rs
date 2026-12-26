//! The networks each customer owns, keyed by customer ID.
//!
//! The customer networks table holds a copy of every customer's owned networks
//! as the writer last sent them, and is the source of the internal network list
//! hog receives and of the internal networks a Time Series Generator is sent
//! with each policy. It keeps no other customer data.

use std::collections::HashSet;

use async_graphql::{
    Context, Enum, ErrorExtensions, InputObject, Object, Result, StringNumber, types::ID,
};
use review_database::{self as database, ModelInstance, ReplaceOutcome, Store};
use tracing::{error, info};

use super::customer::{
    HostNetworkGroup, HostNetworkGroupInput, NetworksTargetAgentLookupKeysPair,
    send_agent_specific_customer_networks,
};
use super::customer_access::check_customer_membership;
use super::node::{SEMI_SUPERVISED_AGENT, agent_lookup_key_service_token};
use super::time_series_generation::{generators_of_customer, notify_generators};
use super::{Role, RoleGuard, agent_lookup_keys_by_customer_id};
use crate::graphql::timestamp::Timestamp;
use crate::{error_with_caller, info_with_caller};

/// The most networks one customer may own.
const MAX_NETWORKS_PER_CUSTOMER: usize = 256;
/// The most hosts, networks and ranges one network may hold, together.
const MAX_ENTRIES_PER_NETWORK: usize = 1024;

#[derive(Default)]
pub(super) struct CustomerNetworkQuery;

#[Object]
impl CustomerNetworkQuery {
    /// The networks the customer owns, or null if none were stored for it.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn customer_networks(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Option<OwnedNetworkSet>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .customer_networks_map()
            .get(customer_id)
            .map_err(|e| {
                crate::graphql::store_failure::store_failure("cannot read customer network", &e)
            })?
            .map(|inner| OwnedNetworkSet { customer_id, inner }))
    }
}

#[derive(Default)]
pub(super) struct CustomerNetworkMutation;

#[Object]
impl CustomerNetworkMutation {
    /// Replaces the networks the customer owns with `networks`, returning the
    /// stored revision.
    ///
    /// `networks` is the customer's full set; an empty list means it owns
    /// none. A `revision` lower than the stored one is refused with the error
    /// code `STALE_REVISION`, whose `storedRevision` extension holds the stored
    /// revision.
    ///
    /// Once the networks are stored, every Time Series Generator holding an
    /// assigned time series generation policy of the customer is told that
    /// its policies changed, since a policy is sent with its customer's
    /// internal networks.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn replace_customer_networks(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        revision: StringNumber<u64>,
        networks: Vec<OwnedNetworkInput>,
    ) -> Result<StringNumber<u64>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let StringNumber(revision) = revision;
        let networks = validate_networks(networks)?;

        let set = database::OwnedNetworkSet {
            revision,
            networks,
            updated_at: jiff::Timestamp::now(),
        };
        let internal = set.internal_group();
        let (push, generators) = {
            let _send = ctx
                .data::<crate::active_query::ActiveQuerySendGate>()?
                .write()
                .await;
            let store = crate::graphql::get_store(ctx)?;
            let outcome = store
                .customer_networks_map()
                .replace(customer_id, revision, set.networks)
                .map_err(|e| {
                    crate::graphql::store_failure::store_write(
                        "cannot write customer network",
                        "customer network",
                        &e,
                    )
                })?;
            let previous = match outcome {
                ReplaceOutcome::Written { previous } => previous,
                ReplaceOutcome::Stale { stored } => return Err(stale_revision(stored)),
            };
            info_with_caller!(
                ctx,
                "Networks of customer {customer_id} have been replaced at revision {revision}"
            );
            // hog is pushed the customer's internal addresses, by the
            // narrowest owned network containing each. It restarts its
            // workers on every push, so a write that leaves those addresses
            // as they were is not pushed.
            let push = if previous.is_some_and(|previous| previous.internal_group() == internal) {
                None
            } else {
                hog_push(ctx, &store, customer_id, internal)
            };
            (push, policy_generators(ctx, &store, customer_id))
        };
        if let Some(push) = push {
            send_push(ctx, customer_id, push).await;
        }
        notify_generators(ctx, generators).await;

        Ok(StringNumber(revision))
    }

    /// Removes the networks the customer owns, returning whether any were
    /// stored.
    ///
    /// Once stored networks are removed, every Time Series Generator holding
    /// an assigned time series generation policy of the customer is told
    /// that its policies changed.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_customer_networks(&self, ctx: &Context<'_>, customer_id: ID) -> Result<bool> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;

        let (push, generators) = {
            let _send = ctx
                .data::<crate::active_query::ActiveQuerySendGate>()?
                .write()
                .await;
            let store = crate::graphql::get_store(ctx)?;
            if !store
                .customer_networks_map()
                .remove(customer_id)
                .map_err(|e| {
                    crate::graphql::store_failure::store_write(
                        "cannot write customer network",
                        "customer network",
                        &e,
                    )
                })?
            {
                return Ok(false);
            }
            info_with_caller!(ctx, "Networks of customer {customer_id} have been removed");
            let push = hog_push(
                ctx,
                &store,
                customer_id,
                database::HostNetworkGroup::default(),
            );
            (push, policy_generators(ctx, &store, customer_id))
        };
        if let Some(push) = push {
            send_push(ctx, customer_id, push).await;
        }
        notify_generators(ctx, generators).await;

        Ok(true)
    }
}

/// The networks a customer owns.
struct OwnedNetworkSet {
    customer_id: u32,
    inner: database::OwnedNetworkSet,
}

#[Object]
impl OwnedNetworkSet {
    /// The ID of the customer.
    async fn customer_id(&self) -> ID {
        ID(self.customer_id.to_string())
    }

    /// The writer's revision of this set.
    async fn revision(&self) -> StringNumber<u64> {
        StringNumber(self.inner.revision)
    }

    /// The networks the customer owns.
    async fn networks(&self) -> Vec<OwnedNetwork<'_>> {
        self.inner
            .networks
            .iter()
            .map(|inner| OwnedNetwork { inner })
            .collect()
    }

    /// The time when this set was last written.
    async fn updated_at(&self) -> Timestamp {
        self.inner.updated_at.into()
    }
}

/// A network a customer owns.
struct OwnedNetwork<'a> {
    inner: &'a database::OwnedNetwork,
}

#[Object]
impl OwnedNetwork<'_> {
    /// The name of the network, unique within its customer's set.
    async fn name(&self) -> &str {
        &self.inner.name
    }

    /// The type of the network.
    async fn network_type(&self) -> NetworkType {
        self.inner.network_type.into()
    }

    /// The hosts, networks and ranges of the network.
    async fn network_group(&self) -> HostNetworkGroup<'_> {
        (&self.inner.group).into()
    }
}

#[derive(InputObject)]
struct OwnedNetworkInput {
    name: String,
    network_type: NetworkType,
    network_group: HostNetworkGroupInput,
}

#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "database::event::NetworkType")]
enum NetworkType {
    Intranet,
    Extranet,
    Gateway,
}

pub(super) fn parse_customer_id(customer_id: &ID) -> Result<u32> {
    customer_id
        .as_str()
        .parse::<u32>()
        .map_err(|_| "invalid customer ID".into())
}

/// Checks the whole of `networks` and converts it, so that one invalid network
/// rejects the call before anything is written.
///
/// # Errors
///
/// Returns an error if there are too many networks, a name is empty or
/// repeated, or a network group is empty, too large, unparsable, or holds a
/// range that ends before it starts or mixes address families.
fn validate_networks(networks: Vec<OwnedNetworkInput>) -> Result<Vec<database::OwnedNetwork>> {
    if networks.len() > MAX_NETWORKS_PER_CUSTOMER {
        return Err(format!(
            "too many networks: at most {MAX_NETWORKS_PER_CUSTOMER} are allowed per customer"
        )
        .into());
    }
    let mut names = HashSet::with_capacity(networks.len());
    for network in &networks {
        if network.name.trim().is_empty() {
            return Err("network name must not be empty".into());
        }
        if !names.insert(network.name.as_str()) {
            return Err(format!("duplicate network name {:?}", network.name).into());
        }
    }

    networks
        .into_iter()
        .map(|network| {
            let group = validate_group(&network.network_group)
                .map_err(|e| format!("network {:?}: {e}", network.name))?;
            Ok(database::OwnedNetwork {
                name: network.name,
                network_type: network.network_type.into(),
                group,
            })
        })
        .collect()
}

pub(super) fn validate_group(
    input: &HostNetworkGroupInput,
) -> Result<database::HostNetworkGroup, String> {
    let entries = input.hosts.len() + input.networks.len() + input.ranges.len();
    if entries > MAX_ENTRIES_PER_NETWORK {
        return Err(format!(
            "too many entries: at most {MAX_ENTRIES_PER_NETWORK} hosts, networks and ranges are \
             allowed per network"
        ));
    }
    let group = database::HostNetworkGroup::try_from(input).map_err(|e| format!("{e:#}"))?;
    if group.hosts().is_empty() && group.networks().is_empty() && group.ip_ranges().is_empty() {
        return Err("network group must not be empty".to_string());
    }
    for range in group.ip_ranges() {
        let (start, end) = (range.start(), range.end());
        if start.is_ipv4() != end.is_ipv4() {
            return Err(format!(
                "range {start} - {end} mixes IPv4 and IPv6 addresses"
            ));
        }
        if start > end {
            return Err(format!("range {start} - {end} ends before it starts"));
        }
    }
    Ok(group)
}

/// Returns a stale device version refusal with the stored decimal version.
pub(super) fn stale_version(stored: u64) -> async_graphql::Error {
    async_graphql::Error::new("stale version").extend_with(|_, extensions| {
        extensions.set("code", "STALE_VERSION");
        extensions.set("storedVersion", stored.to_string());
    })
}

pub(super) fn stale_revision(stored: u64) -> async_graphql::Error {
    async_graphql::Error::new("stale revision").extend_with(|_, extensions| {
        extensions.set("code", "STALE_REVISION");
        extensions.set("storedRevision", stored.to_string());
    })
}

/// Returns the push of `group` to the hog agents of the customer's nodes, or
/// `None` if the customer has none.
fn hog_push(
    ctx: &Context<'_>,
    store: &Store,
    customer_id: u32,
    group: database::HostNetworkGroup,
) -> Option<NetworksTargetAgentLookupKeysPair> {
    hog_agent_lookup_keys(ctx, store, customer_id, "networks").map(|agent_lookup_keys| {
        NetworksTargetAgentLookupKeysPair::new(group, agent_lookup_keys, SEMI_SUPERVISED_AGENT)
    })
}

/// Returns the lookup keys of the hog agents of the customer's nodes, or
/// `None` if the customer has none.
///
/// `what` names what is being sent, for the log. It is already stored when
/// this runs, so a failure to look up the agents is logged rather than failing
/// the call; hog pulls it again when it reconnects.
pub(super) fn hog_agent_lookup_keys(
    ctx: &Context<'_>,
    store: &Store,
    customer_id: u32,
    what: &str,
) -> Option<Vec<String>> {
    let agent_lookup_keys = match agent_lookup_keys_by_customer_id(store) {
        Ok(mut by_customer) => by_customer.remove(&customer_id)?,
        Err(e) => {
            error_with_caller!(
                ctx,
                "Failed to find the agents of customer {customer_id} to send its {what} to: {e:?}"
            );
            return None;
        }
    };
    let hog_agent_lookup_keys: Vec<_> = agent_lookup_keys
        .into_iter()
        .filter(|key| agent_lookup_key_service_token(key) == Some(SEMI_SUPERVISED_AGENT))
        .collect();
    if hog_agent_lookup_keys.is_empty() {
        None
    } else {
        Some(hog_agent_lookup_keys)
    }
}

/// Returns the Time Series Generators holding an assigned time series
/// generation policy of the customer, each once.
///
/// A policy is sent with its customer's internal networks, so every such
/// generator is told whenever the stored networks are written, also when
/// the internal addresses hog receives stay as they were and hog is not
/// pushed. The networks are already stored when this runs, so a failure to
/// read the policies is logged rather than failing the call; the generators
/// pull their policies again when they reconnect.
fn policy_generators(ctx: &Context<'_>, store: &Store, customer_id: u32) -> Vec<ModelInstance> {
    generators_of_customer(store, customer_id).unwrap_or_else(|e| {
        error_with_caller!(
            ctx,
            "Failed to find the Time Series Generators of customer {customer_id} to tell that \
             its networks changed: {e:#}"
        );
        Vec::new()
    })
}

/// Sends `push`, logging a failure rather than returning it: the networks are
/// already stored, and hog pulls the list again when it reconnects.
async fn send_push(ctx: &Context<'_>, customer_id: u32, push: NetworksTargetAgentLookupKeysPair) {
    if let Err(e) = send_agent_specific_customer_networks(ctx, &[push]).await {
        error_with_caller!(
            ctx,
            "Failed to send the networks of customer {customer_id} to its agents: {e:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use review_database::{HostNetworkGroup, ModelInstance, OwnedNetwork, event::NetworkType};
    use serde_json::{Value, json};

    use crate::graphql::{
        Role, TestSchema, get_customer_networks,
        logging_test_support::CapturedEvents,
        push_test_support::{Push, group, insert_node, recording_schema},
        time_series_generation_test_support::{
            DeliveryRecorder, NO_DELIVERIES, insert_generator_node, insert_policy, sensor_name,
        },
    };

    fn replace(customer_id: &str, revision: &str, networks: &str) -> String {
        format!(
            r#"mutation {{ replaceCustomerNetworks(customerId: "{customer_id}", revision: "{revision}", networks: [{networks}]) }}"#
        )
    }

    fn network(name: &str, network_type: &str, group: &str) -> String {
        format!(r#"{{ name: "{name}", networkType: {network_type}, networkGroup: {group} }}"#)
    }

    const QUERY_7: &str = r#"{ customerNetworks(customerId: "7") {
        customerId revision updatedAt
        networks { name networkType networkGroup { hosts networks ranges { start end } } }
    } }"#;
    const REMOVE_7: &str = r#"mutation { removeCustomerNetworks(customerId: "7") }"#;
    const OFFICE: &str = r#"{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }"#;

    fn data(res: async_graphql::Response) -> Value {
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        res.data.into_json().unwrap()
    }

    fn error_message(res: &async_graphql::Response) -> &str {
        assert_eq!(res.errors.len(), 1, "errors: {:?}", res.errors);
        &res.errors[0].message
    }

    #[tokio::test]
    async fn security_administrator_manages_own_customer_without_customers_row() {
        let schema = TestSchema::new().await;
        let as_admin = |query: String| {
            let schema = &schema;
            async move {
                schema
                    .execute_as_scoped_user(&query, Role::SecurityAdministrator, Some(vec![7]))
                    .await
            }
        };

        let res = as_admin(QUERY_7.to_string()).await;
        assert_eq!(data(res), json!({ "customerNetworks": null }));

        let networks = [
            network("office", "INTRANET", OFFICE),
            network(
                "edge",
                "GATEWAY",
                r#"{ hosts: ["192.168.0.1"], networks: [], ranges: [{ start: "192.168.1.1", end: "192.168.1.9" }] }"#,
            ),
            network(
                "partner",
                "EXTRANET",
                r#"{ hosts: ["2001:db8::1"], networks: ["2001:db8:1::/48"], ranges: [] }"#,
            ),
        ]
        .join(", ");
        let res = as_admin(replace("7", "3", &networks)).await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "3" }));

        let res = as_admin(QUERY_7.to_string()).await;
        let mut value = data(res);
        assert!(value["customerNetworks"]["updatedAt"].is_string());
        value["customerNetworks"]
            .as_object_mut()
            .unwrap()
            .remove("updatedAt");
        assert_eq!(
            value,
            json!({ "customerNetworks": {
                "customerId": "7",
                "revision": "3",
                "networks": [
                    { "name": "office", "networkType": "INTRANET", "networkGroup": {
                        "hosts": [], "networks": ["10.0.0.0/8"], "ranges": [] } },
                    { "name": "edge", "networkType": "GATEWAY", "networkGroup": {
                        "hosts": ["192.168.0.1"], "networks": [],
                        "ranges": [{ "start": "192.168.1.1", "end": "192.168.1.9" }] } },
                    { "name": "partner", "networkType": "EXTRANET", "networkGroup": {
                        "hosts": ["2001:db8::1"], "networks": ["2001:db8:1::/48"],
                        "ranges": [] } },
                ],
            } })
        );
        let res = as_admin(REMOVE_7.to_string()).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": true }));
        let res = as_admin(REMOVE_7.to_string()).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": false }));
        let res = as_admin(QUERY_7.to_string()).await;
        assert_eq!(data(res), json!({ "customerNetworks": null }));
    }

    #[tokio::test]
    async fn other_customer_is_forbidden() {
        let schema = TestSchema::new().await;
        schema
            .store()
            .customer_networks_map()
            .replace(8, 1, vec![])
            .unwrap();
        for query in [
            r#"{ customerNetworks(customerId: "8") { revision } }"#.to_string(),
            replace("8", "2", ""),
            r#"mutation { removeCustomerNetworks(customerId: "8") }"#.to_string(),
        ] {
            let res = schema
                .execute_as_scoped_user(&query, Role::SecurityAdministrator, Some(vec![7]))
                .await;
            assert_eq!(error_message(&res), "Forbidden", "query: {query}");
        }
        let stored = schema.store().customer_networks_map().get(8).unwrap();
        assert_eq!(stored.map(|set| set.revision), Some(1));
    }

    #[tokio::test]
    async fn monitor_and_manager_are_refused() {
        let schema = TestSchema::new().await;
        schema
            .store()
            .customer_networks_map()
            .replace(7, 1, vec![])
            .unwrap();
        for role in [Role::SecurityMonitor, Role::SecurityManager] {
            for query in [
                QUERY_7.to_string(),
                replace("7", "2", ""),
                REMOVE_7.to_string(),
            ] {
                let res = schema
                    .execute_as_scoped_user(&query, role, Some(vec![7]))
                    .await;
                assert_eq!(
                    error_message(&res),
                    "Forbidden",
                    "{role:?} was not refused: {query}"
                );
            }
        }
        let stored = schema.store().customer_networks_map().get(7).unwrap();
        assert_eq!(stored.map(|set| set.revision), Some(1));
    }

    #[tokio::test]
    async fn system_administrator_manages_any_customer() {
        let schema = TestSchema::new().await;
        for customer_id in ["0", "8", "4294967295"] {
            let res = schema
                .execute_as_scoped_user(
                    &replace(customer_id, "1", &network("office", "INTRANET", OFFICE)),
                    Role::SystemAdministrator,
                    None,
                )
                .await;
            assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
            let res = schema
                .execute_as_scoped_user(
                    &format!(
                        r#"{{ customerNetworks(customerId: "{customer_id}") {{ customerId }} }}"#
                    ),
                    Role::SystemAdministrator,
                    None,
                )
                .await;
            assert_eq!(
                data(res),
                json!({ "customerNetworks": { "customerId": customer_id } })
            );
            let res = schema
                .execute_as_scoped_user(
                    &format!(
                        r#"mutation {{ removeCustomerNetworks(customerId: "{customer_id}") }}"#
                    ),
                    Role::SystemAdministrator,
                    None,
                )
                .await;
            assert_eq!(data(res), json!({ "removeCustomerNetworks": true }));
        }
    }

    #[tokio::test]
    async fn customer_id_must_be_a_u32() {
        let schema = TestSchema::new().await;
        for customer_id in ["x", "-1", "4294967296"] {
            for query in [
                format!(r#"{{ customerNetworks(customerId: "{customer_id}") {{ revision }} }}"#),
                replace(customer_id, "1", ""),
                format!(r#"mutation {{ removeCustomerNetworks(customerId: "{customer_id}") }}"#),
            ] {
                let res = schema.execute_as_system_admin(&query).await;
                assert_eq!(error_message(&res), "invalid customer ID", "query: {query}");
            }
        }
    }

    #[tokio::test]
    async fn stale_revision_is_refused_and_pushes_nothing() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 7, "n7.example.com");

        let res = schema
            .execute_as_system_admin(&replace("7", "5", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "5" }));
        assert_eq!(pushes.internal().len(), 1);
        let before = schema.store().customer_networks_map().get(7).unwrap();

        let other = network(
            "lab",
            "GATEWAY",
            r#"{ hosts: [], networks: ["172.16.0.0/12"], ranges: [] }"#,
        );
        let res = schema
            .execute_as_system_admin(&replace("7", "4", &other))
            .await;
        assert_eq!(error_message(&res), "stale revision");
        let error = serde_json::to_value(&res.errors[0]).unwrap();
        assert_eq!(
            error["extensions"],
            json!({ "code": "STALE_REVISION", "storedRevision": "5" })
        );
        assert_eq!(
            schema.store().customer_networks_map().get(7).unwrap(),
            before
        );
        assert_eq!(pushes.internal().len(), 1);

        let res = schema
            .execute_as_system_admin(&replace("7", "5", &other))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "5" }));
        assert_eq!(pushes.internal().len(), 2);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one case table covering every validation rule
    async fn invalid_networks_are_refused_and_nothing_is_written() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 7, "n7.example.com");

        let too_many_networks = (0..257)
            .map(|i| network(&format!("n{i}"), "INTRANET", OFFICE))
            .collect::<Vec<_>>()
            .join(", ");
        let too_many_hosts = (0..1025)
            .map(|i| format!(r#""10.0.{}.{}""#, i / 256, i % 256))
            .collect::<Vec<_>>()
            .join(", ");
        let cases = [
            (
                network("  ", "INTRANET", OFFICE),
                "network name must not be empty",
            ),
            (
                [
                    network("office", "INTRANET", OFFICE),
                    network("office", "EXTRANET", OFFICE),
                ]
                .join(", "),
                "duplicate network name \"office\"",
            ),
            (
                network(
                    "office",
                    "INTRANET",
                    r#"{ hosts: ["10.0.0.256"], networks: [], ranges: [] }"#,
                ),
                "network \"office\": invalid host address",
            ),
            (
                network(
                    "office",
                    "INTRANET",
                    r#"{ hosts: [], networks: ["10.0.0.0/33"], ranges: [] }"#,
                ),
                "network \"office\": invalid network address",
            ),
            (
                network(
                    "office",
                    "INTRANET",
                    r"{ hosts: [], networks: [], ranges: [] }",
                ),
                "network \"office\": network group must not be empty",
            ),
            (
                network(
                    "office",
                    "INTRANET",
                    r#"{ hosts: [], networks: [], ranges: [{ start: "10.0.0.9", end: "10.0.0.1" }] }"#,
                ),
                "network \"office\": range 10.0.0.9 - 10.0.0.1 ends before it starts",
            ),
            (
                network(
                    "office",
                    "INTRANET",
                    r#"{ hosts: [], networks: [], ranges: [{ start: "10.0.0.1", end: "::1" }] }"#,
                ),
                "network \"office\": range 10.0.0.1 - ::1 mixes IPv4 and IPv6 addresses",
            ),
            (
                too_many_networks,
                "too many networks: at most 256 are allowed per customer",
            ),
            (
                network(
                    "office",
                    "INTRANET",
                    &format!("{{ hosts: [{too_many_hosts}], networks: [], ranges: [] }}"),
                ),
                "network \"office\": too many entries: at most 1024 hosts, networks and ranges \
                 are allowed per network",
            ),
        ];
        for (networks, expected) in cases {
            let res = schema
                .execute_as_system_admin(&replace("7", "1", &networks))
                .await;
            let message = error_message(&res);
            assert!(
                message.starts_with(expected),
                "expected {expected:?}, got {message:?}"
            );
            assert!(
                schema
                    .store()
                    .customer_networks_map()
                    .get(7)
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(pushes.internal(), Vec::<Push>::new());

        // The limits themselves are accepted.
        let max_networks = (0..256)
            .map(|i| network(&format!("n{i}"), "INTRANET", OFFICE))
            .collect::<Vec<_>>()
            .join(", ");
        let res = schema
            .execute_as_system_admin(&replace("7", "1", &max_networks))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        let max_hosts = (0..1024)
            .map(|i| format!(r#""10.0.{}.{}""#, i / 256, i % 256))
            .collect::<Vec<_>>()
            .join(", ");
        let res = schema
            .execute_as_system_admin(&replace(
                "7",
                "2",
                &network(
                    "office",
                    "INTRANET",
                    &format!("{{ hosts: [{max_hosts}], networks: [], ranges: [] }}"),
                ),
            ))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "2" }));
    }

    #[tokio::test]
    async fn empty_list_and_extreme_revisions_are_accepted() {
        let schema = TestSchema::new().await;
        let res = schema.execute_as_system_admin(&replace("7", "0", "")).await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "0" }));
        let stored = schema
            .store()
            .customer_networks_map()
            .get(7)
            .unwrap()
            .unwrap();
        assert_eq!((stored.revision, stored.networks.len()), (0, 0));

        let max = u64::MAX.to_string();
        let res = schema
            .execute_as_system_admin(&replace("7", &max, ""))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": max }));
        let res = schema
            .execute_as_system_admin(r#"{ customerNetworks(customerId: "7") { revision } }"#)
            .await;
        assert_eq!(
            data(res),
            json!({ "customerNetworks": { "revision": u64::MAX.to_string() } })
        );
    }

    #[tokio::test]
    async fn replace_pushes_internal_group_to_the_customers_hog_agents() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 7, "n7a.example.com");
        insert_node(&schema, 7, "n7b.example.com");
        insert_node(&schema, 8, "n8.example.com");

        let networks = [
            network("office", "INTRANET", OFFICE),
            network(
                "edge",
                "GATEWAY",
                r#"{ hosts: ["192.168.0.1"], networks: [], ranges: [] }"#,
            ),
            network(
                "partner",
                "EXTRANET",
                r#"{ hosts: [], networks: ["2001:db8::/32"], ranges: [{ start: "172.16.0.1", end: "172.16.0.9" }] }"#,
            ),
        ]
        .join(", ");
        let res = schema
            .execute_as_scoped_user(
                &replace("7", "1", &networks),
                Role::SecurityAdministrator,
                Some(vec![7]),
            )
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));

        // The Extranet network is not internal, so it is left out.
        let expected = group(&["192.168.0.1"], &["10.0.0.0/8"], &[]);
        assert_eq!(
            pushes.internal(),
            vec![vec![(
                vec![
                    "001.hog.n7a.example.com".to_string(),
                    "001.hog.n7b.example.com".to_string(),
                ],
                expected,
            )]]
        );
    }

    #[tokio::test]
    async fn unchanged_internal_group_is_not_pushed() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 7, "n7.example.com");

        let res = schema
            .execute_as_system_admin(&replace("7", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        assert_eq!(pushes.internal().len(), 1);

        // A resend of the same revision.
        let res = schema
            .execute_as_system_admin(&replace("7", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        // Only the name and type changed, and the network was split in two
        // that are both internal.
        let split = [
            network(
                "a",
                "INTRANET",
                r#"{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }"#,
            ),
            network(
                "b",
                "GATEWAY",
                r#"{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }"#,
            ),
        ]
        .join(", ");
        let res = schema
            .execute_as_system_admin(&replace("7", "2", &split))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "2" }));
        let stored = schema
            .store()
            .customer_networks_map()
            .get(7)
            .unwrap()
            .unwrap();
        assert_eq!(stored.revision, 2);
        assert_eq!(stored.networks.len(), 2);
        assert_eq!(pushes.internal().len(), 1);

        // A change to the internal group is pushed.
        let res = schema.execute_as_system_admin(&replace("7", "3", "")).await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "3" }));
        assert_eq!(
            pushes.internal()[1],
            vec![(
                vec!["001.hog.n7.example.com".to_string()],
                HostNetworkGroup::default()
            )]
        );
    }

    #[tokio::test]
    async fn a_tie_with_an_extranet_network_pushes_an_empty_group() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 7, "n7.example.com");

        let res = schema
            .execute_as_system_admin(&replace("7", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));

        // An Extranet and a Gateway network of the same width decide the
        // same addresses, and the Extranet network makes them not internal.
        let tie = [
            network(
                "a",
                "EXTRANET",
                r#"{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }"#,
            ),
            network(
                "b",
                "GATEWAY",
                r#"{ hosts: [], networks: ["10.0.0.0/8"], ranges: [] }"#,
            ),
        ]
        .join(", ");
        let res = schema
            .execute_as_system_admin(&replace("7", "2", &tie))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "2" }));
        let target = vec!["001.hog.n7.example.com".to_string()];
        assert_eq!(
            pushes.internal(),
            vec![
                vec![(target.clone(), group(&[], &["10.0.0.0/8"], &[]))],
                vec![(target, HostNetworkGroup::default())],
            ]
        );
    }

    #[tokio::test]
    async fn a_nested_extranet_network_is_cut_out_of_the_internal_group() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 1, "n1.example.com");

        let networks = [
            network("office", "INTRANET", OFFICE),
            network(
                "partner",
                "EXTRANET",
                r#"{ hosts: [], networks: ["10.200.0.0/16"], ranges: [] }"#,
            ),
        ]
        .join(", ");
        let res = schema
            .execute_as_system_admin(&replace("1", "1", &networks))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));

        let expected = group(
            &[],
            &[],
            &[
                ("10.0.0.0", "10.199.255.255"),
                ("10.201.0.0", "10.255.255.255"),
            ],
        );
        assert_eq!(
            pushes.internal(),
            vec![vec![(
                vec!["001.hog.n1.example.com".to_string()],
                expected.clone()
            )]]
        );
        assert_eq!(get_customer_networks(&schema.store(), 1).unwrap(), expected);
    }

    #[tokio::test]
    async fn only_a_change_to_the_internal_addresses_is_pushed() {
        const PARTNER: &str = r#"{ hosts: [], networks: ["172.16.0.0/12"], ranges: [] }"#;
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 1, "n1.example.com");
        let target = vec!["001.hog.n1.example.com".to_string()];

        // An Extranet network outside the Intranet network is left out.
        let networks = [
            network("office", "INTRANET", OFFICE),
            network("partner", "EXTRANET", PARTNER),
        ]
        .join(", ");
        let res = schema
            .execute_as_system_admin(&replace("1", "1", &networks))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        let office = group(&[], &["10.0.0.0/8"], &[]);
        assert_eq!(
            pushes.internal(),
            vec![vec![(target.clone(), office.clone())]]
        );

        // Another Extranet network outside every Intranet and Gateway
        // network leaves the internal addresses as they were.
        let networks = [
            network("office", "INTRANET", OFFICE),
            network("partner", "EXTRANET", PARTNER),
            network(
                "vendor",
                "EXTRANET",
                r#"{ hosts: [], networks: ["192.168.0.0/16"], ranges: [] }"#,
            ),
        ]
        .join(", ");
        let res = schema
            .execute_as_system_admin(&replace("1", "2", &networks))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "2" }));
        assert_eq!(pushes.internal().len(), 1);

        // An Extranet network inside the Intranet network changes them.
        let networks = [
            network("office", "INTRANET", OFFICE),
            network("partner", "EXTRANET", PARTNER),
            network(
                "vendor",
                "EXTRANET",
                r#"{ hosts: [], networks: ["10.200.0.0/16"], ranges: [] }"#,
            ),
        ]
        .join(", ");
        let res = schema
            .execute_as_system_admin(&replace("1", "3", &networks))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "3" }));
        assert_eq!(
            pushes.internal(),
            vec![
                vec![(target.clone(), office)],
                vec![(
                    target,
                    group(
                        &[],
                        &[],
                        &[
                            ("10.0.0.0", "10.199.255.255"),
                            ("10.201.0.0", "10.255.255.255"),
                        ],
                    )
                )],
            ]
        );
    }

    #[tokio::test]
    async fn remove_pushes_an_empty_group() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 7, "n7.example.com");
        schema
            .store()
            .customer_networks_map()
            .replace(
                7,
                1,
                vec![OwnedNetwork {
                    name: "office".to_string(),
                    network_type: NetworkType::Intranet,
                    group: group(&[], &["10.0.0.0/8"], &[]),
                }],
            )
            .unwrap();

        let res = schema.execute_as_system_admin(REMOVE_7).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": true }));
        assert_eq!(
            pushes.internal(),
            vec![vec![(
                vec!["001.hog.n7.example.com".to_string()],
                HostNetworkGroup::default()
            )]]
        );

        // Nothing was removed, so nothing is pushed.
        let res = schema.execute_as_system_admin(REMOVE_7).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": false }));
        assert_eq!(pushes.internal().len(), 1);
    }

    #[tokio::test]
    async fn customer_without_nodes_gets_no_push() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 8, "n8.example.com");

        let res = schema
            .execute_as_system_admin(&replace("7", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        let res = schema.execute_as_system_admin(REMOVE_7).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": true }));
        assert_eq!(pushes.internal(), Vec::<Push>::new());
    }

    #[tokio::test]
    async fn get_customer_networks_reads_the_customer_networks_table() {
        let schema = TestSchema::new().await;
        let store = schema.store();
        assert_eq!(
            get_customer_networks(&store, 0).unwrap(),
            HostNetworkGroup::default()
        );

        store
            .customer_networks_map()
            .replace(
                0,
                1,
                vec![
                    OwnedNetwork {
                        name: "office".to_string(),
                        network_type: NetworkType::Intranet,
                        group: group(&["192.168.0.1"], &[], &[]),
                    },
                    OwnedNetwork {
                        name: "partner".to_string(),
                        network_type: NetworkType::Extranet,
                        group: group(&[], &["172.16.0.0/12"], &[("10.1.0.1", "10.1.0.9")]),
                    },
                ],
            )
            .unwrap();
        // The Extranet network is not internal, so it is left out.
        assert_eq!(
            get_customer_networks(&store, 0).unwrap(),
            group(&["192.168.0.1"], &[], &[])
        );
    }

    /// Stores a fixed policy `name` of `customer_id` reading the sensor of
    /// node `sensor_host`, and assigns it to `generator` unless that is
    /// `None`.
    fn policy_of(
        schema: &TestSchema,
        name: &str,
        customer_id: u32,
        sensor_host: &str,
        generator: Option<&ModelInstance>,
    ) {
        let store = schema.store();
        let id = insert_policy(&store, name, customer_id, &sensor_name(sensor_host));
        let map = store.time_series_generation_policy_map();
        match generator {
            Some(generator) => map.assign(id, Some(generator), true),
            None => map.fix(id),
        }
        .expect("store the policy");
    }

    #[tokio::test]
    async fn a_network_write_tells_the_generators_of_the_customers_policies() {
        let (agent_manager, deliveries) = DeliveryRecorder::boxed();
        let schema = TestSchema::new_with_params(agent_manager, None).await;
        let first = insert_generator_node(&schema.store(), "g1.example.com", 7);
        let second = insert_generator_node(&schema.store(), "g2.example.com", 7);
        let other = insert_generator_node(&schema.store(), "d.example.com", 8);
        policy_of(&schema, "a1", 7, "g1.example.com", Some(&first));
        policy_of(&schema, "a2", 7, "g2.example.com", Some(&first));
        policy_of(&schema, "b", 7, "g2.example.com", Some(&second));
        policy_of(&schema, "unassigned", 7, "g1.example.com", None);
        policy_of(&schema, "d", 8, "d.example.com", Some(&other));
        let generators_of_7 = vec![first.clone(), second.clone()];

        let res = schema
            .execute_as_system_admin(&replace("7", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        assert_eq!(deliveries.calls(), std::slice::from_ref(&generators_of_7));

        // Only the type changes, and the generators are still told.
        let res = schema
            .execute_as_system_admin(&replace("7", "2", &network("office", "EXTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "2" }));
        assert_eq!(
            deliveries.calls(),
            [generators_of_7.clone(), generators_of_7.clone()]
        );

        // A stale write tells nobody.
        let res = schema
            .execute_as_system_admin(&replace("7", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(error_message(&res), "stale revision");
        assert_eq!(deliveries.calls().len(), 2);

        let res = schema.execute_as_system_admin(REMOVE_7).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": true }));
        assert_eq!(
            deliveries.calls(),
            [
                generators_of_7.clone(),
                generators_of_7.clone(),
                generators_of_7.clone()
            ]
        );

        // Removing nothing tells nobody.
        let res = schema.execute_as_system_admin(REMOVE_7).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": false }));
        assert_eq!(deliveries.calls().len(), 3);

        // A customer without an assigned policy tells nobody.
        let res = schema
            .execute_as_system_admin(&replace("9", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        assert_eq!(deliveries.calls().len(), 3);

        // Customer 8's generator is told only of customer 8's networks.
        let res = schema
            .execute_as_system_admin(&replace("8", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        assert_eq!(deliveries.calls().last(), Some(&vec![other]));
        assert!(
            deliveries
                .calls()
                .iter()
                .take(3)
                .all(|call| call == &generators_of_7)
        );
    }

    #[tokio::test]
    async fn the_hog_push_is_unchanged_beside_the_generators_of_the_customers_policies() {
        let (schema, pushes) = recording_schema().await;
        insert_node(&schema, 7, "n7.example.com");
        let generator = insert_generator_node(&schema.store(), "g7.example.com", 7);
        policy_of(&schema, "a", 7, "g7.example.com", Some(&generator));

        // Hog gets the internal group, and the generator's node is not among
        // its targets.
        let res = schema
            .execute_as_system_admin(&replace("7", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        let expected = group(&[], &["10.0.0.0/8"], &[]);
        assert_eq!(
            pushes.internal(),
            vec![vec![(
                vec!["001.hog.n7.example.com".to_string()],
                expected.clone()
            )]]
        );

        // A change of the type alone still notifies the generators, but Hog
        // skips an internal group that did not change.
        let res = schema
            .execute_as_system_admin(&replace("7", "2", &network("office", "GATEWAY", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "2" }));
        assert_eq!(pushes.internal().len(), 1);

        // A change of the type to Extranet empties the internal group, so Hog
        // is pushed the empty group.
        let res = schema
            .execute_as_system_admin(&replace("7", "3", &network("office", "EXTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "3" }));

        // A removal pushes the empty group to Hog alone.
        let res = schema.execute_as_system_admin(REMOVE_7).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": true }));
        let target = vec!["001.hog.n7.example.com".to_string()];
        assert_eq!(
            pushes.internal(),
            vec![
                vec![(target.clone(), expected)],
                vec![(target.clone(), HostNetworkGroup::default())],
                vec![(target, HostNetworkGroup::default())],
            ]
        );
    }

    #[tokio::test]
    async fn a_network_write_is_kept_when_the_policies_cannot_be_read() {
        const STATES_DIRECTORY: &str = "states.db";
        const POLICY_COLUMN_FAMILY: &str = "time series generation policy";

        if CapturedEvents::run_isolated(
            module_path!(),
            "a_network_write_is_kept_when_the_policies_cannot_be_read",
        ) {
            return;
        }
        let db_dir = tempfile::tempdir().unwrap();
        {
            // Match review-database's layout and write an undecodable
            // policy. Close the raw database before Store opens it and
            // creates the remaining tables.
            let mut options = rocksdb::Options::default();
            options.create_if_missing(true);
            options.create_missing_column_families(true);
            let db = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_cf(
                &options,
                db_dir.path().join(STATES_DIRECTORY),
                [POLICY_COLUMN_FAMILY],
            )
            .unwrap();
            let column_family = db.cf_handle(POLICY_COLUMN_FAMILY).unwrap();
            db.put_cf(column_family, b"undecodable", [0xff]).unwrap();
        }
        let (agent_manager, deliveries) = DeliveryRecorder::boxed();
        let schema = TestSchema::new_in(agent_manager, db_dir).await;

        // The networks are stored, the failure is logged, and nobody is
        // told.
        let (events, guard) = CapturedEvents::start();
        let res = schema
            .execute_as_system_admin(&replace("7", "1", &network("office", "INTRANET", OFFICE)))
            .await;
        assert_eq!(data(res), json!({ "replaceCustomerNetworks": "1" }));
        assert_eq!(
            schema
                .store()
                .customer_networks_map()
                .get(7)
                .unwrap()
                .map(|set| set.revision),
            Some(1)
        );
        let res = schema.execute_as_system_admin(REMOVE_7).await;
        assert_eq!(data(res), json!({ "removeCustomerNetworks": true }));
        drop(guard);
        assert_eq!(deliveries.calls(), NO_DELIVERIES);
        let failures: Vec<_> = events
            .messages()
            .into_iter()
            .filter(|message| {
                message.starts_with(
                    "Failed to find the Time Series Generators of customer 7 to tell that its \
                     networks changed",
                )
            })
            .collect();
        assert_eq!(failures.len(), 2, "{failures:?}");
    }
}
