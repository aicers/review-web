//! The traffic filter rules of each host, keyed by host name.
//!
//! The rules of a host say which networks and ports its Sensor leaves out of
//! its records. A host belongs to the customer of the node whose applied
//! profile has its host name, so a caller limited to customers works only with
//! the rules of the hosts of these customers, and the rules do not outlive the
//! node's tie to the customer and the host name.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use anyhow::anyhow;
use async_graphql::{Context, Object, Result};
use futures::future::join_all;
use ipnet::IpNet;
use itertools::Itertools;
use review_database::{self as database, Store};
use tracing::{error, info, warn};

use super::customer_access::{
    check_hostname_access, check_hostnames_access, hostname_customer_id_map, is_member,
    users_customers,
};
use super::node::applied_customer_and_hostname;
use super::{Role, RoleGuard, SharedAgentManager};
use crate::graphql::timestamp::Timestamp;
use crate::{error_with_caller, info_with_caller, warn_with_caller};

/// The lock that orders every write and every sending of traffic filter rules,
/// and every listing that is limited to customers, one per schema.
///
/// A mutation of the rules holds it from before its access check until it has
/// written or sent them. A write that may change the customer or the host name
/// of a node, or removes the node, holds it from before the write until the
/// rules of the node's host are deleted and its Sensor has been sent an empty
/// list. So a mutation either finishes before the node changes, and what it
/// stored or sent is undone, or is checked against the changed node.
///
/// A listing for a caller limited to customers holds it from before its access
/// check until it has read the rules, so it never returns the rules a host was
/// given after the host went to another customer.
///
/// Take it after
/// [`lock_engine_config`](super::engine_config::lock_engine_config), in an
/// operation that takes both, and before [`get_store`](super::get_store).
#[derive(Default)]
pub(crate) struct TrafficFiltersLock {
    mutex: tokio::sync::Mutex<()>,
    /// How many operations hold or wait for the lock.
    #[cfg(test)]
    users: std::sync::atomic::AtomicUsize,
}

impl TrafficFiltersLock {
    /// Returns how many operations hold or wait for the lock.
    #[cfg(test)]
    pub(super) fn users(&self) -> usize {
        self.users.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The guard of a held [`TrafficFiltersLock`].
pub(super) struct TrafficFiltersGuard<'a> {
    _guard: tokio::sync::MutexGuard<'a, ()>,
    #[cfg(test)]
    _user: LockUser<'a>,
}

/// Counts an operation among the users of a [`TrafficFiltersLock`] from before
/// it waits for the lock until it releases it or stops waiting.
#[cfg(test)]
struct LockUser<'a>(&'a std::sync::atomic::AtomicUsize);

#[cfg(test)]
impl<'a> LockUser<'a> {
    fn new(users: &'a std::sync::atomic::AtomicUsize) -> Self {
        users.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(users)
    }
}

#[cfg(test)]
impl Drop for LockUser<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Waits for the traffic filter rules to be free and locks them.
///
/// # Errors
///
/// Returns an error if the schema holds no [`TrafficFiltersLock`].
pub(super) async fn lock_traffic_filters<'a>(ctx: &Context<'a>) -> Result<TrafficFiltersGuard<'a>> {
    let lock = ctx.data::<Arc<TrafficFiltersLock>>()?;
    #[cfg(test)]
    let user = LockUser::new(&lock.users);
    let guard = lock.mutex.lock().await;
    Ok(TrafficFiltersGuard {
        _guard: guard,
        #[cfg(test)]
        _user: user,
    })
}

/// Deletes the rules that a write of a node leaves behind, and returns the
/// host name whose Sensor is to be sent an empty list with
/// [`send_empty_rules`] before `_lock` is released.
///
/// `before` is the node as it was stored before the write, and `after` as the
/// write stored it, or `None` if the write removed it. If the applied customer
/// or host name changed, the rules of the earlier host name are deleted, and
/// those stored under the new one. A failure is logged, since the node is
/// already written.
///
/// The Sensor is the one the node had before the write, whether or not any
/// rules were stored. It is addressed by the earlier host name, or by the new
/// one if the node had none.
pub(super) fn delete_rules_of_changed_node(
    ctx: &Context<'_>,
    _lock: &TrafficFiltersGuard<'_>,
    store: &Store,
    before: &database::Node,
    after: Option<&database::Node>,
) -> Option<String> {
    let earlier = applied_customer_and_hostname(before);
    let new = after.and_then(applied_customer_and_hostname);
    if earlier == new {
        return None;
    }

    let hostnames = || earlier.into_iter().chain(new).map(|(_, hostname)| hostname);
    let table = store.traffic_filter_map();
    for hostname in hostnames().dedup() {
        if let Err(e) = table.remove(hostname) {
            error_with_caller!(
                ctx,
                "Failed to delete the traffic filter rules of host {hostname} after its node changed: {e:#}"
            );
        }
    }

    let had_sensor = before
        .agents
        .iter()
        .any(|agent| agent.kind == database::AgentKind::Sensor);
    if had_sensor {
        hostnames()
            .find(|hostname| !hostname.is_empty())
            .map(ToString::to_string)
    } else {
        None
    }
}

/// Sends an empty list of rules to the Sensor of each of `hostnames`, logging
/// the ones that were not reached.
pub(super) async fn send_empty_rules(
    ctx: &Context<'_>,
    _lock: &TrafficFiltersGuard<'_>,
    hostnames: &[String],
) {
    join_all(hostnames.iter().map(|hostname| async move {
        let sent = match ctx.data::<SharedAgentManager>() {
            Ok(agent_manager) => agent_manager.update_traffic_filter_rules(hostname, &[]).await,
            Err(e) => Err(anyhow!(e.message)),
        };
        if let Err(e) = sent {
            warn_with_caller!(
                ctx,
                "Failed to send an empty list of traffic filter rules to the Sensor of host {hostname} after its node changed: {e:#}. A Sensor keeps the rules in memory only, so it drops any earlier ones when it is restarted"
            );
        }
    }))
    .await;
}

#[derive(Default)]
pub(super) struct TrafficFilterQuery;

#[Object]
impl TrafficFilterQuery {
    /// traffic filtering rules of agents.
    ///
    /// Without `hostFqdns`, a caller limited to customers gets the rules of the hosts of these
    /// customers only. With it, the request is refused with `Forbidden` if any of the hosts is not
    /// theirs. A host belongs to the customer of the node whose applied profile has its name.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn traffic_filter_list(
        &self,
        ctx: &Context<'_>,
        host_fqdns: Option<Vec<String>>,
    ) -> Result<Option<Vec<TrafficFilter>>> {
        let users_customers = users_customers(ctx)?;
        // A caller without a limit has no access check that a move of a node
        // could overtake, so their list doesn't wait for a slow Sensor.
        let _lock = if users_customers.is_some() {
            Some(lock_traffic_filters(ctx).await?)
        } else {
            None
        };
        if let Some(host_fqdns) = &host_fqdns {
            check_hostnames_access(ctx, host_fqdns)?;
        }
        let store = crate::graphql::get_store(ctx)?;
        let host_fqdns = match (host_fqdns, users_customers.as_deref()) {
            (None, Some(users_customers)) => {
                // Sorted, as the rules of all hosts are listed.
                let own: BTreeSet<String> = hostname_customer_id_map(&store)?
                    .into_iter()
                    .filter(|(_, customer_id)| is_member(Some(users_customers), *customer_id))
                    .map(|(hostname, _)| hostname)
                    .collect();
                Some(own.into_iter().collect())
            }
            (host_fqdns, _) => host_fqdns,
        };

        let res = store
            .traffic_filter_map()
            .get_list(&host_fqdns)
            .map_err(|e| {
                crate::graphql::store_failure::store_failure("cannot read traffic filter", &e)
            })?;
        Ok(res.map(|r| r.into_iter().map(Into::into).collect()))
    }
}

#[derive(Default)]
pub(super) struct TrafficFilterMutation;

#[Object]
impl TrafficFilterMutation {
    /// inserts traffic filtering rules
    ///
    /// Refused with `Forbidden` if the host does not belong to a customer the caller is limited to.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn insert_traffic_filter_rules(
        &self,
        ctx: &Context<'_>,
        host_fqdn: String,
        network: String,
        tcp_ports: Option<Vec<u16>>,
        udp_ports: Option<Vec<u16>>,
        description: Option<String>,
    ) -> Result<usize> {
        let _lock = lock_traffic_filters(ctx).await?;
        check_hostname_access(ctx, &host_fqdn)?;
        let network = parse_network(&network)?;
        let store = crate::graphql::get_store(ctx)?;
        let table = store.traffic_filter_map();

        table
            .add_rules(&host_fqdn, network, tcp_ports, udp_ports, description)
            .map_err(|e| {
                crate::graphql::store_failure::store_write(
                    "cannot write traffic filter",
                    "traffic filter",
                    &e,
                )
            })
    }

    /// updates traffic filtering rules
    ///
    /// Refused with `Forbidden` if the host does not belong to a customer the caller is limited to.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn update_traffic_filter_rules(
        &self,
        ctx: &Context<'_>,
        host_fqdn: String,
        network: String,
        tcp_ports: Option<Vec<u16>>,
        udp_ports: Option<Vec<u16>>,
        description: Option<String>,
    ) -> Result<usize> {
        let _lock = lock_traffic_filters(ctx).await?;
        check_hostname_access(ctx, &host_fqdn)?;
        let network = parse_network(&network)?;
        let store = crate::graphql::get_store(ctx)?;
        let table = store.traffic_filter_map();

        table
            .update(&host_fqdn, network, tcp_ports, udp_ports, description)
            .map_err(|e| {
                crate::graphql::store_failure::store_write(
                    "cannot write traffic filter",
                    "traffic filter",
                    &e,
                )
            })
    }

    /// clears traffic filtering rules
    ///
    /// Refused with `Forbidden` if the host does not belong to a customer the caller is limited to.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn clear_traffic_filter_rules(
        &self,
        ctx: &Context<'_>,
        host_fqdn: String,
    ) -> Result<usize> {
        let _lock = lock_traffic_filters(ctx).await?;
        check_hostname_access(ctx, &host_fqdn)?;
        let store = crate::graphql::get_store(ctx)?;
        let table = store.traffic_filter_map();

        info_with_caller!(ctx, "All traffic filters have been deleted");
        table
            .remove(&host_fqdn)
            .map_err(|e| {
                crate::graphql::store_failure::store_write(
                    "cannot write traffic filter",
                    "traffic filter",
                    &e,
                )
            })
            .map(|()| 0)
    }

    /// removes traffic filtering rules from the agent
    ///
    /// Refused with `Forbidden` if the host does not belong to a customer the caller is limited to.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn remove_traffic_filter_rules(
        &self,
        ctx: &Context<'_>,
        host_fqdn: String,
        networks: Vec<String>,
    ) -> Result<usize> {
        let _lock = lock_traffic_filters(ctx).await?;
        check_hostname_access(ctx, &host_fqdn)?;
        let mut new_rules: Vec<IpNet> = Vec::new();
        for network in networks {
            new_rules.push(parse_network(&network)?);
        }
        let store = crate::graphql::get_store(ctx)?;
        let table = store.traffic_filter_map();

        table.remove_rules(&host_fqdn, &new_rules).map_err(|e| {
            crate::graphql::store_failure::store_write(
                "cannot write traffic filter",
                "traffic filter",
                &e,
            )
        })
    }

    /// applies traffic filtering rules to the agents if it is connected
    ///
    /// Refused with `Forbidden`, before anything is sent, if any of the hosts does not belong to a
    /// customer the caller is limited to.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn apply_traffic_filter_rules(
        &self,
        ctx: &Context<'_>,
        host_fqdns: Vec<String>,
    ) -> Result<Vec<String>> {
        let _lock = lock_traffic_filters(ctx).await?;
        check_hostnames_access(ctx, &host_fqdns)?;
        let agent_manager = ctx.data::<SharedAgentManager>()?;
        let mut res = Vec::new();
        for host_fqdn in &host_fqdns {
            let rules = {
                let store = crate::graphql::get_store(ctx)?;
                let table = store.traffic_filter_map();
                table
                    .get(host_fqdn)
                    .map_err(|e| {
                        crate::graphql::store_failure::store_failure(
                            "cannot read traffic filter",
                            &e,
                        )
                    })?
                    .map_or(vec![], |tf| tf.rules())
            };
            if let Err(e) = agent_manager
                .update_traffic_filter_rules(host_fqdn, &rules)
                .await
            {
                res.push(format!("{host_fqdn}: update request failed. {e:?}"));
            } else {
                let store = crate::graphql::get_store(ctx)?;
                let table = store.traffic_filter_map();
                table.update_time(host_fqdn).map_err(|e| {
                    crate::graphql::store_failure::store_failure("cannot read traffic filter", &e)
                })?;
                res.push(format!("{host_fqdn}: {} rules are updated.", rules.len()));
            }
        }
        Ok(res)
    }
}

fn parse_network(network: &str) -> Result<IpNet> {
    if network.to_lowercase() == "any" {
        IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).map_err(Into::into)
    } else {
        network.parse::<IpNet>().map_err(Into::into)
    }
}

struct TrafficFilter {
    inner: database::TrafficFilter,
}

#[Object]
impl TrafficFilter {
    /// Host FQDN
    async fn host_fqdn(&self) -> &str {
        &self.inner.host_fqdn
    }

    /// The traffic filter rules.
    async fn rules(&self) -> Vec<String> {
        #[allow(clippy::type_complexity)] // allowable and even clearer for this case
        let mut rules: Vec<(IpNet, Option<Vec<u16>>, Option<Vec<u16>>)> = self.inner.rules();
        rules.sort_by_key(|a| a.0);
        rules
            .into_iter()
            .map(|(net, tcp_ports, udp_ports)| {
                let tcp_ports = tcp_ports.map_or("-".to_string(), |ports| ports.iter().join(","));
                let udp_ports = udp_ports.map_or("-".to_string(), |ports| ports.iter().join(","));
                format!("{net}\t{tcp_ports}\t{udp_ports}")
            })
            .collect()
    }

    /// The last modification time.
    async fn last_modification_time(&self) -> Timestamp {
        self.inner.last_modification_time.into()
    }

    /// The latest time when rules are applied to the agent successfully.
    async fn update_time(&self) -> Option<Timestamp> {
        self.inner.update_time.map(Into::into)
    }

    /// The last modification time.
    async fn description(&self) -> Option<&str> {
        self.inner.description.as_deref()
    }
}

impl From<database::TrafficFilter> for TrafficFilter {
    fn from(inner: database::TrafficFilter) -> Self {
        Self { inner }
    }
}

#[cfg(test)]
mod tests {
    use crate::graphql::TestSchema;

    #[tokio::test]
    async fn insert_update_list() {
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertTrafficFilterRules(
                        hostFqdn: "moon"
                        network: "172.30.1.0/24"
                        tcpPorts: [80, 8080]
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r"{insertTrafficFilterRules: 1}");

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertTrafficFilterRules(
                        hostFqdn: "moon"
                        network: "192.168.0.0/16"
                        tcpPorts: [80, 8000, 8080]
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r"{insertTrafficFilterRules: 2}");

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertTrafficFilterRules(
                        hostFqdn: "sun"
                        network: "0.0.0.0/0"
                        udpPorts: [53]
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r"{insertTrafficFilterRules: 1}");

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    updateTrafficFilterRules(
                        hostFqdn: "sun"
                        network: "0.0.0.0/0"
                        udpPorts: [37, 53]
                        description: "drop NTP, DNS UDP ports"
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r"{updateTrafficFilterRules: 1}");

        let res = schema
            .execute_as_system_admin(
                r"query {
                    trafficFilterList(hostFqdns: null) {
                        hostFqdn
                        rules
                    }
                }",
            )
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{trafficFilterList: [{hostFqdn: "moon", rules: ["172.30.1.0/24\t80,8080\t-", "192.168.0.0/16\t80,8000,8080\t-"]}, {hostFqdn: "sun", rules: ["0.0.0.0/0\t-\t37,53"]}]}"#
        );
    }

    #[tokio::test]
    async fn remove_and_clear() {
        let schema = TestSchema::new().await;

        let res = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertTrafficFilterRules(
                        hostFqdn: "moon"
                        network: "172.30.1.0/24"
                        tcpPorts: [80, 8080]
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r"{insertTrafficFilterRules: 1}");

        let res: async_graphql::Response = schema
            .execute_as_system_admin(
                r#"mutation {
                    insertTrafficFilterRules(
                        hostFqdn: "moon"
                        network: "0.0.0.0/0"
                        udpPorts: [37, 53]
                        description: "drop NTP, DNS UDP ports"
                    )
                }"#,
            )
            .await;
        // This is considered duplicate since review-database 0.11.0.
        assert!(res.is_err());

        let res: async_graphql::Response = schema
            .execute_as_system_admin(
                r#"mutation {
                    removeTrafficFilterRules(
                        hostFqdn: "moon"
                        networks: ["0.0.0.0/0"]
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r"{removeTrafficFilterRules: 1}");

        let res: async_graphql::Response = schema
            .execute_as_system_admin(
                r#"mutation {
                    clearTrafficFilterRules(
                        hostFqdn: "moon"
                    )
                }"#,
            )
            .await;
        assert_eq!(res.data.to_string(), r"{clearTrafficFilterRules: 0}");
    }
}
