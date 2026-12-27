use std::net::IpAddr;

use async_graphql::{Context, Enum, Error, ErrorExtensions, ID, Result, SimpleObject};
use tracing::{info, warn};

use super::super::{SharedAgentManager, customer_access, get_store, timestamp::Timestamp};
use crate::backend::{EtcHostsHost, HostAddressSource, HostsBlockOutcome};
use crate::{info_with_caller, warn_with_caller};

/// The origin of the host-to-host address in the managed host table.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
pub(super) enum NodeHostAddressSource {
    Installer,
    Connection,
    Operator,
}

/// The host-to-host address and the Host Agent's last host table answer.
#[derive(SimpleObject)]
pub(super) struct NodeHostAddress {
    /// The address other hosts' blocks currently get for this host, or null when unknown.
    address: Option<String>,
    source: NodeHostAddressSource,
    /// The IP this host's Host Agent is connected from, or null when not connected.
    connection_address: Option<String>,
    /// The last answer of this host's Host Agent to the host table, or null when none.
    hosts_block: Option<HostsBlockResult>,
}

/// The Host Agent's last answer to the host table.
#[derive(SimpleObject)]
struct HostsBlockResult {
    at: Timestamp,
    /// True when the Host Agent wrote the block as requested.
    applied: bool,
    /// The refusal, error or timeout message, or null when the block was written.
    error: Option<String>,
    conflicts: Vec<HostsBlockConflict>,
}

/// A name whose address outside the managed block conflicts with the requested address.
#[derive(SimpleObject)]
struct HostsBlockConflict {
    name: String,
    existing: String,
    requested: String,
}

impl From<EtcHostsHost> for NodeHostAddress {
    fn from(host: EtcHostsHost) -> Self {
        Self {
            address: host.address.map(|address| address.to_string()),
            source: match host.source {
                HostAddressSource::Installer => NodeHostAddressSource::Installer,
                HostAddressSource::Connection => NodeHostAddressSource::Connection,
                HostAddressSource::Operator => NodeHostAddressSource::Operator,
            },
            connection_address: host.connection_address.map(|address| address.to_string()),
            hosts_block: host.last_result.map(Into::into),
        }
    }
}

impl From<HostsBlockOutcome> for HostsBlockResult {
    fn from(outcome: HostsBlockOutcome) -> Self {
        let (applied, error, conflicts) = match outcome.result {
            Ok(conflicts) => (
                true,
                None,
                conflicts
                    .into_iter()
                    .map(|conflict| HostsBlockConflict {
                        name: conflict.name,
                        existing: conflict.existing.to_string(),
                        requested: conflict.requested.to_string(),
                    })
                    .collect(),
            ),
            Err(error) => (false, Some(error), vec![]),
        };
        Self {
            at: outcome.at.into(),
            applied,
            error,
            conflicts,
        }
    }
}

pub(super) async fn load(
    ctx: &Context<'_>,
    profile: Option<&review_database::NodeProfile>,
) -> Option<NodeHostAddress> {
    let profile = profile?;
    let result = async {
        let manager = ctx.data::<SharedAgentManager>()?;
        let mut view = manager
            .etc_hosts_view(std::slice::from_ref(&profile.hostname))
            .await?;
        Ok::<_, Error>(if view.managed {
            view.hosts.remove(&profile.hostname).map(Into::into)
        } else {
            None
        })
    }
    .await;
    match result {
        Ok(address) => address,
        Err(error) => {
            warn_with_caller!(
                ctx,
                "Failed to read host address for {}: {error:?}",
                profile.hostname
            );
            None
        }
    }
}

pub(super) async fn distribute(ctx: &Context<'_>) {
    let result = async {
        ctx.data::<SharedAgentManager>()?
            .distribute_etc_hosts()
            .await?;
        Ok::<_, Error>(())
    }
    .await;
    if let Err(error) = result {
        warn_with_caller!(ctx, "Failed to distribute the host table: {error:?}");
    }
}

#[derive(Clone, Copy)]
enum HostAddressRefusal {
    Unmanaged,
    NotApplied,
    Installer,
    Invalid,
    Conflict,
}

fn refusal(code: HostAddressRefusal, message: impl Into<String>) -> Error {
    let code = match code {
        HostAddressRefusal::Unmanaged => "ETC_HOSTS_UNMANAGED",
        HostAddressRefusal::NotApplied => "NODE_NOT_APPLIED",
        HostAddressRefusal::Installer => "INSTALLER_HOST",
        HostAddressRefusal::Invalid => "INVALID_HOST_ADDRESS",
        HostAddressRefusal::Conflict => "HOST_ADDRESS_CONFLICT",
    };
    Error::new(message).extend_with(|_, extensions| extensions.set("code", code))
}

pub(super) async fn update(
    ctx: &Context<'_>,
    id: ID,
    old: Option<&str>,
    new: Option<&str>,
) -> Result<ID> {
    let node = customer_access::load_accessible_node(ctx, &id)?;
    let hostnames = node
        .profile
        .as_ref()
        .map_or(&[][..], |profile| std::slice::from_ref(&profile.hostname));
    let view = ctx
        .data::<SharedAgentManager>()?
        .etc_hosts_view(hostnames)
        .await?;
    if !view.managed {
        return Err(refusal(
            HostAddressRefusal::Unmanaged,
            "the host table is not managed",
        ));
    }
    let profile = node.profile.as_ref().ok_or_else(|| {
        refusal(
            HostAddressRefusal::NotApplied,
            "the node has no applied profile",
        )
    })?;
    if view
        .hosts
        .get(&profile.hostname)
        .is_some_and(|host| host.installer)
    {
        return Err(refusal(
            HostAddressRefusal::Installer,
            "the host address is fixed by the installer",
        ));
    }
    let parse = |value: &str| {
        value.parse::<IpAddr>().map_err(|_| {
            refusal(
                HostAddressRefusal::Invalid,
                format!("invalid host address: {value}"),
            )
        })
    };
    let old = old.map(parse).transpose()?;
    let new = new.map(parse).transpose()?;
    if let Some(address) = new
        && (address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || matches!(address, IpAddr::V6(address) if address.to_ipv4_mapped().is_some()))
    {
        return Err(refusal(
            HostAddressRefusal::Invalid,
            format!("invalid host address: {address}"),
        ));
    }
    {
        let store = get_store(ctx)?;
        store
            .node_map()
            .update_host_address(node.id, old, new)
            .map_err(|error| {
                if error
                    .downcast_ref::<review_database::HostAddressConflict>()
                    .is_some()
                {
                    refusal(HostAddressRefusal::Conflict, error.to_string())
                } else {
                    crate::graphql::store_failure::store_failure(
                        "cannot update host address",
                        &error,
                    )
                }
            })?;
    }
    info_with_caller!(
        ctx,
        "Node {} ({}) host address changed: {old:?} -> {new:?}",
        node.id,
        node.name
    );
    distribute(ctx).await;
    Ok(id)
}

#[cfg(test)]
mod tests;
