//! The members of the channels an event filter lists.

use std::collections::{BTreeSet, HashSet};

use anyhow::{Context as _, anyhow};
use async_graphql::{Context, ID};
use review_database::{ChannelMember, Store, event::Direction};

use super::{exclusive_range, readable_event};
use crate::graphql::{customer_access::users_customers, store_failure::store_failure};

/// Returns the members, as they are now, of the channels `ids` among those of
/// the caller's customers, or of all customers for a caller without a customer
/// scope. An ID that is not found there adds nothing.
///
/// The store has no list of the customers that have channels. For a caller
/// without a scope, the channels are therefore looked for under the customers
/// that have a node, networks or network lists, and, if one is not found
/// there, under those that the events from `start` to `end` are stored for. A
/// customer without any of these is missed.
///
/// # Errors
///
/// Returns an error if an ID is not a number or the store cannot be read.
pub(super) fn channel_members(
    ctx: &Context<'_>,
    store: &Store,
    ids: &[ID],
    start: Option<jiff::Timestamp>,
    end: Option<jiff::Timestamp>,
) -> anyhow::Result<Vec<ChannelMember>> {
    let mut search = Search {
        store,
        missing: parse_ids(ids)?,
        members: Vec::new(),
    };
    if let Some(customers) = users_customers(ctx).map_err(|e| anyhow!("{}", e.message))? {
        for customer_id in customers {
            search.look_under(customer_id)?;
        }
        return Ok(search.members);
    }

    let mut customers = customers_with_records(store)?;
    for &customer_id in &customers {
        search.look_under(customer_id)?;
    }
    if search.missing.is_empty() {
        return Ok(search.members);
    }
    let Some((earliest, latest)) =
        exclusive_range(start, end).map_err(|e| anyhow!("{}", e.message))?
    else {
        return Ok(search.members);
    };
    for item in store.events().iter_from(earliest, Direction::Forward) {
        let Some((key, event)) = readable_event(ctx, item)? else {
            continue;
        };
        if key > latest || search.missing.is_empty() {
            break;
        }
        let customer_id = event.stamp().customer_id;
        if customers.insert(customer_id) {
            search.look_under(customer_id)?;
        }
    }
    Ok(search.members)
}

/// The channels still to be found, and the members of those found.
struct Search<'s> {
    store: &'s Store,
    missing: HashSet<u32>,
    members: Vec<ChannelMember>,
}

impl Search<'_> {
    /// Takes the members of the missing channels that `customer_id` has.
    fn look_under(&mut self, customer_id: u32) -> anyhow::Result<()> {
        if self.missing.is_empty() {
            return Ok(());
        }
        let channels = self
            .store
            .channels_map()
            .list(customer_id)
            .map_err(|e| read_failure("channels", &e))?;
        for channel in channels {
            if self.missing.remove(&channel.id) {
                self.members.extend(channel.members);
            }
        }
        Ok(())
    }
}

/// Parses the IDs of channels, leaving out numbers too large for the ID of any
/// channel.
fn parse_ids(ids: &[ID]) -> anyhow::Result<HashSet<u32>> {
    let mut parsed = HashSet::with_capacity(ids.len());
    for id in ids {
        match id.as_str().parse::<u32>() {
            Ok(id) => {
                parsed.insert(id);
            }
            Err(e) if *e.kind() == std::num::IntErrorKind::PosOverflow => {}
            Err(e) => {
                return Err(e).with_context(|| format!("invalid ID: {}", id.as_str()));
            }
        }
    }
    Ok(parsed)
}

/// Returns the customers that have a node, by its applied or its draft profile,
/// networks or network lists.
fn customers_with_records(store: &Store) -> anyhow::Result<BTreeSet<u32>> {
    let mut customers = BTreeSet::new();
    for node in store.node_map().iter(Direction::Forward, None) {
        let node = node.map_err(|e| read_failure("nodes", &e))?;
        customers.extend(
            [node.profile, node.profile_draft]
                .into_iter()
                .flatten()
                .map(|profile| profile.customer_id),
        );
    }
    for entry in store.customer_networks_map().iter() {
        let (customer_id, _) = entry.map_err(|e| read_failure("customer networks", &e))?;
        customers.insert(customer_id);
    }
    for entry in store.network_lists_map().iter() {
        let (customer_id, _) = entry.map_err(|e| read_failure("network lists", &e))?;
        customers.insert(customer_id);
    }
    Ok(customers)
}

/// Logs `error` of a read of `what`, and returns the error a caller gets for
/// it, which does not hold the cause.
fn read_failure(what: &str, error: &anyhow::Error) -> anyhow::Error {
    anyhow!(store_failure(format_args!("cannot read the {what}"), error).message)
}
