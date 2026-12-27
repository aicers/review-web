//! The members of the channels an event filter lists.

use std::collections::HashSet;

use anyhow::{Context as _, anyhow};
use async_graphql::{Context, ID};
use review_database::{Channel, ChannelMember, Store};

use crate::graphql::{
    customer_access::users_customers,
    store_failure::{StoreResultExt, store_failure_as_anyhow},
};

/// What failed when channels cannot be read, for the server's log.
const READ_CHANNELS: &str = "cannot read the channels";

/// Returns the members, as they are now, of the channels `ids` among those of
/// the caller's customers, or of all customers for a caller without a customer
/// scope. An ID that is not found there adds nothing.
///
/// For a caller with a scope, only the channels of each customer in it are
/// read. For one without, a single pass reads the channels of all customers. A
/// row the pass cannot read is logged, and the pass goes on after it. The row
/// fails the request only if an ID is still not found at the end, because that
/// channel can be in the row.
///
/// # Errors
///
/// Returns an error if an ID is not a number or the store cannot be read.
pub(super) fn channel_members(
    ctx: &Context<'_>,
    store: &Store,
    ids: &[ID],
) -> anyhow::Result<Vec<ChannelMember>> {
    let mut search = Search {
        missing: parse_ids(ids)?,
        members: Vec::new(),
    };
    let customers = users_customers(ctx).map_err(|e| anyhow!("{}", e.message))?;
    if search.missing.is_empty() {
        return Ok(search.members);
    }
    let table = store.channels_map();
    if let Some(customers) = customers {
        for customer_id in customers {
            search.take(
                table
                    .list(customer_id)
                    .map_store_failure_as_anyhow(READ_CHANNELS)?,
            );
            if search.missing.is_empty() {
                break;
            }
        }
        return Ok(search.members);
    }

    // The pass does not end when every ID is found, so a row that cannot be
    // read is logged wherever it is.
    let mut failure = None;
    for row in table.iter() {
        match row {
            Ok((_, channels)) => search.take(channels),
            Err(e) => failure = Some(store_failure_as_anyhow(READ_CHANNELS, &e)),
        }
    }
    match failure {
        Some(failure) if !search.missing.is_empty() => Err(failure),
        _ => Ok(search.members),
    }
}

/// The channels still to be found, and the members of those found.
struct Search {
    missing: HashSet<u32>,
    members: Vec<ChannelMember>,
}

impl Search {
    /// Takes the members of the missing channels that are among `channels`.
    fn take(&mut self, channels: Vec<Channel>) {
        for channel in channels {
            if self.missing.remove(&channel.id) {
                self.members.extend(channel.members);
            }
        }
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
