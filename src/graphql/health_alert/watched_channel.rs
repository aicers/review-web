//! The channels that are watched for missing traffic.

use async_graphql::{Context, Enum, ID, Object, Result, SimpleObject};
use review_database::ChannelError;
use tracing::info;

use super::super::{
    Role, RoleGuard,
    channel::{ChannelMember, not_found, parse_channel_id},
    customer_access::check_customer_membership,
    customer_network::parse_customer_id,
    get_store,
    store_failure::{StoreResultExt, store_failure},
};
use super::{based_on, host, stale};
use crate::{info_with_caller, metrics};

/// Why a watched channel cannot be judged.
///
/// The rows meant are the one-minute rows of all sensors on the member's host
/// that belong to the customer, contain the member's input port, arrived in the
/// last 3 minutes and were not late, which means at most 2 minutes old when they
/// were sent.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "metrics::ChannelObstacleReason")]
enum WatchedChannelObstacleReason {
    /// The channel has no members.
    NoMembers,
    /// There is no such row.
    NoValues,
    /// In the row that arrived last, the link of the input port is down, or was
    /// down during a part of the minute. An unknown link counts as up.
    LinkDown,
    /// The row that arrived last has no entry for the member's channel VLAN,
    /// because the sensor counted its packets under 4095, together with those of
    /// other channels.
    NotCountedApart,
}

/// Something that keeps a watched channel from being judged.
#[derive(SimpleObject)]
struct WatchedChannelObstacle {
    /// The reason; for a member, the first that applies in the order of the
    /// enum.
    reason: WatchedChannelObstacleReason,
    /// The member concerned, or null for a channel without members.
    member: Option<ChannelMember>,
}

/// A channel that is watched for missing traffic.
#[derive(SimpleObject)]
struct WatchedChannel {
    /// The ID of the channel, as `channels` returns it.
    id: ID,
    /// The name of the channel.
    name: String,
    /// Whether the channel can be judged now. No alert opens for one that cannot.
    can_be_judged: bool,
    /// Why the channel cannot be judged, with at most one entry for each member.
    /// Empty exactly if it can be judged.
    obstacles: Vec<WatchedChannelObstacle>,
}

/// The watched channels of a customer.
#[derive(SimpleObject)]
struct WatchedChannels {
    /// The watched channels, in the order they were added to the customer. A
    /// channel is not watched until someone turns it on.
    channels: Vec<WatchedChannel>,
    /// The revision of all watched channels of the customer together, which a
    /// change has to state. It is there also if none was ever watched.
    revision: String,
}

#[derive(Default)]
pub(super) struct WatchedChannelQuery;

#[Object]
impl WatchedChannelQuery {
    /// The channels of the customer that are watched for missing traffic, with
    /// their revision. A customer for which nothing was ever set has none, and a
    /// revision that a first change accepts.
    ///
    /// A caller limited to customers may read only those of a customer in scope,
    /// and is otherwise refused as by `channels`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn watched_channels(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<WatchedChannels> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let store = get_store(ctx)?;
        let watched = store
            .channels_map()
            .watched(customer_id)
            .map_store_failure("cannot read the watched channels")?;
        let now = host::now().map_store_failure("cannot read the time")?;
        let obstacles = metrics::channel_obstacles(&store, customer_id, &watched.value, now)
            .map_store_failure("cannot read the values of the watched channels")?;
        Ok(WatchedChannels {
            channels: watched
                .value
                .into_iter()
                .zip(obstacles)
                .map(|(channel, obstacles)| WatchedChannel {
                    id: ID(channel.id.to_string()),
                    name: channel.name,
                    can_be_judged: obstacles.is_empty(),
                    obstacles: obstacles
                        .into_iter()
                        .map(|obstacle| WatchedChannelObstacle {
                            reason: obstacle.reason.into(),
                            member: obstacle.member.map(Into::into),
                        })
                        .collect(),
                })
                .collect(),
            revision: watched.revision.to_string(),
        })
    }
}

#[derive(Default)]
pub(super) struct WatchedChannelMutation;

#[Object]
impl WatchedChannelMutation {
    /// Turns the watching of a channel of the customer for missing traffic on or
    /// off, returning the new revision of the customer's watched channels. By
    /// default, a channel is not watched.
    ///
    /// `revision` is that of `watchedChannels`. It succeeds if the channel is
    /// already watched, or not, as asked. An unfinished deletion of the
    /// customer's data does not refuse the change; the deletion removes it with
    /// the channel.
    ///
    /// A refused call changes nothing and has one of these error codes in
    /// `extensions.code`; if several apply, any one of them is returned:
    ///
    /// - `STALE_REVISION`: the watched channels of the customer have changed since
    ///   `revision`, also because one was removed. The `storedRevision` extension
    ///   holds the stored revision.
    /// - `CHANNEL_NOT_FOUND`: the customer has no channel with this ID, also when
    ///   another customer has one, or there is no such customer.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn set_channel_watched(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        channel_id: ID,
        watched: bool,
        revision: String,
    ) -> Result<String> {
        let customer_id = parse_customer_id(&customer_id).map_err(|_| not_found())?;
        let channel_id = parse_channel_id(&channel_id)?;
        let new = {
            let store = get_store(ctx)?;
            let channels = store.channels_map();
            let based_on = based_on(&revision, || {
                Ok(channels
                    .watched(customer_id)
                    .map_store_failure("cannot read the watched channels")?
                    .revision)
            })?;
            channels
                .set_watched(customer_id, channel_id, watched, based_on)
                .map_err(|e| watch_refusal(&e))?
        };
        info_with_caller!(
            ctx,
            "Watching channel {channel_id} of customer {customer_id} has been turned {}",
            if watched { "on" } else { "off" }
        );
        Ok(new.to_string())
    }
}

/// Maps a refusal of the watched channels to the error a resolver returns, and
/// every other error to the fixed text of [`store_failure`].
fn watch_refusal(error: &anyhow::Error) -> async_graphql::Error {
    if let Some(stale) = stale(error) {
        return stale;
    }
    match error.downcast_ref::<ChannelError>() {
        Some(ChannelError::NotFound { .. }) => not_found(),
        _ => store_failure("cannot write the watched channels", error),
    }
}
