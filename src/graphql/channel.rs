//! The capture channels of each customer, keyed by customer ID.
//!
//! A channel names capture points of a customer, each a sensor, an input port
//! and a channel VLAN tag as events carry them. Events store only those raw
//! values, and a caller looks the name up when it shows them.
//!
//! The rules on names, members and tags are the `channels` table's. The one
//! rule added here is that a member being added names a sensor of the
//! customer, which the table does not check.
//!
//! A channel also says whether sensors store its packets. After a change that
//! can affect what a sensor stores, the agent manager is told to send the
//! sensor its rules.

use std::collections::{BTreeSet, HashSet};

use async_graphql::{
    Context, Enum, ErrorExtensions, InputObject, Object, Result, SimpleObject, Value, types::ID,
};
use review_database::{self as database, ChannelError, Store};
use tracing::{error, info};

use super::customer_access::{check_customer_membership, customer_sensor_names};
use super::customer_deletion_guard;
use super::customer_network::parse_customer_id;
use super::dai::{coded, object};
use super::store_failure::store_failure;
use super::{Role, RoleGuard};
use crate::{backend::SharedAgentManager, info_with_caller};

const CHANNEL_NAME_EMPTY: &str = "CHANNEL_NAME_EMPTY";
const CHANNEL_NAME_TAKEN: &str = "CHANNEL_NAME_TAKEN";
const CHANNEL_MEMBER_DUPLICATED: &str = "CHANNEL_MEMBER_DUPLICATED";
const CHANNEL_MEMBER_TAKEN: &str = "CHANNEL_MEMBER_TAKEN";
const CHANNEL_VLAN_OUT_OF_RANGE: &str = "CHANNEL_VLAN_OUT_OF_RANGE";
const CHANNEL_SENSOR_NOT_IN_CUSTOMER: &str = "CHANNEL_SENSOR_NOT_IN_CUSTOMER";
const CHANNEL_NOT_FOUND: &str = "CHANNEL_NOT_FOUND";
const CHANNEL_CHANGED: &str = "CHANNEL_CHANGED";

#[derive(Default)]
pub(super) struct ChannelQuery;

#[Object]
impl ChannelQuery {
    /// The capture channels of the customer, in the order they were added, or
    /// an empty list if it has none.
    ///
    /// A caller scoped to customers may read only those of a customer in
    /// scope.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn channels(&self, ctx: &Context<'_>, customer_id: ID) -> Result<Vec<Channel>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .channels_map()
            .list(customer_id)
            .map_err(|e| store_failure("cannot read the channels", &e))?
            .into_iter()
            .map(Into::into)
            .collect())
    }
}

#[derive(Default)]
pub(super) struct ChannelMutation;

#[Object]
impl ChannelMutation {
    /// Adds a capture channel to the customer, returning the new channel's
    /// ID.
    ///
    /// The sensor of every member must be a sensor name of the customer: one
    /// that a node whose applied profile belongs to the customer gives to its
    /// events, excluding sensors marked as moved after a restore. The name and
    /// the input ports are stored as given. A caller
    /// scoped to customers may add a channel only to a customer in scope.
    ///
    /// A refused call changes nothing and has one of these error codes in
    /// `extensions.code`; if several apply, any one of them is returned:
    ///
    /// - `CHANNEL_NAME_EMPTY`: the name is empty.
    /// - `CHANNEL_NAME_TAKEN`: another channel of the customer has the name.
    /// - `CHANNEL_MEMBER_DUPLICATED`: a member is listed twice.
    /// - `CHANNEL_MEMBER_TAKEN`: a member is in another channel of the
    ///   customer. The `member` extension holds the member as
    ///   `{ sensor, inputPort, channelVlan }`, and `channel` that channel as
    ///   `{ id, name }`.
    /// - `CHANNEL_VLAN_OUT_OF_RANGE`: a `channelVlan` is neither null nor 1
    ///   to 4094. The `member` extension holds the member as
    ///   `{ sensor, inputPort, channelVlan }`.
    /// - `CHANNEL_SENSOR_NOT_IN_CUSTOMER`: the sensor of a member is not a
    ///   sensor name of the customer. The `sensor` extension holds it.
    /// - `CUSTOMER_DELETION_IN_PROGRESS`: a data deletion of the customer is
    ///   unfinished, also while it is stopped.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn insert_channel(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        channel: ChannelInput,
    ) -> Result<ID> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let (id, channel) = {
            let store = crate::graphql::get_store(ctx)?;
            customer_deletion_guard::check_customers(&store, [customer_id])?;

            let channel = channel.into_fields()?;
            check_added_members(&store, customer_id, &[], &channel.members)?;
            let id = store
                .channels_map()
                .add(customer_id, &channel)
                .map_err(|e| channel_refusal(&e))?;
            (id, channel)
        };
        info_with_caller!(ctx, "Channel {id} of customer {customer_id} has been added");
        tell_rules_changed(ctx, &channel.members).await;
        Ok(ID(id.to_string()))
    }

    /// Replaces the name, segment, members and `storeAll` of a capture channel
    /// of the customer together, returning the channel's ID, which does not
    /// change.
    ///
    /// `old` is the channel as the caller last read it, its members in the
    /// order they were read. An `old` without `storeAll` states that it was
    /// read as null. If the stored channel differs from it, nothing
    /// is written, so an edit cannot silently undo another operator's; read
    /// the channel again and repeat the edit.
    ///
    /// The sensor of a member that is in `new` and not in `old` must be a
    /// sensor name of the customer: one that a node whose applied profile
    /// belongs to the customer gives to its events, excluding sensors marked
    /// as moved after a restore. A member that is in `old`
    /// may stay in `new` even if its sensor was removed or now belongs to
    /// another customer, because it still names past events. A member is the
    /// whole of `sensor`, `inputPort` and `channelVlan`, so another port or
    /// tag on such a sensor is a new member and is refused.
    ///
    /// The name and the input ports are stored as given. A caller scoped to
    /// customers may change only a channel of a customer in scope.
    ///
    /// A refused call changes nothing and has one of these error codes in
    /// `extensions.code`; if several apply, any one of them is returned:
    ///
    /// - `CHANNEL_NOT_FOUND`: the customer has no channel with this `id`,
    ///   also when another customer has one.
    /// - `CHANNEL_CHANGED`: the stored channel differs from `old`.
    /// - `CHANNEL_NAME_EMPTY`: the new name is empty.
    /// - `CHANNEL_NAME_TAKEN`: another channel of the customer has the new
    ///   name.
    /// - `CHANNEL_MEMBER_DUPLICATED`: a member is listed twice in `new`.
    /// - `CHANNEL_MEMBER_TAKEN`: a member of `new` is in another channel of
    ///   the customer. The `member` extension holds the member as
    ///   `{ sensor, inputPort, channelVlan }`, and `channel` that channel as
    ///   `{ id, name }`.
    /// - `CHANNEL_VLAN_OUT_OF_RANGE`: a `channelVlan` in `new` is neither
    ///   null nor 1 to 4094. The `member` extension holds the member as
    ///   `{ sensor, inputPort, channelVlan }`.
    /// - `CHANNEL_SENSOR_NOT_IN_CUSTOMER`: the sensor of a newly added member
    ///   is not a sensor name of the customer. The `sensor` extension holds
    ///   it.
    /// - `CUSTOMER_DELETION_IN_PROGRESS`: a data deletion of the customer is
    ///   unfinished, also while it is stopped.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_channel(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        id: ID,
        old: ChannelInput,
        new: ChannelInput,
    ) -> Result<ID> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let id = parse_channel_id(&id)?;
        let (stored, new) = {
            let store = crate::graphql::get_store(ctx)?;
            customer_deletion_guard::check_customers(&store, [customer_id])?;

            let map = store.channels_map();
            let stored = map
                .get(customer_id, id)
                .map_err(|e| store_failure("cannot read a channel", &e))?
                .ok_or_else(not_found)?;
            if !old.is(&stored) {
                return Err(changed());
            }
            let new = new.into_fields()?;
            // The kept members are the stored ones, never those `old` claims,
            // and the table compares the stored channel with them again as it
            // writes.
            check_added_members(&store, customer_id, &stored.members, &new.members)?;
            map.update(customer_id, &stored, &new)
                .map_err(|e| channel_refusal(&e))?;
            (stored, new)
        };
        info_with_caller!(
            ctx,
            "Channel {id} of customer {customer_id} has been updated"
        );
        // The order of the members changes no rule.
        if stored.store_all != new.store_all
            || stored.members.iter().collect::<HashSet<_>>()
                != new.members.iter().collect::<HashSet<_>>()
        {
            tell_rules_changed(ctx, stored.members.iter().chain(&new.members)).await;
        }
        Ok(ID(id.to_string()))
    }

    /// Removes a capture channel of the customer, returning the removed
    /// channel's ID.
    ///
    /// Its name and members can then be used in another channel. A caller
    /// scoped to customers may remove only a channel of a customer in scope.
    ///
    /// A refused call changes nothing and has one of these error codes in
    /// `extensions.code`; if several apply, any one of them is returned:
    ///
    /// - `CHANNEL_NOT_FOUND`: the customer has no channel with this `id`,
    ///   also when another customer has one.
    /// - `CUSTOMER_DELETION_IN_PROGRESS`: a data deletion of the customer is
    ///   unfinished, also while it is stopped.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_channel(&self, ctx: &Context<'_>, customer_id: ID, id: ID) -> Result<ID> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let id = parse_channel_id(&id)?;
        let removed = {
            let store = crate::graphql::get_store(ctx)?;
            customer_deletion_guard::check_customers(&store, [customer_id])?;
            store
                .channels_map()
                .remove(customer_id, id)
                .map_err(|e| channel_refusal(&e))?
        };
        info_with_caller!(
            ctx,
            "Channel {id} of customer {customer_id} has been removed"
        );
        tell_rules_changed(ctx, &removed.members).await;
        Ok(ID(id.to_string()))
    }
}

/// A capture channel: a customer's name for one or more points where its
/// traffic is captured.
///
/// Detection events and network records carry only the raw values of a
/// member, so a channel also names those stored before it was added.
#[derive(SimpleObject)]
struct Channel {
    /// The ID of the channel, which never changes.
    id: ID,
    /// The name of the channel, unique within its customer.
    name: String,
    /// Whether the traffic is captured before or after decryption.
    segment: ChannelSegment,
    /// The capture points the channel names, in the order they were given.
    members: Vec<ChannelMember>,
    /// Whether sensors store every packet of the channel. What it means
    /// depends on the role of each sensor, which `customerSensorList` returns:
    ///
    /// - `INTEGRATED`: with true, every packet of the channel is stored. With
    ///   false, a packet is stored or not according to the result of parsing
    ///   it. Null is as false.
    /// - `STORAGE`: with true, every packet of the channel is stored. With
    ///   false, nothing of the channel is stored. Null is as true.
    /// - `COLLECTOR`: no value has an effect.
    store_all: Option<bool>,
}

impl From<database::Channel> for Channel {
    fn from(channel: database::Channel) -> Self {
        Self {
            id: ID(channel.id.to_string()),
            name: channel.name,
            segment: channel.segment.into(),
            members: channel.members.into_iter().map(Into::into).collect(),
            store_all: channel.store_all,
        }
    }
}

/// The side of decryption a capture channel is on.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "database::ChannelSegment")]
enum ChannelSegment {
    /// The traffic is captured before decryption.
    Encrypted,
    /// The traffic is captured after decryption.
    Decrypted,
    /// The side is not specified.
    Unspecified,
}

/// A member of a capture channel: one capture point.
///
/// Two members are the same only if all three fields are equal.
#[derive(SimpleObject)]
pub(super) struct ChannelMember {
    /// The sensor name that events carry, such as
    /// `piglet.sensor.example.com`. The sensor may since have been removed or
    /// moved to another customer.
    sensor: String,
    /// The input port of the sensor, as events carry it, such as
    /// `0000:3b:00.0`. Empty for records that have no input port.
    input_port: String,
    /// The VLAN tag that marks the channel on the port, 1 to 4094. Null means
    /// traffic without a channel tag; it does not mean "any tag".
    channel_vlan: Option<u16>,
}

impl From<database::ChannelMember> for ChannelMember {
    fn from(member: database::ChannelMember) -> Self {
        Self {
            sensor: member.sensor,
            input_port: member.input_port,
            channel_vlan: member.channel_vlan,
        }
    }
}

/// The name, segment, members and packet storage setting of a capture
/// channel.
#[derive(InputObject)]
struct ChannelInput {
    /// The name of the channel. It must not be empty, must be unique within
    /// the customer, compared exactly, and is stored as given.
    name: String,
    /// Whether the traffic is captured before or after decryption.
    segment: ChannelSegment,
    /// The capture points the channel names; may be empty. A member may be
    /// listed once, and belongs to one channel of the customer only.
    members: Vec<ChannelMemberInput>,
    /// Whether sensors store every packet of the channel. Null, or left out,
    /// means that the role of each sensor decides. The role is that which
    /// `customerSensorList` returns:
    ///
    /// - `INTEGRATED`: with true, every packet of the channel is stored. With
    ///   false, a packet is stored or not according to the result of parsing
    ///   it. Null is as false.
    /// - `STORAGE`: with true, every packet of the channel is stored. With
    ///   false, nothing of the channel is stored. Null is as true.
    /// - `COLLECTOR`: no value has an effect.
    store_all: Option<bool>,
}

impl ChannelInput {
    /// Returns whether this is the channel `stored`, its members in the same
    /// order. A `channel_vlan` that cannot be stored equals none that is.
    fn is(&self, stored: &database::Channel) -> bool {
        self.name == stored.name
            && database::ChannelSegment::from(self.segment) == stored.segment
            && self.store_all == stored.store_all
            && self.members.len() == stored.members.len()
            && self
                .members
                .iter()
                .zip(&stored.members)
                .all(|(member, stored)| member.is(stored))
    }

    /// Converts the input to what the table stores.
    ///
    /// # Errors
    ///
    /// Returns `CHANNEL_VLAN_OUT_OF_RANGE` for the first `channel_vlan` the
    /// table's type cannot hold; the table refuses the others out of range.
    fn into_fields(self) -> Result<database::ChannelFields> {
        Ok(database::ChannelFields {
            name: self.name,
            segment: self.segment.into(),
            store_all: self.store_all,
            members: self
                .members
                .into_iter()
                .map(ChannelMemberInput::into_member)
                .collect::<Result<_>>()?,
        })
    }
}

/// A member of a capture channel: one capture point.
///
/// Two members are the same only if all three fields are equal.
#[derive(InputObject)]
pub(super) struct ChannelMemberInput {
    /// The sensor name that events carry, such as
    /// `piglet.sensor.example.com`. In a member being added, it must be a
    /// sensor name of the customer: one that a node whose applied profile
    /// belongs to the customer gives to its events, excluding sensors marked
    /// as moved after a restore.
    sensor: String,
    /// The input port of the sensor, as events carry it, such as
    /// `0000:3b:00.0`, stored as given. Empty for records that have no input
    /// port. Site membership requires a non-empty input port; `daiResolve`
    /// also accepts an empty one.
    input_port: String,
    /// The VLAN tag that marks the channel on the port, 1 to 4094. Null, or
    /// left out, means traffic without a channel tag; it does not mean
    /// "any tag". `daiResolve` accepts 0 to 65535 to resolve unlisted channels
    /// at their sensor's site.
    channel_vlan: Option<i32>,
}

impl ChannelMemberInput {
    /// Returns whether this is the member `stored`.
    fn is(&self, stored: &database::ChannelMember) -> bool {
        self.sensor == stored.sensor
            && self.input_port == stored.input_port
            && self.channel_vlan == stored.channel_vlan.map(i32::from)
    }

    /// Converts the input to a capture point the store can represent.
    ///
    /// # Errors
    ///
    /// Returns `CHANNEL_VLAN_OUT_OF_RANGE` when the VLAN does not fit `u16`.
    /// The operation that uses the point checks its own narrower limits.
    pub(super) fn into_member(self) -> Result<database::ChannelMember> {
        let Ok(channel_vlan) = self.channel_vlan.map(u16::try_from).transpose() else {
            return Err(vlan_out_of_range(
                &self.sensor,
                &self.input_port,
                self.channel_vlan,
            ));
        };
        Ok(database::ChannelMember {
            sensor: self.sensor,
            input_port: self.input_port,
            channel_vlan,
        })
    }
}

/// Parses the ID of a channel. No customer has a channel whose ID is not a
/// `u32`, so such an ID is refused as one that does not exist.
pub(super) fn parse_channel_id(id: &ID) -> Result<u32> {
    id.as_str().parse::<u32>().map_err(|_| not_found())
}

/// Checks that the sensor of every member in `members` and not in `kept` is a
/// sensor name of customer `customer_id`, refusing the first that is not.
///
/// # Errors
///
/// Returns `CHANNEL_SENSOR_NOT_IN_CUSTOMER` for that sensor, and an error if
/// the nodes cannot be read.
fn check_added_members(
    store: &Store,
    customer_id: u32,
    kept: &[database::ChannelMember],
    members: &[database::ChannelMember],
) -> Result<()> {
    let kept: HashSet<_> = kept.iter().collect();
    let mut added = members
        .iter()
        .filter(|member| !kept.contains(member))
        .peekable();
    if added.peek().is_none() {
        return Ok(());
    }
    let names = customer_sensor_names(store, customer_id)?;
    match added.find(|member| !names.contains(&member.sensor)) {
        Some(member) => Err(coded(
            format!(
                "{:?} is not a sensor name of customer {customer_id}",
                member.sensor
            ),
            CHANNEL_SENSOR_NOT_IN_CUSTOMER,
        )
        .extend_with(|_, extensions| extensions.set("sensor", member.sensor.as_str()))),
        None => Ok(()),
    }
}

/// Tells the agent manager that the rules by which the sensors of `members`
/// store packets may have changed. Nothing is sent if there are none.
///
/// It runs after the change is stored, so it fails nothing: a sensor also gets
/// its rules when it connects.
async fn tell_rules_changed(
    ctx: &Context<'_>,
    members: impl IntoIterator<Item = &database::ChannelMember>,
) {
    let sensors: BTreeSet<&str> = members
        .into_iter()
        .map(|member| member.sensor.as_str())
        .collect();
    if sensors.is_empty() {
        return;
    }
    let sensors: Vec<String> = sensors.into_iter().map(ToString::to_string).collect();
    let told = match ctx.data::<SharedAgentManager>() {
        Ok(manager) => manager.packet_storage_rules_changed(&sensors).await,
        Err(e) => Err(anyhow::anyhow!("{}", e.message)),
    };
    if let Err(e) = told {
        error!("cannot send {sensors:?} their packet storage rules: {e:#}");
    }
}

/// Maps a refusal of the `channels` table to the error a resolver returns,
/// and every other error to the fixed text of [`store_failure`], which logs
/// it.
fn channel_refusal(error: &anyhow::Error) -> async_graphql::Error {
    let Some(refusal) = error.downcast_ref::<ChannelError>() else {
        return store_failure("cannot write a channel", error);
    };
    match refusal {
        ChannelError::EmptyName => coded(refusal.to_string(), CHANNEL_NAME_EMPTY),
        ChannelError::NameTaken { .. } => coded(refusal.to_string(), CHANNEL_NAME_TAKEN),
        ChannelError::DuplicateMember { member } => coded(
            format!(
                "the member {} is listed twice",
                describe(
                    &member.sensor,
                    &member.input_port,
                    member.channel_vlan.map(i32::from)
                )
            ),
            CHANNEL_MEMBER_DUPLICATED,
        ),
        ChannelError::MemberTaken {
            member,
            channel_id,
            channel_name,
        } => {
            let channel_vlan = member.channel_vlan.map(i32::from);
            coded(
                format!(
                    "the member {} belongs to channel {channel_id}, {channel_name:?}",
                    describe(&member.sensor, &member.input_port, channel_vlan)
                ),
                CHANNEL_MEMBER_TAKEN,
            )
            .extend_with(|_, extensions| {
                extensions.set(
                    "member",
                    member_value(&member.sensor, &member.input_port, channel_vlan),
                );
                extensions.set(
                    "channel",
                    object([
                        ("id", Value::from(channel_id.to_string())),
                        ("name", Value::from(channel_name.as_str())),
                    ]),
                );
            })
        }
        ChannelError::ChannelVlanOutOfRange { member } => vlan_out_of_range(
            &member.sensor,
            &member.input_port,
            member.channel_vlan.map(i32::from),
        ),
        ChannelError::NotFound { .. } => not_found(),
        ChannelError::Changed { .. } => changed(),
    }
}

pub(super) fn not_found() -> async_graphql::Error {
    coded("no such channel".to_string(), CHANNEL_NOT_FOUND)
}

fn changed() -> async_graphql::Error {
    coded(
        "the channel has changed since it was read".to_string(),
        CHANNEL_CHANGED,
    )
}

/// Returns a VLAN refusal for a channel or site member.
pub(super) fn vlan_out_of_range(
    sensor: &str,
    input_port: &str,
    channel_vlan: Option<i32>,
) -> async_graphql::Error {
    coded(
        format!(
            "the channel VLAN of the member {} is not from 1 through 4094",
            describe(sensor, input_port, channel_vlan)
        ),
        CHANNEL_VLAN_OUT_OF_RANGE,
    )
    .extend_with(|_, extensions| {
        extensions.set("member", member_value(sensor, input_port, channel_vlan));
    })
}

/// Returns a member as an error message names it.
fn describe(sensor: &str, input_port: &str, channel_vlan: Option<i32>) -> String {
    let tag = channel_vlan.map_or_else(
        || "no channel VLAN".to_string(),
        |vlan| format!("channel VLAN {vlan}"),
    );
    format!("(sensor {sensor:?}, input port {input_port:?}, {tag})")
}

/// Returns a member as the `member` extension holds it, with the names and
/// types of [`ChannelMemberInput`].
fn member_value(sensor: &str, input_port: &str, channel_vlan: Option<i32>) -> Value {
    object([
        ("sensor", Value::from(sensor)),
        ("inputPort", Value::from(input_port)),
        (
            "channelVlan",
            channel_vlan.map_or(Value::Null, |vlan| Value::Number(vlan.into())),
        ),
    ])
}

#[cfg(test)]
mod tests;
