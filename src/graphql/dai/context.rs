//! The operator context of a device, its tags, owner, criticality and memo:
//! the list of a customer's tags, the edits of one device and of several,
//! and the choices of a merge.
//!
//! Tags, owners and memos are text customers write and may name people, so
//! no error and no log line here holds any of it.

use std::collections::HashMap;

use async_graphql::{
    Context, Enum, ErrorExtensions, InputObject, MaybeUndefined, Object, Result, SimpleObject,
    StringNumber, types::ID,
};
use review_database::{
    DaiBulkContextEdit, DaiDeviceContextEdit, DaiDeviceError, DaiMergeValue, DaiValueChange,
};
use uuid::Uuid;

use super::unechoed::Unechoed;
use super::{accessible_customer, coded, dai_refusal, parse_device_id, writable_customer};
use crate::graphql::{Role, RoleGuard};

/// The refusal code of a device that would have too many tags.
const TAG_LIMIT_EXCEEDED: &str = "TAG_LIMIT_EXCEEDED";
/// The refusal code of a tag over its length limit.
const TAG_TOO_LONG: &str = "TAG_TOO_LONG";
/// The refusal code of an owner over its length limit.
const OWNER_TOO_LONG: &str = "OWNER_TOO_LONG";
/// The refusal code of a bulk edit that adds and removes the same tag.
const TAG_ADDED_AND_REMOVED: &str = "TAG_ADDED_AND_REMOVED";
/// The refusal code of a bulk edit naming ids that are no devices of the
/// customer.
const UNKNOWN_DAI_DEVICE: &str = "UNKNOWN_DAI_DEVICE";
/// The refusal code of a merge of devices whose values differ with no choice
/// made.
const CONTEXT_CHOICE_REQUIRED: &str = "CONTEXT_CHOICE_REQUIRED";

/// How important a device is to the organization, as an operator set it.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiCriticality")]
pub(super) enum DaiCriticality {
    Critical,
    Normal,
    Low,
}

/// A tag the customer's devices have.
#[derive(SimpleObject)]
struct DaiDeviceTag {
    /// The tag, in the spelling most of its devices use.
    tag: String,
    /// The number of devices that have the tag, in any spelling.
    device_count: usize,
}

#[derive(Default)]
pub(super) struct DaiContextQuery;

#[Object]
impl DaiContextQuery {
    /// Returns the tags the customer's devices have, ordered by tag ignoring
    /// case.
    ///
    /// Spellings that differ only in case are one entry. Devices of any
    /// verdict and activity count.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_device_tags(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Vec<DaiDeviceTag>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_device_tags(customer_id)
            .map_err(dai_refusal)?
            .into_iter()
            .map(|tag| DaiDeviceTag {
                tag: tag.tag,
                device_count: tag.devices,
            })
            .collect())
    }
}

#[derive(Default)]
pub(super) struct DaiContextMutation;

#[Object]
impl DaiContextMutation {
    /// Changes the tags, owner, criticality and memo of the device
    /// `deviceId`, and returns the device's version after the edit.
    ///
    /// A value left out of `input` is kept, and a null or empty one is
    /// cleared. The changes are one version and one change history entry; if
    /// no value changes, the version stays. An old id is followed to the
    /// current device.
    ///
    /// Requires the device version the caller read: another one is refused
    /// with `STALE_VERSION`, whose `storedVersion` extension holds the stored
    /// version. A value over its limit is refused with `TAG_LIMIT_EXCEEDED`,
    /// `TAG_TOO_LONG` or `OWNER_TOO_LONG`. Refusals write nothing.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn set_dai_device_context(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        version: StringNumber<u64>,
        input: Unechoed<DaiDeviceContextInput>,
    ) -> Result<StringNumber<u64>> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let device = parse_device_id(&device_id)?;
        let version = store
            .set_dai_device_context(customer_id, device, version.0, &input.0.into())
            .map_err(dai_refusal)?;
        Ok(StringNumber(version))
    }

    /// Adds and removes tags and changes the owner and the criticality of up
    /// to 1,000 devices, and returns `true`. Either all devices are changed
    /// or none is.
    ///
    /// Each device whose values change gets one version and one change
    /// history entry. A device named more than once is changed once. Old ids
    /// are followed to the current devices.
    ///
    /// Ids that name no device of the customer are refused with
    /// `UNKNOWN_DAI_DEVICE`, and devices that would have more than 20 tags
    /// after both the additions and the removals with `TAG_LIMIT_EXCEEDED`;
    /// the `deviceIds` extension of either lists every such id, as given. A
    /// tag that is both added and removed is refused with
    /// `TAG_ADDED_AND_REMOVED`, and a value over its limit with
    /// `TAG_TOO_LONG` or `OWNER_TOO_LONG`. Refusals write nothing.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_dai_device_contexts(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_ids: Vec<ID>,
        input: Unechoed<DaiDeviceContextsInput>,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let devices = device_ids
            .iter()
            .map(|device| parse_device_id(device))
            .collect::<Result<Vec<Uuid>>>()?;
        store
            .edit_dai_device_contexts(customer_id, &devices, &input.0.into())
            .map_err(|error| bulk_refusal(error, &devices, &device_ids))?;
        Ok(true)
    }
}

/// The new tags, owner, criticality and memo of a device.
///
/// To keep a value, leave its key out of this object: a null value clears it,
/// and so does a nullable variable the request declares but does not send.
#[derive(InputObject)]
struct DaiDeviceContextInput {
    /// The whole new set of tags: at most 20 of at most 64 characters each.
    /// Surrounding whitespace is removed, blank tags are ignored, and tags
    /// that differ only in case are one tag. Null or empty for none.
    tags: MaybeUndefined<Vec<String>>,
    /// The person in charge, at most 128 characters without the surrounding
    /// whitespace; null or empty for none.
    owner: MaybeUndefined<String>,
    /// Null for not set, which is not the same as `NORMAL`.
    criticality: MaybeUndefined<DaiCriticality>,
    /// The memo; null or empty for none.
    memo: MaybeUndefined<String>,
}

impl From<DaiDeviceContextInput> for DaiDeviceContextEdit {
    fn from(input: DaiDeviceContextInput) -> Self {
        Self {
            tags: change(input.tags),
            owner: change(input.owner),
            criticality: change(input.criticality),
            memo: change(input.memo),
        }
    }
}

/// The changes to the tags, owner and criticality of several devices.
///
/// To keep the owner or the criticality, leave its key out of this object: a
/// null value clears it, and so does a nullable variable the request declares
/// but does not send.
#[derive(InputObject)]
struct DaiDeviceContextsInput {
    /// The tags to add, at most 64 characters each; null or empty for none.
    /// A tag a device already has, in any case, keeps its spelling there.
    add_tags: Option<Vec<String>>,
    /// The tags to remove, ignoring case; null or empty for none.
    remove_tags: Option<Vec<String>>,
    /// The person in charge, at most 128 characters without the surrounding
    /// whitespace; null or empty for none.
    owner: MaybeUndefined<String>,
    /// Null for not set, which is not the same as `NORMAL`.
    criticality: MaybeUndefined<DaiCriticality>,
}

impl From<DaiDeviceContextsInput> for DaiBulkContextEdit {
    fn from(input: DaiDeviceContextsInput) -> Self {
        Self {
            add_tags: input.add_tags.unwrap_or_default(),
            remove_tags: input.remove_tags.unwrap_or_default(),
            owner: change(input.owner),
            criticality: change(input.criticality),
        }
    }
}

/// The choices of a merge for the tags, owner, criticality and memo of the
/// survivor. A value given is used whatever the devices have.
///
/// To make no choice of a value, leave its key out of this object: a null
/// owner, criticality or memo chooses none, and so does a nullable variable
/// the request declares but does not send.
#[derive(InputObject)]
pub(super) struct DaiMergeContextInput {
    /// The whole set of tags the survivor will have, at most 20 of at most 64
    /// characters each; empty for none. Left out or null, the survivor gets
    /// the tags of all the devices.
    tags: Option<Vec<String>>,
    /// The person in charge, at most 128 characters without the surrounding
    /// whitespace; null or empty for none.
    owner: MaybeUndefined<String>,
    /// Null for not set, which is not the same as `NORMAL`.
    criticality: MaybeUndefined<DaiCriticality>,
    /// The memo; null or empty for none.
    memo: MaybeUndefined<String>,
}

impl From<DaiMergeContextInput> for DaiDeviceContextEdit {
    fn from(input: DaiMergeContextInput) -> Self {
        Self {
            tags: input.tags.map_or(DaiValueChange::Keep, DaiValueChange::Set),
            owner: change(input.owner),
            criticality: change(input.criticality),
            memo: change(input.memo),
        }
    }
}

/// Returns the change a value of an input object makes: none if its key is
/// left out, and clearing the value if it is null.
///
/// review-database takes an empty value as clearing it.
fn change<T, U: From<T>>(value: MaybeUndefined<T>) -> DaiValueChange<U> {
    match value {
        MaybeUndefined::Undefined => DaiValueChange::Keep,
        MaybeUndefined::Null => DaiValueChange::Clear,
        MaybeUndefined::Value(value) => DaiValueChange::Set(value.into()),
    }
}

/// Returns the error of `refusal` if it is one of the operator context that
/// names no device.
///
/// The refusals that name devices are of the edit of several devices alone;
/// [`bulk_refusal`] maps them, as only it knows the ids the caller gave.
pub(super) fn context_refusal(refusal: &DaiDeviceError) -> Option<async_graphql::Error> {
    let code = match refusal {
        DaiDeviceError::TooManyTags { .. } => TAG_LIMIT_EXCEEDED,
        DaiDeviceError::TagTooLong { .. } => TAG_TOO_LONG,
        DaiDeviceError::OwnerTooLong { .. } => OWNER_TOO_LONG,
        DaiDeviceError::TagAddedAndRemoved => TAG_ADDED_AND_REMOVED,
        DaiDeviceError::MergeChoiceNeeded { values } => {
            let fields: Vec<&str> = values
                .iter()
                .map(|value| match value {
                    DaiMergeValue::Owner => "owner",
                    DaiMergeValue::Criticality => "criticality",
                    DaiMergeValue::Memo => "memo",
                })
                .collect();
            return Some(
                coded(refusal.to_string(), CONTEXT_CHOICE_REQUIRED)
                    .extend_with(|_, extensions| extensions.set("fields", fields)),
            );
        }
        _ => return None,
    };
    Some(coded(refusal.to_string(), code))
}

/// Maps a refusal of the edit of several devices to the error a resolver
/// returns, its `deviceIds` in the text of `given`, the ids the caller gave
/// for `devices`.
fn bulk_refusal(error: anyhow::Error, devices: &[Uuid], given: &[ID]) -> async_graphql::Error {
    let (code, at_fault) = match error.downcast_ref::<DaiDeviceError>() {
        Some(DaiDeviceError::UnknownDevices { devices, .. }) => (UNKNOWN_DAI_DEVICE, devices),
        Some(DaiDeviceError::DevicesOverTagLimit { devices }) => (TAG_LIMIT_EXCEEDED, devices),
        _ => return dai_refusal(error),
    };
    let mut texts = HashMap::with_capacity(devices.len());
    for (device, text) in devices.iter().zip(given) {
        texts.entry(device).or_insert(text);
    }
    let device_ids: Vec<String> = at_fault
        .iter()
        .map(|device| {
            texts
                .get(device)
                .map_or_else(|| device.to_string(), |text| text.to_string())
        })
        .collect();
    coded(error.to_string(), code)
        .extend_with(|_, extensions| extensions.set("deviceIds", device_ids))
}
