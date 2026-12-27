//! The change feed of a customer: what changed on its devices, as pages of
//! numbered changes.
//!
//! No error and no log line here holds the name of a device or an account, or
//! a SID.

use async_graphql::{
    Context, Enum, InputType, Object, Result, SimpleObject, StringNumber, Value, types::ID,
};
use review_database::{
    self as db, DAI_CHANGE_FEED_MAX_LIMIT, DaiFeedDevice, DaiFeedEntry, DaiFeedRequest,
    DaiTimeRange,
};

use super::check::DaiCheckKind;
use super::classification::{DaiDeviceRole, DaiDeviceType, DaiOsFamily};
use super::device::DaiIdentifierKind;
use super::name::{DaiAccountRef, DaiDeviceRef, GoneDevices};
use super::{DaiObservationKind, accessible_customer, dai_refusal, nanos, request_time, timestamp};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

/// The order a change feed is read in.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiFeedOrder")]
enum DaiChangeOrder {
    /// By increasing `seq`, the order the changes were recorded in.
    OldestFirst,
    /// By decreasing `seq`.
    NewestFirst,
}

/// The kind of a change in the change feed, which says what fields of
/// `DaiFeedChange` are set.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiFeedChangeKind")]
enum DaiFeedChangeKind {
    /// An observation created a device.
    NewDevice,
    /// The type of a device changed from one value to another. Not reported if
    /// an endpoint reported exactly one of the two, as when an endpoint is
    /// installed on the device: that is no change of the device.
    DeviceTypeChanged,
    /// The OS family of a device changed from one value to another, with the
    /// same exception as `DEVICE_TYPE_CHANGED`.
    OsChanged,
    /// The roles of a device changed. The roles an endpoint reports are left
    /// out when the device begins or ceases to have such a report.
    RolesChanged,
    /// A device offers a service it was not seen offering before.
    ServiceNew,
    /// An SSH server of a device shows a version of a product that none of
    /// the device's SSH servers was seen with before.
    SoftwareVersionNew,
    /// An account not privileged then was used on a device for the
    /// first time.
    AccountFirstDevice,
    /// An account privileged then was used on a device for the first
    /// time.
    PrivilegedAccountFirstDevice,
    /// Several devices claim one identifier, or several endpoints in use at
    /// the same time have the same hardware identifier, or a further device
    /// joined such a conflict.
    ConflictOpened,
    /// A device matches a check that it did not match before or, for
    /// `PRIVILEGED_GROUP_ADDED`, a member was added to a privileged group. There
    /// is one change for each group.
    CheckMatched,
    /// Too few of a site's active IPs resolve to a device: the coverage,
    /// `percent` of `DaiCoverageCounts`, was below the threshold in three
    /// evaluations in a row.
    CoverageLow,
    /// The coverage of a site reported low is at least 5 points above the
    /// threshold again, or 100 percent.
    CoverageRecovered,
    /// Observations were left out of a slot because of a limit over many devices
    /// or the whole slot. The count is approximate because an observation can be
    /// counted more than once.
    ///
    /// At most one change is recorded per customer, sensor and kind in 24 hours,
    /// however many slots have observations left out. Slots with observations
    /// left out only because one device had too many produce no change. See
    /// `daiCollectionStatus.cutSlots` for the ranges of affected slots.
    ObservationsLeftOut,
}

#[derive(Default)]
pub(super) struct DaiChangeQuery;

#[Object]
impl DaiChangeQuery {
    /// Returns a page of the customer's change feed: what changed on its
    /// devices, which devices its accounts were first used on, the conflicts
    /// and check matches that arose, the coverage alerts of its sites, and slots
    /// with observations left out.
    ///
    /// To read on, pass `nextSeq` as `fromSeq` until it is null. One call
    /// examines at most 10,000 stored changes, so `changes` may hold fewer
    /// than `limit`, or none, while `nextSeq` is set: a reader goes on until
    /// `nextSeq` is null, not until a page is empty. To follow the feed, read
    /// `OLDEST_FIRST` from the last `seq` read; every later change has a
    /// larger one.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    #[allow(clippy::too_many_arguments)] // The customer, the page and the filters.
    async fn dai_changes(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        order: DaiChangeOrder,
        #[graphql(
            desc = "The sequence number to continue from in `order`, itself excluded; it need not be that of a change. Left out or null, reading starts at the end `order` names."
        )]
        from_seq: Option<StringNumber<u64>>,
        #[graphql(desc = "The most changes to return, 1 to 500; any other value is refused.")]
        limit: i32,
        #[graphql(
            desc = "The kinds to return; left out or null, every kind, and empty, no change."
        )]
        kinds: Option<Vec<DaiFeedChangeKind>>,
        #[graphql(desc = "The earliest `recordedAt` to return, itself included.")] from: Option<
            Timestamp,
        >,
        #[graphql(desc = "The latest `recordedAt` to return, itself included.")] to: Option<
            Timestamp,
        >,
    ) -> Result<DaiChangePage> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let limit = usize::try_from(limit)
            .ok()
            .filter(|limit| (1..=DAI_CHANGE_FEED_MAX_LIMIT).contains(limit))
            .ok_or_else(|| format!("limit is 1 to {DAI_CHANGE_FEED_MAX_LIMIT}, not {limit}"))?;
        let from = from.map(|time| nanos(time, "from")).transpose()?;
        let to = to.map(|time| nanos(time, "to")).transpose()?;
        let request = DaiFeedRequest {
            order: order.into(),
            from: from_seq.map(|seq| seq.0),
            limit,
            kinds: kinds.map(|kinds| kinds.into_iter().map(Into::into).collect()),
            recorded: (from.is_some() || to.is_some()).then(|| DaiTimeRange {
                from: from.unwrap_or(i64::MIN),
                to: to.unwrap_or(i64::MAX),
            }),
        };
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let (page, gone) = GoneDevices::read_with(
            &store,
            customer_id,
            || {
                store
                    .dai_change_feed(customer_id, &request, now)
                    .map_err(dai_refusal)
            },
            page_devices,
        )?;
        Ok(DaiChangePage {
            changes: page
                .changes
                .into_iter()
                .filter_map(|entry| DaiFeedChange::new(entry, &gone))
                .collect(),
            next_seq: page.next_number.map(StringNumber),
            last_seq: StringNumber(page.last_number),
        })
    }
}

/// Returns the devices of the changes of `page`.
pub(super) fn page_devices(page: &db::DaiFeedPage) -> Vec<&DaiFeedDevice> {
    page.changes
        .iter()
        .flat_map(|entry| devices(&entry.change))
        .collect()
}

/// Returns the devices of `change`.
fn devices(change: &db::DaiFeedChange) -> &[DaiFeedDevice] {
    match change {
        db::DaiFeedChange::NewDevice { device }
        | db::DaiFeedChange::DeviceTypeChanged { device, .. }
        | db::DaiFeedChange::OsChanged { device, .. }
        | db::DaiFeedChange::RolesChanged { device, .. }
        | db::DaiFeedChange::ServiceNew { device, .. }
        | db::DaiFeedChange::SoftwareVersionNew { device, .. }
        | db::DaiFeedChange::AccountFirstDevice { device, .. }
        | db::DaiFeedChange::PrivilegedAccountFirstDevice { device, .. }
        | db::DaiFeedChange::CheckMatched { device, .. } => std::slice::from_ref(device),
        db::DaiFeedChange::ConflictOpened { devices, .. } => devices,
        db::DaiFeedChange::CoverageLow { .. }
        | db::DaiFeedChange::CoverageRecovered { .. }
        | db::DaiFeedChange::AccountCheckMatched { .. }
        | db::DaiFeedChange::ObservationsLeftOut { .. } => &[],
    }
}

/// A page of a customer's change feed, all of it from one snapshot of the
/// store.
#[derive(SimpleObject)]
struct DaiChangePage {
    /// The matching changes, in the order asked for. It may be empty while
    /// `nextSeq` is set.
    changes: Vec<DaiFeedChange>,
    /// The `fromSeq` to continue with; null if nothing lies beyond the page.
    /// A reader goes on until it is null.
    next_seq: Option<StringNumber<u64>>,
    /// The customer's last sequence number, whatever the filters; `"0"` if it
    /// never had a change.
    last_seq: StringNumber<u64>,
}

/// A change of the change feed. A field that does not belong to its kind is
/// null.
#[derive(SimpleObject)]
struct DaiFeedChange {
    /// The sequence number, which increases in the order the customer's
    /// changes are recorded. Numbers are not consecutive.
    seq: StringNumber<u64>,
    /// When the change was recorded.
    recorded_at: Timestamp,
    /// The time of the observation, or of what an endpoint reported, that made
    /// the change, which is old for a late one. For `CHECK_MATCHED`,
    /// `COVERAGE_LOW` and `COVERAGE_RECOVERED` it is `recordedAt`.
    /// For `OBSERVATIONS_LEFT_OUT` it is the start of the slot.
    observed_at: Timestamp,
    kind: DaiFeedChangeKind,
    /// The devices of the change, as they are now: several only for
    /// `CONFLICT_OPENED`, which can also have one, and none for
    /// `OBSERVATIONS_LEFT_OUT`, `COVERAGE_LOW`, `COVERAGE_RECOVERED` and a
    /// `CHECK_MATCHED` whose `check` is `PRIVILEGED_GROUP_ADDED`.
    devices: Vec<DaiDeviceRef>,
    /// For `ACCOUNT_FIRST_DEVICE` and `PRIVILEGED_ACCOUNT_FIRST_DEVICE`: the
    /// account, as it is now. For `CHECK_MATCHED` with `PRIVILEGED_GROUP_ADDED`:
    /// the account of the member, as it is now; null if it was not known when
    /// the change was recorded.
    account: Option<DaiAccountRef>,
    /// The value before: for `DEVICE_TYPE_CHANGED` the name of a
    /// `DaiDeviceType` value, and for `OS_CHANGED` of a `DaiOsFamily` value.
    before: Option<String>,
    /// The value after, in the form of `before`.
    after: Option<String>,
    /// For `ROLES_CHANGED`: the roles the device gained; may be empty.
    added_roles: Option<Vec<DaiDeviceRole>>,
    /// For `ROLES_CHANGED`: the roles the device lost; may be empty.
    removed_roles: Option<Vec<DaiDeviceRole>>,
    /// For `SERVICE_NEW`: the port.
    port: Option<u16>,
    /// For `SERVICE_NEW`: the IP protocol number.
    proto: Option<u8>,
    /// For `SOFTWARE_VERSION_NEW`: the canonical product.
    product: Option<String>,
    /// For `SOFTWARE_VERSION_NEW`: the version of the product.
    version: Option<String>,
    /// For `CONFLICT_OPENED`: the kind of the identifier in dispute.
    identifier_kind: Option<DaiIdentifierKind>,
    /// For `CONFLICT_OPENED`: the id `daiConflicts` lists the conflict with
    /// while it exists.
    conflict_id: Option<ID>,
    /// For `CHECK_MATCHED`: the check that the device or the member matches.
    check: Option<DaiCheckKind>,
    /// For `COVERAGE_LOW` and `COVERAGE_RECOVERED`: the site token.
    site: Option<String>,
    /// For `COVERAGE_LOW` and `COVERAGE_RECOVERED`: the coverage of the site at
    /// the change, as `percent` of `DaiCoverageCounts`.
    percent: Option<u8>,
    /// For `COVERAGE_LOW` and `COVERAGE_RECOVERED`: the percent below which
    /// the coverage was low.
    threshold: Option<u8>,
    /// For `CHECK_MATCHED` with `PRIVILEGED_GROUP_ADDED`: the SID of the group
    /// the member was added to.
    group_sid: Option<String>,
    /// For `SERVICE_NEW`: whether an endpoint detection reported the same port
    /// and protocol as newly opened at most 24 hours before or after
    /// `observedAt`, on an endpoint the device had then or has now.
    ///
    /// This is decided at each read and can become true later, because the
    /// detection often arrives after the change. A client that notifies of new
    /// services should read the change again just before it does.
    covered_by_detection: Option<bool>,
    /// For `OBSERVATIONS_LEFT_OUT`: the sensor that left observations out.
    sensor: Option<String>,
    /// For `OBSERVATIONS_LEFT_OUT`: the kind of observations left out.
    observation_kind: Option<DaiObservationKind>,
    /// For `OBSERVATIONS_LEFT_OUT`: the approximate number of observations left
    /// out of this slot because of a limit over many devices or the whole slot,
    /// as of when the change was recorded. An observation can be counted more
    /// than once. A later send of the slot can lower the stored count without
    /// updating this change; see `daiCollectionStatus.cutSlots` for the current
    /// ranges and counts.
    left_out: Option<StringNumber<u64>>,
}

impl DaiFeedChange {
    /// Returns the change `entry`, or `None` for a check outside this API.
    /// `gone` tells which devices no longer exist.
    #[allow(clippy::too_many_lines)] // One arm for each change.
    fn new(entry: DaiFeedEntry, gone: &GoneDevices) -> Option<Self> {
        let change = |kind, devices: Vec<DaiFeedDevice>| Self {
            seq: StringNumber(entry.number),
            recorded_at: timestamp(entry.recorded_at),
            observed_at: timestamp(entry.observed_at),
            kind,
            devices: devices
                .into_iter()
                .map(|device| gone.reference(device))
                .collect(),
            account: None,
            before: None,
            after: None,
            added_roles: None,
            removed_roles: None,
            port: None,
            proto: None,
            product: None,
            version: None,
            identifier_kind: None,
            conflict_id: None,
            check: None,
            site: None,
            percent: None,
            threshold: None,
            group_sid: None,
            covered_by_detection: None,
            sensor: None,
            observation_kind: None,
            left_out: None,
        };
        Some(match entry.change {
            db::DaiFeedChange::NewDevice { device } => {
                change(DaiFeedChangeKind::NewDevice, vec![device])
            }
            db::DaiFeedChange::DeviceTypeChanged {
                device,
                before,
                after,
            } => Self {
                before: enum_name(&DaiDeviceType::from(before)),
                after: enum_name(&DaiDeviceType::from(after)),
                ..change(DaiFeedChangeKind::DeviceTypeChanged, vec![device])
            },
            db::DaiFeedChange::OsChanged {
                device,
                before,
                after,
            } => Self {
                before: enum_name(&DaiOsFamily::from(before)),
                after: enum_name(&DaiOsFamily::from(after)),
                ..change(DaiFeedChangeKind::OsChanged, vec![device])
            },
            db::DaiFeedChange::RolesChanged {
                device,
                added,
                removed,
            } => Self {
                added_roles: Some(added.into_iter().map(Into::into).collect()),
                removed_roles: Some(removed.into_iter().map(Into::into).collect()),
                ..change(DaiFeedChangeKind::RolesChanged, vec![device])
            },
            db::DaiFeedChange::ServiceNew {
                device,
                port,
                protocol,
                covered_by_detection,
            } => Self {
                port: Some(port),
                proto: Some(protocol),
                covered_by_detection: Some(covered_by_detection),
                ..change(DaiFeedChangeKind::ServiceNew, vec![device])
            },
            db::DaiFeedChange::SoftwareVersionNew {
                device,
                product,
                version,
            } => Self {
                product: Some(product),
                version: Some(version),
                ..change(DaiFeedChangeKind::SoftwareVersionNew, vec![device])
            },
            db::DaiFeedChange::AccountFirstDevice { account, device } => Self {
                account: Some(account.into()),
                ..change(DaiFeedChangeKind::AccountFirstDevice, vec![device])
            },
            db::DaiFeedChange::PrivilegedAccountFirstDevice { account, device } => Self {
                account: Some(account.into()),
                ..change(
                    DaiFeedChangeKind::PrivilegedAccountFirstDevice,
                    vec![device],
                )
            },
            db::DaiFeedChange::ConflictOpened {
                conflict,
                identifier_kind,
                devices,
            } => Self {
                identifier_kind: Some(identifier_kind.into()),
                conflict_id: Some(ID(conflict.to_string())),
                ..change(DaiFeedChangeKind::ConflictOpened, devices)
            },
            db::DaiFeedChange::CheckMatched { check, device } => Self {
                check: Some(DaiCheckKind::of(check)?),
                ..change(DaiFeedChangeKind::CheckMatched, vec![device])
            },
            db::DaiFeedChange::CoverageLow {
                site,
                percent,
                threshold,
            } => Self {
                site: Some(site),
                percent: Some(percent),
                threshold: Some(threshold),
                ..change(DaiFeedChangeKind::CoverageLow, Vec::new())
            },
            db::DaiFeedChange::CoverageRecovered {
                site,
                percent,
                threshold,
            } => Self {
                site: Some(site),
                percent: Some(percent),
                threshold: Some(threshold),
                ..change(DaiFeedChangeKind::CoverageRecovered, Vec::new())
            },
            db::DaiFeedChange::ObservationsLeftOut {
                sensor,
                kind,
                slot_start,
                left_out,
            } => Self {
                sensor: Some(sensor),
                observation_kind: Some(kind.into()),
                observed_at: timestamp(slot_start),
                left_out: Some(StringNumber(left_out)),
                ..change(DaiFeedChangeKind::ObservationsLeftOut, Vec::new())
            },
            db::DaiFeedChange::AccountCheckMatched {
                check,
                group,
                account,
            } => Self {
                check: Some(DaiCheckKind::of(check)?),
                group_sid: Some(group),
                account: account.map(Into::into),
                ..change(DaiFeedChangeKind::CheckMatched, Vec::new())
            },
        })
    }
}

/// Returns the name the schema gives the enum value `value`.
fn enum_name(value: &impl InputType) -> Option<String> {
    match value.to_value() {
        Value::Enum(name) => Some(name.to_string()),
        _ => None,
    }
}
