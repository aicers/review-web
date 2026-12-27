//! The checks of a customer: their settings, what their last evaluation found,
//! and the devices and the members of privileged groups that match them.
//!
//! The embedding application runs the evaluations; nothing here does.
//!
//! No error and no log line here holds the name of a device, an account or a
//! group, or a SID.

use async_graphql::{
    Context, Enum, ErrorExtensions, InputObject, InputType, Object, Result, SimpleObject,
    StringNumber,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use ipnet::IpNet;
use review_database as db;
use review_protocol::types::HostAccountName;
use uuid::Uuid;

use super::device::{DaiSiteIp, DaiTotalCount, PageRequest, cursor_text};
use super::name::{DaiAccountRef, DaiDeviceRef, GoneDevices};
use super::{accessible_customer, coded, dai_refusal, request_time, timestamp, writable_customer};
use crate::graphql::customer_network::stale_revision;
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// The refusal code of a save that turns on a check without a source.
const CHECK_SOURCE_MISSING: &str = "CHECK_SOURCE_MISSING";
/// The refusal code of a range at a site the customer does not have.
const UNKNOWN_DAI_SITE: &str = "UNKNOWN_DAI_SITE";
/// The refusal code of a threshold that is outside its limits or malformed.
const INVALID_DAI_CHECK_SETTINGS: &str = "INVALID_DAI_CHECK_SETTINGS";

/// A check of a customer. All but `PRIVILEGED_GROUP_ADDED` judge its devices,
/// and only the active ones that are not ignored.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiCheckKind {
    /// Matches a device when the end-of-support date of its operating system
    /// is today (UTC) or earlier. On by default; its threshold is
    /// `gradeFloor`.
    EolOs,
    /// Matches a device the network sees, but on which no endpoint was seen
    /// for `days` days. Off by default; its thresholds are `days` and
    /// `gradeFloor`.
    ///
    /// It judges a device only if all of these hold:
    ///
    /// - its operating system family is Windows, Linux or macOS;
    /// - its type is workstation or server, or it has no type;
    /// - it was created at least `days` days ago and was last seen within the
    ///   last `days` days.
    ///
    /// An inferred operating system family or type whose grade is below
    /// `gradeFloor` counts as absent, and so does one in conflict. So a
    /// device whose operating system family is known only below `gradeFloor`
    /// is not judged, while one whose type is known only below it counts
    /// as having no type. A device outside these conditions neither matches
    /// nor is counted in `notJudged`, so the absence of a match does not mean
    /// that an endpoint was seen on it.
    ///
    /// A device has an endpoint if one tied to it reported within the last
    /// `days` days. An address counts only where an endpoint that is not tied
    /// to any device reported it while the device held it. A device for which
    /// this cannot be decided does not match and is counted in `notJudged`.
    ///
    /// It can miss a device whose private address was also reported elsewhere,
    /// such as by a PC at home, but only by an endpoint that is not tied to a
    /// device.
    EndpointMissing,
    /// Matches a device whose criticality is `CRITICAL` and that has no
    /// owner. On by default; it has no threshold.
    CriticalWithoutOwner,
    /// Matches a device whose type is mobile and one of whose current IPs is
    /// in one of `ranges`. Off by default; its thresholds are `ranges` and
    /// `gradeFloor`.
    MobileInServerRange,
    /// Matches each member added to a privileged group of a domain within the
    /// last `days` days. On by default; its threshold is `days`.
    ///
    /// The privileged groups are Domain Admins, Schema Admins and Enterprise
    /// Admins, and Administrators and Backup Operators of the domain
    /// controllers. It judges no device: no device lists it in its `checks`,
    /// and the `checks` filter of the devices matches none for it.
    ///
    /// Members that were in the group before it was first seen never match. A
    /// member that is removed and added again is a new match. A member can be a
    /// group itself; the accounts in that group are not listed.
    PrivilegedGroupAdded,
    /// Matches a critical device that was heard before and has not been heard
    /// for `hours` hours of watched sensor time. With `includeServers`, also
    /// judges servers whose type meets `gradeFloor`; a type an operator set
    /// always counts. On by default, with 24 hours, critical devices only and
    /// `gradeFloor` `MEDIUM`.
    ///
    /// A device is heard when it opens or answers a connection at an address
    /// bound or fixed to it. Being asked for by others, a DNS answer naming
    /// it, ARP and neighbor discovery do not count. A status report from its
    /// endpoint within the last `hours` means it is not silent.
    ///
    /// Each sensor that heard it within 30 days before it was last heard must
    /// have belonged to the customer continuously since it heard the device.
    /// Neither it nor any of its channels may have left a site where it heard
    /// the device since that hearing. Each must have watched for `hours` since
    /// the device was last heard at any sensor.
    /// Watched time ends at the earliest of the sensor's last record time and
    /// its IP activity and service cursors. It excludes outages, catch-up gaps,
    /// slots with observations left out, record-time jumps of more than an
    /// hour, and time passed over when identification was turned on. Without
    /// a last record time or either cursor, no time counts as watched.
    ///
    /// A device that already matches keeps its match and counts as matched
    /// while it cannot be judged, unless it was heard after the match's
    /// `lastHeard`. Otherwise a device that cannot be judged is counted in
    /// `notJudged`.
    ///
    /// Known limits:
    ///
    /// - A connection is recorded only when it ends, so a device with only a
    ///   long open connection, or only ARP or neighbor discovery, can look silent.
    /// - An address without a device cannot be watched; an operator can import
    ///   a device with a fixed address. A lease at a site without a sensor can
    ///   leave a device `NEVER_HEARD`.
    /// - A sensor stopped, replaced under another name, moved to another
    ///   customer or moved out of the site within those 30 days can prevent a
    ///   match, as can an endpoint report more than `hours` after last hearing.
    /// - If only this device sends behind a sensor, its silence also stops the
    ///   sensor's last record time and cannot be distinguished from an outage.
    /// - An agent that stops forwarding records delays a match. Nearly every
    ///   slot losing observations leaves little watched time. A wrong clock
    ///   with a record ahead of now stops watched time up to that record.
    /// - A host without a binding taking over the last address counts as the
    ///   device being heard. One dark input port while other ports keep working
    ///   can make its devices look silent: last record time is per sensor.
    /// - After an outage, watched time resumes where it stopped. A device that
    ///   fell silent with the sensor is reported only after `hours` of watching.
    /// - A match ends when the device becomes not seen after 90 days, as for
    ///   every device check.
    DeviceSilent,
}

impl DaiCheckKind {
    /// Returns the kind of `check`.
    pub(super) fn of(check: db::DaiDeviceCheck) -> Self {
        match check {
            db::DaiDeviceCheck::EolOs => Self::EolOs,
            db::DaiDeviceCheck::EndpointMissing => Self::EndpointMissing,
            db::DaiDeviceCheck::CriticalWithoutOwner => Self::CriticalWithoutOwner,
            db::DaiDeviceCheck::MobileInServerRange => Self::MobileInServerRange,
            db::DaiDeviceCheck::PrivilegedGroupAdded => Self::PrivilegedGroupAdded,
            db::DaiDeviceCheck::DeviceSilent => Self::DeviceSilent,
        }
    }
}

impl From<DaiCheckKind> for db::DaiDeviceCheck {
    fn from(kind: DaiCheckKind) -> Self {
        match kind {
            DaiCheckKind::EolOs => Self::EolOs,
            DaiCheckKind::EndpointMissing => Self::EndpointMissing,
            DaiCheckKind::CriticalWithoutOwner => Self::CriticalWithoutOwner,
            DaiCheckKind::MobileInServerRange => Self::MobileInServerRange,
            DaiCheckKind::PrivilegedGroupAdded => Self::PrivilegedGroupAdded,
            DaiCheckKind::DeviceSilent => Self::DeviceSilent,
        }
    }
}

/// The lowest grade at which an inferred classification value counts for a
/// check. A value an operator set always counts.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiGradeFloor")]
enum DaiCheckGradeFloor {
    Medium,
    High,
}

/// Why a check cannot judge a device.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum DaiCheckNotJudgedReason {
    /// For `EOL_OS`: the device has no operating system family or name that
    /// counts. It has none at all, only one in conflict, or only one below
    /// `gradeFloor`.
    OsUnknown,
    /// For `EOL_OS`: the device has an operating system family or name that
    /// counts, but no end-of-support date is found for it, or the date has
    /// passed and the device does not pass the evidence check that this
    /// needs.
    ///
    /// The evidence check asks for observations of the last 30 days that
    /// support the operating system, and keeps out devices that were
    /// upgraded since. A value an operator set needs no check, and neither
    /// does one an endpoint reported within the last 30 days. A device that
    /// already matches by the same name and version does not stop matching
    /// only because its evidence is old.
    VersionUnknown,
    /// For `ENDPOINT_MISSING`: an endpoint without a device reported an
    /// address of the device that was active at several sites, or an endpoint
    /// of another device reported one and the site of that report is not
    /// known. So the endpoint may have been at another site.
    SiteAmbiguous,
    /// For `ENDPOINT_MISSING`: the device is about to be merged automatically
    /// with another one, or is in an open duplicate candidate with
    /// `SAME_ENDPOINT`, so an endpoint of the other device may be its own.
    EndpointUndecided,
    /// For `DEVICE_SILENT`: no sensor has heard the device at an address bound
    /// or fixed to it. An imported device may never have been heard.
    NeverHeard,
    /// For `DEVICE_SILENT`: the device was not heard recently, but its sensors
    /// have not watched long enough, no longer belong to the customer or left
    /// the site, or its endpoint reported more than `hours` after it was last
    /// heard, showing that the sensors could not hear it while it was alive.
    SensorDataMissing,
}

impl From<DaiCheckNotJudgedReason> for db::DaiNotJudgedReason {
    fn from(reason: DaiCheckNotJudgedReason) -> Self {
        match reason {
            DaiCheckNotJudgedReason::OsUnknown => Self::OsUnknown,
            DaiCheckNotJudgedReason::VersionUnknown => Self::VersionUnknown,
            DaiCheckNotJudgedReason::SiteAmbiguous => Self::SiteAmbiguous,
            DaiCheckNotJudgedReason::EndpointUndecided => Self::EndpointUndecided,
            DaiCheckNotJudgedReason::NeverHeard => Self::NeverHeard,
            DaiCheckNotJudgedReason::SensorDataMissing => Self::SensorDataMissing,
        }
    }
}

#[derive(Default)]
pub(super) struct DaiCheckQuery;

#[Object]
impl DaiCheckQuery {
    /// The six checks of the customer, with their settings and what their
    /// last evaluation found.
    ///
    /// A customer that never saved settings has the defaults and revision
    /// `"0"`: `EOL_OS` and `CRITICAL_WITHOUT_OWNER` are on,
    /// `ENDPOINT_MISSING` is off with 7 days, `MOBILE_IN_SERVER_RANGE` is off
    /// without a range, `PRIVILEGED_GROUP_ADDED` is on with 7 days,
    /// `DEVICE_SILENT` is on with 24 hours and `includeServers` false, and every
    /// `gradeFloor` is `MEDIUM`.
    ///
    /// The checks are evaluated about once an hour. All but
    /// `PRIVILEGED_GROUP_ADDED`, which is about the members of privileged
    /// groups, judge the active devices that are not ignored. For `DEVICE_SILENT`,
    /// an existing match stays while the device cannot be judged, unless it
    /// was heard since its `lastHeard`. Otherwise a device a check cannot judge
    /// does not match and is counted in `notJudged`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_checks(&self, ctx: &Context<'_>, customer_id: ID) -> Result<DaiChecks> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_checks(customer_id, now)
            .map_err(dai_refusal)?
            .into())
    }

    /// What matches `check` as of its last evaluation, the latest
    /// `firstMatched` first: the customer's devices, then by device id, or, for
    /// `PRIVILEGED_GROUP_ADDED`, the members added to privileged groups, then by
    /// domain and group.
    ///
    /// For `PRIVILEGED_GROUP_ADDED` there is one entry for each group a member
    /// was added to, and `totalCount` counts these entries, while `matched` of
    /// the `evaluation` counts each member once. Members that were in the group
    /// before it was first seen never match, a member removed and added again
    /// is a new match, and accounts in a group which is a member are not
    /// listed.
    ///
    /// Pages go forward only, with at most 100 matches each. A cursor stays
    /// valid when its match has ended. A check that is off has no matches
    /// from the save that turned it off on.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_check_matches(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        check: DaiCheckKind,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiCheckMatch, DaiTotalCount, EmptyFields>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let store = crate::graphql::get_store(ctx)?;
                if check == DaiCheckKind::PrivilegedGroupAdded {
                    let from = request.from.as_deref().map(member_key).transpose()?;
                    let page = store
                        .dai_account_check_matches(customer_id, &request.with_key(from))
                        .map_err(dai_refusal)?;
                    return Ok(request.connection(
                        page,
                        |row| member_cursor(&row.key),
                        DaiCheckMatch::of_member,
                    ));
                }
                let from = request.from.as_deref().map(match_key).transpose()?;
                let asked = request.with_key(from);
                let (page, gone) = GoneDevices::read_with(
                    &store,
                    customer_id,
                    || {
                        store
                            .dai_check_matches(customer_id, check.into(), &asked, now)
                            .map_err(dai_refusal)
                    },
                    |page| page.rows.iter().map(|row| &row.device).collect(),
                )?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |row| match_cursor(row.first_matched_at, row.device.device),
                    |row| DaiCheckMatch::of_device(row, &gone),
                ))
            },
        )
        .await
    }
}

#[derive(Default)]
pub(super) struct DaiCheckMutation;

#[Object]
impl DaiCheckMutation {
    /// Replaces the settings of the six checks of the customer, given the
    /// stored `revision`, and returns what `daiChecks` returns after the
    /// save. Those of `PRIVILEGED_GROUP_ADDED` and `DEVICE_SILENT` stay as stored
    /// if `privilegedGroupAdded` or `deviceSilent`, respectively, is left out or
    /// null.
    ///
    /// The new settings take effect at the next evaluation, except that a
    /// check turned off shows no matches and no `evaluation` from the save
    /// on, for as long as it is off: `daiCheckMatches`, the `checks` of the
    /// devices and the `checks` filter leave it out. Its stored results are
    /// deleted only by the next evaluation. If the check is turned on again
    /// before that, its earlier matches and `evaluation` are shown again
    /// until that evaluation, and a match that still holds then keeps its
    /// `firstMatched`.
    ///
    /// Turning a check on or changing its thresholds makes the next
    /// evaluation of that check a baseline, whose new matches are not
    /// reported as changes. So is every evaluation in the 7 days after device
    /// identification is turned on.
    ///
    /// A refused save changes nothing. A `revision` other than the stored one
    /// is refused with `STALE_REVISION`, whose `storedRevision` extension
    /// holds the stored revision. Turning on a check that has no source is
    /// refused with `CHECK_SOURCE_MISSING`, whose `check` extension holds its
    /// `DaiCheckKind`; a check without a source that is on already may stay
    /// on. Adding a range at a site the customer does not have is refused
    /// with `UNKNOWN_DAI_SITE`, whose `site` extension holds the site. Days,
    /// hours (1 to 720), or a number of ranges outside their limits, and a
    /// `network` that is not a CIDR network, are refused with
    /// `INVALID_DAI_CHECK_SETTINGS`.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_dai_check_settings(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        revision: StringNumber<u64>,
        input: DaiCheckSettingsInput,
    ) -> Result<DaiChecks> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let now = request_time(ctx)?;
        // A save replaces the settings of every check, so those the input
        // leaves out are given back as they are stored. A save in between, by
        // the embedding application, makes `revision` stale.
        let stored = store.dai_checks(customer_id, now).map_err(dai_refusal)?;
        let checks = input.parse(
            stored.settings.checks.privileged_group_added,
            stored.settings.checks.device_silent,
        )?;
        store
            .set_dai_check_settings(customer_id, revision.0, &checks)
            .map_err(dai_refusal)?;
        Ok(store
            .dai_checks(customer_id, now)
            .map_err(dai_refusal)?
            .into())
    }
}

/// Returns the cursor of the match of `device` that began at
/// `first_matched_at`.
fn match_cursor(first_matched_at: i64, device: Uuid) -> Vec<u8> {
    format!("{first_matched_at}/{device}").into_bytes()
}

/// Returns the place in the list of matches a cursor holds.
fn match_key(cursor: &[u8]) -> Result<db::DaiCheckMatchKey> {
    let (first_matched_at, device) = cursor_text(cursor)?
        .split_once('/')
        .ok_or("invalid cursor")?;
    Ok(db::DaiCheckMatchKey {
        first_matched_at: first_matched_at.parse().map_err(|_| "invalid cursor")?,
        device: device.parse().map_err(|_| "invalid cursor")?,
    })
}

/// Returns the cursor of the match of a member at `key`.
fn member_cursor(key: &db::DaiAccountMatchKey) -> Vec<u8> {
    serde_json::to_vec(&(
        key.first_matched_at,
        &key.domain,
        &key.group,
        key.member_hash,
    ))
    .expect("a tuple of numbers and texts serializes")
}

/// Returns the place in the list of matches of members a cursor holds.
fn member_key(cursor: &[u8]) -> Result<db::DaiAccountMatchKey> {
    let (first_matched_at, domain, group, member_hash) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    Ok(db::DaiAccountMatchKey {
        first_matched_at,
        domain,
        group,
        member_hash,
    })
}

/// The checks of a customer.
#[derive(SimpleObject)]
struct DaiChecks {
    /// The revision of the settings, incremented by every save; `"0"` for a
    /// customer that never saved any.
    revision: StringNumber<u64>,
    /// All six checks, in the order of `DaiCheckKind`.
    checks: Vec<DaiCheck>,
}

impl From<db::DaiCustomerChecks> for DaiChecks {
    fn from(inner: db::DaiCustomerChecks) -> Self {
        let settings = &inner.settings.checks;
        Self {
            revision: StringNumber(inner.settings.revision),
            checks: inner
                .statuses
                .iter()
                .map(|status| DaiCheck::new(settings, status))
                .collect(),
        }
    }
}

/// A check with its settings and its last evaluation. A threshold the check
/// does not have is null.
#[derive(SimpleObject)]
struct DaiCheck {
    kind: DaiCheckKind,
    enabled: bool,
    /// Whether the check has data to judge by at the time of the request.
    ///
    /// False for `EOL_OS` while no classification pack is applied or the
    /// applied one has no end-of-support dates, and for `ENDPOINT_MISSING`
    /// while the customer has no endpoint IP history of the last 30 days.
    /// False for `PRIVILEGED_GROUP_ADDED` while no confirmed domain controller
    /// sent a group table or log records within the last 30 days. Always true
    /// for the other three.
    has_source: bool,
    /// The lowest grade at which an inferred classification value counts,
    /// `MEDIUM` by default. A value an operator set always counts. Null for
    /// `CRITICAL_WITHOUT_OWNER` and `PRIVILEGED_GROUP_ADDED`.
    grade_floor: Option<DaiCheckGradeFloor>,
    /// For `ENDPOINT_MISSING`: the number of days without an endpoint after
    /// which a device matches. For `PRIVILEGED_GROUP_ADDED`: the number of days
    /// after its addition in which a member matches. 1 to 30 and 7 by default.
    days: Option<u32>,
    /// For `MOBILE_IN_SERVER_RANGE`: the ranges that hold servers, at most
    /// 100 and none by default, each once, ordered by site and network. A
    /// range whose site was removed after it was saved is still listed.
    ranges: Option<Vec<DaiCheckRange>>,
    /// For `DEVICE_SILENT`: the hours of watched sensor time without hearing
    /// the device, 1 to 720 and 24 by default. Null for the other checks.
    hours: Option<u32>,
    /// For `DEVICE_SILENT`: whether to judge servers too, false by default.
    /// Null for the other checks.
    include_servers: Option<bool>,
    /// The last finished evaluation; null if there is none, and for a check
    /// that is off.
    evaluation: Option<DaiCheckEvaluation>,
}

impl DaiCheck {
    fn new(settings: &db::DaiChecks, status: &db::DaiCheckStatus) -> Self {
        let kind = DaiCheckKind::of(status.check);
        let (grade_floor, days, ranges) = match kind {
            DaiCheckKind::EolOs => (Some(settings.eol_os.grade_floor), None, None),
            DaiCheckKind::EndpointMissing => (
                Some(settings.endpoint_missing.grade_floor),
                Some(settings.endpoint_missing.days),
                None,
            ),
            DaiCheckKind::CriticalWithoutOwner => (None, None, None),
            DaiCheckKind::MobileInServerRange => {
                let settings = &settings.mobile_in_server_range;
                let ranges = settings.ranges.iter().map(Into::into).collect();
                (Some(settings.grade_floor), None, Some(ranges))
            }
            DaiCheckKind::PrivilegedGroupAdded => {
                (None, Some(settings.privileged_group_added.days), None)
            }
            DaiCheckKind::DeviceSilent => (Some(settings.device_silent.grade_floor), None, None),
        };
        Self {
            kind,
            enabled: status.enabled,
            has_source: status.has_source,
            grade_floor: grade_floor.map(Into::into),
            days,
            ranges,
            hours: (kind == DaiCheckKind::DeviceSilent).then_some(settings.device_silent.hours),
            include_servers: (kind == DaiCheckKind::DeviceSilent)
                .then_some(settings.device_silent.include_servers),
            evaluation: status
                .last_evaluation
                .as_ref()
                .map(|evaluation| DaiCheckEvaluation::new(kind, evaluation)),
        }
    }
}

/// A network of a site that holds servers.
#[derive(SimpleObject)]
struct DaiCheckRange {
    /// The site token.
    site: String,
    /// The network address with its prefix length, such as `10.0.0.0/24`.
    network: String,
}

impl From<&db::DaiServerRange> for DaiCheckRange {
    fn from(range: &db::DaiServerRange) -> Self {
        Self {
            site: range.site.clone(),
            network: range.network.to_string(),
        }
    }
}

/// What the last finished evaluation of a check found. The counts are as of
/// then.
#[derive(SimpleObject)]
struct DaiCheckEvaluation {
    finished_at: Timestamp,
    /// The number of devices that matched. For `PRIVILEGED_GROUP_ADDED`, that
    /// of the members, each counted once, however many groups it was added to.
    matched: StringNumber<usize>,
    /// The devices the check could not judge: one entry for each reason the
    /// check has, also if its count is 0. Empty for a check without a reason,
    /// such as `PRIVILEGED_GROUP_ADDED`.
    not_judged: Vec<DaiCheckNotJudged>,
}

impl DaiCheckEvaluation {
    fn new(check: DaiCheckKind, evaluation: &db::DaiCheckEvaluation) -> Self {
        Self {
            finished_at: timestamp(evaluation.evaluated_at),
            matched: StringNumber(evaluation.matches),
            not_judged: not_judged_reasons(check)
                .iter()
                .map(|&reason| DaiCheckNotJudged {
                    reason,
                    devices: StringNumber(
                        evaluation
                            .not_judged
                            .get(&reason.into())
                            .copied()
                            .unwrap_or_default(),
                    ),
                })
                .collect(),
        }
    }
}

/// Returns the reasons for which `check` may be unable to judge a device.
fn not_judged_reasons(check: DaiCheckKind) -> &'static [DaiCheckNotJudgedReason] {
    match check {
        DaiCheckKind::EolOs => &[
            DaiCheckNotJudgedReason::OsUnknown,
            DaiCheckNotJudgedReason::VersionUnknown,
        ],
        DaiCheckKind::EndpointMissing => &[
            DaiCheckNotJudgedReason::SiteAmbiguous,
            DaiCheckNotJudgedReason::EndpointUndecided,
        ],
        DaiCheckKind::DeviceSilent => &[
            DaiCheckNotJudgedReason::NeverHeard,
            DaiCheckNotJudgedReason::SensorDataMissing,
        ],
        DaiCheckKind::CriticalWithoutOwner
        | DaiCheckKind::MobileInServerRange
        | DaiCheckKind::PrivilegedGroupAdded => &[],
    }
}

/// The number of devices a check could not judge for one reason.
#[derive(SimpleObject)]
struct DaiCheckNotJudged {
    reason: DaiCheckNotJudgedReason,
    devices: StringNumber<usize>,
}

/// A device that matches a check or, for `PRIVILEGED_GROUP_ADDED`, a member
/// that was added to a privileged group. A field that does not belong to the
/// check is null.
#[derive(SimpleObject)]
struct DaiCheckMatch {
    /// The device; null only for `PRIVILEGED_GROUP_ADDED`.
    device: Option<DaiDeviceRef>,
    /// The time of the evaluation that first found the match. A device that
    /// stopped matching and matches again starts over, and so does a member
    /// that was removed and added again.
    first_matched: Timestamp,
    /// For `EOL_OS`: the name of the operating system.
    os_name: Option<String>,
    /// For `EOL_OS`: the version of the operating system, if the
    /// end-of-support date is that of a version; null if it is that of every
    /// version of the name.
    os_version: Option<String>,
    /// For `EOL_OS`: the end-of-support date, as `YYYY-MM-DD`.
    end_of_support: Option<String>,
    /// For `ENDPOINT_MISSING`: the start of the period checked, in which no
    /// endpoint was seen on the device.
    checked_from: Option<Timestamp>,
    /// For `ENDPOINT_MISSING`: the end of the period checked.
    checked_to: Option<Timestamp>,
    /// For `MOBILE_IN_SERVER_RANGE`: the IP of the device that is in a range.
    address: Option<DaiSiteIp>,
    /// For `MOBILE_IN_SERVER_RANGE`: the range that holds `address`.
    network: Option<String>,
    /// For `PRIVILEGED_GROUP_ADDED`: the account of the member, as it is now;
    /// null if it is not known.
    account: Option<DaiAccountRef>,
    /// For `PRIVILEGED_GROUP_ADDED`: the group the member was added to.
    group: Option<DaiCheckGroup>,
    /// For `PRIVILEGED_GROUP_ADDED`: when the member was added to `group`.
    added_at: Option<Timestamp>,
    /// For `PRIVILEGED_GROUP_ADDED`: who added the member, as the domain
    /// controller logged it; null if it is not known, for example when only a
    /// group table showed the addition.
    changed_by: Option<DaiCheckActor>,
    /// For `PRIVILEGED_GROUP_ADDED`: whether the member is itself known to be a
    /// group. The accounts in such a group are not listed.
    member_is_group: Option<bool>,
    /// For `DEVICE_SILENT`: when a sensor last heard the device. Null for the
    /// other checks.
    last_heard: Option<Timestamp>,
}

impl DaiCheckMatch {
    /// Returns a match first found at `time` with no other field.
    fn bare(time: i64) -> Self {
        Self {
            device: None,
            first_matched: timestamp(time),
            os_name: None,
            os_version: None,
            end_of_support: None,
            checked_from: None,
            checked_to: None,
            address: None,
            network: None,
            account: None,
            group: None,
            added_at: None,
            changed_by: None,
            member_is_group: None,
            last_heard: None,
        }
    }

    /// Returns the match `inner`, of whose device `gone` tells whether it no
    /// longer exists.
    fn of_device(inner: db::DaiCheckMatch, gone: &GoneDevices) -> Self {
        let mut found = Self {
            device: Some(gone.reference(inner.device)),
            ..Self::bare(inner.first_matched_at)
        };
        match inner.reason {
            db::DaiCheckReason::EolOs {
                os_name,
                os_version,
                eol,
            } => {
                found.os_name = Some(os_name);
                found.os_version = os_version;
                found.end_of_support = Some(eol.to_string());
            }
            db::DaiCheckReason::EndpointMissing { from, to } => {
                found.checked_from = Some(timestamp(from));
                found.checked_to = Some(timestamp(to));
            }
            db::DaiCheckReason::CriticalWithoutOwner => {}
            db::DaiCheckReason::DeviceSilent { last_heard } => {
                found.last_heard = Some(timestamp(last_heard));
            }
            db::DaiCheckReason::MobileInServerRange { site, ip, network } => {
                found.address = Some(DaiSiteIp {
                    site,
                    ip: ip.to_string(),
                });
                found.network = Some(network.to_string());
            }
        }
        found
    }

    /// Returns the match `inner` of a member of a privileged group.
    fn of_member(inner: db::DaiAccountMatch) -> Self {
        Self {
            account: inner.account.map(Into::into),
            group: Some(DaiCheckGroup {
                domain_sid: inner.key.domain,
                sid: inner.key.group,
                name: inner.group_name,
            }),
            added_at: Some(timestamp(inner.added)),
            changed_by: inner.actor.and_then(DaiCheckActor::new),
            member_is_group: Some(inner.is_group),
            ..Self::bare(inner.key.first_matched_at)
        }
    }
}

/// A privileged group of a domain.
#[derive(SimpleObject)]
struct DaiCheckGroup {
    /// The SID of the domain. It tells groups such as Administrators apart,
    /// which have the same SID in every domain.
    domain_sid: String,
    /// The SID of the group.
    sid: String,
    /// The name of the group; null if no domain controller gave one.
    name: Option<String>,
}

/// Who added a member to a privileged group, as the domain controller logged
/// it.
#[derive(SimpleObject)]
struct DaiCheckActor {
    /// The account name, without its domain; empty if only the SID was logged.
    name: String,
    /// The domain of the account; null if none was logged.
    domain: Option<String>,
    /// The SID of the account; null if none was logged, or if it is that of the
    /// member, which is not given.
    sid: Option<String>,
}

impl DaiCheckActor {
    /// Returns the actor `logged`, or `None` if it has neither a name nor a
    /// SID: a record that lacks the actor gives an empty name.
    fn new(logged: HostAccountName) -> Option<Self> {
        if logged.name.is_empty() && logged.sid.is_none() {
            return None;
        }
        Some(Self {
            name: logged.name,
            domain: logged.domain,
            sid: logged.sid,
        })
    }
}

/// The settings of the six checks.
#[derive(InputObject)]
struct DaiCheckSettingsInput {
    eol_os: DaiEolOsCheckInput,
    endpoint_missing: DaiEndpointMissingCheckInput,
    critical_without_owner: DaiCriticalWithoutOwnerCheckInput,
    mobile_in_server_range: DaiMobileInServerRangeCheckInput,
    /// Left out or null, the stored settings of `PRIVILEGED_GROUP_ADDED` stay as
    /// they are.
    privileged_group_added: Option<DaiPrivilegedGroupAddedCheckInput>,
    /// Left out or null, the stored settings of `DEVICE_SILENT` stay as they are.
    device_silent: Option<DaiDeviceSilentCheckInput>,
}

/// The settings of the check `EOL_OS`.
#[derive(InputObject)]
struct DaiEolOsCheckInput {
    enabled: bool,
    /// The lowest grade at which an inferred classification value counts.
    grade_floor: DaiCheckGradeFloor,
}

/// The settings of the check `ENDPOINT_MISSING`.
#[derive(InputObject)]
struct DaiEndpointMissingCheckInput {
    enabled: bool,
    /// The number of days without an endpoint after which a device matches,
    /// 1 to 30.
    // Wider than its limits, so that a number outside them gets their
    // refusal and not that of its type.
    days: i64,
    /// The lowest grade at which an inferred classification value counts.
    grade_floor: DaiCheckGradeFloor,
}

/// The settings of the check `CRITICAL_WITHOUT_OWNER`.
#[derive(InputObject)]
struct DaiCriticalWithoutOwnerCheckInput {
    enabled: bool,
}

/// The settings of the check `MOBILE_IN_SERVER_RANGE`.
#[derive(InputObject)]
struct DaiMobileInServerRangeCheckInput {
    enabled: bool,
    /// The ranges that hold servers, in any order: at most 100, a repeated
    /// one counted once. The site of a range that is not stored yet has to be
    /// one of the customer's.
    ranges: Vec<DaiCheckRangeInput>,
    /// The lowest grade at which an inferred classification value counts.
    grade_floor: DaiCheckGradeFloor,
}

/// The settings of the check `PRIVILEGED_GROUP_ADDED`.
#[derive(InputObject)]
struct DaiPrivilegedGroupAddedCheckInput {
    enabled: bool,
    /// The number of days after its addition in which a member matches, 1 to
    /// 30.
    // Wider than its limits, as in `DaiEndpointMissingCheckInput`.
    days: i64,
}

/// The settings of the check `DEVICE_SILENT`.
#[derive(InputObject)]
struct DaiDeviceSilentCheckInput {
    enabled: bool,
    /// The hours of watched sensor time without hearing a device, 1 to 720.
    // Wider than its limits so out-of-range values get the settings refusal.
    hours: i64,
    /// Whether to judge servers too, and not only critical devices.
    include_servers: bool,
    /// The lowest grade at which an inferred server type counts.
    grade_floor: DaiCheckGradeFloor,
}

/// A network of a site that holds servers.
#[derive(InputObject)]
struct DaiCheckRangeInput {
    /// The site token.
    site: String,
    /// A CIDR network, such as `10.0.0.0/24`; host bits are ignored.
    network: String,
}

impl DaiCheckSettingsInput {
    /// Returns the settings review-database takes, keeping optional checks
    /// as stored if the input leaves them out.
    ///
    /// # Errors
    ///
    /// Returns the `INVALID_DAI_CHECK_SETTINGS` refusal of days or hours
    /// no `u32` holds and of a malformed network. review-database checks the
    /// limits.
    fn parse(
        self,
        privileged_group_added: db::DaiPrivilegedGroupAddedSettings,
        device_silent: db::DaiDeviceSilentSettings,
    ) -> Result<db::DaiChecks> {
        let endpoint_missing_days = parse_days(
            self.endpoint_missing.days,
            "endpointMissing.days",
            (
                db::DAI_ENDPOINT_MISSING_MIN_DAYS,
                db::DAI_ENDPOINT_MISSING_MAX_DAYS,
            ),
        )?;
        let privileged_group_added = match self.privileged_group_added {
            Some(input) => db::DaiPrivilegedGroupAddedSettings {
                enabled: input.enabled,
                days: parse_days(
                    input.days,
                    "privilegedGroupAdded.days",
                    (
                        db::DAI_PRIVILEGED_GROUP_ADDED_MIN_DAYS,
                        db::DAI_PRIVILEGED_GROUP_ADDED_MAX_DAYS,
                    ),
                )?,
            },
            None => privileged_group_added,
        };
        let device_silent = match self.device_silent {
            Some(input) => db::DaiDeviceSilentSettings {
                enabled: input.enabled,
                hours: u32::try_from(input.hours).map_err(|_| {
                    invalid_settings(format!(
                        "deviceSilent.hours is {}, not {} to {}",
                        input.hours,
                        db::DAI_DEVICE_SILENT_MIN_HOURS,
                        db::DAI_DEVICE_SILENT_MAX_HOURS,
                    ))
                })?,
                include_servers: input.include_servers,
                grade_floor: input.grade_floor.into(),
            },
            None => device_silent,
        };
        let ranges = self
            .mobile_in_server_range
            .ranges
            .into_iter()
            .enumerate()
            .map(|(index, range)| {
                let network: IpNet = range.network.trim().parse().map_err(|_| {
                    invalid_settings(format!(
                        "mobileInServerRange.ranges[{index}].network is not a CIDR network"
                    ))
                })?;
                Ok(db::DaiServerRange {
                    site: range.site,
                    network,
                })
            })
            .collect::<Result<_>>()?;
        Ok(db::DaiChecks {
            eol_os: db::DaiEolOsSettings {
                enabled: self.eol_os.enabled,
                grade_floor: self.eol_os.grade_floor.into(),
            },
            endpoint_missing: db::DaiEndpointMissingSettings {
                enabled: self.endpoint_missing.enabled,
                days: endpoint_missing_days,
                grade_floor: self.endpoint_missing.grade_floor.into(),
            },
            critical_without_owner: db::DaiCriticalWithoutOwnerSettings {
                enabled: self.critical_without_owner.enabled,
            },
            mobile_in_server_range: db::DaiMobileInServerRangeSettings {
                enabled: self.mobile_in_server_range.enabled,
                ranges,
                grade_floor: self.mobile_in_server_range.grade_floor.into(),
            },
            privileged_group_added,
            device_silent,
        })
    }
}

/// Returns `days` as review-database takes it, naming `field` and its limits in
/// the refusal of a number no `u32` holds. review-database checks the limits.
fn parse_days(days: i64, field: &str, (least, most): (u32, u32)) -> Result<u32> {
    u32::try_from(days)
        .map_err(|_| invalid_settings(format!("{field} is {days}, not {least} to {most}")))
}

fn invalid_settings(message: String) -> async_graphql::Error {
    coded(message, INVALID_DAI_CHECK_SETTINGS)
}

/// Returns the error of a refused save of check settings.
pub(super) fn check_refusal(refusal: &db::DaiCheckError) -> async_graphql::Error {
    match refusal {
        db::DaiCheckError::StaleRevision { stored } => stale_revision(*stored),
        db::DaiCheckError::DaysOutOfRange { .. }
        | db::DaiCheckError::HoursOutOfRange { .. }
        | db::DaiCheckError::TooManyRanges { .. } => invalid_settings(refusal.to_string()),
        db::DaiCheckError::UnknownRangeSite { site } => {
            coded(refusal.to_string(), UNKNOWN_DAI_SITE)
                .extend_with(|_, extensions| extensions.set("site", site.as_str()))
        }
        db::DaiCheckError::NoSource { check } => coded(refusal.to_string(), CHECK_SOURCE_MISSING)
            .extend_with(|_, extensions| {
                extensions.set("check", DaiCheckKind::of(*check).to_value());
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invalid_hour_threshold_keeps_the_settings_error_code() {
        let refusal = db::DaiCheckError::HoursOutOfRange { hours: 0 };
        let error = check_refusal(&refusal);
        assert_eq!(error.message, refusal.to_string());
        assert_eq!(
            error.extensions.unwrap().get("code"),
            Some(&async_graphql::Value::from(INVALID_DAI_CHECK_SETTINGS)),
        );
    }
}
