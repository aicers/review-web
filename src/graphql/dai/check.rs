//! The checks of a customer's devices: their settings, what their last
//! evaluation found and the devices that match them.
//!
//! The embedding application runs the evaluations; nothing here does.
//!
//! No error and no log line here holds the name of a device.

use async_graphql::{
    Context, Enum, ErrorExtensions, InputObject, InputType, Object, Result, SimpleObject,
    StringNumber,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use ipnet::IpNet;
use review_database as db;
use uuid::Uuid;

use super::device::{DaiSiteIp, DaiTotalCount, PageRequest, cursor_text};
use super::name::{DaiDeviceRef, GoneDevices};
use super::{accessible_customer, coded, dai_refusal, request_time, timestamp, writable_customer};
use crate::graphql::customer_network::stale_revision;
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// The refusal code of a save that turns on a check without a source.
const CHECK_SOURCE_MISSING: &str = "CHECK_SOURCE_MISSING";
/// The refusal code of a range at a site the customer does not have.
const UNKNOWN_DAI_SITE: &str = "UNKNOWN_DAI_SITE";
/// The refusal code of a threshold that is outside its limits or malformed.
const INVALID_DAI_CHECK_SETTINGS: &str = "INVALID_DAI_CHECK_SETTINGS";

/// A check the devices of a customer are judged by.
///
/// Only active devices that are not ignored are judged.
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
    /// It can miss a device whose private address was also reported by an
    /// endpoint elsewhere, such as a PC at home.
    EndpointMissing,
    /// Matches a device whose criticality is `CRITICAL` and that has no
    /// owner. On by default; it has no threshold.
    CriticalWithoutOwner,
    /// Matches a device whose type is mobile and one of whose current IPs is
    /// in one of `ranges`. Off by default; its thresholds are `ranges` and
    /// `gradeFloor`.
    MobileInServerRange,
}

impl DaiCheckKind {
    /// Returns the kind of `check`, or `None` for the check of the members of
    /// privileged groups, which judges no device and which the API does not
    /// have.
    pub(super) fn of(check: db::DaiDeviceCheck) -> Option<Self> {
        match check {
            db::DaiDeviceCheck::EolOs => Some(Self::EolOs),
            db::DaiDeviceCheck::EndpointMissing => Some(Self::EndpointMissing),
            db::DaiDeviceCheck::CriticalWithoutOwner => Some(Self::CriticalWithoutOwner),
            db::DaiDeviceCheck::MobileInServerRange => Some(Self::MobileInServerRange),
            db::DaiDeviceCheck::PrivilegedGroupAdded => None,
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
    /// For `ENDPOINT_MISSING`: an endpoint was seen at the device's IP, but
    /// the IP was active at several sites, so the endpoint may be at another
    /// one.
    SiteAmbiguous,
}

impl From<DaiCheckNotJudgedReason> for db::DaiNotJudgedReason {
    fn from(reason: DaiCheckNotJudgedReason) -> Self {
        match reason {
            DaiCheckNotJudgedReason::OsUnknown => Self::OsUnknown,
            DaiCheckNotJudgedReason::VersionUnknown => Self::VersionUnknown,
            DaiCheckNotJudgedReason::SiteAmbiguous => Self::SiteAmbiguous,
        }
    }
}

#[derive(Default)]
pub(super) struct DaiCheckQuery;

#[Object]
impl DaiCheckQuery {
    /// The four checks of the customer's devices, with their settings and
    /// what their last evaluation found.
    ///
    /// A customer that never saved settings has the defaults and revision
    /// `"0"`: `EOL_OS` and `CRITICAL_WITHOUT_OWNER` are on,
    /// `ENDPOINT_MISSING` is off with 7 days, `MOBILE_IN_SERVER_RANGE` is off
    /// without a range, and every `gradeFloor` is `MEDIUM`.
    ///
    /// The checks are evaluated about once an hour. Only active devices that
    /// are not ignored are judged. A device a check cannot judge does not
    /// match it, and is counted in `notJudged`.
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

    /// The customer's devices that match `check` as of its last evaluation,
    /// the latest `firstMatched` first, then by device id.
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
                let from = request.from.as_deref().map(match_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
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
                    |row| DaiCheckMatch::new(row, &gone),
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
    /// Replaces the settings of all four checks of the customer, given the
    /// stored `revision`, and returns what `daiChecks` returns after the
    /// save.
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
    /// with `UNKNOWN_DAI_SITE`, whose `site` extension holds the site. Days
    /// or a number of ranges outside their limits, and a `network` that is
    /// not a CIDR network, are refused with `INVALID_DAI_CHECK_SETTINGS`.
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
        // A save replaces the settings of every check, so the one the input
        // does not have is given back as it is stored. A save in between, by
        // the embedding application, makes `revision` stale.
        let stored = store.dai_checks(customer_id, now).map_err(dai_refusal)?;
        let checks = input.parse(stored.settings.checks.privileged_group_added)?;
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

/// The checks of a customer's devices.
#[derive(SimpleObject)]
struct DaiChecks {
    /// The revision of the settings, incremented by every save; `"0"` for a
    /// customer that never saved any.
    revision: StringNumber<u64>,
    /// All four checks, in the order of `DaiCheckKind`.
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
                .filter_map(|status| DaiCheck::new(settings, status))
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
    /// Always true for the other two.
    has_source: bool,
    /// The lowest grade at which an inferred classification value counts,
    /// `MEDIUM` by default. A value an operator set always counts. Null for
    /// `CRITICAL_WITHOUT_OWNER`.
    grade_floor: Option<DaiCheckGradeFloor>,
    /// For `ENDPOINT_MISSING`: the number of days without an endpoint after
    /// which a device matches, 1 to 30 and 7 by default.
    days: Option<u32>,
    /// For `MOBILE_IN_SERVER_RANGE`: the ranges that hold servers, at most
    /// 100 and none by default, each once, ordered by site and network. A
    /// range whose site was removed after it was saved is still listed.
    ranges: Option<Vec<DaiCheckRange>>,
    /// The last finished evaluation; null if there is none, and for a check
    /// that is off.
    evaluation: Option<DaiCheckEvaluation>,
}

impl DaiCheck {
    /// Returns the check `status` is of, or `None` if the API does not have
    /// it.
    fn new(settings: &db::DaiChecks, status: &db::DaiCheckStatus) -> Option<Self> {
        let kind = DaiCheckKind::of(status.check)?;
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
        };
        Some(Self {
            kind,
            enabled: status.enabled,
            has_source: status.has_source,
            grade_floor: grade_floor.map(Into::into),
            days,
            ranges,
            evaluation: status
                .last_evaluation
                .as_ref()
                .map(|evaluation| DaiCheckEvaluation::new(kind, evaluation)),
        })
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
    /// The number of devices that matched.
    matched: StringNumber<usize>,
    /// The devices the check could not judge: one entry for each reason the
    /// check has, also if its count is 0.
    ///
    /// For `ENDPOINT_MISSING`, a device that an endpoint tells may be the same
    /// machine as another one is not judged either, and is not counted here.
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
        DaiCheckKind::EndpointMissing => &[DaiCheckNotJudgedReason::SiteAmbiguous],
        DaiCheckKind::CriticalWithoutOwner | DaiCheckKind::MobileInServerRange => &[],
    }
}

/// The number of devices a check could not judge for one reason.
#[derive(SimpleObject)]
struct DaiCheckNotJudged {
    reason: DaiCheckNotJudgedReason,
    devices: StringNumber<usize>,
}

/// A device that matches a check. A field that does not belong to the check
/// is null.
#[derive(SimpleObject)]
struct DaiCheckMatch {
    device: DaiDeviceRef,
    /// The time of the evaluation that first found the match. A device that
    /// stopped matching and matches again starts over.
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
}

impl DaiCheckMatch {
    /// Returns the match `inner`, of whose device `gone` tells whether it no
    /// longer exists.
    fn new(inner: db::DaiCheckMatch, gone: &GoneDevices) -> Self {
        let mut found = Self {
            device: gone.reference(inner.device),
            first_matched: timestamp(inner.first_matched_at),
            os_name: None,
            os_version: None,
            end_of_support: None,
            checked_from: None,
            checked_to: None,
            address: None,
            network: None,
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
}

/// The settings of all four checks.
#[derive(InputObject)]
struct DaiCheckSettingsInput {
    eol_os: DaiEolOsCheckInput,
    endpoint_missing: DaiEndpointMissingCheckInput,
    critical_without_owner: DaiCriticalWithoutOwnerCheckInput,
    mobile_in_server_range: DaiMobileInServerRangeCheckInput,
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

/// A network of a site that holds servers.
#[derive(InputObject)]
struct DaiCheckRangeInput {
    /// The site token.
    site: String,
    /// A CIDR network, such as `10.0.0.0/24`; host bits are ignored.
    network: String,
}

impl DaiCheckSettingsInput {
    /// Returns the settings review-database takes, with
    /// `privileged_group_added` for the check the input does not have.
    ///
    /// # Errors
    ///
    /// Returns the `INVALID_DAI_CHECK_SETTINGS` refusal of a number of days
    /// no `u32` holds and of a malformed network. review-database checks the
    /// limits.
    fn parse(
        self,
        privileged_group_added: db::DaiPrivilegedGroupAddedSettings,
    ) -> Result<db::DaiChecks> {
        let days = self.endpoint_missing.days;
        let days = u32::try_from(days).map_err(|_| {
            invalid_settings(format!(
                "endpointMissing.days is {days}, not {} to {}",
                db::DAI_ENDPOINT_MISSING_MIN_DAYS,
                db::DAI_ENDPOINT_MISSING_MAX_DAYS
            ))
        })?;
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
                days,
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
        })
    }
}

fn invalid_settings(message: String) -> async_graphql::Error {
    coded(message, INVALID_DAI_CHECK_SETTINGS)
}

/// Returns the error of a refused save of check settings.
pub(super) fn check_refusal(refusal: &db::DaiCheckError) -> async_graphql::Error {
    match refusal {
        db::DaiCheckError::StaleRevision { stored } => stale_revision(*stored),
        db::DaiCheckError::DaysOutOfRange { .. } | db::DaiCheckError::TooManyRanges { .. } => {
            invalid_settings(refusal.to_string())
        }
        db::DaiCheckError::UnknownRangeSite { site } => {
            coded(refusal.to_string(), UNKNOWN_DAI_SITE)
                .extend_with(|_, extensions| extensions.set("site", site.as_str()))
        }
        db::DaiCheckError::NoSource { check } => coded(refusal.to_string(), CHECK_SOURCE_MISSING)
            .extend_with(|_, extensions| {
                if let Some(kind) = DaiCheckKind::of(*check) {
                    extensions.set("check", kind.to_value());
                }
            }),
    }
}
