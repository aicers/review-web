//! Device identification (DAI): the settings, sites and relay sites of each
//! customer, the network-to-site table, point-in-time resolve of addresses and
//! endpoint ids, the device list and the IP device rows, the device detail and
//! search, the endpoints of a device and what they report of its hosts, the
//! operator device operations, the tags, owner, criticality and memo operators
//! give devices, the change feed, the identifier conflicts with their states,
//! the current names of devices and accounts, the checks with their settings
//! and matches, the share of active IPs that resolve to a device, the
//! collection status, that of the host evidence with its domain controllers
//! and the candidate unregistered ranges, account reads and edits, the change
//! history of accounts, the domains with privileged groups, the logon sessions
//! and network logons, device machine account marks and `NetBIOS` realm
//! mappings, the unknown fingerprints with their labels and export, the
//! shared-IP candidates, and the pairs of devices that may be the same one.
//!
//! Every rule is review-database's: each resolver checks the caller and the
//! input it parses, calls the `Store::dai_*` method that holds the rule, and
//! maps the answer or the refusal to the GraphQL contract. Times are the
//! `DateTime` scalar, nanoseconds since the UNIX epoch in review-database;
//! "now" is the time of the request.
//!
//! Reads are allowed to the four roles, except the unknown fingerprint export.
//! Writes and that export require an administrator role; active query site
//! settings require System Administrator. Every field takes
//! a customer id and checks the caller's membership
//! of it before anything else, and every write is refused with
//! `CUSTOMER_DELETION_IN_PROGRESS` while that customer's data deletion is
//! unfinished.

mod account;
mod account_change;
mod active_query;
mod change;
mod check;
mod classification;
mod collection;
mod conflict;
mod context;
mod coverage;
mod device;
mod device_host;
mod duplicate;
mod fingerprint;
mod host;
mod logon;
mod name;
mod netbios;
mod operator;
mod pack;
mod privilege;
mod resolve;
mod settings;
mod site;
#[cfg(test)]
mod tests;
mod unechoed;

use std::{
    fmt::Display,
    net::IpAddr,
    str::FromStr,
    sync::{Arc, RwLockReadGuard},
};

use async_graphql::{
    Context, Enum, ErrorExtensions, MergedObject, Name, Result, Value, indexmap::IndexMap,
    types::ID,
};
use review_database::{DaiConfigError, DaiDeviceError, DaiResolveError, Store};
use review_protocol::types::DaiObservationKind as ObservationKind;

pub(super) use self::unechoed::UnechoedCriticalityExtension;
use super::customer_access::check_customer_membership;
use super::customer_deletion_guard;
use super::customer_network::{parse_customer_id, stale_revision, stale_version};
use super::store_failure::store_failure;
use crate::graphql::timestamp::Timestamp;

/// The `extensions.code` of a time series generation policy refused because
/// its sensors span two sites.
pub(super) const SENSORS_SPAN_SITES: &str = "SENSORS_SPAN_SITES";
/// The `extensions.code` of a site change refused because it would make an
/// existing time series generation policy span two sites.
const SITE_CHANGE_BREAKS_POLICY: &str = "SITE_CHANGE_BREAKS_POLICY";
/// The refusal code for overlapping active query ranges.
const ACTIVE_QUERY_RANGES_OVERLAP: &str = "ACTIVE_QUERY_RANGES_OVERLAP";
/// The refusal code of a vocabulary or relation check of a classification
/// an operator gives.
const INVALID_DAI_CLASSIFICATION: &str = "INVALID_DAI_CLASSIFICATION";
/// The refusal code of a fingerprint that is not in the customer's list of
/// unknown fingerprints.
const UNKNOWN_DAI_FINGERPRINT: &str = "UNKNOWN_DAI_FINGERPRINT";
/// The refusal code of an address that is not a shared-IP candidate.
const UNKNOWN_DAI_SHARED_IP_CANDIDATE: &str = "UNKNOWN_DAI_SHARED_IP_CANDIDATE";
/// The refusal code of two devices that are not a duplicate candidate.
const UNKNOWN_DAI_DUPLICATE_CANDIDATE: &str = "UNKNOWN_DAI_DUPLICATE_CANDIDATE";
/// The number of hexadecimal digits of a fingerprint hash.
const FINGERPRINT_HASH_LEN: usize = 64;

/// The version of the product this server is embedded in, as
/// [`ServerConfig::product_version`](crate::ServerConfig::product_version)
/// gives it.
pub(crate) struct ProductVersion(pub(crate) String);

/// The device identification queries.
#[derive(MergedObject, Default)]
pub(super) struct DaiQuery(
    pack::DaiPackQuery,
    active_query::DaiActiveQueryQuery,
    settings::DaiSettingsQuery,
    site::DaiSiteQuery,
    resolve::DaiResolveQuery,
    device::DaiDeviceQuery,
    device_host::DaiDeviceHostQuery,
    context::DaiContextQuery,
    change::DaiChangeQuery,
    conflict::DaiConflictQuery,
    name::DaiNameQuery,
    check::DaiCheckQuery,
    coverage::DaiCoverageQuery,
    DaiAccountQueries,
    netbios::DaiNetbiosQuery,
    collection::DaiCollectionQuery,
    host::DaiHostQuery,
    fingerprint::DaiFingerprintQuery,
    duplicate::DaiDuplicateQuery,
);

/// The queries of accounts, their privilege, their changes and their logons.
///
/// They are merged on their own because each member of [`DaiQuery`] nests the
/// type of the query root deeper, and with these as members a crate that uses
/// the schema would exceed the compiler's default recursion limit.
#[derive(MergedObject, Default)]
struct DaiAccountQueries(
    account::DaiAccountQuery,
    account_change::DaiAccountChangeQuery,
    privilege::DaiPrivilegeQuery,
    logon::DaiLogonQuery,
);

/// The device identification mutations.
#[derive(MergedObject, Default)]
pub(super) struct DaiMutation(
    pack::DaiPackMutation,
    active_query::DaiActiveQueryMutation,
    settings::DaiSettingsMutation,
    site::DaiSiteMutation,
    operator::DaiOperatorMutation,
    context::DaiContextMutation,
    conflict::DaiConflictMutation,
    check::DaiCheckMutation,
    account::DaiAccountMutation,
    netbios::DaiNetbiosMutation,
    collection::DaiCollectionMutation,
    host::DaiHostMutation,
    fingerprint::DaiFingerprintMutation,
    duplicate::DaiDuplicateMutation,
);

/// The kind of a DAI observation, or of what endpoints report.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum DaiObservationKind {
    DhcpLease,
    DhcpServer,
    Kerberos,
    Ntlm,
    Service,
    SoftwareString,
    DnsName,
    IpActivity,
    DhcpFingerprint,
    AccountString,
    MdnsAdvert,
    ArpPair,
    SynFingerprint,
    RadiusSession,
    NbnsLlmnrName,
    SsdpAdvert,
    #[graphql(name = "DHCPV6_LEASE")]
    Dhcpv6Lease,
    NeighborDiscovery,
    /// The records of a domain controller's log, such as the Kerberos tickets
    /// it issued.
    DcLog,
    /// The logons and logoffs a Windows endpoint recorded.
    WindowsLogon,
    /// The logons and logoffs a Linux endpoint recorded, and its uses of
    /// `sudo`.
    LinuxLogon,
    /// The tables of an endpoint's state, such as its operating system and
    /// its network interfaces.
    HostState,
    /// The status report of an endpoint, with its own addresses.
    EndpointReport,
}

impl From<ObservationKind> for DaiObservationKind {
    fn from(kind: ObservationKind) -> Self {
        match kind {
            ObservationKind::DhcpLease => Self::DhcpLease,
            ObservationKind::DhcpServer => Self::DhcpServer,
            ObservationKind::Kerberos => Self::Kerberos,
            ObservationKind::Ntlm => Self::Ntlm,
            ObservationKind::Service => Self::Service,
            ObservationKind::SoftwareString => Self::SoftwareString,
            ObservationKind::DnsName => Self::DnsName,
            ObservationKind::IpActivity => Self::IpActivity,
            ObservationKind::DhcpFingerprint => Self::DhcpFingerprint,
            ObservationKind::AccountString => Self::AccountString,
            ObservationKind::MdnsAdvert => Self::MdnsAdvert,
            ObservationKind::ArpPair => Self::ArpPair,
            ObservationKind::SynFingerprint => Self::SynFingerprint,
            ObservationKind::RadiusSession => Self::RadiusSession,
            ObservationKind::NbnsLlmnrName => Self::NbnsLlmnrName,
            ObservationKind::SsdpAdvert => Self::SsdpAdvert,
            ObservationKind::Dhcpv6Lease => Self::Dhcpv6Lease,
            ObservationKind::NeighborDiscovery => Self::NeighborDiscovery,
            ObservationKind::DcLog => Self::DcLog,
            ObservationKind::WindowsLogon => Self::WindowsLogon,
            ObservationKind::LinuxLogon => Self::LinuxLogon,
            ObservationKind::HostState => Self::HostState,
            ObservationKind::EndpointReport => Self::EndpointReport,
        }
    }
}

impl From<DaiObservationKind> for ObservationKind {
    fn from(kind: DaiObservationKind) -> Self {
        match kind {
            DaiObservationKind::DhcpLease => Self::DhcpLease,
            DaiObservationKind::DhcpServer => Self::DhcpServer,
            DaiObservationKind::Kerberos => Self::Kerberos,
            DaiObservationKind::Ntlm => Self::Ntlm,
            DaiObservationKind::Service => Self::Service,
            DaiObservationKind::SoftwareString => Self::SoftwareString,
            DaiObservationKind::DnsName => Self::DnsName,
            DaiObservationKind::IpActivity => Self::IpActivity,
            DaiObservationKind::DhcpFingerprint => Self::DhcpFingerprint,
            DaiObservationKind::AccountString => Self::AccountString,
            DaiObservationKind::MdnsAdvert => Self::MdnsAdvert,
            DaiObservationKind::ArpPair => Self::ArpPair,
            DaiObservationKind::SynFingerprint => Self::SynFingerprint,
            DaiObservationKind::RadiusSession => Self::RadiusSession,
            DaiObservationKind::NbnsLlmnrName => Self::NbnsLlmnrName,
            DaiObservationKind::SsdpAdvert => Self::SsdpAdvert,
            DaiObservationKind::Dhcpv6Lease => Self::Dhcpv6Lease,
            DaiObservationKind::NeighborDiscovery => Self::NeighborDiscovery,
            DaiObservationKind::DcLog => Self::DcLog,
            DaiObservationKind::WindowsLogon => Self::WindowsLogon,
            DaiObservationKind::LinuxLogon => Self::LinuxLogon,
            DaiObservationKind::HostState => Self::HostState,
            DaiObservationKind::EndpointReport => Self::EndpointReport,
        }
    }
}

/// The operator's verdict on a device.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiVerdict")]
enum DaiVerdict {
    /// Shown by observations or endpoints only.
    Observed,
    /// Confirmed by an operator.
    Confirmed,
    /// Ignored by an operator.
    Ignored,
}

/// Whether a device is seen.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiActivity")]
enum DaiActivity {
    /// Seen within the last 90 days, or not expired yet.
    Active,
    /// Not seen for 90 days; set by retention only.
    NotSeen,
    /// Hidden by an operator.
    Hidden,
}

/// Returns the customer id `customer_id` names after checking that the
/// caller may access it.
///
/// # Errors
///
/// Returns `Forbidden` for a caller scoped to other customers, and an error
/// for an id that is not a customer id.
fn accessible_customer(ctx: &Context<'_>, customer_id: &ID) -> Result<u32> {
    check_customer_membership(ctx, customer_id)?;
    parse_customer_id(customer_id)
}

/// The lock that orders every device identification write, one per schema.
///
/// Every DAI mutation holds it from before it reads the store until its last
/// store write returns, so no DAI write through this API lands between the
/// store calls of another. An import that fixes an IP at the default site of
/// a customer that has none stored writes in steps (see
/// `import_at_unstored_default`): without the lock, a write between them,
/// such as another import fixing the same IP, could refuse the row after its
/// first step was written. One lock for all customers keeps it simple; DAI
/// writes are operator actions, not a hot path.
///
/// Take it after the membership check and before
/// [`get_store`](super::get_store): the store guard is a
/// `std::sync::RwLockReadGuard`, which cannot be held across the lock's
/// `.await`.
#[derive(Default)]
pub(crate) struct DaiWritesLock {
    mutex: tokio::sync::Mutex<()>,
    /// How many operations hold or wait for the lock.
    #[cfg(test)]
    users: std::sync::atomic::AtomicUsize,
}

impl DaiWritesLock {
    /// Returns how many operations hold or wait for the lock.
    #[cfg(test)]
    pub(super) fn users(&self) -> usize {
        self.users.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Returns whether an operation holds the lock.
    #[cfg(test)]
    pub(super) fn is_held(&self) -> bool {
        self.mutex.try_lock().is_err()
    }

    /// Takes the lock outside a request, as a test holding it off a resolver
    /// does.
    #[cfg(test)]
    pub(super) async fn hold(&self) -> DaiWritesGuard<'_> {
        let user = LockUser::new(&self.users);
        let guard = self.mutex.lock().await;
        DaiWritesGuard {
            _guard: guard,
            _user: user,
        }
    }
}

/// The guard of a held [`DaiWritesLock`].
pub(crate) struct DaiWritesGuard<'a> {
    _guard: tokio::sync::MutexGuard<'a, ()>,
    #[cfg(test)]
    _user: LockUser<'a>,
}

/// Counts an operation among the users of a [`DaiWritesLock`] from before it
/// waits for the lock until it releases it or stops waiting.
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

/// Returns the customer id `customer_id` names, the held
/// [`DaiWritesLock`] and the store, after checking that the caller may
/// access the customer and that its data deletion is not unfinished, for a
/// write.
///
/// The membership is checked before the lock is taken and the store is read.
/// Hold the guard until the last store write returns.
///
/// # Errors
///
/// Returns `Forbidden` for a caller scoped to other customers,
/// `CUSTOMER_DELETION_IN_PROGRESS` while the customer's data deletion is
/// unfinished, an error for an id that is not a customer id, and an error if
/// the schema holds no [`DaiWritesLock`].
async fn writable_customer<'a>(
    ctx: &'a Context<'a>,
    customer_id: &ID,
) -> Result<(u32, DaiWritesGuard<'a>, RwLockReadGuard<'a, Store>)> {
    let (customer_id, guard) = lock_customer(ctx, customer_id).await?;
    let store = crate::graphql::get_store(ctx)?;
    customer_deletion_guard::check_customers(&store, [customer_id])?;
    Ok((customer_id, guard, store))
}

/// Takes the DAI writes lock, then the send gate, before reading the store.
async fn writable_customer_gated<'a>(
    ctx: &'a Context<'a>,
    customer_id: &ID,
) -> Result<(
    u32,
    DaiWritesGuard<'a>,
    tokio::sync::OwnedRwLockWriteGuard<()>,
    RwLockReadGuard<'a, Store>,
)> {
    let (customer_id, guard) = lock_customer(ctx, customer_id).await?;
    let send_guard = ctx
        .data::<crate::active_query::ActiveQuerySendGate>()?
        .write()
        .await;
    let store = crate::graphql::get_store(ctx)?;
    customer_deletion_guard::check_customers(&store, [customer_id])?;
    Ok((customer_id, guard, send_guard, store))
}

/// Checks membership and takes the DAI writes lock without a store guard.
async fn lock_customer<'a>(
    ctx: &'a Context<'a>,
    customer_id: &ID,
) -> Result<(u32, DaiWritesGuard<'a>)> {
    let customer_id = accessible_customer(ctx, customer_id)?;
    let lock = ctx.data::<Arc<DaiWritesLock>>()?;
    #[cfg(test)]
    let user = LockUser::new(&lock.users);
    let guard = DaiWritesGuard {
        _guard: lock.mutex.lock().await,
        #[cfg(test)]
        _user: user,
    };
    Ok((customer_id, guard))
}

/// The time of the request a test sets, in nanoseconds since the UNIX
/// epoch, in place of the clock.
#[cfg(test)]
#[derive(Clone, Copy)]
struct RequestTime(i64);

/// Returns the time of the request, in nanoseconds since the UNIX epoch.
///
/// # Errors
///
/// Returns an error if the clock is outside the range of an `i64` of
/// nanoseconds, years 1677 to 2262.
fn request_time(ctx: &Context<'_>) -> Result<i64> {
    #[cfg(test)]
    if let Some(RequestTime(now)) = ctx.data_opt::<RequestTime>() {
        return Ok(*now);
    }
    #[cfg(not(test))]
    let _ = ctx;
    nanos(jiff::Timestamp::now().into(), "the clock").map_err(Into::into)
}

/// Returns the `DateTime` of `nanos`, nanoseconds since the UNIX epoch.
fn timestamp(nanos: i64) -> Timestamp {
    jiff::Timestamp::from_nanosecond(i128::from(nanos))
        .expect("every i64 of nanoseconds, years 1677 to 2262, is within jiff's range")
        .into()
}

/// Returns the nanoseconds since the UNIX epoch of `time`.
///
/// # Errors
///
/// Returns an error naming `field` if `time` is outside the range of an
/// `i64` of nanoseconds, years 1677 to 2262.
fn nanos(time: Timestamp, field: &str) -> Result<i64, String> {
    i64::try_from(time.as_nanosecond())
        .map_err(|_| format!("{field} {time} is outside the years 1677 to 2262"))
}

/// Parses `text` as an IP address, naming `field` in the error.
fn parse_ip(text: &str, field: &str) -> Result<IpAddr, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{field} {text:?} is not an IP address"))
}

/// Parses `text` as a fingerprint hash, 64 lowercase hexadecimal digits,
/// naming `field` in the error.
///
/// The error does not repeat the text.
fn parse_fingerprint_hash(text: &str, field: &str) -> Result<String, String> {
    if text.len() == FINGERPRINT_HASH_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(text.to_string())
    } else {
        Err(format!(
            "{field} is not {FINGERPRINT_HASH_LEN} lowercase hexadecimal digits"
        ))
    }
}

/// Returns the UTC date, `YYYY-MM-DD`, of `days` days since the UNIX epoch.
///
/// # Errors
///
/// Returns an error if the date is outside jiff's range.
fn utc_date(days: i64) -> Result<String> {
    let date = days
        .checked_mul(86_400)
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .ok_or_else(|| format!("day {days} since the UNIX epoch is out of range"))?;
    Ok(date.strftime("%Y-%m-%d").to_string())
}

/// Parses `id` as a device id.
///
/// The device id type is review-database's, inferred from where the value
/// is used.
fn parse_device_id<T>(id: &str) -> Result<T>
where
    T: FromStr,
    T::Err: Display,
{
    id.trim()
        .parse()
        .map_err(|e| format!("{id:?} is not a device id: {e}").into())
}

/// Parses the argument `deviceId` as a device id.
///
/// The error does not repeat the text, which may be a device name.
fn parse_unechoed_device_id(id: &str) -> Result<uuid::Uuid> {
    id.trim()
        .parse()
        .map_err(|_| "deviceId is not a device id".into())
}

/// Parses `id` as a device id, naming `field` in the error.
fn parse_device_id_of<T>(id: &str, field: &str) -> Result<T>
where
    T: FromStr,
    T::Err: Display,
{
    id.trim()
        .parse()
        .map_err(|e| format!("{field} {id:?} is not a device id: {e}").into())
}

/// Maps a refusal of a DAI write or read to the error a resolver returns, and
/// every other error to the fixed text of [`store_failure`], which logs it.
fn dai_refusal(error: anyhow::Error) -> async_graphql::Error {
    let error = match error.downcast::<review_database::DaiActiveQueryError>() {
        Ok(refusal) => return active_query_refusal(refusal),
        Err(error) => error,
    };
    let error = match error.downcast::<review_database::DaiAccountError>() {
        Ok(review_database::DaiAccountError::StaleRevision { stored }) => {
            return stale_revision(stored);
        }
        Ok(refusal) => return refusal.to_string().into(),
        Err(error) => error,
    };
    let error = match error.downcast::<review_database::DaiCheckError>() {
        Ok(refusal) => return check::check_refusal(&refusal),
        Err(error) => error,
    };
    let error = match error.downcast::<DaiConfigError>() {
        Ok(refusal) => return config_refusal(&refusal),
        Err(error) => error,
    };
    let error = match error.downcast::<DaiDeviceError>() {
        Ok(DaiDeviceError::InvalidMachineAccount) => {
            return async_graphql::Error::new("invalid machine account form")
                .extend_with(|_, e| e.set("code", "INVALID_MACHINE_ACCOUNT"));
        }
        Ok(DaiDeviceError::MachineAccountHeld { device }) => {
            return async_graphql::Error::new("machine account is held by another device")
                .extend_with(|_, e| {
                    e.set("code", "MACHINE_ACCOUNT_HELD");
                    e.set("deviceId", device.to_string());
                });
        }
        Ok(DaiDeviceError::StaleDeviceVersion { stored }) => return stale_version(stored),
        Ok(
            refusal @ (DaiDeviceError::UnknownOsName
            | DaiDeviceError::UnknownOsVersion
            | DaiDeviceError::UnknownVendor
            | DaiDeviceError::OsFamilyMismatch { .. }
            | DaiDeviceError::OsVersionWithoutName
            | DaiDeviceError::OsVersionOfOtherName
            | DaiDeviceError::SharedIpOwnerRole
            | DaiDeviceError::RoleAddedAndRemoved { .. }),
        ) => {
            return coded(refusal.to_string(), INVALID_DAI_CLASSIFICATION);
        }
        Ok(refusal) => {
            return context::context_refusal(&refusal)
                .or_else(|| conflict::conflict_refusal(&refusal))
                .unwrap_or_else(|| refusal.to_string().into());
        }
        Err(error) => error,
    };
    let error = match error.downcast::<review_database::DaiFingerprintLabelError>() {
        Ok(refusal @ review_database::DaiFingerprintLabelError::UnknownFingerprint) => {
            return coded(refusal.to_string(), UNKNOWN_DAI_FINGERPRINT);
        }
        Ok(refusal @ review_database::DaiFingerprintLabelError::EmptyLabel) => {
            return coded(refusal.to_string(), INVALID_DAI_CLASSIFICATION);
        }
        Err(error) => error,
    };
    let error = match error.downcast::<review_database::DaiSharedIpCandidateError>() {
        Ok(refusal @ review_database::DaiSharedIpCandidateError::NotFound) => {
            return coded(refusal.to_string(), UNKNOWN_DAI_SHARED_IP_CANDIDATE);
        }
        Err(error) => error,
    };
    let error = match error.downcast::<review_database::DaiDuplicateCandidateError>() {
        Ok(
            refusal @ (review_database::DaiDuplicateCandidateError::NotFound
            | review_database::DaiDuplicateCandidateError::SameDevice),
        ) => {
            return coded(refusal.to_string(), UNKNOWN_DAI_DUPLICATE_CANDIDATE);
        }
        Err(error) => error,
    };
    let error = match error.downcast::<review_database::DaiDevicesByIdError>() {
        Ok(refusal) => return refusal.to_string().into(),
        Err(error) => error,
    };
    match error.downcast::<DaiResolveError>() {
        Ok(refusal) => refusal.to_string().into(),
        Err(error) => store_failure("cannot complete a DAI read or write", &error),
    }
}

/// Returns the error of a refused write of the settings, the sites or their
/// tables, or of the mark of a domain controller.
fn config_refusal(refusal: &DaiConfigError) -> async_graphql::Error {
    match refusal {
        DaiConfigError::InvalidSettings {
            field: "observation_kinds",
        } => "invalid observationKinds".into(),
        DaiConfigError::InvalidSettings {
            field: "host_kinds",
        } => "invalid hostObservationKinds".into(),
        DaiConfigError::StaleRevision { stored } => stale_revision(*stored),
        DaiConfigError::UnknownEndpoint { .. } => host::unknown_endpoint(),
        DaiConfigError::PoliciesLoseSensors { policies } => {
            site_change_breaks_policy(refusal.to_string(), policies)
        }
        refusal => refusal.to_string().into(),
    }
}

/// Returns the error of a refused write of active query settings.
fn active_query_refusal(refusal: review_database::DaiActiveQueryError) -> async_graphql::Error {
    match refusal {
        review_database::DaiActiveQueryError::StaleRevision { stored } => stale_revision(stored),
        review_database::DaiActiveQueryError::RangesOverlap { ranges } => coded(
            "active query ranges overlap".to_string(),
            ACTIVE_QUERY_RANGES_OVERLAP,
        )
        .extend_with(|_, extensions| {
            extensions.set(
                "ranges",
                ranges
                    .into_iter()
                    .map(|range| range.to_string())
                    .collect::<Vec<_>>(),
            );
        }),
        refusal => refusal.to_string().into(),
    }
}

/// Returns the error with `message` and the `extensions.code` `code`.
pub(super) fn coded(message: String, code: &'static str) -> async_graphql::Error {
    async_graphql::Error::new(message).extend_with(|_, extensions| {
        extensions.set("code", code);
    })
}

/// Returns the `SENSORS_SPAN_SITES` refusal of a time series generation
/// policy whose sensors fall in each of `sites`, a site token with the
/// policy's sensors in it.
///
/// The `sites` extension lists one `{ site, sensors }` per site, in token
/// order, its sensors sorted.
pub(super) fn sensors_span_sites(
    customer_id: u32,
    sites: &[(String, Vec<String>)],
) -> async_graphql::Error {
    let listed = sites
        .iter()
        .map(|(site, sensors)| format!("{site} ({})", sensors.join(", ")))
        .collect::<Vec<_>>()
        .join(", ");
    let message = format!(
        "the sensors of the policy are in more than one site of customer {customer_id}: {listed}"
    );
    let mut sites = sites.to_vec();
    sites.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    let sites: Vec<Value> = sites
        .into_iter()
        .map(|(site, mut sensors)| {
            sensors.sort_unstable();
            object([
                ("site", Value::from(site)),
                (
                    "sensors",
                    Value::List(sensors.into_iter().map(Value::from).collect()),
                ),
            ])
        })
        .collect();
    async_graphql::Error::new(message).extend_with(|_, extensions| {
        extensions.set("code", SENSORS_SPAN_SITES);
        extensions.set("sites", Value::List(sites));
    })
}

/// Returns the `SITE_CHANGE_BREAKS_POLICY` refusal of a site change that
/// would make each of `policies`, an id and a name, span two sites.
///
/// The `policies` extension lists one `{ id, name }` per policy, sorted by
/// id, the id as decimal text.
fn site_change_breaks_policy(message: String, policies: &[(u32, String)]) -> async_graphql::Error {
    let mut policies = policies.to_vec();
    policies.sort_unstable_by_key(|(id, _)| *id);
    let policies: Vec<Value> = policies
        .into_iter()
        .map(|(id, name)| {
            object([
                ("id", Value::from(id.to_string())),
                ("name", Value::from(name)),
            ])
        })
        .collect();
    async_graphql::Error::new(message).extend_with(|_, extensions| {
        extensions.set("code", SITE_CHANGE_BREAKS_POLICY);
        extensions.set("policies", Value::List(policies));
    })
}

/// Returns the object value of `fields`.
pub(super) fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (Name::new(name), value))
            .collect::<IndexMap<_, _>>(),
    )
}
