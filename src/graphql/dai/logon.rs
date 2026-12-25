//! Who was logged on to the hosts of a customer: the logon sessions of a
//! device or an account, and the network logons to a device.
//!
//! No error and no log line here holds the name of an account or a host, or an
//! address.

use async_graphql::{
    Context, Enum, Object, Result, SimpleObject, StringNumber,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use review_database::{
    self as db, DaiDeviceLogonKey, DaiLogonKey, DaiLogonSessionKey, DaiPage, DaiTimeRange,
};
use review_protocol::types::DaiHostLogonWay;
use uuid::Uuid;

use super::account::{parse_account_id, subject};
use super::collection::date_text;
use super::device::{DaiTotalCount, PageRequest, empty_page};
use super::host::{DaiHostGap, latest_gaps};
use super::name::{CurrentAccounts, CurrentDevices, DaiAccountRef, DaiDeviceRef};
use super::{accessible_customer, dai_refusal, nanos, request_time, timestamp};
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// What the logon sessions asked for are of.
#[derive(Clone, Copy)]
enum SessionsOf {
    Device(Uuid),
    Account(Uuid),
}

impl SessionsOf {
    /// Returns what the one of the two ids that is given names.
    fn parse(device_id: Option<&ID>, account_id: Option<&ID>) -> Result<Self> {
        match (device_id, account_id) {
            (Some(id), None) => parse_device(id).map(Self::Device),
            (None, Some(id)) => parse_account_id(id).map(Self::Account),
            _ => Err("exactly one of deviceId and accountId is required".into()),
        }
    }
}

/// Parses `id` as a device id. The error does not repeat the text, which may
/// be the name of a host.
fn parse_device(id: &str) -> Result<Uuid> {
    id.trim()
        .parse()
        .map_err(|_| "deviceId is not a device id".into())
}

/// Returns the cursor of the session at `key`, which stays valid when its
/// account or its device is merged into another.
fn session_cursor(key: &DaiLogonSessionKey) -> Vec<u8> {
    serde_json::to_vec(&(key.start, key.endpoint.to_string(), key.session))
        .expect("a tuple of numbers and a text serializes")
}

/// Returns the position a session cursor holds.
fn session_key(cursor: &[u8]) -> Result<DaiLogonSessionKey> {
    let (start, endpoint, session): (i64, String, [u8; 16]) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    let endpoint = endpoint.parse().map_err(|_| "invalid cursor")?;
    Ok(DaiLogonSessionKey {
        start,
        endpoint,
        session,
    })
}

/// Returns the cursor of the network logons at `key`.
fn network_logon_cursor(key: &DaiDeviceLogonKey) -> Vec<u8> {
    let logon = &key.logon;
    serde_json::to_vec(&(
        logon.date,
        &logon.source,
        &logon.target,
        logon.protocol,
        key.account.to_string(),
    ))
    .expect("a tuple of numbers and texts serializes")
}

/// Returns the position a cursor of network logons holds.
fn network_logon_key(cursor: &[u8]) -> Result<DaiDeviceLogonKey> {
    let (date, source, target, protocol, account): (i32, String, String, u8, String) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    let account = account.parse().map_err(|_| "invalid cursor")?;
    Ok(DaiDeviceLogonKey {
        logon: DaiLogonKey {
            date,
            source,
            target,
            protocol,
        },
        account,
    })
}

#[derive(Default)]
pub(super) struct DaiLogonQuery;

#[Object]
impl DaiLogonQuery {
    /// The logon sessions on the hosts of a device or of an account, newest
    /// start first: those that started at or before `to` and are open or ended
    /// at or after `from`.
    ///
    /// Exactly one of `deviceId` and `accountId` is given, else the query is
    /// refused, and so it is if `from` is later than `to`. The sessions of a
    /// device are those of the endpoints it has now. An old id is followed to
    /// the current device or account, and an id that names none of the customer
    /// gives a connection without sessions; a malformed one is refused. A
    /// cursor stays valid when the account is merged into another between two
    /// pages.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    #[allow(clippy::too_many_arguments)] // The customer, the subject, the range and the connection arguments.
    async fn dai_logon_sessions(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(desc = "The device, by its current or an old id. Excludes `accountId`.")]
        device_id: Option<ID>,
        #[graphql(desc = "The account, by its current or an old id. Excludes `deviceId`.")]
        account_id: Option<ID>,
        #[graphql(desc = "The start of the range, itself included.")] from: Timestamp,
        #[graphql(desc = "The end of the range, itself included.")] to: Timestamp,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<
        Connection<OpaqueCursor<Vec<u8>>, DaiLogonSession, DaiLogonSessionFields, EmptyFields>,
    > {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let of = SessionsOf::parse(device_id.as_ref(), account_id.as_ref())?;
        let range = DaiTimeRange {
            from: nanos(from, "from")?,
            to: nanos(to, "to")?,
        };
        if range.from > range.to {
            return Err("from is later than to".into());
        }
        let now = request_time(ctx)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(session_key).transpose()?;
                let asked = request.with_key(from);
                let store = crate::graphql::get_store(ctx)?;
                let page = match of {
                    SessionsOf::Device(id) => {
                        store.dai_device_sessions(customer_id, id, range, &asked, now)
                    }
                    SessionsOf::Account(id) => {
                        store.dai_account_sessions(customer_id, id, range, &asked, now)
                    }
                };
                let page: DaiPage<db::DaiLogonSession> =
                    page.map_err(dai_refusal)?.unwrap_or_else(empty_page);
                let devices = page.rows.iter().filter_map(|session| session.device);
                let devices = CurrentDevices::read(&store, customer_id, devices, now)?;
                let accounts = page.rows.iter().map(|session| session.account);
                let accounts = CurrentAccounts::read(&store, customer_id, accounts)?;
                let gaps = store
                    .dai_host_gaps(customer_id, range)
                    .map_err(dai_refusal)?;
                Ok::<_, async_graphql::Error>(request.connection_with(
                    page,
                    |total| DaiLogonSessionFields {
                        total,
                        gap_count: StringNumber(gaps.len()),
                        gaps: latest_gaps(gaps),
                    },
                    |session| session_cursor(&session.key),
                    |inner| DaiLogonSession {
                        device: inner.device.map(|device| devices.reference(device)),
                        account: accounts.reference(inner.account),
                        inner,
                    },
                ))
            },
        )
        .await
    }

    /// The daily counts of the network logons to a device, such as to its file
    /// shares, in the 30 UTC days ending on the request date, newest date
    /// first. They are the `WINDOWS_NETWORK` counts of `DaiAccountDetail.logons`
    /// whose target is the device or one merged into it.
    ///
    /// They stay with the device they were counted on when an endpoint leaves
    /// it. An old id is followed to the current device, and an id that names no
    /// device of the customer gives an empty connection; a malformed one is
    /// refused.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_device_network_logons(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(desc = "The device, by its current or an old id.")] device_id: ID,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiDeviceNetworkLogon, DaiTotalCount, EmptyFields>>
    {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let device = parse_device(&device_id)?;
        let now = request_time(ctx)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(network_logon_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let page = store
                    .dai_device_network_logons(customer_id, device, &request.with_key(from), now)
                    .map_err(dai_refusal)?
                    .unwrap_or_else(empty_page);
                let accounts = page.rows.iter().map(|logon| logon.account);
                let accounts = CurrentAccounts::read(&store, customer_id, accounts)?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |row| {
                        network_logon_cursor(&DaiDeviceLogonKey {
                            logon: row.logon.key.clone(),
                            account: row.account,
                        })
                    },
                    |row| DaiDeviceNetworkLogon {
                        account: accounts.reference(row.account),
                        inner: row.logon,
                    },
                ))
            },
        )
        .await
    }
}

/// The additional fields of the connection of logon sessions.
#[derive(SimpleObject)]
struct DaiLogonSessionFields {
    #[graphql(flatten)]
    total: DaiTotalCount,
    /// The times in which host records may be missing, for all endpoints of the
    /// customer together: those that overlap the range asked for, also if they
    /// start before it, latest start first, at most 100, the same on every
    /// page.
    ///
    /// A time in which the collection was switched off, or before it was first
    /// on, is no gap.
    gaps: Vec<DaiHostGap>,
    /// The number of all gaps that overlap the range, also those `gaps` leaves
    /// out.
    gap_count: StringNumber<usize>,
}

/// The operating system of a host.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_protocol::types::DaiHostOsFamily")]
enum DaiLogonSystem {
    Windows,
    Linux,
}

/// How an account logged on to a host.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum DaiLogonWay {
    /// At the host itself.
    Console,
    /// Through a remote desktop.
    Remote,
    Ssh,
}

/// A way of logging on that makes no session, where only one that does can be.
#[derive(Debug, thiserror::Error)]
#[error("a logon over the network has no session")]
struct NoSessionWay;

impl TryFrom<DaiHostLogonWay> for DaiLogonWay {
    type Error = NoSessionWay;

    fn try_from(way: DaiHostLogonWay) -> Result<Self, NoSessionWay> {
        match way {
            DaiHostLogonWay::Console => Ok(Self::Console),
            DaiHostLogonWay::Remote => Ok(Self::Remote),
            DaiHostLogonWay::Ssh => Ok(Self::Ssh),
            DaiHostLogonWay::Network => Err(NoSessionWay),
        }
    }
}

/// What a logon session ended by. The end is an estimate for every reason but
/// `LOGOFF`.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiLogonEndReason")]
enum DaiLogonEndReason {
    /// The host recorded the logoff.
    Logoff,
    /// The host started again. The end is an estimate.
    Reboot,
    /// The host used the number of the session for a new one. The end is an
    /// estimate.
    Reused,
    /// 30 days passed since the start. The end is an estimate.
    Expired,
}

/// A row of the logon sessions, with its device and its account as they are now.
struct DaiLogonSession {
    inner: db::DaiLogonSession,
    device: Option<DaiDeviceRef>,
    account: DaiAccountRef,
}

/// The session of an account that logged on to a host, at the host itself or
/// from another one.
#[Object]
impl DaiLogonSession {
    /// The endpoint of the host.
    async fn endpoint_id(&self) -> ID {
        ID(self.inner.key.endpoint.to_string())
    }

    /// The current device of the endpoint; null if it has none.
    async fn device(&self) -> Option<&DaiDeviceRef> {
        self.device.as_ref()
    }

    async fn account(&self) -> &DaiAccountRef {
        &self.account
    }

    async fn system(&self) -> DaiLogonSystem {
        self.inner.system.into()
    }

    async fn way(&self) -> Result<DaiLogonWay> {
        Ok(self.inner.way.try_into()?)
    }

    /// The address the account logged on from; null if the host recorded none.
    async fn remote_ip(&self) -> Option<String> {
        self.inner.remote_ip.map(|ip| ip.to_string())
    }

    /// The subject of `remoteIp` when the session was recorded; null exactly
    /// when `remoteIp` is. If its device was merged into another one since, this
    /// names the current device, while `DaiLogon.sourceSubject` keeps the
    /// recorded one.
    async fn remote_subject(&self) -> Option<&str> {
        self.inner.remote_subject.as_deref()
    }

    async fn start(&self) -> Timestamp {
        timestamp(self.inner.key.start)
    }

    /// When the session ended; null while it is open. It is an estimate unless
    /// `endReason` is `LOGOFF`.
    async fn end(&self) -> Option<Timestamp> {
        self.inner.end.map(timestamp)
    }

    /// What the session ended by; null while it is open. Every reason but
    /// `LOGOFF` makes the end an estimate: the host started again, its session
    /// number was used for a new session, or 30 days passed.
    async fn end_reason(&self) -> Option<DaiLogonEndReason> {
        self.inner.end_reason.map(Into::into)
    }

    /// Whether the account is an administrator of the host by the tables the
    /// host sent last, not by those of the time of the session. Null means that
    /// it is unknown.
    async fn administrator(&self) -> Option<bool> {
        self.inner.is_administrator
    }
}

/// A row of the network logons, with its account as it is now.
struct DaiDeviceNetworkLogon {
    account: DaiAccountRef,
    inner: db::DaiLogon,
}

/// The network logons of an account to a device from one source on a UTC date.
#[Object]
impl DaiDeviceNetworkLogon {
    /// The UTC date, as `YYYY-MM-DD`.
    async fn date(&self) -> Result<String> {
        date_text(self.inner.key.date)
    }

    async fn account(&self) -> &DaiAccountRef {
        &self.account
    }

    /// The subject the account logged on from, as in `DaiLogon.sourceSubject`;
    /// null if the host recorded no source.
    async fn source_subject(&self) -> Option<&str> {
        subject(&self.inner.key.source)
    }

    /// The number of successful logons.
    async fn success(&self) -> StringNumber<u64> {
        StringNumber(self.inner.success)
    }

    /// The time of the first of the logons.
    async fn first_seen(&self) -> Timestamp {
        timestamp(self.inner.first_seen)
    }

    /// The time of the last of the logons.
    async fn last_seen(&self) -> Timestamp {
        timestamp(self.inner.last_seen)
    }
}
