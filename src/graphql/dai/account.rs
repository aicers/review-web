//! Account lists, detail, logons and operator account edits.

use std::sync::{Arc, OnceLock};

use async_graphql::{
    Context, Enum, InputObject, Object, Result, SimpleObject, StringNumber,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use review_database::DaiLocalAccount;
use uuid::Uuid;

use super::device::{DaiTotalCount, PageRequest, cursor_text};
use super::name::{CurrentDevices, DaiDeviceRef};
use super::privilege::{DaiAccountPrivilege, DaiOperatorPrivilege};
use super::{accessible_customer, dai_refusal, request_time, timestamp, writable_customer};
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// Parses `id` as an account id. The error does not repeat the text, which may
/// be the name of an account.
pub(super) fn parse_account_id(id: &str) -> Result<Uuid> {
    id.trim().parse().map_err(|_| "invalid account id".into())
}

/// Returns the subject `text` of a logon, or `None` for the empty text the
/// store has for a logon without one.
pub(super) fn subject(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiAccountKind")]
pub(super) enum DaiAccountKind {
    User,
    Service,
    Machine,
}
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiAccountKindSource")]
enum DaiAccountKindSource {
    Name,
    Operator,
}
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum DaiAccountKindInput {
    User,
    Service,
}
impl From<DaiAccountKindInput> for review_database::DaiAccountKind {
    fn from(value: DaiAccountKindInput) -> Self {
        match value {
            DaiAccountKindInput::User => Self::User,
            DaiAccountKindInput::Service => Self::Service,
        }
    }
}
#[derive(InputObject)]
struct DaiAccountFilterInput {
    kinds: Option<Vec<DaiAccountKind>>,
    /// The effective privilege, as `DaiAccountPrivilege.effective`.
    privileged: Option<bool>,
    name_part: Option<String>,
}
impl From<DaiAccountFilterInput> for review_database::DaiAccountFilter {
    fn from(v: DaiAccountFilterInput) -> Self {
        Self {
            kinds: v.kinds.map(|k| k.into_iter().map(Into::into).collect()),
            privileged: v.privileged,
            name_part: v.name_part,
        }
    }
}
/// The customer account queries.
#[derive(Default)]
pub(super) struct DaiAccountQuery;
#[Object]
impl DaiAccountQuery {
    /// Returns accounts matching the filter, ordered by account id.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator)).or(RoleGuard::new(Role::SecurityManager)).or(RoleGuard::new(Role::SecurityMonitor))"
    )]
    #[allow(clippy::too_many_arguments)] // The customer, filter and connection arguments.
    async fn dai_accounts(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        filter: Option<DaiAccountFilterInput>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiAccount, DaiTotalCount, EmptyFields>> {
        let customer = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        query_with_constraints(after, before, first, last, |a, b, f, l| async move {
            let request = PageRequest::new(a, b, f, l);
            let from = request
                .from
                .as_deref()
                .map(|c| parse_account_id(cursor_text(c)?))
                .transpose()?;
            let store = crate::graphql::get_store(ctx)?;
            let page = store
                .dai_accounts(
                    customer,
                    &filter.map_or_default(Into::into),
                    &request.with_key(from),
                    now,
                )
                .map_err(dai_refusal)?;
            let local_devices = LocalDevices::new(customer, page.rows.iter().map(|row| row.local));
            Ok::<_, async_graphql::Error>(request.connection(
                page,
                |r| r.account.to_string().into_bytes(),
                |inner| DaiAccount::new(inner, &local_devices),
            ))
        })
        .await
    }
    /// Returns account detail, following old ids, or null for an unknown account.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator)).or(RoleGuard::new(Role::SecurityManager)).or(RoleGuard::new(Role::SecurityMonitor))"
    )]
    async fn dai_account(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        account_id: ID,
    ) -> Result<Option<DaiAccountDetail>> {
        let customer = accessible_customer(ctx, &customer_id)?;
        let id = parse_account_id(&account_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_account(customer, id, now)
            .map_err(dai_refusal)?
            .map(|inner| DaiAccountDetail {
                local_devices: LocalDevices::new(customer, [inner.row.local]),
                inner,
                customer,
                now,
            }))
    }
    /// Returns one lookup per input id, preserving order and duplicates.
    /// Follows aliases; malformed or unknown ids have a null account. At most 1,000 ids.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator)).or(RoleGuard::new(Role::SecurityManager)).or(RoleGuard::new(Role::SecurityMonitor))"
    )]
    async fn dai_accounts_by_id(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        account_ids: Vec<ID>,
    ) -> Result<Vec<DaiAccountLookup>> {
        let customer = accessible_customer(ctx, &customer_id)?;
        if account_ids.len() > review_database::DAI_ACCOUNTS_BY_ID_MAX_IDS {
            return Err(review_database::DaiAccountsByIdError::TooManyIds {
                count: account_ids.len(),
            }
            .to_string()
            .into());
        }
        let now = request_time(ctx)?;
        let asked: Vec<_> = account_ids
            .into_iter()
            .map(|id| {
                let parsed = parse_account_id(&id).ok();
                (id, parsed)
            })
            .collect();
        let valid: Vec<_> = asked.iter().filter_map(|(_, id)| *id).collect();
        let store = crate::graphql::get_store(ctx)?;
        let rows = store
            .dai_accounts_by_id(customer, &valid, now)
            .map_err(dai_refusal)?;
        let local_devices =
            LocalDevices::new(customer, rows.iter().map(|(_, row)| row.as_ref()?.local));
        let mut rows = rows.into_iter();
        asked
            .into_iter()
            .map(|(asked_id, id)| {
                let account = if id.is_some() {
                    rows.next()
                        .ok_or("review-database answered fewer ids than it was given")?
                        .1
                        .map(|inner| DaiAccount::new(inner, &local_devices))
                } else {
                    None
                };
                Ok(DaiAccountLookup { asked_id, account })
            })
            .collect()
    }
}
#[derive(SimpleObject)]
struct DaiAccountLookup {
    asked_id: ID,
    account: Option<DaiAccount>,
}
struct DaiAccount {
    inner: review_database::DaiAccountListRow,
    local_devices: Arc<LocalDevices>,
}
impl DaiAccount {
    fn new(inner: review_database::DaiAccountListRow, local_devices: &Arc<LocalDevices>) -> Self {
        Self {
            inner,
            local_devices: Arc::clone(local_devices),
        }
    }
}

/// The devices of the local accounts one resolver returns, read together when
/// `localDevice` is first resolved, so that a request that does not select the
/// field does not read them.
pub(super) struct LocalDevices {
    customer: u32,
    ids: Vec<Uuid>,
    read: OnceLock<CurrentDevices>,
}

impl LocalDevices {
    /// Returns those of the accounts of `customer` with the endpoints
    /// `locals`, `None` for one that is not local, not read yet.
    pub(super) fn new(
        customer: u32,
        locals: impl IntoIterator<Item = Option<DaiLocalAccount>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            customer,
            ids: locals
                .into_iter()
                .filter_map(|local| local?.device)
                .collect(),
            read: OnceLock::new(),
        })
    }

    /// Returns the device of the endpoint `local` of an account, one of those
    /// this was made for.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(super) fn of(
        &self,
        ctx: &Context<'_>,
        local: Option<DaiLocalAccount>,
    ) -> Result<Option<DaiDeviceRef>> {
        let Some(device) = local.and_then(|local| local.device) else {
            return Ok(None);
        };
        if let Some(devices) = self.read.get() {
            return Ok(Some(devices.reference(device)));
        }
        #[cfg(test)]
        if let Some(reads) = ctx.data_opt::<LocalDeviceReads>() {
            reads.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let devices = CurrentDevices::read(&store, self.customer, self.ids.iter().copied(), now)?;
        Ok(Some(self.read.get_or_init(|| devices).reference(device)))
    }
}

/// Counts how often a request reads the devices of local accounts.
#[cfg(test)]
#[derive(Clone, Default)]
pub(super) struct LocalDeviceReads(pub(super) Arc<std::sync::atomic::AtomicUsize>);

struct DaiAccountDetail {
    local_devices: Arc<LocalDevices>,
    inner: review_database::DaiAccountDetail,
    customer: u32,
    now: i64,
}
#[Object]
impl DaiAccount {
    async fn account_id(&self) -> ID {
        ID(self.inner.account.to_string())
    }
    async fn alias_ids(&self) -> Vec<ID> {
        self.inner
            .alias_ids
            .iter()
            .map(|v| ID(v.to_string()))
            .collect()
    }
    /// The canonical name, or the plain name of an account that exists only on
    /// one host. Each host can have an account of that name, so a client should
    /// show `localDevice` with it.
    async fn name(&self) -> &str {
        &self.inner.name
    }
    /// The id of the endpoint of the host the account exists on; null for an
    /// account that is not local to one host.
    async fn local_endpoint_id(&self) -> Option<ID> {
        self.inner.local.map(|local| ID(local.endpoint.to_string()))
    }
    /// The current device of the endpoint `localEndpointId`; null if it has
    /// none, or for an account that is not local to one host.
    async fn local_device(&self, ctx: &Context<'_>) -> Result<Option<DaiDeviceRef>> {
        self.local_devices.of(ctx, self.inner.local)
    }
    async fn kind(&self) -> DaiAccountKind {
        self.inner.kind.into()
    }
    async fn kind_source(&self) -> DaiAccountKindSource {
        self.inner.kind_source.into()
    }
    /// The same as `privilege.effective`.
    async fn privileged(&self) -> bool {
        self.inner.privileged
    }
    /// Whether the account is privileged, and why. An administrator of a single
    /// host is not privileged by that.
    async fn privilege(&self) -> DaiAccountPrivilege {
        (&self.inner).into()
    }
    async fn machine_device_id(&self) -> Option<ID> {
        self.inner.machine_device.map(|v| ID(v.to_string()))
    }
    async fn first_seen(&self) -> Timestamp {
        timestamp(self.inner.first_seen)
    }
    async fn last_seen(&self) -> Timestamp {
        timestamp(self.inner.last_seen)
    }
    async fn revision(&self) -> StringNumber<u64> {
        StringNumber(self.inner.revision)
    }
}
#[Object]
impl DaiAccountDetail {
    async fn account_id(&self) -> ID {
        ID(self.inner.row.account.to_string())
    }
    async fn alias_ids(&self) -> Vec<ID> {
        self.inner
            .row
            .alias_ids
            .iter()
            .map(|v| ID(v.to_string()))
            .collect()
    }
    /// The canonical name, or the plain name of an account that exists only on
    /// one host. Each host can have an account of that name, so a client should
    /// show `localDevice` with it.
    async fn name(&self) -> &str {
        &self.inner.row.name
    }
    /// The id of the endpoint of the host the account exists on; null for an
    /// account that is not local to one host.
    async fn local_endpoint_id(&self) -> Option<ID> {
        self.inner
            .row
            .local
            .map(|local| ID(local.endpoint.to_string()))
    }
    /// The current device of the endpoint `localEndpointId`; null if it has
    /// none, or for an account that is not local to one host.
    async fn local_device(&self, ctx: &Context<'_>) -> Result<Option<DaiDeviceRef>> {
        self.local_devices.of(ctx, self.inner.row.local)
    }
    async fn kind(&self) -> DaiAccountKind {
        self.inner.row.kind.into()
    }
    async fn kind_source(&self) -> DaiAccountKindSource {
        self.inner.row.kind_source.into()
    }
    /// The same as `privilege.effective`.
    async fn privileged(&self) -> bool {
        self.inner.row.privileged
    }
    /// Whether the account is privileged, and why. An administrator of a single
    /// host is not privileged by that.
    async fn privilege(&self) -> DaiAccountPrivilege {
        (&self.inner.row).into()
    }
    async fn machine_device_id(&self) -> Option<ID> {
        self.inner.row.machine_device.map(|v| ID(v.to_string()))
    }
    async fn first_seen(&self) -> Timestamp {
        timestamp(self.inner.row.first_seen)
    }
    async fn last_seen(&self) -> Timestamp {
        timestamp(self.inner.row.last_seen)
    }
    async fn revision(&self) -> StringNumber<u64> {
        StringNumber(self.inner.row.revision)
    }
    async fn requested_id(&self) -> ID {
        ID(self.inner.requested.to_string())
    }
    async fn alias_followed(&self) -> bool {
        self.inner.alias_followed
    }
    async fn forms(&self) -> &[String] {
        &self.inner.forms
    }
    async fn bindings(&self) -> Vec<DaiAccountBinding<'_>> {
        self.inner.bindings.iter().map(DaiAccountBinding).collect()
    }
    async fn device_sessions(&self) -> Vec<DaiDeviceAccountSession<'_>> {
        self.inner
            .device_sessions
            .iter()
            .map(DaiDeviceAccountSession)
            .collect()
    }
    /// Returns logons in the 30 UTC days ending on the request date, newest first.
    async fn logons(
        &self,
        ctx: &Context<'_>,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiLogon, DaiTotalCount, EmptyFields>> {
        query_with_constraints(after, None, first, None, |a, b, f, l| async move {
            let request = PageRequest::new(a, b, f, l);
            let from = request
                .from
                .as_deref()
                .map(|c| -> Result<_> {
                    let (date, source, target, protocol): (i32, String, String, u8) =
                        serde_json::from_slice(c).map_err(|_| "invalid cursor")?;
                    Ok(review_database::DaiLogonKey {
                        date,
                        source,
                        target,
                        protocol,
                    })
                })
                .transpose()?;
            let store = crate::graphql::get_store(ctx)?;
            let page = store
                .dai_account_logons(
                    self.customer,
                    self.inner.account,
                    &request.with_key(from),
                    self.now,
                )
                .map_err(dai_refusal)?
                .ok_or("account no longer exists")?;
            Ok::<_, async_graphql::Error>(request.connection(
                page,
                |r| {
                    serde_json::to_vec(&(r.key.date, &r.key.source, &r.key.target, r.key.protocol))
                        .expect("a tuple of primitive logon key fields serializes")
                },
                DaiLogon,
            ))
        })
        .await
    }
}
struct DaiAccountBinding<'a>(&'a review_database::DaiAccountBinding);
#[Object]
impl DaiAccountBinding<'_> {
    async fn site(&self) -> &str {
        &self.0.site
    }
    async fn ip(&self) -> String {
        self.0.ip.to_string()
    }
    async fn start(&self) -> Timestamp {
        timestamp(self.0.start)
    }
    async fn end(&self) -> Option<Timestamp> {
        self.0.end.map(timestamp)
    }
    async fn end_estimated(&self) -> bool {
        self.0.end_estimated
    }
}
struct DaiDeviceAccountSession<'a>(&'a review_database::DaiAccountDeviceSession);
#[Object]
impl DaiDeviceAccountSession<'_> {
    async fn device_id(&self) -> ID {
        ID(self.0.device.to_string())
    }
    async fn nas_id(&self) -> &str {
        &self.0.nas_id
    }
    async fn nas_port(&self) -> StringNumber<u32> {
        StringNumber(self.0.nas_port)
    }
    async fn nas_port_id(&self) -> &str {
        &self.0.nas_port_id
    }
    async fn start(&self) -> Timestamp {
        timestamp(self.0.start)
    }
    async fn end(&self) -> Option<Timestamp> {
        self.0.end.map(timestamp)
    }
    async fn end_estimated(&self) -> bool {
        self.0.end_estimated
    }
}
/// What a logon was counted by. The values up to `FTP` are what sensors saw on
/// the network, those from `WINDOWS_CONSOLE` on what hosts recorded themselves.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum DaiLogonProtocol {
    Kerberos,
    Ntlm,
    Rdp,
    Ldap,
    Http,
    Ftp,
    /// A logon at a Windows host.
    WindowsConsole,
    /// A remote desktop logon to a Windows host.
    WindowsRemote,
    /// A network logon to a Windows host, such as to a file share.
    WindowsNetwork,
    /// An SSH logon to a Linux host.
    Ssh,
    /// A logon at a Linux host.
    LinuxConsole,
    /// A use of `sudo` on a Linux host.
    Sudo,
    /// A Kerberos ticket in the log of a domain controller. Sensors can count
    /// the same authentication under `KERBEROS`, so the two must not be added
    /// up.
    KerberosDc,
}
struct DaiLogon(review_database::DaiLogon);
#[Object]
impl DaiLogon {
    async fn date(&self) -> Result<String> {
        super::collection::date_text(self.0.key.date)
    }
    /// The subject the account logged on from; null for a logon without a
    /// source.
    async fn source_subject(&self) -> Option<&str> {
        subject(&self.0.key.source)
    }
    async fn target_subject(&self) -> Option<&str> {
        subject(&self.0.key.target)
    }
    async fn protocol(&self) -> Result<DaiLogonProtocol> {
        match self.0.key.protocol {
            0 => Ok(DaiLogonProtocol::Kerberos),
            1 => Ok(DaiLogonProtocol::Ntlm),
            2 => Ok(DaiLogonProtocol::Rdp),
            3 => Ok(DaiLogonProtocol::Ldap),
            4 => Ok(DaiLogonProtocol::Http),
            5 => Ok(DaiLogonProtocol::Ftp),
            6 => Ok(DaiLogonProtocol::WindowsConsole),
            7 => Ok(DaiLogonProtocol::WindowsRemote),
            8 => Ok(DaiLogonProtocol::WindowsNetwork),
            9 => Ok(DaiLogonProtocol::Ssh),
            10 => Ok(DaiLogonProtocol::LinuxConsole),
            11 => Ok(DaiLogonProtocol::Sudo),
            12 => Ok(DaiLogonProtocol::KerberosDc),
            n => Err(format!("unknown logon protocol {n}").into()),
        }
    }
    async fn success(&self) -> StringNumber<u64> {
        StringNumber(self.0.success)
    }
    async fn failure(&self) -> StringNumber<u64> {
        StringNumber(self.0.failure)
    }
    async fn unknown(&self) -> StringNumber<u64> {
        StringNumber(self.0.unknown)
    }
    async fn first_seen(&self) -> Timestamp {
        timestamp(self.0.first_seen)
    }
    async fn last_seen(&self) -> Timestamp {
        timestamp(self.0.last_seen)
    }
}
/// The account edits and device machine account marks.
#[derive(Default)]
pub(super) struct DaiAccountMutation;
#[Object]
impl DaiAccountMutation {
    /// Edits kind or privilege given the stored revision and returns the stored row.
    /// Requires at least one edit; a null or absent one keeps what is stored.
    /// Machine account kinds cannot be edited. A change of the privileged groups of
    /// the account raises the revision too.
    /// Refused while customer data deletion is in progress.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn update_dai_account(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        account_id: ID,
        revision: StringNumber<u64>,
        kind: Option<DaiAccountKindInput>,
        #[graphql(
            desc = "The operator's decision on the privilege. `UNSET` removes it, so that the groups of the account decide again."
        )]
        privilege: Option<DaiOperatorPrivilege>,
    ) -> Result<DaiAccount> {
        let (customer, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let id = parse_account_id(&account_id)?;
        if kind.is_none() && privilege.is_none() {
            return Err("at least one of kind and privilege is required".into());
        }
        let row = store
            .update_dai_account(
                customer,
                id,
                revision.0,
                kind.map(Into::into),
                privilege.map(Into::into),
            )
            .map_err(dai_refusal)?;
        let local_devices = LocalDevices::new(customer, [row.local]);
        Ok(DaiAccount::new(row, &local_devices))
    }
    /// Sets the device's only machine account, trimmed and ASCII-uppercased.
    /// The store requires NAME$@REALM, with a single name component of at least
    /// two characters and a nonempty realm. Always deletes the identifier conflicts
    /// over the account set and over the machine accounts the device held.
    /// Refused during customer data deletion.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn set_dai_device_machine_account(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        version: StringNumber<u64>,
        account: String,
    ) -> Result<bool> {
        let (customer, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let id = super::parse_device_id(&device_id)?;
        store
            .set_dai_device_machine_account(customer, id, version.0, &account)
            .map_err(dai_refusal)?;
        Ok(true)
    }
    /// Removes every machine account mark on the device, and always deletes the
    /// identifier conflicts over the accounts removed.
    /// Refused during customer data deletion.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn remove_dai_device_machine_account(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        version: StringNumber<u64>,
    ) -> Result<bool> {
        let (customer, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let id = super::parse_device_id(&device_id)?;
        store
            .remove_dai_device_machine_account(customer, id, version.0)
            .map_err(dai_refusal)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use async_graphql::{EmptyMutation, EmptySubscription, Schema};

    use super::*;

    struct Query(u8);
    #[Object]
    impl Query {
        async fn logon(&self) -> DaiLogon {
            DaiLogon(review_database::DaiLogon {
                key: review_database::DaiLogonKey {
                    date: 0,
                    source: "source-id".to_string(),
                    target: String::new(),
                    protocol: self.0,
                },
                success: u64::MAX,
                failure: 2,
                unknown: 3,
                first_seen: 0,
                last_seen: 1,
            })
        }
    }

    #[tokio::test]
    async fn protocol_numbers_empty_target_and_counts() {
        for (number, name) in [
            "KERBEROS",
            "NTLM",
            "RDP",
            "LDAP",
            "HTTP",
            "FTP",
            "WINDOWS_CONSOLE",
            "WINDOWS_REMOTE",
            "WINDOWS_NETWORK",
            "SSH",
            "LINUX_CONSOLE",
            "SUDO",
            "KERBEROS_DC",
        ]
        .iter()
        .enumerate()
        {
            let schema = Schema::build(
                Query(u8::try_from(number).unwrap()),
                EmptyMutation,
                EmptySubscription,
            )
            .finish();
            let response = schema.execute("{ logon { date sourceSubject targetSubject protocol success failure unknown firstSeen lastSeen } }").await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let value = response.data.into_json().unwrap();
            assert_eq!(value["logon"]["protocol"], *name);
            assert_eq!(value["logon"]["date"], "1970-01-01");
            assert_eq!(value["logon"]["targetSubject"], serde_json::Value::Null);
            assert_eq!(value["logon"]["success"], u64::MAX.to_string());
            assert_eq!(value["logon"]["failure"], "2");
            assert_eq!(value["logon"]["unknown"], "3");
        }
        for number in [13, 255] {
            let schema = Schema::build(Query(number), EmptyMutation, EmptySubscription).finish();
            let response = schema.execute("{ logon { protocol } }").await;
            assert_eq!(response.errors.len(), 1);
            assert_eq!(
                response.errors[0].message,
                format!("unknown logon protocol {number}")
            );
            assert_eq!(response.errors[0].extensions, None);
            let text = serde_json::to_string(&response.errors).unwrap();
            assert!(!text.contains("source-id"));
        }
    }
}
