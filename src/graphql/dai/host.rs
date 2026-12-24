//! What endpoints send to device identification: the kinds of it, the state
//! of its collection, and the domain controllers.
//!
//! The embedding application hands out the extractor role, receives the
//! evidence and applies it; nothing here does.
//!
//! No error and no log line here holds an address, a domain name or a SID.

use async_graphql::{Context, Enum, Object, Result, SimpleObject, StringNumber, types::ID};
use review_database::{self as db, DaiTimeRange};
use uuid::Uuid;

use super::collection::{DaiDateCount, daily, date_text};
use super::{
    ObservationKind, accessible_customer, coded, dai_refusal, request_time, timestamp,
    writable_customer,
};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

/// The refusal code of an id that names no endpoint of the customer.
const UNKNOWN_DAI_ENDPOINT: &str = "UNKNOWN_DAI_ENDPOINT";
/// How long before the request a gap may have ended to be listed, in
/// nanoseconds: 30 days.
const GAP_PERIOD: i64 = 30 * 86_400 * 1_000_000_000;
/// The most gaps listed.
const MAX_GAPS: usize = 100;

/// A kind of the evidence endpoints send.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiHostObservationKind {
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
}

/// A kind that is none of the evidence endpoints send, where only such a kind
/// can be.
#[derive(Debug, thiserror::Error)]
#[error("{0:?} is not a kind of host evidence")]
pub(super) struct NotHostKind(ObservationKind);

impl TryFrom<ObservationKind> for DaiHostObservationKind {
    type Error = NotHostKind;

    fn try_from(kind: ObservationKind) -> Result<Self, Self::Error> {
        match kind {
            ObservationKind::DcLog => Ok(Self::DcLog),
            ObservationKind::WindowsLogon => Ok(Self::WindowsLogon),
            ObservationKind::LinuxLogon => Ok(Self::LinuxLogon),
            ObservationKind::HostState => Ok(Self::HostState),
            kind => Err(NotHostKind(kind)),
        }
    }
}

impl From<DaiHostObservationKind> for ObservationKind {
    fn from(kind: DaiHostObservationKind) -> Self {
        match kind {
            DaiHostObservationKind::DcLog => Self::DcLog,
            DaiHostObservationKind::WindowsLogon => Self::WindowsLogon,
            DaiHostObservationKind::LinuxLogon => Self::LinuxLogon,
            DaiHostObservationKind::HostState => Self::HostState,
        }
    }
}

#[derive(Default)]
pub(super) struct DaiHostQuery;

#[Object]
impl DaiHostQuery {
    /// The state of the collection of the customer's evidence from endpoints,
    /// and its domain controllers, as of the request.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_host_collection(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<DaiHostCollection> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let status = store
            .dai_host_collection_status(customer_id, now)
            .map_err(dai_refusal)?;
        let range = DaiTimeRange {
            from: now.saturating_sub(GAP_PERIOD),
            to: now,
        };
        let gaps = store
            .dai_host_gaps(customer_id, range)
            .map_err(dai_refusal)?;
        DaiHostCollection::new(status, gaps)
    }
}

#[derive(Default)]
pub(super) struct DaiHostMutation;

#[Object]
impl DaiHostMutation {
    /// Marks the endpoint `endpointId` as not a domain controller, or, with
    /// `denied: false`, takes the mark back, and returns `true`, also if
    /// nothing changes.
    ///
    /// The domain controller records of a denied endpoint have no effect from
    /// then on. The accounts made from earlier ones stay. Records that had no
    /// effect are not applied later, also not after the mark is taken back.
    ///
    /// An id that names no endpoint of the customer, a malformed one included,
    /// is refused with `UNKNOWN_DAI_ENDPOINT`. Refused with
    /// `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of the customer
    /// is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn set_dai_domain_controller(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        endpoint_id: ID,
        #[graphql(
            desc = "True marks the endpoint as not a domain controller; false takes the mark back."
        )]
        denied: bool,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let endpoint: Uuid = endpoint_id.trim().parse().map_err(|_| unknown_endpoint())?;
        let now = request_time(ctx)?;
        store
            .set_dai_domain_controller_denied(customer_id, endpoint, denied, now)
            .map_err(dai_refusal)?;
        Ok(true)
    }
}

/// Returns the refusal of an id that names no endpoint of the customer.
pub(super) fn unknown_endpoint() -> async_graphql::Error {
    coded(
        "the customer has no endpoint with this id".to_string(),
        UNKNOWN_DAI_ENDPOINT,
    )
}

/// The state of the collection of a customer's evidence from endpoints.
#[derive(SimpleObject)]
struct DaiHostCollection {
    /// The agent that sends the evidence of the customer's endpoints. Null if
    /// the customer has device identification or all four
    /// `hostObservationKinds` off, or if no agent has taken the role yet.
    extractor: Option<DaiHostExtractor>,
    /// The four kinds, in the order of `DaiHostObservationKind`.
    kinds: Vec<DaiHostKindCollection>,
    /// The start of the oldest 5-minute slot with observations that are not
    /// applied yet; null if there are none.
    oldest_pending_slot: Option<Timestamp>,
    /// The times whose records may be missing, for all endpoints together:
    /// those that overlap the last 30 days, latest start first, at most 100.
    gaps: Vec<DaiHostGap>,
    /// The networks of the addresses that endpoints reported as their own in
    /// the last 24 hours and whose site could not be decided: the most
    /// addresses first, at most 100 networks.
    ///
    /// Such an address is not used as evidence. A row of the network-to-site
    /// table gives its network a site, but does not reduce the counts at once:
    /// an address leaves them after 24 hours.
    endpoint_addresses_without_site: Vec<DaiNetworkAddressCount>,
    /// The same of the addresses named in servers' records, such as that of
    /// the client of a logon.
    client_addresses_without_site: Vec<DaiNetworkAddressCount>,
    /// The number of pairs of devices waiting to be merged automatically.
    queued_merges: StringNumber<usize>,
    /// The number of endpoints that reported in the last 24 hours and belong
    /// to no device because they never sent an interface table.
    endpoints_without_interface_table: StringNumber<usize>,
    /// The number of Windows endpoints that reported in the last 24 hours that
    /// their audit policy is off. Such a host may write no logon records at
    /// all.
    audit_policy_off_endpoints: StringNumber<usize>,
    /// Every endpoint that is or once was a confirmed domain controller, that
    /// is denied, or whose domain controller records were used while
    /// `HOST_STATE` was off, ordered by endpoint id.
    domain_controllers: Vec<DaiDomainController>,
    /// The logons not counted because their endpoint had no device, per UTC
    /// date.
    logons_without_device: Vec<DaiDateCount>,
    /// The number of account creations an endpoint's daily account cap refused
    /// on each UTC date, in date then endpoint id order. These are not distinct
    /// accounts: repeated refusals for the same name count each time.
    account_cap_exceeded: Vec<DaiEndpointDateCount>,
}

impl DaiHostCollection {
    /// Returns the state `status` with those of `gaps`, given earliest start
    /// first, that start last.
    fn new(status: db::DaiHostCollectionStatus, gaps: Vec<db::DaiHostGap>) -> Result<Self> {
        let last_record_time = |kind| {
            status
                .extractor
                .as_ref()?
                .last_record_time
                .iter()
                .find(|record| record.kind == kind)
                .map(|record| timestamp(record.time))
        };
        let kinds = status
            .endpoints
            .iter()
            .map(|count| {
                Ok(DaiHostKindCollection {
                    kind: count.kind.try_into()?,
                    endpoints: StringNumber(count.endpoints),
                    last_record_time: last_record_time(count.kind),
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            kinds,
            extractor: status.extractor.map(Into::into),
            oldest_pending_slot: status.earliest_unapplied.map(timestamp),
            gaps: latest_gaps(gaps),
            endpoint_addresses_without_site: status
                .unknown_site_endpoint_networks
                .into_iter()
                .map(Into::into)
                .collect(),
            client_addresses_without_site: status
                .unknown_site_record_networks
                .into_iter()
                .map(Into::into)
                .collect(),
            queued_merges: StringNumber(status.queued_merges),
            endpoints_without_interface_table: StringNumber(status.endpoints_without_interfaces),
            audit_policy_off_endpoints: StringNumber(status.windows_audit_policy_off),
            domain_controllers: status
                .domain_controllers
                .into_iter()
                .map(Into::into)
                .collect(),
            logons_without_device: daily(&status.logons_without_device)?,
            account_cap_exceeded: status
                .account_cap_exceeded
                .iter()
                .map(|count| {
                    Ok(DaiEndpointDateCount {
                        date: date_text(count.date)?,
                        endpoint_id: ID(count.endpoint.to_string()),
                        count: StringNumber(count.count),
                    })
                })
                .collect::<Result<_>>()?,
        })
    }
}

/// Returns those of `gaps`, given earliest start first, that start last, latest
/// start first and at most [`MAX_GAPS`].
pub(super) fn latest_gaps(gaps: Vec<db::DaiHostGap>) -> Vec<DaiHostGap> {
    gaps.into_iter()
        .rev()
        .take(MAX_GAPS)
        .map(Into::into)
        .collect()
}

/// The agent that sends the evidence of a customer's endpoints, one at a time.
#[derive(SimpleObject)]
struct DaiHostExtractor {
    /// The name of the agent.
    agent: String,
    /// When the last status was received, which is that of the agent before
    /// until a new one sends its own; null if none ever was.
    status_received_at: Option<Timestamp>,
    /// Since when the agent has received records without a break, as of the
    /// last status; null while it is not extracting. After another agent took
    /// the role, this is still the value of the agent before until the new one
    /// sends its first status.
    extracting_since: Option<Timestamp>,
    /// Everything the agent received up to this time is stored; null until a
    /// status of an extracting agent was received. A status of an agent that is
    /// not extracting leaves it as it is. After another agent took the role,
    /// this is still the value of the agent before until the new one sends a
    /// status while it is extracting.
    stored_until: Option<Timestamp>,
}

impl From<db::DaiHostExtractor> for DaiHostExtractor {
    fn from(extractor: db::DaiHostExtractor) -> Self {
        Self {
            agent: extractor.agent,
            status_received_at: extractor.received_at.map(timestamp),
            extracting_since: extractor.extracting_since.map(timestamp),
            stored_until: extractor.stored_until.map(timestamp),
        }
    }
}

/// The recent evidence of a kind.
#[derive(SimpleObject)]
struct DaiHostKindCollection {
    kind: DaiHostObservationKind,
    /// The number of endpoints with a record of the kind received in the last
    /// 24 hours; for `HOST_STATE`, of those with a table sent or confirmed in
    /// that time.
    endpoints: StringNumber<usize>,
    /// The time of the last record of the kind, from the latest status that
    /// gave one: a later status without a time for the kind, also one of
    /// another agent, leaves it as it is. Null if no status gave one since
    /// the collection of evidence from endpoints was last turned on.
    last_record_time: Option<Timestamp>,
}

/// Why the records of a time may be missing.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiHostGapCause")]
enum DaiHostGapCause {
    /// The agent did not receive the records.
    Interrupted,
    /// The agent discarded the records because its queue was full.
    Dropped,
}

/// A time whose records may be missing, for all endpoints together.
#[derive(SimpleObject)]
pub(super) struct DaiHostGap {
    start: Timestamp,
    /// The end, itself included.
    end: Timestamp,
    cause: DaiHostGapCause,
}

impl From<db::DaiHostGap> for DaiHostGap {
    fn from(gap: db::DaiHostGap) -> Self {
        Self {
            start: timestamp(gap.start),
            end: timestamp(gap.end),
            cause: gap.cause.into(),
        }
    }
}

/// The number of addresses of a network.
#[derive(SimpleObject)]
struct DaiNetworkAddressCount {
    /// A /24 IPv4 or a /64 IPv6 network.
    network: String,
    /// The number of its distinct addresses.
    addresses: StringNumber<usize>,
}

impl From<db::DaiUnknownSiteNetwork> for DaiNetworkAddressCount {
    fn from(count: db::DaiUnknownSiteNetwork) -> Self {
        Self {
            network: count.network.to_string(),
            addresses: StringNumber(count.addresses),
        }
    }
}

/// An endpoint's count on a UTC date.
#[derive(SimpleObject)]
struct DaiEndpointDateCount {
    /// The UTC date, as `YYYY-MM-DD`.
    date: String,
    endpoint_id: ID,
    count: StringNumber<u64>,
}

/// The state of the audit policy of an endpoint, which decides what logons it
/// records.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum DaiAuditPolicy {
    /// The endpoint applied the audit policy.
    Applied,
    /// A Windows group policy manages the audit policy.
    GpoManaged,
    /// The audit policy is off, so the endpoint may record no logons.
    Off,
    /// Any other state.
    Other,
}

impl From<db::DaiAuditPolicyState> for DaiAuditPolicy {
    fn from(state: db::DaiAuditPolicyState) -> Self {
        match state {
            db::DaiAuditPolicyState::Applied => Self::Applied,
            db::DaiAuditPolicyState::ManagedByGpo => Self::GpoManaged,
            db::DaiAuditPolicyState::Off => Self::Off,
            db::DaiAuditPolicyState::Other => Self::Other,
        }
    }
}

/// An endpoint that is or once was a confirmed domain controller, that is
/// denied, or whose domain controller records were used while `HOST_STATE` was
/// off.
#[derive(SimpleObject)]
struct DaiDomainController {
    endpoint_id: ID,
    /// Whether it is a confirmed domain controller now. That needs
    /// `HOST_STATE` on and an operating system table of the last 30 days in
    /// which the endpoint says so itself. A denied endpoint is never
    /// confirmed.
    confirmed: bool,
    /// Whether an operator marked it as not a domain controller with
    /// `setDaiDomainController`.
    denied: bool,
    /// When it was first confirmed, which never changes once set; null if it
    /// never was. A client can mark a new domain controller by it.
    first_confirmed_at: Option<Timestamp>,
    /// The time of its latest domain controller record, which can lag by up to
    /// an hour; null if there is none.
    last_record_time: Option<Timestamp>,
    /// The audit policy in its latest status report; null without a report.
    audit_policy: Option<DaiAuditPolicy>,
    /// The SID of the domain it states; null if it states none or is not
    /// confirmed now.
    domain_sid: Option<String>,
    /// The DNS name of the domain it states, in upper case; null if it states
    /// none or is not confirmed now.
    domain_name: Option<String>,
    /// Whether another name is stored for the domain it states, which can mean
    /// that the endpoint only poses as a domain controller. False if it states
    /// no domain or is not confirmed now.
    domain_name_differs: bool,
}

impl From<db::DaiDomainController> for DaiDomainController {
    fn from(controller: db::DaiDomainController) -> Self {
        let domain_name_differs = controller
            .domain
            .as_ref()
            .is_some_and(|domain| domain.differs);
        let (domain_sid, domain_name) = controller
            .domain
            .map(|domain| (domain.sid, domain.name))
            .unzip();
        Self {
            endpoint_id: ID(controller.endpoint.to_string()),
            confirmed: controller.confirmed,
            denied: controller.denied,
            first_confirmed_at: controller.first_confirmed.map(timestamp),
            last_record_time: controller.last_seen.map(timestamp),
            audit_policy: controller.audit_policy.map(Into::into),
            domain_sid,
            domain_name,
            domain_name_differs,
        }
    }
}
