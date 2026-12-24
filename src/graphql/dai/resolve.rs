//! Point-in-time resolve: the subject an IP address names at a site, at a
//! time or over a window.

use async_graphql::{Context, Enum, InputObject, Object, Result, Union, types::ID};
use review_database::{
    DAI_RESOLVE_MAX_ITEMS, DaiComparedValue, DaiDecidingBinding, DaiEvidenceRef, DaiExplanation,
    DaiGapCause, DaiResolveAnswer, DaiResolveError, DaiResolveItem, DaiResolveItemError,
    DaiResolveOptions, DaiResolveWhen,
};

use super::account::DaiAccountKind;
use super::check::DaiCheckKind;
use super::classification::DaiResolvedClassification;
use super::context::DaiCriticality;
use super::{
    DaiObservationKind, ObservationKind, accessible_customer, dai_refusal, nanos, parse_ip,
    request_time, timestamp,
};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

#[derive(Default)]
pub(super) struct DaiResolveQuery;

#[Object]
impl DaiResolveQuery {
    /// Resolves each of `items` to the subject its IP address names at its
    /// site, at its time or over its window, and returns one outcome per
    /// item, in order: an answer, or the item's own error.
    ///
    /// An item gives exactly one of `at`, or both `from` and `to`, a closed
    /// window. An item with non-empty `sensors` and no `site` is resolved at
    /// the site their history selects at that time or over that window;
    /// sensors spanning sites fail only that item. Giving both `site` and
    /// non-empty `sensors` also fails only that item. Without either, the
    /// customer's one site in use is selected; a multi-site customer needs
    /// a site or sensors. Null and empty `sensors` mean no sensors. More
    /// than 1,000 items refuse the whole call. With `withExplanation`, each answer
    /// carries the bindings that decided it and the causes of an evidence
    /// gap. `withAccounts` and `withPastIps` request account and past IP lists
    /// for every answer in the call.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    #[allow(clippy::too_many_arguments)] // Request-wide flags accompany the customer and items.
    async fn dai_resolve(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        items: Vec<DaiResolveItemInput>,
        #[graphql(default = false)] with_explanation: bool,
        #[graphql(default = false)] with_accounts: bool,
        #[graphql(default = false)] with_past_ips: bool,
    ) -> Result<Vec<DaiResolveOutcome>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        if items.len() > DAI_RESOLVE_MAX_ITEMS {
            return Err(DaiResolveError::TooManyItems { count: items.len() }
                .to_string()
                .into());
        }
        let now = request_time(ctx)?;
        // The items that parse go to review-database; each one that does not
        // keeps its place with its own failure.
        let mut valid: Vec<DaiResolveItem> = Vec::with_capacity(items.len());
        let failures: Vec<Option<DaiResolveItemFailure>> = items
            .into_iter()
            .map(|item| match item.parse() {
                Ok(item) => {
                    valid.push(item);
                    None
                }
                Err(failure) => Some(failure),
            })
            .collect();
        let store = crate::graphql::get_store(ctx)?;
        let tables = store.classification_tables();
        let mut answers = store
            .dai_resolve(
                customer_id,
                &valid,
                DaiResolveOptions {
                    with_explanation,
                    with_accounts,
                    with_past_ips,
                },
                now,
            )
            .map_err(dai_refusal)?
            .into_iter();
        failures
            .into_iter()
            .map(|failure| match failure {
                Some(failure) => Ok(DaiResolveOutcome::Error(failure)),
                None => match answers.next() {
                    Some(Ok(inner)) => Ok(DaiResolveOutcome::Answer(DaiResolveSubject {
                        classification: inner
                            .classification
                            .as_ref()
                            .map(|c| DaiResolvedClassification::new(c, &tables)),
                        inner: Box::new(inner),
                    })),
                    Some(Err(error)) => Ok(DaiResolveOutcome::Error(error.into())),
                    None => Err("review-database answered fewer items than it was given".into()),
                },
            })
            .collect()
    }
}

/// One item to resolve: an IP address at a site, at a time or over a closed
/// window.
#[derive(InputObject)]
struct DaiResolveItemInput {
    /// The site token; cannot be given with non-empty `sensors`. If null,
    /// sensors select the site from their history at the time or over the
    /// window. Without sensors, uses the customer's one site in use, which
    /// only a customer that is not multi-site has.
    site: Option<String>,
    /// The sensors that saw the address; their site history selects one
    /// site at the time or over the window. Null and empty mean no sensors.
    /// Cannot be non-empty when `site` is given.
    sensors: Option<Vec<String>>,
    /// The IP address.
    ip: String,
    /// The time; given alone, without `from` and `to`.
    at: Option<Timestamp>,
    /// The start of the window; given with `to` and without `at`.
    from: Option<Timestamp>,
    /// The end of the window, inclusive; given with `from` and without
    /// `at`.
    to: Option<Timestamp>,
}

impl DaiResolveItemInput {
    /// Returns the item review-database takes, or the item's error.
    fn parse(self) -> Result<DaiResolveItem, DaiResolveItemFailure> {
        let ip = parse_ip(&self.ip, "ip").map_err(|message| DaiResolveItemFailure {
            code: DaiResolveItemErrorCode::InvalidIp,
            message,
        })?;
        let invalid_time = |message: String| DaiResolveItemFailure {
            code: DaiResolveItemErrorCode::InvalidTime,
            message,
        };
        let when = match (self.at, self.from, self.to) {
            (Some(at), None, None) => DaiResolveWhen::At(nanos(at, "at").map_err(invalid_time)?),
            (None, Some(from), Some(to)) => DaiResolveWhen::Window {
                from: nanos(from, "from").map_err(invalid_time)?,
                to: nanos(to, "to").map_err(invalid_time)?,
            },
            _ => {
                return Err(invalid_time(
                    "an item gives exactly one of `at`, or both `from` and `to`".to_string(),
                ));
            }
        };
        Ok(DaiResolveItem {
            site: self.site,
            sensors: self.sensors.unwrap_or_default(),
            ip,
            when,
        })
    }
}

/// The outcome of one resolve item.
#[derive(Union)]
enum DaiResolveOutcome {
    Answer(DaiResolveSubject),
    Error(DaiResolveItemFailure),
}

/// Why one resolve item has no answer.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum DaiResolveItemErrorCode {
    /// The site token is not one of the customer's sites.
    UnknownSite,
    /// The item has neither a site token nor sensors and the customer is
    /// multi-site.
    SiteRequired,
    /// The item gives both a site token and a non-empty sensor list.
    SiteAndSensors,
    /// The sensors do not agree on one site at the time or over the window.
    SiteAmbiguous,
    /// The item has no site token and no site can be chosen for it: the
    /// customer has no site at all, or is multi-site and `sensors` holds an
    /// endpoint id whose site is not known.
    NoSite,
    /// The window's `from` is after its `to`.
    InvertedWindow,
    /// The IP address does not parse.
    InvalidIp,
    /// The item gives neither `at` nor a window, or both, or only one end of
    /// the window, or a time outside the years 1677 to 2262.
    InvalidTime,
}

/// The error of one resolve item, which fails only that item.
struct DaiResolveItemFailure {
    code: DaiResolveItemErrorCode,
    message: String,
}

impl From<DaiResolveItemError> for DaiResolveItemFailure {
    fn from(error: DaiResolveItemError) -> Self {
        let code = match error {
            DaiResolveItemError::UnknownSite { .. } => DaiResolveItemErrorCode::UnknownSite,
            DaiResolveItemError::SiteRequired => DaiResolveItemErrorCode::SiteRequired,
            DaiResolveItemError::SiteAndSensors => DaiResolveItemErrorCode::SiteAndSensors,
            DaiResolveItemError::SiteAmbiguous => DaiResolveItemErrorCode::SiteAmbiguous,
            DaiResolveItemError::NoSite => DaiResolveItemErrorCode::NoSite,
            DaiResolveItemError::InvertedWindow { .. } => DaiResolveItemErrorCode::InvertedWindow,
        };
        Self {
            code,
            message: error.to_string(),
        }
    }
}

#[Object(name = "DaiResolveItemError")]
impl DaiResolveItemFailure {
    /// Why the item has no answer.
    async fn code(&self) -> DaiResolveItemErrorCode {
        self.code
    }

    /// The cause, in words.
    async fn message(&self) -> &str {
        &self.message
    }
}

/// The kind of a resolve answer.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiSubjectKind")]
enum DaiSubjectKind {
    /// One device.
    Device,
    /// No device: the IP address itself.
    #[graphql(name = "IP_SUBJECT")]
    Ip,
    /// Two or more devices over the window.
    Ambiguous,
    /// The evidence for the site does not reach the time yet, or the time
    /// lies in a range skipped by the catch-up limit.
    EvidenceGap,
}

/// What decided a resolve answer: the kind of the observation or the endpoint
/// report that started a binding, or the device an operator fixed at the
/// address.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum DaiEvidenceSource {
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
    /// The records of a domain controller's log.
    DcLog,
    /// The logons and logoffs a Windows endpoint recorded.
    WindowsLogon,
    /// The logons and logoffs a Linux endpoint recorded, and its uses of
    /// `sudo`.
    LinuxLogon,
    /// The tables of an endpoint's state.
    HostState,
    /// An endpoint of the device reported the address as its own.
    EndpointReport,
    /// The device an operator fixed at the address.
    OperatorFixedIp,
}

impl From<review_database::DaiEvidenceSource> for DaiEvidenceSource {
    fn from(source: review_database::DaiEvidenceSource) -> Self {
        match source {
            review_database::DaiEvidenceSource::OperatorFixedIp => Self::OperatorFixedIp,
            review_database::DaiEvidenceSource::Observation(kind) => match kind.into() {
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
                DaiObservationKind::DcLog => Self::DcLog,
                DaiObservationKind::WindowsLogon => Self::WindowsLogon,
                DaiObservationKind::LinuxLogon => Self::LinuxLogon,
                DaiObservationKind::HostState => Self::HostState,
                DaiObservationKind::EndpointReport => Self::EndpointReport,
            },
        }
    }
}

/// The answer to one resolve item, boxed so that it does not make every
/// [`DaiResolveOutcome`] as large as an answer.
struct DaiResolveSubject {
    classification: Option<DaiResolvedClassification>,
    inner: Box<DaiResolveAnswer>,
}

#[Object(name = "DaiResolveAnswer")]
impl DaiResolveSubject {
    /// The device's current reliable classification, including device evidence gaps.
    /// Non-null exactly for a dev: subject, even when no value is reliable;
    /// null for IP subjects and ambiguous answers. This is not historical classification.
    async fn classification(&self) -> Option<&DaiResolvedClassification> {
        self.classification.as_ref()
    }

    /// The criticality the device has now, not at the time asked about, when
    /// `subjectId` is `dev:<id>`, including an evidence gap. Null then means
    /// that no operator set one, which is not the same as `NORMAL`. Always
    /// null for every other subject, an address declared shared included.
    async fn criticality(&self) -> Option<DaiCriticality> {
        self.inner.criticality.map(Into::into)
    }

    /// The checks the device matches now, as of their last evaluation and not
    /// at the time asked about, when `subjectId` is `dev:<id>`, including an
    /// evidence gap: in the order of `DaiCheckKind`, without those that are
    /// off. Empty then means that it matches none. Always empty for every
    /// other subject, an address declared shared included.
    async fn checks(&self) -> Vec<DaiCheckKind> {
        self.inner.checks.iter().copied().map(Into::into).collect()
    }

    /// High or low for a device answer; null for an IP subject, an ambiguous
    /// answer and an evidence gap on an IP subject, whatever the request flags.
    async fn certainty(&self) -> Option<DaiCertainty> {
        self.inner.certainty.map(Into::into)
    }

    /// Whether the customer is multi-site.
    async fn multi_site(&self) -> bool {
        self.inner.multi_site
    }

    /// At most 16 accounts, newest evidence first; null unless `withAccounts`.
    /// For a device answer, includes the address's account bindings, the
    /// device's account sessions and Kerberos and NTLM logons at the address
    /// while the device was bound there. Kerberos tickets in the log of a
    /// domain controller count as logons at the address of their client. For
    /// an IP subject, includes the address's account bindings and logons at
    /// times with no device bound there. At a declared shared address,
    /// includes account bindings only. An ambiguous answer has an empty list.
    /// Logons are read over [t − 10 hours, t] for a time and [from − 10 hours,
    /// to] for a window.
    async fn accounts(&self) -> Option<Vec<DaiResolvedAccount<'_>>> {
        self.inner
            .accounts
            .as_ref()
            .map(|accounts| accounts.iter().map(DaiResolvedAccount).collect())
    }

    /// The device's other addresses over the 14 days before the time (the
    /// window's start for a window), excluding the asked address and declared
    /// shared addresses: at most 64, newest first. Null unless `withPastIps`;
    /// empty for an IP subject or an ambiguous answer. An evidence gap follows
    /// the subject under it.
    async fn past_ips(&self) -> Option<Vec<DaiPastIp<'_>>> {
        self.inner
            .past_ips
            .as_ref()
            .map(|ips| ips.iter().map(DaiPastIp).collect())
    }

    /// The kind of the answer. An answer at a declared shared address is an
    /// IP subject.
    async fn kind(&self) -> DaiSubjectKind {
        self.inner.kind.into()
    }

    /// The subject id the evidence so far gives, also for an evidence gap:
    /// `dev:<device id>` when it selects exactly one device, the current id
    /// after merges; otherwise `ip:<site token>/<IP>` for a multi-site
    /// customer with device account identification on and the IP in one of
    /// its Intranet or Gateway networks, else `ip:<IP>`.
    async fn subject_id(&self) -> &str {
        &self.inner.subject
    }

    /// The token of the site the item was resolved at.
    async fn site(&self) -> &str {
        &self.inner.site
    }

    /// The resolved site's display name; null at the default site and for
    /// a customer that is not multi-site.
    async fn site_name(&self) -> Option<&str> {
        self.inner.site_name.as_deref()
    }

    /// The device's representative name when `subjectId` is `dev:<id>`,
    /// including an evidence gap; null otherwise or when the device has no
    /// representative name.
    async fn device_name(&self) -> Option<&str> {
        self.inner.device_name.as_deref()
    }

    /// The device that owns the address, with its current id, when the
    /// address is declared shared now and has an owner, an evidence gap
    /// included; null otherwise. The answer stays an IP subject in every
    /// other field.
    async fn shared_ip_owner(&self) -> Option<DaiSharedIpOwner<'_>> {
        self.inner.owner_device.map(|device| DaiSharedIpOwner {
            device,
            name: self.inner.owner_device_name.as_deref(),
        })
    }

    /// The current ids of the devices the evidence gives, in id order.
    async fn device_ids(&self) -> Vec<ID> {
        self.inner
            .devices
            .iter()
            .map(|device| ID(device.to_string()))
            .collect()
    }

    /// The distinct sources of the bindings and the fixed IP that decided
    /// the answer; empty for an IP subject.
    async fn evidence_sources(&self) -> Vec<DaiEvidenceSource> {
        self.inner
            .evidence_sources
            .iter()
            .copied()
            .map(Into::into)
            .collect()
    }

    /// The explanation; null unless `withExplanation` was set.
    async fn explanation(&self) -> Option<DaiResolveExplanation<'_>> {
        self.inner
            .explanation
            .as_ref()
            .map(|inner| DaiResolveExplanation { inner })
    }
}

/// The device that owns a declared shared address.
struct DaiSharedIpOwner<'a> {
    device: uuid::Uuid,
    name: Option<&'a str>,
}

/// The device that owns a declared shared address.
#[Object]
impl DaiSharedIpOwner<'_> {
    /// The device's current id.
    async fn device_id(&self) -> ID {
        ID(self.device.to_string())
    }

    /// The device's representative name; null if it has none.
    async fn name(&self) -> Option<&str> {
        self.name
    }
}

/// The certainty of a device answer.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiCertainty")]
enum DaiCertainty {
    High,
    Low,
}

/// The account evidence contributing to a resolved account.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiAccountEvidenceSource")]
enum DaiAccountEvidenceSource {
    RadiusSession,
    Kerberos,
    Ntlm,
    /// A Kerberos ticket in the log of a domain controller, issued to a client
    /// at the address.
    DcKerberos,
}

/// An account associated with the resolved subject.
struct DaiResolvedAccount<'a>(&'a review_database::DaiResolvedAccount);

#[Object]
impl DaiResolvedAccount<'_> {
    async fn account_id(&self) -> ID {
        ID(self.0.account.to_string())
    }

    async fn name(&self) -> &str {
        &self.0.name
    }

    async fn kind(&self) -> DaiAccountKind {
        self.0.kind.into()
    }

    async fn privileged(&self) -> bool {
        self.0.privileged
    }

    async fn evidence_sources(&self) -> Vec<DaiAccountEvidenceSource> {
        self.0
            .evidence_sources
            .iter()
            .copied()
            .map(Into::into)
            .collect()
    }
}

/// Another address previously held by the resolved device.
struct DaiPastIp<'a>(&'a review_database::DaiPastIp);

#[Object]
impl DaiPastIp<'_> {
    async fn site(&self) -> &str {
        &self.0.site
    }

    async fn ip(&self) -> String {
        self.0.ip.to_string()
    }

    async fn start(&self) -> Timestamp {
        timestamp(self.0.start)
    }

    async fn end(&self) -> Timestamp {
        timestamp(self.0.end)
    }
}

/// The explanation of a resolve answer.
struct DaiResolveExplanation<'a> {
    inner: &'a DaiExplanation,
}

#[Object(name = "DaiExplanation")]
impl DaiResolveExplanation<'_> {
    /// The display-only answers valid at the item's time, in kind order.
    async fn active_answers(&self) -> Vec<super::active_query::DaiActiveAnswer<'_>> {
        self.inner.active_answers.iter().map(Into::into).collect()
    }

    /// The bindings that decided the answer, in start order.
    async fn bindings(&self) -> Vec<DaiResolveBinding<'_>> {
        self.inner
            .bindings
            .iter()
            .map(|inner| DaiResolveBinding { inner })
            .collect()
    }

    /// The causes of an evidence gap; empty if there is none.
    async fn gap_causes(&self) -> Vec<DaiEvidenceGapCause> {
        self.inner.gap_causes.iter().map(Into::into).collect()
    }
}

/// A binding that decided a resolve answer.
struct DaiResolveBinding<'a> {
    inner: &'a DaiDecidingBinding,
}

#[Object(name = "DaiDecidingBinding")]
impl DaiResolveBinding<'_> {
    /// The current id of the binding's device.
    async fn device_id(&self) -> ID {
        ID(self.inner.device.to_string())
    }

    async fn start(&self) -> Timestamp {
        timestamp(self.inner.start)
    }

    /// The effective end; null while the binding is open.
    async fn end(&self) -> Option<Timestamp> {
        self.inner.end.map(timestamp)
    }

    /// Whether `end` is an estimate, the last strong evidence time plus the
    /// inactivity time, rather than a stored close.
    async fn end_estimated(&self) -> bool {
        self.inner.end_estimated
    }

    /// The kind of the observation that started the binding,
    /// `ENDPOINT_REPORT` if an endpoint of the device reported the address.
    async fn evidence_kind(&self) -> Option<DaiObservationKind> {
        self.inner.evidence_kind.map(Into::into)
    }

    /// Up to 10 evidence rows at the address last seen within the binding
    /// and at or before the time (within the window), newest first. The
    /// reports of endpoints are not among them.
    async fn evidence(&self) -> Vec<DaiResolveEvidence<'_>> {
        self.inner
            .evidence
            .iter()
            .map(|inner| DaiResolveEvidence { inner })
            .collect()
    }
}

/// An evidence row of an explanation: the kind, last seen time and sensor
/// of an observation applied at the address, and nothing of its body.
struct DaiResolveEvidence<'a> {
    inner: &'a DaiEvidenceRef,
}

#[Object(name = "DaiEvidenceRef")]
impl DaiResolveEvidence<'_> {
    async fn kind(&self) -> DaiObservationKind {
        self.inner.kind.into()
    }

    async fn time(&self) -> Timestamp {
        timestamp(self.inner.last_seen)
    }

    async fn sensor(&self) -> &str {
        &self.inner.sensor
    }
}

/// A cause of an evidence gap.
#[derive(Union)]
#[graphql(name = "DaiGapCause")]
enum DaiEvidenceGapCause {
    AfterComparedTime(DaiAfterComparedTime),
    SkippedByCatchup(DaiSkippedByCatchup),
}

impl From<&DaiGapCause> for DaiEvidenceGapCause {
    fn from(cause: &DaiGapCause) -> Self {
        match cause {
            DaiGapCause::AfterComparedTime {
                sensor,
                value,
                time,
            } => {
                let (value, kind) = match value {
                    DaiComparedValue::Cursor(kind) => (DaiComparedValueKind::Cursor, Some(*kind)),
                    DaiComparedValue::EarliestPending(kind) => {
                        (DaiComparedValueKind::EarliestPending, Some(*kind))
                    }
                    DaiComparedValue::LastRecordTime => {
                        (DaiComparedValueKind::LastRecordTime, None)
                    }
                    DaiComparedValue::ResolverPoint => (DaiComparedValueKind::ResolverPoint, None),
                };
                Self::AfterComparedTime(DaiAfterComparedTime {
                    sensor: sensor.clone(),
                    value,
                    kind,
                    time: *time,
                })
            }
            DaiGapCause::SkippedByCatchup {
                sensor,
                kind,
                start,
                end,
            } => Self::SkippedByCatchup(DaiSkippedByCatchup {
                sensor: sensor.clone(),
                kind: *kind,
                start: *start,
                end: *end,
            }),
        }
    }
}

/// The value of a sensor that set its site's compared time.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(name = "DaiComparedValue")]
enum DaiComparedValueKind {
    /// The cursor of the sensor's pair of `kind`.
    Cursor,
    /// The earliest pending slot start of the sensor's pair of `kind`.
    EarliestPending,
    /// The sensor's last received record time.
    LastRecordTime,
    /// The sensor's resolver point.
    ResolverPoint,
}

/// The time (a window's end) is after its site's compared time: the
/// evidence for the site does not reach it yet.
struct DaiAfterComparedTime {
    sensor: String,
    value: DaiComparedValueKind,
    kind: Option<ObservationKind>,
    time: i64,
}

#[Object]
impl DaiAfterComparedTime {
    /// The sensor whose value set the compared time.
    async fn sensor(&self) -> &str {
        &self.sensor
    }

    /// Which value of the sensor it was.
    async fn value(&self) -> DaiComparedValueKind {
        self.value
    }

    /// The observation kind of a cursor or an earliest pending slot; null
    /// for the other values.
    async fn kind(&self) -> Option<DaiObservationKind> {
        self.kind.map(Into::into)
    }

    /// The compared time.
    async fn time(&self) -> Timestamp {
        timestamp(self.time)
    }
}

/// The time (a part of the window) lies in a range the sensor's pair of the
/// kind skipped by the catch-up limit, `[start, end)`.
struct DaiSkippedByCatchup {
    sensor: String,
    kind: ObservationKind,
    start: i64,
    end: i64,
}

#[Object]
impl DaiSkippedByCatchup {
    async fn sensor(&self) -> &str {
        &self.sensor
    }

    async fn kind(&self) -> DaiObservationKind {
        self.kind.into()
    }

    async fn start(&self) -> Timestamp {
        timestamp(self.start)
    }

    /// The end of the skipped range, exclusive.
    async fn end(&self) -> Timestamp {
        timestamp(self.end)
    }
}

#[cfg(test)]
mod tests {
    use review_protocol::types::DaiObservationKind as Kind;

    use super::*;

    #[test]
    fn each_observation_kind_names_its_own_evidence_source() {
        use async_graphql::InputType;
        let pairs = [
            (Kind::DhcpLease, DaiEvidenceSource::DhcpLease),
            (Kind::DhcpServer, DaiEvidenceSource::DhcpServer),
            (Kind::Kerberos, DaiEvidenceSource::Kerberos),
            (Kind::Ntlm, DaiEvidenceSource::Ntlm),
            (Kind::Service, DaiEvidenceSource::Service),
            (Kind::SoftwareString, DaiEvidenceSource::SoftwareString),
            (Kind::DnsName, DaiEvidenceSource::DnsName),
            (Kind::DhcpFingerprint, DaiEvidenceSource::DhcpFingerprint),
            (Kind::AccountString, DaiEvidenceSource::AccountString),
            (Kind::MdnsAdvert, DaiEvidenceSource::MdnsAdvert),
            (Kind::ArpPair, DaiEvidenceSource::ArpPair),
            (Kind::SynFingerprint, DaiEvidenceSource::SynFingerprint),
            (Kind::RadiusSession, DaiEvidenceSource::RadiusSession),
            (Kind::NbnsLlmnrName, DaiEvidenceSource::NbnsLlmnrName),
            (Kind::SsdpAdvert, DaiEvidenceSource::SsdpAdvert),
            (Kind::Dhcpv6Lease, DaiEvidenceSource::Dhcpv6Lease),
            (Kind::IpActivity, DaiEvidenceSource::IpActivity),
            (Kind::DcLog, DaiEvidenceSource::DcLog),
            (Kind::WindowsLogon, DaiEvidenceSource::WindowsLogon),
            (Kind::LinuxLogon, DaiEvidenceSource::LinuxLogon),
            (Kind::HostState, DaiEvidenceSource::HostState),
            (Kind::EndpointReport, DaiEvidenceSource::EndpointReport),
        ];
        for (kind, source) in pairs {
            let mapped =
                DaiEvidenceSource::from(review_database::DaiEvidenceSource::Observation(kind));
            assert!(mapped == source);
            assert_eq!(mapped.to_value(), DaiObservationKind::from(kind).to_value());
        }
        assert!(
            DaiEvidenceSource::from(review_database::DaiEvidenceSource::OperatorFixedIp)
                == DaiEvidenceSource::OperatorFixedIp
        );
    }
}
