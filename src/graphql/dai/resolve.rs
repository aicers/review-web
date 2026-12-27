//! Point-in-time resolve: the subject an IP address names at a site, and the
//! device an endpoint was on, at a time or over a window.
//!
//! No error and no log line here holds the name of an account, a device or a
//! host.

use std::sync::Arc;

use async_graphql::{Context, Enum, InputObject, Object, Result, StringNumber, Union, types::ID};
use review_database::{
    self as db, DAI_RESOLVE_MAX_ITEMS, DaiComparedValue, DaiDecidingBinding,
    DaiEndpointResolveItem, DaiEvidenceRef, DaiExplanation, DaiGapCause, DaiResolveAnswer,
    DaiResolveError, DaiResolveItem, DaiResolveItemError, DaiResolveOptions, DaiResolveWhen,
    DaiResolvedEndpoint,
};
use uuid::Uuid;

use super::account::{DaiAccountKind, LocalDevices};
use super::check::DaiCheckKind;
use super::classification::DaiResolvedClassification;
use super::context::DaiCriticality;
use super::name::DaiDeviceRef;
use super::{
    DaiObservationKind, ObservationKind, accessible_customer, dai_refusal, nanos, parse_ip,
    request_time, timestamp,
};
use crate::graphql::channel::ChannelMemberInput;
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
    /// sensors spanning sites fail only that item. A sensor stands for its own
    /// site and the sites its capture channels are assigned to, so one sensor
    /// can span sites; such an item needs `site` or `channels` instead.
    /// `channels` selects the site of the listed channels, or their sensors
    /// for unlisted channels.
    /// Give at most one of `site`, non-empty `sensors` and non-empty `channels`.
    /// Without any, the customer's one site in use is selected; a multi-site
    /// customer needs one of them. Null and empty lists mean none. More
    /// than 1,000 items refuse the whole call. With `withExplanation`, each answer
    /// carries the bindings that decided it and the causes of an evidence
    /// gap. `withAccounts` and `withPastIps` request account and past IP lists
    /// for every answer in the call.
    ///
    /// While the customer's `deviceAccountIdentification` is off, every answer
    /// is an IP subject, whatever time its item asks about. The site is chosen,
    /// and an item refused, by the same rules, but nothing stored about devices,
    /// accounts and addresses is used, and the requested account and past IP
    /// lists and explanations are empty, with no evidence gap. The stored
    /// evidence decides the answers again once the setting is back on.
    ///
    /// `sensors` also takes endpoint ids. For a customer with one site in
    /// use, an endpoint id gives that site. Otherwise the network-to-site
    /// table decides (`daiNetworkSites`), as it is now, with the endpoint as
    /// `server`. If the table has no matching row, or the endpoint is
    /// unknown, the item is `NO_SITE`; it is not answered from the default
    /// site. An address outside the customer's internal networks is never
    /// refused for this: its subject is `ip:<IP>`, and its `site` then means
    /// nothing. To resolve an endpoint id itself, use `daiResolveHost`.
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
        let answers = store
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
            .map_err(dai_refusal)?;
        let local_devices = local_devices(
            customer_id,
            answers.iter().flatten().map(|answer| &answer.accounts),
        );
        let mut answers = answers.into_iter();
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
                        local_devices: Arc::clone(&local_devices),
                        inner: Box::new(inner),
                    })),
                    Some(Err(error)) => Ok(DaiResolveOutcome::Error(error.into())),
                    None => Err("review-database answered fewer items than it was given".into()),
                },
            })
            .collect()
    }

    /// Resolves each of `requests`, an endpoint id at a time or over a window,
    /// to the device that had the endpoint, and returns one outcome per
    /// request, in the order given: an answer, or the request's own error.
    ///
    /// A detection made on an enrolled endpoint knows its endpoint id, while
    /// its addresses can be private ones of any network.
    ///
    /// A request gives exactly one of `at`, or both `from` and `to`, a closed
    /// window. Anything else, and a time outside the years 1677 to 2262, is
    /// `INVALID_TIME`, and a `from` later than `to` is `INVERTED_WINDOW`. Both
    /// fail only their request, whatever its endpoint id is, and no other
    /// error code occurs. More than 1,000 requests refuse the whole call,
    /// those with an error of their own counted too.
    ///
    /// A window in which the endpoint changed its device gives the device at
    /// its end, so there is no ambiguous answer. A time before the endpoint
    /// first had a device gives that first device. There is no evidence gap,
    /// because the answer does not depend on how far the sensors are. This
    /// query also answers while device identification is off.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_resolve_host(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(desc = "Up to 1,000 requests; an endpoint may be repeated.")] requests: Vec<
            DaiResolveHostRequestInput,
        >,
        #[graphql(
            default = false,
            desc = "Whether every answer in the call lists its accounts."
        )]
        with_accounts: bool,
    ) -> Result<Vec<DaiResolveHostOutcome>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        if requests.len() > DAI_RESOLVE_MAX_ITEMS {
            return Err(DaiResolveError::TooManyItems {
                count: requests.len(),
            }
            .to_string()
            .into());
        }
        let now = request_time(ctx)?;
        // The requests that name an endpoint go to review-database; each
        // other one keeps its place, with its failure or as unknown.
        let mut asked: Vec<DaiEndpointResolveItem> = Vec::with_capacity(requests.len());
        let places: Vec<Result<bool, DaiResolveItemFailure>> = requests
            .into_iter()
            .map(|request| {
                let item = request.parse()?;
                asked.extend(item);
                Ok(item.is_some())
            })
            .collect();
        let store = crate::graphql::get_store(ctx)?;
        let tables = store.classification_tables();
        let answers = store
            .dai_resolve_endpoints(customer_id, &asked, with_accounts, now)
            .map_err(dai_refusal)?;
        let local_devices = local_devices(
            customer_id,
            answers.iter().flatten().map(|answer| &answer.accounts),
        );
        let mut answers = answers.into_iter();
        places
            .into_iter()
            .map(|place| {
                let answer = match place {
                    Err(failure) => return Ok(DaiResolveHostOutcome::Error(failure)),
                    Ok(false) => db::DaiEndpointResolveAnswer {
                        device: None,
                        accounts: with_accounts.then(Vec::new),
                    },
                    Ok(true) => match answers.next() {
                        Some(Ok(answer)) => answer,
                        Some(Err(error)) => return Ok(DaiResolveHostOutcome::Error(error.into())),
                        None => {
                            return Err(
                                "review-database answered fewer requests than it was given".into(),
                            );
                        }
                    },
                };
                Ok(DaiResolveHostOutcome::Answer(DaiResolveHostAnswer {
                    classification: answer.device.as_ref().map(|device| {
                        DaiResolvedClassification::new(&device.classification, &tables)
                    }),
                    device: answer.device.map(Box::new),
                    accounts: answer.accounts,
                    local_devices: Arc::clone(&local_devices),
                }))
            })
            .collect()
    }
}

/// Returns the devices of the local accounts among `accounts`, the lists of
/// the answers of one call, not read yet.
fn local_devices<'a>(
    customer: u32,
    accounts: impl Iterator<Item = &'a Option<Vec<db::DaiResolvedAccount>>>,
) -> Arc<LocalDevices> {
    LocalDevices::new(
        customer,
        accounts.flatten().flatten().map(|account| account.local),
    )
}

/// Returns the accounts of an answer for GraphQL, `None` if none were asked
/// for.
fn resolved_accounts<'a>(
    accounts: Option<&'a Vec<db::DaiResolvedAccount>>,
    local_devices: &'a LocalDevices,
) -> Option<Vec<DaiResolvedAccount<'a>>> {
    accounts.map(|accounts| {
        accounts
            .iter()
            .map(|inner| DaiResolvedAccount {
                inner,
                local_devices,
            })
            .collect()
    })
}

/// Returns the time or the window that `asker`, such as "an item", gives.
///
/// # Errors
///
/// Returns the `INVALID_TIME` failure if it gives neither exactly `at` nor
/// both `from` and `to`, or a time outside the years 1677 to 2262.
fn parse_when(
    at: Option<Timestamp>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    asker: &str,
) -> Result<DaiResolveWhen, DaiResolveItemFailure> {
    let invalid_time = |message: String| DaiResolveItemFailure {
        code: DaiResolveItemErrorCode::InvalidTime,
        message,
    };
    match (at, from, to) {
        (Some(at), None, None) => Ok(DaiResolveWhen::At(nanos(at, "at").map_err(invalid_time)?)),
        (None, Some(from), Some(to)) => Ok(DaiResolveWhen::Window {
            from: nanos(from, "from").map_err(invalid_time)?,
            to: nanos(to, "to").map_err(invalid_time)?,
        }),
        _ => Err(invalid_time(format!(
            "{asker} gives exactly one of `at`, or both `from` and `to`"
        ))),
    }
}

/// One item to resolve: an IP address at a site, at a time or over a closed
/// window.
#[derive(InputObject)]
struct DaiResolveItemInput {
    /// The site token; cannot be given with non-empty `sensors` or `channels`.
    /// Without it, sensors or channels select the site from their history.
    /// Without any, uses the customer's one site in use; a multi-site customer
    /// must select a site.
    site: Option<String>,
    /// The sensors that saw the address; their site history selects one
    /// site at the time or over the window. Null and empty mean no sensors.
    /// Cannot be non-empty when `site` or non-empty `channels` is given.
    ///
    /// A sensor stands for its own site and the sites its capture channels are
    /// assigned to. If those differ, even one sensor alone makes the item
    /// `SITE_AMBIGUOUS`; give `site` or `channels` instead.
    ///
    /// An entry can also be an endpoint id. It gives the customer's one site
    /// in use, or else the site of the matching row of the network-to-site
    /// table as it is now, with the endpoint as `server`. With several
    /// entries, one endpoint without a site makes the item `NO_SITE`;
    /// otherwise entries at different sites make it `SITE_AMBIGUOUS`. An
    /// address outside the customer's internal networks is never refused
    /// because an endpoint has no site: its subject is `ip:<IP>`, and its
    /// `site` then means nothing.
    sensors: Option<Vec<String>>,
    /// The capture channels whose history selects the site. An unlisted
    /// channel uses its sensor's site, even with an empty input port. Null
    /// and empty mean none. Cannot be non-empty with `site` or non-empty
    /// `sensors`. A VLAN outside 0 to 65535 is `INVALID_CHANNEL`.
    channels: Option<Vec<ChannelMemberInput>>,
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
        let when = parse_when(self.at, self.from, self.to, "an item")?;
        let sensors = self.sensors.unwrap_or_default();
        let channels = self.channels.unwrap_or_default();
        if usize::from(self.site.is_some())
            + usize::from(!sensors.is_empty())
            + usize::from(!channels.is_empty())
            > 1
        {
            return Err(DaiResolveItemError::SiteAndSensors.into());
        }
        let channels = channels
            .into_iter()
            .map(|channel| {
                channel.into_member().map_err(|_| DaiResolveItemFailure {
                    code: DaiResolveItemErrorCode::InvalidChannel,
                    message: "channelVlan must be from 0 through 65535".to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(DaiResolveItem {
            site: self.site,
            sensors,
            channels,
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
    /// The item has no site token, non-empty sensors or channels and the
    /// customer is multi-site.
    SiteRequired,
    /// The item gives two or more of a site token, non-empty sensors and
    /// non-empty channels.
    SiteAndSensors,
    /// The channels, or the entries of `sensors`, do not agree on one
    /// site at the time or over the window. A single sensor does not either if
    /// one of its capture channels is assigned to another site than its own. If
    /// one of the endpoints has no site, the item is `NO_SITE` instead.
    SiteAmbiguous,
    /// The item has no site token and no site can be chosen for it: the
    /// customer has no site at all, a sensor (also that of a channel) has no
    /// history at the requested time and no default site exists, or `sensors` holds
    /// an endpoint id that gives none, because the endpoint is unknown or no
    /// row of the network-to-site table matches it and the address. Such an
    /// item is not answered from the default site. An address outside the
    /// customer's internal networks is never refused for an endpoint id
    /// without a site.
    NoSite,
    /// The window's `from` is after its `to`.
    InvertedWindow,
    /// A channel VLAN is outside 0 to 65535.
    InvalidChannel,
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
    /// The evidence for the site does not reach the time yet, the time lies in
    /// a range skipped by the catch-up limit, or the requested time or window
    /// overlaps a slot with observations left out because of a limit over many
    /// devices or the whole slot. A cut slot alone changes only an answer that
    /// would otherwise be `IP_SUBJECT`; device and ambiguous answers keep their
    /// kind.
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
    /// The MAC and the IPv6 address of a host, from the messages of IPv6 neighbor
    /// discovery, as `ARP_PAIR` has them for IPv4.
    NeighborDiscovery,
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
                DaiObservationKind::NeighborDiscovery => Self::NeighborDiscovery,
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
    local_devices: Arc<LocalDevices>,
    inner: Box<DaiResolveAnswer>,
}

/// The answer to one resolve item.
///
/// While the customer's `deviceAccountIdentification` is off, it is always an
/// IP subject: only `kind`, `subjectId`, `site`, `siteName` and `multiSite`
/// say something, every other field is null or empty.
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

    /// At most 16 accounts in all, each listed once with all its sources; null
    /// unless `withAccounts`. Accounts with a logon session open at the time or
    /// in the window come first, the latest session start first. The others
    /// follow by the newest evidence.
    ///
    /// A session that ended by a logoff counts as open until then. Any other
    /// counts until 10 hours after its start, or until its estimated end if
    /// that is earlier, because its logoff may have been missed; one without
    /// an end counts for the 10 hours. Only a device answer, an evidence gap
    /// on a device included, has accounts from sessions, those of all
    /// endpoints the device has now. IP subjects, declared shared addresses
    /// and ambiguous answers have none.
    ///
    /// For a device answer, also includes the address's account bindings, the
    /// device's account sessions and Kerberos and NTLM logons at the address
    /// while the device was bound there. Kerberos tickets in the log of a
    /// domain controller (`DC_KERBEROS`) count as logons at the address of
    /// their client, by the rules that hold for `KERBEROS`. For
    /// an IP subject, includes the address's account bindings and logons at
    /// times with no device bound there. At a declared shared address,
    /// includes account bindings only. An ambiguous answer has an empty list.
    /// Logons are read over [t − 10 hours, t] for a time and [from − 10 hours,
    /// to] for a window. While `deviceAccountIdentification` is off, the list
    /// is empty.
    async fn accounts(&self) -> Option<Vec<DaiResolvedAccount<'_>>> {
        resolved_accounts(self.inner.accounts.as_ref(), &self.local_devices)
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
    /// IP subject, and so is every answer while `deviceAccountIdentification`
    /// is off.
    async fn kind(&self) -> DaiSubjectKind {
        self.inner.kind.into()
    }

    /// The subject id the evidence so far gives, also for an evidence gap:
    /// `dev:<device id>` when it selects exactly one device, the current id
    /// after merges; otherwise `ip:<site token>/<IP>` for a multi-site
    /// customer and the IP in one of its Intranet or Gateway networks, else
    /// `ip:<IP>`. While `deviceAccountIdentification` is off, it never names a
    /// device.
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
    /// included; null otherwise, and while `deviceAccountIdentification` is
    /// off. The answer stays an IP subject in every other field.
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

    /// Whether the answer names a device but rests on an adapter that several
    /// computers share, such as a docking station, and the computer that used
    /// it could not be found. The activity may then be that of another
    /// computer.
    async fn shared_adapter(&self) -> bool {
        self.inner.shared_adapter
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
    /// A logon session: the account was logged on to a host of the device.
    LogonSession,
}

/// An account associated with the resolved subject.
struct DaiResolvedAccount<'a> {
    inner: &'a db::DaiResolvedAccount,
    local_devices: &'a LocalDevices,
}

#[Object]
impl DaiResolvedAccount<'_> {
    async fn account_id(&self) -> ID {
        ID(self.inner.account.to_string())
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

    /// The operator's decision if there is one, and otherwise whether a
    /// privileged group of a domain has the account. Being an administrator of
    /// the host does not count.
    async fn privileged(&self) -> bool {
        self.inner.privileged
    }

    async fn evidence_sources(&self) -> Vec<DaiAccountEvidenceSource> {
        self.inner
            .evidence_sources
            .iter()
            .copied()
            .map(Into::into)
            .collect()
    }
}

/// An endpoint id to resolve, at a time or over a closed window.
#[derive(InputObject)]
struct DaiResolveHostRequestInput {
    /// The endpoint id. One that is not a UUID is answered with
    /// `UNKNOWN_ENDPOINT`.
    endpoint_id: ID,
    /// The time; given alone, without `from` and `to`.
    at: Option<Timestamp>,
    /// The start of the window; given with `to` and without `at`.
    from: Option<Timestamp>,
    /// The end of the window, inclusive; given with `from` and without
    /// `at`.
    to: Option<Timestamp>,
}

impl DaiResolveHostRequestInput {
    /// Returns the item review-database takes, `None` for an id that can name
    /// no endpoint, or the request's error.
    ///
    /// The window is checked here, although review-database does so too, since
    /// a request with such an id never gets there.
    fn parse(self) -> Result<Option<DaiEndpointResolveItem>, DaiResolveItemFailure> {
        let when = parse_when(self.at, self.from, self.to, "a request")?;
        if let DaiResolveWhen::Window { from, to } = when
            && from > to
        {
            return Err(DaiResolveItemError::InvertedWindow { from, to }.into());
        }
        let endpoint: Option<Uuid> = self.endpoint_id.trim().parse().ok();
        Ok(endpoint.map(|endpoint| DaiEndpointResolveItem { endpoint, when }))
    }
}

/// The outcome of one request of `daiResolveHost`.
#[derive(Union)]
enum DaiResolveHostOutcome {
    Answer(DaiResolveHostAnswer),
    Error(DaiResolveItemFailure),
}

/// The kind of an answer for an endpoint.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum DaiResolveHostKind {
    /// The device that had the endpoint at the time or at the end of the
    /// window.
    Device,
    /// The endpoint does not exist, belongs to another customer or has no
    /// device, or the id is not a UUID. The answer does not tell these apart.
    /// A client then has to choose the subject itself, for example from the
    /// addresses in the event.
    UnknownEndpoint,
}

/// The answer to one request, whose device is boxed so that it does not make
/// every [`DaiResolveHostOutcome`] as large.
struct DaiResolveHostAnswer {
    /// `None` for an unknown endpoint.
    device: Option<Box<DaiResolvedEndpoint>>,
    classification: Option<DaiResolvedClassification>,
    accounts: Option<Vec<db::DaiResolvedAccount>>,
    local_devices: Arc<LocalDevices>,
}

/// The answer for an endpoint id. For `UNKNOWN_ENDPOINT` the lists are empty,
/// `accounts` only with `withAccounts`, and every other field but `kind` is
/// null.
#[Object]
impl DaiResolveHostAnswer {
    async fn kind(&self) -> DaiResolveHostKind {
        if self.device.is_some() {
            DaiResolveHostKind::Device
        } else {
            DaiResolveHostKind::UnknownEndpoint
        }
    }

    /// `dev:<device id>`, with the id of `deviceId`.
    async fn subject_id(&self) -> Option<&str> {
        self.device.as_ref().map(|device| device.subject.as_str())
    }

    /// The current id of the device that had the endpoint at the time or at
    /// the end of the window: after a merge, that of the surviving device.
    async fn device_id(&self) -> Option<ID> {
        self.device
            .as_ref()
            .map(|device| ID(device.device.to_string()))
    }

    /// The representative name the device has now; null also if it has none.
    async fn device_name(&self) -> Option<&str> {
        self.device.as_ref()?.device_name.as_deref()
    }

    /// The token of the site where the endpoint's addresses were at the time
    /// or in the window. Null if no site is known or there were several; a
    /// null `site` is not the default site, which has its own token.
    async fn site(&self) -> Option<&str> {
        self.device.as_ref()?.site.as_deref()
    }

    /// The display name of `site`; null without a `site`, at the default site
    /// and for a customer that is not multi-site.
    async fn site_name(&self) -> Option<&str> {
        self.device.as_ref()?.site_name.as_deref()
    }

    /// `HIGH`, unless it is in doubt which machine the endpoint id is of. It
    /// is `LOW` if
    ///
    /// - the endpoint's key counts as duplicated at the time of the call. It
    ///   does until 24 hours after the last event that showed two machines
    ///   using it. After that, it is still `LOW` for a time, or a window with a
    ///   time, in those last 24 hours; or
    /// - one of the endpoint's identifiers has a conflict that was not
    ///   dismissed.
    async fn certainty(&self) -> Option<DaiCertainty> {
        self.device.as_ref().map(|device| device.certainty.into())
    }

    /// `ENDPOINT_REPORT` alone; empty for `UNKNOWN_ENDPOINT`.
    async fn evidence_sources(&self) -> Vec<DaiEvidenceSource> {
        self.device
            .iter()
            .flat_map(|device| &device.evidence_sources)
            .copied()
            .map(Into::into)
            .collect()
    }

    /// At most 16 accounts in all, each listed once with all its sources; null
    /// unless `withAccounts`. Accounts with a logon session open at the time or
    /// in the window come first, the latest session start first. The others
    /// follow by the newest evidence.
    ///
    /// A session that ended by a logoff counts as open until then. Any other
    /// counts until 10 hours after its start, or until its estimated end if
    /// that is earlier, because its logoff may have been missed; one without
    /// an end counts for the 10 hours. The sessions are those of all endpoints
    /// the device has now and of the endpoint asked about.
    ///
    /// The others are the accounts of the device's RADIUS sessions. Evidence
    /// that only names an address is not used.
    async fn accounts(&self) -> Option<Vec<DaiResolvedAccount<'_>>> {
        resolved_accounts(self.accounts.as_ref(), &self.local_devices)
    }

    /// The device's reliable classification now, not at the time asked about;
    /// set for every `DEVICE` answer, even when no value is reliable.
    async fn classification(&self) -> Option<&DaiResolvedClassification> {
        self.classification.as_ref()
    }

    /// The criticality the device has now, not at the time asked about. Null
    /// for a `DEVICE` answer means that no operator set one, which is not the
    /// same as `NORMAL`.
    async fn criticality(&self) -> Option<DaiCriticality> {
        self.device.as_ref()?.criticality.map(Into::into)
    }

    /// The checks the device matches now, as of their last evaluation and not
    /// at the time asked about, in the order of `DaiCheckKind`, without those
    /// that are off. Empty also for `UNKNOWN_ENDPOINT`.
    async fn checks(&self) -> Vec<DaiCheckKind> {
        self.device
            .iter()
            .flat_map(|device| &device.checks)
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

    /// The causes of missing or incomplete evidence; empty if there are none.
    /// `DaiObservationsLeftOut` can also be present for a device answer, whose
    /// certainty is then low, or an ambiguous answer.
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

    /// Whether the binding rests on an adapter that several computers share,
    /// such as a docking station, and the computer that used it could not be
    /// found.
    async fn shared_adapter(&self) -> bool {
        self.inner.shared_adapter
    }

    /// Whether the address is from a `DHCPv6` lease, but which device has it was
    /// found through neighbor discovery. The answer is then less certain than
    /// for other leases.
    async fn device_by_ndp(&self) -> bool {
        self.inner.device_by_ndp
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

/// A cause of missing or incomplete evidence in a resolve answer, including
/// evidence gaps, device answers with low certainty and ambiguous answers.
#[derive(Union)]
#[graphql(name = "DaiGapCause")]
enum DaiEvidenceGapCause {
    AfterComparedTime(DaiAfterComparedTime),
    SkippedByCatchup(DaiSkippedByCatchup),
    ObservationsLeftOut(DaiObservationsLeftOut),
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
            DaiGapCause::ObservationsLeftOut {
                sensor,
                kind,
                start,
                end,
                left_out,
            } => Self::ObservationsLeftOut(DaiObservationsLeftOut {
                sensor: sensor.clone(),
                kind: (*kind).into(),
                start: timestamp(*start),
                end: timestamp(*end),
                left_out: StringNumber(*left_out),
            }),
        }
    }
}

/// The time or window overlaps slots with observations left out because of a
/// limit over many devices or the whole slot. The count is approximate because
/// an observation can be counted more than once.
#[derive(async_graphql::SimpleObject)]
struct DaiObservationsLeftOut {
    sensor: String,
    kind: DaiObservationKind,
    /// The start of the first overlapping slot.
    start: Timestamp,
    /// The end of the last overlapping slot, exclusive.
    end: Timestamp,
    /// The approximate number of observations left out because of a limit over
    /// many devices or the whole slot. An observation can be counted more than
    /// once.
    left_out: StringNumber<u64>,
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

    #[tokio::test]
    async fn left_out_observations_preserve_the_gap_and_large_count() {
        struct Query(DaiGapCause);

        #[Object]
        impl Query {
            async fn cause(&self) -> DaiEvidenceGapCause {
                (&self.0).into()
            }
        }

        let schema = async_graphql::Schema::new(
            Query(DaiGapCause::ObservationsLeftOut {
                sensor: "sensor.example".to_string(),
                kind: Kind::DhcpLease,
                start: 1_000_000_001,
                end: 61_000_000_002,
                left_out: u64::MAX,
            }),
            async_graphql::EmptyMutation,
            async_graphql::EmptySubscription,
        );
        let response = schema.execute(
            "{ cause { __typename ... on DaiObservationsLeftOut { sensor kind start end leftOut } } }",
        ).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap(),
            serde_json::json!({
                "cause": {
                    "__typename": "DaiObservationsLeftOut",
                    "sensor": "sensor.example",
                    "kind": "DHCP_LEASE",
                    "start": "1970-01-01T00:00:01.000000001Z",
                    "end": "1970-01-01T00:01:01.000000002Z",
                    "leftOut": u64::MAX.to_string(),
                }
            })
        );
    }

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
            (
                Kind::NeighborDiscovery,
                DaiEvidenceSource::NeighborDiscovery,
            ),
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
