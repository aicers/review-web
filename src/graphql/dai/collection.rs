//! The collection status of device identification, the last receipts of each
//! sensor and the candidate unregistered ranges.

use async_graphql::{Context, Enum, Object, Result, SimpleObject, StringNumber, types::ID};
use ipnet::IpNet;
use review_database::{
    DaiCatchupGap, DaiCollectionStatus, DaiCursorLag, DaiCutSlots, DaiDailyCount, DaiIgnoredRange,
    DaiKindReceipt, DaiRangeCandidate, DaiSensorCollection, DaiSiteCollection,
};

use super::{
    DaiObservationKind, accessible_customer, dai_refusal, request_time, timestamp,
    writable_customer,
};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

/// The number of nanoseconds in a second.
const NANOS_PER_SEC: i64 = 1_000_000_000;
/// The number of seconds in a day.
const SECS_PER_DAY: i64 = 86_400;

#[derive(Default)]
pub(super) struct DaiCollectionQuery;

#[Object]
impl DaiCollectionQuery {
    /// The customer's device identification collection status now.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_collection_status(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<DaiCollection> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let inner = store
            .dai_collection_status(customer_id, now)
            .map_err(dai_refusal)?;
        Ok(DaiCollection { inner })
    }

    /// When each of the customer's current sensors last stored an observation of
    /// each kind for this customer, ordered by sensor name and then by kind.
    ///
    /// A sensor and kind without a receipt has no entry. Only receipts for this
    /// customer count, so a sensor that moved from another customer has none
    /// until it sends again; one that comes back has its earlier ones, as far
    /// as no other customer's have replaced them. It answers whether or not
    /// device identification is on, and does not tell whether a receipt was to
    /// be expected.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_sensor_kind_receipts(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Vec<DaiSensorKindReceipt>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_sensor_kind_receipts(customer_id)
            .map_err(dai_refusal)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// The customer's candidate unregistered ranges now, the ignored ones left
    /// out: ranges that sensors saw or endpoints reported addresses of, or that
    /// routers advertised, but that are not in the customer's networks.
    ///
    /// A range is a candidate if one kind of evidence alone has it on at least
    /// 3 of the last 14 complete UTC dates, the window. The fields of a
    /// candidate cover all its evidence in the window, also that below this
    /// threshold.
    ///
    /// A range of public addresses can be a candidate, but only from
    /// `ROUTER_ADVERTISEMENT`, `DC_LOG` or `HOST_STATE`. While device identification
    /// is off, only `SENSOR` and `ROUTER_ADVERTISEMENT` count.
    ///
    /// An advertised range may belong to an internet provider, so it should be
    /// checked before it is registered.
    ///
    /// A candidate is accepted by adding it to the customer's networks with
    /// `replaceCustomerNetworks`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_range_candidates(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Vec<DaiRangeCandidateEntry>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_range_candidates(customer_id, now)
            .map_err(dai_refusal)?
            .into_iter()
            .map(|inner| DaiRangeCandidateEntry { inner })
            .collect())
    }

    /// The ranges the customer ignores, ordered by range.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_ignored_ranges(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Vec<DaiIgnoredRangeEntry>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_ignored_ranges(customer_id)
            .map_err(dai_refusal)?
            .into_iter()
            .map(|inner| DaiIgnoredRangeEntry { inner })
            .collect())
    }
}

#[derive(Default)]
pub(super) struct DaiCollectionMutation;

#[Object]
impl DaiCollectionMutation {
    /// Ignores the candidate range `range` for the customer, recording the
    /// time and `account`, and returns the range normalized to its network
    /// address.
    ///
    /// `account` is the account name of the user who ignores the range, as
    /// the caller knows it; it is stored trimmed, and an empty one is
    /// refused. Ignoring a range already ignored changes nothing.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn ignore_dai_range_candidate(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        range: String,
        account: String,
    ) -> Result<String> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let range = parse_range(&range)?;
        let account = account.trim();
        if account.is_empty() {
            return Err("the account that ignores the range must not be empty".into());
        }
        let now = request_time(ctx)?;
        let range = store
            .ignore_dai_range(customer_id, range, account, now)
            .map_err(dai_refusal)?;
        Ok(range.to_string())
    }

    /// Stops ignoring the range `range` for the customer, and returns
    /// whether it was ignored.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn unignore_dai_range_candidate(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        range: String,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let range = parse_range(&range)?;
        store
            .unignore_dai_range(customer_id, range)
            .map_err(dai_refusal)
    }
}

/// Parses `text` as an IP network.
fn parse_range(text: &str) -> Result<IpNet> {
    text.trim()
        .parse()
        .map_err(|_| format!("range {text:?} is not an IP network").into())
}

/// Returns the UTC date `date`, days since the UNIX epoch, as `YYYY-MM-DD`.
pub(super) fn date_text(date: i32) -> Result<String> {
    let start = jiff::Timestamp::from_second(i64::from(date) * SECS_PER_DAY)
        .map_err(|_| format!("date {date} is outside the supported range"))?;
    Ok(start.strftime("%Y-%m-%d").to_string())
}

/// The customer's collection status.
struct DaiCollection {
    inner: DaiCollectionStatus,
}

#[Object(name = "DaiCollectionStatus")]
impl DaiCollection {
    /// Each stored site, in token order.
    async fn sites(&self) -> Vec<DaiSiteCollectionEntry<'_>> {
        self.inner
            .sites
            .iter()
            .map(|inner| DaiSiteCollectionEntry { inner })
            .collect()
    }

    /// Each sensor of the customer, in name order.
    async fn sensors(&self) -> Vec<DaiSensorCollectionEntry<'_>> {
        self.inner
            .sensors
            .iter()
            .map(|inner| DaiSensorCollectionEntry { inner })
            .collect()
    }

    /// The catch-up gaps of the customer's sensors still stored, ordered by
    /// sensor, kind and start.
    async fn catchup_gaps(&self) -> Vec<DaiCatchupGapEntry<'_>> {
        self.inner
            .catchup_gaps
            .iter()
            .map(|inner| DaiCatchupGapEntry { inner })
            .collect()
    }

    /// The slots with observations left out in the last 30 days, joined into
    /// ranges. Adjacent slots of the same sensor and kind are joined only when
    /// all have `leftOut` above zero or all have it zero, so adjacent ranges can
    /// remain separate. `leftOut` counts observations left out because of a
    /// limit over many devices or the whole slot; `leftOutOneDevice` counts those
    /// left out because one device had too many. The counts are approximate
    /// because an observation can be counted more than once.
    async fn cut_slots(&self) -> DaiCutSlotRanges<'_> {
        DaiCutSlotRanges {
            ranges: &self.inner.cut_slots,
            more: self.inner.has_more_cut_slots,
        }
    }

    /// The slots skipped by the catch-up limit, per date.
    async fn skipped_by_catchup(&self) -> Result<Vec<DaiDateCount>> {
        daily(&self.inner.skipped_by_catchup)
    }

    /// The relay DHCP observations whose site could not be determined, per
    /// date.
    async fn relay_site_unknown(&self) -> Result<Vec<DaiDateCount>> {
        daily(&self.inner.relay_site_unknown)
    }

    /// The observations filtered at receipt, per date.
    async fn filtered_at_receipt(&self) -> Result<Vec<DaiDateCount>> {
        daily(&self.inner.filtered_at_receipt)
    }

    /// The observations deleted before they were applied, per date.
    async fn not_applied(&self) -> Result<Vec<DaiDateCount>> {
        daily(&self.inner.not_applied)
    }

    /// The devices not created because a site reached its hourly cap on devices
    /// created from MACs that sensors saw, by ARP or by neighbor discovery, per
    /// UTC date.
    async fn arp_device_cap_exceeded(&self) -> Result<Vec<DaiDateCount>> {
        daily(&self.inner.arp_device_cap_exceeded)
    }

    /// The number of account creation attempts the server's daily account cap
    /// refused on each UTC date, in date then server IP order. These are not
    /// distinct accounts: repeated refusals for the same name count each time.
    async fn account_cap_exceeded(&self) -> Result<Vec<DaiServerDateCount>> {
        self.inner
            .account_cap_exceeded
            .iter()
            .map(|count| {
                Ok(DaiServerDateCount {
                    date: date_text(count.date)?,
                    server_ip: count.server_ip.to_string(),
                    count: StringNumber(count.count),
                })
            })
            .collect()
    }

    /// The number of candidate unregistered ranges.
    async fn candidate_ranges(&self) -> StringNumber<usize> {
        StringNumber(self.inner.candidate_ranges)
    }
}

struct DaiCutSlotRanges<'a> {
    ranges: &'a [DaiCutSlots],
    more: bool,
}

/// Ranges of slots with observations left out because of limits.
#[Object]
impl DaiCutSlotRanges<'_> {
    /// The ranges with the newest end first, then by sensor and kind.
    async fn ranges(&self) -> Vec<DaiCutSlotRange<'_>> {
        self.ranges
            .iter()
            .map(|inner| DaiCutSlotRange { inner })
            .collect()
    }

    /// Whether there are more ranges than those returned.
    async fn more(&self) -> bool {
        self.more
    }
}

struct DaiCutSlotRange<'a> {
    inner: &'a DaiCutSlots,
}

/// Consecutive five-minute slots of a sensor and kind with observations left
/// out, `[start, end)`. All slots have `leftOut` above zero or all have it zero.
/// `leftOut` counts observations left out because of a limit over many devices
/// or the whole slot; `leftOutOneDevice` counts those left out because one device
/// had too many. The counts are approximate because an observation can be
/// counted more than once.
#[Object]
impl DaiCutSlotRange<'_> {
    async fn sensor(&self) -> &str {
        &self.inner.sensor
    }

    async fn kind(&self) -> DaiObservationKind {
        self.inner.kind.into()
    }

    /// The start of the first slot.
    async fn start(&self) -> Timestamp {
        timestamp(self.inner.start)
    }

    /// The end of the last slot, exclusive.
    async fn end(&self) -> Timestamp {
        timestamp(self.inner.end)
    }

    /// The approximate number of observations left out because of a limit over
    /// many devices or the whole slot. An observation can be counted more than
    /// once.
    async fn left_out(&self) -> StringNumber<u64> {
        StringNumber(self.inner.left_out)
    }

    /// The approximate number of observations left out because one device had
    /// too many. An observation can be counted more than once.
    async fn left_out_one_device(&self) -> StringNumber<u64> {
        StringNumber(self.inner.left_out_one_device)
    }
}

/// A count of a UTC date.
#[derive(SimpleObject)]
pub(super) struct DaiDateCount {
    /// The UTC date, as `YYYY-MM-DD`.
    date: String,
    count: StringNumber<u64>,
}

/// A server's count on a UTC date.
#[derive(SimpleObject)]
struct DaiServerDateCount {
    /// The UTC date, as `YYYY-MM-DD`.
    date: String,
    server_ip: String,
    count: StringNumber<u64>,
}

pub(super) fn daily(counts: &[DaiDailyCount]) -> Result<Vec<DaiDateCount>> {
    counts
        .iter()
        .map(|count| {
            Ok(DaiDateCount {
                date: date_text(count.date)?,
                count: StringNumber(count.count),
            })
        })
        .collect()
}

/// The collection state of a site.
struct DaiSiteCollectionEntry<'a> {
    inner: &'a DaiSiteCollection,
}

#[Object(name = "DaiSiteCollection")]
impl DaiSiteCollectionEntry<'_> {
    /// The site's active query configuration, progress and counts.
    async fn active_query(&self) -> super::active_query::DaiSiteActiveQuery<'_> {
        super::active_query::DaiSiteActiveQuery {
            inner: &self.inner.active_query,
        }
    }

    /// The site token.
    async fn site(&self) -> &str {
        &self.inner.site
    }

    /// The latest receipt of each of DHCP, Kerberos and NTLM, and of each of
    /// ARP, RADIUS and `DHCPv6` the customer has on, in that order. For every
    /// kind and sensor, see `daiSensorKindReceipts`.
    async fn receipts(&self) -> Vec<DaiReceiptEntry<'_>> {
        self.inner
            .receipts
            .iter()
            .map(|inner| DaiReceiptEntry { inner })
            .collect()
    }

    /// The site's sensors left out of the evidence gap because they
    /// received no record in the last 24 hours, in name order.
    async fn quiet_sensors(&self) -> &[String] {
        &self.inner.quiet_sensors
    }

    /// The sensor and kind pairs of the site left out of the evidence gap
    /// because their first send has not finished.
    async fn unsent_pairs(&self) -> Vec<DaiSensorKind> {
        self.inner
            .unsent_pairs
            .iter()
            .map(|(sensor, kind)| DaiSensorKind {
                sensor: sensor.clone(),
                kind: (*kind).into(),
            })
            .collect()
    }
}

/// A sensor and an observation kind.
#[derive(SimpleObject)]
struct DaiSensorKind {
    sensor: String,
    kind: DaiObservationKind,
}

/// When a sensor last stored an observation of a kind for the customer.
#[derive(SimpleObject)]
struct DaiSensorKindReceipt {
    sensor: String,
    kind: DaiObservationKind,
    /// The time the observations were stored.
    time: Timestamp,
}

impl From<review_database::DaiSensorKindReceipt> for DaiSensorKindReceipt {
    fn from(inner: review_database::DaiSensorKindReceipt) -> Self {
        Self {
            sensor: inner.sensor,
            kind: inner.kind.into(),
            time: timestamp(inner.time),
        }
    }
}

/// The latest receipt of a kind's observations at a site.
struct DaiReceiptEntry<'a> {
    inner: &'a DaiKindReceipt,
}

#[Object(name = "DaiKindReceipt")]
impl DaiReceiptEntry<'_> {
    async fn kind(&self) -> DaiObservationKind {
        self.inner.kind.into()
    }

    /// The latest time a send carrying observations of the kind finished for
    /// one of the site's sensors; null if none ever did. Only receipts for this
    /// customer count, so a sensor that moved from another customer has none
    /// until it sends again; one that comes back has its earlier ones, as far
    /// as no other customer's have replaced them.
    async fn time(&self) -> Option<Timestamp> {
        self.inner.time.map(timestamp)
    }

    /// The sensor of that send.
    async fn sensor(&self) -> Option<&str> {
        self.inner.sensor.as_deref()
    }
}

/// The collection state of a sensor.
struct DaiSensorCollectionEntry<'a> {
    inner: &'a DaiSensorCollection,
}

#[Object(name = "DaiSensorCollection")]
impl DaiSensorCollectionEntry<'_> {
    async fn sensor(&self) -> &str {
        &self.inner.sensor
    }

    /// The current site of the sensor itself, regardless of the sites of its
    /// listed channels; null if the customer has no default site.
    async fn site(&self) -> Option<&str> {
        self.inner.site.as_deref()
    }

    /// The time of the last record received from the sensor for this customer.
    async fn last_record_time(&self) -> Option<Timestamp> {
        self.inner.last_record_time.map(timestamp)
    }

    /// The cursor of each kind with one, in kind order.
    async fn cursors(&self) -> Vec<DaiCursorEntry<'_>> {
        self.inner
            .cursors
            .iter()
            .map(|inner| DaiCursorEntry { inner })
            .collect()
    }
}

/// The cursor of a sensor's kind and how far it lags.
struct DaiCursorEntry<'a> {
    inner: &'a DaiCursorLag,
}

#[Object(name = "DaiCursorLag")]
impl DaiCursorEntry<'_> {
    async fn kind(&self) -> DaiObservationKind {
        self.inner.kind.into()
    }

    /// The slot boundary up to which every slot of the kind is stored.
    async fn cursor(&self) -> Timestamp {
        timestamp(self.inner.cursor)
    }

    /// Now minus the cursor, in whole seconds.
    async fn lag_secs(&self) -> StringNumber<i64> {
        StringNumber(self.inner.lag / NANOS_PER_SEC)
    }
}

/// A range a sensor's kind skipped by the catch-up limit, `[start, end)`.
struct DaiCatchupGapEntry<'a> {
    inner: &'a DaiCatchupGap,
}

#[Object(name = "DaiCatchupGap")]
impl DaiCatchupGapEntry<'_> {
    async fn sensor(&self) -> &str {
        &self.inner.sensor
    }

    async fn kind(&self) -> DaiObservationKind {
        self.inner.kind.into()
    }

    async fn start(&self) -> Timestamp {
        timestamp(self.inner.start)
    }

    /// The end, exclusive.
    async fn end(&self) -> Timestamp {
        timestamp(self.inner.end)
    }
}

/// The kind of evidence that shows that a customer uses a range.
/// All but `SENSOR` and `ROUTER_ADVERTISEMENT` are host evidence, which endpoints
/// report.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiRangeCandidateEvidence")]
enum DaiRangeEvidence {
    /// Addresses seen by a sensor.
    Sensor,
    /// Addresses of clients in the logs of domain controllers.
    DcLog,
    /// Remote addresses of successful logons to Windows and Linux hosts.
    Logon,
    /// A server's own addresses.
    HostState,
    /// Prefixes that routers advertised in IPv6 router advertisements a sensor
    /// saw, public ones included. Its `count` is of (sensor, date) values.
    RouterAdvertisement,
}

/// How much evidence of one kind a candidate range has.
#[derive(SimpleObject)]
struct DaiRangeEvidenceCount {
    evidence: DaiRangeEvidence,
    /// For `SENSOR` and `ROUTER_ADVERTISEMENT`, the number of (sensor, date)
    /// values of the range in the window; for every other kind, the number of
    /// dates of the window it has the range on.
    count: StringNumber<u64>,
}

/// A candidate unregistered range of a customer.
///
/// Its fields cover all evidence of the range in the last 14 complete UTC
/// dates, the window.
struct DaiRangeCandidateEntry {
    inner: DaiRangeCandidate,
}

#[Object(name = "DaiRangeCandidate")]
impl DaiRangeCandidateEntry {
    /// The range, as a network address.
    async fn range(&self) -> String {
        self.inner.range.to_string()
    }

    /// The largest number of distinct addresses in the range on one date of the
    /// window, of one sensor or of one kind of host evidence.
    /// `ROUTER_ADVERTISEMENT` is left out, so it is 0 for a range with no other
    /// evidence.
    async fn seen_addrs(&self) -> StringNumber<u64> {
        StringNumber(self.inner.seen_addrs)
    }

    /// Whether `seenAddrs` is a lower bound.
    async fn seen_addrs_at_least(&self) -> bool {
        self.inner.seen_addrs_at_least
    }

    /// The largest number of routers one sensor saw advertise the range on one
    /// date of the window; 0 without `ROUTER_ADVERTISEMENT`.
    async fn router_count(&self) -> StringNumber<u64> {
        StringNumber(self.inner.router_count)
    }

    /// How much evidence of each kind the range has: always the five kinds, in
    /// the order of `DaiRangeEvidence`, also those with a `count` of 0.
    async fn values(&self) -> Vec<DaiRangeEvidenceCount> {
        self.inner
            .values
            .iter()
            .map(|(&evidence, &count)| DaiRangeEvidenceCount {
                evidence: evidence.into(),
                count: StringNumber(count),
            })
            .collect()
    }

    /// The first UTC date of the window with any evidence, as `YYYY-MM-DD`.
    async fn first_date(&self) -> Result<String> {
        date_text(self.inner.first_date)
    }

    /// The last UTC date of the window with any evidence, as `YYYY-MM-DD`.
    async fn last_date(&self) -> Result<String> {
        date_text(self.inner.last_date)
    }

    /// The tokens of the sites of the evidence, sorted: those of the
    /// contributing sensors and their listed channels, and those decided for
    /// the addresses of host evidence. An address whose site could not be
    /// decided adds none, not even the default site; see `siteUnknown`.
    async fn sites(&self) -> &[String] {
        &self.inner.sites
    }

    /// Whether the site of at least one address from host evidence could not be
    /// decided. `sites` can have entries at the same time.
    ///
    /// The network-to-site table decides the sites of such addresses. This can
    /// stay true after the table was completed (`replaceDaiNetworkSites`), until
    /// the earlier dates have left the window.
    async fn site_unknown(&self) -> bool {
        self.inner.site_unknown
    }

    /// Whether the range lies within `100.64.0.0/10`.
    async fn cgnat(&self) -> bool {
        self.inner.cgnat
    }
}

/// A range a customer ignores.
struct DaiIgnoredRangeEntry {
    inner: DaiIgnoredRange,
}

#[Object(name = "DaiIgnoredRange")]
impl DaiIgnoredRangeEntry {
    /// The range, as a network address.
    async fn range(&self) -> String {
        self.inner.range.to_string()
    }

    /// When it was ignored.
    async fn ignored_at(&self) -> Timestamp {
        timestamp(self.inner.ignored_at)
    }

    /// The name of the account that ignored it.
    async fn account(&self) -> &str {
        &self.inner.account
    }
}
