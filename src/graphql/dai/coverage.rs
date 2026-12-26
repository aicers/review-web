//! The coverage of each site of a customer: the share of its active IPs that
//! resolves to a device, with its daily counts and its alert, and the IPv6
//! networks it leaves out because sensors see too little evidence there.
//!
//! The embedding application runs the evaluations that store the counts of a
//! day and move the alert; nothing here does.

use async_graphql::{Context, Enum, Object, Result, SimpleObject, StringNumber, types::ID};
use review_database as db;

use super::{accessible_customer, dai_refusal, request_time, timestamp, utc_date};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

#[derive(Default)]
pub(super) struct DaiCoverageQuery;

#[Object]
impl DaiCoverageQuery {
    /// The coverage of each of the customer's sites: the share of its active
    /// IP addresses that resolves to a device, now and on the last 30 days,
    /// with the alert of a low one. `DaiCoverageCounts` tells which active
    /// addresses do not count.
    ///
    /// The alert of a site opens when `percent` is below `alertPercent` in
    /// three evaluations in a row, which run about once an hour. It closes
    /// when `percent` is at least 5 points above `alertPercent`, at most 100.
    /// An evaluation with a `base` below 20 counts as if it had not happened:
    /// it neither adds to the three nor starts them over, and an open alert
    /// stays open.
    ///
    /// Changing `coverageAlertPercent` or turning device identification on
    /// forgets the alert and the evaluations counted so far. If the coverage
    /// is still low, the alert opens again only after three new evaluations.
    /// None count in the 7 days after device identification is turned on.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_coverage(&self, ctx: &Context<'_>, customer_id: ID) -> Result<DaiCoverage> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        store
            .dai_coverage(customer_id, now)
            .map_err(dai_refusal)?
            .try_into()
    }

    /// The coverage of the networks of a site, /24 for IPv4 and /64 for IPv6,
    /// counted over the 24 hours up to the request.
    ///
    /// At most 256 networks are returned, the lowest coverage first, then the
    /// larger `base`, then by network. An IPv4 network whose addresses are all
    /// `accountOnly` or `shared` has no coverage and comes after those that
    /// have one. IPv6 networks that are not `VISIBLE` are left out;
    /// `daiIpv6Networks` lists them. A site the customer does not have gives an
    /// empty list.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_coverage_subnets(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(desc = "The site token.")] site: String,
    ) -> Result<Vec<DaiCoverageSubnet>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_coverage_subnets(customer_id, &site, now)
            .map_err(dai_refusal)?
            .into_iter()
            .map(|subnet| DaiCoverageSubnet {
                network: subnet.network.to_string(),
                counts: subnet.counts.into(),
            })
            .collect())
    }

    /// The /64 IPv6 networks of a site that have active addresses, those seen in
    /// the 24 hours up to the request, but are not `VISIBLE`. The coverage counts
    /// their addresses only as `ipv6NotVisible`, `shared` or `accountOnly`.
    ///
    /// At most 256 networks are returned, those with the most addresses of
    /// `activeCount` that are not in `boundCount` first, then by network. A site
    /// the customer does not have gives an empty list. It answers whether or not
    /// device identification is on.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_ipv6_networks(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(desc = "The site token.")] site: String,
    ) -> Result<Vec<DaiIpv6Network>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_ipv6_networks(customer_id, &site, now)
            .map_err(dai_refusal)?
            .into_iter()
            .map(Into::into)
            .collect())
    }
}

/// Whether sensors see which devices have the addresses of a /64 IPv6 network of
/// a site.
///
/// It is decided from the addresses of the network active in the last 24 hours,
/// leaving out those that are shared, account only, resolved by an endpoint's
/// report, or resolved only by a fixed IP. An address is bound here if a `DHCPv6`
/// lease or neighbor discovery bound it to a device when it was last seen.
/// `activeCount` of `DaiIpv6Network` is the number of addresses counted, and
/// `boundCount` that of the bound ones.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiIpv6Visibility")]
pub(super) enum DaiIpv6Visibility {
    /// At least half of the addresses were bound, and at least one.
    Visible,
    /// Fewer than half of the addresses were bound, but at least one.
    Partial,
    /// None of the addresses was bound, also if no address is left to count.
    None,
}

/// A /64 IPv6 network of a site with active addresses that is not `VISIBLE`.
#[derive(SimpleObject)]
struct DaiIpv6Network {
    /// The site token.
    site: String,
    /// The /64 network, in CIDR notation.
    network: String,
    /// `PARTIAL` or `NONE`.
    visibility: DaiIpv6Visibility,
    /// The number of addresses counted: those active in the last 24 hours, without
    /// those that are shared, account only, resolved by an endpoint's report, or
    /// resolved only by a fixed IP.
    active_count: StringNumber<u64>,
    /// The number of these addresses that a `DHCPv6` lease or neighbor discovery
    /// bound to a device when they were last seen.
    bound_count: StringNumber<u64>,
}

impl From<db::DaiIpv6Network> for DaiIpv6Network {
    fn from(inner: db::DaiIpv6Network) -> Self {
        Self {
            site: inner.site,
            network: inner.network.to_string(),
            visibility: inner.visibility.into(),
            active_count: StringNumber(inner.active_count),
            bound_count: StringNumber(inner.bound_count),
        }
    }
}

/// The coverage of a customer's sites.
#[derive(SimpleObject)]
struct DaiCoverage {
    /// The customer's `coverageAlertPercent`: the percent below which the
    /// coverage of a site is low, 50 by default; 0 while the alert is turned
    /// off.
    alert_percent: u8,
    /// Every site the customer has, in token order.
    sites: Vec<DaiSiteCoverage>,
}

impl TryFrom<db::DaiCoverage> for DaiCoverage {
    type Error = async_graphql::Error;

    fn try_from(inner: db::DaiCoverage) -> Result<Self> {
        Ok(Self {
            alert_percent: inner.threshold,
            sites: inner
                .sites
                .into_iter()
                .map(TryInto::try_into)
                .collect::<Result<_>>()?,
        })
    }
}

/// The coverage of a site.
#[derive(SimpleObject)]
struct DaiSiteCoverage {
    /// The site token.
    site: String,
    /// The counts of the 24 hours up to the request.
    counts: DaiCoverageCounts,
    /// When the coverage alert of the site opened; null if it is not open.
    alert_since: Option<Timestamp>,
    /// The stored days of the last 30 UTC dates, today included, oldest
    /// first. A date without a stored count is left out.
    days: Vec<DaiCoverageDay>,
}

impl TryFrom<db::DaiSiteCoverage> for DaiSiteCoverage {
    type Error = async_graphql::Error;

    fn try_from(inner: db::DaiSiteCoverage) -> Result<Self> {
        Ok(Self {
            site: inner.site,
            counts: inner.counts.into(),
            alert_since: inner.low_since.map(timestamp),
            days: inner
                .days
                .into_iter()
                .map(|day| {
                    Ok(DaiCoverageDay {
                        date: utc_date(day.date.into())?,
                        counts: day.counts.into(),
                    })
                })
                .collect::<Result<_>>()?,
        })
    }
}

/// The counts of a site on a UTC date.
#[derive(SimpleObject)]
struct DaiCoverageDay {
    /// The UTC date, as `YYYY-MM-DD`.
    date: String,
    /// The counts at the last evaluation of the date.
    counts: DaiCoverageCounts,
}

/// The coverage of a network of a site.
#[derive(SimpleObject)]
struct DaiCoverageSubnet {
    /// A /24 IPv4 network, or a /64 IPv6 network that is `VISIBLE`.
    network: String,
    counts: DaiCoverageCounts,
}

/// The active IP addresses of a site or a network, those seen within 24
/// hours, by what they resolve to. Each is in exactly one of `dhcp`,
/// `dhcpv6`, `arp`, `ndp`, `radius`, `endpoint`, `fixedIp`, `unresolved`,
/// `accountOnly`, `shared` and `ipv6NotVisible`.
#[derive(SimpleObject)]
struct DaiCoverageCounts {
    /// The coverage: `resolved` of `base`, as a percent rounded down; null if
    /// `base` is 0.
    percent: Option<u8>,
    /// `resolved` plus `unresolved`: the addresses expected to resolve to a
    /// device. Those of `accountOnly`, `shared` and `ipv6NotVisible` are outside it.
    base: StringNumber<u64>,
    /// The sum of `dhcp`, `dhcpv6`, `arp`, `ndp`, `radius`, `endpoint` and
    /// `fixedIp`: the addresses that resolve to a device, without those of
    /// `ipv6NotVisible`.
    resolved: StringNumber<u64>,
    /// Resolved by a DHCP lease.
    dhcp: StringNumber<u64>,
    /// Resolved by a `DHCPv6` lease.
    dhcpv6: StringNumber<u64>,
    /// Resolved by ARP.
    arp: StringNumber<u64>,
    /// Resolved by IPv6 neighbor discovery.
    ndp: StringNumber<u64>,
    /// Resolved by a RADIUS session.
    radius: StringNumber<u64>,
    /// Resolved by the report of an endpoint that has the address.
    endpoint: StringNumber<u64>,
    /// Resolved only because an operator fixed the address to a device.
    fixed_ip: StringNumber<u64>,
    /// Resolved to neither a device nor an account.
    unresolved: StringNumber<u64>,
    /// Resolved to an account only, such as an address of a VPN pool. Not
    /// expected to resolve to a device, and outside `base`.
    account_only: StringNumber<u64>,
    /// Declared shared by an operator. Not expected to resolve to a device,
    /// and outside `base`.
    shared: StringNumber<u64>,
    /// The IPv6 addresses in networks that are not `VISIBLE`, resolved ones
    /// included, and outside `base`. Shared and account-only addresses are not in
    /// it: they stay in `shared` and `accountOnly` in every network.
    /// `daiIpv6Networks` lists the networks.
    ipv6_not_visible: StringNumber<u64>,
}

impl From<db::DaiCoverageCounts> for DaiCoverageCounts {
    fn from(counts: db::DaiCoverageCounts) -> Self {
        Self {
            percent: counts.percent(),
            base: StringNumber(counts.base()),
            resolved: StringNumber(counts.resolved()),
            dhcp: StringNumber(counts.dhcp),
            dhcpv6: StringNumber(counts.dhcpv6),
            arp: StringNumber(counts.arp),
            ndp: StringNumber(counts.ndp),
            radius: StringNumber(counts.radius),
            endpoint: StringNumber(counts.endpoint_report),
            fixed_ip: StringNumber(counts.fixed),
            unresolved: StringNumber(counts.unresolved),
            account_only: StringNumber(counts.account_only),
            shared: StringNumber(counts.shared),
            ipv6_not_visible: StringNumber(counts.ipv6_not_visible),
        }
    }
}
