//! The coverage of each site of a customer: the share of its active IPs that
//! resolves to a device, with its daily counts and its alert.
//!
//! The embedding application runs the evaluations that store the counts of a
//! day and move the alert; nothing here does.

use std::{
    collections::{BTreeMap, HashSet},
    net::IpAddr,
};

use async_graphql::{Context, Object, Result, SimpleObject, StringNumber, types::ID};
use ipnet::IpNet;
use review_database as db;

use super::{accessible_customer, dai_refusal, request_time, timestamp, utc_date};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

/// How long after its last sighting an IP is active, in nanoseconds: 24
/// hours.
const ACTIVE_AGE: i64 = 24 * 60 * 60 * 1_000_000_000;
/// The prefix length of an `IPv4` network of a site.
const V4_SUBNET_LEN: u8 = 24;
/// The prefix length of an `IPv6` network of a site.
const V6_SUBNET_LEN: u8 = 64;

#[derive(Default)]
pub(super) struct DaiCoverageQuery;

#[Object]
impl DaiCoverageQuery {
    /// The coverage of each of the customer's sites: the share of its active
    /// IP addresses that resolves to a device, now and on the last 30 days,
    /// with the alert of a low one.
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
    /// larger `base`, then by network. A network whose addresses are all
    /// `accountOnly` or `shared` has no coverage and comes after those that
    /// have one. An address declared shared after it was last seen, and
    /// resolved to a device then, is not counted in such a network. A site
    /// the customer does not have gives an empty list.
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
        Ok(site_subnets(&store, customer_id, &site, now)
            .map_err(dai_refusal)?
            .into_iter()
            .map(|subnet| DaiCoverageSubnet {
                network: subnet.network.to_string(),
                counts: subnet.counts.into(),
            })
            .collect())
    }
}

/// Returns the coverage of the networks of the customer's `site` at `now`:
/// those the store returns, then those without a base, by network.
///
/// The store leaves out a network whose active IPs are all shared or account
/// only. Its list is complete otherwise unless it is full, and then those
/// networks, which come last, have no place in it anyway. So every active IP
/// in a network the store does not name is shared or account only, and the
/// declarations tell which.
///
/// The active IPs come from the IP device rows, which are those without a
/// device binding at their last seen time. An account-only IP has none, and
/// neither has a shared one seen since its declaration, which closes the
/// binding. One not seen since may have had one, and no read of the store
/// tells that it is active, so it is missing here. Closing that gap takes a
/// store that returns the networks without a base itself, which then replaces
/// all of this but the call.
///
/// Each read has its own database snapshot. The store's networks are read
/// after the IPs, so that an IP that comes to count in the base meanwhile is
/// in one of them, and the site last, since the activity of a removed site
/// stays for a while.
fn site_subnets(
    store: &db::Store,
    customer_id: u32,
    site: &str,
    now: i64,
) -> anyhow::Result<Vec<db::DaiSubnetCoverage>> {
    let shared: HashSet<IpAddr> = store
        .dai_shared_ips(customer_id)?
        .entries
        .into_iter()
        .filter(|entry| entry.site == site && entry.declared_at <= now)
        .map(|entry| entry.ip)
        .collect();
    let unbound = store.dai_ip_only_devices(
        customer_id,
        &db::DaiIpDeviceFilter {
            sites: Some(vec![site.to_string()]),
            network: None,
            seen: Some(db::DaiTimeRange {
                from: now.saturating_sub(ACTIVE_AGE),
                to: now,
            }),
        },
        &db::DaiPageRequest {
            from: None,
            direction: db::DaiPageDirection::Forward,
            limit: usize::MAX,
        },
        now,
    )?;
    let mut subnets = store.dai_coverage_subnets(customer_id, site, now)?;
    if subnets.len() >= db::DAI_COVERAGE_MAX_SUBNETS || store.dai_site(customer_id, site)?.is_none()
    {
        return Ok(subnets);
    }

    let with_base: HashSet<IpNet> = subnets.iter().map(|subnet| subnet.network).collect();
    let mut without_base: BTreeMap<IpNet, db::DaiCoverageCounts> = BTreeMap::new();
    for row in unbound.rows {
        let network = subnet_of(row.ip)?;
        if with_base.contains(&network) {
            continue;
        }
        let counts = without_base.entry(network).or_default();
        if shared.contains(&row.ip) {
            counts.shared += 1;
        } else {
            counts.account_only += 1;
        }
    }
    subnets.extend(
        without_base
            .into_iter()
            .map(|(network, counts)| db::DaiSubnetCoverage { network, counts }),
    );
    subnets.truncate(db::DAI_COVERAGE_MAX_SUBNETS);
    Ok(subnets)
}

/// Returns the network the coverage of `ip` counts in.
fn subnet_of(ip: IpAddr) -> anyhow::Result<IpNet> {
    let len = match ip {
        IpAddr::V4(_) => V4_SUBNET_LEN,
        IpAddr::V6(_) => V6_SUBNET_LEN,
    };
    Ok(IpNet::new(ip, len)?.trunc())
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
    /// A /24 IPv4 or a /64 IPv6 network.
    network: String,
    counts: DaiCoverageCounts,
}

/// The active IP addresses of a site or a network, those seen within 24
/// hours, by what they resolve to. Each is in exactly one of `dhcp`,
/// `dhcpv6`, `arp`, `radius`, `fixedIp`, `unresolved`, `accountOnly` and
/// `shared`.
#[derive(SimpleObject)]
struct DaiCoverageCounts {
    /// The coverage: `resolved` of `base`, as a percent rounded down; null if
    /// `base` is 0.
    percent: Option<u8>,
    /// `resolved` plus `unresolved`: the addresses expected to resolve to a
    /// device.
    base: StringNumber<u64>,
    /// The addresses that resolve to a device: the sum of `dhcp`, `dhcpv6`,
    /// `arp`, `radius` and `fixedIp`.
    resolved: StringNumber<u64>,
    /// Resolved by a DHCP lease.
    dhcp: StringNumber<u64>,
    /// Resolved by a `DHCPv6` lease.
    dhcpv6: StringNumber<u64>,
    /// Resolved by ARP.
    arp: StringNumber<u64>,
    /// Resolved by a RADIUS session.
    radius: StringNumber<u64>,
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
            radius: StringNumber(counts.radius),
            fixed_ip: StringNumber(counts.fixed),
            unresolved: StringNumber(counts.unresolved),
            account_only: StringNumber(counts.account_only),
            shared: StringNumber(counts.shared),
        }
    }
}
