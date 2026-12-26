//! The device identification sites, the DHCP relay site table and the
//! network-to-site table of each customer.

use std::collections::BTreeSet;

use async_graphql::{
    Context, Enum, InputObject, Object, Result, SimpleObject, StringNumber, types::ID,
};
use ipnet::IpNet;
use review_database::{DaiRelaySite, DaiSiteUpdate, Store};
use uuid::Uuid;

use super::classification::DaiOsFamily;
use super::{
    accessible_customer, dai_refusal, parse_device_id_of, parse_ip, request_time, timestamp,
    utc_date, writable_customer,
};
use crate::graphql::channel::{ChannelMember, ChannelMemberInput};
use crate::graphql::customer_access::customer_sensor_names;
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

#[derive(Default)]
pub(super) struct DaiSiteQuery;

#[Object]
impl DaiSiteQuery {
    /// Every site of the customer, in token order.
    ///
    /// The default site lists the customer's sensors that are in no other
    /// site. A customer whose default site is not stored yet lists one
    /// unsaved default site with a null token, and nothing is written.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_sites(&self, ctx: &Context<'_>, customer_id: ID) -> Result<Vec<DaiSite>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        let mut sites = store.dai_sites(customer_id).map_err(dai_refusal)?;
        if !sites.iter().any(|site| site.is_default) {
            sites.insert(
                0,
                review_database::DaiSite {
                    token: String::new(),
                    name: String::new(),
                    sensors: Vec::new(),
                    channels: Vec::new(),
                    is_default: true,
                },
            );
        }
        let listed: BTreeSet<String> = sites
            .iter()
            .filter(|site| !site.is_default)
            .flat_map(|site| site.sensors.iter().cloned())
            .collect();
        let unlisted = || -> Result<Vec<String>> {
            let mut sensors: Vec<String> = customer_sensor_names(&store, customer_id)?
                .into_iter()
                .filter(|sensor| !listed.contains(sensor))
                .collect();
            sensors.sort_unstable();
            Ok(sensors)
        };
        sites
            .into_iter()
            .map(|site| {
                let sensors = if site.is_default {
                    unlisted()?
                } else {
                    site.sensors
                };
                Ok(DaiSite {
                    token: (!site.token.is_empty()).then_some(site.token),
                    name: site.name,
                    is_default: site.is_default,
                    sensors,
                    channels: site.channels.into_iter().map(Into::into).collect(),
                })
            })
            .collect()
    }

    /// Checks a proposed site creation or update without writing anything.
    /// Blocking policies are a result, not an error. Every other refusal is
    /// the same as for the write, including `CUSTOMER_DELETION_IN_PROGRESS`.
    /// The write judges the policies again by itself; a client should ask
    /// for confirmation before taking sensors or channels from another site.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn dai_site_change_check(
        &self,
        ctx: &Context<'_>,
        #[graphql(desc = "The customer whose site would change.")] customer_id: ID,
        #[graphql(desc = "The site to update; null or omitted checks a creation.")] token: Option<
            String,
        >,
        #[graphql(desc = "The display name; required except for the default site.")] name: Option<
            String,
        >,
        #[graphql(desc = "The sensor names; required except for the default site.")]
        sensors: Option<Vec<String>>,
        #[graphql(
            desc = "The capture channels; null or omitted keeps them on update and means none on creation. An empty list removes all."
        )]
        channels: Option<Vec<ChannelMemberInput>>,
    ) -> Result<DaiSiteChangeCheck> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let channels = channels
            .map(|channels| {
                channels
                    .into_iter()
                    .map(ChannelMemberInput::into_member)
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        let check = if let Some(token) = token {
            let update = site_update(
                &store,
                customer_id,
                &token,
                name.as_deref(),
                sensors.as_deref(),
                channels.as_deref(),
            )?;
            store.check_dai_site_update(customer_id, &token, &update)
        } else {
            let name = name.as_deref().ok_or("name is required for a new site")?;
            let sensors = sensors
                .as_deref()
                .ok_or("sensors is required for a new site")?;
            store.check_dai_site_creation(
                customer_id,
                name,
                sensors,
                channels.as_deref().unwrap_or_default(),
            )
        }
        .map_err(dai_refusal)?;
        Ok(check.into())
    }

    /// The customer's declared shared IPs, in site-token then IP order, and revision.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_shared_ips(&self, ctx: &Context<'_>, customer_id: ID) -> Result<DaiSharedIps> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(DaiSharedIps(
            store.dai_shared_ips(customer_id).map_err(dai_refusal)?,
        ))
    }

    /// The customer's shared-IP candidates: addresses at which three or more
    /// OS families were seen on one UTC date, which may be shared by many
    /// hosts. Newest `lastRaised` first, then by site and IP. Dismissed
    /// candidates are listed only with `includeDismissed`.
    ///
    /// A candidate is never declared automatically. Declaring the address
    /// with `replaceDaiSharedIps` removes the candidate. A dismissed
    /// candidate is not raised again for 365 days.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_shared_ip_candidates(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(default = false)] include_dismissed: bool,
    ) -> Result<Vec<DaiSharedIpCandidate>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        store
            .dai_shared_ip_candidates(customer_id, include_dismissed)
            .map_err(dai_refusal)?
            .into_iter()
            .map(DaiSharedIpCandidate::new)
            .collect()
    }

    /// The customer's DHCP relay site table and its revision.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_relay_sites(&self, ctx: &Context<'_>, customer_id: ID) -> Result<DaiRelaySites> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        let table = store.dai_relay_sites(customer_id).map_err(dai_refusal)?;
        Ok(DaiRelaySites {
            revision: table.revision,
            entries: table.entries.into_iter().map(Into::into).collect(),
        })
    }

    /// The customer's network-to-site table and its revision. A customer that
    /// never stored one has revision 0 and no rows.
    ///
    /// The table decides the site of an address that an endpoint reports or
    /// that appears in a server's record. A customer with one site in use does
    /// not need it. The rows whose `server` is the endpoint or the server in
    /// question come before the rows without a `server`, and in each group the
    /// longest matching prefix decides. `daiResolve` uses this table with DAI
    /// off too. A network used in two sites needs a row per endpoint: a row
    /// without `server` cannot tell those sites apart.
    ///
    /// The table has no history: a change affects what is decided from then
    /// on.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_network_sites(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<DaiNetworkSites> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        let table = store.dai_network_sites(customer_id).map_err(dai_refusal)?;
        Ok(DaiNetworkSites {
            revision: StringNumber(table.revision),
            rows: table.rows.into_iter().map(Into::into).collect(),
        })
    }
}

#[derive(Default)]
pub(super) struct DaiSiteMutation;

#[Object]
impl DaiSiteMutation {
    /// Creates a site of the customer named `name` listing `sensors`, and
    /// returns it.
    ///
    /// The customer's default site is created first if it has none. The
    /// name is non-empty, unique within the customer, and contains none of
    /// `|`, `;`, `,` and `"`. Each listed sensor must be a sensor of the
    /// customer. A sensor or channel listed by another site moves here; a
    /// client should ask for confirmation first. Changes take effect from the
    /// next 5-minute boundary after the write. Policies may follow their records
    /// or keep their site and count different records. A change leaving a
    /// policy without its records is refused with the error code
    /// `SITE_CHANGE_BREAKS_POLICY`, whose `policies` extension lists each
    /// such policy as `{ id, name }`, sorted by id.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn create_dai_site(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        name: String,
        sensors: Vec<String>,
        #[graphql(
            desc = "The capture channels to list; null or omitted means none. Members listed by another site move here."
        )]
        channels: Option<Vec<ChannelMemberInput>>,
    ) -> Result<DaiSite> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let channels = channels
            .unwrap_or_default()
            .into_iter()
            .map(ChannelMemberInput::into_member)
            .collect::<Result<Vec<_>>>()?;
        let token = store
            .create_dai_site(customer_id, &name, &sensors, &channels)
            .map_err(dai_refusal)?;
        stored_site(&store, customer_id, &token)
    }

    /// Replaces the name, sensors and channels of the customer's site `token`,
    /// and returns it.
    ///
    /// Only channels of the default site can be changed: omit both name and
    /// sensors. Every other site requires both. A sensor or channel added
    /// moves from the site that listed it; a client should ask for confirmation
    /// first. A sensor removed returns to the default site, and a channel
    /// removed returns to its sensor's site, from the next 5-minute boundary.
    /// Otherwise checked as `createDaiSite`.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_dai_site(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        token: String,
        name: Option<String>,
        sensors: Option<Vec<String>>,
        #[graphql(
            desc = "The capture channels; null or omitted keeps stored channels, and an empty list removes all. Members listed by another site move here."
        )]
        channels: Option<Vec<ChannelMemberInput>>,
    ) -> Result<DaiSite> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let channels = channels
            .map(|channels| {
                channels
                    .into_iter()
                    .map(ChannelMemberInput::into_member)
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        let update = site_update(
            &store,
            customer_id,
            &token,
            name.as_deref(),
            sensors.as_deref(),
            channels.as_deref(),
        )?;
        store
            .update_dai_site(customer_id, &token, &update)
            .map_err(dai_refusal)?;
        stored_site(&store, customer_id, &token)
    }

    /// Removes the customer's site `token`, and returns the token.
    ///
    /// The default site, a site that lists sensors, a site the relay site
    /// table names, a site a row of the network-to-site table names, a site a
    /// shared IP names, and a site a sensor is still assigned to, in effect or
    /// scheduled, cannot be removed. A site listing channels or still assigned
    /// a channel cannot be removed either. A policy using it now or from a
    /// scheduled time refuses removal with `SITE_USED_BY_POLICY`, whose
    /// `policies` extension lists `{ id, name }`, sorted by id.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_dai_site(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        token: String,
    ) -> Result<String> {
        let (customer_id, _lock, _send, store) =
            super::writable_customer_gated(ctx, &customer_id).await?;
        store
            .remove_dai_site(customer_id, &token)
            .map_err(dai_refusal)?;
        Ok(token)
    }

    /// Replaces the customer's declared shared IP set with `entries`, given its
    /// stored revision, and returns the new revision. A (site, IP) listed again
    /// keeps its declaration time and takes the new memo and owner. A newly
    /// listed address is declared at the time of the write and closes the
    /// device bindings in effect there, and its shared-IP candidate is
    /// removed. An unlisted address is undeclared at the time of the write.
    /// An entry's owner device has the role `SHARED_IP_OWNER`; an entry
    /// without `ownerDeviceId` has no owner, so leaving it out clears the
    /// owner.
    ///
    /// Unknown sites, unspecified IPs, repeated (site, IP) pairs and an owner
    /// id that names no device of the customer are refused; an old device id
    /// is followed to the current device.
    /// A stale revision is refused with `STALE_REVISION` and `storedRevision`.
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` during customer data deletion.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn replace_dai_shared_ips(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        revision: StringNumber<u64>,
        entries: Vec<DaiSharedIpInput>,
    ) -> Result<StringNumber<u64>> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let now = request_time(ctx)?;
        let entries = entries
            .into_iter()
            .map(|entry| {
                Ok(review_database::DaiSharedIpEntry {
                    site: entry.site,
                    ip: parse_ip(&entry.ip, "ip")?,
                    memo: entry.memo,
                    owner_device: entry
                        .owner_device_id
                        .as_deref()
                        .map(|id| parse_device_id_of(id, "ownerDeviceId"))
                        .transpose()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        store
            .replace_dai_shared_ips(customer_id, revision.0, &entries, now)
            .map(StringNumber)
            .map_err(dai_refusal)
    }

    /// Dismisses the customer's shared-IP candidate at `ip` of the site
    /// `site`, and returns `true`. Dismissing a dismissed candidate changes
    /// nothing.
    ///
    /// A dismissed candidate is not raised again for 365 days. It is not
    /// declared: declaring an address is done with `replaceDaiSharedIps`.
    /// An address that is not a candidate is refused with
    /// `UNKNOWN_DAI_SHARED_IP_CANDIDATE`. Refused with
    /// `CUSTOMER_DELETION_IN_PROGRESS` during customer data deletion.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn dismiss_dai_shared_ip_candidate(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        site: String,
        ip: String,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let ip = parse_ip(&ip, "ip")?;
        let now = request_time(ctx)?;
        store
            .dismiss_dai_shared_ip_candidate(customer_id, &site, ip, now)
            .map_err(dai_refusal)?;
        Ok(true)
    }

    /// Replaces the customer's whole DHCP relay site table with `entries`,
    /// given the stored relay table `revision`, and returns the new
    /// revision.
    ///
    /// An entry whose `giaddr` is `0.0.0.0` or `::`, two entries with the
    /// same DHCP server IP and `giaddr`, or an entry naming a token that is
    /// not one of the customer's sites, is refused. A `revision` other than
    /// the stored one is refused with the error code `STALE_REVISION`, whose
    /// `storedRevision` extension holds the stored revision.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn replace_dai_relay_sites(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        revision: StringNumber<u64>,
        entries: Vec<DaiRelaySiteInput>,
    ) -> Result<StringNumber<u64>> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let entries = entries
            .into_iter()
            .map(|entry| {
                Ok(DaiRelaySite {
                    dhcp_server: parse_ip(&entry.dhcp_server, "dhcpServer")?,
                    giaddr: parse_ip(&entry.giaddr, "giaddr")?,
                    site: entry.site,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let revision = store
            .replace_dai_relay_sites(customer_id, revision.0, &entries)
            .map_err(dai_refusal)?;
        Ok(StringNumber(revision))
    }

    /// Replaces the customer's whole network-to-site table with `rows`, given
    /// the stored `revision` of the table, and returns the new revision. The
    /// revision is the table's own, apart from those of the settings and the
    /// relay site table.
    ///
    /// The table decides the site of an address that an endpoint reports or
    /// that appears in a server's record. A customer with one site in use does
    /// not need it. The rows whose `server` is the endpoint or the server in
    /// question come before the rows without a `server`, and in each group the
    /// longest matching prefix decides. `daiResolve` uses this table with DAI
    /// off too. A network used in two sites needs a row per endpoint: a row
    /// without `server` cannot tell those sites apart.
    ///
    /// The table has no history: a change affects what is decided from then
    /// on.
    ///
    /// A `revision` other than the stored one is refused with the error code
    /// `STALE_REVISION`, whose `storedRevision` extension holds the stored
    /// revision. Also refused are more than 1,000 rows, two rows with the same
    /// `network` and the same `server` or both without one, a `site` that is
    /// not one of the customer's sites, a `server` that is not an endpoint of
    /// the customer, a malformed `network` or `server`, and an empty table for
    /// a customer without a stored site. A customer whose settings were saved
    /// once has a stored site. A refusal changes nothing.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn replace_dai_network_sites(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        revision: StringNumber<u64>,
        rows: Vec<DaiNetworkSiteInput>,
    ) -> Result<StringNumber<u64>> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let rows = rows
            .into_iter()
            .map(DaiNetworkSiteInput::parse)
            .collect::<Result<Vec<_>, String>>()?;
        store
            .replace_dai_network_sites(customer_id, revision.0, &rows)
            .map(StringNumber)
            .map_err(dai_refusal)
    }
}

/// Applies the API's required fields for updates of named sites.
fn site_update<'a>(
    store: &Store,
    customer_id: u32,
    token: &str,
    name: Option<&'a str>,
    sensors: Option<&'a [String]>,
    channels: Option<&'a [review_database::ChannelMember]>,
) -> Result<DaiSiteUpdate<'a>> {
    let site = store
        .dai_site(customer_id, token)
        .map_err(dai_refusal)?
        .ok_or_else(|| {
            dai_refusal(
                review_database::DaiConfigError::SiteNotFound {
                    token: token.to_owned(),
                }
                .into(),
            )
        })?;
    if !site.is_default && (name.is_none() || sensors.is_none()) {
        return Err("name and sensors are required for a non-default site".into());
    }
    Ok(DaiSiteUpdate {
        name,
        sensors,
        channels,
    })
}

/// Returns the customer's stored site, including the default site's sensors.
fn stored_site(store: &Store, customer_id: u32, token: &str) -> Result<DaiSite> {
    let site = store
        .dai_site(customer_id, token)
        .map_err(dai_refusal)?
        .ok_or_else(|| format!("site {token:?} was removed by another write"))?;
    let sensors = if site.is_default {
        let sites = store.dai_sites(customer_id).map_err(dai_refusal)?;
        let listed: BTreeSet<_> = sites
            .iter()
            .filter(|site| !site.is_default)
            .flat_map(|site| &site.sensors)
            .collect();
        let mut sensors: Vec<_> = customer_sensor_names(store, customer_id)?
            .into_iter()
            .filter(|sensor| !listed.contains(sensor))
            .collect();
        sensors.sort_unstable();
        sensors
    } else {
        site.sensors
    };
    Ok(DaiSite {
        token: Some(site.token),
        name: site.name,
        is_default: site.is_default,
        sensors,
        channels: site.channels.into_iter().map(Into::into).collect(),
    })
}

/// A site of a customer: a part of its network in which an IP address names
/// one device at a time.
struct DaiSite {
    token: Option<String>,
    name: String,
    is_default: bool,
    sensors: Vec<String>,
    channels: Vec<ChannelMember>,
}

#[Object]
impl DaiSite {
    /// The 8 characters of `[a-z0-9]` assigned to the site at its creation;
    /// null for a default site that is not stored yet.
    async fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// The display name; empty for the default site only.
    async fn name(&self) -> &str {
        &self.name
    }

    /// Whether this is the customer's default site.
    async fn is_default(&self) -> bool {
        self.is_default
    }

    /// The capture channels explicitly listed in the site. Other channels
    /// belong to the site of their sensor.
    async fn channels(&self) -> &[ChannelMember] {
        &self.channels
    }

    /// The names of the sensors in the site. The default site has the
    /// customer's sensors that no other site lists.
    async fn sensors(&self) -> &[String] {
        &self.sensors
    }
}

/// The effects of a proposed site write, each list ordered by policy id.
#[derive(SimpleObject)]
struct DaiSiteChangeCheck {
    /// Policies that would follow their records to another site.
    following: Vec<DaiSiteChangeFollowingPolicy>,
    /// Policies that would keep their site and count more or fewer records.
    count_changing: Vec<DaiSiteChangePolicy>,
    /// Policies that would refuse the write, leaving the store unchanged.
    blocking: Vec<DaiSiteChangePolicy>,
}

/// A policy affected by a proposed site write.
#[derive(SimpleObject)]
struct DaiSiteChangePolicy {
    /// The policy id.
    id: ID,
    /// The policy name.
    name: String,
}

/// A policy that would follow its records to another site.
#[derive(SimpleObject)]
struct DaiSiteChangeFollowingPolicy {
    /// The policy id.
    id: ID,
    /// The policy name.
    name: String,
    /// The new site token; null for the site being created.
    site: Option<String>,
}

impl From<review_database::DaiSiteWriteCheck> for DaiSiteChangeCheck {
    fn from(check: review_database::DaiSiteWriteCheck) -> Self {
        let policy = |(id, name): (u32, String)| DaiSiteChangePolicy {
            id: ID(id.to_string()),
            name,
        };
        Self {
            following: check
                .following
                .into_iter()
                .map(|p| DaiSiteChangeFollowingPolicy {
                    id: ID(p.id.to_string()),
                    name: p.name,
                    site: match p.site {
                        review_database::DaiFollowedSite::Stored(site) => Some(site),
                        review_database::DaiFollowedSite::Created => None,
                    },
                })
                .collect(),
            count_changing: check.count_changing.into_iter().map(policy).collect(),
            blocking: check.blocking.into_iter().map(policy).collect(),
        }
    }
}

/// A customer's DHCP relay site table.
struct DaiRelaySites {
    revision: u64,
    entries: Vec<DaiRelaySiteEntry>,
}

#[Object]
impl DaiRelaySites {
    /// The relay site table revision.
    async fn revision(&self) -> StringNumber<u64> {
        StringNumber(self.revision)
    }

    /// The entries, ordered by DHCP server IP and then `giaddr`, IPv4 before
    /// IPv6.
    async fn entries(&self) -> &[DaiRelaySiteEntry] {
        &self.entries
    }
}

/// An entry of a relay site table: the site of the hosts whose DHCP traffic
/// the relay `giaddr` forwards to `dhcpServer`.
struct DaiRelaySiteEntry {
    inner: DaiRelaySite,
}

impl From<DaiRelaySite> for DaiRelaySiteEntry {
    fn from(inner: DaiRelaySite) -> Self {
        Self { inner }
    }
}

#[Object(name = "DaiRelaySite")]
impl DaiRelaySiteEntry {
    /// The DHCP server the relay forwards to.
    async fn dhcp_server(&self) -> String {
        self.inner.dhcp_server.to_string()
    }

    /// The relay agent address.
    async fn giaddr(&self) -> String {
        self.inner.giaddr.to_string()
    }

    /// The token of the site.
    async fn site(&self) -> &str {
        &self.inner.site
    }
}

/// An entry of a relay site table to store.
#[derive(InputObject)]
struct DaiRelaySiteInput {
    /// The DHCP server the relay forwards to.
    dhcp_server: String,
    /// The relay agent address; never `0.0.0.0` or `::`.
    giaddr: String,
    /// The token of one of the customer's sites.
    site: String,
}

/// A customer's network-to-site table: the sites of the addresses that
/// endpoints report or that appear in servers' records.
#[derive(SimpleObject)]
struct DaiNetworkSites {
    /// The revision of the table, incremented by every replacement of it and
    /// by nothing else; 0 for a customer that never stored one.
    revision: StringNumber<u64>,
    /// The rows, ordered by network, IPv4 before IPv6, and within a network
    /// the one without a `server` first.
    rows: Vec<DaiNetworkSite>,
}

/// A row of a network-to-site table: the site of the addresses of `network`.
#[derive(SimpleObject)]
struct DaiNetworkSite {
    /// The network, in CIDR notation, without host bits.
    network: String,
    /// The id of the endpoint for whose reports and records alone the row
    /// counts; null for a row that counts for every endpoint without a
    /// matching row of its own.
    server: Option<ID>,
    /// The token of the site.
    site: String,
}

impl From<review_database::DaiNetworkSite> for DaiNetworkSite {
    fn from(row: review_database::DaiNetworkSite) -> Self {
        Self {
            network: row.network.to_string(),
            server: row.server.map(|server| ID(server.to_string())),
            site: row.site,
        }
    }
}

/// A row of a network-to-site table to store.
#[derive(InputObject)]
struct DaiNetworkSiteInput {
    /// The network, IPv4 or IPv6, in CIDR notation, such as `10.1.0.0/16`.
    /// Host bits are cleared. An address without a prefix length is refused.
    network: String,
    /// The id of the endpoint for whose reports and records alone the row
    /// counts; null or left out for a row that counts for every endpoint
    /// without a matching row of its own.
    server: Option<ID>,
    /// The token of one of the customer's sites.
    site: String,
}

impl DaiNetworkSiteInput {
    fn parse(self) -> Result<review_database::DaiNetworkSite, String> {
        let network: IpNet = self.network.trim().parse().map_err(|_| {
            format!(
                "network {:?} is not a network in CIDR notation",
                self.network
            )
        })?;
        let server = self
            .server
            .map(|server| {
                server.trim().parse::<Uuid>().map_err(|_| {
                    format!(
                        "server {:?} of network {network} is not an endpoint id",
                        server.as_str()
                    )
                })
            })
            .transpose()?;
        Ok(review_database::DaiNetworkSite {
            network,
            server,
            site: self.site,
        })
    }
}

/// The customer's declared shared addresses and their revision.
struct DaiSharedIps(review_database::DaiSharedIps);

#[Object]
impl DaiSharedIps {
    async fn revision(&self) -> StringNumber<u64> {
        StringNumber(self.0.revision)
    }

    /// The entries, ordered by site token then IP.
    async fn entries(&self) -> Vec<DaiSharedIp<'_>> {
        self.0.entries.iter().map(DaiSharedIp).collect()
    }
}

/// An operator-declared shared address.
struct DaiSharedIp<'a>(&'a review_database::DaiSharedIp);

#[Object]
impl DaiSharedIp<'_> {
    async fn site(&self) -> &str {
        &self.0.site
    }

    async fn ip(&self) -> String {
        self.0.ip.to_string()
    }

    async fn memo(&self) -> &str {
        &self.0.memo
    }

    async fn declared_at(&self) -> Timestamp {
        timestamp(self.0.declared_at)
    }

    /// The current id of the device that owns the address; null without an
    /// owner.
    async fn owner_device_id(&self) -> Option<ID> {
        self.0.owner_device.map(|device| ID(device.to_string()))
    }
}

/// A shared address to declare.
#[derive(InputObject)]
struct DaiSharedIpInput {
    site: String,
    ip: String,
    memo: String,
    /// The device that owns the address; an old id is followed to the
    /// current device. Null or absent means no owner, so a replacement that
    /// leaves it out clears the owner.
    owner_device_id: Option<ID>,
}

/// The review state of a shared-IP candidate.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiSharedIpCandidateState")]
enum DaiSharedIpCandidateState {
    /// Waiting for an operator's decision.
    Open,
    /// Dismissed by an operator; not raised again for 365 days.
    Dismissed,
}

/// An address that looks shared by many hosts. It is never declared
/// automatically: declaring it with `replaceDaiSharedIps` removes the
/// candidate.
struct DaiSharedIpCandidate {
    inner: review_database::DaiSharedIpCandidate,
    first_raised: String,
    last_raised: String,
}

impl DaiSharedIpCandidate {
    fn new(inner: review_database::DaiSharedIpCandidate) -> Result<Self> {
        Ok(Self {
            first_raised: utc_date(inner.first_date)?,
            last_raised: utc_date(inner.last_date)?,
            inner,
        })
    }
}

/// An address that looks shared by many hosts. It is never declared
/// automatically: declaring it with `replaceDaiSharedIps` removes the
/// candidate, and a dismissed one is not raised again for 365 days.
#[Object]
impl DaiSharedIpCandidate {
    /// The site token.
    async fn site(&self) -> &str {
        &self.inner.site
    }

    async fn ip(&self) -> String {
        self.inner.ip.to_string()
    }

    /// The first UTC date, `YYYY-MM-DD`, on which the address was raised.
    async fn first_raised(&self) -> &str {
        &self.first_raised
    }

    /// The last UTC date, `YYYY-MM-DD`, on which the address was raised.
    async fn last_raised(&self) -> &str {
        &self.last_raised
    }

    /// The OS families seen at the address on `lastRaised`.
    async fn os_families(&self) -> Vec<DaiOsFamily> {
        self.inner
            .os_families
            .iter()
            .copied()
            .map(Into::into)
            .collect()
    }

    async fn state(&self) -> DaiSharedIpCandidateState {
        self.inner.state.into()
    }

    /// When the candidate was first dismissed; null while `OPEN`.
    async fn dismissed_at(&self) -> Option<Timestamp> {
        self.inner.dismissed_at.map(timestamp)
    }
}
