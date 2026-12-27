//! The device reads: the device list, the IP device rows and their IPv6
//! networks, the device detail and search.

mod attributes;
mod endpoint;

use std::net::IpAddr;

use async_graphql::{
    Context, Enum, InputObject, Object, Result, SimpleObject, StringNumber, Union,
    connection::{Connection, Edge, EmptyFields, OpaqueCursor},
    types::ID,
};
use ipnet::IpNet;
use review_database::{
    DAI_DEVICES_BY_ID_MAX_IDS, DaiBindingSpan, DaiCurrentIp, DaiDeviceAlias, DaiDeviceBinding,
    DaiDeviceChange, DaiDeviceChangeKey, DaiDeviceDetail, DaiDeviceFilter, DaiDeviceIdentifier,
    DaiDeviceListRow, DaiDeviceName, DaiDevicesByIdError, DaiFieldChange, DaiIpDeviceFilter,
    DaiIpDeviceRow, DaiPage, DaiPageDirection, DaiPageRequest, DaiSearchMatch, DaiSearchTarget,
    DaiService, DaiSoftware, DaiTimeRange,
};

use self::endpoint::DaiDeviceEndpoint;
#[cfg(test)]
pub(super) use self::endpoint::EndpointReads;
use super::check::DaiCheckKind;
use super::classification::{
    DaiClassificationMarks, DaiClassificationVocabulary, DaiDeviceClassification, DaiDeviceRole,
    DaiDeviceType, DaiOperatorClassification, DaiOsFamily, DaiSoftwareProduct,
};
use super::context::DaiCriticality;
use super::coverage::DaiIpv6Visibility;
use super::fingerprint::DaiFingerprintInput;
use super::unechoed::Unechoed;
use super::{
    DaiActivity, DaiObservationKind, DaiVerdict, accessible_customer, dai_refusal, nanos,
    parse_device_id, parse_unechoed_device_id, request_time, timestamp,
};
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// A page of a DAI listing as review-web asks for it: the key to start
/// after or before, the direction and the size.
pub(super) struct PageRequest {
    pub(super) from: Option<Vec<u8>>,
    direction: DaiPageDirection,
    limit: usize,
}

impl PageRequest {
    /// Returns the page the connection arguments select.
    pub(super) fn new(
        after: Option<OpaqueCursor<Vec<u8>>>,
        before: Option<OpaqueCursor<Vec<u8>>>,
        first: Option<usize>,
        last: Option<usize>,
    ) -> Self {
        match (after, before, first, last) {
            (_, Some(before), _, Some(last)) => Self {
                from: Some(before.0),
                direction: DaiPageDirection::Backward,
                limit: last,
            },
            (None, None, None, Some(last)) => Self {
                from: None,
                direction: DaiPageDirection::Backward,
                limit: last,
            },
            (after, _, first, _) => Self {
                from: after.map(|cursor| cursor.0),
                direction: DaiPageDirection::Forward,
                limit: first.unwrap_or_default(),
            },
        }
    }

    /// Returns review-database's page request starting at the key `from`
    /// decodes to.
    pub(super) fn with_key<K>(&self, from: Option<K>) -> DaiPageRequest<K> {
        DaiPageRequest {
            from,
            direction: self.direction,
            limit: self.limit,
        }
    }

    /// Returns the connection of `page`, each row with the cursor `cursor`
    /// gives it.
    pub(super) fn connection<T, N>(
        &self,
        page: DaiPage<T>,
        cursor: impl Fn(&T) -> Vec<u8>,
        node: impl Fn(T) -> N,
    ) -> Connection<OpaqueCursor<Vec<u8>>, N, DaiTotalCount, EmptyFields>
    where
        N: async_graphql::OutputType,
    {
        self.connection_with(page, |total| total, cursor, node)
    }

    /// Returns the connection of `page` as [`connection`](Self::connection)
    /// does, with the additional fields `fields` makes of the total count.
    pub(super) fn connection_with<T, N, F>(
        &self,
        page: DaiPage<T>,
        fields: impl FnOnce(DaiTotalCount) -> F,
        cursor: impl Fn(&T) -> Vec<u8>,
        node: impl Fn(T) -> N,
    ) -> Connection<OpaqueCursor<Vec<u8>>, N, F, EmptyFields>
    where
        N: async_graphql::OutputType,
        F: async_graphql::ObjectType,
    {
        let (has_previous, has_next) = match self.direction {
            DaiPageDirection::Forward => (self.from.is_some(), page.has_more),
            DaiPageDirection::Backward => (page.has_more, self.from.is_some()),
        };
        let mut connection = Connection::with_additional_fields(
            has_previous,
            has_next,
            fields(DaiTotalCount {
                total_count: StringNumber(page.total),
            }),
        );
        connection.edges.extend(
            page.rows
                .into_iter()
                .map(|row| Edge::new(OpaqueCursor(cursor(&row)), node(row))),
        );
        connection
    }
}

/// Returns the page of a listing without rows, such as that of a device or an
/// account the customer does not have.
pub(super) fn empty_page<T>() -> DaiPage<T> {
    DaiPage {
        rows: Vec::new(),
        has_more: false,
        total: 0,
    }
}

/// The number of rows of a DAI listing.
#[derive(SimpleObject)]
pub(super) struct DaiTotalCount {
    /// The number of rows that match the filter, on every page.
    total_count: StringNumber<usize>,
}

/// Returns the text a cursor holds as a string.
pub(super) fn cursor_text(cursor: &[u8]) -> Result<&str> {
    std::str::from_utf8(cursor).map_err(|_| "invalid cursor".into())
}

/// Returns the cursor of an IP device row at (`site`, `ip`).
fn ip_device_cursor(site: &str, ip: IpAddr) -> Vec<u8> {
    format!("{site}/{ip}").into_bytes()
}

/// Returns the (site, IP) an IP device row cursor holds.
fn ip_device_key(cursor: &[u8]) -> Result<(String, IpAddr)> {
    let (site, ip) = cursor_text(cursor)?
        .split_once('/')
        .ok_or("invalid cursor")?;
    let ip = ip.parse().map_err(|_| "invalid cursor")?;
    Ok((site.to_string(), ip))
}

/// Returns the cursor of the IPv6 network `network` of the IP device rows of
/// `site`.
fn ip_network_cursor(site: &str, network: IpNet) -> Vec<u8> {
    format!("{site}/{network}").into_bytes()
}

/// Returns the (site, network) an IPv6 network cursor holds.
fn ip_network_key(cursor: &[u8]) -> Result<(String, IpNet)> {
    let (site, network) = cursor_text(cursor)?
        .split_once('/')
        .ok_or("invalid cursor")?;
    let network = network.parse().map_err(|_| "invalid cursor")?;
    Ok((site.to_string(), network))
}

/// Returns the cursor of the change history entry at `key`.
fn change_cursor(key: &DaiDeviceChangeKey) -> Vec<u8> {
    serde_json::to_vec(&(key.time, key.device.to_string(), key.version))
        .expect("a tuple of numbers and a text serializes")
}

/// Returns the position a change history cursor holds.
fn change_key(cursor: &[u8]) -> Result<DaiDeviceChangeKey> {
    let (time, device, version): (i64, String, u64) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    let device = device.parse().map_err(|_| "invalid cursor")?;
    Ok(DaiDeviceChangeKey {
        time,
        device,
        version,
    })
}

#[derive(Default)]
pub(super) struct DaiDeviceQuery;

#[Object]
impl DaiDeviceQuery {
    /// Returns the applied classification pack's choices for the whole installation.
    /// OS names and vendors are sorted by text; versions retain pack order.
    /// Without an applied pack both lists are empty. Available to System Administrator,
    /// Security Administrator, Security Manager and Security Monitor, without customer scope.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_classification_vocabulary(
        &self,
        ctx: &Context<'_>,
    ) -> Result<DaiClassificationVocabulary> {
        let store = crate::graphql::get_store(ctx)?;
        Ok(store.classification_tables().as_ref().into())
    }

    /// Returns one lookup per asked device id, in input order, including
    /// duplicates. Old ids follow aliases to the current device's list row
    /// as of the request time. Unknown or malformed ids have a null device.
    /// More than 1,000 ids refuse the whole call; an empty list returns an
    /// empty list.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_devices_by_id(
        &self,
        ctx: &Context<'_>,
        #[graphql(desc = "The customer whose devices to read; requires access to the customer.")]
        customer_id: ID,
        #[graphql(desc = "Up to 1,000 device ids, with duplicates kept in their input positions.")]
        device_ids: Vec<ID>,
    ) -> Result<Vec<DaiDeviceLookup>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        if device_ids.len() > DAI_DEVICES_BY_ID_MAX_IDS {
            return Err(DaiDevicesByIdError::TooManyIds {
                count: device_ids.len(),
            }
            .to_string()
            .into());
        }
        let now = request_time(ctx)?;
        let asked: Vec<_> = device_ids
            .into_iter()
            .map(|id| {
                let parsed = parse_device_id::<uuid::Uuid>(&id).ok();
                (id, parsed)
            })
            .collect();
        let valid: Vec<_> = asked.iter().filter_map(|(_, id)| *id).collect();
        let store = crate::graphql::get_store(ctx)?;
        let mut rows = store
            .dai_devices_by_id(customer_id, &valid, now)
            .map_err(dai_refusal)?
            .into_iter();
        asked
            .into_iter()
            .map(|(asked_id, id)| {
                let device = if id.is_some() {
                    rows.next()
                        .ok_or("review-database answered fewer ids than it was given")?
                        .1
                        .map(|inner| DaiDevice { customer_id, inner })
                } else {
                    None
                };
                Ok(DaiDeviceLookup { asked_id, device })
            })
            .collect()
    }

    /// The customer's devices that match `filter`, ordered by device id.
    ///
    /// Each row carries the device's current IPs, the bindings in effect
    /// now, or, for a device with none, its binding with the latest start.
    /// The site and network filters match a device one of whose current IPs
    /// (or, with none, whose latest binding) is at a listed site and in the
    /// network; the seen range matches a device whose first-to-last seen
    /// range overlaps it.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    #[allow(clippy::too_many_arguments)] // The customer, the filter and the connection arguments.
    async fn dai_devices(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        filter: Option<DaiDeviceFilterInput>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiDevice, DaiTotalCount, EmptyFields>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let filter = filter.map(DaiDeviceFilterInput::parse).transpose()?;
        let now = request_time(ctx)?;
        query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request
                    .from
                    .as_deref()
                    .map(|cursor| parse_device_id(cursor_text(cursor)?))
                    .transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let page = store
                    .dai_devices(
                        customer_id,
                        &filter.unwrap_or_default(),
                        &request.with_key(from),
                        now,
                    )
                    .map_err(dai_refusal)?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |row| row.device.to_string().into_bytes(),
                    |inner| DaiDevice { customer_id, inner },
                ))
            },
        )
        .await
    }

    /// The customer's IP device rows that match `filter`, ordered by site and
    /// IP.
    ///
    /// An IP device row is an IP address seen in the last 30 days at whose
    /// last seen time no device binding is in effect at its site and IP. It
    /// is not a device and is not counted as one.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    #[allow(clippy::too_many_arguments)] // The customer, the filter and the connection arguments.
    async fn dai_ip_only_devices(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        filter: Option<DaiIpDeviceFilterInput>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiIpDevice, DaiTotalCount, EmptyFields>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let filter = filter.map(DaiIpDeviceFilterInput::parse).transpose()?;
        let now = request_time(ctx)?;
        query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(ip_device_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let page = store
                    .dai_ip_only_devices(
                        customer_id,
                        &filter.unwrap_or_default(),
                        &request.with_key(from),
                        now,
                    )
                    .map_err(dai_refusal)?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |row| ip_device_cursor(&row.site, row.ip),
                    |inner| DaiIpDevice { inner },
                ))
            },
        )
        .await
    }

    /// The IPv6 rows of `daiIpOnlyDevices` for the same `filter`, one row per
    /// site and /64 network, ordered by site and network.
    ///
    /// A filter with `family: IPV4` gives an empty connection. A cursor stays
    /// valid when its row is gone. It answers whether or not device
    /// identification is on.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    #[allow(clippy::too_many_arguments)] // The customer, the filter and the connection arguments.
    async fn dai_ip_only_networks(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        filter: Option<DaiIpDeviceFilterInput>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiIpOnlyNetwork, DaiTotalCount, EmptyFields>>
    {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let filter = filter.map(DaiIpDeviceFilterInput::parse).transpose()?;
        let now = request_time(ctx)?;
        query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(ip_network_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let page = store
                    .dai_ip_only_networks(
                        customer_id,
                        &filter.unwrap_or_default(),
                        &request.with_key(from),
                        now,
                    )
                    .map_err(dai_refusal)?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |row| ip_network_cursor(&row.site, row.network),
                    DaiIpOnlyNetwork::from,
                ))
            },
        )
        .await
    }

    /// The device `deviceId` names, in detail, or null if it names no device
    /// of the customer. An old id, one a merge made an alias, returns the
    /// current device.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_device(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
    ) -> Result<Option<DaiDeviceDetails>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let device = parse_device_id(&device_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_device(customer_id, device, now)
            .map_err(dai_refusal)?
            .map(|inner| DaiDeviceDetails { customer_id, inner }))
    }

    /// The device the endpoint `endpointId` is on now, as `daiDevicesById`
    /// gives it.
    ///
    /// Null for an endpoint without a device, an unknown one, one of another
    /// customer and a malformed id, without telling them apart. An endpoint
    /// has no device before it has sent its network interfaces, unless it was
    /// recognized as a reinstalled one.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_device_by_endpoint(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        endpoint_id: ID,
    ) -> Result<Option<DaiDevice>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let Ok(endpoint) = endpoint_id.trim().parse() else {
            return Ok(None);
        };
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let Some(device) = store
            .dai_endpoint_device(customer_id, endpoint)
            .map_err(dai_refusal)?
        else {
            return Ok(None);
        };
        Ok(store
            .dai_devices_by_id(customer_id, &[device], now)
            .map_err(dai_refusal)?
            .into_iter()
            .find_map(|(_, row)| row)
            .map(|inner| DaiDevice { customer_id, inner }))
    }

    /// The change history of the device `deviceId` names, newest first, with
    /// the entries of every device that was merged into it.
    ///
    /// An old id, one a merge made an alias, is followed to the current
    /// device, and an id that names no device of the customer gives an empty
    /// connection; a malformed one is refused. A cursor stays valid when the
    /// device is merged into another between two pages.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_device_changes(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiChangeEntry, DaiTotalCount, EmptyFields>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let device = parse_unechoed_device_id(&device_id)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(change_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let page = store
                    .dai_device_changes(customer_id, device, &request.with_key(from))
                    .map_err(dai_refusal)?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |change| change_cursor(&change.key()),
                    |inner| DaiChangeEntry { inner },
                ))
            },
        )
        .await
    }

    /// Searches the customer's devices and IP device rows for `text`.
    ///
    /// `text` matches an IP address (the devices bound or fixed to it, and
    /// its IP device rows), a MAC as `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`
    /// or `aabb.ccdd.eeff` in any case, an operator asset id, a current or
    /// old device id, and a case-insensitive substring of a device name.
    /// With includeAccounts, canonical names and forms match substrings ignoring
    /// case, with at least two characters and exact matches first. At most 20
    /// accounts fit within the 100-match total; device matches never displace them.
    /// `truncated` is set if there were more.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_search(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        text: String,
        #[graphql(default = false)] include_accounts: bool,
    ) -> Result<DaiSearchResult> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let result = store
            .dai_search(customer_id, &text, include_accounts, now)
            .map_err(dai_refusal)?;
        Ok(DaiSearchResult {
            matches: result.matches.into_iter().map(Into::into).collect(),
            truncated: result.truncated,
        })
    }
}

/// A closed time range, both ends included.
#[derive(InputObject)]
struct DaiTimeRangeInput {
    from: Timestamp,
    to: Timestamp,
}

impl DaiTimeRangeInput {
    fn parse(self) -> Result<DaiTimeRange, String> {
        Ok(DaiTimeRange {
            from: nanos(self.from, "from")?,
            to: nanos(self.to, "to")?,
        })
    }
}

/// Parses `text` as an IP network, naming `field` in the error.
fn parse_network(text: &str, field: &str) -> Result<IpNet, String> {
    let text = text.trim();
    text.parse::<IpNet>()
        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| format!("{field} {text:?} is not an IP network"))
}

/// The filter of the device list; each field absent matches every device.
#[derive(InputObject)]
struct DaiDeviceFilterInput {
    /// Stored types of any grade or origin; conflicting fields never match.
    device_types: Option<Vec<DaiDeviceType>>,
    /// Stored families of any grade or origin; conflicting fields never match.
    os_families: Option<Vec<DaiOsFamily>>,
    /// Matches at least one of these roles.
    roles: Option<Vec<DaiDeviceRole>>,
    /// Case-insensitive part of the stored vendor; conflicting fields never match.
    vendor: Option<String>,
    /// True selects an empty or conflicting type, false selects the others; absent selects all.
    classification_unknown: Option<bool>,
    /// The site tokens.
    sites: Option<Vec<String>>,
    verdicts: Option<Vec<DaiVerdict>>,
    activities: Option<Vec<DaiActivity>>,
    /// An IP network, such as `10.0.0.0/24`.
    network: Option<String>,
    /// Matches a device whose first-to-last seen range overlaps it; a device
    /// never observed never matches it.
    seen: Option<DaiTimeRangeInput>,
    /// Matches the devices counted in the `devices` of this unknown
    /// fingerprint; a fingerprint not in the list matches none.
    fingerprint: Option<DaiFingerprintInput>,
    /// Matches a device with at least one of these tags, ignoring case and
    /// surrounding whitespace.
    tags: Option<Unechoed<Vec<String>>>,
    /// The criticalities; `NORMAL` also matches a device without one.
    criticalities: Option<Unechoed<Vec<DaiCriticality>>>,
    /// Case-insensitive part of the owner; an empty one matches every device.
    owner: Option<Unechoed<String>>,
    /// True selects the devices without an owner, false selects the others;
    /// absent selects all.
    without_owner: Option<bool>,
    /// Matches a device that matches at least one of these checks as of their
    /// last evaluation; an empty list matches none. A check that is off is
    /// matched by no device, and neither is `PRIVILEGED_GROUP_ADDED`, which is
    /// not about devices.
    checks: Option<Vec<DaiCheckKind>>,
    /// True selects the devices named in at least one conflict whose state is
    /// `OPEN`, whether they hold the identifier or claimed it, false selects
    /// the others; absent selects all.
    open_conflict: Option<bool>,
}

impl DaiDeviceFilterInput {
    fn parse(self) -> Result<DaiDeviceFilter, String> {
        Ok(DaiDeviceFilter {
            fingerprint: self
                .fingerprint
                .map(DaiFingerprintInput::parse)
                .transpose()?,
            sites: self.sites,
            verdicts: self
                .verdicts
                .map(|verdicts| verdicts.into_iter().map(Into::into).collect()),
            activities: self
                .activities
                .map(|activities| activities.into_iter().map(Into::into).collect()),
            network: self
                .network
                .as_deref()
                .map(|network| parse_network(network, "network"))
                .transpose()?,
            seen: self.seen.map(DaiTimeRangeInput::parse).transpose()?,
            roles: self
                .roles
                .map(|values| values.into_iter().map(Into::into).collect()),
            device_types: self
                .device_types
                .map(|values| values.into_iter().map(Into::into).collect()),
            os_families: self
                .os_families
                .map(|values| values.into_iter().map(Into::into).collect()),
            vendor: self.vendor,
            type_unknown: self.classification_unknown,
            tags: self.tags.map(|tags| tags.0),
            criticalities: self
                .criticalities
                .map(|values| values.0.into_iter().map(Into::into).collect()),
            owner: self.owner.map(|owner| owner.0),
            without_owner: self.without_owner,
            checks: self
                .checks
                .map(|values| values.into_iter().map(Into::into).collect()),
            open_conflict: self.open_conflict,
        })
    }
}

/// The filter of the IP device rows; each field absent matches every row.
#[derive(InputObject)]
struct DaiIpDeviceFilterInput {
    /// The site tokens.
    sites: Option<Vec<String>>,
    /// An IP network, such as `10.0.0.0/24`.
    network: Option<String>,
    /// Matches a row whose first-to-last seen range overlaps it.
    seen: Option<DaiTimeRangeInput>,
    /// Matches a row whose address is of this family. Left out or null, both
    /// families match.
    family: Option<DaiIpFamily>,
}

/// The family of an IP address.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiIpFamily")]
enum DaiIpFamily {
    #[graphql(name = "IPV4")]
    V4,
    #[graphql(name = "IPV6")]
    V6,
}

impl DaiIpDeviceFilterInput {
    /// Returns the filter review-database takes.
    ///
    /// The error does not repeat the text of `network`, which may be an address.
    fn parse(self) -> Result<DaiIpDeviceFilter, String> {
        Ok(DaiIpDeviceFilter {
            sites: self.sites,
            network: self
                .network
                .as_deref()
                .map(|network| parse_network(network, "network"))
                .transpose()
                .map_err(|_| "network is not an IP network")?,
            seen: self.seen.map(DaiTimeRangeInput::parse).transpose()?,
            family: self.family.map(Into::into),
        })
    }
}

/// A row of the device list.
struct DaiDevice {
    customer_id: u32,
    inner: DaiDeviceListRow,
}

/// The current device, if any, for one asked id.
#[derive(SimpleObject)]
struct DaiDeviceLookup {
    /// The id exactly as asked, including when malformed or an alias.
    asked_id: ID,
    /// The current device's list row; null for an unknown or malformed id.
    device: Option<DaiDevice>,
}

#[Object]
impl DaiDevice {
    /// Stored type at any grade or origin; null when empty or in conflict.
    async fn device_type(&self) -> Option<DaiDeviceType> {
        self.inner
            .classification
            .device_type
            .value()
            .copied()
            .map(Into::into)
    }
    /// Stored family at any grade or origin; null when empty or in conflict.
    async fn os_family(&self) -> Option<DaiOsFamily> {
        self.inner
            .classification
            .os_family
            .value()
            .copied()
            .map(Into::into)
    }
    /// Stored OS name at any grade or origin; null when empty or in conflict.
    async fn os_name(&self) -> Option<&str> {
        self.inner
            .classification
            .os_name
            .value()
            .map(String::as_str)
    }
    /// Stored vendor at any grade or origin; null when empty or in conflict.
    async fn vendor(&self) -> Option<&str> {
        self.inner.classification.vendor.value().map(String::as_str)
    }
    /// Stored roles in store order, at any grade or origin.
    async fn roles(&self) -> Vec<DaiDeviceRole> {
        self.inner
            .classification
            .roles
            .iter()
            .map(|r| r.value.into())
            .collect()
    }
    async fn classification_marks(&self) -> DaiClassificationMarks {
        (&self.inner.classification).into()
    }

    async fn device_id(&self) -> ID {
        ID(self.inner.device.to_string())
    }

    /// The endpoints the device has now, ordered by id; empty if it has none.
    ///
    /// They are read for each device on its own, so select the field for many
    /// devices only when it is needed.
    async fn endpoints(&self, ctx: &Context<'_>) -> Result<Vec<DaiDeviceEndpoint>> {
        endpoint::of_device(ctx, self.customer_id, self.inner.device)
    }

    /// Every old id that leads to this device, including alias chains,
    /// in review-database order; empty when the device has no aliases.
    async fn alias_ids(&self) -> Vec<ID> {
        self.inner
            .alias_ids
            .iter()
            .map(|id| ID(id.to_string()))
            .collect()
    }

    async fn verdict(&self) -> DaiVerdict {
        self.inner.verdict.into()
    }

    async fn activity(&self) -> DaiActivity {
        self.inner.activity.into()
    }

    async fn representative_name(&self) -> Option<&str> {
        self.inner.representative_name.as_deref()
    }

    /// Null for a device that no observation and no endpoint has shown yet.
    async fn first_seen(&self) -> Option<Timestamp> {
        self.inner.first_seen.map(timestamp)
    }

    /// Null for a device that no observation and no endpoint has shown yet.
    async fn last_seen(&self) -> Option<Timestamp> {
        self.inner.last_seen.map(timestamp)
    }

    /// The bindings in effect now, ordered by site, IP and start.
    async fn current_ips(&self) -> Vec<DaiCurrentIpEntry<'_>> {
        self.inner
            .current_ips
            .iter()
            .map(|inner| DaiCurrentIpEntry { inner })
            .collect()
    }

    /// The binding with the latest start, for a device with no current IP
    /// that has a binding.
    async fn latest_binding(&self) -> Option<DaiBindingSpanEntry<'_>> {
        self.inner
            .latest_binding
            .as_ref()
            .map(|inner| DaiBindingSpanEntry { inner })
    }

    /// The tags an operator set, ordered ignoring case.
    async fn tags(&self) -> &[String] {
        &self.inner.tags
    }

    /// The person in charge an operator set.
    async fn owner(&self) -> Option<&str> {
        self.inner.owner.as_deref()
    }

    /// Null if no operator set one, which is not the same as `NORMAL`.
    async fn criticality(&self) -> Option<DaiCriticality> {
        self.inner.criticality.map(Into::into)
    }

    /// The checks the device matches as of their last evaluation, in the
    /// order of `DaiCheckKind`, without those that are off.
    async fn checks(&self) -> Vec<DaiCheckKind> {
        self.inner
            .checks
            .iter()
            .copied()
            .filter_map(DaiCheckKind::of)
            .collect()
    }

    /// The identifiers the device held before and does not hold now, those no
    /// device holds now included, each once: latest `leftAt` first. Empty if
    /// there are none.
    ///
    /// Not among them are moves between devices that were merged later,
    /// identifiers moved by a split, and moves older than the customer's
    /// `historyRetentionDays`.
    ///
    /// They are read for each device on its own, so select the field for
    /// many devices only when it is needed.
    async fn earlier_identifiers(&self, ctx: &Context<'_>) -> Result<Vec<DaiEarlierIdentifier>> {
        // review-database gives them only with the device detail.
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let detail = store
            .dai_device(self.customer_id, self.inner.device, now)
            .map_err(dai_refusal)?;
        Ok(detail.map_or_else(Vec::new, |detail| {
            detail
                .earlier_identifiers
                .into_iter()
                .map(Into::into)
                .collect()
        }))
    }
}

/// An IP address a device holds now.
struct DaiCurrentIpEntry<'a> {
    inner: &'a DaiCurrentIp,
}

#[Object(name = "DaiCurrentIp")]
impl DaiCurrentIpEntry<'_> {
    async fn site(&self) -> &str {
        &self.inner.site
    }

    async fn ip(&self) -> String {
        self.inner.ip.to_string()
    }

    /// The start of the binding in effect now.
    async fn start(&self) -> Timestamp {
        timestamp(self.inner.start)
    }
}

/// A binding of a device.
struct DaiBindingSpanEntry<'a> {
    inner: &'a DaiBindingSpan,
}

#[Object(name = "DaiBindingSpan")]
impl DaiBindingSpanEntry<'_> {
    async fn site(&self) -> &str {
        &self.inner.site
    }

    async fn ip(&self) -> String {
        self.inner.ip.to_string()
    }

    async fn start(&self) -> Timestamp {
        timestamp(self.inner.start)
    }

    /// The effective end; null while the binding is open.
    async fn end(&self) -> Option<Timestamp> {
        self.inner.end.map(timestamp)
    }

    /// Whether `end` is an estimate rather than a stored close.
    async fn end_estimated(&self) -> bool {
        self.inner.end_estimated
    }
}

/// An IP device row: an address seen with no device binding in effect at its
/// last seen time. It is not a device.
struct DaiIpDevice {
    inner: DaiIpDeviceRow,
}

#[Object]
impl DaiIpDevice {
    /// The store's active query state, including answers while queries are off.
    async fn active_query(&self) -> super::active_query::DaiIpActiveQuery<'_> {
        super::active_query::DaiIpActiveQuery {
            inner: &self.inner.active_query,
        }
    }

    async fn site(&self) -> &str {
        &self.inner.site
    }

    async fn ip(&self) -> String {
        self.inner.ip.to_string()
    }

    async fn first_seen(&self) -> Timestamp {
        timestamp(self.inner.first_seen)
    }

    async fn last_seen(&self) -> Timestamp {
        timestamp(self.inner.last_seen)
    }
}

/// The IPv6 rows of `daiIpOnlyDevices` in one /64 network of a site.
#[derive(SimpleObject)]
struct DaiIpOnlyNetwork {
    /// The site token.
    site: String,
    /// The /64 network, in CIDR notation: always the /64, also if the filter
    /// names a smaller network. `daiIpOnlyDevices` with this row's `site` and
    /// `network` lists its addresses.
    network: String,
    /// The number of rows of `daiIpOnlyDevices` in the network that match the
    /// filter.
    address_count: StringNumber<usize>,
    /// The earliest first seen time of these rows.
    first_seen: Timestamp,
    /// The latest last seen time of these rows.
    last_seen: Timestamp,
    /// The visibility of the /64 now, decided from all its active addresses and
    /// not only from these rows; null if none was active in the last 24 hours.
    visibility: Option<DaiIpv6Visibility>,
}

impl From<review_database::DaiIpOnlyNetwork> for DaiIpOnlyNetwork {
    fn from(inner: review_database::DaiIpOnlyNetwork) -> Self {
        Self {
            site: inner.site,
            network: inner.network.to_string(),
            address_count: StringNumber(inner.address_count),
            first_seen: timestamp(inner.first_seen),
            last_seen: timestamp(inner.last_seen),
            visibility: inner.visibility.map(Into::into),
        }
    }
}

/// The kind of a strong identifier of a device.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiIdentifierKind {
    /// A MAC address, as lowercase colon-separated hex.
    Mac,
    /// An operator asset id, as imported.
    OperatorAssetId,
    /// A machine account, as `<CNAME>@<REALM>` ASCII-uppercased.
    MachineAccount,
    /// The id of an endpoint on the device, as lowercase hyphenated hex.
    EndpointId,
    /// The hash of the machine id an endpoint on the device reported, as
    /// lowercase hex.
    MachineIdHash,
    /// The SMBIOS UUID an endpoint on the device reported, as lowercase
    /// hyphenated hex, followed by `/` and the serial number if that is
    /// usable.
    Smbios,
}

impl From<review_database::DaiIdentifierKind> for DaiIdentifierKind {
    fn from(kind: review_database::DaiIdentifierKind) -> Self {
        match kind {
            review_database::DaiIdentifierKind::Mac => Self::Mac,
            review_database::DaiIdentifierKind::OperatorAssetId => Self::OperatorAssetId,
            review_database::DaiIdentifierKind::MachineAccount => Self::MachineAccount,
            review_database::DaiIdentifierKind::EndpointId => Self::EndpointId,
            review_database::DaiIdentifierKind::MachineIdHash => Self::MachineIdHash,
            review_database::DaiIdentifierKind::Smbios => Self::Smbios,
        }
    }
}

impl From<DaiIdentifierKind> for review_database::DaiIdentifierKind {
    fn from(kind: DaiIdentifierKind) -> Self {
        match kind {
            DaiIdentifierKind::Mac => Self::Mac,
            DaiIdentifierKind::OperatorAssetId => Self::OperatorAssetId,
            DaiIdentifierKind::MachineAccount => Self::MachineAccount,
            DaiIdentifierKind::EndpointId => Self::EndpointId,
            DaiIdentifierKind::MachineIdHash => Self::MachineIdHash,
            DaiIdentifierKind::Smbios => Self::Smbios,
        }
    }
}

/// The source of a device name, ranked lowest first: DNS query, DNS canonical,
/// DNS PTR, NBNS, LLMNR, mDNS, DHCP, host, operator.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiNameSource")]
enum DaiNameSource {
    /// A name queried through DNS.
    DnsQuery,
    /// A canonical name reached through a DNS CNAME chain.
    DnsCanonical,
    /// A name returned by a DNS PTR lookup.
    DnsPtr,
    /// A name supplied by NBNS.
    Nbns,
    /// A name supplied by LLMNR.
    Llmnr,
    /// A host name advertised through mDNS.
    Mdns,
    /// A DHCP hostname.
    Dhcp,
    /// The host name an endpoint on the device reported.
    Host,
    /// A name an operator set.
    Operator,
}

/// How a device came to be.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiOrigin")]
enum DaiOrigin {
    /// Created by an observation, or by what an endpoint reported.
    Observation,
    /// Created by an operator import.
    Import,
}

/// Why a device id became an alias of another.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiAliasReason")]
enum DaiAliasReason {
    /// The device was merged into the current one.
    Merged,
    /// An import replaced the device by the current one.
    Imported,
}

/// The kind of a device change.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiChangeKind")]
enum DaiChangeKind {
    Created,
    Changed,
    Merged,
    Split,
}

/// The operation of a changed field.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiChangeOp")]
enum DaiChangeOp {
    Set,
    Add,
    Remove,
}

/// What made a device change.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum DaiChangeSource {
    /// An observation, or what an endpoint reported, of `observationKind`.
    Observation,
    /// An operator import.
    Import,
    /// Another operator operation.
    Operator,
    /// Retention.
    Expiry,
    /// The applied classification pack changed.
    RuleRecompute,
    /// Made without an operator, such as an automatic merge of two devices.
    Automatic,
}

impl From<review_database::DaiChangeSource> for DaiChangeSource {
    fn from(source: review_database::DaiChangeSource) -> Self {
        match source {
            review_database::DaiChangeSource::Observation(_) => Self::Observation,
            review_database::DaiChangeSource::Import => Self::Import,
            review_database::DaiChangeSource::Operator => Self::Operator,
            review_database::DaiChangeSource::Expiry => Self::Expiry,
            review_database::DaiChangeSource::RuleRecompute { .. } => Self::RuleRecompute,
            review_database::DaiChangeSource::Automatic => Self::Automatic,
        }
    }
}

/// The side of a software string.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_protocol::types::DaiSide")]
enum DaiSide {
    Client,
    Server,
}

/// Where a software string came from.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_protocol::types::DaiSoftwareSource")]
enum DaiSoftwareSource {
    /// An SSH version string.
    Ssh,
    /// An HTTP `User-Agent` header.
    HttpUserAgent,
    /// A TLS certificate subject.
    TlsCertSubject,
}

/// A device in detail.
struct DaiDeviceDetails {
    customer_id: u32,
    inner: DaiDeviceDetail,
}

#[Object(name = "DaiDeviceDetail")]
impl DaiDeviceDetails {
    async fn classification(&self) -> DaiDeviceClassification {
        (&self.inner.classification).into()
    }
    /// Null when the stored override is empty. A set OS name includes its recorded family.
    async fn operator_classification(&self) -> Option<DaiOperatorClassification> {
        (self.inner.operator_classification
            != review_database::DaiOperatorClassification::default())
        .then(|| (&self.inner.operator_classification).into())
    }
    /// Canonical products and versions, in store order.
    async fn software_products(&self) -> Vec<DaiSoftwareProduct> {
        self.inner
            .software_products
            .iter()
            .map(Into::into)
            .collect()
    }

    /// The endpoints the device has now, ordered by id; empty if it has none.
    async fn endpoints(&self, ctx: &Context<'_>) -> Result<Vec<DaiDeviceEndpoint>> {
        endpoint::of_device(ctx, self.customer_id, self.inner.device)
    }

    /// The id asked for.
    async fn requested_id(&self) -> ID {
        ID(self.inner.requested.to_string())
    }

    /// The current device id.
    async fn device_id(&self) -> ID {
        ID(self.inner.device.to_string())
    }

    /// Whether the id asked for is an old id followed through its alias.
    async fn alias_followed(&self) -> bool {
        self.inner.alias_followed
    }

    /// The strong identifiers the device holds, machine accounts and those
    /// its endpoints report included, in the order they were added.
    async fn identifiers(&self) -> Vec<DaiIdentifierEntry<'_>> {
        self.inner
            .identifiers
            .iter()
            .map(|inner| DaiIdentifierEntry { inner })
            .collect()
    }

    /// The identifiers the device held before and does not hold now, those no
    /// device holds now included, each once: latest `leftAt` first. Empty if
    /// there are none.
    ///
    /// Not among them are moves between devices that were merged later,
    /// identifiers moved by a split, and moves older than the customer's
    /// `historyRetentionDays`.
    async fn earlier_identifiers(&self) -> Vec<DaiEarlierIdentifier> {
        self.inner
            .earlier_identifiers
            .iter()
            .cloned()
            .map(Into::into)
            .collect()
    }

    async fn names(&self) -> Vec<DaiNameEntry<'_>> {
        self.inner.names.iter().map(DaiNameEntry::new).collect()
    }

    async fn representative_name(&self) -> Option<&str> {
        self.inner.representative_name.as_deref()
    }

    /// Whether the device was seen serving DHCP within the customer's history,
    /// the last `historyRetentionDays` days.
    async fn was_dhcp_server(&self) -> bool {
        self.inner.was_dhcp_server
    }

    async fn verdict(&self) -> DaiVerdict {
        self.inner.verdict.into()
    }

    async fn activity(&self) -> DaiActivity {
        self.inner.activity.into()
    }

    async fn origin(&self) -> DaiOrigin {
        self.inner.origin.into()
    }

    /// The operator asset id.
    async fn asset_id(&self) -> Option<&str> {
        self.inner.operator_asset_id.as_deref()
    }

    /// The operator memo; empty for none.
    async fn memo(&self) -> &str {
        &self.inner.memo
    }

    /// The tags an operator set, ordered ignoring case.
    async fn tags(&self) -> &[String] {
        &self.inner.tags
    }

    /// The person in charge an operator set.
    async fn owner(&self) -> Option<&str> {
        self.inner.owner.as_deref()
    }

    /// Null if no operator set one, which is not the same as `NORMAL`.
    async fn criticality(&self) -> Option<DaiCriticality> {
        self.inner.criticality.map(Into::into)
    }

    /// The checks the device matches as of their last evaluation, in the
    /// order of `DaiCheckKind`, without those that are off.
    async fn checks(&self) -> Vec<DaiCheckKind> {
        self.inner
            .checks
            .iter()
            .copied()
            .filter_map(DaiCheckKind::of)
            .collect()
    }

    /// The device version, incremented by every substantive change.
    async fn version(&self) -> StringNumber<u64> {
        StringNumber(self.inner.version)
    }

    /// Null for a device that no observation and no endpoint has shown yet.
    async fn first_seen(&self) -> Option<Timestamp> {
        self.inner.first_seen.map(timestamp)
    }

    /// Null for a device that no observation and no endpoint has shown yet.
    async fn last_seen(&self) -> Option<Timestamp> {
        self.inner.last_seen.map(timestamp)
    }

    /// The addresses an operator fixed to the device.
    async fn fixed_ips(&self) -> Vec<DaiSiteIp> {
        self.inner
            .fixed_ips
            .iter()
            .map(|(site, ip)| DaiSiteIp {
                site: site.clone(),
                ip: ip.to_string(),
            })
            .collect()
    }

    /// Every binding of the device, newest start first.
    async fn ip_history(&self) -> Vec<DaiIpHistoryEntry<'_>> {
        self.inner
            .ip_history
            .iter()
            .map(|inner| DaiIpHistoryEntry { inner })
            .collect()
    }

    /// The services, ordered by port and protocol.
    async fn services(&self) -> Vec<DaiServiceEntry<'_>> {
        self.inner
            .services
            .iter()
            .map(|inner| DaiServiceEntry { inner })
            .collect()
    }

    async fn software(&self) -> Vec<DaiSoftwareEntry<'_>> {
        self.inner
            .software
            .iter()
            .map(|inner| DaiSoftwareEntry { inner })
            .collect()
    }

    /// The DHCP fingerprints, in the stored order.
    async fn dhcp_fingerprints(&self) -> Vec<attributes::DaiDhcpFingerprint> {
        self.inner
            .dhcp_fingerprints
            .iter()
            .filter_map(attributes::fingerprint)
            .collect()
    }

    /// The observed device attributes, in the stored order.
    async fn observed_attributes(&self) -> Vec<attributes::DaiObservedAttribute> {
        self.inner
            .observed_attributes
            .iter()
            .filter_map(attributes::attribute)
            .collect()
    }

    /// The old ids aliased to the device, ordered by time and then id.
    async fn aliases(&self) -> Vec<DaiAliasEntry<'_>> {
        self.inner
            .aliases
            .iter()
            .map(|inner| DaiAliasEntry { inner })
            .collect()
    }
}

/// An IP address at a site.
#[derive(Clone, SimpleObject)]
pub(super) struct DaiSiteIp {
    /// The site token.
    pub(super) site: String,
    pub(super) ip: String,
}

/// A strong identifier of a device.
struct DaiIdentifierEntry<'a> {
    inner: &'a DaiDeviceIdentifier,
}

#[Object(name = "DaiDeviceIdentifier")]
impl DaiIdentifierEntry<'_> {
    /// The account with this machine account name, or null for other kinds
    /// and when no account has been observed.
    async fn account_id(&self) -> Option<ID> {
        self.inner.account.map(|id| ID(id.to_string()))
    }
    async fn kind(&self) -> DaiIdentifierKind {
        self.inner.identifier.kind.into()
    }

    /// The value, in the form its kind describes.
    async fn value(&self) -> &str {
        &self.inner.identifier.value
    }

    /// When the identifier was last confirmed.
    async fn last_confirmed(&self) -> Option<Timestamp> {
        self.inner.last_confirmed.map(timestamp)
    }

    /// The devices that held the identifier before, latest `leftAt` first.
    /// A device that held it several times appears once for each time. Empty
    /// if there are none.
    ///
    /// Not among them are moves between devices that were merged later, the
    /// device a split moved the identifier from, and owners older than the
    /// customer's `historyRetentionDays`.
    async fn earlier_owners(&self) -> Vec<DaiEarlierOwner> {
        self.inner
            .earlier_owners
            .iter()
            .map(|owner| DaiEarlierOwner {
                device_id: ID(owner.device.to_string()),
                left_at: timestamp(owner.left),
            })
            .collect()
    }

    /// Whether endpoints of several devices reported this MAC address in the
    /// last 30 days. Always false for other kinds.
    async fn shared_adapter(&self) -> bool {
        self.inner.shared_adapter
    }
}

/// A device that held an identifier before.
#[derive(SimpleObject)]
struct DaiEarlierOwner {
    /// The current device id.
    device_id: ID,
    /// When the identifier left the device.
    left_at: Timestamp,
}

/// A strong identifier a device held before and does not hold now.
#[derive(SimpleObject)]
struct DaiEarlierIdentifier {
    kind: DaiIdentifierKind,
    /// The value, in the form its kind describes.
    value: String,
    /// When the identifier last left the device.
    left_at: Timestamp,
}

impl From<review_database::DaiEarlierIdentifier> for DaiEarlierIdentifier {
    fn from(earlier: review_database::DaiEarlierIdentifier) -> Self {
        Self {
            kind: earlier.identifier.kind.into(),
            value: earlier.identifier.value,
            left_at: timestamp(earlier.left),
        }
    }
}

/// A name of a device.
pub(super) struct DaiNameEntry<'a> {
    inner: &'a DaiDeviceName,
}

impl<'a> DaiNameEntry<'a> {
    pub(super) fn new(inner: &'a DaiDeviceName) -> Self {
        Self { inner }
    }
}

#[Object(name = "DaiDeviceName")]
impl DaiNameEntry<'_> {
    async fn value(&self) -> &str {
        &self.inner.value
    }

    async fn source(&self) -> DaiNameSource {
        self.inner.source.into()
    }

    async fn last_seen(&self) -> Timestamp {
        timestamp(self.inner.last_seen)
    }
}

/// A binding in a device's IP history.
struct DaiIpHistoryEntry<'a> {
    inner: &'a DaiDeviceBinding,
}

#[Object(name = "DaiDeviceBinding")]
impl DaiIpHistoryEntry<'_> {
    async fn site(&self) -> &str {
        &self.inner.site
    }

    async fn ip(&self) -> String {
        self.inner.ip.to_string()
    }

    async fn start(&self) -> Timestamp {
        timestamp(self.inner.start)
    }

    /// The effective end; null while the binding is open.
    async fn end(&self) -> Option<Timestamp> {
        self.inner.end.map(timestamp)
    }

    /// Whether `end` is an estimate rather than a stored close.
    async fn end_estimated(&self) -> bool {
        self.inner.end_estimated
    }

    /// The kind of the observation that started the binding,
    /// `ENDPOINT_REPORT` if an endpoint of the device reported the address.
    async fn evidence_kind(&self) -> Option<DaiObservationKind> {
        self.inner.evidence_kind.map(Into::into)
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

/// A service of a device.
struct DaiServiceEntry<'a> {
    inner: &'a DaiService,
}

#[Object(name = "DaiService")]
impl DaiServiceEntry<'_> {
    async fn port(&self) -> u16 {
        self.inner.port
    }

    /// The IP protocol number.
    async fn protocol(&self) -> u8 {
        self.inner.protocol
    }

    /// Whether the service was seen used by a client outside the customer's
    /// networks.
    async fn external_client(&self) -> bool {
        self.inner.external_client
    }

    async fn first_seen(&self) -> Timestamp {
        timestamp(self.inner.first_seen)
    }

    async fn last_seen(&self) -> Timestamp {
        timestamp(self.inner.last_seen)
    }

    /// Whether an operator removed it.
    async fn removed(&self) -> bool {
        self.inner.removed
    }

    /// Whether it was last seen more than 30 days ago.
    async fn not_seen(&self) -> bool {
        self.inner.not_seen
    }
}

/// A software string of a device.
struct DaiSoftwareEntry<'a> {
    inner: &'a DaiSoftware,
}

#[Object(name = "DaiSoftware")]
impl DaiSoftwareEntry<'_> {
    async fn side(&self) -> DaiSide {
        self.inner.side.into()
    }

    async fn source(&self) -> DaiSoftwareSource {
        self.inner.source.into()
    }

    async fn text(&self) -> &str {
        &self.inner.text
    }

    async fn first_seen(&self) -> Timestamp {
        timestamp(self.inner.first_seen)
    }

    async fn last_seen(&self) -> Timestamp {
        timestamp(self.inner.last_seen)
    }
}

/// An entry of a device's change history.
struct DaiChangeEntry {
    inner: DaiDeviceChange,
}

#[Object(name = "DaiDeviceChange")]
impl DaiChangeEntry {
    /// The id the entry was recorded under. For an entry of a device that was
    /// merged into the one asked for, it is the old id of that device.
    async fn device_id(&self) -> ID {
        ID(self.inner.device.to_string())
    }

    /// The version the change made of the device it was recorded under.
    async fn version(&self) -> StringNumber<u64> {
        StringNumber(self.inner.version)
    }

    async fn kind(&self) -> DaiChangeKind {
        self.inner.kind.into()
    }

    /// The other device of a merge or a split, as its current id.
    async fn related_device_id(&self) -> Option<ID> {
        self.inner
            .related_device
            .map(|device| ID(device.to_string()))
    }

    /// The fields the change changed.
    async fn fields(&self) -> Vec<DaiFieldChangeEntry<'_>> {
        self.inner
            .fields
            .iter()
            .map(|inner| DaiFieldChangeEntry { inner })
            .collect()
    }

    async fn time(&self) -> Timestamp {
        timestamp(self.inner.time)
    }

    /// What made the change.
    async fn source(&self) -> DaiChangeSource {
        self.inner.source.into()
    }

    async fn from_pack_version(&self) -> Option<String> {
        match self.inner.source {
            review_database::DaiChangeSource::RuleRecompute { from, .. } => {
                from.map(|v| v.to_string())
            }
            _ => None,
        }
    }

    async fn to_pack_version(&self) -> Option<String> {
        match self.inner.source {
            review_database::DaiChangeSource::RuleRecompute { to, .. } => Some(to.to_string()),
            _ => None,
        }
    }

    /// What led to an automatic merge; null for any other change, an
    /// operator's merge included.
    async fn reason(&self) -> Option<DaiChangeReason> {
        self.inner.reason.as_ref().map(|reason| DaiChangeReason {
            endpoint_id: ID(reason.endpoint.to_string()),
            mac: reason.mac.clone(),
        })
    }

    /// The observation kind of a change an observation, or what an endpoint
    /// reported, made.
    async fn observation_kind(&self) -> Option<DaiObservationKind> {
        match self.inner.source {
            review_database::DaiChangeSource::Observation(kind) => kind.map(Into::into),
            _ => None,
        }
    }
}

/// What led to an automatic merge of two devices: an endpoint on one of them
/// reported a MAC address the other one held.
#[derive(SimpleObject)]
struct DaiChangeReason {
    /// The endpoint that reported the MAC address.
    endpoint_id: ID,
    /// The MAC address, as lowercase colon-separated hex.
    mac: String,
}

/// A field a device change changed.
struct DaiFieldChangeEntry<'a> {
    inner: &'a DaiFieldChange,
}

#[Object(name = "DaiFieldChange")]
impl DaiFieldChangeEntry<'_> {
    /// The field.
    async fn path(&self) -> &str {
        &self.inner.path
    }

    async fn op(&self) -> DaiChangeOp {
        self.inner.op.into()
    }

    /// The value before, as JSON text; `null` for none.
    async fn before(&self) -> &str {
        &self.inner.before
    }

    /// The value after, as JSON text; `null` for none.
    async fn after(&self) -> &str {
        &self.inner.after
    }
}

/// An old device id that now names the device.
struct DaiAliasEntry<'a> {
    inner: &'a DaiDeviceAlias,
}

#[Object(name = "DaiDeviceAlias")]
impl DaiAliasEntry<'_> {
    /// The old id.
    async fn device_id(&self) -> ID {
        ID(self.inner.device.to_string())
    }

    /// When it became an alias.
    async fn time(&self) -> Timestamp {
        timestamp(self.inner.time)
    }

    async fn reason(&self) -> DaiAliasReason {
        self.inner.reason.into()
    }
}

/// What a search text matched.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiSearchMatchKind")]
enum DaiSearchMatchKind {
    /// An IP address.
    Ip,
    /// A MAC address.
    Mac,
    /// An operator asset id.
    AssetId,
    /// A current device id.
    DeviceId,
    /// An old device id.
    OldDeviceId,
    /// A substring of a device name.
    Name,
    /// A name returned by an active query for an IP device.
    ActiveQueryName,
    Account,
}

/// The result of a search.
struct DaiSearchResult {
    matches: Vec<DaiSearchHit>,
    truncated: bool,
}

#[Object]
impl DaiSearchResult {
    /// At most 100 matches.
    async fn matches(&self) -> &[DaiSearchHit] {
        &self.matches
    }

    /// Whether more matches were found than returned.
    async fn truncated(&self) -> bool {
        self.truncated
    }
}

/// One search match.
struct DaiSearchHit {
    matched: DaiSearchMatchKind,
    target: DaiSearchTargetEntry,
}

impl From<DaiSearchMatch> for DaiSearchHit {
    fn from(hit: DaiSearchMatch) -> Self {
        Self {
            matched: hit.matched.into(),
            target: match hit.target {
                DaiSearchTarget::Account(account) => {
                    DaiSearchTargetEntry::Account(DaiSearchAccount {
                        account_id: ID(account.to_string()),
                    })
                }
                DaiSearchTarget::Device(device) => DaiSearchTargetEntry::Device(DaiSearchDevice {
                    device_id: ID(device.to_string()),
                    device_name: hit.device_name,
                }),
                DaiSearchTarget::IpDevice {
                    site,
                    ip,
                    last_seen,
                } => DaiSearchTargetEntry::IpDevice(DaiSearchIpDevice {
                    site,
                    ip: ip.to_string(),
                    last_seen,
                }),
            },
        }
    }
}

#[Object(name = "DaiSearchMatch")]
impl DaiSearchHit {
    /// What the text matched.
    async fn matched(&self) -> DaiSearchMatchKind {
        self.matched
    }

    /// The device or the IP device row the match names.
    async fn target(&self) -> &DaiSearchTargetEntry {
        &self.target
    }
}

/// What a search match names.
#[derive(Union)]
#[graphql(name = "DaiSearchTarget")]
enum DaiSearchTargetEntry {
    Device(DaiSearchDevice),
    IpDevice(DaiSearchIpDevice),
    Account(DaiSearchAccount),
}

/// A device a search matched.
#[derive(SimpleObject)]
struct DaiSearchDevice {
    /// The current device id.
    device_id: ID,
    /// The device's representative name, whatever the text matched; null if
    /// it has none.
    device_name: Option<String>,
}

/// An IP device row a search matched.
struct DaiSearchIpDevice {
    site: String,
    ip: String,
    last_seen: i64,
}

#[Object]
impl DaiSearchIpDevice {
    async fn site(&self) -> &str {
        &self.site
    }

    async fn ip(&self) -> &str {
        &self.ip
    }

    async fn last_seen(&self) -> Timestamp {
        timestamp(self.last_seen)
    }
}

/// An account a search matched.
#[derive(SimpleObject)]
struct DaiSearchAccount {
    account_id: ID,
}

#[cfg(test)]
mod listed_tests {
    use super::*;

    struct ChangeQuery(DaiDeviceChange);
    #[Object]
    impl ChangeQuery {
        async fn change(&self) -> DaiChangeEntry {
            DaiChangeEntry {
                inner: self.0.clone(),
            }
        }
    }

    #[tokio::test]
    async fn a_change_names_its_source_and_the_kind_of_what_an_endpoint_reported() {
        use review_database::DaiChangeSource as Source;
        use review_protocol::types::DaiObservationKind as Kind;
        for (source, expected) in [
            (
                Source::Observation(Some(Kind::DcLog)),
                ["OBSERVATION", "DC_LOG"],
            ),
            (
                Source::Observation(Some(Kind::WindowsLogon)),
                ["OBSERVATION", "WINDOWS_LOGON"],
            ),
            (
                Source::Observation(Some(Kind::LinuxLogon)),
                ["OBSERVATION", "LINUX_LOGON"],
            ),
            (
                Source::Observation(Some(Kind::HostState)),
                ["OBSERVATION", "HOST_STATE"],
            ),
            (
                Source::Observation(Some(Kind::EndpointReport)),
                ["OBSERVATION", "ENDPOINT_REPORT"],
            ),
            (Source::Automatic, ["AUTOMATIC", ""]),
        ] {
            let schema = async_graphql::Schema::build(
                ChangeQuery(DaiDeviceChange {
                    device: uuid::Uuid::nil(),
                    version: 1,
                    kind: review_database::DaiChangeKind::Changed,
                    related_device: None,
                    fields: vec![],
                    time: 0,
                    source,
                    reason: None,
                }),
                async_graphql::EmptyMutation,
                async_graphql::EmptySubscription,
            )
            .finish();
            let response = schema
                .execute("{ change { source observationKind } }")
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let [source, kind] = expected;
            assert_eq!(
                response.data.into_json().unwrap(),
                serde_json::json!({ "change": {
                    "source": source,
                    "observationKind": (!kind.is_empty()).then_some(kind),
                } })
            );
        }
    }

    #[tokio::test]
    async fn pack_versions_follow_only_recompute() {
        use review_database::DaiChangeSource as Source;
        let to = "20261218.2".parse().unwrap();
        let from = "20261218.1".parse().unwrap();
        for source in [
            Source::RuleRecompute {
                from: Some(from),
                to,
            },
            Source::RuleRecompute { from: None, to },
            Source::Import,
            Source::Operator,
            Source::Expiry,
            Source::Observation(None),
        ] {
            let inner = DaiDeviceChange {
                device: uuid::Uuid::nil(),
                version: 1,
                kind: review_database::DaiChangeKind::Changed,
                related_device: None,
                fields: vec![],
                time: 0,
                source,
                reason: None,
            };
            let schema = async_graphql::Schema::build(
                ChangeQuery(inner),
                async_graphql::EmptyMutation,
                async_graphql::EmptySubscription,
            )
            .finish();
            let response = schema
                .execute("{ change { source fromPackVersion toPackVersion } }")
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let value = response.data.into_json().unwrap();
            if let Source::RuleRecompute { from, to } = source {
                assert_eq!(value["change"]["source"], "RULE_RECOMPUTE");
                assert_eq!(
                    value["change"]["fromPackVersion"],
                    serde_json::json!(from.map(|v| v.to_string()))
                );
                assert_eq!(value["change"]["toPackVersion"], to.to_string());
            } else {
                assert!(value["change"]["fromPackVersion"].is_null());
                assert!(value["change"]["toPackVersion"].is_null());
            }
        }
    }
}
