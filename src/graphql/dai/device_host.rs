//! What the endpoints of a device report of its hosts: the operating system,
//! the hardware and the administrators, the adapters they share with other
//! devices, the installed software and the open ports.
//!
//! No error and no log line here holds the name of a host, a program, a process
//! or an account, a SID or a MAC.

use std::{collections::HashMap, net::IpAddr};

use async_graphql::{
    Context, Object, Result, SimpleObject, StringNumber,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use review_database::{
    self as db, DaiDeviceHost, DaiHostPage, DaiHostPort, DaiHostSoftware, DaiHostTableRows,
    DaiHostTableSource, DaiPageRequest, DaiSharedMac,
};
use review_protocol::types::{DaiHostHardwareRow, DaiHostOsRow};
use uuid::Uuid;

use super::device::{DaiTotalCount, PageRequest, empty_page};
use super::name::{CurrentAccounts, DaiAccountRef};
use super::unechoed::Unechoed;
use super::{accessible_customer, dai_refusal, parse_unechoed_device_id, request_time, timestamp};
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// The connection of a listing of what the hosts of a device report.
type HostConnection<N> = Connection<OpaqueCursor<Vec<u8>>, N, DaiHostListing, EmptyFields>;

#[derive(Default)]
pub(super) struct DaiDeviceHostQuery;

#[Object]
impl DaiDeviceHostQuery {
    /// What the hosts of the device `deviceId` names report about themselves,
    /// or null if it names no device of the customer.
    ///
    /// An old id, one a merge made an alias, is followed to the current device;
    /// a malformed one is refused. Apart from the administrators, what is
    /// stored is returned however old it is, also while `HOST_STATE` or device
    /// identification is off, so show `confirmedAt` with the values.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_device_host_info(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
    ) -> Result<Option<DaiDeviceHostInfo>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let device = parse_unechoed_device_id(&device_id)?;
        let now = request_time(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let Some(hosts) = store
            .dai_device_hosts(customer_id, device)
            .map_err(dai_refusal)?
        else {
            return Ok(None);
        };
        let administrators = store
            .dai_device_administrators(customer_id, device, now)
            .map_err(dai_refusal)?
            .unwrap_or_default();
        let shared = store
            .dai_shared_macs(customer_id, device, now)
            .map_err(dai_refusal)?;
        let accounts = CurrentAccounts::read(
            &store,
            customer_id,
            administrators
                .iter()
                .flat_map(|host| &host.administrators)
                .filter_map(|administrator| administrator.account),
        )?;
        // Read last, so that it is the current id also if the device was
        // merged into another one meanwhile.
        let names = store
            .dai_names_by_id(customer_id, &[device], &[])
            .map_err(dai_refusal)?;
        let Some(current) = names.devices.first().and_then(|named| named.current) else {
            return Ok(None);
        };

        let mut administrators: HashMap<Uuid, db::DaiHostAdministrators> = administrators
            .into_iter()
            .map(|host| (host.endpoint, host))
            .collect();
        Ok(Some(DaiDeviceHostInfo {
            device_id: ID(current.to_string()),
            hosts: hosts
                .into_iter()
                .map(|host| {
                    let administrators = administrators.remove(&host.endpoint);
                    DaiHostInfo::new(host, administrators, &accounts)
                })
                .collect(),
            shared_adapters: shared.into_iter().map(Into::into).collect(),
        }))
    }

    /// The programs installed on the hosts of the device `deviceId` names,
    /// ordered by name ignoring case. Each row names its endpoint, so a program
    /// on two endpoints is two rows; equal rows of one endpoint are one.
    ///
    /// An old id, one a merge made an alias, is followed to the current device,
    /// and an id that names no device of the customer gives an empty
    /// connection; a malformed one is refused. What is stored is returned
    /// however old it is, also while `HOST_STATE` or device identification is
    /// off, so show the `confirmedAt` of `tables` with the rows. A cursor stays
    /// valid when a table is replaced between two pages.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_device_installed_software(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        #[graphql(
            desc = "Keeps the programs whose name contains it, ignoring case; absent, null or empty, all are listed."
        )]
        name_part: Option<Unechoed<String>>,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<HostConnection<DaiInstalledSoftware>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let device = parse_unechoed_device_id(&device_id)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(software_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let part = name_part.as_ref().map(|part| part.0.as_str());
                let DaiHostPage { tables, page } = host_page(request.with_key(from), |page| {
                    store.dai_device_software(customer_id, device, part, page)
                })?;
                Ok::<_, async_graphql::Error>(request.connection_with(
                    page,
                    |total| DaiHostListing::new(total, tables),
                    software_cursor,
                    Into::into,
                ))
            },
        )
        .await
    }

    /// The ports the hosts of the device `deviceId` names have open, ordered by
    /// port. Each row names its endpoint; equal rows of one endpoint are one.
    ///
    /// These are ports a host has open, whether or not anyone uses them, while
    /// the `services` of a device are those seen in traffic.
    ///
    /// An old id, one a merge made an alias, is followed to the current device,
    /// and an id that names no device of the customer gives an empty
    /// connection; a malformed one is refused. What is stored is returned
    /// however old it is, also while `HOST_STATE` or device identification is
    /// off, so show the `confirmedAt` of `tables` with the rows. A cursor stays
    /// valid when a table is replaced between two pages.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_device_open_ports(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<HostConnection<DaiOpenPort>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let device = parse_unechoed_device_id(&device_id)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(port_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let DaiHostPage { tables, page } = host_page(request.with_key(from), |page| {
                    store.dai_device_ports(customer_id, device, page)
                })?;
                Ok::<_, async_graphql::Error>(request.connection_with(
                    page,
                    |total| DaiHostListing::new(total, tables),
                    port_cursor,
                    Into::into,
                ))
            },
        )
        .await
    }
}

/// Returns the page `request` selects, as `read` reads it from the store, or an
/// empty one if there is no device.
///
/// The store refuses a page of no rows, which the other listings give, so one
/// row is read for it and left out.
fn host_page<T>(
    mut request: DaiPageRequest<T>,
    read: impl FnOnce(&DaiPageRequest<T>) -> anyhow::Result<Option<DaiHostPage<T>>>,
) -> Result<DaiHostPage<T>> {
    let limit = request.limit;
    request.limit = limit.max(1);
    let Some(mut found) = read(&request).map_err(dai_refusal)? else {
        return Ok(DaiHostPage {
            tables: Vec::new(),
            page: empty_page(),
        });
    };
    found.page.has_more |= found.page.rows.len() > limit;
    found.page.rows.truncate(limit);
    Ok(found)
}

/// Returns the cursor of a row of the installed software, which is its content.
fn software_cursor(row: &DaiHostSoftware) -> Vec<u8> {
    serde_json::to_vec(&(
        row.endpoint.to_string(),
        &row.name,
        &row.version,
        &row.publisher,
    ))
    .expect("a tuple of texts serializes")
}

/// Returns the row a cursor of the installed software holds.
fn software_key(cursor: &[u8]) -> Result<DaiHostSoftware> {
    let (endpoint, name, version, publisher): (String, _, _, _) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    Ok(DaiHostSoftware {
        endpoint: endpoint.parse().map_err(|_| "invalid cursor")?,
        name,
        version,
        publisher,
    })
}

/// Returns the cursor of a row of the open ports, which is its content.
fn port_cursor(row: &DaiHostPort) -> Vec<u8> {
    serde_json::to_vec(&(
        row.endpoint.to_string(),
        &row.protocol,
        row.address,
        row.port,
        &row.process_name,
    ))
    .expect("a tuple of texts and a number serializes")
}

/// Returns the row a cursor of the open ports holds.
fn port_key(cursor: &[u8]) -> Result<DaiHostPort> {
    let (endpoint, protocol, address, port, process_name): (String, _, IpAddr, _, _) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    Ok(DaiHostPort {
        endpoint: endpoint.parse().map_err(|_| "invalid cursor")?,
        protocol,
        address,
        port,
        process_name,
    })
}

/// What the hosts of a device report about themselves.
#[derive(SimpleObject)]
struct DaiDeviceHostInfo {
    /// The current device id.
    device_id: ID,
    /// One entry for each of the device's endpoints, ordered by endpoint id.
    hosts: Vec<DaiHostInfo>,
    /// The MAC addresses that endpoints of this device reported in the last 30
    /// days and endpoints of other devices did too, such as that of a docking
    /// station, ordered by MAC address.
    shared_adapters: Vec<DaiSharedAdapter>,
}

/// What an endpoint reports of its host.
#[derive(SimpleObject)]
struct DaiHostInfo {
    endpoint_id: ID,
    /// The host name sent with the endpoint's latest table; null if there is
    /// none.
    host_name: Option<String>,
    /// Whether the stored classification of the device uses the report of this
    /// endpoint, also if operator values hide all of it. At most one host has
    /// it.
    self_report_used: bool,
    /// The operating system; null if the endpoint never sent that table.
    os: Option<DaiHostOs>,
    /// The hardware; null if the endpoint never sent that table.
    hardware: Option<DaiHostHardware>,
    /// The administrators of this host; null if neither its user nor its group
    /// table can be used, see `DaiHostAdministrators`.
    administrators: Option<DaiHostAdministrators>,
}

impl DaiHostInfo {
    fn new(
        host: DaiDeviceHost,
        administrators: Option<db::DaiHostAdministrators>,
        accounts: &CurrentAccounts,
    ) -> Self {
        Self {
            endpoint_id: ID(host.endpoint.to_string()),
            host_name: host.host_name,
            self_report_used: host.is_self_report,
            os: host.os.map(Into::into),
            hardware: host.hardware.map(Into::into),
            administrators: administrators
                .and_then(|administrators| DaiHostAdministrators::new(administrators, accounts)),
        }
    }
}

/// The operating system of a host, as its endpoint reports it. A text is not
/// translated to a name of the classification pack, and what the endpoint did
/// not report is null.
#[derive(SimpleObject)]
struct DaiHostOs {
    /// The last time the endpoint is known to have had this content. It can lag
    /// by up to an hour, and however old it is, the content is returned.
    confirmed_at: Timestamp,
    /// Whether text or the whole row may be missing. Always true if the
    /// endpoint sent the table without a row, as every host has an operating
    /// system.
    partial: bool,
    name: Option<String>,
    version: Option<String>,
    build: Option<String>,
    /// Reported for Windows only.
    edition: Option<String>,
    kernel_release: Option<String>,
    /// The domain the host belongs to; reported for Windows only.
    domain: Option<String>,
    /// The role of the host in its domain, in the endpoint's own words;
    /// reported for Windows only.
    domain_role: Option<String>,
    last_boot: Option<Timestamp>,
    /// When the operating system was installed; reported for Windows only.
    install_time: Option<Timestamp>,
}

impl From<DaiHostTableRows<DaiHostOsRow>> for DaiHostOs {
    fn from(table: DaiHostTableRows<DaiHostOsRow>) -> Self {
        let row = table.rows.into_iter().next();
        let partial = table.partial || row.is_none();
        let row = row.unwrap_or(DaiHostOsRow {
            name: None,
            version: None,
            build: None,
            last_boot: None,
            kernel_release: None,
            edition: None,
            install_time: None,
            domain: None,
            domain_role: None,
        });
        Self {
            confirmed_at: timestamp(table.confirmed_at),
            partial,
            name: row.name,
            version: row.version,
            build: row.build,
            edition: row.edition,
            kernel_release: row.kernel_release,
            domain: row.domain,
            domain_role: row.domain_role,
            last_boot: row.last_boot.map(timestamp),
            install_time: row.install_time.map(timestamp),
        }
    }
}

/// The hardware of a host, as its endpoint reports it. A text is not translated
/// to a name of the classification pack, and what the endpoint did not report
/// is null.
#[derive(SimpleObject)]
struct DaiHostHardware {
    /// The last time the endpoint is known to have had this content. It can lag
    /// by up to an hour, and however old it is, the content is returned.
    confirmed_at: Timestamp,
    /// Whether text or the whole row may be missing. Always true if the
    /// endpoint sent the table without a row, as every host has hardware.
    partial: bool,
    vendor: Option<String>,
    model: Option<String>,
    /// Whether the host is a virtual machine.
    #[graphql(name = "virtual")]
    is_virtual: Option<bool>,
}

impl From<DaiHostTableRows<DaiHostHardwareRow>> for DaiHostHardware {
    fn from(table: DaiHostTableRows<DaiHostHardwareRow>) -> Self {
        let row = table.rows.into_iter().next();
        let partial = table.partial || row.is_none();
        let row = row.unwrap_or(DaiHostHardwareRow {
            vendor: None,
            model: None,
            r#virtual: None,
        });
        Self {
            confirmed_at: timestamp(table.confirmed_at),
            partial,
            vendor: row.vendor,
            model: row.model,
            is_virtual: row.r#virtual,
        }
    }
}

/// The accounts and groups that are administrators of one host. That is no
/// account privilege: it says nothing about any other host or a domain.
///
/// They come from the user and the group table of the endpoint, and, unlike the
/// operating system and the hardware, only from one confirmed in the last 30
/// days and after the endpoint's key last counted as duplicated. The list can
/// be taken as complete only if both tables are there and neither is partial.
#[derive(SimpleObject)]
struct DaiHostAdministrators {
    /// The user table used; null if none was.
    user_table: Option<DaiHostTable>,
    /// The group table used; null if none was.
    group_table: Option<DaiHostTable>,
    /// Empty if the tables used name none.
    administrators: Vec<DaiHostAdministrator>,
}

impl DaiHostAdministrators {
    /// Returns the administrators `host`, or `None` if no table was used.
    fn new(host: db::DaiHostAdministrators, accounts: &CurrentAccounts) -> Option<Self> {
        if host.users.is_none() && host.groups.is_none() {
            return None;
        }
        Some(Self {
            user_table: host.users.map(Into::into),
            group_table: host.groups.map(Into::into),
            administrators: host
                .administrators
                .into_iter()
                .map(|administrator| DaiHostAdministrator {
                    name: administrator.name,
                    sid: administrator.sid,
                    uid: administrator.uid.map(StringNumber),
                    account: administrator
                        .account
                        .map(|account| accounts.reference(account)),
                })
                .collect(),
        })
    }
}

/// An account or a group that is an administrator of a host.
#[derive(SimpleObject)]
struct DaiHostAdministrator {
    /// The name the host gives, or the canonical name of an account that is an
    /// administrator through a group of its domain; null if the host gives only
    /// a SID.
    name: Option<String>,
    /// The SID, on Windows. For an account that is an administrator through a
    /// group of its domain, the one by which it is a member of that group.
    sid: Option<String>,
    /// The user ID, on Linux.
    uid: Option<StringNumber<u32>>,
    /// The account, if known. An entry without one can be a group or an account
    /// that was never seen logging on.
    account: Option<DaiAccountRef>,
}

/// A MAC address that endpoints of several devices reported.
#[derive(SimpleObject)]
struct DaiSharedAdapter {
    /// The MAC address, as lowercase colon-separated hex.
    mac: String,
    /// Every endpoint that reported it, those of this device included, ordered
    /// by id.
    endpoint_ids: Vec<ID>,
}

impl From<DaiSharedMac> for DaiSharedAdapter {
    fn from(shared: DaiSharedMac) -> Self {
        let mut endpoints = shared.endpoints;
        endpoints.extend(shared.others.into_iter().map(|other| other.endpoint));
        endpoints.sort_unstable();
        Self {
            mac: shared.mac,
            endpoint_ids: endpoints
                .into_iter()
                .map(|endpoint| ID(endpoint.to_string()))
                .collect(),
        }
    }
}

/// A table an endpoint sent, without its rows.
#[derive(SimpleObject)]
struct DaiHostTable {
    endpoint_id: ID,
    /// The last time the endpoint is known to have had this content, which can
    /// lag by up to an hour.
    confirmed_at: Timestamp,
    /// Whether rows or text may be missing.
    partial: bool,
}

impl From<DaiHostTableSource> for DaiHostTable {
    fn from(table: DaiHostTableSource) -> Self {
        Self {
            endpoint_id: ID(table.endpoint.to_string()),
            confirmed_at: timestamp(table.confirmed_at),
            partial: table.partial,
        }
    }
}

/// What every page of a listing of what the hosts of a device report has.
#[derive(SimpleObject)]
struct DaiHostListing {
    #[graphql(flatten)]
    total: DaiTotalCount,
    /// The table of every endpoint of the device that ever sent it, ordered by
    /// endpoint id, on every page and whatever the filter. An endpoint listed
    /// here without rows sent an empty table, or one without a match, and one
    /// not listed never sent it.
    tables: Vec<DaiHostTable>,
}

impl DaiHostListing {
    fn new(total: DaiTotalCount, tables: Vec<DaiHostTableSource>) -> Self {
        Self {
            total,
            tables: tables.into_iter().map(Into::into).collect(),
        }
    }
}

/// A program installed on a host.
#[derive(SimpleObject)]
struct DaiInstalledSoftware {
    /// The endpoint of the host.
    endpoint_id: ID,
    name: String,
    /// Null if the endpoint did not report it.
    version: Option<String>,
    /// Null if the endpoint did not report it.
    publisher: Option<String>,
}

impl From<DaiHostSoftware> for DaiInstalledSoftware {
    fn from(row: DaiHostSoftware) -> Self {
        Self {
            endpoint_id: ID(row.endpoint.to_string()),
            name: row.name,
            version: row.version,
            publisher: row.publisher,
        }
    }
}

/// A port a host has open, whether or not anyone uses it.
#[derive(SimpleObject)]
struct DaiOpenPort {
    /// The endpoint of the host.
    endpoint_id: ID,
    /// The transport protocol, in the endpoint's own words.
    protocol: String,
    /// The address the port is open on.
    address: String,
    port: u16,
    /// The file name of the process that has the port open; null if the
    /// endpoint did not report it.
    process_name: Option<String>,
}

impl From<DaiHostPort> for DaiOpenPort {
    fn from(row: DaiHostPort) -> Self {
        Self {
            endpoint_id: ID(row.endpoint.to_string()),
            protocol: row.protocol,
            address: row.address.to_string(),
            port: row.port,
            process_name: row.process_name,
        }
    }
}
