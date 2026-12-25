//! What device and account ids name now: the names lookup, and the references
//! to devices and accounts that the change feed, the identifier conflicts, the
//! check matches, the duplicate candidates, the logons, the accounts and the
//! administrators of hosts give.
//!
//! No error and no log line here holds the name of a device or an account.

use std::collections::{BTreeMap, BTreeSet};

use async_graphql::{Context, Object, Result, SimpleObject, types::ID};
use review_database::{
    DAI_DEVICES_BY_ID_MAX_IDS, DAI_NAMES_BY_ID_MAX_IDS, DaiCurrentIp, DaiFeedAccount,
    DaiFeedDevice, DaiNameById, DaiNamesByIdError, Store,
};
use uuid::Uuid;

use super::device::DaiSiteIp;
use super::{accessible_customer, dai_refusal};
use crate::graphql::{Role, RoleGuard};

#[derive(Default)]
pub(super) struct DaiNameQuery;

#[Object]
impl DaiNameQuery {
    /// Returns the current id and the name of each of the devices `deviceIds`
    /// and the accounts `accountIds`, one entry per id, in the order asked,
    /// repeated ids included.
    ///
    /// An old id, one a merge made an alias, gives the current id. An id that
    /// is unknown or malformed gives neither an id nor a name, and a device
    /// without a name gives its id only. More than 100 ids in either list
    /// refuse the whole call; either list may be empty.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_names(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(desc = "Up to 100 device ids, current or old.")] device_ids: Vec<ID>,
        #[graphql(desc = "Up to 100 account ids, current or old.")] account_ids: Vec<ID>,
    ) -> Result<DaiNames> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        // The store counts only the ids it is given, which leave out the
        // malformed ones.
        if device_ids.len() > DAI_NAMES_BY_ID_MAX_IDS {
            return Err(DaiNamesByIdError::TooManyDevices {
                count: device_ids.len(),
            }
            .into());
        }
        if account_ids.len() > DAI_NAMES_BY_ID_MAX_IDS {
            return Err(DaiNamesByIdError::TooManyAccounts {
                count: account_ids.len(),
            }
            .into());
        }
        let devices = AskedIds::new(device_ids);
        let accounts = AskedIds::new(account_ids);
        let store = crate::graphql::get_store(ctx)?;
        let names = store
            .dai_names_by_id(customer_id, &devices.valid(), &accounts.valid())
            .map_err(dai_refusal)?;
        Ok(DaiNames {
            devices: devices
                .answered(names.devices)?
                .into_iter()
                .map(|named| DaiDeviceNameLookup {
                    asked_id: named.asked,
                    device_id: named.current,
                    name: named.name,
                })
                .collect(),
            accounts: accounts
                .answered(names.accounts)?
                .into_iter()
                .map(|named| DaiAccountNameLookup {
                    asked_id: named.asked,
                    account_id: named.current,
                    name: named.name,
                })
                .collect(),
        })
    }
}

/// An id as asked, with the current id and the name of what it names.
struct Named {
    asked: ID,
    current: Option<ID>,
    name: Option<String>,
}

/// The ids of a lookup as asked, each with the id it holds if it is
/// well-formed.
struct AskedIds(Vec<(ID, Option<Uuid>)>);

impl AskedIds {
    fn new(ids: Vec<ID>) -> Self {
        Self(
            ids.into_iter()
                .map(|id| {
                    let parsed = id.trim().parse().ok();
                    (id, parsed)
                })
                .collect(),
        )
    }

    /// Returns the well-formed ids, in the order asked.
    fn valid(&self) -> Vec<Uuid> {
        self.0.iter().filter_map(|(_, id)| *id).collect()
    }

    /// Returns each id asked with the current id and the name `answers`, one
    /// per well-formed id in the order asked, gives for it.
    fn answered(self, answers: Vec<DaiNameById>) -> Result<Vec<Named>> {
        let mut answers = answers.into_iter();
        self.0
            .into_iter()
            .map(|(asked, id)| {
                if id.is_none() {
                    return Ok(Named {
                        asked,
                        current: None,
                        name: None,
                    });
                }
                let answer = answers
                    .next()
                    .ok_or("review-database answered fewer ids than it was given")?;
                Ok(Named {
                    asked,
                    current: answer.current.map(|id| ID(id.to_string())),
                    name: answer.name,
                })
            })
            .collect()
    }
}

/// The current ids and names of the devices and accounts asked for.
#[derive(SimpleObject)]
struct DaiNames {
    /// One entry per id of `deviceIds`, in the same order.
    devices: Vec<DaiDeviceNameLookup>,
    /// One entry per id of `accountIds`, in the same order.
    accounts: Vec<DaiAccountNameLookup>,
}

/// What a device id names now.
#[derive(SimpleObject)]
struct DaiDeviceNameLookup {
    /// The id exactly as asked, also when it is malformed or an old one.
    asked_id: ID,
    /// The current device id; null for an unknown or malformed id.
    device_id: Option<ID>,
    /// The representative name; null if the device has none, or for an
    /// unknown or malformed id.
    name: Option<String>,
}

/// What an account id names now.
#[derive(SimpleObject)]
struct DaiAccountNameLookup {
    /// The id exactly as asked, also when it is malformed or an old one.
    asked_id: ID,
    /// The current account id; null for an unknown or malformed id.
    account_id: Option<ID>,
    /// The canonical name, or the plain name of an account that exists only on
    /// one host; null for an unknown or malformed id.
    name: Option<String>,
}

/// A device as it is at the time of the request. For a device that no longer
/// exists only the id is set.
#[derive(Clone, SimpleObject)]
pub(super) struct DaiDeviceRef {
    /// The current device id.
    device_id: ID,
    /// The representative name; null if the device has none.
    name: Option<String>,
    /// The addresses the device holds now, empty if it holds none; null only
    /// for a device that no longer exists.
    current_addresses: Option<Vec<DaiSiteIp>>,
}

/// An account as it is at the time of the request. For an account that no
/// longer exists only the id is set.
#[derive(Clone, SimpleObject)]
pub(super) struct DaiAccountRef {
    /// The current account id.
    account_id: ID,
    /// The canonical name, or the plain name of an account that exists only on
    /// one host; null only for an account that no longer exists.
    name: Option<String>,
}

impl From<DaiFeedAccount> for DaiAccountRef {
    fn from(inner: DaiFeedAccount) -> Self {
        Self {
            account_id: ID(inner.account.to_string()),
            name: inner.name,
        }
    }
}

/// The devices of a page read from the store that no longer existed in the
/// snapshot the page is from.
///
/// review-database gives a device that is gone and one that has neither a
/// name nor a current address alike, so which of the two it is takes a second
/// read, of a later state of the store. The page is read again whenever that
/// leaves open what its own snapshot held; see [`read_with`](Self::read_with).
pub(super) struct GoneDevices(BTreeSet<Uuid>);

impl GoneDevices {
    /// Reads a page of `customer_id` by `read`, and which of its devices,
    /// those `devices` gives, no longer existed in the snapshot it is from.
    ///
    /// No device comes back once it is gone: ids are random, and only a
    /// device that exists can be merged into another. So a device that exists
    /// after the page was read existed in the page's snapshot, and one found
    /// gone before the page was read was gone in it. Only for a device found
    /// gone afterwards is it unknown, and then the page is read again, which
    /// makes it one found gone before. Each further read takes a device not
    /// known to be gone until then, so a page without such a device is read
    /// once, and usually any other twice.
    ///
    /// # Errors
    ///
    /// Returns an error if `read` or the database operation fails.
    pub(super) fn read_with<P>(
        store: &Store,
        customer_id: u32,
        read: impl Fn() -> Result<P>,
        devices: impl Fn(&P) -> Vec<&DaiFeedDevice>,
    ) -> Result<(P, Self)> {
        let mut gone = BTreeSet::new();
        loop {
            let page = read()?;
            let unclear: BTreeSet<Uuid> = devices(&page)
                .into_iter()
                .filter(|device| {
                    device.representative_name.is_none() && device.current_ips.is_empty()
                })
                .map(|device| device.device)
                .filter(|device| !gone.contains(device))
                .collect();
            let gone_since = Self::among(store, customer_id, unclear)?;
            if gone_since.is_empty() {
                return Ok((page, Self(gone)));
            }
            gone.extend(gone_since);
        }
    }

    /// Returns those of `devices` that do not exist now.
    fn among(store: &Store, customer_id: u32, devices: BTreeSet<Uuid>) -> Result<Vec<Uuid>> {
        let devices: Vec<Uuid> = devices.into_iter().collect();
        let mut gone = Vec::new();
        for ids in devices.chunks(DAI_NAMES_BY_ID_MAX_IDS) {
            let names = store
                .dai_names_by_id(customer_id, ids, &[])
                .map_err(dai_refusal)?;
            gone.extend(
                names
                    .devices
                    .into_iter()
                    .filter(|device| device.current.is_none())
                    .map(|device| device.requested),
            );
        }
        Ok(gone)
    }

    /// Returns the reference to `device`, one of the devices this was read
    /// for.
    pub(super) fn reference(&self, device: DaiFeedDevice) -> DaiDeviceRef {
        let exists = !self.0.contains(&device.device);
        DaiDeviceRef {
            device_id: ID(device.device.to_string()),
            name: device.representative_name,
            current_addresses: exists.then(|| addresses(device.current_ips)),
        }
    }
}

/// Returns the addresses of `current_ips`, in their order.
fn addresses(current_ips: Vec<DaiCurrentIp>) -> Vec<DaiSiteIp> {
    current_ips
        .into_iter()
        .map(|current| DaiSiteIp {
            site: current.site,
            ip: current.ip.to_string(),
        })
        .collect()
}

/// The devices some ids name, as one read of the store found them.
pub(super) struct CurrentDevices(BTreeMap<Uuid, DaiDeviceRef>);

impl CurrentDevices {
    /// Reads the devices of `customer_id` that `ids` name at `now`, each once,
    /// following those merged away.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(super) fn read(
        store: &Store,
        customer_id: u32,
        ids: impl IntoIterator<Item = Uuid>,
        now: i64,
    ) -> Result<Self> {
        let ids: Vec<Uuid> = BTreeSet::from_iter(ids).into_iter().collect();
        let mut devices = BTreeMap::new();
        for ids in ids.chunks(DAI_DEVICES_BY_ID_MAX_IDS) {
            let rows = store
                .dai_devices_by_id(customer_id, ids, now)
                .map_err(dai_refusal)?;
            devices.extend(rows.into_iter().filter_map(|(id, row)| {
                let row = row?;
                let device = DaiDeviceRef {
                    device_id: ID(row.device.to_string()),
                    name: row.representative_name,
                    current_addresses: Some(addresses(row.current_ips)),
                };
                Some((id, device))
            }));
        }
        Ok(Self(devices))
    }

    /// Returns the reference to the device `id`, one of the ids this was read
    /// for, with only the id set if the device no longer exists.
    pub(super) fn reference(&self, id: Uuid) -> DaiDeviceRef {
        self.0.get(&id).cloned().unwrap_or_else(|| DaiDeviceRef {
            device_id: ID(id.to_string()),
            name: None,
            current_addresses: None,
        })
    }
}

/// The accounts some ids name, as one read of the store found them.
pub(super) struct CurrentAccounts(BTreeMap<Uuid, DaiAccountRef>);

impl CurrentAccounts {
    /// Reads the accounts of `customer_id` that `ids` name now, each once,
    /// following those merged away.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(super) fn read(
        store: &Store,
        customer_id: u32,
        ids: impl IntoIterator<Item = Uuid>,
    ) -> Result<Self> {
        let ids: Vec<Uuid> = BTreeSet::from_iter(ids).into_iter().collect();
        let mut accounts = BTreeMap::new();
        for ids in ids.chunks(DAI_NAMES_BY_ID_MAX_IDS) {
            let names = store
                .dai_names_by_id(customer_id, &[], ids)
                .map_err(dai_refusal)?;
            accounts.extend(names.accounts.into_iter().filter_map(|account| {
                let current = DaiAccountRef {
                    account_id: ID(account.current?.to_string()),
                    name: account.name,
                };
                Some((account.requested, current))
            }));
        }
        Ok(Self(accounts))
    }

    /// Returns the reference to the account `id`, one of the ids this was read
    /// for, with only the id set if the account no longer exists.
    pub(super) fn reference(&self, id: Uuid) -> DaiAccountRef {
        self.0.get(&id).cloned().unwrap_or_else(|| DaiAccountRef {
            account_id: ID(id.to_string()),
            name: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::graphql::TestSchema;
    use crate::graphql::dai::tests::{CUSTOMER, data};

    /// Imports a device without a name and an address, and returns it as a
    /// page gives it, whether or not it still exists.
    async fn bare_device(schema: &TestSchema) -> DaiFeedDevice {
        let value = data(
            schema,
            &format!(
                r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{ assetId: "A-1", macs: [], fixedIps: [] }}]) {{ deviceId }} }}"#
            ),
        )
        .await;
        let id = value["importDaiDevices"][0]["deviceId"].as_str().unwrap();
        bare(id.parse().unwrap())
    }

    fn bare(device: Uuid) -> DaiFeedDevice {
        DaiFeedDevice {
            device,
            representative_name: None,
            current_ips: Vec::new(),
        }
    }

    /// Reads a page that holds `devices`, calling `after_read` with the
    /// number of each read once it is done. Returns the number of the read
    /// the page is from and whether each device is given as existing.
    fn read(
        store: &Store,
        devices: &[DaiFeedDevice],
        after_read: impl Fn(u32),
    ) -> (u32, Vec<bool>) {
        let reads = Cell::new(0);
        let ((number, page), gone) = GoneDevices::read_with(
            store,
            CUSTOMER,
            || {
                reads.set(reads.get() + 1);
                after_read(reads.get());
                Ok((reads.get(), devices.to_vec()))
            },
            |(_, devices)| devices.iter().collect(),
        )
        .unwrap();
        assert_eq!(number, reads.get(), "the page is that of the last read");
        let exist = page
            .into_iter()
            .map(|device| gone.reference(device).current_addresses.is_some())
            .collect();
        (number, exist)
    }

    #[tokio::test]
    async fn a_page_is_read_again_only_if_a_device_is_gone() {
        let schema = TestSchema::new().await;
        let device = bare_device(&schema).await;
        let store = schema.store();
        let gone = bare(Uuid::from_u128(1));
        assert_eq!(read(&store, &[], |_| ()), (1, vec![]));
        assert_eq!(
            read(&store, std::slice::from_ref(&device), |_| ()),
            (1, vec![true])
        );
        assert_eq!(
            read(&store, &[device, gone], |_| ()),
            (2, vec![true, false])
        );
    }

    #[tokio::test]
    async fn a_device_deleted_after_the_page_was_read_makes_it_be_read_again() {
        let schema = TestSchema::new().await;
        let device = bare_device(&schema).await;
        let store = schema.store();
        let delete_after = |number| {
            let store = &store;
            move |read| {
                if read == number {
                    store.delete_dai_customer(CUSTOMER, &[]).unwrap();
                }
            }
        };
        // The device existed in the snapshot of the first read, so the first
        // page cannot be given with the device as gone. A device gone from
        // the start has the page read a second time already.
        let gone = bare(Uuid::from_u128(1));
        assert_eq!(
            read(&store, &[device, gone], delete_after(2)),
            (3, vec![false, false])
        );
    }
}
