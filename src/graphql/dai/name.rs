//! What device and account ids name now: the names lookup, and the references
//! to devices and accounts that the change feed, the identifier conflicts and
//! the check matches give.
//!
//! No error and no log line here holds the name of a device or an account.

use std::collections::BTreeSet;

use async_graphql::{Context, Object, Result, SimpleObject, types::ID};
use review_database::{
    DAI_NAMES_BY_ID_MAX_IDS, DaiFeedAccount, DaiFeedDevice, DaiNameById, DaiNamesByIdError, Store,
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
    /// The canonical name; null for an unknown or malformed id.
    name: Option<String>,
}

/// A device as it is at the time of the request. For a device that no longer
/// exists only the id is set.
#[derive(SimpleObject)]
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
#[derive(SimpleObject)]
pub(super) struct DaiAccountRef {
    /// The current account id.
    account_id: ID,
    /// The canonical name; null only for an account that no longer exists.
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

/// The devices of one answer that no longer exist.
///
/// review-database gives a device that is gone and one that has neither a
/// name nor a current address alike, so which of the two it is takes a second
/// read. That sees a later state of the store, in which a device can have
/// been deleted since; it is then given as one that no longer exists, which
/// it does not. No device comes back once it is gone.
pub(super) struct GoneDevices(BTreeSet<Uuid>);

impl GoneDevices {
    /// Reads which of `devices`, devices of `customer_id`, no longer exist.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(super) fn read<'a>(
        store: &Store,
        customer_id: u32,
        devices: impl IntoIterator<Item = &'a DaiFeedDevice>,
    ) -> Result<Self> {
        let blank: BTreeSet<Uuid> = devices
            .into_iter()
            .filter(|device| device.representative_name.is_none() && device.current_ips.is_empty())
            .map(|device| device.device)
            .collect();
        let blank: Vec<Uuid> = blank.into_iter().collect();
        let mut gone = BTreeSet::new();
        for ids in blank.chunks(DAI_NAMES_BY_ID_MAX_IDS) {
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
        Ok(Self(gone))
    }

    /// Returns the reference to `device`, one of the devices this was read
    /// for.
    pub(super) fn reference(&self, device: DaiFeedDevice) -> DaiDeviceRef {
        let exists = !self.0.contains(&device.device);
        DaiDeviceRef {
            device_id: ID(device.device.to_string()),
            name: device.representative_name,
            current_addresses: exists.then(|| {
                device
                    .current_ips
                    .into_iter()
                    .map(|current| DaiSiteIp {
                        site: current.site,
                        ip: current.ip.to_string(),
                    })
                    .collect()
            }),
        }
    }
}
