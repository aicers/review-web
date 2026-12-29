//! Which hosts there are and who may see their settings, and the removal of a
//! host that is no longer used.
//!
//! A **host** is a hostname: that of a node's applied profile, or one in the
//! store's list of hosts without a node. The settings of a host with a node
//! belong to the customer of its applied profile, and those of one without are
//! for System Administrators only.
//!
//! # Order with the writes of nodes
//!
//! `applyNode`, `applyNodeDraft` and `removeNodes` hold the shared guard of the
//! store from before they write a node until its host is removed or its pause
//! ended. So a write here that depends on which node has a hostname takes the
//! exclusive guard, with [`exclusive_store`], as the deletion of a customer's
//! data does. It then runs before or after such a mutation, never within it: a
//! pause starts either before the node changed or after the mutation looked at
//! the pause, and no node gets a hostname while its host is being removed.
//!
//! Reading pauses takes the shared guard, so that it neither waits for other
//! readers nor makes them wait. The [`PauseReasonsLock`] keeps it apart from the
//! same mutations: otherwise the new customer of a host could read the reason that
//! was written for the earlier one, after the node changed and before the pause
//! ended.

use std::{
    collections::HashSet,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use anyhow::Context as _;
use async_graphql::{Context, Object, Result};
use review_database::{
    AlertPauseState, AlertPauseTable, AlertSetting, AlertSettingChanged, Node, Store,
    event::Direction,
};
use tracing::{error, info};

use super::super::{
    Role, RoleGuard,
    customer_access::{
        derive_customer_id_from_hostname, hostname_customer_id_map, is_member, is_system_admin,
        users_customers,
    },
    dai::coded,
    node::applied_customer_and_hostname,
    store_failure::StoreResultExt,
};
use crate::{error_with_caller, info_with_caller};

#[cfg(test)]
thread_local! {
    /// Called by [`follow_changed_node`] when the node is written and the settings
    /// of its hosts are still as they were.
    pub(in super::super) static BEFORE_CLEANUP: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

const HOST_NOT_FOUND: &str = "HOST_NOT_FOUND";
const HOST_HAS_NODE: &str = "HOST_HAS_NODE";

/// The lock that keeps a query of pauses from running between the write of a node
/// and the end of the pause, or the removal of the host, that follows it. There is
/// one per schema.
///
/// The node mutations hold it alone, from before they write a node until its hosts
/// are cleaned up. The queries of pauses share it while they read which customer
/// has a host and its pause. Nobody else needs it.
///
/// Take it while holding the guard of the store, and take no guard of the store
/// while holding it. It must not be held across an await.
#[derive(Default)]
pub(crate) struct PauseReasonsLock {
    lock: RwLock<()>,
    /// How many queries hold or wait for the lock.
    #[cfg(test)]
    readers: std::sync::atomic::AtomicUsize,
}

impl PauseReasonsLock {
    /// Returns how many queries hold or wait for the lock.
    #[cfg(test)]
    pub(in super::super) fn readers(&self) -> usize {
        self.readers.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Returns whether a write of a node holds the lock.
    #[cfg(test)]
    pub(in super::super) fn held_for_a_write(&self) -> bool {
        matches!(
            self.lock.try_read(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }
}

/// The shared guard of a [`PauseReasonsLock`].
pub(super) struct PauseReasonsReadGuard<'a> {
    _guard: RwLockReadGuard<'a, ()>,
    #[cfg(test)]
    _reader: Reader<'a>,
}

/// Counts a query among the readers of a [`PauseReasonsLock`] from before it waits
/// for the lock until it releases it.
#[cfg(test)]
struct Reader<'a>(&'a std::sync::atomic::AtomicUsize);

#[cfg(test)]
impl<'a> Reader<'a> {
    fn new(readers: &'a std::sync::atomic::AtomicUsize) -> Self {
        readers.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(readers)
    }
}

#[cfg(test)]
impl Drop for Reader<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Keeps queries from reading pauses until the guard is dropped, for a write of a
/// node and the cleanup of its hosts.
///
/// The caller holds the guard of the store.
///
/// # Errors
///
/// Returns an error if the schema holds no [`PauseReasonsLock`].
pub(in super::super) fn lock_pause_reasons<'a>(
    ctx: &Context<'a>,
) -> Result<RwLockWriteGuard<'a, ()>> {
    Ok(ctx
        .data::<Arc<PauseReasonsLock>>()?
        .lock
        .write()
        .unwrap_or_else(|e| panic!("RwLock poisoned: {e}")))
}

/// Keeps the node mutations from writing a node until the guard is dropped, for
/// reading pauses and the customers of their hosts.
///
/// The caller holds the guard of the store.
///
/// # Errors
///
/// Returns an error if the schema holds no [`PauseReasonsLock`].
pub(super) fn share_pause_reasons<'a>(ctx: &Context<'a>) -> Result<PauseReasonsReadGuard<'a>> {
    let lock = ctx.data::<Arc<PauseReasonsLock>>()?;
    #[cfg(test)]
    let reader = Reader::new(&lock.readers);
    Ok(PauseReasonsReadGuard {
        _guard: lock
            .lock
            .read()
            .unwrap_or_else(|e| panic!("RwLock poisoned: {e}")),
        #[cfg(test)]
        _reader: reader,
    })
}

/// Returns the server's time, in nanoseconds since the Unix epoch.
pub(super) fn now() -> anyhow::Result<i64> {
    i64::try_from(jiff::Timestamp::now().as_nanosecond())
        .context("the server's time does not fit into 64 bits")
}

/// Returns the store with nobody else reading or writing it through a guard.
pub(super) fn exclusive_store<'a>(ctx: &Context<'a>) -> Result<RwLockWriteGuard<'a, Store>> {
    Ok(ctx
        .data::<Arc<RwLock<Store>>>()?
        .write()
        .unwrap_or_else(|e| panic!("RwLock poisoned: {e}")))
}

/// Returns those of `hostnames` that are hosts whose settings the caller may
/// see, each once, in the order given. The others are left out, whether or not
/// they exist.
pub(super) fn visible_hosts(
    ctx: &Context<'_>,
    store: &Store,
    hostnames: Vec<String>,
) -> Result<Vec<String>> {
    let customers = users_customers(ctx)?;
    let nodes = hostname_customer_id_map(store)?;
    let without_node: HashSet<String> = if is_system_admin(ctx) {
        unregistered(store)?.collect()
    } else {
        HashSet::new()
    };
    let mut seen = HashSet::new();
    Ok(hostnames
        .into_iter()
        .filter(|hostname| !hostname.is_empty())
        .filter(|hostname| {
            nodes.get(hostname).map_or_else(
                || without_node.contains(hostname),
                |customer_id| is_member(customers.as_deref(), *customer_id),
            )
        })
        .filter(|hostname| seen.insert(hostname.clone()))
        .collect())
}

/// Checks that `hostname` is that of a host.
///
/// # Errors
///
/// Returns `HOST_NOT_FOUND` if it is not, and an error if the hosts cannot be
/// read.
pub(super) fn check_host(store: &Store, hostname: &str) -> Result<()> {
    let exists = !hostname.is_empty()
        && (derive_customer_id_from_hostname(store, hostname)?.is_some()
            || unregistered(store)?.any(|host| host == hostname));
    if exists {
        Ok(())
    } else {
        Err(coded("no such host".to_string(), HOST_NOT_FOUND))
    }
}

/// Returns the recorded hosts without a node. One that got a node since may
/// still be among them.
fn unregistered(store: &Store) -> Result<impl Iterator<Item = String> + use<>> {
    Ok(store
        .monitored_hosts_map()
        .unregistered()
        .map_store_failure("cannot read the hosts without a node")?
        .into_iter()
        .map(|host| host.host))
}

#[derive(Default)]
pub(super) struct HostMutation;

#[Object]
impl HostMutation {
    /// Removes a host without a node that is no longer used, returning its
    /// hostname.
    ///
    /// The host leaves the list of hosts, and its own thresholds, its alert
    /// pause and the record of the components it has run are removed. Its alerts
    /// and stored health values stay. **The host appears again when its Host
    /// Agent connects again.**
    ///
    /// It succeeds if nothing is left to remove, also for a hostname that is not
    /// known, so it can clear settings that an earlier removal left behind. A
    /// host with a node is removed with its node, by `removeNodes`.
    ///
    /// A refused call changes nothing and has this error code in
    /// `extensions.code`:
    ///
    /// - `HOST_HAS_NODE`: a node has the hostname in its applied profile.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn remove_host(&self, ctx: &Context<'_>, hostname: String) -> Result<String> {
        {
            let store = exclusive_store(ctx)?;
            if derive_customer_id_from_hostname(&store, &hostname)?.is_some() {
                return Err(coded(
                    "a node has the hostname; the host is removed with its node".to_string(),
                    HOST_HAS_NODE,
                ));
            }
            store
                .monitored_hosts_map()
                .remove_host(&hostname, now().map_store_failure("cannot read the time")?)
                .map_store_failure("cannot remove a host")?;
        }
        info_with_caller!(ctx, "Host {hostname} has been removed");
        Ok(hostname)
    }
}

/// Removes the host of `node`, which was just deleted. A failure is logged, since
/// the node is gone already.
///
/// The caller has held the guard of `store` and that of [`lock_pause_reasons`]
/// since before the deletion.
pub(in super::super) fn remove_host_of_deleted_node(ctx: &Context<'_>, store: &Store, node: &Node) {
    if let Some((_, hostname)) = applied_customer_and_hostname(node) {
        remove_unused_host(ctx, store, hostname);
    }
}

/// Makes the settings of the hosts follow the write of a node, `before` it and
/// `after` it. A failure is logged, since the node is already written.
///
/// If the applied hostname changed, the earlier host is removed. If the node has a
/// new customer or hostname, a pause of its host that started before the change
/// ends, because its reason was written when the host had another customer or
/// none.
///
/// The caller has held the guard of `store` and that of [`lock_pause_reasons`]
/// since before the write.
pub(in super::super) fn follow_changed_node(
    ctx: &Context<'_>,
    store: &Store,
    before: &Node,
    after: &Node,
) {
    let earlier = applied_customer_and_hostname(before);
    let new = applied_customer_and_hostname(after);
    if earlier == new {
        return;
    }
    #[cfg(test)]
    BEFORE_CLEANUP.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
    if let Some((_, hostname)) = earlier
        && new.is_none_or(|(_, new)| new != hostname)
    {
        remove_unused_host(ctx, store, hostname);
    }
    if let Some((_, hostname)) = new {
        let pauses = store.alert_pauses_map();
        let ended = now().and_then(|changed| {
            end_earlier_pause(&pauses, hostname, changed, || pauses.get(hostname, changed))
        });
        match ended {
            Ok(true) => info_with_caller!(
                ctx,
                "The alert pause of host {hostname} has been ended because the customer of the host changed"
            ),
            Ok(false) => {}
            Err(e) => error_with_caller!(
                ctx,
                "Failed to end the alert pause of host {hostname} after its customer changed: {e:#}"
            ),
        }
    }
}

/// Ends the pause of `hostname` at `changed`, when the customer of the host
/// changed, if it is active and started before. Returns whether it did.
///
/// `read` returns the pause that is stored now. It is asked again if somebody
/// changed the pause after it was read; one that started later then stays.
fn end_earlier_pause(
    pauses: &AlertPauseTable<'_>,
    hostname: &str,
    changed: i64,
    mut read: impl FnMut() -> anyhow::Result<AlertSetting<Option<AlertPauseState>>>,
) -> anyhow::Result<bool> {
    loop {
        let stored = read()?;
        let earlier = stored
            .value
            .is_some_and(|state| state.active && state.pause.start < changed);
        if !earlier {
            return Ok(false);
        }
        match pauses.end_early(hostname, changed, stored.revision) {
            Ok(_) => return Ok(true),
            // Each time, another change of the pause has succeeded.
            Err(e) if e.is::<AlertSettingChanged>() => {}
            Err(e) => return Err(e),
        }
    }
}

/// Removes the host `hostname`, whose node no longer has the hostname, and logs a
/// failure.
fn remove_unused_host(ctx: &Context<'_>, store: &Store, hostname: &str) {
    if hostname.is_empty() {
        return;
    }
    match remove_unless_claimed(store, hostname) {
        Ok(true) => info_with_caller!(
            ctx,
            "Host {hostname} has been removed because its node no longer has the hostname"
        ),
        Ok(false) => info_with_caller!(
            ctx,
            "Host {hostname} has been left as it is because another node has the hostname"
        ),
        Err(e) => error_with_caller!(
            ctx,
            "Failed to remove host {hostname} after its node changed: {e:#}. `removeHost` clears what is left"
        ),
    }
}

/// Removes the host `hostname` unless a node has the hostname, and returns
/// whether it did.
fn remove_unless_claimed(store: &Store, hostname: &str) -> anyhow::Result<bool> {
    if has_node(store, hostname)? {
        return Ok(false);
    }
    store.monitored_hosts_map().remove_host(hostname, now()?)?;
    Ok(true)
}

/// Returns whether a node has `hostname` in its applied profile.
fn has_node(store: &Store, hostname: &str) -> anyhow::Result<bool> {
    for node in store.node_map().iter(Direction::Forward, None) {
        if applied_customer_and_hostname(&node.context("cannot read a node")?)
            .is_some_and(|(_, applied)| applied == hostname)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests;
