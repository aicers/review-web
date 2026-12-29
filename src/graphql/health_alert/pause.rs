//! The pauses of the alerts of hosts.

use async_graphql::{Context, Object, Result, SimpleObject, StringNumber};
use review_database::{AlertPause, AlertPauseError, AlertSettingRevision, Store};
use tracing::info;

use super::super::{
    Role, RoleGuard,
    dai::coded,
    get_store,
    store_failure::{StoreResultExt, store_failure},
};
use super::{based_on, host, stale};
use crate::info_with_caller;

const END_NOT_AFTER_START: &str = "HEALTH_ALERT_PAUSE_END_NOT_AFTER_START";
const TOO_LONG: &str = "HEALTH_ALERT_PAUSE_TOO_LONG";
const REASON_EMPTY: &str = "HEALTH_ALERT_PAUSE_REASON_EMPTY";
const NOT_PAUSED: &str = "HEALTH_ALERTS_NOT_PAUSED";

/// An active pause of the alerts of a host. Times are exact nanoseconds since the
/// Unix epoch, by the server's clock.
#[derive(SimpleObject)]
struct HealthAlertPause {
    /// When the pause started.
    start: StringNumber<i64>,
    /// The first moment after the pause.
    end: StringNumber<i64>,
    /// The reason, as it was given.
    reason: String,
}

/// The pause of the alerts of a host with its revision.
#[derive(SimpleObject)]
struct HostHealthAlertPause {
    /// The hostname.
    hostname: String,
    /// The active pause, or null if the alerts of the host are not paused, also
    /// when a pause has passed or was ended early.
    pause: Option<HealthAlertPause>,
    /// The revision, which a change of the pause has to state. It is there also
    /// without an active pause. That a pause passes does not change it.
    revision: String,
}

#[derive(Default)]
pub(super) struct HealthAlertPauseQuery;

#[Object]
impl HealthAlertPauseQuery {
    /// The active alert pauses of the hosts with these hostnames, each host once
    /// and in the order given.
    ///
    /// A hostname that is not that of a host is left out, and so is a host that
    /// the caller may not see: one whose node belongs to a customer out of
    /// scope, and for everybody but a System Administrator one without a node.
    /// The answer does not tell the two apart.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn host_health_alert_pauses(
        &self,
        ctx: &Context<'_>,
        hostnames: Vec<String>,
    ) -> Result<Vec<HostHealthAlertPause>> {
        let store = get_store(ctx)?;
        // The reason must not be read after the node of the host got another
        // customer and before the pause has ended for that.
        let _pause_reasons = host::share_pause_reasons(ctx)?;
        let now = host::now().map_store_failure("cannot read the time")?;
        let pauses = store.alert_pauses_map();
        host::visible_hosts(ctx, &store, hostnames)?
            .into_iter()
            .map(|hostname| {
                let stored = pauses
                    .get(&hostname, now)
                    .map_store_failure("cannot read an alert pause")?;
                Ok(HostHealthAlertPause {
                    hostname,
                    pause: stored.value.filter(|state| state.active).map(|state| {
                        HealthAlertPause {
                            start: StringNumber(state.pause.start),
                            end: StringNumber(state.pause.end),
                            reason: state.pause.reason,
                        }
                    }),
                    revision: stored.revision.to_string(),
                })
            })
            .collect()
    }
}

#[derive(Default)]
pub(super) struct HealthAlertPauseMutation;

#[Object]
impl HealthAlertPauseMutation {
    /// Pauses the alerts of a host until `end`, returning the new revision of its
    /// pause. The pause starts now, by the server's clock, and replaces an
    /// earlier one.
    ///
    /// `end` is in exact nanoseconds since the Unix epoch, after now and at most
    /// 24 hours after it. `reason` is stored as given. `revision` is that of
    /// `hostHealthAlertPauses`. An unfinished deletion of the customer's data
    /// does not refuse the pause; the deletion removes it with the host.
    ///
    /// A refused call changes nothing and has one of these error codes in
    /// `extensions.code`; if several apply, any one of them is returned:
    ///
    /// - `HOST_NOT_FOUND`: the hostname is neither that of a node's applied
    ///   profile nor that of a host without a node.
    /// - `STALE_REVISION`: the pause has changed since `revision`, or the host
    ///   was removed. The `storedRevision` extension holds the stored revision.
    /// - `HEALTH_ALERT_PAUSE_END_NOT_AFTER_START`: the end is not after now.
    /// - `HEALTH_ALERT_PAUSE_TOO_LONG`: the end is more than 24 hours after now.
    /// - `HEALTH_ALERT_PAUSE_REASON_EMPTY`: the reason is empty or only white
    ///   space.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn pause_host_health_alerts(
        &self,
        ctx: &Context<'_>,
        hostname: String,
        end: StringNumber<i64>,
        reason: String,
        revision: String,
    ) -> Result<String> {
        let new = {
            // The pause must not start while the node of the host is written.
            let store = host::exclusive_store(ctx)?;
            let start = host::now().map_store_failure("cannot read the time")?;
            let pause = AlertPause {
                start,
                end: end.0,
                reason,
            };
            set(&store, &hostname, &pause, &revision)?
        };
        info_with_caller!(
            ctx,
            "The alerts of host {hostname} have been paused until {}",
            end.0
        );
        Ok(new.to_string())
    }

    /// Ends the active alert pause of a host now, returning the new revision of
    /// its pause. `revision` is that of `hostHealthAlertPauses`.
    ///
    /// A refused call changes nothing and has one of these error codes in
    /// `extensions.code`; if several apply, any one of them is returned:
    ///
    /// - `STALE_REVISION`: the pause has changed since `revision`, or the host
    ///   was removed. The `storedRevision` extension holds the stored revision.
    /// - `HEALTH_ALERTS_NOT_PAUSED`: the host has no active pause, also because
    ///   it has just passed, or there is no such host.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn end_host_health_alert_pause(
        &self,
        ctx: &Context<'_>,
        hostname: String,
        revision: String,
    ) -> Result<String> {
        let new = {
            let store = get_store(ctx)?;
            let now = host::now().map_store_failure("cannot read the time")?;
            end_early(&store, &hostname, now, &revision)?
        };
        info_with_caller!(ctx, "The alert pause of host {hostname} has been ended");
        Ok(new.to_string())
    }
}

/// Stores `pause` for the host `hostname`, based on `revision`.
pub(super) fn set(
    store: &Store,
    hostname: &str,
    pause: &AlertPause,
    revision: &str,
) -> Result<AlertSettingRevision> {
    host::check_host(store, hostname)?;
    let pauses = store.alert_pauses_map();
    let based_on = based_on(revision, || {
        Ok(pauses
            .get(hostname, pause.start)
            .map_store_failure("cannot read an alert pause")?
            .revision)
    })?;
    pauses
        .set(hostname, pause, based_on)
        .map_err(|e| pause_refusal(&e))
}

/// Ends the pause of `hostname` that is active at `now`, based on `revision`.
pub(super) fn end_early(
    store: &Store,
    hostname: &str,
    now: i64,
    revision: &str,
) -> Result<AlertSettingRevision> {
    let pauses = store.alert_pauses_map();
    let stored = pauses
        .get(hostname, now)
        .map_store_failure("cannot read an alert pause")?;
    let based_on = based_on(revision, || Ok(stored.revision))?;
    // The table also ends a pause that has passed, so that is refused here. A
    // pause read under another revision than stated is refused by the table.
    if based_on == stored.revision && !stored.value.is_some_and(|state| state.active) {
        return Err(refused(AlertPauseError::NotPaused));
    }
    pauses
        .end_early(hostname, now, based_on)
        .map_err(|e| pause_refusal(&e))
}

/// Maps a refusal of the `alert pauses` table to the error a resolver returns,
/// and every other error to the fixed text of [`store_failure`].
fn pause_refusal(error: &anyhow::Error) -> async_graphql::Error {
    if let Some(stale) = stale(error) {
        return stale;
    }
    match error.downcast_ref::<AlertPauseError>() {
        Some(refusal) => refused(*refusal),
        None => store_failure("cannot write an alert pause", error),
    }
}

fn refused(refusal: AlertPauseError) -> async_graphql::Error {
    let code = match refusal {
        AlertPauseError::EndNotAfterStart => END_NOT_AFTER_START,
        AlertPauseError::TooLong => TOO_LONG,
        AlertPauseError::NoReason => REASON_EMPTY,
        AlertPauseError::NotPaused => NOT_PAUSED,
    };
    coded(refusal.to_string(), code)
}
