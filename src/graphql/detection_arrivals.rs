use std::{collections::HashMap, time::Duration};

use async_graphql::{Context, ID, Result, SimpleObject, Subscription};
use futures_util::{Stream, stream};
use tokio::{sync::watch, time::Instant};

use super::{CustomerIds, Role, RoleGuard};
use crate::DetectionArrivalTable;

const SEND_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(super) struct DetectionArrivalSubscription;

#[derive(SimpleObject)]
struct DetectionEventArrivals {
    epoch: String,
    snapshot: bool,
    customers: Vec<CustomerArrivalVersion>,
}

#[derive(SimpleObject)]
struct CustomerArrivalVersion {
    customer_id: ID,
    version: String,
}

#[Subscription]
impl DetectionArrivalSubscription {
    /// Notifies the caller to re-read detection events by arrival for changed customers.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn detection_event_arrivals(
        &self,
        ctx: &Context<'_>,
    ) -> Result<impl Stream<Item = DetectionEventArrivals> + use<>> {
        let scope = ctx.data::<CustomerIds>()?.0.clone();
        let RoleGuard::Role(role) = ctx.data::<RoleGuard>()?;
        if scope.is_none() && *role != Role::SystemAdministrator {
            return Err("unscoped arrivals require a System Administrator".into());
        }
        let receiver = ctx
            .data::<watch::Receiver<DetectionArrivalTable>>()?
            .clone();
        Ok(arrivals(receiver, scope))
    }
}

struct ArrivalState {
    receiver: watch::Receiver<DetectionArrivalTable>,
    scope: Option<Vec<u32>>,
    epoch: Option<u64>,
    sent: HashMap<u32, u64>,
    last_send: Option<Instant>,
}

fn arrivals(
    receiver: watch::Receiver<DetectionArrivalTable>,
    scope: Option<Vec<u32>>,
) -> impl Stream<Item = DetectionEventArrivals> {
    let state = ArrivalState {
        receiver,
        scope,
        epoch: None,
        sent: HashMap::new(),
        last_send: None,
    };
    // No producer task or queue: when polled again, read only the latest table.
    stream::unfold(state, |mut state| async move {
        loop {
            let snapshot = state.epoch.is_none();
            if !snapshot {
                state.receiver.changed().await.ok()?;
                if let Some(last_send) = state.last_send {
                    tokio::time::sleep_until(last_send + SEND_INTERVAL).await;
                }
            }
            let (epoch, customers) = {
                let table = state.receiver.borrow_and_update();
                // Versions are comparable only within the same application epoch.
                if state.epoch != Some(table.epoch) {
                    state.sent.clear();
                }
                let mut customers = Vec::new();
                for (&id, &version) in &table.versions {
                    if state.scope.as_ref().is_some_and(|ids| !ids.contains(&id)) {
                        continue;
                    }
                    if state.sent.get(&id) != Some(&version) {
                        customers.push(CustomerArrivalVersion {
                            customer_id: ID(id.to_string()),
                            version: version.to_string(),
                        });
                        state.sent.insert(id, version);
                    }
                }
                (table.epoch, customers)
            };
            let epoch_changed = state.epoch != Some(epoch);
            state.epoch = Some(epoch);
            if snapshot || epoch_changed || !customers.is_empty() {
                state.last_send = Some(Instant::now());
                return Some((
                    DetectionEventArrivals {
                        epoch: epoch.to_string(),
                        snapshot,
                        customers,
                    },
                    state,
                ));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use async_graphql::{EmptyMutation, Request, Schema};
    use futures_util::{FutureExt, StreamExt};
    use serde_json::json;

    use super::*;
    use crate::graphql::Query;

    const QUERY: &str = "subscription { detectionEventArrivals { epoch snapshot customers { customerId version } } }";

    fn table(epoch: u64, versions: &[(u32, u64)]) -> DetectionArrivalTable {
        DetectionArrivalTable {
            epoch,
            versions: versions.iter().copied().collect(),
        }
    }

    fn values(message: &DetectionEventArrivals) -> HashMap<u32, u64> {
        message
            .customers
            .iter()
            .map(|customer| {
                (
                    customer.customer_id.parse().unwrap(),
                    customer.version.parse().unwrap(),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn snapshots_respect_scope_for_every_allowed_role() {
        for role in [
            Role::SystemAdministrator,
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            let (_, receiver) = watch::channel(table(u64::MAX, &[(1, u64::MAX), (2, 8)]));
            let schema = Schema::build(
                Query::default(),
                EmptyMutation,
                DetectionArrivalSubscription,
            )
            .data(receiver)
            .finish();
            let request = Request::new(QUERY)
                .data(RoleGuard::Role(role))
                .data(CustomerIds(Some(vec![1])));
            let mut stream = schema.execute_stream(request);
            let response = stream.next().await.unwrap();
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({"detectionEventArrivals": {
                    "epoch": u64::MAX.to_string(), "snapshot": true,
                    "customers": [{"customerId": "1", "version": u64::MAX.to_string()}]
                }})
            );
        }
    }

    #[tokio::test]
    async fn unscoped_admin_and_empty_snapshots() {
        for versions in [&[][..], &[(1, 3), (2, 4)][..]] {
            let (_, receiver) = watch::channel(table(42, versions));
            let schema = Schema::build(
                Query::default(),
                EmptyMutation,
                DetectionArrivalSubscription,
            )
            .data(receiver)
            .finish();
            let request = Request::new(QUERY)
                .data(RoleGuard::Role(Role::SystemAdministrator))
                .data(CustomerIds(None));
            let response = schema.execute_stream(request).next().await.unwrap();
            assert!(response.errors.is_empty(), "{response:?}");
            let message = &response.data.into_json().unwrap()["detectionEventArrivals"];
            assert_eq!(message["snapshot"], true);
            assert_eq!(
                message["customers"].as_array().unwrap().len(),
                versions.len()
            );
            let actual_versions: HashMap<u32, u64> = message["customers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| {
                    (
                        v["customerId"].as_str().unwrap().parse().unwrap(),
                        v["version"].as_str().unwrap().parse().unwrap(),
                    )
                })
                .collect();
            assert_eq!(actual_versions, versions.iter().copied().collect());
        }
    }

    #[tokio::test]
    async fn missing_roles_and_unscoped_non_admins_are_refused() {
        // Role currently has exactly the four allowed variants; a missing role
        // must still fail the guard rather than acquire an implicit default.
        for role in [None, Some(Role::SecurityMonitor)] {
            let (_, receiver) = watch::channel(table(1, &[]));
            let schema = Schema::build(
                Query::default(),
                EmptyMutation,
                DetectionArrivalSubscription,
            )
            .data(receiver)
            .finish();
            let mut request = Request::new(QUERY).data(CustomerIds(None));
            if let Some(role) = role {
                request = request.data(RoleGuard::Role(role));
            }
            let response = schema.execute_stream(request).next().await.unwrap();
            assert_eq!(response.errors.len(), 1, "{response:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn changes_are_coalesced_at_the_deadline_then_sent_immediately_after_quiet() {
        let (sender, receiver) = watch::channel(table(1, &[(1, 1), (2, 2)]));
        let mut stream = Box::pin(arrivals(receiver, Some(vec![1, 3])));
        let snapshot = stream.next().await.unwrap();
        assert!(snapshot.snapshot);
        assert_eq!(values(&snapshot), HashMap::from([(1, 1)]));
        sender.send_replace(table(1, &[(1, 2), (2, 3)]));
        assert!(stream.next().now_or_never().is_none());
        tokio::time::advance(Duration::from_millis(500)).await;
        sender.send_replace(table(1, &[(1, 4), (2, 5), (3, 9)]));
        assert!(stream.next().now_or_never().is_none());
        tokio::time::advance(Duration::from_millis(500)).await;
        let message = stream.next().now_or_never().unwrap().unwrap();
        assert!(!message.snapshot);
        assert_eq!(values(&message), HashMap::from([(1, 4), (3, 9)]));
        assert_eq!(message.customers.len(), 2);
        // Out-of-scope changes do not produce a notification or restart the rate limit.
        sender.send_replace(table(1, &[(1, 4), (2, 100), (3, 9)]));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(stream.next().now_or_never().is_none());
        sender.send_replace(table(1, &[(1, 5), (2, 100), (3, 9)]));
        let message = stream.next().now_or_never().unwrap().unwrap();
        assert_eq!(values(&message), HashMap::from([(1, 5)]));
    }

    #[tokio::test(start_paused = true)]
    async fn empty_scope_stays_empty_and_reverted_changes_are_suppressed() {
        let (sender, receiver) = watch::channel(table(1, &[(1, 1)]));
        let mut empty = Box::pin(arrivals(receiver.clone(), Some(vec![])));
        let snapshot = empty.next().await.unwrap();
        assert!(snapshot.snapshot);
        assert!(snapshot.customers.is_empty());
        let mut scoped = Box::pin(arrivals(receiver, Some(vec![1])));
        scoped.next().await.unwrap();
        sender.send_replace(table(1, &[(1, 2)]));
        assert!(scoped.next().now_or_never().is_none());
        sender.send_replace(table(1, &[(1, 1)]));
        tokio::time::advance(SEND_INTERVAL).await;
        assert!(scoped.next().now_or_never().is_none());
        assert!(empty.next().now_or_never().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_reader_observes_only_the_latest_versions() {
        let (sender, receiver) = watch::channel(table(1, &[(1, 0)]));
        let mut stream = Box::pin(arrivals(receiver, None));
        stream.next().await.unwrap();
        for version in 1..=10_000 {
            sender.send_replace(table(1, &[(1, version), (2, version)]));
        }
        tokio::time::advance(SEND_INTERVAL).await;
        let message = stream.next().now_or_never().unwrap().unwrap();
        assert_eq!(values(&message), HashMap::from([(1, 10_000), (2, 10_000)]));
        assert_eq!(message.customers.len(), 2);
        assert!(stream.next().now_or_never().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn epoch_changes_reset_versions_and_sender_shutdown_ends_the_stream() {
        let (sender, receiver) = watch::channel(table(1, &[(1, 10)]));
        let mut stream = Box::pin(arrivals(receiver, None));
        stream.next().await.unwrap();
        sender.send_replace(table(2, &[(1, 1)]));
        tokio::time::advance(SEND_INTERVAL).await;
        let message = stream.next().await.unwrap();
        assert!(!message.snapshot);
        assert_eq!(message.epoch, "2");
        assert_eq!(values(&message), HashMap::from([(1, 1)]));
        drop(sender);
        assert!(stream.next().await.is_none());
    }
}
