//! Confirmation mode fixed at server startup and delivery of its release signal.
//!
//! The store record may turn off before the server ends. Admission continues to
//! use the startup value so the embedding application can restart safely.
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, PoisonError},
};

use async_graphql::{
    ErrorExtensionValues, ServerError,
    parser::types::{ExecutableDocument, OperationType, Selection, SelectionSet},
};
use tokio::{
    sync::{oneshot, watch},
    task::JoinSet,
};

/// The refusal code for changes on a server started in confirmation mode.
pub const CONFIRMATION_MODE: &str = "CONFIRMATION_MODE";
pub(crate) const MESSAGE: &str = "the restored data must be confirmed before changes are allowed";
pub(crate) const DELIVERY_EXTENSION: &str = "__confirmationReleaseDelivery";
const EXCEPTIONS: &[&str] = &[
    "answerSensor",
    "confirmSensors",
    "setEndpointActiveList",
    "releaseConfirmationMode",
];

/// A retained signal that confirmation mode was released and the server may restart.
///
/// Clones share the signal. [`Self::wait`] also returns if release happened
/// before it was called. It is sent only on a server started with the mode on,
/// after successful release and delivery of the response (or client departure).
#[derive(Clone, Debug)]
pub struct ConfirmationReleaseSignal(watch::Sender<bool>);

impl Default for ConfirmationReleaseSignal {
    fn default() -> Self {
        Self(watch::channel(false).0)
    }
}

impl ConfirmationReleaseSignal {
    /// Creates a signal that has not been sent.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Waits until release succeeds and its response is delivered or abandoned.
    pub async fn wait(&self) {
        let mut receiver = self.0.subscribe();
        while !*receiver.borrow_and_update() {
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }

    pub(crate) fn send(&self) {
        self.0.send_replace(true);
    }
}

pub(crate) fn refusal() -> ServerError {
    let mut extensions = ErrorExtensionValues::default();
    extensions.set("code", CONFIRMATION_MODE);
    let mut error = ServerError::new(MESSAGE, None);
    error.extensions = Some(extensions);
    error
}

pub(crate) fn is_refusal(error: &ServerError) -> bool {
    error
        .extensions
        .as_ref()
        .and_then(|e| e.get("code"))
        .is_some_and(|code| *code == async_graphql::Value::from(CONFIRMATION_MODE))
}

/// Inspects every mutation, regardless of the selected operation or directives.
pub(crate) fn forbidden(document: &ExecutableDocument) -> bool {
    fn fields<'a>(
        set: &'a SelectionSet,
        document: &'a ExecutableDocument,
        seen: &mut HashSet<&'a str>,
    ) -> bool {
        set.items.iter().any(|selection| match &selection.node {
            Selection::Field(field) => !EXCEPTIONS.contains(&field.node.name.node.as_str()),
            Selection::InlineFragment(fragment) => {
                fields(&fragment.node.selection_set.node, document, seen)
            }
            Selection::FragmentSpread(spread) => {
                let name = spread.node.fragment_name.node.as_str();
                // Cycles and missing fragments are invalid; never admit their document.
                if !seen.insert(name) {
                    return true;
                }
                let forbidden = document.fragments.get(name).is_none_or(|fragment| {
                    fields(&fragment.node.selection_set.node, document, seen)
                });
                seen.remove(name);
                forbidden
            }
        })
    }
    document.operations.iter().any(|(_, op)| {
        op.node.ty == OperationType::Mutation
            && fields(&op.node.selection_set.node, document, &mut HashSet::new())
    })
}

/// Per-connection delivery acknowledgments. Dropping the connection abandons them.
#[derive(Clone, Default)]
pub(crate) struct Deliveries(Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>);

impl Deliveries {
    pub(crate) fn register(&self) -> (String, oneshot::Receiver<()>) {
        let id = uuid::Uuid::new_v4().to_string();
        let (sender, receiver) = oneshot::channel();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), sender);
        (id, receiver)
    }

    pub(crate) fn take(&self, id: &str) -> Option<oneshot::Sender<()>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)
    }
}

#[cfg(test)]
type BeforeRelease = Box<dyn FnOnce() -> anyhow::Result<()> + Send>;

/// A release task remains owned by the server even when its request is dropped.
#[derive(Default)]
pub(crate) struct ReleaseTasks {
    tasks: Mutex<JoinSet<()>>,
    #[cfg(test)]
    pub(crate) before_release: Mutex<Option<BeforeRelease>>,
}

impl ReleaseTasks {
    pub(crate) fn spawn(&self, work: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(result) = tasks.try_join_next() {
            log_join(result);
        }
        tasks.spawn(work);
    }

    pub(crate) async fn finish(&self) {
        loop {
            let mut tasks =
                std::mem::take(&mut *self.tasks.lock().unwrap_or_else(PoisonError::into_inner));
            if tasks.is_empty() {
                return;
            }
            while let Some(result) = tasks.join_next().await {
                log_join(result);
            }
        }
    }
}

fn log_join(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        tracing::error!("confirmation release task failed: {error}");
    }
}

#[derive(Clone)]
pub(crate) struct ConfirmationMode {
    pub(crate) enabled: bool,
    pub(crate) signal: ConfirmationReleaseSignal,
    pub(crate) tasks: Arc<ReleaseTasks>,
    pub(crate) answers: Arc<tokio::sync::Mutex<()>>,
}

impl Default for ConfirmationMode {
    fn default() -> Self {
        Self {
            enabled: false,
            signal: ConfirmationReleaseSignal::new(),
            tasks: Arc::default(),
            answers: Arc::default(),
        }
    }
}

/// One operation's successful release response, private to the transport.
#[derive(Clone, Default)]
pub(crate) struct ReleaseReply(Arc<Mutex<Vec<String>>>);
impl ReleaseReply {
    pub(crate) fn set(&self, id: String) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(id);
    }
}

pub(crate) struct DeliveryExtension;
impl async_graphql::extensions::ExtensionFactory for DeliveryExtension {
    fn create(&self) -> Arc<dyn async_graphql::extensions::Extension> {
        Arc::new(ReplyExtension(ReleaseReply::default()))
    }
}
struct ReplyExtension(ReleaseReply);
#[async_trait::async_trait]
impl async_graphql::extensions::Extension for ReplyExtension {
    async fn prepare_request(
        &self,
        ctx: &async_graphql::extensions::ExtensionContext<'_>,
        request: async_graphql::Request,
        next: async_graphql::extensions::NextPrepareRequest<'_>,
    ) -> async_graphql::ServerResult<async_graphql::Request> {
        next.run(ctx, request.data(self.0.clone())).await
    }
    async fn execute(
        &self,
        ctx: &async_graphql::extensions::ExtensionContext<'_>,
        name: Option<&str>,
        next: async_graphql::extensions::NextExecute<'_>,
    ) -> async_graphql::Response {
        let mut response = next.run(ctx, name).await;
        let ids = std::mem::take(&mut *self.0.0.lock().unwrap_or_else(PoisonError::into_inner));
        if !ids.is_empty() {
            response
                .extensions
                .insert(DELIVERY_EXTENSION.to_owned(), ids.into());
        }
        response
    }
}

/// Holds delivery until the response body is exhausted or dropped by transport.
pub(crate) fn acknowledge_http(
    response: axum::response::Response,
    sender: Vec<oneshot::Sender<()>>,
) -> axum::response::Response {
    use futures::StreamExt;
    if sender.is_empty() {
        return response;
    }
    let (parts, body) = response.into_parts();
    let stream = futures::stream::unfold(
        (body.into_data_stream(), sender),
        |(mut stream, sender)| async move { stream.next().await.map(|item| (item, (stream, sender))) },
    );
    axum::response::Response::from_parts(parts, axum::body::Body::from_stream(stream))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_graphql::{Context, Object, Request, Schema, Subscription};
    use futures::{FutureExt, StreamExt};

    use super::*;
    use crate::maintenance::{MaintenanceExtension, MaintenanceGate};

    struct Query;
    #[Object]
    impl Query {
        async fn value(&self) -> bool {
            true
        }
    }
    struct Subscription;
    #[Subscription]
    impl Subscription {
        async fn values(&self) -> impl futures::Stream<Item = bool> {
            futures::stream::iter([true])
        }
    }

    struct Mutation;
    #[Object]
    impl Mutation {
        async fn answer_sensor(&self, ctx: &Context<'_>) -> usize {
            ctx.data_unchecked::<Arc<AtomicUsize>>()
                .fetch_add(1, Ordering::SeqCst)
        }
        async fn forbidden(&self, ctx: &Context<'_>) -> usize {
            ctx.data_unchecked::<Arc<AtomicUsize>>()
                .fetch_add(1, Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn documents_are_checked_before_validation_and_execution_regardless_of_selected_operation()
     {
        let counter = Arc::new(AtomicUsize::new(0));
        let gate = MaintenanceGate::new();
        let schema = Schema::build(Query, Mutation, Subscription)
            .data(counter.clone())
            .extension(MaintenanceExtension::with_confirmation(gate.clone(), true))
            .finish();
        for (document, operation) in [
            ("mutation { alias: forbidden }", None),
            (
                "mutation { ...F } fragment F on Mutation { alias: forbidden }",
                None,
            ),
            ("mutation { ... on Mutation { forbidden } }", None),
            ("mutation { answerSensor forbidden }", None),
            (
                "mutation { answerSensor ...F } fragment F on Mutation { forbidden }",
                None,
            ),
            (
                "mutation Allowed { answerSensor } mutation Other { forbidden }",
                Some("Allowed"),
            ),
            ("query Q { value } mutation M { forbidden }", Some("Q")),
            ("mutation { forbidden @skip(if: true) }", None),
        ] {
            let mut request = Request::new(document);
            if let Some(operation) = operation {
                request = request.operation_name(operation);
            }
            let response = schema.execute(request).await;
            assert!(
                response.errors.iter().any(is_refusal),
                "{document}: {response:?}"
            );
            assert_eq!(counter.load(Ordering::SeqCst), 0);
        }
        for document in [
            "{ value }",
            "mutation { alias: answerSensor }",
            "mutation { ...A ...A } fragment A on Mutation { answerSensor }",
        ] {
            let response = schema.execute(document).await;
            assert!(response.errors.is_empty(), "{response:?}");
        }
        let response = schema
            .execute_stream("subscription { values }")
            .next()
            .await
            .unwrap();
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(response.data, async_graphql::value!({"values":true}));
        gate.close().await;
        for document in ["mutation { forbidden }", "mutation { answerSensor }"] {
            let response = schema.execute(document).await;
            assert!(
                response.errors.iter().any(crate::maintenance::is_refusal),
                "{response:?}"
            );
        }
    }

    #[tokio::test]
    async fn release_signal_is_retained_for_current_and_late_waiters() {
        let signal = ConfirmationReleaseSignal::new();
        assert!(signal.wait().now_or_never().is_none());
        signal.send();
        signal.wait().await;
        signal.wait().await;
    }

    #[tokio::test]
    async fn http_delivery_waits_for_body_consumption_or_abandonment() {
        use axum::response::IntoResponse;
        for consume in [true, false] {
            let deliveries = Deliveries::default();
            let (id, mut receiver) = deliveries.register();
            let response = acknowledge_http(
                "whole answer".into_response(),
                deliveries.take(&id).into_iter().collect(),
            );
            assert!(matches!(
                receiver.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            if consume {
                let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                assert_eq!(body, "whole answer");
            } else {
                drop(response);
            }
            assert!(receiver.await.is_err());
        }
    }
}
