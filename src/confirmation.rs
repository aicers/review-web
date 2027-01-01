//! Confirmation mode fixed at server startup and delivery of its release signal.
//!
//! The store record may turn off before the server ends. Admission continues to
//! use the startup value so the embedding application can restart safely.
use std::{
    collections::{HashMap, HashSet},
    io,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
};

use async_graphql::{
    ErrorExtensionValues, ServerError,
    parser::types::{ExecutableDocument, OperationType, Selection, SelectionSet},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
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
        safe: &mut HashSet<&'a str>,
    ) -> bool {
        let mut seen = HashSet::new();
        // Walk the graph without using the call stack for fragment chains.
        let mut pending = vec![(None, set.items.iter())];
        while let Some((name, selections)) = pending.last_mut() {
            let Some(selection) = selections.next() else {
                let name = *name;
                pending.pop();
                if let Some(name) = name {
                    seen.remove(name);
                    // Expand shared fragments only once, rather than once per path.
                    safe.insert(name);
                }
                continue;
            };
            match &selection.node {
                Selection::Field(field) => {
                    if !EXCEPTIONS.contains(&field.node.name.node.as_str()) {
                        return true;
                    }
                }
                Selection::InlineFragment(fragment) => {
                    pending.push((None, fragment.node.selection_set.node.items.iter()));
                }
                Selection::FragmentSpread(spread) => {
                    let name = spread.node.fragment_name.node.as_str();
                    if safe.contains(name) {
                        continue;
                    }
                    // Cycles and missing fragments are invalid; never admit their document.
                    if !seen.insert(name) {
                        return true;
                    }
                    let Some(fragment) = document.fragments.get(name) else {
                        return true;
                    };
                    pending.push((Some(name), fragment.node.selection_set.node.items.iter()));
                }
            }
        }
        false
    }
    let mut safe = HashSet::new();
    document.operations.iter().any(|(_, op)| {
        op.node.ty == OperationType::Mutation
            && fields(&op.node.selection_set.node, document, &mut safe)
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

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Abandons only this operation's acknowledgments if execution is cancelled.
struct PendingReply {
    reply: ReleaseReply,
    deliveries: Option<Deliveries>,
}

impl Drop for PendingReply {
    fn drop(&mut self) {
        if let Some(deliveries) = &self.deliveries {
            for id in self.reply.take() {
                drop(deliveries.take(&id));
            }
        }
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
        let pending = PendingReply {
            reply: self.0.clone(),
            deliveries: ctx.data_opt::<Deliveries>().cloned(),
        };
        let mut response = next.run(ctx, name).await;
        let ids = pending.reply.take();
        if !ids.is_empty() {
            response
                .extensions
                .insert(DELIVERY_EXTENSION.to_owned(), ids.into());
        }
        response
    }
}

#[derive(Default)]
struct HttpDeliveryState {
    closed: bool,
    pending: Vec<oneshot::Sender<()>>,
}

/// Shared by the HTTP connection and the responses it carries.
#[derive(Clone, Default)]
pub(crate) struct HttpDelivery(Arc<Mutex<HttpDeliveryState>>);

impl HttpDelivery {
    fn flushed(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .clear();
    }

    fn closed(&self) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        state.pending.clear();
    }
}

/// Acknowledges only after every response byte has left hyper's buffers and
/// the underlying TLS stream has flushed, or the connection has closed.
pub(crate) struct HttpDeliveryIo<I> {
    inner: I,
    delivery: HttpDelivery,
}

impl<I> HttpDeliveryIo<I> {
    pub(crate) fn new(inner: I, delivery: HttpDelivery) -> Self {
        Self { inner, delivery }
    }
}

impl<I> Drop for HttpDeliveryIo<I> {
    fn drop(&mut self) {
        self.delivery.closed();
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for HttpDeliveryIo<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for HttpDeliveryIo<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.delivery.flushed();
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct HttpReply {
    delivery: HttpDelivery,
    senders: Vec<oneshot::Sender<()>>,
}

impl Drop for HttpReply {
    fn drop(&mut self) {
        let mut state = self
            .delivery
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !state.closed {
            state.pending.append(&mut self.senders);
        }
    }
}

struct HttpChunk {
    bytes: axum::body::Bytes,
    _reply: Arc<HttpReply>,
}

impl AsRef<[u8]> for HttpChunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Keeps acknowledgments alive in each chunk, including HTTP/2 flow-control
/// buffers, then transfers them to the connection's next flush or closure.
pub(crate) fn acknowledge_http(
    response: axum::response::Response,
    senders: Vec<oneshot::Sender<()>>,
    delivery: HttpDelivery,
) -> axum::response::Response {
    use futures::StreamExt;
    if senders.is_empty() {
        return response;
    }
    let (parts, body) = response.into_parts();
    let stream = futures::stream::unfold(
        (
            body.into_data_stream(),
            Arc::new(HttpReply { delivery, senders }),
        ),
        |(mut stream, reply)| async move {
            stream.next().await.map(|item| {
                let item = item.map(|bytes| {
                    axum::body::Bytes::from_owner(HttpChunk {
                        bytes,
                        _reply: Arc::clone(&reply),
                    })
                });
                (item, (stream, reply))
            })
        },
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

    #[test]
    fn shared_fragments_do_not_expand_exponentially_or_hide_forbidden_fields() {
        use std::fmt::Write;

        for leaf in ["answerSensor", "forbidden"] {
            let mut document =
                format!("mutation {{ ...F40 }} fragment F0 on Mutation {{ {leaf} }}\n");
            for level in 1..=40 {
                let previous = level - 1;
                writeln!(
                    document,
                    "fragment F{level} on Mutation {{ ...F{previous} ...F{previous} }}"
                )
                .unwrap();
            }
            let document = async_graphql::parser::parse_query(document).unwrap();
            assert_eq!(forbidden(&document), leaf == "forbidden");
        }
        for document in [
            "mutation { ...A } fragment A on Mutation { ...B } fragment B on Mutation { ...A }",
            "mutation { ...Missing }",
        ] {
            assert!(forbidden(
                &async_graphql::parser::parse_query(document).unwrap()
            ));
        }
    }

    #[test]
    fn long_fragment_chains_do_not_use_the_call_stack() {
        use std::fmt::Write;

        let mut document =
            "mutation { ...F10000 } fragment F0 on Mutation { answerSensor }\n".to_owned();
        for level in 1..=10_000 {
            let previous = level - 1;
            writeln!(
                document,
                "fragment F{level} on Mutation {{ ...F{previous} }}"
            )
            .unwrap();
        }
        assert!(!forbidden(
            &async_graphql::parser::parse_query(document).unwrap()
        ));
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
    async fn http_delivery_waits_for_buffered_bytes_and_connection_flush_or_closure() {
        use axum::response::IntoResponse;
        use tokio::io::AsyncWriteExt;

        for close in [true, false] {
            let deliveries = Deliveries::default();
            let (id, mut receiver) = deliveries.register();
            let delivery = HttpDelivery::default();
            let mut io = HttpDeliveryIo::new(tokio::io::sink(), delivery.clone());
            let response = acknowledge_http(
                "whole answer".into_response(),
                deliveries.take(&id).into_iter().collect(),
                delivery,
            );
            assert!(matches!(
                receiver.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(bytes, "whole answer");
            // Exhausting the body is insufficient: HTTP/2 may still own bytes
            // while waiting for flow-control capacity, even across IO flushes.
            io.flush().await.unwrap();
            assert!(matches!(
                receiver.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            if close {
                drop(io);
                drop(bytes);
            } else {
                drop(bytes);
                assert!(matches!(
                    receiver.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
                io.flush().await.unwrap();
            }
            assert!(receiver.await.is_err());
        }
    }

    #[tokio::test]
    async fn http_delivery_waits_while_tls_flush_is_pending() {
        use axum::response::IntoResponse;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};

        let (socket, mut client) = tokio::io::duplex(1);
        let delivery = HttpDelivery::default();
        let mut io = HttpDeliveryIo::new(BufWriter::new(socket), delivery.clone());
        let (sender, mut receiver) = oneshot::channel();
        let response = acknowledge_http("answer".into_response(), vec![sender], delivery);
        io.write_all(b"12").await.unwrap();
        drop(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        );
        assert!(io.flush().now_or_never().is_none());
        assert!(matches!(
            receiver.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        client.read_exact(&mut [0]).await.unwrap();
        io.flush().await.unwrap();
        assert!(receiver.await.is_err());
    }
}
