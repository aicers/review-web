use std::{
    future::Future,
    io::{self, Write},
};

use tracing_subscriber::fmt::MakeWriter;

use super::*;
use crate::graphql::{Mutation, Query, Schema, Subscription};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl MakeWriter<'_> for Capture {
    type Writer = Self;
    fn make_writer(&self) -> Self {
        self.clone()
    }
}
async fn capture<F: Future>(future: F) -> (F::Output, String) {
    let logs = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let output = {
        let _guard = tracing::subscriber::set_default(subscriber);
        future.await
    };
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    (output, text)
}
struct LogRequest;
impl async_graphql::extensions::ExtensionFactory for LogRequest {
    fn create(&self) -> Arc<dyn async_graphql::extensions::Extension> {
        Arc::new(Self)
    }
}
#[async_trait::async_trait]
impl async_graphql::extensions::Extension for LogRequest {
    async fn parse_query(
        &self,
        ctx: &async_graphql::extensions::ExtensionContext<'_>,
        query: &str,
        variables: &Variables,
        next: async_graphql::extensions::NextParseQuery<'_>,
    ) -> async_graphql::ServerResult<async_graphql::parser::types::ExecutableDocument> {
        let document = next.run(ctx, query, variables).await?;
        tracing::info!("{}", ctx.stringify_execute_doc(&document, variables));
        Ok(document)
    }
}
fn malformed() -> Vec<Value> {
    vec![
        Value::Null,
        json!(URL),
        json!({"number": 1, "url": URL}),
        json!([URL]),
        json!([{"url": URL}]),
        json!([{"number": 1, "url": URL, "extra": URL}]),
        json!([{"number": 0, "url": URL}]),
        json!([{"number": -1, "url": URL}]),
        json!([{"number": 1.5, "url": URL}]),
        json!([{"number": 4_294_967_296_u64, "url": URL}]),
        json!([{"number": "1", "url": URL}]),
        json!([{"number": 1, "url": [URL]}]),
        json!([{"number": 1, "url": URL}, {"number": 2, "url": false}]),
        json!([{"number": 1, "url": URL}, {"number": 3}]),
        json!([true, {"number": 1, "url": URL}]),
    ]
}
fn assert_secret(text: &str) {
    assert!(!text.contains(URL), "{text}");
    assert!(!text.contains("secret%2bMARKER%3D"), "{text}");
}

#[tokio::test]
async fn uploads_keep_every_url_store_and_address_unchanged() {
    let test = ExtractionFixture::new().await;
    for count in [0, 1, 160] {
        let urls = (1..=count)
            .map(|n| json!({"number": n, "url": format!("{URL}&part={n}")}))
            .collect::<Vec<_>>();
        for request in [
            upload(job(A, ID1), json!(urls)),
            inputs::inline(upload(job(A, ID1), json!(urls))),
        ] {
            data(test.run(request).await);
            let ExtractionCall::Upload(sensor, request) = test.manager.calls().remove(0) else {
                panic!()
            };
            assert_eq!(sensor, A);
            assert_eq!(request.job_id.to_string(), ID1);
            assert_eq!(request.store, "store.example.com:443");
            assert_eq!(request.addresses, ["192.0.2.1:443", "[2001:db8::1]:443"]);
            for (part, expected) in request.parts.iter().zip(&urls) {
                assert_eq!(u64::from(part.number), expected["number"].as_u64().unwrap());
                assert_eq!(part.url.expose(), expected["url"].as_str().unwrap());
            }
            assert_secret(&format!("{request:?}"));
        }
    }

    let max = json!([{"number": u32::MAX, "url": URL}]);
    for request in [
        upload(job(A, ID1), max.clone()),
        inputs::inline(upload(job(A, ID1), max)),
    ] {
        data(test.run(request).await);
        let ExtractionCall::Upload(_, request) = test.manager.calls().remove(0) else {
            panic!()
        };
        assert_eq!(request.parts[0].number, u32::MAX);
        assert_eq!(request.parts[0].url.expose(), URL);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn success_failure_refusal_and_malformed_parts_never_disclose_urls() {
    let test = ExtractionFixture::new().await;
    for failure in [false, true] {
        if failure {
            test.manager.replies.lock().unwrap().insert(
                A.into(),
                Reply::Failure(|| PacketStorageFailure::Other(anyhow::anyhow!("failed at {URL}"))),
            );
        }
        for sensor in [A, C] {
            for request in [
                upload(job(sensor, ID1), parts()),
                inputs::inline(upload(job(sensor, ID1), parts())),
            ] {
                let (answer, logs) = capture(test.run(request)).await;
                assert_secret(&serde_json::to_string(&answer).unwrap());
                assert_secret(&logs);
                assert_secret(&format!("{:?}", test.manager.calls()));
                if sensor == A && failure {
                    assert_eq!(
                        data(answer)["uploadPacketExtraction"]["failure"]["message"],
                        "failed at <redacted>"
                    );
                }
            }
        }
    }
    for parts in malformed() {
        for request in [
            upload(job(A, ID1), parts.clone()),
            inputs::inline(upload(job(A, ID1), parts)),
        ] {
            let (answer, logs) = capture(test.run(request)).await;
            assert!(!answer.errors.is_empty(), "{answer:?}");
            for e in &answer.errors {
                assert!(e.extensions.as_ref().and_then(|e| e.get("code")).is_none());
            }
            assert_secret(&serde_json::to_string(&answer).unwrap());
            assert_secret(&logs);
            assert!(test.manager.calls().is_empty());
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn request_logging_extension_redacts_literal_and_variable_parts() {
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .finish();
    for parts in std::iter::once(parts()).chain(malformed()) {
        for request in [
            upload(job(A, ID1), parts.clone()),
            inputs::inline(upload(job(A, ID1), parts)),
        ] {
            let (answer, logs) = capture(schema.execute(request)).await;
            assert!(!answer.errors.is_empty(), "{answer:?}");
            assert!(logs.contains("<secret>"), "{logs}");
            assert_secret(&logs);
            assert_secret(&serde_json::to_string(&answer).unwrap());
        }
    }
}
