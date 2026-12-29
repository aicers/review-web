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
        let document = next.run(ctx, query, variables).await.inspect_err(|error| {
            tracing::trace!(?error, "document parsing failed");
        })?;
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
            assert_eq!(request.parts.len(), urls.len());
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

#[tokio::test]
async fn upload_failure_redacts_all_urls_through_the_error_chain() {
    let test = ExtractionFixture::new().await;
    test.manager.replies.lock().unwrap().insert(
        A.into(),
        Reply::Failure(|| {
            PacketStorageFailure::Other(
                anyhow::anyhow!("upload failed at {URL}")
                    .context(format!("sending to {URL}&part=2")),
            )
        }),
    );
    let urls = json!([
        {"number": 1, "url": URL},
        {"number": 2, "url": format!("{URL}&part=2")}
    ]);
    for request in [
        upload(job(A, ID1), urls.clone()),
        inputs::inline(upload(job(A, ID1), urls)),
    ] {
        let answer = test.run(request).await;
        assert_secret(&serde_json::to_string(&answer).unwrap());
        assert_eq!(
            data(answer)["uploadPacketExtraction"]["failure"]["message"],
            "sending to <redacted>: upload failed at <redacted>"
        );
    }
}

fn malformed_syntax() -> Vec<Request> {
    let literal = inputs::inline(upload(job(A, ID1), parts()));
    let mut missing_number = copy_request(&literal);
    missing_number.query = missing_number.query.replace("number:1", "number:");
    let mut truncated = literal;
    truncated.query.pop();
    let mut variable = upload(job(A, ID1), parts());
    variable.query = variable.query.replace("parts: $parts", "parts: [$parts,");
    let default = Request::new(format!(
        "query($parts: PacketPartUrlsInput! = [{{number:,url:{}}}]) {{ __typename }}",
        json!(URL)
    ));
    vec![missing_number, truncated, variable, default]
}

fn with_default(default: &Value, provided: Option<Value>, nullable: bool) -> Request {
    let mut request = upload(job(A, ID1), parts());
    let ty = if nullable {
        "PacketPartUrlsInput"
    } else {
        "PacketPartUrlsInput!"
    };
    request.query = request
        .query
        .replace("mutation(", "mutation Upload(")
        .replace(
            "$parts: PacketPartUrlsInput!",
            &format!("$parts: {ty} = {}", inputs::literal(default)),
        );
    request.variables.remove("parts");
    if let Some(provided) = provided {
        request.variables.insert(
            async_graphql::Name::new("parts"),
            async_graphql::Value::from_json(provided).unwrap(),
        );
    }
    request
}

#[tokio::test(flavor = "current_thread")]
async fn named_operation_defaults_preserve_urls_without_logging_them() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    for nullable in [false, true] {
        for provided in [
            None,
            Some(json!([{"number": 2, "url": format!("{URL}&override")}])),
        ] {
            let request = with_default(&parts(), provided.clone(), nullable);
            data(test.run(copy_request(&request)).await);
            let ExtractionCall::Upload(_, call) = test.manager.calls().remove(0) else {
                panic!()
            };
            let expected = provided.unwrap_or_else(parts);
            assert_eq!(call.parts.len(), 1);
            assert_eq!(
                call.parts[0].url.expose(),
                expected[0]["url"].as_str().unwrap()
            );
            assert_eq!(
                u64::from(call.parts[0].number),
                expected[0]["number"].as_u64().unwrap()
            );
            let (answer, logs) = capture(schema.execute(request)).await;
            assert!(logs.contains("<secret>"), "{logs}");
            assert_secret(&logs);
            assert_secret(&format!("{answer:?}"));
        }
    }
    let mut selected = with_default(&parts(), None, true);
    let other = with_default(
        &json!([{"number": 2, "url": format!("{URL}&other")}]),
        None,
        true,
    );
    selected
        .query
        .push_str(&other.query.replace("mutation Upload(", "mutation Other("));
    selected.operation_name = Some("Upload".into());
    data(test.run(selected).await);
    let ExtractionCall::Upload(_, call) = test.manager.calls().remove(0) else {
        panic!()
    };
    assert_eq!(call.parts[0].url.expose(), URL);
    let answer = test
        .run(with_default(&parts(), Some(Value::Null), true))
        .await;
    assert!(!answer.errors.is_empty(), "{answer:?}");
    assert_secret(&format!("{answer:?}"));
    assert!(test.manager.calls().is_empty());
    for default in malformed().into_iter().filter(|value| !value.is_null()) {
        let request = with_default(&default, Some(parts()), false);
        let (answer, logs) = capture(test.run(request)).await;
        assert!(!answer.errors.is_empty(), "{answer:?}");
        assert_secret(&format!("{answer:?}"));
        assert_secret(&logs);
        assert!(test.manager.calls().is_empty());
    }
}

fn assert_safe_parse_error(answer: &Response) {
    assert_eq!(answer.errors.len(), 1);
    let error = &answer.errors[0];
    assert_eq!(error.message, "invalid GraphQL document");
    assert!(!error.locations.is_empty(), "{error:?}");
    assert!(error.extensions.is_none());
    assert!(error.source.is_none());
    assert_secret(&serde_json::to_string(answer).unwrap());
    assert_secret(&format!("{answer:?}"));
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_part_literal_syntax_does_not_echo_urls() {
    let test = ExtractionFixture::new().await;
    for request in malformed_syntax() {
        let (answer, logs) = capture(test.run(request)).await;
        assert_safe_parse_error(&answer);
        assert_secret(&logs);
        assert!(test.manager.calls().is_empty());
    }
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    let mut logged_parse_error = false;
    for request in malformed_syntax() {
        let (answer, logs) = capture(schema.execute(request)).await;
        assert_safe_parse_error(&answer);
        logged_parse_error |= logs.contains("invalid GraphQL document");
        assert_secret(&logs);
    }
    assert!(logged_parse_error);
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

#[tokio::test(flavor = "current_thread")]
async fn request_logging_keeps_parts_secret_inside_inline_fragments() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    for value in std::iter::once(parts()).chain(malformed()) {
        for mut request in [
            upload(job(A, ID1), value.clone()),
            inputs::inline(upload(job(A, ID1), value.clone())),
        ] {
            request.query = request.query.replacen(
                "{ uploadPacketExtraction",
                "{ ... { ... @include(if: true) { uploadPacketExtraction",
                1,
            );
            request.query.push_str(" } }");
            let answer = test.run(copy_request(&request)).await;
            if value == parts() {
                data(answer);
                let ExtractionCall::Upload(_, call) = test.manager.calls().remove(0) else {
                    panic!()
                };
                assert_eq!(call.parts[0].url.expose(), URL);
            } else {
                assert!(!answer.errors.is_empty(), "{answer:?}");
                assert!(test.manager.calls().is_empty());
            }
            let (answer, logs) = capture(schema.execute(request)).await;
            assert!(!answer.errors.is_empty(), "{answer:?}");
            assert_secret(&logs);
            assert!(logs.contains("<secret>"), "{logs}");
            assert_secret(&format!("{answer:?}"));
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_default_types_do_not_log_part_urls() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    for (ty, default) in [
        ("String", json!(URL)),
        ("[String!]!", json!([URL])),
        ("[PacketPartUrlsInput!]!", json!([parts()])),
        ("[[PacketPartUrlsInput!]]", json!([[parts()]])),
    ] {
        let mut request = with_default(&default, None, false);
        request.query = request
            .query
            .replace("$parts: PacketPartUrlsInput!", &format!("$parts: {ty}"));
        for (answer, logs) in [
            capture(test.run(copy_request(&request))).await,
            capture(schema.execute(request)).await,
        ] {
            assert!(!answer.errors.is_empty(), "{answer:?}");
            assert_secret(&format!("{answer:?}"));
            assert_secret(&logs);
            assert!(
                answer.errors.iter().all(|e| e
                    .extensions
                    .as_ref()
                    .and_then(|e| e.get("code"))
                    .is_none())
            );
        }
        assert!(test.manager.calls().is_empty());
    }
    // An unused list default still reaches request logging before GraphQL
    // reports the unused variable, even though it never reaches a resolver.
    let request = Request::new(format!(
        "query Unused($parts: [PacketPartUrlsInput!]! = [{}]) {{ __typename }}",
        inputs::literal(&parts())
    ));
    let (answer, logs) = capture(schema.execute(request)).await;
    assert!(!answer.errors.is_empty(), "{answer:?}");
    assert_secret(&format!("{answer:?}"));
    assert_secret(&logs);
}

#[tokio::test(flavor = "current_thread")]
async fn unselected_operations_do_not_log_the_selected_upload_variables() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    for provided in [None, Some(parts())] {
        let mut request = with_default(&parts(), provided, false);
        request
            .query
            .push_str(" query Other($parts: String!) { __type(name: $parts) { name } }");
        request.operation_name = Some("Upload".into());
        let answer = test.run(copy_request(&request)).await;
        assert_message(&answer, "part URL variables require a secret argument");
        assert!(test.manager.calls().is_empty());
        let (answer, logs) = capture(schema.execute(request)).await;
        assert_secret(&format!("{answer:?}"));
        assert_secret(&logs);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn shared_fragments_preserve_selected_defaults_and_directives_without_logging_urls() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    let definitions = format!(
        "$job: PacketExtractionJobInput!, $parts: PacketPartUrlsInput! = {}, $send: Boolean! = true",
        inputs::literal(&parts())
    );
    let mut request = upload(job(A, ID1), parts());
    let begin = request.query.find("{ uploadPacketExtraction").unwrap();
    let selection = request.query[begin..].to_owned();
    request.query = format!(
        "mutation Upload({definitions}) {{ ...Send @include(if: $send) }} mutation Other({definitions}) {{ ...Send @include(if: $send) }} fragment Send on Mutation {selection}"
    );
    request.variables.remove("parts");
    request.operation_name = Some("Upload".into());
    data(test.run(copy_request(&request)).await);
    let ExtractionCall::Upload(_, call) = test.manager.calls().remove(0) else {
        panic!()
    };
    assert_eq!(call.parts[0].url.expose(), URL);
    let (answer, logs) = capture(schema.execute(request)).await;
    assert_secret(&format!("{answer:?}"));
    assert_secret(&logs);
    assert!(logs.contains("<secret>"), "{logs}");
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_variable_reuse_and_unused_fragments_cannot_log_urls() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    let mut reuse = with_default(&parts(), None, false);
    reuse.query = reuse
        .query
        .replace("storeName: \"store.example.com:443\"", "storeName: $parts");
    let literal = inputs::inline(upload(job(A, ID1), parts()));
    let begin = literal.query.find('{').unwrap();
    let unused = Request::new(format!(
        "query Unused($parts: String = {}) {{ __type(name: $parts) {{ name }} }} fragment Unused on Mutation {}",
        json!(URL),
        &literal.query[begin..]
    ));
    for request in [reuse, unused] {
        let answer = test.run(copy_request(&request)).await;
        assert!(!answer.errors.is_empty(), "{answer:?}");
        assert!(test.manager.calls().is_empty());
        let (answer, logs) = capture(schema.execute(request)).await;
        assert!(!answer.errors.is_empty(), "{answer:?}");
        assert_secret(&format!("{answer:?}"));
        assert_secret(&logs);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn part_scalar_variables_in_wrong_arguments_cannot_log_urls() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    for (ty, value) in [
        ("PacketPartUrlsInput", parts()),
        ("[PacketPartUrlsInput!]", json!([parts()])),
    ] {
        for default in [false, true] {
            let mut request = Request::new(format!(
                "query Wrong($parts: {ty}{}) {{ __type(name: $parts) {{ name }} }}",
                if default {
                    format!(" = {}", inputs::literal(&value))
                } else {
                    String::new()
                }
            ));
            if !default {
                request.variables = variables([("parts", value.clone())]);
            }
            let answer = test.run(copy_request(&request)).await;
            assert!(!answer.errors.is_empty(), "{answer:?}");
            assert!(test.manager.calls().is_empty());
            let (answer, logs) = capture(schema.execute(request)).await;
            assert!(!answer.errors.is_empty(), "{answer:?}");
            assert_secret(&format!("{answer:?}"));
            assert_secret(&logs);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn part_literal_field_variables_preserve_defaults_without_logging_urls() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    for ty in ["String!", "String", "JSON"] {
        for provided in [false, true] {
            let mut request = upload(job(A, ID1), parts());
            request.query = request
                .query
                .replace("mutation(", "mutation Upload(")
                .replace(
                    "$parts: PacketPartUrlsInput!",
                    &format!("$number: Int! = 1, $url: {ty} = {}", json!(URL)),
                )
                .replace("parts: $parts", "parts: [{number: $number, url: $url}]");
            request.variables.remove("parts");
            let expected = if provided {
                format!("{URL}&override")
            } else {
                URL.to_owned()
            };
            if provided {
                request.variables.append(&mut variables([
                    ("number", json!(2)),
                    ("url", json!(expected)),
                ]));
            }
            data(test.run(copy_request(&request)).await);
            let ExtractionCall::Upload(_, call) = test.manager.calls().remove(0) else {
                panic!()
            };
            assert_eq!(call.parts[0].number, if provided { 2 } else { 1 });
            assert_eq!(call.parts[0].url.expose(), expected);
            let (answer, logs) = capture(schema.execute(request)).await;
            assert_secret(&format!("{answer:?}"));
            assert_secret(&logs);
            assert!(logs.contains("<secret>"), "{logs}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_nested_variable_defaults_are_refused_even_with_valid_overrides() {
    let test = ExtractionFixture::new().await;
    for (ty, default) in [("String!", json!([URL])), ("Int!", json!(URL))] {
        let mut request = upload(job(A, ID1), parts());
        request.query = request
            .query
            .replace(
                "$parts: PacketPartUrlsInput!",
                &format!("$url: {ty} = {}", inputs::literal(&default)),
            )
            .replace("parts: $parts", "parts: [{number: 1, url: $url}]");
        request.variables.remove("parts");
        request
            .variables
            .append(&mut variables([("url", json!(URL))]));
        let answer = test.run(request).await;
        assert!(!answer.errors.is_empty(), "{answer:?}");
        assert_secret(&format!("{answer:?}"));
        assert!(answer.errors.iter().all(|error| error.extensions.is_none()));
        assert!(test.manager.calls().is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn misplaced_part_variables_cannot_be_logged() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    for (operation, argument, message) in [
        (
            "mutation",
            "[$parts]",
            "part URL variables require a secret argument",
        ),
        (
            "mutation",
            "{nested: [$parts]}",
            "part URL variables require a secret argument",
        ),
        (
            "query",
            "\"store.example.com:443\"",
            "invalid packet extraction operation",
        ),
    ] {
        let mut request = with_default(&parts(), None, false);
        request.query = request
            .query
            .replace("mutation Upload", &format!("{operation} Upload"))
            .replace(
                "storeName: \"store.example.com:443\"",
                &format!("storeName: {argument}"),
            );
        let answer = test.run(copy_request(&request)).await;
        assert_eq!(answer.errors.len(), 1);
        assert_eq!(answer.errors[0].message, message);
        assert!(test.manager.calls().is_empty());
        let (answer, logs) = capture(schema.execute(request)).await;
        assert!(!answer.errors.is_empty(), "{answer:?}");
        assert_secret(&format!("{answer:?}"));
        assert_secret(&logs);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn nested_part_defaults_validate_lists_nulls_and_input_objects_without_logging_urls() {
    let test = ExtractionFixture::new().await;
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    for (ty, default) in [
        ("[String!]", json!([URL])),
        ("[String!]", json!(URL)),
        ("[String!]", Value::Null),
        ("[String!]!", Value::Null),
        ("[String!]!", json!([URL, null])),
        ("PacketVlanInput", json!({"vlan": URL})),
    ] {
        let mut request = upload(job(A, ID1), parts());
        request.query = request
            .query
            .replace(
                "$parts: PacketPartUrlsInput!",
                &format!("$url: {ty} = {}", inputs::literal(&default)),
            )
            .replace("parts: $parts", "parts: [{number: 1, url: $url}]");
        request.variables.remove("parts");
        // A valid override must not let a malformed default reach a logger.
        let override_value = if ty == "PacketVlanInput" {
            json!({})
        } else {
            json!([URL])
        };
        request
            .variables
            .append(&mut variables([("url", override_value)]));
        let answer = test.run(copy_request(&request)).await;
        assert!(!answer.errors.is_empty(), "{answer:?}");
        assert!(answer.errors.iter().all(|error| error.extensions.is_none()));
        assert!(test.manager.calls().is_empty());
        let (answer, logs) = capture(schema.execute(request)).await;
        assert!(!answer.errors.is_empty(), "{answer:?}");
        assert_secret(&format!("{answer:?}"));
        assert_secret(&logs);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unrelated_parser_errors_keep_the_original_diagnostics() {
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .extension(crate::graphql::secret_document_errors::SecretDocumentErrors)
    .finish();
    let query = "query { nodeList( { x } }";
    let expected = async_graphql::parser::parse_query(query).unwrap_err();
    let (answer, logs) = capture(schema.execute(query)).await;
    assert_eq!(answer.errors.len(), 1);
    assert_eq!(answer.errors[0].message, expected.to_string());
    assert!(!answer.errors[0].locations.is_empty(), "{answer:?}");
    assert!(logs.contains("expected"), "{logs}");
}

#[tokio::test]
async fn upload_validation_errors_keep_caller_variable_names() {
    let test = ExtractionFixture::new().await;
    let mut request = upload(job(A, ID1), parts());
    request.query = request.query.replace("job: $job", "job: $jb");
    let answer = test.run(request).await;
    assert!(
        answer
            .errors
            .iter()
            .any(|error| error.message.contains("$jb")),
        "{answer:?}"
    );
    assert!(!format!("{answer:?}").contains("__packet_extraction_"));
    assert!(test.manager.calls().is_empty());
}
