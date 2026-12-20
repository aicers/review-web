use axum::http::{HeaderMap, HeaderValue};

use super::*;
use crate::backend::{DaiClassificationPackIngestError as E, DaiPackOrigin, SharedAgentManager};
use crate::ingress::{DAI_CLASSIFICATION_PACK_UPLOAD_PATH as PATH, DaiClassificationPackLimit};

#[derive(Default)]
struct Manager {
    calls: AtomicUsize,
    error: Mutex<Option<E>>,
    expected_url: Option<String>,
}
impl_test_agent_manager! { Manager {
    async fn ingest_dai_classification_pack(&self, origin: DaiPackOrigin, fetched_url: Option<String>, signature: String, mut body: IngressStream) -> Result<review_database::PackVersion, E> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(signature, "signature-secret");
        assert_eq!(origin == DaiPackOrigin::Fetch, fetched_url.is_some());
        assert_eq!(fetched_url, self.expected_url);
        let mut bytes = Vec::new();
        while let Some(item) = body.next().await {
            bytes.extend_from_slice(&item.map_err(|e| match e {
                IngressStreamError::TooLarge { .. } => E::TooLarge,
                IngressStreamError::Transport(_) => E::Transport,
            })?);
        }
        assert_eq!(bytes, b"pack");
        self.error.lock().unwrap().take().map_or_else(|| Ok("20261218.1".parse().unwrap()), Err)
    }
} }
struct DefaultManager;
impl_test_agent_manager! { DefaultManager {} }

async fn send_pack(
    caller: Caller,
    query: &str,
    headers: HeaderMap,
    body: Body,
    manager: SharedAgentManager,
    cap: u64,
) -> Sent {
    send_authenticated_headers(
        &caller,
        &format!("{PATH}?{query}"),
        body,
        |r| {
            r.layer(Extension(manager))
                .layer(Extension(DaiClassificationPackLimit(cap)))
        },
        headers,
    )
    .await
}
fn headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "x-dai-pack-signature",
        HeaderValue::from_static("signature-secret"),
    );
    h
}
fn assert_code(sent: &Sent, status: StatusCode, code: &str) -> Value {
    assert_eq!(sent.status, status, "{}", sent.raw);
    let value: Value = serde_json::from_str(&sent.raw).unwrap();
    assert_eq!(value["code"], code);
    assert!(value["error"].is_string());
    assert!(sent.logs.contains(code));
    assert!(sent.logs.contains(PATH));
    assert!(sent.logs.contains("001.aice-web-next.node-01"));
    assert!(!sent.logs.contains("signature-secret"));
    assert!(!sent.logs.contains("reason-secret"));
    assert!(!sent.logs.contains("url-secret"));
    value
}
#[tokio::test]
async fn success_limits_and_transport() {
    assert_eq!(
        crate::DEFAULT_DAI_CLASSIFICATION_PACK_MAX_BYTES,
        64 * 1024 * 1024
    );
    for (query, expected_url) in [
        ("origin=upload".to_owned(), None),
        (
            "origin=fetch&fetched_url=https%3A%2F%2Furl-secret%2Fpack%3Fx%3D1%26y%3D2".to_owned(),
            Some("https://url-secret/pack?x=1&y=2".to_owned()),
        ),
        (
            "origin=fetch&fetched_url=%2F%2Furl-secret%2Fpath%3A%2F%2Fuser%40else".to_owned(),
            Some("//url-secret/path://user@else".to_owned()),
        ),
        (
            format!("origin=fetch&fetched_url={}", "%61".repeat(2048)),
            Some("a".repeat(2048)),
        ),
    ] {
        let sent = send_pack(
            Caller::Role(Role::SystemAdministrator),
            &query,
            headers(),
            body_of(vec![Bytes::from_static(b"pa"), Bytes::from_static(b"ck")]),
            Arc::new(Manager {
                expected_url,
                ..Manager::default()
            }),
            4,
        )
        .await;
        assert_eq!(sent.status, StatusCode::ACCEPTED, "{}", sent.raw);
        assert_eq!(
            serde_json::from_str::<Value>(&sent.raw).unwrap(),
            serde_json::json!({"version":"20261218.1"})
        );
        assert!(!sent.logs.contains("url-secret"));
        assert!(!sent.logs.contains("signature-secret"));
        assert!(sent.logs.contains(PATH));
        assert!(sent.logs.contains("20261218.1"));
        assert!(sent.logs.contains("001.aice-web-next.node-01"));
    }
    let sent = send_pack(
        Caller::Role(Role::SystemAdministrator),
        "origin=upload",
        headers(),
        body_of(vec![Bytes::from_static(b"pack"), Bytes::from_static(b"s")]),
        Arc::new(Manager::default()),
        4,
    )
    .await;
    assert_code(&sent, StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE");
    let body = Body::from_stream(futures::stream::iter([Err::<Bytes, _>(io::Error::other(
        "dropped",
    ))]));
    let sent = send_pack(
        Caller::Role(Role::SystemAdministrator),
        "origin=upload",
        headers(),
        body,
        Arc::new(Manager::default()),
        4,
    )
    .await;
    assert_code(&sent, StatusCode::BAD_REQUEST, "TRANSPORT");
}
#[tokio::test]
#[allow(clippy::too_many_lines)] // One matrix verifies every refusal precedes body consumption.
async fn refuses_before_reading() {
    let mut faults = vec![
        (
            Caller::Anonymous,
            "origin=upload".to_owned(),
            headers(),
            StatusCode::UNAUTHORIZED,
            "",
        ),
        (
            Caller::Invalid,
            "origin=upload".to_owned(),
            headers(),
            StatusCode::UNAUTHORIZED,
            "",
        ),
        (
            Caller::NoCertificate(Role::SystemAdministrator),
            "origin=upload".to_owned(),
            headers(),
            StatusCode::UNAUTHORIZED,
            "",
        ),
        (
            Caller::Unbound(Role::SystemAdministrator),
            "origin=upload".to_owned(),
            headers(),
            StatusCode::UNAUTHORIZED,
            "",
        ),
        (
            Caller::Role(Role::SystemAdministrator),
            "origin=fetch".to_owned(),
            HeaderMap::new(),
            StatusCode::BAD_REQUEST,
            "INVALID_PARAMETER",
        ),
    ];
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        faults.push((
            Caller::Role(role),
            "bad=1".to_owned(),
            HeaderMap::new(),
            StatusCode::FORBIDDEN,
            "ROLE_NOT_PERMITTED",
        ));
    }
    for query in [
        "",
        "origin=",
        "origin=bundled",
        "origin=upload&origin=upload",
        "origin=fetch",
        "origin=upload&fetched_url=x",
        "origin=upload&unknown=x",
        "origin=upload&=x",
        "origin=fetch&fetched_url=",
        "origin=fetch&fetched_url=x&fetched_url=x",
        "origin=%",
        "origin=%0g",
        "origin=upload&",
        "origin=upload&&fetched_url=x",
        "origin=upload&%GG=x",
        "origin=%FF",
        "%FF=x",
        "origin=fetch&fetched_url=https://user@host/pack",
        "origin=fetch&fetched_url=//user@host/pack",
        "origin=fetch&fetched_url=//user%40host/path://pack",
        "origin=fetch&fetched_url=https://user%40host/pack",
    ] {
        faults.push((
            Caller::Role(Role::SystemAdministrator),
            query.to_owned(),
            headers(),
            StatusCode::BAD_REQUEST,
            "INVALID_PARAMETER",
        ));
    }
    for url in ["a".repeat(2049), "%C3%A9".repeat(1025)] {
        faults.push((
            Caller::Role(Role::SystemAdministrator),
            format!("origin=fetch&fetched_url={url}"),
            headers(),
            StatusCode::BAD_REQUEST,
            "INVALID_PARAMETER",
        ));
    }
    let mut empty = HeaderMap::new();
    empty.insert("x-dai-pack-signature", HeaderValue::from_static(""));
    let mut repeated = headers();
    repeated.append("x-dai-pack-signature", HeaderValue::from_static("second"));
    let mut nontext = HeaderMap::new();
    nontext.insert(
        "x-dai-pack-signature",
        HeaderValue::from_bytes(&[0xff]).unwrap(),
    );
    for h in [HeaderMap::new(), empty, repeated, nontext] {
        faults.push((
            Caller::Role(Role::SystemAdministrator),
            "origin=upload".to_owned(),
            h,
            StatusCode::BAD_REQUEST,
            "SIGNATURE_MISSING",
        ));
    }
    for (caller, query, h, status, code) in faults {
        let manager = Arc::new(Manager::default());
        let body = Body::from_stream(futures::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<Bytes, io::Error>>> { panic!("body was read") },
        ));
        let sent = send_pack(caller, &query, h, body, manager.clone(), 4).await;
        if code.is_empty() {
            assert_eq!(sent.status, status);
        } else {
            assert_code(&sent, status, code);
        }
        assert_eq!(manager.calls.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn manager_errors_and_default() {
    let v = "20261218.1".parse().unwrap();
    for (error, status, code) in [
        (E::Transport, StatusCode::BAD_REQUEST, "TRANSPORT"),
        (
            E::Unreadable {
                reason: "reason-secret".into(),
            },
            StatusCode::BAD_REQUEST,
            "UNREADABLE",
        ),
        (
            E::AlreadyPresent { version: v },
            StatusCode::CONFLICT,
            "ALREADY_PRESENT",
        ),
        (
            E::NotNewer {
                applied_version: Some(v),
                staged_version: None,
            },
            StatusCode::CONFLICT,
            "NOT_NEWER",
        ),
        (
            E::NotNewer {
                applied_version: None,
                staged_version: Some(v),
            },
            StatusCode::CONFLICT,
            "NOT_NEWER",
        ),
        (E::TooLarge, StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE"),
        (
            E::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
        ),
    ] {
        let newer_versions = match &error {
            E::NotNewer {
                applied_version,
                staged_version,
            } => Some((
                serde_json::json!(applied_version.map(|v| v.to_string())),
                serde_json::json!(staged_version.map(|v| v.to_string())),
            )),
            _ => None,
        };
        let sent = send_pack(
            Caller::Role(Role::SystemAdministrator),
            "origin=upload",
            headers(),
            Body::from("pack"),
            Arc::new(Manager {
                error: Mutex::new(Some(error)),
                ..Manager::default()
            }),
            4,
        )
        .await;
        let value = assert_code(&sent, status, code);
        match code {
            "NOT_NEWER" => {
                let (applied, staged) = newer_versions.unwrap();
                assert_eq!(value.get("appliedVersion"), Some(&applied));
                assert_eq!(value.get("stagedVersion"), Some(&staged));
            }
            "ALREADY_PRESENT" => assert_eq!(value["version"], "20261218.1"),
            "UNREADABLE" => assert_eq!(value["reason"], "reason-secret"),
            _ => {}
        }
    }
    let sent = send_pack(
        Caller::Role(Role::SystemAdministrator),
        "origin=upload",
        headers(),
        Body::from("pack"),
        Arc::new(DefaultManager),
        4,
    )
    .await;
    assert_code(&sent, StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE");
}
