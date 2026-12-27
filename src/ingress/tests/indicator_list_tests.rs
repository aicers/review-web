use super::*;
use crate::backend::{IndicatorListIngestError, IndicatorListUpload, SharedAgentManager};
use crate::ingress::{
    INDICATOR_LIST_UPLOAD_PATH, IndicatorListLimit, IndicatorListRefusalCode, parse_utc_timestamp,
    strict_query_pairs,
};

const VERSION_ID: u64 = (1 << 53) + 1;
const UPLOAD: &str = "list=on_list&origin=upload";
/// A sanitized address: the key placeholder in the query, no user
/// information, and an `@` only after the authority.
const FETCHED_URL: &str = "https://feed.example/v1/list@all?key=***";
const ENCODED_FETCHED_URL: &str = "https%3A%2F%2Ffeed.example%2Fv1%2Flist%40all%3Fkey%3D%2A%2A%2A";

#[derive(Default)]
struct Observed {
    uploads: Vec<IndicatorListUpload>,
    bytes: Vec<u8>,
    chunks: usize,
    total: usize,
    first_produced: usize,
    error_items: usize,
    /// Versions the mock stored, which it does only after reading the whole
    /// stream without an error item, as the trait requires.
    committed: Vec<u64>,
}

/// A receiver that knows three lists — `on_list` (on), `pending_list`
/// (pending approval) and `off_list` (off) — and honours the trait's
/// contract on a stream error.
#[derive(Default)]
struct Manager {
    observed: Mutex<Observed>,
    error: Mutex<Option<IndicatorListIngestError>>,
    produced: Arc<AtomicUsize>,
    record_bytes: bool,
}

impl_test_agent_manager! { Manager {
    async fn ingest_indicator_list(&self, upload: IndicatorListUpload, mut body: IngressStream) -> Result<u64, IndicatorListIngestError> {
        let list = upload.list_id.clone();
        self.observed.lock().unwrap().uploads.push(upload);
        match list.as_str() {
            "on_list" | "pending_list" => {}
            "off_list" => return Err(IndicatorListIngestError::ListOff),
            _ => return Err(IndicatorListIngestError::UnknownList),
        }
        while let Some(item) = body.next().await {
            let mut seen = self.observed.lock().unwrap();
            let chunk = match item {
                Ok(chunk) => chunk,
                Err(error) => {
                    seen.error_items += 1;
                    // Discard what was written; commit nothing.
                    seen.bytes.clear();
                    return Err(match error {
                        IngressStreamError::TooLarge { .. } => IndicatorListIngestError::TooLarge,
                        IngressStreamError::Transport(_) => IndicatorListIngestError::Transport,
                    });
                }
            };
            if seen.chunks == 0 { seen.first_produced = self.produced.load(Ordering::SeqCst); }
            seen.chunks += 1;
            seen.total += chunk.len();
            if self.record_bytes { seen.bytes.extend_from_slice(&chunk); }
        }
        if let Some(error) = self.error.lock().unwrap().take() {
            return Err(error);
        }
        self.observed.lock().unwrap().committed.push(VERSION_ID);
        Ok(VERSION_ID)
    }
} }

struct DefaultManager;
impl_test_agent_manager! { DefaultManager {} }

async fn send_list(
    caller: &Caller,
    query: &str,
    body: Body,
    manager: SharedAgentManager,
    cap: u64,
) -> Sent {
    send_authenticated(
        caller,
        &format!("{INDICATOR_LIST_UPLOAD_PATH}?{query}"),
        body,
        |router| {
            router
                .layer(Extension(manager))
                .layer(Extension(IndicatorListLimit(cap)))
        },
    )
    .await
}

fn admin() -> Caller {
    Caller::Role(Role::SystemAdministrator)
}

#[tokio::test]
async fn fetched_file_streams_unchanged_with_its_provenance() {
    assert_eq!(INDICATOR_LIST_UPLOAD_PATH, "/api/indicator-list/upload");
    assert_eq!(crate::DEFAULT_INDICATOR_LIST_MAX_BYTES, 64 * 1024 * 1024);
    let manager = Arc::new(Manager {
        record_bytes: true,
        ..Manager::default()
    });
    let sent = send_list(
        &admin(),
        &format!(
            "list=pending_list&origin=fetch&fetched_url={ENCODED_FETCHED_URL}&source_modified_at=2026-01-02T03%3A04%3A05.123456789Z"
        ),
        body_of(vec![
            Bytes::from_static(b"1.2.3.0/24\n"),
            Bytes::from_static(b"# comment\nevil.example\n"),
        ]),
        manager.clone(),
        CAP,
    )
    .await;
    assert_eq!(sent.status, StatusCode::ACCEPTED, "{}", sent.raw);
    assert_eq!(
        serde_json::from_str::<Value>(&sent.raw).unwrap(),
        serde_json::json!({"versionId": VERSION_ID.to_string()})
    );
    assert!(sent.logs.contains("accepted"));
    // Neither the address nor its key placeholder is logged.
    assert!(!sent.logs.contains("feed.example"), "{}", sent.logs);
    assert!(!sent.logs.contains("***"), "{}", sent.logs);
    let seen = manager.observed.lock().unwrap();
    assert_eq!(seen.bytes, b"1.2.3.0/24\n# comment\nevil.example\n");
    assert_eq!(
        seen.uploads,
        vec![IndicatorListUpload {
            list_id: "pending_list".into(),
            origin: review_database::IndicatorOrigin::Fetch,
            source_modified_at: Some(jiff::Timestamp::new(1_767_323_045, 123_456_789).unwrap()),
            fetched_url: Some(FETCHED_URL.into()),
        }]
    );
}

#[tokio::test]
async fn uploads_and_fetches_without_a_time_are_accepted_for_pending_and_on_lists() {
    for (query, origin, fetched_url) in [
        (
            "list=on_list&origin=upload",
            review_database::IndicatorOrigin::Upload,
            None,
        ),
        (
            "origin=upload&list=pending_list",
            review_database::IndicatorOrigin::Upload,
            None,
        ),
        (
            "list=on_list&origin=fetch&fetched_url=u",
            review_database::IndicatorOrigin::Fetch,
            Some("u"),
        ),
    ] {
        let manager = Arc::new(Manager::default());
        let sent = send_list(&admin(), query, Body::empty(), manager.clone(), CAP).await;
        assert_eq!(sent.status, StatusCode::ACCEPTED, "{query}: {}", sent.raw);
        let seen = manager.observed.lock().unwrap();
        assert_eq!(seen.uploads.len(), 1);
        assert_eq!(seen.uploads[0].origin, origin);
        assert_eq!(seen.uploads[0].source_modified_at, None);
        assert_eq!(seen.uploads[0].fetched_url.as_deref(), fetched_url);
        assert_eq!(seen.committed, [VERSION_ID]);
    }
    let sent = send_list(
        &admin(),
        &format!("list=on_list&origin=fetch&fetched_url={}", "u".repeat(2048)),
        Body::empty(),
        Arc::new(Manager::default()),
        CAP,
    )
    .await;
    assert_eq!(sent.status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn protocol_relative_authority_credentials_never_read_or_call() {
    let manager = Arc::new(Manager::default());
    let body = Body::from_stream(futures::stream::poll_fn(
        |_| -> std::task::Poll<Option<Result<Bytes, io::Error>>> { panic!("body was read") },
    ));
    let sent = send_list(
        &admin(),
        "list=on_list&origin=fetch&fetched_url=%2F%2Fuser%40host%2Fpath",
        body,
        manager.clone(),
        CAP,
    )
    .await;
    assert_eq!(sent.status, StatusCode::BAD_REQUEST, "{}", sent.raw);
    assert_eq!(sent.field("code"), "INVALID_PARAMETER");
    assert_eq!(manager.observed.lock().unwrap().uploads.len(), 0);
}

#[tokio::test]
async fn protocol_relative_path_credentials_are_accepted() {
    let manager = Arc::new(Manager::default());
    let sent = send_list(
        &admin(),
        "list=on_list&origin=fetch&fetched_url=%2F%2Fhost%2Fpath%3A%2F%2Fuser%40else",
        Body::empty(),
        manager.clone(),
        CAP,
    )
    .await;
    assert_eq!(sent.status, StatusCode::ACCEPTED, "{}", sent.raw);
    let seen = manager.observed.lock().unwrap();
    assert_eq!(seen.uploads.len(), 1);
    assert_eq!(
        seen.uploads[0].fetched_url.as_deref(),
        Some("//host/path://user@else")
    );
    assert_eq!(seen.committed, [VERSION_ID]);
}

#[tokio::test]
async fn authentication_and_role_refusals_never_read_or_call() {
    for (caller, status, code) in [
        (Caller::Anonymous, StatusCode::UNAUTHORIZED, ""),
        (Caller::Invalid, StatusCode::UNAUTHORIZED, ""),
        (
            Caller::Unbound(Role::SystemAdministrator),
            StatusCode::UNAUTHORIZED,
            "",
        ),
        (
            Caller::NoCertificate(Role::SystemAdministrator),
            StatusCode::UNAUTHORIZED,
            "",
        ),
        (
            Caller::Role(Role::SecurityAdministrator),
            StatusCode::FORBIDDEN,
            "ROLE_NOT_PERMITTED",
        ),
        (
            Caller::Role(Role::SecurityManager),
            StatusCode::FORBIDDEN,
            "ROLE_NOT_PERMITTED",
        ),
        (
            Caller::Role(Role::SecurityMonitor),
            StatusCode::FORBIDDEN,
            "ROLE_NOT_PERMITTED",
        ),
    ] {
        for query in [UPLOAD, "list=x&list=y", "origin=unknown"] {
            let manager = Arc::new(Manager::default());
            let body = counted_body(3, CHUNK_LEN, manager.produced.clone());
            let sent = send_list(&caller, query, body, manager.clone(), CAP).await;
            assert_eq!(sent.status, status, "{}", sent.raw);
            if status == StatusCode::UNAUTHORIZED {
                sent.assert_unauthorized();
            } else {
                assert_eq!(sent.field("code"), code);
                assert_eq!(sent.error(), crate::ingress::ERR_INDICATOR_ROLE);
            }
            assert_eq!(manager.produced.load(Ordering::SeqCst), 0);
            assert_eq!(manager.observed.lock().unwrap().uploads.len(), 0);
        }
    }
}

#[tokio::test]
async fn invalid_parameters_never_read_or_call() {
    let mut invalid: Vec<String> = [
        "",
        "list=on_list",
        "origin=upload",
        "list=&origin=upload",
        "list=on_list&origin=",
        "list=on_list&origin=unknown",
        "list=on_list&origin=Upload",
        "list=on_list&origin=fetch",
        "list=on_list&origin=fetch&source_modified_at=2026-01-02T03:04:05Z",
        "list=on_list&origin=fetch&fetched_url=",
        "list=on_list&origin=upload&fetched_url=u",
        "list=on_list&origin=upload&source_modified_at=2026-01-02T03:04:05Z",
        "list=on_list&origin=upload&extra=value",
        "list=on_list&list=on_list&origin=upload",
        "list=on_list&origin=upload&origin=upload",
        "list=on_list&origin=fetch&fetched_url=u&fetched_url=u",
        "list=on_list&origin=fetch&fetched_url=u&source_modified_at=2026-01-02T03:04:05Z&source_modified_at=2026-01-02T03:04:05Z",
        "list=on_list&origin=upload&%6Cist=on_list",
        // User information in the authority, with or without a scheme.
        "list=on_list&origin=fetch&fetched_url=https%3A%2F%2Fuser%3Apass%40feed.example%2Flist",
        "list=on_list&origin=fetch&fetched_url=https%3A%2F%2Fkey%40feed.example",
        "list=on_list&origin=fetch&fetched_url=user%40feed.example%2Flist",
        "list=on_list&origin=fetch&fetched_url=https%3A%2F%2F%40feed.example%3Fq",
        // Malformed escapes and invalid UTF-8, which forgiving decoding would
        // keep as literal text or replace with U+FFFD.
        "list=on_list&origin=fetch&fetched_url=%FF",
        "list=on_list&origin=fetch&fetched_url=https%3A%2F%2Ffeed.example%2F%ZZ",
        "list=on_list&origin=fetch&fetched_url=https%3A%2F%2Ffeed.example%2F%",
        "list=on_list&origin=fetch&fetched_url=https%3A%2F%2Ffeed.example%2F%4",
        "list=on_list&origin=fetch&fetched_url=https%3A%2F%2Ffeed.example%2F%C3%28",
        "list=%FF&origin=upload",
        "list=on%ZZlist&origin=upload",
        "list=on_list%&origin=upload",
        "list=on_list%C3&origin=upload",
        "list=on_list&origin=upload&%FF=x",
        "list=on_list&origin=manual",
        "list=manual_indicators&origin=upload",
        "list=manual_indicators&origin=fetch&fetched_url=u",
        "list=on_list&origin=upl%6Fad%ZZ",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    invalid.push(format!(
        "list=on_list&origin=fetch&fetched_url={}",
        "u".repeat(2049)
    ));
    for time in [
        "2026-01-02T03:04:05+00:00",
        "2026-01-02T12:04:05+09:00",
        "2026-01-02T03:04:05z",
        "2026-01-02t03:04:05Z",
        "2026-01-02 03:04:05Z",
        "2026-01-02T03:04Z",
        "20260102T030405Z",
        "2026-01-02",
        "2026-02-30T03:04:05Z",
        "2026-01-02T24:04:05Z",
        "2026-01-02T03:04:05.Z",
        "2026-01-02T03:04:05.1234567890Z",
        "2026-01-02T03:04:05Z ",
        "Fri, 02 Jan 2026 03:04:05 GMT",
        "1767323045",
    ] {
        invalid.push(format!(
            "list=on_list&origin=fetch&fetched_url=u&source_modified_at={}",
            time.replace('+', "%2B")
                .replace(' ', "%20")
                .replace(':', "%3A")
        ));
    }
    for query in invalid {
        let manager = Arc::new(Manager::default());
        let sent = send_list(
            &admin(),
            &query,
            counted_body(3, CHUNK_LEN, manager.produced.clone()),
            manager.clone(),
            CAP,
        )
        .await;
        assert_eq!(
            sent.status,
            StatusCode::BAD_REQUEST,
            "{query}: {}",
            sent.raw
        );
        assert_eq!(sent.field("code"), "INVALID_PARAMETER");
        assert_eq!(sent.error(), crate::ingress::ERR_INDICATOR_PARAMETER);
        // The refusal neither echoes nor logs what was supplied.
        assert!(!sent.raw.contains("feed.example"));
        assert!(!sent.logs.contains("feed.example"), "{}", sent.logs);
        assert!(!sent.logs.contains("pass"), "{}", sent.logs);
        assert_eq!(manager.produced.load(Ordering::SeqCst), 0);
        assert_eq!(manager.observed.lock().unwrap().uploads.len(), 0);
    }
}

/// `REview` stores the manual list when its entries are first replaced. An
/// upload for it is refused after that as well, although the route then runs
/// beside a store that holds the list, as `serve` layers it.
#[tokio::test]
async fn a_stored_manual_list_refuses_uploads_without_reading_or_calling() {
    use std::sync::RwLock;

    use review_database::{IndicatorListState, NewIndicatorList, Store};

    use crate::backend::MANUAL_INDICATOR_LIST_ID;

    let data_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let store = Store::new(data_dir.path(), backup_dir.path(), None).unwrap();
    store
        .insert_indicator_list(&NewIndicatorList {
            id: MANUAL_INDICATOR_LIST_ID,
            name: "manual",
            model: review_protocol::types::DetectionModel::ThreatFeedMatch,
            score: 0.5,
            prefilled: true,
            state: IndicatorListState::On,
            auto_apply_paused: false,
            definition: b"definition",
            definition_approved: true,
        })
        .unwrap();
    let store = Arc::new(RwLock::new(store));

    for origin in ["origin=upload", "origin=fetch&fetched_url=u"] {
        // The same request for another list is accepted, so only the list
        // makes it invalid.
        for (list, accepted) in [("on_list", true), (MANUAL_INDICATOR_LIST_ID, false)] {
            let manager = Arc::new(Manager::default());
            let shared: SharedAgentManager = manager.clone();
            let sent = send_authenticated(
                &admin(),
                &format!("{INDICATOR_LIST_UPLOAD_PATH}?list={list}&{origin}"),
                counted_body(3, CHUNK_LEN, manager.produced.clone()),
                |router| {
                    router
                        .layer(Extension(store.clone()))
                        .layer(Extension(shared))
                        .layer(Extension(IndicatorListLimit(CAP)))
                },
            )
            .await;
            let produced = manager.produced.load(Ordering::SeqCst);
            let uploads = manager.observed.lock().unwrap().uploads.len();
            if accepted {
                assert_eq!(sent.status, StatusCode::ACCEPTED, "{origin}: {}", sent.raw);
                assert_eq!((produced, uploads), (3, 1), "{origin}");
            } else {
                assert_eq!(
                    sent.status,
                    StatusCode::BAD_REQUEST,
                    "{origin}: {}",
                    sent.raw
                );
                assert_eq!(sent.field("code"), "INVALID_PARAMETER", "{origin}");
                assert_eq!((produced, uploads), (0, 0), "{origin}");
            }
            assert!(
                store
                    .read()
                    .unwrap()
                    .indicator_list(MANUAL_INDICATOR_LIST_ID)
                    .unwrap()
                    .is_some()
            );
        }
    }
}

#[test]
fn query_components_decode_strictly() {
    let pairs = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect::<Vec<_>>()
    };
    assert_eq!(strict_query_pairs(""), Some(Vec::new()));
    assert_eq!(
        strict_query_pairs("a=b+c&&%6c%69st=%2A%2a%C3%A9&flag&x=y=z"),
        Some(pairs(&[
            ("a", "b c"),
            ("list", "**\u{e9}"),
            ("flag", ""),
            ("x", "y=z")
        ]))
    );
    for query in [
        "a=%", "a=%4", "a=%G0", "a=%0G", "a=%FF", "a=%C3", "a=%C3%28", "%ZZ=b", "a=%+1",
    ] {
        assert_eq!(strict_query_pairs(query), None, "{query}");
    }
}

#[tokio::test]
async fn an_encoded_utf8_list_id_reaches_the_receiver_decoded() {
    let manager = Arc::new(Manager::default());
    let sent = send_list(
        &admin(),
        "list=caf%C3%A9&origin=upload",
        Body::empty(),
        manager.clone(),
        CAP,
    )
    .await;
    // The mock knows no such list; what matters is the id it was given.
    assert_eq!(sent.status, StatusCode::NOT_FOUND, "{}", sent.raw);
    let observed = manager.observed.lock().unwrap();
    assert_eq!(observed.uploads.len(), 1);
    assert_eq!(observed.uploads[0].list_id, "caf\u{e9}");
}

#[test]
fn utc_timestamps_parse_exactly() {
    for (text, second, nanosecond) in [
        ("1970-01-01T00:00:00Z", 0, 0),
        ("2026-01-02T03:04:05Z", 1_767_323_045, 0),
        ("2026-01-02T03:04:05.5Z", 1_767_323_045, 500_000_000),
        ("2026-01-02T03:04:05.000000001Z", 1_767_323_045, 1),
        ("2024-02-29T23:59:59Z", 1_709_251_199, 0),
    ] {
        assert_eq!(
            parse_utc_timestamp(text),
            Some(jiff::Timestamp::new(second, nanosecond).unwrap()),
            "{text}"
        );
    }
}

#[tokio::test]
async fn exact_cap_one_over_split_chunks_and_transport_commit_nothing() {
    // Bodies built from a stream carry no Content-Length, so the cap is
    // counted across the chunks as they arrive.
    for (chunks, expected, code) in [
        (vec![8], StatusCode::ACCEPTED, ""),
        (vec![3, 5], StatusCode::ACCEPTED, ""),
        (vec![9], StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE"),
        (vec![4, 4, 1], StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE"),
        (vec![8, 1, 100], StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE"),
    ] {
        let manager = Arc::new(Manager {
            record_bytes: true,
            ..Manager::default()
        });
        let body = body_of(
            chunks
                .iter()
                .map(|len| Bytes::from(vec![7; *len]))
                .collect(),
        );
        let sent = send_list(&admin(), UPLOAD, body, manager.clone(), 8).await;
        assert_eq!(sent.status, expected, "{chunks:?}");
        assert_eq!(sent.field("code"), code);
        let seen = manager.observed.lock().unwrap();
        if expected == StatusCode::ACCEPTED {
            assert_eq!(seen.bytes, vec![7; 8]);
            assert_eq!(seen.committed, [VERSION_ID]);
        } else {
            assert_eq!(sent.error(), crate::ingress::ERR_TOO_LARGE);
            assert_eq!(seen.error_items, 1);
            assert_eq!(seen.committed, Vec::<u64>::new());
        }
    }
    let manager = Arc::new(Manager::default());
    let sent = send_list(&admin(), UPLOAD, dropping_body(), manager.clone(), CAP).await;
    assert_eq!(sent.status, StatusCode::BAD_REQUEST);
    assert_eq!(sent.field("code"), "TRANSPORT");
    // The transport error's text stays out of the response and the logs.
    assert!(!sent.raw.contains("went away"));
    assert!(!sent.logs.contains("went away"), "{}", sent.logs);
    let seen = manager.observed.lock().unwrap();
    assert_eq!(seen.error_items, 1);
    assert_eq!(seen.committed, Vec::<u64>::new());
}

#[tokio::test]
async fn a_large_body_streams_without_being_collected() {
    let manager = Arc::new(Manager::default());
    let sent = send_list(
        &admin(),
        UPLOAD,
        counted_body(HUGE_CHUNKS, HUGE_CHUNK_LEN, manager.produced.clone()),
        manager.clone(),
        GENEROUS_CAP,
    )
    .await;
    assert_eq!(sent.status, StatusCode::ACCEPTED);
    let seen = manager.observed.lock().unwrap();
    assert_eq!(seen.first_produced, 1);
    assert_eq!(seen.chunks, HUGE_CHUNKS);
    assert_eq!(seen.total, HUGE_CHUNKS * HUGE_CHUNK_LEN);
}

#[tokio::test]
async fn receiver_errors_map_to_statuses_without_echoing_input() {
    for (list, error, code, status, text) in [
        (
            "unknown_list",
            None,
            "UNKNOWN_LIST",
            StatusCode::NOT_FOUND,
            crate::ingress::ERR_INDICATOR_UNKNOWN_LIST,
        ),
        (
            "off_list",
            None,
            "LIST_OFF",
            StatusCode::CONFLICT,
            crate::ingress::ERR_INDICATOR_LIST_OFF,
        ),
        (
            "on_list",
            Some(IndicatorListIngestError::TooLarge),
            "TOO_LARGE",
            StatusCode::PAYLOAD_TOO_LARGE,
            crate::ingress::ERR_TOO_LARGE,
        ),
        (
            "on_list",
            Some(IndicatorListIngestError::Transport),
            "TRANSPORT",
            StatusCode::BAD_REQUEST,
            crate::ingress::ERR_TRANSPORT,
        ),
        (
            "on_list",
            Some(IndicatorListIngestError::Unavailable),
            "UNAVAILABLE",
            StatusCode::SERVICE_UNAVAILABLE,
            crate::ingress::ERR_INDICATOR_UNAVAILABLE,
        ),
    ] {
        let manager = Arc::new(Manager {
            error: Mutex::new(error),
            ..Manager::default()
        });
        let sent = send_list(
            &admin(),
            &format!("list={list}&origin=fetch&fetched_url={ENCODED_FETCHED_URL}"),
            marker_body(),
            manager.clone(),
            CAP,
        )
        .await;
        assert_eq!(sent.status, status, "{list}");
        assert_eq!(sent.field("code"), code);
        assert_eq!(sent.error(), text);
        assert_eq!(
            manager.observed.lock().unwrap().committed,
            Vec::<u64>::new()
        );
        for output in [&sent.raw, &sent.logs] {
            assert!(!output.contains(MARKER));
            assert!(!output.contains("feed.example"), "{output}");
        }
        assert!(sent.logs.contains(code));
        assert!(sent.logs.contains(INDICATOR_LIST_UPLOAD_PATH));
        assert!(sent.logs.contains(EXPECTED_TRUST_ACTOR));
    }
    let sent = send_list(
        &admin(),
        UPLOAD,
        Body::empty(),
        Arc::new(DefaultManager),
        CAP,
    )
    .await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(sent.field("code"), "UNAVAILABLE");
}

#[test]
fn the_indicator_list_route_answers_its_own_closed_code_set() {
    for (code, name, status) in [
        (
            IndicatorListRefusalCode::RoleNotPermitted,
            "ROLE_NOT_PERMITTED",
            StatusCode::FORBIDDEN,
        ),
        (
            IndicatorListRefusalCode::InvalidParameter,
            "INVALID_PARAMETER",
            StatusCode::BAD_REQUEST,
        ),
        (
            IndicatorListRefusalCode::UnknownList,
            "UNKNOWN_LIST",
            StatusCode::NOT_FOUND,
        ),
        (
            IndicatorListRefusalCode::ListOff,
            "LIST_OFF",
            StatusCode::CONFLICT,
        ),
        (
            IndicatorListRefusalCode::TooLarge,
            "TOO_LARGE",
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            IndicatorListRefusalCode::Transport,
            "TRANSPORT",
            StatusCode::BAD_REQUEST,
        ),
        (
            IndicatorListRefusalCode::Unavailable,
            "UNAVAILABLE",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        assert_eq!(serde_json::to_value(code).unwrap()["code"], name);
        assert_eq!(code.name(), name);
        assert_eq!(code.status(), status);
    }
}

#[tokio::test]
async fn the_new_hooks_refuse_by_default() {
    use crate::backend::{AgentManager, IndicatorListCommand, IndicatorListMutationError};

    let manager = DefaultManager;
    assert_eq!(
        manager
            .ingest_indicator_list(
                IndicatorListUpload {
                    list_id: "feed".into(),
                    origin: review_database::IndicatorOrigin::Upload,
                    source_modified_at: None,
                    fetched_url: None,
                },
                capped_stream(futures::stream::empty::<Result<Bytes, io::Error>>(), CAP),
            )
            .await,
        Err(IndicatorListIngestError::Unavailable)
    );
    assert_eq!(
        manager
            .mutate_indicator_list(IndicatorListCommand::Remove {
                list_id: "feed".into()
            })
            .await,
        Err(IndicatorListMutationError::Unavailable)
    );
    assert_eq!(
        manager.set_agentic_attack_source_enabled(true).await,
        Err(IndicatorListMutationError::Unavailable)
    );
    assert!(manager.send_indicator_lists(&[]).await.is_err());
}
