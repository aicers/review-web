use futures::SinkExt;
use review_web::confirmation::ConfirmationReleaseSignal;
use tokio_tungstenite::tungstenite::Message;

use super::*;

fn start() -> anyhow::Result<(TestServer, ConfirmationReleaseSignal)> {
    let signal = ConfirmationReleaseSignal::new();
    let server = start_configured_test_server(StubHostOnboarder, |config| {
        config.confirmation_mode = true;
        config.confirmation_released = signal.clone();
        Ok(())
    })?;
    server.store.read().unwrap().record_restore(
        "2026-12-01T00:00:00Z".parse()?,
        "2026-11-01T00:00:00Z".parse()?,
    )?;
    Ok((server, signal))
}

const DOCUMENTS: &[(&str, Option<&str>)] = &[
    ("mutation { alias: removeNodes(ids: []) }", None),
    (
        "mutation { ...F } fragment F on Mutation { alias: removeNodes(ids: []) }",
        None,
    ),
    (
        "mutation { ... on Mutation { removeNodes(ids: []) } }",
        None,
    ),
    ("mutation { confirmSensors removeNodes(ids: []) }", None),
    (
        "query Q { __typename } mutation M { removeNodes(ids: []) }",
        Some("Q"),
    ),
    (
        "mutation A { confirmSensors } mutation B { removeNodes(ids: []) }",
        Some("A"),
    ),
];

#[tokio::test]
async fn http_confirmation_refuses_whole_documents_and_maintenance_has_priority()
-> anyhow::Result<()> {
    let (server, _) = start()?;
    let (client, key) = build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
    let token = sign_context_jwt(&key.serialize_der())?;
    send_graphql_request(&client, &server.url, Some(&token)).await?;
    for closed in [false, true] {
        if closed {
            server.maintenance_gate.close().await;
        }
        for (query, operation) in DOCUMENTS {
            let response = client
                .post(&server.url)
                .bearer_auth(&token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(
                    &json!({"query":query, "operationName":operation}),
                )?)
                .send()
                .await?;
            assert_eq!(
                response.status(),
                if closed {
                    reqwest::StatusCode::SERVICE_UNAVAILABLE
                } else {
                    reqwest::StatusCode::CONFLICT
                }
            );
            let body = response_json(response).await?;
            assert_eq!(
                body["errors"][0]["extensions"]["code"],
                if closed {
                    "MAINTENANCE"
                } else {
                    "CONFIRMATION_MODE"
                },
                "{body}"
            );
        }
        let query = if closed {
            "mutation { confirmSensors }"
        } else {
            r#"mutation { setEndpointActiveList(update: "AAEC/w==") }"#
        };
        let body =
            response_json(send_graphql_document(&client, &server.url, Some(&token), query).await?)
                .await?;
        assert_eq!(
            body["errors"][0]["extensions"]["code"],
            if closed {
                "MAINTENANCE"
            } else {
                "ENDPOINT_NOT_SUPPORTED"
            }
        );
    }
    server.shutdown.notify_one();
    server.shutdown.notified().await;
    Ok(())
}

async fn initialize(ws: &mut TestWebSocket, key: &KeyPair) -> anyhow::Result<()> {
    let token = sign_context_jwt(&key.serialize_der())?;
    ws.send(Message::Text(
        json!({"type":"connection_init", "payload":{"Authorization":format!("Bearer {token}")}})
            .to_string()
            .into(),
    ))
    .await?;
    let ack = recv_ws_message(ws).await?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(ack.to_text()?)?["type"],
        "connection_ack"
    );
    Ok(())
}

#[tokio::test]
async fn websocket_confirmation_checks_unselected_operations_fragments_aliases_and_maintenance()
-> anyhow::Result<()> {
    let (server, _) = start()?;
    let (mut ws, key) = connect_ws(&server, SERVICE_DNS).await?;
    initialize(&mut ws, &key).await?;
    for closed in [false, true] {
        if closed {
            server.maintenance_gate.close().await;
        }
        for (query, operation) in DOCUMENTS {
            ws.send(Message::Text(json!({"type":"subscribe", "id":"one", "payload":{"query":query,"operationName":operation}}).to_string().into())).await?;
            let response = recv_ws_message(&mut ws).await?;
            let body: serde_json::Value = serde_json::from_str(response.to_text()?)?;
            assert_eq!(
                body["payload"]["errors"][0]["extensions"]["code"],
                if closed {
                    "MAINTENANCE"
                } else {
                    "CONFIRMATION_MODE"
                },
                "{body}"
            );
            let complete = recv_ws_message(&mut ws).await?;
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(complete.to_text()?)?["type"],
                "complete"
            );
        }
        ws.send(Message::Text(
            json!({"type":"subscribe", "id":"query", "payload":{"query":"{ __typename }"}})
                .to_string()
                .into(),
        ))
        .await?;
        let response = recv_ws_message(&mut ws).await?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(response.to_text()?)?["payload"]["data"]["__typename"],
            "Query"
        );
        recv_ws_message(&mut ws).await?;
    }
    ws.close(None).await?;
    server.shutdown.notify_one();
    server.shutdown.notified().await;
    Ok(())
}

#[tokio::test]
async fn http_release_answer_arrives_whole_when_application_shuts_down_on_signal()
-> anyhow::Result<()> {
    let (server, signal) = start()?;
    let (client, key) = build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
    let token = sign_context_jwt(&key.serialize_der())?;
    let shutdown = server.shutdown.clone();
    let application = tokio::spawn(async move {
        signal.wait().await;
        shutdown.notify_one();
        shutdown.notified().await;
    });
    let alias = "release".repeat(200_000);
    let query = format!("mutation {{ {alias}: releaseConfirmationMode }}");
    let response = send_graphql_document(&client, &server.url, Some(&token), &query).await?;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response_json(response).await?;
    assert_eq!(body["data"][&alias], true);
    assert!(
        body.get("extensions")
            .is_none_or(|v| v.as_object().is_some_and(serde_json::Map::is_empty)),
        "{body:?}"
    );
    application.await?;
    assert!(
        !server
            .store
            .read()
            .unwrap()
            .restore_record()?
            .unwrap()
            .confirmation_mode
    );
    Ok(())
}

#[tokio::test]
async fn confirmation_shutdown_bounds_unrelated_stalled_http_connections() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for release in [false, true] {
        let (server, signal) = start()?;
        let (client, key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(&key.serialize_der())?;
        send_graphql_request(&client, &server.url, Some(&token)).await?;
        let (cert, key) = build_client_cert(&server.issuer, SERVICE_DNS)?;
        let mut stalled = connect_tls_with_identity(&server, &cert, &key, vec![]).await?;
        // No JWT: body extraction starts before authentication. Waiting for
        // Continue proves the server is reading this incomplete request.
        stalled.write_all(b"POST /graphql HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\nExpect: 100-continue\r\n\r\n").await?;
        stalled.flush().await?;
        let mut interim = [0; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
        tokio::time::timeout(WS_RECV_TIMEOUT, stalled.read_exact(&mut interim)).await??;
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        stalled.write_all(b"{").await?;
        stalled.flush().await?;
        if release {
            let response = send_graphql_document(
                &client,
                &server.url,
                Some(&token),
                "mutation { releaseConfirmationMode }",
            )
            .await?;
            assert_eq!(
                response_json(response).await?["data"]["releaseConfirmationMode"],
                true
            );
            tokio::time::timeout(WS_RECV_TIMEOUT, signal.wait()).await?;
        }
        server.shutdown.notify_one();
        let stopped = tokio::time::timeout(WS_RECV_TIMEOUT, server.shutdown.notified()).await;
        drop(stalled);
        if stopped.is_err() {
            tokio::time::timeout(WS_RECV_TIMEOUT, server.shutdown.notified()).await?;
        }
        assert!(
            stopped.is_ok(),
            "stalled HTTP client blocked shutdown (release={release})"
        );
    }
    Ok(())
}

#[tokio::test]
async fn http2_release_waits_for_flow_control_and_flush_before_restart() -> anyhow::Result<()> {
    use futures::FutureExt;

    let (server, signal) = start()?;
    let (client, _) = build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
    send_graphql_request(&client, &server.url, None).await?;
    let (cert, key) = build_client_cert(&server.issuer, SERVICE_DNS)?;
    let token = sign_context_jwt(&key.serialize_der())?;
    let tls = connect_tls_with_identity(&server, &cert, &key, vec![b"h2".to_vec()]).await?;
    let (mut sender, connection) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .initial_stream_window_size(1024)
            .handshake(hyper_util::rt::TokioIo::new(tls))
            .await?;
    let connection = tokio::spawn(connection);
    let shutdown = server.shutdown.clone();
    let waiter = signal.clone();
    let application = tokio::spawn(async move {
        waiter.wait().await;
        shutdown.notify_one();
        shutdown.notified().await;
    });
    let alias = "release".repeat(200_000);
    let request = http::Request::post(&server.url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"query":format!("mutation {{ {alias}: releaseConfirmationMode }}")}).to_string(),
        ))?;
    let response = sender.send_request(request).await?;
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut body = axum::body::Body::new(response.into_body()).into_data_stream();
    let first = body.next().await.context("first release chunk")??;
    assert!(first.len() <= 1024);
    assert!(
        signal.wait().now_or_never().is_none(),
        "response still awaits flow-control capacity"
    );
    let mut bytes = first.to_vec();
    while let Some(chunk) = body.next().await {
        bytes.extend_from_slice(&chunk?);
    }
    let body: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(body["data"][&alias], true);
    tokio::time::timeout(WS_RECV_TIMEOUT, application).await??;
    drop(sender);
    connection.abort();
    let _ = connection.await;
    Ok(())
}

#[tokio::test]
async fn websocket_release_flushes_answer_before_restart_signal() -> anyhow::Result<()> {
    let (server, signal) = start()?;
    let (mut ws, key) = connect_ws(&server, SERVICE_DNS).await?;
    initialize(&mut ws, &key).await?;
    let shutdown = server.shutdown.clone();
    let application = tokio::spawn(async move {
        signal.wait().await;
        shutdown.notify_one();
        shutdown.notified().await;
    });
    ws.send(Message::Text(json!({"type":"subscribe", "id":"release", "payload":{"query":"mutation { releaseConfirmationMode }"}}).to_string().into())).await?;
    let response = recv_ws_message(&mut ws).await?;
    let body: serde_json::Value = serde_json::from_str(response.to_text()?)?;
    assert_eq!(
        body["payload"]["data"]["releaseConfirmationMode"], true,
        "{body}"
    );
    assert!(
        body["payload"]["extensions"]
            .get("__confirmationReleaseDelivery")
            .is_none()
    );
    ws.close(None).await?;
    application.await?;
    Ok(())
}

#[tokio::test]
async fn disconnected_websocket_release_finishes_and_holds_maintenance_admission()
-> anyhow::Result<()> {
    abandoned_websocket_release(false).await
}

#[tokio::test]
async fn cancelled_websocket_release_signals_without_closing_the_connection() -> anyhow::Result<()>
{
    abandoned_websocket_release(true).await
}

async fn abandoned_websocket_release(cancel_operation: bool) -> anyhow::Result<()> {
    use futures::FutureExt;

    let (server, signal) = start()?;
    let (mut ws, key) = connect_ws(&server, SERVICE_DNS).await?;
    initialize(&mut ws, &key).await?;
    let store = server.store.clone();
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
    let (unlock_tx, unlock_rx) = std::sync::mpsc::channel();
    let blocker = tokio::task::spawn_blocking(move || {
        let _lock = store.write().unwrap();
        locked_tx.send(()).unwrap();
        unlock_rx.recv().unwrap();
    });
    locked_rx.await?;
    ws.send(Message::Text(json!({"type":"subscribe", "id":"release", "payload":{"query":"mutation { releaseConfirmationMode }"}}).to_string().into())).await?;
    ws.send(Message::Text(
        json!({"type":"subscribe", "id":"query", "payload":{"query":"{ __typename }"}})
            .to_string()
            .into(),
    ))
    .await?;
    let response = recv_ws_message(&mut ws).await?;
    let body: serde_json::Value = serde_json::from_str(response.to_text()?)?;
    assert_eq!(body["id"], "query", "{body}");
    assert_eq!(body["payload"]["data"]["__typename"], "Query");
    let close = server.maintenance_gate.close();
    tokio::pin!(close);
    assert!(close.as_mut().now_or_never().is_none());
    assert!(signal.wait().now_or_never().is_none());
    let connection = if cancel_operation {
        ws.send(Message::Text(
            json!({"type":"complete", "id":"release"})
                .to_string()
                .into(),
        ))
        .await?;
        // The other query may have a completion frame queued already.
        loop {
            let response = recv_ws_message(&mut ws).await?;
            let body: serde_json::Value = serde_json::from_str(response.to_text()?)?;
            if body["id"] == "release" {
                assert_eq!(body["type"], "complete", "{body}");
                break;
            }
            assert_eq!(body["id"], "query", "{body}");
            assert_eq!(body["type"], "complete", "{body}");
        }
        Some(ws)
    } else {
        ws.close(None).await?;
        drop(ws);
        None
    };
    unlock_tx.send(())?;
    blocker.await?;
    close.await;
    let signalled = tokio::time::timeout(WS_RECV_TIMEOUT, signal.wait())
        .await
        .is_ok();
    assert!(
        !server
            .store
            .read()
            .unwrap()
            .restore_record()?
            .unwrap()
            .confirmation_mode
    );
    // Close the retained socket and server even if cancellation lost the signal.
    if let Some(mut ws) = connection {
        ws.close(None).await?;
    }
    server.shutdown.notify_one();
    server.shutdown.notified().await;
    assert!(
        signalled,
        "release must signal after its operation is abandoned"
    );
    Ok(())
}
