use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{
    body::{Body, Bytes},
    extract::Extension,
    http::StatusCode,
};
use futures::stream;

use super::{Caller, Outcome, Role, Stub, TrustOutcome, send_authenticated, stub, trust_stub};
use crate::{
    confirmation::ConfirmationMode,
    ingress::{
        DAI_CLASSIFICATION_PACK_UPLOAD_PATH, INDICATOR_LIST_UPLOAD_PATH, PACKAGE_UPLOAD_PATH,
        PackageUploadLimit, SIGNATURE_SOURCE_UPLOAD_PATH, TRUST_GENERATION_PATH,
        TrustGenerationLimit,
    },
};

struct CountingAgent(AtomicUsize);
impl_test_agent_manager! { CountingAgent {
    async fn ingest_signature_source(&self, _upload: crate::backend::SignatureSourceUpload, _body: crate::backend::IngressStream) -> Result<u64, crate::backend::SignatureIngestError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(crate::backend::SignatureIngestError::Unavailable)
    }
    async fn ingest_indicator_list(&self, _upload: crate::backend::IndicatorListUpload, _body: crate::backend::IngressStream) -> Result<u64, crate::backend::IndicatorListIngestError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(crate::backend::IndicatorListIngestError::Unavailable)
    }
    async fn ingest_dai_classification_pack(&self, _origin: crate::backend::DaiPackOrigin, _fetched_url: Option<String>, _signature: String, _body: crate::backend::IngressStream) -> Result<review_database::PackVersion, crate::backend::DaiClassificationPackIngestError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(crate::backend::DaiClassificationPackIngestError::Unavailable)
    }
} }

#[tokio::test]
async fn all_upload_routes_authenticate_then_refuse_without_polling_the_body_or_receiver() {
    for path in [
        PACKAGE_UPLOAD_PATH,
        TRUST_GENERATION_PATH,
        SIGNATURE_SOURCE_UPLOAD_PATH,
        INDICATOR_LIST_UPLOAD_PATH,
        DAI_CLASSIFICATION_PACK_UPLOAD_PATH,
    ] {
        for (caller, status) in [
            (
                Caller::Role(Role::SystemAdministrator),
                StatusCode::CONFLICT,
            ),
            (Caller::Role(Role::SecurityMonitor), StatusCode::CONFLICT),
            (Caller::Anonymous, StatusCode::UNAUTHORIZED),
            (Caller::Invalid, StatusCode::UNAUTHORIZED),
            (
                Caller::NoCertificate(Role::SystemAdministrator),
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let package: Stub = stub(Outcome::Accept);
            let trust = trust_stub(TrustOutcome::Activate(7));
            let agent = Arc::new(CountingAgent(AtomicUsize::new(0)));
            let calls = Arc::new(AtomicUsize::new(0));
            let polled = calls.clone();
            let body = Body::from_stream(stream::poll_fn(move |_| {
                polled.fetch_add(1, Ordering::SeqCst);
                std::task::Poll::Ready(Some(Ok::<Bytes, io::Error>(Bytes::from_static(
                    b"never read",
                ))))
            }));
            let sent = send_authenticated(&caller, path, body, |router| {
                router
                    .layer(Extension(ConfirmationMode {
                        enabled: true,
                        ..ConfirmationMode::default()
                    }))
                    .layer(Extension(
                        package.receiver.clone() as Arc<dyn crate::backend::PackageStoreReceiver>
                    ))
                    .layer(Extension(PackageUploadLimit(1024)))
                    .layer(Extension(
                        agent.clone() as crate::backend::SharedAgentManager
                    ))
                    .layer(Extension(crate::ingress::SignatureSourceLimit(1024)))
                    .layer(Extension(crate::ingress::IndicatorListLimit(1024)))
                    .layer(Extension(crate::ingress::DaiClassificationPackLimit(1024)))
                    .layer(Extension(
                        trust.manager.clone() as Arc<dyn crate::backend::TrustManager>
                    ))
                    .layer(Extension(TrustGenerationLimit(1024)))
            })
            .await;
            assert_eq!(sent.status, status, "{path}: {:?}", sent.raw);
            if status == StatusCode::CONFLICT {
                assert_eq!(sent.field("code"), "CONFIRMATION_MODE");
            }
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{path}");
            assert_eq!(package.observed().calls, 0, "{path}");
            assert_eq!(agent.0.load(Ordering::SeqCst), 0, "{path}");
            assert_eq!(trust.observed().calls, 0, "{path}");
        }
    }
}

#[tokio::test]
async fn mode_off_admits_every_upload_to_its_receiver() {
    use axum::http::{HeaderMap, HeaderValue};
    for path in [
        PACKAGE_UPLOAD_PATH.to_owned(),
        TRUST_GENERATION_PATH.to_owned(),
        format!("{SIGNATURE_SOURCE_UPLOAD_PATH}?source=et_open&origin=upload"),
        format!("{INDICATOR_LIST_UPLOAD_PATH}?list=on_list&origin=upload"),
        format!("{DAI_CLASSIFICATION_PACK_UPLOAD_PATH}?origin=upload"),
    ] {
        let package = stub(Outcome::Accept);
        let trust = trust_stub(TrustOutcome::Activate(7));
        let agent = Arc::new(CountingAgent(AtomicUsize::new(0)));
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-dai-pack-signature",
            HeaderValue::from_static("signature"),
        );
        let sent = super::send_authenticated_headers(
            &Caller::Role(Role::SystemAdministrator),
            &path,
            Body::from("upload"),
            |router| {
                router
                    .layer(Extension(ConfirmationMode::default()))
                    .layer(Extension(
                        package.receiver.clone() as Arc<dyn crate::backend::PackageStoreReceiver>
                    ))
                    .layer(Extension(PackageUploadLimit(1024)))
                    .layer(Extension(
                        trust.manager.clone() as Arc<dyn crate::backend::TrustManager>
                    ))
                    .layer(Extension(TrustGenerationLimit(1024)))
                    .layer(Extension(
                        agent.clone() as crate::backend::SharedAgentManager
                    ))
                    .layer(Extension(crate::ingress::SignatureSourceLimit(1024)))
                    .layer(Extension(crate::ingress::IndicatorListLimit(1024)))
                    .layer(Extension(crate::ingress::DaiClassificationPackLimit(1024)))
            },
            headers,
        )
        .await;
        assert_ne!(
            sent.field("code"),
            "CONFIRMATION_MODE",
            "{path}: {}",
            sent.raw
        );
        assert_eq!(
            package.observed().calls + trust.observed().calls + agent.0.load(Ordering::SeqCst),
            1,
            "{path}: {}",
            sent.raw
        );
    }
}
