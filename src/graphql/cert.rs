use std::sync::Arc;

use async_graphql::{Context, Object, Result, SimpleObject};
use tokio::sync::Notify;
use tracing::info;

use super::{CertManager, Role, RoleGuard};
use crate::info_with_caller;

#[derive(Debug, SimpleObject)]
struct CertificatePayload {
    parsed_certificate: Vec<ParsedCertificate>,
}

#[derive(Debug, SimpleObject)]
pub struct ParsedCertificate {
    pub common_name: Option<String>,
    pub subject_alternative_name: Option<Vec<String>>,
}

#[derive(Default)]
pub(super) struct CertMutation;

#[Object]
impl CertMutation {
    /// Updates the server certificate.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_certificate(
        &self,
        ctx: &Context<'_>,
        cert: String,
        key: String,
    ) -> Result<CertificatePayload> {
        info_with_caller!(
            ctx,
            "Received a request to update certificate and private key"
        );

        let cert_manager = ctx.data::<Arc<dyn CertManager>>()?;
        let parsed_certs = cert_manager.update_certificate(cert, key)?;

        let tls_reload_handle = ctx.data::<Arc<Notify>>()?;
        tls_reload_handle.notify_waiters();

        Ok(CertificatePayload {
            parsed_certificate: parsed_certs,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use async_graphql::value;
    use tokio::time::timeout;

    use super::super::{Role, RoleGuard, TestSchema};

    const UPDATE: &str = r#"mutation {
        updateCertificate(cert: "certificate", key: "key") {
            parsedCertificate { commonName subjectAlternativeName }
        }
    }"#;

    #[tokio::test]
    async fn update_certificate_notifies_after_success() {
        let schema = TestSchema::new().await;
        let notified = schema.tls_reload_handle.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let response = schema
            .execute_with_guard(UPDATE, RoleGuard::Role(Role::SystemAdministrator))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data,
            value!({
                "updateCertificate": { "parsedCertificate": [{
                    "commonName": "example.test",
                    "subjectAlternativeName": ["www.example.test"]
                }] }
            })
        );
        timeout(Duration::from_secs(1), notified)
            .await
            .expect("TLS reload waiter should wake");
    }

    #[tokio::test]
    async fn update_certificate_error_does_not_notify() {
        let schema = TestSchema::new().await;
        schema.cert_manager.fail.store(true, Ordering::SeqCst);
        let notified = schema.tls_reload_handle.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let response = schema
            .execute_with_guard(UPDATE, RoleGuard::Role(Role::SystemAdministrator))
            .await;
        assert_eq!(response.errors.len(), 1);
        assert!(
            response.errors[0]
                .message
                .contains("certificate update failed")
        );
        assert!(timeout(Duration::from_millis(50), notified).await.is_err());
    }
}
