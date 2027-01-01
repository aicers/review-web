mod mtls_integration {
    mod confirmation;
    mod tls_reload;

    use std::{
        collections::BTreeSet,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        path::PathBuf,
        sync::{Arc, Mutex, Once, PoisonError, RwLock},
        time::Duration,
    };

    use anyhow::Context;
    use async_trait::async_trait;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use futures::StreamExt;
    use jiff::SignedDuration;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DnType, IsCa, Issuer, KeyPair,
        PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87, PKCS_RSA_SHA256,
        SanType, SignatureAlgorithm, SigningKey,
    };
    use reqwest::Certificate as ReqwestCertificate;
    use review_database::{BuildSelector, ListenerBinding, Store};
    // `review_database::Lifecycle` and `review_protocol::types::node::Lifecycle`
    // share a name, so nothing here glob-imports either module.
    use review_protocol::types::node::{
        BootstrapMaterial, DeliveryMode, FailurePolicy, PackageState,
    };
    use review_web::{
        ServerConfig,
        auth::{MtlsAuthError, MtlsAuthenticator, MtlsIdentity},
        backend::{
            AcceptedPackage, AgentManager, BindAddrInput, BuildId, CertManager, DeployError,
            DeployOutcome, EndpointDocumentOutcome, EndpointEnrollmentAttemptKey,
            EndpointEnrollmentResolution, EndpointManager, EndpointManagerError, HostOnboarder,
            HostOnboardingTicket, IngressStream, IngressStreamError, OperationId, PackageDeployer,
            PackageIngestError, PackageStoreReceiver, RunningRoxydBuild, ServableBuild,
            TrustActivation, TrustIngestError, TrustManager,
        },
        ingress::{
            DAI_CLASSIFICATION_PACK_UPLOAD_PATH, PACKAGE_UPLOAD_PATH, SIGNATURE_SOURCE_UPLOAD_PATH,
        },
        maintenance::{MAINTENANCE_ERROR_CODE, MaintenanceGate},
    };
    use serde::Serialize;
    use serde_json::json;
    use tokio::time::sleep;

    const SERVICE_DNS: &str = "edge.web-app.example.com";
    const ROLE: &str = "System Administrator";
    const CUSTOMER_ID: u32 = 1;
    const GRAPHQL_QUERY: &str = "{__typename}";
    const GRAPHQL_MUTATION: &str =
        r#"mutation { applyAgentConfig(nodeId: "0") { attempts { agentKey } } }"#;
    const LOCALHOST_IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const NON_ADMIN_ROLE: &str = "Security Administrator";
    const EXPECTED_SERVICE: &str = "web-app";
    // This suite's own cap for the package-upload route, small enough that a
    // test can post one byte past it without moving a megabyte to do it.
    const PACKAGE_UPLOAD_MAX_BYTES: u64 = 1024;
    const TRUST_GENERATION_MAX_BYTES: u64 = 1024;
    const DAI_CLASSIFICATION_PACK_MAX_BYTES: u64 = 4;
    const ERR_MISSING_SAN: &str = "Missing SAN";
    const ERR_NO_DNS_SAN: &str = "No DNS SAN";
    const ERR_MISSING_INSTANCE: &str = "Missing instance";
    const ERR_MISSING_SERVICE: &str = "Missing service";
    const ERR_MISSING_HOST: &str = "Missing host";
    const ERR_MISSING_DOMAIN: &str = "Missing domain";
    const ERR_SAN_SERVICE_MISMATCH: &str = "Client certificate SAN does not match service name";
    const ERR_JWT_ALG_EC_MISMATCH: &str = "JWT algorithm does not match EC key";
    const ERR_MISSING_CUSTOMER_IDS: &str = "Missing customer_ids claim for non-admin role";
    const WS_RECV_TIMEOUT: Duration = Duration::from_secs(5);
    static INSTALL_CRYPTO_PROVIDER: Once = Once::new();
    /// Ports already given to a test server in this process.
    static HANDED_OUT_PORTS: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
    struct StaticCertManager {
        cert_path: PathBuf,
        key_path: PathBuf,
    }

    impl CertManager for StaticCertManager {
        fn cert_path(&self) -> Result<PathBuf, anyhow::Error> {
            Ok(self.cert_path.clone())
        }

        fn key_path(&self) -> Result<PathBuf, anyhow::Error> {
            Ok(self.key_path.clone())
        }

        fn update_certificate(
            &self,
            _cert: String,
            _key: String,
        ) -> Result<Vec<review_web::graphql::ParsedCertificate>, anyhow::Error> {
            Ok(Vec::new())
        }
    }

    struct StubAgentManager;

    #[async_trait]
    impl AgentManager for StubAgentManager {
        async fn ingest_dai_classification_pack(
            &self,
            origin: review_web::backend::DaiPackOrigin,
            fetched_url: Option<String>,
            signature: String,
            mut body: IngressStream,
        ) -> Result<
            review_database::PackVersion,
            review_web::backend::DaiClassificationPackIngestError,
        > {
            use review_web::backend::{DaiClassificationPackIngestError as E, DaiPackOrigin};

            assert_eq!(origin, DaiPackOrigin::Upload);
            assert_eq!(fetched_url, None);
            assert_eq!(signature, "pack-signature");
            let mut bytes = Vec::new();
            while let Some(item) = body.next().await {
                bytes.extend_from_slice(&item.map_err(|error| match error {
                    IngressStreamError::TooLarge { .. } => E::TooLarge,
                    IngressStreamError::Transport(_) => E::Transport,
                })?);
            }
            assert_eq!(bytes, b"pack");
            Ok("20261218.1".parse().unwrap())
        }

        async fn request_customer_data_deletion(
            &self,
            _targets: &[review_web::customer_data_deletion::CustomerDataDeletionTarget],
        ) -> Result<(), anyhow::Error> {
            Ok(())
        }

        async fn send_agent_specific_internal_networks(
            &self,
            _networks: &[review_web::graphql::customer::NetworksTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            Ok(Vec::new())
        }

        async fn send_agent_specific_exclusion_list(
            &self,
            _networks: &[review_web::graphql::customer::NetworkListItemsTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            Ok(Vec::new())
        }

        async fn send_agent_specific_watchlist(
            &self,
            _networks: &[review_web::graphql::customer::NetworkListItemsTargetAgentLookupKeysPair],
        ) -> Result<Vec<String>, anyhow::Error> {
            Ok(Vec::new())
        }

        async fn online_apps_by_host_id(
            &self,
        ) -> Result<std::collections::HashMap<String, Vec<(String, String)>>, anyhow::Error>
        {
            Ok(std::collections::HashMap::new())
        }

        async fn time_series_generation_policies_changed(
            &self,
            _generators: &[review_database::ModelInstance],
        ) {
        }

        // The stub host advertises nothing, which is the answer of a host
        // that sent no capability set.
        async fn capabilities(
            &self,
            _hostname: &str,
        ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
            Ok(std::collections::BTreeSet::new())
        }

        async fn get_resource_usage(
            &self,
            _hostname: &str,
        ) -> Result<review_web::backend::ResourceUsage, anyhow::Error> {
            Err(anyhow::anyhow!("Not supported in mTLS integration test"))
        }

        async fn halt(&self, _hostname: &str) -> Result<(), anyhow::Error> {
            Ok(())
        }

        async fn ping(&self, _hostname: &str) -> Result<Duration, anyhow::Error> {
            Ok(Duration::from_secs(0))
        }

        async fn reboot(&self, _hostname: &str) -> Result<(), anyhow::Error> {
            Ok(())
        }

        async fn update_config(&self, _agent_lookup_key: &str) -> Result<(), anyhow::Error> {
            Ok(())
        }
    }

    struct StubPackageDeployer;

    #[async_trait]
    impl PackageDeployer for StubPackageDeployer {
        async fn apply_managed_config(
            &self,
            _host: &str,
            _target: &str,
            _instance: u32,
            _secrets: Vec<review_protocol::types::node::ManagedSecret>,
            _secrets_only: bool,
            _request_key: &str,
        ) -> Result<review_web::backend::ManagedConfigApplyOutcome, DeployError> {
            unimplemented!("managed config is not used by this stub")
        }

        async fn install(
            &self,
            _host: &str,
            _target: &str,
            _selector: BuildSelector,
            _on_failure: FailurePolicy,
            _bind_addrs: Option<Vec<BindAddrInput>>,
            _config_template: Option<String>,
            _request_key: &str,
            _run_as_root: bool,
            _secrets: Vec<review_protocol::types::node::ManagedSecret>,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            Err(DeployError::Other(anyhow::anyhow!(
                "Not supported in mTLS integration test"
            )))
        }

        async fn update(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
            _selector: BuildSelector,
            _on_failure: FailurePolicy,
            _secrets: Vec<review_protocol::types::node::ManagedSecret>,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            Err(DeployError::Other(anyhow::anyhow!(
                "Not supported in mTLS integration test"
            )))
        }

        async fn reapply(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
            _profile: String,
        ) -> Result<(DeployOutcome, OperationId), DeployError> {
            Err(DeployError::Other(anyhow::anyhow!(
                "Not supported in mTLS integration test"
            )))
        }

        async fn remove(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
        ) -> Result<OperationId, DeployError> {
            Err(DeployError::Other(anyhow::anyhow!(
                "Not supported in mTLS integration test"
            )))
        }

        async fn recommend_bind_addrs(
            &self,
            _host: &str,
            _target: &str,
        ) -> Result<Vec<ListenerBinding>, DeployError> {
            Ok(Vec::new())
        }

        async fn update_target(
            &self,
            _target: &str,
            _installed: Option<&BuildId>,
        ) -> Result<Option<BuildId>, anyhow::Error> {
            Ok(None)
        }

        async fn config_templates(
            &self,
            _target: &str,
        ) -> Result<review_web::backend::ConfigTemplateCatalog, anyhow::Error> {
            Ok(review_web::backend::ConfigTemplateCatalog {
                required: false,
                templates: vec![],
            })
        }

        async fn servable_builds(
            &self,
            _target: &str,
        ) -> Result<Vec<ServableBuild>, anyhow::Error> {
            Ok(Vec::new())
        }

        async fn is_build_withdrawn(
            &self,
            _target: &str,
            _build: &BuildId,
        ) -> Result<bool, anyhow::Error> {
            Ok(false)
        }

        async fn package_status(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
        ) -> Result<PackageState, anyhow::Error> {
            Err(anyhow::anyhow!("Not supported in mTLS integration test"))
        }

        async fn read_version(
            &self,
            _host: &str,
            _target: &str,
            _instance: Option<u32>,
        ) -> Result<Option<BuildId>, anyhow::Error> {
            Ok(None)
        }

        async fn register(
            &self,
            _service_name: &str,
            _host: &str,
            _instance: Option<u32>,
            _mode: DeliveryMode,
        ) -> Result<BootstrapMaterial, anyhow::Error> {
            Err(anyhow::anyhow!("Not supported in mTLS integration test"))
        }

        async fn deregister(
            &self,
            _service_name: &str,
            _host: &str,
            _instance: Option<u32>,
        ) -> Result<(), anyhow::Error> {
            Ok(())
        }
    }

    struct StubHostOnboarder;

    #[async_trait]
    impl HostOnboarder for StubHostOnboarder {
        async fn running_roxyd_builds(&self) -> Result<Vec<RunningRoxydBuild>, anyhow::Error> {
            Err(anyhow::anyhow!("Not supported in mTLS integration test"))
        }

        async fn onboard_host(
            &self,
            _host: &str,
            _build: &BuildId,
        ) -> Result<(HostOnboardingTicket, OperationId), anyhow::Error> {
            Err(anyhow::anyhow!("Not supported in mTLS integration test"))
        }
    }

    struct PendingOnboarder {
        calls: tokio::sync::watch::Sender<(usize, usize)>,
    }

    struct PendingCall<'a>(&'a tokio::sync::watch::Sender<(usize, usize)>);

    impl Drop for PendingCall<'_> {
        fn drop(&mut self) {
            self.0.send_modify(|(_, cancelled)| *cancelled += 1);
        }
    }

    impl PendingOnboarder {
        async fn wait<T>(&self) -> T {
            self.calls.send_modify(|(started, _)| *started += 1);
            let _call = PendingCall(&self.calls);
            std::future::pending().await
        }
    }

    #[async_trait]
    impl HostOnboarder for PendingOnboarder {
        async fn running_roxyd_builds(&self) -> Result<Vec<RunningRoxydBuild>, anyhow::Error> {
            self.wait().await
        }

        async fn onboard_host(
            &self,
            _host: &str,
            _build: &BuildId,
        ) -> Result<(HostOnboardingTicket, OperationId), anyhow::Error> {
            self.wait().await
        }
    }

    /// A receiver with no store behind it, which still drains the stream and
    /// honours the discard contract the trait's rustdoc states: an error item
    /// decides the variant returned, and an upload that arrives whole is refused
    /// because this suite has nowhere to put it.
    struct StubPackageStore;

    #[async_trait]
    impl PackageStoreReceiver for StubPackageStore {
        async fn accept_package(
            &self,
            _permitted_package_ids: &[&str],
            mut body: IngressStream,
        ) -> Result<AcceptedPackage, PackageIngestError> {
            while let Some(item) = body.next().await {
                match item {
                    Ok(_chunk) => {}
                    Err(IngressStreamError::TooLarge { .. }) => {
                        return Err(PackageIngestError::TooLarge);
                    }
                    Err(IngressStreamError::Transport(_)) => {
                        return Err(PackageIngestError::Transport);
                    }
                }
            }
            Err(PackageIngestError::Unavailable)
        }
    }

    /// An endpoint manager of a `REview` without Clumit Endpoint support.
    struct StubEndpointManager;

    #[async_trait]
    impl EndpointManager for StubEndpointManager {
        async fn register_customer(
            &self,
            _customer_id: u32,
            _customer_endpoint_id: uuid::Uuid,
            _key_name: &str,
            _install_id: &str,
            _keyset: &str,
        ) -> Result<(), EndpointManagerError> {
            Err(EndpointManagerError::NotSupported)
        }

        async fn register_install(
            &self,
            _install_id: &str,
            _recovery_key: &str,
            _version: u64,
        ) -> Result<(), EndpointManagerError> {
            Err(EndpointManagerError::NotSupported)
        }

        async fn set_active_list(&self, _update: Vec<u8>) -> Result<u64, EndpointManagerError> {
            Err(EndpointManagerError::NotSupported)
        }

        async fn put_documents(
            &self,
            _documents: Vec<String>,
        ) -> Result<Vec<EndpointDocumentOutcome>, EndpointManagerError> {
            Err(EndpointManagerError::NotSupported)
        }

        async fn resolve_enrollment(
            &self,
            _attempt: EndpointEnrollmentAttemptKey,
            _resolution: EndpointEnrollmentResolution,
        ) -> Result<(), EndpointManagerError> {
            Err(EndpointManagerError::NotSupported)
        }

        async fn submit_command(&self, _command: &str) -> Result<uuid::Uuid, EndpointManagerError> {
            Err(EndpointManagerError::NotSupported)
        }

        async fn subscribe_shell_session(
            &self,
            _session_id: uuid::Uuid,
        ) -> Result<
            review_web::backend::EndpointShellEvents,
            review_web::backend::EndpointManagerError,
        > {
            Err(review_web::backend::EndpointManagerError::NotSupported)
        }

        async fn send_shell_frames(
            &self,
            _session_id: uuid::Uuid,
            _frames: Vec<Vec<u8>>,
        ) -> Result<(), review_web::backend::EndpointManagerError> {
            Err(review_web::backend::EndpointManagerError::NotSupported)
        }

        async fn build_endpoint_rule_pack(
            &self,
            _customer_id: u32,
            _selection: review_web::backend::EndpointRuleSelection,
        ) -> Result<review_web::backend::EndpointRulePack, EndpointManagerError> {
            Err(EndpointManagerError::NotSupported)
        }

        async fn customer_endpoint_data_deleted(
            &self,
            _customer_id: u32,
        ) -> Result<(), EndpointManagerError> {
            Err(EndpointManagerError::NotSupported)
        }
    }

    struct StubTrustManager;

    #[async_trait]
    impl TrustManager for StubTrustManager {
        async fn accept_generation(
            &self,
            mut body: IngressStream,
        ) -> Result<TrustActivation, TrustIngestError> {
            while let Some(item) = body.next().await {
                match item {
                    Ok(_chunk) => {}
                    Err(IngressStreamError::TooLarge { .. }) => {
                        return Err(TrustIngestError::TooLarge);
                    }
                    Err(IngressStreamError::Transport(_)) => {
                        return Err(TrustIngestError::Transport);
                    }
                }
            }
            Err(TrustIngestError::Unavailable)
        }
    }

    struct StubAuthenticator;

    impl MtlsAuthenticator for StubAuthenticator {
        fn authenticate(
            &self,
            cert: &rustls::pki_types::CertificateDer<'static>,
        ) -> Result<MtlsIdentity, MtlsAuthError> {
            use x509_parser::extensions::GeneralName;
            use x509_parser::prelude::parse_x509_certificate;

            let (_, x509) = parse_x509_certificate(cert.as_ref())
                .map_err(|e| MtlsAuthError::InvalidToken(format!("Invalid certificate: {e:?}")))?;
            let san = x509
                .subject_alternative_name()
                .map_err(|e| MtlsAuthError::InvalidToken(format!("Invalid SAN: {e:?}")))?
                .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_MISSING_SAN.to_string()))?;
            let dns_name = san
                .value
                .general_names
                .iter()
                .find_map(|name| {
                    if let GeneralName::DNSName(dns) = name {
                        Some(*dns)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_NO_DNS_SAN.to_string()))?;
            let mut parts = dns_name.splitn(4, '.');
            let instance = parts
                .next()
                .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_MISSING_INSTANCE.to_string()))?;
            let service = parts
                .next()
                .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_MISSING_SERVICE.to_string()))?;
            let host = parts
                .next()
                .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_MISSING_HOST.to_string()))?;
            let domain = parts
                .next()
                .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_MISSING_DOMAIN.to_string()))?;
            if service != EXPECTED_SERVICE {
                return Err(MtlsAuthError::InvalidToken(
                    ERR_SAN_SERVICE_MISMATCH.to_string(),
                ));
            }
            Ok(MtlsIdentity {
                instance: instance.to_string(),
                service: service.to_string(),
                host: host.to_string(),
                domain: domain.to_string(),
            })
        }
    }

    #[derive(Serialize)]
    struct ContextClaims<'a> {
        role: &'a str,
        customer_ids: Option<Vec<u32>>,
        exp: i64,
    }

    fn build_ca() -> anyhow::Result<(Certificate, Issuer<'static, KeyPair>)> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "review-web-test-ca");
        let key_pair =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("generate CA key pair")?;
        let cert = params
            .self_signed(&key_pair)
            .context("create CA certificate")?;
        let issuer = Issuer::new(params, key_pair);
        Ok((cert, issuer))
    }

    fn build_server_cert(
        issuer: &Issuer<'_, KeyPair>,
        ip: IpAddr,
    ) -> anyhow::Result<(Certificate, KeyPair)> {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .context("create server certificate params")?;
        params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into()?));
        params.subject_alt_names.push(SanType::IpAddress(ip));
        params
            .distinguished_name
            .push(DnType::CommonName, "review-web-test-server");
        let key_pair =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("generate server key pair")?;
        let cert = params
            .signed_by(&key_pair, issuer)
            .context("sign server certificate")?;
        Ok((cert, key_pair))
    }

    fn build_client_cert(
        issuer: &Issuer<'_, KeyPair>,
        dns_san: &str,
    ) -> anyhow::Result<(Certificate, KeyPair)> {
        build_client_cert_for(issuer, dns_san, &PKCS_ECDSA_P256_SHA256)
    }

    fn build_client_cert_for(
        issuer: &Issuer<'_, KeyPair>,
        dns_san: &str,
        alg: &'static SignatureAlgorithm,
    ) -> anyhow::Result<(Certificate, KeyPair)> {
        let mut params = CertificateParams::new(vec![dns_san.to_string()])
            .context("create client certificate params")?;
        params
            .distinguished_name
            .push(DnType::CommonName, "review-web-test-client");
        let key_pair = KeyPair::generate_for(alg).context("generate client key pair")?;
        let cert = params
            .signed_by(&key_pair, issuer)
            .context("sign client certificate")?;
        Ok((cert, key_pair))
    }

    fn sign_context_jwt_with_key(
        key: &EncodingKey,
        alg: Algorithm,
        customer_ids: Option<Vec<u32>>,
        role: &str,
    ) -> anyhow::Result<String> {
        let exp = (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second();
        let claims = ContextClaims {
            role,
            customer_ids,
            exp,
        };
        let header = Header::new(alg);
        Ok(encode(&header, &claims, key)?)
    }

    fn sign_context_jwt(key_der: &[u8]) -> anyhow::Result<String> {
        sign_context_jwt_with_key(
            &EncodingKey::from_ec_der(key_der),
            Algorithm::ES256,
            Some(vec![CUSTOMER_ID]),
            ROLE,
        )
    }

    struct TestServer {
        url: String,
        store: Arc<RwLock<Store>>,
        upload_url: String,
        shutdown: Arc<tokio::sync::Notify>,
        tls_reload: Arc<tokio::sync::Notify>,
        ca_cert: Certificate,
        issuer: Issuer<'static, KeyPair>,
        maintenance_gate: MaintenanceGate,
        detection_arrivals: tokio::sync::watch::Sender<review_web::DetectionArrivalTable>,
        document_root: tempfile::TempDir,
        cert_dir: tempfile::TempDir,
        _store_dir: tempfile::TempDir,
        _backup_dir: tempfile::TempDir,
    }

    /// Returns a free port on `ip` that no other test server in this process
    /// has been given.
    ///
    /// The server binds the port itself, after the probe listener here is
    /// closed. Tests run in parallel, so without the record a second test's
    /// probe could be given the same port in that window, and one of the two
    /// servers would fail to bind it.
    fn unused_port(ip: IpAddr) -> anyhow::Result<u16> {
        const MAX_ATTEMPTS: usize = 64;

        let mut handed_out = HANDED_OUT_PORTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Probes that returned a port already given out stay open until a
        // fresh one is found, so the OS does not return them again.
        let mut held = Vec::new();
        for _ in 0..MAX_ATTEMPTS {
            let listener =
                std::net::TcpListener::bind(SocketAddr::new(ip, 0)).context("bind port")?;
            let port = listener.local_addr().context("read port")?.port();
            if handed_out.insert(port) {
                return Ok(port);
            }
            held.push(listener);
        }
        anyhow::bail!("no unused port after {MAX_ATTEMPTS} attempts")
    }

    fn start_test_server() -> anyhow::Result<TestServer> {
        start_test_server_with_onboarder(StubHostOnboarder)
    }

    fn start_test_server_with_onboarder(
        onboarder: impl HostOnboarder + 'static,
    ) -> anyhow::Result<TestServer> {
        start_configured_test_server(onboarder, |_| Ok(()))
    }

    /// Starts a test server whose configuration `configure` may change first.
    fn start_configured_test_server(
        onboarder: impl HostOnboarder + 'static,
        configure: impl FnOnce(&mut ServerConfig) -> anyhow::Result<()>,
    ) -> anyhow::Result<TestServer> {
        INSTALL_CRYPTO_PROVIDER.call_once(|| {
            rustls::crypto::aws_lc_rs::default_provider()
                .install_default()
                .expect("no TLS configuration exists before test initialization");
        });

        let addr_ip = LOCALHOST_IP;
        let port = unused_port(addr_ip)?;

        let temp_root = tempfile::tempdir().context("create temp dir")?;
        let cert_dir = tempfile::tempdir().context("create cert temp dir")?;

        let (ca_cert, issuer) = build_ca()?;
        let (server_cert, server_key) = build_server_cert(&issuer, addr_ip)?;

        let ca_path = cert_dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).context("write CA cert")?;

        let server_cert_path = cert_dir.path().join("server.pem");
        let server_key_path = cert_dir.path().join("server.key");
        std::fs::write(&server_cert_path, server_cert.pem()).context("write server cert")?;
        std::fs::write(&server_key_path, server_key.serialize_pem()).context("write server key")?;

        let store_dir = tempfile::tempdir().context("create store dir")?;
        let backup_dir = tempfile::tempdir().context("create backup dir")?;
        let store =
            Store::new(store_dir.path(), backup_dir.path(), None).context("create store")?;
        let store = Arc::new(RwLock::new(store));
        let maintenance_gate = MaintenanceGate::new();
        let tls_reload = Arc::new(tokio::sync::Notify::new());

        let mut config = ServerConfig {
            confirmation_mode: false,
            confirmation_released: review_web::confirmation::ConfirmationReleaseSignal::new(),
            dai_classification_pack_max_bytes: DAI_CLASSIFICATION_PACK_MAX_BYTES,
            signature_source_max_bytes: review_web::DEFAULT_SIGNATURE_SOURCE_MAX_BYTES,
            indicator_list_max_bytes: review_web::DEFAULT_INDICATOR_LIST_MAX_BYTES,
            addr: SocketAddr::new(addr_ip, port),
            cert_manager: Arc::new(StaticCertManager {
                cert_path: server_cert_path,
                key_path: server_key_path,
            }),
            manager_node_hostname: None,
            tls_reload_handle: Arc::clone(&tls_reload),
            ca_certs: vec![ca_path],
            crypto_provider: hybrid_only(),
            authenticator: Arc::new(StubAuthenticator),
            package_store: Arc::new(StubPackageStore),
            package_upload_max_bytes: PACKAGE_UPLOAD_MAX_BYTES,
            trust_manager: Arc::new(StubTrustManager),
            trust_generation_max_bytes: TRUST_GENERATION_MAX_BYTES,
            endpoint_manager: Arc::new(StubEndpointManager),
            maintenance_gate: maintenance_gate.clone(),
            active_query_send_gate: review_web::active_query::ActiveQuerySendGate::default(),
            product_version: "0.0.0-test".to_string(),
        };
        configure(&mut config)?;

        let (detection_arrivals, receiver) =
            tokio::sync::watch::channel(review_web::DetectionArrivalTable::default());
        let shutdown = review_web::serve(
            config,
            store.clone(),
            None,
            StubAgentManager,
            Arc::new(StubPackageDeployer),
            onboarder,
            Arc::new(
                review_web::customer_data_deletion::CustomerDataDeletionTaskManager::default(),
            ),
            receiver,
        );

        Ok(TestServer {
            store,
            url: format!("https://{addr_ip}:{port}/graphql"),
            upload_url: format!("https://{addr_ip}:{port}{PACKAGE_UPLOAD_PATH}"),
            shutdown,
            tls_reload,
            ca_cert,
            issuer,
            maintenance_gate,
            detection_arrivals,
            document_root: temp_root,
            cert_dir,
            _store_dir: store_dir,
            _backup_dir: backup_dir,
        })
    }

    /// A provider whose only key-exchange group is X25519MLKEM768 and whose
    /// only cipher suites are TLS 1.3's.
    fn hybrid_only() -> Arc<rustls::crypto::CryptoProvider> {
        let base = rustls::crypto::aws_lc_rs::default_provider();
        Arc::new(rustls::crypto::CryptoProvider {
            cipher_suites: base
                .cipher_suites
                .iter()
                .copied()
                .filter(|suite| suite.tls13().is_some())
                .collect(),
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
            ..base
        })
    }

    /// Builds a client like `build_client_with_identity`'s whose only
    /// key-exchange group is X25519.
    fn build_x25519_only_client(
        issuer: &Issuer<'_, KeyPair>,
        ca_cert: &Certificate,
        dns_san: &str,
    ) -> anyhow::Result<reqwest::Client> {
        let provider = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let (client_cert, client_key) = build_client_cert(issuer, dns_san)?;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ca_cert.der().clone())
            .context("add CA certificate")?;
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .context("build server certificate verifier")?;
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("select protocol versions")?
            .with_webpki_verifier(verifier)
            .with_client_auth_cert(
                vec![client_cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(client_key.serialize_der()).into(),
            )
            .context("set client certificate")?;
        reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .build()
            .context("build HTTP client")
    }

    fn build_client_with_identity(
        issuer: &Issuer<'_, KeyPair>,
        ca_cert: &Certificate,
        dns_san: &str,
    ) -> anyhow::Result<(reqwest::Client, KeyPair)> {
        let (client_cert, client_key) = build_client_cert(issuer, dns_san)?;
        let client = build_http_client(ca_cert, &client_cert, &client_key)?;
        Ok((client, client_key))
    }

    fn build_http_client(
        ca_cert: &Certificate,
        client_cert: &Certificate,
        client_key: &KeyPair,
    ) -> anyhow::Result<reqwest::Client> {
        let client_identity_pem = format!("{}\n{}", client_cert.pem(), client_key.serialize_pem());
        let identity = reqwest::Identity::from_pem(client_identity_pem.as_bytes())
            .context("build client identity")?;
        let ca_cert_reqwest = ReqwestCertificate::from_pem(ca_cert.pem().as_bytes())
            .context("build CA certificate")?;
        reqwest::Client::builder()
            .identity(identity)
            .add_root_certificate(ca_cert_reqwest)
            .use_rustls_tls()
            .build()
            .context("build HTTP client")
    }

    fn build_client_without_identity(ca_cert: &Certificate) -> anyhow::Result<reqwest::Client> {
        let ca_cert_reqwest = ReqwestCertificate::from_pem(ca_cert.pem().as_bytes())
            .context("build CA certificate")?;
        let client = reqwest::Client::builder()
            .add_root_certificate(ca_cert_reqwest)
            .use_rustls_tls()
            .build()
            .context("build HTTP client")?;
        Ok(client)
    }

    async fn send_graphql_request(
        client: &reqwest::Client,
        url: &str,
        token: Option<&str>,
    ) -> anyhow::Result<reqwest::Response> {
        send_graphql_document(client, url, token, GRAPHQL_QUERY).await
    }

    async fn send_graphql_document(
        client: &reqwest::Client,
        url: &str,
        token: Option<&str>,
        document: &str,
    ) -> anyhow::Result<reqwest::Response> {
        let request_body = serde_json::to_vec(&json!({ "query": document }))
            .context("serialize GraphQL request")?;
        let mut last_err = None;
        for _ in 0..20 {
            let mut request = client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(request_body.clone());
            if let Some(token) = token {
                request = request.bearer_auth(token);
            }
            let response = request.send().await;
            match response {
                Ok(res) => return Ok(res),
                Err(err) => {
                    last_err = Some(err);
                    sleep(Duration::from_millis(150)).await;
                }
            }
        }
        Err(anyhow::anyhow!("failed to reach mTLS server: {last_err:?}"))
    }

    async fn send_package_upload(
        client: &reqwest::Client,
        url: &str,
        token: Option<&str>,
        body: Vec<u8>,
    ) -> anyhow::Result<reqwest::Response> {
        let mut last_err = None;
        for _ in 0..20 {
            let mut request = client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(body.clone());
            if let Some(token) = token {
                request = request.bearer_auth(token);
            }
            match request.send().await {
                Ok(res) => return Ok(res),
                Err(err) => {
                    last_err = Some(err);
                    sleep(Duration::from_millis(150)).await;
                }
            }
        }
        Err(anyhow::anyhow!("failed to reach mTLS server: {last_err:?}"))
    }

    async fn upload_error(response: reqwest::Response) -> anyhow::Result<String> {
        let body: serde_json::Value =
            serde_json::from_str(&response.text().await.context("read response body")?)
                .context("parse response JSON")?;
        Ok(body
            .get("error")
            .and_then(|value| value.as_str())
            .context("read error")?
            .to_string())
    }

    #[tokio::test]
    async fn mtls_x25519_only_client_is_refused() -> anyhow::Result<()> {
        let server = start_test_server()?;
        // A request on the default provider first, so the refusal below is
        // the server's and not a server that has not started yet.
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;
        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let refused = build_x25519_only_client(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let request_body = serde_json::to_vec(&json!({ "query": GRAPHQL_QUERY }))
            .context("serialize GraphQL request")?;
        let result = refused
            .post(&server.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .bearer_auth(&token)
            .body(request_body)
            .send()
            .await;
        let err = result.expect_err("an X25519-only client gets no response");
        assert!(err.is_connect(), "{err:?}");

        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_graphql_request_succeeds() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;

        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        let text = response.text().await.context("read response body")?;
        let body: serde_json::Value = serde_json::from_str(&text).context("parse response JSON")?;
        let typename = body
            .get("data")
            .and_then(|data| data.get("__typename"))
            .and_then(|value| value.as_str())
            .context("read __typename")?;
        assert_eq!(typename, "Query");
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_static_files_are_unavailable() -> anyhow::Result<()> {
        let server = start_test_server()?;
        std::fs::write(
            server.document_root.path().join("index.html"),
            "<html>Static files must not be served by mTLS builds</html>",
        )
        .context("write index.html in the test document root")?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;

        // Wait for a successful authenticated request before testing the fallback.
        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let url = reqwest::Url::parse(&server.url)
            .context("parse test server URL")?
            .join("/index.html")
            .context("build index.html URL")?;
        let response = client
            .get(url)
            .send()
            .await
            .context("GET index.html with a valid client certificate")?;
        assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);

        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_graphql_playground_is_unavailable() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;
        let url = format!("{}/playground", server.url);

        // The helper retries until the server is ready, before the GET below.
        let response = send_graphql_request(&client, &url, Some(&token)).await?;
        // Both statuses reject the document, regardless of the static fallback.
        assert!(matches!(
            response.status(),
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED
        ));
        let text = response.text().await.context("read playground POST body")?;
        if let Ok(body) = serde_json::from_str::<serde_json::Value>(&text) {
            assert!(
                body.get("data").is_none() && body.get("errors").is_none(),
                "unexpected GraphQL response: {body}"
            );
        }

        let response = client
            .get(&url)
            .send()
            .await
            .context("GET playground with a valid client certificate")?;
        assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);

        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    async fn response_json(response: reqwest::Response) -> anyhow::Result<serde_json::Value> {
        serde_json::from_str(&response.text().await.context("read response body")?)
            .context("parse response JSON")
    }

    /// The endpoint manager `ServerConfig` carries is the one the endpoint
    /// mutations reach.
    #[tokio::test]
    async fn mtls_endpoint_mutation_reaches_the_configured_endpoint_manager() -> anyhow::Result<()>
    {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;

        let response = send_graphql_document(
            &client,
            &server.url,
            Some(&token),
            r#"mutation { submitEndpointCommand(command: "a.b.c") }"#,
        )
        .await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body = response_json(response).await?;
        assert_eq!(body["data"], serde_json::Value::Null, "{body}");
        assert_eq!(
            body["errors"][0]["extensions"]["code"], "ENDPOINT_NOT_SUPPORTED",
            "{body}"
        );

        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_mutation_during_maintenance_answers_503() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;

        server.maintenance_gate.close().await;
        let response =
            send_graphql_document(&client, &server.url, Some(&token), GRAPHQL_MUTATION).await?;
        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let body = response_json(response).await?;
        assert_eq!(body["data"], serde_json::Value::Null);
        assert_eq!(
            body["errors"][0]["extensions"]["code"],
            MAINTENANCE_ERROR_CODE
        );

        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body = response_json(response).await?;
        assert_eq!(body["data"]["__typename"], "Query");

        server.maintenance_gate.open().await;
        let response =
            send_graphql_document(&client, &server.url, Some(&token), GRAPHQL_MUTATION).await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body = response_json(response).await?;
        let errors = body["errors"].as_array().context("read errors")?;
        assert!(
            !errors.is_empty(),
            "the node lookup fails on an empty store"
        );
        assert!(
            errors
                .iter()
                .all(|error| error["extensions"]["code"] != MAINTENANCE_ERROR_CODE),
            "unexpected refusal: {body}"
        );

        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_rejects_invalid_san() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) = build_client_with_identity(
            &server.issuer,
            &server.ca_cert,
            "edge.other-service.example.com",
        )?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;

        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body: serde_json::Value =
            serde_json::from_str(&response.text().await.context("read response body")?)
                .context("parse response JSON")?;
        let error = body
            .get("error")
            .and_then(|value| value.as_str())
            .context("read error")?;
        assert!(error.contains(ERR_SAN_SERVICE_MISMATCH));
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_rejects_jwt_alg_mismatch() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, _client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let rsa_key = KeyPair::generate_for(&PKCS_RSA_SHA256)
            .context("generate RSA key for JWT algorithm mismatch")?;
        let token = sign_context_jwt_with_key(
            &EncodingKey::from_rsa_pem(rsa_key.serialize_pem().as_bytes())
                .context("parse generated RSA private key")?,
            Algorithm::RS256,
            Some(vec![CUSTOMER_ID]),
            ROLE,
        )?;

        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body: serde_json::Value =
            serde_json::from_str(&response.text().await.context("read response body")?)
                .context("parse response JSON")?;
        let error = body
            .get("error")
            .and_then(|value| value.as_str())
            .context("read error")?;
        assert!(error.contains(ERR_JWT_ALG_EC_MISMATCH));
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_rejects_missing_customer_ids_for_non_admin() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt_with_key(
            &EncodingKey::from_ec_der(client_key.serialize_der().as_slice()),
            Algorithm::ES256,
            None,
            NON_ADMIN_ROLE,
        )?;

        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body: serde_json::Value =
            serde_json::from_str(&response.text().await.context("read response body")?)
                .context("parse response JSON")?;
        let error = body
            .get("error")
            .and_then(|value| value.as_str())
            .context("read error")?;
        assert!(error.contains(ERR_MISSING_CUSTOMER_IDS));
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_rejects_missing_client_cert() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;
        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_str(&response.text().await.context("read response body")?)
                .context("parse response JSON")?;
        let typename = body
            .get("data")
            .and_then(|data| data.get("__typename"))
            .and_then(|value| value.as_str())
            .context("read __typename")?;
        assert_eq!(typename, "Query");

        let client = build_client_without_identity(&server.ca_cert)?;
        // TLS 1.3 can report the server's rejection on the first read or write
        // after the client considers the handshake complete.
        let error = client
            .post(&server.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&json!({ "query": GRAPHQL_QUERY }))?)
            .send()
            .await
            .expect_err("a client without a certificate must receive no HTTP response");
        let error = anyhow::Error::new(error);
        assert!(
            error.chain().any(|cause| {
                let tls_error = cause.downcast_ref::<rustls::Error>().or_else(|| {
                    cause
                        .downcast_ref::<std::io::Error>()?
                        .get_ref()?
                        .downcast_ref::<rustls::Error>()
                });
                matches!(
                    tls_error,
                    Some(rustls::Error::AlertReceived(
                        rustls::AlertDescription::CertificateRequired
                    ))
                )
            }),
            "expected the certificate_required TLS alert, got: {error:?}"
        );
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_rejects_missing_authorization() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, _client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;

        let response = send_graphql_request(&client, &server.url, None).await?;
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_non_admin_with_customer_ids_succeeds() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt_with_key(
            &EncodingKey::from_ec_der(client_key.serialize_der().as_slice()),
            Algorithm::ES256,
            Some(vec![CUSTOMER_ID]),
            NON_ADMIN_ROLE,
        )?;

        let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
        let body: serde_json::Value =
            serde_json::from_str(&response.text().await.context("read response body")?)
                .context("parse response JSON")?;
        let typename = body
            .get("data")
            .and_then(|data| data.get("__typename"))
            .and_then(|value| value.as_str())
            .context("read __typename")?;
        assert_eq!(typename, "Query");
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[test]
    fn stub_authenticator_parses_identity_fields() {
        let (cert, _key) = build_client_cert_self_signed(SERVICE_DNS);
        let identity = StubAuthenticator
            .authenticate(&cert)
            .expect("valid SAN should authenticate");
        assert_eq!(identity.instance, "edge");
        assert_eq!(identity.service, EXPECTED_SERVICE);
        assert_eq!(identity.host, "example");
        assert_eq!(identity.domain, "com");
    }

    #[test]
    fn stub_authenticator_rejects_wrong_service() {
        let (cert, _key) = build_client_cert_self_signed("edge.other-service.example.com");
        let err = StubAuthenticator
            .authenticate(&cert)
            .expect_err("wrong service should be rejected");
        match err {
            MtlsAuthError::InvalidToken(msg) => assert_eq!(msg, ERR_SAN_SERVICE_MISMATCH),
            MtlsAuthError::JsonWebToken(_) => {
                panic!("service mismatch should be InvalidToken, not JsonWebToken")
            }
        }
    }

    fn build_client_cert_self_signed(
        dns_san: &str,
    ) -> (rustls::pki_types::CertificateDer<'static>, KeyPair) {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .expect("PKCS_ECDSA_P256_SHA256 is supported");
        let params = CertificateParams::new(vec![dns_san.to_string()])
            .expect("test DNS SAN is a valid name");
        let cert = params
            .self_signed(&key_pair)
            .expect("key pair and params are valid for rcgen");
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        (cert_der, key_pair)
    }

    type TestWebSocket =
        tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

    async fn connect_ws_with_protocol(
        server: &TestServer,
        client_dns: &str,
        protocol: Option<&str>,
    ) -> anyhow::Result<(TestWebSocket, KeyPair)> {
        let (client_cert, client_key) = build_client_cert(&server.issuer, client_dns)?;
        let ws_stream =
            connect_ws_with_identity(server, &client_cert, &client_key, protocol).await?;
        Ok((ws_stream, client_key))
    }

    async fn connect_tls_with_identity(
        server: &TestServer,
        client_cert: &Certificate,
        client_key: &KeyPair,
        alpn: Vec<Vec<u8>>,
    ) -> anyhow::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use tokio_rustls::TlsConnector;

        let client_cert_der = CertificateDer::from(client_cert.der().to_vec());
        let client_key_der =
            PrivateKeyDer::try_from(client_key.serialize_der()).map_err(|e| anyhow::anyhow!(e))?;

        let mut root_store = rustls::RootCertStore::empty();
        let ca_der = CertificateDer::from(server.ca_cert.der().to_vec());
        root_store.add(ca_der).context("add CA to root store")?;

        // Same provider and protocol versions that the deprecated
        // `ClientConfig::builder()` used: the process default installed by
        // `start_test_server_with_onboarder`.
        let provider = rustls::crypto::CryptoProvider::get_default()
            .context("default crypto provider is installed")?;
        let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .context("select protocol versions")?
            .with_root_certificates(root_store)
            .with_client_auth_cert(vec![client_cert_der], client_key_der)
            .context("build client TLS config")?;
        tls_config.alpn_protocols = alpn;
        let connector = TlsConnector::from(Arc::new(tls_config));

        let host_port = server
            .url
            .strip_prefix("https://")
            .and_then(|s| s.split('/').next())
            .context("extract host:port from URL")?;
        let addr: SocketAddr = host_port.parse().context("parse server addr")?;
        let mut tcp = None;
        for _ in 0..20 {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(_) => sleep(Duration::from_millis(150)).await,
            }
        }
        let tcp = tcp.context("TCP connect after retries")?;
        let domain = ServerName::IpAddress(LOCALHOST_IP.into());
        connector
            .connect(domain, tcp)
            .await
            .context("TLS handshake")
    }

    async fn connect_ws_with_identity(
        server: &TestServer,
        client_cert: &Certificate,
        client_key: &KeyPair,
        protocol: Option<&str>,
    ) -> anyhow::Result<TestWebSocket> {
        let tls_stream = connect_tls_with_identity(server, client_cert, client_key, vec![]).await?;
        let addr = server
            .url
            .strip_prefix("https://")
            .and_then(|s| s.split('/').next())
            .context("extract host:port from URL")?;
        let ws_url = server.url.replace("https://", "wss://");
        let request = http::Request::builder()
            .uri(&ws_url)
            .header("Host", addr.to_string())
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header(
                "Sec-WebSocket-Key",
                tokio_tungstenite::tungstenite::handshake::client::generate_key(),
            )
            .header("Sec-WebSocket-Version", "13");
        let request = if let Some(protocol) = protocol {
            request.header("Sec-WebSocket-Protocol", protocol)
        } else {
            request
        };
        let request = request.body(()).context("build WS request")?;

        let (ws_stream, response) = tokio_tungstenite::client_async(request, tls_stream)
            .await
            .context("WebSocket handshake")?;

        assert_eq!(
            response.headers()["Sec-WebSocket-Protocol"],
            "graphql-transport-ws"
        );
        Ok(ws_stream)
    }

    async fn connect_ws(
        server: &TestServer,
        client_dns: &str,
    ) -> anyhow::Result<(TestWebSocket, KeyPair)> {
        connect_ws_with_protocol(server, client_dns, Some("graphql-transport-ws")).await
    }

    #[tokio::test]
    async fn mtls_ml_dsa_context_jwt_across_ingress_paths() -> anyhow::Result<()> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let server = start_test_server()?;
        let upload_limit = usize::try_from(PACKAGE_UPLOAD_MAX_BYTES)?;
        for (jose_alg, key_alg) in [
            ("ML-DSA-44", &PKCS_ML_DSA_44),
            ("ML-DSA-65", &PKCS_ML_DSA_65),
            ("ML-DSA-87", &PKCS_ML_DSA_87),
        ] {
            let (cert, key) = build_client_cert_for(&server.issuer, SERVICE_DNS, key_alg)?;
            let header = serde_json::to_vec(&json!({"alg": jose_alg, "typ": "JWT"}))?;
            let claims = serde_json::to_vec(&ContextClaims {
                role: ROLE,
                customer_ids: Some(vec![CUSTOMER_ID]),
                exp: (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second(),
            })?;
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header),
                URL_SAFE_NO_PAD.encode(claims),
            );
            let signature = key
                .sign(input.as_bytes())
                .context("sign ML-DSA context JWT")?;
            let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));

            let client = build_http_client(&server.ca_cert, &cert, &key)?;
            let response = send_graphql_request(&client, &server.url, Some(&token))
                .await
                .with_context(|| format!("{jose_alg} GraphQL HTTP request"))?;
            assert_eq!(response.status(), reqwest::StatusCode::OK, "{jose_alg}");
            let body: serde_json::Value = serde_json::from_slice(&response.bytes().await?)?;
            assert_eq!(body["data"]["__typename"], "Query", "{jose_alg}");

            let mut ws =
                connect_ws_with_identity(&server, &cert, &key, Some("graphql-transport-ws"))
                    .await
                    .with_context(|| format!("{jose_alg} GraphQL WebSocket connection"))?;
            let init = json!({
                "type": "connection_init",
                "payload": {"Authorization": format!("Bearer {token}")}
            });
            ws.send(Message::Text(init.to_string().into())).await?;
            let ack: serde_json::Value =
                serde_json::from_str(recv_ws_message(&mut ws).await?.to_text()?)?;
            assert_eq!(ack["type"], "connection_ack", "{jose_alg}");
            ws.close(None).await?;

            let response = send_package_upload(
                &client,
                &server.upload_url,
                Some(&token),
                vec![b'p'; upload_limit],
            )
            .await
            .with_context(|| format!("{jose_alg} installer upload"))?;
            assert_eq!(
                response.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "{jose_alg}"
            );
            assert_ne!(upload_error(response).await?, "");
        }

        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_ws_accepts_only_graphql_transport_ws() -> anyhow::Result<()> {
        use tokio_tungstenite::tungstenite::Error;

        let server = start_test_server()?;
        for protocol in [
            Some("graphql-transport-ws"),
            Some("graphql-ws, graphql-transport-ws"),
        ] {
            let (mut ws, _) = connect_ws_with_protocol(&server, SERVICE_DNS, protocol).await?;
            ws.close(None).await?;
        }
        for protocol in [Some("graphql-ws"), None] {
            let error = connect_ws_with_protocol(&server, SERVICE_DNS, protocol)
                .await
                .err()
                .context("legacy or missing protocol must fail the handshake")?;
            let Some(Error::Http(response)) = error.downcast_ref::<Error>() else {
                anyhow::bail!("expected an HTTP rejection, got {error:?}");
            };
            assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
        }
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_ws_arrivals_use_the_watch_table_and_jwt_customer_scope() -> anyhow::Result<()> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        const SUBSCRIPTION: &str = "subscription { detectionEventArrivals { epoch snapshot customers { customerId version } } }";

        let server = start_test_server()?;
        for customer_ids in [Some(vec![CUSTOMER_ID]), None] {
            server
                .detection_arrivals
                .send_replace(review_web::DetectionArrivalTable {
                    epoch: 42,
                    versions: [(1, 10), (2, 20)].into(),
                });
            let (mut ws, key) = connect_ws(&server, SERVICE_DNS).await?;
            let token = sign_context_jwt_with_key(
                &EncodingKey::from_ec_der(&key.serialize_der()),
                Algorithm::ES256,
                customer_ids.clone(),
                ROLE,
            )?;
            ws.send(Message::Text(
                json!({"type": "connection_init", "payload": {
                    "Authorization": format!("Bearer {token}")
                }})
                .to_string()
                .into(),
            ))
            .await?;
            let ack = recv_ws_message(&mut ws).await?;
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(ack.to_text()?)?["type"],
                "connection_ack"
            );
            ws.send(Message::Text(
                json!({"type": "subscribe", "id": "arrivals",
                    "payload": {"query": SUBSCRIPTION}
                })
                .to_string()
                .into(),
            ))
            .await?;

            for snapshot in [true, false] {
                if !snapshot {
                    for version in [11, 12] {
                        server.detection_arrivals.send_modify(|table| {
                            table.versions.insert(1, version);
                        });
                    }
                }
                let next = recv_ws_message(&mut ws).await?;
                let next: serde_json::Value = serde_json::from_str(next.to_text()?)?;
                assert_eq!(next["type"], "next", "{next}");
                assert_eq!(next["id"], "arrivals");
                let arrivals = &next["payload"]["data"]["detectionEventArrivals"];
                assert_eq!(arrivals["epoch"], "42");
                assert_eq!(arrivals["snapshot"], snapshot);
                let customers = arrivals["customers"].as_array().context("customers list")?;
                let mut expected = vec![json!({
                    "customerId": "1", "version": if snapshot { "10" } else { "12" }
                })];
                if snapshot && customer_ids.is_none() {
                    expected.push(json!({"customerId": "2", "version": "20"}));
                }
                assert_eq!(customers.len(), expected.len());
                for customer in expected {
                    assert!(customers.contains(&customer), "{arrivals}");
                }
            }
            ws.close(None).await?;
        }
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_http_keeps_jwt_expiration_leeway() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        for (seconds, status) in [
            (-1, reqwest::StatusCode::OK),
            (-120, reqwest::StatusCode::UNAUTHORIZED),
        ] {
            let token = encode(
                &Header::new(Algorithm::ES256),
                &ContextClaims {
                    role: ROLE,
                    customer_ids: Some(vec![CUSTOMER_ID]),
                    exp: jiff::Timestamp::now().as_second() + seconds,
                },
                &EncodingKey::from_ec_der(&key.serialize_der()),
            )?;
            let response = send_graphql_request(&client, &server.url, Some(&token)).await?;
            assert_eq!(response.status(), status);
        }
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_ws_closes_at_jwt_exp_without_leeway() -> anyhow::Result<()> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let (calls, mut observed_calls) = tokio::sync::watch::channel((0, 0));
        let server = start_test_server_with_onboarder(PendingOnboarder { calls })?;
        let operations = [
            ("query", "{ runningRoxydBuilds { host } }"),
            (
                "mutation",
                r#"mutation { onboardHost(host: "test", build: {version: "1.0.0", commit: "abc"}) { token } }"#,
            ),
        ];
        for seconds in [3, -1] {
            let (mut ws, key) = connect_ws(&server, SERVICE_DNS).await?;
            let exp = jiff::Timestamp::now().as_second() + seconds;
            let token = encode(
                &Header::new(Algorithm::ES256),
                &ContextClaims {
                    role: ROLE,
                    customer_ids: Some(vec![CUSTOMER_ID]),
                    exp,
                },
                &EncodingKey::from_ec_der(&key.serialize_der()),
            )?;
            let started = tokio::time::Instant::now();
            ws.feed(Message::Text(
                json!({"type": "connection_init", "payload": {
                    "Authorization": format!("Bearer {token}")
                }})
                .to_string()
                .into(),
            ))
            .await?;
            if seconds > 0 {
                ws.flush().await?;
                let ack = recv_ws_message(&mut ws).await?;
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(ack.to_text()?)?["type"],
                    "connection_ack"
                );
                // Leave an active subscription to be ended by the connection deadline.
                ws.send(Message::Text(
                    json!({"type": "subscribe", "id": "arrivals",
                        "payload": {"query": "subscription { detectionEventArrivals { snapshot } }"}
                    })
                    .to_string()
                    .into(),
                ))
                .await?;
                let next = recv_ws_message(&mut ws).await?;
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(next.to_text()?)?["type"],
                    "next"
                );
            }
            // For a valid token these operations remain pending until expiry.
            // For an expired token they are flushed with init and must never start.
            for (id, query) in operations {
                ws.feed(Message::Text(
                    json!({"type": "subscribe", "id": id,
                        "payload": {"query": query}
                    })
                    .to_string()
                    .into(),
                ))
                .await?;
            }
            ws.flush().await?;
            if seconds > 0 {
                tokio::time::timeout(
                    WS_RECV_TIMEOUT,
                    observed_calls.wait_for(|&(started, _)| started == 2),
                )
                .await
                .context("pending query and mutation did not start")??;
            }
            let close = recv_ws_message(&mut ws).await?;
            let Message::Close(Some(frame)) = close else {
                anyhow::bail!("expected close, got {close:?}")
            };
            assert_eq!(u16::from(frame.code), 4401);
            assert_eq!(frame.reason, "Unauthorized");
            assert_eq!(
                *observed_calls.borrow(),
                (2, 2),
                "expiry must cancel pending operations and an expired init must start none"
            );
            if seconds > 0 {
                assert!(jiff::Timestamp::now().as_second() >= exp);
                assert!(jiff::Timestamp::now().as_second() <= exp + 1);
            } else {
                assert!(started.elapsed() < Duration::from_secs(1));
            }
            // Once the close is received, no subsequent query can get a response.
            let late = json!({"type": "subscribe", "id": "late",
                "payload": {"query": GRAPHQL_QUERY}
            });
            let late_send = ws.send(Message::Text(late.to_string().into())).await;
            assert!(late_send.is_err());
        }
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    async fn recv_ws_message(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        >,
    ) -> anyhow::Result<tokio_tungstenite::tungstenite::Message> {
        use futures::StreamExt;

        tokio::time::timeout(WS_RECV_TIMEOUT, ws.next())
            .await
            .context("WebSocket recv timed out")?
            .context("WebSocket stream ended")?
            .context("WebSocket recv error")
    }

    #[tokio::test]
    async fn mtls_ws_graphql_request_succeeds() -> anyhow::Result<()> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let server = start_test_server()?;
        let (mut ws, client_key) = connect_ws(&server, SERVICE_DNS).await?;

        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;
        let init = json!({
            "type": "connection_init",
            "payload": { "Authorization": format!("Bearer {token}") }
        });
        ws.send(Message::Text(init.to_string().into())).await?;

        let ack = recv_ws_message(&mut ws).await?;
        let ack: serde_json::Value = serde_json::from_str(ack.to_text()?)?;
        assert_eq!(ack["type"], "connection_ack");

        let start = json!({
            "type": "subscribe",
            "id": "1",
            "payload": { "query": GRAPHQL_QUERY }
        });
        ws.send(Message::Text(start.to_string().into())).await?;

        let data_msg = recv_ws_message(&mut ws).await?;
        let data_msg: serde_json::Value = serde_json::from_str(data_msg.to_text()?)?;
        assert_eq!(data_msg["type"], "next");
        assert_eq!(data_msg["payload"]["data"]["__typename"], "Query");
        let complete = recv_ws_message(&mut ws).await?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(complete.to_text()?)?["type"],
            "complete"
        );

        ws.close(None).await?;
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_ws_mutation_during_maintenance_is_refused() -> anyhow::Result<()> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let server = start_test_server()?;
        let (mut ws, client_key) = connect_ws(&server, SERVICE_DNS).await?;

        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;
        let init = json!({
            "type": "connection_init",
            "payload": { "Authorization": format!("Bearer {token}") }
        });
        ws.send(Message::Text(init.to_string().into())).await?;
        let ack = recv_ws_message(&mut ws).await?;
        let ack: serde_json::Value = serde_json::from_str(ack.to_text()?)?;
        assert_eq!(ack["type"], "connection_ack");

        server.maintenance_gate.close().await;
        let start = json!({
            "type": "subscribe",
            "id": "1",
            "payload": { "query": GRAPHQL_MUTATION }
        });
        ws.send(Message::Text(start.to_string().into())).await?;

        let data_msg = recv_ws_message(&mut ws).await?;
        let data_msg: serde_json::Value = serde_json::from_str(data_msg.to_text()?)?;
        assert_eq!(data_msg["type"], "next");
        assert_eq!(data_msg["id"], "1");
        assert_eq!(data_msg["payload"]["data"], serde_json::Value::Null);
        assert_eq!(
            data_msg["payload"]["errors"][0]["extensions"]["code"],
            MAINTENANCE_ERROR_CODE
        );
        let complete = recv_ws_message(&mut ws).await?;
        let complete: serde_json::Value = serde_json::from_str(complete.to_text()?)?;
        assert_eq!(complete["type"], "complete");
        assert_eq!(complete["id"], "1");

        let start = json!({
            "type": "subscribe",
            "id": "2",
            "payload": { "query": GRAPHQL_QUERY }
        });
        ws.send(Message::Text(start.to_string().into())).await?;
        let data_msg = recv_ws_message(&mut ws).await?;
        let data_msg: serde_json::Value = serde_json::from_str(data_msg.to_text()?)?;
        assert_eq!(data_msg["type"], "next");
        assert_eq!(data_msg["id"], "2");
        assert_eq!(data_msg["payload"]["data"]["__typename"], "Query");
        let complete = recv_ws_message(&mut ws).await?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(complete.to_text()?)?["type"],
            "complete"
        );

        ws.close(None).await?;
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_ws_rejects_missing_authorization() -> anyhow::Result<()> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let server = start_test_server()?;
        let (mut ws, _client_key) = connect_ws(&server, SERVICE_DNS).await?;

        let init = json!({ "type": "connection_init", "payload": {} });
        ws.send(Message::Text(init.to_string().into())).await?;

        let msg = recv_ws_message(&mut ws).await?;
        assert!(matches!(msg, Message::Close(Some(frame)) if u16::from(frame.code) == 1002));

        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_signature_source_upload_reaches_the_shared_agent_manager() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;
        let url = format!(
            "{}?source=et_open&origin=upload",
            server
                .upload_url
                .replace(PACKAGE_UPLOAD_PATH, SIGNATURE_SOURCE_UPLOAD_PATH)
        );
        // Like package uploads, source uploads remain available in maintenance.
        server.maintenance_gate.close().await;
        let response =
            send_package_upload(&client, &url, Some(&token), b"archive".to_vec()).await?;
        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value = serde_json::from_slice(&response.bytes().await?)?;
        assert_eq!(body["code"], "UNAVAILABLE");
        let response = send_package_upload(&client, &url, None, b"archive".to_vec()).await?;
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    #[tokio::test]
    async fn mtls_classification_pack_upload_uses_the_manager_and_configured_cap()
    -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;
        let url = format!(
            "{}?origin=upload",
            server
                .upload_url
                .replace(PACKAGE_UPLOAD_PATH, DAI_CLASSIFICATION_PACK_UPLOAD_PATH)
        );
        let response = send_package_upload(&client, &url, Some(&token), vec![]).await?;
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        let body: serde_json::Value = serde_json::from_slice(&response.bytes().await?)?;
        assert_eq!(body["code"], "SIGNATURE_MISSING");

        for (bytes, status, expected) in [
            (
                b"pack".to_vec(),
                reqwest::StatusCode::ACCEPTED,
                json!({"version":"20261218.1"}),
            ),
            (
                b"packs".to_vec(),
                reqwest::StatusCode::PAYLOAD_TOO_LARGE,
                json!({"code":"TOO_LARGE"}),
            ),
        ] {
            let response = client
                .post(&url)
                .bearer_auth(&token)
                .header("X-Dai-Pack-Signature", "pack-signature")
                .body(bytes)
                .send()
                .await?;
            assert_eq!(response.status(), status);
            let body: serde_json::Value = serde_json::from_slice(&response.bytes().await?)?;
            if status == reqwest::StatusCode::ACCEPTED {
                assert_eq!(body, expected);
            } else {
                assert_eq!(body["code"], expected["code"]);
            }
        }
        let response = send_package_upload(&client, &url, None, vec![]).await?;
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    /// The route is mounted and its three extensions are layered by `serve`
    /// itself: an authenticated administrator reaches the receiver, and what
    /// comes back is the receiver's own verdict rather than the `500` a missing
    /// `Extension` would produce. This suite's receiver has no store behind it,
    /// so that verdict is `Unavailable`.
    #[tokio::test]
    async fn mtls_package_upload_reaches_the_configured_receiver() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;

        let response = send_package_upload(
            &client,
            &server.upload_url,
            Some(&token),
            b"a package".to_vec(),
        )
        .await?;
        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert_ne!(upload_error(response).await?, "");
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    /// `ServerConfig::package_upload_max_bytes` reaches the handler, which is
    /// the one thing a router assembled by hand in a unit test cannot show: a
    /// body one byte past this suite's configured cap is cut off mid-stream and
    /// answered `413` with the ordinary `{"error": ...}` body, over a real
    /// connection that is not reset.
    #[tokio::test]
    async fn mtls_package_upload_enforces_the_configured_cap() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;
        let token = sign_context_jwt(client_key.serialize_der().as_slice())?;

        let over_cap =
            usize::try_from(PACKAGE_UPLOAD_MAX_BYTES).context("the test cap fits in a usize")? + 1;
        let response = send_package_upload(
            &client,
            &server.upload_url,
            Some(&token),
            vec![b'p'; over_cap],
        )
        .await?;
        assert_eq!(response.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
        assert_ne!(upload_error(response).await?, "");
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }

    /// The route carries no local-authentication bypass: a peer holding a valid
    /// client certificate but no context JWT is still refused.
    #[tokio::test]
    async fn mtls_package_upload_rejects_missing_authorization() -> anyhow::Result<()> {
        let server = start_test_server()?;
        let (client, _client_key) =
            build_client_with_identity(&server.issuer, &server.ca_cert, SERVICE_DNS)?;

        let response =
            send_package_upload(&client, &server.upload_url, None, b"a package".to_vec()).await?;
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        server.shutdown.notify_one();
        server.shutdown.notified().await;
        Ok(())
    }
}
