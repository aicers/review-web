//! Exercises the deploy, package-ingest and trust-ingest surfaces from outside
//! the crate.
//!
//! `aicers/review` is the real implementer, so the constructors and the field
//! visibility have to work from another crate. An integration test is compiled
//! as one, which a `#[cfg(test)]` module inside the crate is not: the readers
//! on `OperationId`, `JoinToken` and `HostOnboardingTicket` are `pub(crate)`
//! and are unreachable here on purpose, so the crate's own unit tests cover
//! that direction and this file covers the construction side. The one
//! exception is the ticket's namespace, which is not secret and has an
//! ordinary `pub` accessor.

use std::{net::SocketAddr, sync::Mutex};

use async_trait::async_trait;
use axum::body::Bytes;
use futures::StreamExt;
use review_database::{
    BuildSelector, ListenerBinding, ListenerTransport, PortOwner, RequestKeyError,
    SystemLogCollector, SystemLogCollectorRefusal,
};
// `review_database::Lifecycle` and `review_protocol::types::node::Lifecycle`
// share a name, so nothing here glob-imports either module.
use review_protocol::types::node::{
    BootstrapMaterial, DeliveryMode, FailurePolicy, Lifecycle as ProtocolLifecycle, PackageState,
};
use review_web::backend::{
    AcceptedPackage, BindAddrInput, BuildId, ConfigTemplateCatalog, ConfigTemplateSummary,
    DeployError, DeployOutcome, EngineRefused, HostOnboarder, HostOnboardingTicket, IngressStream,
    IngressStreamError, JoinToken, LocalizedText, OperationId, PackageDeployer, PackageIngestError,
    PackageStoreReceiver, RunningRoxydBuild, ServableBuild, SystemLogCollectorState,
    TrustActivation, TrustIngestError, TrustManager,
};

const TOKEN: &str = "s3cret-join-token";
const NAMESPACE: &str = "clumit-security";
const BINARY_SHA256: &str = "9b8a7f6e5d4c3b2a19087f6e5d4c3b2a19087f6e5d4c3b2a19087f6e5d4c3b2a";
const ROXYD_VERSION: &str = "1.2.3";
const ROXYD_COMMIT: &str = "4ffc661e0b2d3c4a5f6e7d8c9b0a1f2e3d4c5b6a";
const ACCEPTED_PACKAGE_ID: &str = "piglet";
const REQUEST_KEY: &str = "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e";
const BOOTSTRAP_ARTIFACT: &[u8] = br#"{"registration_id":"giganto"}"#;

/// An implementer living outside the crate, exactly as `aicers/review` will.
struct OutsideDeployer {
    installed: Option<BuildId>,
}

#[async_trait]
impl PackageDeployer for OutsideDeployer {
    async fn apply_managed_config(
        &self,
        host: &str,
        target: &str,
        instance: u32,
        secrets: Vec<review_protocol::types::node::ManagedSecret>,
        secrets_only: bool,
        request_key: &str,
    ) -> Result<review_web::backend::ManagedConfigApplyOutcome, DeployError> {
        assert_eq!(
            (host, target, instance, secrets_only, request_key),
            ("host1", "siro", 7, true, REQUEST_KEY)
        );
        assert_eq!(secrets.len(), 1);
        Ok(review_web::backend::ManagedConfigApplyOutcome::Unchanged {
            digest: Some("backend-digest".to_string()),
        })
    }

    async fn install(
        &self,
        host: &str,
        target: &str,
        _selector: BuildSelector,
        _on_failure: FailurePolicy,
        bind_addrs: Option<Vec<BindAddrInput>>,
        config_template: Option<String>,
        request_key: &str,
        _run_as_root: bool,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(DeployOutcome, OperationId), DeployError> {
        // Reading `BindAddrInput`'s two public fields from another crate is the
        // point of the assertion, not the values themselves.
        if let Some(bind_addrs) = bind_addrs {
            for bind_addr in bind_addrs {
                if bind_addr.listener_key.is_empty() {
                    return Err(DeployError::HostPortOccupied {
                        listener_key: bind_addr.listener_key,
                        transport: ListenerTransport::Tcp,
                        port: bind_addr.addr.port(),
                    });
                }
            }
        }
        if request_key == "reused" {
            return Err(DeployError::RequestKey(RequestKeyError::RequestKeyReused {
                request_key: request_key.to_string(),
            }));
        }
        match target {
            "template-required" => {
                return Err(DeployError::ConfigTemplateRequired {
                    target: target.to_string(),
                });
            }
            "template-not-applicable" => {
                return Err(DeployError::ConfigTemplateNotApplicable {
                    target: target.to_string(),
                });
            }
            "unknown-template" => {
                return Err(DeployError::UnknownConfigTemplate {
                    target: target.to_string(),
                    config_template: config_template.unwrap_or_default(),
                });
            }
            _ => {}
        }
        if target == "unservable" {
            return Err(DeployError::BuildNotServable {
                target: target.to_string(),
            });
        }
        if target == "occupied" {
            return Err(DeployError::PortAllocationConflict {
                host: host.to_string(),
                transport: ListenerTransport::Udp,
                port: 38_371,
                owner: PortOwner {
                    component: "giganto".to_string(),
                    instance: 1,
                    listener_key: "ingest".to_string(),
                },
            });
        }
        Ok((
            DeployOutcome::Applied,
            OperationId::new(request_key.to_string()),
        ))
    }

    async fn update(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
        _selector: BuildSelector,
        _on_failure: FailurePolicy,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(DeployOutcome, OperationId), DeployError> {
        Err(DeployError::CleanupPending {
            host: host.to_string(),
            target: target.to_string(),
            instance,
            operation_id: OperationId::new(REQUEST_KEY.to_string()),
        })
    }

    async fn reapply(
        &self,
        _host: &str,
        target: &str,
        _instance: Option<u32>,
        profile: String,
    ) -> Result<(DeployOutcome, OperationId), DeployError> {
        let operation_id = OperationId::new(REQUEST_KEY.to_string());
        match profile.as_str() {
            "undeclared" => Err(DeployError::PrivilegeProfileNotDeclared {
                target: target.to_string(),
                profile,
            }),
            "rolled-back" => Err(DeployError::ReapplyRolledBack { operation_id }),
            "unsettled" => Ok((DeployOutcome::Accepted, operation_id)),
            _ => Ok((DeployOutcome::Applied, operation_id)),
        }
    }

    async fn remove(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
    ) -> Result<OperationId, DeployError> {
        // A bare `anyhow::Error` becomes `Other` through `?` rather than by
        // being named, which is the conversion review's implementation relies
        // on.
        Err(anyhow::anyhow!("roxyd did not answer"))?
    }

    async fn recommend_bind_addrs(
        &self,
        host: &str,
        _target: &str,
    ) -> Result<Vec<ListenerBinding>, DeployError> {
        Err(DeployError::HostOccupancyUnavailable {
            host: host.to_string(),
            reason: "roxyd did not answer".to_string(),
        })
    }

    // The store serves one release build, the one this stub reports installed.
    // It is the latest build, so it is the answer when nothing is installed;
    // it is never an update of itself, and this stub orders it above no other
    // build, so an installed build has no update.
    async fn update_target(
        &self,
        _target: &str,
        installed: Option<&BuildId>,
    ) -> Result<Option<BuildId>, anyhow::Error> {
        Ok(match installed {
            None => self.installed.clone(),
            Some(_) => None,
        })
    }

    async fn config_templates(
        &self,
        _target: &str,
    ) -> Result<ConfigTemplateCatalog, anyhow::Error> {
        Ok(outside_catalog())
    }

    async fn servable_builds(&self, _target: &str) -> Result<Vec<ServableBuild>, anyhow::Error> {
        Ok(self
            .installed
            .iter()
            .map(|build| ServableBuild {
                build: build.clone(),
                release: true,
            })
            .collect())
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
        Ok(PackageState {
            version: "0.1.0".to_string(),
            commit: "0123456789abcdef".to_string(),
            lifecycle: ProtocolLifecycle::Running,
            bound_addrs: vec![],
            privilege_profile: None,
            managed_config_digest: None,
            managed_config_listen_port: None,
        })
    }

    async fn read_version(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
    ) -> Result<Option<BuildId>, anyhow::Error> {
        Ok(self.installed.clone())
    }

    async fn register(
        &self,
        service_name: &str,
        _host: &str,
        _instance: Option<u32>,
        mode: DeliveryMode,
    ) -> Result<BootstrapMaterial, anyhow::Error> {
        // The two modes are exhaustive: the arms below are the whole set, and a
        // third variant appearing upstream would fail to compile here.
        let role_id = match mode {
            DeliveryMode::LocalFile => format!("{service_name}-local"),
            DeliveryMode::RemoteBootstrap => format!("{service_name}-remote"),
        };
        Ok(BootstrapMaterial {
            role_id,
            wrapped_secret_id: "wrapped".to_string(),
            ca_anchor: vec![0x30, 0x82],
            expires_at: jiff::Timestamp::from_second(1_700_000_000)?,
            bootstrap_artifact: BOOTSTRAP_ARTIFACT.to_vec(),
        })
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

struct OutsideOnboarder;

#[async_trait]
impl HostOnboarder for OutsideOnboarder {
    async fn running_roxyd_builds(&self) -> Result<Vec<RunningRoxydBuild>, anyhow::Error> {
        Ok(vec![RunningRoxydBuild {
            host: "host1".to_string(),
            build: roxyd_build(),
        }])
    }

    async fn onboard_host(
        &self,
        host: &str,
        _build: &BuildId,
    ) -> Result<(HostOnboardingTicket, OperationId), anyhow::Error> {
        Ok((
            HostOnboardingTicket::new(
                JoinToken::new(TOKEN.to_string()),
                format!("roxyd join --host {host} --token <token>"),
                jiff::Timestamp::from_second(1_700_000_000)?,
                NAMESPACE.to_string(),
                BINARY_SHA256.to_string(),
            ),
            OperationId::new(REQUEST_KEY.to_string()),
        ))
    }
}

fn outside_catalog() -> ConfigTemplateCatalog {
    ConfigTemplateCatalog {
        required: true,
        templates: vec![ConfigTemplateSummary {
            id: "baseline".to_string(),
            name: LocalizedText {
                en: "Baseline".to_string(),
                ko: "기본".to_string(),
            },
            description: LocalizedText {
                en: "Baseline configuration".to_string(),
                ko: "기본 설정".to_string(),
            },
        }],
    }
}

#[tokio::test]
async fn configuration_template_types_are_constructed_outside_the_crate() {
    let deployer = deployer(None);
    assert_eq!(
        deployer.config_templates("reconverge").await.unwrap(),
        outside_catalog()
    );
    for target in [
        "template-required",
        "template-not-applicable",
        "unknown-template",
    ] {
        let error = deployer
            .install(
                "host1",
                target,
                BuildSelector::Version("0.1.0".to_string()),
                FailurePolicy::Hold,
                None,
                Some("unknown-id".to_string()),
                REQUEST_KEY,
                false,
                Vec::new(),
            )
            .await
            .unwrap_err();
        match (target, error) {
            ("template-required", DeployError::ConfigTemplateRequired { target }) => {
                assert_eq!(target, "template-required");
            }
            ("template-not-applicable", DeployError::ConfigTemplateNotApplicable { target }) => {
                assert_eq!(target, "template-not-applicable");
            }
            (
                "unknown-template",
                DeployError::UnknownConfigTemplate {
                    target,
                    config_template,
                },
            ) => {
                assert_eq!(target, "unknown-template");
                assert_eq!(config_template, "unknown-id");
            }
            (_, error) => panic!("unexpected variant: {error:?}"),
        }
    }
}

fn roxyd_build() -> BuildId {
    BuildId {
        version: ROXYD_VERSION.to_string(),
        commit: ROXYD_COMMIT.to_string(),
    }
}

fn deployer(installed: Option<BuildId>) -> Box<dyn PackageDeployer> {
    Box::new(OutsideDeployer { installed })
}

/// `BuildId` and `BindAddrInput` are plain data carriers, so another crate
/// writes their fields directly.
#[test]
fn the_data_carriers_are_constructible_field_by_field() {
    let build = BuildId {
        version: "0.1.0".to_string(),
        commit: "0123456789abcdef".to_string(),
    };
    assert_eq!(build.version, "0.1.0");
    assert_eq!(build.commit, "0123456789abcdef");

    let addr: SocketAddr = "127.0.0.1:38370".parse().expect("a literal address");
    let bind_addr = BindAddrInput {
        listener_key: "ingest".to_string(),
        addr,
    };
    assert_eq!(bind_addr.listener_key, "ingest");
    assert_eq!(bind_addr.addr, addr);
}

/// Both traits are object-safe from outside the crate too.
#[test]
fn both_traits_are_boxable_from_another_crate() {
    let _deployer = deployer(None);
    let _onboarder: Box<dyn HostOnboarder> = Box::new(OutsideOnboarder);
}

/// A servable build and the identity it carries are both built field by field
/// from outside the crate, as an implementer of `servable_builds` builds them.
#[test]
fn a_servable_build_is_constructible_from_another_crate() {
    let build = BuildId {
        version: "0.30.1".to_string(),
        commit: "1a2b3c4".to_string(),
    };
    let servable = ServableBuild {
        build: build.clone(),
        release: false,
    };
    assert_eq!(servable.build, build);
    assert!(!servable.release);
}

#[tokio::test]
async fn an_outside_implementation_reports_an_installed_build() {
    let installed = BuildId {
        version: "0.1.0".to_string(),
        commit: "0123456789abcdef".to_string(),
    };
    let deployer = deployer(Some(installed.clone()));
    assert_eq!(
        deployer
            .read_version("host1", "giganto", Some(1))
            .await
            .expect("the stub answers"),
        Some(installed.clone())
    );
    assert_eq!(
        deployer
            .update_target("giganto", None)
            .await
            .expect("the stub answers"),
        Some(installed.clone())
    );
    assert_eq!(
        deployer
            .update_target("giganto", Some(&installed))
            .await
            .expect("the stub answers"),
        None
    );
    assert_eq!(
        deployer
            .servable_builds("giganto")
            .await
            .expect("the stub answers"),
        vec![ServableBuild {
            build: installed.clone(),
            release: true,
        }]
    );
    assert!(
        !deployer
            .is_build_withdrawn("giganto", &installed)
            .await
            .expect("the stub answers")
    );
}

/// A host with nothing installed answers `None`, with no placeholder version or
/// commit anywhere on the path.
#[tokio::test]
async fn an_outside_implementation_reports_an_absent_build_as_none() {
    let deployer = deployer(None);
    assert_eq!(
        deployer
            .read_version("host1", "giganto", Some(1))
            .await
            .expect("the stub answers"),
        None
    );
}

// Keep the public deployment-error construction checks together.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn every_named_variant_is_constructible_from_another_crate() {
    let deployer = deployer(None);

    let error = deployer
        .install(
            "host1",
            "occupied",
            BuildSelector::Version("0.1.0".to_string()),
            FailurePolicy::Rollback,
            None,
            None,
            REQUEST_KEY,
            false,
            Vec::new(),
        )
        .await
        .map(|_| ())
        .expect_err("the target is occupied");
    assert!(matches!(
        error,
        DeployError::PortAllocationConflict { port: 38_371, .. }
    ));

    let error = deployer
        .install(
            "host1",
            "giganto",
            BuildSelector::Commit("0123456789abcdef".to_string()),
            FailurePolicy::Hold,
            Some(vec![BindAddrInput {
                listener_key: String::new(),
                addr: "127.0.0.1:38370".parse().expect("a literal address"),
            }]),
            None,
            REQUEST_KEY,
            false,
            Vec::new(),
        )
        .await
        .map(|_| ())
        .expect_err("the listener key is empty");
    assert!(matches!(
        error,
        DeployError::HostPortOccupied { port: 38_370, .. }
    ));

    let error = deployer
        .install(
            "host1",
            "giganto",
            BuildSelector::Version("0.1.0".to_string()),
            FailurePolicy::Hold,
            None,
            None,
            "reused",
            false,
            Vec::new(),
        )
        .await
        .map(|_| ())
        .expect_err("the request key was reused");
    assert!(matches!(error, DeployError::RequestKey(_)));

    let error = deployer
        .install(
            "host1",
            "unservable",
            BuildSelector::Version("0.1.0".to_string()),
            FailurePolicy::Rollback,
            None,
            None,
            REQUEST_KEY,
            false,
            Vec::new(),
        )
        .await
        .map(|_| ())
        .expect_err("the selected build cannot be served");
    assert!(matches!(
        error,
        DeployError::BuildNotServable { target } if target == "unservable"
    ));

    let error = deployer
        .update(
            "host1",
            "giganto",
            Some(1),
            BuildSelector::Version("0.2.0".to_string()),
            FailurePolicy::Rollback,
            Vec::new(),
        )
        .await
        .map(|_| ())
        .expect_err("a teardown is owed");
    assert!(matches!(
        error,
        DeployError::CleanupPending {
            instance: Some(1),
            ..
        }
    ));

    let error = deployer
        .recommend_bind_addrs("host1", "giganto")
        .await
        .map(|_| ())
        .expect_err("the host could not be read");
    assert!(matches!(
        error,
        DeployError::HostOccupancyUnavailable { .. }
    ));

    let error = deployer
        .remove("host1", "giganto", Some(1))
        .await
        .map(|_| ())
        .expect_err("roxyd did not answer");
    assert!(matches!(error, DeployError::Other(_)));

    // review raises this before sending a package, from the host's reported
    // range, so constructing it directly is what review does.
    let error = DeployError::ManifestFormatUnsupported {
        host: "host1".to_string(),
        format_version: 9,
        min: 3,
        max: 8,
    };
    assert!(matches!(
        error,
        DeployError::ManifestFormatUnsupported {
            ref host,
            format_version: 9,
            min: 3,
            max: 8,
        } if host == "host1"
    ));

    // review raises this when a node operation names the host's system
    // instance, so constructing it directly is what review does.
    let error = DeployError::SystemInstance {
        host: "host1".to_string(),
    };
    assert!(matches!(
        error,
        DeployError::SystemInstance { ref host } if host == "host1"
    ));

    let error = deployer
        .reapply("host1", "piglet", Some(1), "undeclared".to_string())
        .await
        .map(|_| ())
        .expect_err("the build does not declare the profile");
    assert_eq!(
        error.to_string(),
        "the build of piglet does not declare the privilege profile undeclared"
    );
    assert!(matches!(
        error,
        DeployError::PrivilegeProfileNotDeclared { ref target, ref profile }
            if target == "piglet" && profile == "undeclared"
    ));

    let error = deployer
        .reapply("host1", "piglet", Some(1), "rolled-back".to_string())
        .await
        .map(|_| ())
        .expect_err("the host did not apply the profile");
    assert_eq!(
        error.to_string(),
        "the host did not apply the new privilege profile; the Sensor keeps its previous unit"
    );
    assert!(matches!(error, DeployError::ReapplyRolledBack { .. }));
}

#[tokio::test]
async fn a_reapply_pairs_its_disposition_with_its_identity() {
    let deployer = deployer(None);
    for (profile, expected) in [
        ("root", DeployOutcome::Applied),
        ("unsettled", DeployOutcome::Accepted),
    ] {
        let (outcome, _operation_id) = deployer
            .reapply("host1", "piglet", Some(1), profile.to_string())
            .await
            .expect("the stub answers");
        assert_eq!(outcome, expected);
    }
}

/// `OutsideDeployer` implements none of the system log collector methods, so
/// each answers through its default body with an error.
#[tokio::test]
async fn the_system_log_collector_methods_default_to_an_error() {
    let deployer = deployer(None);
    assert!(deployer.system_log_collectors().await.is_err());
    assert!(
        deployer
            .set_system_log_collector_data_store("host1", "001.giganto.host2")
            .await
            .is_err()
    );
    let error = deployer
        .update_system_log_collector(
            "host1",
            BuildSelector::Version("0.1.0".to_string()),
            FailurePolicy::Hold,
        )
        .await
        .map(|_| ())
        .expect_err("the default body refuses");
    assert!(matches!(error, DeployError::Other(_)));
}

/// `OutsideDeployer` does not implement `give_up_removal`, so a customer
/// deletion giving up one of its hosts is refused with "Not supported".
#[tokio::test]
async fn give_up_removal_defaults_to_not_supported() {
    let error = deployer(None)
        .give_up_removal(7, "host1", "piglet", 1)
        .await
        .expect_err("the default body refuses");
    assert!(matches!(&error, DeployError::Other(_)));
    assert_eq!(error.to_string(), "Not supported");
}

/// review builds a system log collector's state from its row, its connection
/// and its newest attempt, field by field.
#[test]
fn a_system_log_collector_state_is_constructible_field_by_field() {
    let state = SystemLogCollectorState {
        collector: SystemLogCollector {
            host: "host1".to_string(),
            instance: Some(1),
            install_keys: vec![REQUEST_KEY.to_string()],
            installed_version: Some(ROXYD_VERSION.to_string()),
            installed_commit: Some(ROXYD_COMMIT.to_string()),
            data_store: Some("001.giganto.host2".to_string()),
            config: None,
            last_refusal: Some(SystemLogCollectorRefusal {
                at: jiff::Timestamp::now(),
                message: "refused".to_string(),
            }),
        },
        connected: true,
        latest_attempt: None,
    };
    assert_eq!(state.collector.host, "host1");
    assert!(state.connected);
    assert!(state.latest_attempt.is_none());
}

/// A successful install pairs the disposition with the operation's identity,
/// and `DeployOutcome` has exactly the two variants and carries no id.
#[tokio::test]
async fn an_operation_pairs_its_disposition_with_its_identity() {
    let (outcome, operation_id) = deployer(None)
        .install(
            "host1",
            "giganto",
            BuildSelector::Version("0.1.0".to_string()),
            FailurePolicy::Rollback,
            None,
            None,
            REQUEST_KEY,
            false,
            Vec::new(),
        )
        .await
        .expect("the stub accepts the install");

    let named = match outcome {
        DeployOutcome::Applied => "applied",
        DeployOutcome::Accepted => "accepted",
    };
    assert_eq!(named, "applied");
    // The identity is the paired value, not something read off the outcome.
    assert_eq!(format!("{operation_id}"), REQUEST_KEY);
}

#[tokio::test]
async fn both_delivery_modes_are_namable_and_there_is_no_third() {
    let deployer = deployer(None);
    for (mode, expected) in [
        (DeliveryMode::LocalFile, "giganto-local"),
        (DeliveryMode::RemoteBootstrap, "giganto-remote"),
    ] {
        let material = deployer
            .register("giganto", "host1", Some(1), mode)
            .await
            .expect("the stub mints material");
        assert_eq!(material.role_id, expected);
        assert_eq!(material.bootstrap_artifact, BOOTSTRAP_ARTIFACT);
    }
}

/// The ticket's token stays redacted in `Debug` when another crate renders it,
/// while its namespace and executable hash, which are not secret, are printed.
#[tokio::test]
async fn the_onboarding_ticket_redacts_its_token() {
    let (ticket, operation_id) = OutsideOnboarder
        .onboard_host("host1", &roxyd_build())
        .await
        .expect("the stub mints a ticket");

    let rendered = format!("{ticket:?}");
    assert!(!rendered.contains(TOKEN), "{rendered}");
    assert!(rendered.contains("JoinToken(<redacted>)"), "{rendered}");
    assert!(rendered.contains(NAMESPACE), "{rendered}");
    assert!(rendered.contains(BINARY_SHA256), "{rendered}");
    assert_eq!(ticket.namespace(), NAMESPACE);
    assert_eq!(operation_id.to_string(), REQUEST_KEY);
}

/// A running build is built with a struct literal from another crate, as
/// `aicers/review` builds it, and reads back field for field.
#[tokio::test]
async fn running_roxyd_builds_are_built_outside_the_crate() {
    let running = OutsideOnboarder
        .running_roxyd_builds()
        .await
        .expect("the stub lists its builds");

    assert_eq!(running.len(), 1);
    let entry = running.first().expect("the length is one");
    assert_eq!(entry.host, "host1");
    assert_eq!(entry.build.version, ROXYD_VERSION);
    assert_eq!(entry.build.commit, ROXYD_COMMIT);
}

/// A receiver living outside the crate, which honours the discard contract the
/// trait's rustdoc states: it consumes the stream, and an error item on it
/// throws the upload away and decides the variant returned.
struct OutsideReceiver {
    observed: Mutex<Vec<usize>>,
}

#[async_trait]
impl PackageStoreReceiver for OutsideReceiver {
    async fn accept_package(
        &self,
        permitted_package_ids: &[&str],
        mut body: IngressStream,
    ) -> Result<AcceptedPackage, PackageIngestError> {
        let mut written = Vec::new();
        while let Some(item) = body.next().await {
            match item {
                Ok(chunk) => written.push(chunk.len()),
                Err(IngressStreamError::TooLarge { .. }) => {
                    // Nothing under `pending/` survives an error item, so the
                    // bytes accepted so far are dropped rather than committed.
                    return Err(PackageIngestError::TooLarge);
                }
                Err(IngressStreamError::Transport(_)) => {
                    return Err(PackageIngestError::Transport);
                }
            }
        }
        *self.observed.lock().expect("the observation mutex") = written;

        if !permitted_package_ids.contains(&ACCEPTED_PACKAGE_ID) {
            return Err(PackageIngestError::PackageNotPermitted {
                package_id: ACCEPTED_PACKAGE_ID.to_string(),
            });
        }
        Ok(AcceptedPackage {
            package_id: ACCEPTED_PACKAGE_ID.to_string(),
            build: BuildId {
                version: "0.21.0".to_string(),
                commit: "a1b2c3d".to_string(),
            },
        })
    }
}

/// Builds the stream shape the route hands over: boxed and pinned, because the
/// implementer cannot name the crate's own adapter type.
fn ingress_stream(items: Vec<Result<Bytes, IngressStreamError>>) -> IngressStream {
    Box::pin(futures::stream::iter(items))
}

#[tokio::test]
async fn an_outside_receiver_reads_a_whole_upload_and_names_what_it_accepted() {
    let receiver: Box<dyn PackageStoreReceiver> = Box::new(OutsideReceiver {
        observed: Mutex::new(Vec::new()),
    });
    let accepted = receiver
        .accept_package(
            &[ACCEPTED_PACKAGE_ID],
            ingress_stream(vec![
                Ok(Bytes::from_static(b"aaaa")),
                Ok(Bytes::from_static(b"bb")),
            ]),
        )
        .await
        .expect("the stub takes the package");

    assert_eq!(accepted.package_id, ACCEPTED_PACKAGE_ID);
    assert_eq!(accepted.build.version, "0.21.0");
    assert_eq!(accepted.build.commit, "a1b2c3d");
}

/// The permitted set travels with the upload, so a receiver outside the crate
/// refuses an id that is absent from it rather than committing and reporting
/// afterwards.
#[tokio::test]
async fn an_outside_receiver_refuses_an_id_absent_from_the_permitted_set() {
    let receiver = OutsideReceiver {
        observed: Mutex::new(Vec::new()),
    };
    let error = receiver
        .accept_package(
            &["giganto"],
            ingress_stream(vec![Ok(Bytes::from_static(b"aaaa"))]),
        )
        .await
        .expect_err("the accepted id is not permitted");

    assert!(matches!(
        error,
        PackageIngestError::PackageNotPermitted { package_id } if package_id == ACCEPTED_PACKAGE_ID
    ));
}

/// Both stream errors are nameable from another crate and carry the contract's
/// mapping, which is the one thing the route cannot enforce for the implementer.
#[tokio::test]
async fn an_error_item_discards_the_upload_and_picks_the_variant() {
    for (item, expected) in [
        (
            Err(IngressStreamError::TooLarge { limit: 4 }),
            PackageIngestError::TooLarge,
        ),
        (
            Err(IngressStreamError::Transport(
                "the peer went away".to_string(),
            )),
            PackageIngestError::Transport,
        ),
    ] {
        let receiver = OutsideReceiver {
            observed: Mutex::new(Vec::new()),
        };
        let error = receiver
            .accept_package(
                &[ACCEPTED_PACKAGE_ID],
                ingress_stream(vec![Ok(Bytes::from_static(b"aaaa")), item]),
            )
            .await
            .expect_err("an error item throws the upload away");

        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected)
        );
        // Nothing was committed, so the receiver never recorded what it read.
        assert!(
            receiver
                .observed
                .lock()
                .expect("the observation mutex")
                .is_empty()
        );
    }
}

/// A trust manager living outside the crate, as the production implementation
/// does, and faithfully translating the shared stream's terminal error item.
struct OutsideTrustManager {
    observed: Mutex<Vec<usize>>,
}

#[async_trait]
impl TrustManager for OutsideTrustManager {
    async fn accept_generation(
        &self,
        mut body: IngressStream,
    ) -> Result<TrustActivation, TrustIngestError> {
        let mut chunks = Vec::new();
        while let Some(item) = body.next().await {
            match item {
                Ok(chunk) => chunks.push(chunk.len()),
                Err(IngressStreamError::TooLarge { .. }) => {
                    return Err(TrustIngestError::TooLarge);
                }
                Err(IngressStreamError::Transport(_)) => {
                    return Err(TrustIngestError::Transport);
                }
            }
        }
        *self.observed.lock().expect("the observation mutex") = chunks;
        Ok(TrustActivation { epoch: u64::MAX })
    }
}

#[tokio::test]
async fn an_outside_trust_manager_streams_a_generation_and_returns_the_full_epoch() {
    let manager: Box<dyn TrustManager> = Box::new(OutsideTrustManager {
        observed: Mutex::new(Vec::new()),
    });
    let activation = manager
        .accept_generation(ingress_stream(vec![
            Ok(Bytes::from_static(b"aaaa")),
            Ok(Bytes::from_static(b"bb")),
        ]))
        .await
        .expect("the stub activates the generation");

    assert_eq!(activation.epoch, u64::MAX);
}

#[tokio::test]
async fn an_outside_trust_manager_preserves_each_stream_error_kind() {
    for (item, expected) in [
        (
            Err(IngressStreamError::TooLarge { limit: 4 }),
            TrustIngestError::TooLarge,
        ),
        (
            Err(IngressStreamError::Transport(
                "the peer went away".to_string(),
            )),
            TrustIngestError::Transport,
        ),
    ] {
        let manager = OutsideTrustManager {
            observed: Mutex::new(Vec::new()),
        };
        let Err(error) = manager
            .accept_generation(ingress_stream(vec![Ok(Bytes::from_static(b"aaaa")), item]))
            .await
        else {
            panic!("an error item must prevent activation");
        };

        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected)
        );
        assert!(
            manager
                .observed
                .lock()
                .expect("the observation mutex")
                .is_empty()
        );
    }
}

/// `aicers/review` builds the refusal an engine sent, wraps it as the relay
/// methods' contract asks, and review-web downcasts it back out.
#[test]
fn an_engine_refusal_is_built_and_downcast_from_another_crate() {
    let error = anyhow::Error::new(EngineRefused {
        reason: "no disk space".to_string(),
    });
    let refused = error
        .downcast_ref::<EngineRefused>()
        .expect("the refusal is downcast back");
    assert_eq!(refused.reason, "no disk space");
    assert!(error.to_string().contains("no disk space"));

    let unreachable = anyhow::anyhow!("no live connection");
    assert!(unreachable.downcast_ref::<EngineRefused>().is_none());
}

/// `REview` writes the summary JSON and builds the commands from another
/// crate, so the data carriers are constructible and the JSON shape is fixed
/// here.
#[test]
fn indicator_list_carriers_are_built_outside_the_crate() {
    use std::collections::{BTreeMap, BTreeSet};

    use review_protocol::types::IndicatorKind;
    use review_web::backend::{
        IndicatorColumn, IndicatorCompression, IndicatorCsvHeader, IndicatorFormat,
        IndicatorKindSelection, IndicatorListCommand, IndicatorListDefinition,
        IndicatorListIngestError, IndicatorListMutationError, IndicatorListUpload,
        IndicatorListUpsert, IndicatorRowFilter, IndicatorSafetyCheck, IndicatorSample,
        IndicatorSampleDisposition, IndicatorVersionSummary,
    };

    let summary = IndicatorVersionSummary {
        source_modified_at: Some("2026-01-02T03:04:05Z".parse().unwrap()),
        accepted: vec![(IndicatorKind::Domain, 3)],
        discarded: vec![("duplicate".into(), 1)],
        added: 3,
        removed: 0,
        samples: vec![IndicatorSample {
            kind: IndicatorKind::Domain,
            value: "evil.example".into(),
            disposition: IndicatorSampleDisposition::Added,
        }],
        safety: IndicatorSafetyCheck::Skipped,
        safety_reason: None,
    };
    let json = serde_json::to_value(&summary).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "source_modified_at": "2026-01-02T03:04:05Z",
            "accepted": [["Domain", 3]],
            "discarded": [["duplicate", 1]],
            "added": 3,
            "removed": 0,
            "samples": [{"kind": "Domain", "value": "evil.example", "disposition": "Added"}],
            "safety": "Skipped",
            "safety_reason": null,
        })
    );
    assert_eq!(
        serde_json::from_value::<IndicatorVersionSummary>(json).unwrap(),
        summary
    );

    let definition = IndicatorListDefinition {
        compression: IndicatorCompression::Zip,
        format: IndicatorFormat::Csv {
            delimiter: b',',
            header: IndicatorCsvHeader::FirstRow,
            value: IndicatorColumn::Name("ioc".into()),
        },
        kind: IndicatorKindSelection::Mapping {
            column: IndicatorColumn::Number(2),
            values: BTreeMap::from([("ip".into(), IndicatorKind::IpNetwork)]),
        },
        row_filter: Some(IndicatorRowFilter {
            column: IndicatorColumn::Name("status".into()),
            exclude: BTreeSet::from(["offline".into()]),
        }),
    };
    assert_eq!(definition.validate(), Ok(()));
    let mut user_agent = definition.clone();
    user_agent.kind = IndicatorKindSelection::Fixed(IndicatorKind::UserAgent);
    assert!(user_agent.validate().is_err());
    let upsert = IndicatorListUpsert {
        list_id: "feed".into(),
        name: "Feed".into(),
        score: 0.5,
        definition: Some(definition),
    };
    assert_eq!(upsert.validate(), Ok(()));
    let _ = IndicatorListCommand::Upsert { definition: upsert };
    let _ = IndicatorListUpload {
        list_id: "feed".into(),
        origin: review_database::IndicatorOrigin::Upload,
        source_modified_at: None,
        fetched_url: None,
    };
    for error in [
        IndicatorListIngestError::UnknownList,
        IndicatorListIngestError::ListOff,
        IndicatorListIngestError::TooLarge,
        IndicatorListIngestError::Transport,
        IndicatorListIngestError::Unavailable,
    ] {
        assert_ne!(error.to_string(), "");
    }
    assert_eq!(
        IndicatorListMutationError::Unavailable.to_string(),
        "the indicator list manager is unavailable"
    );
    assert_eq!(
        review_web::backend::AGENTIC_ATTACK_INDICATOR_LIST_ID,
        "agentic_attack_indicators"
    );
    assert_eq!(
        review_web::DEFAULT_INDICATOR_LIST_MAX_BYTES,
        64 * 1024 * 1024
    );
}

#[tokio::test]
async fn managed_config_surface_is_usable_by_an_outside_implementer() {
    use review_protocol::types::node::ManagedSecret;
    use review_web::backend::{ManagedConfigApplyOutcome, ManagedConfigRefusal};

    let deployer: Box<dyn PackageDeployer> = Box::new(OutsideDeployer { installed: None });
    let result = deployer
        .apply_managed_config(
            "host1",
            "siro",
            7,
            vec![ManagedSecret {
                name: "openbao-secret-id".to_string(),
                content: vec![1, 2, 3],
            }],
            true,
            REQUEST_KEY,
        )
        .await
        .unwrap();
    assert_eq!(
        result,
        ManagedConfigApplyOutcome::Unchanged {
            digest: Some("backend-digest".to_string())
        }
    );
    let refusal = ManagedConfigApplyOutcome::Refused {
        reason: ManagedConfigRefusal::NoAppliedConfig,
        digest: None,
    };
    assert!(matches!(
        refusal,
        ManagedConfigApplyOutcome::Refused {
            reason: ManagedConfigRefusal::NoAppliedConfig,
            digest: None
        }
    ));
}
