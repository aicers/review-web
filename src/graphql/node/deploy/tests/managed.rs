use base64::{Engine, engine::general_purpose::STANDARD};
use review_database::{ExternalService, ExternalServiceStatus, Store};
use review_protocol::types::{
    capability::{MANAGED_CONFIG, PLATFORM_MACOS_AARCH64},
    node::ManagedSecret,
};

use super::*;
use crate::backend::{ManagedConfigApplyOutcome as Outcome, ManagedConfigRefusal as Refusal};

const DRAFT: &str = "listen = '127.0.0.1:8000'";
const MARKER: &str = "managed-secret-marker-that-must-never-appear";
const SECRET_NAME: &str = "openbao-secret-id";

#[derive(Clone, Debug, PartialEq)]
pub(super) struct ApplyCall {
    pub host: String,
    pub target: String,
    pub instance: u32,
    pub secrets: Vec<ManagedSecret>,
    pub secrets_only: bool,
    pub request_key: String,
}

fn secret_args() -> String {
    format!(
        r#"secretFiles: [{{name: "{SECRET_NAME}", contentBase64: "{}"}}]"#,
        STANDARD.encode(MARKER)
    )
}

fn malformed_secret_files() -> Vec<serde_json::Value> {
    let encoded = STANDARD.encode(MARKER);
    let valid = json!({"name": SECRET_NAME, "contentBase64": encoded});
    vec![
        json!([[valid]]),
        json!(MARKER),
        json!(encoded),
        json!(42),
        json!(true),
        valid.clone(),
        json!([MARKER]),
        json!([encoded]),
        json!([42, valid]),
        json!([true, valid]),
        json!([null, valid]),
        json!([{"name": 42, "contentBase64": encoded}]),
        json!([{"name": [MARKER], "contentBase64": encoded}]),
        json!([{"name": SECRET_NAME, "contentBase64": 42}, valid]),
        json!([{"name": SECRET_NAME, "contentBase64": [MARKER, encoded]}]),
        json!([{"name": SECRET_NAME, "contentBase64": encoded, "extra": MARKER}]),
        json!([{"name": SECRET_NAME, "contentBase64": true}, valid]),
        json!([{"name": SECRET_NAME, "extra": encoded}]),
        json!([{"contentBase64": encoded}]),
        json!([{"name": SECRET_NAME}, valid]),
        json!([{"name": null, "contentBase64": encoded}]),
        json!([{"name": SECRET_NAME, "contentBase64": null}, valid]),
        json!([valid, [MARKER, encoded]]),
    ]
}

fn secret_file_mutations() -> [String; 3] {
    [
        install_mutation(&format!("{}, secretFiles: $files", install_args("siro"))),
        update_mutation(&format!("{}, secretFiles: $files", update_args("siro"))),
        apply_mutation("siro", "secretFiles: $files"),
    ]
}

fn secret_requests(query: &str, files: &serde_json::Value) -> [async_graphql::Request; 2] {
    let literal = async_graphql::Value::from_json(files.clone())
        .unwrap()
        .to_string();
    [
        async_graphql::Request::new(query.replace("$files", &literal)),
        async_graphql::Request::new(
            query.replace("mutation {", "mutation($files: SecretFilesInput) {"),
        )
        .variables(async_graphql::Variables::from_json(json!({"files": files}))),
    ]
}

fn secrets() -> Vec<ManagedSecret> {
    vec![ManagedSecret {
        name: SECRET_NAME.to_string(),
        content: MARKER.as_bytes().to_vec(),
    }]
}

fn row(target: &str, draft: Option<&str>, instance: Option<u32>) -> ExternalService {
    let mut row = ExternalService::new(
        u32::MAX,
        format!("001.{target}"),
        super::super::managed_kind(target).unwrap(),
        ExternalServiceStatus::Enabled,
        draft.map(str::to_owned),
    )
    .unwrap();
    row.instance = instance;
    row
}

fn insert_node(store: &Store, host: &str, rows: Vec<ExternalService>) -> u32 {
    let id = super::super::super::test_support::insert_active_node(store, host, 1, host);
    let (old, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
    let mut new = old.clone();
    new.external_services = rows;
    store
        .node_map()
        .update(id, &old.into(), &new.into())
        .unwrap();
    id
}

fn apply_mutation(target: &str, extra: &str) -> String {
    format!(
        r#"mutation {{ applyManagedConfig(host: "host1", target: "{target}", requestKey: "{REQUEST_KEY}" {extra}) {{ outcome digest reason lastExitStatus }} }}"#
    )
}

fn assert_code(response: &async_graphql::Response, code: &str, calls: &Calls) {
    assert_eq!(response.errors.len(), 1, "{response:?}");
    assert_eq!(
        response.errors[0]
            .extensions
            .as_ref()
            .and_then(|e| e.get("code")),
        Some(&async_graphql::Value::from(code))
    );
    assert_eq!(calls.total(), 0);
}

#[tokio::test]
async fn installs_pass_decoded_secrets_on_supported_platforms() {
    for (target, caps) in [
        ("siro", &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR][..]),
        (
            "siro",
            &[
                MANAGED_CONFIG,
                ROLLBACK_SUPERVISOR,
                "platform:linux-aarch64",
            ][..],
        ),
        (
            "flared",
            &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR, PLATFORM_MACOS_AARCH64][..],
        ),
    ] {
        let (schema, _) = schema_advertising(Advertised::Tags(caps)).await;
        insert_node(
            &schema.store(),
            "host1",
            vec![row(target, Some(DRAFT), None)],
        );
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(
                &install_mutation(&format!("{}, {}", install_args(target), secret_args())),
                deployer,
            )
            .await;
        assert!(response.errors.is_empty(), "{response:?}");
        let call = calls.only_install();
        assert_eq!(call.target, target);
        assert_eq!(call.secrets, secrets());
        assert_eq!(call.bind_addrs, None);
        assert_eq!(call.config_template, None);
    }
}

#[tokio::test]
async fn install_request_checks_always_refuse_before_the_deployer() {
    for target in ["siro", "flared"] {
        for (extra, code) in [
            ("bindAddrs: []", "MANAGED_CONFIG_TARGET"),
            (r#"configTemplate: """#, "MANAGED_CONFIG_TARGET"),
            ("runAsRoot: true", "RUN_AS_ROOT_NOT_ALLOWED"),
            (
                r#"secretFiles: [{name: "bad-file", contentBase64: "not base64!"}]"#,
                "INVALID_SECRET_FILE",
            ),
        ] {
            for repeated in [false, true] {
                let (schema, reads) = schema_advertising(Advertised::Unreadable).await;
                if repeated {
                    seed_attempt(&schema.store(), target, Some(3));
                }
                let (deployer, calls) = RecordingDeployer::applying();
                let response = schema
                    .execute_as_system_admin_with_data(
                        &install_mutation(&format!("{}, {extra}", install_args(target))),
                        deployer,
                    )
                    .await;
                assert_code(&response, code, &calls);
                assert_eq!(reads.count(), 0);
                if code == "INVALID_SECRET_FILE" {
                    assert!(response.errors[0].message.contains("bad-file"));
                    assert!(!response.errors[0].message.contains("not base64!"));
                }
            }
        }
    }
}

#[tokio::test]
async fn managed_installs_require_exactly_one_row_and_a_nonempty_draft() {
    for target in ["siro", "flared"] {
        for rows in [
            None,
            Some(vec![]),
            Some(vec![row(target, None, None)]),
            Some(vec![row(target, Some(""), None)]),
            Some(vec![row(target, Some(DRAFT), None), {
                let mut r = row(target, Some(DRAFT), None);
                r.key = format!("002.{target}");
                r
            }]),
        ] {
            let schema = TestSchema::new().await;
            if let Some(rows) = rows {
                insert_node(&schema.store(), "host1", rows);
            }
            let (deployer, calls) = RecordingDeployer::applying();
            let response = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&install_args(target)),
                    deployer,
                )
                .await;
            assert_code(&response, "MANAGED_CONFIG_DRAFT_MISSING", &calls);
        }
    }
}

#[tokio::test]
async fn managed_installs_enforce_instance_counts() {
    for target in ["siro", "flared"] {
        let schema = TestSchema::new().await;
        let on_other_host = target == "siro";
        insert_node(
            &schema.store(),
            "host1",
            vec![row(
                target,
                Some(DRAFT),
                if on_other_host { None } else { Some(3) },
            )],
        );
        if on_other_host {
            insert_node(
                &schema.store(),
                "host2",
                vec![row(target, Some(DRAFT), Some(1))],
            );
        }
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(&install_mutation(&install_args(target)), deployer)
            .await;
        assert_code(
            &response,
            if on_other_host {
                "SIRO_ALREADY_INSTALLED"
            } else {
                "FLARED_ALREADY_ON_HOST"
            },
            &calls,
        );
    }
}

#[tokio::test]
async fn managed_installs_refuse_platforms_and_missing_capability() {
    for (target, caps, code) in [
        (
            "siro",
            &[MANAGED_CONFIG, PLATFORM_MACOS_AARCH64][..],
            "PLATFORM_NOT_SUPPORTED",
        ),
        (
            "flared",
            &[MANAGED_CONFIG, "platform:linux-x86_64"][..],
            "PLATFORM_NOT_SUPPORTED",
        ),
        ("flared", &[MANAGED_CONFIG][..], "PLATFORM_NOT_SUPPORTED"),
        ("siro", &[][..], "MANAGED_CONFIG_UNSUPPORTED"),
        (
            "flared",
            &[PLATFORM_MACOS_AARCH64][..],
            "MANAGED_CONFIG_UNSUPPORTED",
        ),
    ] {
        let (schema, _) = schema_advertising(Advertised::Tags(caps)).await;
        insert_node(
            &schema.store(),
            "host1",
            vec![row(target, Some(DRAFT), None)],
        );
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(&install_mutation(&install_args(target)), deployer)
            .await;
        assert_code(&response, code, &calls);
    }
}

#[tokio::test]
async fn nonmanaged_targets_refuse_secrets_but_accept_empty_lists() {
    for (mutation, make_args) in [
        (
            install_mutation as fn(&str) -> String,
            install_args as fn(&str) -> String,
        ),
        (update_mutation, update_args),
    ] {
        for empty in [false, true] {
            let schema = TestSchema::new().await;
            let (deployer, calls) = RecordingDeployer::applying();
            let args = make_args("giganto");
            let extra = if empty {
                "secretFiles: []".to_string()
            } else {
                secret_args()
            };
            let response = schema
                .execute_as_system_admin_with_data(&mutation(&format!("{args}, {extra}")), deployer)
                .await;
            if empty {
                assert!(response.errors.is_empty(), "{response:?}");
                assert_eq!(calls.total(), 1);
            } else {
                assert_code(&response, "SECRET_FILES_NOT_APPLICABLE", &calls);
            }
        }
    }
}

#[tokio::test]
async fn managed_installs_and_updates_accept_absent_null_and_empty_secret_files() {
    for target in ["siro", "flared"] {
        for (mutation, make_args, instance) in [
            (
                install_mutation as fn(&str) -> String,
                install_args as fn(&str) -> String,
                None,
            ),
            (update_mutation, update_args, Some(3)),
        ] {
            let caps = if target == "flared" {
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR, PLATFORM_MACOS_AARCH64][..]
            } else {
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR][..]
            };
            let (schema, _) = schema_advertising(Advertised::Tags(caps)).await;
            insert_node(
                &schema.store(),
                "host1",
                vec![row(target, Some(DRAFT), instance)],
            );
            for extra in ["", ", secretFiles: null", ", secretFiles: []"] {
                let (deployer, calls) = RecordingDeployer::applying();
                let response = schema
                    .execute_as_system_admin_with_data(
                        &mutation(&format!("{}{extra}", make_args(target))),
                        deployer,
                    )
                    .await;
                assert!(response.errors.is_empty(), "{response:?}");
                assert_eq!(calls.total(), 1);
                if instance.is_some() {
                    assert_eq!(calls.only_update().secrets, Vec::<ManagedSecret>::new());
                } else {
                    assert_eq!(calls.only_install().secrets, Vec::<ManagedSecret>::new());
                }
            }
        }
    }
}

#[tokio::test]
async fn invalid_update_secrets_are_refused_before_reading_node_capabilities() {
    for target in ["siro", "flared"] {
        let (schema, reads) = schema_advertising(Advertised::Unreadable).await;
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(
                &update_mutation(&format!(
                    r#"{}, secretFiles: [{{name: "{SECRET_NAME}", contentBase64: "{}!"}}]"#,
                    update_args(target),
                    STANDARD.encode(MARKER),
                )),
                deployer,
            )
            .await;
        assert_code(&response, "INVALID_SECRET_FILE", &calls);
        assert!(response.errors[0].message.contains(SECRET_NAME));
        assert!(!response.errors[0].message.contains(MARKER));
        assert!(
            !response.errors[0]
                .message
                .contains(&STANDARD.encode(MARKER))
        );
        assert_eq!(reads.count(), 0);
    }
}

#[tokio::test]
async fn update_uses_the_instances_draft_and_decoded_secrets_without_platform_or_count_checks() {
    for target in ["siro", "flared"] {
        for (draft, instance, caps, code) in [
            (
                None,
                Some(3),
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR][..],
                Some("MANAGED_CONFIG_DRAFT_MISSING"),
            ),
            (
                Some(""),
                Some(3),
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR][..],
                Some("MANAGED_CONFIG_DRAFT_MISSING"),
            ),
            (
                Some(DRAFT),
                Some(4),
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR][..],
                Some("MANAGED_CONFIG_DRAFT_MISSING"),
            ),
            (
                Some(DRAFT),
                Some(3),
                &[ROLLBACK_SUPERVISOR][..],
                Some("MANAGED_CONFIG_UNSUPPORTED"),
            ),
            (
                Some(DRAFT),
                Some(3),
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR][..],
                None,
            ),
            (
                Some(DRAFT),
                Some(3),
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR, PLATFORM_MACOS_AARCH64][..],
                None,
            ),
        ] {
            let (schema, _) = schema_advertising(Advertised::Tags(caps)).await;
            insert_node(&schema.store(), "host1", vec![row(target, draft, instance)]);
            insert_node(
                &schema.store(),
                "host2",
                vec![row(target, Some(DRAFT), Some(1))],
            );
            let (deployer, calls) = RecordingDeployer::applying();
            let response = schema
                .execute_as_system_admin_with_data(
                    &update_mutation(&format!("{}, {}", update_args(target), secret_args())),
                    deployer,
                )
                .await;
            if let Some(code) = code {
                assert_code(&response, code, &calls);
            } else {
                assert!(response.errors.is_empty(), "{response:?}");
                let call = calls.only_update();
                assert_eq!(call.secrets, secrets());
                assert_eq!(call.instance, Some(3));
            }
        }
    }
}

#[tokio::test]
async fn apply_request_and_row_refusals_never_call_the_deployer() {
    for target in ["siro", "flared"] {
        for extra in ["secretsOnly: true", "secretsOnly: true, secretFiles: []"] {
            let schema = TestSchema::new().await;
            let (deployer, calls) = RecordingDeployer::applying();
            let response = schema
                .execute_as_system_admin_with_data(&apply_mutation(target, extra), deployer)
                .await;
            assert_code(&response, "SECRET_FILES_REQUIRED", &calls);
        }
        for (draft, instance, code) in [
            (Some(DRAFT), None, "SERVICE_NOT_INSTALLED"),
            (None, Some(3), "MANAGED_CONFIG_DRAFT_MISSING"),
            (Some(""), Some(3), "MANAGED_CONFIG_DRAFT_MISSING"),
        ] {
            let schema = TestSchema::new().await;
            insert_node(&schema.store(), "host1", vec![row(target, draft, instance)]);
            let (deployer, calls) = RecordingDeployer::applying();
            let response = schema
                .execute_as_system_admin_with_data(&apply_mutation(target, ""), deployer)
                .await;
            assert_code(&response, code, &calls);
        }
        let schema = TestSchema::new().await;
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(&apply_mutation(target, ""), deployer)
            .await;
        assert_code(&response, "SERVICE_NOT_INSTALLED", &calls);
    }
    let schema = TestSchema::new().await;
    let (deployer, calls) = RecordingDeployer::applying();
    let response = schema
        .execute_as_system_admin_with_data(&apply_mutation("giganto", ""), deployer)
        .await;
    assert_eq!(response.errors.len(), 1);
    assert_eq!(calls.total(), 0);
}

#[tokio::test]
async fn secrets_only_apply_ignores_the_draft_and_passes_instance_and_secrets() {
    for target in ["siro", "flared"] {
        for draft in [None, Some("")] {
            let (schema, _) = schema_advertising(Advertised::Tags(&[MANAGED_CONFIG])).await;
            insert_node(&schema.store(), "host1", vec![row(target, draft, Some(42))]);
            let (deployer, calls) = RecordingDeployer::applying();
            let response = schema
                .execute_as_system_admin_with_data(
                    &apply_mutation(target, &format!("secretsOnly: true, {}", secret_args())),
                    deployer,
                )
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                *calls.applies.lock().unwrap(),
                vec![ApplyCall {
                    host: "host1".to_string(),
                    target: target.to_string(),
                    instance: 42,
                    secrets: secrets(),
                    secrets_only: true,
                    request_key: REQUEST_KEY.to_string()
                }]
            );
        }
    }
}

#[tokio::test]
async fn apply_without_capability_returns_a_refusal() {
    let (schema, _) = schema_advertising(Advertised::Tags(&[])).await;
    insert_node(
        &schema.store(),
        "host1",
        vec![row("siro", Some(DRAFT), Some(3))],
    );
    let (deployer, calls) = RecordingDeployer::applying();
    let response = schema
        .execute_as_system_admin_with_data(&apply_mutation("siro", ""), deployer)
        .await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(
        response.data.into_json().unwrap()["applyManagedConfig"],
        json!({"outcome":"REFUSED", "reason":"managed_config_unsupported", "digest":null, "lastExitStatus":null})
    );
    assert_eq!(calls.total(), 0);
}

fn seed_attempt(store: &Store, target: &str, instance: Option<u32>) {
    seed_attempt_for(
        store,
        target,
        instance,
        review_database::OperationAction::Install,
    );
}

fn seed_attempt_for(
    store: &Store,
    target: &str,
    instance: Option<u32>,
    action: review_database::OperationAction,
) {
    let now = jiff::Timestamp::now();
    let attempt = review_database::OperationAttempt {
        idempotency_key: REQUEST_KEY.to_string(),
        host: "host1".to_string(),
        target: target.to_string(),
        instance,
        action,
        config_template: None,
        install_intent: (action == review_database::OperationAction::Install).then_some([1; 32]),
        package_digest: "digest".to_string(),
        resolved_version: "1.0.0".to_string(),
        resolved_commit: "abc".to_string(),
        phase: review_database::OperationPhase::Dispatched,
        cleanup_state: None,
        started_at: now,
        retry_policy: review_database::OperationRetryPolicy {
            max_attempts: 3,
            attempts_made: 0,
            backoff_seconds: 1,
        },
        outcome: None,
        failure_kind: None,
        finalized_at: None,
        expires_at: now
            .checked_add(jiff::SignedDuration::from_secs(3600))
            .unwrap(),
        backup_id: None,
        pre_update_version: None,
        privilege_profile: None,
        managed_secrets: vec![],
        managed_config_digest: None,
        apply_result: None,
    };
    if action == review_database::OperationAction::Install {
        store
            .operation_attempt_map()
            .create_or_resolve(&attempt)
            .unwrap();
    } else {
        store.operation_attempt_map().upsert(&attempt).unwrap();
    }
}

#[tokio::test]
async fn repeated_installs_and_applies_bypass_all_node_state_checks() {
    for target in ["siro", "flared"] {
        for keep_row in [false, true] {
            let caps = if target == "siro" {
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR][..]
            } else {
                &[MANAGED_CONFIG, ROLLBACK_SUPERVISOR, PLATFORM_MACOS_AARCH64][..]
            };
            let (schema, _) = schema_advertising(Advertised::Tags(caps)).await;
            let id = insert_node(
                &schema.store(),
                "host1",
                vec![row(target, Some(DRAFT), None)],
            );
            let (deployer, calls) = RecordingDeployer::applying();
            let first = schema
                .execute_as_system_admin_with_data(
                    &install_mutation(&install_args(target)),
                    deployer.clone(),
                )
                .await;
            assert!(first.errors.is_empty(), "{first:?}");
            seed_attempt(&schema.store(), target, Some(57));
            {
                let store = schema.store();
                let (old, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
                let mut new = old.clone();
                new.external_services = if keep_row {
                    vec![row(target, Some(""), Some(57))]
                } else {
                    vec![]
                };
                store
                    .node_map()
                    .update(id, &old.into(), &new.into())
                    .unwrap();
            }
            let (agents, reads) = CapabilityStub::boxed(Advertised::Unreadable);
            for query in [
                install_mutation(&install_args(target)),
                apply_mutation(target, ""),
            ] {
                let response = schema
                    .schema
                    .execute(
                        async_graphql::Request::new(query)
                            .data(RoleGuard::Role(Role::SystemAdministrator))
                            .data(deployer.clone())
                            .data(agents.clone()),
                    )
                    .await;
                assert!(response.errors.is_empty(), "{response:?}");
            }
            assert_eq!(calls.installs().len(), 2);
            assert_eq!(calls.installs()[0], calls.installs()[1]);
            assert_eq!(calls.applies.lock().unwrap()[0].instance, 57);
            assert_eq!(reads.count(), 0);
        }
    }
}

#[tokio::test]
async fn repeated_apply_without_a_stored_instance_passes_zero() {
    let (schema, reads) = schema_advertising(Advertised::Unreadable).await;
    seed_attempt(&schema.store(), "siro", None);
    let (deployer, calls) = RecordingDeployer::applying();
    let response = schema
        .execute_as_system_admin_with_data(&apply_mutation("siro", ""), deployer)
        .await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(calls.applies.lock().unwrap()[0].instance, 0);
    assert_eq!(reads.count(), 0);
}

#[tokio::test]
async fn all_apply_outcomes_preserve_digest_reason_and_exit_status() {
    let refusals = [
        (Refusal::NoAppliedConfig, "no_applied_config"),
        (Refusal::ManagedSecretsLost, "managed_secrets_lost"),
        (
            Refusal::ManagedConfigUnsupported,
            "managed_config_unsupported",
        ),
        (Refusal::ManagedConfigInvalid, "managed_config_invalid"),
        (Refusal::PortInUse, "port_in_use"),
        (Refusal::ServiceAccountConflict, "service_account_conflict"),
        (
            Refusal::NamespaceRootUnexpected,
            "namespace_root_unexpected",
        ),
        (Refusal::PlatformMismatch, "platform_mismatch"),
        (Refusal::UnsupportedOnPlatform, "unsupported_on_platform"),
        (Refusal::NotInstalled, "not_installed"),
        (Refusal::Other, "other"),
    ];
    for digest in [None, Some("deployer-digest-verbatim".to_string())] {
        let mut answers = vec![
            (
                Outcome::Applied {
                    digest: digest.clone(),
                },
                "APPLIED",
                None,
                None,
            ),
            (
                Outcome::Unchanged {
                    digest: digest.clone(),
                },
                "UNCHANGED",
                None,
                None,
            ),
            (
                Outcome::Indeterminate {
                    digest: digest.clone(),
                },
                "INDETERMINATE",
                None,
                None,
            ),
        ];
        for status in [None, Some(78)] {
            answers.push((
                Outcome::UnhealthyRestored {
                    digest: digest.clone(),
                    last_exit_status: status,
                },
                "UNHEALTHY_RESTORED",
                None,
                status,
            ));
            answers.push((
                Outcome::UnhealthyNotRestored {
                    digest: digest.clone(),
                    last_exit_status: status,
                },
                "UNHEALTHY_NOT_RESTORED",
                None,
                status,
            ));
        }
        for (reason, text) in refusals {
            answers.push((
                Outcome::Refused {
                    reason,
                    digest: digest.clone(),
                },
                "REFUSED",
                Some(text),
                None,
            ));
        }
        let (schema, _) = schema_advertising(Advertised::Tags(&[MANAGED_CONFIG])).await;
        insert_node(
            &schema.store(),
            "host1",
            vec![row("siro", Some(DRAFT), Some(3))],
        );
        for (answer, outcome, reason, exit) in answers {
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Managed(answer));
            let response = schema
                .execute_as_system_admin_with_data(&apply_mutation("siro", ""), deployer)
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                response.data.into_json().unwrap()["applyManagedConfig"],
                json!({"outcome":outcome,"digest":digest,"reason":reason,"lastExitStatus":exit})
            );
            assert_eq!(calls.total(), 1);
        }
    }
}

#[tokio::test]
async fn managed_deploy_errors_have_codes_on_install_update_and_apply() {
    for (failure, code) in [
        (
            Failure::ManagedConfigUnsupported,
            "MANAGED_CONFIG_UNSUPPORTED",
        ),
        (Failure::ManagedConfigInvalid, "MANAGED_CONFIG_INVALID"),
    ] {
        let (schema, _) =
            schema_advertising(Advertised::Tags(&[MANAGED_CONFIG, ROLLBACK_SUPERVISOR])).await;
        insert_node(
            &schema.store(),
            "host1",
            vec![row("siro", Some(DRAFT), None)],
        );
        let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(failure));
        let response = schema
            .execute_as_system_admin_with_data(&install_mutation(&install_args("siro")), deployer)
            .await;
        assert_eq!(
            response.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from(code))
        );
        assert_eq!(calls.total(), 1);
        let id = 0;
        {
            let store = schema.store();
            let (old, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
            let mut new = old.clone();
            new.external_services[0].instance = Some(3);
            store
                .node_map()
                .update(id, &old.into(), &new.into())
                .unwrap();
        }
        for query in [
            update_mutation(&update_args("siro")),
            apply_mutation("siro", ""),
        ] {
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(failure));
            let response = schema
                .execute_as_system_admin_with_data(&query, deployer)
                .await;
            assert_eq!(
                response.errors[0].extensions.as_ref().unwrap().get("code"),
                Some(&async_graphql::Value::from(code))
            );
            assert_eq!(calls.total(), 1);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn secret_contents_are_redacted_in_logs_errors_and_debug() {
    let (schema, _) =
        schema_advertising(Advertised::Tags(&[MANAGED_CONFIG, ROLLBACK_SUPERVISOR])).await;
    insert_node(
        &schema.store(),
        "host1",
        vec![row("siro", Some(DRAFT), Some(3))],
    );
    seed_attempt(&schema.store(), "siro", Some(3));
    for query in [
        install_mutation(&format!("{}, {}", install_args("siro"), secret_args())),
        update_mutation(&format!("{}, {}", update_args("siro"), secret_args())),
        apply_mutation("siro", &secret_args()),
    ] {
        let (deployer, calls) =
            RecordingDeployer::boxed(Answer::Fail(Failure::ManagedConfigInvalid));
        let (response, logs) =
            capturing_logs(schema.execute_as_system_admin_with_data(&query, deployer)).await;
        let input = super::super::SecretFileInput {
            name: SECRET_NAME.to_string(),
            content_base64: STANDARD.encode(MARKER),
        };
        let inputs = super::super::SecretFilesInput(vec![input]);
        let debug = format!(
            "{inputs:?} {:?} {:?} {:?} {}",
            calls.installs(),
            calls.updates(),
            *calls.applies.lock().unwrap(),
            async_graphql::ScalarType::to_value(&inputs),
        );
        for text in [logs, debug, format!("{:?}", response.errors)] {
            assert!(!text.contains(MARKER), "{text}");
            assert!(!text.contains(&STANDARD.encode(MARKER)), "{text}");
        }
    }
    for encoded in [
        MARKER.to_string(),
        format!("{}!", STANDARD.encode(MARKER)),
        "YQ".to_string(),
    ] {
        let (deployer, calls) = RecordingDeployer::applying();
        let query = apply_mutation(
            "siro",
            &format!(r#"secretFiles: [{{name: "{SECRET_NAME}", contentBase64: "{encoded}"}}]"#),
        );
        let response = schema
            .execute_as_system_admin_with_data(&query, deployer)
            .await;
        assert_code(&response, "INVALID_SECRET_FILE", &calls);
        assert!(response.errors[0].message.contains(SECRET_NAME));
        assert!(!response.errors[0].message.contains(&encoded));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_secret_shapes_never_echo_values_or_call_the_deployer() {
    let (schema, _) =
        schema_advertising(Advertised::Tags(&[MANAGED_CONFIG, ROLLBACK_SUPERVISOR])).await;
    insert_node(
        &schema.store(),
        "host1",
        vec![row("siro", Some(DRAFT), Some(3))],
    );
    seed_attempt(&schema.store(), "siro", Some(3));
    for query in secret_file_mutations() {
        for files in malformed_secret_files() {
            for request in secret_requests(&query, &files) {
                let (deployer, calls) = RecordingDeployer::applying();
                let request = schema
                    .request_with_context(request, RoleGuard::Role(Role::SystemAdministrator), None)
                    .data(deployer);
                let (response, logs) = capturing_logs(schema.schema.execute(request)).await;
                assert_eq!(response.errors.len(), 1);
                assert!(
                    response.errors[0]
                        .message
                        .contains("invalid secretFiles shape")
                );
                assert_eq!(calls.total(), 0);
                for text in [serde_json::to_string(&response).unwrap(), logs] {
                    assert!(!text.contains(MARKER), "{text}");
                    assert!(!text.contains(&STANDARD.encode(MARKER)), "{text}");
                }
            }
        }
    }
}

#[tokio::test]
async fn secret_file_variables_keep_absent_null_empty_and_valid_list_behavior() {
    let (schema, _) =
        schema_advertising(Advertised::Tags(&[MANAGED_CONFIG, ROLLBACK_SUPERVISOR])).await;
    insert_node(
        &schema.store(),
        "host1",
        vec![row("siro", Some(DRAFT), Some(3))],
    );
    seed_attempt(&schema.store(), "siro", Some(3));
    for query in secret_file_mutations() {
        for files in [
            None,
            Some(serde_json::Value::Null),
            Some(json!([])),
            Some(json!([{"name": SECRET_NAME, "contentBase64": STANDARD.encode(MARKER)}])),
        ] {
            let has_secrets = files
                .as_ref()
                .and_then(serde_json::Value::as_array)
                .is_some_and(|files| !files.is_empty());
            let request = if let Some(files) = files {
                let [_, request] = secret_requests(&query, &files);
                request
            } else {
                async_graphql::Request::new(
                    query.replace("mutation {", "mutation($files: SecretFilesInput) {"),
                )
            };
            let (deployer, calls) = RecordingDeployer::applying();
            let request = schema
                .request_with_context(request, RoleGuard::Role(Role::SystemAdministrator), None)
                .data(deployer);
            let response = schema.schema.execute(request).await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(calls.total(), 1);
            let carried = if query.contains("installService") {
                calls.only_install().secrets
            } else if query.contains("updateService") {
                calls.only_update().secrets
            } else {
                calls.applies.lock().unwrap()[0].secrets.clone()
            };
            assert_eq!(carried, if has_secrets { secrets() } else { vec![] });
        }
    }
}

#[tokio::test]
async fn apply_and_repeated_install_keep_role_scope_and_deletion_guards() {
    use crate::graphql::customer_deletion_guard::test_support::{
        assert_locked, put_running_job, put_stopped_job,
    };
    for target in ["siro", "flared"] {
        for repeated in [false, true] {
            for apply in [false, true] {
                if !apply && !repeated {
                    continue;
                }
                let query = if apply {
                    apply_mutation(target, "")
                } else {
                    install_mutation(&install_args(target))
                };
                let (schema, reads) = schema_advertising(Advertised::Unreadable).await;
                insert_node(
                    &schema.store(),
                    "host1",
                    vec![row(target, Some(DRAFT), Some(3))],
                );
                if repeated {
                    seed_attempt(&schema.store(), target, Some(3));
                }
                for role in [Role::SecurityManager, Role::SecurityMonitor] {
                    let (deployer, calls) = RecordingDeployer::applying();
                    let response = schema
                        .execute_as_scoped_user_with_data(&query, role, Some(vec![1]), deployer)
                        .await;
                    assert_eq!(response.errors[0].message, "Forbidden");
                    assert_eq!(calls.total(), 0);
                }
                let (deployer, calls) = RecordingDeployer::applying();
                let response = schema
                    .execute_as_scoped_user_with_data(
                        &query,
                        Role::SecurityAdministrator,
                        Some(vec![2]),
                        deployer,
                    )
                    .await;
                assert_eq!(response.errors[0].message, "Forbidden");
                assert_eq!(calls.total(), 0);
                assert_eq!(reads.count(), 0);
                for put_job in [put_running_job, put_stopped_job] {
                    put_job(&schema.store(), 1, &["host1"]);
                    for scoped in [false, true] {
                        let (deployer, calls) = RecordingDeployer::applying();
                        let response = if scoped {
                            schema
                                .execute_as_scoped_user_with_data(
                                    &query,
                                    Role::SecurityAdministrator,
                                    Some(vec![1]),
                                    deployer,
                                )
                                .await
                        } else {
                            schema
                                .execute_as_system_admin_with_data(&query, deployer)
                                .await
                        };
                        assert_locked(&response);
                        assert_eq!(calls.total(), 0);
                        assert_eq!(reads.count(), 0);
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn apply_allows_own_customer_and_ignores_other_or_finished_deletions() {
    use crate::graphql::customer_deletion_guard::test_support::{
        put_completed_job, put_running_job,
    };
    for (customer, put_job) in [
        (1, put_completed_job as fn(&Store, u32, &[&str])),
        (2, put_running_job),
    ] {
        let (schema, _) = schema_advertising(Advertised::Tags(&[MANAGED_CONFIG])).await;
        insert_node(
            &schema.store(),
            "host1",
            vec![row("siro", Some(DRAFT), Some(3))],
        );
        put_job(&schema.store(), customer, &["host2"]);
        for role in [Role::SystemAdministrator, Role::SecurityAdministrator] {
            let (deployer, calls) = RecordingDeployer::applying();
            let response = schema
                .execute_as_scoped_user_with_data(
                    &apply_mutation("siro", ""),
                    role,
                    Some(vec![1]),
                    deployer,
                )
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(calls.total(), 1);
        }
    }
}

#[tokio::test]
async fn managed_capability_read_failures_are_ordinary_errors() {
    for (query, instance) in [
        (install_mutation(&install_args("siro")), None),
        (update_mutation(&update_args("siro")), Some(3)),
        (apply_mutation("siro", ""), Some(3)),
    ] {
        let (schema, _) = schema_advertising(Advertised::Unreadable).await;
        insert_node(
            &schema.store(),
            "host1",
            vec![row("siro", Some(DRAFT), instance)],
        );
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(&query, deployer)
            .await;
        assert_eq!(response.errors[0].message, CAPABILITY_READ_FAILURE);
        assert!(response.errors[0].extensions.is_none());
        assert_eq!(calls.total(), 0);
    }
}

#[tokio::test]
async fn apply_request_checks_and_key_shape_still_apply_to_repeats() {
    for repeated in [false, true] {
        let (schema, reads) = schema_advertising(Advertised::Unreadable).await;
        if repeated {
            seed_attempt(&schema.store(), "siro", Some(3));
        }
        for (extra, code) in [
            ("secretsOnly: true", "SECRET_FILES_REQUIRED"),
            (
                "secretsOnly: true, secretFiles: []",
                "SECRET_FILES_REQUIRED",
            ),
            (
                r#"secretFiles: [{name: "bad-file", contentBase64: "%%%"}]"#,
                "INVALID_SECRET_FILE",
            ),
        ] {
            let (deployer, calls) = RecordingDeployer::applying();
            let response = schema
                .execute_as_system_admin_with_data(&apply_mutation("siro", extra), deployer)
                .await;
            assert_code(&response, code, &calls);
        }
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(
                &apply_mutation("siro", "").replace(REQUEST_KEY, "invalid-key"),
                deployer,
            )
            .await;
        assert_eq!(response.errors[0].message, malformed_message("invalid-key"));
        assert_eq!(calls.total(), 0);
        assert_eq!(reads.count(), 0);
    }
}

#[tokio::test]
async fn apply_renders_deployer_errors_as_ordinary_errors_including_maintenance() {
    let (schema, _) = schema_advertising(Advertised::Tags(&[MANAGED_CONFIG])).await;
    insert_node(
        &schema.store(),
        "host1",
        vec![row("siro", Some(DRAFT), Some(3))],
    );
    for failure in [
        Failure::UnderMaintenance,
        Failure::Other,
        Failure::RequestKeyReused,
    ] {
        let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(failure));
        let response = schema
            .execute_as_system_admin_with_data(&apply_mutation("siro", ""), deployer)
            .await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
        assert_eq!(calls.total(), 1);
        if matches!(failure, Failure::UnderMaintenance) {
            assert_eq!(
                response.errors[0].extensions.as_ref().unwrap().get("code"),
                Some(&async_graphql::Value::from(
                    crate::maintenance::MAINTENANCE_ERROR_CODE
                ))
            );
        } else {
            assert_eq!(response.errors[0].message, failure.error().to_string());
        }
    }
}

#[tokio::test]
async fn apply_repeats_keep_the_first_answer_after_state_changes() {
    for target in ["siro", "flared"] {
        for remove_row in [false, true] {
            let (schema, _) = schema_advertising(Advertised::Tags(&[MANAGED_CONFIG])).await;
            let id = insert_node(
                &schema.store(),
                "host1",
                vec![row(target, Some(DRAFT), Some(7))],
            );
            let (deployer, calls) = RecordingDeployer::boxed(Answer::Managed(Outcome::Applied {
                digest: Some("first-digest".to_string()),
            }));
            let query = apply_mutation(target, "");
            let first = schema
                .execute_as_system_admin_with_data(&query, deployer.clone())
                .await;
            assert!(first.errors.is_empty(), "{first:?}");
            seed_attempt_for(
                &schema.store(),
                target,
                Some(7),
                review_database::OperationAction::ApplyConfig,
            );
            {
                let store = schema.store();
                let (old, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
                let mut new = old.clone();
                new.external_services = if remove_row {
                    vec![]
                } else {
                    vec![row(target, Some(""), Some(99))]
                };
                store
                    .node_map()
                    .update(id, &old.into(), &new.into())
                    .unwrap();
            }
            let (agents, reads) = CapabilityStub::boxed(Advertised::Tags(&[]));
            let repeated = schema
                .schema
                .execute(
                    async_graphql::Request::new(query)
                        .data(RoleGuard::Role(Role::SystemAdministrator))
                        .data(deployer)
                        .data(agents),
                )
                .await;
            assert!(repeated.errors.is_empty(), "{repeated:?}");
            assert_eq!(first.data, repeated.data);
            let calls = calls.applies.lock().unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0], calls[1]);
            assert_eq!(reads.count(), 0);
        }
    }
}

#[tokio::test]
async fn repeats_leave_different_request_key_decisions_to_the_deployer() {
    for install in [false, true] {
        let (schema, reads) = schema_advertising(Advertised::Unreadable).await;
        seed_attempt(&schema.store(), "siro", Some(7));
        let (deployer, calls) = RecordingDeployer::boxed(Answer::Fail(Failure::RequestKeyReused));
        let query = if install {
            install_mutation(&install_args("flared"))
        } else {
            apply_mutation("flared", "")
        };
        let response = schema
            .execute_as_system_admin_with_data(&query, deployer)
            .await;
        if install {
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                response.data.into_json().unwrap()["installService"]["__typename"],
                json!("RequestKeyReused")
            );
        } else {
            assert_eq!(
                response.errors[0].message,
                Failure::RequestKeyReused.error().to_string()
            );
        }
        assert_eq!(calls.total(), 1);
        assert_eq!(reads.count(), 0);
    }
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
        variables: &async_graphql::Variables,
        next: async_graphql::extensions::NextParseQuery<'_>,
    ) -> async_graphql::ServerResult<async_graphql::parser::types::ExecutableDocument> {
        let document = next.run(ctx, query, variables).await?;
        tracing::info!("{}", ctx.stringify_execute_doc(&document, variables));
        Ok(document)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn graphql_request_logging_redacts_secret_input_fields() {
    let schema = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .extension(LogRequest)
    .finish();
    for query in secret_file_mutations() {
        let valid = json!([{"name": SECRET_NAME, "contentBase64": STANDARD.encode(MARKER)}]);
        for files in std::iter::once(valid).chain(malformed_secret_files()) {
            for request in secret_requests(&query, &files) {
                let (response, logs) = capturing_logs(schema.execute(request)).await;
                // No authorization is supplied to this logging-only schema.
                assert_eq!(response.errors.len(), 1);
                assert!(logs.contains("<secret>"), "{logs}");
                assert!(!logs.contains(MARKER), "{logs}");
                assert!(!logs.contains(&STANDARD.encode(MARKER)), "{logs}");
            }
        }
    }
}

#[tokio::test]
async fn omitted_and_null_secrets_only_both_apply_the_draft() {
    let (schema, _) = schema_advertising(Advertised::Tags(&[MANAGED_CONFIG])).await;
    insert_node(
        &schema.store(),
        "host1",
        vec![row("siro", Some(DRAFT), Some(3))],
    );
    for extra in ["", "secretsOnly: null"] {
        let (deployer, calls) = RecordingDeployer::applying();
        let response = schema
            .execute_as_system_admin_with_data(&apply_mutation("siro", extra), deployer)
            .await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert!(!calls.applies.lock().unwrap()[0].secrets_only);
    }
}
