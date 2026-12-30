use std::collections::BTreeMap;

use review_database::{
    BackupFailureCause, BackupObservation, BackupSetup, CompletedBackup, FailedBackup,
    NewCompletedBackup,
};
use review_protocol::types::node::{
    BackupData, BackupFailure, BackupKind, BackupListRef, BackupRefusal, MissingBackupData,
};
use serde_json::{Value, json};

use crate::graphql::{Role, TestSchema};

const TIME: i64 = 1_800_000_000_123_456_789;
const NUMBER: u64 = 9_007_199_254_740_993;
const QUERY: &str = "{ installationBackup {
    observed setUp refusal generation generationStarted recoveryFileConfirmed directory freeBytes
    lastSet { number copyStarted completed missing { host data lastComplete } }
    lastDelta { number copyStarted completed missing { host data lastComplete } }
    lastSetFailure { time number reason host detail }
    lastDeltaFailure { time number reason host detail }
    followUpDue
} }";

fn observation() -> BackupObservation {
    BackupObservation {
        observed_at: TIME,
        setup: Some(BackupSetup {
            generation: "generation-1".into(),
            storage: "storage-1".into(),
            installation: "installation-1".into(),
            directory: "/backups/installation".into(),
            generation_started_at: TIME - 1,
            recovery_confirmed: false,
        }),
        refusal: Some(BackupRefusal::ConfirmationMode),
        free_bytes: Some(u64::MAX),
    }
}

async fn query(schema: &TestSchema) -> Value {
    let response = schema.execute_as_system_admin(QUERY).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    response.data.into_json().unwrap()["installationBackup"].take()
}

fn empty() -> Value {
    json!({
        "observed": TIME.to_string(), "setUp": false, "refusal": "NOT_SET_UP",
        "generation": null, "generationStarted": null, "recoveryFileConfirmed": null,
        "directory": null, "freeBytes": null, "lastSet": null, "lastDelta": null,
        "lastSetFailure": null, "lastDeltaFailure": null, "followUpDue": false
    })
}

#[tokio::test]
async fn no_observation_not_set_up_and_set_up_without_backups_are_distinct() {
    let schema = TestSchema::new().await;
    assert_eq!(query(&schema).await, Value::Null);
    let mut seen = observation();
    seen.setup = None;
    seen.refusal = Some(BackupRefusal::NotSetUp);
    seen.free_bytes = None;
    schema
        .store()
        .installation_backups()
        .observe(&seen, TIME)
        .unwrap();
    assert_eq!(query(&schema).await, empty());

    seen = observation();
    schema
        .store()
        .installation_backups()
        .observe(&seen, TIME)
        .unwrap();
    let mut expected = empty();
    expected["setUp"] = json!(true);
    expected["refusal"] = json!("CONFIRMATION_MODE");
    expected["generation"] = json!("generation-1");
    expected["generationStarted"] = json!((TIME - 1).to_string());
    expected["recoveryFileConfirmed"] = json!(false);
    expected["directory"] = json!("/backups/installation");
    expected["freeBytes"] = json!(u64::MAX.to_string());
    assert_eq!(query(&schema).await, expected);

    seen.refusal = None;
    seen.free_bytes = Some(0);
    seen.setup.as_mut().unwrap().recovery_confirmed = true;
    schema
        .store()
        .installation_backups()
        .observe(&seen, TIME)
        .unwrap();
    expected["refusal"] = Value::Null;
    expected["freeBytes"] = json!("0");
    expected["recoveryFileConfirmed"] = json!(true);
    assert_eq!(query(&schema).await, expected);
    seen.free_bytes = None;
    schema
        .store()
        .installation_backups()
        .observe(&seen, TIME)
        .unwrap();
    expected["freeBytes"] = Value::Null;
    assert_eq!(query(&schema).await, expected);
}

fn completion(
    kind: BackupKind,
    number: u64,
    missing: Vec<MissingBackupData>,
    waited: bool,
) -> NewCompletedBackup {
    NewCompletedBackup {
        run: None,
        storage: "storage-1".into(),
        backup: CompletedBackup {
            list: BackupListRef {
                generation: "generation-1".into(),
                kind,
                number,
                sha256: [0; 32],
            },
            copying_started_at: TIME + 1,
            completed_at: TIME + 2,
            versions: BTreeMap::new(),
            missing,
            waited_for_large_data: waited,
        },
        large_data: vec![
            ("a.example".into(), BackupData::Evidence),
            ("b.example".into(), BackupData::InvestigationAgent),
        ],
        new_large_data_since: TIME,
    }
}

#[tokio::test]
async fn every_stored_refusal_is_returned_without_a_failure() {
    let schema = TestSchema::new().await;
    for (reason, name) in [
        (BackupRefusal::NotSetUp, "NOT_SET_UP"),
        (BackupRefusal::OtherGeneration, "OTHER_GENERATION"),
        (BackupRefusal::ConfirmationMode, "CONFIRMATION_MODE"),
        (
            BackupRefusal::RestoreStateUnreadable,
            "RESTORE_STATE_UNREADABLE",
        ),
        (BackupRefusal::InstallationRunning, "INSTALLATION_RUNNING"),
        (BackupRefusal::Busy, "BUSY"),
        (BackupRefusal::NotAnchor, "NOT_ANCHOR"),
        (BackupRefusal::UnknownRun, "UNKNOWN_RUN"),
        (BackupRefusal::NoKeyLeft, "NO_KEY_LEFT"),
    ] {
        let mut seen = observation();
        if reason == BackupRefusal::NotSetUp {
            seen.setup = None;
            seen.free_bytes = None;
        }
        seen.refusal = Some(reason);
        schema
            .store()
            .installation_backups()
            .observe(&seen, TIME)
            .unwrap();
        let result = query(&schema).await;
        assert_eq!(result["refusal"], name);
        assert_eq!(result["lastSetFailure"], Value::Null);
        assert_eq!(result["lastDeltaFailure"], Value::Null);
    }
}

#[tokio::test]
async fn every_stored_failure_reason_is_returned_with_its_detail() {
    let schema = TestSchema::new().await;
    let mut seen = observation();
    seen.refusal = None;
    schema
        .store()
        .installation_backups()
        .observe(&seen, TIME)
        .unwrap();
    for (reason, name) in [
        (BackupFailure::StorageNotPrepared, "STORAGE_NOT_PREPARED"),
        (BackupFailure::StorageUnavailable, "STORAGE_UNAVAILABLE"),
        (BackupFailure::StorageFull, "STORAGE_FULL"),
        (BackupFailure::TimedOut, "TIMED_OUT"),
        (BackupFailure::InstallationStarted, "INSTALLATION_STARTED"),
        (BackupFailure::Interrupted, "INTERRUPTED"),
        (BackupFailure::VersionChanged, "VERSION_CHANGED"),
        (BackupFailure::HostUnavailable, "HOST_UNAVAILABLE"),
        (BackupFailure::Other, "OTHER"),
    ] {
        let detail = format!("  {name}\nunchanged\t한글  ");
        schema
            .store()
            .installation_backups()
            .fail(
                BackupKind::Set,
                None,
                &FailedBackup {
                    failed_at: TIME,
                    cause: BackupFailureCause::Failed(reason),
                    detail: detail.clone(),
                    host: Some("a.example".into()),
                    step: None,
                    number: Some(NUMBER),
                },
            )
            .unwrap();
        let result = query(&schema).await;
        assert_eq!(result["refusal"], Value::Null);
        assert_eq!(
            result["lastSetFailure"],
            json!({
                "time": TIME.to_string(), "number": NUMBER.to_string(), "reason": name,
                "host": "a.example", "detail": detail
            })
        );
        assert_eq!(result["lastDeltaFailure"], Value::Null);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // A sequence of completions and failures pins the whole stored answer.
async fn completions_missing_data_failures_and_follow_up_return_exact_stored_values() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        let backups = store.installation_backups();
        backups.observe(&observation(), TIME).unwrap();
        // The first set holds evidence, but has never held the agent's data.
        backups
            .complete(&completion(
                BackupKind::Set,
                NUMBER,
                vec![MissingBackupData {
                    host: "b.example".into(),
                    data: BackupData::InvestigationAgent,
                }],
                true,
            ))
            .unwrap();
        let mut second = completion(
            BackupKind::Set,
            NUMBER + 1,
            vec![
                MissingBackupData {
                    host: "a.example".into(),
                    data: BackupData::Evidence,
                },
                MissingBackupData {
                    host: "b.example".into(),
                    data: BackupData::InvestigationAgent,
                },
            ],
            false,
        );
        second.backup.copying_started_at = TIME + 3;
        second.backup.completed_at = TIME + 4;
        backups.complete(&second).unwrap();
        backups
            .complete(&completion(BackupKind::Delta, u64::MAX, vec![], false))
            .unwrap();
        backups
            .fail(
                BackupKind::Set,
                None,
                &FailedBackup {
                    failed_at: i64::MAX,
                    cause: BackupFailureCause::Failed(BackupFailure::StorageFull),
                    detail: "  host detail\nunchanged\t한글  ".into(),
                    host: Some("a.example".into()),
                    step: None,
                    number: Some(u64::MAX),
                },
            )
            .unwrap();
        backups
            .fail(
                BackupKind::Delta,
                None,
                &FailedBackup {
                    failed_at: i64::MIN,
                    cause: BackupFailureCause::Refused(BackupRefusal::Busy),
                    detail: String::new(),
                    host: None,
                    step: None,
                    number: None,
                },
            )
            .unwrap();
    }
    let result = query(&schema).await;
    assert_eq!(
        result["lastSet"],
        json!({
            "number": (NUMBER + 1).to_string(), "copyStarted": (TIME + 3).to_string(),
            "completed": (TIME + 4).to_string(), "missing": [
                {"host": "a.example", "data": "EVIDENCE", "lastComplete": (TIME + 2).to_string()},
                {"host": "b.example", "data": "INVESTIGATION_AGENT", "lastComplete": null}
            ]
        })
    );
    assert_eq!(
        result["lastDelta"],
        json!({
            "number": u64::MAX.to_string(), "copyStarted": (TIME + 1).to_string(),
            "completed": (TIME + 2).to_string(), "missing": []
        })
    );
    assert_eq!(
        result["lastSetFailure"],
        json!({
            "time": i64::MAX.to_string(), "number": u64::MAX.to_string(), "reason": "STORAGE_FULL",
            "host": "a.example", "detail": "  host detail\nunchanged\t한글  "
        })
    );
    assert_eq!(
        result["lastDeltaFailure"],
        json!({
            "time": i64::MIN.to_string(), "number": null, "reason": "BUSY", "host": null, "detail": ""
        })
    );
    assert_eq!(result["followUpDue"], true);
    schema
        .store()
        .installation_backups()
        .complete(&completion(BackupKind::Set, NUMBER + 2, vec![], true))
        .unwrap();
    assert_eq!(query(&schema).await["followUpDue"], false);
}

#[tokio::test]
async fn only_system_administrators_can_read_observed_or_unobserved_state() {
    let schema = TestSchema::new().await;
    for observed in [false, true] {
        if observed {
            schema
                .store()
                .installation_backups()
                .observe(&observation(), TIME)
                .unwrap();
        }
        for role in [
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            for customers in [None, Some(vec![1])] {
                let response = schema.execute_as_scoped_user(QUERY, role, customers).await;
                assert_eq!(response.errors.len(), 1);
                assert_eq!(response.errors[0].message, "Forbidden");
            }
        }
        query(&schema).await;
    }
}
