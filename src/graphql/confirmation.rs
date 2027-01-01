//! Administrative confirmation of a restored store. All writes use database APIs.
use std::sync::Arc;

use async_graphql::{Context, Enum, ErrorExtensions, ID, Object, Result, SimpleObject};
use review_database::{InvalidSensorMoveTime, SensorAnswer as Answer, Store, UnansweredSensors};
use tracing::{info, warn};

use super::{
    Role, RoleGuard,
    customer_access::{is_member, users_customers},
    customer_deletion_guard::customer_deletion_in_progress,
    store_failure::store_failure,
    timestamp::Timestamp,
};
use crate::{
    confirmation::{ConfirmationMode, Deliveries, ReleaseReply},
    info_with_caller,
    maintenance::MutationAdmission,
};

const CONFIRMATION_MODE_OFF: &str = "CONFIRMATION_MODE_OFF";
const SENSOR_NOT_FOUND: &str = "SENSOR_NOT_FOUND";
const SENSOR_MOVE_BEFORE_BACKUP: &str = "SENSOR_MOVE_BEFORE_BACKUP";
const SENSOR_MOVE_IN_FUTURE: &str = "SENSOR_MOVE_IN_FUTURE";
const CONFIRMATION_RELEASE_IN_PROGRESS: &str = "CONFIRMATION_RELEASE_IN_PROGRESS";
const SENSOR_ANSWER_INVALID: &str = "SENSOR_ANSWER_INVALID";
const CONFIRMATION_SENSORS_UNANSWERED: &str = "CONFIRMATION_SENSORS_UNANSWERED";

#[derive(Default)]
pub(super) struct ConfirmationQuery;
#[derive(Default)]
pub(super) struct ConfirmationMutation;

#[derive(SimpleObject)]
struct RestoreRecord {
    /// When the store was restored.
    restored_at: Timestamp,
    /// When the restored data was taken.
    backup_taken_at: Timestamp,
    /// The store record's mode; the running server keeps its startup mode until restart.
    confirmation_mode: bool,
}

#[derive(Enum, Copy, Clone, Debug, Eq, PartialEq)]
enum SensorAnswerKind {
    /// The restored customer is correct.
    Correct,
    /// The sensor moved to another customer after the backup.
    Moved,
}

#[derive(SimpleObject)]
struct SensorAnswer {
    /// The stored answer.
    kind: SensorAnswerKind,
    /// The optional move time, present only for MOVED answers.
    moved_at: Option<Timestamp>,
}

#[derive(SimpleObject)]
struct SensorConfirmation {
    /// The name given by a node.
    sensor: String,
    /// The customer of the node in the restored data.
    customer_id: ID,
    /// Whether a deletion job has any result other than Succeeded.
    customer_deletion_in_progress: bool,
    /// Null only when the sensor has no stored answer; unreadable answers are errors.
    answer: Option<SensorAnswer>,
}

#[derive(SimpleObject)]
struct MarkedSensor {
    /// The sensor whose ownership is suspended.
    sensor: String,
    /// The customer of its node, rather than an owner of this sensor.
    customer_id: ID,
    /// Since when the sensor has belonged to nobody.
    since: Timestamp,
}

fn timestamp(nanos: i64) -> Result<Timestamp> {
    jiff::Timestamp::from_nanosecond(i128::from(nanos))
        .map(Into::into)
        .map_err(|e| store_failure("cannot decode sensor confirmation time", &e.into()))
}

#[Object]
impl ConfirmationQuery {
    /// The persisted restore record, or null if the store was never restored.
    /// Read errors are errors. Its mode may be off while this server still refuses changes.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn restore_record(&self, ctx: &Context<'_>) -> Result<Option<RestoreRecord>> {
        let store = super::get_store(ctx)?;
        store
            .restore_record()
            .map(|record| {
                record.map(|r| RestoreRecord {
                    restored_at: r.restored_at.into(),
                    backup_taken_at: r.backup_taken_at.into(),
                    confirmation_mode: r.confirmation_mode,
                })
            })
            .map_err(|e| store_failure("cannot read restore record", &e))
    }

    /// Every sensor given by a node, with its restored customer and stored answer.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn sensor_confirmations(&self, ctx: &Context<'_>) -> Result<Vec<SensorConfirmation>> {
        let store = super::get_store(ctx)?;
        store
            .sensor_confirmations()
            .map_err(|e| store_failure("cannot read sensor confirmations", &e))?
            .into_iter()
            .map(|s| {
                Ok(SensorConfirmation {
                    customer_deletion_in_progress: customer_deletion_in_progress(
                        &store,
                        s.customer_id,
                    )
                    .map_err(|e| store_failure("cannot read customer deletion", &e))?,
                    sensor: s.sensor,
                    customer_id: s.customer_id.into(),
                    answer: s
                        .answer
                        .map(|answer| {
                            Ok::<_, async_graphql::Error>(match answer {
                                Answer::Correct => SensorAnswer {
                                    kind: SensorAnswerKind::Correct,
                                    moved_at: None,
                                },
                                Answer::Moved(time) => SensorAnswer {
                                    kind: SensorAnswerKind::Moved,
                                    moved_at: time.map(timestamp).transpose()?,
                                },
                            })
                        })
                        .transpose()?,
                })
            })
            .collect()
    }

    /// Sensors belonging to nobody until their nodes change customer, in either mode.
    /// Security Administrators see only nodes of their customers.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn marked_sensors(&self, ctx: &Context<'_>) -> Result<Vec<MarkedSensor>> {
        let customers = users_customers(ctx)?;
        let store = super::get_store(ctx)?;
        store
            .marked_sensors()
            .map_err(|e| store_failure("cannot read marked sensors", &e))?
            .into_iter()
            .filter(|s| is_member(customers.as_deref(), s.customer_id))
            .map(|s| {
                Ok(MarkedSensor {
                    sensor: s.sensor,
                    customer_id: s.customer_id.into(),
                    since: timestamp(s.since)?,
                })
            })
            .collect()
    }
}

fn coded(code: &str, message: &str) -> async_graphql::Error {
    async_graphql::Error::new(message).extend_with(|_, e| e.set("code", code))
}

/// Classifies the store's refusals, after the store has made the decision.
/// The current database exposes only the invalid-time refusal as a type;
/// its two directions are distinguished here for clients, never validated here.
fn answer_error(store: &Store, answer: Answer, error: &anyhow::Error) -> async_graphql::Error {
    if error.downcast_ref::<InvalidSensorMoveTime>().is_some() {
        let record = match store.restore_record() {
            Ok(Some(record)) => record,
            Ok(None) => {
                return store_failure("missing restore record after refused answer", error);
            }
            Err(e) => return store_failure("cannot classify refused sensor answer", &e),
        };
        let before = matches!(answer, Answer::Moved(Some(time))
            if i128::from(time) < record.backup_taken_at.min(record.restored_at).as_nanosecond());
        return if before {
            coded(
                SENSOR_MOVE_BEFORE_BACKUP,
                "the move time is before the restored data",
            )
        } else {
            coded(SENSOR_MOVE_IN_FUTURE, "the move time is in the future")
        };
    }
    for cause in error.chain() {
        let message = cause.to_string();
        match message.as_str() {
            "confirmation mode is off" | "store was never restored" => {
                return coded(CONFIRMATION_MODE_OFF, "confirmation mode is off");
            }
            "confirmation release is in progress" => {
                return coded(
                    CONFIRMATION_RELEASE_IN_PROGRESS,
                    "confirmation release is in progress",
                );
            }
            _ if message.starts_with("no node gives sensor ") => {
                return coded(SENSOR_NOT_FOUND, "no node gives the sensor");
            }
            _ => (),
        }
    }
    store_failure("cannot answer sensor", error)
}

#[Object]
impl ConfirmationMutation {
    /// Writes or replaces one sensor answer until release. Optional movedAt is used
    /// only for MOVED; CORRECT with a time is refused with `SENSOR_ANSWER_INVALID`.
    /// Store refusals use `CONFIRMATION_MODE_OFF`, `SENSOR_NOT_FOUND`,
    /// `SENSOR_MOVE_BEFORE_BACKUP`, `SENSOR_MOVE_IN_FUTURE` or
    /// `CONFIRMATION_RELEASE_IN_PROGRESS` in extensions.code.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn answer_sensor(
        &self,
        ctx: &Context<'_>,
        sensor: String,
        answer: SensorAnswerKind,
        moved_at: Option<Timestamp>,
    ) -> Result<bool> {
        info_with_caller!(
            ctx,
            "Sensor answer requested for {sensor}: {answer:?}, moved at {moved_at:?}"
        );
        let answer = match (answer, moved_at) {
            (SensorAnswerKind::Correct, None) => Answer::Correct,
            (SensorAnswerKind::Correct, Some(_)) => {
                return Err(coded(
                    SENSOR_ANSWER_INVALID,
                    "a correct answer has no move time",
                ));
            }
            (SensorAnswerKind::Moved, time) => Answer::Moved(
                time.map(|t| i64::try_from(t.as_nanosecond()))
                    .transpose()
                    .map_err(|_| {
                        coded(
                            SENSOR_ANSWER_INVALID,
                            "the move time is outside the supported timestamp range",
                        )
                    })?,
            ),
        };
        let _answers = ctx.data::<ConfirmationMode>()?.answers.lock().await;
        let store = super::get_store(ctx)?;
        store
            .answer_sensor(&sensor, answer)
            .map_err(|e| answer_error(&store, answer, &e))?;
        info_with_caller!(ctx, "Sensor answer saved for {sensor}");
        Ok(true)
    }

    /// Answers CORRECT for unanswered sensors except those of customers being
    /// deleted, and returns the names left out. Existing answers are preserved.
    /// Answer requests are serialized so a concurrent individual answer is
    /// either already present or runs after the bulk confirmation.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn confirm_sensors(&self, ctx: &Context<'_>) -> Result<Vec<String>> {
        info_with_caller!(ctx, "Bulk sensor confirmation requested");
        let _answers = ctx.data::<ConfirmationMode>()?.answers.lock().await;
        let store = super::get_store(ctx)?;
        let record = store
            .restore_record()
            .map_err(|e| store_failure("cannot read restore record", &e))?;
        if !record.is_some_and(|r| r.confirmation_mode) {
            return Err(coded(CONFIRMATION_MODE_OFF, "confirmation mode is off"));
        }
        let sensors = store
            .sensor_confirmations()
            .map_err(|e| store_failure("cannot read sensor confirmations", &e))?;
        let mut omitted = Vec::new();
        for sensor in sensors.into_iter().filter(|s| s.answer.is_none()) {
            if customer_deletion_in_progress(&store, sensor.customer_id)
                .map_err(|e| store_failure("cannot read customer deletion", &e))?
            {
                omitted.push(sensor.sensor);
            } else {
                store
                    .answer_sensor(&sensor.sensor, Answer::Correct)
                    .map_err(|e| answer_error(&store, Answer::Correct, &e))?;
            }
        }
        info_with_caller!(
            ctx,
            "Bulk sensor confirmation completed; omitted sensors: {omitted:?}"
        );
        Ok(omitted)
    }

    /// Applies the stored answers and releases the persisted mode. Idempotent,
    /// including after restart. `CONFIRMATION_SENSORS_UNANSWERED` carries all
    /// unanswered names in extensions.sensors. A failure can be retried.
    /// Work survives disconnects and holds maintenance admission until finished.
    /// On a server started in confirmation mode, the retained release signal
    /// waits for successful response delivery or client departure before notifying
    /// the embedding application to restart. A server started with the mode off
    /// sends no signal. Other changes remain refused until that restart.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn release_confirmation_mode(&self, ctx: &Context<'_>) -> Result<bool> {
        info_with_caller!(ctx, "Confirmation release requested");
        let caller = crate::auth::Caller(ctx.data_opt::<crate::auth::MtlsIdentity>()).to_string();
        let role = ctx
            .data_opt::<RoleGuard>()
            .map(|RoleGuard::Role(role)| *role);
        let mode = ctx.data::<ConfirmationMode>()?;
        let store = Arc::clone(ctx.data::<Arc<std::sync::RwLock<Store>>>()?);
        let admission = ctx
            .data_opt::<MutationAdmission>()
            .and_then(MutationAdmission::share);
        let (id, delivered) = ctx
            .data_opt::<Deliveries>()
            .filter(|_| mode.enabled)
            .map_or_else(
                || {
                    let (sender, receiver) = tokio::sync::oneshot::channel();
                    drop(sender);
                    (String::new(), receiver)
                },
                Deliveries::register,
            );
        if !id.is_empty() {
            ctx.data::<ReleaseReply>()?.set(id);
        }
        let signal = mode.enabled.then(|| mode.signal.clone());
        let (sender, receiver) = tokio::sync::oneshot::channel();
        #[cfg(test)]
        let before_release = mode
            .tasks
            .before_release
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        mode.tasks.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let _admission = admission;
                #[cfg(test)]
                if let Some(before_release) = before_release {
                    before_release()
                        .map_err(|e| store_failure("cannot release confirmation mode", &e))?;
                }
                let store = store
                    .read()
                    .map_err(|_| async_graphql::Error::new("store lock poisoned"))?;
                store.release_confirmation_mode().map_err(|error| {
                    if let Some(unanswered) = error.downcast_ref::<UnansweredSensors>() {
                        coded(
                            CONFIRMATION_SENSORS_UNANSWERED,
                            "sensors still need answers",
                        )
                        .extend_with(|_, e| e.set("sensors", unanswered.sensors.clone()))
                    } else {
                        store_failure("cannot release confirmation mode", &error)
                    }
                })?;
                Ok::<_, async_graphql::Error>(true)
            })
            .await
            .unwrap_or_else(|error| {
                Err(store_failure(
                    "confirmation release worker failed",
                    &error.into(),
                ))
            });
            let succeeded = result.is_ok();
            match &result {
                Ok(_) => info_with_caller!(caller: caller, role: role, "Confirmation release completed"),
                Err(error) => warn!(caller = %caller, role = ?role, "Confirmation release failed: {}", error.message),
            }
            let _ = sender.send(result);
            if succeeded && let Some(signal) = signal {
                let _ = delivered.await;
                signal.send();
            }
        });
        receiver
            .await
            .map_err(|_| async_graphql::Error::new("confirmation release worker stopped"))?
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_graphql::Request;
    use futures::FutureExt;
    use review_database::{Node, NodeProfile, sensor_name};
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        confirmation::{ConfirmationReleaseSignal, ReleaseTasks},
        graphql::TestSchema,
    };

    fn mode(enabled: bool) -> ConfirmationMode {
        ConfirmationMode {
            enabled,
            signal: ConfirmationReleaseSignal::new(),
            tasks: Arc::new(ReleaseTasks::default()),
            answers: Arc::default(),
        }
    }

    fn put_sensor(store: &Store, customer: u32, host: &str) -> String {
        let node = Node {
            id: u32::MAX,
            name: host.to_owned(),
            name_draft: None,
            host_address: None,
            profile: Some(NodeProfile {
                customer_id: customer,
                hostname: host.to_owned(),
                description: String::new(),
            }),
            profile_draft: None,
            agents: vec![review_database::Agent {
                node_id: u32::MAX,
                key: "sensor".to_owned(),
                kind: review_database::AgentKind::Sensor,
                status: review_database::AgentStatus::Enabled,
                config: None,
                draft: None,
                installed_version: None,
                installed_commit: None,
                lifecycle: review_database::Lifecycle::NotInstalled,
                bound_addrs: Vec::new(),
                instance: None,
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            }],
            external_services: Vec::new(),
            creation_time: jiff::Timestamp::now(),
        };
        store.node_map().put(&node).unwrap();
        sensor_name(&node).unwrap()
    }

    fn restored(store: &Store) {
        store
            .record_restore(
                "2026-12-01T00:00:00Z".parse().unwrap(),
                "2026-11-01T00:00:00Z".parse().unwrap(),
            )
            .unwrap();
    }

    fn code(response: &async_graphql::Response) -> Option<String> {
        response
            .errors
            .first()
            .and_then(|e| e.extensions.as_ref())
            .and_then(|e| e.get("code"))
            .and_then(|v| match v {
                async_graphql::Value::String(code) => Some(code.clone()),
                _ => None,
            })
    }

    async fn value(schema: &TestSchema, query: &str) -> Value {
        let response = schema.execute_as_system_admin(query).await;
        assert!(response.errors.is_empty(), "{response:?}");
        response.data.into_json().unwrap()
    }

    #[tokio::test]
    async fn every_schema_mutation_is_refused_except_the_four_startup_exceptions() {
        let schema = TestSchema::new_in_confirmation_mode(mode(true)).await;
        let fields = value(
            &schema,
            r#"{ __type(name: "Mutation") { fields { name } } }"#,
        )
        .await;
        let exceptions = [
            "answerSensor",
            "confirmSensors",
            "setEndpointActiveList",
            "releaseConfirmationMode",
        ];
        let mut found = Vec::new();
        for field in fields["__type"]["fields"].as_array().unwrap() {
            let name = field["name"].as_str().unwrap();
            let response = schema
                .execute_as_system_admin(&format!("mutation {{ alias: {name} }}"))
                .await;
            if exceptions.contains(&name) {
                assert_ne!(
                    code(&response).as_deref(),
                    Some("CONFIRMATION_MODE"),
                    "{name}: {response:?}"
                );
                found.push(name);
            } else {
                assert_eq!(
                    code(&response).as_deref(),
                    Some("CONFIRMATION_MODE"),
                    "{name}: {response:?}"
                );
            }
        }
        assert_eq!(found.len(), exceptions.len());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // Follow one restored store through release and restart.
    async fn restored_state_answers_release_and_marks_are_persistent_and_scoped() {
        let config = mode(true);
        let signal = config.signal.clone();
        let schema = TestSchema::new_in_confirmation_mode(config).await;
        assert_eq!(
            value(&schema, "{ restoreRecord { confirmationMode } }").await,
            json!({"restoreRecord": null})
        );
        let (a, b) = {
            let store = schema.store();
            let a = put_sensor(&store, 1, "a.example.com");
            let b = put_sensor(&store, 2, "b.example.com");
            restored(&store);
            (a, b)
        };
        let record = value(
            &schema,
            "{ restoreRecord { restoredAt backupTakenAt confirmationMode } }",
        )
        .await;
        assert_eq!(
            record["restoreRecord"],
            json!({"restoredAt":"2026-12-01T00:00:00Z", "backupTakenAt":"2026-11-01T00:00:00Z", "confirmationMode":true})
        );
        let refused = schema
            .execute_as_system_admin("mutation { releaseConfirmationMode }")
            .await;
        assert_eq!(
            code(&refused).as_deref(),
            Some("CONFIRMATION_SENSORS_UNANSWERED")
        );
        assert_eq!(
            refused.errors[0]
                .extensions
                .as_ref()
                .unwrap()
                .get("sensors"),
            Some(&async_graphql::value!([a.clone(), b.clone()]))
        );
        assert!(signal.wait().now_or_never().is_none());
        value(
            &schema,
            &format!(r#"mutation {{ answerSensor(sensor: "{a}", answer: CORRECT) }}"#),
        )
        .await;
        value(&schema, &format!(r#"mutation {{ answerSensor(sensor: "{a}", answer: MOVED, movedAt: "2026-11-10T00:00:00Z") }}"#)).await;
        let list = value(&schema, "{ sensorConfirmations { sensor customerId customerDeletionInProgress answer { kind movedAt } } }").await;
        let answered = list["sensorConfirmations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["sensor"] == a)
            .unwrap();
        assert_eq!(answered["answer"]["kind"], "MOVED");
        assert_eq!(
            value(&schema, "mutation { confirmSensors }").await["confirmSensors"],
            json!([])
        );
        assert_eq!(
            schema
                .store()
                .sensor_confirmations()
                .unwrap()
                .into_iter()
                .find(|s| s.sensor == a)
                .unwrap()
                .answer,
            Some(Answer::Moved(Some(1_794_268_800_000_000_000)))
        );
        value(&schema, "mutation { releaseConfirmationMode }").await;
        signal.wait().await;
        value(&schema, "mutation { releaseConfirmationMode }").await;
        assert_eq!(
            value(&schema, "{ restoreRecord { confirmationMode } }").await["restoreRecord"]["confirmationMode"],
            false
        );
        let query = "{ markedSensors { sensor customerId since } }";
        let marks = value(&schema, query).await;
        assert_eq!(
            marks["markedSensors"],
            json!([{"sensor":a,"customerId":"1","since":"2026-11-10T00:00:00Z"}])
        );
        for (customers, count) in [(vec![1], 1), (vec![2], 0), (vec![], 0)] {
            let response = schema
                .execute_as_scoped_user(query, Role::SecurityAdministrator, Some(customers))
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                response.data.into_json().unwrap()["markedSensors"]
                    .as_array()
                    .unwrap()
                    .len(),
                count
            );
        }
        for role in [
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            for query in [
                "{ restoreRecord { confirmationMode } }",
                "{ sensorConfirmations { sensor } }",
                "mutation { confirmSensors }",
                "mutation { releaseConfirmationMode }",
                r#"mutation { answerSensor(sensor: "missing", answer: CORRECT) }"#,
            ] {
                let response = schema
                    .execute_with_guard(query, RoleGuard::Role(role))
                    .await;
                assert_eq!(
                    response.errors.first().unwrap().message,
                    "Forbidden",
                    "{query}: {response:?}"
                );
            }
        }
        assert_eq!(
            code(
                &schema
                    .execute_as_system_admin("mutation { removeNodes(ids: []) }")
                    .await
            )
            .as_deref(),
            Some("CONFIRMATION_MODE")
        );
        for role in [Role::SecurityManager, Role::SecurityMonitor] {
            let response = schema
                .execute_with_guard(query, RoleGuard::Role(role))
                .await;
            assert_eq!(
                response.errors.first().unwrap().message,
                "Forbidden",
                "{response:?}"
            );
        }
        // Close and reopen the store, as after an application restart.
        let TestSchema {
            dir,
            schema: inner,
            store,
            ..
        } = schema;
        drop(inner);
        drop(store);
        let schema = TestSchema::new_in(Arc::new(super::super::MockAgentManager {}), dir).await;
        assert_eq!(value(&schema, query).await, marks);
        let off = mode(false);
        let signal = off.signal.clone();
        let response = schema
            .schema
            .execute(
                Request::new("mutation { releaseConfirmationMode }")
                    .data(off)
                    .data(RoleGuard::Role(Role::SystemAdministrator)),
            )
            .await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert!(signal.wait().now_or_never().is_none());
    }

    #[tokio::test]
    async fn each_answer_refusal_has_its_own_code_and_maintenance_wins() {
        let schema = TestSchema::new_in_confirmation_mode(mode(true)).await;
        let sensor = put_sensor(&schema.store(), 1, "a.example.com");
        let query =
            |answer: &str| format!(r#"mutation {{ answerSensor(sensor: "{sensor}", {answer}) }}"#);
        assert_eq!(
            code(
                &schema
                    .execute_as_system_admin(&query("answer: CORRECT"))
                    .await
            )
            .as_deref(),
            Some("CONFIRMATION_MODE_OFF")
        );
        restored(&schema.store());
        for (answer, expected) in [
            (
                "answer: MOVED, movedAt: \"2026-10-01T00:00:00Z\"",
                "SENSOR_MOVE_BEFORE_BACKUP",
            ),
            (
                "answer: MOVED, movedAt: \"2200-01-01T00:00:00Z\"",
                "SENSOR_MOVE_IN_FUTURE",
            ),
        ] {
            assert_eq!(
                code(&schema.execute_as_system_admin(&query(answer)).await).as_deref(),
                Some(expected)
            );
        }
        assert_eq!(
            code(
                &schema
                    .execute_as_system_admin(
                        r#"mutation { answerSensor(sensor: "missing", answer: CORRECT) }"#
                    )
                    .await
            )
            .as_deref(),
            Some("SENSOR_NOT_FOUND")
        );
        schema.maintenance_gate.close().await;
        for query in [
            query("answer: CORRECT"),
            "mutation { confirmSensors }".into(),
            "mutation { releaseConfirmationMode }".into(),
            "mutation { setEndpointActiveList(activeList: []) }".into(),
            "mutation { removeNodes(ids: []) }".into(),
        ] {
            assert_eq!(
                code(&schema.execute_as_system_admin(&query).await).as_deref(),
                Some("MAINTENANCE")
            );
        }
    }
    #[tokio::test]
    async fn invalid_answer_inputs_preserve_the_answer_and_release_closes_answering() {
        let schema = TestSchema::new_in_confirmation_mode(mode(true)).await;
        let sensor = put_sensor(&schema.store(), 1, "a.example.com");
        restored(&schema.store());
        value(
            &schema,
            &format!(r#"mutation {{ answerSensor(sensor: "{sensor}", answer: MOVED) }}"#),
        )
        .await;
        for input in [
            r#"answer: CORRECT, movedAt: "2026-11-10T00:00:00Z""#,
            r#"answer: MOVED, movedAt: "2500-01-01T00:00:00Z""#,
        ] {
            let response = schema
                .execute_as_system_admin(&format!(
                    r#"mutation {{ answerSensor(sensor: "{sensor}", {input}) }}"#
                ))
                .await;
            assert_eq!(code(&response).as_deref(), Some("SENSOR_ANSWER_INVALID"));
            assert_eq!(
                schema
                    .store()
                    .sensor_confirmations()
                    .unwrap()
                    .first()
                    .unwrap()
                    .answer,
                Some(Answer::Moved(None))
            );
        }
        value(&schema, "mutation { releaseConfirmationMode }").await;
        for query in [
            format!(r#"mutation {{ answerSensor(sensor: "{sensor}", answer: CORRECT) }}"#),
            "mutation { confirmSensors }".to_owned(),
        ] {
            let response = schema.execute_as_system_admin(&query).await;
            assert_eq!(code(&response).as_deref(), Some("CONFIRMATION_MODE_OFF"));
        }
        assert_eq!(
            value(&schema, "{ markedSensors { sensor since } }").await["markedSensors"],
            json!([{"sensor": sensor, "since": "2026-11-01T00:00:00Z"}])
        );
    }

    #[tokio::test]
    async fn bulk_confirmation_preserves_moved_answers_and_omits_deleting_customers() {
        use review_database::CustomerDataDeletionStatus::{Failed, Succeeded};

        use super::super::customer_deletion_guard::test_support::put_job;
        let schema = TestSchema::new_in_confirmation_mode(mode(true)).await;
        let (moved, omitted) = {
            let store = schema.store();
            let moved = put_sensor(&store, 1, "moved.example.com");
            let omitted = put_sensor(&store, 2, "deleting.example.com");
            put_sensor(&store, 3, "correct.example.com");
            put_job(&store, 2, &[], Succeeded, Failed);
            put_job(&store, 3, &[], Succeeded, Succeeded);
            restored(&store);
            store.answer_sensor(&moved, Answer::Moved(None)).unwrap();
            (moved, omitted)
        };
        assert_eq!(
            value(&schema, "mutation { confirmSensors }").await["confirmSensors"],
            json!([omitted])
        );
        let sensors = schema.store().sensor_confirmations().unwrap();
        assert_eq!(
            sensors.iter().find(|s| s.sensor == moved).unwrap().answer,
            Some(Answer::Moved(None))
        );
        assert_eq!(
            sensors.iter().find(|s| s.sensor == omitted).unwrap().answer,
            None
        );
        let list = value(
            &schema,
            "{ sensorConfirmations { sensor customerDeletionInProgress } }",
        )
        .await;
        assert_eq!(
            list["sensorConfirmations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["sensor"] == omitted)
                .unwrap()["customerDeletionInProgress"],
            true
        );
        value(
            &schema,
            &format!(r#"mutation {{ answerSensor(sensor: "{omitted}", answer: CORRECT) }}"#),
        )
        .await;
        value(&schema, "mutation { releaseConfirmationMode }").await;
    }

    #[tokio::test]
    async fn release_survives_disconnect_and_drains_maintenance_while_queries_run() {
        let config = mode(true);
        let tasks = config.tasks.clone();
        let signal = config.signal.clone();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (continue_tx, continue_rx) = std::sync::mpsc::channel();
        *tasks.before_release.lock().unwrap() = Some(Box::new(move || {
            let _ = entered_tx.send(());
            continue_rx.recv().unwrap();
            Ok(())
        }));
        let schema = TestSchema::new_in_confirmation_mode(config).await;
        restored(&schema.store());
        let deliveries = Deliveries::default();
        let mut request = Box::pin(
            schema.schema.execute(
                Request::new("mutation { releaseConfirmationMode }")
                    .data(RoleGuard::Role(Role::SystemAdministrator))
                    .data(deliveries.clone()),
            ),
        );
        tokio::select! {
            response = &mut request => panic!("release finished too early: {response:?}"),
            _ = entered_rx => (),
        }
        let close = schema.maintenance_gate.close();
        tokio::pin!(close);
        assert!(close.as_mut().now_or_never().is_none());
        assert!(signal.wait().now_or_never().is_none());
        value(&schema, "{ restoreRecord { confirmationMode } }").await;
        // Abandon the response while its owned worker is still running.
        drop(request);
        drop(deliveries);
        continue_tx.send(()).unwrap();
        close.await;

        tasks.finish().await;
        signal.wait().await;
    }

    #[tokio::test]
    async fn cancelled_release_signals_while_its_connection_stays_open() {
        let config = mode(true);
        let tasks = config.tasks.clone();
        let signal = config.signal.clone();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (continue_tx, continue_rx) = std::sync::mpsc::channel();
        *tasks.before_release.lock().unwrap() = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            continue_rx.recv().unwrap();
            Ok(())
        }));
        let schema = TestSchema::new_in_confirmation_mode(config).await;
        restored(&schema.store());
        // Connection data outlives an operation cancelled by a WebSocket complete.
        let deliveries = Deliveries::default();
        let mut request = Box::pin(
            schema.schema.execute(
                Request::new("mutation { releaseConfirmationMode }")
                    .data(RoleGuard::Role(Role::SystemAdministrator))
                    .data(deliveries.clone()),
            ),
        );
        tokio::select! {
            response = &mut request => panic!("release finished too early: {response:?}"),
            _ = entered_rx => (),
        }
        drop(request);
        continue_tx.send(()).unwrap();
        let signalled = tokio::time::timeout(std::time::Duration::from_secs(5), signal.wait())
            .await
            .is_ok();
        assert!(
            !schema
                .store()
                .restore_record()
                .unwrap()
                .unwrap()
                .confirmation_mode
        );
        // Clean up even when the regression leaves a delivery pending.
        drop(deliveries);
        tasks.finish().await;
        assert!(
            signalled,
            "a cancelled operation must abandon its release reply"
        );
    }

    #[tokio::test]
    async fn release_signals_only_after_response_delivery_and_can_retry_a_failure() {
        let config = mode(true);
        let tasks = config.tasks.clone();
        let signal = config.signal.clone();
        let schema = TestSchema::new_in_confirmation_mode(config).await;
        restored(&schema.store());
        *tasks.before_release.lock().unwrap() =
            Some(Box::new(|| anyhow::bail!("injected release failure")));
        let response = schema
            .execute_as_system_admin("mutation { releaseConfirmationMode }")
            .await;
        assert_eq!(
            response.errors.first().unwrap().message,
            super::super::store_failure::STORE_FAILURE
        );
        assert!(signal.wait().now_or_never().is_none());
        assert!(
            schema
                .store()
                .restore_record()
                .unwrap()
                .unwrap()
                .confirmation_mode
        );
        let deliveries = Deliveries::default();
        let mut response = schema
            .execute_as_system_admin_with_data(
                "mutation { releaseConfirmationMode }",
                deliveries.clone(),
            )
            .await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert!(signal.wait().now_or_never().is_none());
        let id = response
            .extensions
            .remove(crate::confirmation::DELIVERY_EXTENSION)
            .unwrap();
        let async_graphql::Value::List(ids) = id else {
            panic!("delivery id must be a string")
        };
        for id in ids {
            let async_graphql::Value::String(id) = id else {
                panic!("delivery id must be a string")
            };
            drop(deliveries.take(&id));
        }
        signal.wait().await;
        tasks.finish().await;
    }

    #[tokio::test]
    async fn unreadable_records_answers_and_marks_are_errors() {
        for (key, query) in [
            (
                b"restore record".as_slice(),
                "{ restoreRecord { confirmationMode } }",
            ),
            (
                b"sensor confirmation answers".as_slice(),
                "{ sensorConfirmations { sensor answer { kind } } }",
            ),
            (
                b"sensor ownership marks".as_slice(),
                "{ markedSensors { sensor } }",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let backup = tempfile::tempdir().unwrap();
            {
                let store = Store::new(dir.path(), backup.path(), None).unwrap();
                put_sensor(&store, 1, "a.example.com");
                restored(&store);
            }
            {
                type Db = rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>;
                let path = dir.path().join("states.db");
                let options = rocksdb::Options::default();
                let families = Db::list_cf(&options, &path).unwrap();
                let db = Db::open_cf(&options, &path, families).unwrap();
                db.put_cf(db.cf_handle("meta").unwrap(), key, [0xff])
                    .unwrap();
            }
            let schema = TestSchema::new_in(Arc::new(super::super::MockAgentManager {}), dir).await;
            let response = schema.execute_as_system_admin(query).await;
            super::super::store_failure::test_support::assert_fixed_answer(&response.errors);
        }
    }

    #[tokio::test]
    async fn unreadable_confirmation_metadata_refuses_writes_without_signalling_and_can_be_retried()
    {
        fn replace_metadata(dir: &std::path::Path, key: &[u8], bytes: &[u8]) -> Vec<u8> {
            type Db = rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>;
            let path = dir.join("states.db");
            let options = rocksdb::Options::default();
            let families = Db::list_cf(&options, &path).unwrap();
            let db = Db::open_cf(&options, &path, families).unwrap();
            let family = db.cf_handle("meta").unwrap();
            let previous = db.get_cf(family, key).unwrap().unwrap();
            db.put_cf(family, key, bytes).unwrap();
            previous
        }

        for key in [b"restore record".as_slice(), b"sensor confirmation answers"] {
            let dir = tempfile::tempdir().unwrap();
            let backup = tempfile::tempdir().unwrap();
            let sensor = {
                let store = Store::new(dir.path(), backup.path(), None).unwrap();
                let sensor = put_sensor(&store, 1, "a.example.com");
                restored(&store);
                store.answer_sensor(&sensor, Answer::Moved(None)).unwrap();
                sensor
            };
            let original = replace_metadata(dir.path(), key, &[0xff]);
            let schema = TestSchema::new_in(Arc::new(super::super::MockAgentManager {}), dir).await;
            let config = mode(true);
            let signal = config.signal.clone();
            for query in [
                format!(r#"mutation {{ answerSensor(sensor: "{sensor}", answer: CORRECT) }}"#),
                "mutation { confirmSensors }".to_owned(),
                "mutation { releaseConfirmationMode }".to_owned(),
            ] {
                let response = schema
                    .execute_as_system_admin_with_data(&query, config.clone())
                    .await;
                super::super::store_failure::test_support::assert_fixed_answer(&response.errors);
                config.tasks.finish().await;
                assert!(signal.wait().now_or_never().is_none());
            }
            let TestSchema {
                dir,
                schema: inner,
                store,
                ..
            } = schema;
            drop(inner);
            drop(store);
            replace_metadata(dir.path(), key, &original);
            let schema = TestSchema::new_in(Arc::new(super::super::MockAgentManager {}), dir).await;
            assert!(
                schema
                    .store()
                    .restore_record()
                    .unwrap()
                    .unwrap()
                    .confirmation_mode
            );
            assert_eq!(
                schema
                    .store()
                    .sensor_confirmations()
                    .unwrap()
                    .first()
                    .unwrap()
                    .answer,
                Some(Answer::Moved(None))
            );
            let response = schema
                .execute_as_system_admin_with_data(
                    "mutation { releaseConfirmationMode }",
                    config.clone(),
                )
                .await;
            assert!(response.errors.is_empty(), "{response:?}");
            config.tasks.finish().await;
            signal.wait().await;
            assert!(
                !schema
                    .store()
                    .restore_record()
                    .unwrap()
                    .unwrap()
                    .confirmation_mode
            );
            assert_eq!(
                value(&schema, "{ markedSensors { sensor } }").await["markedSensors"],
                json!([{"sensor": sensor}])
            );
        }
    }

    #[tokio::test]
    async fn confirmation_answer_refuses_replacement_after_release_plan_is_frozen() {
        let dir = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let sensor = {
            let store = Store::new(dir.path(), backup.path(), None).unwrap();
            let sensor = put_sensor(&store, 1, "frozen.example.com");
            restored(&store);
            store.answer_sensor(&sensor, Answer::Moved(None)).unwrap();
            sensor
        };
        {
            type Db = rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>;
            let path = dir.path().join("states.db");
            let options = rocksdb::Options::default();
            let families = Db::list_cf(&options, &path).unwrap();
            let db = Db::open_cf(&options, &path, families).unwrap();
            // The store refuses replacement based on presence, without decoding
            // the plan. Exercise its actual refusal text rather than fabricating it.
            db.put_cf(
                db.cf_handle("meta").unwrap(),
                b"sensor confirmation release",
                [],
            )
            .unwrap();
        }
        let schema = TestSchema::new_in(Arc::new(super::super::MockAgentManager {}), dir).await;
        let response = schema
            .execute_as_system_admin(&format!(
                r#"mutation {{ answerSensor(sensor: "{sensor}", answer: CORRECT) }}"#,
            ))
            .await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
        assert_eq!(
            response.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from(
                CONFIRMATION_RELEASE_IN_PROGRESS
            ))
        );
        assert_eq!(
            schema
                .store()
                .sensor_confirmations()
                .unwrap()
                .first()
                .unwrap()
                .answer,
            Some(Answer::Moved(None))
        );
    }

    #[tokio::test]
    async fn simultaneous_releases_are_idempotent() {
        let config = mode(true);
        let tasks = config.tasks.clone();
        let signal = config.signal.clone();
        let schema = TestSchema::new_in_confirmation_mode(config).await;
        restored(&schema.store());
        let (first, second) = tokio::join!(
            schema.execute_as_system_admin("mutation { releaseConfirmationMode }"),
            schema.execute_as_system_admin("mutation { releaseConfirmationMode }")
        );
        assert!(first.errors.is_empty(), "{first:?}");
        assert!(second.errors.is_empty(), "{second:?}");
        tasks.finish().await;
        signal.wait().await;
        assert!(
            !schema
                .store()
                .restore_record()
                .unwrap()
                .unwrap()
                .confirmation_mode
        );
    }

    #[tokio::test]
    async fn bulk_confirmation_never_overwrites_a_concurrent_individual_answer() {
        let schema = TestSchema::new_in_confirmation_mode(mode(true)).await;
        let sensor = put_sensor(&schema.store(), 1, "a.example.com");
        for bulk_first in [true, false] {
            restored(&schema.store());
            let individual =
                format!(r#"mutation {{ answerSensor(sensor: "{sensor}", answer: MOVED) }}"#);
            let bulk = "mutation { confirmSensors }";
            let (first, second) = if bulk_first {
                (bulk, individual.as_str())
            } else {
                (individual.as_str(), bulk)
            };
            let (first, second) = tokio::join!(
                schema.execute_as_system_admin(first),
                schema.execute_as_system_admin(second)
            );
            assert!(first.errors.is_empty(), "{first:?}");
            assert!(second.errors.is_empty(), "{second:?}");
            assert_eq!(
                schema
                    .store()
                    .sensor_confirmations()
                    .unwrap()
                    .first()
                    .unwrap()
                    .answer,
                Some(Answer::Moved(None))
            );
        }
    }
}
