use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use review_database::{
    IndicatorListEditor, IndicatorListState as State, IndicatorOrigin as Origin,
    IndicatorParseResult, NewIndicatorList, NewIndicatorListVersion,
};
use review_protocol::types::{DetectionModel as Model, IndicatorKind as Kind};
use serde_json::{Value, json};

use super::*;
use crate::backend::{
    IndicatorColumn, IndicatorCompression as Compression, IndicatorCsvHeader as Header,
    IndicatorFormat as Format, IndicatorKindSelection, IndicatorListDefinition,
    IndicatorListMutationError as E, IndicatorRowFilter, IndicatorSafetyCheck as Safety,
    IndicatorSample as Sample, IndicatorSampleDisposition as Disposition,
    IndicatorVersionSummary as Summary,
};
use crate::graphql::TestSchema;
use crate::graphql::logging_test_support::CapturedEvents;

const UNREADABLE_SUMMARY: &[u8] = b"\xff{\"secret-summary-marker\": true";

/// A manager that records every command and delivery and writes nothing.
#[derive(Default)]
struct Recorder {
    commands: Mutex<Vec<IndicatorListCommand>>,
    result: Mutex<Option<Result<String, IndicatorListMutationError>>>,
    pushes: Mutex<Vec<Vec<String>>>,
    fail_push: bool,
}

impl_test_agent_manager! { Recorder {
    async fn mutate_indicator_list(
        &self,
        command: IndicatorListCommand,
    ) -> Result<String, IndicatorListMutationError> {
        let echoed = match &command {
            IndicatorListCommand::Upsert { definition } => definition.list_id.clone(),
            IndicatorListCommand::Remove { list_id }
            | IndicatorListCommand::SetEnabled { list_id, .. }
            | IndicatorListCommand::Rollback { list_id }
            | IndicatorListCommand::ResumeAutoApply { list_id } => list_id.clone(),
            IndicatorListCommand::ApproveVersion { .. } => "owner".to_owned(),
        };
        self.commands.lock().unwrap().push(command);
        self.result.lock().unwrap().clone().unwrap_or(Ok(echoed))
    }

    async fn send_indicator_lists(&self, keys: &[String]) -> anyhow::Result<Vec<String>> {
        self.pushes.lock().unwrap().push(keys.to_vec());
        if self.fail_push {
            anyhow::bail!("delivery failed");
        }
        Ok(vec!["hog@node".to_owned()])
    }
} }

async fn fixture(recorder: Recorder) -> (TestSchema, Arc<Recorder>) {
    let recorder = Arc::new(recorder);
    let schema = TestSchema::new_with_params(recorder.clone(), None).await;
    (schema, recorder)
}

async fn data(schema: &TestSchema, query: &str) -> Value {
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{query}: {:?}", response.errors);
    response.data.into_json().unwrap()
}

/// Asserts `query` fails with one error carrying `code`.
async fn refused(schema: &TestSchema, query: &str, code: &str) -> String {
    let response = schema.execute_as_system_admin(query).await;
    assert_eq!(response.errors.len(), 1, "{query}: {:?}", response.errors);
    assert_eq!(
        response.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from(code)),
        "{query}: {:?}",
        response.errors
    );
    response.errors[0].message.clone()
}

fn time(second: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(second).unwrap()
}

fn summary_bytes(safety: Safety, source_modified_at: Option<jiff::Timestamp>) -> Vec<u8> {
    serde_json::to_vec(&Summary {
        source_modified_at,
        accepted: vec![(Kind::IpNetwork, 10), (Kind::Domain, u64::MAX)],
        discarded: vec![
            ("duplicate".into(), 2),
            ("unsupported kind \"md5\"".into(), u64::MAX),
        ],
        added: 7,
        removed: u64::MAX,
        samples: (0..21)
            .map(|i| Sample {
                kind: Kind::Domain,
                value: format!("d{i:02}.example"),
                disposition: [
                    Disposition::Accepted,
                    Disposition::Added,
                    Disposition::Removed,
                ][i % 3],
            })
            .collect(),
        safety,
        safety_reason: (safety == Safety::IncreaseWarning).then(|| "grew by 60%".into()),
    })
    .unwrap()
}

fn insert_list(store: &Store, id: &str, model: Model, prefilled: bool, state: State) {
    store
        .insert_indicator_list(&NewIndicatorList {
            id,
            name: &format!("{id} name"),
            model,
            score: 0.5,
            prefilled,
            state,
            auto_apply_paused: false,
            definition: b"definition 1",
            definition_approved: true,
        })
        .unwrap();
}

/// Stores a received version under the list's current definition.
fn receive(
    editor: &mut IndicatorListEditor<'_, '_>,
    byte: u8,
    second: i64,
    fetched: bool,
) -> anyhow::Result<u64> {
    let revision = editor.list().fields.current_definition_revision;
    editor.insert_version(&NewIndicatorListVersion {
        version_time: time(second),
        origin: if fetched {
            Origin::Fetch
        } else {
            Origin::Upload
        },
        received_address: fetched.then_some("https://feed.example/list?key=***"),
        original_sha256: [byte; 32],
        definition_revision: revision,
        original: b"original bytes",
    })
}

/// Stores a version and its successful parse; the caller gives it a role in
/// the same change.
fn parsed(
    editor: &mut IndicatorListEditor<'_, '_>,
    byte: u8,
    second: i64,
    summary: &[u8],
) -> anyhow::Result<u64> {
    let id = receive(editor, byte, second, true)?;
    editor.complete_parse(
        id,
        &IndicatorParseResult {
            rulec_version: "0.2.0",
            summary,
            bundle: b"bundle",
        },
    )?;
    Ok(id)
}

struct Ids {
    previous: u64,
    applied: u64,
    pending: u64,
    parsing: u64,
    failed: u64,
    unreadable: u64,
    rejected: u64,
    off_applied: u64,
}

/// Stores the lists the query tests read:
///
/// - `feed`: on, an applied and a previous version, a pending version under
///   a changed, unapproved definition with automatic application paused, a
///   version still parsing and a failed one;
/// - `off_list`: off, keeping its applied and previous versions for
///   re-enablement;
/// - `prefilled`: a prefilled list without versions;
/// - `rejected`: on, an applied version whose summary cannot be read and a
///   rejected version, in a streak of rejections.
fn populate(store: &Store) -> Ids {
    insert_list(store, "feed", Model::ThreatFeedMatch, false, State::Off);
    insert_list(store, "off_list", Model::ThreatFeedMatch, false, State::Off);
    insert_list(store, "prefilled", Model::ThreatFeedMatch, true, State::On);
    insert_list(
        store,
        "rejected",
        Model::AgenticAttackIndicator,
        false,
        State::On,
    );
    let ((previous, applied), _) = store
        .update_indicator_list("feed", |editor| {
            let previous = parsed(editor, 1, 100, &summary_bytes(Safety::Passed, None))?;
            let applied = parsed(
                editor,
                2,
                200,
                &summary_bytes(Safety::IncreaseWarning, Some(time(150))),
            )?;
            let list = editor.list_mut();
            list.state = State::On;
            list.previous_version = Some(previous);
            list.applied_version = Some(applied);
            Ok((previous, applied))
        })
        .unwrap();
    let (pending, _) = store
        .update_indicator_list("feed", |editor| {
            editor.add_definition(b"definition 2")?;
            let pending = parsed(
                editor,
                3,
                300,
                &summary_bytes(Safety::ManualApprovalRequired, None),
            )?;
            let list = editor.list_mut();
            list.pending_version = Some(pending);
            list.auto_apply_paused = true;
            Ok(pending)
        })
        .unwrap();
    let ((parsing, failed), _) = store
        .update_indicator_list("feed", |editor| {
            let failed = receive(editor, 4, 400, false)?;
            editor.fail_parse(failed, "not a gzip stream")?;
            let parsing = receive(editor, 5, 500, false)?;
            Ok((parsing, failed))
        })
        .unwrap();
    let (off_applied, _) = store
        .update_indicator_list("off_list", |editor| {
            let previous = parsed(editor, 6, 600, &summary_bytes(Safety::Passed, None))?;
            let applied = parsed(editor, 7, 700, &summary_bytes(Safety::Passed, None))?;
            let list = editor.list_mut();
            list.previous_version = Some(previous);
            list.applied_version = Some(applied);
            Ok(applied)
        })
        .unwrap();
    let ((unreadable, rejected), _) = store
        .update_indicator_list("rejected", |editor| {
            let unreadable = parsed(editor, 8, 800, UNREADABLE_SUMMARY)?;
            let rejected = parsed(editor, 9, 900, &summary_bytes(Safety::Rejected, None))?;
            let list = editor.list_mut();
            list.applied_version = Some(unreadable);
            list.rejected_version = Some(rejected);
            list.first_rejection_at = Some(time(950));
            Ok((unreadable, rejected))
        })
        .unwrap();
    Ids {
        previous,
        applied,
        pending,
        parsing,
        failed,
        unreadable,
        rejected,
        off_applied,
    }
}

const VERSION_FIELDS: &str = "id listId versionTime origin receivedAddress originalSha256 definitionRevision rulecVersion state failureReason summary { sourceModifiedAt accepted { kind count } discarded { reason count } added removed samples { kind value disposition } safety safetyReason }";

fn lists_query() -> String {
    format!(
        "{{indicatorLists {{id name model score prefilled currentDefinitionRevision approvedDefinitionRevision state autoApplyPaused firstRejectionAt appliedVersion {{{VERSION_FIELDS}}} previousVersion {{id state}} pendingVersion {{id state definitionRevision}} rejectedVersion {{id state summary {{safety}}}} parsingVersions {{id state summary {{added}}}} failedVersion {{id state failureReason summary {{added}}}} versions {{id state}}}}}}"
    )
}

fn expected_summary(safety: &str, source_modified_at: Option<jiff::Timestamp>) -> Value {
    let dispositions = ["ACCEPTED", "ADDED", "REMOVED"];
    json!({
        "sourceModifiedAt": source_modified_at.map(|t| t.to_string()),
        "accepted": [{"kind":"IP_NETWORK","count":"10"},{"kind":"DOMAIN","count":u64::MAX.to_string()}],
        "discarded": [{"reason":"duplicate","count":"2"},{"reason":"unsupported kind \"md5\"","count":u64::MAX.to_string()}],
        "added": "7",
        "removed": u64::MAX.to_string(),
        "samples": (0..20).map(|i| json!({"kind":"DOMAIN","value":format!("d{i:02}.example"),"disposition":dispositions[i % 3]})).collect::<Vec<_>>(),
        "safety": safety,
        "safetyReason": (safety == "INCREASE_WARNING").then_some("grew by 60%"),
    })
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture covers every list and version state.
async fn both_read_roles_see_states_revisions_summaries_and_failures() {
    let (schema, _) = fixture(Recorder::default()).await;
    let ids = populate(&schema.store());
    let query = lists_query();
    for role in [Role::SystemAdministrator, Role::SecurityAdministrator] {
        let response = schema.execute_as_scoped_user(&query, role, None).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let result = response.data.into_json().unwrap();
        let lists = result["indicatorLists"].as_array().unwrap();
        let names: Vec<_> = lists.iter().map(|list| &list["id"]).collect();
        assert_eq!(names, ["feed", "off_list", "prefilled", "rejected"]);

        let feed = &lists[0];
        assert_eq!(
            feed["appliedVersion"],
            json!({
                "id": ids.applied.to_string(),
                "listId": "feed",
                "versionTime": time(200).to_string(),
                "origin": "FETCH",
                "receivedAddress": "https://feed.example/list?key=***",
                "originalSha256": "02".repeat(32),
                "definitionRevision": "1",
                "rulecVersion": "0.2.0",
                "state": "APPLIED",
                "failureReason": null,
                "summary": expected_summary("INCREASE_WARNING", Some(time(150))),
            })
        );
        // The applied content keeps its approved definition while a pending
        // version waits under the changed, unapproved one.
        for (field, value) in [
            ("name", json!("feed name")),
            ("model", json!("THREAT_FEED_MATCH")),
            ("score", json!(0.5)),
            ("prefilled", json!(false)),
            ("currentDefinitionRevision", json!("2")),
            ("approvedDefinitionRevision", json!("1")),
            ("state", json!("ON")),
            ("autoApplyPaused", json!(true)),
            ("firstRejectionAt", Value::Null),
            (
                "previousVersion",
                json!({"id":ids.previous.to_string(),"state":"PREVIOUS"}),
            ),
            (
                "pendingVersion",
                json!({"id":ids.pending.to_string(),"state":"PENDING_APPROVAL","definitionRevision":"2"}),
            ),
            ("rejectedVersion", Value::Null),
            (
                "parsingVersions",
                json!([{"id":ids.parsing.to_string(),"state":"PARSING","summary":null}]),
            ),
            (
                "failedVersion",
                json!({"id":ids.failed.to_string(),"state":"FAILED","failureReason":"not a gzip stream","summary":null}),
            ),
            (
                "versions",
                json!([
                    {"id":ids.parsing.to_string(),"state":"PARSING"},
                    {"id":ids.failed.to_string(),"state":"FAILED"},
                    {"id":ids.pending.to_string(),"state":"PENDING_APPROVAL"},
                    {"id":ids.applied.to_string(),"state":"APPLIED"},
                    {"id":ids.previous.to_string(),"state":"PREVIOUS"},
                ]),
            ),
        ] {
            assert_eq!(feed[field], value, "{field}");
        }

        // An off list keeps the versions re-enabling it makes pending.
        let off = &lists[1];
        assert_eq!(off["state"], "OFF");
        assert_eq!(off["appliedVersion"]["id"], ids.off_applied.to_string());
        assert_eq!(off["previousVersion"]["state"], "PREVIOUS");

        let prefilled = &lists[2];
        assert_eq!(prefilled["prefilled"], true);
        assert_eq!(prefilled["appliedVersion"], Value::Null);
        assert_eq!(prefilled["versions"], json!([]));

        let rejected = &lists[3];
        assert_eq!(rejected["model"], "AGENTIC_ATTACK_INDICATOR");
        assert_eq!(rejected["firstRejectionAt"], time(950).to_string());
        assert_eq!(
            rejected["rejectedVersion"],
            json!({"id":ids.rejected.to_string(),"state":"REJECTED","summary":{"safety":"REJECTED"}})
        );
        assert_eq!(rejected["appliedVersion"]["id"], ids.unreadable.to_string());
        assert_eq!(rejected["appliedVersion"]["summary"], Value::Null);
    }
    for role in [Role::SecurityManager, Role::SecurityMonitor] {
        for query in [query.as_str(), "{indicatorListVersion(id:\"1\"){id}}"] {
            let response = schema.execute_as_scoped_user(query, role, None).await;
            assert_eq!(response.errors.len(), 1, "{role:?}");
            assert_eq!(response.errors[0].message, "Forbidden");
        }
    }
}

#[tokio::test]
async fn a_version_reads_by_id_and_bad_ids_are_refused() {
    let (schema, _) = fixture(Recorder::default()).await;
    let ids = populate(&schema.store());
    let version = data(
        &schema,
        &format!(
            "{{indicatorListVersion(id:\"{}\"){{{VERSION_FIELDS}}}}}",
            ids.pending
        ),
    )
    .await;
    assert_eq!(
        version["indicatorListVersion"],
        json!({
            "id": ids.pending.to_string(),
            "listId": "feed",
            "versionTime": time(300).to_string(),
            "origin": "FETCH",
            "receivedAddress": "https://feed.example/list?key=***",
            "originalSha256": "03".repeat(32),
            "definitionRevision": "2",
            "rulecVersion": "0.2.0",
            "state": "PENDING_APPROVAL",
            "failureReason": null,
            "summary": expected_summary("MANUAL_APPROVAL_REQUIRED", None),
        })
    );
    let parsing = data(
        &schema,
        &format!(
            "{{indicatorListVersion(id:\"{}\"){{origin receivedAddress rulecVersion state summary {{added}}}}}}",
            ids.parsing
        ),
    )
    .await;
    assert_eq!(
        parsing["indicatorListVersion"],
        json!({"origin":"UPLOAD","receivedAddress":null,"rulecVersion":null,"state":"PARSING","summary":null})
    );
    assert_eq!(
        data(&schema, "{indicatorListVersion(id:\"999999\"){id}}").await,
        json!({"indicatorListVersion": null})
    );
    for id in ["", "abc", "-1", "+1", " 1", "18446744073709551616"] {
        let response = schema
            .execute_as_system_admin(&format!("{{indicatorListVersion(id:\"{id}\"){{id}}}}"))
            .await;
        assert_eq!(response.errors.len(), 1, "{id}");
    }
}

#[tokio::test]
async fn an_unreadable_summary_is_null_and_logged_without_its_bytes() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_summary_is_null_and_logged_without_its_bytes",
    ) {
        return;
    }
    let (schema, _) = fixture(Recorder::default()).await;
    let ids = populate(&schema.store());
    let (events, _guard) = CapturedEvents::start();
    let response = schema
        .execute_as_system_admin(&format!(
            "{{indicatorListVersion(id:\"{}\"){{id summary {{added}}}}}}",
            ids.unreadable
        ))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap()["indicatorListVersion"],
        json!({"id": ids.unreadable.to_string(), "summary": null})
    );
    assert_eq!(
        events.messages(),
        ["an indicator list version has an unreadable summary"]
    );
    let rendered = events.rendered();
    assert!(rendered.contains(&ids.unreadable.to_string()));
    assert!(!rendered.contains("secret-summary-marker"), "{rendered}");
}

/// Returns every list, every version and the push revision, to show a
/// command wrote nothing.
fn snapshot(
    schema: &TestSchema,
) -> (
    Vec<database::IndicatorList>,
    Vec<Vec<database::IndicatorListVersion>>,
    u64,
) {
    let store = schema.store();
    let lists = store.indicator_lists().unwrap();
    let versions = lists
        .iter()
        .map(|list| store.indicator_list_versions(list.id()).unwrap())
        .collect();
    (lists, versions, store.indicator_push_revision().unwrap())
}

const UPSERT: &str = "mutation {upsertIndicatorList(definition:{listId:\"new\",name:\"New list\",score:0.25,definition:{compression:GZIP,format:CSV,csvDelimiter:\";\",csvHeader:FIRST_ROW,valueColumn:{name:\"ioc\"},kindMapping:{column:{name:\"type\"},values:[{sourceType:\"ip\",kind:IP_NETWORK},{sourceType:\"domain\",kind:DOMAIN},{sourceType:\"url\",kind:URL},{sourceType:\"ja3\",kind:JA3}]},rowFilter:{column:{number:3},exclude:[\"benign\",\"test\",\"benign\"]}}})}";

fn mutations(version_id: u64) -> Vec<(String, IndicatorListCommand, &'static str)> {
    vec![
        (
            UPSERT.to_owned(),
            IndicatorListCommand::Upsert {
                definition: IndicatorListUpsert {
                    list_id: "new".into(),
                    name: "New list".into(),
                    score: 0.25,
                    definition: Some(IndicatorListDefinition {
                        compression: Compression::Gzip,
                        format: Format::Csv {
                            delimiter: b';',
                            header: Header::FirstRow,
                            value: IndicatorColumn::Name("ioc".into()),
                        },
                        kind: IndicatorKindSelection::Mapping {
                            column: IndicatorColumn::Name("type".into()),
                            values: BTreeMap::from([
                                ("ip".into(), Kind::IpNetwork),
                                ("domain".into(), Kind::Domain),
                                ("url".into(), Kind::Url),
                                ("ja3".into(), Kind::Ja3),
                            ]),
                        },
                        row_filter: Some(IndicatorRowFilter {
                            column: IndicatorColumn::Number(3),
                            exclude: BTreeSet::from(["benign".into(), "test".into()]),
                        }),
                    }),
                },
            },
            "new",
        ),
        (
            "mutation {upsertIndicatorList(definition:{listId:\"prefilled\",name:\"Renamed\",score:1})}"
                .to_owned(),
            IndicatorListCommand::Upsert {
                definition: IndicatorListUpsert {
                    list_id: "prefilled".into(),
                    name: "Renamed".into(),
                    score: 1.0,
                    definition: None,
                },
            },
            "prefilled",
        ),
        (
            "mutation {removeIndicatorList(list:\"feed\")}".to_owned(),
            IndicatorListCommand::Remove {
                list_id: "feed".into(),
            },
            "feed",
        ),
        (
            "mutation {setIndicatorListEnabled(list:\"off_list\",enabled:true)}".to_owned(),
            IndicatorListCommand::SetEnabled {
                list_id: "off_list".into(),
                enabled: true,
            },
            "off_list",
        ),
        (
            "mutation {setIndicatorListEnabled(list:\"prefilled\",enabled:false)}".to_owned(),
            IndicatorListCommand::SetEnabled {
                list_id: "prefilled".into(),
                enabled: false,
            },
            "prefilled",
        ),
        (
            format!("mutation {{approveIndicatorListVersion(versionId:\"{version_id}\")}}"),
            IndicatorListCommand::ApproveVersion { version_id },
            "owner",
        ),
        (
            "mutation {rollbackIndicatorList(list:\"feed\")}".to_owned(),
            IndicatorListCommand::Rollback {
                list_id: "feed".into(),
            },
            "feed",
        ),
        (
            "mutation {resumeIndicatorListAutoApply(list:\"feed\")}".to_owned(),
            IndicatorListCommand::ResumeAutoApply {
                list_id: "feed".into(),
            },
            "feed",
        ),
    ]
}

fn field_of(query: &str) -> &str {
    let start = query.find('{').unwrap() + 1;
    let end = query.find('(').unwrap();
    &query[start..end]
}

#[tokio::test]
async fn each_mutation_sends_its_command_returns_the_list_id_and_requests_a_push() {
    for fail_push in [false, true] {
        let (schema, recorder) = fixture(Recorder {
            fail_push,
            ..Recorder::default()
        })
        .await;
        let ids = populate(&schema.store());
        let before = snapshot(&schema);
        for (index, (query, command, list_id)) in mutations(ids.pending).into_iter().enumerate() {
            // A failed delivery does not fail the committed command.
            let result = data(&schema, &query).await;
            assert_eq!(result, json!({ field_of(&query): list_id }), "{query}");
            assert_eq!(recorder.commands.lock().unwrap().last(), Some(&command));
            assert_eq!(recorder.pushes.lock().unwrap().len(), index + 1);
        }
        assert!(recorder.pushes.lock().unwrap().iter().all(Vec::is_empty));
        // The resolvers wrote nothing themselves.
        assert_eq!(snapshot(&schema), before);
    }
}

#[tokio::test]
async fn every_refusal_maps_to_its_code_and_requests_no_push() {
    let (schema, recorder) = fixture(Recorder::default()).await;
    let ids = populate(&schema.store());
    let before = snapshot(&schema);
    for (error, code) in [
        (E::UnknownList, "UNKNOWN_INDICATOR_LIST"),
        (E::UnknownVersion, "UNKNOWN_INDICATOR_VERSION"),
        (E::InvalidState, "INVALID_INDICATOR_STATE"),
        (E::InvalidDefinition, "INVALID_INDICATOR_DEFINITION"),
        (E::ProtectedList, "PROTECTED_INDICATOR_LIST"),
        (E::Unavailable, "INDICATOR_BACKEND_UNAVAILABLE"),
    ] {
        *recorder.result.lock().unwrap() = Some(Err(error));
        for (query, command, _) in mutations(ids.pending) {
            let message = refused(&schema, &query, code).await;
            assert_eq!(message, error.to_string());
            assert_eq!(recorder.commands.lock().unwrap().last(), Some(&command));
        }
    }
    assert!(recorder.pushes.lock().unwrap().is_empty());
    assert_eq!(snapshot(&schema), before);

    // Without an implementation every command is refused explicitly.
    let schema = TestSchema::new().await;
    for (query, _, _) in mutations(1) {
        refused(&schema, &query, "INDICATOR_BACKEND_UNAVAILABLE").await;
    }
}

#[tokio::test]
async fn protected_lists_are_refused_before_any_command_or_push() {
    let (schema, recorder) = fixture(Recorder::default()).await;
    populate(&schema.store());
    let definition = "definition:{compression:NONE,format:LINES,kind:DOMAIN}";
    let refusals = [
        "mutation {removeIndicatorList(list:\"prefilled\")}".to_owned(),
        // By id, whether or not the list is stored yet.
        "mutation {removeIndicatorList(list:\"agentic_attack_indicators\")}".to_owned(),
        format!(
            "mutation {{upsertIndicatorList(definition:{{listId:\"prefilled\",name:\"n\",score:0.5,{definition}}})}}"
        ),
        format!(
            "mutation {{upsertIndicatorList(definition:{{listId:\"agentic_attack_indicators\",name:\"n\",score:0.5,{definition}}})}}"
        ),
        "mutation {setIndicatorListEnabled(list:\"agentic_attack_indicators\",enabled:true)}"
            .to_owned(),
        "mutation {setIndicatorListEnabled(list:\"agentic_attack_indicators\",enabled:false)}"
            .to_owned(),
    ];
    let check = async |schema: &TestSchema| {
        for query in &refusals {
            let message = refused(schema, query, "PROTECTED_INDICATOR_LIST").await;
            assert_eq!(message, E::ProtectedList.to_string());
        }
    };
    check(&schema).await;
    insert_list(
        &schema.store(),
        AGENTIC_ATTACK_INDICATOR_LIST_ID,
        Model::AgenticAttackIndicator,
        false,
        State::Off,
    );
    let before = snapshot(&schema);
    check(&schema).await;
    assert!(recorder.commands.lock().unwrap().is_empty());
    assert!(recorder.pushes.lock().unwrap().is_empty());
    assert_eq!(snapshot(&schema), before);

    // Name and score changes of protected lists, and ids that are not
    // stored, pass to the manager, which decides.
    for query in [
        "mutation {upsertIndicatorList(definition:{listId:\"agentic_attack_indicators\",name:\"n\",score:0.5})}".to_owned(),
        format!(
            "mutation {{upsertIndicatorList(definition:{{listId:\"unknown\",name:\"n\",score:0.5,{definition}}})}}"
        ),
        "mutation {removeIndicatorList(list:\"unknown\")}".to_owned(),
        "mutation {setIndicatorListEnabled(list:\"unknown\",enabled:true)}".to_owned(),
        "mutation {rollbackIndicatorList(list:\"agentic_attack_indicators\")}".to_owned(),
    ] {
        data(&schema, &query).await;
    }
    assert_eq!(recorder.commands.lock().unwrap().len(), 5);
}

fn upsert_with(fields: &str) -> String {
    format!(
        "mutation {{upsertIndicatorList(definition:{{listId:\"new\",name:\"n\",score:0.5,definition:{{{fields}}}}})}}"
    )
}

#[tokio::test]
async fn invalid_registrations_are_refused_before_the_manager() {
    let (schema, recorder) = fixture(Recorder::default()).await;
    let mut queries: Vec<String> = [
        // User-Agent, fixed or through a mapping.
        "compression:NONE,format:LINES,kind:USER_AGENT",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,valueColumn:{name:\"v\"},kindMapping:{column:{name:\"t\"},values:[{sourceType:\"ip\",kind:IP_NETWORK},{sourceType:\"ua\",kind:USER_AGENT}]}",
        // Structures rulec refuses.
        "compression:NONE,format:LINES,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:LINES,kind:DOMAIN,rowFilter:{column:{number:1},exclude:[\"x\"]}",
        "compression:NONE,format:LINES,kindMapping:{column:{number:1},values:[{sourceType:\"d\",kind:DOMAIN}]}",
        "compression:NONE,format:JSON_LINES,valueColumn:{number:2},kind:DOMAIN",
        "compression:NONE,format:JSON_LINES,valueColumn:{name:\"\"},kind:DOMAIN",
        "compression:NONE,format:JSON_LINES,valueColumn:{name:\"v\"},kindMapping:{column:{number:2},values:[{sourceType:\"d\",kind:DOMAIN}]}",
        "compression:NONE,format:JSON_LINES,valueColumn:{name:\"v\"},kind:DOMAIN,rowFilter:{column:{number:2},exclude:[\"x\"]}",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,valueColumn:{number:0},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,valueColumn:{number:-1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:NONE,valueColumn:{name:\"v\"},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:NONE,valueColumn:{number:1},kind:DOMAIN,rowFilter:{column:{name:\"c\"},exclude:[\"x\"]}",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,valueColumn:{name:\"\"},kind:DOMAIN",
        // CSV settings.
        "compression:NONE,format:CSV,csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\",\",valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\"\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\",;\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\"é\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\"\\\"\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\"#\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\"\\n\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\"\\r\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:CSV,csvDelimiter:\"\\u0000\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN",
        "compression:NONE,format:LINES,csvDelimiter:\",\",kind:DOMAIN",
        "compression:NONE,format:JSON_LINES,csvHeader:NONE,valueColumn:{name:\"v\"},kind:DOMAIN",
        "compression:NONE,format:JSON_LINES,kind:DOMAIN",
        // Kind selection.
        "compression:NONE,format:LINES",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,valueColumn:{number:1},kind:DOMAIN,kindMapping:{column:{number:2},values:[{sourceType:\"d\",kind:DOMAIN}]}",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,valueColumn:{number:1},kindMapping:{column:{number:2},values:[]}",
        "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,valueColumn:{number:1},kindMapping:{column:{number:2},values:[{sourceType:\"d\",kind:DOMAIN},{sourceType:\"d\",kind:URL}]}",
    ]
    .into_iter()
    .map(upsert_with)
    .collect();
    for (id, name, score) in [
        ("", "n", "0.5"),
        ("new", "", "0.5"),
        ("new", "n", "-0.000001"),
        ("new", "n", "1.0000001"),
        ("new", "n", "-1"),
        ("new", "n", "2"),
        ("new", "n", "1e300"),
    ] {
        queries.push(format!(
            "mutation {{upsertIndicatorList(definition:{{listId:\"{id}\",name:\"{name}\",score:{score},definition:{{compression:NONE,format:LINES,kind:DOMAIN}}}})}}"
        ));
    }
    for query in &queries {
        let message = refused(&schema, query, "INVALID_INDICATOR_DEFINITION").await;
        assert!(
            message.starts_with("the indicator list definition is invalid: "),
            "{message}"
        );
    }
    // An unparsable version id refers to no version.
    for id in ["abc", "-1", "", "18446744073709551616"] {
        refused(
            &schema,
            &format!("mutation {{approveIndicatorListVersion(versionId:\"{id}\")}}"),
            "UNKNOWN_INDICATOR_VERSION",
        )
        .await;
    }
    assert!(recorder.commands.lock().unwrap().is_empty());
    assert!(recorder.pushes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn valid_registrations_convert_one_to_one() {
    let (schema, recorder) = fixture(Recorder::default()).await;
    for (fields, score, expected_score, definition) in [
        (
            "compression:NONE,format:LINES,kind:IP_NETWORK",
            "0",
            0.0,
            IndicatorListDefinition {
                compression: Compression::None,
                format: Format::Lines,
                kind: IndicatorKindSelection::Fixed(Kind::IpNetwork),
                row_filter: None,
            },
        ),
        (
            "compression:ZIP,format:CSV,csvDelimiter:\"\\t\",csvHeader:NONE,valueColumn:{number:2},kind:JA3,rowFilter:{column:{number:4},exclude:[\"\"]}",
            "1",
            1.0,
            IndicatorListDefinition {
                compression: Compression::Zip,
                format: Format::Csv {
                    delimiter: b'\t',
                    header: Header::None,
                    value: IndicatorColumn::Number(2),
                },
                kind: IndicatorKindSelection::Fixed(Kind::Ja3),
                row_filter: Some(IndicatorRowFilter {
                    column: IndicatorColumn::Number(4),
                    exclude: BTreeSet::from([String::new()]),
                }),
            },
        ),
        (
            "compression:GZIP,format:JSON_LINES,valueColumn:{name:\"ioc\"},kindMapping:{column:{name:\"type\"},values:[{sourceType:\"Url\",kind:URL},{sourceType:\"url\",kind:URL}]},rowFilter:{column:{name:\"status\"},exclude:[\"offline\"]}",
            "0.75",
            0.75,
            IndicatorListDefinition {
                compression: Compression::Gzip,
                format: Format::JsonLines {
                    value: "ioc".into(),
                },
                kind: IndicatorKindSelection::Mapping {
                    column: IndicatorColumn::Name("type".into()),
                    values: BTreeMap::from([("Url".into(), Kind::Url), ("url".into(), Kind::Url)]),
                },
                row_filter: Some(IndicatorRowFilter {
                    column: IndicatorColumn::Name("status".into()),
                    exclude: BTreeSet::from(["offline".into()]),
                }),
            },
        ),
    ] {
        data(
            &schema,
            &format!(
                "mutation {{upsertIndicatorList(definition:{{listId:\"new\",name:\"n\",score:{score},definition:{{{fields}}}}})}}"
            ),
        )
        .await;
        assert_eq!(
            recorder.commands.lock().unwrap().last(),
            Some(&IndicatorListCommand::Upsert {
                definition: IndicatorListUpsert {
                    list_id: "new".into(),
                    name: "n".into(),
                    score: expected_score,
                    definition: Some(definition),
                }
            })
        );
    }
}

/// A general list holds file SHA-256 hashes, fixed or mapped.
#[tokio::test]
async fn sha256_registrations_convert_one_to_one() {
    let (schema, recorder) = fixture(Recorder::default()).await;
    for (fields, score, expected_score, definition) in [
        (
            "compression:NONE,format:LINES,kind:SHA256",
            "0.5",
            0.5,
            IndicatorListDefinition {
                compression: Compression::None,
                format: Format::Lines,
                kind: IndicatorKindSelection::Fixed(Kind::Sha256),
                row_filter: None,
            },
        ),
        (
            "compression:NONE,format:CSV,csvDelimiter:\",\",csvHeader:FIRST_ROW,valueColumn:{name:\"ioc\"},kindMapping:{column:{name:\"type\"},values:[{sourceType:\"sha256\",kind:SHA256},{sourceType:\"ip\",kind:IP_NETWORK}]}",
            "0.5",
            0.5,
            IndicatorListDefinition {
                compression: Compression::None,
                format: Format::Csv {
                    delimiter: b',',
                    header: Header::FirstRow,
                    value: IndicatorColumn::Name("ioc".into()),
                },
                kind: IndicatorKindSelection::Mapping {
                    column: IndicatorColumn::Name("type".into()),
                    values: BTreeMap::from([
                        ("sha256".into(), Kind::Sha256),
                        ("ip".into(), Kind::IpNetwork),
                    ]),
                },
                row_filter: None,
            },
        ),
    ] {
        data(
            &schema,
            &format!(
                "mutation {{upsertIndicatorList(definition:{{listId:\"new\",name:\"n\",score:{score},definition:{{{fields}}}}})}}"
            ),
        )
        .await;
        assert_eq!(
            recorder.commands.lock().unwrap().last(),
            Some(&IndicatorListCommand::Upsert {
                definition: IndicatorListUpsert {
                    list_id: "new".into(),
                    name: "n".into(),
                    score: expected_score,
                    definition: Some(definition),
                }
            })
        );
    }
}

#[tokio::test]
async fn only_a_system_administrator_runs_commands() {
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        let (schema, recorder) = fixture(Recorder::default()).await;
        for (query, _, _) in mutations(1) {
            let response = schema.execute_as_scoped_user(&query, role, None).await;
            assert_eq!(response.errors.len(), 1, "{role:?}: {query}");
            assert_eq!(response.errors[0].message, "Forbidden");
        }
        assert!(recorder.commands.lock().unwrap().is_empty());
        assert!(recorder.pushes.lock().unwrap().is_empty());
    }
}

#[test]
fn the_backend_contract_documents_its_state_and_revision_guarantees() {
    const BACKEND: &str = include_str!("../../backend.rs");
    for guarantee in [
        "commits atomically with the increment of the push revision",
        "A refused command\n    /// changes no state and no revision.",
        "A no-op command, and registering a list,\n    /// leave the revision unchanged.",
        "enabling an off list immediately makes\n    /// its retained applied, or else previous, version pending",
        "a\n    /// changed definition is reparsed into a pending version while the\n    /// applied version keeps its content and approved definition until\n    /// approval.",
        "Without an applied archive, the list\n    /// waits for the next ingestion.",
        "the receiver must store\n    /// nothing on the stream's single error item",
        "atomically before this returns `Ok(true)`",
    ] {
        assert!(BACKEND.contains(guarantee), "{guarantee}");
    }
}

mod manual;
