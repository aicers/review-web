use std::sync::RwLock;

use super::*;
use crate::backend::{
    IndicatorCheck as Check, IndicatorCheckRefusal as Refusal,
    ManualIndicatorsReplaceOutcome as Outcome,
};

#[derive(Default)]
struct ManualManager {
    store: Mutex<Option<Arc<RwLock<Store>>>>,
    entries: Mutex<Vec<backend::ManualIndicator>>,
    checks: Mutex<Vec<backend::IndicatorCheckInput>>,
    commands: Mutex<Vec<IndicatorListCommand>>,
    pushes: Mutex<usize>,
    fail_push: bool,
    unavailable: bool,
    /// Answers `UnknownList` when told to turn on or off a list that is not
    /// stored, instead of accepting the command.
    refuses_unstored: bool,
}

fn answers() -> Vec<Check> {
    [
        None,
        Some(Refusal::KindMismatch),
        Some(Refusal::TooBroad),
        Some(Refusal::ForbiddenNetwork),
        Some(Refusal::ForbiddenDomain),
    ]
    .into_iter()
    .map(|refusal| Check {
        values: if refusal.is_none() {
            vec!["10.0.0.0/24".into(), "10.0.1.0/25".into()]
        } else {
            Vec::new()
        },
        refusal,
    })
    .collect()
}

impl_test_agent_manager! { ManualManager {
    async fn check_indicators(&self, inputs: &[backend::IndicatorCheckInput]) -> anyhow::Result<Vec<Check>> {
        *self.checks.lock().unwrap() = inputs.to_vec();
        if self.unavailable { anyhow::bail!("private indicator error"); }
        Ok(answers().into_iter().take(inputs.len()).collect())
    }
    async fn replace_manual_indicators(&self, revision:u64, entries:&[backend::ManualIndicator]) -> anyhow::Result<Outcome> {
        *self.entries.lock().unwrap() = entries.to_vec();
        if self.unavailable { anyhow::bail!("private indicator error"); }
        let store=self.store.lock().unwrap();
        let store=store.as_ref().unwrap().read().unwrap();
        let id=MANUAL_INDICATOR_LIST_ID;
        if let Some(stored)=store.indicator_list(id)?.and_then(|list|list.manual_revision()) && stored>revision {
            return Ok(Outcome::Stale { stored });
        }
        if store.indicator_list(id)?.is_none() { insert_list(&store,id,Model::ThreatFeedMatch,true,State::On); }
        store.update_indicator_list(id,|editor| {
            let version=editor.insert_version(&NewIndicatorListVersion {
                version_time:time(100), origin:Origin::Manual, received_address:None, original_sha256:[1;32], definition_revision:1, original:b"manual entries",
            })?;
            editor.record_manual_revision(revision)?;
            editor.complete_parse(version,&IndicatorParseResult { rulec_version:"test",summary:&summary_bytes(Safety::Skipped,None),bundle:b"manual" })?;
            let list=editor.list_mut(); list.previous_version=list.applied_version.replace(version);
            Ok(())
        })?;
        Ok(Outcome::Stored { revision })
    }
    async fn mutate_indicator_list(&self, command:IndicatorListCommand) -> Result<String,E> {
        self.commands.lock().unwrap().push(command.clone());
        let store=self.store.lock().unwrap();
        let store=store.as_ref().unwrap().read().unwrap();
        if let IndicatorListCommand::SetEnabled { enabled,.. }=command {
            if store.indicator_list(MANUAL_INDICATOR_LIST_ID).unwrap().is_none() {
                return if self.refuses_unstored { Err(E::UnknownList) } else { Ok(MANUAL_INDICATOR_LIST_ID.to_owned()) };
            }
            store.update_indicator_list(MANUAL_INDICATOR_LIST_ID, |editor| { editor.list_mut().state=if enabled {State::On} else {State::Off};Ok(()) }).unwrap();
        }
        Ok(MANUAL_INDICATOR_LIST_ID.to_owned())
    }
    async fn send_indicator_lists(&self, keys:&[String]) -> anyhow::Result<Vec<String>> {
        assert_eq!(keys, &[] as &[String]); *self.pushes.lock().unwrap()+=1;
        if self.fail_push { anyhow::bail!("failed send"); }
        Ok(Vec::new())
    }
} }

async fn manual_fixture(fail_push: bool) -> (TestSchema, Arc<ManualManager>) {
    let manager = Arc::new(ManualManager {
        fail_push,
        ..ManualManager::default()
    });
    let schema = TestSchema::new_with_params(manager.clone(), None).await;
    *manager.store.lock().unwrap() = Some(schema.store.clone());
    (schema, manager)
}

fn replace(revision: u64, entries: &str) -> String {
    format!("mutation {{ replaceManualIndicators(revision:\"{revision}\",entries:[{entries}]) }}")
}

const ENTRY: &str = r#"{id:"writer id",kind:DOMAIN,value:"opaque indicator value"}"#;
const CHECK: &str = r#"{ checkIndicators(indicators:[{kind:IP_NETWORK,value:"range"},{kind:URL,value:"bad"},{kind:DOMAIN,value:"broad"},{kind:JA3,value:"network"},{kind:SHA256,value:"domain"}]) {values refusal} }"#;

#[tokio::test]
async fn manual_revisions_empty_lists_origins_and_enablement() {
    let (schema, manager) = manual_fixture(true).await;
    assert_eq!(
        data(&schema, "{ manualIndicatorsRevision }").await,
        json!({"manualIndicatorsRevision":null})
    );
    for revision in [0, 5, 5, 6] {
        assert_eq!(
            data(&schema, &replace(revision, ENTRY)).await,
            json!({"replaceManualIndicators":revision.to_string()})
        );
        assert_eq!(
            data(&schema, "{ manualIndicatorsRevision }").await,
            json!({"manualIndicatorsRevision":revision.to_string()})
        );
        assert!(
            manager.entries.lock().unwrap().first().is_some_and(
                |entry| entry.id == "writer id" && entry.value == "opaque indicator value"
            )
        );
    }
    let response = schema.execute_as_system_admin(&replace(4, "")).await;
    assert_eq!(
        response.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from("STALE_REVISION"))
    );
    assert_eq!(
        response.errors[0]
            .extensions
            .as_ref()
            .unwrap()
            .get("storedRevision"),
        Some(&async_graphql::Value::from("6"))
    );
    assert_eq!(*manager.pushes.lock().unwrap(), 4);
    data(&schema, &replace(6, "")).await;
    assert!(manager.entries.lock().unwrap().is_empty());
    let lists = data(
        &schema,
        "{ indicatorLists { id appliedVersion { origin summary { safety } } } }",
    )
    .await;
    assert_eq!(
        lists["indicatorLists"][0]["appliedVersion"]["origin"],
        "MANUAL"
    );
    assert_eq!(
        lists["indicatorLists"][0]["appliedVersion"]["summary"]["safety"],
        "SKIPPED"
    );
    for enabled in [false, true] {
        data(&schema,&format!("mutation {{ setIndicatorListEnabled(list:\"manual_indicators\",enabled:{enabled}) }}")).await;
        assert_eq!(
            schema
                .store()
                .indicator_list(MANUAL_INDICATOR_LIST_ID)
                .unwrap()
                .unwrap()
                .fields
                .state,
            if enabled { State::On } else { State::Off }
        );
    }
}

/// What `REview` answers for a list it has not stored is its own decision, so
/// both answers reach the caller, and neither is the required one.
#[tokio::test]
async fn enablement_before_storage_passes_the_command_and_returns_either_answer() {
    for refuses_unstored in [false, true] {
        for enabled in [true, false] {
            let manager = Arc::new(ManualManager {
                refuses_unstored,
                ..ManualManager::default()
            });
            let schema = TestSchema::new_with_params(manager.clone(), None).await;
            *manager.store.lock().unwrap() = Some(schema.store.clone());
            let stored = || {
                schema
                    .store()
                    .indicator_list(MANUAL_INDICATOR_LIST_ID)
                    .unwrap()
                    .is_some()
            };
            let query = format!(
                "mutation {{ setIndicatorListEnabled(list:\"manual_indicators\",enabled:{enabled}) }}"
            );

            assert!(!stored());
            if refuses_unstored {
                refused(&schema, &query, "UNKNOWN_INDICATOR_LIST").await;
            } else {
                assert_eq!(
                    data(&schema, &query).await,
                    json!({"setIndicatorListEnabled":"manual_indicators"})
                );
            }
            // Neither this crate nor the manager stored the list meanwhile, so
            // the command was sent without it.
            assert!(!stored());
            assert_eq!(
                *manager.commands.lock().unwrap(),
                vec![IndicatorListCommand::SetEnabled {
                    list_id: "manual_indicators".to_owned(),
                    enabled,
                }]
            );
            assert_eq!(
                *manager.pushes.lock().unwrap(),
                usize::from(!refuses_unstored)
            );
        }
    }
}

#[tokio::test]
async fn checks_return_every_result_in_order_and_user_agent_never_reaches_manager() {
    let (schema, manager) = manual_fixture(false).await;
    assert_eq!(
        data(&schema, CHECK).await,
        json!({"checkIndicators":[{"values":["10.0.0.0/24","10.0.1.0/25"],"refusal":null},{"values":[],"refusal":"KIND_MISMATCH"},{"values":[],"refusal":"TOO_BROAD"},{"values":[],"refusal":"FORBIDDEN_NETWORK"},{"values":[],"refusal":"FORBIDDEN_DOMAIN"}]})
    );
    assert_eq!(
        manager
            .checks
            .lock()
            .unwrap()
            .iter()
            .map(|input| input.value.as_str())
            .collect::<Vec<_>>(),
        vec!["range", "bad", "broad", "network", "domain"]
    );
    manager.checks.lock().unwrap().clear();
    for query in [
        replace(1, &ENTRY.replace("DOMAIN", "USER_AGENT")),
        r#"{ checkIndicators(indicators:[{kind:USER_AGENT,value:"anything"}]) {values refusal} }"#
            .to_owned(),
    ] {
        refused(&schema, &query, "INVALID_PARAMETER").await;
    }
    assert!(manager.checks.lock().unwrap().is_empty());
    assert!(manager.entries.lock().unwrap().is_empty());
}

#[tokio::test]
async fn empty_and_single_indicator_checks_store_nothing() {
    let (schema, manager) = manual_fixture(false).await;
    for (inputs, expected, count) in [
        ("", json!([]), 0),
        (
            r#"{kind:IP_NETWORK,value:"opaque range"}"#,
            json!([{"values":["10.0.0.0/24","10.0.1.0/25"],"refusal":null}]),
            1,
        ),
    ] {
        let query = format!("{{ checkIndicators(indicators:[{inputs}]) {{ values refusal }} }}");
        assert_eq!(data(&schema, &query).await["checkIndicators"], expected);
        assert_eq!(manager.checks.lock().unwrap().len(), count);
        assert_eq!(schema.store().indicator_lists().unwrap().len(), 0);
        assert_eq!(
            data(&schema, "{ manualIndicatorsRevision }").await,
            json!({"manualIndicatorsRevision":null})
        );
        assert_eq!(*manager.pushes.lock().unwrap(), 0);
    }
}

#[tokio::test]
async fn manual_list_is_protected_before_and_after_storage_but_metadata_works() {
    let (schema, manager) = manual_fixture(false).await;
    for stored in [false, true] {
        if stored {
            data(&schema, &replace(1, ENTRY)).await;
        }
        let before = manager.commands.lock().unwrap().len();
        for query in [
            r#"mutation { removeIndicatorList(list:"manual_indicators") }"#,
            r#"mutation { rollbackIndicatorList(list:"manual_indicators") }"#,
            r#"mutation { upsertIndicatorList(definition:{listId:"manual_indicators",name:"",score:2,definition:{compression:NONE,format:LINES,kind:USER_AGENT}}) }"#,
        ] {
            refused(&schema, query, "PROTECTED_INDICATOR_LIST").await;
        }
        assert_eq!(manager.commands.lock().unwrap().len(), before);
        data(&schema,r#"mutation { upsertIndicatorList(definition:{listId:"manual_indicators",name:"new name",score:0.7}) }"#).await;
        assert_eq!(manager.commands.lock().unwrap().len(), before + 1);
    }
}

#[tokio::test]
async fn manual_roles_and_unsupported_backends() {
    if CapturedEvents::run_isolated(module_path!(), "manual_roles_and_unsupported_backends") {
        return;
    }
    let (schema, _) = manual_fixture(false).await;
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for query in [
            replace(1, ""),
            CHECK.to_owned(),
            "{ manualIndicatorsRevision }".to_owned(),
        ] {
            let allowed = role == Role::SystemAdministrator
                || (query.contains("manualIndicatorsRevision")
                    && role == Role::SecurityAdministrator);
            assert_eq!(
                schema
                    .execute_as_scoped_user(&query, role, Some(vec![]))
                    .await
                    .errors
                    .is_empty(),
                allowed,
                "{query} {role:?}"
            );
            assert_eq!(schema.schema.execute(query.as_str()).await.errors.len(), 1);
        }
    }
    let (captured, _guard) = CapturedEvents::start();
    let schema = TestSchema::new().await;
    for query in [replace(1, ""), CHECK.to_owned()] {
        refused(&schema, &query, "INDICATOR_BACKEND_UNAVAILABLE").await;
    }
    let manager = Arc::new(ManualManager {
        unavailable: true,
        ..ManualManager::default()
    });
    let schema = TestSchema::new_with_params(manager, None).await;
    for query in [replace(1, ENTRY), CHECK.to_owned()] {
        refused(&schema, &query, "INDICATOR_BACKEND_UNAVAILABLE").await;
    }
    assert_eq!(
        captured
            .messages()
            .iter()
            .filter(|message| message.as_str() == "the indicator backend is unavailable")
            .count(),
        4
    );
    assert!(!captured.rendered().contains("private indicator error"));
}

#[tokio::test]
async fn ten_thousand_long_urls_pass_the_http_extractor_and_reach_manager_whole() {
    let (schema, manager) = manual_fixture(false).await;
    let entries:Vec<_>=(0..10_000).map(|i|json!({"id":format!("id-{i}"),"kind":"URL","value":format!("https://example.com/{i}/{}","x".repeat(2048))})).collect();
    let body=serde_json::to_vec(&json!({"query":"mutation($entries:[ManualIndicatorInput!]!) { replaceManualIndicators(revision:\"1\",entries:$entries) }","variables":{"entries":entries}})).unwrap();
    assert!(body.len() > 20_000_000);
    let request = http::Request::post("/graphql")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let request =
        <async_graphql_axum::GraphQLRequest as axum::extract::FromRequest<()>>::from_request(
            request,
            &(),
        )
        .await
        .ok()
        .unwrap()
        .into_inner();
    let response = schema
        .schema
        .execute(schema.request_with_guard(request, RoleGuard::Role(Role::SystemAdministrator)))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let received = manager.entries.lock().unwrap();
    assert_eq!(received.len(), 10_000);
    for (received, expected) in received.iter().zip(&entries) {
        assert_eq!(received.id, expected["id"]);
        assert_eq!(received.value, expected["value"]);
        assert_eq!(received.kind, Kind::Url);
    }
}
