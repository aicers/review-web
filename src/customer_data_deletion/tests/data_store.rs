use super::*;

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn data_store_step_sends_the_customers_names_and_ids_after_the_dispatch() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(&test_store, 7, "a.example", vec![sensor_agent()]);
    put_customer_node(&test_store, 7, "b.example", Vec::new());
    let (first, second, other) = {
        let store = read_store(&test_store.store).unwrap();
        (
            put_policy(&store, "first", 7, "piglet.a.example"),
            put_policy(&store, "second", 7, "piglet.b.example"),
            put_policy(&store, "other", 8, "piglet.c.example"),
        )
    };
    put_data_store(&test_store, "ds2.example", 2);
    put_data_store(&test_store, "ds1.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared: SharedAgentManager = agent.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    assert_eq!(
        request_deletion(
            7,
            &test_store.store,
            &shared,
            &endpoints(),
            &deployer(&test_store),
            &manager,
            GiveUp::default(),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    let ids = vec![first.to_string(), second.to_string()];
    let initial = job(&test_store.store, 7);
    assert_eq!(initial.periodic_time_series_ids, ids);
    assert!(
        !initial
            .periodic_time_series_ids
            .contains(&other.to_string())
    );
    assert_eq!(
        services(&initial),
        [
            CustomerDataDeletionService::Review,
            CustomerDataDeletionService::Sensor,
            CustomerDataDeletionService::ModuleRemoval,
            CustomerDataDeletionService::ModuleRemoval
        ]
    );
    finish_supervisor(&manager).await;

    assert_eq!(
        *agent.log.lock().unwrap(),
        [
            "dispatch",
            "send 001.giganto.ds1.example",
            "send 002.giganto.ds2.example"
        ]
    );
    {
        let sent = agent.sent.lock().unwrap();
        let names: Vec<_> = sent
            .iter()
            .map(|(target, _)| (target.hostname(), target.instance()))
            .collect();
        assert_eq!(names, [("ds1.example", 1), ("ds2.example", 2)]);
        for (target, _) in sent.iter() {
            assert_eq!(target.customer_id(), 7);
            assert_eq!(
                target.sensor_periods(),
                [CustomerSensorPeriods {
                    sensor: "piglet.a.example".to_string(),
                    periods: vec![review_database::CustomerSensorPart {
                        start: None,
                        end: None
                    }],
                }]
            );
            assert_eq!(
                target.reproduce_fqdns(),
                ["reproduce.a.example", "reproduce.b.example"]
            );
            assert_eq!(target.periodic_time_series_ids(), ids);
        }
    }
    // Each Data Store's result was recorded `InProgress` before it was sent to.
    for (at_send, server_name) in agent
        .jobs_at_send
        .lock()
        .unwrap()
        .iter()
        .zip(["001.giganto.ds1.example", "002.giganto.ds2.example"])
    {
        let result = data_store_result(at_send, server_name);
        assert_eq!(result.status, CustomerDataDeletionStatus::InProgress);
        assert_eq!(result.requested_at, CLOCK_START);
    }
    let done = job(&test_store.store, 7);
    assert_eq!(
        services(&done),
        [
            CustomerDataDeletionService::Review,
            CustomerDataDeletionService::Sensor,
            CustomerDataDeletionService::ModuleRemoval,
            CustomerDataDeletionService::ModuleRemoval,
            CustomerDataDeletionService::DataStore,
            CustomerDataDeletionService::DataStore
        ]
    );
    for server_name in ["001.giganto.ds1.example", "002.giganto.ds2.example"] {
        let result = data_store_result(&done, server_name);
        assert_eq!(result.host_fqdns, [server_name]);
        assert_eq!(result.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(result.error, None);
    }
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
    let store = read_store(&test_store.store).unwrap();
    assert_eq!(customer_policies(&store, 7), Vec::<u32>::new());
    assert_eq!(customer_policies(&store, 8), [other]);
}

#[tokio::test(start_paused = true)]
async fn a_data_store_blocked_for_24_hours_fails_and_stops_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let agent = Arc::new(RecordingAgentManager {
        default_answer: Some(DataStoreRequestAnswer::Blocked),
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let done = delete_with_one_data_store(&test_store, &agent).await;
    assert_eq!(agent.sent.lock().unwrap().len(), 24 * 60);
    let result = data_store_result(&done, DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
    let error = format!("no result from {DATA_STORE} within 24 hours");
    assert_eq!(result.error.as_deref(), Some(error.as_str()));
    assert_eq!(
        result.completed_at,
        Some(CLOCK_START + DATA_STORE_RESULT_DEADLINE_NANOS)
    );
    let review = done.service_results.first().unwrap();
    assert_eq!(review.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        review.error,
        Some(format!("stopped before this part: {error}"))
    );
    let store = read_store(&test_store.store).unwrap();
    assert_eq!(
        store
            .node_map()
            .iter(Direction::Forward, None)
            .filter(|node| node
                .as_ref()
                .unwrap()
                .profile
                .as_ref()
                .is_some_and(|profile| profile.customer_id == 7))
            .count(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn ten_minutes_of_transport_errors_fail_the_data_store() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let agent = Arc::new(RecordingAgentManager {
        default_read: Some(Err("connection refused".to_string())),
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let done = delete_with_one_data_store(&test_store, &agent).await;
    // Reads 30 s apart, from 30 s to 630 s after the request.
    assert_eq!(agent.read_at.lock().unwrap().len(), 21);
    let result = data_store_result(&done, DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        result.error.as_deref(),
        Some(format!("no answer from {DATA_STORE} for 10 minutes: connection refused").as_str())
    );
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Failed
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_send_or_a_reported_failure_fails_the_data_store() {
    for (send_error, expected) in [
        (true, "refused".to_string()),
        (
            false,
            format!("{DATA_STORE} reported that the deletion failed"),
        ),
    ] {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        let agent = RecordingAgentManager::with_store(&test_store.store)
            .reads([Ok(Some(CustomerDataDeletionStatus::Failed))]);
        if send_error {
            *agent.answers.lock().unwrap() = VecDeque::from([Err("refused".to_string())]);
        }
        let done = delete_with_one_data_store(&test_store, &Arc::new(agent)).await;
        let result = data_store_result(&done, DATA_STORE);
        assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
        assert_eq!(result.error.as_deref(), Some(expected.as_str()));
        assert_eq!(
            done.service_results.first().unwrap().error,
            Some(format!("stopped before this part: {expected}"))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_retry_leaves_a_failed_data_store_failed_until_it_sends_again() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(&test_store, 7, "a.example", Vec::new());
    put_data_store(&test_store, "ds.example", 1);
    let review = terminal_result(
        CustomerDataDeletionService::Review,
        "a.example",
        CustomerDataDeletionStatus::Succeeded,
    );
    put_job(
        &test_store.store,
        7,
        vec![
            review.clone(),
            terminal_result(
                CustomerDataDeletionService::ModuleRemoval,
                "a.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
            terminal_result(
                CustomerDataDeletionService::DataStore,
                DATA_STORE,
                CustomerDataDeletionStatus::Failed,
            ),
        ],
    );
    let agent = Arc::new(
        RecordingAgentManager::with_store(&test_store.store)
            .reads([Ok(Some(CustomerDataDeletionStatus::InProgress))]),
    );
    let shared: SharedAgentManager = agent.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_deletion(
            7,
            &test_store.store,
            &shared,
            &endpoints(),
            &deployer(&test_store),
            &manager,
            GiveUp::default(),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    let retried = data_store_result(&job(&test_store.store, 7), DATA_STORE);
    assert_eq!(retried.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(retried.error.as_deref(), Some("old failure"));
    finish_supervisor(&manager).await;

    let at_send = data_store_result(
        agent.jobs_at_send.lock().unwrap().first().unwrap(),
        DATA_STORE,
    );
    assert_eq!(at_send.status, CustomerDataDeletionStatus::InProgress);
    assert_eq!(at_send.requested_at, CLOCK_START);
    assert_eq!(at_send.error, None);
    assert_eq!(agent.sent.lock().unwrap().len(), 1);
    assert_eq!(agent.read_at.lock().unwrap().len(), 2);
    let done = job(&test_store.store, 7);
    assert_eq!(done.service_results.first().unwrap(), &review);
    assert_eq!(
        data_store_result(&done, DATA_STORE).status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test(start_paused = true)]
async fn a_data_store_no_longer_listed_is_recorded_succeeded() {
    let test_store = TestStore::new();
    let clock = ClockGuard::install(&test_store);
    put_job(
        &test_store.store,
        7,
        vec![
            terminal_result(
                CustomerDataDeletionService::Review,
                "a.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
            terminal_result(
                CustomerDataDeletionService::ModuleRemoval,
                "a.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
            terminal_result(
                CustomerDataDeletionService::DataStore,
                GONE,
                CustomerDataDeletionStatus::Failed,
            ),
        ],
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared: SharedAgentManager = agent.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_deletion(
        7,
        &test_store.store,
        &shared,
        &endpoints(),
        &deployer(&test_store),
        &manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap();
    finish_supervisor(&manager).await;
    assert!(agent.sent.lock().unwrap().is_empty());
    let result = data_store_result(&job(&test_store.store, 7), GONE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(result.error.as_deref(), Some(DATA_STORE_NOT_REGISTERED));
    assert!(result.completed_at.is_some());
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_deletion(
            7,
            &test_store.store,
            &shared,
            &endpoints(),
            &deployer(&test_store),
            &manager,
            GiveUp::default(),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::AlreadyCompleted
    );

    // A result sent before a restart is settled the same way on resume.
    drop(clock);
    drop(test_store);
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_job(
        &test_store.store,
        7,
        vec![
            pending_result(CustomerDataDeletionService::Review, &["a.example"]),
            terminal_result(
                CustomerDataDeletionService::ModuleRemoval,
                "a.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
            pending_result(CustomerDataDeletionService::DataStore, &[GONE]),
        ],
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store))
        .unwrap()
        .start(
            deployer(&test_store),
            agent.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    assert!(agent.sent.lock().unwrap().is_empty());
    assert!(agent.read_at.lock().unwrap().is_empty());
    let done = job(&test_store.store, 7);
    let result = data_store_result(&done, GONE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(result.error.as_deref(), Some(DATA_STORE_NOT_REGISTERED));
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test]
async fn result_lists_data_store_results() {
    let test_store = TestStore::new();
    put_job(
        &test_store.store,
        7,
        vec![
            pending_result(CustomerDataDeletionService::Review, &[]),
            pending_result(CustomerDataDeletionService::DataStore, &[DATA_STORE]),
        ],
    );
    let data = result_query_data(&result_schema(&test_store)).await;
    let results = data
        .pointer("/customerDataDeletionResult/serviceResults")
        .unwrap();
    assert_eq!(results[0]["service"], "REVIEW");
    assert_eq!(results[0]["hostFqdns"], serde_json::json!([]));
    assert_eq!(results[1]["service"], "DATA_STORE");
    assert_eq!(results[1]["hostFqdns"], serde_json::json!([DATA_STORE]));
    assert_eq!(results[1]["status"], "IN_PROGRESS");
}

#[tokio::test]
async fn a_data_store_others_use_refuses_the_request_before_anything_is_written() {
    let other_user = [
        (
            "applied",
            agent_naming(
                "001.piglet",
                AgentKind::Sensor,
                Some(giganto_name(OWN_DATA_STORE)),
                None,
            ),
            "the Sensor agent 001.piglet on other.example",
        ),
        (
            "draft",
            agent_naming(
                "001.piglet",
                AgentKind::Sensor,
                None,
                Some(giganto_name(OWN_DATA_STORE)),
            ),
            "the Sensor agent 001.piglet on other.example",
        ),
        (
            "engine",
            agent_naming(
                "001.reconverge",
                AgentKind::Unsupervised,
                Some(engine_document(OWN_DATA_STORE)),
                None,
            ),
            "the Unsupervised Engine agent 001.reconverge on other.example",
        ),
    ];
    for (case, agent, user) in other_user {
        let test_store = TestStore::new();
        put_customer_data_store(&test_store, 1, "store.example", 1, vec![sensor_agent()]);
        put_data_store(&test_store, "second.example", 1);
        put_customer_node(&test_store, 2, "other.example", vec![agent]);
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());

        let response = request_customer_1(&test_store, &manager).await;
        let (code, message) = refusal(&response);
        assert_eq!(code, "\"DATA_STORE_IN_USE\"", "{case}");
        assert_eq!(
            message,
            format!(
                "Data Store {OWN_DATA_STORE} on store.example is used by {user}. Point them \
                     at another Data Store — another customer's agents in their own settings, \
                     the platform's system log collector with \
                     `setSystemLogCollectorDataStore` — then retry. Nothing has been deleted \
                     yet, so you may also move the node that holds the Data Store to another \
                     customer first."
            ),
            "{case}"
        );
        assert!(job_of(&test_store, 1).is_none(), "{case}");
        assert!(manager.state.lock().await.active.is_none(), "{case}");
    }
}

#[tokio::test]
async fn the_only_data_store_used_by_a_system_log_collector_needs_another_first() {
    let test_store = TestStore::new();
    put_customer_data_store(&test_store, 1, "store.example", 1, vec![sensor_agent()]);
    {
        let store = read_store(&test_store.store).unwrap();
        let collectors = store.system_log_collector_map();
        collectors
            .append_install_key("c.example", "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b", None)
            .unwrap();
        collectors
            .set_data_store("c.example", Some(OWN_DATA_STORE.to_string()))
            .unwrap();
    }
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"DATA_STORE_IN_USE\"");
    assert!(
        message.starts_with(&format!(
            "Data Store {OWN_DATA_STORE} on store.example is used by the system log \
                 collector on c.example. "
        )),
        "{message}"
    );
    assert!(message.contains("move the node"), "{message}");
    assert!(
        message.ends_with(
            "It is the only Data Store installed, and each host's system log collector \
                 takes the first Data Store installed, so this customer can be deleted only \
                 after another Data Store is installed and the system log collectors are \
                 repointed to it with `setSystemLogCollectorDataStore`."
        ),
        "{message}"
    );
    assert!(job_of(&test_store, 1).is_none());
}

#[tokio::test]
async fn the_customers_own_users_do_not_hold_its_data_store() {
    let test_store = TestStore::new();
    put_customer_data_store(
        &test_store,
        1,
        "store.example",
        1,
        vec![agent_naming(
            "001.piglet",
            AgentKind::Sensor,
            Some(giganto_name(OWN_DATA_STORE)),
            None,
        )],
    );
    put_customer_node(
        &test_store,
        1,
        "sensor.example",
        vec![agent_naming(
            "001.piglet",
            AgentKind::Sensor,
            Some(giganto_name(OWN_DATA_STORE)),
            Some(giganto_name(OWN_DATA_STORE)),
        )],
    );
    // Another customer's agent naming a Data Store not on the customer's
    // nodes holds nothing either.
    put_data_store(&test_store, "second.example", 1);
    put_customer_node(
        &test_store,
        2,
        "other.example",
        vec![agent_naming(
            "001.piglet",
            AgentKind::Sensor,
            Some(giganto_name("001.giganto.second.example")),
            None,
        )],
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    let response = request_customer_1(&test_store, &manager).await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
    manager.shutdown_and_wait().await;
}

#[tokio::test(start_paused = true)]
async fn a_user_added_during_the_uninstall_stops_it_before_the_data_store() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_stage_fixture(&test_store);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let mut deployer = RecordingDeployer::new(&test_store.store);
    let user_store = Arc::clone(&test_store.store);
    deployer.on_remove = std::sync::Mutex::new(Some(Box::new(move || {
        read_store(&user_store)
            .unwrap()
            .node_map()
            .put(&Node {
                host_address: None,
                id: 0,
                name: "other.example".to_string(),
                name_draft: None,
                profile: Some(NodeProfile {
                    customer_id: 2,
                    description: String::new(),
                    hostname: "other.example".to_string(),
                }),
                profile_draft: None,
                agents: vec![agent_naming(
                    "001.piglet",
                    AgentKind::Sensor,
                    Some(giganto_name(B_DATA_STORE)),
                    None,
                )],
                external_services: Vec::new(),
                creation_time: jiff::Timestamp::now(),
            })
            .unwrap();
    })));
    let deployer = Arc::new(deployer);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;

    assert!(
        deployer
            .removes()
            .iter()
            .all(|(_, target, _)| target != "giganto")
    );
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        data_store_result(&stopped, B_DATA_STORE).status,
        CustomerDataDeletionStatus::Succeeded
    );
    let error = error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, B);
    assert!(
        error.starts_with(&format!(
            "stopped before this part: Data Store {B_DATA_STORE} on b.example is used by \
                 the Sensor agent 001.piglet on other.example."
        )),
        "{error}"
    );
    assert!(!error.contains("move the node"), "{error}");
    assert_eq!(review_of(&stopped).error.as_deref(), Some(error.as_str()));
    assert!(!in_progress(&stopped));
    assert_eq!(nodes_of(&test_store, 7), 2);
}

#[tokio::test(start_paused = true)]
async fn an_install_ending_during_a_removal_is_removed_before_the_data_store() {
    const INSTALL_KEY: &str = "2b3c4d5e-6f7a-4b2c-9d3e-4f5a6b7c8d9e";
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_customer_data_store(&test_store, 7, B, 1, Vec::new());
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let mut deployer = RecordingDeployer::new(&test_store.store).logging_with(&agent);
    // An install admitted before the deletion starts after the opening
    // scan and ends, adding its row, while the Sensor is being removed:
    // the closing scan finds no live attempt of it.
    let install_store = Arc::clone(&test_store.store);
    deployer.on_remove = std::sync::Mutex::new(Some(Box::new(move || {
        push_agent(
            &install_store,
            A,
            numbered_agent(AgentKind::TimeSeriesGenerator, 1),
        );
        write_attempt(
            &install_store,
            &ended(
                live_attempt(INSTALL_KEY, OperationAction::Install, A, "crusher", Some(1)),
                OperationOutcome::Succeeded,
                OperationFailureKind::Other,
            ),
        );
    })));
    let deployer = Arc::new(deployer);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;

    let log = agent.log.lock().unwrap().clone();
    assert_eq!(
        log[1..],
        [
            "remove piglet 1 on a.example".to_string(),
            "remove crusher 1 on a.example".to_string(),
            format!("send {B_DATA_STORE}"),
            "remove giganto 1 on b.example".to_string(),
        ],
        "{log:?}"
    );
    let done = job(&test_store.store, 7);
    assert!(
        done.service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded),
        "{done:?}"
    );
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn giving_up_another_customers_data_store_that_is_gone_completes_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_data_store(&test_store, "gone.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    *agent.answers.lock().unwrap() = VecDeque::from([Err("connection refused".to_string())]);
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        data_store_result(&stopped, GONE).status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!in_progress(&stopped));

    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        give_up_with(
            &test_store,
            &[],
            &[GONE],
            &agent,
            deployer.clone(),
            &manager
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;

    assert!(agent.sent.lock().unwrap().is_empty());
    assert_eq!(deployer.give_ups(), Vec::<RemoveCall>::new());
    let done = job(&test_store.store, 7);
    assert_eq!(
        data_store_result(&done, GONE).error.as_deref(),
        Some(
            "abandoned: the Data Store 001.giganto.gone.example was given up; left on the \
                 host: the customer's data in 001.giganto.gone.example"
        )
    );
    assert_eq!(done.abandoned_hosts, Vec::<String>::new());
    assert!(all_succeeded(&done), "{done:?}");
    assert_eq!(nodes_of(&test_store, 7), 0);
    assert_eq!(nodes_of(&test_store, 0), 1);
}

#[tokio::test(start_paused = true)]
async fn a_user_added_during_a_give_up_stops_it_before_the_data_store() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    stop_in_stage_2_on_a(&test_store).await;
    let mut deployer = RecordingDeployer::new(&test_store.store);
    let user_store = Arc::clone(&test_store.store);
    deployer.on_remove = std::sync::Mutex::new(Some(Box::new(move || {
        read_store(&user_store)
            .unwrap()
            .node_map()
            .put(&Node {
                host_address: None,
                id: 0,
                name: "other.example".to_string(),
                name_draft: None,
                profile: Some(NodeProfile {
                    customer_id: 2,
                    description: String::new(),
                    hostname: "other.example".to_string(),
                }),
                profile_draft: None,
                agents: vec![agent_naming(
                    "001.piglet",
                    AgentKind::Sensor,
                    Some(giganto_name(A_DATA_STORE)),
                    None,
                )],
                external_services: Vec::new(),
                creation_time: jiff::Timestamp::now(),
            })
            .unwrap();
    })));
    let deployer = Arc::new(deployer);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
        .await
        .unwrap();
    finish_supervisor(&manager).await;

    assert_eq!(deployer.give_ups(), [remove_call(A, "piglet", 1)]);
    let stopped = job(&test_store.store, 7);
    let error = error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A);
    assert!(
        error.contains(&format!(
            "Data Store {A_DATA_STORE} on a.example is used by the Sensor agent 001.piglet \
                 on other.example."
        )),
        "{error}"
    );
    assert!(error.contains("piglet 1"), "{error}");
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!in_progress(&stopped));
    assert_eq!(nodes_of(&test_store, 7), 2);
}

#[tokio::test(start_paused = true)]
async fn another_customers_endpoints_on_its_data_store_hold_the_customer() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_data_store(&test_store, 1, "store.example", 1, vec![sensor_agent()]);
    put_data_store(&test_store, "second.example", 1);
    let node = endpoint_node("store.example", 1);
    let others = [Uuid::from_u128(0x21), Uuid::from_u128(0x22)];
    let own = Uuid::from_u128(0x11);
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        put_endpoint_customer(&store, 1, &[own], &node);
        put_endpoint_customer(&store, 2, &others, &node);
        // An endpoint with no endpoint row names no user, nor does a row
        // on a Data Store that is not the customer's.
        put_last_received(&store, Uuid::from_u128(0x99), &node);
        put_last_received(
            &store,
            Uuid::from_u128(0x23),
            &endpoint_node("second.example", 1),
        );
    }
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"DATA_STORE_IN_USE\"");
    assert_eq!(
        message,
        format!(
            "Data Store {OWN_DATA_STORE} on store.example is used by 2 endpoints of customer \
                 2. Point them at another Data Store — another customer's agents in their own \
                 settings, the platform's system log collector with \
                 `setSystemLogCollectorDataStore` — then retry. Nothing has been deleted yet, so \
                 you may also move the node that holds the Data Store to another customer first."
        )
    );
    assert!(job_of(&test_store, 1).is_none());

    {
        let store = read_store(&test_store.store).unwrap();
        for endpoint_id in others {
            store
                .senta_endpoint_giganto_last_received_map()
                .delete_endpoint(endpoint_id)
                .unwrap();
        }
    }
    // Only the customer's own endpoint and an endpoint with no row are
    // left on the Data Store.
    assert!(
        data_stores_in_use(&read_store(&test_store.store).unwrap(), 1)
            .unwrap()
            .is_empty()
    );
    let response = request_customer_1(&test_store, &manager).await;
    assert!(response.errors.is_empty(), "{response:?}");
    finish_supervisor(&manager).await;
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn an_endpoint_only_customer_is_deleted_in_every_data_store_and_the_review_stage() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let own = [Uuid::from_u128(0x72), Uuid::from_u128(0x71)];
    let other = [Uuid::from_u128(0x81)];
    let node = endpoint_node("ds1.example", 1);
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        put_endpoint_customer(&store, 7, &own, &node);
        put_endpoint_customer(&store, 8, &other, &node);
        put_active_list(&store, &other);
    }
    put_data_store(&test_store, "ds2.example", 2);
    put_data_store(&test_store, "ds1.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared: SharedAgentManager = agent.clone();
    let notified = Arc::new(RecordingEndpointManager::with_store(&test_store.store));
    let shared_endpoints: SharedEndpointManager = notified.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    assert_eq!(
        request_deletion(
            7,
            &test_store.store,
            &shared,
            &shared_endpoints,
            &deployer(&test_store),
            &manager,
            GiveUp::default(),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    let sorted_own = [Uuid::from_u128(0x71), Uuid::from_u128(0x72)];
    let initial = job(&test_store.store, 7);
    assert_eq!(initial.endpoint_ids, sorted_own);
    assert_eq!(services(&initial), [CustomerDataDeletionService::Review]);
    assert_eq!(initial.periodic_time_series_ids, Vec::<String>::new());
    finish_supervisor(&manager).await;

    assert!(agent.targets.lock().unwrap().is_empty());
    {
        let sent = agent.sent.lock().unwrap();
        let names: Vec<_> = sent
            .iter()
            .map(|(target, _)| target.server_name().to_string())
            .collect();
        assert_eq!(
            names,
            ["001.giganto.ds1.example", "002.giganto.ds2.example"]
        );
        for (target, _) in sent.iter() {
            assert_eq!(target.customer_id(), 7);
            assert_eq!(target.endpoint_ids(), sorted_own);
            assert_eq!(target.reproduce_fqdns(), Vec::<String>::new());
            assert_eq!(target.periodic_time_series_ids(), Vec::<String>::new());
        }
    }
    let done = job(&test_store.store, 7);
    assert!(
        done.service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded),
        "{done:?}"
    );
    assert_eq!(done.endpoint_ids, sorted_own);
    // REview was told once, after the rows were gone and before the
    // Review result was recorded.
    assert_eq!(
        notified.deleted(),
        [EndpointDataDeleted {
            customer_id: 7,
            endpoints_left: 0,
            registration_left: false,
            packs_left: 0,
            review: Some(CustomerDataDeletionStatus::InProgress),
        }]
    );
    let store = read_store(&test_store.store).unwrap();
    assert_eq!(endpoint_rows(&store, 7, &own), no_endpoint_rows());
    assert_eq!(endpoint_rows(&store, 8, &other), all_endpoint_rows(1));
    assert_eq!(endpoint_install_rows(&store), (true, 1));
    assert_eq!(
        store
            .senta_endpoint_active_list_map()
            .get()
            .unwrap()
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_data_store_send_keeps_the_endpoint_rows_until_a_retry_completes() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let own = [Uuid::from_u128(0x71)];
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        put_endpoint_customer(&store, 7, &own, &endpoint_node("ds1.example", 1));
    }
    put_data_store(&test_store, "ds1.example", 1);
    put_data_store(&test_store, "ds2.example", 2);
    let first = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    *first.answers.lock().unwrap() = VecDeque::from([
        Err("refused".to_string()),
        Ok(DataStoreRequestAnswer::Accepted),
    ]);
    let notified = Arc::new(RecordingEndpointManager::with_store(&test_store.store));
    assert_eq!(
        delete_endpoint_customer(&test_store, &first, &notified, GiveUp::default()).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    let stopped = job(&test_store.store, 7);
    let failed = data_store_result(&stopped, "001.giganto.ds1.example");
    assert_eq!(failed.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(failed.error.as_deref(), Some("refused"));
    assert_eq!(
        data_store_result(&stopped, "002.giganto.ds2.example").status,
        CustomerDataDeletionStatus::Succeeded
    );
    let review = stopped.service_results.first().unwrap();
    assert_eq!(review.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        review.error.as_deref(),
        Some("stopped before this part: refused")
    );
    assert_eq!(
        endpoint_rows(&read_store(&test_store.store).unwrap(), 7, &own),
        all_endpoint_rows(1)
    );
    assert_eq!(notified.deleted(), Vec::new());

    let second = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    assert_eq!(
        delete_endpoint_customer(&test_store, &second, &notified, GiveUp::default()).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    {
        let sent = second.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let target = &sent.first().unwrap().0;
        assert_eq!(target.server_name(), "001.giganto.ds1.example");
        assert_eq!(target.endpoint_ids(), own);
    }
    let done = job(&test_store.store, 7);
    assert_eq!(done.endpoint_ids, own);
    assert!(
        done.service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded),
        "{done:?}"
    );
    assert_eq!(
        endpoint_rows(&read_store(&test_store.store).unwrap(), 7, &own),
        no_endpoint_rows()
    );
    assert_eq!(notified.deleted().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_given_up_data_store_still_lets_the_review_stage_delete_the_endpoint_rows() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let own = [Uuid::from_u128(0x71)];
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        put_endpoint_customer(&store, 7, &own, &endpoint_node("ds.example", 1));
    }
    put_data_store(&test_store, "ds.example", 1);
    let first = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    *first.answers.lock().unwrap() = VecDeque::from([Err("unreachable".to_string())]);
    let notified = Arc::new(RecordingEndpointManager::with_store(&test_store.store));
    delete_endpoint_customer(&test_store, &first, &notified, GiveUp::default()).await;
    assert_eq!(
        data_store_result(&job(&test_store.store, 7), DATA_STORE).status,
        CustomerDataDeletionStatus::Failed
    );
    assert_eq!(notified.deleted(), Vec::new());

    let second = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    assert_eq!(
        delete_endpoint_customer(
            &test_store,
            &second,
            &notified,
            GiveUp::new(Vec::new(), vec![DATA_STORE.to_string()])
        )
        .await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    assert!(second.sent.lock().unwrap().is_empty());
    let done = job(&test_store.store, 7);
    let given_up = data_store_result(&done, DATA_STORE);
    assert_eq!(given_up.status, CustomerDataDeletionStatus::Succeeded);
    assert!(
        given_up
            .error
            .as_deref()
            .is_some_and(|error| error.starts_with(ABANDONED_PREFIX)),
        "{given_up:?}"
    );
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        endpoint_rows(&read_store(&test_store.store).unwrap(), 7, &own),
        no_endpoint_rows()
    );
    assert_eq!(notified.deleted().len(), 1);
}
