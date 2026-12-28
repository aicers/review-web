use super::*;

#[test]
#[allow(clippy::too_many_lines)]
fn local_deletion_removes_exact_customer_data_and_is_idempotent() {
    let test_store = TestStore::new();
    let target_node = put_active_node(&test_store, 1, "one.example");
    let other_node = put_active_node(&test_store, 2, "other.example");
    put_customer_network_data(&test_store, 1);
    // The same network values belong to both customers; only the ID selects deletion.
    put_customer_network_data(&test_store, 2);
    put_channels(&test_store, 1);
    put_channels(&test_store, 2);
    put_packet_holds(&test_store, 1);
    put_packet_holds(&test_store, 2);
    let other_holds = packet_holds(&read_store(&test_store.store).unwrap(), 2);
    let other_channels = channels(&read_store(&test_store.store).unwrap(), 2);
    assert_eq!(other_channels.len(), 2);
    put_dns_event(&test_store, 1, "piglet.one.example", 1);
    put_dns_event(&test_store, 2, "piglet.one.example.extra", 2);
    put_dns_event(&test_store, 2, "piglet.other.example", 3);
    put_detection_event(&test_store, 2, None, 4);
    {
        let store = read_store(&test_store.store).unwrap();
        for hostname in ["one.example", "one.example.extra", "other.example"] {
            store
                .traffic_filter_map()
                .add_rules(hostname, "10.0.0.0/24".parse().unwrap(), None, None, None)
                .unwrap();
        }
    }
    let plan = collect_initial_plan(&test_store.store, 1).unwrap().unwrap();
    let targets = plan.review_targets.unwrap();

    delete_review_data(
        &test_store.store,
        &TimeSeriesGenerationPoliciesLock::default(),
        &PacketHoldOperations::default(),
        1,
        &targets,
    )
    .unwrap();
    delete_review_data(
        &test_store.store,
        &TimeSeriesGenerationPoliciesLock::default(),
        &PacketHoldOperations::default(),
        1,
        &targets,
    )
    .unwrap();

    let store = read_store(&test_store.store).unwrap();
    assert!(store.customer_networks_map().get(1).unwrap().is_none());
    assert!(store.network_lists_map().get(1).unwrap().is_none());
    assert!(store.customer_networks_map().get(2).unwrap().is_some());
    assert!(store.network_lists_map().get(2).unwrap().is_some());
    assert_eq!(channels(&store, 1), []);
    assert_eq!(channels(&store, 2), other_channels);
    assert_eq!(packet_holds(&store, 1), []);
    assert_eq!(packet_holds(&store, 2), other_holds);
    assert!(
        store
            .traffic_filter_map()
            .get("one.example")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .traffic_filter_map()
            .get("one.example.extra")
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .traffic_filter_map()
            .get("other.example")
            .unwrap()
            .is_some()
    );
    assert!(store.node_map().get_by_id(target_node).unwrap().is_none());
    assert!(store.node_map().get_by_id(other_node).unwrap().is_some());
    for agent_key in ["001.piglet", "001.hog", "002.piglet"] {
        assert!(
            store
                .agents_map()
                .get(target_node, agent_key)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .agents_map()
                .get(other_node, agent_key)
                .unwrap()
                .is_some()
        );
    }
    assert!(
        store
            .external_service_map()
            .get(target_node, "001.giganto")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .external_service_map()
            .get(other_node, "001.giganto")
            .unwrap()
            .is_some()
    );
    let sensors = store
        .events()
        .iter_forward()
        .map(|entry| entry.unwrap().1.event().sensor.clone())
        .collect::<Vec<_>>();
    // The events of the deleted customer are gone; those of the other
    // customer, the one with no sensor among them, remain.
    assert_eq!(
        sensors,
        [
            Some("piglet.one.example.extra".to_string()),
            Some("piglet.other.example".to_string()),
            None,
        ]
    );
}

#[tokio::test]
async fn deletion_removes_the_customers_time_series_generation_policies_even_in_use() {
    let test_store = TestStore::new();
    put_active_node(&test_store, 1, "one.example");
    put_active_node(&test_store, 2, "two.example");
    let (own, used, other) = {
        let store = read_store(&test_store.store).unwrap();
        let mut engine = Agent::new(
            0,
            "001.unsupervised".to_string(),
            AgentKind::Unsupervised,
            AgentStatus::Enabled,
            None,
            None,
        )
        .unwrap();
        engine.instance = Some(1);
        let engine_node = store
            .node_map()
            .put(&Node {
                host_address: None,
                id: 0,
                name: "engine.one.example".to_string(),
                name_draft: None,
                profile: Some(NodeProfile {
                    customer_id: 1,
                    description: String::new(),
                    hostname: "engine.one.example".to_string(),
                }),
                profile_draft: None,
                agents: vec![engine],
                external_services: vec![],
                creation_time: jiff::Timestamp::now(),
            })
            .unwrap();
        let own = put_policy(&store, "own", 1, "piglet.one.example");
        let used = put_policy(&store, "used", 1, "piglet.one.example");
        let other = put_policy(&store, "other", 2, "piglet.two.example");
        store
            .insert_training_definition(review_database::NewTrainingDefinition {
                name: "series".to_string(),
                customer_id: 1,
                instance: review_database::ModelInstance {
                    node_id: engine_node,
                    agent_key: "001.unsupervised".to_string(),
                },
                method: review_database::ModelMethod::Timeseries,
                raw_event_kind: "conn".to_string(),
                log_kind: None,
                sources: vec![used.to_string()],
                indicator: None,
                clustering_model_type: review_database::ClusteringModelTypeRef::Custom,
                definition: String::new(),
            })
            .unwrap();
        assert_eq!(
            store.time_series_generation_policy_uses(used).unwrap(),
            [review_database::PolicyUse::Definition {
                name: "series".to_string()
            }]
        );
        (own, used, other)
    };
    // The Review stage runs once the engine is uninstalled.
    drop_row(&test_store.store, "engine.one.example", "reconverge", 1);
    put_job(
        &test_store.store,
        1,
        vec![pending_result(
            CustomerDataDeletionService::Review,
            &["one.example"],
        )],
    );

    let targets = restore_review_targets(&test_store.store, 1, &["one.example".into()]).unwrap();
    run_review_worker_and_persist(
        Arc::clone(&test_store.store),
        Arc::default(),
        Arc::default(),
        agents(),
        endpoints(),
        1,
        targets,
    )
    .await;
    assert_eq!(
        job(&test_store.store, 1).service_results.remove(0).status,
        CustomerDataDeletionStatus::Succeeded
    );
    let store = read_store(&test_store.store).unwrap();
    let map = store.time_series_generation_policy_map();
    assert!(map.get_by_id(own).unwrap().is_none());
    assert!(map.get_by_id(used).unwrap().is_none());
    assert!(map.get_by_id(other).unwrap().is_some());
}

#[tokio::test]
async fn deletion_removes_the_customers_unsupervised_records() {
    let test_store = TestStore::new();
    let (other_definitions, other_policies) = {
        let store = read_store(&test_store.store).unwrap();
        let engine = insert_engine_node(&store, 1);
        let detected = TestModel {
            instance: engine.clone(),
            ..TestModel::new("detected", 1)
        }
        .replace(&store);
        insert_indicator(&store, "detected-indicator", detected);
        name_in_applied_document(&store, &engine, 7, "detected", "detected-indicator");
        let named = TestModel {
            instance: engine.clone(),
            ..TestModel::new("named", 1)
        }
        .replace(&store);
        insert_indicator(&store, "named-indicator", named);
        insert_definition(&store, "naming", 1, &engine, "named-indicator");
        let policy = put_policy(&store, "own", 1, "piglet.one.example");
        put_timeseries_definition(&store, "series", 1, &engine, policy);
        assert_eq!(
            store.time_series_generation_policy_uses(policy).unwrap(),
            [review_database::PolicyUse::Definition {
                name: "series".to_string()
            }]
        );

        let other_engine = insert_engine_node(&store, 2);
        let other = TestModel {
            instance: other_engine.clone(),
            ..TestModel::new("other", 2)
        }
        .replace(&store);
        insert_indicator(&store, "other-indicator", other);
        name_in_applied_document(&store, &other_engine, 7, "other", "other-indicator");
        insert_definition(&store, "other-naming", 2, &other_engine, "other-indicator");
        let other_policy = put_policy(&store, "other", 2, "piglet.two.example");
        put_timeseries_definition(&store, "other-series", 2, &other_engine, other_policy);

        assert_eq!(customer_models(&store, 1), ["detected", "named"]);
        assert_eq!(customer_definitions(&store, 1).len(), 2);
        assert_eq!(customer_policies(&store, 1), [policy]);
        (
            customer_definitions(&store, 2),
            customer_policies(&store, 2),
        )
    };

    assert_eq!(delete_customer_data(&test_store, 1).await, "ACCEPTED");
    assert_eq!(
        review_result(&test_store.store, 1).status,
        CustomerDataDeletionStatus::Succeeded
    );
    {
        let store = read_store(&test_store.store).unwrap();
        assert_eq!(customer_models(&store, 1), Vec::<String>::new());
        assert_eq!(customer_definitions(&store, 1), []);
        assert_eq!(customer_policies(&store, 1), Vec::<u32>::new());
        for indicator in ["detected-indicator", "named-indicator"] {
            assert!(
                store
                    .model_indicator_map()
                    .get(indicator)
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(customer_models(&store, 2), ["other"]);
        assert_eq!(customer_definitions(&store, 2), other_definitions);
        assert_eq!(customer_policies(&store, 2), other_policies);
        assert!(
            store
                .model_indicator_map()
                .get("other-indicator")
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(
        delete_customer_data(&test_store, 1).await,
        "ALREADY_COMPLETED"
    );
}

#[tokio::test]
async fn deletion_removes_the_customers_configuration_history() {
    let test_store = TestStore::new();
    let kept = put_hog_node(&test_store, 1, "one.example");
    let removed = put_hog_node(&test_store, 1, "gone.example");
    let other = put_hog_node(&test_store, 2, "two.example");
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .remove(removed.node_id)
        .unwrap();
    for instance in [&kept, &removed, &other] {
        assert!(has_revision(&test_store, instance), "{instance:?}");
    }
    put_job(
        &test_store.store,
        1,
        vec![pending_result(
            CustomerDataDeletionService::Review,
            &["one.example"],
        )],
    );

    // The deletion fails after the history is removed, and is resumed.
    let hook = HookGuard::install(
        &test_store.store,
        Arc::new(|stage, _| {
            if stage == Stage::Unsupervised {
                bail!("injected RocksDB boundary error");
            }
            Ok(())
        }),
    );
    let targets = restore_review_targets(&test_store.store, 1, &["one.example".into()]).unwrap();
    run_review_worker_and_persist(
        Arc::clone(&test_store.store),
        Arc::default(),
        Arc::default(),
        agents(),
        endpoints(),
        1,
        targets,
    )
    .await;
    assert_eq!(
        job(&test_store.store, 1)
            .service_results
            .first()
            .unwrap()
            .status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!has_revision(&test_store, &kept));
    assert!(!has_revision(&test_store, &removed));
    assert!(has_revision(&test_store, &other));
    drop(hook);

    let targets = restore_review_targets(&test_store.store, 1, &["one.example".into()]).unwrap();
    run_review_worker_and_persist(
        Arc::clone(&test_store.store),
        Arc::default(),
        Arc::default(),
        agents(),
        endpoints(),
        1,
        targets,
    )
    .await;
    let result = job(&test_store.store, 1);
    let result = result.service_results.first().unwrap();
    assert_eq!(
        result.status,
        CustomerDataDeletionStatus::Succeeded,
        "{:?}",
        result.error
    );
    assert!(!has_revision(&test_store, &kept));
    assert!(!has_revision(&test_store, &removed));
    assert!(has_revision(&test_store, &other));
}

#[test]
fn single_label_hosts_contribute_no_service_fqdn() {
    assert_eq!(
        data_store_reproduce_fqdns(&[
            "node1".to_string(),
            "a.example".to_string(),
            "node1.".to_string()
        ]),
        ["reproduce.a.example"]
    );
    assert_eq!(
        data_store_reproduce_fqdns(&["node1".to_string()]),
        Vec::<String>::new()
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_report_stops_before_any_uninstall_and_a_retry_sends_it_alone() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_stage_fixture(&test_store);
    put_customer_node(
        &test_store,
        7,
        C,
        vec![numbered_agent(AgentKind::SemiSupervised, 1)],
    );
    let agent = Arc::new(RecordingAgentManager {
        fail_reports: vec![format!("piglet.{A}")],
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;

    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
    let stopped = job(&test_store.store, 7);
    let reason = "stopped before this part: the deletion failed on the host";
    for host in [A, B, C] {
        assert_eq!(
            error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, host),
            reason
        );
    }
    assert_eq!(review_of(&stopped).error.as_deref(), Some(reason));
    assert!(!in_progress(&stopped));
    another_customer_is_accepted(&test_store).await;

    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_with(&test_store, 7, &agent, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;
    assert_eq!(
        agent
            .targets
            .lock()
            .unwrap()
            .iter()
            .map(CustomerDataDeletionTarget::target_service_key)
            .collect::<Vec<_>>(),
        [format!("piglet.{A}")]
    );
    assert!(!in_progress(&job(&test_store.store, 7)));
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_live_update_is_waited_for_before_the_remove() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    let update = live_attempt("update-1", OperationAction::Update, A, "piglet", Some(1));
    write_attempt(&test_store.store, &update);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;

    tokio::time::sleep(Duration::from_mins(20)).await;
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
    write_attempt(
        &test_store.store,
        &ended(
            update,
            OperationOutcome::Succeeded,
            OperationFailureKind::Other,
        ),
    );
    finish_supervisor(&manager).await;
    assert_eq!(deployer.removes(), [remove_call(A, "piglet", 1)]);
    assert!(!in_progress(&job(&test_store.store, 7)));
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn a_failed_removal_stops_the_other_hosts_and_a_retry_removes_what_is_left() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_customer_node(
        &test_store,
        7,
        C,
        vec![
            numbered_agent(AgentKind::TimeSeriesGenerator, 1),
            numbered_agent(AgentKind::Unsupervised, 1),
        ],
    );
    put_data_store(&test_store, "ds.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(
        RecordingDeployer::new(&test_store.store)
            .answer(remove_call(A, "piglet", 1), [RemoveAnswer::Live])
            .answer(remove_call(C, "reconverge", 1), [RemoveAnswer::Hang]),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    eventually("both hosts' removals", || deployer.removes().len() == 3).await;
    let removal = live_on(&test_store, A, "piglet", 1).unwrap();
    write_attempt(
        &test_store.store,
        &ended(
            removal,
            OperationOutcome::Failed,
            OperationFailureKind::ServiceFailed,
        ),
    );
    finish_supervisor(&manager).await;

    let stopped = job(&test_store.store, 7);
    let own = "removing piglet 1 on a.example failed: ServiceFailed";
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        own
    );
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, C),
        format!(
            "stopped while another host's removal failed: {own}; removed here so far: crusher 1"
        )
    );
    assert!(!services(&stopped).contains(&CustomerDataDeletionService::DataStore));
    assert!(agent.sent.lock().unwrap().is_empty());
    assert!(!in_progress(&stopped));

    // `c`'s apply goes on in review's own task.
    deployer.release.notify_one();
    eventually("the apply on c", || {
        live_on(&test_store, C, "reconverge", 1).is_none()
    })
    .await;
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_with(&test_store, 7, &agent, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;
    assert_eq!(deployer.removes()[3..], [remove_call(A, "piglet", 1)]);
    assert!(!in_progress(&job(&test_store.store, 7)));
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_sensor_unreported_for_an_hour_fails() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    let agent = Arc::new(RecordingAgentManager {
        hold_delivery: true,
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;

    tokio::time::sleep(Duration::from_mins(59)).await;
    assert_eq!(
        status_of(
            &job(&test_store.store, 7),
            CustomerDataDeletionService::Sensor,
            A
        ),
        CustomerDataDeletionStatus::InProgress
    );
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    let sensor = service_of(&stopped, CustomerDataDeletionService::Sensor, A).unwrap();
    assert_eq!(
        sensor.error.as_deref(),
        Some("no deletion report from a.example within 1 hour")
    );
    assert!(sensor.completed_at.unwrap() >= CLOCK_START + REPORT_DEADLINE_NANOS);
    assert!(!in_progress(&stopped));
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
    another_customer_is_accepted(&test_store).await;
}

#[tokio::test(start_paused = true)]
async fn a_removed_row_left_recorded_stops_the_deletion_after_an_hour() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let (deployer, agent, manager) = delete_sensor_leaving_its_row(&test_store).await;
    let removed = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_mins(1)).await;
    let waiting = job(&test_store.store, 7);
    assert!(in_progress(&waiting));
    tokio::time::sleep(Duration::from_mins(58)).await;
    assert_eq!(job(&test_store.store, 7), waiting);
    assert_eq!(deployer.removes(), [remove_call(A, "piglet", 1)]);
    assert_eq!(
        request_with(&test_store, 9, &agent, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::BlockedByAnotherDeletion
    );
    assert_eq!(
        request_with(
            &test_store,
            9,
            &agent,
            &deployer,
            &Arc::new(CustomerDataDeletionTaskManager::default()),
        )
        .await,
        CustomerDataDeletionRequestStatus::BlockedByAnotherDeletion
    );

    finish_supervisor(&manager).await;
    assert!(removed.elapsed() <= Duration::from_hours(1) + STAGE_POLL_INTERVAL);
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        status_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        CustomerDataDeletionStatus::Failed
    );
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        ROW_LEFT_RECORDED
    );
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!in_progress(&stopped));
    assert_eq!(deployer.removes(), [remove_call(A, "piglet", 1)]);
    assert_eq!(nodes_of(&test_store, 7), 1);
    another_customer_is_accepted(&test_store).await;
}

#[tokio::test(start_paused = true)]
async fn a_removed_row_dropped_during_the_wait_ends_it_on_the_next_poll() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let (deployer, _agent, manager) = delete_sensor_leaving_its_row(&test_store).await;
    tokio::time::sleep(Duration::from_mins(30)).await;
    assert_eq!(
        status_of(
            &job(&test_store.store, 7),
            CustomerDataDeletionService::ModuleRemoval,
            A
        ),
        CustomerDataDeletionStatus::InProgress
    );
    drop_row(&test_store.store, A, "piglet", 1);
    tokio::time::sleep(STAGE_POLL_INTERVAL + Duration::from_secs(1)).await;
    assert_eq!(
        status_of(
            &job(&test_store.store, 7),
            CustomerDataDeletionService::ModuleRemoval,
            A
        ),
        CustomerDataDeletionStatus::Succeeded
    );
    finish_supervisor(&manager).await;
    assert!(all_succeeded(&job(&test_store.store, 7)));
    assert_eq!(deployer.removes(), [remove_call(A, "piglet", 1)]);
}

#[tokio::test(start_paused = true)]
async fn a_fresh_install_is_waited_for_and_its_row_removed() {
    const COLLECTOR_KEY: &str = "0f6c5d9e-2b1a-4c3d-8e7f-a1b2c3d4e5f6";
    const INSTALL_KEY: &str = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    let install = live_attempt(INSTALL_KEY, OperationAction::Install, A, "crusher", Some(1));
    write_attempt(&test_store.store, &install);
    read_store(&test_store.store)
        .unwrap()
        .system_log_collector_map()
        .append_install_key(A, COLLECTOR_KEY, None)
        .unwrap();
    write_attempt(
        &test_store.store,
        &live_attempt(
            COLLECTOR_KEY,
            OperationAction::Install,
            A,
            "reproduce",
            Some(1),
        ),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store).logging_with(&agent));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;

    tokio::time::sleep(Duration::from_mins(20)).await;
    assert_eq!(
        status_of(
            &job(&test_store.store, 7),
            CustomerDataDeletionService::ModuleRemoval,
            A
        ),
        CustomerDataDeletionStatus::InProgress
    );
    // The install succeeds and adds its row.
    push_agent(
        &test_store.store,
        A,
        numbered_agent(AgentKind::TimeSeriesGenerator, 1),
    );
    write_attempt(
        &test_store.store,
        &ended(
            install,
            OperationOutcome::Succeeded,
            OperationFailureKind::Other,
        ),
    );
    finish_supervisor(&manager).await;

    assert!(deployer.removes().contains(&remove_call(A, "crusher", 1)));
    // The system log collector's install, still live, was not waited for.
    assert!(live_on(&test_store, A, "reproduce", 1).is_some());
    assert!(!in_progress(&job(&test_store.store, 7)));
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_customer_with_no_node_is_deleted_without_any_uninstall() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_policy(&read_store(&test_store.store).unwrap(), "only", 7, "x");
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    let done = job(&test_store.store, 7);
    assert_eq!(services(&done), [CustomerDataDeletionService::Review]);
    assert_eq!(
        review_of(&done).status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
}

#[tokio::test(start_paused = true)]
async fn a_row_registered_by_hand_is_removed_from_the_records_only() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let node = put_active_node(&test_store, 7, A);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
    let store = read_store(&test_store.store).unwrap();
    assert!(store.node_map().get_by_id(node).unwrap().is_none());
    assert!(
        store
            .agents_map()
            .get(node, "001.piglet")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .external_service_map()
            .get(node, "001.giganto")
            .unwrap()
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn a_remove_failing_after_the_signal_records_nothing() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let mut deployer = RecordingDeployer::new(&test_store.store)
        .answer(remove_call(A, "piglet", 1), [RemoveAnswer::Other]);
    deployer.shut_down_on_remove = Some(Arc::clone(&manager));
    let deployer = Arc::new(deployer);
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    deployer.remove_started.notified().await;
    let before = job(&test_store.store, 7);
    tokio::time::timeout(Duration::from_secs(15), manager.shutdown_and_wait())
        .await
        .unwrap();
    let after = job(&test_store.store, 7);
    assert_eq!(after, before);
    assert_eq!(
        status_of(&after, CustomerDataDeletionService::ModuleRemoval, A),
        CustomerDataDeletionStatus::InProgress
    );
}

#[tokio::test(start_paused = true)]
async fn giving_up_a_host_after_a_stage_2_failure_completes_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let deployer = stop_in_stage_2_on_a(&test_store).await;
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
            .await
            .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;

    assert_eq!(removes_on(&deployer, A), 1);
    assert!(agent.dispatched_nothing());
    assert!(agent.sent.lock().unwrap().is_empty());
    assert_eq!(
        deployer.give_ups(),
        [remove_call(A, "piglet", 1), remove_call(A, "giganto", 1)]
    );
    let done = job(&test_store.store, 7);
    assert_eq!(done.abandoned_hosts, [A]);
    assert_eq!(
        error_of(&done, CustomerDataDeletionService::ModuleRemoval, A),
        "abandoned: host a.example was given up; left on the host: piglet 1, giganto 1, \
             the customer's data in 001.giganto.a.example"
    );
    assert_eq!(
        data_store_result(&done, A_DATA_STORE).error.as_deref(),
        Some(
            "abandoned: host a.example was given up; left on the host: the customer's data \
                 in 001.giganto.a.example"
        )
    );
    assert_eq!(
        service_of(&done, CustomerDataDeletionService::ModuleRemoval, C)
            .unwrap()
            .error,
        None
    );
    assert!(all_succeeded(&done), "{done:?}");
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn giving_up_a_host_whose_sensor_never_reported_completes_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    let agent = Arc::new(RecordingAgentManager {
        hold_delivery: true,
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    let sensor = service_of(&stopped, CustomerDataDeletionService::Sensor, A)
        .unwrap()
        .clone();
    assert_eq!(sensor.status, CustomerDataDeletionStatus::Failed);

    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
            .await
            .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    let given_up = job(&test_store.store, 7);
    let abandoned = service_of(&given_up, CustomerDataDeletionService::Sensor, A).unwrap();
    assert_eq!(abandoned.requested_at, sensor.requested_at);
    assert_eq!(
        abandoned.error.as_deref(),
        Some("abandoned: host a.example was given up; left on the host: the customer's files")
    );
    finish_supervisor(&manager).await;

    assert!(agent.dispatched_nothing());
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
    assert_eq!(deployer.give_ups(), [remove_call(A, "piglet", 1)]);
    let done = job(&test_store.store, 7);
    let module_removal = service_of(&done, CustomerDataDeletionService::ModuleRemoval, A).unwrap();
    assert_eq!(module_removal.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(
        module_removal.error.as_deref(),
        Some(
            "abandoned: host a.example was given up; left on the host: piglet 1, the \
                 customer's files"
        )
    );
    assert!(all_succeeded(&done), "{done:?}");
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_removal_live_at_the_give_up_is_waited_for_even_if_it_fails() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let deployer = stop_in_stage_2_on_a(&test_store).await;
    let removal = live_attempt("remove-live", OperationAction::Remove, A, "piglet", Some(1));
    write_attempt(&test_store.store, &removal);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_mins(20)).await;
    assert_eq!(deployer.give_ups(), Vec::<RemoveCall>::new());
    write_attempt(
        &test_store.store,
        &ended(
            removal,
            OperationOutcome::Failed,
            OperationFailureKind::ServiceFailed,
        ),
    );
    finish_supervisor(&manager).await;
    assert_eq!(
        deployer.give_ups(),
        [remove_call(A, "piglet", 1), remove_call(A, "giganto", 1)]
    );
    let done = job(&test_store.store, 7);
    assert!(all_succeeded(&done), "{done:?}");
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_plain_retry_after_a_give_up_keeps_the_host_given_up() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_give_up_fixture(&test_store);
    let first = Arc::new(RecordingAgentManager {
        fail_reports: vec![format!("piglet.{A}")],
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let deployer = Arc::new(
        RecordingDeployer::new(&test_store.store)
            .answer(remove_call(C, "crusher", 1), [RemoveAnswer::Other]),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &first, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());

    // The give-up stops on `c`'s removal, before any row of `a` is given
    // up.
    let second = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    give_up_with(&test_store, &[A], &[], &second, deployer.clone(), &manager)
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        "stopped before this part: removing crusher 1 on c.example failed: the apply was \
             aborted"
    );
    assert!(!in_progress(&stopped));
    assert_eq!(deployer.give_ups(), Vec::<RemoveCall>::new());

    let third = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_with(&test_store, 7, &third, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;

    assert_eq!(removes_on(&deployer, A), 0);
    assert_eq!(
        deployer.give_ups(),
        [remove_call(A, "piglet", 1), remove_call(A, "giganto", 1)]
    );
    for agent in [&second, &third] {
        assert!(agent.dispatched_nothing());
        assert!(agent.sent.lock().unwrap().is_empty());
    }
    let done = job(&test_store.store, 7);
    assert_eq!(done.abandoned_hosts, [A]);
    assert_eq!(
        error_of(&done, CustomerDataDeletionService::ModuleRemoval, A),
        "abandoned: host a.example was given up; left on the host: piglet 1, giganto 1, \
             the customer's files, the customer's data in 001.giganto.a.example"
    );
    assert!(all_succeeded(&done), "{done:?}");
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_give_up_of_a_removed_row_left_recorded_stops_after_an_hour() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    stop_in_stage_2_on_a(&test_store).await;
    write_attempt(
        &test_store.store,
        &ended(
            live_attempt("remove-left", OperationAction::Remove, A, "piglet", Some(1)),
            OperationOutcome::Succeeded,
            OperationFailureKind::Other,
        ),
    );
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let retried = tokio::time::Instant::now();
    give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_mins(59)).await;
    assert!(in_progress(&job(&test_store.store, 7)));
    assert_eq!(deployer.give_ups(), Vec::<RemoveCall>::new());

    finish_supervisor(&manager).await;
    assert!(retried.elapsed() <= Duration::from_hours(1) + STAGE_POLL_INTERVAL);
    assert_eq!(deployer.give_ups(), Vec::<RemoveCall>::new());
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        status_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        CustomerDataDeletionStatus::Failed
    );
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        ROW_LEFT_RECORDED
    );
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!in_progress(&stopped));
    assert_eq!(stopped.abandoned_hosts, [A]);
}

/// A job created before the Siro and `flared` rows were added runs stage 2
/// without removing them or recording them, while the node's other modules
/// are removed; the Review stage then refuses to delete the node they run
/// on.
#[tokio::test(start_paused = true)]
async fn stage_2_leaves_siro_and_flared_rows_alone() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let node = put_customer_node(
        &test_store,
        7,
        A,
        vec![
            numbered_agent(AgentKind::Sensor, 1),
            numbered_agent(AgentKind::TimeSeriesGenerator, 1),
            numbered_agent(AgentKind::Unsupervised, 1),
        ],
    );
    put_customer_data_store(&test_store, 7, B, 1, Vec::new());
    put_job_in_stage_2(&test_store);
    {
        let store = read_store(&test_store.store).unwrap();
        let mut map = store.node_map();
        let (stored, _, _) = map.get_by_id(node).unwrap().unwrap();
        let old = review_database::NodeUpdate::from(stored.clone());
        let mut new = review_database::NodeUpdate::from(stored);
        new.external_services = vec![
            shared_service(ExternalServiceKind::Siro, Some(1)),
            shared_service(ExternalServiceKind::Flared, Some(2)),
        ];
        map.update(node, &old, &new).unwrap();
    }
    // A live update of the Siro row does not hold the stage up.
    write_attempt(
        &test_store.store,
        &live_attempt("siro-update", OperationAction::Update, A, "siro", Some(1)),
    );

    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store).logging_with(&agent));
    recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store))
        .unwrap()
        .start(
            deployer.clone(),
            agent.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;

    assert_eq!(
        sorted(deployer.removes()),
        sorted(vec![
            remove_call(A, "piglet", 1),
            remove_call(A, "crusher", 1),
            remove_call(A, "reconverge", 1),
            remove_call(B, "giganto", 1),
        ])
    );
    let stopped = job(&test_store.store, 7);
    let module_removal = service_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A)
        .unwrap()
        .clone();
    assert_eq!(
        module_removal.status,
        CustomerDataDeletionStatus::Succeeded,
        "{stopped:?}"
    );
    assert!(
        !format!("{module_removal:?}").contains("siro")
            && !format!("{module_removal:?}").contains("flared"),
        "{module_removal:?}"
    );
    let review = review_of(&stopped);
    assert_eq!(review.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        review.error.as_deref(),
        Some(
            "the customer's nodes still hold installed modules: a.example siro 1, a.example \
             flared 2"
        )
    );
    let store = read_store(&test_store.store).unwrap();
    let (kept, _, _) = store.node_map().get_by_id(node).unwrap().unwrap();
    assert_eq!(
        kept.external_services
            .iter()
            .map(|service| service.kind)
            .collect::<Vec<_>>(),
        [ExternalServiceKind::Siro, ExternalServiceKind::Flared]
    );
    assert_eq!(kept.agents, Vec::<Agent>::new());
}

#[test]
#[allow(clippy::too_many_lines)] // One fixture checks ordering, moved nodes and repeated deletion.
fn engine_counts_are_removed_after_nodes_by_their_stored_customer_and_only_once() {
    use review_protocol::types::{
        DetectionModel, EngineExclusionReport, ExcludedCount, IndicatorKind, SignatureStatusReport,
        TruncatedCount, TruncationKey, TruncationOrigin,
    };

    let test_store = TestStore::new();
    let own = put_hog_node(&test_store, 7, "own.example");
    let moved = put_hog_node(&test_store, 7, "moved.example");
    let other = put_hog_node(&test_store, 8, "other.example");
    let time = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let day = jiff::civil::date(2023, 11, 14);
    {
        let store = read_store(&test_store.store).unwrap();
        for customer in [7, 8] {
            store
                .network_lists_map()
                .replace(
                    customer,
                    1,
                    vec![NetworkListEntry {
                        id: 5,
                        name: "entry".to_string(),
                        group: HostNetworkGroup::new(vec![], vec![], vec![]),
                    }],
                    vec![],
                )
                .unwrap();
        }
        for (instance, count) in [(&own, 7), (&moved, 11), (&other, 13)] {
            store
                .set_signature_status_report(
                    instance,
                    &SignatureStatusReport {
                        loaded: vec![],
                        truncated: vec![TruncatedCount {
                            detection_model: DetectionModel::ThreatFeedMatch,
                            key: TruncationKey::Indicator {
                                list_id: "feed".into(),
                                indicator_kind: IndicatorKind::Domain,
                                indicator: "evil.example".into(),
                            },
                            origin: TruncationOrigin::Addr("10.0.0.1".parse().unwrap()),
                            window_start: time.as_nanosecond().try_into().unwrap(),
                            count,
                        }],
                        truncated_overflow: 0,
                        os_gated_skipped: vec![],
                        home_net_fallback: false,
                        indicator_lists: vec![],
                        applied_revision: None,
                        first_seen_binary: None,
                        kerberoasting: None,
                        listed_address_logon: None,
                        roasted_account_logon: None,
                        dropped_records: Vec::new(),
                        script_content: None,
                        yara: None,
                    },
                    time,
                )
                .unwrap();
            store
                .set_engine_exclusion_report(
                    instance,
                    &EngineExclusionReport {
                        counts: vec![ExcludedCount {
                            entry: 5,
                            day,
                            count,
                        }],
                    },
                )
                .unwrap();
        }
        let (node, _, _) = store.node_map().get_by_id(moved.node_id).unwrap().unwrap();
        let old = review_database::NodeUpdate::from(node.clone());
        let mut new = review_database::NodeUpdate::from(node);
        new.profile.as_mut().unwrap().customer_id = 8;
        store.node_map().update(moved.node_id, &old, &new).unwrap();
        assert_eq!(
            store
                .signature_truncation_daily(day, Some(&[7]))
                .unwrap()
                .first()
                .unwrap()
                .count,
            18
        );
        assert_eq!(
            store
                .engine_exclusion_totals(7)
                .unwrap()
                .first()
                .unwrap()
                .count,
            18
        );
    }
    let other_counts = {
        let store = read_store(&test_store.store).unwrap();
        (
            store.signature_truncation_daily(day, Some(&[8])).unwrap(),
            store.engine_exclusion_totals(8).unwrap(),
        )
    };
    let targets = collect_initial_plan(&test_store.store, 7)
        .unwrap()
        .unwrap()
        .review_targets
        .unwrap();
    let own_id = own.node_id;
    let worker_store = Arc::clone(&test_store.store);
    let hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::EngineCounts {
                assert!(
                    read_store(&worker_store)
                        .unwrap()
                        .node_map()
                        .get_by_id(own_id)
                        .unwrap()
                        .is_none()
                );
            }
            Ok(())
        }),
    );
    for _ in 0..2 {
        delete_review_data(
            &test_store.store,
            &TimeSeriesGenerationPoliciesLock::default(),
            &PacketHoldOperations::default(),
            7,
            &targets,
        )
        .unwrap();
        let store = read_store(&test_store.store).unwrap();
        assert_eq!(
            store.signature_truncation_daily(day, Some(&[7])).unwrap(),
            []
        );
        // Check the stored reports too: the exclusion list has already gone.
        assert_eq!(store.remove_customer_engine_counts(7).unwrap(), (0, 0));
        assert_eq!(
            store.signature_truncation_daily(day, None).unwrap(),
            other_counts.0
        );
        assert_eq!(store.engine_exclusion_totals(8).unwrap(), other_counts.1);
        assert!(store.node_map().get_by_id(moved.node_id).unwrap().is_some());
        assert!(store.node_map().get_by_id(other.node_id).unwrap().is_some());
    }
    drop(hook);
}
