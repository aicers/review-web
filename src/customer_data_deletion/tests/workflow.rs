use super::*;
use crate::graphql::{
    logging_test_support::CapturedEvents, store_failure::test_support::assert_store_failure,
};

#[test]
fn only_the_service_segment_matches() {
    for service in ["piglet", "reproduce"] {
        assert!(agent_has_service(&format!("001.{service}"), service));
        assert!(agent_has_service(
            &format!("001.{service}.node.example"),
            service
        ));
        for key in [
            format!("{service}.hog.node.example"),
            format!("001.hog.{service}.example"),
            format!("001.not-{service}.example"),
            service.to_string(),
        ] {
            assert!(!agent_has_service(&key, service), "{key}");
        }
    }
}

#[tokio::test]
async fn missing_associated_records_abort_before_persisting_or_spawning() {
    let test_store = TestStore::new();
    let node_id = put_active_node(&test_store, 1, "one.example");
    read_store(&test_store.store)
        .unwrap()
        .agents_map()
        .delete(node_id, "001.piglet")
        .unwrap();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent_manager: SharedAgentManager = Arc::new(RecordingAgentManager::default());

    let error = request_deletion(
        1,
        &test_store.store,
        &agent_manager,
        &endpoints(),
        &deployer(&test_store),
        &manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap_err();

    let error = format!("{error:#}");
    assert!(error.contains("connected records"));
    assert!(error.contains("001.piglet"));
    assert!(manager.state.lock().await.active.is_none());
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .customer_data_deletion_map()
            .get(1)
            .unwrap()
            .is_none()
    );

    let node_id = put_active_node(&test_store, 2, "two.example");
    read_store(&test_store.store)
        .unwrap()
        .external_service_map()
        .delete(node_id, "001.giganto")
        .unwrap();
    let error = request_deletion(
        2,
        &test_store.store,
        &agent_manager,
        &endpoints(),
        &deployer(&test_store),
        &manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("connected records"));
    assert!(error.contains("001.giganto"));
    assert!(manager.state.lock().await.active.is_none());
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .customer_data_deletion_map()
            .get(2)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn mutation_rejects_non_admin_before_reading_state() {
    let test_store = TestStore::new();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    put_active_node(&test_store, 1, "protected.example");
    let agent_manager = Arc::new(RecordingAgentManager::default());
    let shared: SharedAgentManager = agent_manager.clone();
    let schema = test_schema(&test_store, shared, Arc::clone(&manager));
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        let response = schema
            .execute(
                Request::new(r#"mutation { deleteCustomerData(customerId: "1") }"#)
                    .data(RoleGuard::Role(role))
                    .data(SocketAddr::from(([127, 0, 0, 1], 1))),
            )
            .await;
        assert_eq!(response.errors.len(), 1);
        assert!(manager.state.lock().await.active.is_none());
        assert!(agent_manager.targets.lock().unwrap().is_empty());
    }
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .customer_data_deletion_map()
            .get(1)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn persisted_other_customer_in_progress_takes_precedence() {
    let test_store = TestStore::new();
    for customer_id in [1, 2] {
        put_job(
            &test_store.store,
            customer_id,
            vec![pending_result(
                CustomerDataDeletionService::Sensor,
                &[if customer_id == 1 { "one" } else { "two" }],
            )],
        );
    }
    let agent_manager: SharedAgentManager = Arc::new(RecordingAgentManager::default());
    let status = request_deletion(
        1,
        &test_store.store,
        &agent_manager,
        &endpoints(),
        &deployer(&test_store),
        &Arc::new(CustomerDataDeletionTaskManager::default()),
        GiveUp::default(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        status,
        CustomerDataDeletionRequestStatus::BlockedByAnotherDeletion
    );
}

#[tokio::test]
async fn completed_and_in_progress_jobs_return_without_starting_work() {
    let test_store = TestStore::new();
    put_job(
        &test_store.store,
        1,
        vec![terminal_result(
            CustomerDataDeletionService::Review,
            "one",
            CustomerDataDeletionStatus::Succeeded,
        )],
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent_manager: SharedAgentManager = Arc::new(RecordingAgentManager::default());
    assert_eq!(
        request_deletion(
            1,
            &test_store.store,
            &agent_manager,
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
    put_job(
        &test_store.store,
        2,
        vec![pending_result(
            CustomerDataDeletionService::Sensor,
            &["two"],
        )],
    );
    assert_eq!(
        request_deletion(
            2,
            &test_store.store,
            &agent_manager,
            &endpoints(),
            &deployer(&test_store),
            &manager,
            GiveUp::default(),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::DeletionInProgress
    );
    assert!(manager.state.lock().await.active.is_none());
}

#[tokio::test]
async fn active_supervisor_distinguishes_same_and_other_customer() {
    let test_store = TestStore::new();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let release = Arc::new(tokio::sync::Notify::new());
    let task_release = Arc::clone(&release);
    let supervisor = tokio::spawn(async move { task_release.notified().await });
    manager.state.lock().await.active = Some((3, supervisor));
    let agent_manager: SharedAgentManager = Arc::new(RecordingAgentManager::default());
    assert_eq!(
        request_deletion(
            3,
            &test_store.store,
            &agent_manager,
            &endpoints(),
            &deployer(&test_store),
            &manager,
            GiveUp::default(),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::DeletionInProgress
    );
    assert_eq!(
        request_deletion(
            4,
            &test_store.store,
            &agent_manager,
            &endpoints(),
            &deployer(&test_store),
            &manager,
            GiveUp::default(),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::BlockedByAnotherDeletion
    );
    release.notify_one();
    manager.shutdown_and_wait().await;
}

#[tokio::test]
async fn pre_start_failures_return_graphql_errors_without_starting_work() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "pre_start_failures_return_graphql_errors_without_starting_work",
    ) {
        return;
    }
    let test_store = TestStore::new();
    put_active_node(&test_store, 1, "one.example");
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::default());
    let shared: SharedAgentManager = agent.clone();
    let schema = test_schema(&test_store, shared, Arc::clone(&manager));
    for stage in [Stage::ScanJobs, Stage::CollectNodes, Stage::PersistRequest] {
        let _hook = HookGuard::install(
            &test_store.store,
            Arc::new(move |at, _| {
                if at == stage {
                    bail!("injected {stage:?} failure");
                }
                Ok(())
            }),
        );
        let (events, _guard) = CapturedEvents::start();
        let response = schema
            .execute(
                Request::new(r#"mutation { deleteCustomerData(customerId: "1") }"#)
                    .data(RoleGuard::Role(Role::SystemAdministrator)),
            )
            .await;
        assert_store_failure(
            &response.errors,
            &events,
            "cannot start customer data deletion",
        );
        let logged = events.errors().concat();
        assert!(
            logged.contains(&format!("injected {stage:?} failure")),
            "{logged}"
        );
        assert!(manager.state.lock().await.active.is_none());
        assert!(agent.targets.lock().unwrap().is_empty());
        assert!(
            read_store(&test_store.store)
                .unwrap()
                .customer_data_deletion_map()
                .get(1)
                .unwrap()
                .is_none()
        );
    }
    let failed = terminal_result(
        CustomerDataDeletionService::Sensor,
        "one.example",
        CustomerDataDeletionStatus::Failed,
    );
    put_job(&test_store.store, 1, vec![failed]);
    let before = job(&test_store.store, 1);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(|stage, _| {
            if stage == Stage::PersistRequest {
                bail!("retry persistence failed");
            }
            Ok(())
        }),
    );
    let response = schema
        .execute(
            Request::new(r#"mutation { deleteCustomerData(customerId: "1") }"#)
                .data(RoleGuard::Role(Role::SystemAdministrator)),
        )
        .await;
    assert_eq!(response.errors.len(), 1);
    assert!(manager.state.lock().await.active.is_none());
    assert!(agent.targets.lock().unwrap().is_empty());
    assert_eq!(job(&test_store.store, 1), before);
}

#[tokio::test]
async fn remote_delivery_failure_keeps_nodes_and_fails_review() {
    let test_store = TestStore::new();
    let node_id = put_active_node(&test_store, 55, "failure.example");
    put_data_store(&test_store, "ds.example", 1);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager {
        fail_delivery: true,
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let agent_manager: SharedAgentManager = agent.clone();
    let status = request_deletion(
        55,
        &test_store.store,
        &agent_manager,
        &endpoints(),
        &deployer(&test_store),
        &manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, CustomerDataDeletionRequestStatus::Accepted);
    finish_supervisor(&manager).await;
    {
        let store = read_store(&test_store.store).unwrap();
        assert!(store.node_map().get_by_id(node_id).unwrap().is_some());
    }
    let job = job(&test_store.store, 55);
    let review = job.service_results.first().unwrap();
    assert_eq!(review.service, CustomerDataDeletionService::Review);
    assert_eq!(review.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        review.error.as_deref(),
        Some("stopped before this part: delivery failed")
    );
    assert!(review.completed_at.is_some());
    for result in job.service_results.iter().skip(1) {
        assert_ne!(result.service, CustomerDataDeletionService::DataStore);
        assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
        let error = if result.service == CustomerDataDeletionService::ModuleRemoval {
            "stopped before this part: delivery failed"
        } else {
            "delivery failed"
        };
        assert_eq!(result.error.as_deref(), Some(error));
    }
    assert!(agent.sent.lock().unwrap().is_empty());

    // Nothing is left `InProgress`, so another customer's deletion runs.
    put_active_node(&test_store, 56, "other.example");
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let shared: SharedAgentManager = Arc::new(RecordingAgentManager::default());
    assert_eq!(
        request_deletion(
            56,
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
    manager.shutdown_and_wait().await;
}

#[tokio::test]
async fn deletion_waits_for_a_held_time_series_generation_policies_lock() {
    let test_store = TestStore::new();
    let node = put_active_node(&test_store, 1, "one.example");
    put_active_node(&test_store, 2, "two.example");
    let (own, other) = {
        let store = read_store(&test_store.store).unwrap();
        (
            put_policy(&store, "own", 1, "piglet.one.example"),
            put_policy(&store, "other", 2, "piglet.two.example"),
        )
    };
    put_job(
        &test_store.store,
        1,
        vec![pending_result(
            CustomerDataDeletionService::Review,
            &["one.example"],
        )],
    );
    let lock = Arc::new(TimeSeriesGenerationPoliciesLock::default());
    // A `removeTimeSeriesGenerationPolicies` holds the lock from its checks
    // through its last removal, so the deletion cannot take a policy it
    // checked.
    let guard = lock.hold().await;

    let targets = restore_review_targets(&test_store.store, 1, &["one.example".into()]).unwrap();
    let worker = tokio::spawn(run_review_worker_and_persist(
        Arc::clone(&test_store.store),
        Arc::clone(&lock),
        Arc::default(),
        agents(),
        endpoints(),
        1,
        targets,
    ));
    while lock.users() < 2 {
        tokio::task::yield_now().await;
    }
    {
        let store = read_store(&test_store.store).unwrap();
        assert!(store.node_map().get_by_id(node).unwrap().is_none());
        let map = store.time_series_generation_policy_map();
        assert!(map.get_by_id(own).unwrap().is_some());
        assert!(map.get_by_id(other).unwrap().is_some());
    }
    drop(guard);
    worker.await.unwrap();

    assert_eq!(lock.users(), 0);
    assert_eq!(
        job(&test_store.store, 1).service_results.remove(0).status,
        CustomerDataDeletionStatus::Succeeded
    );
    let store = read_store(&test_store.store).unwrap();
    let map = store.time_series_generation_policy_map();
    assert!(map.get_by_id(own).unwrap().is_none());
    assert!(map.get_by_id(other).unwrap().is_some());
}

#[tokio::test]
async fn deletion_fails_while_another_customer_names_its_indicator() {
    let test_store = TestStore::new();
    let (model, foreign) = {
        let store = read_store(&test_store.store).unwrap();
        let engine = insert_engine_node(&store, 1);
        let model = TestModel {
            instance: engine,
            ..TestModel::new("model", 1)
        }
        .replace(&store);
        insert_indicator(&store, "indicator", model);
        let other_engine = insert_engine_node(&store, 2);
        insert_definition(&store, "foreign", 2, &other_engine, "indicator");
        (
            model,
            store.training_definition("foreign").unwrap().unwrap(),
        )
    };

    assert_eq!(delete_customer_data(&test_store, 1).await, "ACCEPTED");
    let failed = review_result(&test_store.store, 1);
    assert_eq!(failed.status, CustomerDataDeletionStatus::Failed);
    let error = failed.error.unwrap();
    assert!(
        error.contains("deleting Unsupervised Engine records for customer 1"),
        "{error}"
    );
    assert!(error.contains("is used by training definition"), "{error}");
    {
        let store = read_store(&test_store.store).unwrap();
        assert_eq!(store.training_definition("foreign").unwrap(), Some(foreign));
        assert_eq!(store.model_map().load_model(model).unwrap().name, "model");
        store.remove_training_definition("foreign").unwrap();
    }

    assert_eq!(delete_customer_data(&test_store, 1).await, "ACCEPTED");
    assert_eq!(
        review_result(&test_store.store, 1).status,
        CustomerDataDeletionStatus::Succeeded
    );
    {
        let store = read_store(&test_store.store).unwrap();
        assert_eq!(customer_models(&store, 1), Vec::<String>::new());
        assert!(
            store
                .model_indicator_map()
                .get("indicator")
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        delete_customer_data(&test_store, 1).await,
        "ALREADY_COMPLETED"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn deletion_stops_at_each_failed_boundary_and_retry_finishes() {
    const DAI_SENSOR: &str = "piglet.one.example";
    const DAI_IP: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
    const STAGES: [Stage; 9] = [
        Stage::Events,
        Stage::Dai,
        Stage::TrafficFilters,
        Stage::CustomerNetworks,
        Stage::NetworkLists,
        Stage::Channels,
        Stage::Nodes,
        Stage::ConfigHistory,
        Stage::Unsupervised,
    ];
    let test_store = TestStore::new();
    put_channels(&test_store, 2);
    let other_channels = channels(&read_store(&test_store.store).unwrap(), 2);
    for (index, fail_stage) in STAGES.into_iter().enumerate() {
        let node = put_active_node(&test_store, 1, "one.example");
        put_customer_network_data(&test_store, 1);
        put_channels(&test_store, 1);
        put_dns_event(
            &test_store,
            1,
            "piglet.one.example",
            i64::try_from(index * 2 + 10).unwrap(),
        );
        put_dns_event(
            &test_store,
            2,
            "piglet.one.example.extra",
            i64::try_from(index * 2 + 11).unwrap(),
        );
        {
            let store = read_store(&test_store.store).unwrap();
            store
                .traffic_filter_map()
                .add_rules(
                    "one.example",
                    "10.0.0.0/24".parse().unwrap(),
                    None,
                    None,
                    None,
                )
                .unwrap();
            TestModel::new("model", 1).replace(&store);
        }
        let dai_now = seed_dai(
            &read_store(&test_store.store).unwrap(),
            1,
            &[DAI_SENSOR],
            DAI_IP,
        );
        put_job(
            &test_store.store,
            1,
            vec![pending_result(
                CustomerDataDeletionService::Review,
                &["one.example"],
            )],
        );
        let visited = Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls = Arc::clone(&visited);
        let hook = HookGuard::install(
            &test_store.store,
            Arc::new(move |stage, _| {
                if STAGES.contains(&stage) {
                    calls.lock().unwrap().push(stage);
                }
                if stage == fail_stage {
                    bail!("injected RocksDB boundary error");
                }
                Ok(())
            }),
        );
        let targets =
            restore_review_targets(&test_store.store, 1, &["one.example".into()]).unwrap();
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
        let expected: Vec<_> = STAGES
            .into_iter()
            .take_while(|s| *s != fail_stage)
            .chain([fail_stage])
            .collect();
        assert_eq!(*visited.lock().unwrap(), expected);
        let failed = job(&test_store.store, 1);
        assert_eq!(
            failed.service_results.first().unwrap().status,
            CustomerDataDeletionStatus::Failed
        );
        if fail_stage == Stage::Events {
            let error = failed
                .service_results
                .first()
                .unwrap()
                .error
                .as_ref()
                .unwrap();
            assert!(error.contains("events"));
            assert!(error.contains("piglet.one.example"));
            assert!(error.contains("reproduce.one.example"));
            assert!(error.contains("injected RocksDB boundary error"));
        }
        let error_context = match fail_stage {
            Stage::Dai => Some("deleting device identification data for customer 1"),
            Stage::CustomerNetworks => Some("deleting customer networks for customer 1"),
            Stage::NetworkLists => Some("deleting network lists for customer 1"),
            Stage::Channels => Some("deleting channels for customer 1"),
            Stage::ConfigHistory => Some("deleting configuration history for customer 1"),
            Stage::Unsupervised => Some("deleting Unsupervised Engine records for customer 1"),
            _ => None,
        };
        if let Some(context) = error_context {
            let error = failed
                .service_results
                .first()
                .unwrap()
                .error
                .as_ref()
                .unwrap();
            assert!(error.contains(context));
            assert!(error.contains("injected RocksDB boundary error"));
        }
        {
            let store = read_store(&test_store.store).unwrap();
            let target_event_exists = store.events().iter_forward().any(|entry| {
                matches!(
                    entry.unwrap().1.event().sensor.as_deref(),
                    Some(sensor) if sensor == "piglet.one.example"
                )
            });
            assert_eq!(target_event_exists, fail_stage == Stage::Events);
            // The node table still gives customer 1 the sensor, so its
            // cursors are listed for it.
            let dai_kept = matches!(fail_stage, Stage::Events | Stage::Dai);
            assert_dai_rows(
                &dai_rows(&store, 1, &[DAI_SENSOR], DAI_IP, dai_now),
                dai_kept,
            );
            assert_eq!(
                dai_cursor_sensors(&store, 1, dai_now) == [DAI_SENSOR],
                dai_kept
            );
            assert_eq!(
                store
                    .traffic_filter_map()
                    .get("one.example")
                    .unwrap()
                    .is_some(),
                matches!(
                    fail_stage,
                    Stage::Events | Stage::Dai | Stage::TrafficFilters
                )
            );
            assert_eq!(
                store.customer_networks_map().get(1).unwrap().is_some(),
                matches!(
                    fail_stage,
                    Stage::Events | Stage::Dai | Stage::TrafficFilters | Stage::CustomerNetworks
                )
            );
            assert_eq!(
                store.network_lists_map().get(1).unwrap().is_some(),
                matches!(
                    fail_stage,
                    Stage::Events
                        | Stage::Dai
                        | Stage::TrafficFilters
                        | Stage::CustomerNetworks
                        | Stage::NetworkLists
                )
            );
            let channels_kept = !matches!(
                fail_stage,
                Stage::Nodes | Stage::ConfigHistory | Stage::Unsupervised
            );
            assert_eq!(channels(&store, 1).len(), if channels_kept { 2 } else { 0 });
            assert_eq!(channels(&store, 2), other_channels);
            let nodes_kept = !matches!(fail_stage, Stage::ConfigHistory | Stage::Unsupervised);
            assert_eq!(
                store.node_map().get_by_id(node).unwrap().is_some(),
                nodes_kept
            );
            assert_eq!(
                store
                    .agents_map()
                    .get(node, "001.piglet")
                    .unwrap()
                    .is_some(),
                nodes_kept
            );
            assert_eq!(
                store
                    .external_service_map()
                    .get(node, "001.giganto")
                    .unwrap()
                    .is_some(),
                nodes_kept
            );
            assert_eq!(customer_models(&store, 1), ["model"]);
        }
        drop(hook);
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        let agent = Arc::new(RecordingAgentManager::default());
        let shared: SharedAgentManager = agent.clone();
        assert_eq!(
            request_deletion(
                1,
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
        finish_supervisor(&manager).await;
        assert_eq!(
            job(&test_store.store, 1)
                .service_results
                .first()
                .unwrap()
                .status,
            CustomerDataDeletionStatus::Succeeded
        );
        assert!(agent.targets.lock().unwrap().is_empty());
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        assert_eq!(
            request_deletion(
                1,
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
        let store = read_store(&test_store.store).unwrap();
        assert!(store.customer_networks_map().get(1).unwrap().is_none());
        assert!(store.network_lists_map().get(1).unwrap().is_none());
        assert_eq!(channels(&store, 1), []);
        assert_eq!(channels(&store, 2), other_channels);
        assert_dai_rows(&dai_rows(&store, 1, &[DAI_SENSOR], DAI_IP, dai_now), false);
        assert!(
            store
                .traffic_filter_map()
                .get("one.example")
                .unwrap()
                .is_none()
        );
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
        assert!(store.events().iter_forward().all(|entry| {
            !matches!(
                entry.unwrap().1.event().sensor.as_deref(),
                Some(sensor) if sensor == "piglet.one.example"
            )
        }));
        assert!(store.events().iter_forward().any(|entry| {
            matches!(
                entry.unwrap().1.event().sensor.as_deref(),
                Some(sensor) if sensor == "piglet.one.example.extra"
            )
        }));
        assert_eq!(customer_models(&store, 1), Vec::<String>::new());
        drop(store);
    }
}

#[test]
fn associated_record_retries_attempt_every_key_and_report_only_final_failures() {
    let test_store = TestStore::new();
    let agent_attempts = Arc::new(AtomicUsize::new(0));
    let service_attempts = Arc::new(AtomicUsize::new(0));
    let hook_agent_attempts = Arc::clone(&agent_attempts);
    let hook_service_attempts = Arc::clone(&service_attempts);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| match stage {
            Stage::RetryAgent => {
                let attempt = hook_agent_attempts.fetch_add(1, Ordering::SeqCst);
                if attempt != 1 {
                    bail!("agent retry {attempt} failed");
                }
                Ok(())
            }
            Stage::RetryExternalService => {
                let attempt = hook_service_attempts.fetch_add(1, Ordering::SeqCst);
                if attempt == 1 {
                    bail!("external service retry failed");
                }
                Ok(())
            }
            _ => Ok(()),
        }),
    );
    let store = read_store(&test_store.store).unwrap();
    let error = retry_failed_associated_deletions(
        &store,
        9,
        &["agent-a".into(), "agent-b".into(), "agent-c".into()],
        &["service-a".into(), "service-b".into()],
    )
    .unwrap_err();
    drop(store);

    assert_eq!(agent_attempts.load(Ordering::SeqCst), 3);
    assert_eq!(service_attempts.load(Ordering::SeqCst), 2);
    let error = format!("{error:#}");
    assert!(error.contains("agent-a"));
    assert!(!error.contains("agent-b"));
    assert!(error.contains("agent-c"));
    assert!(!error.contains("service-a"));
    assert!(error.contains("service-b"));
}

#[test]
fn final_associated_record_failures_stop_before_the_next_node() {
    let test_store = TestStore::new();
    let first_node = put_active_node(&test_store, 1, "a.example");
    let second_node = put_active_node(&test_store, 1, "b.example");
    let _failures = AssociatedFailureGuard::install(
        &test_store.store,
        first_node,
        vec!["agent-a".into(), "agent-b".into()],
        vec!["service-a".into(), "service-b".into()],
    );
    let agent_attempts = Arc::new(AtomicUsize::new(0));
    let service_attempts = Arc::new(AtomicUsize::new(0));
    let hook_agent_attempts = Arc::clone(&agent_attempts);
    let hook_service_attempts = Arc::clone(&service_attempts);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| match stage {
            Stage::RetryAgent => {
                if hook_agent_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    bail!("agent retry failed");
                }
                Ok(())
            }
            Stage::RetryExternalService => {
                hook_service_attempts.fetch_add(1, Ordering::SeqCst);
                bail!("external service retry failed")
            }
            _ => Ok(()),
        }),
    );

    let error = delete_review_data(
        &test_store.store,
        &TimeSeriesGenerationPoliciesLock::default(),
        &PacketHoldOperations::default(),
        1,
        &ReviewDeletionTargets {
            node_ids: vec![first_node, second_node],
            host_fqdns: Vec::new(),
            event_service_fqdns: Vec::new(),
        },
    )
    .unwrap_err();

    assert_eq!(agent_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(service_attempts.load(Ordering::SeqCst), 2);
    let error = format!("{error:#}");
    assert!(error.contains("agent-a"));
    assert!(!error.contains("agent-b"));
    assert!(error.contains("service-a"));
    assert!(error.contains("service-b"));
    let store = read_store(&test_store.store).unwrap();
    assert!(store.node_map().get_by_id(first_node).unwrap().is_none());
    assert!(store.node_map().get_by_id(second_node).unwrap().is_some());
    assert!(
        store
            .agents_map()
            .get(second_node, "001.piglet")
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .external_service_map()
            .get(second_node, "001.giganto")
            .unwrap()
            .is_some()
    );
}

#[test]
fn terminal_persistence_retries_once_and_preserves_final_values() {
    let test_store = TestStore::new();
    put_job(
        &test_store.store,
        1,
        vec![pending_result(
            CustomerDataDeletionService::Review,
            &["one.example"],
        )],
    );
    let attempts = Arc::new(AtomicUsize::new(0));
    let hook_attempts = Arc::clone(&attempts);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::PersistTerminal && hook_attempts.fetch_add(1, Ordering::SeqCst) == 0
            {
                bail!("first persistence attempt failed: database unavailable");
            }
            Ok(())
        }),
    );

    persist_review_terminal(
        &test_store.store,
        1,
        CustomerDataDeletionStatus::Failed,
        Some("deletion failed: underlying database error"),
    )
    .unwrap();

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    let result = job(&test_store.store, 1).service_results.remove(0);
    assert_eq!(result.requested_at, 123);
    assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        result.error.as_deref(),
        Some("deletion failed: underlying database error")
    );
    assert!(result.completed_at.is_some());
}

#[test]
fn terminal_persistence_stops_after_two_failures() {
    let test_store = TestStore::new();
    put_job(
        &test_store.store,
        1,
        vec![pending_result(
            CustomerDataDeletionService::Review,
            &["one.example"],
        )],
    );
    let attempts = Arc::new(AtomicUsize::new(0));
    let hook_attempts = Arc::clone(&attempts);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::PersistTerminal {
                hook_attempts.fetch_add(1, Ordering::SeqCst);
                bail!("database unavailable");
            }
            Ok(())
        }),
    );

    assert!(
        persist_review_terminal(
            &test_store.store,
            1,
            CustomerDataDeletionStatus::Succeeded,
            None,
        )
        .is_err()
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        job(&test_store.store, 1).service_results.remove(0),
        pending_result(CustomerDataDeletionService::Review, &["one.example"])
    );
}

#[tokio::test]
// One scenario, whose steps build on each other.
#[allow(clippy::too_many_lines)]
async fn retry_preserves_a_service_report_received_before_persistence() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "retry_preserves_a_service_report_received_before_persistence",
    ) {
        return;
    }
    let test_store = TestStore::new();
    let node_id = put_active_node(&test_store, 1, "retry.example");
    put_job(
        &test_store.store,
        1,
        vec![
            terminal_result(
                CustomerDataDeletionService::Review,
                "retry.example",
                CustomerDataDeletionStatus::Failed,
            ),
            terminal_result(
                CustomerDataDeletionService::Sensor,
                "retry.example",
                CustomerDataDeletionStatus::Failed,
            ),
            terminal_result(
                CustomerDataDeletionService::SemiSupervised,
                "retry.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
        ],
    );
    let mut expected = job(&test_store.store, 1);
    let reported = expected.service_results.get_mut(1).unwrap();
    reported.status = CustomerDataDeletionStatus::Succeeded;
    reported.completed_at = Some(789);
    reported.error = None;
    let reported = reported.clone();
    let hook_store = Arc::clone(&test_store.store);
    // Deliver a late success after lookup but before the conditional write.
    let hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, customer_id| {
            if stage == Stage::PersistRequest {
                read_store(&hook_store)?
                    .customer_data_deletion_map()
                    .update_service(customer_id, &reported)?;
            }
            Ok(())
        }),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::default());
    let shared: SharedAgentManager = agent.clone();
    let schema = test_schema(&test_store, shared, Arc::clone(&manager));
    let (events, _guard) = CapturedEvents::start();
    let response = schema
        .execute(
            Request::new(r#"mutation { deleteCustomerData(customerId: "1") }"#)
                .data(RoleGuard::Role(Role::SystemAdministrator)),
        )
        .await;

    assert_eq!(response.errors.len(), 1);
    assert_store_failure(
        &response.errors,
        &events,
        "cannot start customer data deletion",
    );
    let logged = events.errors().concat();
    assert!(
        logged.contains("persisting customer data deletion retry for customer 1"),
        "{logged}"
    );
    assert!(logged.contains("old value mismatch"), "{logged}");
    assert_eq!(job(&test_store.store, 1), expected);
    assert!(manager.state.lock().await.active.is_none());
    assert!(agent.targets.lock().unwrap().is_empty());
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .node_map()
            .get_by_id(node_id)
            .unwrap()
            .is_some()
    );
    drop(hook);

    // An explicit retry uses the latest job and leaves successful services unchanged.
    let response = schema
        .execute(
            Request::new(r#"mutation { deleteCustomerData(customerId: "1") }"#)
                .data(RoleGuard::Role(Role::SystemAdministrator)),
        )
        .await;
    assert_eq!(response.errors, []);
    assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
    finish_supervisor(&manager).await;
    let after = job(&test_store.store, 1);
    assert_eq!(
        after.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert!(
        after
            .service_results
            .iter()
            .skip(1)
            .eq(expected.service_results.iter().skip(1))
    );
    assert!(agent.targets.lock().unwrap().is_empty());
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .node_map()
            .get_by_id(node_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn a_customer_with_no_node_left_is_deleted_when_it_has_records() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let policy = {
        let store = read_store(&test_store.store).unwrap();
        TestModel::new("model", 5).replace(&store);
        put_policy(&store, "own", 5, "piglet.gone.example")
    };
    put_data_store(&test_store, "ds.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared: SharedAgentManager = agent.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_deletion(
            5,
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
    let initial = job(&test_store.store, 5);
    assert_eq!(services(&initial), [CustomerDataDeletionService::Review]);
    assert_eq!(
        initial.service_results.first().unwrap().host_fqdns,
        Vec::<String>::new()
    );
    finish_supervisor(&manager).await;

    assert!(agent.targets.lock().unwrap().is_empty());
    {
        let sent = agent.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let target = &sent.first().unwrap().0;
        assert_eq!(target.service_fqdns(), Vec::<String>::new());
        assert_eq!(target.periodic_time_series_ids(), [policy.to_string()]);
    }
    let done = job(&test_store.store, 5);
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        data_store_result(&done, DATA_STORE).status,
        CustomerDataDeletionStatus::Succeeded
    );
    {
        let store = read_store(&test_store.store).unwrap();
        assert_eq!(customer_models(&store, 5), Vec::<String>::new());
        assert_eq!(customer_policies(&store, 5), Vec::<u32>::new());
    }

    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_deletion(
            6,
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
        CustomerDataDeletionRequestStatus::NoTarget
    );
}

#[tokio::test(start_paused = true)]
async fn a_deletion_already_in_progress_is_waited_for() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let agent = Arc::new(
        RecordingAgentManager::with_store(&test_store.store)
            .answers([DataStoreRequestAnswer::InProgress])
            .reads([Ok(Some(CustomerDataDeletionStatus::InProgress))]),
    );
    let done = delete_with_one_data_store(&test_store, &agent).await;
    assert_eq!(
        data_store_result(&done, DATA_STORE).status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(agent.sent.lock().unwrap().len(), 1);
    assert_eq!(agent.read_at.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn finished_and_empty_answers_succeed_without_reading() {
    for answer in [
        DataStoreRequestAnswer::AlreadyCompleted,
        DataStoreRequestAnswer::NoLocalTarget,
    ] {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        let agent =
            Arc::new(RecordingAgentManager::with_store(&test_store.store).answers([answer]));
        let done = delete_with_one_data_store(&test_store, &agent).await;
        assert_eq!(
            data_store_result(&done, DATA_STORE).status,
            CustomerDataDeletionStatus::Succeeded
        );
        assert!(agent.read_at.lock().unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn a_send_that_never_returns_fails_at_the_24_hour_deadline() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let agent = Arc::new(RecordingAgentManager {
        hang: Some(DataStoreCall::Send),
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let done = delete_with_one_data_store(&test_store, &agent).await;
    assert_eq!(agent.sent.lock().unwrap().len(), 1);
    let result = data_store_result(&done, DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
    let error = format!("no result from {DATA_STORE} within 24 hours");
    assert_eq!(result.error.as_deref(), Some(error.as_str()));
    assert_eq!(
        result.completed_at,
        Some(CLOCK_START + DATA_STORE_RESULT_DEADLINE_NANOS)
    );
    assert_eq!(
        done.service_results.first().unwrap().error,
        Some(format!("stopped before this part: {error}"))
    );
}

#[tokio::test(start_paused = true)]
async fn a_read_that_never_returns_counts_as_a_transport_error() {
    const SECOND: i64 = 1_000_000_000;
    let hung =
        format!("no answer from {DATA_STORE} for 10 minutes: the result query did not return");
    // Reads at 30 s, then 60 s and 90 s after the errors; the error
    // window opens with the first read that did not answer.
    for (errors, reads, failed_at) in [(0, 1, 630), (2, 3, 630)] {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        let agent = Arc::new(
            RecordingAgentManager {
                hang: Some(DataStoreCall::Read),
                ..RecordingAgentManager::with_store(&test_store.store)
            }
            .reads((0..errors).map(|_| Err("connection refused".to_string()))),
        );
        let done = delete_with_one_data_store(&test_store, &agent).await;
        assert_eq!(agent.read_at.lock().unwrap().len(), reads);
        let result = data_store_result(&done, DATA_STORE);
        assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
        assert_eq!(result.error.as_deref(), Some(hung.as_str()));
        assert_eq!(result.completed_at, Some(CLOCK_START + failed_at * SECOND));
    }

    // A read hanging past the 24-hour deadline ends at the deadline.
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(&test_store, 7, "a.example", Vec::new());
    put_data_store(&test_store, "ds.example", 1);
    put_job(
        &test_store.store,
        7,
        vec![
            pending_result(CustomerDataDeletionService::Review, &["a.example"]),
            CustomerDataDeletionServiceResult {
                requested_at: CLOCK_START - DATA_STORE_RESULT_DEADLINE_NANOS + 60 * SECOND,
                ..pending_result(CustomerDataDeletionService::DataStore, &[DATA_STORE])
            },
        ],
    );
    let agent = Arc::new(RecordingAgentManager {
        hang: Some(DataStoreCall::Read),
        ..RecordingAgentManager::with_store(&test_store.store)
    });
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
    assert_eq!(agent.read_at.lock().unwrap().len(), 1);
    let result = data_store_result(&job(&test_store.store, 7), DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        result.error,
        Some(format!("no result from {DATA_STORE} within 24 hours"))
    );
    assert_eq!(result.completed_at, Some(CLOCK_START + 60 * SECOND));
}

#[tokio::test(start_paused = true)]
async fn a_held_dispatch_holds_every_later_stage_until_its_report() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let node = put_customer_node(
        &test_store,
        7,
        "held.example",
        vec![
            numbered_agent(AgentKind::Sensor, 1),
            numbered_agent(AgentKind::SemiSupervised, 1),
        ],
    );
    put_data_store(&test_store, "ds.example", 1);
    let agent = Arc::new(RecordingAgentManager {
        hold_delivery: true,
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let shared: SharedAgentManager = agent.clone();
    let recording = Arc::new(RecordingDeployer::new(&test_store.store).logging_with(&agent));
    let deployer: SharedPackageDeployer = recording.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_deletion(
        7,
        &test_store.store,
        &shared,
        &endpoints(),
        &deployer,
        &manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap();

    // The closed gate keeps both targets `InProgress`: nothing is
    // removed, and no Data Store is asked.
    tokio::time::sleep(Duration::from_mins(50)).await;
    assert_eq!(*agent.log.lock().unwrap(), ["dispatch"]);
    assert_eq!(recording.removes(), Vec::<RemoveCall>::new());
    let held = job(&test_store.store, 7);
    assert!(
        held.service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::InProgress)
    );

    // The gate reopens and the agents report.
    for target in agent.targets.lock().unwrap().iter() {
        report_target(
            &test_store.store,
            target,
            CustomerDataDeletionStatus::Succeeded,
            None,
        );
    }
    finish_supervisor(&manager).await;
    assert_eq!(
        sorted(recording.removes()),
        sorted(vec![
            remove_call("held.example", "piglet", 1),
            remove_call("held.example", "hog", 1),
        ])
    );
    assert_eq!(
        *agent.log.lock().unwrap(),
        [
            "dispatch",
            "remove piglet 1 on held.example",
            "remove hog 1 on held.example",
            "send 001.giganto.ds.example"
        ]
    );
    let done = job(&test_store.store, 7);
    assert!(
        done.service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded),
        "{done:?}"
    );
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .node_map()
            .get_by_id(node)
            .unwrap()
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn the_stages_run_in_order() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_stage_fixture(&test_store);
    let other = put_customer_node(
        &test_store,
        8,
        "x.example",
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store).logging_with(&agent));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let at_review = Arc::new(std::sync::Mutex::new(None));
    let snapshot = Arc::clone(&at_review);
    let hook_store = Arc::clone(&test_store.store);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, customer_id| {
            if stage == Stage::Worker {
                *snapshot.lock().unwrap() = read_store(&hook_store)?
                    .customer_data_deletion_map()
                    .get(customer_id)?;
            }
            Ok(())
        }),
    );

    assert_eq!(
        request_with(&test_store, 7, &agent, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;

    // 1. the dispatch; 2. the senders on `a`; 3. the Data Store; 4. `b`'s
    // own Data Store.
    let log = agent.log.lock().unwrap().clone();
    assert_eq!(log.len(), 6, "{log:?}");
    assert_eq!(log[0], "dispatch");
    assert_eq!(
        sorted(log[1..4].to_vec()),
        sorted(vec![
            "remove piglet 1 on a.example".to_string(),
            "remove crusher 1 on a.example".to_string(),
            "remove reconverge 1 on a.example".to_string(),
        ])
    );
    assert_eq!(
        log[4..],
        [
            format!("send {B_DATA_STORE}"),
            "remove giganto 1 on b.example".to_string()
        ]
    );
    let at_remove = deployer.jobs_at_remove.lock().unwrap().clone();
    for job in &at_remove[..3] {
        assert_eq!(
            status_of(job, CustomerDataDeletionService::Sensor, A),
            CustomerDataDeletionStatus::Succeeded
        );
        assert!(!services(job).contains(&CustomerDataDeletionService::DataStore));
    }
    let at_send = agent.jobs_at_send.lock().unwrap()[0].clone();
    assert_eq!(
        status_of(&at_send, CustomerDataDeletionService::ModuleRemoval, A),
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        status_of(&at_send, CustomerDataDeletionService::ModuleRemoval, B),
        CustomerDataDeletionStatus::InProgress
    );
    let at_giganto = &at_remove[3];
    assert_eq!(
        data_store_result(at_giganto, B_DATA_STORE).status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        status_of(at_giganto, CustomerDataDeletionService::ModuleRemoval, B),
        CustomerDataDeletionStatus::InProgress
    );
    let at_review = at_review.lock().unwrap().clone().unwrap();
    assert_eq!(
        status_of(&at_review, CustomerDataDeletionService::ModuleRemoval, B),
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        review_of(&at_review).status,
        CustomerDataDeletionStatus::InProgress
    );

    let done = job(&test_store.store, 7);
    assert!(
        done.service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded),
        "{done:?}"
    );
    assert_eq!(nodes_of(&test_store, 7), 0);
    // Another customer's nodes and rows are untouched.
    let (node, _, _) = read_store(&test_store.store)
        .unwrap()
        .node_map()
        .get_by_id(other)
        .unwrap()
        .unwrap();
    assert_eq!(node.agents.len(), 1);
    assert!(
        deployer
            .removes()
            .iter()
            .all(|(host, _, _)| host != "x.example")
    );
}

#[tokio::test(start_paused = true)]
async fn every_report_is_waited_for_before_the_stop_is_recorded() {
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
        vec![numbered_agent(AgentKind::SemiSupervised, 1)],
    );
    let agent = Arc::new(RecordingAgentManager {
        hold_delivery: true,
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    agent.delivery_started.notified().await;
    let targets = agent.targets.lock().unwrap().clone();
    let sensor = targets
        .iter()
        .find(|target| target.target_service_key().starts_with("piglet."))
        .unwrap();
    let semi = targets
        .iter()
        .find(|target| target.target_service_key().starts_with("hog."))
        .unwrap();
    report_target(
        &test_store.store,
        sensor,
        CustomerDataDeletionStatus::Failed,
        Some("piglet failed"),
    );

    tokio::time::sleep(Duration::from_mins(30)).await;
    let waiting = job(&test_store.store, 7);
    assert_eq!(
        review_of(&waiting).status,
        CustomerDataDeletionStatus::InProgress
    );
    assert_eq!(
        status_of(&waiting, CustomerDataDeletionService::ModuleRemoval, A),
        CustomerDataDeletionStatus::InProgress
    );

    report_target(
        &test_store.store,
        semi,
        CustomerDataDeletionStatus::Succeeded,
        None,
    );
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        review_of(&stopped).error.as_deref(),
        Some("stopped before this part: piglet failed")
    );
    assert!(!in_progress(&stopped));
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
    another_customer_is_accepted(&test_store).await;
}

#[tokio::test(start_paused = true)]
async fn a_report_after_the_hour_stays_and_is_not_sent_again() {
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
    let target = agent.targets.lock().unwrap()[0].clone();
    report_target(
        &test_store.store,
        &target,
        CustomerDataDeletionStatus::Succeeded,
        None,
    );

    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    assert!(agent.targets.lock().unwrap().is_empty());
    let done = job(&test_store.store, 7);
    assert_eq!(
        status_of(&done, CustomerDataDeletionService::Sensor, A),
        CustomerDataDeletionStatus::Succeeded
    );
    assert!(!in_progress(&done));
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_report_written_during_the_timeout_write_wins() {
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
    let hook_store = Arc::clone(&test_store.store);
    let reported = Arc::new(AtomicBool::new(false));
    let reports = Arc::clone(&reported);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, customer_id| {
            if stage == Stage::ReportTimeout && !reports.swap(true, Ordering::SeqCst) {
                let store = read_store(&hook_store)?;
                let map = store.customer_data_deletion_map();
                let mut result = map
                    .get(customer_id)?
                    .unwrap()
                    .service_results
                    .into_iter()
                    .find(|r| r.service == CustomerDataDeletionService::Sensor)
                    .unwrap();
                result.status = CustomerDataDeletionStatus::Succeeded;
                result.completed_at = Some(1);
                map.update_service(customer_id, &result)?;
            }
            Ok(())
        }),
    );
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;

    assert!(reported.load(Ordering::SeqCst));
    let done = job(&test_store.store, 7);
    let sensor = service_of(&done, CustomerDataDeletionService::Sensor, A).unwrap();
    assert_eq!(sensor.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(sensor.error, None);
    assert_eq!(deployer.removes(), [remove_call(A, "piglet", 1)]);
    assert!(!in_progress(&done));
}

#[tokio::test(start_paused = true)]
async fn a_teardown_owed_for_an_hour_stops_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let deployer = RecordingDeployer::new(&test_store.store).answer(
        remove_call(A, "piglet", 1),
        std::iter::repeat_n(RemoveAnswer::CleanupPending, 1_000),
    );
    let (stopped, deployer) = delete_sensor_with(&test_store, deployer).await;
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        "removing piglet 1 on a.example: a teardown was still owed after 1 hour"
    );
    assert_eq!(deployer.removes().len(), 361);
    assert!(!in_progress(&stopped));
}

#[tokio::test(start_paused = true)]
async fn maintenance_is_waited_out_for_an_hour() {
    {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        let deployer = RecordingDeployer::new(&test_store.store).answer(
            remove_call(A, "piglet", 1),
            [
                RemoveAnswer::UnderMaintenance,
                RemoveAnswer::UnderMaintenance,
            ],
        );
        let (done, deployer) = delete_sensor_with(&test_store, deployer).await;
        assert_eq!(deployer.removes().len(), 3);
        assert!(
            done.service_results
                .iter()
                .all(|result| result.status == CustomerDataDeletionStatus::Succeeded)
        );
    }
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let deployer = RecordingDeployer::new(&test_store.store).answer(
        remove_call(A, "piglet", 1),
        std::iter::repeat_n(RemoveAnswer::UnderMaintenance, 1_000),
    );
    let (stopped, _) = delete_sensor_with(&test_store, deployer).await;
    let error = error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A);
    assert!(
        error.contains("REview stayed under maintenance for 1 hour"),
        "{error}"
    );
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
}

#[tokio::test(start_paused = true)]
async fn a_row_review_calls_a_system_instance_stops_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let deployer = RecordingDeployer::new(&test_store.store)
        .answer(remove_call(A, "piglet", 1), [RemoveAnswer::SystemInstance]);
    let (stopped, _) = delete_sensor_with(&test_store, deployer).await;
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        "removing piglet 1 on a.example: REview reports this row as the host's system log \
             collector; the records disagree"
    );
    assert!(!in_progress(&stopped));
    assert_eq!(nodes_of(&test_store, 7), 1);
}

#[tokio::test(start_paused = true)]
async fn empty_lists_are_a_plain_retry() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_job(
        &test_store.store,
        7,
        vec![
            terminal_result(
                CustomerDataDeletionService::Review,
                A,
                CustomerDataDeletionStatus::Failed,
            ),
            terminal_result(
                CustomerDataDeletionService::Sensor,
                A,
                CustomerDataDeletionStatus::Succeeded,
            ),
            terminal_result(
                CustomerDataDeletionService::ModuleRemoval,
                A,
                CustomerDataDeletionStatus::Failed,
            ),
        ],
    );
    let agent: SharedAgentManager = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let schema = test_schema(&test_store, agent, Arc::clone(&manager));
    let response = schema
            .execute(admin_request(
                r#"mutation { deleteCustomerData(customerId: "7", abandonHosts: [], abandonDataStores: []) }"#,
            ))
            .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        serde_json::json!({ "deleteCustomerData": "ACCEPTED" })
    );
    finish_supervisor(&manager).await;
    let done = job(&test_store.store, 7);
    assert_eq!(done.abandoned_hosts, Vec::<String>::new());
    assert_eq!(
        service_of(&done, CustomerDataDeletionService::ModuleRemoval, A)
            .unwrap()
            .error,
        None
    );
    assert!(all_succeeded(&done), "{done:?}");
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_concurrent_retry_makes_the_give_up_stale() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let deployer = stop_in_stage_2_on_a(&test_store).await;
    let hook_store = Arc::clone(&test_store.store);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, customer_id| {
            if stage == Stage::PersistRequest {
                let store = read_store(&hook_store)?;
                let map = store.customer_data_deletion_map();
                let mut review = map
                    .get(customer_id)?
                    .unwrap()
                    .service_results
                    .into_iter()
                    .find(|result| result.service == CustomerDataDeletionService::Review)
                    .unwrap();
                review.requested_at += 1;
                map.update_service(customer_id, &review)?;
            }
            Ok(())
        }),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let before = job(&test_store.store, 7);
    let error = give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").starts_with("persisting customer data deletion give-up"),
        "{error:#}"
    );
    let after = job(&test_store.store, 7);
    assert_eq!(
        review_of(&after).requested_at,
        review_of(&before).requested_at + 1
    );
    let mut expected = before;
    expected.service_results = after.service_results.clone();
    assert_eq!(after, expected);
    assert_eq!(after.abandoned_hosts, Vec::<String>::new());
    assert!(manager.state.lock().await.active.is_none());
    assert_eq!(deployer.give_ups(), Vec::<RemoveCall>::new());
}

#[tokio::test(start_paused = true)]
async fn a_give_up_under_maintenance_is_called_again_for_an_hour() {
    {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        stop_in_stage_2_on_a(&test_store).await;
        let deployer = Arc::new(RecordingDeployer::new(&test_store.store).give_up_answer(
            remove_call(A, "piglet", 1),
            [GiveUpAnswer::UnderMaintenance],
        ));
        let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
            .await
            .unwrap();
        finish_supervisor(&manager).await;
        assert_eq!(
            deployer.give_ups(),
            [
                remove_call(A, "piglet", 1),
                remove_call(A, "piglet", 1),
                remove_call(A, "giganto", 1)
            ]
        );
        let done = job(&test_store.store, 7);
        assert_eq!(
            status_of(&done, CustomerDataDeletionService::ModuleRemoval, A),
            CustomerDataDeletionStatus::Succeeded
        );
        assert!(all_succeeded(&done), "{done:?}");
    }
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    stop_in_stage_2_on_a(&test_store).await;
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store).give_up_answer(
        remove_call(A, "piglet", 1),
        std::iter::repeat_n(GiveUpAnswer::UnderMaintenance, 1_000),
    ));
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        "giving up piglet 1 on a.example: REview stayed under maintenance for 1 hour"
    );
    assert_eq!(deployer.give_ups().len(), 361);
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!in_progress(&stopped));
    assert_eq!(stopped.abandoned_hosts, [A]);
}

#[tokio::test(start_paused = true)]
async fn a_deployer_without_give_up_stops_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let deployer = stop_in_stage_2_on_a(&test_store).await;
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    give_up_with(
        &test_store,
        &[A],
        &[],
        &agent,
        Arc::new(WithoutGiveUp(deployer.clone())),
        &manager,
    )
    .await
    .unwrap();
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        "giving up piglet 1 on a.example failed: Not supported"
    );
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!in_progress(&stopped));
    assert_eq!(removes_on(&deployer, A), 1);
    assert_eq!(nodes_of(&test_store, 7), 2);
}

#[tokio::test(start_paused = true)]
async fn a_give_up_that_leaves_the_row_stops_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    stop_in_stage_2_on_a(&test_store).await;
    let deployer = Arc::new(
        RecordingDeployer::new(&test_store.store)
            .give_up_answer(remove_call(A, "piglet", 1), [GiveUpAnswer::KeepRow]),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
        .await
        .unwrap();
    finish_supervisor(&manager).await;

    assert_eq!(deployer.give_ups(), [remove_call(A, "piglet", 1)]);
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        "giving up piglet 1 on a.example: the row is still recorded"
    );
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!in_progress(&stopped));
    assert_eq!(nodes_of(&test_store, 7), 2);
}

#[tokio::test(start_paused = true)]
async fn an_error_telling_review_does_not_fail_the_deletion() {
    let errors: [fn() -> crate::backend::EndpointManagerError; 2] = [
        || crate::backend::EndpointManagerError::NotSupported,
        || crate::backend::EndpointManagerError::Other(anyhow!("REview is unreachable")),
    ];
    for error in errors {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        let own = [Uuid::from_u128(0x71)];
        {
            let store = read_store(&test_store.store).unwrap();
            put_endpoint_install(&store);
            put_endpoint_customer(&store, 7, &own, &endpoint_node("ds.example", 1));
        }
        let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
        let notified = Arc::new(RecordingEndpointManager {
            error: Some(error),
            ..RecordingEndpointManager::with_store(&test_store.store)
        });
        delete_endpoint_customer(&test_store, &agent, &notified, GiveUp::default()).await;
        let done = job(&test_store.store, 7);
        let review = done.service_results.first().unwrap();
        assert_eq!(review.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(review.error, None);
        assert_eq!(notified.deleted().len(), 1);
        assert_eq!(
            endpoint_rows(&read_store(&test_store.store).unwrap(), 7, &own),
            no_endpoint_rows()
        );
    }
}

#[tokio::test(start_paused = true)]
// One scenario: seed, delete through every stage, then probe each kind of row.
#[allow(clippy::too_many_lines)]
async fn the_review_stage_deletes_the_dai_rows_of_the_customer_only() {
    const SITE_HOST: &str = "dai-site.example";
    const LOOSE_HOST: &str = "dai-loose.example";
    const SITE_SENSOR: &str = "piglet.dai-site.example";
    const LOOSE_SENSOR: &str = "piglet.dai-loose.example";
    const OTHER_SENSOR: &str = "piglet.dai-other.example";
    const IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
    const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);
    const PROBE_CUSTOMER: u32 = 9;
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let loose_node = put_customer_node(
        &test_store,
        7,
        LOOSE_HOST,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_customer_node(
        &test_store,
        7,
        SITE_HOST,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_customer_node(
        &test_store,
        8,
        "dai-other.example",
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    // The ACK of the customer is seen by its sensor in no site.
    let (now, other_now) = {
        let store = read_store(&test_store.store).unwrap();
        let now = seed_dai(&store, 7, &[SITE_SENSOR, LOOSE_SENSOR], IP);
        let other_now = seed_dai(&store, 8, &[OTHER_SENSOR], OTHER_IP);
        assert_dai_rows(
            &dai_rows(&store, 7, &[SITE_SENSOR, LOOSE_SENSOR], IP, now),
            true,
        );
        assert_eq!(
            dai_cursor_sensors(&store, 7, now),
            [LOOSE_SENSOR, SITE_SENSOR]
        );
        (now, other_now)
    };
    let other_rows = || {
        let store = read_store(&test_store.store).unwrap();
        (
            dai_rows(&store, 8, &[OTHER_SENSOR], OTHER_IP, other_now),
            dai_cursor_sensors(&store, 8, other_now),
        )
    };
    let other_before = other_rows();
    assert_dai_rows(&other_before.0, true);
    assert_eq!(other_before.1, [OTHER_SENSOR]);

    // By the Review stage, the sensor in no site is in the node table no
    // more.
    let loose_sensor_at_review = Arc::new(std::sync::Mutex::new(None));
    let snapshot = Arc::clone(&loose_sensor_at_review);
    let hook_store = Arc::clone(&test_store.store);
    let hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::Dai {
                let (node, _, _) = read_store(&hook_store)?
                    .node_map()
                    .get_by_id(loose_node)?
                    .expect("the Review stage removes the nodes after this");
                *snapshot.lock().unwrap() = Some(review_database::sensor_name(&node));
            }
            Ok(())
        }),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_with(&test_store, 7, &agent, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;
    drop(hook);
    assert_eq!(*loose_sensor_at_review.lock().unwrap(), Some(None));
    let done = job(&test_store.store, 7);
    assert!(
        done.service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded),
        "{done:?}"
    );
    assert_eq!(nodes_of(&test_store, 7), 0);

    {
        let store = read_store(&test_store.store).unwrap();
        assert_dai_rows(
            &dai_rows(&store, 7, &[SITE_SENSOR, LOOSE_SENSOR], IP, now),
            false,
        );
    }
    // Cursors are listed for the sensors of a customer only: give the
    // two sensors to another one.
    for host in [SITE_HOST, LOOSE_HOST] {
        put_customer_node(
            &test_store,
            PROBE_CUSTOMER,
            host,
            vec![numbered_agent(AgentKind::Sensor, 1)],
        );
    }
    assert_eq!(
        dai_cursor_sensors(&read_store(&test_store.store).unwrap(), PROBE_CUSTOMER, now),
        Vec::<String>::new()
    );
    assert_eq!(other_rows(), other_before);
}
