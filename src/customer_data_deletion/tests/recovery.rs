use super::*;

#[tokio::test]
async fn mutation_reports_invalid_id_no_target_and_shutdown() {
    let test_store = TestStore::new();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let schema = test_schema(
        &test_store,
        Arc::new(RecordingAgentManager::default()),
        Arc::clone(&manager),
    );
    let admin = |query: &str| Request::new(query).data(RoleGuard::Role(Role::SystemAdministrator));
    let invalid = schema
        .execute(admin(r#"mutation { deleteCustomerData(customerId: "x") }"#))
        .await;
    assert_eq!(invalid.errors.len(), 1);
    let no_target = schema
        .execute(admin(r#"mutation { deleteCustomerData(customerId: "1") }"#))
        .await;
    assert_eq!(
        no_target.data.to_string(),
        "{deleteCustomerData: NO_TARGET}"
    );
    manager.shutdown_and_wait().await;
    let shutdown = schema
        .execute(admin(r#"mutation { deleteCustomerData(customerId: "1") }"#))
        .await;
    assert_eq!(
        shutdown.data.to_string(),
        "{deleteCustomerData: BLOCKED_BY_SHUTDOWN}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn retry_and_recovery_use_persisted_keys_after_node_deletion() {
    let test_store = TestStore::new();
    let agent_manager: SharedAgentManager = Arc::new(RecordingAgentManager::default());

    for (customer_id, hostname, retry) in
        [(1, "retry.example", true), (2, "recovery.example", false)]
    {
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        let node_id = put_active_node(&test_store, customer_id, hostname);
        put_customer_network_data(&test_store, customer_id);
        put_channels(&test_store, customer_id);
        put_packet_holds(&test_store, customer_id);
        let mut review = pending_result(CustomerDataDeletionService::Review, &[hostname]);
        if retry {
            review.status = CustomerDataDeletionStatus::Failed;
            review.completed_at = Some(456);
            review.error = Some("previous failure".to_string());
        }
        put_job(
            &test_store.store,
            customer_id,
            vec![
                review,
                terminal_result(
                    CustomerDataDeletionService::ModuleRemoval,
                    hostname,
                    CustomerDataDeletionStatus::Succeeded,
                ),
            ],
        );
        put_dns_event(
            &test_store,
            customer_id,
            &format!("piglet.{hostname}"),
            i64::from(customer_id),
        );
        put_detection_event(&test_store, customer_id, None, i64::from(customer_id) + 10);
        put_detection_event(&test_store, 3, None, i64::from(customer_id) + 20);
        {
            let store = read_store(&test_store.store).unwrap();
            store
                .traffic_filter_map()
                .add_rules(hostname, "10.0.0.0/24".parse().unwrap(), None, None, None)
                .unwrap();
            store.node_map().remove(node_id).unwrap();
        }

        if retry {
            assert_eq!(
                request_deletion(
                    customer_id,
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
                CustomerDataDeletionRequestStatus::Accepted
            );
            finish_supervisor(&manager).await;
        } else {
            assert_eq!(recover_and_start(&test_store.store, &manager).await, []);
            wait_for_recovery(&manager).await;
            manager.shutdown_and_wait().await;
        }

        let store = read_store(&test_store.store).unwrap();
        assert!(
            store
                .customer_networks_map()
                .get(customer_id)
                .unwrap()
                .is_none(),
            "customer {customer_id} networks remain"
        );
        assert!(
            store
                .network_lists_map()
                .get(customer_id)
                .unwrap()
                .is_none(),
            "customer {customer_id} network lists remain"
        );
        assert_eq!(channels(&store, customer_id), [], "customer {customer_id}");
        assert_eq!(
            packet_holds(&store, customer_id),
            [],
            "customer {customer_id}"
        );
        assert!(store.traffic_filter_map().get(hostname).unwrap().is_none());
        assert_eq!(events_of(&test_store, customer_id), 0);
        assert_eq!(
            events_of(&test_store, 3),
            usize::try_from(customer_id).unwrap()
        );
        assert_eq!(
            job(&test_store.store, customer_id)
                .service_results
                .first()
                .unwrap()
                .status,
            CustomerDataDeletionStatus::Succeeded
        );
    }
}

#[tokio::test]
async fn startup_recovery_with_no_pending_results_does_nothing() {
    let test_store = TestStore::new();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let targets = recover_and_start(&test_store.store, &manager).await;
    assert_eq!(targets, []);
    assert!(manager.state.lock().await.active.is_none());
}

#[tokio::test]
async fn startup_recovery_resumes_a_stopped_job_only_for_its_reports() {
    let test_store = TestStore::new();
    // A stopped job: its Review result is `Failed`, and its only
    // `InProgress` result a Sensor's.
    put_job(
        &test_store.store,
        9,
        vec![
            terminal_result(
                CustomerDataDeletionService::Review,
                "node.example",
                CustomerDataDeletionStatus::Failed,
            ),
            pending_result(CustomerDataDeletionService::Sensor, &["node.example"]),
            CustomerDataDeletionServiceResult {
                status: CustomerDataDeletionStatus::Failed,
                completed_at: Some(789),
                error: Some("failed".to_string()),
                ..pending_result(
                    CustomerDataDeletionService::SemiSupervised,
                    &["node.example"],
                )
            },
        ],
    );
    let before = job(&test_store.store, 9);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let targets = recover_and_start(&test_store.store, &manager).await;
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].target_service_key(), "piglet.node.example");
    finish_supervisor(&manager).await;
    // Only the report was recorded; the stop stays as it was.
    let after = job(&test_store.store, 9);
    assert_eq!(after.service_results[0], before.service_results[0]);
    assert_eq!(
        after.service_results[1].status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(after.service_results[2], before.service_results[2]);
}

#[tokio::test]
async fn startup_recovery_processes_multiple_customers_in_order() {
    let test_store = TestStore::new();
    for customer_id in [20, 10] {
        let hostname = format!("node-{customer_id}.example");
        put_job(
            &test_store.store,
            customer_id,
            vec![
                pending_result(CustomerDataDeletionService::Review, &[&hostname]),
                pending_result(CustomerDataDeletionService::Sensor, &[&hostname]),
            ],
        );
    }
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let targets = recover_and_start(&test_store.store, &manager).await;
    assert_eq!(
        targets
            .iter()
            .map(CustomerDataDeletionTarget::customer_id)
            .collect::<Vec<_>>(),
        [10, 20]
    );
    let supervisor = manager
        .state
        .lock()
        .await
        .active
        .take()
        .expect("startup recovery registers one supervisor")
        .1;
    supervisor.await.unwrap();
    for customer_id in [10, 20] {
        let job = job(&test_store.store, customer_id);
        let review = job
            .service_results
            .iter()
            .find(|result| result.service == CustomerDataDeletionService::Review)
            .unwrap();
        assert_eq!(review.status, CustomerDataDeletionStatus::Succeeded);
    }
}

#[tokio::test]
async fn recovery_returns_all_remote_targets_before_sequential_workers_finish() {
    let test_store = TestStore::new();
    for customer_id in [20, 10] {
        let host = format!("{customer_id}.example");
        put_job(
            &test_store.store,
            customer_id,
            vec![
                pending_result(CustomerDataDeletionService::Review, &[&host]),
                pending_result(CustomerDataDeletionService::Sensor, &[&host]),
            ],
        );
    }
    let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
    let (release, releases) = std::sync::mpsc::channel();
    let releases = std::sync::Mutex::new(releases);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, customer| {
            if stage == Stage::Worker {
                started.send(customer).unwrap();
                releases.lock().unwrap().recv().unwrap();
            }
            Ok(())
        }),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let targets = recover_and_start(&test_store.store, &manager).await;
    assert_eq!(
        targets
            .iter()
            .map(CustomerDataDeletionTarget::customer_id)
            .collect::<Vec<_>>(),
        [10, 20]
    );
    assert_eq!(
        targets
            .iter()
            .map(CustomerDataDeletionTarget::target_service_key)
            .collect::<BTreeSet<_>>()
            .len(),
        2
    );
    let outer_id = manager.state.lock().await.active.as_ref().unwrap().1.id();
    assert_eq!(starts.recv().await, Some(10));
    assert_eq!(manager.state.lock().await.active.as_ref().unwrap().0, 10);
    assert!(starts.try_recv().is_err());
    assert_eq!(
        job(&test_store.store, 20)
            .service_results
            .first()
            .unwrap()
            .status,
        CustomerDataDeletionStatus::InProgress
    );
    release.send(()).unwrap();
    assert_eq!(starts.recv().await, Some(20));
    {
        let state = manager.state.lock().await;
        let (customer, handle) = state.active.as_ref().unwrap();
        assert_eq!(*customer, 20);
        assert_eq!(handle.id(), outer_id);
    }
    assert_eq!(
        job(&test_store.store, 10)
            .service_results
            .first()
            .unwrap()
            .status,
        CustomerDataDeletionStatus::Succeeded
    );
    release.send(()).unwrap();
    manager.shutdown_and_wait().await;
    assert_eq!(
        job(&test_store.store, 20)
            .service_results
            .first()
            .unwrap()
            .status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test]
async fn recovery_continues_after_worker_and_terminal_persistence_failures() {
    let test_store = TestStore::new();
    for customer_id in [4, 3, 2, 1] {
        put_job(
            &test_store.store,
            customer_id,
            vec![pending_result(
                CustomerDataDeletionService::Review,
                &[&format!("{customer_id}.example")],
            )],
        );
    }
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls = Arc::clone(&order);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, customer| {
            if stage == Stage::Worker {
                calls.lock().unwrap().push(customer);
                if customer == 1 {
                    bail!("deletion failed");
                }
                assert_ne!(customer, 2, "worker panicked");
            }
            if stage == Stage::PersistTerminal && customer == 3 {
                bail!("terminal persistence failed");
            }
            Ok(())
        }),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(recover_and_start(&test_store.store, &manager).await, []);
    wait_for_recovery(&manager).await;
    manager.shutdown_and_wait().await;
    assert_eq!(*order.lock().unwrap(), [1, 2, 3, 4]);
    for (customer_id, status) in [
        (1, CustomerDataDeletionStatus::Failed),
        (2, CustomerDataDeletionStatus::Failed),
        (3, CustomerDataDeletionStatus::InProgress),
        (4, CustomerDataDeletionStatus::Succeeded),
    ] {
        let result = job(&test_store.store, customer_id)
            .service_results
            .remove(0);
        assert_eq!(result.status, status);
        assert_eq!(result.requested_at, 123);
        assert_eq!(result.completed_at.is_none(), customer_id == 3);
    }
}

#[tokio::test]
async fn shutdown_waits_for_active_supervisor_and_blocks_requests() {
    let manager = CustomerDataDeletionTaskManager::default();
    let completed = Arc::new(AtomicBool::new(false));
    let task_completed = Arc::clone(&completed);
    let (release, wait) = tokio::sync::oneshot::channel();
    let supervisor = tokio::spawn(async move {
        wait.await.unwrap();
        task_completed.store(true, Ordering::SeqCst);
    });
    manager.state.lock().await.active = Some((11, supervisor));
    let shutdown = manager.shutdown_and_wait();
    tokio::pin!(shutdown);
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert!(!completed.load(Ordering::SeqCst));
    release.send(()).unwrap();
    shutdown.await;
    assert!(completed.load(Ordering::SeqCst));
    let state = manager.state.lock().await;
    assert!(state.shutting_down);
    assert!(state.active.is_none());
}

#[tokio::test]
async fn shutdown_finishes_current_recovery_and_leaves_queued_jobs_pending() {
    let test_store = TestStore::new();
    for customer_id in [1, 2] {
        put_job(
            &test_store.store,
            customer_id,
            vec![pending_result(
                CustomerDataDeletionService::Review,
                &[&format!("{customer_id}.example")],
            )],
        );
    }
    let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
    let (release, releases) = std::sync::mpsc::channel();
    let releases = std::sync::Mutex::new(releases);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, customer| {
            if stage == Stage::Worker {
                started.send(customer).unwrap();
                releases.lock().unwrap().recv().unwrap();
            }
            Ok(())
        }),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    recover_and_start(&test_store.store, &manager).await;
    assert_eq!(starts.recv().await, Some(1));
    let shutdown = manager.shutdown_and_wait();
    tokio::pin!(shutdown);
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert!(manager.state.lock().await.shutting_down);
    release.send(()).unwrap();
    shutdown.await;
    assert!(starts.try_recv().is_err());
    assert_eq!(
        job(&test_store.store, 1)
            .service_results
            .first()
            .unwrap()
            .status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        job(&test_store.store, 2).service_results.first().unwrap(),
        &pending_result(CustomerDataDeletionService::Review, &["2.example"])
    );
}

#[tokio::test]
async fn shutdown_winning_the_mutex_prevents_request_registration() {
    let test_store = TestStore::new();
    put_active_node(&test_store, 1, "one.example");
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::default());
    let shared: SharedAgentManager = agent.clone();
    let state = manager.state.lock().await;
    let shutdown = manager.shutdown_and_wait();
    tokio::pin!(shutdown);
    assert!(futures::poll!(&mut shutdown).is_pending());
    let deployer = deployer(&test_store);
    let endpoints = endpoints();
    let request = request_deletion(
        1,
        &test_store.store,
        &shared,
        &endpoints,
        &deployer,
        &manager,
        GiveUp::default(),
        None,
    );
    tokio::pin!(request);
    assert!(futures::poll!(&mut request).is_pending());
    drop(state);
    shutdown.await;
    assert_eq!(
        request.await.unwrap(),
        CustomerDataDeletionRequestStatus::BlockedByShutdown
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

#[tokio::test(start_paused = true)]
async fn a_crash_between_recording_and_sending_sends_once_on_resume() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(&test_store, 7, "a.example", vec![sensor_agent()]);
    put_data_store(&test_store, "ds.example", 1);
    let crashed = Arc::new(AtomicBool::new(false));
    let hook_crashed = Arc::clone(&crashed);
    let hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            assert!(
                stage != Stage::DataStoreRecorded || hook_crashed.swap(true, Ordering::SeqCst),
                "simulated crash after recording the Data Store request"
            );
            Ok(())
        }),
    );
    let first = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared: SharedAgentManager = first.clone();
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
    let supervisor = manager.state.lock().await.active.take().unwrap().1;
    assert!(supervisor.await.unwrap_err().is_panic());
    drop(hook);
    assert!(first.sent.lock().unwrap().is_empty());
    let crashed_job = job(&test_store.store, 7);
    assert_ne!(
        crashed_job.sensor_periods,
        Vec::<CustomerSensorPeriods>::new()
    );
    let recorded = data_store_result(&crashed_job, DATA_STORE);
    assert_eq!(recorded.status, CustomerDataDeletionStatus::InProgress);

    // The Data Store never received the request, so it has no job.
    let second = Arc::new(RecordingAgentManager::with_store(&test_store.store).reads([Ok(None)]));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let recovered =
        recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store)).unwrap();
    assert_eq!(recovered.resumed_customer_ids(), [7]);
    recovered
        .start(
            deployer(&test_store),
            second.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    assert_eq!(second.sent_server_names(), [DATA_STORE]);
    assert_eq!(second.read_at.lock().unwrap().len(), 2);
    let done = job(&test_store.store, 7);
    assert_eq!(done.sensor_periods, crashed_job.sensor_periods);
    assert_eq!(
        second
            .sent
            .lock()
            .unwrap()
            .first()
            .unwrap()
            .0
            .sensor_periods(),
        crashed_job.sensor_periods
    );
    let result = data_store_result(&done, DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(result.requested_at, recorded.requested_at);
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test(start_paused = true)]
async fn a_restart_resumes_waiting_and_sends_nothing_twice() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(&test_store, 7, "a.example", Vec::new());
    put_data_store(&test_store, "ds.example", 1);
    let sent = CustomerDataDeletionServiceResult {
        requested_at: CLOCK_START,
        ..pending_result(CustomerDataDeletionService::DataStore, &[DATA_STORE])
    };
    put_job(
        &test_store.store,
        7,
        vec![
            pending_result(CustomerDataDeletionService::Review, &["a.example"]),
            sent.clone(),
            terminal_result(
                CustomerDataDeletionService::ModuleRemoval,
                "a.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
        ],
    );

    // Shutdown ends the wait and leaves both results for the next start.
    let first = Arc::new(RecordingAgentManager {
        default_read: Some(Ok(Some(CustomerDataDeletionStatus::InProgress))),
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let recovered =
        recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store)).unwrap();
    assert_eq!(recovered.remote_targets(), []);
    assert_eq!(recovered.resumed_customer_ids(), [7]);
    recovered
        .start(
            deployer(&test_store),
            first.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(100)).await;
    manager.shutdown_and_wait().await;
    assert!(first.sent.lock().unwrap().is_empty());
    assert_eq!(first.read_at.lock().unwrap().len(), 4);
    let stopped = job(&test_store.store, 7);
    assert_eq!(data_store_result(&stopped, DATA_STORE), sent);
    assert_eq!(
        stopped.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::InProgress
    );

    let second = Arc::new(
        RecordingAgentManager::with_store(&test_store.store)
            .reads([Ok(Some(CustomerDataDeletionStatus::InProgress))]),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store))
        .unwrap()
        .start(
            deployer(&test_store),
            second.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    assert!(second.sent.lock().unwrap().is_empty());
    assert_eq!(second.read_at.lock().unwrap().len(), 2);
    let done = job(&test_store.store, 7);
    let result = data_store_result(&done, DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(result.requested_at, CLOCK_START);
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test(start_paused = true)]
async fn a_restart_after_a_failed_sensor_still_waits_for_sent_data_stores() {
    const STOPPED: &str = "stopped before this part: sensor failed";
    let test_store = TestStore::new();
    let clock = ClockGuard::install(&test_store);
    let agent = Arc::new(
        RecordingAgentManager::with_store(&test_store.store)
            .reads([Ok(Some(CustomerDataDeletionStatus::InProgress))]),
    );
    let done = resume_after_a_failed_sensor(&test_store, &agent).await;
    assert!(agent.sent.lock().unwrap().is_empty());
    let read: Vec<_> = agent
        .read_at
        .lock()
        .unwrap()
        .iter()
        .map(|(server_name, _)| server_name.clone())
        .collect();
    assert_eq!(read, [DATA_STORE, DATA_STORE]);
    assert_eq!(
        data_store_result(&done, DATA_STORE).status,
        CustomerDataDeletionStatus::Succeeded
    );
    let gone = data_store_result(&done, GONE);
    assert_eq!(gone.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(gone.error.as_deref(), Some(DATA_STORE_NOT_REGISTERED));
    assert!(
        service_of(
            &done,
            CustomerDataDeletionService::DataStore,
            "001.giganto.unsent.example"
        )
        .is_none()
    );
    let review = done.service_results.first().unwrap();
    assert_eq!(review.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(review.error.as_deref(), Some(STOPPED));
    assert!(
        done.service_results
            .iter()
            .all(|result| result.status != CustomerDataDeletionStatus::InProgress)
    );
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .node_map()
            .iter(Direction::Forward, None)
            .any(|node| node.unwrap().name == "a.example")
    );

    // A recorded request that never reached its Data Store is not sent.
    drop(clock);
    drop(test_store);
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store).reads([Ok(None)]));
    let done = resume_after_a_failed_sensor(&test_store, &agent).await;
    assert!(agent.sent.lock().unwrap().is_empty());
    let unsent = data_store_result(&done, DATA_STORE);
    assert_eq!(unsent.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(unsent.error.as_deref(), Some(STOPPED));
    assert_eq!(
        done.service_results.first().unwrap().error.as_deref(),
        Some(STOPPED)
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_ends_the_wait_for_a_removed_row() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let (_deployer, _agent, manager) = delete_sensor_leaving_its_row(&test_store).await;
    tokio::time::sleep(Duration::from_mins(10)).await;
    let before = job(&test_store.store, 7);
    tokio::time::timeout(Duration::from_secs(15), manager.shutdown_and_wait())
        .await
        .unwrap();
    assert_eq!(job(&test_store.store, 7), before);
    assert!(in_progress(&before));
    assert_eq!(nodes_of(&test_store, 7), 1);
}

#[tokio::test(start_paused = true)]
async fn a_restart_in_stage_2_waits_for_the_live_removal() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_stage_fixture(&test_store);
    put_job_in_stage_2(&test_store);
    let removal = live_attempt(
        "remove-before",
        OperationAction::Remove,
        A,
        "piglet",
        Some(1),
    );
    write_attempt(&test_store.store, &removal);

    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store).logging_with(&agent));
    let recovered =
        recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store)).unwrap();
    assert_eq!(recovered.remote_targets().len(), 0);
    recovered
        .start(
            deployer.clone(),
            agent.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_mins(10)).await;
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
    assert!(agent.sent.lock().unwrap().is_empty());

    // review finishes the removal, and its finalizer drops the row later.
    write_attempt(
        &test_store.store,
        &ended(
            removal,
            OperationOutcome::Succeeded,
            OperationFailureKind::Other,
        ),
    );
    tokio::time::sleep(Duration::from_mins(1)).await;
    assert!(agent.sent.lock().unwrap().is_empty());
    drop_row(&test_store.store, A, "piglet", 1);
    finish_supervisor(&manager).await;

    assert!(!deployer.removes().contains(&remove_call(A, "piglet", 1)));
    assert!(agent.dispatched_nothing());
    assert_eq!(agent.sent_server_names(), [B_DATA_STORE]);
    assert!(!in_progress(&job(&test_store.store, 7)));
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_resumed_wait_counts_its_hour_from_the_restart() {
    for reported in [true, false] {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        put_customer_node(
            &test_store,
            7,
            A,
            vec![numbered_agent(AgentKind::Sensor, 1)],
        );
        put_job_with_old_sensor_request(&test_store, CustomerDataDeletionStatus::InProgress);
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
        let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
        let mut recovered =
            recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store)).unwrap();
        let targets = recovered.take_remote_targets();
        assert_eq!(targets.len(), 1);
        recovered
            .start(
                deployer.clone(),
                agent.clone(),
                endpoints(),
                Arc::clone(&manager),
            )
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_mins(59)).await;
        assert_eq!(
            status_of(
                &job(&test_store.store, 7),
                CustomerDataDeletionService::Sensor,
                A
            ),
            CustomerDataDeletionStatus::InProgress
        );
        if reported {
            report_target(
                &test_store.store,
                &targets[0],
                CustomerDataDeletionStatus::Succeeded,
                None,
            );
        }
        finish_supervisor(&manager).await;
        assert!(agent.dispatched_nothing());
        let after = job(&test_store.store, 7);
        assert!(!in_progress(&after));
        if reported {
            assert_eq!(deployer.removes(), [remove_call(A, "piglet", 1)]);
            assert_eq!(
                review_of(&after).status,
                CustomerDataDeletionStatus::Succeeded
            );
        } else {
            let sensor = service_of(&after, CustomerDataDeletionService::Sensor, A).unwrap();
            assert_eq!(sensor.status, CustomerDataDeletionStatus::Failed);
            assert!(sensor.completed_at.unwrap() >= CLOCK_START + REPORT_DEADLINE_NANOS);
            assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
            another_customer_is_accepted(&test_store).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_stopped_job_resumes_only_to_end_its_reports() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_data_store(&test_store, "ds.example", 1);
    put_job_with_old_sensor_request(&test_store, CustomerDataDeletionStatus::Failed);
    let before = job(&test_store.store, 7);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let recovered =
        recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store)).unwrap();
    assert_eq!(recovered.resumed_customer_ids(), [7]);
    recovered
        .start(
            deployer.clone(),
            agent.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;

    let after = job(&test_store.store, 7);
    assert_eq!(
        error_of(&after, CustomerDataDeletionService::Sensor, A),
        "no deletion report from a.example within 1 hour"
    );
    assert_eq!(review_of(&after), review_of(&before));
    assert_eq!(
        service_of(&after, CustomerDataDeletionService::ModuleRemoval, A),
        service_of(&before, CustomerDataDeletionService::ModuleRemoval, A)
    );
    assert!(!in_progress(&after));
    assert_eq!(deployer.removes(), Vec::<RemoveCall>::new());
    assert!(agent.sent.lock().unwrap().is_empty());
    assert!(agent.dispatched_nothing());
}

#[tokio::test(start_paused = true)]
async fn shutdown_in_stage_1_returns_at_once_and_records_nothing() {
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
    tokio::time::sleep(Duration::from_mins(5)).await;
    let before = job(&test_store.store, 7);
    tokio::time::timeout(Duration::from_secs(15), manager.shutdown_and_wait())
        .await
        .unwrap();
    assert_eq!(job(&test_store.store, 7), before);
}

#[tokio::test(start_paused = true)]
async fn shutdown_in_stage_2_drops_the_remove_and_the_apply_goes_on() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(
        RecordingDeployer::new(&test_store.store)
            .answer(remove_call(A, "piglet", 1), [RemoveAnswer::Hang]),
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    deployer.remove_started.notified().await;
    let before = job(&test_store.store, 7);
    tokio::time::timeout(Duration::from_secs(15), manager.shutdown_and_wait())
        .await
        .unwrap();
    assert_eq!(job(&test_store.store, 7), before);
    assert!(live_on(&test_store, A, "piglet", 1).is_some());
    deployer.release.notify_one();
    let apply = deployer.applies.lock().unwrap().pop().unwrap();
    apply.await.unwrap();
    assert!(live_on(&test_store, A, "piglet", 1).is_none());
    assert_eq!(nodes_of(&test_store, 7), 1);
    assert_eq!(job(&test_store.store, 7), before);
}

#[tokio::test]
async fn shutdown_in_stage_5_waits_for_the_review_worker() {
    let test_store = TestStore::new();
    put_customer_node(&test_store, 7, A, Vec::new());
    let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
    let (release, releases) = std::sync::mpsc::channel();
    let releases = std::sync::Mutex::new(releases);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::Worker {
                started.send(()).unwrap();
                releases.lock().unwrap().recv().unwrap();
            }
            Ok(())
        }),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    starts.recv().await.unwrap();
    let shutdown = manager.shutdown_and_wait();
    tokio::pin!(shutdown);
    assert!(futures::poll!(&mut shutdown).is_pending());
    release.send(()).unwrap();
    shutdown.await;
    assert_eq!(
        review_of(&job(&test_store.store, 7)).status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test(start_paused = true)]
async fn the_shutdown_signal_ends_a_waiting_supervisor_without_a_write() {
    for in_stage_2 in [false, true] {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        put_customer_node(
            &test_store,
            7,
            A,
            vec![numbered_agent(AgentKind::Sensor, 1)],
        );
        let agent = Arc::new(RecordingAgentManager {
            hold_delivery: !in_stage_2,
            ..RecordingAgentManager::with_store(&test_store.store)
        });
        let deployer = Arc::new(
            RecordingDeployer::new(&test_store.store)
                .answer(remove_call(A, "piglet", 1), [RemoveAnswer::Live]),
        );
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        request_with(&test_store, 7, &agent, &deployer, &manager).await;
        if in_stage_2 {
            deployer.remove_started.notified().await;
        }
        tokio::time::sleep(Duration::from_mins(2)).await;
        let before = job(&test_store.store, 7);

        manager.begin_shutdown().await;
        assert_eq!(
            request_with(&test_store, 8, &agent, &deployer, &manager).await,
            CustomerDataDeletionRequestStatus::BlockedByShutdown
        );
        let supervisor = manager.state.lock().await.active.take().unwrap().1;
        tokio::time::timeout(Duration::from_secs(15), supervisor)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job(&test_store.store, 7), before, "stage 2: {in_stage_2}");
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_records_no_result_for_a_data_store_on_a_given_up_host() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_give_up_fixture(&test_store);
    let mut stored = CustomerDataDeletionJob::new(
        7,
        vec![
            pending_result(CustomerDataDeletionService::Review, &[A, C]),
            terminal_result(
                CustomerDataDeletionService::ModuleRemoval,
                A,
                CustomerDataDeletionStatus::Succeeded,
            ),
            terminal_result(
                CustomerDataDeletionService::ModuleRemoval,
                C,
                CustomerDataDeletionStatus::Succeeded,
            ),
        ],
    );
    stored.abandoned_hosts = vec![A.to_string()];
    read_store(&test_store.store)
        .unwrap()
        .customer_data_deletion_map()
        .put(&stored)
        .unwrap();
    let before = job(&test_store.store, 7);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared: SharedAgentManager = agent.clone();

    let (_stopping, mut shutdown) = watch::channel(true);
    assert_eq!(
        data_store_step(&test_store.store, &shared, &mut shutdown, 7).await,
        DataStoreStepOutcome::ShutDown
    );
    assert_eq!(job(&test_store.store, 7), before);
    assert!(agent.sent.lock().unwrap().is_empty());

    // Without shutdown, the same step records it.
    let (_running, mut shutdown) = watch::channel(false);
    assert_eq!(
        data_store_step(&test_store.store, &shared, &mut shutdown, 7).await,
        DataStoreStepOutcome::Completed
    );
    let result = data_store_result(&job(&test_store.store, 7), A_DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Succeeded);
    assert!(agent.sent.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_given_up_host_stays_given_up_across_a_shutdown_and_a_restart() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    stop_in_stage_2_on_a(&test_store).await;
    let hanging = Arc::new(
        RecordingDeployer::new(&test_store.store)
            .give_up_answer(remove_call(A, "piglet", 1), [GiveUpAnswer::Hang]),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    give_up_with(&test_store, &[A], &[], &agent, hanging.clone(), &manager)
        .await
        .unwrap();
    hanging.give_up_started.notified().await;
    let before = job(&test_store.store, 7);
    manager.begin_shutdown().await;
    let supervisor = manager.state.lock().await.active.take().unwrap().1;
    tokio::time::timeout(Duration::from_secs(15), supervisor)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job(&test_store.store, 7), before);
    assert_eq!(nodes_of(&test_store, 7), 2);

    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let recovered =
        recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store)).unwrap();
    assert_eq!(recovered.remote_targets(), []);
    recovered
        .start(
            deployer.clone(),
            agent.clone(),
            endpoints(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;

    assert_eq!(removes_on(&deployer, A), 0);
    assert_eq!(
        deployer.give_ups(),
        [remove_call(A, "piglet", 1), remove_call(A, "giganto", 1)]
    );
    assert!(agent.dispatched_nothing());
    assert!(agent.sent.lock().unwrap().is_empty());
    let done = job(&test_store.store, 7);
    assert_eq!(done.abandoned_hosts, [A]);
    assert!(all_succeeded(&done), "{done:?}");
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn a_resumed_review_stage_deletes_what_is_left_and_tells_review_again() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let own = [Uuid::from_u128(0x71), Uuid::from_u128(0x72)];
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        put_endpoint_customer(&store, 7, &own, &endpoint_node("ds.example", 1));
        let mut running = CustomerDataDeletionJob::new(
            7,
            vec![pending_result(CustomerDataDeletionService::Review, &[])],
        );
        running.endpoint_ids = own.to_vec();
        store.customer_data_deletion_map().put(&running).unwrap();
        // A Review stage stopped by a restart after deleting one endpoint
        // and its rows, but none of the customer's other rows.
        let gone = own.first().copied().unwrap();
        store
            .senta_endpoint_giganto_loss_map()
            .delete_endpoint(gone)
            .unwrap();
        store.senta_endpoint_map().delete(gone).unwrap();
    }
    let notified = Arc::new(RecordingEndpointManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let recovered =
        recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store)).unwrap();
    recovered
        .start(
            deployer(&test_store),
            Arc::new(RecordingAgentManager::with_store(&test_store.store)),
            notified.clone(),
            Arc::clone(&manager),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    assert_eq!(
        job(&test_store.store, 7)
            .service_results
            .first()
            .unwrap()
            .status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        endpoint_rows(&read_store(&test_store.store).unwrap(), 7, &own),
        no_endpoint_rows()
    );
    assert_eq!(notified.deleted().len(), 1);
}

#[tokio::test]
async fn customer_ip_history_deletion_resumes_after_partial_endpoint_stage_failure() {
    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, false);
    put_ip_history(&test_store);
    let other = ip_history(&read_store(&test_store.store).unwrap(), 8);
    let failed_once = Arc::new(AtomicBool::new(false));
    let fails = Arc::clone(&failed_once);
    let hook_store = Arc::clone(&test_store.store);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::Endpoints && !fails.swap(true, Ordering::SeqCst) {
                // Simulate an interrupted endpoint stage after some history
                // and an endpoint row have already been removed.
                let store = read_store(&hook_store)?;
                assert_eq!(
                    store
                        .senta_endpoint_ip_history_map()
                        .delete_endpoint(LISTED_ONLY)?,
                    4
                );
                store.senta_endpoint_map().delete(LISTED_WITH_ROW)?;
                bail!("injected failure after partial IP history deletion");
            }
            Ok(())
        }),
    );
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Failed
    );
    {
        let store = read_store(&test_store.store).unwrap();
        assert_eq!(ip_history(&store, 7).len(), 12);
        assert_eq!(ip_history(&store, 8), other);
    }
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    {
        let store = read_store(&test_store.store).unwrap();
        assert_eq!(ip_history(&store, 7), Vec::<SentaEndpointIpHistory>::new());
        assert_eq!(ip_history(&store, 8), other);
    }
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    let store = read_store(&test_store.store).unwrap();
    assert_eq!(ip_history(&store, 7), Vec::<SentaEndpointIpHistory>::new());
    assert_eq!(ip_history(&store, 8), other);
}
