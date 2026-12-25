use super::*;

#[tokio::test]
async fn a_failed_policy_removal_fails_the_review_stage_naming_it() {
    const STATES_DIRECTORY: &str = "states.db";
    const POLICY_COLUMN_FAMILY: &str = "time series generation policy";

    let permit = TEST_DB_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let db_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    {
        // Match review-database's layout and write an undecodable
        // policy. Close the raw database before Store opens it and
        // creates the remaining tables.
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let db = OptimisticTransactionDB::<SingleThreaded>::open_cf(
            &options,
            db_dir.path().join(STATES_DIRECTORY),
            [POLICY_COLUMN_FAMILY],
        )
        .unwrap();
        let column_family = db.cf_handle(POLICY_COLUMN_FAMILY).unwrap();
        db.put_cf(column_family, b"undecodable", [0xff]).unwrap();
    }
    let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
    let test_store = TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store: Arc::new(RwLock::new(store)),
    };
    // The customer has no node left, so the policies are the first
    // records the Review stage cannot read.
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

    let result = job(&test_store.store, 1).service_results.remove(0);
    assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
    let message = result.error.unwrap_or_default();
    assert!(
        message.starts_with("deleting time series generation policies for customer 1: "),
        "{message}"
    );
}

#[tokio::test]
async fn the_review_stage_refuses_while_a_numbered_row_remains() {
    let test_store = TestStore::new();
    let node = put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_customer_network_data(&test_store, 7);
    put_job(
        &test_store.store,
        7,
        vec![pending_result(CustomerDataDeletionService::Review, &[A])],
    );
    let targets = restore_review_targets(&test_store.store, 7, &[A.to_string()]).unwrap();
    run_review_worker_and_persist(
        Arc::clone(&test_store.store),
        Arc::default(),
        Arc::default(),
        agents(),
        endpoints(),
        7,
        targets,
    )
    .await;
    let failed = review_of(&job(&test_store.store, 7)).clone();
    assert_eq!(failed.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        failed.error.as_deref(),
        Some("the customer's nodes still hold installed modules: a.example piglet 1")
    );
    let store = read_store(&test_store.store).unwrap();
    assert!(store.node_map().get_by_id(node).unwrap().is_some());
    assert!(store.customer_networks_map().get(7).unwrap().is_some());
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_in_the_active_list_refuses_the_deletion_until_it_is_removed() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let (own, idle, other) = (
        Uuid::from_u128(0x11),
        Uuid::from_u128(0x12),
        Uuid::from_u128(0x21),
    );
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        let node = endpoint_node("ds.example", 1);
        put_endpoint_customer(&store, 1, &[own, idle], &node);
        put_endpoint_customer(&store, 2, &[other], &node);
        put_active_list(&store, &[other, own]);
    }
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent: SharedAgentManager = Arc::new(RecordingAgentManager::with_store(&test_store.store));

    let response =
        request_through_graphql(&test_store, &manager, agent.clone(), endpoints(), 1, &[]).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"ENDPOINTS_ACTIVE\"");
    assert_eq!(
        message,
        format!(
            "the active list holds an endpoint of customer 1: {own}; remove it from the \
                 active list, then retry"
        )
    );
    assert!(job_of(&test_store, 1).is_none());
    assert!(manager.state.lock().await.active.is_none());

    put_active_list(&read_store(&test_store.store).unwrap(), &[other]);
    accepted(&request_through_graphql(&test_store, &manager, agent, endpoints(), 1, &[]).await);
    finish_supervisor(&manager).await;
    assert_eq!(job_of(&test_store, 1).unwrap().endpoint_ids, [own, idle]);
}

#[tokio::test(start_paused = true)]
async fn a_retry_is_refused_while_an_endpoint_of_the_job_is_in_the_active_list() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    // The job lists an endpoint whose row is gone.
    let listed = Uuid::from_u128(0x31);
    let mut stopped = CustomerDataDeletionJob::new(
        3,
        vec![terminal_result(
            CustomerDataDeletionService::Review,
            "a.example",
            CustomerDataDeletionStatus::Failed,
        )],
    );
    stopped.endpoint_ids = vec![listed];
    {
        let store = read_store(&test_store.store).unwrap();
        store.customer_data_deletion_map().put(&stopped).unwrap();
        put_active_list(&store, &[listed]);
    }
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent: SharedAgentManager = Arc::new(RecordingAgentManager::with_store(&test_store.store));

    let response =
        request_through_graphql(&test_store, &manager, agent.clone(), endpoints(), 3, &[]).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"ENDPOINTS_ACTIVE\"");
    assert!(message.contains(&listed.to_string()), "{message}");
    assert_eq!(job_of(&test_store, 3).unwrap(), stopped);
    assert!(manager.state.lock().await.active.is_none());

    read_store(&test_store.store)
        .unwrap()
        .senta_endpoint_active_list_map()
        .delete()
        .unwrap();
    accepted(&request_through_graphql(&test_store, &manager, agent, endpoints(), 3, &[]).await);
    finish_supervisor(&manager).await;
    let done = job_of(&test_store, 3).unwrap();
    assert_eq!(done.endpoint_ids, [listed]);
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test(start_paused = true)]
async fn a_customer_with_only_an_endpoint_registration_is_deleted() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        put_endpoint_customer(&store, 9, &[], &endpoint_node("ds.example", 1));
    }
    put_data_store(&test_store, "ds.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared: SharedAgentManager = agent.clone();
    let notified = Arc::new(RecordingEndpointManager::with_store(&test_store.store));
    let shared_endpoints: SharedEndpointManager = notified.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_deletion(
            9,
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
    assert_eq!(job(&test_store.store, 9).endpoint_ids, Vec::<Uuid>::new());
    finish_supervisor(&manager).await;

    // With no host, no ID and no endpoint, no Data Store is asked.
    assert!(agent.sent.lock().unwrap().is_empty());
    assert_eq!(
        job(&test_store.store, 9)
            .service_results
            .first()
            .unwrap()
            .status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        endpoint_rows(&read_store(&test_store.store).unwrap(), 9, &[]),
        no_endpoint_rows()
    );
    assert_eq!(notified.deleted().len(), 1);
}

#[tokio::test]
async fn a_failed_endpoint_deletion_fails_the_review_stage_without_telling_review() {
    let test_store = TestStore::new();
    let own = [Uuid::from_u128(0x71)];
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        put_endpoint_customer(&store, 7, &own, &endpoint_node("ds.example", 1));
    }
    put_job(
        &test_store.store,
        7,
        vec![pending_result(CustomerDataDeletionService::Review, &[])],
    );
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(|stage, _| {
            if stage == Stage::Endpoints {
                bail!("injected RocksDB boundary error");
            }
            Ok(())
        }),
    );
    let targets = restore_review_targets(&test_store.store, 7, &[]).unwrap();
    let notified = Arc::new(RecordingEndpointManager::with_store(&test_store.store));
    run_review_worker_and_persist(
        Arc::clone(&test_store.store),
        Arc::default(),
        Arc::default(),
        agents(),
        notified.clone(),
        7,
        targets,
    )
    .await;
    let failed = review_of(&job(&test_store.store, 7)).clone();
    assert_eq!(failed.status, CustomerDataDeletionStatus::Failed);
    let error = failed.error.unwrap();
    assert!(
        error.contains("deleting the endpoint rows of customer 7"),
        "{error}"
    );
    assert!(error.contains("injected RocksDB boundary error"), "{error}");
    assert_eq!(
        endpoint_rows(&read_store(&test_store.store).unwrap(), 7, &own),
        all_endpoint_rows(1)
    );
    assert_eq!(notified.deleted(), Vec::new());
}

#[tokio::test]
async fn customer_deletion_removes_all_its_ip_history_and_preserves_other_customers() {
    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, false);
    put_ip_history(&test_store);
    let other = ip_history(&read_store(&test_store.store).unwrap(), 8);
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    let store = read_store(&test_store.store).unwrap();
    assert_eq!(ip_history(&store, 7), Vec::<SentaEndpointIpHistory>::new());
    assert_eq!(ip_history(&store, 8), other);
}

#[tokio::test]
async fn the_detection_events_of_the_customers_endpoints_are_deleted_before_their_rows() {
    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, false);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let hook_store = Arc::clone(&test_store.store);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if matches!(stage, Stage::Events | Stage::Endpoints) {
                let rows = endpoint_rows(&*read_store(&hook_store)?, 7, &OWN_ENDPOINTS);
                let own_events = detection_event_sensors(&hook_store)
                    .into_iter()
                    .flatten()
                    .filter(|sensor| {
                        OWN_ENDPOINTS
                            .iter()
                            .any(|endpoint_id| endpoint_id.to_string() == *sensor)
                    })
                    .count();
                record
                    .lock()
                    .unwrap()
                    .push((stage, rows.get("endpoint").copied(), own_events));
            }
            Ok(())
        }),
    );
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    // The endpoint rows are still there when the detection events are
    // deleted, and the detection events are gone when the rows are.
    assert_eq!(
        *seen.lock().unwrap(),
        [(Stage::Events, Some(2), 3), (Stage::Endpoints, Some(2), 0)]
    );
    assert_eq!(detection_event_sensors(&test_store.store), sensors_kept());
    let store = read_store(&test_store.store).unwrap();
    assert_eq!(endpoint_rows(&store, 7, &OWN_ENDPOINTS), no_endpoint_rows());
    assert_eq!(
        endpoint_rows(&store, 8, &[OTHER_ENDPOINT]),
        all_endpoint_rows(1)
    );
}

#[tokio::test]
async fn the_node_and_endpoint_detection_events_of_a_customer_are_deleted_together() {
    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, true);
    let at_events = Arc::new(std::sync::Mutex::new(None));
    let record = Arc::clone(&at_events);
    let hook_store = Arc::clone(&test_store.store);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::Events {
                *record.lock().unwrap() = Some(detection_event_sensors(&hook_store).len());
            }
            Ok(())
        }),
    );
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(*at_events.lock().unwrap(), Some(7));
    assert_eq!(detection_event_sensors(&test_store.store), sensors_kept());
    let (_, own_rows, other_rows, nodes, _, _) = endpoint_deletion_state(&test_store);
    assert_eq!(own_rows, no_endpoint_rows());
    assert_eq!(other_rows, all_endpoint_rows(1));
    assert_eq!(nodes, ["other.example"]);
}

#[tokio::test]
async fn a_review_stage_stopped_before_the_endpoint_rows_ends_as_an_uninterrupted_one() {
    let uninterrupted = TestStore::new();
    let hosts = put_endpoint_detection_customers(&uninterrupted, true);
    assert_eq!(
        run_customer_7_review_stage(&uninterrupted, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    let expected = endpoint_deletion_state(&uninterrupted);
    drop(uninterrupted);

    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, true);
    let failed_once = Arc::new(AtomicBool::new(false));
    let fails = Arc::clone(&failed_once);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::Endpoints && !fails.swap(true, Ordering::SeqCst) {
                bail!("injected RocksDB boundary error");
            }
            Ok(())
        }),
    );
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Failed
    );
    let (sensors, own_rows, other_rows, _, _, error) = endpoint_deletion_state(&test_store);
    assert!(failed_once.load(Ordering::SeqCst));
    assert_eq!(sensors, sensors_kept());
    assert_eq!(own_rows, all_endpoint_rows(2));
    assert_eq!(other_rows, all_endpoint_rows(1));
    assert!(
        error
            .as_deref()
            .is_some_and(|error| error.contains("injected RocksDB boundary error")),
        "{error:?}"
    );

    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(endpoint_deletion_state(&test_store), expected);
}

#[tokio::test]
async fn a_review_stage_rerun_after_it_completed_changes_nothing() {
    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, true);
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    let done = endpoint_deletion_state(&test_store);
    assert_eq!(done.0, sensors_kept());
    assert_eq!(done.1, no_endpoint_rows());

    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(endpoint_deletion_state(&test_store), done);
}

#[tokio::test]
async fn a_failed_detection_event_deletion_names_every_sensor_and_endpoint() {
    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, true);
    let failed_once = Arc::new(AtomicBool::new(false));
    let fails = Arc::clone(&failed_once);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::Events && !fails.swap(true, Ordering::SeqCst) {
                bail!("injected RocksDB boundary error");
            }
            Ok(())
        }),
    );
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Failed
    );
    let error = review_of(&job(&test_store.store, 7)).error.clone().unwrap();
    assert!(error.contains("deleting customer events for"), "{error}");
    for sensor in OWN_ENDPOINTS
        .iter()
        .map(Uuid::to_string)
        .chain(OWN_NODE_SENSORS.map(ToString::to_string))
    {
        assert!(error.contains(&sensor), "{sensor} is not in {error}");
    }
    assert!(!error.contains(&OTHER_ENDPOINT.to_string()), "{error}");
    assert!(error.contains("injected RocksDB boundary error"), "{error}");
    assert_eq!(detection_event_sensors(&test_store.store).len(), 7);

    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(detection_event_sensors(&test_store.store), sensors_kept());
}

/// A job created before Siro and `flared` rows without an instance number
/// were added to one of the customer's nodes keeps that node: its Review
/// stage refuses, and the rows stay.
#[tokio::test(start_paused = true)]
async fn the_review_stage_keeps_a_node_with_unnumbered_siro_or_flared() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let node = put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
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
            shared_service(ExternalServiceKind::Siro, None),
            shared_service(ExternalServiceKind::Flared, None),
        ];
        map.update(node, &old, &new).unwrap();
    }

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
            remove_call(B, "giganto", 1)
        ])
    );
    let stopped = job(&test_store.store, 7);
    let review = review_of(&stopped);
    assert_eq!(review.status, CustomerDataDeletionStatus::Failed);
    assert_eq!(
        review.error.as_deref(),
        Some(
            "the customer's nodes still hold installed modules: a.example siro without an \
             instance number, a.example flared without an instance number"
        )
    );
    let store = read_store(&test_store.store).unwrap();
    let (kept, _, _) = store.node_map().get_by_id(node).unwrap().unwrap();
    assert_eq!(
        kept.external_services
            .iter()
            .map(|service| (service.kind, service.instance))
            .collect::<Vec<_>>(),
        [
            (ExternalServiceKind::Siro, None),
            (ExternalServiceKind::Flared, None)
        ]
    );
}

#[test]
fn resumed_endpoint_deletion_removes_statements_after_endpoint_rows_are_gone() {
    let test_store = TestStore::new();
    let store = read_store(&test_store.store).unwrap();
    let own = [Uuid::from_u128(0x11), Uuid::from_u128(0x12)];
    let other = Uuid::from_u128(0x21);
    put_endpoint_install(&store);
    let node = endpoint_node("ds.example", 1);
    put_endpoint_customer(&store, 7, &own, &node);
    put_endpoint_customer(&store, 8, &[other], &node);
    let mut job = CustomerDataDeletionJob::new(
        7,
        vec![pending_result(CustomerDataDeletionService::Review, &[])],
    );
    job.endpoint_ids = own.to_vec();
    store.customer_data_deletion_map().put(&job).unwrap();
    store.senta_endpoint_map().delete(own[0]).unwrap();
    super::super::review::delete_endpoint_rows(&store, 7).unwrap();
    assert_eq!(endpoint_rows(&store, 7, &own), no_endpoint_rows());
    assert_eq!(endpoint_rows(&store, 8, &[other]), all_endpoint_rows(1));
}
