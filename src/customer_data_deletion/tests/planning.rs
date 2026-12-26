use super::*;

#[tokio::test]
async fn result_preserves_order_hosts_enums_timestamps_and_persisted_state() {
    let test_store = TestStore::new();
    let node_id = put_active_node(&test_store, 7, "z.example");
    put_customer_network_data(&test_store, 7);
    put_dns_event(&test_store, 7, "piglet.z.example", 1);
    let error = "failure: café\n\t\"unchanged\" ";
    let results = vec![
        CustomerDataDeletionServiceResult {
            service: CustomerDataDeletionService::Review,
            host_fqdns: vec!["z.example".into(), "a.example".into(), "z.example".into()],
            status: CustomerDataDeletionStatus::Succeeded,
            requested_at: 1_700_000_000_123_456_789,
            completed_at: Some(1_700_000_001_987_654_321),
            error: None,
        },
        CustomerDataDeletionServiceResult {
            service: CustomerDataDeletionService::Sensor,
            host_fqdns: vec!["b.example".into()],
            status: CustomerDataDeletionStatus::Failed,
            requested_at: -123_456_789,
            completed_at: Some(987_654_321),
            error: Some(error.into()),
        },
        pending_result(CustomerDataDeletionService::Sensor, &["a.example"]),
        pending_result(CustomerDataDeletionService::SemiSupervised, &["z.example"]),
    ];
    put_job(&test_store.store, 7, results);
    put_job(
        &test_store.store,
        8,
        vec![pending_result(
            CustomerDataDeletionService::Review,
            &["other.example"],
        )],
    );
    let original = job(&test_store.store, 7);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(|stage, _| panic!("result query invoked deletion processing at {stage:?}")),
    );
    assert_eq!(
        result_query_data(&result_schema(&test_store)).await,
        serde_json::json!({
            "customerDataDeletionResult": {
                "customerId": "7",
                "serviceResults": [
                    { "service": "REVIEW", "hostFqdns": ["z.example", "a.example", "z.example"],
                      "status": "SUCCEEDED", "requestedAt": "2023-11-14T22:13:20.123456789Z",
                      "completedAt": "2023-11-14T22:13:21.987654321Z", "error": null },
                    { "service": "SENSOR", "hostFqdns": ["b.example"], "status": "FAILED",
                      "requestedAt": "1969-12-31T23:59:59.876543211Z",
                      "completedAt": "1970-01-01T00:00:00.987654321Z", "error": error },
                    { "service": "SENSOR", "hostFqdns": ["a.example"], "status": "IN_PROGRESS",
                      "requestedAt": "1970-01-01T00:00:00.000000123Z", "completedAt": null, "error": null },
                    { "service": "SEMI_SUPERVISED", "hostFqdns": ["z.example"], "status": "IN_PROGRESS",
                      "requestedAt": "1970-01-01T00:00:00.000000123Z", "completedAt": null, "error": null }
                ]
            }
        })
    );
    assert_eq!(job(&test_store.store, 7), original);
    let store = read_store(&test_store.store).unwrap();
    assert!(store.node_map().get_by_id(node_id).unwrap().is_some());
    assert_eq!(store.events().iter_forward().count(), 1);
    assert!(store.customer_networks_map().get(7).unwrap().is_some());
}

#[tokio::test]
async fn result_null_means_no_persisted_job_and_completed_jobs_remain_visible() {
    let test_store = TestStore::new();
    let schema = result_schema(&test_store);
    let response = schema.execute(admin_request(RESULT_QUERY)).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        serde_json::json!({"customerDataDeletionResult": null})
    );
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .customer_data_deletion_map()
            .get(7)
            .unwrap()
            .is_none()
    );

    put_job(
        &test_store.store,
        7,
        vec![terminal_result(
            CustomerDataDeletionService::Review,
            "done.example",
            CustomerDataDeletionStatus::Succeeded,
        )],
    );
    let original = job(&test_store.store, 7);
    let response = schema.execute(admin_request(RESULT_QUERY)).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert!(!response.data.into_json().unwrap()["customerDataDeletionResult"].is_null());
    assert_eq!(job(&test_store.store, 7), original);
}

#[tokio::test]
async fn result_propagates_persisted_job_decoding_failure() {
    const CUSTOMER_ID: u32 = 7;
    const STATES_DIRECTORY: &str = "states.db";
    const JOB_COLUMN_FAMILY: &str = "customer data deletion jobs";

    let permit = TEST_DB_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let db_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    {
        // Match review-database's layout and write an undecodable service-results value.
        // Close the raw database before Store opens it and creates the remaining tables.
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let db = OptimisticTransactionDB::<SingleThreaded>::open_cf(
            &options,
            db_dir.path().join(STATES_DIRECTORY),
            [JOB_COLUMN_FAMILY],
        )
        .unwrap();
        let column_family = db.cf_handle(JOB_COLUMN_FAMILY).unwrap();
        db.put_cf(column_family, CUSTOMER_ID.to_be_bytes(), [0xff])
            .unwrap();
    }
    let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
    assert!(store.customer_data_deletion_map().get(CUSTOMER_ID).is_err());
    let test_store = TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store: Arc::new(RwLock::new(store)),
    };

    let schema = result_schema(&test_store);
    let response = schema.execute(admin_request(RESULT_QUERY)).await;
    assert_eq!(response.errors.len(), 1, "{:?}", response.errors);
    let error = response.errors.first().unwrap();
    assert_eq!(
        error.message,
        format!("retrieving customer data deletion job {CUSTOMER_ID}")
    );
    assert_eq!(
        error.path,
        vec![async_graphql::PathSegment::Field(
            "customerDataDeletionResult".to_string()
        )]
    );

    // An unrelated malformed row must not turn a missing job into an error.
    let response = schema
        .execute(admin_request(&RESULT_QUERY.replace("\"7\"", "\"8\"")))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        serde_json::json!({"customerDataDeletionResult": null})
    );
}

#[tokio::test]
async fn result_reflects_persisted_retry_updates() {
    const CUSTOMER_ID: u32 = 7;
    const FIRST_REQUEST: i64 = 1_700_000_000_123_456_789;
    const FAILED_AT: i64 = 1_700_000_001_234_567_891;
    const RETRY_REQUEST: i64 = 1_700_000_002_345_678_901;
    const FAILURE: &str = "first attempt failed";
    const RESULT_PATH: &str = "/customerDataDeletionResult/serviceResults/0";

    let test_store = TestStore::new();
    let schema = result_schema(&test_store);
    let mut deletion_job = CustomerDataDeletionJob::new(
        CUSTOMER_ID,
        vec![CustomerDataDeletionServiceResult {
            service: CustomerDataDeletionService::Sensor,
            host_fqdns: vec!["sensor.example".to_string()],
            status: CustomerDataDeletionStatus::Failed,
            requested_at: FIRST_REQUEST,
            completed_at: Some(FAILED_AT),
            error: Some(FAILURE.to_string()),
        }],
    );
    read_store(&test_store.store)
        .unwrap()
        .customer_data_deletion_map()
        .put(&deletion_job)
        .unwrap();

    let data = result_query_data(&schema).await;
    let result = data.pointer(RESULT_PATH).unwrap();
    assert_eq!(result["status"], "FAILED");
    assert_eq!(result["requestedAt"], "2023-11-14T22:13:20.123456789Z");
    assert_eq!(result["completedAt"], "2023-11-14T22:13:21.234567891Z");
    assert_eq!(result["error"], FAILURE);

    // Reuse the schema and query after the retry update to detect stale results.
    let result = deletion_job.service_results.first_mut().unwrap();
    result.status = CustomerDataDeletionStatus::InProgress;
    result.requested_at = RETRY_REQUEST;
    result.completed_at = None;
    result.error = None;
    read_store(&test_store.store)
        .unwrap()
        .customer_data_deletion_map()
        .update_service(CUSTOMER_ID, result)
        .unwrap();

    let data = result_query_data(&schema).await;
    let result = data.pointer(RESULT_PATH).unwrap();
    assert_eq!(result["status"], "IN_PROGRESS");
    assert_eq!(result["requestedAt"], "2023-11-14T22:13:22.345678901Z");
    assert_eq!(result.get("completedAt"), Some(&serde_json::Value::Null));
    assert_eq!(result.get("error"), Some(&serde_json::Value::Null));
}

#[tokio::test]
async fn result_rejects_other_roles_and_invalid_ids_before_lookup() {
    let test_store = TestStore::new();
    let schema = result_schema(&test_store);
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        let response = schema
            .execute(Request::new(RESULT_QUERY).data(RoleGuard::new(role)))
            .await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(response.errors[0].message, "Forbidden");
    }
    let response = schema.execute(Request::new(RESULT_QUERY)).await;
    assert_eq!(response.errors[0].message, "Forbidden");
    for id in ["invalid", "-1", "4294967296", ""] {
        let query = RESULT_QUERY.replace("\"7\"", &format!("\"{id}\""));
        let response = schema.execute(admin_request(&query)).await;
        assert_eq!(response.errors.len(), 1);
        assert_eq!(response.errors[0].message, "invalid customer ID");
    }
}

#[test]
fn target_getters_and_service_fqdn_have_no_instance() {
    let target = CustomerDataDeletionTarget::new(
        7,
        "node.example".to_string(),
        service_fqdn("piglet", "node.example"),
    );
    assert_eq!(target.customer_id(), 7);
    assert_eq!(target.host_fqdn(), "node.example");
    assert_eq!(target.target_service_key(), "piglet.node.example");
}

#[test]
fn draft_only_nodes_are_not_deletion_targets() {
    let test_store = TestStore::new();
    let node = Node {
        host_address: None,
        id: 0,
        name: "draft".to_string(),
        name_draft: Some("draft".to_string()),
        profile: None,
        profile_draft: Some(NodeProfile {
            customer_id: 8,
            description: String::new(),
            hostname: "draft.example".to_string(),
        }),
        agents: Vec::new(),
        external_services: Vec::new(),
        creation_time: jiff::Timestamp::now(),
    };
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .put(&node)
        .unwrap();
    assert!(
        collect_initial_plan(&test_store.store, 8)
            .unwrap()
            .is_none()
    );
}

#[test]
fn initial_and_retry_plans_are_sorted_and_deduplicated() {
    let test_store = TestStore::new();
    let z = put_active_node(&test_store, 1, "z.example");
    let a = put_active_node(&test_store, 1, "a.example");
    put_active_node(&test_store, 2, "unrelated.example");
    let plan = collect_initial_plan(&test_store.store, 1).unwrap().unwrap();
    let review = plan.review_targets.as_ref().unwrap();
    assert_eq!(review.node_ids, [z, a]);
    assert_eq!(review.host_fqdns, ["a.example", "z.example"]);
    let initial = initial_job(&plan, 123);
    // Review, four remote targets, and one `ModuleRemoval` per host.
    assert_eq!(initial.service_results.len(), 7);
    // The endpoint stages are not part of this crate's deletion yet.
    assert_eq!(initial.endpoint_ids, Vec::<uuid::Uuid>::new());
    assert_eq!(
        initial
            .service_results
            .iter()
            .filter(|r| r.service == CustomerDataDeletionService::ModuleRemoval)
            .map(|r| r.host_fqdns.clone())
            .collect::<Vec<_>>(),
        [vec!["a.example".to_string()], vec!["z.example".to_string()]]
    );
    assert!(initial.service_results.iter().all(|r| r.requested_at == 123
        && r.completed_at.is_none()
        && r.error.is_none()
        && r.status == CustomerDataDeletionStatus::InProgress));
    assert_eq!(
        plan.remote_targets
            .iter()
            .map(CustomerDataDeletionTarget::target_service_key)
            .collect::<Vec<_>>(),
        [
            "hog.a.example",
            "hog.z.example",
            "piglet.a.example",
            "piglet.z.example"
        ]
    );

    let mut failed = initial;
    for result in &mut failed.service_results {
        result.status = CustomerDataDeletionStatus::Failed;
    }
    let duplicate = failed
        .service_results
        .iter()
        .find(|r| r.service == CustomerDataDeletionService::Sensor)
        .unwrap()
        .clone();
    failed.service_results.push(duplicate);
    failed.service_results.first_mut().unwrap().host_fqdns =
        vec!["z.example".into(), "a.example".into(), "z.example".into()];
    let retry = retry_plan(&test_store.store, &failed).unwrap();
    assert_eq!(retry.remote_targets, plan.remote_targets);
    let review = retry.review_targets.unwrap();
    assert_eq!(review.node_ids, [z, a]);
    assert_eq!(review.host_fqdns, ["a.example", "z.example"]);
}

#[tokio::test]
async fn initial_request_delivers_normalized_targets_and_deletes_local_data() {
    let test_store = TestStore::new();
    let node_id = put_active_node(&test_store, 42, "node.example");
    let agent_manager = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared_agent_manager: SharedAgentManager = agent_manager.clone();
    let task_manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let status = request_deletion(
        42,
        &test_store.store,
        &shared_agent_manager,
        &endpoints(),
        &deployer(&test_store),
        &task_manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, CustomerDataDeletionRequestStatus::Accepted);
    finish_supervisor(&task_manager).await;

    let targets = agent_manager.targets.lock().unwrap().clone();
    assert_eq!(
        targets
            .iter()
            .map(CustomerDataDeletionTarget::target_service_key)
            .collect::<Vec<_>>(),
        ["hog.node.example", "piglet.node.example"]
    );
    assert!(
        targets
            .iter()
            .all(|target| !target.target_service_key().starts_with("001."))
    );
    let store = read_store(&test_store.store).unwrap();
    assert!(store.node_map().get_by_id(node_id).unwrap().is_none());
    let job = store.customer_data_deletion_map().get(42).unwrap().unwrap();
    let review = job
        .service_results
        .iter()
        .find(|result| result.service == CustomerDataDeletionService::Review)
        .unwrap();
    assert_eq!(review.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(review.host_fqdns, ["node.example"]);
    // Every update of the job carried the empty list the request stored.
    assert_eq!(job.endpoint_ids, Vec::<uuid::Uuid>::new());
    assert!(review.completed_at.is_some());
    // The reports the agent manager recorded, and the host's uninstall,
    // which had nothing with an instance number to remove.
    assert!(
        job.service_results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded)
    );
    assert!(
        service_of(
            &job,
            CustomerDataDeletionService::ModuleRemoval,
            "node.example"
        )
        .is_some()
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn delivery_finishes_before_local_work_for_initial_and_retry_requests() {
    let test_store = TestStore::new();
    for (customer_id, retry, fail) in [
        (1, false, false),
        (2, true, false),
        (3, false, true),
        (4, true, true),
    ] {
        // Complete earlier remote results so they do not block the next customer.
        for previous in 1..customer_id {
            put_job(
                &test_store.store,
                previous,
                vec![terminal_result(
                    CustomerDataDeletionService::Review,
                    "done",
                    CustomerDataDeletionStatus::Succeeded,
                )],
            );
        }
        let node = put_active_node(&test_store, customer_id, &format!("{customer_id}.example"));
        if retry {
            let plan = collect_initial_plan(&test_store.store, customer_id)
                .unwrap()
                .unwrap();
            let mut persisted = initial_job(&plan, 123);
            for result in &mut persisted.service_results {
                result.status = CustomerDataDeletionStatus::Failed;
            }
            put_job(&test_store.store, customer_id, persisted.service_results);
        }
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let agent = Arc::new(RecordingAgentManager {
            fail_delivery: fail,
            delivery_gate: Some(Arc::clone(&gate)),
            ..RecordingAgentManager::with_store(&test_store.store)
        });
        let shared: SharedAgentManager = agent.clone();
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        assert_eq!(
            request_deletion(
                customer_id,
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
        agent.delivery_started.notified().await;
        assert_eq!(agent.targets.lock().unwrap().len(), 2);
        assert!(
            read_store(&test_store.store)
                .unwrap()
                .node_map()
                .get_by_id(node)
                .unwrap()
                .is_some()
        );
        let before = job(&test_store.store, customer_id);
        assert!(
            before
                .service_results
                .iter()
                .all(|r| r.status == CustomerDataDeletionStatus::InProgress)
        );
        // Nothing local runs before the delivery returns.
        let supervisor = finish_supervisor(&manager);
        tokio::pin!(supervisor);
        assert!(futures::poll!(&mut supervisor).is_pending());
        assert_eq!(job(&test_store.store, customer_id), before);
        gate.add_permits(1);
        supervisor.await;
        let after = job(&test_store.store, customer_id);
        let review = after.service_results.first().unwrap();
        assert_eq!(
            review.requested_at,
            before.service_results.first().unwrap().requested_at
        );
        assert!(review.completed_at.is_some());
        assert_eq!(
            review.status,
            if fail {
                CustomerDataDeletionStatus::Failed
            } else {
                CustomerDataDeletionStatus::Succeeded
            }
        );
        assert_eq!(
            read_store(&test_store.store)
                .unwrap()
                .node_map()
                .get_by_id(node)
                .unwrap()
                .is_some(),
            fail
        );
        if fail {
            assert_eq!(
                review.error.as_deref(),
                Some("stopped before this part: delivery failed")
            );
        }
        // The agent manager records the targets it could not deliver,
        // or their reports; the deletion records each host's uninstall.
        assert!(after.service_results.iter().skip(1).all(|r| r.status
            == if fail {
                CustomerDataDeletionStatus::Failed
            } else {
                CustomerDataDeletionStatus::Succeeded
            }));
    }
}

#[tokio::test]
async fn worker_errors_and_panics_persist_failure_without_changing_requested_at() {
    let test_store = TestStore::new();
    for panic_worker in [false, true] {
        put_job(
            &test_store.store,
            1,
            vec![pending_result(
                CustomerDataDeletionService::Review,
                &["one.example"],
            )],
        );
        let _hook = HookGuard::install(
            &test_store.store,
            Arc::new(move |stage, _| {
                if stage == Stage::Worker {
                    assert!(!panic_worker, "injected worker panic");
                    bail!("injected deletion failure");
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
        let result = job(&test_store.store, 1).service_results.remove(0);
        assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
        assert_eq!(result.requested_at, 123);
        assert!(result.completed_at.is_some());
        assert!(result.error.unwrap().contains(if panic_worker {
            "failed to join"
        } else {
            "injected deletion failure"
        }));
    }
}

#[tokio::test]
async fn retry_resets_and_runs_only_failed_results() {
    let test_store = TestStore::new();
    let original_review = terminal_result(
        CustomerDataDeletionService::Review,
        "retry.example",
        CustomerDataDeletionStatus::Succeeded,
    );
    let failed_sensor = CustomerDataDeletionServiceResult {
        status: CustomerDataDeletionStatus::Failed,
        completed_at: Some(789),
        error: Some("old failure".to_string()),
        ..pending_result(CustomerDataDeletionService::Sensor, &["retry.example"])
    };
    put_job(
        &test_store.store,
        77,
        vec![original_review.clone(), failed_sensor],
    );
    // The delivery leaves the target `InProgress`, as a closed gate does.
    let agent_manager = Arc::new(RecordingAgentManager {
        hold_delivery: true,
        ..RecordingAgentManager::default()
    });
    let shared_agent_manager: SharedAgentManager = agent_manager.clone();
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_deletion(
            77,
            &test_store.store,
            &shared_agent_manager,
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
    agent_manager.delivery_started.notified().await;
    manager.shutdown_and_wait().await;
    assert_eq!(
        agent_manager
            .targets
            .lock()
            .unwrap()
            .first()
            .unwrap()
            .target_service_key(),
        "piglet.retry.example"
    );
    let job = job(&test_store.store, 77);
    assert_eq!(job.service_results.first().unwrap(), &original_review);
    let retried = job.service_results.get(1).unwrap();
    assert_eq!(retried.status, CustomerDataDeletionStatus::InProgress);
    assert!(retried.requested_at > 123);
    assert_eq!(retried.completed_at, None);
    assert_eq!(retried.error, None);
}

#[tokio::test(start_paused = true)]
async fn a_single_label_host_is_left_out_and_the_request_still_goes_out() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(&test_store, 7, "node1", vec![sensor_agent()]);
    put_customer_node(&test_store, 7, "a.example", Vec::new());
    put_data_store(&test_store, "ds.example", 1);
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
    assert_eq!(
        job(&test_store.store, 7)
            .sensor_periods
            .first()
            .unwrap()
            .sensor,
        "piglet.node1"
    );
    let sent = agent.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent.first().unwrap().0.reproduce_fqdns(),
        ["reproduce.a.example"]
    );
    assert_eq!(
        sent.first().unwrap().0.sensor_periods(),
        Vec::<CustomerSensorPeriods>::new()
    );
    assert_eq!(
        data_store_result(&job(&test_store.store, 7), DATA_STORE).status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test(start_paused = true)]
async fn targets_name_every_host_and_id_and_none_without_either() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    // Neither a Sensor nor a Log Collector runs on these hosts.
    put_customer_node(&test_store, 7, "a.example", Vec::new());
    put_customer_node(&test_store, 7, "b.example", Vec::new());
    let ids = {
        let store = read_store(&test_store.store).unwrap();
        // A customer with a model only, and so no host and no ID.
        TestModel::new("model", 9).replace(&store);
        [
            put_policy(&store, "first", 7, "piglet.a.example"),
            put_policy(&store, "second", 7, "piglet.a.example"),
        ]
        .map(|id| id.to_string())
    };
    put_data_store(&test_store, "ds.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let shared: SharedAgentManager = agent.clone();
    for customer_id in [7, 9] {
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        assert_eq!(
            request_deletion(
                customer_id,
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
    }
    let sent = agent.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let target = &sent.first().unwrap().0;
    assert_eq!(target.customer_id(), 7);
    assert_eq!(
        target.reproduce_fqdns(),
        ["reproduce.a.example", "reproduce.b.example"]
    );
    assert_eq!(target.periodic_time_series_ids(), ids);
    let without = job(&test_store.store, 9);
    assert_eq!(services(&without), [CustomerDataDeletionService::Review]);
    assert_eq!(
        without.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test(start_paused = true)]
async fn an_accepted_request_is_read_every_30_seconds_until_it_succeeds() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let agent = Arc::new(
        RecordingAgentManager::with_store(&test_store.store)
            .answers([DataStoreRequestAnswer::Accepted])
            .reads([
                Ok(Some(CustomerDataDeletionStatus::InProgress)),
                Ok(Some(CustomerDataDeletionStatus::InProgress)),
                Ok(Some(CustomerDataDeletionStatus::Succeeded)),
            ]),
    );
    let done = delete_with_one_data_store(&test_store, &agent).await;
    let result = data_store_result(&done, DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(result.requested_at, CLOCK_START);
    assert_eq!(result.completed_at, Some(CLOCK_START + 90 * 1_000_000_000));
    let sent_at = agent.sent.lock().unwrap().first().unwrap().1;
    let times: Vec<_> = std::iter::once(sent_at)
        .chain(agent.read_at.lock().unwrap().iter().map(|(_, at)| *at))
        .collect();
    assert_eq!(gaps(&times), [Duration::from_secs(30); 3]);
    assert_eq!(
        done.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Succeeded
    );
}

#[tokio::test(start_paused = true)]
async fn a_blocked_request_is_sent_again_after_60_seconds() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let agent = Arc::new(
        RecordingAgentManager::with_store(&test_store.store).answers([
            DataStoreRequestAnswer::Blocked,
            DataStoreRequestAnswer::Blocked,
            DataStoreRequestAnswer::Accepted,
        ]),
    );
    let done = delete_with_one_data_store(&test_store, &agent).await;
    let times: Vec<_> = agent
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|(_, at)| *at)
        .collect();
    assert_eq!(gaps(&times), [Duration::from_secs(60); 2]);
    // While blocked, every job read showed the result `InProgress`, from
    // its first request.
    for at_send in agent.jobs_at_send.lock().unwrap().iter() {
        let result = data_store_result(at_send, DATA_STORE);
        assert_eq!(result.status, CustomerDataDeletionStatus::InProgress);
        assert_eq!(result.requested_at, CLOCK_START);
    }
    let result = data_store_result(&done, DATA_STORE);
    assert_eq!(result.status, CustomerDataDeletionStatus::Succeeded);
    assert_eq!(result.requested_at, CLOCK_START);
}

#[tokio::test]
async fn a_retry_is_refused_too_without_the_advice_to_move_the_node() {
    let test_store = TestStore::new();
    put_customer_data_store(&test_store, 1, "store.example", 1, vec![sensor_agent()]);
    put_data_store(&test_store, "second.example", 1);
    put_customer_node(
        &test_store,
        2,
        "other.example",
        vec![agent_naming(
            "001.piglet",
            AgentKind::Sensor,
            Some(giganto_name(OWN_DATA_STORE)),
            None,
        )],
    );
    put_job(
        &test_store.store,
        1,
        vec![
            terminal_result(
                CustomerDataDeletionService::Review,
                "store.example",
                CustomerDataDeletionStatus::Failed,
            ),
            terminal_result(
                CustomerDataDeletionService::Sensor,
                "store.example",
                CustomerDataDeletionStatus::Failed,
            ),
        ],
    );
    let before = job_of(&test_store, 1);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"DATA_STORE_IN_USE\"");
    assert!(message.ends_with("then retry."), "{message}");
    assert!(!message.contains("move the node"), "{message}");
    assert_eq!(job_of(&test_store, 1), before);
    assert!(manager.state.lock().await.active.is_none());
}

#[tokio::test(start_paused = true)]
async fn alternating_refusals_still_stop_the_deletion() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let deployer = RecordingDeployer::new(&test_store.store).answer(
        remove_call(A, "piglet", 1),
        [RemoveAnswer::CleanupPending, RemoveAnswer::UnderMaintenance]
            .into_iter()
            .cycle()
            .take(1_000),
    );
    let (stopped, deployer) = delete_sensor_with(&test_store, deployer).await;
    // The teardown's hour, from the first answer, is not restarted by the
    // maintenance answers in between.
    assert_eq!(
        error_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A),
        "removing piglet 1 on a.example: a teardown was still owed after 1 hour"
    );
    assert_eq!(deployer.removes().len(), 361);
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
    assert!(!in_progress(&stopped));
}

#[tokio::test]
async fn a_completed_deletion_is_refused_while_new_records_exist() {
    let test_store = TestStore::new();
    put_job(
        &test_store.store,
        1,
        vec![
            terminal_result(
                CustomerDataDeletionService::Review,
                "one.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
            terminal_result(
                CustomerDataDeletionService::DataStore,
                "001.giganto.ds.example",
                CustomerDataDeletionStatus::Succeeded,
            ),
        ],
    );
    let completed = job(&test_store.store, 1);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let response = request_customer_1(&test_store, &manager).await;
    assert_eq!(
        response.data.to_string(),
        "{deleteCustomerData: ALREADY_COMPLETED}"
    );

    let node = put_customer_node(&test_store, 1, "new.example", Vec::new());
    put_policy(&read_store(&test_store.store).unwrap(), "new-1", 1, "x");
    put_policy(&read_store(&test_store.store).unwrap(), "new-2", 1, "y");
    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"CUSTOMER_DATA_ALREADY_DELETED\"");
    assert_eq!(
        message,
        "the customer's data was deleted on 1970-01-01T00:00:00.000000456Z; it now holds \
             1 node, 2 time series generation policies, created since; remove them, then retry"
    );
    assert_eq!(job(&test_store.store, 1), completed);
    assert!(manager.state.lock().await.active.is_none());

    {
        let store = read_store(&test_store.store).unwrap();
        store.node_map().remove(node).unwrap();
        store
            .time_series_generation_policy_map()
            .remove_customer_policies(1)
            .unwrap();
    }
    let response = request_customer_1(&test_store, &manager).await;
    assert_eq!(
        response.data.to_string(),
        "{deleteCustomerData: ALREADY_COMPLETED}"
    );
}

#[tokio::test]
async fn a_completed_review_only_deletion_is_refused_for_a_new_model() {
    let test_store = TestStore::new();
    put_job(
        &test_store.store,
        1,
        vec![terminal_result(
            CustomerDataDeletionService::Review,
            "one.example",
            CustomerDataDeletionStatus::Succeeded,
        )],
    );
    TestModel::new("model", 1).replace(&read_store(&test_store.store).unwrap());
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"CUSTOMER_DATA_ALREADY_DELETED\"");
    assert!(
        message.contains("it now holds 1 model, created since"),
        "{message}"
    );
    assert!(manager.state.lock().await.active.is_none());
}

#[tokio::test]
async fn a_give_up_outside_a_stopped_deletion_is_refused_and_writes_nothing() {
    let test_store = TestStore::new();
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    put_data_store(&test_store, "gone.example", 1);
    let agent: SharedAgentManager = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let schema = test_schema(&test_store, agent, Arc::clone(&manager));
    let invalid = (String::new(), GIVE_UP_INVALID.to_string());
    let running = (String::new(), GIVE_UP_STILL_RUNNING.to_string());

    // A first request.
    assert_eq!(
        give_up_refusal(&schema, r#"abandonHosts: ["a.example"]"#).await,
        invalid
    );
    assert_eq!(job_of(&test_store, 7), None);

    let stopped = vec![
        terminal_result(
            CustomerDataDeletionService::Review,
            A,
            CustomerDataDeletionStatus::Failed,
        ),
        terminal_result(
            CustomerDataDeletionService::ModuleRemoval,
            A,
            CustomerDataDeletionStatus::Failed,
        ),
        terminal_result(
            CustomerDataDeletionService::DataStore,
            GONE,
            CustomerDataDeletionStatus::Succeeded,
        ),
    ];
    put_job(&test_store.store, 7, stopped.clone());
    let before = job(&test_store.store, 7);
    for arguments in [
        r#"abandonHosts: ["x.example"]"#,
        r#"abandonHosts: ["a.example", "x.example"]"#,
        r#"abandonDataStores: ["001.giganto.gone.example"]"#,
        r#"abandonDataStores: ["001.giganto.a.example"]"#,
    ] {
        assert_eq!(
            give_up_refusal(&schema, arguments).await,
            invalid,
            "{arguments}"
        );
        assert_eq!(job(&test_store.store, 7), before);
    }

    // A part still in progress.
    let mut running_job = stopped.clone();
    running_job[1].status = CustomerDataDeletionStatus::InProgress;
    put_job(&test_store.store, 7, running_job);
    let before = job(&test_store.store, 7);
    for arguments in [
        r#"abandonHosts: ["a.example"]"#,
        r#"abandonDataStores: ["001.giganto.gone.example"]"#,
    ] {
        assert_eq!(
            give_up_refusal(&schema, arguments).await,
            running,
            "{arguments}"
        );
        assert_eq!(job(&test_store.store, 7), before);
    }

    // A completed deletion.
    let mut completed = stopped.clone();
    for result in &mut completed {
        result.status = CustomerDataDeletionStatus::Succeeded;
    }
    put_job(&test_store.store, 7, completed);
    let before = job(&test_store.store, 7);
    assert_eq!(
        give_up_refusal(&schema, r#"abandonHosts: ["a.example"]"#).await,
        invalid
    );
    assert_eq!(job(&test_store.store, 7), before);

    // A deletion with no host.
    put_job(
        &test_store.store,
        7,
        vec![CustomerDataDeletionServiceResult {
            status: CustomerDataDeletionStatus::Failed,
            ..pending_result(CustomerDataDeletionService::Review, &[])
        }],
    );
    let before = job(&test_store.store, 7);
    assert_eq!(
        give_up_refusal(&schema, r#"abandonHosts: ["a.example"]"#).await,
        invalid
    );
    assert_eq!(job(&test_store.store, 7), before);
    assert!(manager.state.lock().await.active.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_give_up_while_the_supervisor_runs_is_refused() {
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
    agent.delivery_started.notified().await;
    let before = job(&test_store.store, 7);
    let error = give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
        .await
        .unwrap_err();
    assert_eq!(format!("{error:#}"), GIVE_UP_STILL_RUNNING);
    assert_eq!(job(&test_store.store, 7), before);
    manager.shutdown_and_wait().await;
}

#[tokio::test(start_paused = true)]
async fn a_give_up_never_completes_the_review_result_or_reopens_a_finished_host() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(
        &test_store,
        7,
        A,
        vec![numbered_agent(AgentKind::Sensor, 1)],
    );
    let failed_once = Arc::new(AtomicBool::new(false));
    let fails = Arc::clone(&failed_once);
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
            if stage == Stage::Events && !fails.swap(true, Ordering::SeqCst) {
                bail!("the events could not be deleted");
            }
            Ok(())
        }),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let deployer = Arc::new(RecordingDeployer::new(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test_store, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    let stopped = job(&test_store.store, 7);
    assert_eq!(
        review_of(&stopped).status,
        CustomerDataDeletionStatus::Failed
    );
    let finished = service_of(&stopped, CustomerDataDeletionService::ModuleRemoval, A)
        .unwrap()
        .clone();
    assert_eq!(finished.status, CustomerDataDeletionStatus::Succeeded);

    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    give_up_with(&test_store, &[A], &[], &agent, deployer.clone(), &manager)
        .await
        .unwrap();
    assert_eq!(
        review_of(&job(&test_store.store, 7)).status,
        CustomerDataDeletionStatus::InProgress
    );
    finish_supervisor(&manager).await;

    let at_review = at_review.lock().unwrap().clone().unwrap();
    assert_eq!(
        review_of(&at_review).status,
        CustomerDataDeletionStatus::InProgress
    );
    let done = job(&test_store.store, 7);
    assert_eq!(
        review_of(&done).status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(
        service_of(&done, CustomerDataDeletionService::ModuleRemoval, A),
        Some(&finished)
    );
    assert_eq!(deployer.give_ups(), Vec::<RemoveCall>::new());
    assert_eq!(nodes_of(&test_store, 7), 0);
}

#[tokio::test]
async fn siro_or_flared_on_the_customers_nodes_refuses_a_new_request() {
    let test_store = TestStore::new();
    put_customer_node_with(
        &test_store,
        1,
        "siro.example",
        vec![sensor_agent()],
        vec![shared_service(ExternalServiceKind::Siro, Some(1))],
    );
    // A row without an instance number refuses too.
    put_customer_node_with(
        &test_store,
        1,
        "flared.example",
        Vec::new(),
        vec![shared_service(ExternalServiceKind::Flared, None)],
    );
    // A node with both is named once.
    put_customer_node_with(
        &test_store,
        1,
        "both.example",
        Vec::new(),
        vec![
            shared_service(ExternalServiceKind::Siro, Some(2)),
            shared_service(ExternalServiceKind::Flared, Some(1)),
        ],
    );
    put_customer_node(&test_store, 1, "plain.example", vec![sensor_agent()]);
    // Another customer's Siro is not this customer's concern.
    put_customer_node_with(
        &test_store,
        2,
        "other.example",
        Vec::new(),
        vec![shared_service(ExternalServiceKind::Siro, Some(3))],
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"SIRO_OR_FLARED_ON_CUSTOMER_NODES\"");
    assert_eq!(
        message,
        "Siro or flared, which every customer shares, is on the customer's nodes: \
         both.example, flared.example, siro.example; remove it from those nodes or move \
         them to another customer, then retry"
    );
    assert!(job_of(&test_store, 1).is_none());
    assert!(manager.state.lock().await.active.is_none());
}

#[tokio::test]
async fn one_node_with_siro_is_named_alone() {
    let test_store = TestStore::new();
    put_customer_node_with(
        &test_store,
        1,
        "siro.example",
        vec![sensor_agent()],
        vec![shared_service(ExternalServiceKind::Siro, Some(1))],
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"SIRO_OR_FLARED_ON_CUSTOMER_NODES\"");
    assert_eq!(
        message,
        "Siro or flared, which every customer shares, is on the customer's node: \
         siro.example; remove it from that node or move the node to another customer, then \
         retry"
    );
    assert!(job_of(&test_store, 1).is_none());
}

#[tokio::test]
async fn a_retry_is_not_refused_for_siro_or_flared() {
    let test_store = TestStore::new();
    put_customer_node_with(
        &test_store,
        1,
        "siro.example",
        vec![sensor_agent()],
        vec![shared_service(ExternalServiceKind::Siro, Some(1))],
    );
    // A row registered by hand, without an instance number, does not
    // refuse the retry either.
    put_customer_node_with(
        &test_store,
        1,
        "flared.example",
        Vec::new(),
        vec![shared_service(ExternalServiceKind::Flared, None)],
    );
    put_job(
        &test_store.store,
        1,
        vec![
            terminal_result(
                CustomerDataDeletionService::Review,
                "siro.example",
                CustomerDataDeletionStatus::Failed,
            ),
            terminal_result(
                CustomerDataDeletionService::Sensor,
                "siro.example",
                CustomerDataDeletionStatus::Failed,
            ),
        ],
    );
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());

    let response = request_customer_1(&test_store, &manager).await;
    assert!(response.errors.is_empty(), "{response:?}");
    assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
    manager.shutdown_and_wait().await;
}

#[tokio::test(start_paused = true)]
async fn a_finished_customer_with_new_sensor_history_is_refused_even_after_its_node_is_removed() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    put_customer_node(&test_store, 1, "old.example", Vec::new());
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_customer_1(&test_store, &manager)
            .await
            .data
            .to_string(),
        "{deleteCustomerData: ACCEPTED}"
    );
    finish_supervisor(&manager).await;
    let completed = job(&test_store.store, 1);
    let node = put_customer_node(&test_store, 1, "new.example", vec![sensor_agent()]);
    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"CUSTOMER_DATA_ALREADY_DELETED\"");
    assert!(
        message.contains("1 node, created since; remove them;"),
        "{message}"
    );
    assert!(
        message.contains("sensor history cannot be removed"),
        "{message}"
    );
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .remove(node)
        .unwrap();
    let response = request_customer_1(&test_store, &manager).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, "\"CUSTOMER_DATA_ALREADY_DELETED\"");
    assert!(
        message.contains("history for 1 sensor, created since"),
        "{message}"
    );
    assert!(
        message.ends_with(
            "sensor history cannot be removed and keeps this request refused, even after \
             nodes are removed or sensors move to another customer"
        ),
        "{message}"
    );
    assert!(!message.contains("remove them"), "{message}");
    assert_eq!(job(&test_store.store, 1), completed);
}
