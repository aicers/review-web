use review_protocol::types::{Detail, PrimarySubject, ThreatRole, WindowOutlierDetail};

use super::*;
use crate::graphql::event_test_support::{dns_event, stamp, subject_event};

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
                let own_events = detection_events(&hook_store)
                    .into_iter()
                    .filter_map(|(_, sensor)| sensor)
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
    assert_eq!(detection_events(&test_store.store), events_kept());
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
                *record.lock().unwrap() = Some(detection_events(&hook_store).len());
            }
            Ok(())
        }),
    );
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(*at_events.lock().unwrap(), Some(11));
    assert_eq!(detection_events(&test_store.store), events_kept());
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
    let (events, own_rows, other_rows, _, _, error) = endpoint_deletion_state(&test_store);
    assert!(failed_once.load(Ordering::SeqCst));
    assert_eq!(events, events_kept());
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
    assert_eq!(done.0, events_kept());
    assert_eq!(done.1, no_endpoint_rows());

    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(endpoint_deletion_state(&test_store), done);
}

#[tokio::test]
async fn a_failed_detection_event_deletion_names_the_customer() {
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
    assert!(
        error.contains("deleting detection events for customer 7"),
        "{error}"
    );
    assert!(error.contains("injected RocksDB boundary error"), "{error}");
    assert_eq!(detection_events(&test_store.store).len(), 11);

    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(detection_events(&test_store.store), events_kept());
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

/// Returns a detection event of the time series policy `policy` about a host,
/// at `second`. It has the policy's sensor if it reads one, and none
/// otherwise.
fn time_series_event(
    policy: u32,
    sensor: Option<&str>,
    second: i64,
) -> review_protocol::types::DetectionEvent {
    let time = jiff::Timestamp::from_second(second).unwrap();
    let mut event = subject_event(
        time,
        sensor,
        PrimarySubject::Host {
            ip: "10.0.0.1".parse().unwrap(),
            role: ThreatRole::Target,
        },
        Vec::new(),
        Detail::WindowOutlier(WindowOutlierDetail {
            time_series_id: format!("{policy}/10.0.0.1"),
            window_start: time,
            nearest_cluster_id: 0,
            distance: 1.0,
            top_slots: Vec::new(),
            truncated: 0,
            pcap_truncated: None,
        }),
    );
    event.score = 1.0;
    event
}

/// Every detection event of a customer is deleted, whatever it is about, and
/// every one of another customer stays.
#[tokio::test]
async fn a_deletion_leaves_no_detection_event_of_the_customer() {
    let test_store = TestStore::new();
    put_customer_node(&test_store, 7, "one.example", Vec::new());
    put_customer_node(&test_store, 7, "two.example", Vec::new());
    put_customer_node(&test_store, 8, "other.example", Vec::new());
    let removed = put_customer_node(&test_store, 7, "removed.example", Vec::new());
    let mut policies = Vec::new();
    {
        let store = read_store(&test_store.store).unwrap();
        store.node_map().remove(removed).unwrap();
        put_endpoint_install(&store);
        let node = endpoint_node("ds.example", 1);
        put_endpoint_customer(&store, 7, &[LISTED_WITH_ROW], &node);
        put_endpoint_customer(&store, 8, &[OTHER_ENDPOINT], &node);
        for (customer, sensors) in [
            (7, ["piglet.one.example", "piglet.two.example"]),
            (8, ["piglet.other.example", "piglet.further.example"]),
        ] {
            let name = |kind: &str| format!("{kind} of {customer}");
            let one = put_policy(&store, &name("one"), customer, sensors[0]);
            let two = put_policy_over(&store, &name("two"), customer, &sensors);
            let deleted = put_policy_over(&store, &name("deleted"), customer, &sensors);
            store
                .time_series_generation_policy_map()
                .remove_unused(deleted)
                .unwrap();
            policies.push((customer, sensors[0], one, two, deleted));
        }
    }
    let mut second = 100;
    let mut next = || {
        second += 1;
        second
    };
    for (customer, sensor, one, two, deleted) in policies {
        let endpoint = if customer == 7 {
            LISTED_WITH_ROW
        } else {
            OTHER_ENDPOINT
        };
        put_detection_event(&test_store, customer, Some(sensor), next());
        put_detection_event(&test_store, customer, Some(&endpoint.to_string()), next());
        for event in [
            time_series_event(one, Some(sensor), next()),
            time_series_event(two, None, next()),
            time_series_event(deleted, None, next()),
            subject_event(
                jiff::Timestamp::from_second(next()).unwrap(),
                None,
                PrimarySubject::Cluster {
                    clustering_model: 4,
                    cluster_id: 17,
                },
                Vec::new(),
                Detail::TorExitNode,
            ),
        ] {
            store_event(&test_store, customer, &event);
        }
        // Both customers have events of the sensor of the node that customer
        // 7 removed, and of a sensor whose name customer 7 uses now.
        for sensor in [REMOVED_NODE_SENSOR, "piglet.one.example"] {
            put_detection_event(&test_store, customer, Some(sensor), next());
        }
    }
    let of_8: Vec<_> = detection_events(&test_store.store)
        .into_iter()
        .filter(|(customer, _)| *customer == 8)
        .collect();
    assert_eq!(of_8.len(), 8);
    assert_eq!(detection_events(&test_store.store).len(), 16);

    assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
    let deleted = job(&test_store.store, 7);
    assert!(all_succeeded(&deleted), "{deleted:?}");
    assert_eq!(detection_events(&test_store.store), of_8);
}

/// An engine registered by hand keeps running, so an event of the customer
/// can be stored until its nodes are removed.
#[tokio::test]
async fn an_event_stored_before_the_nodes_are_removed_is_deleted() {
    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, true);
    let stored = Arc::new(AtomicUsize::new(0));
    let times = Arc::clone(&stored);
    let hook_store = Arc::clone(&test_store.store);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::Nodes {
                times.fetch_add(1, Ordering::SeqCst);
                for (second, sensor) in [(300, Some("piglet.one.example")), (301, None)] {
                    let mut event = dns_event(
                        jiff::Timestamp::from_second(second)?,
                        Ipv4Addr::LOCALHOST.into(),
                        Ipv4Addr::LOCALHOST.into(),
                        None,
                        "",
                    );
                    event.sensor = sensor.map(ToString::to_string);
                    let stamp = review_database::DetectionEventStamp {
                        customer_id: 7,
                        ..stamp()
                    };
                    read_store(&hook_store)?.events().put(&event, &stamp)?;
                }
            }
            Ok(())
        }),
    );
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(stored.load(Ordering::SeqCst), 1);
    assert_eq!(detection_events(&test_store.store), events_kept());
}

#[tokio::test]
async fn a_customer_with_only_detection_events_is_deleted() {
    let test_store = TestStore::new();
    put_detection_event(&test_store, 8, None, 1);
    put_detection_event(&test_store, 7, None, 2);
    put_detection_event(&test_store, 7, Some(REMOVED_NODE_SENSOR), 3);

    // The events of other customers make no target.
    assert_eq!(delete_customer_data(&test_store, 9).await, "NO_TARGET");
    assert!(job_of(&test_store, 9).is_none());

    assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
    let deleted = job(&test_store.store, 7);
    assert!(all_succeeded(&deleted), "{deleted:?}");
    assert_eq!(detection_events(&test_store.store), [(8, None)]);
    assert_eq!(
        delete_customer_data(&test_store, 7).await,
        "ALREADY_COMPLETED"
    );
}

/// A detection of a time series policy that reads several sensors has no
/// `sensor`, and is deleted with the customer all the same.
#[tokio::test]
async fn a_detection_without_a_sensor_is_deleted_with_its_customer() {
    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, true);
    let policy = put_policy_over(
        &read_store(&test_store.store).unwrap(),
        "two sensors",
        7,
        &OWN_NODE_SENSORS,
    );
    store_event(&test_store, 7, &time_series_event(policy, None, 200));
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(detection_events(&test_store.store), events_kept());
}

/// A stored event that cannot be read may be the customer's, so a request
/// that finds nothing else of the customer fails instead of being answered
/// `NO_TARGET`.
#[tokio::test]
async fn an_unreadable_detection_event_fails_the_search_for_a_target() {
    let test_store = edit_closed_store(TestStore::new(), |db| {
        db.put(1_i128.to_be_bytes(), [0xff]).unwrap();
    });

    let error = collect_initial_plan(&test_store.store, 7).unwrap_err();
    assert_eq!(
        format!("{error:#}"),
        "collecting customer deletion detection events: a stored detection event cannot be decoded"
    );
    // The events are not read for a customer of which something else is left.
    put_active_node(&test_store, 7, "one.example");
    assert!(
        collect_initial_plan(&test_store.store, 7)
            .unwrap()
            .is_some()
    );
}

/// Returns the keys of the stored detection events in arrival order, also of
/// those the store's reads leave out.
fn arrived_event_keys(test_store: &TestStore) -> Vec<i128> {
    let store = read_store(&test_store.store).unwrap();
    let every_event = review_database::event::EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    );
    let mut keys = Vec::new();
    let mut after = None;
    while let Some(row) = store
        .events()
        .read_by_arrival(&every_event, after, usize::MAX, 1)
        .unwrap()
        .last_scanned
    {
        keys.push(row.event_key());
        after = Some(row);
    }
    keys
}

/// Closes the store, lets `edit` change its database, whose default column
/// family holds the events, and opens the store again.
fn edit_closed_store(
    test_store: TestStore,
    edit: impl FnOnce(&OptimisticTransactionDB<SingleThreaded>),
) -> TestStore {
    const STATES_DIRECTORY: &str = "states.db";

    let TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store,
    } = test_store;
    drop(store);
    {
        let path = db_dir.path().join(STATES_DIRECTORY);
        let options = Options::default();
        let families = OptimisticTransactionDB::<SingleThreaded>::list_cf(&options, &path).unwrap();
        edit(&OptimisticTransactionDB::open_cf(&options, &path, families).unwrap());
    }
    let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
    TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store: Arc::new(RwLock::new(store)),
    }
}

/// Gives the event of each arrival index row that `chosen` picks from the
/// number of rows an unknown detection model. The events are stored as they
/// are otherwise.
fn give_unknown_model(test_store: TestStore, chosen: impl Fn(usize) -> Vec<usize>) -> TestStore {
    const ARRIVAL_COLUMN_FAMILY: &str = "detection event arrival";
    const UNKNOWN_MODEL: u32 = 9999;

    edit_closed_store(test_store, |db| {
        let arrival = db.cf_handle(ARRIVAL_COLUMN_FAMILY).unwrap();
        let rows: Vec<_> = db
            .iterator_cf(arrival, rocksdb::IteratorMode::Start)
            .map(|row| row.unwrap().0)
            .collect();
        for index in chosen(rows.len()) {
            // A row's key is the arrival time and the event's key, in which
            // the model's number follows the time.
            let row = &rows[index];
            let mut unknown = row.clone();
            unknown[16..20].copy_from_slice(&UNKNOWN_MODEL.to_be_bytes());
            let stored = db.get(&row[8..]).unwrap().unwrap();
            db.delete(&row[8..]).unwrap();
            db.put(&unknown[8..], &stored).unwrap();
            db.delete_cf(arrival, row).unwrap();
            db.put_cf(arrival, &unknown, []).unwrap();
        }
    })
}

/// An arrival index row whose event is gone makes a read return fewer events
/// than it goes past, as an event of an unknown model does, but is none. The
/// rows after that read are looked at too.
#[tokio::test]
async fn an_index_row_without_an_event_does_not_fail_the_search() {
    /// More events than one read of the arrival index goes past.
    const EVENTS: i64 = 1002;

    let test_store = TestStore::new();
    for second in 1..=EVENTS {
        put_detection_event(&test_store, 8, None, second);
    }
    let keys = arrived_event_keys(&test_store);
    let test_store = edit_closed_store(test_store, |db| {
        db.delete(keys[0].to_be_bytes()).unwrap();
    });
    assert_eq!(events_of(&test_store, 8), 1001);
    assert_eq!(arrived_event_keys(&test_store), keys);

    assert_eq!(delete_customer_data(&test_store, 9).await, "NO_TARGET");

    // An event of an unknown model past the first read is still found.
    let test_store = give_unknown_model(test_store, |rows| vec![rows - 1]);
    let error = refused_deletion(&test_store, 9).await;
    assert!(error.contains("detection model is unknown"), "{error}");
}

/// The store deletes no event while it cannot read whose one of them is, and
/// the Review stage fails with its error until it can.
#[tokio::test]
async fn an_unreadable_detection_event_fails_the_review_stage_naming_the_customer() {
    let unreadable = 1_i128.to_be_bytes();

    let test_store = TestStore::new();
    let hosts = put_endpoint_detection_customers(&test_store, true);
    let test_store = edit_closed_store(test_store, |db| db.put(unreadable, [0xff]).unwrap());
    let keys = arrived_event_keys(&test_store);
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Failed
    );
    let error = review_of(&job(&test_store.store, 7)).error.clone().unwrap();
    assert!(
        error.contains("deleting detection events for customer 7: "),
        "{error}"
    );
    assert_eq!(arrived_event_keys(&test_store), keys);

    let test_store = edit_closed_store(test_store, |db| db.delete(unreadable).unwrap());
    assert_eq!(
        run_customer_7_review_stage(&test_store, &hosts).await,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(detection_events(&test_store.store), events_kept());
}

/// A request that cannot record its job deletes nothing, so a customer of
/// which only events are left is still found by the next one.
#[tokio::test]
async fn a_request_that_records_no_job_keeps_the_events_for_the_next_one() {
    let test_store = TestStore::new();
    put_detection_event(&test_store, 8, None, 1);
    put_detection_event(&test_store, 7, None, 2);
    let hook = HookGuard::install(
        &test_store.store,
        Arc::new(|stage, _| {
            if stage == Stage::PersistRequest {
                bail!("injected failure");
            }
            Ok(())
        }),
    );
    let error = refused_deletion(&test_store, 7).await;
    assert!(error.contains("injected failure"), "{error}");
    drop(hook);
    assert!(job_of(&test_store, 7).is_none());
    assert_eq!(detection_events(&test_store.store), [(7, None), (8, None)]);

    assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
    let deleted = job(&test_store.store, 7);
    assert!(all_succeeded(&deleted), "{deleted:?}");
    assert_eq!(detection_events(&test_store.store), [(8, None)]);
}

/// Requests the deletion of a customer, which must fail, and returns the
/// error.
async fn refused_deletion(test_store: &TestStore, customer_id: u32) -> String {
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent: SharedAgentManager = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let error = request_deletion(
        customer_id,
        &test_store.store,
        &agent,
        &endpoints(),
        &deployer(test_store),
        &manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap_err();
    assert!(manager.state.lock().await.active.is_none());
    format!("{error:#}")
}

/// The store's reads leave out an event whose detection model they do not
/// know, and nothing tells whose it is. So a request that finds nothing else
/// fails, deletes nothing and records no job, both for the customer of the
/// event and for one that has nothing. With something else of the customer
/// left, the deletion runs and deletes the event too.
#[tokio::test]
async fn an_event_of_an_unknown_model_fails_the_search_and_goes_with_the_customer() {
    /// More events than one read of the arrival index goes past.
    const READABLE_EVENTS: i64 = 1001;

    // The first and the last event get the unknown model, one of each
    // customer.
    let test_store = TestStore::new();
    put_detection_event(&test_store, 7, None, 1);
    for second in 2..READABLE_EVENTS + 2 {
        put_detection_event(&test_store, 8, None, second);
    }
    put_detection_event(&test_store, 8, None, READABLE_EVENTS + 2);
    let test_store = give_unknown_model(test_store, |rows| vec![0, rows - 1]);

    // The reads return neither event, and the index holds both.
    assert_eq!(events_of(&test_store, 7), 0);
    assert_eq!(events_of(&test_store, 8), 1001);
    let mut keys = arrived_event_keys(&test_store);
    assert_eq!(keys.len(), 1003);

    for customer_id in [7, 9] {
        let error = refused_deletion(&test_store, customer_id).await;
        assert!(
            error.contains(&format!(
                "collecting customer deletion detection events: the customer of the stored \
                 detection event {} cannot be told",
                keys[0]
            )),
            "{error}"
        );
        assert!(job_of(&test_store, customer_id).is_none());
        assert_eq!(arrived_event_keys(&test_store), keys);
    }

    put_policy(
        &read_store(&test_store.store).unwrap(),
        "left",
        7,
        REMOVED_NODE_SENSOR,
    );
    assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
    let deleted = job(&test_store.store, 7);
    assert!(all_succeeded(&deleted), "{deleted:?}");
    keys.remove(0);
    assert_eq!(arrived_event_keys(&test_store), keys);

    // The one left is past the first read of the index, and is found too.
    let error = refused_deletion(&test_store, 9).await;
    assert!(error.contains(&keys[1001].to_string()), "{error}");
    assert!(job_of(&test_store, 9).is_none());
}

/// The event of another customer that the event retention removes during the
/// search makes no target, whichever model it has.
#[tokio::test]
async fn an_event_that_expires_during_the_search_makes_no_target() {
    let test_store = TestStore::new();
    put_detection_event(&test_store, 8, None, 1);
    put_detection_event(&test_store, 8, None, 2);
    let test_store = give_unknown_model(test_store, |_| vec![0]);
    let hook_store = Arc::clone(&test_store.store);
    let _hook = HookGuard::install(
        &test_store.store,
        Arc::new(move |stage, _| {
            if stage == Stage::UnknownModelEvents {
                let removed = read_store(&hook_store)?
                    .events()
                    .remove_before(jiff::Timestamp::MAX)?;
                assert_eq!(removed, 2);
            }
            Ok(())
        }),
    );

    assert_eq!(delete_customer_data(&test_store, 9).await, "NO_TARGET");
    assert!(job_of(&test_store, 9).is_none());
    assert_eq!(arrived_event_keys(&test_store), [] as [i128; 0]);
}

/// Writes a range change for the same two network names for either customer.
fn put_network_changes(test_store: &TestStore, customer: u32) {
    let store = read_store(&test_store.store).unwrap();
    let networks = store.customer_networks_map();
    for revision in 1..=2 {
        let group = HostNetworkGroup::new(
            vec![format!("192.0.2.{revision}").parse().unwrap()],
            Vec::new(),
            Vec::new(),
        );
        networks
            .replace(
                customer,
                revision,
                ["office", "retired"]
                    .map(|name| OwnedNetwork {
                        name: name.to_string(),
                        network_type: NetworkType::Intranet,
                        group: group.clone(),
                    })
                    .to_vec(),
            )
            .unwrap();
    }
}

fn network_changes(test_store: &TestStore, customer: u32) -> Vec<Option<jiff::Timestamp>> {
    let store = read_store(&test_store.store).unwrap();
    ["office", "retired"]
        .map(|name| {
            store
                .customer_networks_map()
                .last_change(customer, name, jiff::Timestamp::MIN..jiff::Timestamp::MAX)
                .unwrap()
        })
        .to_vec()
}

fn network_detection(
    customer: u32,
    policy: u32,
    sensor: Option<&str>,
    second: i64,
) -> review_protocol::types::DetectionEvent {
    use review_protocol::types::{
        DayTotal, DeviationBasis, DeviationHistory, TimeOfWeekDeviationDetail,
    };
    let time = jiff::Timestamp::from_second(second).unwrap();
    subject_event(
        time,
        sensor,
        PrimarySubject::Network {
            customer,
            name: "office".to_string(),
            role: ThreatRole::Actor,
        },
        Vec::new(),
        Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
            time_series_id: format!("{policy}/net:office"),
            window_start: time,
            basis: DeviationBasis::DayTotal,
            history: DeviationHistory::SameWeekday,
            history_windows: 4,
            value: 100.0,
            usual_max: 10.0,
            usual_mean: 5.0,
            usual_std_dev: 1.0,
            slots: Vec::new(),
            slot_count: 0,
            day_total: Some(DayTotal {
                value: 100.0,
                usual_max: 10.0,
                usual_mean: 5.0,
                score: Some(10.0),
            }),
            co_deviating_hosts: 1,
            truncated: 0,
            pcap_truncated: None,
            device_history: None,
            range_changed: None,
        }),
    )
}

fn put_network_detection_customers(test_store: &TestStore) {
    let catalog = review_database::time_series_type("network_daily_activity_source").unwrap();
    for (customer, host) in [(7, "network-seven.example"), (8, "network-eight.example")] {
        put_customer_node(test_store, customer, host, Vec::new());
        put_network_changes(test_store, customer);
        let sensor = format!("piglet.{host}");
        let sensors = [sensor.as_str(), "piglet.second.example"];
        for (index, selected) in [&sensors[..1], &sensors[..]].into_iter().enumerate() {
            let policy = read_store(&test_store.store)
                .unwrap()
                .time_series_generation_policy_map()
                .insert(review_database::NewTimeSeriesGenerationPolicy {
                    name: format!("network-{customer}-{index}"),
                    customer_id: customer,
                    raw_event_kind: catalog.raw_event_kind,
                    measure: catalog.measure,
                    group_by: Some(catalog.group_by),
                    group_by_unit: catalog.group_by_unit,
                    counterpart_scope: catalog.counterpart_scope,
                    slot_size: catalog.slot_size,
                    window_size: catalog.window_size,
                    utc_offset: 0,
                    src_ip: None,
                    dst_ip: None,
                    sensors: selected.iter().map(ToString::to_string).collect(),
                    time_series_type: Some(review_protocol::types::TimeSeriesTypeRef {
                        id: catalog.id.to_string(),
                        version: catalog.version,
                    }),
                    site: None,
                })
                .unwrap();
            let sensor = if selected.len() == 1 {
                Some(sensor.as_str())
            } else {
                None
            };
            let event = network_detection(
                customer,
                policy,
                sensor,
                i64::from(customer) * 100 + i64::try_from(index).unwrap(),
            );
            store_event(test_store, customer, &event);
        }
    }
}

#[tokio::test]
async fn a_deletion_clears_network_changes_and_detections_even_when_networks_are_already_gone() {
    for remove_before in [false, true] {
        let test_store = TestStore::new();
        put_network_detection_customers(&test_store);
        let other_changes = network_changes(&test_store, 8);
        assert!(other_changes.iter().all(Option::is_some));
        assert!(network_changes(&test_store, 7).iter().all(Option::is_some));
        if remove_before {
            read_store(&test_store.store)
                .unwrap()
                .customer_networks_map()
                .remove(7)
                .unwrap();
        }
        let kept: Vec<_> = detection_events(&test_store.store)
            .into_iter()
            .filter(|(c, _)| *c == 8)
            .collect();
        assert_eq!(kept.len(), 2);
        assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
        assert!(all_succeeded(&job(&test_store.store, 7)));
        assert_eq!(network_changes(&test_store, 7), [None, None]);
        assert_eq!(network_changes(&test_store, 8), other_changes);
        assert_eq!(detection_events(&test_store.store), kept);
        assert_eq!(
            delete_customer_data(&test_store, 7).await,
            "ALREADY_COMPLETED"
        );
        assert_eq!(network_changes(&test_store, 7), [None, None]);
        assert_eq!(detection_events(&test_store.store), kept);
    }
}

#[tokio::test]
async fn network_change_deletion_retries_and_resumes_after_its_own_or_a_later_failure() {
    for fail_stage in [
        Stage::NetworkChanges,
        Stage::NetworkLists,
        Stage::Events,
        Stage::Endpoints,
    ] {
        for resume in [false, true] {
            let test_store = TestStore::new();
            put_network_detection_customers(&test_store);
            let kept: Vec<_> = detection_events(&test_store.store)
                .into_iter()
                .filter(|(c, _)| *c == 8)
                .collect();
            let other_changes = network_changes(&test_store, 8);
            let hook = HookGuard::install(
                &test_store.store,
                Arc::new(move |stage, customer| {
                    if stage == fail_stage && customer == 7 {
                        bail!("injected network deletion failure");
                    }
                    Ok(())
                }),
            );
            assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
            let failed = job(&test_store.store, 7);
            let result = review_of(&failed);
            assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
            if fail_stage == Stage::NetworkChanges {
                assert!(
                    result
                        .error
                        .as_ref()
                        .unwrap()
                        .contains("deleting customer network changes for customer 7")
                );
                assert!(network_changes(&test_store, 7).iter().all(Option::is_some));
            } else {
                assert_eq!(network_changes(&test_store, 7), [None, None]);
            }
            assert!(
                read_store(&test_store.store)
                    .unwrap()
                    .customer_networks_map()
                    .get(7)
                    .unwrap()
                    .is_none()
            );
            drop(hook);
            if resume {
                let hosts = review_of(&job(&test_store.store, 7)).host_fqdns.clone();
                assert_eq!(
                    run_customer_7_review_stage(&test_store, &hosts).await,
                    CustomerDataDeletionStatus::Succeeded
                );
            } else {
                assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
            }
            assert_eq!(network_changes(&test_store, 7), [None, None]);
            assert_eq!(network_changes(&test_store, 8), other_changes);
            assert_eq!(detection_events(&test_store.store), kept);
        }
    }
}

/// A scenario and report of each customer, plus the installation-wide manual list.
fn put_scenarios(test_store: &TestStore, has_list: bool, has_status: bool) {
    use review_protocol::types::{DetectionScenario, ScenarioState, ScenarioStatusReport};
    for (customer, host) in [(7, A), (8, B)] {
        let node = put_customer_node(
            test_store,
            customer,
            host,
            vec![Agent {
                instance: None,
                ..numbered_agent(AgentKind::SemiSupervised, 1)
            }],
        );
        let store = read_store(&test_store.store).unwrap();
        let scenario = DetectionScenario {
            id: Uuid::from_u128(u128::from(customer)),
            revision: 1,
            name: String::new(),
            category: None,
            state: ScenarioState::Trial,
            rule: String::new(),
        };
        store
            .detection_scenarios_map()
            .replace(customer, 1, vec![scenario])
            .unwrap();
        if has_status || customer == 8 {
            let (node, _, _) = store.node_map().get_by_id(node).unwrap().unwrap();
            let instance = review_database::ModelInstance {
                node_id: node.id,
                agent_key: node.agents[0].key.clone(),
            };
            store
                .set_scenario_status_report(
                    &instance,
                    &ScenarioStatusReport {
                        list_revision: 1,
                        scenarios: Vec::new(),
                    },
                    jiff::Timestamp::now(),
                )
                .unwrap();
        }
        if customer == 7 && !has_list {
            store.detection_scenarios_map().remove(customer).unwrap();
        }
    }
    if has_status {
        // Keep a report stored for customer 7 whose node now belongs to 8.
        // Removing only the customer's current nodes would leave this row.
        let node_id = put_customer_node(
            test_store,
            7,
            "moved.example",
            vec![Agent {
                instance: None,
                ..numbered_agent(AgentKind::SemiSupervised, 1)
            }],
        );
        let store = read_store(&test_store.store).unwrap();
        let (node, _, _) = store.node_map().get_by_id(node_id).unwrap().unwrap();
        store
            .set_scenario_status_report(
                &review_database::ModelInstance {
                    node_id,
                    agent_key: node.agents[0].key.clone(),
                },
                &ScenarioStatusReport {
                    list_revision: 1,
                    scenarios: Vec::new(),
                },
                jiff::Timestamp::now(),
            )
            .unwrap();
        let old = review_database::NodeUpdate::from(node.clone());
        let mut new = review_database::NodeUpdate::from(node);
        new.profile.as_mut().unwrap().customer_id = 8;
        store.node_map().update(node_id, &old, &new).unwrap();
    }
    let store = read_store(&test_store.store).unwrap();
    store
        .insert_indicator_list(&review_database::NewIndicatorList {
            id: crate::backend::MANUAL_INDICATOR_LIST_ID,
            name: "Manual",
            model: review_protocol::types::DetectionModel::ThreatFeedMatch,
            score: 0.5,
            prefilled: true,
            state: review_database::IndicatorListState::On,
            auto_apply_paused: false,
            definition: b"manual",
            definition_approved: true,
        })
        .unwrap();
}

#[tokio::test]
async fn customer_deletion_removes_scenario_lists_and_reports_idempotently_only_for_customer() {
    for (has_list, has_status) in [(false, false), (true, false), (false, true), (true, true)] {
        let test_store = TestStore::new();
        put_scenarios(&test_store, has_list, has_status);
        let other_list = read_store(&test_store.store)
            .unwrap()
            .detection_scenarios_map()
            .get(8)
            .unwrap();
        let other_status = read_store(&test_store.store)
            .unwrap()
            .scenario_statuses(8)
            .unwrap();
        assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
        assert!(all_succeeded(&job(&test_store.store, 7)));
        for _ in 0..2 {
            let store = test_store.store.clone();
            tokio::task::spawn_blocking(move || {
                let targets = restore_review_targets(&store, 7, &[]).unwrap();
                delete_review_data(
                    &store,
                    &TimeSeriesGenerationPoliciesLock::default(),
                    &PacketHoldOperations::default(),
                    7,
                    &targets,
                )
            })
            .await
            .unwrap()
            .unwrap();
            let store = read_store(&test_store.store).unwrap();
            assert!(store.detection_scenarios_map().get(7).unwrap().is_none());
            assert_eq!(store.remove_customer_scenarios(7).unwrap(), (false, 0));
            assert_eq!(store.detection_scenarios_map().get(8).unwrap(), other_list);
            assert_eq!(store.scenario_statuses(8).unwrap(), other_status);
            assert!(
                store
                    .indicator_list(crate::backend::MANUAL_INDICATOR_LIST_ID)
                    .unwrap()
                    .is_some()
            );
        }
    }
}

#[tokio::test]
async fn scenario_deletion_failure_names_customer_and_can_resume() {
    let test_store = TestStore::new();
    put_scenarios(&test_store, true, true);
    let node_ids: Vec<_> = restore_review_targets(&test_store.store, 7, &[])
        .unwrap()
        .node_ids;
    assert_eq!(node_ids.len(), 1);
    let hook = HookGuard::install(
        &test_store.store,
        Arc::new(|stage, customer| {
            if stage == Stage::Scenarios && customer == 7 {
                bail!("injected scenario failure");
            }
            Ok(())
        }),
    );
    assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
    let failed = job(&test_store.store, 7);
    let result = review_of(&failed);
    assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
    // The injected failure stops at the scenario step, after the nodes must
    // be removed so that their engines cannot store another status report.
    for node in node_ids {
        assert!(
            read_store(&test_store.store)
                .unwrap()
                .node_map()
                .get_by_id(node)
                .unwrap()
                .is_none()
        );
    }
    assert!(
        result
            .error
            .as_ref()
            .unwrap()
            .starts_with("deleting detection scenarios for customer 7:")
    );
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .detection_scenarios_map()
            .get(7)
            .unwrap()
            .is_some()
    );
    drop(hook);
    assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
    assert!(all_succeeded(&job(&test_store.store, 7)));
    assert_eq!(
        read_store(&test_store.store)
            .unwrap()
            .remove_customer_scenarios(7)
            .unwrap(),
        (false, 0)
    );
}

#[tokio::test]
async fn an_unreadable_scenario_status_fails_deletion_and_can_resume() {
    const STATUS_FAMILY: &str = "scenario status";
    const UNREADABLE: &[u8] = b"undecodable";

    let test_store = TestStore::new();
    put_scenarios(&test_store, true, true);
    // An orphaned status survives node removal and fails the real store
    // operation, rather than the checkpoint before that operation.
    let test_store = edit_closed_store(test_store, |db| {
        let family = db.cf_handle(STATUS_FAMILY).unwrap();
        db.put_cf(family, UNREADABLE, [0xff]).unwrap();
    });
    assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
    let failed = job(&test_store.store, 7);
    let result = review_of(&failed);
    assert_eq!(result.status, CustomerDataDeletionStatus::Failed);
    let error = result.error.as_deref().unwrap();
    assert!(
        error.starts_with("deleting detection scenarios for customer 7:"),
        "{error}"
    );
    assert!(error.contains("cannot decode scenario status"), "{error}");
    for customer in [7, 8] {
        assert!(
            read_store(&test_store.store)
                .unwrap()
                .detection_scenarios_map()
                .get(customer)
                .unwrap()
                .is_some()
        );
    }

    let test_store = edit_closed_store(test_store, |db| {
        db.delete_cf(db.cf_handle(STATUS_FAMILY).unwrap(), UNREADABLE)
            .unwrap();
    });
    assert_eq!(delete_customer_data(&test_store, 7).await, "ACCEPTED");
    assert!(all_succeeded(&job(&test_store.store, 7)));
    let store = read_store(&test_store.store).unwrap();
    assert!(store.detection_scenarios_map().get(7).unwrap().is_none());
    assert!(store.detection_scenarios_map().get(8).unwrap().is_some());
    assert_eq!(store.scenario_statuses(7).unwrap(), Vec::new());
    assert_eq!(store.scenario_statuses(8).unwrap().len(), 1);
}
