use review_database::NodeUpdate;

use super::*;
use crate::graphql::logging_test_support::CapturedEvents;
use crate::graphql::run_test_support::mark_restored_sensor;

const MARKED: &str = "marked.example";
const ORDINARY: &str = "ordinary.example";
const SENSOR: &str = "piglet.marked.example";

fn mark(test: &TestStore) -> i64 {
    mark_restored_sensor(&read_store(&test.store).unwrap(), SENSOR, None)
}

fn reopen(test: TestStore) -> TestStore {
    let TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store,
    } = test;
    drop(store);
    let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
    TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store: Arc::new(RwLock::new(store)),
    }
}

#[tokio::test(start_paused = true)]
async fn new_deletions_preserve_marked_nodes_modules_and_later_data_after_restart_and_retry() {
    check_new_deletion_after_restart_and_retry(false).await;
}

#[tokio::test(start_paused = true)]
async fn new_deletions_bound_sensor_records_at_a_given_move_time_after_restart_and_retry() {
    check_new_deletion_after_restart_and_retry(true).await;
}

#[allow(clippy::too_many_lines)] // Keep the complete ownership regression together.
async fn check_new_deletion_after_restart_and_retry(with_move_time: bool) {
    let mut test = TestStore::new();
    let _clock = ClockGuard::install(&test);
    put_customer_data_store(
        &test,
        7,
        MARKED,
        1,
        vec![
            numbered_agent(AgentKind::Sensor, 1),
            numbered_agent(AgentKind::SemiSupervised, 1),
            numbered_agent(AgentKind::LogCollector, 1),
        ],
    );
    put_customer_data_store(
        &test,
        7,
        ORDINARY,
        1,
        vec![
            numbered_agent(AgentKind::Sensor, 1),
            numbered_agent(AgentKind::SemiSupervised, 1),
            numbered_agent(AgentKind::LogCollector, 1),
        ],
    );
    let moved =
        with_move_time.then(|| i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap());
    let boundary = mark_restored_sensor(&read_store(&test.store).unwrap(), SENSOR, moved);
    if let Some(moved) = moved {
        assert_eq!(boundary, moved);
    }
    {
        let store = read_store(&test.store).unwrap();
        store
            .traffic_filter_map()
            .add_rules(MARKED, "10.0.0.0/24".parse().unwrap(), None, None, None)
            .unwrap();
        for end in [boundary - 1, boundary, boundary + 1] {
            let mut minute = crate::graphql::health_api_tests::sensor_minute("Collector", false);
            minute.metrics.end = end;
            minute.received = end;
            store
                .metrics_map()
                .store_sensor_minute(MARKED, "sensor", end, &minute)
                .unwrap();
        }
    }
    let marked_node = read_store(&test.store)
        .unwrap()
        .node_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == MARKED)
        .unwrap();
    let plan = collect_initial_plan(&test.store, 7).unwrap().unwrap();
    assert_eq!(plan.module_hosts, [ORDINARY]);
    assert_eq!(plan.review_targets.as_ref().unwrap().host_fqdns, [ORDINARY]);
    assert_eq!(plan.remote_targets.len(), 2);
    assert!(
        plan.remote_targets
            .iter()
            .all(|target| target.host_fqdn() == ORDINARY)
    );

    // Shut down while Data Store requests are pending, then recover from disk.
    let pending = Arc::new(RecordingAgentManager {
        hang: Some(DataStoreCall::Send),
        ..RecordingAgentManager::with_store(&test.store)
    });
    let deployer = Arc::new(RecordingDeployer::new(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_with(&test, 7, &pending, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    tokio::time::timeout(DATA_STORE_TRANSPORT_ERROR_LIMIT, async {
        while pending.sent.lock().unwrap().len() < 2 {
            tokio::time::advance(DATA_STORE_POLL_INTERVAL).await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    manager.shutdown_and_wait().await;
    let initial_requests: Vec<_> = pending
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|(target, _)| target.clone())
        .collect();
    assert!(
        job(&test.store, 7)
            .service_results
            .iter()
            .filter(|result| result.service == CustomerDataDeletionService::DataStore)
            .all(|result| result.status == CustomerDataDeletionStatus::InProgress)
    );
    assert_eq!(removes_on(&deployer, MARKED), 0);
    {
        let targets = pending.targets.lock().unwrap();
        assert_eq!(targets.len(), 2);
        assert!(targets.iter().all(|target| target.host_fqdn() == ORDINARY));
    }
    drop((pending, deployer, manager));
    test = reopen(test);

    // The Data Stores have no job yet. Recovery resends the same requests;
    // transport failures then leave a stopped job for an explicit retry.
    let agent = Arc::new(
        RecordingAgentManager {
            default_read: Some(Err("offline".into())),
            ..RecordingAgentManager::with_store(&test.store)
        }
        .reads([Ok(None), Ok(None)]),
    );
    let deployer = Arc::new(RecordingDeployer::new(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let recovered = recover_customer_data_deletion_on_startup(Arc::clone(&test.store)).unwrap();
    assert_eq!(recovered.resumed_customer_ids(), [7]);
    recovered
        .start(
            deployer.clone(),
            agent.clone(),
            endpoints(),
            manager.clone(),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    assert!(!all_succeeded(&job(&test.store, 7)));
    assert_eq!(removes_on(&deployer, MARKED), 0);
    assert!(
        agent
            .targets
            .lock()
            .unwrap()
            .iter()
            .all(|target| target.host_fqdn() == ORDINARY)
    );
    let periods = job(&test.store, 7).sensor_periods;
    let marked_period = periods
        .iter()
        .find(|period| period.sensor == SENSOR)
        .unwrap();
    assert_eq!(
        marked_period.periods,
        [review_database::CustomerSensorPart {
            start: None,
            end: Some(boundary),
        }]
    );
    for target in initial_requests {
        assert_eq!(target.sensor_periods(), periods);
        assert_eq!(target.reproduce_fqdns(), ["reproduce.ordinary.example"]);
    }
    {
        let sent = agent.sent.lock().unwrap();
        assert!(!sent.is_empty());
        for (target, _) in sent.iter() {
            assert_eq!(target.sensor_periods(), periods);
            assert_eq!(target.reproduce_fqdns(), ["reproduce.ordinary.example"]);
        }
    }
    drop((agent, deployer, manager));
    test = reopen(test);
    let saved = job(&test.store, 7);
    assert_eq!(saved.sensor_periods, periods);
    let targets = restore_review_targets(&test.store, 7, &review_of(&saved).host_fqdns).unwrap();
    assert!(!targets.node_ids.contains(&marked_node.id));
    assert_eq!(targets.host_fqdns, [ORDINARY]);
    let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
    let deployer = Arc::new(RecordingDeployer::new(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_with(&test, 7, &agent, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;
    assert!(all_succeeded(&job(&test.store, 7)));
    assert_eq!(removes_on(&deployer, MARKED), 0);
    {
        let sent = agent.sent.lock().unwrap();
        assert!(!sent.is_empty());
        for (target, _) in sent.iter() {
            assert_eq!(target.sensor_periods(), periods);
            assert_eq!(target.reproduce_fqdns(), ["reproduce.ordinary.example"]);
        }
    }
    assert_eq!(job(&test.store, 7).sensor_periods, periods);
    {
        let store = read_store(&test.store).unwrap();
        let (retained, missing_agents, missing_services) =
            store.node_map().get_by_id(marked_node.id).unwrap().unwrap();
        assert!(missing_agents.is_empty() && missing_services.is_empty());
        assert_eq!(retained.agents, marked_node.agents);
        assert_eq!(retained.external_services, marked_node.external_services);
        assert!(store.traffic_filter_map().get(MARKED).unwrap().is_some());
        let source = review_database::MetricSource {
            host: MARKED.into(),
            kind: review_database::MetricSourceKind::Sensor("sensor".into()),
        };
        let kept = store
            .metrics_map()
            .minutes(
                &source,
                boundary - 2,
                boundary + 1,
                Direction::Forward,
                None,
            )
            .unwrap();
        assert_eq!(
            kept.iter().map(|row| row.end).collect::<Vec<_>>(),
            [boundary, boundary + 1]
        );
        assert_eq!(store.marked_sensors().unwrap().len(), 1);
        let sensors = store.sensors_of_customer(7).unwrap();
        assert_eq!(sensors.len(), 1);
        let sensor = sensors.first().unwrap();
        assert_eq!(sensor.sensor, SENSOR);
        assert!(!sensor.current);
        assert_eq!(sensor.parts, []);
        assert_eq!(nodes_of(&test, 7), 1);
    }
    assert_eq!(delete_customer_data(&test, 7).await, "ALREADY_COMPLETED");
}

#[tokio::test(start_paused = true)]
async fn no_data_store_is_asked_for_a_preserved_nodes_collector_records() {
    for (with_move_time, with_collector) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let test = TestStore::new();
        let _clock = ClockGuard::install(&test);
        let mut agents = vec![sensor_agent()];
        if with_collector {
            agents.push(numbered_agent(AgentKind::LogCollector, 1));
        }
        put_customer_node(&test, 7, MARKED, agents);
        let moved =
            with_move_time.then(|| i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap());
        let boundary = mark_restored_sensor(&read_store(&test.store).unwrap(), SENSOR, moved);
        // Neither Data Store is on a deleted node.
        put_data_store(&test, "store.example", 1);
        put_data_store(&test, "other.example", 2);
        let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
        let deployer = Arc::new(RecordingDeployer::new(&test.store));
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        assert_eq!(
            request_with(&test, 7, &agent, &deployer, &manager).await,
            CustomerDataDeletionRequestStatus::Accepted
        );
        finish_supervisor(&manager).await;
        let sent = agent.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        for (target, _) in sent.iter() {
            assert_eq!(
                target.sensor_periods(),
                [CustomerSensorPeriods {
                    sensor: SENSOR.into(),
                    periods: vec![review_database::CustomerSensorPart {
                        start: None,
                        end: Some(boundary),
                    }],
                }]
            );
            assert_eq!(target.reproduce_fqdns(), Vec::<String>::new());
        }
        assert!(all_succeeded(&job(&test.store, 7)));
        assert_eq!(nodes_of(&test, 7), 1);
    }
}

/// A job whose request the Data Store refused over a collector's name finishes
/// on a retry after a restart.
#[tokio::test(start_paused = true)]
async fn a_job_saved_with_a_refused_request_finishes() {
    let mut test = TestStore::new();
    let _clock = ClockGuard::install(&test);
    for host in [MARKED, ORDINARY] {
        put_customer_node(
            &test,
            7,
            host,
            vec![sensor_agent(), numbered_agent(AgentKind::LogCollector, 1)],
        );
    }
    mark(&test);
    put_data_store(&test, "store.example", 1);
    let refusing = Arc::new(RecordingAgentManager::with_store(&test.store));
    refusing
        .answers
        .lock()
        .unwrap()
        .push_back(Err("the sensor must begin with \"piglet.\"".into()));
    let deployer = Arc::new(RecordingDeployer::new(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test, 7, &refusing, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    let saved = job(&test.store, 7);
    assert!(!all_succeeded(&saved));
    assert_eq!(saved.sensor_periods.len(), 2);
    drop((refusing, deployer, manager));
    test = reopen(test);

    let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
    let deployer = Arc::new(RecordingDeployer::new(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    assert!(all_succeeded(&job(&test.store, 7)));
    let sent = agent.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let (target, _) = sent.first().unwrap();
    assert_eq!(target.sensor_periods(), saved.sensor_periods);
    assert_eq!(target.reproduce_fqdns(), ["reproduce.ordinary.example"]);
}

#[tokio::test]
async fn saved_names_of_other_services_are_left_out_of_the_data_store_request() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "saved_names_of_other_services_are_left_out_of_the_data_store_request",
    ) {
        return;
    }
    let test = TestStore::new();
    put_data_store(&test, "store.example", 1);
    let [sensor, others @ ..] = [
        SENSOR,
        "reproduce.marked.example",
        "pigletx.marked.example",
        "piglet.short",
    ]
    .map(|name| CustomerSensorPeriods {
        sensor: name.into(),
        periods: vec![review_database::CustomerSensorPart {
            start: None,
            end: Some(1),
        }],
    });
    let mut saved = CustomerDataDeletionJob::new(7, Vec::new());
    saved.sensor_periods.push(sensor.clone());
    saved.sensor_periods.extend(others);
    read_store(&test.store)
        .unwrap()
        .customer_data_deletion_map()
        .put(&saved)
        .unwrap();
    let agent = Arc::new(
        RecordingAgentManager::with_store(&test.store)
            .answers([DataStoreRequestAnswer::AlreadyCompleted]),
    );
    let shared: SharedAgentManager = agent.clone();
    let (_shutdown, mut shutdown) = watch::channel(false);
    let (events, _guard) = CapturedEvents::start();
    let outcome =
        super::super::data_store::data_store_step(&test.store, &shared, &mut shutdown, 7).await;
    assert_eq!(
        outcome,
        super::super::data_store::DataStoreStepOutcome::Completed
    );
    let sent = agent.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let (target, _) = sent.first().unwrap();
    assert_eq!(target.sensor_periods(), [sensor]);
    let not_a_sensor = "service name is not a sensor's, and the Data Store deletes by period only \
                        for sensors; it is left out";
    let too_short = "service name is too short for the Data Store; it is left out";
    assert_eq!(events.messages(), [not_a_sensor, not_a_sensor, too_short]);
    let rendered = events.rendered();
    for name in [
        "reproduce.marked.example",
        "pigletx.marked.example",
        "piglet.short",
    ] {
        assert!(rendered.contains(name), "{name}: {rendered}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_ordinary_move_and_another_customers_mark_do_not_target_its_collector() {
    for marked in [false, true] {
        let test = TestStore::new();
        let _clock = ClockGuard::install(&test);
        let id = put_customer_node(
            &test,
            7,
            MARKED,
            vec![sensor_agent(), numbered_agent(AgentKind::LogCollector, 1)],
        );
        {
            let store = read_store(&test.store).unwrap();
            let (node, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
            let old = NodeUpdate::from(node.clone());
            let mut new = NodeUpdate::from(node);
            new.profile.as_mut().unwrap().customer_id = 8;
            store.node_map().update(id, &old, &new).unwrap();
        }
        if marked {
            mark(&test);
        }
        put_data_store(&test, "collector-only.example", 1);
        let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
        let deployer = Arc::new(RecordingDeployer::new(&test.store));
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        assert_eq!(
            request_with(&test, 7, &agent, &deployer, &manager).await,
            CustomerDataDeletionRequestStatus::Accepted
        );
        finish_supervisor(&manager).await;
        let saved = job(&test.store, 7);
        let sent = agent.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let (target, _) = sent.first().unwrap();
        assert_eq!(target.sensor_periods(), saved.sensor_periods);
        assert_eq!(target.reproduce_fqdns(), Vec::<String>::new());
        assert!(all_succeeded(&saved));
        assert_eq!(nodes_of(&test, 8), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_marked_node_alone_is_not_with_data_and_its_shared_services_do_not_refuse_deletion() {
    let test = TestStore::new();
    let _clock = ClockGuard::install(&test);
    put_customer_node_with(
        &test,
        7,
        MARKED,
        vec![sensor_agent()],
        vec![
            shared_service(ExternalServiceKind::Siro, Some(1)),
            shared_service(ExternalServiceKind::Flared, None),
        ],
    );
    mark(&test);
    assert_eq!(
        super::customer_numbers::numbers(&test).await,
        (Some("7".to_owned()), Vec::<String>::new())
    );
    assert_eq!(delete_customer_data(&test, 7).await, "ACCEPTED");
    assert_eq!(nodes_of(&test, 7), 1);
    assert!(
        job(&test.store, 7)
            .service_results
            .iter()
            .all(|result| result.host_fqdns.is_empty())
    );
    assert_eq!(delete_customer_data(&test, 7).await, "ALREADY_COMPLETED");
    assert_eq!(
        super::customer_numbers::numbers(&test).await,
        (Some("7".to_owned()), Vec::<String>::new())
    );
}

#[test]
fn removing_a_sensor_does_not_expose_its_marked_node_to_new_deletion() {
    let test = TestStore::new();
    let id = put_customer_node(
        &test,
        7,
        MARKED,
        vec![sensor_agent(), numbered_agent(AgentKind::SemiSupervised, 1)],
    );
    mark(&test);
    {
        let store = read_store(&test.store).unwrap();
        let (node, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
        let old = NodeUpdate::from(node.clone());
        let mut new = NodeUpdate::from(node);
        new.agents.retain(|agent| agent.kind != AgentKind::Sensor);
        store.node_map().update(id, &old, &new).unwrap();
    }
    let plan = collect_initial_plan(&test.store, 7).unwrap().unwrap();
    assert_eq!(plan.module_hosts, Vec::<String>::new());
    assert_eq!(plan.review_targets.unwrap().node_ids, Vec::<u32>::new());
    assert_eq!(numbered_rows(&test.store, 7).unwrap(), []);
}

#[tokio::test(start_paused = true)]
async fn a_renamed_mark_survives_sensor_removal_restart_and_repeated_deletion() {
    const RENAMED: &str = "renamed.example";
    let test = TestStore::new();
    let id = put_customer_node(
        &test,
        7,
        MARKED,
        vec![sensor_agent(), numbered_agent(AgentKind::SemiSupervised, 1)],
    );
    let moved = mark(&test);
    {
        let store = read_store(&test.store).unwrap();
        let (node, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
        let old = NodeUpdate::from(node.clone());
        let mut new = NodeUpdate::from(node);
        new.name = Some("renamed".into());
        new.profile.as_mut().unwrap().hostname = RENAMED.into();
        store.node_map().update(id, &old, &new).unwrap();
        let (node, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
        let old = NodeUpdate::from(node.clone());
        let mut new = NodeUpdate::from(node);
        new.agents.retain(|agent| agent.kind != AgentKind::Sensor);
        store.node_map().update(id, &old, &new).unwrap();
    }
    let test = reopen(test);
    assert_eq!(numbered_rows(&test.store, 7).unwrap(), []);
    assert_eq!(delete_customer_data(&test, 7).await, "ACCEPTED");
    let saved = job(&test.store, 7);
    assert!(
        saved
            .service_results
            .iter()
            .all(|result| result.host_fqdns.is_empty())
    );
    for sensor in [SENSOR, "piglet.renamed.example"] {
        let periods = saved
            .sensor_periods
            .iter()
            .find(|periods| periods.sensor == sensor)
            .unwrap();
        assert_eq!(
            periods.periods,
            [review_database::CustomerSensorPart {
                start: None,
                end: Some(moved)
            }]
        );
    }
    let test = reopen(test);
    assert_eq!(delete_customer_data(&test, 7).await, "ALREADY_COMPLETED");
    {
        let store = read_store(&test.store).unwrap();
        let (node, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
        assert_eq!(node.agents.len(), 1);
        assert_eq!(node.profile.unwrap().hostname, RENAMED);
        assert_eq!(
            store.marked_sensors().unwrap()[0].sensor,
            "piglet.renamed.example"
        );
    }
    assert_eq!(
        super::customer_numbers::numbers(&test).await,
        (Some("7".into()), Vec::<String>::new())
    );
}

#[tokio::test(start_paused = true)]
async fn preserving_a_marked_node_still_deletes_host_metrics_stored_for_the_customer() {
    let test = TestStore::new();
    let _clock = ClockGuard::install(&test);
    put_customer_node(&test, 7, MARKED, vec![sensor_agent()]);
    let moved = mark(&test);
    {
        let store = read_store(&test.store).unwrap();
        store
            .monitored_hosts_map()
            .record_component(MARKED, "sensor", moved)
            .unwrap();
        for (end, customer_id) in [(moved - 1, 7), (moved, 7), (moved + 1, 8)] {
            store
                .metrics_map()
                .store_polled_minutes(&[review_database::PolledMinute::Host {
                    host: MARKED.into(),
                    end,
                    values: review_database::HostMinute {
                        customer_id: Some(customer_id),
                        ..Default::default()
                    },
                }])
                .unwrap();
        }
    }
    assert_eq!(delete_customer_data(&test, 7).await, "ACCEPTED");
    assert_eq!(
        review_of(&job(&test.store, 7)).host_fqdns,
        Vec::<String>::new()
    );
    let store = read_store(&test.store).unwrap();
    let rows = store
        .metrics_map()
        .minutes(
            &review_database::MetricSource {
                host: MARKED.into(),
                kind: review_database::MetricSourceKind::Host,
            },
            moved - 2,
            moved + 1,
            Direction::Forward,
            None,
        )
        .unwrap();
    assert_eq!(
        rows.iter().map(|row| row.end).collect::<Vec<_>>(),
        [moved + 1]
    );
    assert!(!store.metrics_map().holds_customer(7).unwrap());
    assert!(store.metrics_map().holds_customer(8).unwrap());
    assert_eq!(
        store
            .monitored_hosts_map()
            .components(Some(MARKED))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(nodes_of(&test, 7), 1);
    assert_eq!(store.marked_sensors().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_deletion_created_before_the_mark_keeps_the_node_and_unbounded_sensor_and_collector() {
    let mut test = TestStore::new();
    let _clock = ClockGuard::install(&test);
    put_customer_data_store(
        &test,
        7,
        MARKED,
        1,
        vec![
            sensor_agent(),
            numbered_agent(AgentKind::SemiSupervised, 1),
            numbered_agent(AgentKind::LogCollector, 1),
        ],
    );
    let id = read_store(&test.store)
        .unwrap()
        .node_map()
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == MARKED)
        .unwrap()
        .id;
    let mut plan = collect_initial_plan(&test.store, 7).unwrap().unwrap();
    persist_request(
        &test.store,
        &PacketHoldOperations::default(),
        &mut plan,
        timestamp_nanos().unwrap(),
    )
    .unwrap();
    let moved = mark(&test);
    {
        let store = read_store(&test.store).unwrap();
        for end in [moved - 1, moved, moved + 1] {
            let mut minute = crate::graphql::health_api_tests::sensor_minute("Collector", false);
            minute.metrics.end = end;
            minute.received = end;
            store
                .metrics_map()
                .store_sensor_minute(MARKED, "sensor", end, &minute)
                .unwrap();
        }
    }
    // Recreate a stopped request as a retry after restart would find it.
    {
        let store = read_store(&test.store).unwrap();
        let mut job = store.customer_data_deletion_map().get(7).unwrap().unwrap();
        for result in &mut job.service_results {
            result.status = CustomerDataDeletionStatus::Failed;
        }
        store.customer_data_deletion_map().put(&job).unwrap();
    }
    test = reopen(test);
    let saved = job(&test.store, 7);
    assert_eq!(saved.sensor_periods[0].periods[0].end, None);
    let targets = restore_review_targets(&test.store, 7, &review_of(&saved).host_fqdns).unwrap();
    assert_eq!(targets.node_ids, [id]);
    let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
    let deployer = Arc::new(RecordingDeployer::new(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    request_with(&test, 7, &agent, &deployer, &manager).await;
    finish_supervisor(&manager).await;
    assert!(all_succeeded(&job(&test.store, 7)));
    assert_eq!(nodes_of(&test, 7), 0);
    assert!(!agent.sent.lock().unwrap().is_empty());
    assert!(
        agent
            .sent
            .lock()
            .unwrap()
            .iter()
            .all(
                |(target, _)| target.sensor_periods() == saved.sensor_periods
                    && target.reproduce_fqdns() == ["reproduce.marked.example"]
            )
    );
    let source = review_database::MetricSource {
        host: MARKED.into(),
        kind: review_database::MetricSourceKind::Sensor("sensor".into()),
    };
    assert_eq!(
        read_store(&test.store)
            .unwrap()
            .metrics_map()
            .minutes(&source, moved - 2, moved + 1, Direction::Forward, None)
            .unwrap(),
        []
    );
    assert!(
        !read_store(&test.store)
            .unwrap()
            .marked_sensors()
            .unwrap()
            .iter()
            .any(|mark| mark.sensor == SENSOR)
    );
}

#[test]
fn unreadable_marks_fail_current_sensor_reads_and_deletion_plans() {
    let test = TestStore::new();
    put_customer_node(&test, 7, MARKED, vec![sensor_agent()]);
    mark(&test);
    let test = super::customer_numbers::edited(test, |db| {
        let meta = db.cf_handle("meta").unwrap();
        db.put_cf(meta, b"sensor ownership marks", [0xff]).unwrap();
    });
    let store = read_store(&test.store).unwrap();
    assert!(crate::graphql::customer_access::customer_sensor_names(&store, 7).is_err());
    assert!(crate::graphql::customer_access::customer_source_names(&store, 7).is_err());
    assert!(data_stores_in_use(&store, 7).is_err());
    drop(store);
    assert!(collect_initial_plan(&test.store, 7).is_err());
    assert!(numbered_rows(&test.store, 7).is_err());
    assert!(super::super::customer_numbers::CustomerNumbers::read(&test.store).is_err());
    assert!(job_of(&test, 7).is_none());
}

#[tokio::test]
async fn the_data_store_request_comes_from_the_job_even_when_marks_are_unreadable() {
    let test = TestStore::new();
    put_customer_node(&test, 7, MARKED, vec![sensor_agent()]);
    put_data_store(&test, "store.example", 1);
    mark(&test);
    let mut plan = collect_initial_plan(&test.store, 7).unwrap().unwrap();
    persist_request(
        &test.store,
        &PacketHoldOperations::default(),
        &mut plan,
        timestamp_nanos().unwrap(),
    )
    .unwrap();
    let saved = job(&test.store, 7);
    let test = super::customer_numbers::edited(test, |db| {
        let meta = db.cf_handle("meta").unwrap();
        db.put_cf(meta, b"sensor ownership marks", [0xff]).unwrap();
    });
    let agent = Arc::new(
        RecordingAgentManager::with_store(&test.store)
            .answers([DataStoreRequestAnswer::AlreadyCompleted]),
    );
    let shared: SharedAgentManager = agent.clone();
    let (_shutdown, mut shutdown) = watch::channel(false);
    let outcome =
        super::super::data_store::data_store_step(&test.store, &shared, &mut shutdown, 7).await;
    assert_eq!(
        outcome,
        super::super::data_store::DataStoreStepOutcome::Completed
    );
    let sent = agent.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let (target, _) = sent.first().unwrap();
    assert_eq!(target.sensor_periods(), saved.sensor_periods);
    assert_eq!(target.reproduce_fqdns(), Vec::<String>::new());
}

#[tokio::test]
async fn a_sensor_marked_after_planning_is_not_saved_as_a_new_deletion_target() {
    let test = TestStore::new();
    put_customer_node_with(
        &test,
        7,
        MARKED,
        vec![sensor_agent(), numbered_agent(AgentKind::SemiSupervised, 1)],
        vec![shared_service(ExternalServiceKind::Siro, Some(1))],
    );
    put_customer_data_store(&test, 7, ORDINARY, 1, vec![sensor_agent()]);
    let hook_store = Arc::clone(&test.store);
    let _hook = HookGuard::install(
        &test.store,
        Arc::new(move |stage, _| {
            if stage == Stage::PersistRequest {
                let store = read_store(&hook_store)?;
                mark_restored_sensor(&store, SENSOR, None);
            }
            Ok(())
        }),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
    let deployer = Arc::new(RecordingDeployer::new(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(
        request_with(&test, 7, &agent, &deployer, &manager).await,
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;
    let saved = job(&test.store, 7);
    assert!(all_succeeded(&saved));
    assert_eq!(review_of(&saved).host_fqdns, [ORDINARY]);
    assert!(
        agent
            .targets
            .lock()
            .unwrap()
            .iter()
            .all(|target| target.host_fqdn() == ORDINARY)
    );
    assert!(
        agent
            .sent
            .lock()
            .unwrap()
            .iter()
            .all(|(target, _)| target.hostname() == ORDINARY)
    );
    assert_eq!(removes_on(&deployer, MARKED), 0);
    assert_eq!(nodes_of(&test, 7), 1);
    assert_eq!(
        read_store(&test.store)
            .unwrap()
            .marked_sensors()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn a_new_mark_makes_its_data_store_use_foreign_before_the_job_is_saved() {
    let test = TestStore::new();
    put_customer_node(
        &test,
        7,
        MARKED,
        vec![
            sensor_agent(),
            agent_naming(
                "001.hog",
                AgentKind::SemiSupervised,
                Some(giganto_name("001.giganto.ordinary.example")),
                None,
            ),
        ],
    );
    put_customer_data_store(&test, 7, ORDINARY, 1, vec![sensor_agent()]);
    let hook_store = Arc::clone(&test.store);
    let _hook = HookGuard::install(
        &test.store,
        Arc::new(move |stage, _| {
            if stage == Stage::PersistRequest {
                let store = read_store(&hook_store)?;
                mark_restored_sensor(&store, SENSOR, None);
            }
            Ok(())
        }),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let response =
        request_through_graphql(&test, &manager, agent.clone(), endpoints(), 7, &[]).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, format!("\"{DATA_STORE_IN_USE}\""));
    assert!(message.contains(MARKED));
    assert!(job_of(&test, 7).is_none());
    assert!(agent.targets.lock().unwrap().is_empty());
    assert!(agent.sent.lock().unwrap().is_empty());
    assert_eq!(nodes_of(&test, 7), 2);
}

#[tokio::test]
async fn a_marked_node_workload_added_after_planning_refuses_before_the_job_is_saved() {
    let test = TestStore::new();
    let engine = numbered_agent(AgentKind::Unsupervised, 1);
    let engine_key = engine.key.clone();
    let id = put_customer_node(&test, 7, MARKED, vec![sensor_agent(), engine]);
    put_customer_node(&test, 7, ORDINARY, vec![sensor_agent()]);
    mark(&test);
    let instance = review_database::ModelInstance {
        node_id: id,
        agent_key: engine_key.clone(),
    };
    TestModel {
        instance,
        ..TestModel::new("own", 7)
    }
    .replace(&read_store(&test.store).unwrap());
    let hook_store = Arc::clone(&test.store);
    let _hook = HookGuard::install(
        &test.store,
        Arc::new(move |stage, _| {
            if stage == Stage::PersistRequest {
                let store = read_store(&hook_store)?;
                let (node, _, _) = store.node_map().get_by_id(id)?.unwrap();
                let update = NodeUpdate::from(node);
                store.node_map().update_with_engine_documents(
                    id,
                    &update,
                    &update,
                    &[review_database::EngineDocumentWrite {
                        agent_key: engine_key.clone(),
                        applied: None,
                        pending: Some(review_database::EngineDocumentRefs {
                            detectors: vec![review_database::EngineDetectorRef {
                                id: 1,
                                model: "own".into(),
                                sources: vec!["piglet.ordinary.example".into()],
                                endpoint_scope: None,
                                indicator: None,
                            }],
                        }),
                    }],
                )?;
            }
            Ok(())
        }),
    );
    let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let response =
        request_through_graphql(&test, &manager, agent.clone(), endpoints(), 7, &[]).await;
    let (code, message) = refusal(&response);
    assert_eq!(code, format!("\"{MARKED_NODE_IN_USE}\""));
    assert!(message.contains(MARKED));
    assert!(job_of(&test, 7).is_none());
    assert!(agent.targets.lock().unwrap().is_empty());
    assert!(agent.sent.lock().unwrap().is_empty());
    assert_eq!(nodes_of(&test, 7), 2);
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)] // Keep the complete ownership regression together.
async fn every_marked_node_workload_refuses_a_new_deletion_without_writing() {
    for reason in [
        "applied-model",
        "draft-model",
        "indicator",
        "draft-indicator",
        "training",
        "policy",
    ] {
        let test = TestStore::new();
        let _clock = ClockGuard::install(&test);
        let engine = numbered_agent(AgentKind::Unsupervised, 1);
        let generator = numbered_agent(AgentKind::TimeSeriesGenerator, 1);
        let engine_key = engine.key.clone();
        let generator_key = generator.key.clone();
        let id = put_customer_node(&test, 7, MARKED, vec![sensor_agent(), engine, generator]);
        put_customer_node(&test, 7, ORDINARY, vec![sensor_agent()]);
        mark(&test);
        let instance = review_database::ModelInstance {
            node_id: id,
            agent_key: engine_key.clone(),
        };
        let mut run_id = None;
        let mut policy_id = None;
        {
            let store = read_store(&test.store).unwrap();
            let model_id = TestModel {
                instance: instance.clone(),
                ..TestModel::new("own", 7)
            }
            .replace(&store);
            insert_indicator(&store, "own-indicator", model_id);
            if reason.ends_with("indicator") {
                // Imported models may share an instance across customers;
                // only the indicator here belongs to the deleted customer.
                TestModel {
                    instance: instance.clone(),
                    ..TestModel::new("unrelated", 8)
                }
                .replace(&store);
            }
            match reason {
                "applied-model" | "draft-model" | "indicator" | "draft-indicator" => {
                    let draft = reason.starts_with("draft-");
                    let refs = review_database::EngineDocumentRefs {
                        detectors: vec![review_database::EngineDetectorRef {
                            id: 1,
                            model: if reason.ends_with("indicator") {
                                "unrelated"
                            } else {
                                "own"
                            }
                            .into(),
                            sources: vec!["piglet.ordinary.example".into()],
                            endpoint_scope: None,
                            indicator: reason
                                .ends_with("indicator")
                                .then(|| "own-indicator".into()),
                        }],
                    };
                    let write = review_database::EngineDocumentWrite {
                        agent_key: engine_key.clone(),
                        applied: (!draft).then(|| refs.clone()),
                        pending: draft.then_some(refs),
                    };
                    let (node, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
                    let update = NodeUpdate::from(node);
                    store
                        .node_map()
                        .update_with_engine_documents(id, &update, &update, &[write])
                        .unwrap();
                }
                "training" => {
                    insert_definition(&store, "training", 7, &instance, "own-indicator");
                    run_id = Some(store.start_training_run("training").unwrap().run.id);
                }
                "policy" => {
                    let policy = put_policy(&store, "assigned", 7, "piglet.ordinary.example");
                    store
                        .time_series_generation_policy_map()
                        .assign(
                            policy,
                            Some(&review_database::ModelInstance {
                                node_id: id,
                                agent_key: generator_key,
                            }),
                            true,
                        )
                        .unwrap();
                    policy_id = Some(policy);
                }
                _ => unreachable!(),
            }
        }
        let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        let before = read_store(&test.store)
            .unwrap()
            .engine_instance_states()
            .unwrap();
        let response =
            request_through_graphql(&test, &manager, agent.clone(), endpoints(), 7, &[]).await;
        let (code, message) = refusal(&response);
        assert_eq!(
            code,
            format!("\"{MARKED_NODE_IN_USE}\""),
            "{reason}: {response:?}"
        );
        assert!(message.contains(MARKED));
        assert!(job_of(&test, 7).is_none());
        assert!(agent.targets.lock().unwrap().is_empty());
        assert!(agent.sent.lock().unwrap().is_empty());
        assert_eq!(
            read_store(&test.store)
                .unwrap()
                .engine_instance_states()
                .unwrap(),
            before
        );
        {
            let store = read_store(&test.store).unwrap();
            if let Some(run) = run_id {
                store.fail_run(run, "finished for test").unwrap();
            }
            if let Some(policy) = policy_id {
                store
                    .time_series_generation_policy_map()
                    .assign(policy, None, false)
                    .unwrap();
            }
            let (node, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
            let update = NodeUpdate::from(node);
            store
                .node_map()
                .update_with_engine_documents(
                    id,
                    &update,
                    &update,
                    &[review_database::EngineDocumentWrite {
                        agent_key: engine_key,
                        applied: Some(review_database::EngineDocumentRefs::default()),
                        pending: Some(review_database::EngineDocumentRefs::default()),
                    }],
                )
                .unwrap();
        }
        assert_eq!(delete_customer_data(&test, 7).await, "ACCEPTED", "{reason}");
        assert_eq!(nodes_of(&test, 7), 1);
    }
}

#[test]
fn a_marked_nodes_data_store_is_retained_but_its_agents_still_count_as_other_users() {
    let test = TestStore::new();
    put_customer_data_store(&test, 7, MARKED, 1, vec![sensor_agent()]);
    let boundary = mark(&test);
    assert!(boundary > 0);
    // Another customer's use of the retained Data Store cannot block this deletion.
    put_customer_node(
        &test,
        8,
        "other.example",
        vec![agent_naming(
            "001.hog",
            AgentKind::SemiSupervised,
            Some(giganto_name("001.giganto.marked.example")),
            None,
        )],
    );
    assert!(
        data_stores_in_use(&read_store(&test.store).unwrap(), 7)
            .unwrap()
            .is_empty()
    );
    put_customer_data_store(&test, 7, ORDINARY, 1, vec![]);
    push_agent(
        &test.store,
        MARKED,
        agent_naming(
            "001.hog",
            AgentKind::SemiSupervised,
            Some(giganto_name("001.giganto.ordinary.example")),
            None,
        ),
    );
    let in_use = data_stores_in_use(&read_store(&test.store).unwrap(), 7).unwrap();
    assert_eq!(in_use.data_stores.len(), 1);
    assert!(in_use.data_stores[0].users[0].contains(MARKED));
}

#[tokio::test(start_paused = true)]
async fn startup_recovery_uses_the_node_boundary_saved_before_or_after_the_mark() {
    for created_before_mark in [false, true] {
        let test = TestStore::new();
        let _clock = ClockGuard::install(&test);
        put_customer_node(&test, 7, MARKED, vec![sensor_agent()]);
        put_customer_node(&test, 7, ORDINARY, vec![sensor_agent()]);
        if !created_before_mark {
            mark(&test);
        }
        let mut plan = collect_initial_plan(&test.store, 7).unwrap().unwrap();
        persist_request(
            &test.store,
            &PacketHoldOperations::default(),
            &mut plan,
            timestamp_nanos().unwrap(),
        )
        .unwrap();
        if created_before_mark {
            mark(&test);
        }
        let test = reopen(test);
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        let targets = recover_and_start(&test.store, &manager).await;
        assert_eq!(
            targets.iter().any(|target| target.host_fqdn() == MARKED),
            created_before_mark
        );
        finish_supervisor(&manager).await;
        assert!(all_succeeded(&job(&test.store, 7)));
        assert_eq!(nodes_of(&test, 7), usize::from(!created_before_mark));
    }
}
