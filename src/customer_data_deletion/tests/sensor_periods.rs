use review_database::{CustomerDeletionInProgress, CustomerSensorPart, NodeUpdate};

use super::*;

/// Moves an applied sensor node and returns the exact ownership boundary.
fn move_sensor(test_store: &TestStore, node_id: u32, customer_id: u32) -> i64 {
    let store = read_store(&test_store.store).unwrap();
    let mut nodes = store.node_map();
    let (old, _, _) = nodes.get_by_id(node_id).unwrap().unwrap();
    let sensor = review_database::sensor_name(&old).unwrap();
    let mut new = old.clone();
    new.profile.as_mut().unwrap().customer_id = customer_id;
    nodes
        .update(node_id, &NodeUpdate::from(old), &NodeUpdate::from(new))
        .unwrap();
    store
        .sensors_of_customer(customer_id)
        .unwrap()
        .into_iter()
        .find(|of| of.sensor == sensor)
        .unwrap()
        .parts
        .last()
        .unwrap()
        .start
        .unwrap()
}

fn sensor_periods(sensor: &str, periods: &[(Option<i64>, Option<i64>)]) -> CustomerSensorPeriods {
    CustomerSensorPeriods {
        sensor: sensor.to_string(),
        periods: periods
            .iter()
            .map(|&(start, end)| CustomerSensorPart { start, end })
            .collect(),
    }
}

async fn delete_sensor_customer(
    test_store: &TestStore,
    customer_id: u32,
    agent: &Arc<RecordingAgentManager>,
    manager: &Arc<CustomerDataDeletionTaskManager>,
) {
    let shared: SharedAgentManager = agent.clone();
    assert_eq!(
        request_deletion(
            customer_id,
            &test_store.store,
            &shared,
            &endpoints(),
            &deployer(test_store),
            manager,
            GiveUp::default(),
            None,
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(manager).await;
}

#[tokio::test(start_paused = true)]
async fn each_customer_deletes_only_its_periods_including_a_return_and_the_first_customers_past() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let moved = put_customer_node(&test_store, 7, "moved.example", vec![sensor_agent()]);
    let twice = put_customer_node(&test_store, 7, "twice.example", vec![sensor_agent()]);
    put_customer_node(&test_store, 7, "never.example", vec![sensor_agent()]);
    let boundary = move_sensor(&test_store, moved, 8);
    let left = move_sensor(&test_store, twice, 8);
    let returned = move_sensor(&test_store, twice, 7);
    put_data_store(&test_store, "ds.example", 1);
    put_data_store(&test_store, "other.example", 2);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    for (customer_id, expected) in [
        (
            7,
            vec![
                sensor_periods("piglet.moved.example", &[(None, Some(boundary))]),
                sensor_periods("piglet.never.example", &[(None, None)]),
                sensor_periods(
                    "piglet.twice.example",
                    &[(None, Some(left)), (Some(returned), None)],
                ),
            ],
        ),
        (
            8,
            vec![
                sensor_periods("piglet.moved.example", &[(Some(boundary), None)]),
                sensor_periods("piglet.twice.example", &[(Some(left), Some(returned))]),
            ],
        ),
    ] {
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        delete_sensor_customer(&test_store, customer_id, &agent, &manager).await;
        let saved = job(&test_store.store, customer_id);
        assert_eq!(saved.sensor_periods, expected);
        assert!(
            saved
                .service_results
                .iter()
                .all(|r| r.status == CustomerDataDeletionStatus::Succeeded)
        );
        let sent = agent.sent.lock().unwrap();
        let targets: Vec<_> = sent
            .iter()
            .filter(|(t, _)| t.customer_id() == customer_id)
            .collect();
        assert_eq!(targets.len(), 2);
        for (target, _) in targets {
            assert_eq!(target.sensor_periods(), expected);
        }
        assert_eq!(
            read_store(&test_store.store)
                .unwrap()
                .sensors_of_customer(customer_id)
                .unwrap(),
            Vec::<review_database::CustomerSensor>::new()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_customer_with_only_sensor_history_has_a_target_without_a_node() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let gone = put_customer_node(&test_store, 7, "gone.example", vec![sensor_agent()]);
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .remove(gone)
        .unwrap();
    put_data_store(&test_store, "ds.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    delete_sensor_customer(&test_store, 7, &agent, &manager).await;
    let sent = agent.sent.lock().unwrap();
    let target = &sent.first().unwrap().0;
    assert_eq!(
        target.sensor_periods(),
        [sensor_periods("piglet.gone.example", &[(None, None)])]
    );
    assert_eq!(target.reproduce_fqdns(), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn an_offline_data_store_retry_keeps_periods_while_the_sensor_moves_on() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let node = put_customer_node(&test_store, 7, "moved.example", vec![sensor_agent()]);
    let boundary = move_sensor(&test_store, node, 8);
    put_data_store(&test_store, "ds.example", 1);
    let offline = Arc::new(RecordingAgentManager {
        default_read: Some(Err("offline".to_string())),
        ..RecordingAgentManager::with_store(&test_store.store)
    });
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let shared: SharedAgentManager = offline.clone();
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
    // The job already exists, but sensor 8 is free to move on to customer 9.
    move_sensor(&test_store, node, 9);
    let refused = {
        let store = read_store(&test_store.store).unwrap();
        let mut nodes = store.node_map();
        let (old, _, _) = nodes.get_by_id(node).unwrap().unwrap();
        let mut new = old.clone();
        new.profile.as_mut().unwrap().customer_id = 7;
        nodes.update(node, &old.into(), &new.into()).unwrap_err()
    };
    assert!(refused.is::<CustomerDeletionInProgress>());
    finish_supervisor(&manager).await;
    let failed = job(&test_store.store, 7);
    assert_eq!(
        data_store_result(&failed, DATA_STORE).status,
        CustomerDataDeletionStatus::Failed
    );
    assert_eq!(
        failed.service_results.first().unwrap().status,
        CustomerDataDeletionStatus::Failed
    );
    assert_ne!(
        read_store(&test_store.store)
            .unwrap()
            .sensors_of_customer(7)
            .unwrap(),
        Vec::<review_database::CustomerSensor>::new()
    );
    move_sensor(&test_store, node, 10);
    tokio::time::advance(Duration::from_hours(8760)).await;
    put_data_store(&test_store, "new.example", 2);
    let online = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    delete_sensor_customer(&test_store, 7, &online, &manager).await;
    let expected = vec![sensor_periods(
        "piglet.moved.example",
        &[(None, Some(boundary))],
    )];
    assert_eq!(failed.sensor_periods, expected);
    assert_eq!(job(&test_store.store, 7).sensor_periods, expected);
    assert_eq!(online.sent.lock().unwrap().len(), 2);
    for (target, _) in online.sent.lock().unwrap().iter() {
        assert_eq!(
            target.sensor_periods(),
            offline
                .sent
                .lock()
                .unwrap()
                .first()
                .unwrap()
                .0
                .sensor_periods()
        );
        assert_eq!(target.sensor_periods(), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_a_data_store_call_resends_saved_periods_after_another_customer_moves() {
    for hang in [DataStoreCall::Send, DataStoreCall::Read] {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        let node = put_customer_node(&test_store, 7, "moved.example", vec![sensor_agent()]);
        let boundary = move_sensor(&test_store, node, 8);
        put_data_store(&test_store, "ds.example", 1);
        let first = Arc::new(RecordingAgentManager {
            hang: Some(hang),
            ..RecordingAgentManager::with_store(&test_store.store)
        });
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
        tokio::time::timeout(DATA_STORE_TRANSPORT_ERROR_LIMIT, async {
            loop {
                let waiting = match hang {
                    DataStoreCall::Send => !first.sent.lock().unwrap().is_empty(),
                    DataStoreCall::Read => !first.read_at.lock().unwrap().is_empty(),
                };
                if waiting {
                    break;
                }
                tokio::time::advance(DATA_STORE_POLL_INTERVAL).await;
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        manager.shutdown_and_wait().await;
        let stopped = job(&test_store.store, 7);
        let expected = vec![sensor_periods(
            "piglet.moved.example",
            &[(None, Some(boundary))],
        )];
        assert_eq!(stopped.sensor_periods, expected);
        assert_eq!(
            data_store_result(&stopped, DATA_STORE).status,
            CustomerDataDeletionStatus::InProgress
        );
        assert_ne!(
            read_store(&test_store.store)
                .unwrap()
                .sensors_of_customer(7)
                .unwrap(),
            Vec::<review_database::CustomerSensor>::new()
        );

        move_sensor(&test_store, node, 9);
        put_data_store(&test_store, "new.example", 2);
        // A missing result on the original Data Store must cause the saved
        // request to be sent again.
        let second =
            Arc::new(RecordingAgentManager::with_store(&test_store.store).reads([Ok(None)]));
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store))
            .unwrap()
            .start(
                deployer(&test_store),
                second.clone(),
                endpoints(),
                manager.clone(),
            )
            .await
            .unwrap();
        finish_supervisor(&manager).await;
        assert_eq!(second.sent.lock().unwrap().len(), 2);
        for agent in [&first, &second] {
            for (target, _) in agent.sent.lock().unwrap().iter() {
                assert_eq!(target.sensor_periods(), expected);
            }
        }
        let done = job(&test_store.store, 7);
        assert_eq!(done.sensor_periods, expected);
        assert!(all_succeeded(&done));
    }
}

#[tokio::test(start_paused = true)]
async fn every_review_failure_retries_saved_periods_even_after_history_is_forgotten() {
    for fail_stage in [
        Stage::Worker,
        Stage::Dai,
        Stage::SensorCustomers,
        Stage::ConfigHistory,
        Stage::Unsupervised,
        Stage::Endpoints,
        Stage::PacketHolds,
    ] {
        let test_store = TestStore::new();
        let _clock = ClockGuard::install(&test_store);
        let node = put_customer_node(&test_store, 7, "gone.example", vec![sensor_agent()]);
        read_store(&test_store.store)
            .unwrap()
            .node_map()
            .remove(node)
            .unwrap();
        put_data_store(&test_store, "ds.example", 1);
        let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
        let hook = HookGuard::install(
            &test_store.store,
            Arc::new(move |stage, _| {
                if stage == fail_stage {
                    bail!("injected stage failure");
                }
                Ok(())
            }),
        );
        let manager = Arc::new(CustomerDataDeletionTaskManager::default());
        delete_sensor_customer(&test_store, 7, &agent, &manager).await;
        let failed = job(&test_store.store, 7);
        assert_eq!(
            failed.service_results.first().unwrap().status,
            CustomerDataDeletionStatus::Failed,
            "{fail_stage:?}"
        );
        assert_eq!(
            data_store_result(&failed, DATA_STORE).status,
            CustomerDataDeletionStatus::Succeeded
        );
        drop(hook);
        if matches!(
            fail_stage,
            Stage::ConfigHistory | Stage::Unsupervised | Stage::Endpoints | Stage::PacketHolds
        ) {
            assert_eq!(
                read_store(&test_store.store)
                    .unwrap()
                    .sensors_of_customer(7)
                    .unwrap(),
                Vec::<review_database::CustomerSensor>::new()
            );
        }
        // Also cover a stored failed Data Store in a job that reached Review.
        if fail_stage == Stage::ConfigHistory {
            let mut result = data_store_result(&failed, DATA_STORE);
            result.status = CustomerDataDeletionStatus::Failed;
            result.error = Some("offline again".to_string());
            read_store(&test_store.store)
                .unwrap()
                .customer_data_deletion_map()
                .update_service(7, &result)
                .unwrap();
        }
        put_data_store(&test_store, "new.example", 2);
        delete_sensor_customer(&test_store, 7, &agent, &manager).await;
        let sent = agent.sent.lock().unwrap();
        assert_eq!(
            sent.len(),
            if fail_stage == Stage::ConfigHistory {
                3
            } else {
                2
            },
            "{fail_stage:?}"
        );
        for (target, _) in sent.iter() {
            assert_eq!(target.sensor_periods(), failed.sensor_periods);
        }
        assert_eq!(
            job(&test_store.store, 7).sensor_periods,
            failed.sensor_periods
        );
    }
}

#[tokio::test(start_paused = true)]
async fn giving_up_a_failed_data_store_keeps_the_periods_and_reports_its_records_left_behind() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let node = put_customer_node(&test_store, 7, "moved.example", vec![sensor_agent()]);
    move_sensor(&test_store, node, 8);
    put_data_store(&test_store, "ds.example", 1);
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    *agent.answers.lock().unwrap() = VecDeque::from([Err("offline".to_string())]);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    delete_sensor_customer(&test_store, 7, &agent, &manager).await;
    let failed = job(&test_store.store, 7);
    let shared: SharedAgentManager = agent.clone();
    assert_eq!(
        request_deletion(
            7,
            &test_store.store,
            &shared,
            &endpoints(),
            &deployer(&test_store),
            &manager,
            GiveUp::new(Vec::new(), vec![DATA_STORE.to_string()]),
            None
        )
        .await
        .unwrap(),
        CustomerDataDeletionRequestStatus::Accepted
    );
    finish_supervisor(&manager).await;
    assert_eq!(agent.sent.lock().unwrap().len(), 1);
    let done = job(&test_store.store, 7);
    assert_eq!(done.sensor_periods, failed.sensor_periods);
    assert!(all_succeeded(&done));
    assert!(
        data_store_result(&done, DATA_STORE)
            .error
            .unwrap()
            .contains("the customer's data in 001.giganto.ds.example")
    );
}

#[tokio::test(start_paused = true)]
async fn startup_after_history_removal_sends_saved_periods_to_a_new_data_store() {
    let test_store = TestStore::new();
    let _clock = ClockGuard::install(&test_store);
    let node = put_customer_node(&test_store, 7, "gone.example", vec![sensor_agent()]);
    read_store(&test_store.store)
        .unwrap()
        .node_map()
        .remove(node)
        .unwrap();
    let saved = {
        let store = read_store(&test_store.store).unwrap();
        let saved = store
            .create_customer_data_deletion_job(&CustomerDataDeletionJob::new(
                7,
                vec![pending_result(CustomerDataDeletionService::Review, &[])],
            ))
            .unwrap();
        // Persisted state at a crash after Review removed the history, before
        // it could record its terminal result.
        store.sensor_customers_map().forget_customer(7).unwrap();
        saved
    };
    put_data_store(&test_store, "new.example", 2);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    recover_customer_data_deletion_on_startup(Arc::clone(&test_store.store))
        .unwrap()
        .start(
            deployer(&test_store),
            agent.clone(),
            endpoints(),
            manager.clone(),
        )
        .await
        .unwrap();
    finish_supervisor(&manager).await;
    assert_eq!(
        agent
            .sent
            .lock()
            .unwrap()
            .first()
            .unwrap()
            .0
            .sensor_periods(),
        saved.sensor_periods
    );
    let done = job(&test_store.store, 7);
    assert_eq!(done.sensor_periods, saved.sensor_periods);
    assert!(all_succeeded(&done));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn health_rows_follow_saved_customer_periods_even_after_node_removal() {
    const HOUR: i64 = 3_600_000_000_000;
    for customer in [7, 8] {
        for removed in [false, true] {
            let test = TestStore::new();
            let node = put_customer_node(&test, 7, "moved.example", vec![sensor_agent()]);
            let registered = read_store(&test.store)
                .unwrap()
                .sensors_of_customer(7)
                .unwrap()
                .first()
                .unwrap()
                .registered
                .unwrap();
            let moved = move_sensor(&test, node, 8);
            assert!(registered < moved);
            // Registration and move normally share an hour. The fixture does not
            // need a whole hour owned by A, even if the clock crosses an hour.
            let before = registered / HOUR * HOUR;
            let crossing = review_database::metric_hour_end(moved).unwrap();
            assert_ne!(moved, crossing, "fixture requires a move inside the hour");
            let hours = [before - HOUR, before, crossing, crossing + HOUR];
            let mut ends = vec![
                registered - 1,
                registered,
                registered + 1,
                moved - 1,
                moved,
                moved + 1,
            ];
            ends.extend(hours);
            ends.sort_unstable();
            ends.dedup();
            let source = review_database::MetricSource {
                host: "moved.example".to_owned(),
                kind: review_database::MetricSourceKind::Sensor("001.piglet".to_owned()),
            };
            {
                let store = read_store(&test.store).unwrap();
                let table = store.metrics_map();
                let mut minute: review_database::SensorMinute = serde_json::from_value(serde_json::json!({
                    "received":0,"metrics":{"process_start":0,"start":0,"end":1,"length":{"secs":60,"nanos":0},"age":{"secs":0,"nanos":0},"role":"Collector","ports":[],"channels":[],"records":{"created":0,"unsent":0,"not_created":0,"pending_memory_percent":null,"giganto_name":null,"disconnected":false},"storage":null}
                })).unwrap();
                for &end in &ends {
                    minute.metrics.end = end;
                    table
                        .store_sensor_minute(&source.host, "001.piglet", end, &minute)
                        .unwrap();
                }
                let mut hour = serde_json::to_value(&minute.metrics).unwrap();
                hour["minutes"] = serde_json::json!(1);
                hour["records"]["disconnected_minutes"] = serde_json::json!(0);
                let hour: review_database::SensorHour = serde_json::from_value(hour).unwrap();
                for end in hours {
                    let marked = review_database::MarkedMetricHour {
                        source: source.clone(),
                        end,
                    };
                    let reading = table.read_marked_hour(&marked).unwrap().unwrap();
                    table
                        .settle_hour(
                            &reading,
                            Some(&review_database::MetricHourValues::Sensor(Box::new(
                                hour.clone(),
                            ))),
                        )
                        .unwrap();
                }
                if removed {
                    store.node_map().remove(node).unwrap();
                }
            }
            assert_eq!(delete_customer_data(&test, customer).await, "ACCEPTED");
            let saved = job(&test.store, customer);
            assert_eq!(
                saved.sensor_periods,
                vec![sensor_periods(
                    "piglet.moved.example",
                    &[if customer == 7 {
                        (None, Some(moved))
                    } else {
                        (Some(moved), None)
                    }],
                )]
            );
            assert!(all_succeeded(&saved), "{saved:?}");
            let store = read_store(&test.store).unwrap();
            let table = store.metrics_map();
            let minutes = table
                .minutes(&source, 0, i64::MAX, Direction::Forward, None)
                .unwrap();
            let expected: Vec<_> = ends
                .into_iter()
                .filter(|&end| {
                    if customer == 7 {
                        end >= moved
                    } else {
                        end < moved
                    }
                })
                .collect();
            assert_eq!(
                minutes.iter().map(|row| row.end).collect::<Vec<_>>(),
                expected,
                "customer {customer}, removed {removed}"
            );
            let remaining = table
                .hours(&source, 0, i64::MAX, Direction::Forward, None)
                .unwrap();
            let expected = if customer == 7 {
                vec![crossing + HOUR]
            } else {
                vec![before - HOUR, before]
            };
            assert_eq!(
                remaining.iter().map(|row| row.end).collect::<Vec<_>>(),
                expected,
                "customer {customer}, removed {removed}"
            );
        }
    }
}
