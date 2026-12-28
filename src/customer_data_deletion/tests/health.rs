use super::*;

fn put_health_alert(store: &Store, customer: u32, host: &str) -> u64 {
    store
        .alerts_map()
        .open_alert(&review_database::NewAlert {
            customer_id: Some(customer),
            level: review_database::AlertLevel::Warning,
            condition: review_database::AlertCondition::CpuUsage {
                host: host.to_owned(),
                percent: review_database::AlertValue::new(90.0),
            },
            thresholds: review_database::AlertThresholds {
                warning: Some(review_database::AlertThreshold::at(80.0)),
                critical: Some(review_database::AlertThreshold::at(95.0)),
            },
            last_value: 1,
            opened: 1,
        })
        .unwrap()
}

#[tokio::test]
async fn alert_only_customer_is_accepted_and_host_metadata_is_removed() {
    let test = TestStore::new();
    put_data_store(&test, "unrelated-store.example", 1);
    let (target, other) = {
        let store = read_store(&test.store).unwrap();
        store
            .monitored_hosts_map()
            .record_unregistered("old-host.example.com", 1)
            .unwrap();
        store
            .monitored_hosts_map()
            .record_component("old-host.example.com", "sensor", 1)
            .unwrap();
        (
            put_health_alert(&store, 1, "old-host.example.com"),
            put_health_alert(&store, 2, "other-host"),
        )
    };
    assert_eq!(delete_customer_data(&test, 1).await, "ACCEPTED");
    assert_eq!(
        services(&job(&test.store, 1)),
        [CustomerDataDeletionService::Review]
    );
    let store = read_store(&test.store).unwrap();
    assert!(store.alerts_map().get(target).unwrap().is_none());
    assert!(store.alerts_map().get(other).unwrap().is_some());
    assert_eq!(store.monitored_hosts_map().unregistered().unwrap(), []);
    assert_eq!(
        store
            .monitored_hosts_map()
            .components(Some("old-host.example.com"))
            .unwrap(),
        []
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Keep setup, failure, reopen and retry assertions together.
fn health_steps_can_stop_after_node_removal_and_resume_the_persisted_plan() {
    for fail_stage in [
        Stage::HealthMetrics,
        Stage::HealthAlerts,
        Stage::HealthHosts,
    ] {
        let mut test = TestStore::new();
        put_active_node(&test, 1, "health-host");
        {
            let store = read_store(&test.store).unwrap();
            store
                .metrics_map()
                .store_polled_minutes(&[review_database::PolledMinute::Host {
                    host: "health-host".to_owned(),
                    end: 1,
                    values: review_database::HostMinute {
                        customer_id: Some(1),
                        ..review_database::HostMinute::default()
                    },
                }])
                .unwrap();
            store
                .monitored_hosts_map()
                .record_unregistered("health-host", 1)
                .unwrap();
            put_health_alert(&store, 1, "health-host");
        }
        let plan = collect_initial_plan(&test.store, 1).unwrap().unwrap();
        let stored = initial_job(&plan, 1);
        read_store(&test.store)
            .unwrap()
            .customer_data_deletion_map()
            .put(&stored)
            .unwrap();
        let targets = plan.review_targets.unwrap();
        let hook = HookGuard::install(
            &test.store,
            Arc::new(move |stage, _| {
                if stage == fail_stage {
                    anyhow::bail!("injected health deletion failure");
                }
                Ok(())
            }),
        );
        assert!(
            delete_review_data(
                &test.store,
                &TimeSeriesGenerationPoliciesLock::default(),
                &PacketHoldOperations::default(),
                1,
                &targets
            )
            .is_err()
        );
        assert!(
            read_store(&test.store)
                .unwrap()
                .node_map()
                .get_by_id(*targets.node_ids.first().unwrap())
                .unwrap()
                .is_none()
        );
        drop(hook);
        // Reopen the database so the resume cannot rely on in-memory targets.
        let TestStore {
            _db_dir: db_dir,
            _backup_dir: backup_dir,
            ..
        } = &test;
        let data_path = db_dir.path().to_path_buf();
        let backup_path = backup_dir.path().to_path_buf();
        drop(test.store);
        test.store = Arc::new(RwLock::new(
            Store::new(&data_path, &backup_path, None).unwrap(),
        ));
        let job = read_store(&test.store)
            .unwrap()
            .customer_data_deletion_map()
            .get(1)
            .unwrap()
            .unwrap();
        let result = job
            .service_results
            .iter()
            .find(|result| result.service == CustomerDataDeletionService::Review)
            .unwrap();
        let targets = restore_review_targets(&test.store, 1, &result.host_fqdns).unwrap();
        assert_eq!(targets.node_ids, Vec::<u32>::new());
        for _ in 0..2 {
            delete_review_data(
                &test.store,
                &TimeSeriesGenerationPoliciesLock::default(),
                &PacketHoldOperations::default(),
                1,
                &targets,
            )
            .unwrap();
        }
        let store = read_store(&test.store).unwrap();
        assert!(!store.metrics_map().holds_customer(1).unwrap());
        assert_eq!(
            store
                .alerts_map()
                .open_alerts(&review_database::AlertScope::of([1]))
                .unwrap(),
            []
        );
        assert_eq!(store.monitored_hosts_map().unregistered().unwrap(), []);
    }
}

#[tokio::test]
async fn hourly_host_only_customer_is_accepted_after_minute_retention() {
    const HOUR: i64 = 3_600_000_000_000;
    let test = TestStore::new();
    {
        let store = read_store(&test.store).unwrap();
        let table = store.metrics_map();
        for customer_id in [1, 2] {
            let host = format!("hour-only-{customer_id}");
            table
                .store_polled_minutes(&[review_database::PolledMinute::Host {
                    host: host.clone(),
                    end: HOUR,
                    values: review_database::HostMinute {
                        customer_id: Some(customer_id),
                        ..Default::default()
                    },
                }])
                .unwrap();
            let marked = review_database::MarkedMetricHour {
                source: review_database::MetricSource {
                    host: host.clone(),
                    kind: review_database::MetricSourceKind::Host,
                },
                end: HOUR,
            };
            let reading = table.read_marked_hour(&marked).unwrap().unwrap();
            table
                .settle_hour(
                    &reading,
                    Some(&review_database::MetricHourValues::Host(
                        review_database::HostHour {
                            customer_id: Some(customer_id),
                            minutes: 1,
                            ..Default::default()
                        },
                    )),
                )
                .unwrap();
            store
                .monitored_hosts_map()
                .record_unregistered(&host, HOUR)
                .unwrap();
        }
        let mut retention = review_database::MetricRetentionRun::new(HOUR + 1, 0);
        while !table.retention_step(&mut retention).unwrap() {}
        assert_eq!(table.minute_sources(None).unwrap(), []);
        assert!(table.holds_customer(1).unwrap());
    }
    assert_eq!(delete_customer_data(&test, 1).await, "ACCEPTED");
    let store = read_store(&test.store).unwrap();
    assert!(!store.metrics_map().holds_customer(1).unwrap());
    assert!(store.metrics_map().holds_customer(2).unwrap());
    let hosts = store.monitored_hosts_map().unregistered().unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].host, "hour-only-2");
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Keep moved-host setup and all cross-customer assertions together.
async fn paged_health_cleanup_preserves_a_host_claimed_by_another_customer() {
    const HOUR: i64 = 3_600_000_000_000;
    let test = TestStore::new();
    put_active_node(&test, 1, "own");
    put_active_node(&test, 2, "reclaimed");
    read_store(&test.store)
        .unwrap()
        .traffic_filter_map()
        .add_rules(
            "reclaimed",
            "10.0.0.0/24".parse().unwrap(),
            None,
            None,
            None,
        )
        .unwrap();
    {
        let store = read_store(&test.store).unwrap();
        store
            .monitored_hosts_map()
            .record_component("reclaimed", "sensor", 1)
            .unwrap();
        for index in 0..128 {
            put_health_alert(&store, 1, &format!("old-host-{index}"));
        }
        put_health_alert(&store, 1, "reclaimed");
        let table = store.metrics_map();
        let unowned: review_database::SensorMinute = serde_json::from_value(serde_json::json!({
            "received":0,"metrics":{"process_start":0,"start":0,"end":1,"length":{"secs":60,"nanos":0},"age":{"secs":0,"nanos":0},"role":"Collector","ports":[],"channels":[],"records":{"created":0,"unsent":0,"not_created":0,"pending_memory_percent":null,"giganto_name":null,"disconnected":false},"storage":null}
        })).unwrap();
        table
            .store_sensor_minute("unowned", "sensor", 1, &unowned)
            .unwrap();

        let rows: Vec<_> = (1..=129)
            .map(|end| review_database::PolledMinute::DataStore {
                host: "reclaimed".to_owned(),
                key: "store".to_owned(),
                end,
                values: review_database::DataStoreMinute {
                    customer_id: Some(if end == 129 { 1 } else { 2 }),
                    answered: true,
                },
            })
            .collect();
        table.store_polled_minutes(&rows).unwrap();
        table
            .store_polled_minutes(&[review_database::PolledMinute::DataStore {
                host: "hourly-store".to_owned(),
                key: "store".to_owned(),
                end: HOUR,
                values: review_database::DataStoreMinute {
                    customer_id: Some(1),
                    answered: true,
                },
            }])
            .unwrap();
        let marked = review_database::MarkedMetricHour {
            source: review_database::MetricSource {
                host: "hourly-store".to_owned(),
                kind: review_database::MetricSourceKind::DataStore("store".to_owned()),
            },
            end: HOUR,
        };
        let reading = table.read_marked_hour(&marked).unwrap().unwrap();
        table
            .settle_hour(
                &reading,
                Some(&review_database::MetricHourValues::DataStore(
                    review_database::DataStoreHour {
                        customer_id: Some(1),
                        minutes: 1,
                        unanswered_minutes: 0,
                    },
                )),
            )
            .unwrap();
    }
    let plan = collect_initial_plan(&test.store, 1).unwrap().unwrap();
    let job = initial_job(&plan, 1);
    assert!(!review_hosts(&job).contains(&"reclaimed".to_owned()));
    assert_eq!(
        module_removal_hosts(&job)
            .into_iter()
            .map(|(host, _)| host)
            .collect::<Vec<_>>(),
        vec!["own".to_owned()]
    );
    {
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        store.customer_data_deletion_map().put(&job).unwrap();
        crate::graphql::assert_deletion_hostname_is_available(&store, "reclaimed");
    }
    assert_eq!(delete_customer_data(&test, 1).await, "ACCEPTED");
    assert!(
        read_store(&test.store)
            .unwrap()
            .traffic_filter_map()
            .get("reclaimed")
            .unwrap()
            .is_some()
    );
    let store = read_store(&test.store).unwrap();
    assert!(!store.metrics_map().holds_customer(1).unwrap());
    assert!(store.metrics_map().holds_customer(2).unwrap());
    assert!(
        store
            .metrics_map()
            .last_stored_minute(&review_database::MetricSource {
                host: "unowned".to_owned(),
                kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
            })
            .unwrap()
            .is_some()
    );

    assert_eq!(
        store
            .alerts_map()
            .open_alerts(&review_database::AlertScope::of([1]))
            .unwrap(),
        []
    );
    assert_eq!(
        store
            .monitored_hosts_map()
            .components(Some("reclaimed"))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(store.node_map().iter(Direction::Forward, None).count(), 1);
}

#[test]
fn health_cleanup_rechecks_a_hostname_claimed_after_candidate_selection() {
    let test = TestStore::new();
    let hostname = "claimed-during-cleanup";
    read_store(&test.store)
        .unwrap()
        .monitored_hosts_map()
        .record_component(hostname, "sensor", 1)
        .unwrap();
    let store_lock = Arc::clone(&test.store);
    let hook = HookGuard::install(
        &test.store,
        Arc::new(move |stage, _| {
            if stage == Stage::HealthHosts {
                let node = Node {
                    host_address: None,
                    id: u32::MAX,
                    name: hostname.to_owned(),
                    name_draft: None,
                    profile: Some(NodeProfile {
                        customer_id: 2,
                        description: String::new(),
                        hostname: hostname.to_owned(),
                    }),
                    profile_draft: None,
                    agents: Vec::new(),
                    external_services: Vec::new(),
                    creation_time: jiff::Timestamp::now(),
                };
                read_store(&store_lock)?.node_map().put(&node)?;
            }
            Ok(())
        }),
    );
    delete_review_data(
        &test.store,
        &TimeSeriesGenerationPoliciesLock::default(),
        &PacketHoldOperations::default(),
        1,
        &ReviewDeletionTargets {
            node_hosts: Vec::new(),
            node_ids: Vec::new(),
            host_fqdns: vec![hostname.to_owned()],
        },
    )
    .unwrap();
    drop(hook);
    assert_eq!(
        read_store(&test.store)
            .unwrap()
            .monitored_hosts_map()
            .components(Some(hostname))
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)] // Exercise the same persisted plan before and after reopening.
async fn health_only_hosts_never_authorize_unbounded_deletion_after_a_move() {
    let mut test = TestStore::new();
    put_active_node(&test, 1, "own.example.com");
    put_data_store(&test, "store.example.com", 1);
    let moved_node = put_customer_node(&test, 2, "moved.example.com", vec![sensor_agent()]);
    let now = {
        let store = read_store(&test.store).unwrap();
        let now = seed_dai(
            &store,
            2,
            &["piglet.moved.example.com"],
            Ipv4Addr::new(10, 0, 0, 2),
        );
        store.node_map().remove(moved_node).unwrap();
        for (end, customer_id) in [(1, 1), (2, 2)] {
            store
                .metrics_map()
                .store_polled_minutes(&[review_database::PolledMinute::Host {
                    host: "moved.example.com".to_owned(),
                    end,
                    values: review_database::HostMinute {
                        customer_id: Some(customer_id),
                        ..Default::default()
                    },
                }])
                .unwrap();
        }
        now
    };
    let before = dai_rows(
        &read_store(&test.store).unwrap(),
        2,
        &["piglet.moved.example.com"],
        Ipv4Addr::new(10, 0, 0, 2),
        now,
    );
    let plan = collect_initial_plan(&test.store, 1).unwrap().unwrap();
    let initial = initial_job(&plan, 1);
    read_store(&test.store)
        .unwrap()
        .customer_data_deletion_map()
        .put(&initial)
        .unwrap();
    for restart in [false, true] {
        if restart {
            let TestStore {
                _db_dir: data_dir,
                _backup_dir: backup_dir,
                ..
            } = &test;
            let data = data_dir.path().to_path_buf();
            let backup = backup_dir.path().to_path_buf();
            drop(test.store);
            test.store = Arc::new(RwLock::new(Store::new(&data, &backup, None).unwrap()));
        }
        let saved = job(&test.store, 1);
        assert_eq!(
            review_hosts(&saved),
            ["moved.example.com", "own.example.com"]
        );
        assert_eq!(
            data_store_reproduce_fqdns(&deletion_node_hosts(&saved)),
            ["reproduce.own.example.com"]
        );
        let mut retry = saved.clone();
        for result in &mut retry.service_results {
            if result.service == CustomerDataDeletionService::DataStore {
                result.status = CustomerDataDeletionStatus::Failed;
            }
        }
        read_store(&test.store)
            .unwrap()
            .customer_data_deletion_map()
            .put(&retry)
            .unwrap();
        let agent = Arc::new(RecordingAgentManager::with_store(&test.store));
        let shared: SharedAgentManager = agent.clone();
        let (_shutdown, mut receiver) = watch::channel(false);
        assert_eq!(
            data_store_step(&test.store, &shared, &mut receiver, 1).await,
            DataStoreStepOutcome::Completed
        );
        let sent = agent.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0.reproduce_fqdns(), ["reproduce.own.example.com"]);
        drop(sent);
        let targets = restore_review_targets(&test.store, 1, review_hosts(&saved)).unwrap();
        assert_eq!(targets.node_hosts, ["own.example.com"]);
        // Stop after DAI and node removal but before health rows disappear.
        let hook = HookGuard::install(
            &test.store,
            Arc::new(|stage, _| {
                if stage == Stage::HealthMetrics {
                    anyhow::bail!("stop before health cleanup");
                }
                Ok(())
            }),
        );
        assert!(
            delete_review_data(
                &test.store,
                &TimeSeriesGenerationPoliciesLock::default(),
                &PacketHoldOperations::default(),
                1,
                &targets
            )
            .is_err()
        );
        drop(hook);
        let store = read_store(&test.store).unwrap();
        assert!(
            store
                .dai_first_cursor_time("piglet.moved.example.com")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            dai_rows(
                &store,
                2,
                &["piglet.moved.example.com"],
                Ipv4Addr::new(10, 0, 0, 2),
                now
            ),
            before
        );
    }
}
