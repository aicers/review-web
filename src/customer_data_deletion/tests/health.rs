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
    let (target, other) = {
        let store = read_store(&test.store).unwrap();
        store
            .monitored_hosts_map()
            .record_unregistered("old-host", 1)
            .unwrap();
        store
            .monitored_hosts_map()
            .record_component("old-host", "sensor", 1)
            .unwrap();
        (
            put_health_alert(&store, 1, "old-host"),
            put_health_alert(&store, 2, "other-host"),
        )
    };
    assert_eq!(delete_customer_data(&test, 1).await, "ACCEPTED");
    let store = read_store(&test.store).unwrap();
    assert!(store.alerts_map().get(target).unwrap().is_none());
    assert!(store.alerts_map().get(other).unwrap().is_some());
    assert_eq!(store.monitored_hosts_map().unregistered().unwrap(), []);
    assert_eq!(
        store
            .monitored_hosts_map()
            .components(Some("old-host"))
            .unwrap(),
        []
    );
}

#[test]
fn health_steps_can_stop_after_node_removal_and_retry_the_persisted_plan() {
    for fail_stage in [
        Stage::HealthMetrics,
        Stage::HealthAlerts,
        Stage::HealthHosts,
    ] {
        let test = TestStore::new();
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
