//! The deletion of a customer's packet holds and of its entries in the history
//! of the sensors' customers.

use super::*;

const HOST: &str = "one.example";
const SENSOR: &str = "piglet.one.example";

/// Returns since when [`SENSOR`] is registered, and whether any time of it
/// belongs to customer `customer_id`.
fn history(store: &Store, customer_id: u32) -> (Option<i64>, bool) {
    let owned = store
        .sensor_customers_map()
        .parts(customer_id, SENSOR, 0..i64::MAX)
        .unwrap();
    (owned.registered_since, !owned.parts.is_empty())
}

/// Stores the Review stage's job of customer 1, whose node is on [`HOST`].
fn put_review_job(test_store: &TestStore) {
    put_job(
        &test_store.store,
        1,
        vec![pending_result(CustomerDataDeletionService::Review, &[HOST])],
    );
}

async fn run_review_stage(test_store: &TestStore, agent_manager: SharedAgentManager) {
    let targets = restore_review_targets(&test_store.store, 1, &[HOST.into()]).unwrap();
    run_review_worker_and_persist(
        Arc::clone(&test_store.store),
        Arc::default(),
        Arc::default(),
        agent_manager,
        endpoints(),
        1,
        targets,
    )
    .await;
}

#[tokio::test]
async fn a_failure_at_either_step_names_it_and_a_retry_completes_the_deletion() {
    for (fail_stage, context) in [
        (
            Stage::SensorCustomers,
            "forgetting customer 1 in the sensor history",
        ),
        (Stage::PacketHolds, "deleting packet holds for customer 1"),
    ] {
        let test_store = TestStore::new();
        let node = put_active_node(&test_store, 1, HOST);
        put_packet_holds(&test_store, 1);
        put_packet_holds(&test_store, 2);
        put_review_job(&test_store);
        let (registered, others) = {
            let store = read_store(&test_store.store).unwrap();
            let (registered, owned) = history(&store, 1);
            assert!(registered.is_some() && owned);
            (registered, packet_holds(&store, 2))
        };
        let hook = HookGuard::install(
            &test_store.store,
            Arc::new(move |stage, _| {
                if stage == fail_stage {
                    bail!("injected RocksDB boundary error");
                }
                Ok(())
            }),
        );
        let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
        run_review_stage(&test_store, agent.clone()).await;
        drop(hook);
        // No hold was removed.
        assert_eq!(*agent.holds_changed.lock().unwrap(), []);

        let failed = review_result(&test_store.store, 1);
        assert_eq!(failed.status, CustomerDataDeletionStatus::Failed);
        let error = failed.error.unwrap();
        assert!(error.contains(context), "{error}");
        assert!(error.contains("injected RocksDB boundary error"), "{error}");
        {
            let store = read_store(&test_store.store).unwrap();
            // The customer is forgotten once its nodes are gone.
            assert!(store.node_map().get_by_id(node).unwrap().is_none());
            assert_eq!(history(&store, 1).1, fail_stage == Stage::SensorCustomers);
            // Removing the holds is the last step.
            assert_eq!(packet_holds(&store, 1).len(), 2);
        }

        assert_eq!(delete_customer_data(&test_store, 1).await, "ACCEPTED");
        assert_eq!(
            review_result(&test_store.store, 1).status,
            CustomerDataDeletionStatus::Succeeded
        );
        let store = read_store(&test_store.store).unwrap();
        assert_eq!(packet_holds(&store, 1), []);
        assert_eq!(packet_holds(&store, 2), others);
        // The time is not unregistered: it stays closed to others.
        assert_eq!(history(&store, 1), (registered, false));
        drop(store);

        put_active_node(&test_store, 2, HOST);
        let store = read_store(&test_store.store).unwrap();
        let moved = store
            .sensor_customers_map()
            .parts(2, SENSOR, 0..i64::MAX)
            .unwrap();
        assert_eq!(moved.registered_since, registered);
        assert_eq!(moved.parts.len(), 1);
        assert!(moved.parts.first().map(|part| part.start) > registered);
    }
}

#[tokio::test]
async fn a_deletion_without_holds_succeeds_and_can_run_again() {
    let test_store = TestStore::new();
    put_active_node(&test_store, 1, HOST);
    for _ in 0..2 {
        put_review_job(&test_store);
        let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
        run_review_stage(&test_store, agent.clone()).await;
        assert_eq!(
            review_result(&test_store.store, 1).status,
            CustomerDataDeletionStatus::Succeeded
        );
        assert_eq!(*agent.holds_changed.lock().unwrap(), []);
    }
}

/// A sensor that moved to another customer stays connected, so only a new list
/// makes it drop the holds of the deleted customer.
#[tokio::test]
async fn the_manager_is_told_of_every_sensor_whose_holds_were_removed() {
    for fail_holds_changed in [false, true] {
        let test_store = TestStore::new();
        put_active_node(&test_store, 1, HOST);
        // A hold of customer 1 also names the sensor of this node, which has
        // since moved to customer 2.
        put_active_node(&test_store, 2, "moved.example");
        put_packet_holds(&test_store, 1);
        put_packet_holds(&test_store, 2);
        {
            let store = read_store(&test_store.store).unwrap();
            let mut hold = packet_holds(&store, 1).remove(0);
            hold.id = Uuid::from_u128(3);
            hold.sensors = vec![SENSOR.to_string(), "piglet.moved.example".to_string()];
            store.packet_holds_map().add(1, &hold).unwrap();
            let mut other = packet_holds(&store, 2).remove(0);
            other.id = Uuid::from_u128(4);
            other.sensors = vec!["piglet.other.example".to_string()];
            store.packet_holds_map().add(2, &other).unwrap();
        }
        put_review_job(&test_store);
        let agent = Arc::new(RecordingAgentManager {
            fail_holds_changed,
            ..RecordingAgentManager::with_store(&test_store.store)
        });
        run_review_stage(&test_store, agent.clone()).await;
        // Each sensor once, after the holds are gone and before the deletion
        // is complete.
        assert_eq!(
            *agent.holds_changed.lock().unwrap(),
            [(
                vec!["piglet.moved.example".to_string(), SENSOR.to_string()],
                0,
                CustomerDataDeletionStatus::InProgress
            )]
        );
        assert_eq!(
            review_result(&test_store.store, 1).status,
            CustomerDataDeletionStatus::Succeeded
        );
    }
}

/// A hold that cannot be decoded does not keep the customer's data from being
/// deleted. Its sensors are not known, so the manager is told of none.
#[tokio::test]
async fn a_hold_that_cannot_be_read_is_removed_too() {
    let permit = TEST_DB_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let db_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    {
        // Write the row before Store opens the database and creates the
        // remaining tables.
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let db = OptimisticTransactionDB::<SingleThreaded>::open_cf(
            &options,
            db_dir.path().join("states.db"),
            ["packet_holds"],
        )
        .unwrap();
        let holds = db.cf_handle("packet_holds").unwrap();
        let key = [&1_u32.to_be_bytes()[..], Uuid::from_u128(7).as_bytes()].concat();
        db.put_cf(holds, key, [0xff]).unwrap();
    }
    let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
    let test_store = TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store: Arc::new(RwLock::new(store)),
    };
    put_active_node(&test_store, 1, HOST);
    put_packet_holds(&test_store, 1);
    put_packet_holds(&test_store, 2);
    put_review_job(&test_store);
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .packet_holds_map()
            .list(1)
            .is_err()
    );

    let agent = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    run_review_stage(&test_store, agent.clone()).await;
    assert_eq!(
        review_result(&test_store.store, 1).status,
        CustomerDataDeletionStatus::Succeeded
    );
    let store = read_store(&test_store.store).unwrap();
    assert_eq!(packet_holds(&store, 1), []);
    assert_eq!(packet_holds(&store, 2).len(), 2);
    assert_eq!(*agent.holds_changed.lock().unwrap(), []);
}

/// While an addition is between its check for a deletion and its write, the
/// first job of a deletion cannot be written, since both take the same lock.
#[tokio::test]
async fn a_deletion_starts_only_while_no_hold_is_being_written() {
    let test_store = TestStore::new();
    put_active_node(&test_store, 1, HOST);
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let operations = Arc::clone(manager.packet_hold_operations());
    assert!(!operations.deletion_start_is_blocked());
    let blocked = Arc::new(AtomicBool::new(false));
    let hook = {
        let (operations, blocked) = (Arc::clone(&operations), Arc::clone(&blocked));
        HookGuard::install(
            &test_store.store,
            Arc::new(move |stage, _| {
                if stage == Stage::PersistRequest {
                    blocked.store(operations.deletion_start_is_blocked(), Ordering::SeqCst);
                }
                Ok(())
            }),
        )
    };
    let agent: SharedAgentManager = Arc::new(RecordingAgentManager::with_store(&test_store.store));
    let status = request_deletion(
        1,
        &test_store.store,
        &agent,
        &endpoints(),
        &deployer(&test_store),
        &manager,
        GiveUp::default(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, CustomerDataDeletionRequestStatus::Accepted);
    assert!(blocked.load(Ordering::SeqCst));
    assert!(!operations.deletion_start_is_blocked());
    manager.shutdown_and_wait().await;
    drop(hook);
}

#[tokio::test]
async fn a_deletion_that_failed_at_the_holds_is_resumed_after_a_restart() {
    let test_store = TestStore::new();
    put_active_node(&test_store, 1, HOST);
    put_packet_holds(&test_store, 1);
    put_packet_holds(&test_store, 2);
    put_review_job(&test_store);
    let hook = HookGuard::install(
        &test_store.store,
        Arc::new(|stage, _| {
            if matches!(stage, Stage::PacketHolds | Stage::PersistTerminal) {
                bail!("injected RocksDB boundary error");
            }
            Ok(())
        }),
    );
    // The result cannot be recorded either, so the job stays in progress, as
    // when the server stops here.
    run_review_stage(&test_store, agents()).await;
    drop(hook);
    assert_eq!(
        review_result(&test_store.store, 1).status,
        CustomerDataDeletionStatus::InProgress
    );
    assert_eq!(
        packet_holds(&read_store(&test_store.store).unwrap(), 1).len(),
        2
    );

    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    assert_eq!(recover_and_start(&test_store.store, &manager).await, []);
    wait_for_recovery(&manager).await;
    assert_eq!(
        review_result(&test_store.store, 1).status,
        CustomerDataDeletionStatus::Succeeded
    );
    let store = read_store(&test_store.store).unwrap();
    assert_eq!(packet_holds(&store, 1), []);
    assert_eq!(packet_holds(&store, 2).len(), 2);
}

/// An addition holds the lock of its customer from its checks until its hold
/// is stored or given up, so the deletion removes the holds only after that.
#[tokio::test]
async fn the_holds_are_removed_after_a_running_addition_is_done() {
    let test_store = TestStore::new();
    let node = put_active_node(&test_store, 1, HOST);
    put_review_job(&test_store);
    let operations = Arc::new(PacketHoldOperations::default());
    // An operation of another customer does not hold the deletion up.
    let _other = operations.lock(2).await;
    let addition = operations.lock(1).await;

    let worker = {
        let store = Arc::clone(&test_store.store);
        let operations = Arc::clone(&operations);
        let agent = Arc::new(RecordingAgentManager::with_store(&store));
        let targets = restore_review_targets(&store, 1, &[HOST.into()]).unwrap();
        tokio::spawn(run_review_worker_and_persist(
            store,
            Arc::default(),
            operations,
            agent,
            endpoints(),
            1,
            targets,
        ))
    };
    while operations.users(1) < 2 {
        tokio::task::yield_now().await;
    }
    assert!(
        read_store(&test_store.store)
            .unwrap()
            .node_map()
            .get_by_id(node)
            .unwrap()
            .is_none()
    );
    // The deletion waits for the lock without holding the store.
    drop(test_store.store.write().unwrap());
    put_packet_holds(&test_store, 1);
    assert!(!worker.is_finished());
    drop(addition);
    worker.await.unwrap();

    assert_eq!(operations.users(1), 0);
    assert_eq!(
        review_result(&test_store.store, 1).status,
        CustomerDataDeletionStatus::Succeeded
    );
    assert_eq!(packet_holds(&read_store(&test_store.store).unwrap(), 1), []);
}

#[tokio::test]
async fn shutdown_waits_for_a_running_change_of_holds() {
    let manager = Arc::new(CustomerDataDeletionTaskManager::default());
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let done = Arc::new(AtomicBool::new(false));
    {
        let (gate, done) = (Arc::clone(&gate), Arc::clone(&done));
        let mut change = std::pin::pin!(manager.packet_hold_operations().run(async move {
            _ = gate.acquire().await.unwrap();
            done.store(true, Ordering::SeqCst);
        }));
        // The caller goes away after the change has started.
        assert!(futures::poll!(change.as_mut()).is_pending());
    }
    let mut shutdown = std::pin::pin!(manager.shutdown_and_wait());
    assert!(futures::poll!(shutdown.as_mut()).is_pending());
    assert!(!done.load(Ordering::SeqCst));
    gate.add_permits(1);
    shutdown.await;
    assert!(done.load(Ordering::SeqCst));
}
