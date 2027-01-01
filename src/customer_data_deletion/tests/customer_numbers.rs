//! Tests of the `customerNumbers` query.

use super::*;
use crate::graphql::logging_test_support::CapturedEvents;
use crate::graphql::store_failure::test_support::assert_store_failure;

const NUMBERS_QUERY: &str = "{ customerNumbers { highest withData } }";
/// A value no table decodes.
const UNDECODABLE: [u8; 1] = [0xff];
/// The names in review-database of the tables the query reads.
const TABLES: [&str; 9] = [
    "nodes",
    "time series generation policy",
    "models",
    "training definitions",
    "senta endpoint customers",
    "senta endpoints",
    "customer data deletion jobs",
    "customer networks",
    "network lists",
];

type RawDb = OptimisticTransactionDB<SingleThreaded>;

/// A place a customer number can occur in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    AppliedProfile,
    Policy,
    Model,
    TrainingDefinition,
    EndpointCustomer,
    Endpoint,
    DraftProfile,
    Networks,
    ExclusionList,
    Watchlist,
    RunningJob,
    FailedJob,
    DoneJob,
}

impl Place {
    /// The six kinds of data of a customer.
    const DATA: [Self; 6] = [
        Self::AppliedProfile,
        Self::Policy,
        Self::Model,
        Self::TrainingDefinition,
        Self::EndpointCustomer,
        Self::Endpoint,
    ];
    /// The places that are no data of a customer.
    const OTHER: [Self; 7] = [
        Self::DraftProfile,
        Self::Networks,
        Self::ExclusionList,
        Self::Watchlist,
        Self::RunningJob,
        Self::FailedJob,
        Self::DoneJob,
    ];

    /// Stores `customer_id` in this place and in no other.
    fn put(self, test_store: &TestStore, customer_id: u32) {
        let store = read_store(&test_store.store).unwrap();
        let name = format!("{self:?}-{customer_id}").to_lowercase();
        let job = |status| {
            put_job(
                &test_store.store,
                customer_id,
                vec![terminal_result(
                    CustomerDataDeletionService::Review,
                    "gone.example",
                    status,
                )],
            );
        };
        match self {
            Self::AppliedProfile => put_node(&store, &name, Some(customer_id), None),
            Self::DraftProfile => put_node(&store, &name, None, Some(customer_id)),
            Self::Policy => {
                put_policy(&store, &name, customer_id, "piglet.a.example");
            }
            Self::Model => {
                TestModel::new(&name, customer_id).replace(&store);
            }
            Self::TrainingDefinition => {
                // A definition is stored only on an engine of its customer,
                // whose node is removed again, as is the policy it reads.
                let engine = insert_engine_node(&store, customer_id);
                let policy = put_policy(&store, &name, customer_id, "piglet.a.example");
                put_timeseries_definition(&store, &name, customer_id, &engine, policy);
                store.node_map().remove(engine.node_id).unwrap();
                store
                    .time_series_generation_policy_map()
                    .remove_customer_policies(customer_id)
                    .unwrap();
            }
            Self::EndpointCustomer => {
                put_endpoint_install(&store);
                put_endpoint_customer(&store, customer_id, &[], &endpoint_node("ds.example", 1));
            }
            Self::Endpoint => {
                put_endpoint_install(&store);
                put_endpoint_customer(
                    &store,
                    customer_id,
                    &[Uuid::from_u128(u128::from(customer_id))],
                    &endpoint_node("ds.example", 1),
                );
                store
                    .senta_endpoint_customer_map()
                    .delete(customer_id)
                    .unwrap();
            }
            Self::Networks => {
                store
                    .customer_networks_map()
                    .replace(customer_id, 1, Vec::new())
                    .unwrap();
            }
            Self::ExclusionList | Self::Watchlist => {
                let entry = vec![NetworkListEntry {
                    id: 1,
                    name,
                    group: HostNetworkGroup::new(
                        vec!["192.0.2.1".parse().unwrap()],
                        vec![],
                        vec![],
                    ),
                }];
                let (exclusion_list, watchlist) = if self == Self::ExclusionList {
                    (entry, Vec::new())
                } else {
                    (Vec::new(), entry)
                };
                store
                    .network_lists_map()
                    .replace(customer_id, 1, exclusion_list, watchlist)
                    .unwrap();
            }
            Self::RunningJob => job(CustomerDataDeletionStatus::InProgress),
            Self::FailedJob => job(CustomerDataDeletionStatus::Failed),
            Self::DoneJob => job(CustomerDataDeletionStatus::Succeeded),
        }
    }
}

/// Stores the node `name` whose applied and draft profiles are those of the
/// customers `applied` and `draft`.
fn put_node(store: &Store, name: &str, applied: Option<u32>, draft: Option<u32>) {
    let profile = |customer_id| NodeProfile {
        customer_id,
        description: String::new(),
        hostname: format!("{name}.example"),
    };
    store
        .node_map()
        .put(&Node {
            host_address: None,
            id: 0,
            name: name.to_string(),
            name_draft: draft.map(|_| name.to_string()),
            profile: applied.map(profile),
            profile_draft: draft.map(profile),
            agents: Vec::new(),
            external_services: Vec::new(),
            creation_time: jiff::Timestamp::now(),
        })
        .unwrap();
}

/// Returns the answer to the query as `(highest, withData)`.
pub(super) async fn numbers(test_store: &TestStore) -> (Option<String>, Vec<String>) {
    let response = result_schema(test_store)
        .execute(admin_request(NUMBERS_QUERY))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let numbers = &data["customerNumbers"];
    (
        serde_json::from_value(numbers["highest"].clone()).unwrap(),
        serde_json::from_value(numbers["withData"].clone()).unwrap(),
    )
}

fn answer(highest: u32, with_data: &[u32]) -> (Option<String>, Vec<String>) {
    (
        Some(highest.to_string()),
        with_data.iter().map(ToString::to_string).collect(),
    )
}

#[tokio::test]
async fn marked_nodes_do_not_hide_unmarked_customers_or_inflate_with_data() {
    let test = TestStore::new();
    put_customer_node(&test, 9, "marked.example", vec![sensor_agent()]);
    let ordinary = put_customer_node(&test, 9, "ordinary.example", vec![sensor_agent()]);
    {
        let store = read_store(&test.store).unwrap();
        put_node(&store, "other", Some(7), None);
        put_node(&store, "draft", None, Some(8));
        crate::graphql::run_test_support::mark_restored_sensor(
            &store,
            "piglet.marked.example",
            None,
        );
    }
    assert_eq!(numbers(&test).await, answer(9, &[7, 9]));

    read_store(&test.store)
        .unwrap()
        .node_map()
        .remove(ordinary)
        .unwrap();
    assert_eq!(numbers(&test).await, answer(9, &[7]));
}

#[test]
fn a_poisoned_store_lock_fails_the_numbers_read() {
    let test = TestStore::new();
    let store = Arc::clone(&test.store);
    let poisoned = std::panic::catch_unwind(|| {
        let _guard = store.write().unwrap();
        panic!("poison the store lock for the read failure test");
    });
    assert!(poisoned.is_err());
    let error = super::super::customer_numbers::CustomerNumbers::read(&test.store)
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "store lock poisoned");
}

/// Closes the store, changes its database by `edit`, and opens it again.
pub(super) fn edited(test_store: TestStore, edit: impl FnOnce(&RawDb)) -> TestStore {
    let TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store,
    } = test_store;
    drop(Arc::into_inner(store).expect("nothing else holds the store"));
    {
        // Every column family of an existing database has to be opened with
        // it.
        let path = db_dir.path().join("states.db");
        let options = Options::default();
        let families = RawDb::list_cf(&options, &path).unwrap();
        edit(&RawDb::open_cf(&options, &path, families).unwrap());
    }
    let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
    TestStore {
        _permit: permit,
        _db_dir: db_dir,
        _backup_dir: backup_dir,
        store: Arc::new(RwLock::new(store)),
    }
}

#[tokio::test]
async fn an_empty_store_has_no_number() {
    assert_eq!(numbers(&TestStore::new()).await, (None, Vec::new()));
}

#[tokio::test]
async fn a_number_in_one_place_alone_is_the_highest() {
    for place in Place::DATA.into_iter().chain(Place::OTHER) {
        let test_store = TestStore::new();
        place.put(&test_store, 9);
        let is_data = Place::DATA.contains(&place);
        let with_data: &[u32] = if is_data { &[9] } else { &[] };
        assert_eq!(
            numbers(&test_store).await,
            answer(9, with_data),
            "{place:?}"
        );
        // A deletion without an earlier job finds something to delete for
        // the same customers.
        let plan = collect_initial_plan(&test_store.store, 9).unwrap();
        assert_eq!(plan.is_some(), is_data, "{place:?}");
        let plan = collect_initial_plan(&test_store.store, 8).unwrap();
        assert!(plan.is_none(), "{place:?}");
    }
}

#[tokio::test]
async fn the_highest_number_is_found_in_each_place_beside_the_others() {
    let places: Vec<Place> = Place::DATA.into_iter().chain(Place::OTHER).collect();
    for highest in &places {
        let test_store = TestStore::new();
        for (customer_id, place) in (1..).zip(&places) {
            if place == highest {
                highest.put(&test_store, u32::MAX);
            } else if *place != Place::EndpointCustomer && *place != Place::Endpoint {
                // Both register the one install, which can be done once.
                place.put(&test_store, customer_id);
            }
        }
        let (found, with_data) = numbers(&test_store).await;
        assert_eq!(found.as_deref(), Some("4294967295"), "{highest:?}");
        assert_eq!(
            with_data.last().map(String::as_str) == Some("4294967295"),
            Place::DATA.contains(highest),
            "{highest:?}"
        );
    }
}

#[tokio::test]
async fn a_node_is_data_of_the_customer_of_its_applied_profile_only() {
    for (applied, draft) in [(3, 5), (5, 3)] {
        let test_store = TestStore::new();
        put_node(
            &read_store(&test_store.store).unwrap(),
            "moving",
            Some(applied),
            Some(draft),
        );
        assert_eq!(numbers(&test_store).await, answer(5, &[applied]));
    }
}

#[tokio::test]
async fn customers_with_data_are_sorted_as_numbers_and_listed_once() {
    let test_store = TestStore::new();
    for customer_id in [u32::MAX, 100, 10, 9, 0] {
        for place in [Place::AppliedProfile, Place::Policy, Place::Model] {
            place.put(&test_store, customer_id);
        }
    }
    Place::Networks.put(&test_store, 11);
    assert_eq!(
        numbers(&test_store).await,
        answer(u32::MAX, &[0, 9, 10, 100, u32::MAX])
    );
}

#[tokio::test]
async fn a_deleted_customer_counts_for_the_highest_number_only() {
    let test_store = TestStore::new();
    Place::Model.put(&test_store, 4);
    Place::Policy.put(&test_store, 9);
    Place::Model.put(&test_store, 9);
    assert_eq!(numbers(&test_store).await, answer(9, &[4, 9]));

    assert_eq!(delete_customer_data(&test_store, 9).await, "ACCEPTED");
    let results = job(&test_store.store, 9).service_results;
    assert!(
        results
            .iter()
            .all(|result| result.status == CustomerDataDeletionStatus::Succeeded),
        "{results:?}"
    );
    assert_eq!(numbers(&test_store).await, answer(9, &[4]));
}

#[tokio::test]
async fn an_unreadable_row_of_any_table_fails_the_query() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_row_of_any_table_fails_the_query",
    ) {
        return;
    }
    for table in TABLES {
        let test_store = TestStore::new();
        {
            let store = read_store(&test_store.store).unwrap();
            put_endpoint_install(&store);
            for customer_id in [7, 9] {
                put_endpoint_customer(
                    &store,
                    customer_id,
                    &[Uuid::from_u128(u128::from(customer_id))],
                    &endpoint_node("ds.example", 1),
                );
            }
        }
        for customer_id in [7, 9] {
            put_customer_network_data(&test_store, customer_id);
            for place in [Place::AppliedProfile, Place::Model, Place::DoneJob] {
                place.put(&test_store, customer_id);
            }
            let store = read_store(&test_store.store).unwrap();
            let engine = insert_engine_node(&store, customer_id);
            let name = format!("series-{customer_id}");
            let policy = put_policy(&store, &name, customer_id, "piglet.a.example");
            put_timeseries_definition(&store, &name, customer_id, &engine, policy);
        }
        assert_eq!(numbers(&test_store).await, answer(9, &[7, 9]));

        // Only the last row is unreadable. Skipping it would answer 7.
        let test_store = edited(test_store, |db| {
            let family = db.cf_handle(table).unwrap();
            let (key, _) = db
                .iterator_cf(family, rocksdb::IteratorMode::End)
                .next()
                .unwrap()
                .unwrap();
            assert!(!key.is_empty(), "{table} has no row");
            db.put_cf(family, key, UNDECODABLE).unwrap();
        });
        let (events, _guard) = CapturedEvents::start();
        let response = result_schema(&test_store)
            .execute(admin_request(NUMBERS_QUERY))
            .await;
        assert_store_failure(
            &response.errors,
            &events,
            "cannot read the customer numbers",
        );
        // The log names the table and no data of a customer other than its
        // number, such as an endpoint's ID.
        let logged = events.rendered();
        assert!(logged.contains(table), "{table}: {logged}");
        for private in ["example", "0000-", "series-", "192.0.2", "office"] {
            assert!(!logged.contains(private), "{table}: {logged}");
        }
    }
}

#[tokio::test]
async fn missing_or_unreadable_agents_and_external_services_of_a_node_do_not_matter() {
    for unreadable in [false, true] {
        let test_store = TestStore::new();
        put_active_node(&test_store, 9, "a.example");
        assert_eq!(numbers(&test_store).await, answer(9, &[9]));

        let test_store = edited(test_store, |db| {
            for table in ["agents", "external services"] {
                let family = db.cf_handle(table).unwrap();
                let keys: Vec<_> = db
                    .iterator_cf(family, rocksdb::IteratorMode::Start)
                    .map(|row| row.unwrap().0)
                    .collect();
                assert!(!keys.is_empty(), "{table} has no row");
                for key in keys {
                    if unreadable {
                        db.put_cf(family, key, UNDECODABLE).unwrap();
                    } else {
                        db.delete_cf(family, key).unwrap();
                    }
                }
            }
        });
        assert_eq!(numbers(&test_store).await, answer(9, &[9]));
    }
}

/// At every moment of the writes, the last customer added holds data, and at
/// most one other does. An answer joined from two moments can miss both.
#[tokio::test]
async fn both_fields_describe_one_moment_of_concurrent_writes() {
    const LAST: u32 = 300;

    let test_store = TestStore::new();
    Place::Policy.put(&test_store, 1);
    let store = Arc::clone(&test_store.store);
    let writer = std::thread::spawn(move || {
        // The customers' data is in the table of the nodes and in that of the
        // policies in turn.
        let mut node_id = None;
        for customer_id in 2..=LAST {
            let store = read_store(&store).unwrap();
            let name = format!("customer-{customer_id}");
            if customer_id % 2 == 0 {
                put_node(&store, &name, Some(customer_id), None);
                node_id = store
                    .node_map()
                    .iter(Direction::Forward, None)
                    .last()
                    .map(|node| node.unwrap().id);
                store
                    .time_series_generation_policy_map()
                    .remove_customer_policies(customer_id - 1)
                    .unwrap();
            } else {
                put_policy(&store, &name, customer_id, "piglet.a.example");
                store.node_map().remove(node_id.take().unwrap()).unwrap();
            }
        }
    });
    let mut lowest = 1;
    loop {
        let done = writer.is_finished();
        let (highest, with_data) = numbers(&test_store).await;
        let with_data: Vec<u32> = with_data.iter().map(|id| id.parse().unwrap()).collect();
        assert_eq!(
            highest,
            with_data.last().map(ToString::to_string),
            "{with_data:?}"
        );
        let consistent = match with_data.as_slice() {
            [only] => *only >= lowest,
            [before, added] => *before >= lowest && *added == *before + 1,
            _ => false,
        };
        assert!(consistent, "{with_data:?} after {lowest}");
        lowest = with_data.first().copied().unwrap();
        if done {
            break;
        }
    }
    writer.join().unwrap();
    assert_eq!(numbers(&test_store).await, answer(LAST, &[LAST]));
}

#[test]
fn an_unreadable_endpoint_customer_stops_the_plan_of_that_customer_only() {
    let test_store = TestStore::new();
    {
        let store = read_store(&test_store.store).unwrap();
        put_endpoint_install(&store);
        for customer_id in [7, 9] {
            put_endpoint_customer(&store, customer_id, &[], &endpoint_node("ds.example", 1));
        }
    }
    let test_store = edited(test_store, |db| {
        let family = db.cf_handle("senta endpoint customers").unwrap();
        db.put_cf(family, 7_u32.to_be_bytes(), UNDECODABLE).unwrap();
    });
    assert!(collect_initial_plan(&test_store.store, 7).is_err());
    assert!(
        collect_initial_plan(&test_store.store, 9)
            .unwrap()
            .is_some()
    );
    assert!(
        collect_initial_plan(&test_store.store, 8)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn only_a_system_administrator_may_read_the_numbers() {
    let test_store = TestStore::new();
    Place::Model.put(&test_store, 9);
    let schema = result_schema(&test_store);
    let requests = [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ]
    .map(|role| Request::new(NUMBERS_QUERY).data(RoleGuard::new(role)));
    for request in requests.into_iter().chain([Request::new(NUMBERS_QUERY)]) {
        let response = schema.execute(request).await;
        let [error] = response.errors.as_slice() else {
            panic!("one error expected: {response:?}");
        };
        assert_eq!(error.message, "Forbidden");
        assert_eq!(response.data, async_graphql::Value::Null);
    }
    assert_eq!(numbers(&test_store).await, answer(9, &[9]));
}
