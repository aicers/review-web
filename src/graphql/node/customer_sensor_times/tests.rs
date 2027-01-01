use std::sync::Arc;

use review_database::{CustomerSensor, CustomerSensorPart, NodeUpdate, Store};
use serde_json::{Value, json};

use super::CustomerSensorTimes;
use crate::graphql::{
    MockAgentManager, Role, TestSchema,
    time_series_generation_test_support::{insert_generator_node, sensor_name},
};

const HOST: &str = "moved.example.com";

fn query(customers: &str) -> String {
    format!(
        "{{ customerSensorTimes(customerIds: [{customers}]) {{ customerId sensor current periods {{ start end }} }} }}"
    )
}

async fn answer(schema: &TestSchema, customers: &str) -> Value {
    let res = schema.execute_as_system_admin(&query(customers)).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    res.data.into_json().unwrap()["customerSensorTimes"].take()
}

fn row(customer: u32, host: &str, current: bool, periods: Value) -> Value {
    let mut row = json!({"customerId": customer.to_string(), "sensor": sensor_name(host), "current": current});
    row["periods"] = periods;
    row
}

fn unbounded() -> Value {
    json!([{ "start": null, "end": null }])
}

fn edit(schema: &TestSchema, node_id: u32, change: impl FnOnce(&mut NodeUpdate)) {
    let store = schema.store();
    let mut nodes = store.node_map();
    let (node, _, _) = nodes.get_by_id(node_id).unwrap().unwrap();
    let old = NodeUpdate::from(node.clone());
    let mut new = NodeUpdate::from(node);
    change(&mut new);
    nodes.update(node_id, &old, &new).unwrap();
}

/// Reads the exact nanosecond at which the last part of `customer` began.
fn latest_start(schema: &TestSchema, customer: u32, host: &str) -> String {
    let sensor = schema.store().sensors_of_customer(customer).unwrap();
    let sensor = sensor
        .iter()
        .find(|sensor| sensor.sensor == sensor_name(host))
        .unwrap();
    review_database::timestamp::from_i64_nanos(sensor.parts.last().unwrap().start.unwrap())
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn moves_and_returns_keep_each_customers_own_periods() {
    let schema = TestSchema::new().await;
    let id = insert_generator_node(&schema.store(), HOST, 1).node_id;
    assert_eq!(
        answer(&schema, "1").await,
        json!([row(1, HOST, true, unbounded())])
    );

    edit(&schema, id, |node| {
        node.profile.as_mut().unwrap().customer_id = 2;
    });
    let moved = latest_start(&schema, 2, HOST);
    let old = row(1, HOST, false, json!([{ "start": null, "end": moved }]));
    let new = row(2, HOST, true, json!([{ "start": moved, "end": null }]));
    assert_eq!(answer(&schema, "1").await, json!([old]));
    assert_eq!(answer(&schema, "2").await, json!([new]));
    assert_eq!(answer(&schema, "2, 1, 2").await, json!([new, old]));

    edit(&schema, id, |node| {
        node.profile.as_mut().unwrap().customer_id = 1;
    });
    let returned = latest_start(&schema, 1, HOST);
    assert_eq!(
        answer(&schema, "1, 2").await,
        json!([
            row(
                1,
                HOST,
                true,
                json!([
                    { "start": null, "end": moved },
                    { "start": returned, "end": null },
                ])
            ),
            row(2, HOST, false, json!([{ "start": moved, "end": returned }])),
        ])
    );
}

#[tokio::test]
async fn every_event_reader_role_can_read_only_requested_customers_in_scope() {
    let schema = TestSchema::new().await;
    let id = insert_generator_node(&schema.store(), HOST, 1).node_id;
    edit(&schema, id, |node| {
        node.profile.as_mut().unwrap().customer_id = 2;
    });
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for customers in [vec![1], vec![2], vec![2, 1]] {
            let ids = customers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let res = schema
                .execute_as_scoped_user(&query(&ids), role, Some(customers))
                .await;
            assert!(res.errors.is_empty(), "{role:?}: {:?}", res.errors);
            assert_eq!(
                res.data.into_json().unwrap()["customerSensorTimes"],
                answer(&schema, &ids).await
            );
        }
        let res = schema
            .execute_as_scoped_user(&query("1, 2"), role, Some(vec![1]))
            .await;
        if role == Role::SystemAdministrator {
            assert!(res.errors.is_empty(), "{:?}", res.errors);
        } else {
            assert_eq!(res.errors.len(), 1);
            assert_eq!(res.errors[0].message, "Forbidden");
            assert_eq!(res.data, async_graphql::Value::Null);
        }
        let res = schema
            .execute_as_scoped_user(&query(""), role, Some(vec![]))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap()["customerSensorTimes"],
            json!([])
        );
    }
}

#[tokio::test]
async fn customers_keep_input_order_and_sensors_sort_by_name() {
    let schema = TestSchema::new().await;
    for (host, customer) in [("z", 1), ("b", 2), ("a", 1)] {
        insert_generator_node(&schema.store(), host, customer);
    }
    assert_eq!(
        answer(&schema, "2, 1, 2, 4294967295").await,
        json!([
            row(2, "b", true, unbounded()),
            row(1, "a", true, unbounded()),
            row(1, "z", true, unbounded()),
        ])
    );
    assert_eq!(answer(&schema, "").await, json!([]));
    for id in ["-1", "\"x\"", "\"4294967296\""] {
        let res = schema.execute_as_system_admin(&query(id)).await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].message, "invalid customer ID");
    }
}

#[tokio::test]
async fn removed_and_renamed_sensors_remain_listed() {
    let schema = TestSchema::new().await;
    let id = insert_generator_node(&schema.store(), HOST, 1).node_id;
    edit(&schema, id, |node| {
        node.profile.as_mut().unwrap().hostname = "renamed.example.com".to_string();
    });
    assert_eq!(
        answer(&schema, "1").await,
        json!([
            row(1, HOST, false, unbounded()),
            row(1, "renamed.example.com", true, unbounded()),
        ])
    );
    schema.store().node_map().remove(id).unwrap();
    assert_eq!(
        answer(&schema, "1").await,
        json!([
            row(1, HOST, false, unbounded()),
            row(1, "renamed.example.com", false, unbounded()),
        ])
    );
}

#[tokio::test]
async fn forgetting_the_first_customer_never_opens_its_time_to_the_next() {
    let schema = TestSchema::new().await;
    let id = insert_generator_node(&schema.store(), HOST, 1).node_id;
    edit(&schema, id, |node| {
        node.profile.as_mut().unwrap().customer_id = 2;
    });
    let moved = latest_start(&schema, 2, HOST);
    schema
        .store()
        .sensor_customers_map()
        .forget_customer(1)
        .unwrap();
    assert_eq!(
        answer(&schema, "1, 2").await,
        json!([row(2, HOST, true, json!([{ "start": moved, "end": null }])),])
    );
}

#[tokio::test]
async fn missing_authorization_context_is_refused() {
    let schema = TestSchema::new().await;
    let res = schema.schema.execute(query("1")).await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].message, "Forbidden");
    assert_eq!(res.data, async_graphql::Value::Null);

    let res = schema
        .execute_with_guard(
            &query("1"),
            crate::graphql::RoleGuard::Role(Role::SecurityMonitor),
        )
        .await;
    assert_eq!(res.errors.len(), 1);
    assert_eq!(
        res.errors[0].message,
        "Data `review_web::graphql::CustomerIds` does not exist."
    );
    assert_eq!(res.data, async_graphql::Value::Null);
}

async fn schema_with_history_edit(
    edit: impl FnOnce(&rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>),
) -> TestSchema {
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    {
        let store = Store::new(dir.path(), backup.path(), None).unwrap();
        insert_generator_node(&store, HOST, 1);
    }
    {
        let path = dir.path().join("states.db");
        let options = rocksdb::Options::default();
        let families = rocksdb::DB::list_cf(&options, &path).unwrap();
        let db = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_cf(
            &options, &path, families,
        )
        .unwrap();
        edit(&db);
    }
    TestSchema::new_in(Arc::new(MockAgentManager {}), dir).await
}

#[tokio::test]
async fn a_node_stored_before_history_has_no_time_limits() {
    let schema = schema_with_history_edit(|db| {
        db.delete_cf(db.cf_handle("sensor_customers").unwrap(), sensor_name(HOST))
            .unwrap();
    })
    .await;
    assert_eq!(
        answer(&schema, "1").await,
        json!([row(1, HOST, true, unbounded())])
    );
    let res = schema
        .execute_as_scoped_user(
            &format!(
                "{{ eventList(filter: {{ sensorNames: [{}] }}) {{ totalCount }} }}",
                json!(sensor_name(HOST))
            ),
            Role::SecurityMonitor,
            Some(vec![1]),
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.into_json().unwrap()["eventList"]["totalCount"],
        "0"
    );
}

#[tokio::test]
async fn unreadable_history_refuses_the_query_and_sensor_name_filters() {
    let schema = schema_with_history_edit(|db| {
        db.put_cf(
            db.cf_handle("sensor_customers").unwrap(),
            sensor_name(HOST),
            [0xff],
        )
        .unwrap();
    })
    .await;
    let filter = format!(
        r#"sensorNames: [{}], start: "2023-11-14T22:13:20Z", end: "2023-11-14T22:13:21Z""#,
        json!(sensor_name(HOST))
    );
    for query in [
        query("1, 2"),
        format!("{{ eventList(filter: {{ {filter} }}) {{ totalCount }} }}"),
        format!("{{ eventCountsByCategory(filter: {{ {filter} }}, first: 100) {{ counts }} }}"),
        format!("{{ eventFrequencySeries(filter: {{ {filter} }}, slotSize: 1) }}"),
    ] {
        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![1, 2]))
            .await;
        assert_eq!(res.errors.len(), 1, "{query}: {:?}", res.errors);
        assert_eq!(
            res.errors[0].message,
            crate::graphql::store_failure::STORE_FAILURE
        );
        assert_eq!(res.data, async_graphql::Value::Null);
    }
}

#[test]
fn period_conversion_accepts_the_full_database_timestamp_range() {
    let sensor = CustomerSensor {
        sensor: sensor_name(HOST),
        current: false,
        registered: None,
        parts: vec![CustomerSensorPart {
            start: Some(i64::MIN),
            end: Some(i64::MAX),
        }],
    };
    let times = CustomerSensorTimes::new(1, sensor).unwrap();
    let period = times.periods.first().unwrap();
    assert_eq!(period.start.unwrap().as_nanosecond(), i128::from(i64::MIN));
    assert_eq!(period.end.unwrap().as_nanosecond(), i128::from(i64::MAX));
}

#[test]
fn period_conversion_preserves_nanoseconds_and_only_extends_the_first_owner() {
    let registered = 1_700_000_000_000_000_001;
    let moved = registered + 1;
    let returned = moved + 1;
    let sensor = |parts| CustomerSensor {
        sensor: sensor_name(HOST),
        current: true,
        registered: Some(registered),
        parts,
    };
    let first = CustomerSensorTimes::new(
        1,
        sensor(vec![
            CustomerSensorPart {
                start: Some(registered),
                end: Some(moved),
            },
            CustomerSensorPart {
                start: Some(returned),
                end: None,
            },
        ]),
    )
    .unwrap();
    assert_eq!(first.periods[0].start, None);
    assert_eq!(
        first.periods[0].end.unwrap().to_string(),
        "2023-11-14T22:13:20.000000002Z"
    );
    assert_eq!(
        first.periods[1].start.unwrap().to_string(),
        "2023-11-14T22:13:20.000000003Z"
    );
    let next = CustomerSensorTimes::new(
        2,
        sensor(vec![CustomerSensorPart {
            start: Some(moved),
            end: Some(returned),
        }]),
    )
    .unwrap();
    assert_eq!(
        next.periods[0].start.unwrap().to_string(),
        "2023-11-14T22:13:20.000000002Z"
    );
    assert_eq!(next.periods[0].end, first.periods[1].start);
    assert!(
        CustomerSensorTimes::new(1, sensor(vec![]))
            .unwrap()
            .periods
            .is_empty()
    );
}

#[tokio::test]
async fn a_restored_mark_ends_the_earlier_customers_periods_for_every_scope() {
    for explicit in [false, true] {
        let schema = TestSchema::new().await;
        let id = insert_generator_node(&schema.store(), HOST, 1).node_id;
        insert_generator_node(&schema.store(), "ordinary.example", 1);
        let moved = jiff::Timestamp::now();
        let boundary = crate::graphql::run_test_support::mark_restored_sensor(
            &schema.store(),
            &sensor_name(HOST),
            explicit.then_some(review_database::timestamp::to_i64_nanos(moved).unwrap()),
        );
        let boundary = review_database::timestamp::from_i64_nanos(boundary)
            .unwrap()
            .to_string();
        let expected = json!([
            row(1, HOST, false, json!([{ "start": null, "end": boundary }])),
            row(1, "ordinary.example", true, unbounded()),
        ]);
        assert_eq!(answer(&schema, "1, 2, 3").await, expected);
        for customer in [1, 2, 3] {
            let response = schema
                .execute_as_scoped_user(
                    &query(&customer.to_string()),
                    Role::SecurityMonitor,
                    Some(vec![customer]),
                )
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let rows = response.data.into_json().unwrap()["customerSensorTimes"].clone();
            assert_eq!(
                rows,
                if customer == 1 {
                    expected.clone()
                } else {
                    json!([])
                }
            );
        }
        edit(&schema, id, |node| {
            node.profile.as_mut().unwrap().description = "changed".into();
        });
        assert_eq!(answer(&schema, "1, 2, 3").await, expected);
        edit(&schema, id, |node| {
            node.profile.as_mut().unwrap().customer_id = 2;
        });
        let rows = answer(&schema, "1, 2").await;
        assert_eq!(rows[0], expected[0]);
        assert_eq!(rows[2]["customerId"], "2");
        assert_eq!(rows[2]["current"], true);
        if explicit {
            assert_eq!(rows[2]["periods"][0]["start"], boundary);
        }
    }
}

#[tokio::test]
async fn a_marked_hostname_rename_preserves_the_cutoff_in_both_sensor_names() {
    const RENAMED: &str = "renamed.example.com";
    for explicit in [false, true] {
        let schema = TestSchema::new().await;
        let id = insert_generator_node(&schema.store(), HOST, 1).node_id;
        let now = review_database::timestamp::to_i64_nanos(jiff::Timestamp::now()).unwrap();
        let moved = crate::graphql::run_test_support::mark_restored_sensor(
            &schema.store(),
            &sensor_name(HOST),
            explicit.then_some(now),
        );
        let moved = review_database::timestamp::from_i64_nanos(moved)
            .unwrap()
            .to_string();
        edit(&schema, id, |node| {
            node.name = Some("renamed".into());
            node.profile.as_mut().unwrap().hostname = RENAMED.into();
        });
        let expected = json!([
            row(1, HOST, false, json!([{ "start": null, "end": moved }])),
            row(1, RENAMED, false, json!([{ "start": null, "end": moved }])),
        ]);
        assert_eq!(answer(&schema, "1, 2, 3").await, expected);
        edit(&schema, id, |node| {
            node.profile.as_mut().unwrap().customer_id = 2;
        });
        let start = latest_start(&schema, 2, RENAMED);
        for customer in [1, 2, 3] {
            let response = schema
                .execute_as_scoped_user(
                    &query(&customer.to_string()),
                    Role::SecurityMonitor,
                    Some(vec![customer]),
                )
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json().unwrap()["customerSensorTimes"],
                match customer {
                    1 => expected.clone(),
                    2 => json!([row(
                        2,
                        RENAMED,
                        true,
                        json!([{ "start": start, "end": null }])
                    )]),
                    _ => json!([]),
                }
            );
        }
        assert!(
            start.parse::<jiff::Timestamp>().unwrap() >= moved.parse::<jiff::Timestamp>().unwrap()
        );
    }
}
