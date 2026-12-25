use super::*;

fn query(customer_id: u32, sensors: &[&str]) -> String {
    format!(
        r#"{{ packetClosedTimes(customerId: "{customer_id}", sensors: {}) {{
            sensor registeredAt closed {{ start end }}
        }} }}"#,
        json!(sensors)
    )
}

fn never_moved(sensor: &str) -> Value {
    json!({ "sensor": sensor, "registeredAt": null, "closed": [] })
}

fn closed(start: &str, end: &str) -> Value {
    json!({ "start": start, "end": end })
}

impl Fixture {
    async fn closed_times(&self, customer_id: u32, sensors: &[&str]) -> Value {
        data(self.admin(&query(customer_id, sensors)).await)["packetClosedTimes"].take()
    }
}

#[tokio::test]
async fn a_sensor_that_never_moved_has_its_registration_and_no_closed_time() {
    let test = Fixture::new().await;
    assert_eq!(test.closed_times(1, &[]).await, json!([]));
    // One entry per sensor in the order given, for a sensor from before the
    // history too.
    assert_eq!(
        test.closed_times(1, &[B, A, B]).await,
        json!([never_moved(B), never_moved(A)])
    );

    let before = jiff::Timestamp::now();
    put_node(&test.schema.store(), "new", Some(1), None);
    let after = jiff::Timestamp::now();
    let answer = test.closed_times(1, &["piglet.new.example.com"]).await;
    let registered = time(answer[0]["registeredAt"].as_str().unwrap());
    assert!((before..=after).contains(&registered));
    assert_eq!(answer[0]["closed"], json!([]));
    assert_eq!(test.manager.calls(), []);
}

#[tokio::test]
async fn a_sensor_that_moved_has_the_time_of_the_others_closed() {
    let test = Fixture::new().await;
    let epoch = "1970-01-01T00:00:00Z";
    let moved = test.move_a(2).to_string();
    let answer = json!([{
        "sensor": A,
        "registeredAt": null,
        "closed": [closed(epoch, &moved)],
    }]);
    assert_eq!(test.closed_times(2, &[A]).await, answer);

    let returned = test.move_a(1).to_string();
    assert_eq!(
        test.closed_times(1, &[A]).await[0]["closed"],
        json!([closed(&moved, &returned)])
    );
    // Two customers in a row are one range, and so is a deleted one.
    test.move_a(2);
    test.move_a(3);
    test.schema
        .store()
        .sensor_customers_map()
        .forget_customer(3)
        .unwrap();
    let last = test.move_a(1);
    let answer = test.closed_times(1, &[A]).await;
    let ranges = answer[0]["closed"].as_array().unwrap();
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[0], closed(&moved, &returned));
    assert_eq!(ranges[1]["end"], json!(last.to_string()));
}

#[tokio::test]
async fn the_closed_time_of_a_registered_sensor_starts_with_its_registration() {
    let test = Fixture::new().await;
    let node = put_node(&test.schema.store(), "new", Some(1), None);
    let sensor = "piglet.new.example.com";
    let registered = test.closed_times(1, &[sensor]).await[0]["registeredAt"].clone();
    move_node(&test.schema.store(), node, 2);
    let moved = {
        let store = test.schema.store();
        let owned = store
            .sensor_customers_map()
            .parts(2, sensor, 0..i64::MAX)
            .unwrap();
        crate::graphql::packet_hold::from_nanos(owned.parts.first().unwrap().start).to_string()
    };
    assert_eq!(
        test.closed_times(2, &[sensor]).await,
        json!([{
            "sensor": sensor,
            "registeredAt": registered,
            "closed": [{ "start": registered, "end": moved }],
        }])
    );
}

#[tokio::test]
async fn a_sensor_of_another_customer_refuses_the_whole_query() {
    let test = Fixture::new().await;
    put_node(&test.schema.store(), "draft", None, Some(1));
    for (customer_id, sensors, sensor) in [
        (1, &[A, C][..], C),
        (2, &[A], A),
        (1, &["piglet.draft.example.com"], "piglet.draft.example.com"),
        (1, &["piglet.none.example.com"], "piglet.none.example.com"),
    ] {
        let res = test.admin(&query(customer_id, sensors)).await;
        assert_eq!(refusal(&res), not_in_customer(sensor));
        assert_eq!(res.data, async_graphql::Value::Null);
    }
    // Also a customer that had the sensor until now.
    test.move_a(2);
    let res = test.admin(&query(1, &[A])).await;
    assert_eq!(refusal(&res), not_in_customer(A));
}

#[tokio::test]
async fn all_four_roles_read_the_closed_times_of_their_own_customers() {
    let test = Fixture::new().await;
    for (role, scope) in [
        (Role::SystemAdministrator, None),
        (Role::SecurityAdministrator, Some(vec![1])),
        (Role::SecurityManager, Some(vec![1])),
        (Role::SecurityMonitor, Some(vec![1])),
    ] {
        let run = async |query: String| {
            test.schema
                .execute_as_scoped_user(&query, role, scope.clone())
                .await
        };
        assert_eq!(
            data(run(query(1, &[A])).await)["packetClosedTimes"],
            json!([never_moved(A)])
        );
        for sensors in [&[][..], &[C]] {
            let res = run(query(2, sensors)).await;
            if scope.is_some() {
                assert_message(&res, "Forbidden");
            } else {
                data(res);
            }
        }
    }
}
