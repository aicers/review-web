//! Tests of detectors over sensors that belonged to another customer.

use super::*;
use crate::graphql::run_test_support::{move_sensor, move_sensor_in_store};

/// The `start` [`detector`] writes.
const START: &str = "start = \"2026-10-21T00:00:00Z\"";

fn starting(document: &str, start: &str) -> String {
    assert!(document.contains(START));
    document.replace(START, &format!("start = \"{start}\""))
}

fn before(time: jiff::Timestamp) -> String {
    (time - jiff::SignedDuration::from_nanos(1)).to_string()
}

impl Fixture {
    /// Checks that a draft save and each apply of `document` on `engine_a`
    /// are refused with `extensions`.
    async fn assert_moved(&self, document: &str, extensions: &Value) {
        assert_eq!(
            self.refused_everywhere(document).await.0,
            "SOURCE_OF_ANOTHER_CUSTOMER"
        );
        let res = self.save(&self.engine_a, Some(document)).await;
        let (_, refused) = single_error(&res);
        assert_eq!(refused, *extensions, "{document}");
        // A caller without a limit to customers is refused alike.
        let query = self.save_query(&self.engine_a, Some(document));
        assert_eq!(single_error(&self.sys(&query).await), single_error(&res));
    }
}

#[tokio::test]
async fn a_detector_that_starts_before_its_sensor_came_is_refused() {
    let f = fixture().await;
    let moved = move_sensor(&f.schema, &f.sensor_b, A).await;
    let document = f.doc("model-a", &[&f.sensor_a, &f.sensor_b], "");
    let expected = json!({
        "code": "SOURCE_OF_ANOTHER_CUSTOMER",
        "field": "detectors[0].sources[1]",
        "value": f.sensor_b,
        "detectorId": 1,
        "sources": [{ "source": f.sensor_b, "earliestStart": moved.to_string() }],
    });
    for start in ["2026-10-21T00:00:00Z", &before(moved)] {
        let document = starting(&document, start);
        f.assert_moved(&document, &expected).await;
        f.assert_moved(
            &document.replace("enabled = true", "enabled = false"),
            &expected,
        )
        .await;
    }
    f.accepted_everywhere(&starting(&document, &moved.to_string()))
        .await;
}

#[tokio::test]
async fn the_first_detector_concerned_is_named_with_all_its_moved_sensors() {
    let f = fixture().await;
    let sensor_c = insert_sensor_node(&f.store(), B, "sensor-c.example.com");
    let first = move_sensor(&f.schema, &sensor_c, A).await;
    let second = move_sensor(&f.schema, &f.sensor_b, A).await;
    let data_store = (f.server_name.as_str(), OWN_ADDRESS);
    let document = |start: &str| {
        let sources: [&str; 3] = [&f.sensor_b, &f.logs_a, &sensor_c];
        [
            detector(4, "model-a", &[&f.sensor_a, &f.logs_a], data_store, ""),
            starting(&detector(7, "model-a1", &sources, data_store, ""), start),
            starting(
                &detector(9, "prefix-a", &[&sensor_c], data_store, ""),
                start,
            ),
        ]
        .concat()
    };
    let refused = |sources: Value| {
        json!({
            "code": "SOURCE_OF_ANOTHER_CUSTOMER",
            "field": "detectors[1].sources[0]",
            "value": f.sensor_b,
            "detectorId": 7,
            "sources": sources,
        })
    };
    let of_b = json!({ "source": f.sensor_b, "earliestStart": second.to_string() });
    let of_c = json!({ "source": sensor_c, "earliestStart": first.to_string() });
    f.assert_moved(&document(&before(first)), &refused(json!([of_b, of_c])))
        .await;
    f.assert_moved(&document(&first.to_string()), &refused(json!([of_b])))
        .await;
    f.accepted_everywhere(&document(&second.to_string())).await;
}

#[tokio::test]
async fn a_stored_document_whose_sensor_was_away_is_refused_once_it_changes() {
    let f = fixture().await;
    ok(f.save(&f.engine_a, Some(&f.valid())).await);
    ok(f.apply(f.engine_a.node_id).await);
    let changed = format!("cpus = 4\n{}", f.valid());

    // Another sensor's move does not matter.
    move_sensor(&f.schema, &f.sensor_b, A).await;
    ok(f.save(&f.engine_a, Some(&changed)).await);
    ok(f.apply(f.engine_a.node_id).await);

    // The API refuses to move a sensor a detector lists.
    move_sensor_in_store(&f.store(), &f.sensor_a, B);
    let back = move_sensor_in_store(&f.store(), &f.sensor_a, A);
    let changed = changed.replace("cpus = 4", "cpus = 5");
    let res = f.save(&f.engine_a, Some(&changed)).await;
    let (_, extensions) = single_error(&res);
    assert_eq!(extensions["code"], "SOURCE_OF_ANOTHER_CUSTOMER");
    assert_eq!(
        extensions["sources"],
        json!([{ "source": f.sensor_a, "earliestStart": back.to_string() }])
    );
    ok(
        f.save(&f.engine_a, Some(&starting(&changed, &back.to_string())))
            .await,
    );
}

#[tokio::test]
async fn a_detector_over_policies_endpoints_or_log_collectors_is_not_checked() {
    use crate::graphql::training_test_support::{host_definition, write_group_policy};
    const GROUP: &str = "00000000-0000-0000-0000-000000000001";
    let f = fixture().await;

    let logs = f.source_node(&f.logs_a);
    for customer_id in [B, A] {
        let mut profile = logs.profile.clone();
        profile.as_mut().unwrap().customer_id = customer_id;
        f.set_profiles(logs.id, profile.clone(), profile);
    }
    f.accepted_everywhere(&f.doc("prefix-a", &[&f.logs_a], ""))
        .await;

    // The policies read `sensor_a`, which was away.
    move_sensor_in_store(&f.store(), &f.sensor_a, B);
    move_sensor_in_store(&f.store(), &f.sensor_a, A);
    let policies = f.tls_policies();
    f.accepted_everywhere(&f.doc(SERIES_MODEL, &[&policies.custom], ""))
        .await;

    TestModel {
        instance: f.engine_a.clone(),
        raw_event_kind: "process_create",
        trained_definition: host_definition(
            "windows",
            true,
            "\"all\"",
            &f.server_name,
            OWN_ADDRESS,
        ),
        ..TestModel::new("host-a", A)
    }
    .replace(&f.store());
    write_group_policy(&f.store(), A, GROUP, "unreadable", 1);
    f.accepted_everywhere(&f.doc("host-a", &[], "").replace(
        "sources = []",
        &format!("endpoint_scope = {{ groups = [\"{GROUP}\"] }}"),
    ))
    .await;
}
