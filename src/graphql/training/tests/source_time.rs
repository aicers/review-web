//! Tests of definitions over sensors that belonged to another customer.

use super::*;
use crate::graphql::{
    run_test_support::{move_sensor, move_sensor_in_store},
    training_test_support::{host_definition, write_group_policy},
};

fn nanosecond() -> jiff::SignedDuration {
    jiff::SignedDuration::from_nanos(1)
}

/// The end of a window that is not over yet.
fn tomorrow() -> String {
    days_ago(-1)
}

impl Fixture {
    /// Returns a custom definition, whose window may be short, over `sources`
    /// from `start` to `end`, reading the Data Store of customer A.
    fn over(&self, sources: &[&str], start: &str, end: &str) -> String {
        with_window(
            &custom(&self.definition(sources, OWN_ADDRESS, "")),
            start,
            end,
        )
    }

    /// Checks that adding `definition` on `instance`, replacing `stored_name`
    /// with it and training `stored_name` with it as the stored text are each
    /// refused with `sources`, at the first of them, which is source `i`.
    async fn assert_refused(
        &self,
        instance: &ModelInstance,
        stored_name: &str,
        definition: &str,
        i: usize,
        sources: &[(&str, Option<jiff::Timestamp>)],
    ) {
        let expected = json!({
            "code": "SOURCE_OF_ANOTHER_CUSTOMER",
            "field": format!("sources[{i}]"),
            "value": sources.first().unwrap().0,
            "sources": sources.iter().map(|(source, earliest)| json!({
                "source": source,
                "earliestStart": earliest.map(|time| time.to_string()),
            })).collect::<Vec<_>>(),
        });
        let before = stored(&self.store(), stored_name).unwrap();
        for query in [
            insert(instance, "refused", definition),
            update(stored_name, definition),
        ] {
            let (message, extensions) = single_error(&self.sys(&query).await);
            assert_eq!(extensions, expected, "{message}");
            for (source, earliest) in sources {
                assert!(message.contains(source), "{message}");
                if let Some(earliest) = earliest {
                    assert!(message.contains(&earliest.to_string()), "{message}");
                }
            }
        }
        assert!(stored(&self.store(), "refused").is_none());
        assert_eq!(
            stored(&self.store(), stored_name).unwrap().definition,
            before.definition
        );

        store_text(&self.store(), stored_name, definition);
        let (_, extensions) = single_error(&self.sys(&train(stored_name)).await);
        assert_eq!(extensions, expected);
        assert_eq!(self.store().model_runs(stored_name).unwrap(), []);
        store_text(&self.store(), stored_name, &before.definition);
    }

    /// Checks that `definition` can be added on `instance`, replaced and
    /// trained.
    async fn assert_accepted(&self, instance: &ModelInstance, definition: &str) {
        self.define(instance, "accepted", definition).await;
        let res = self.sys(&update("accepted", definition)).await;
        assert_eq!(data(res), json!({ "updateTrainingDefinition": "accepted" }));
        self.train_to_completion("accepted", instance).await;
        let store = self.store();
        store.delete_model("accepted").unwrap();
        if stored(&store, "accepted").is_some() {
            store.remove_training_definition("accepted").unwrap();
        }
    }
}

#[tokio::test]
async fn a_window_before_the_move_of_a_sensor_is_refused_and_one_from_it_on_accepted() {
    let f = fixture().await;
    // B has its own sensor, which never moved, and stores a definition of it.
    let own = f.over(&[&f.sensor_b], &days_ago(14), &days_ago(7));
    f.define(&f.engine_b, "own", &own).await;
    let moved = move_sensor(&f.schema, &f.sensor_a, B).await;

    let sources: [&str; 2] = [&f.sensor_b, &f.sensor_a];
    let before = (moved - nanosecond()).to_string();
    f.assert_refused(
        &f.engine_b,
        "own",
        &f.over(&sources, &before, &tomorrow()),
        1,
        &[(&f.sensor_a, Some(moved))],
    )
    .await;
    // No start helps a window that ends before the move, or with it, also
    // before the sensor was registered.
    for end in [days_ago(7), before, moved.to_string()] {
        f.assert_refused(
            &f.engine_b,
            "own",
            &f.over(&sources, &days_ago(14), &end),
            1,
            &[(&f.sensor_a, None)],
        )
        .await;
    }
    f.assert_accepted(
        &f.engine_b,
        &f.over(&sources, &moved.to_string(), &tomorrow()),
    )
    .await;

    // A caller limited to the customer is refused alike.
    let query = insert(
        &f.engine_b,
        "refused",
        &f.over(&sources, &days_ago(1), &tomorrow()),
    );
    assert_eq!(
        single_error(&f.sec(&query, &[B]).await),
        single_error(&f.sys(&query).await)
    );
}

#[tokio::test]
async fn a_sensor_that_came_back_closes_the_time_it_was_away() {
    let f = fixture().await;
    let sources: [&str; 1] = [&f.sensor_a];
    let own = f.over(&[&f.sensor_a2], &days_ago(14), &days_ago(7));
    f.define(&f.engine_a, "own", &own).await;
    let left = move_sensor(&f.schema, &f.sensor_a, B).await;
    let back = move_sensor(&f.schema, &f.sensor_a, A).await;

    // The customer had the sensor first, so the time before its registration
    // is open too.
    let before = (left - nanosecond()).to_string();
    for end in [days_ago(7), before] {
        f.assert_accepted(&f.engine_a, &f.over(&sources, &days_ago(14), &end))
            .await;
    }
    for (end, earliest) in [
        (left.to_string(), None),
        ((back - nanosecond()).to_string(), None),
        (back.to_string(), None),
        ((back + nanosecond()).to_string(), Some(back)),
        (tomorrow(), Some(back)),
    ] {
        f.assert_refused(
            &f.engine_a,
            "own",
            &f.over(&sources, &days_ago(1), &end),
            0,
            &[(&f.sensor_a, earliest)],
        )
        .await;
    }

    let left_again = move_sensor(&f.schema, &f.sensor_a, B).await;
    let back_again = move_sensor(&f.schema, &f.sensor_a, A).await;
    for (end, earliest) in [
        ((left_again - nanosecond()).to_string(), Some(back)),
        (left_again.to_string(), None),
        (tomorrow(), Some(back_again)),
    ] {
        f.assert_refused(
            &f.engine_a,
            "own",
            &f.over(&sources, &days_ago(1), &end),
            0,
            &[(&f.sensor_a, earliest)],
        )
        .await;
    }
    f.assert_accepted(
        &f.engine_a,
        &f.over(
            &sources,
            &back.to_string(),
            &(left_again - nanosecond()).to_string(),
        ),
    )
    .await;
}

#[tokio::test]
async fn every_moved_sensor_is_named_with_its_own_time() {
    let f = fixture().await;
    let own = f.over(&[&f.sensor_b], &days_ago(14), &days_ago(7));
    f.define(&f.engine_b, "own", &own).await;
    let first = move_sensor(&f.schema, &f.sensor_a2, B).await;
    let second = move_sensor(&f.schema, &f.sensor_a, B).await;
    let sources: [&str; 3] = [&f.sensor_a, &f.sensor_b, &f.sensor_a2];
    f.assert_refused(
        &f.engine_b,
        "own",
        &f.over(&sources, &days_ago(1), &tomorrow()),
        0,
        &[(&f.sensor_a, Some(second)), (&f.sensor_a2, Some(first))],
    )
    .await;
    f.assert_refused(
        &f.engine_b,
        "own",
        &f.over(&sources, &first.to_string(), &tomorrow()),
        0,
        &[(&f.sensor_a, Some(second))],
    )
    .await;
    f.assert_accepted(
        &f.engine_b,
        &f.over(&sources, &second.to_string(), &tomorrow()),
    )
    .await;
}

#[tokio::test]
async fn a_training_is_refused_if_a_sensor_was_away_since_the_definition_was_stored() {
    let f = fixture().await;
    let text = f.over(&[&f.sensor_a], &days_ago(1), &tomorrow());
    f.define(&f.engine_a, "def", &text).await;
    // The API refuses to move a sensor a definition lists.
    move_sensor_in_store(&f.store(), &f.sensor_a, B);
    let back = move_sensor_in_store(&f.store(), &f.sensor_a, A);
    let (_, extensions) = single_error(&f.sys(&train("def")).await);
    assert_eq!(
        extensions,
        json!({
            "code": "SOURCE_OF_ANOTHER_CUSTOMER",
            "field": "sources[0]",
            "value": f.sensor_a,
            "sources": [{ "source": f.sensor_a, "earliestStart": back.to_string() }],
        })
    );
    assert_eq!(f.store().model_runs("def").unwrap(), []);
    assert_eq!(f.relay.calls(), Vec::new());
}

#[tokio::test]
async fn a_clone_is_not_checked_but_its_training_is() {
    let f = fixture().await;
    let text = f.definition(&[&f.sensor_a], OWN_ADDRESS, "");
    f.define(&f.engine_a, "src", &text).await;
    f.train_to_completion("src", &f.engine_a).await;
    // The window lies before B got `sensor_a2`.
    move_sensor(&f.schema, &f.sensor_a2, B).await;
    let query = clone(
        "src",
        "dst",
        &f.engine_b,
        (&f.server_name, OWN_ADDRESS),
        &[&f.sensor_a2],
        "",
    );
    let id = run_id(&data(f.sys(&query).await)["cloneModel"]);
    f.store()
        .complete_run(id, &f.engine_a, upload("dst", ("Multifield", "http")))
        .unwrap();
    let (_, extensions) = single_error(&f.sys(&train("dst")).await);
    assert_eq!(
        extensions,
        json!({
            "code": "SOURCE_OF_ANOTHER_CUSTOMER",
            "field": "sources[0]",
            "value": f.sensor_a2,
            "sources": [{ "source": f.sensor_a2, "earliestStart": null }],
        })
    );
}

#[tokio::test]
async fn the_check_comes_after_the_sources_and_before_the_retention() {
    let f = fixture().await;
    move_sensor(&f.schema, &f.sensor_a, B).await;
    let too_old = |sources: &[&str]| f.over(sources, &days_ago(200), &days_ago(1));
    for (sources, expected) in [
        (
            &[f.sensor_a.as_str(), &f.sensor_a2][..],
            "SOURCE_NOT_ALLOWED",
        ),
        (&[&f.sensor_a], "SOURCE_OF_ANOTHER_CUSTOMER"),
        (&[&f.sensor_b], "BOUND_VIOLATED"),
    ] {
        let res = f
            .sys(&insert(&f.engine_b, "refused", &too_old(sources)))
            .await;
        assert_eq!(code(&res), expected);
    }
}

#[tokio::test]
async fn a_definition_of_each_method_is_checked_only_for_its_network_sensors() {
    let f = fixture().await;
    let moved = move_sensor(&f.schema, &f.sensor_a, B).await;
    let prefix = |sources: &[&str]| {
        with_window(
            &prefix_definition(sources, "syslog", &f.server_name, OWN_ADDRESS, ""),
            &days_ago(1),
            &tomorrow(),
        )
    };
    let query = insert(&f.engine_b, "refused", &prefix(&[&f.logs_b, &f.sensor_a]));
    let (_, extensions) = single_error(&f.sys(&query).await);
    assert_eq!(
        extensions,
        json!({
            "code": "SOURCE_OF_ANOTHER_CUSTOMER",
            "field": "sources[1]",
            "value": f.sensor_a,
            "sources": [{ "source": f.sensor_a, "earliestStart": moved.to_string() }],
        })
    );

    // A Log Collector that moved has no history.
    let node_id = {
        let store = f.store();
        store
            .node_map()
            .iter(review_database::event::Direction::Forward, None)
            .map(Result::unwrap)
            .find(|node| node.name == "logs-a.example.com")
            .unwrap()
            .id
    };
    move_to_customer(&f.store(), node_id, B);
    f.define(&f.engine_b, "logs", &prefix(&[&f.logs_a, &f.logs_b]))
        .await;

    // A policy whose sensor was away is no network sensor.
    let policy = {
        let store = f.store();
        let generator = insert_generator_node_with(
            &store,
            "gen.example.com",
            A,
            Some(generator_config(&f.server_name)),
        );
        move_to_customer(&store, generator.node_id, B);
        move_to_customer(&store, generator.node_id, A);
        insert_assigned_policy(&store, "policy", A, &generator, PolicyShape::default())
    };
    let series = timeseries_definition(&[policy], &f.server_name, OWN_ADDRESS, "");
    f.define(
        &f.engine_a,
        "series",
        &with_window(&series, &days_ago(14), &tomorrow()),
    )
    .await;

    let group = "00000000-0000-0000-0000-000000000001";
    write_group_policy(&f.store(), A, group, "unreadable", 1);
    let host = host_definition(
        "linux",
        true,
        &format!("{{ groups = [\"{group}\"] }}"),
        &f.server_name,
        OWN_ADDRESS,
    );
    f.define(&f.engine_a, "host", &host).await;
}
