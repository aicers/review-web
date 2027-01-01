//! Stored raw-event addresses and ranked filtering.

use review_database::OutlierInfo;
use serde_json::{Value, json};

use crate::graphql::TestSchema;
use crate::graphql::model_test_support::{TestModel, data};

fn row(model_id: u32, id: i64, orig: Option<&str>, resp: Option<&str>) -> OutlierInfo {
    OutlierInfo {
        model_id,
        timestamp: 100,
        rank: id,
        id,
        sensor: "sensor".into(),
        distance: num_traits::ToPrimitive::to_f64(&id).unwrap(),
        is_saved: true,
        orig_addr: orig.map(|address| address.parse().unwrap()),
        resp_addr: resp.map(|address| address.parse().unwrap()),
    }
}

async fn ranked(schema: &TestSchema, model: u32, args: &str) -> Value {
    data(schema.execute_as_system_admin(&format!("{{rankedOutliers(modelId:{model}{args}){{totalCount nodes{{id origAddr respAddr}} pageInfo{{startCursor endCursor hasNextPage hasPreviousPage}}}}}}")).await)["rankedOutliers"].clone()
}

fn ids(value: &Value) -> Vec<&str> {
    value["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn addresses_filter_both_sides_and_combine_with_time_distance_and_cursors() {
    let schema = TestSchema::new().await;
    let model = {
        let store = schema.store();
        let model = TestModel::new("addresses", 1).replace(&store);
        for row in [
            row(model, 1, Some("192.0.2.1"), None),
            row(model, 2, None, Some("192.0.2.1")),
            row(model, 3, Some("2001:db8::1"), Some("192.0.2.9")),
            row(model, 4, Some("192.0.2.9"), Some("2001:db8::1")),
            row(model, 5, None, None),
        ] {
            store.outlier_map().insert(&row).unwrap();
        }
        model
    };
    for (address, expected) in [
        ("192.0.2.1", vec!["1", "2"]),
        ("2001:db8::1", vec!["3", "4"]),
        ("2001:0db8:0:0:0:0:0:1", vec!["3", "4"]),
        ("192.0.2.99", vec![]),
    ] {
        let result = ranked(
            &schema,
            model,
            &format!(", filter:{{ipAddress:{address:?}}}"),
        )
        .await;
        assert_eq!(ids(&result), expected);
        assert_eq!(result["totalCount"], "5");
    }
    let result = ranked(&schema,model,", filter:{ipAddress:\"192.0.2.1\", time:{start:\"1970-01-01T00:00:00.0000001Z\",end:\"1970-01-01T00:00:00.0000001Z\"},distance:{start:2,end:3}}").await;
    assert_eq!(ids(&result), ["2"]);
    assert_eq!(result["totalCount"], "5");
    // An end-only distance condition remains ignored, even with an address filter.
    let upper_only = ranked(
        &schema,
        model,
        ", filter:{ipAddress:\"192.0.2.1\",distance:{end:1}}",
    )
    .await;
    assert_eq!(ids(&upper_only), ["1", "2"]);
    assert_eq!(upper_only["totalCount"], "5");
    let outside = ranked(
        &schema,
        model,
        ", filter:{ipAddress:\"192.0.2.1\",time:{start:\"1970-01-01T00:00:00.000000101Z\"}}",
    )
    .await;
    assert_eq!(ids(&outside), Vec::<&str>::new());
    let filter = ", filter:{ipAddress:\"192.0.2.1\",distance:{start:1,end:2},time:{end:\"1970-01-01T00:00:00.0000001Z\"}}";
    let first = ranked(&schema, model, &format!("{filter},first:1")).await;
    assert_eq!(ids(&first), ["1"]);
    assert_eq!(first["pageInfo"]["hasNextPage"], true);
    let after = first["pageInfo"]["endCursor"].as_str().unwrap();
    let second = ranked(&schema, model, &format!("{filter},first:1,after:{after:?}")).await;
    assert_eq!(ids(&second), ["2"]);
    assert_eq!(second["totalCount"], "5");
    let last = ranked(&schema, model, &format!("{filter},last:1")).await;
    assert_eq!(ids(&last), ["2"]);
    assert_eq!(last["pageInfo"]["hasPreviousPage"], true);
    let before = last["pageInfo"]["startCursor"].as_str().unwrap();
    assert_eq!(
        ids(&ranked(
            &schema,
            model,
            &format!("{filter},last:1,before:{before:?}")
        )
        .await),
        ["1"]
    );
    let invalid = schema
        .execute_as_system_admin(&format!(
            "{{rankedOutliers(modelId:{model},filter:{{ipAddress:\"invalid\"}}){{totalCount}}}}"
        ))
        .await;
    assert_eq!(invalid.errors.len(), 1, "{invalid:?}");
    let all = ranked(&schema, model, "").await;
    assert_eq!(
        all["nodes"][0],
        json!({"id":"1","origAddr":"192.0.2.1","respAddr":null})
    );
    assert_eq!(
        all["nodes"][4],
        json!({"id":"5","origAddr":null,"respAddr":null})
    );
}

#[tokio::test]
async fn previous_and_saved_outliers_expose_the_stored_addresses() {
    let schema = TestSchema::new().await;
    let model = {
        let store = schema.store();
        let model = TestModel::new("history", 1).replace(&store);
        store
            .outlier_map()
            .insert(&row(model, 1, Some("2001:db8::1"), Some("192.0.2.1")))
            .unwrap();
        TestModel {
            trained_run_id: 2,
            ..TestModel::new("history", 1)
        }
        .replace(&store);
        store
            .outlier_map()
            .insert(&row(model, 2, None, Some("192.0.2.2")))
            .unwrap();
        model
    };
    let filter = ",filter:{ipAddress:\"2001:0db8:0:0:0:0:0:1\"}";
    assert_eq!(
        ids(&ranked(&schema, model, filter).await),
        Vec::<&str>::new()
    );
    let previous = ranked(&schema, model, &format!("{filter},previous:true")).await;
    assert_eq!(ids(&previous), ["1"]);
    assert_eq!(previous["totalCount"], "1");
    for (arg, expected) in [
        ("", json!({"id":"2","origAddr":null,"respAddr":"192.0.2.2"})),
        (
            ",previous:true",
            json!({"id":"1","origAddr":"2001:db8::1","respAddr":"192.0.2.1"}),
        ),
    ] {
        let result = data(
            schema
                .execute_as_system_admin(&format!(
                    "{{savedOutliers(modelId:{model}{arg}){{nodes{{id origAddr respAddr}}}}}}"
                ))
                .await,
        );
        assert_eq!(result["savedOutliers"]["nodes"], json!([expected]));
    }
}
