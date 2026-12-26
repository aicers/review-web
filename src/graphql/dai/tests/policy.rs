//! The site condition on time series generation policies: a policy reads
//! the sensors of one site.

use serde_json::{Value, json};

use super::{CUSTOMER, MINUTE, after, code, data, extension, refused, sensor};
use crate::graphql::TestSchema;
use crate::graphql::time_series_generation_test_support::{
    PolicyShape, insert_internal_network, insert_policy, insert_shaped_policy,
};

fn sensor_list(sensors: &[&str]) -> String {
    format!("{sensors:?}")
}

fn insert(name: &str, sensors: &[&str]) -> String {
    format!(
        r#"mutation {{
            insertTimeSeriesGenerationPolicy(
                customerId: "{CUSTOMER}", name: "{name}", rawEventKind: CONN, measure: COUNT,
                groupByUnit: IP, counterpartScope: ANY, slotSize: FIFTEEN_MINUTES,
                windowSize: ONE_DAY, utcOffset: 0, sensors: {}
            )
        }}"#,
        sensor_list(sensors)
    )
}

fn insert_from_type(name: &str, sensors: &[&str]) -> String {
    format!(
        r#"mutation {{
            insertTimeSeriesGenerationPolicyFromType(
                customerId: "{CUSTOMER}", name: "{name}",
                timeSeriesType: {{ id: "server_daily_tls", version: "1" }},
                sensors: {}, utcOffset: 0
            )
        }}"#,
        sensor_list(sensors)
    )
}

fn policy_input(name: &str, sensors: &[&str]) -> String {
    format!(
        r#"{{
            name: "{name}", rawEventKind: CONN, measure: COUNT, groupByUnit: IP,
            counterpartScope: ANY, slotSize: FIFTEEN_MINUTES, windowSize: ONE_DAY,
            utcOffset: 0, sensors: {}
        }}"#,
        sensor_list(sensors)
    )
}

fn update(id: u32, name: &str, old: &[&str], new: &[&str]) -> String {
    format!(
        r#"mutation {{ updateTimeSeriesGenerationPolicy(id: "{id}", old: {}, new: {}) }}"#,
        policy_input(name, old),
        policy_input(name, new)
    )
}

fn create_site(name: &str, sensors: &[&str]) -> String {
    format!(
        r#"mutation {{ createDaiSite(customerId: "{CUSTOMER}", name: "{name}", sensors: {}) {{ token }} }}"#,
        sensor_list(sensors)
    )
}

fn update_site(token: &str, name: &str, sensors: &[&str]) -> String {
    format!(
        r#"mutation {{ updateDaiSite(customerId: "{CUSTOMER}", token: "{token}", name: "{name}", sensors: {}) {{ token }} }}"#,
        sensor_list(sensors)
    )
}

/// Returns the stored policies of the store, as (name, sensors).
fn policies(schema: &TestSchema) -> Vec<(String, Vec<String>)> {
    use review_database::{Iterable, event::Direction};

    schema
        .store()
        .time_series_generation_policy_map()
        .iter(Direction::Forward, None)
        .map(|policy| {
            let policy = policy.unwrap();
            (policy.name, policy.sensors)
        })
        .collect()
}

/// Returns the sorted site tokens of a policy refusal.
fn expected_sites(mut sites: Vec<(String, Vec<String>)>) -> Value {
    sites.sort_unstable();
    json!(sites.into_iter().map(|(site, _)| site).collect::<Vec<_>>())
}

#[tokio::test]
async fn a_policy_whose_sensors_span_two_sites_is_refused_with_the_sites() {
    let schema = TestSchema::new().await;
    let (a, b, c, draft) = {
        let store = schema.store();
        let a = sensor(&store, "a.example.com", CUSTOMER);
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let c = sensor(&store, "c.example.com", CUSTOMER);
        insert_internal_network(&store, CUSTOMER);
        let draft = insert_policy(&store, "draft", CUSTOMER, &a);
        (a, b, c, draft)
    };
    let north = data(&schema, &create_site("North", &[&a])).await["createDaiSite"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let south = data(&schema, &create_site("South", &[&c, &b])).await["createDaiSite"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = policies(&schema);
    let sites = expected_sites(vec![
        (north.clone(), vec![a.clone()]),
        (south.clone(), vec![c.clone(), b.clone()]),
    ]);

    // The policy lists the sensors of the second site out of order.
    let sensors = [c.as_str(), a.as_str(), b.as_str()];
    for mutation in [
        insert("custom", &sensors),
        insert_from_type("typed", &sensors),
        update(draft, "draft", &[&a], &sensors),
    ] {
        let error = refused(&schema, &mutation).await;
        assert_eq!(
            code(&error).as_deref(),
            Some("POLICY_SITE_REQUIRED"),
            "{mutation}"
        );
        assert_eq!(extension(&error, "sites"), sites, "{mutation}");
        assert!(
            error.message.contains("more than one site"),
            "{}",
            error.message
        );
    }
    assert_eq!(policies(&schema), stored);

    // A policy over the sensors of one site is stored.
    data(&schema, &insert("south", &[&c, &b])).await;
    data(&schema, &update(draft, "draft", &[&a], &[&a])).await;
}

#[tokio::test]
async fn a_site_change_that_would_break_a_policy_is_refused_with_the_policies() {
    let schema = TestSchema::new().await;
    let (a, b, both, again) = {
        let store = schema.store();
        let a = sensor(&store, "a.example.com", CUSTOMER);
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let both = stored_policy(&store, "both", &[&a, &b]);
        let again = stored_policy(&store, "again", &[&b, &a]);
        insert_policy(&store, "single", CUSTOMER, &a);
        (a, b, both, again)
    };
    let breaks = json!([
        { "id": both.to_string(), "name": "both" },
        { "id": again.to_string(), "name": "again" },
    ]);

    // Storing the policies created the default site.
    let stored = schema.store().dai_sites(CUSTOMER).unwrap();
    assert!(stored.iter().all(|site| site.is_default), "{stored:?}");
    let error = refused(&schema, &create_site("North", &[&a])).await;
    assert_eq!(code(&error).as_deref(), Some("SITE_CHANGE_BREAKS_POLICY"));
    assert_eq!(extension(&error, "policies"), breaks);
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), stored);

    let north = data(&schema, &create_site("North", &[])).await["createDaiSite"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = schema.store().dai_sites(CUSTOMER).unwrap();
    let error = refused(&schema, &update_site(&north, "North", &[&b])).await;
    assert_eq!(code(&error).as_deref(), Some("SITE_CHANGE_BREAKS_POLICY"));
    assert_eq!(extension(&error, "policies"), breaks);
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), stored);

    // Both sensors may move together.
    data(&schema, &update_site(&north, "North", &[&a, &b])).await;
}

/// Stores a draft policy `name` of [`CUSTOMER`] reading `sensors`, and
/// returns its id.
fn stored_policy(store: &review_database::Store, name: &str, sensors: &[&str]) -> u32 {
    insert_shaped_policy(store, name, CUSTOMER, sensors, PolicyShape::default())
}

/// A newly saved policy selects from the latest stored site table, including
/// assignments that take effect at the next boundary.
#[tokio::test]
async fn a_new_policy_uses_the_latest_site_assignment() {
    let schema = TestSchema::new().await;
    let (a, b) = {
        let store = schema.store();
        insert_internal_network(&store, CUSTOMER);
        (
            sensor(&store, "a.example.com", CUSTOMER),
            sensor(&store, "b.example.com", CUSTOMER),
        )
    };
    let north = data(&schema, &create_site("North", &[&a])).await["createDaiSite"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let schema = after(schema, 10 * MINUTE).await;
    data(&schema, &update_site(&north, "North", &[&a, &b])).await;
    let id = data(&schema, &insert("both", &[&a, &b])).await["insertTimeSeriesGenerationPolicy"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        schema
            .store()
            .time_series_generation_policy_map()
            .get_by_id(id)
            .unwrap()
            .unwrap()
            .site,
        north
    );
    assert_eq!(policies(&schema), [("both".to_string(), vec![a, b])]);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Exercises site refusals and successive updates of one policy.
async fn explicit_policy_sites_and_omitted_update_sites_are_checked_by_kind() {
    let schema = TestSchema::new().await;
    let (a, b) = {
        let store = schema.store();
        insert_internal_network(&store, CUSTOMER);
        (
            sensor(&store, "a.example.com", CUSTOMER),
            sensor(&store, "b.example.com", CUSTOMER),
        )
    };
    let north = data(&schema, &create_site("North", &[&a])).await["createDaiSite"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let south = data(&schema, &create_site("South", &[&b])).await["createDaiSite"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    data(&schema, &format!(r#"mutation {{ updateDaiSite(customerId: "{CUSTOMER}", token: "{south}", name: "South", sensors: [{b:?}], channels: [{{ sensor: {a:?}, inputPort: "port" }}]) {{ token }} }}"#)).await;
    let with_site = |input: &str, site: &str| {
        input.replacen("sensors:", &format!("site: {site:?}, sensors:"), 1)
    };
    let id: u32 = data(&schema, &with_site(&insert("draft", &[&a]), &north)).await["insertTimeSeriesGenerationPolicy"].as_str().unwrap().parse().unwrap();
    let before = schema
        .store()
        .time_series_generation_policy_map()
        .get_by_id(id)
        .unwrap()
        .unwrap();
    let wrong_old = with_site(&policy_input("draft", &[&a]), &south);
    let new = policy_input("renamed", &[&a]);
    let error = refused(
        &schema,
        &format!(
            r#"mutation {{ updateTimeSeriesGenerationPolicy(id: "{id}", old: {wrong_old}, new: {new}) }}"#
        ),
    )
    .await;
    crate::graphql::store_failure::test_support::assert_fixed_answer(std::slice::from_ref(&error));
    assert_eq!(
        schema
            .store()
            .time_series_generation_policy_map()
            .get_by_id(id)
            .unwrap()
            .unwrap(),
        before
    );
    let c = sensor(&schema.store(), "c.example.com", CUSTOMER);
    for (site, expected, faulty) in [
        (None, "POLICY_SITE_REQUIRED", None),
        (Some("nosuchst"), "POLICY_SITE_UNKNOWN", None),
        (
            Some(south.as_str()),
            "POLICY_SENSORS_NOT_IN_SITE",
            Some("missing"),
        ),
    ] {
        // A sensor with no records in South is rejected there.
        let sensors = if faulty.is_some() {
            vec![c.as_str(), b.as_str()]
        } else {
            vec![a.as_str()]
        };
        let mutations = [
            insert("custom", &sensors),
            insert_from_type("typed", &sensors),
            format!(
                r#"mutation {{ updateTimeSeriesGenerationPolicy(id: "{id}", old: {}, new: {}) }}"#,
                policy_input("draft", &[&a]),
                policy_input("draft", &sensors)
            ),
        ];
        for (index, mutation) in mutations.into_iter().enumerate() {
            let mutation = if let Some(site) = site {
                if index == 2 {
                    mutation.replacen("new: {", &format!("new: {{ site: {site:?},"), 1)
                } else {
                    with_site(&mutation, site)
                }
            } else {
                mutation
            };
            // Unchanged sensors with no site keep the draft's site.
            if site.is_none() && index == 2 {
                continue;
            }
            let error = refused(&schema, &mutation).await;
            assert_eq!(
                code(&error).as_deref(),
                Some(expected),
                "{mutation}: {error:?}"
            );
            if let Some(site) = site {
                assert_eq!(extension(&error, "site"), site);
            } else {
                let mut sites = vec![north.clone(), south.clone()];
                sites.sort_unstable();
                assert_eq!(extension(&error, "sites"), json!(sites));
            }
            if faulty.is_some() {
                assert_eq!(extension(&error, "sensors"), json!([c]));
            }
            assert_eq!(
                schema
                    .store()
                    .time_series_generation_policy_map()
                    .get_by_id(id)
                    .unwrap()
                    .unwrap(),
                before
            );
        }
    }
    // Both insertion paths accept a non-default site, including a sensor
    // present only through its channel there.
    data(
        &schema,
        &with_site(&insert_from_type("typed", &[&a, &b]), &south),
    )
    .await;
    let old = policy_input("draft", &[&a]);
    let new = with_site(&policy_input("draft", &[&a]), &south);
    data(
        &schema,
        &format!(
            r#"mutation {{ updateTimeSeriesGenerationPolicy(id: "{id}", old: {old}, new: {new}) }}"#
        ),
    )
    .await;
    data(&schema, &update(id, "draft", &[&a], &[&a])).await;
    assert_eq!(
        schema
            .store()
            .time_series_generation_policy_map()
            .get_by_id(id)
            .unwrap()
            .unwrap()
            .site,
        south
    );
    // Omitted new site with changed sensors is inferred; old can specify it.
    let old = with_site(&policy_input("draft", &[&a]), &south);
    let new = policy_input("draft", &[&b]);
    data(
        &schema,
        &format!(
            r#"mutation {{ updateTimeSeriesGenerationPolicy(id: "{id}", old: {old}, new: {new}) }}"#
        ),
    )
    .await;
    data(
        &schema,
        &format!(r#"mutation {{ fixTimeSeriesGenerationPolicy(id: "{id}") }}"#),
    )
    .await;
    let old = policy_input("draft", &[&b]);
    let new = policy_input("renamed", &[&b]);
    data(
        &schema,
        &format!(
            r#"mutation {{ updateTimeSeriesGenerationPolicy(id: "{id}", old: {old}, new: {new}) }}"#
        ),
    )
    .await;
    let old = policy_input("renamed", &[&b]);
    let new = with_site(&old, &north);
    let error = refused(
        &schema,
        &format!(
            r#"mutation {{ updateTimeSeriesGenerationPolicy(id: "{id}", old: {old}, new: {new}) }}"#
        ),
    )
    .await;
    assert!(error.message.contains("fixed policy"), "{error:?}");
    let query = format!(r#"{{ timeSeriesGenerationPolicy(id: "{id}") {{ name site }} }}"#);
    assert_eq!(
        data(&schema, &query).await["timeSeriesGenerationPolicy"],
        json!({"name": "renamed", "site": south})
    );
}
