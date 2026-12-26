//! Channel sites and policy effects through the GraphQL API.

use serde_json::{Value, json};

use super::{
    CUSTOMER, OTHER, SLOT, code, data, data_at, default_site, extension, refused, rfc3339, sensor,
    wall_clock,
};
use crate::graphql::TestSchema;
use crate::graphql::time_series_generation_test_support::{
    PolicyShape, insert_internal_network, insert_shaped_policy,
};

fn channel(sensor: &str, port: &str, vlan: Option<i32>) -> String {
    let vlan = vlan.map_or_else(|| "null".to_string(), |vlan| vlan.to_string());
    format!("{{ sensor: {sensor:?}, inputPort: {port:?}, channelVlan: {vlan} }}")
}

fn create(name: &str, sensors: &[&str], channels: &str) -> String {
    format!(
        r#"mutation {{ createDaiSite(customerId: "{CUSTOMER}", name: {name:?}, sensors: {sensors:?}, channels: {channels}) {{ token sensors channels {{ sensor inputPort channelVlan }} }} }}"#
    )
}

fn update(token: &str, fields: &str) -> String {
    format!(
        r#"mutation {{ updateDaiSite(customerId: "{CUSTOMER}", token: {token:?}, {fields}) {{ token sensors channels {{ sensor inputPort channelVlan }} }} }}"#
    )
}

fn check(fields: &str) -> String {
    format!(
        r#"{{ daiSiteChangeCheck(customerId: "{CUSTOMER}", {fields}) {{ following {{ id name site }} countChanging {{ id name }} blocking {{ id name }} }} }}"#
    )
}

fn site_token(created: &Value) -> String {
    created["createDaiSite"]["token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Checks the lifecycle of the same channel list.
async fn channel_lists_default_site_and_transfers_work_with_dai_off() {
    let schema = TestSchema::new().await;
    let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
    let b = sensor(&schema.store(), "b.example.com", CUSTOMER);
    assert!(
        !schema
            .store()
            .dai_settings(CUSTOMER)
            .unwrap()
            .device_account_identification
    );
    let tagged = channel(&a, "port", Some(12));
    let untagged = channel(&a, "port", None);
    let channels = format!("[{tagged}, {untagged}]");
    let north = site_token(&data(&schema, &create("North", &[&a], &channels)).await);
    let default = default_site(&schema.store(), CUSTOMER);
    for fields in [
        format!("name: \"North\", sensors: [{a:?}]"),
        format!("name: \"North\", sensors: [{a:?}], channels: null"),
    ] {
        assert_eq!(
            data(&schema, &update(&north, &fields)).await["updateDaiSite"]["channels"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    let query = format!(
        r#"{{ daiSites(customerId: "{CUSTOMER}") {{ token channels {{ sensor inputPort channelVlan }} }} }}"#
    );
    let sites = data(&schema, &query).await;
    assert_eq!(
        sites["daiSites"]
            .as_array()
            .unwrap()
            .iter()
            .find(|site| site["token"] == north)
            .unwrap()["channels"],
        json!([
            {"sensor": a, "inputPort": "port", "channelVlan": 12},
            {"sensor": a, "inputPort": "port", "channelVlan": null}
        ])
    );
    for fields in ["channels: null", "channels: []"] {
        let result = data(&schema, &update(&default, fields)).await;
        assert_eq!(result["updateDaiSite"]["sensors"], json!([b]));
    }
    data(
        &schema,
        &update(&default, &format!("channels: [{untagged}]")),
    )
    .await;
    let expected = json!([{"sensor": a, "inputPort": "port", "channelVlan": null}]);
    for fields in ["", "channels: null"] {
        let result = data(&schema, &update(&default, fields)).await;
        assert_eq!(result["updateDaiSite"]["channels"], expected);
        assert_eq!(result["updateDaiSite"]["sensors"], json!([b]));
    }
    let cleared = data(&schema, &update(&default, "channels: []")).await;
    assert_eq!(cleared["updateDaiSite"]["channels"], json!([]));
    data(
        &schema,
        &update(&default, &format!("channels: [{untagged}]")),
    )
    .await;
    let south = site_token(&data(&schema, &create("South", &[&b], "null")).await);
    // One write takes a sensor and channels from both a named and default site.
    data(
        &schema,
        &update(
            &south,
            &format!("name: \"South\", sensors: [{a:?}, {b:?}], channels: {channels}"),
        ),
    )
    .await;
    {
        let store = schema.store();
        assert_eq!(
            store
                .dai_site(CUSTOMER, &default)
                .unwrap()
                .unwrap()
                .channels,
            Vec::<review_database::ChannelMember>::new()
        );
        assert_eq!(
            store.dai_site(CUSTOMER, &north).unwrap().unwrap().channels,
            Vec::<review_database::ChannelMember>::new()
        );
        assert_eq!(
            store
                .dai_site(CUSTOMER, &south)
                .unwrap()
                .unwrap()
                .channels
                .len(),
            2
        );
    }
    data(
        &schema,
        &update(&south, "name: \"South\", sensors: [], channels: []"),
    )
    .await;
    assert_eq!(
        schema
            .store()
            .dai_site(CUSTOMER, &south)
            .unwrap()
            .unwrap()
            .channels,
        Vec::<review_database::ChannelMember>::new()
    );
    for fields in ["channels: []", "name: \"South\"", "sensors: []"] {
        let error = refused(&schema, &update(&south, fields)).await;
        assert!(error.message.contains("name and sensors"), "{error:?}");
        let checked = refused(&schema, &check(&format!("token: {south:?}, {fields}"))).await;
        assert_eq!(error.message, checked.message);
    }
    for fields in ["name: \"Main\"", "sensors: []"] {
        assert!(
            refused(&schema, &update(&default, fields))
                .await
                .message
                .contains("default site")
        );
    }
}

#[tokio::test]
async fn invalid_channels_refuse_checks_and_writes_without_changes() {
    let schema = TestSchema::new().await;
    let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
    let other = sensor(&schema.store(), "other.example.com", OTHER);
    let north = site_token(&data(&schema, &create("North", &[], "[]")).await);
    let default = default_site(&schema.store(), CUSTOMER);
    let stored = schema.store().dai_sites(CUSTOMER).unwrap();
    let tagged = channel(&a, "port", Some(1));
    let mut bad: Vec<_> = [-1, 0, 4095, 70000]
        .into_iter()
        .map(|vlan| (format!("[{}]", channel(&a, "port", Some(vlan))), Some(vlan)))
        .collect();
    bad.extend([
        (format!("[{}]", channel(&a, "", None)), None),
        (format!("[{tagged}, {tagged}]"), None),
        (format!("[{}]", channel(&other, "port", None)), None),
    ]);
    for (channels, invalid_vlan) in bad {
        for (write, proposed) in [
            (
                create("New", &[], &channels),
                check(&format!("name: \"New\", sensors: [], channels: {channels}")),
            ),
            (
                update(
                    &north,
                    &format!("name: \"North\", sensors: [], channels: {channels}"),
                ),
                check(&format!(
                    "token: {north:?}, name: \"North\", sensors: [], channels: {channels}"
                )),
            ),
            (
                update(&default, &format!("channels: {channels}")),
                check(&format!("token: {default:?}, channels: {channels}")),
            ),
        ] {
            let error = refused(&schema, &write).await;
            assert!(
                error.message.contains(&a) || error.message.contains(&other),
                "{error:?}"
            );
            let checked = refused(&schema, &proposed).await;
            assert_eq!(error.message, checked.message);
            if let Some(vlan) = invalid_vlan {
                for refusal in [&error, &checked] {
                    assert_eq!(code(refusal).as_deref(), Some("CHANNEL_VLAN_OUT_OF_RANGE"));
                    assert_eq!(
                        extension(refusal, "member"),
                        json!({"sensor": a, "inputPort": "port", "channelVlan": vlan})
                    );
                    assert!(refusal.message.contains("1 through 4094"), "{refusal:?}");
                }
            }
            assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), stored);
        }
    }
    for fields in ["sensors: []", "name: \"New\""] {
        refused(&schema, &check(fields)).await;
    }
    let bad_name = "name: \"bad|name\", sensors: []";
    assert!(
        refused(&schema, &check(bad_name))
            .await
            .message
            .contains("site name")
    );
    crate::graphql::customer_deletion_guard::test_support::put_running_job(
        &schema.store(),
        CUSTOMER,
        &[],
    );
    assert_eq!(
        code(&refused(&schema, &check("name: \"New\", sensors: []")).await).as_deref(),
        Some("CUSTOMER_DELETION_IN_PROGRESS")
    );
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), stored);
}

#[tokio::test]
async fn checks_report_following_count_changing_and_blocking_policies_without_writing() {
    let schema = TestSchema::new().await;
    let (a, b, c, following, blocking, changing) = {
        let store = schema.store();
        let a = sensor(&store, "a.example.com", CUSTOMER);
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let c = sensor(&store, "c.example.com", CUSTOMER);
        insert_internal_network(&store, CUSTOMER);
        let policy = |name, sensors: &[&str]| {
            insert_shaped_policy(&store, name, CUSTOMER, sensors, PolicyShape::default())
        };
        let following = policy("following", &[&a]);
        let blocking = policy("blocking", &[&a, &b]);
        let changing = policy("changing", &[&c]);
        (a, b, c, following, blocking, changing)
    };
    let channels = format!("[{}]", channel(&c, "port", None));
    let fields = format!("name: \"North\", sensors: [{a:?}], channels: {channels}");
    let before = schema.store().dai_sites(CUSTOMER).unwrap();
    let before_policy = schema
        .store()
        .time_series_generation_policy_map()
        .get_by_id(following)
        .unwrap()
        .unwrap();
    let expected = json!({"following": [{"id": following.to_string(), "name": "following", "site": null}], "blocking": [{"id": blocking.to_string(), "name": "blocking"}], "countChanging": [{"id": changing.to_string(), "name": "changing"}]});
    assert_eq!(
        data(&schema, &check(&fields)).await["daiSiteChangeCheck"],
        expected
    );
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), before);
    assert_eq!(
        schema
            .store()
            .time_series_generation_policy_map()
            .get_by_id(following)
            .unwrap()
            .unwrap(),
        before_policy
    );
    let error = refused(&schema, &create("North", &[&a], &channels)).await;
    assert_eq!(code(&error).as_deref(), Some("SITE_CHANGE_BREAKS_POLICY"));
    assert_eq!(extension(&error, "policies"), expected["blocking"]);
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), before);
    data(
        &schema,
        &format!(r#"mutation {{ removeTimeSeriesGenerationPolicies(ids: ["{blocking}"]) }}"#),
    )
    .await;
    let north = site_token(&data(&schema, &create("North", &[&a], &channels)).await);
    assert_eq!(
        schema
            .store()
            .time_series_generation_policy_map()
            .get_by_id(following)
            .unwrap()
            .unwrap()
            .site,
        north
    );
    // Moving back to default is a following result for an existing/default site.
    let default = default_site(&schema.store(), CUSTOMER);
    let fields = format!("token: {north:?}, name: \"North\", sensors: [], channels: []");
    let checked = data(&schema, &check(&fields)).await;
    assert_eq!(
        checked["daiSiteChangeCheck"]["following"],
        json!([{"id": following.to_string(), "name": "following", "site": default}])
    );
    data(
        &schema,
        &update(&north, "name: \"North\", sensors: [], channels: []"),
    )
    .await;
    let fields = format!(
        "token: {default:?}, channels: [{0}]",
        channel(&b, "port", None)
    );
    let checked = data(&schema, &check(&fields)).await;
    assert_eq!(
        checked["daiSiteChangeCheck"],
        json!({"following": [], "blocking": [], "countChanging": []})
    );
    data(
        &schema,
        &update(
            &default,
            &format!("channels: [{}]", channel(&b, "port", None)),
        ),
    )
    .await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Compares each policy effect with the subsequent write for both kinds of existing site.
async fn checks_of_named_and_default_sites_match_the_write_and_order_policies_by_id() {
    for use_default in [false, true] {
        let schema = TestSchema::new().await;
        let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
        let b = sensor(&schema.store(), "b.example.com", CUSTOMER);
        let c = sensor(&schema.store(), "c.example.com", CUSTOMER);
        insert_internal_network(&schema.store(), CUSTOMER);
        data(&schema, &create("South", &[&a, &b, &c], "[]")).await;
        let moved = format!(
            "[{}, {}]",
            channel(&a, "port", None),
            channel(&c, "port", None)
        );
        let channels = format!(
            "[{}, {}, {}, {}]",
            channel(&a, "port", None),
            channel(&b, "port", None),
            channel(&c, "port", None),
            channel(&c, "retained", None)
        );
        let north = site_token(&data(&schema, &create("North", &[], &channels)).await);
        let target = if use_default {
            default_site(&schema.store(), CUSTOMER)
        } else {
            site_token(&data(&schema, &create("West", &[], "[]")).await)
        };
        let mut ids = Vec::new();
        // Names deliberately disagree with creation/id order.
        for (name, sensors) in [
            ("z-follow", vec![a.as_str()]),
            ("a-follow", vec![a.as_str()]),
            ("blocking", vec![a.as_str(), b.as_str()]),
            ("changing", vec![c.as_str()]),
        ] {
            let mutation = format!(
                r#"mutation {{ insertTimeSeriesGenerationPolicy(customerId: "{CUSTOMER}", name: {name:?}, rawEventKind: CONN, measure: COUNT, groupByUnit: IP, counterpartScope: ANY, slotSize: FIFTEEN_MINUTES, windowSize: ONE_DAY, utcOffset: 0, site: {north:?}, sensors: {sensors:?}) }}"#
            );
            let id: u32 = data(&schema, &mutation).await["insertTimeSeriesGenerationPolicy"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            ids.push(id);
        }
        let fields = if use_default {
            format!("channels: {moved}")
        } else {
            format!("name: \"West\", sensors: [], channels: {moved}")
        };
        let query = check(&format!("token: {target:?}, {fields}"));
        let snapshot = || {
            let store = schema.store();
            ids.iter()
                .map(|id| {
                    store
                        .time_series_generation_policy_map()
                        .get_by_id(*id)
                        .unwrap()
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let before_sites = schema.store().dai_sites(CUSTOMER).unwrap();
        let before_policies = snapshot();
        let before_epoch = schema.store().dai_sensor_config_epoch(&a).unwrap();
        let expected = json!({
            "following": [
                {"id": ids[0].to_string(), "name": "z-follow", "site": target},
                {"id": ids[1].to_string(), "name": "a-follow", "site": target}
            ],
            "blocking": [{"id": ids[2].to_string(), "name": "blocking"}],
            "countChanging": [{"id": ids[3].to_string(), "name": "changing"}]
        });
        assert_eq!(data(&schema, &query).await["daiSiteChangeCheck"], expected);
        assert_eq!(
            schema.store().dai_sensor_config_epoch(&a).unwrap(),
            before_epoch
        );
        let error = refused(&schema, &update(&target, &fields)).await;
        assert_eq!(code(&error).as_deref(), Some("SITE_CHANGE_BREAKS_POLICY"));
        assert_eq!(extension(&error, "policies"), expected["blocking"]);
        assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), before_sites);
        assert_eq!(snapshot(), before_policies);
        data(
            &schema,
            &format!(
                r#"mutation {{ removeTimeSeriesGenerationPolicies(ids: ["{}"]) }}"#,
                ids[2]
            ),
        )
        .await;
        let checked = data(&schema, &query).await;
        assert_eq!(
            checked["daiSiteChangeCheck"]["following"],
            expected["following"]
        );
        assert_eq!(
            checked["daiSiteChangeCheck"]["countChanging"],
            expected["countChanging"]
        );
        assert_eq!(checked["daiSiteChangeCheck"]["blocking"], json!([]));
        data(&schema, &update(&target, &fields)).await;
        for id in &ids[..2] {
            let policy = schema
                .store()
                .time_series_generation_policy_map()
                .get_by_id(*id)
                .unwrap()
                .unwrap();
            assert_eq!(policy.site, target);
            assert_eq!(policy.site_history.last().unwrap().site, target);
        }
        let changing = schema
            .store()
            .time_series_generation_policy_map()
            .get_by_id(ids[3])
            .unwrap()
            .unwrap();
        assert_eq!(changing, before_policies[3]);
    }
}

#[tokio::test]
async fn channel_resolution_keeps_sites_separate_with_dai_on_and_off() {
    let schema = TestSchema::new().await;
    let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
    insert_internal_network(&schema.store(), CUSTOMER);
    let tagged = channel(&a, "port", Some(20));
    let untagged = channel(&a, "port", None);
    let created = data(&schema, &create("North", &[], &format!("[{tagged}]"))).await;
    let north = site_token(&created);
    let default = default_site(&schema.store(), CUSTOMER);
    let now = wall_clock() + 2 * SLOT;
    for enabled in [true, false] {
        super::resolve::set_enabled(&schema.store(), enabled);
        let item =
            |fields: &str| format!(r#"{{ ip: "10.0.0.1", at: "{}", {fields} }}"#, rfc3339(now));
        let mut items = vec![
            item(&format!("channels: [{tagged}]")),
            item(&format!("channels: [{untagged}]")),
            item(&format!("channels: [{tagged}, {untagged}]")),
            item(&format!("sensors: [{a:?}]")),
        ];
        for vlan in [-1, 70000] {
            items.push(item(&format!(
                "channels: [{}]",
                channel(&a, "port", Some(vlan))
            )));
        }
        for fields in [
            format!("site: {north:?}, channels: [{tagged}]"),
            format!("sensors: [{a:?}], channels: [{tagged}]"),
            format!("site: {north:?}, sensors: [{a:?}]"),
            format!("site: {north:?}, sensors: [{a:?}], channels: [{tagged}]"),
        ] {
            items.push(item(&fields));
        }
        items.extend([
            item(&format!("channels: [{}]", channel(&a, "", Some(4095)))),
            item(&format!("site: {north:?}, sensors: [], channels: []")),
            item(&format!("sensors: [{a:?}], channels: []")),
            item("sensors: [], channels: []"),
        ]);
        for vlan in [0, 65535] {
            items.push(item(&format!(
                "channels: [{}]",
                channel(&a, "port", Some(vlan))
            )));
        }
        let value = data_at(
            &schema,
            &super::resolve::resolve(CUSTOMER, &items, true),
            now,
        )
        .await;
        let answers = value["daiResolve"].as_array().unwrap();
        assert_eq!(answers[0]["subjectId"], format!("ip:{north}/10.0.0.1"));
        assert_eq!(answers[1]["subjectId"], format!("ip:{default}/10.0.0.1"));
        for (index, expected) in [
            (2, "SITE_AMBIGUOUS"),
            (3, "SITE_AMBIGUOUS"),
            (4, "INVALID_CHANNEL"),
            (5, "INVALID_CHANNEL"),
            (6, "SITE_AND_SENSORS"),
            (7, "SITE_AND_SENSORS"),
            (8, "SITE_AND_SENSORS"),
            (9, "SITE_AND_SENSORS"),
            (12, "SITE_AMBIGUOUS"),
            (13, "SITE_REQUIRED"),
        ] {
            assert_eq!(answers[index]["code"], expected, "{enabled}: {answers:?}");
        }
        for answer in &answers[4..6] {
            assert_eq!(
                answer["message"],
                "channelVlan must be from 0 through 65535"
            );
        }
        assert_eq!(answers[10]["site"], default);
        assert_eq!(answers[11]["site"], north);
        for answer in &answers[14..] {
            assert_eq!(answer["site"], default);
        }
        if !enabled {
            for index in [0, 1, 10, 11] {
                assert_eq!(answers[index]["kind"], "IP_SUBJECT");
                assert_eq!(answers[index]["deviceIds"], json!([]));
            }
        }
    }
}

#[tokio::test]
async fn resolve_selector_combinations_treat_null_and_empty_lists_as_absent() {
    let schema = TestSchema::new().await;
    let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
    insert_internal_network(&schema.store(), CUSTOMER);
    let tagged = channel(&a, "port", Some(20));
    let north = site_token(&data(&schema, &create("North", &[], &format!("[{tagged}]"))).await);
    let now = wall_clock() + 2 * SLOT;
    let mut items = Vec::new();
    let mut expected = Vec::new();
    for site in [
        String::new(),
        "site: null".to_string(),
        format!("site: {north:?}"),
    ] {
        for sensors in [
            String::new(),
            "sensors: null".to_string(),
            "sensors: []".to_string(),
            format!("sensors: [{a:?}]"),
        ] {
            for channels in [
                String::new(),
                "channels: null".to_string(),
                "channels: []".to_string(),
                format!("channels: [{tagged}]"),
            ] {
                let has_site = site.contains(&north);
                let has_sensors = sensors.contains(&a);
                let has_channels = channels.contains(&a);
                let count =
                    usize::from(has_site) + usize::from(has_sensors) + usize::from(has_channels);
                let code = if count > 1 {
                    Some("SITE_AND_SENSORS")
                } else if has_sensors {
                    Some("SITE_AMBIGUOUS")
                } else if count == 0 {
                    Some("SITE_REQUIRED")
                } else {
                    None
                };
                items.push(format!(
                    r#"{{ ip: "10.0.0.1", at: "{}", {site}, {sensors}, {channels} }}"#,
                    rfc3339(now)
                ));
                expected.push(code);
            }
        }
    }
    for enabled in [true, false] {
        super::resolve::set_enabled(&schema.store(), enabled);
        let value = data_at(
            &schema,
            &super::resolve::resolve(CUSTOMER, &items, false),
            now,
        )
        .await;
        let answers = value["daiResolve"].as_array().unwrap();
        assert_eq!(answers.len(), items.len());
        for ((answer, code), item) in answers.iter().zip(&expected).zip(&items) {
            if let Some(code) = code {
                assert_eq!(answer["code"], *code, "DAI {enabled}, {item}: {answer}");
            } else {
                assert_eq!(answer["site"], north, "DAI {enabled}, {item}: {answer}");
            }
        }
    }
}

#[tokio::test]
async fn channel_resolution_uses_history_for_points_and_windows() {
    let schema = TestSchema::new().await;
    let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
    insert_internal_network(&schema.store(), CUSTOMER);
    let tagged = channel(&a, "port", Some(20));
    let untagged = channel(&a, "port", None);
    let before = wall_clock() - SLOT;
    let north = site_token(
        &data(
            &schema,
            &create("North", &[], &format!("[{tagged}, {untagged}]")),
        )
        .await,
    );
    let default = default_site(&schema.store(), CUSTOMER);
    let after = wall_clock() + 2 * SLOT;
    let point = |channels: &str, time| {
        format!(
            r#"{{ ip: "10.0.0.1", at: "{}", channels: {channels} }}"#,
            rfc3339(time)
        )
    };
    let listed = format!("[{tagged}, {untagged}]");
    let items = [
        point(&listed, before),
        point(&listed, after),
        format!(
            r#"{{ ip: "10.0.0.1", from: "{}", to: "{}", channels: {listed} }}"#,
            rfc3339(before),
            rfc3339(after)
        ),
        format!(
            r#"{{ ip: "10.0.0.1", from: "{}", to: "{}", channels: {listed} }}"#,
            rfc3339(after),
            rfc3339(after + SLOT)
        ),
        point(&format!("[{}]", channel(&a, "unlisted", None)), after),
    ];
    for enabled in [true, false] {
        super::resolve::set_enabled(&schema.store(), enabled);
        let value = data_at(
            &schema,
            &super::resolve::resolve(CUSTOMER, &items, false),
            after + SLOT,
        )
        .await;
        let answers = value["daiResolve"].as_array().unwrap();
        assert_eq!(answers[0]["site"], default);
        assert_eq!(answers[1]["site"], north);
        assert_eq!(answers[2]["code"], "SITE_AMBIGUOUS");
        assert_eq!(answers[3]["site"], north);
        assert_eq!(answers[4]["site"], default);
    }
}

#[tokio::test]
async fn removal_waits_for_a_channels_assignment_to_leave_the_site() {
    let schema = TestSchema::new().await;
    let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
    let tagged = channel(&a, "port", Some(20));
    let north = site_token(&data(&schema, &create("North", &[], &format!("[{tagged}]"))).await);
    let schema = super::after(schema, 2 * SLOT).await;
    data(
        &schema,
        &update(&north, "name: \"North\", sensors: [], channels: []"),
    )
    .await;
    let before = schema.store().dai_sites(CUSTOMER).unwrap();
    let remove =
        format!(r#"mutation {{ removeDaiSite(customerId: "{CUSTOMER}", token: {north:?}) }}"#);
    let error = refused(&schema, &remove).await;
    assert!(error.message.contains("still assigned"), "{error:?}");
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), before);
    let schema = super::after(schema, 2 * SLOT).await;
    assert_eq!(data(&schema, &remove).await["removeDaiSite"], north);
}

#[tokio::test]
async fn removal_reports_policies_using_a_site_now_or_from_a_scheduled_time() {
    let schema = TestSchema::new().await;
    let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
    insert_internal_network(&schema.store(), CUSTOMER);
    let north = site_token(&data(&schema, &create("North", &[&a], "[]")).await);
    let policy = insert_shaped_policy(
        &schema.store(),
        "following",
        CUSTOMER,
        &[&a],
        PolicyShape::default(),
    );
    data(&schema, &update(&north, "name: \"North\", sensors: []")).await;
    let before = schema.store().dai_sites(CUSTOMER).unwrap();
    let remove =
        format!(r#"mutation {{ removeDaiSite(customerId: "{CUSTOMER}", token: {north:?}) }}"#);
    let error = refused(&schema, &remove).await;
    assert_eq!(code(&error).as_deref(), Some("SITE_USED_BY_POLICY"));
    assert_eq!(
        extension(&error, "policies"),
        json!([{"id": policy.to_string(), "name": "following"}])
    );
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), before);
    // Another policy's only records in North can be a listed channel.
    let tagged = channel(&a, "port", Some(1));
    data(
        &schema,
        &update(
            &north,
            &format!("name: \"North\", sensors: [], channels: [{tagged}]"),
        ),
    )
    .await;
    let error = refused(&schema, &remove).await;
    assert!(error.message.contains("lists channels"), "{error:?}");
    data(
        &schema,
        &update(&north, "name: \"North\", sensors: [], channels: []"),
    )
    .await;
    // A site referenced only by a future policy row is protected too.
    let future = site_token(&data(&schema, &create("Future", &[], "[]")).await);
    let mut stored = schema
        .store()
        .time_series_generation_policy_map()
        .get_by_id(policy)
        .unwrap()
        .unwrap();
    stored.site.clone_from(&future);
    stored.site_history.push(review_database::PolicySite {
        effective_time: wall_clock() + 2 * SLOT,
        site: future.clone(),
    });
    let schema = super::edited(schema, |db| {
        use bincode::Options;
        let table = db.cf_handle("time series generation policy").unwrap();
        db.put_cf(
            table,
            stored.name.as_bytes(),
            bincode::DefaultOptions::new().serialize(&stored).unwrap(),
        )
        .unwrap();
    })
    .await;
    let remove =
        format!(r#"mutation {{ removeDaiSite(customerId: "{CUSTOMER}", token: {future:?}) }}"#);
    let before = schema.store().dai_sites(CUSTOMER).unwrap();
    let error = refused(&schema, &remove).await;
    assert_eq!(code(&error).as_deref(), Some("SITE_USED_BY_POLICY"));
    assert_eq!(
        extension(&error, "policies"),
        json!([{"id": policy.to_string(), "name": "following"}])
    );
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), before);
}
