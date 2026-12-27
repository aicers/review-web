//! Point-in-time resolve.

use review_database::{
    ChannelMember, DaiImportOutcome, DaiImportRow, DaiSearchTarget, DaiSiteUpdate, Store,
    event::NetworkType,
};
use review_protocol::types::{DaiObservationBody, DaiObservationKind as Kind};
use serde_json::{Value, json};

use super::{
    Agent, CUSTOMER, MINUTE, OTHER, ack, apply_all, data_at, default_site, enable, ip, kerberos,
    mac, mac_text, named_ack, ntlm, refused, rfc3339, sensor, wall_clock,
};
use crate::graphql::TestSchema;
use crate::graphql::time_series_generation_test_support::{
    insert_internal_network, store_networks,
};

const ANSWER: &str = "__typename
    ... on DaiResolveAnswer {
        kind subjectId site deviceIds evidenceSources
        explanation {
            bindings { deviceId start end endEstimated evidenceKind evidence { kind time sensor } }
            gapCauses {
                __typename
                ... on DaiAfterComparedTime { sensor value kind time }
                ... on DaiSkippedByCatchup { sensor kind start end }
                ... on DaiObservationsLeftOut { sensor kind start end leftOut }
            }
        }
    }
    ... on DaiResolveItemError { code message }";

pub(super) fn resolve(customer: u32, items: &[String], explain: bool) -> String {
    format!(
        r#"{{ daiResolve(customerId: "{customer}", items: [{}], withExplanation: {explain}) {{ {ANSWER} }} }}"#,
        items.join(", ")
    )
}

pub(super) fn at(addr: &str, time: i64) -> String {
    format!(r#"{{ ip: "{addr}", at: "{}" }}"#, rfc3339(time))
}

fn at_site(site: &str, addr: &str, time: i64) -> String {
    format!(
        r#"{{ site: "{site}", ip: "{addr}", at: "{}" }}"#,
        rfc3339(time)
    )
}

pub(super) fn window(addr: &str, from: i64, to: i64) -> String {
    format!(
        r#"{{ ip: "{addr}", from: "{}", to: "{}" }}"#,
        rfc3339(from),
        rfc3339(to)
    )
}

pub(super) fn with_sensors(item: &str, sensors: &str) -> String {
    item.replacen('{', &format!("{{ sensors: {sensors},"), 1)
}

#[tokio::test]
async fn sensors_choose_the_site_from_history_and_errors_keep_their_position() {
    let schema = TestSchema::new().await;
    let (agent, default) = collecting(&schema);
    let b = sensor(&schema.store(), "b.example.com", CUSTOMER);
    let before = agent.at(0);
    let north = schema
        .store()
        .create_dai_site(CUSTOMER, "North", std::slice::from_ref(&b), &[])
        .unwrap();
    let after = agent.at(10);
    let sensors = json!([b]).to_string();
    let both = json!([agent.sensor, b]).to_string();
    let item = at("10.0.0.9", after);
    let items = [
        item.clone(),
        with_sensors(&item, &sensors),
        with_sensors(&at_site(&north, "10.0.0.9", after), &sensors),
        with_sensors(&item, &both),
        with_sensors(&window("10.0.0.9", after, after + MINUTE), &sensors),
        with_sensors(&at("10.0.0.9", before), &sensors),
        with_sensors(&window("10.0.0.9", before, after), &sensors),
        with_sensors(&item, "[]"),
        with_sensors(&item, "null"),
    ];
    let value = data_at(&schema, &resolve(CUSTOMER, &items, false), after).await;
    let got = answers(&value);
    assert_eq!(got[0]["code"], json!("SITE_REQUIRED"));
    assert_eq!(got[1]["site"], json!(north));
    assert_eq!(got[2]["code"], json!("SITE_AND_SENSORS"));
    assert_eq!(got[3]["code"], json!("SITE_AMBIGUOUS"));
    assert_eq!(got[4]["site"], json!(north));
    assert_eq!(got[5]["site"], json!(default));
    assert_eq!(got[6]["code"], json!("SITE_AMBIGUOUS"));
    assert_eq!(got[7], got[0]);
    assert_eq!(got[8], got[0]);
}

/// A sensor stands for its own site and for those of its capture channels, so
/// it alone selects no site once a channel of it is in another one.
#[tokio::test]
async fn a_sensor_with_a_channel_in_another_site_needs_the_site() {
    let schema = TestSchema::new().await;
    let (agent, default) = collecting(&schema);
    let before = agent.at(0);
    let (north, b) = {
        let store = schema.store();
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let channel = ChannelMember {
            sensor: agent.sensor.clone(),
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(210),
        };
        let north = store
            .create_dai_site(CUSTOMER, "North", &[], &[channel])
            .unwrap();
        (north, b)
    };
    let after = agent.at(10);
    let sensors = json!([agent.sensor]).to_string();
    let other = json!([b]).to_string();
    let items = [
        with_sensors(&at("10.0.0.9", before), &sensors),
        with_sensors(&at("10.0.0.9", after), &sensors),
        with_sensors(&window("10.0.0.9", before, after), &sensors),
        with_sensors(&at("10.0.0.9", after), &other),
        at_site(&default, "10.0.0.9", after),
        at_site(&north, "10.0.0.9", after),
    ];
    // The site is chosen in the same way with the setting off.
    for enabled in [true, false] {
        set_enabled(&schema.store(), enabled);
        let value = data_at(&schema, &resolve(CUSTOMER, &items, false), after).await;
        let got = answers(&value);
        assert_eq!(got[0]["site"], json!(default));
        assert_eq!(got[1]["code"], json!("SITE_AMBIGUOUS"));
        assert_eq!(got[2]["code"], json!("SITE_AMBIGUOUS"));
        assert_eq!(got[3]["site"], json!(default));
        assert_eq!(got[4]["site"], json!(default));
        assert_eq!(got[5]["site"], json!(north));
    }
}

#[tokio::test]
async fn an_endpoint_id_among_the_sensors_gives_no_site_only_for_a_multi_site_customer() {
    let schema = TestSchema::new().await;
    let (agent, default) = collecting(&schema);
    insert_internal_network(&schema.store(), CUSTOMER);
    let sensors = json!([uuid::Uuid::from_u128(1).to_string()]).to_string();
    let item = with_sensors(&at("10.0.0.9", agent.start), &sensors);
    let query = resolve(CUSTOMER, &[item], false);
    let value = data_at(&schema, &query, agent.start).await;
    assert_eq!(answers(&value)[0]["site"], json!(default));

    let b = sensor(&schema.store(), "b.example.com", CUSTOMER);
    schema
        .store()
        .create_dai_site(CUSTOMER, "North", std::slice::from_ref(&b), &[])
        .unwrap();
    let value = data_at(&schema, &query, agent.start).await;
    assert_eq!(answers(&value)[0]["code"], json!("NO_SITE"));
}

#[tokio::test]
async fn null_empty_and_absent_sensors_preserve_site_selection() {
    let schema = TestSchema::new().await;
    let (agent, site) = collecting(&schema);
    for item in [
        at("10.0.0.9", agent.start),
        at_site(&site, "10.0.0.9", agent.start),
    ] {
        let items = [
            item.clone(),
            with_sensors(&item, "null"),
            with_sensors(&item, "[]"),
        ];
        let value = data_at(&schema, &resolve(CUSTOMER, &items, false), agent.start).await;
        let got = answers(&value);
        assert_eq!(got[0]["site"], json!(site));
        assert_eq!(got[1], got[0]);
        assert_eq!(got[2], got[0]);
    }
}

fn resolve_names(items: &[String]) -> String {
    resolve(CUSTOMER, items, false).replace(
        "kind subjectId site deviceIds evidenceSources",
        "kind subjectId site deviceIds evidenceSources siteName deviceName",
    )
}

#[tokio::test]
async fn sensors_resolve_the_device_at_their_site_when_another_site_has_the_same_ip() {
    let schema = TestSchema::new().await;
    let (mut default_agent, default) = collecting(&schema);
    let (mut north_agent, north) = {
        let store = schema.store();
        let sensor = sensor(&store, "north.example.com", CUSTOMER);
        let site = store
            .create_dai_site(CUSTOMER, "North office", std::slice::from_ref(&sensor), &[])
            .unwrap();
        (Agent::start(&store, &sensor, CUSTOMER), site)
    };
    let time = default_agent.at(56);
    {
        let store = schema.store();
        default_agent.send(&store, vec![named_ack(time, "10.0.0.1", 1, "default-desk")]);
        north_agent.send(&store, vec![named_ack(time, "10.0.0.1", 2, "north-desk")]);
        for agent in [&mut default_agent, &mut north_agent] {
            agent.reach(&store, &[Kind::DhcpLease], time + 4 * MINUTE);
        }
        apply_all(&store);
    }
    let sensors = json!([north_agent.sensor]).to_string();
    let items = [
        with_sensors(&at("10.0.0.1", time), &sensors),
        at_site(&north, "10.0.0.1", time),
        with_sensors(&window("10.0.0.1", time, time + MINUTE), &sensors),
        at_site(&default, "10.0.0.1", time),
    ];
    let value = data_at(&schema, &resolve_names(&items), time + 4 * MINUTE).await;
    let got = answers(&value);
    assert_eq!(got[0]["kind"], json!("DEVICE"));
    assert_eq!(got[0]["site"], json!(north));
    assert_eq!(got[0]["siteName"], json!("North office"));
    assert_eq!(got[0]["deviceName"], json!("north-desk"));
    assert_eq!(got[0], got[1]);
    assert_eq!(got[0], got[2]);
    assert_eq!(got[3]["kind"], json!("DEVICE"));
    assert_eq!(got[3]["deviceName"], json!("default-desk"));
    assert_ne!(got[0]["subjectId"], got[3]["subjectId"]);
}

#[tokio::test]
async fn answers_expose_site_and_representative_device_names() {
    let schema = TestSchema::new().await;
    let (mut agent, default) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(t(55), "10.0.0.1", 1, "desk-01"),
                ack(t(55), "10.0.0.2", 2),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], t(60));
        apply_all(&store);
    }
    let items = [
        at("10.0.0.1", t(56)),
        at("10.0.0.1", t(62)),
        at("10.0.0.2", t(56)),
        at("10.0.0.2", t(62)),
        at("10.0.0.9", t(56)),
        at("10.0.0.9", t(62)),
    ];
    let value = data_at(&schema, &resolve_names(&items), t(61)).await;
    let got = answers(&value);
    for (index, kind, name) in [
        (0, "DEVICE", Some("desk-01")),
        (1, "EVIDENCE_GAP", Some("desk-01")),
        (2, "DEVICE", None),
        (3, "EVIDENCE_GAP", None),
        (4, "IP_SUBJECT", None),
        (5, "EVIDENCE_GAP", None),
    ] {
        assert_eq!(got[index]["kind"], json!(kind));
        assert_eq!(got[index]["deviceName"], json!(name));
        assert_eq!(got[index]["siteName"], Value::Null);
        assert_eq!(
            got[index]["subjectId"]
                .as_str()
                .unwrap()
                .starts_with("dev:"),
            index < 4
        );
    }

    let (north, b) = {
        let store = schema.store();
        let b = sensor(&store, "b.example.com", CUSTOMER);
        let north = store
            .create_dai_site(CUSTOMER, "North office", std::slice::from_ref(&b), &[])
            .unwrap();
        (north, b)
    };
    let items = [
        at_site(&north, "10.0.0.9", t(56)),
        at_site(&default, "10.0.0.1", t(56)),
    ];
    let value = data_at(&schema, &resolve_names(&items), t(61)).await;
    assert_eq!(answers(&value)[0]["siteName"], json!("North office"));
    assert_eq!(answers(&value)[0]["deviceName"], Value::Null);
    assert_eq!(answers(&value)[1]["siteName"], Value::Null);
    assert_eq!(answers(&value)[1]["deviceName"], json!("desk-01"));

    // A single site in use can also be a non-default site.
    schema
        .store()
        .update_dai_site(
            CUSTOMER,
            &north,
            &DaiSiteUpdate {
                name: Some("North office"),
                sensors: Some(&[agent.sensor, b]),
                channels: None,
            },
        )
        .unwrap();
    let value = data_at(
        &schema,
        &resolve_names(&[at_site(&north, "10.0.0.9", t(56))]),
        t(61),
    )
    .await;
    assert_eq!(answers(&value)[0]["site"], json!(north));
    assert_eq!(answers(&value)[0]["siteName"], Value::Null);
}

/// Returns the answers of a `daiResolve` response.
fn answers(value: &Value) -> &Vec<Value> {
    value["daiResolve"].as_array().unwrap()
}

/// Returns the current id of the device holding MAC `n`.
fn device_of_mac(store: &Store, n: u8) -> String {
    let result = store
        .dai_search(CUSTOMER, &mac_text(n), false, wall_clock())
        .unwrap();
    match &result.matches.first().unwrap().target {
        DaiSearchTarget::Device(device) => device.to_string(),
        DaiSearchTarget::Account(_) | DaiSearchTarget::IpDevice { .. } => {
            panic!("a MAC names a device")
        }
    }
}

/// Imports a device of `asset_id` holding `macs` with the fixed IP `addr`
/// at `site`, and returns its id.
pub(super) fn fixed(store: &Store, asset_id: &str, macs: &[u8], site: &str, addr: &str) -> String {
    let outcome = store
        .import_dai_devices(
            CUSTOMER,
            &[DaiImportRow {
                asset_id: asset_id.to_string(),
                macs: macs.iter().map(|n| mac(*n)).collect(),
                fixed_ips: vec![(site.to_string(), ip(addr))],
                ..DaiImportRow::default()
            }],
        )
        .unwrap();
    match outcome.first().unwrap() {
        DaiImportOutcome::Created { device }
        | DaiImportOutcome::Attached { device }
        | DaiImportOutcome::Updated { device } => device.to_string(),
        DaiImportOutcome::Error(error) => panic!("{error}"),
    }
}

/// A customer with device identification on, one sensor in its default
/// site, `10.0.0.0/8` as its Intranet, and an agent whose first cursor read
/// opened the slot observations are timed from.
fn collecting(schema: &TestSchema) -> (Agent, String) {
    let store = schema.store();
    let a = sensor(&store, "a.example.com", CUSTOMER);
    insert_internal_network(&store, CUSTOMER);
    enable(&store, CUSTOMER);
    let site = default_site(&store, CUSTOMER);
    (Agent::start(&store, &a, CUSTOMER), site)
}

fn answer(kind: &str, subject: &str, site: &str, devices: &[&str], sources: &[&str]) -> Value {
    json!({
        "__typename": "DaiResolveAnswer",
        "kind": kind,
        "subjectId": subject,
        "site": site,
        "deviceIds": devices,
        "evidenceSources": sources,
        "explanation": null,
    })
}

#[tokio::test]
// One fixture, checked against every filter or kind in turn.
#[allow(clippy::too_many_lines)]
async fn each_kind_at_a_time_and_over_a_window() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let (mac1, mac2, mac3, mac4, mac5, printer, other_fixed) = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(t(1), "10.0.0.1", 1),
                ack(t(1), "10.0.0.3", 2),
                ack(t(15), "10.0.0.3", 3),
                ack(t(1), "10.0.0.4", 4),
                ack(t(1), "10.0.0.5", 5),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], t(60));
        apply_all(&store);
        let printer = fixed(&store, "PRN-1", &[], &site, "10.0.0.2");
        let other_fixed = fixed(&store, "PRN-4", &[], &site, "10.0.0.4");
        // The device holding MAC 5 takes the asset id and the fixed IP.
        let same = fixed(&store, "PC-5", &[5], &site, "10.0.0.5");
        assert_eq!(same, device_of_mac(&store, 5));
        (
            device_of_mac(&store, 1),
            device_of_mac(&store, 2),
            device_of_mac(&store, 3),
            device_of_mac(&store, 4),
            same,
            printer,
            other_fixed,
        )
    };
    let dev = |id: &str| format!("dev:{id}");
    let mut two = [mac2.as_str(), mac3.as_str()];
    two.sort_unstable();
    let mut four = [mac4.as_str(), other_fixed.as_str()];
    four.sort_unstable();

    let items = [
        at("10.0.0.1", t(5)),
        // The binding has no stored end, but its last ACK plus twice the
        // lease time has passed.
        at("10.0.0.1", t(20)),
        at("10.0.0.2", t(5)),
        // The binding in effect wins over the fixed IP.
        at("10.0.0.4", t(5)),
        at("10.0.0.4", t(20)),
        window("10.0.0.3", t(0), t(30)),
        window("10.0.0.4", t(5), t(20)),
        window("10.0.0.5", t(5), t(20)),
        window("10.0.0.1", t(0), t(30)),
        at("10.0.0.9", t(5)),
    ];
    let value = data_at(&schema, &resolve(CUSTOMER, &items, false), t(61)).await;
    assert_eq!(
        answers(&value),
        &vec![
            answer("DEVICE", &dev(&mac1), &site, &[&mac1], &["DHCP_LEASE"]),
            answer("IP_SUBJECT", "ip:10.0.0.1", &site, &[], &[]),
            answer(
                "DEVICE",
                &dev(&printer),
                &site,
                &[&printer],
                &["OPERATOR_FIXED_IP"]
            ),
            answer("DEVICE", &dev(&mac4), &site, &[&mac4], &["DHCP_LEASE"]),
            answer(
                "DEVICE",
                &dev(&other_fixed),
                &site,
                &[&other_fixed],
                &["OPERATOR_FIXED_IP"]
            ),
            answer("AMBIGUOUS", "ip:10.0.0.3", &site, &two, &["DHCP_LEASE"]),
            answer(
                "AMBIGUOUS",
                "ip:10.0.0.4",
                &site,
                &four,
                &["DHCP_LEASE", "OPERATOR_FIXED_IP"]
            ),
            answer(
                "DEVICE",
                &dev(&mac5),
                &site,
                &[&mac5],
                &["DHCP_LEASE", "OPERATOR_FIXED_IP"]
            ),
            answer("DEVICE", &dev(&mac1), &site, &[&mac1], &["DHCP_LEASE"]),
            answer("IP_SUBJECT", "ip:10.0.0.9", &site, &[], &[]),
        ]
    );

    // The explanation names the deciding binding and its evidence.
    let value = data_at(
        &schema,
        &resolve(CUSTOMER, &[at("10.0.0.1", t(5))], true),
        t(61),
    )
    .await;
    assert_eq!(
        answers(&value)[0]["explanation"],
        json!({
            "bindings": [{
                "deviceId": mac1,
                "start": rfc3339(t(1)),
                "end": rfc3339(t(11)),
                "endEstimated": true,
                "evidenceKind": "DHCP_LEASE",
                "evidence": [{ "kind": "DHCP_LEASE", "time": rfc3339(t(1)), "sensor": agent.sensor }],
            }],
            "gapCauses": [],
        })
    );
}

#[tokio::test]
async fn item_errors_fail_only_their_item() {
    let schema = TestSchema::new().await;
    let (agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let ok = answer("IP_SUBJECT", "ip:10.0.0.9", &site, &[], &[]);
    let items = [
        at_site("nosuchst", "10.0.0.9", t(0)),
        at("10.0.0.9", t(0)),
        window("10.0.0.9", t(20), t(10)),
        at("10.0.0.999", t(0)),
        r#"{ ip: "10.0.0.9" }"#.to_string(),
        format!(
            r#"{{ ip: "10.0.0.9", at: "{0}", from: "{0}", to: "{0}" }}"#,
            rfc3339(t(0))
        ),
        format!(r#"{{ ip: "10.0.0.9", from: "{}" }}"#, rfc3339(t(0))),
        r#"{ ip: "10.0.0.9", at: "2300-01-01T00:00:00Z" }"#.to_string(),
        at_site(&site, "10.0.0.9", t(0)),
    ];
    let value = data_at(&schema, &resolve(CUSTOMER, &items, false), t(0)).await;
    let got = answers(&value);
    let codes: Vec<&Value> = got.iter().map(|answer| &answer["code"]).collect();
    assert_eq!(
        codes,
        [
            &json!("UNKNOWN_SITE"),
            &Value::Null,
            &json!("INVERTED_WINDOW"),
            &json!("INVALID_IP"),
            &json!("INVALID_TIME"),
            &json!("INVALID_TIME"),
            &json!("INVALID_TIME"),
            &json!("INVALID_TIME"),
            &Value::Null,
        ]
    );
    assert!(got[0]["message"].as_str().unwrap().contains("nosuchst"));
    assert!(got[3]["message"].as_str().unwrap().contains("10.0.0.999"));
    assert!(got[7]["message"].as_str().unwrap().contains("1677 to 2262"));
    // A site-less item of a customer that is not multi-site resolves at its
    // one site in use.
    let mut answered = got[1].clone();
    answered["kind"] = json!("IP_SUBJECT");
    assert_eq!(answered, ok);
    assert_eq!(got[1]["site"], json!(site));

    // A multi-site customer needs a site.
    {
        let store = schema.store();
        let b = sensor(&store, "b.example.com", CUSTOMER);
        store.create_dai_site(CUSTOMER, "North", &[b], &[]).unwrap();
    }
    let value = data_at(
        &schema,
        &resolve(
            CUSTOMER,
            &[at("10.0.0.9", t(0)), at_site(&site, "10.0.0.9", t(0))],
            false,
        ),
        t(0),
    )
    .await;
    assert_eq!(answers(&value)[0]["code"], json!("SITE_REQUIRED"));
    assert_eq!(answers(&value)[1]["__typename"], json!("DaiResolveAnswer"));

    // A customer with no site at all has none to resolve at.
    let value = data_at(
        &schema,
        &resolve(OTHER, &[at("10.0.0.9", t(0))], false),
        t(0),
    )
    .await;
    assert_eq!(answers(&value)[0]["code"], json!("NO_SITE"));
}

#[tokio::test]
async fn more_than_1000_items_refuse_the_whole_call() {
    let schema = TestSchema::new().await;
    let (agent, site) = collecting(&schema);
    let item = at_site(&site, "10.0.0.9", agent.at(0));
    let value = data_at(
        &schema,
        &resolve(CUSTOMER, &vec![item.clone(); 1000], false),
        agent.at(0),
    )
    .await;
    assert_eq!(answers(&value).len(), 1000);
    // An invalid item counts too.
    let mut items = vec![item; 1000];
    items.push(at("not an address", agent.at(0)));
    let error = refused(&schema, &resolve(CUSTOMER, &items, false)).await;
    assert!(error.message.contains("1001"), "{}", error.message);
}

#[tokio::test]
async fn the_ip_subject_names_the_site_only_where_the_ip_is_ambiguous_across_sites() {
    let schema = TestSchema::new().await;
    let (agent, site) = collecting(&schema);
    let now = agent.at(0);
    let subject = |value: &Value| answers(value)[0]["subjectId"].clone();
    let query = |addr: &str| resolve(CUSTOMER, &[at_site(&site, addr, now)], false);

    // One site in use.
    let value = data_at(&schema, &query("10.0.0.9"), now).await;
    assert_eq!(subject(&value), json!("ip:10.0.0.9"));

    // Multi-site, an Intranet or Gateway address.
    {
        let store = schema.store();
        let b = sensor(&store, "b.example.com", CUSTOMER);
        store.create_dai_site(CUSTOMER, "North", &[b], &[]).unwrap();
    }
    let value = data_at(&schema, &query("10.0.0.9"), now).await;
    assert_eq!(subject(&value), json!(format!("ip:{site}/10.0.0.9")));
    let value = data_at(&schema, &query("192.168.0.9"), now).await;
    assert_eq!(subject(&value), json!("ip:192.168.0.9"));
    let value = data_at(&schema, &query("2001:DB8:0:0::1"), now).await;
    assert_eq!(subject(&value), json!("ip:2001:db8::1"));
    store_networks(&schema.store(), CUSTOMER, NetworkType::Gateway);
    let value = data_at(&schema, &query("10.0.0.9"), now).await;
    assert_eq!(subject(&value), json!(format!("ip:{site}/10.0.0.9")));
    store_networks(&schema.store(), CUSTOMER, NetworkType::Extranet);
    let value = data_at(&schema, &query("10.0.0.9"), now).await;
    assert_eq!(subject(&value), json!("ip:10.0.0.9"));

    // The same with the setting off.
    store_networks(&schema.store(), CUSTOMER, NetworkType::Intranet);
    set_enabled(&schema.store(), false);
    let value = data_at(&schema, &query("10.0.0.9"), now).await;
    assert_eq!(subject(&value), json!(format!("ip:{site}/10.0.0.9")));
    set_enabled(&schema.store(), true);
    let value = data_at(&schema, &query("10.0.0.9"), now).await;
    assert_eq!(subject(&value), json!(format!("ip:{site}/10.0.0.9")));
}

/// With the setting off, no stored binding, fixed IP, account, past IP, owner or
/// explanation reaches an answer, and all of them are back once it is on again.
#[tokio::test]
async fn stored_evidence_decides_no_answer_while_identification_is_off() {
    const FLAGS: &str = "withExplanation: true, withAccounts: true, withPastIps: true";
    const MORE: &str = "certainty siteName deviceName sharedIpOwner { deviceId }
        classification { __typename } criticality checks";

    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let (device, printer) = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(t(1), "10.0.0.10", 1),
                named_ack(t(20), "10.0.0.1", 1, "desk-01"),
                radius(t(21), "10.0.0.1", "carol@corp.example", Some(1)),
                radius(t(21), "10.0.0.9", "dave@corp.example", None),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease, Kind::RadiusSession], t(60));
        apply_all(&store);
        let printer = fixed(&store, "PRN-1", &[], &site, "10.0.0.2");
        (device_of_mac(&store, 1), printer)
    };
    data_at(
        &schema,
        &format!(
            r#"mutation {{ replaceDaiSharedIps(customerId: "{CUSTOMER}", revision: "0",
                entries: [{{ site: "{site}", ip: "10.0.0.3", memo: "", ownerDeviceId: "{printer}" }}]) }}"#
        ),
        t(24),
    )
    .await;
    let addrs = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9"];
    let mut items = addrs.map(|addr| at(addr, t(24))).to_vec();
    items.push(window("10.0.0.1", t(20), t(24)));
    // Past the compared time, which is an evidence gap with the setting on.
    items.push(at("10.0.0.1", t(61)));
    let query = detailed(&items, FLAGS).replace(DETAILS, &format!("{DETAILS} {MORE}"));

    let on = data_at(&schema, &query, t(62)).await;
    let got = answers(&on);
    assert_eq!(got[0]["subjectId"], json!(format!("dev:{device}")));
    assert_eq!(got[0]["deviceName"], json!("desk-01"));
    assert_ne!(got[0]["accounts"], json!([]));
    assert_ne!(got[0]["pastIps"], json!([]));
    assert_ne!(got[0]["explanation"]["bindings"], json!([]));
    assert_eq!(got[1]["subjectId"], json!(format!("dev:{printer}")));
    assert_eq!(got[2]["sharedIpOwner"]["deviceId"], json!(printer));
    assert_ne!(got[3]["accounts"], json!([]));
    assert_eq!(got[4]["subjectId"], got[0]["subjectId"]);
    assert_eq!(got[5]["kind"], json!("EVIDENCE_GAP"));

    set_enabled(&schema.store(), false);
    let off = data_at(&schema, &query, t(62)).await;
    let expected: Vec<Value> = [addrs.as_slice(), &["10.0.0.1", "10.0.0.1"]]
        .concat()
        .into_iter()
        .map(|addr| {
            json!({
                "__typename": "DaiResolveAnswer",
                "kind": "IP_SUBJECT",
                "subjectId": format!("ip:{addr}"),
                "site": site,
                "deviceIds": [],
                "evidenceSources": [],
                "explanation": { "bindings": [], "gapCauses": [] },
                "certainty": null,
                "multiSite": false,
                "accounts": [],
                "pastIps": [],
                "siteName": null,
                "deviceName": null,
                "sharedIpOwner": null,
                "classification": null,
                "criticality": null,
                "checks": [],
            })
        })
        .collect();
    assert_eq!(answers(&off), &expected);

    // Turning it on again moves the cursors, so only the subjects and what is
    // stored with them are compared, not the kinds.
    set_enabled(&schema.store(), true);
    let again = data_at(&schema, &query, t(62)).await;
    for (again, on) in answers(&again).iter().zip(got) {
        for field in [
            "subjectId",
            "deviceIds",
            "accounts",
            "pastIps",
            "sharedIpOwner",
        ] {
            assert_eq!(again[field], on[field], "{field}");
        }
    }
}

/// Turns device account identification of [`CUSTOMER`] on or off.
pub(super) fn set_enabled(store: &Store, enabled: bool) {
    let stored = store.dai_settings(CUSTOMER).unwrap();
    store
        .set_dai_settings(
            CUSTOMER,
            stored.revision,
            &review_database::DaiSettingsUpdate {
                observation_kinds: review_database::DaiSettings::default()
                    .enabled_observation_kinds(),
                device_account_identification: enabled,
                inactivity_multiplier: stored.inactivity_multiplier,
                no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
                evidence_aging_secs: stored.evidence_aging_secs,
                kerberos_preauth_realms: stored.kerberos_preauth_realms,
                coverage_alert_percent: None,
                history_retention_days: None,
                host_kinds: None,
            },
        )
        .unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn left_out_observations_keep_the_explanation_and_other_gap_causes() {
    use review_database::{
        DaiGapCause, DaiResolveItem, DaiResolveOptions, DaiResolveWhen, DaiStoreOutcome,
        dai_network_digest,
    };
    use review_protocol::types::DaiObservationBatch;

    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let t = |minutes: i64| agent.start + minutes * MINUTE;
    let (from, to, now) = (t(32), t(37), t(46));
    let slot_start = t(30);
    let skipped_start = t(35);
    let skipped_end = t(40);
    let device = {
        let store = schema.store();
        agent.send(&store, vec![ack(agent.at(28), "10.0.0.1", 1)]);
        let networks = store.customer_networks_map().get(CUSTOMER).unwrap();
        let batch = DaiObservationBatch {
            restore_generation: store.dai_restore_generation().unwrap(),
            config_epoch: store.dai_sensor_config_epoch(&agent.sensor).unwrap(),
            network_digest: dai_network_digest(networks.as_ref()).unwrap().digest,
            sensor: agent.sensor.clone(),
            kind: Kind::DhcpLease,
            slot_start,
            slot_len_secs: 300,
            send_id: u64::try_from(slot_start).unwrap(),
            part: 0,
            part_count: 1,
            observations: Vec::new(),
            last_record_time: Some(skipped_start),
            late_slots: Vec::new(),
            reextract_mark: None,
            lost_before: None,
            counted_from: slot_start,
            left_out: 1,
            left_out_one_device: 0,
        };
        assert!(matches!(
            store.store_dai_observations(&batch, wall_clock()).unwrap(),
            DaiStoreOutcome::Stored { .. }
        ));
        agent.skip(&store, Kind::DhcpLease, skipped_end);
        apply_all(&store);
        let stored = store
            .dai_resolve(
                CUSTOMER,
                &[DaiResolveItem {
                    site: Some(site.clone()),
                    sensors: Vec::new(),
                    channels: Vec::new(),
                    ip: ip("10.0.0.1"),
                    when: DaiResolveWhen::Window { from, to },
                }],
                DaiResolveOptions {
                    with_explanation: true,
                    with_accounts: false,
                    with_past_ips: false,
                },
                now,
            )
            .unwrap()
            .remove(0)
            .unwrap();
        let causes = stored.explanation.unwrap().gap_causes;
        assert!(
            causes
                .iter()
                .any(|cause| matches!(cause, DaiGapCause::ObservationsLeftOut { left_out: 1, .. }))
        );
        assert!(
            causes
                .iter()
                .any(|cause| matches!(cause, DaiGapCause::SkippedByCatchup { .. }))
        );
        device_of_mac(&store, 1)
    };

    let items = [at("10.0.0.1", from), window("10.0.0.1", from, to)];
    let query = resolve(CUSTOMER, &items, true).replace(
        "kind subjectId site deviceIds evidenceSources",
        "kind subjectId site deviceIds evidenceSources certainty",
    );
    let value = data_at(&schema, &query, now).await;
    let got = answers(&value);
    let left_out = json!({
        "__typename": "DaiObservationsLeftOut",
        "sensor": agent.sensor,
        "kind": "DHCP_LEASE",
        "start": rfc3339(slot_start),
        "end": rfc3339(skipped_start),
        "leftOut": "1",
    });
    // A cut slot keeps the device and its deciding binding.
    assert_eq!(got[0]["kind"], "DEVICE");
    assert_eq!(got[0]["certainty"], "LOW");
    assert_eq!(got[0]["explanation"]["gapCauses"], json!([left_out]));
    for answer in got {
        assert_eq!(answer["explanation"]["bindings"][0]["deviceId"], device);
    }
    // A device window overlapping a catch-up gap keeps both causes.
    assert_eq!(got[1]["kind"], "EVIDENCE_GAP");
    assert_eq!(
        got[1]["explanation"]["gapCauses"],
        json!([{
            "__typename": "DaiSkippedByCatchup",
            "sensor": agent.sensor,
            "kind": "DHCP_LEASE",
            "start": rfc3339(skipped_start),
            "end": rfc3339(skipped_end),
        }, left_out])
    );
}

#[tokio::test]
async fn an_evidence_gap_keeps_the_subject_the_evidence_gives_and_names_its_cause() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let (mac6, mac7, printer) = {
        let store = schema.store();
        agent.send(
            &store,
            vec![ack(t(1), "10.0.0.1", 1), ack(t(28), "10.0.0.7", 7)],
        );
        agent.reach(&store, &[Kind::DhcpLease], t(30));
        // The agent skips 10 minutes of DHCP.
        agent.skip(&store, Kind::DhcpLease, t(40));
        agent.send(&store, vec![ack(t(55), "10.0.0.6", 6)]);
        agent.reach(&store, &[Kind::DhcpLease], t(60));
        apply_all(&store);
        let printer = fixed(&store, "PRN-2", &[], &site, "10.0.0.2");
        (device_of_mac(&store, 6), device_of_mac(&store, 7), printer)
    };
    let sensor = agent.sensor.clone();
    let skipped = json!({
        "__typename": "DaiSkippedByCatchup",
        "sensor": sensor,
        "kind": "DHCP_LEASE",
        "start": rfc3339(t(30)),
        "end": rfc3339(t(40)),
    });

    let items = [
        // Beyond the evidence: a binding, a fixed IP and nothing selecting.
        at("10.0.0.6", t(62)),
        at("10.0.0.2", t(70)),
        at("10.0.0.9", t(70)),
        window("10.0.0.9", t(50), t(70)),
        // In the skipped range: nothing, and a binding opened before it.
        at("10.0.0.1", t(35)),
        at("10.0.0.7", t(32)),
        window("10.0.0.9", t(20), t(31)),
        // Neither.
        at("10.0.0.9", t(50)),
    ];
    let value = data_at(&schema, &resolve(CUSTOMER, &items, true), t(61)).await;
    let got = answers(&value);
    let kinds: Vec<(&Value, &Value)> = got
        .iter()
        .map(|answer| (&answer["kind"], &answer["subjectId"]))
        .collect();
    assert_eq!(
        kinds,
        [
            (&json!("EVIDENCE_GAP"), &json!(format!("dev:{mac6}"))),
            (&json!("EVIDENCE_GAP"), &json!(format!("dev:{printer}"))),
            (&json!("EVIDENCE_GAP"), &json!("ip:10.0.0.9")),
            (&json!("EVIDENCE_GAP"), &json!("ip:10.0.0.9")),
            (&json!("EVIDENCE_GAP"), &json!("ip:10.0.0.1")),
            (&json!("EVIDENCE_GAP"), &json!(format!("dev:{mac7}"))),
            (&json!("EVIDENCE_GAP"), &json!("ip:10.0.0.9")),
            (&json!("IP_SUBJECT"), &json!("ip:10.0.0.9")),
        ]
    );
    assert_eq!(got[1]["evidenceSources"], json!(["OPERATOR_FIXED_IP"]));

    // The cause beyond the evidence is the site's compared time.
    let causes = got[0]["explanation"]["gapCauses"].as_array().unwrap();
    assert_eq!(causes.len(), 1, "{causes:?}");
    assert_eq!(causes[0]["__typename"], json!("DaiAfterComparedTime"));
    assert_eq!(causes[0]["sensor"], json!(sensor));
    assert_eq!(causes[0]["time"], json!(rfc3339(t(60))));
    assert!(
        [json!("CURSOR"), json!("LAST_RECORD_TIME")].contains(&causes[0]["value"]),
        "{causes:?}"
    );
    assert_eq!(
        got[0]["explanation"]["bindings"][0]["deviceId"],
        json!(mac6)
    );
    // The cause in the skipped range is the skipped range.
    assert_eq!(got[4]["explanation"]["gapCauses"], json!([skipped]));
    assert_eq!(got[5]["explanation"]["gapCauses"], json!([skipped]));
    assert_eq!(got[7]["explanation"]["gapCauses"], json!([]));

    // With no device selected, the subject is the one its conditions give.
    {
        let store = schema.store();
        let b = sensor_of(&store, "b.example.com");
        store.create_dai_site(CUSTOMER, "North", &[b], &[]).unwrap();
    }
    let value = data_at(
        &schema,
        &resolve(CUSTOMER, &[at_site(&site, "10.0.0.9", t(70))], false),
        t(61),
    )
    .await;
    assert_eq!(answers(&value)[0]["kind"], json!("EVIDENCE_GAP"));
    assert_eq!(
        answers(&value)[0]["subjectId"],
        json!(format!("ip:{site}/10.0.0.9"))
    );
}

fn sensor_of(store: &Store, host: &str) -> String {
    sensor(store, host, CUSTOMER)
}

/// No answer carries a user name, an account name or a realm a Kerberos or
/// an NTLM observation saw; a machine account is a device identifier only.
#[tokio::test]
async fn no_answer_carries_an_account_of_an_observation() {
    const SECRETS: [&str; 6] = [
        "alice",
        "bob",
        "secretdom",
        "ws-secret",
        "corp.example",
        "ws01$",
    ];

    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let device = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(t(1), "10.0.0.1", 1),
                kerberos(t(2), "10.0.0.1", "WS01$", "corp.example"),
                kerberos(t(3), "10.0.0.1", "alice", "corp.example"),
                ntlm(t(4), "10.0.0.1", "bob", "SECRETDOM", "WS-SECRET"),
            ],
        );
        agent.reach(
            &store,
            &[Kind::DhcpLease, Kind::Kerberos, Kind::Ntlm],
            t(60),
        );
        apply_all(&store);
        device_of_mac(&store, 1)
    };
    let assert_clean = |value: &Value| {
        let text = value.to_string().to_ascii_lowercase();
        for secret in SECRETS {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    };

    for explain in [false, true] {
        let items = [
            at("10.0.0.1", t(3)),
            at_site(&site, "10.0.0.1", t(4)),
            window("10.0.0.1", t(0), t(10)),
        ];
        let value = data_at(&schema, &resolve(CUSTOMER, &items, explain), t(61)).await;
        assert_eq!(
            answers(&value)[0]["subjectId"],
            json!(format!("dev:{device}"))
        );
        assert_clean(&value);
    }

    let query = format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
            requestedId deviceId aliasFollowed identifiers {{ kind value lastConfirmed }}
            names {{ value source lastSeen }} representativeName wasDhcpServer verdict activity
            origin assetId memo version firstSeen lastSeen fixedIps {{ site ip }}
            ipHistory {{ site ip start end endEstimated evidenceKind }}
            services {{ port protocol externalClient firstSeen lastSeen removed notSeen }}
            software {{ side source text firstSeen lastSeen }}
            aliases {{ deviceId time reason }}
        }}
        daiDeviceChanges(customerId: "{CUSTOMER}", deviceId: "{device}") {{ nodes {{
            deviceId version kind relatedDeviceId fields {{ path op before after }} time source observationKind
        }} }} }}"#
    );
    let mut value = data_at(&schema, &query, t(61)).await;
    let detail = value["daiDevice"].as_object_mut().unwrap();
    let identifiers = detail.remove("identifiers").unwrap();
    assert!(
        identifiers
            .as_array()
            .unwrap()
            .iter()
            .any(|identifier| identifier["kind"] == "MACHINE_ACCOUNT"
                && identifier["value"] == "WS01$@CORP.EXAMPLE"),
        "{identifiers}"
    );
    // The change history adds the identifier, as an identifier.
    let changes = value["daiDeviceChanges"]["nodes"].as_array_mut().unwrap();
    assert_ne!(*changes, Vec::<Value>::new());
    for change in changes {
        change["fields"]
            .as_array_mut()
            .unwrap()
            .retain(|field| field["path"] != "identifiers");
    }
    assert_clean(&value);
}

#[tokio::test]
async fn arp_pair_is_reported_as_binding_evidence() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let time = agent.at(1);
    let now = agent.at(55);
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![super::Seen {
                first: time,
                last: time,
                body: review_protocol::types::DaiObservationBody::ArpPair {
                    mac: [2, 0, 0, 0, 0, 1],
                    ip: ip("10.0.0.1"),
                    vlan: None,
                    gratuitous: false,
                },
            }],
        );
        agent.reach(&store, &[Kind::ArpPair], agent.at(60));
        apply_all(&store);
    }
    let value = data_at(
        &schema,
        &resolve(CUSTOMER, &[at_site(&site, "10.0.0.1", time)], true),
        now,
    )
    .await;
    let answer = &value["daiResolve"][0];
    assert_eq!(answer["evidenceSources"], json!(["ARP_PAIR"]));
    assert_eq!(
        answer["explanation"]["bindings"][0]["evidenceKind"],
        "ARP_PAIR"
    );
    assert_eq!(
        answer["explanation"]["bindings"][0]["evidence"][0]["kind"],
        "ARP_PAIR"
    );
}

pub(super) fn radius(time: i64, addr: &str, user: &str, device: Option<u8>) -> super::Seen {
    super::Seen {
        first: time,
        last: time,
        body: review_protocol::types::DaiObservationBody::RadiusSession {
            time,
            status: review_protocol::types::DaiAcctStatus::Start,
            session_id: format!("session-{addr}"),
            user: user.to_string(),
            calling_station_id: device.map_or_else(String::new, mac_text),
            calling_mac: device.map(|n| [2, 0, 0, 0, 0, n]),
            called_station_id: String::new(),
            framed_ip: Some(ip(addr)),
            nas_ip: ip("10.0.0.253"),
            nas_id: String::new(),
            nas_port: 0,
            nas_port_id: String::new(),
            nas_port_type: 0,
            server_ip: ip("10.0.0.254"),
        },
    }
}

const DETAILS: &str = "certainty multiSite accounts { accountId name localEndpointId localDevice { deviceId } kind privileged evidenceSources } pastIps { site ip start end }";

fn detailed(items: &[String], flags: &str) -> String {
    format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [{}] {flags}) {{ {ANSWER} ... on DaiResolveAnswer {{ {DETAILS} }} }} }}"#,
        items.join(", ")
    )
}

pub(super) fn expected_accounts(accounts: &[review_database::DaiResolvedAccount]) -> Value {
    use review_database::{DaiAccountEvidenceSource as Source, DaiAccountKind as Kind};
    json!(accounts.iter().map(|row| json!({
        "accountId": row.account.to_string(), "name": row.name,
        "localEndpointId": row.local.map(|local| local.endpoint.to_string()),
        "localDevice": row.local.and_then(|local| local.device).map(|device| json!({ "deviceId": device.to_string() })),
        "kind": match row.kind { Kind::User => "USER", Kind::Service => "SERVICE", Kind::Machine => "MACHINE" },
        "privileged": row.privileged,
        "evidenceSources": row.evidence_sources.iter().map(|s| match s {
            Source::RadiusSession => "RADIUS_SESSION", Source::Kerberos => "KERBEROS", Source::Ntlm => "NTLM",
            Source::DcKerberos => "DC_KERBEROS", Source::LogonSession => "LOGON_SESSION",
        }).collect::<Vec<_>>(),
    })).collect::<Vec<_>>())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One stored fixture exercises every combination of request-wide flags.
async fn resolve_maps_optional_accounts_past_ips_certainty_and_multi_site() {
    use review_database::{DaiResolveItem, DaiResolveOptions, DaiResolveWhen};
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes| start + minutes * MINUTE;
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(t(1), "10.0.0.10", 1),
                ack(t(20), "10.0.0.1", 1),
                ack(t(1), "10.0.0.4", 4),
                ack(t(20), "10.0.0.4", 5),
                kerberos(t(21), "10.0.0.1", "alice", super::REALM),
                ntlm(t(22), "10.0.0.1", "bob", "CORP", ""),
                radius(t(23), "10.0.0.1", "carol@corp.example", Some(1)),
                kerberos(t(21), "10.0.0.9", "ip-user", super::REALM),
                ntlm(t(22), "10.0.0.9", "ip-ntlm", "CORP", ""),
                radius(t(23), "10.0.0.9", "ip-radius@corp.example", None),
            ],
        );
        agent.reach(
            &store,
            &[
                Kind::DhcpLease,
                Kind::Kerberos,
                Kind::Ntlm,
                Kind::RadiusSession,
            ],
            t(60),
        );
        apply_all(&store);
        fixed(&store, "fixed", &[], &site, "10.0.0.3");
        let account = store
            .dai_accounts(
                CUSTOMER,
                &review_database::DaiAccountFilter {
                    name_part: Some("alice".to_string()),
                    ..Default::default()
                },
                &review_database::DaiPageRequest {
                    from: None,
                    direction: review_database::DaiPageDirection::Forward,
                    limit: 10,
                },
                t(24),
            )
            .unwrap()
            .rows
            .remove(0);
        store
            .update_dai_account(
                CUSTOMER,
                account.account,
                account.revision,
                Some(review_database::DaiAccountKind::Service),
                Some(review_database::DaiOperatorPrivilege::Privileged),
            )
            .unwrap();
    }
    let items = [
        at_site(&site, "10.0.0.1", t(24)),
        at_site(&site, "10.0.0.9", t(24)),
        at_site(&site, "10.0.0.3", t(24)),
        at_site(&site, "10.0.0.8", t(24)),
        window("10.0.0.4", t(0), t(24)),
        at_site(&site, "10.0.0.1", t(61)),
        at_site(&site, "10.0.0.8", t(61)),
    ];
    let absent = data_at(&schema, &detailed(&items, ""), t(62)).await;
    let explicit = data_at(
        &schema,
        &detailed(&items, "withAccounts: false, withPastIps: false"),
        t(62),
    )
    .await;
    assert_eq!(absent, explicit);
    let old = data_at(&schema, &resolve(CUSTOMER, &items, false), t(62)).await;
    for (answer, old) in answers(&absent).iter().zip(answers(&old)) {
        assert!(answer["accounts"].is_null());
        assert!(answer["pastIps"].is_null());
        assert_eq!(answer["multiSite"], false);
        for (field, expected) in old.as_object().unwrap() {
            assert_eq!(&answer[field], expected);
        }
    }
    let high_items = [at_site(&site, "10.0.0.1", t(20))];
    let high = data_at(&schema, &detailed(&high_items, ""), t(20)).await;
    assert_eq!(answers(&high)[0]["certainty"], "HIGH");
    assert_eq!(answers(&absent)[0]["certainty"], "LOW");
    assert_eq!(answers(&absent)[1]["certainty"], Value::Null);
    assert_eq!(answers(&absent)[2]["certainty"], "LOW");
    assert_eq!(answers(&absent)[4]["certainty"], Value::Null);
    assert_eq!(answers(&absent)[5]["kind"], "EVIDENCE_GAP");
    assert_eq!(answers(&absent)[6]["certainty"], Value::Null);
    let mut evidence = std::collections::BTreeSet::new();
    for (with_explanation, with_accounts, with_past_ips) in [
        (false, false, false),
        (false, true, false),
        (false, false, true),
        (false, true, true),
        (true, false, false),
        (true, true, false),
        (true, false, true),
        (true, true, true),
    ] {
        let flags = format!(
            "withExplanation: {with_explanation}, withAccounts: {with_accounts}, withPastIps: {with_past_ips}"
        );
        let old = data_at(&schema, &resolve(CUSTOMER, &items, with_explanation), t(62)).await;
        let high = data_at(&schema, &detailed(&high_items, &flags), t(20)).await;
        assert_eq!(answers(&high)[0]["certainty"], "HIGH");
        let query = detailed(&items, &flags);
        let got = data_at(&schema, &query, t(62)).await;
        for (index, answer) in answers(&got).iter().enumerate() {
            assert_eq!(
                answer["certainty"],
                answers(&absent).get(index).unwrap()["certainty"]
            );
            for (field, expected) in answers(&old).get(index).unwrap().as_object().unwrap() {
                assert_eq!(&answer[field], expected);
            }
            let when = if index == 4 {
                DaiResolveWhen::Window {
                    from: t(0),
                    to: t(24),
                }
            } else {
                DaiResolveWhen::At(if index >= 5 { t(61) } else { t(24) })
            };
            let addr = [
                "10.0.0.1", "10.0.0.9", "10.0.0.3", "10.0.0.8", "10.0.0.4", "10.0.0.1", "10.0.0.8",
            ]
            .get(index)
            .unwrap();
            let stored = schema
                .store()
                .dai_resolve(
                    CUSTOMER,
                    &[DaiResolveItem {
                        site: Some(site.clone()),
                        sensors: vec![],
                        channels: vec![],
                        ip: ip(addr),
                        when,
                    }],
                    DaiResolveOptions {
                        with_explanation,
                        with_accounts,
                        with_past_ips,
                    },
                    t(62),
                )
                .unwrap()
                .remove(0)
                .unwrap();
            if let Some(accounts) = stored.accounts {
                assert_eq!(answer["accounts"], expected_accounts(&accounts));
                for source in accounts.iter().flat_map(|a| &a.evidence_sources) {
                    evidence.insert(format!("{source:?}"));
                }
            } else {
                assert!(answer["accounts"].is_null());
            }
            if let Some(ips) = stored.past_ips {
                assert_eq!(answer["pastIps"], json!(ips.iter().map(|row| json!({
                    "site": row.site, "ip": row.ip.to_string(), "start": rfc3339(row.start), "end": rfc3339(row.end),
                })).collect::<Vec<_>>()));
            } else {
                assert!(answer["pastIps"].is_null());
            }
        }
        if with_accounts {
            assert_ne!(answers(&got)[0]["accounts"], json!([]));
            assert_ne!(answers(&got)[1]["accounts"], json!([]));
            assert_eq!(answers(&got)[3]["accounts"], json!([]));
            assert_eq!(answers(&got)[4]["accounts"], json!([]));
            assert!(
                answers(&got)[0]["accounts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["kind"] == "SERVICE" && row["privileged"] == true)
            );
        }
        if with_past_ips {
            assert_ne!(answers(&got)[0]["pastIps"], json!([]));
            assert_eq!(answers(&got)[1]["pastIps"], json!([]));
            assert_eq!(answers(&got)[4]["pastIps"], json!([]));
        }
    }
    assert_eq!(
        evidence,
        ["Kerberos", "Ntlm", "RadiusSession"]
            .into_iter()
            .map(str::to_string)
            .collect()
    );
    let b = sensor(&schema.store(), "b.example.com", CUSTOMER);
    schema
        .store()
        .create_dai_site(CUSTOMER, "North", &[b], &[])
        .unwrap();
    let got = data_at(
        &schema,
        &detailed(&items[..1], "withAccounts: true, withPastIps: true"),
        t(62),
    )
    .await;
    assert_eq!(answers(&got)[0]["multiSite"], true);
}

#[tokio::test]
async fn declared_shared_addresses_resolve_to_ip_subjects_with_only_bound_accounts() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let time = agent.at(1);
    let now = agent.at(4);
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(time, "10.0.0.1", 1),
                radius(time, "10.0.0.1", "bound@corp.example", None),
                kerberos(agent.at(2), "10.0.0.1", "logon", super::REALM),
            ],
        );
        agent.reach(
            &store,
            &[Kind::DhcpLease, Kind::RadiusSession, Kind::Kerberos],
            agent.at(60),
        );
        apply_all(&store);
    }
    let query = detailed(
        &[at_site(&site, "10.0.0.1", agent.at(3))],
        "withAccounts: true, withPastIps: true",
    );
    assert_eq!(
        answers(&data_at(&schema, &query, now).await)[0]["kind"],
        "DEVICE"
    );
    data_at(
        &schema,
        &super::sites::shared(0, &[(&site, "10.0.0.1", "private-memo")]),
        now,
    )
    .await;
    let got = data_at(&schema, &query, now).await;
    let row = &answers(&got)[0];
    assert_eq!(row["kind"], "IP_SUBJECT");
    assert!(row["certainty"].is_null());
    assert_eq!(row["pastIps"], json!([]));
    let accounts = row["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["name"], "BOUND@CORP.EXAMPLE");
    assert_eq!(accounts[0]["evidenceSources"], json!(["RADIUS_SESSION"]));
}

#[tokio::test]
async fn observations_left_out_explain_devices_ip_gaps_and_ambiguous_answers() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    {
        let store = schema.store();
        // Keep the lease valid through the slot cut only for one device.
        let mut lease = ack(agent.at(1), "10.0.0.1", 1);
        let DaiObservationBody::DhcpLease { lease_secs, .. } = &mut lease.body else {
            panic!("ack creates a DHCP lease");
        };
        *lease_secs = Some(600);
        agent.send(&store, vec![lease]);
        agent.cut_slot(&store, Kind::DhcpLease, (9_007_199_254_740_993, 0));
        agent.cut_slot(&store, Kind::DhcpLease, (0, 31));
        agent.send(&store, vec![ack(agent.at(15), "10.0.0.1", 2)]);
        agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
        apply_all(&store);
    }
    let items = [
        at("10.0.0.1", agent.at(6)),
        at("10.0.0.9", agent.at(6)),
        window("10.0.0.1", agent.at(6), agent.at(16)),
        at("10.0.0.1", agent.at(10)),
        at("10.0.0.9", agent.at(10)),
    ];
    let query = resolve(CUSTOMER, &items, true).replace(
        "kind subjectId site deviceIds evidenceSources",
        "kind subjectId site deviceIds evidenceSources certainty",
    );
    let value = data_at(&schema, &query, agent.at(61)).await;
    let got = answers(&value);
    let cause = json!({
        "__typename": "DaiObservationsLeftOut", "sensor": agent.sensor,
        "kind": "DHCP_LEASE", "start": rfc3339(agent.at(5)), "end": rfc3339(agent.at(10)),
        "leftOut": "9007199254740993",
    });
    for (index, kind) in [(0, "DEVICE"), (1, "EVIDENCE_GAP"), (2, "AMBIGUOUS")] {
        let row = got.get(index).unwrap();
        assert_eq!(row["kind"], kind);
        assert_eq!(row["explanation"]["gapCauses"], json!([cause]));
    }
    assert_eq!(got[0]["certainty"], "LOW");
    assert_eq!(got[1]["subjectId"], "ip:10.0.0.9");
    // A limit on only one device does not lower certainty or cause a gap.
    assert_eq!(got[3]["kind"], "DEVICE");
    assert_eq!(got[3]["certainty"], "HIGH");
    assert_eq!(got[4]["kind"], "IP_SUBJECT");
    for row in &got[3..] {
        assert_eq!(row["explanation"]["gapCauses"], json!([]));
    }

    // A catch-up gap of another kind retains its cause beside the new one.
    {
        let store = schema.store();
        agent.skip(&store, Kind::Kerberos, agent.at(20));
        agent.reach(&store, &[Kind::Kerberos], agent.at(60));
        apply_all(&store);
    }
    let value = data_at(&schema, &query, agent.at(61)).await;
    let got = answers(&value);
    assert_eq!(got[1]["kind"], "EVIDENCE_GAP");
    assert_eq!(
        got[1]["explanation"]["gapCauses"],
        json!([
            { "__typename": "DaiSkippedByCatchup", "sensor": agent.sensor,
              "kind": "KERBEROS", "start": rfc3339(agent.start), "end": rfc3339(agent.at(20)) },
            cause,
        ])
    );
}
