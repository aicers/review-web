//! The resolve of endpoint ids, the accounts logged on to a device in the
//! answers of both resolve queries, and endpoint ids among the sensors.

use review_database::{
    DaiEndpointReportTimes, DaiEndpointResolveItem, DaiOperatorPrivilege, DaiResolveWhen,
    DaiResolvedEndpoint, Store,
};
use review_protocol::types::{DaiHostRows, DaiObservationKind as Kind};
use serde_json::{Value, json};

use super::checks::evaluate;
use super::conflicts::{conflicts, give};
use super::device_endpoints::{join, merge, two_on_one};
use super::endpoints::{
    device_of, enroll, enroll_as, hardware, id, interfaces, office, os_table, process,
    process_with, report_from, status, table,
};
use super::logons::{Logon, group_table, log_on, sudo_group, with_reads};
use super::names::account_named;
use super::network_sites::replace;
use super::privilege::{domain_controller, named, sid};
use super::resolve::{at, expected_accounts, fixed, radius, resolve, set_enabled, with_sensors};
use super::{
    CUSTOMER, DAY, HOUR, MINUTE, OTHER, ack, apply_all, apply_retention, data, data_at,
    default_site, enable, kerberos, ntlm, refused, rfc3339, sensor,
};
use crate::graphql::TestSchema;

const ACCOUNT: &str =
    "accountId name localEndpointId localDevice { deviceId } kind privileged evidenceSources";
const PRESENT: &str = "classification { deviceType os roles } criticality checks";
const ALICE: &str = "ALICE@CORP.EXAMPLE";
const BOB: &str = "BOB@CORP.EXAMPLE";
const CAROL: &str = "CAROL@CORP.EXAMPLE";
/// The address of MAC 9, that of the device of endpoint 1.
const DESK: &str = "10.0.0.9";

// ---- Queries ----

/// Returns a request for the endpoint `endpoint` with the times `when`.
fn request(endpoint: &str, when: &str) -> String {
    format!(r#"{{ endpointId: "{endpoint}" {when} }}"#)
}

fn time(time: i64) -> String {
    format!(r#"at: "{}""#, rfc3339(time))
}

fn window(from: i64, to: i64) -> String {
    format!(r#"from: "{}", to: "{}""#, rfc3339(from), rfc3339(to))
}

/// Returns a request for endpoint `n` at `when`.
fn host_at(n: u8, when: i64) -> String {
    request(&id(n).to_string(), &time(when))
}

fn hosts(customer: u32, requests: &[String], arguments: &str) -> String {
    format!(
        r#"{{ daiResolveHost(customerId: "{customer}", requests: [{}] {arguments}) {{
            __typename
            ... on DaiResolveHostAnswer {{
                kind subjectId deviceId deviceName site siteName certainty evidenceSources
                accounts {{ {ACCOUNT} }} {PRESENT}
            }}
            ... on DaiResolveItemError {{ code message }}
        }} }}"#,
        requests.join(", ")
    )
}

/// Returns the outcomes of `requests` at `now`, each with its accounts.
async fn answers(schema: &TestSchema, requests: &[String], now: i64) -> Vec<Value> {
    let query = hosts(CUSTOMER, requests, ", withAccounts: true");
    let value = data_at(schema, &query, now).await;
    let outcomes = value["daiResolveHost"].as_array().unwrap().clone();
    assert_eq!(outcomes.len(), requests.len());
    outcomes
}

/// Returns the answer for endpoint `n` at `when`, asserting that its device is
/// known.
async fn answer(schema: &TestSchema, n: u8, when: String, now: i64) -> Value {
    let request = request(&id(n).to_string(), &when);
    let answer = answers(schema, &[request], now).await.remove(0);
    assert_eq!(answer["kind"], "DEVICE", "{answer}");
    answer
}

/// Returns the names of the accounts of `answer`, in its order.
fn names(answer: &Value) -> Vec<&str> {
    let accounts = answer["accounts"].as_array().unwrap();
    accounts
        .iter()
        .map(|account| account["name"].as_str().unwrap())
        .collect()
}

/// Returns the answer `daiResolve` gives for [`DESK`] at `when`.
async fn at_desk(schema: &TestSchema, when: i64, now: i64) -> Value {
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", withAccounts: true, items: [{}]) {{
            ... on DaiResolveAnswer {{ kind subjectId accounts {{ {ACCOUNT} }} {PRESENT} }}
        }} }}"#,
        at(DESK, when)
    );
    data_at(schema, &query, now).await["daiResolve"][0].clone()
}

/// Returns the names of the accounts at `when` in the answers of both queries
/// for the device of endpoint 1, asserting that they list the same accounts.
async fn both(schema: &TestSchema, when: i64, now: i64) -> Vec<String> {
    let of_host = answer(schema, 1, time(when), now).await;
    let of_address = at_desk(schema, when, now).await;
    assert_eq!(of_address["subjectId"], of_host["subjectId"]);
    assert_eq!(of_address["accounts"], of_host["accounts"]);
    names(&of_host).into_iter().map(str::to_string).collect()
}

/// Returns what the store answers for endpoint `n` at `when`, but for the
/// classification, as the query has to give it.
fn stored(store: &Store, n: u8, when: DaiResolveWhen, now: i64) -> Value {
    let endpoint = id(n);
    let items = [DaiEndpointResolveItem { endpoint, when }];
    let answer = store
        .dai_resolve_endpoints(CUSTOMER, &items, true, now)
        .unwrap()
        .remove(0)
        .unwrap();
    let DaiResolvedEndpoint {
        subject,
        device,
        device_name,
        site,
        site_name,
        certainty,
        evidence_sources,
        classification: _,
        criticality,
        checks,
    } = answer.device.unwrap();
    assert_eq!(
        evidence_sources,
        [review_database::DaiEvidenceSource::Observation(
            Kind::EndpointReport
        )]
    );
    json!({
        "__typename": "DaiResolveHostAnswer", "kind": "DEVICE", "subjectId": subject,
        "deviceId": device.to_string(), "deviceName": device_name, "site": site,
        "siteName": site_name, "certainty": format!("{certainty:?}").to_uppercase(),
        "evidenceSources": ["ENDPOINT_REPORT"],
        "accounts": expected_accounts(&answer.accounts.unwrap()),
        "criticality": criticality.map(|value| format!("{value:?}").to_uppercase()),
        "checks": checks.iter().map(|check| match check {
            review_database::DaiDeviceCheck::CriticalWithoutOwner => "CRITICAL_WITHOUT_OWNER",
            other => panic!("no test has {other:?}"),
        }).collect::<Vec<_>>(),
    })
}

/// Has endpoint 1 on a device to which an operator fixed [`DESK`], so that
/// `daiResolve` names it at every time too. Returns the first minute of the
/// agent and the device.
fn desk(schema: &TestSchema) -> (i64, String) {
    let (agent, site) = office(schema);
    let store = schema.store();
    let device = join(&store, 1, 9, agent.at(0));
    assert_eq!(fixed(&store, "DESK", &[9], &site, DESK), device);
    (agent.start, device)
}

/// Gives the customer a second site in use, `North`, and returns its token and
/// its sensor.
fn north(store: &Store) -> (String, String) {
    let sensor = sensor(store, "b.example.com", CUSTOMER);
    let site = store
        .create_dai_site(CUSTOMER, "North", std::slice::from_ref(&sensor), &[])
        .unwrap();
    (site, sensor)
}

// ---- Requests ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // One call that mixes every kind of outcome.
async fn each_request_has_its_outcome_at_its_place() {
    let schema = TestSchema::new().await;
    let (start, device) = desk(&schema);
    let t = |minutes: i64| start + minutes * MINUTE;
    let now = t(30);
    assert_eq!(answers(&schema, &[], now).await, Vec::<Value>::new());

    let (known, unknown) = (id(1).to_string(), id(99).to_string());
    let (inverted, instant) = (window(t(5), t(5) - 1), window(t(5), t(5)));
    let out_of_range = r#"at: "2300-01-01T00:00:00Z""#;
    let half_out_of_range = format!(r#"from: "1600-01-01T00:00:00Z", to: "{}""#, rfc3339(t(5)));
    let only_from = format!(r#"from: "{}""#, rfc3339(t(5)));
    let only_to = format!(r#"to: "{}""#, rfc3339(t(5)));
    let at_and_from = format!("{}, {only_from}", time(t(5)));
    let all_three = format!("{}, {}", time(t(5)), window(t(5), t(6)));
    let nulls = "at: null, from: null, to: null";
    let mut requests = Vec::new();
    let mut expected = Vec::new();
    for (when, code) in [
        (time(t(5)), None),
        (inverted, Some("INVERTED_WINDOW")),
        (window(t(1), t(9)), None),
        (String::new(), Some("INVALID_TIME")),
        (instant, None),
        (at_and_from, Some("INVALID_TIME")),
        (only_from, Some("INVALID_TIME")),
        (time(t(5)), None),
        (only_to, Some("INVALID_TIME")),
        (all_three, Some("INVALID_TIME")),
        (nulls.to_string(), Some("INVALID_TIME")),
        (out_of_range.to_string(), Some("INVALID_TIME")),
        (half_out_of_range, Some("INVALID_TIME")),
    ] {
        // The same for an endpoint, an unknown one and what is no id at all.
        for endpoint in [&known, &unknown, "desk-01", ""] {
            requests.push(request(endpoint, &when));
            let kind = if *endpoint == known {
                "DEVICE"
            } else {
                "UNKNOWN_ENDPOINT"
            };
            expected.push(code.unwrap_or(kind));
        }
    }
    let outcomes = answers(&schema, &requests, now).await;
    for ((outcome, expected), request) in outcomes.iter().zip(&expected).zip(&requests) {
        let given = outcome.get("kind").or(outcome.get("code")).unwrap();
        assert_eq!(given, expected, "{request}");
        if *expected == "DEVICE" {
            assert_eq!(outcome["deviceId"], device);
        }
        if let Some(message) = outcome["message"].as_str() {
            assert!(!message.contains("desk"), "{message}");
        }
    }
    // A repeated endpoint gets the same answer, and an instant is a time.
    assert_eq!(outcomes[0], outcomes[28]);
    assert_eq!(outcomes[0], outcomes[16]);
}

#[tokio::test]
async fn a_thousand_requests_are_answered_and_one_more_refuses_the_call() {
    let schema = TestSchema::new().await;
    let (start, _) = desk(&schema);
    let mut requests = vec![host_at(1, start + MINUTE); 998];
    requests.push(request("desk-01", &time(start)));
    requests.push(request("desk-01", ""));
    let outcomes = answers(&schema, &requests, start + MINUTE).await;
    assert_eq!(outcomes[997]["kind"], "DEVICE");
    assert_eq!(outcomes[998]["kind"], "UNKNOWN_ENDPOINT");
    assert_eq!(outcomes[999]["code"], "INVALID_TIME");
    requests.push(request("desk-01", ""));
    let error = refused(&schema, &hosts(CUSTOMER, &requests, "")).await;
    assert!(error.message.contains("1001"), "{}", error.message);
}

#[tokio::test]
async fn an_unknown_endpoint_is_answered_alike_whatever_the_cause() {
    let schema = TestSchema::new().await;
    let (start, _) = desk(&schema);
    {
        let store = schema.store();
        enable(&store, OTHER);
        enroll(&store, OTHER, &[7]);
        interfaces(&store, OTHER, 7, start, &[(7, "10.0.0.7")]);
        store
            .store_dai_endpoint_report(&status(7, start, &[]))
            .unwrap();
        process(&store, OTHER, &[7], start + MINUTE);
        // It reports, but has not sent its network interfaces.
        store
            .store_dai_endpoint_report(&status(3, start, &[]))
            .unwrap();
        process(&store, CUSTOMER, &[3], start);
    }
    let now = start + HOUR;
    let endpoints = [7, 3, 99].map(|n| id(n).to_string());
    let requests: Vec<String> = endpoints
        .iter()
        .map(String::as_str)
        .chain(["host-1", ""])
        .map(|endpoint| request(endpoint, &time(start + MINUTE)))
        .collect();
    let own = hosts(OTHER, &requests[..1], "");
    let own = data_at(&schema, &own, now).await;
    assert_eq!(own["daiResolveHost"][0]["kind"], "DEVICE");

    for (arguments, accounts) in [
        ("", Value::Null),
        (", withAccounts: false", Value::Null),
        (", withAccounts: true", json!([])),
    ] {
        let unknown = json!({
            "__typename": "DaiResolveHostAnswer", "kind": "UNKNOWN_ENDPOINT", "subjectId": null,
            "deviceId": null, "deviceName": null, "site": null, "siteName": null,
            "certainty": null, "evidenceSources": [], "accounts": accounts,
            "classification": null, "criticality": null, "checks": [],
        });
        let value = data_at(&schema, &hosts(CUSTOMER, &requests, arguments), now).await;
        assert_eq!(value["daiResolveHost"], json!(vec![unknown; 5]));
        // Without accounts no answer has a list, that of a device neither.
        let known = hosts(CUSTOMER, &[host_at(1, start + MINUTE)], arguments);
        let value = data_at(&schema, &known, now).await;
        assert_eq!(value["daiResolveHost"][0]["accounts"], accounts);
    }
}

// ---- The device ----

#[tokio::test]
async fn an_answer_has_every_value_of_the_store() {
    let schema = TestSchema::new().await;
    let (device, old, agent) = two_on_one(&schema).await;
    let t = |minutes: i64| agent.at(minutes);
    let now = t(30);
    {
        let store = schema.store();
        // A device without a name.
        enroll_as(&store, CUSTOMER, 5, "", "windows", false);
        let rows = DaiHostRows::Interface(Vec::new());
        table(&store, CUSTOMER, 5, t(0), "", rows);
        store
            .store_dai_endpoint_report(&status(5, t(0), &[]))
            .unwrap();
        process(&store, CUSTOMER, &[5], t(0));
        log_on(
            &store,
            [Logon::windows(1, 1, t(2)), Logon::linux(2, 1, 10, t(3))],
            t(4),
        );
    }
    let mutation = format!(
        r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{device}"], input: {{ criticality: CRITICAL }}) }}"#
    );
    data(&schema, &mutation).await;
    evaluate(&schema.store(), now);

    // Before and after the merge it is the surviving device.
    for (n, when) in [
        (1, DaiResolveWhen::At(t(4))),
        (2, DaiResolveWhen::At(t(4))),
        (2, DaiResolveWhen::At(t(1) - DAY)),
        (
            2,
            DaiResolveWhen::Window {
                from: t(0),
                to: now,
            },
        ),
        (5, DaiResolveWhen::At(t(4))),
    ] {
        let times = match when {
            DaiResolveWhen::At(at) => time(at),
            DaiResolveWhen::Window { from, to } => window(from, to),
        };
        let mut given = answer(&schema, n, times, now).await;
        let classification = given.as_object_mut().unwrap().remove("classification");
        assert!(classification.unwrap().is_object());
        assert_eq!(given, stored(&schema.store(), n, when, now), "{n} {when:?}");
        if n == 5 {
            assert_eq!(given["deviceName"], Value::Null);
            assert_eq!(given["criticality"], Value::Null);
        } else {
            assert_ne!(given["deviceId"], old);
            assert_eq!(given["deviceId"], device);
            assert_eq!(given["subjectId"], format!("dev:{device}"));
            assert!(given["deviceName"].is_string());
            assert_eq!(given["checks"], json!(["CRITICAL_WITHOUT_OWNER"]));
        }
    }
}

#[tokio::test]
async fn the_present_values_are_those_of_the_answer_for_an_address() {
    let schema = TestSchema::new().await;
    let (start, device) = desk(&schema);
    let t = |minutes: i64| start + minutes * MINUTE;
    let now = t(30);
    let present = |answer: &Value| {
        ["classification", "criticality", "checks"].map(|field| answer[field].clone())
    };
    let nothing = json!({ "deviceType": null, "os": null, "roles": [] });
    let reported = json!({ "deviceType": "SERVER", "os": null, "roles": ["DOMAIN_CONTROLLER"] });
    let given = json!({ "deviceType": "MOBILE", "os": null, "roles": ["DOMAIN_CONTROLLER"] });
    let critical = json!("CRITICAL");
    let checks = json!(["CRITICAL_WITHOUT_OWNER"]);
    for (step, expected) in [
        [nothing, Value::Null, json!([])],
        [reported, Value::Null, json!([])],
        [given, critical, checks],
    ]
    .into_iter()
    .enumerate()
    {
        if step == 1 {
            let role = ("domain_controller", "corp.example");
            let store = schema.store();
            os_table(&store, CUSTOMER, 1, t(2), role);
            store
                .store_dai_endpoint_report(&status(1, t(3), &[DESK]))
                .unwrap();
            process(&store, CUSTOMER, &[1], t(3));
        } else if step == 2 {
            super::classification::set(&schema, &device, "deviceType: MOBILE").await;
            let mutation = format!(
                r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{device}"], input: {{ criticality: CRITICAL }}) }}"#
            );
            data(&schema, &mutation).await;
            evaluate(&schema.store(), now);
        }
        // Also for a time before the values were given.
        for when in [t(1), t(20)] {
            let of_host = answer(&schema, 1, time(when), now).await;
            assert_eq!(present(&of_host), expected, "{step}");
            assert_eq!(present(&at_desk(&schema, when, now).await), expected);
        }
    }
}

#[tokio::test]
async fn the_site_is_the_one_of_the_addresses_or_none() {
    let schema = TestSchema::new().await;
    let (agent, default) = office(&schema);
    let t = |minutes: i64| agent.at(minutes);
    let now = t(500);
    {
        let store = schema.store();
        let adapters = [(9, DESK), (8, "10.1.0.8")];
        interfaces(&store, CUSTOMER, 1, t(0), &adapters);
        report_from(&store, 1, DESK, t(5), t(30));
    }
    let sites = async |when| {
        let answer = answer(&schema, 1, when, now).await;
        json!([answer["site"], answer["siteName"]])
    };
    let none = json!([null, null]);
    // Of a customer with one site in use, which is the default one.
    assert_eq!(sites(time(t(20))).await, json!([default, null]));
    assert_eq!(sites(time(t(400))).await, none);

    let (north, _) = north(&schema.store());
    let rows = [("10.1.0.0/16", None, north.as_str())];
    data(&schema, &replace(0, &rows)).await;
    report_from(&schema.store(), 1, "10.1.0.8", t(300), t(330));
    assert_eq!(sites(time(t(20))).await, json!([default, null]));
    assert_eq!(sites(time(t(320))).await, json!([north, "North"]));
    // Neither, and both.
    assert_eq!(sites(time(t(250))).await, none);
    assert_eq!(sites(window(t(20), t(320))).await, none);
}

#[tokio::test]
async fn a_duplicated_key_lowers_the_certainty_until_a_day_later_and_of_that_day() {
    let schema = TestSchema::new().await;
    let (start, _) = desk(&schema);
    let happened = start + 3 * HOUR;
    schema
        .store()
        .record_dai_duplicate_key(id(1), happened, happened)
        .unwrap();
    let until = happened + DAY;
    let (inside, outside) = (
        [
            time(happened),
            time(until - 1),
            window(happened - HOUR, happened),
            window(until - 1, until + HOUR),
            window(happened - HOUR, until + HOUR),
        ],
        [
            time(happened - 1),
            time(until),
            window(happened - HOUR, happened - 1),
            window(until, until + HOUR),
        ],
    );
    for (now, of_outside) in [(happened, "LOW"), (until - 1, "LOW"), (until, "HIGH")] {
        for when in &inside {
            let answer = answer(&schema, 1, when.clone(), now).await;
            assert_eq!(answer["certainty"], "LOW", "{when}");
        }
        for when in &outside {
            let answer = answer(&schema, 1, when.clone(), now).await;
            assert_eq!(answer["certainty"], of_outside, "{when}");
        }
    }
}

#[tokio::test]
async fn a_conflict_lowers_the_certainty_until_it_is_dismissed() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    {
        let store = schema.store();
        interfaces(&store, CUSTOMER, 1, agent.at(0), &[(9, DESK)]);
        // The two take turns, so they are alive at the same time.
        let mut times = DaiEndpointReportTimes::default();
        for (minute, n) in (1..).zip([1, 2, 1, 2]) {
            let mut report = status(n, agent.at(minute), &[]);
            report.hardware = hardware(5, Some(5));
            store.store_dai_endpoint_report(&report).unwrap();
            process_with(&store, CUSTOMER, &[n], &mut times, agent.at(minute));
        }
        join(&store, 3, 3, agent.at(5));
    }
    for (state, expected) in [
        (None, "LOW"),
        (Some("ACKNOWLEDGED"), "LOW"),
        (Some("DISMISSED"), "HIGH"),
        (Some("OPEN"), "LOW"),
    ] {
        if let Some(state) = state {
            let conflict = conflicts(&schema, "").await.remove(0);
            give(&schema, &conflict, state).await;
        }
        for (n, expected) in [(1, expected), (2, expected), (3, "HIGH")] {
            let answer = answer(&schema, n, time(agent.at(6)), agent.at(7)).await;
            assert_eq!(answer["certainty"], expected, "{n} {state:?}");
        }
    }
}

#[tokio::test]
async fn an_answer_does_not_depend_on_the_identification_being_on() {
    let schema = TestSchema::new().await;
    let (start, _) = desk(&schema);
    let now = start + HOUR;
    log_on(&schema.store(), [Logon::windows(1, 1, start)], now);
    let requests = [host_at(1, start + MINUTE), host_at(99, start)];
    let before = answers(&schema, &requests, now).await;
    assert_eq!(names(&before[0]), [ALICE]);
    set_enabled(&schema.store(), false);
    assert_eq!(answers(&schema, &requests, now).await, before);
}

// ---- Accounts ----

#[tokio::test]
async fn a_session_names_its_account_until_its_logoff_or_for_ten_hours() {
    let schema = TestSchema::new().await;
    let (start, device) = desk(&schema);
    let now = start + 3 * DAY;
    let h = |hours: i64| start + HOUR + hours * HOUR;
    {
        let store = schema.store();
        let other = join(&store, 2, 8, start + MINUTE);
        assert_ne!(other, device);
    }
    let other = device_of(&schema.store(), 2);
    merge(&schema, &device, &other).await;
    assert_eq!(both(&schema, h(0), now).await, Vec::<String>::new());
    log_on(
        &schema.store(),
        [
            // Ends by a logoff after more than 10 hours.
            Logon::windows(1, 1, h(0)),
            Logon::windows(1, 1, h(0)).ended(h(20)),
            // Has no end.
            Logon {
                name: "bob@corp.example",
                ..Logon::windows(1, 2, h(1))
            },
            // Has an estimated end after 3 hours, when the host, the other
            // one of the device, had started again.
            Logon {
                name: "carol@corp.example",
                ..Logon::linux(2, 1, 10, h(2))
            },
            Logon::linux(2, 2, 11, h(5)),
        ],
        now,
    );
    // The latest start comes first.
    for (when, expected) in [
        (h(0) - 1, vec![]),
        (h(0), vec![ALICE]),
        (h(1), vec![BOB, ALICE]),
        (h(2), vec![CAROL, BOB, ALICE]),
        (h(5) - 1, vec![CAROL, BOB, ALICE]),
        (h(5), vec!["ROOT", BOB, ALICE]),
        (h(7), vec!["ROOT", BOB, ALICE]),
        (h(11) - 1, vec!["ROOT", BOB, ALICE]),
        (h(11), vec!["ROOT", ALICE]),
        (h(15), vec![ALICE]),
        (h(20) - 1, vec![ALICE]),
        (h(20), vec![]),
    ] {
        assert_eq!(both(&schema, when, now).await, expected, "{when}");
    }
    let over_all = answer(&schema, 2, window(h(0), h(30)), now).await;
    assert_eq!(names(&over_all), ["ROOT", CAROL, BOB, ALICE]);
}

#[tokio::test]
async fn an_account_logged_on_comes_first_with_all_its_sources() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(t(1), DESK, 9),
                kerberos(t(3), DESK, "alice", super::REALM),
                radius(t(4), DESK, "carol@corp.example", Some(9)),
                ntlm(t(5), DESK, "bob@corp.example", "", ""),
            ],
        );
        apply_all(&store);
        join(&store, 1, 9, t(2));
        log_on(&store, [Logon::windows(1, 1, t(2))], t(6));
    }
    let sources = |answer: &Value| -> Vec<(String, Value)> {
        let accounts = answer["accounts"].as_array().unwrap();
        accounts
            .iter()
            .map(|account| {
                let name = account["name"].as_str().unwrap().to_string();
                (name, account["evidenceSources"].clone())
            })
            .collect()
    };
    let own = |name: &str, given: Value| (name.to_string(), given);
    let of_address = sources(&at_desk(&schema, t(6), t(8)).await);
    let alice = own(ALICE, json!(["KERBEROS", "LOGON_SESSION"]));
    assert_eq!(of_address[0], alice);
    assert_eq!(of_address.len(), 3, "{of_address:?}");
    for (name, given) in [(BOB, "NTLM"), (CAROL, "RADIUS_SESSION")] {
        let expected = own(name, json!([given]));
        assert!(of_address[1..].contains(&expected), "{of_address:?}");
    }
    // Evidence that only names the address is not used for an endpoint.
    let of_host = sources(&answer(&schema, 1, time(t(6)), t(8)).await);
    assert_eq!(
        of_host,
        [
            own(ALICE, json!(["LOGON_SESSION"])),
            own(CAROL, json!(["RADIUS_SESSION"])),
        ]
    );

    // Without `withAccounts` neither query lists any.
    let request = host_at(1, t(6));
    let value = data_at(&schema, &hosts(CUSTOMER, &[request], ""), t(8)).await;
    assert_eq!(value["daiResolveHost"][0]["accounts"], Value::Null);
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [{}]) {{ ... on DaiResolveAnswer {{ accounts {{ name }} }} }} }}"#,
        at(DESK, t(6))
    );
    let value = data_at(&schema, &query, t(8)).await;
    assert_eq!(value["daiResolve"][0]["accounts"], Value::Null);
}

#[tokio::test]
async fn an_account_with_a_logon_and_a_radius_session_is_listed_once_with_both() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(t(1), DESK, 9),
                radius(t(4), DESK, "alice@corp.example", Some(9)),
            ],
        );
        apply_all(&store);
        join(&store, 1, 9, t(2));
        log_on(&store, [Logon::windows(1, 1, t(2))], t(6));
    }
    assert_eq!(both(&schema, t(6), t(8)).await, [ALICE]);
    let of_host = answer(&schema, 1, time(t(6)), t(8)).await;
    let sources = of_host["accounts"][0]["evidenceSources"]
        .as_array()
        .unwrap();
    assert_eq!(sources.len(), 2, "{sources:?}");
    for source in ["LOGON_SESSION", "RADIUS_SESSION"] {
        assert!(sources.contains(&json!(source)), "{sources:?}");
    }
}

#[tokio::test]
async fn local_accounts_of_one_name_are_told_apart_and_their_devices_read_only_if_selected() {
    let schema = TestSchema::new().await;
    let (start, device) = desk(&schema);
    let now = start + HOUR;
    let other = join(&schema.store(), 2, 8, start + MINUTE);
    merge(&schema, &device, &other).await;
    log_on(
        &schema.store(),
        [
            Logon::linux(1, 1, 10, start + 2 * MINUTE),
            Logon::linux(2, 1, 10, start + 3 * MINUTE),
            Logon::windows(1, 1, start + 4 * MINUTE),
        ],
        now,
    );
    let when = start + 5 * MINUTE;
    let of_host = answer(&schema, 1, time(when), now).await;
    let accounts = of_host["accounts"].clone();
    assert_eq!(accounts, at_desk(&schema, when, now).await["accounts"]);
    let told: Vec<_> = accounts
        .as_array()
        .unwrap()
        .iter()
        .map(|account| {
            let fields = ["name", "localEndpointId", "localDevice"];
            json!(fields.map(|field| account[field].clone()))
        })
        .collect();
    let on = json!({ "deviceId": device });
    assert_eq!(
        told,
        [
            json!([ALICE, null, null]),
            json!(["ROOT", id(2).to_string(), on]),
            json!(["ROOT", id(1).to_string(), on]),
        ]
    );
    assert_ne!(accounts[1]["accountId"], accounts[2]["accountId"]);

    // The devices of all answers are read together, and only for the field.
    let requests = [host_at(1, when), host_at(2, when)].join(", ");
    let items = [at(DESK, when), at(DESK, when)].join(", ");
    for (field, expected) in [("name localEndpointId", 0), ("localDevice { deviceId }", 1)] {
        for query in [
            format!(
                r#"{{ daiResolveHost(customerId: "{CUSTOMER}", withAccounts: true, requests: [{requests}]) {{ ... on DaiResolveHostAnswer {{ accounts {{ {field} }} }} }} }}"#
            ),
            format!(
                r#"{{ daiResolve(customerId: "{CUSTOMER}", withAccounts: true, items: [{items}]) {{ ... on DaiResolveAnswer {{ accounts {{ {field} }} }} }} }}"#
            ),
        ] {
            assert_eq!(with_reads(&schema, &query).await.1, expected, "{query}");
        }
    }
}

#[tokio::test]
async fn a_local_account_of_an_endpoint_that_has_no_device_any_more_has_none() {
    let schema = TestSchema::new().await;
    let (agent, site) = office(&schema);
    // Past the time after which retention takes a virtual desktop off its
    // device.
    let removed = agent.at(0) + 181 * DAY;
    let when = removed - DAY;
    {
        let store = schema.store();
        enroll_as(&store, CUSTOMER, 5, "vdi", "linux", true);
        let device = join(&store, 5, 5, agent.at(0));
        assert_eq!(fixed(&store, "VDI", &[5], &site, "10.0.0.5"), device);
        log_on(&store, [Logon::linux(5, 1, 10, when)], when);
        apply_retention(&store, removed);
        assert_eq!(store.dai_endpoint_device(CUSTOMER, id(5)).unwrap(), None);
    }
    let answer = answer(&schema, 5, time(when), removed).await;
    let account = &answer["accounts"][0];
    assert_eq!(account["name"], "ROOT");
    assert_eq!(account["localEndpointId"], id(5).to_string());
    assert_eq!(account["localDevice"], Value::Null);
}

#[tokio::test]
async fn an_operator_makes_an_account_privileged_and_the_host_does_not() {
    let schema = TestSchema::new().await;
    let (start, _) = desk(&schema);
    let (when, now) = (start + 10 * MINUTE, start + HOUR);
    {
        let store = schema.store();
        group_table(&store, 1, start + MINUTE, sudo_group(&["root"]), false);
        log_on(&store, [Logon::linux(1, 1, 10, start + 2 * MINUTE)], now);
    }
    let root = account_named(&schema, "ROOT").await.parse().unwrap();
    for (privilege, expected) in [
        (None, false),
        (Some(DaiOperatorPrivilege::Privileged), true),
        (Some(DaiOperatorPrivilege::NotPrivileged), false),
    ] {
        if privilege.is_some() {
            let store = schema.store();
            let stored = store.dai_account(CUSTOMER, root, now).unwrap().unwrap();
            store
                .update_dai_account(CUSTOMER, root, stored.row.revision, None, privilege)
                .unwrap();
        }
        let of_host = answer(&schema, 1, time(when), now).await;
        assert_eq!(of_host["accounts"][0]["privileged"], expected);
        let of_address = at_desk(&schema, when, now).await;
        assert_eq!(of_address["accounts"], of_host["accounts"]);
    }
}

#[tokio::test]
async fn a_privileged_group_of_a_domain_makes_an_account_privileged() {
    let schema = TestSchema::new().await;
    let (start, _) = desk(&schema);
    let t = |minutes: i64| start + minutes * MINUTE;
    let now = t(30);
    {
        let store = schema.store();
        let members = [sid(1101)];
        domain_controller(&store, 1, t(6), &[(&sid(512), &members)]);
        for (name, rid) in [("alice", 1101), ("bob", 1102)] {
            named(&store, 1, ("corp.example", name), rid, t(7));
        }
        let bob = Logon {
            name: "bob@corp.example",
            ..Logon::windows(1, 2, t(9))
        };
        log_on(&store, [Logon::windows(1, 1, t(8)), bob], now);
    }
    assert_eq!(both(&schema, t(10), now).await, [BOB, ALICE]);
    let answer = answer(&schema, 1, time(t(10)), now).await;
    assert_eq!(answer["accounts"][0]["privileged"], false);
    assert_eq!(answer["accounts"][1]["privileged"], true);
}

#[tokio::test]
async fn only_an_answer_that_is_a_device_has_the_accounts_logged_on() {
    let schema = TestSchema::new().await;
    let (start, _) = desk(&schema);
    let (when, now) = (start + 10 * MINUTE, start + HOUR);
    log_on(&schema.store(), [Logon::windows(1, 1, start)], now);
    assert_eq!(both(&schema, when, now).await, [ALICE]);

    // Nothing is known of this address.
    let other = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", withAccounts: true, items: [{}]) {{ ... on DaiResolveAnswer {{ kind accounts {{ name }} }} }} }}"#,
        at("10.0.0.77", when)
    );
    let ip_subject = json!([{ "kind": "IP_SUBJECT", "accounts": [] }]);
    let value = data_at(&schema, &other, now).await;
    assert_eq!(value["daiResolve"], ip_subject);

    // The address of the device is declared shared. The endpoint is not.
    let site = default_site(&schema.store(), CUSTOMER);
    let declare = super::shared_ips::replace(0, &[(&site, DESK, "")]);
    data_at(&schema, &declare, now).await;
    let of_address = at_desk(&schema, when, now).await;
    assert_eq!(of_address["kind"], "IP_SUBJECT");
    assert_eq!(of_address["accounts"], json!([]));
    let of_host = answer(&schema, 1, time(when), now).await;
    assert_eq!(names(&of_host), [ALICE]);
}

// ---- Endpoint ids among the sensors ----

/// Returns what `daiResolve` says of each of `items`: the site, or the code of
/// the error, and the subject.
async fn placed(schema: &TestSchema, items: &[(&str, Value)], now: i64) -> Vec<Value> {
    let items: Vec<String> = items
        .iter()
        .map(|(address, sensors)| with_sensors(&at(address, now), &sensors.to_string()))
        .collect();
    let value = data_at(schema, &resolve(CUSTOMER, &items, false), now).await;
    let outcomes = value["daiResolve"].as_array().unwrap();
    outcomes
        .iter()
        .map(|outcome| match outcome.get("code") {
            Some(code) => json!([code]),
            None => json!([outcome["site"], outcome["subjectId"]]),
        })
        .collect()
}

#[tokio::test]
async fn an_endpoint_among_the_sensors_is_at_the_site_of_the_table_or_the_only_one() {
    const EXTERNAL: &str = "203.0.113.9";
    const INTERNAL: &str = "10.1.0.77";
    let schema = TestSchema::new().await;
    let (agent, default) = office(&schema);
    // A site changes at the next 5-minute boundary.
    let now = agent.at(10);
    let (known, other, unknown) = (id(1).to_string(), id(2).to_string(), id(99).to_string());
    let external = format!("ip:{EXTERNAL}");
    let only = placed(
        &schema,
        &[
            (INTERNAL, json!([known])),
            (INTERNAL, json!([unknown])),
            (EXTERNAL, json!([known])),
            (EXTERNAL, json!([unknown])),
        ],
        now,
    )
    .await;
    let inside = json!([default, format!("ip:{INTERNAL}")]);
    assert_eq!(only[..2], [inside.clone(), inside]);
    for outcome in &only[2..] {
        assert_eq!(outcome[1], external);
    }

    let (north, there) = north(&schema.store());
    let rows = [("10.1.0.0/16", Some(known.as_str()), north.as_str())];
    data(&schema, &replace(0, &rows)).await;
    let here = &agent.sensor;
    let several = placed(
        &schema,
        &[
            (INTERNAL, json!([known])),
            // No row for the other endpoint, nor for the other address.
            (INTERNAL, json!([other])),
            ("10.2.0.77", json!([known])),
            (INTERNAL, json!([unknown])),
            // With a sensor at the same site, and at another one.
            (INTERNAL, json!([there, known])),
            (INTERNAL, json!([here, known])),
            // One endpoint without a site decides.
            (INTERNAL, json!([here, there, known, other])),
            (EXTERNAL, json!([other])),
            (EXTERNAL, json!([unknown])),
        ],
        now,
    )
    .await;
    let at_north = json!([north, format!("ip:{north}/{INTERNAL}")]);
    let no_site = json!(["NO_SITE"]);
    assert_eq!(
        several[..7],
        [
            at_north.clone(),
            no_site.clone(),
            no_site.clone(),
            no_site.clone(),
            at_north,
            json!(["SITE_AMBIGUOUS"]),
            no_site,
        ]
    );
    for outcome in &several[7..] {
        assert_eq!(outcome[1], external);
    }
}
