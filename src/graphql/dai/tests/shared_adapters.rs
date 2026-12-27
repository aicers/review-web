//! What the reads tell of an adapter that several computers share: the marks
//! of resolve answers, of the bindings of an explanation and of a device's
//! address history, and of the identifiers of a device.

use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::device_endpoints::join;
use super::endpoints::{interfaces, office, process, report_from};
use super::resolve::{at, window};
use super::{CUSTOMER, DAY, MINUTE, ack, apply_all, data_at, mac_text, rfc3339};
use crate::graphql::TestSchema;

/// The MAC of the docking station both computers use.
const DOCK: u8 = 7;
/// The address the docking station gets.
const DOCKED: &str = "10.0.0.50";

/// Returns the answers to `items` at `now`, each with its mark and, if
/// `explain`, those of its bindings.
async fn resolved(schema: &TestSchema, items: &[String], explain: bool, now: i64) -> Vec<Value> {
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [{}], withExplanation: {explain}) {{
            ... on DaiResolveAnswer {{
                kind deviceIds sharedAdapter
                explanation {{ bindings {{ deviceId start sharedAdapter }} }}
            }}
        }} }}"#,
        items.join(", ")
    );
    data_at(schema, &query, now).await["daiResolve"]
        .as_array()
        .unwrap()
        .clone()
}

/// Returns the identifiers and the address history of `device` at `now`.
async fn detail(schema: &TestSchema, device: &str, now: i64) -> Value {
    let query = format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
            identifiers {{ kind value sharedAdapter }}
            ipHistory {{ ip start sharedAdapter }}
        }} }}"#
    );
    data_at(schema, &query, now).await["daiDevice"].clone()
}

/// Returns the start and the mark of each binding of `detail` at [`DOCKED`],
/// oldest first.
fn docked(detail: &Value) -> Vec<(Value, Value)> {
    let mut bindings: Vec<_> = detail["ipHistory"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|binding| binding["ip"] == DOCKED)
        .map(|binding| (binding["start"].clone(), binding["sharedAdapter"].clone()))
        .collect();
    bindings.sort_unstable_by_key(|(start, _)| super::timestamp(start));
    bindings
}

/// Returns the values of the marked identifiers of `detail`, having asserted
/// that it lists others too.
fn marked(detail: &Value) -> Vec<&Value> {
    let identifiers = detail["identifiers"].as_array().unwrap();
    let (marked, others): (Vec<&Value>, Vec<&Value>) = identifiers
        .iter()
        .partition(|identifier| identifier["sharedAdapter"] == true);
    assert!(others.iter().all(|other| other["sharedAdapter"] == false));
    assert!(others.iter().any(|other| other["kind"] == "MAC"));
    assert!(others.iter().any(|other| other["kind"] == "ENDPOINT_ID"));
    marked
        .iter()
        .map(|identifier| &identifier["value"])
        .collect()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One history, read in each way that shows a mark.
async fn what_rests_on_a_shared_adapter_whose_user_is_unknown_is_marked() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let (holder, other) = {
        let store = schema.store();
        let holder = join(&store, 1, 1, t(0));
        let other = join(&store, 2, 2, t(0));
        // The first computer to report the docking station holds its MAC.
        for n in [1, 2] {
            let own = format!("10.0.0.{n}");
            let time = t(i64::from(n));
            interfaces(
                &store,
                CUSTOMER,
                n,
                time,
                &[(n, &own), (DOCK, "10.0.0.107")],
            );
            process(&store, CUSTOMER, &[n], time);
        }
        // The other computer is found at minute 12, nobody at minute 60, and
        // the holder at minute 102.
        report_from(&store, 2, DOCKED, t(5), t(15));
        report_from(&store, 1, DOCKED, t(95), t(105));
        agent.send(
            &store,
            vec![
                ack(t(12), DOCKED, DOCK),
                ack(t(60), DOCKED, DOCK),
                ack(t(102), DOCKED, DOCK),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], t(130));
        apply_all(&store);
        (holder, other)
    };
    assert_ne!(holder, other);
    let now = t(131);

    let mut both = [holder.as_str(), other.as_str()];
    both.sort_unstable();
    let binding = |device: &str, minute: i64, shared: bool| json!({ "deviceId": device, "start": rfc3339(t(minute)), "sharedAdapter": shared });
    let answer = |kind: &str, devices: &[&str], shared: bool, bindings: &[Value]| {
        json!({
            "kind": kind, "deviceIds": devices, "sharedAdapter": shared,
            "explanation": { "bindings": bindings },
        })
    };
    let (found, unfound, own) = (
        binding(&other, 12, false),
        binding(&holder, 60, true),
        binding(&holder, 102, false),
    );
    let cases = [
        // The computer was found.
        (
            at(DOCKED, t(14)),
            answer("DEVICE", &[&other], false, std::slice::from_ref(&found)),
        ),
        (
            at(DOCKED, t(104)),
            answer("DEVICE", &[&holder], false, std::slice::from_ref(&own)),
        ),
        // It was not.
        (
            at(DOCKED, t(62)),
            answer("DEVICE", &[&holder], true, std::slice::from_ref(&unfound)),
        ),
        // Both, of one device.
        (
            window(DOCKED, t(62), t(104)),
            answer("DEVICE", &[&holder], true, &[unfound.clone(), own]),
        ),
        // Both, of two devices.
        (
            window(DOCKED, t(14), t(62)),
            answer("AMBIGUOUS", &both, false, &[found, unfound]),
        ),
        // No device.
        (
            at("10.0.0.99", t(62)),
            answer("IP_SUBJECT", &[], false, &[]),
        ),
    ];
    let (items, mut expected): (Vec<String>, Vec<Value>) = cases.into_iter().unzip();
    assert_eq!(resolved(&schema, &items, true, now).await, expected);
    // The mark does not depend on the explanation.
    for answer in &mut expected {
        answer["explanation"] = Value::Null;
    }
    assert_eq!(resolved(&schema, &items, false, now).await, expected);

    // The address history has the marks of the bindings, and the MAC is marked
    // for the device that holds it.
    let start_of = |minute: i64| json!(rfc3339(t(minute)));
    let of_holder = detail(&schema, &holder, now).await;
    assert_eq!(
        docked(&of_holder),
        [(start_of(60), json!(true)), (start_of(102), json!(false)),]
    );
    assert_eq!(marked(&of_holder), [&json!(mac_text(DOCK))]);
    let of_other = detail(&schema, &other, now).await;
    assert_eq!(docked(&of_other), [(start_of(12), json!(false))]);
    assert_eq!(marked(&of_other), Vec::<&Value>::new());

    // 30 days after the reports the MAC is no longer marked, unlike the
    // binding.
    let later = detail(&schema, &holder, now + 31 * DAY).await;
    assert_eq!(marked(&later), Vec::<&Value>::new());
    assert_eq!(docked(&later), docked(&of_holder));
    let held: Vec<&Value> = later["identifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|identifier| &identifier["value"])
        .collect();
    assert!(held.contains(&&json!(mac_text(DOCK))));
}
