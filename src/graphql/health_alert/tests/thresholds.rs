use review_database::{AlertKind, AlertLevel, AlertThresholdSet};

use super::*;

/// The kinds that have a value at both levels, by field: the default warning and
/// critical level and the allowed values.
const VALUED: [(&str, &str, [f64; 4]); 7] = [
    ("cpuUsage", "CPU_USAGE", [80.0, 95.0, 10.0, 100.0]),
    ("memoryUsage", "MEMORY_USAGE", [80.0, 95.0, 10.0, 100.0]),
    ("diskUsage", "DISK_USAGE", [80.0, 95.0, 10.0, 100.0]),
    ("receiveErrors", "RECEIVE_ERRORS", [0.01, 0.1, 0.001, 100.0]),
    ("captureLoss", "CAPTURE_LOSS", [0.1, 1.0, 0.001, 100.0]),
    ("storageLoss", "STORAGE_LOSS", [0.1, 1.0, 0.001, 100.0]),
    ("clock", "CLOCK", [0.5, 1.0, 0.1, 60.0]),
];
/// Those whose warning is only on or off: the default and the allowed values.
const HALF_VALUED: [(&str, &str, [f64; 3]); 2] = [
    ("unsentRecords", "UNSENT_RECORDS", [1.0, 0.001, 100.0]),
    (
        "packetRetention",
        "PACKET_RETENTION",
        [168.0, 24.0, 8_760.0],
    ),
];
/// The levels that are only on or off, of the installation.
const SWITCHES: [(&str, &str); 8] = [
    ("unsentRecords", "warning"),
    ("packetRetention", "warning"),
    ("noTraffic", "warning"),
    ("noTraffic", "critical"),
    ("linkDown", "critical"),
    ("componentStopped", "critical"),
    ("noDataStoreConnection", "critical"),
    ("metricsMissing", "warning"),
];

const SET: &str = "
    cpuUsage { ...both } memoryUsage { ...both } diskUsage { ...both }
    receiveErrors { ...both } captureLoss { ...both } storageLoss { ...both }
    clock { ...both }
    unsentRecords { warning critical { on value } }
    packetRetention { warning critical { on value } }
    noTraffic { warning critical } linkDown { critical } componentStopped { critical }
    noDataStoreConnection { critical } metricsMissing { warning }";
const OWN: &str = "
    cpuUsage { ...own } memoryUsage { ...own } diskUsage { ...own }
    receiveErrors { ...own } captureLoss { ...own } storageLoss { ...own }
    clock { ...own }
    unsentRecords { warning critical { state value } }
    packetRetention { warning critical { state value } }
    noTraffic { critical } linkDown { critical } componentStopped { critical }
    noDataStoreConnection { critical } metricsMissing { warning }
    noTrafficOff { sensor port }";
const BOTH: &str = "fragment both on HealthAlertValueLevels \
                    { warning { on value } critical { on value } }";
const OWN_BOTH: &str = "fragment own on HostHealthAlertValueLevels \
                        { warning { state value } critical { state value } }";

/// Returns the thresholds of the issue's table as the API returns them.
pub(super) fn defaults() -> Value {
    let mut set = json!({
        "noTraffic": {"warning": true, "critical": true},
        "linkDown": {"critical": true},
        "componentStopped": {"critical": true},
        "noDataStoreConnection": {"critical": true},
        "metricsMissing": {"warning": true}
    });
    for (field, _, [warning, critical, ..]) in VALUED {
        set[field] = json!({
            "warning": {"on": true, "value": warning},
            "critical": {"on": true, "value": critical}
        });
    }
    for (field, _, [critical, ..]) in HALF_VALUED {
        set[field] = json!({"warning": true, "critical": {"on": true, "value": critical}});
    }
    set
}

/// Renders `value` as a GraphQL literal, whose names have no quotes.
fn literal(value: &Value) -> String {
    match value {
        Value::Object(fields) => {
            let fields: Vec<_> = fields
                .iter()
                .map(|(name, value)| format!("{name}: {}", literal(value)))
                .collect();
            format!("{{{}}}", fields.join(", "))
        }
        value => value.to_string(),
    }
}

pub(super) fn change(set: &Value, revision: &str) -> String {
    format!(
        "mutation {{ updateHealthAlertThresholds(thresholds: {}, revision: \"{revision}\") }}",
        literal(set)
    )
}

pub(super) fn change_host(hostname: &str, own: &str, revision: &str) -> String {
    format!(
        "mutation {{ updateHostHealthAlertThresholds(hostname: \"{hostname}\", \
         own: {{{own}}}, revision: \"{revision}\") }}"
    )
}

async fn installation(schema: &TestSchema) -> Value {
    let query = format!("{{ healthAlertThresholds {{ revision thresholds {{ {SET} }} }} }} {BOTH}");
    admin(schema, &query).await["healthAlertThresholds"].take()
}

fn hosts_query(hostnames: &[&str]) -> String {
    format!(
        "{{ hostHealthAlertThresholds(hostnames: {hostnames:?}) \
         {{ hostname revision own {{ {OWN} }} resulting {{ {SET} }} }} }} {BOTH} {OWN_BOTH}"
    )
}

async fn host(schema: &TestSchema, hostname: &str) -> Value {
    admin(schema, &hosts_query(&[hostname])).await["hostHealthAlertThresholds"][0].take()
}

/// Makes the change of the installation's set, which must succeed, and returns
/// the new revision.
async fn set(schema: &TestSchema, thresholds: &Value) -> String {
    let revision = installation(schema).await["revision"].take();
    let query = change(thresholds, revision.as_str().unwrap());
    let new = admin(schema, &query).await["updateHealthAlertThresholds"].take();
    assert_ne!(new, revision);
    assert_eq!(installation(schema).await["revision"], new);
    new.as_str().unwrap().to_string()
}

async fn set_host(schema: &TestSchema, hostname: &str, own: &str) -> String {
    let revision = host(schema, hostname).await["revision"].take();
    let query = change_host(hostname, own, revision.as_str().unwrap());
    let new = admin(schema, &query).await["updateHostHealthAlertThresholds"].take();
    assert_eq!(host(schema, hostname).await["revision"], new);
    new.as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_new_installation_has_the_defaults_and_each_level_is_turned_off_alone() {
    let schema = TestSchema::new().await;
    assert_eq!(
        installation(&schema).await,
        json!({"revision": FIRST, "thresholds": defaults()})
    );
    let mut levels: Vec<_> = SWITCHES
        .iter()
        .map(|(field, level)| (*field, *level, false))
        .collect();
    for (field, _, _) in VALUED {
        levels.extend([(field, "warning", true), (field, "critical", true)]);
    }
    levels.extend(HALF_VALUED.map(|(field, _, _)| (field, "critical", true)));
    assert_eq!(levels.len(), AlertThresholdSet::default().iter().count());
    for (field, level, valued) in levels {
        let mut set_off = defaults();
        if valued {
            set_off[field][level]["on"] = json!(false);
        } else {
            set_off[field][level] = json!(false);
        }
        set(&schema, &set_off).await;
        assert_eq!(installation(&schema).await["thresholds"], set_off);
    }
}

#[tokio::test]
async fn exactly_the_allowed_values_are_accepted() {
    let schema = TestSchema::new().await;
    let mut cases = Vec::new();
    for (field, kind, [_, _, min, max]) in VALUED {
        // The other level is off, so that it cannot be inverted.
        cases.push((field, kind, "warning", "critical", min, max));
        cases.push((field, kind, "critical", "warning", min, max));
    }
    for (field, kind, [_, min, max]) in HALF_VALUED {
        cases.push((field, kind, "critical", "", min, max));
    }
    for (field, kind, level, other, min, max) in cases {
        let with = |value: f64| {
            let mut set = defaults();
            set[field][level]["value"] = json!(value);
            if !other.is_empty() {
                set[field][other]["on"] = json!(false);
            }
            set
        };
        for value in [min, max] {
            set(&schema, &with(value)).await;
            assert_eq!(
                installation(&schema).await["thresholds"][field][level]["value"],
                value
            );
        }
        let before = installation(&schema).await;
        for (value, on) in [
            (min * 0.999, true),
            (max * 1.001, true),
            (-min, true),
            // A level that is off is checked too.
            (max * 1.001, false),
        ] {
            let mut set = with(value);
            set[field][level]["on"] = json!(on);
            let query = change(&set, before["revision"].as_str().unwrap());
            assert_eq!(
                refusal(&schema, &query).await,
                json!({
                    "code": "HEALTH_ALERT_THRESHOLD_OUT_OF_RANGE", "kind": kind,
                    "level": level.to_uppercase(), "min": min, "max": max
                })
            );
        }
        let mut missing = defaults();
        missing[field][level] = json!({"on": false});
        assert_eq!(
            refusal(
                &schema,
                &change(&missing, before["revision"].as_str().unwrap())
            )
            .await,
            json!({
                "code": "HEALTH_ALERT_THRESHOLD_VALUE_MISMATCH", "kind": kind,
                "level": level.to_uppercase()
            })
        );
        assert_eq!(installation(&schema).await, before);
    }
}

#[tokio::test]
async fn a_value_that_is_not_a_number_is_refused_as_out_of_range() {
    let schema = TestSchema::new().await;
    let mut set = AlertThresholdSet::default();
    set.set(
        AlertKind::Clock,
        AlertLevel::Warning,
        review_database::AlertThreshold::at(f64::NAN),
    );
    let error = super::super::threshold::set_installation(&schema.store(), &set, FIRST)
        .err()
        .unwrap();
    let extensions = serde_json::to_value(error.extensions.unwrap()).unwrap();
    assert_eq!(extensions["code"], "HEALTH_ALERT_THRESHOLD_OUT_OF_RANGE");
    assert_eq!(extensions["kind"], "CLOCK");
    assert_eq!(extensions["level"], "WARNING");
}

#[tokio::test]
async fn levels_of_a_host_that_follow_are_off_or_are_on_stay_apart() {
    let schema = three_hosts().await;
    let untouched = host(&schema, HOST_A).await;
    assert_eq!(untouched["revision"], FIRST);
    assert_eq!(untouched["resulting"], defaults());
    let follows = json!({"state": "FOLLOWS", "value": null});
    assert_eq!(
        untouched["own"]["cpuUsage"],
        json!({"warning": follows, "critical": follows})
    );
    assert_eq!(untouched["own"]["linkDown"]["critical"], "FOLLOWS");
    assert_eq!(untouched["own"]["noTrafficOff"], json!([]));

    set_host(
        &schema,
        HOST_A,
        "cpuUsage: {warning: {state: OFF}, critical: {state: ON, value: 90.5}},
         memoryUsage: {warning: {state: FOLLOWS}, critical: {state: ON, value: 95}},
         packetRetention: {warning: OFF, critical: {state: ON, value: 24}},
         linkDown: {critical: OFF}, metricsMissing: {warning: ON},
         noTrafficOff: [{sensor: \"gone\", port: \" p 1\"}, {sensor: \"gone\", port: \"p0\"},
                        {sensor: \"gone\", port: \"p0\"}]",
    )
    .await;
    let mut own = untouched["own"].clone();
    let on = |value: f64| json!({"state": "ON", "value": value});
    own["cpuUsage"] = json!({"warning": {"state": "OFF", "value": null}, "critical": on(90.5)});
    // The value of the installation, but set by the host.
    own["memoryUsage"]["critical"] = on(95.0);
    own["packetRetention"] = json!({"warning": "OFF", "critical": on(24.0)});
    own["linkDown"]["critical"] = json!("OFF");
    own["metricsMissing"]["warning"] = json!("ON");
    own["noTrafficOff"] =
        json!([{"sensor": "gone", "port": " p 1"}, {"sensor": "gone", "port": "p0"}]);

    let resulting = |mut set: Value| {
        set["cpuUsage"] = json!({
            "warning": {"on": false, "value": null}, "critical": {"on": true, "value": 90.5}
        });
        set["memoryUsage"]["critical"] = json!({"on": true, "value": 95.0});
        set["packetRetention"] = json!({"warning": false, "critical": {"on": true, "value": 24.0}});
        set["linkDown"]["critical"] = json!(false);
        set["metricsMissing"]["warning"] = json!(true);
        set
    };
    let stored = host(&schema, HOST_A).await;
    assert_eq!(stored["own"], own);
    assert_eq!(stored["resulting"], resulting(defaults()));

    // Only the levels that follow change with the installation.
    let mut changed = defaults();
    changed["cpuUsage"] = json!({
        "warning": {"on": true, "value": 20.0}, "critical": {"on": false, "value": 30.0}
    });
    changed["memoryUsage"] = json!({
        "warning": {"on": true, "value": 40.0}, "critical": {"on": false, "value": 50.0}
    });
    changed["linkDown"]["critical"] = json!(true);
    changed["metricsMissing"]["warning"] = json!(false);
    changed["clock"]["warning"]["on"] = json!(false);
    set(&schema, &changed).await;
    let after = host(&schema, HOST_A).await;
    assert_eq!(after["own"], own);
    assert_eq!(after["revision"], stored["revision"]);
    assert_eq!(after["resulting"], resulting(changed.clone()));
    // The installation turned the level off, and its value is still there.
    assert_eq!(after["resulting"]["clock"]["warning"]["value"], 0.5);

    // An empty set follows in everything again.
    set_host(&schema, HOST_A, "").await;
    let emptied = host(&schema, HOST_A).await;
    assert_eq!(emptied["own"], untouched["own"]);
    assert_eq!(emptied["resulting"], changed);
    assert_eq!(
        admin(&schema, ADMIN_ONLY).await["hostsWithHealthAlertThresholds"],
        json!([])
    );
}

#[tokio::test]
async fn a_host_level_has_a_value_exactly_if_it_is_on() {
    let schema = three_hosts().await;
    for level in [
        "{state: ON}",
        "{state: OFF, value: 50}",
        "{state: FOLLOWS, value: 50}",
        "{value: 50}",
    ] {
        let query = change_host(HOST_A, &format!("diskUsage: {{critical: {level}}}"), FIRST);
        assert_eq!(
            refusal(&schema, &query).await,
            json!({
                "code": "HEALTH_ALERT_THRESHOLD_VALUE_MISMATCH", "kind": "DISK_USAGE",
                "level": "CRITICAL"
            })
        );
    }
    let query = change_host(HOST_A, "clock: {warning: {state: ON, value: 61}}", FIRST);
    let refused = refusal(&schema, &query).await;
    assert_eq!(refused["code"], "HEALTH_ALERT_THRESHOLD_OUT_OF_RANGE");
    assert_eq!(refused["kind"], "CLOCK");
    assert_eq!(host(&schema, HOST_A).await["revision"], FIRST);
}

#[tokio::test]
async fn an_inverted_change_names_every_host_and_kind() {
    const INVERTED: &str = "HEALTH_ALERT_THRESHOLDS_INVERTED";
    let schema = three_hosts().await;
    // Equal levels are allowed, and a level that is off inverts nothing.
    let mut equal = defaults();
    equal["cpuUsage"]["warning"]["value"] = json!(95.0);
    set(&schema, &equal).await;
    let mut off = defaults();
    off["cpuUsage"]["warning"] = json!({"on": false, "value": 99.0});
    set(&schema, &off).await;
    set(&schema, &defaults()).await;

    // Each host sets one level only.
    set_host(
        &schema,
        HOST_A,
        "cpuUsage: {critical: {state: ON, value: 85}}, clock: {warning: {state: ON, value: 0.9}}",
    )
    .await;
    set_host(
        &schema,
        LONE,
        "cpuUsage: {critical: {state: ON, value: 80}}",
    )
    .await;
    set_host(
        &schema,
        HOST_B,
        "cpuUsage: {critical: {state: OFF}}, noTrafficOff: [{sensor: \"s\", port: \"p\"}]",
    )
    .await;

    let place = |kind: &str, host: Option<&str>| json!({"kind": kind, "host": host});
    let mut one = defaults();
    one["cpuUsage"]["warning"]["value"] = json!(82.0);
    let mut two = one.clone();
    two["cpuUsage"]["warning"]["value"] = json!(86.0);
    let mut with_clock = two.clone();
    with_clock["clock"]["critical"]["value"] = json!(0.8);
    with_clock["clock"]["warning"]["value"] = json!(0.7);
    let mut itself = defaults();
    itself["storageLoss"]["warning"]["value"] = json!(2.0);
    let before = installation(&schema).await;
    for (set, places) in [
        (one, vec![place("CPU_USAGE", Some(LONE))]),
        (
            two,
            vec![
                place("CPU_USAGE", Some(HOST_A)),
                place("CPU_USAGE", Some(LONE)),
            ],
        ),
        (
            with_clock,
            vec![
                place("CPU_USAGE", Some(HOST_A)),
                place("CLOCK", Some(HOST_A)),
                place("CPU_USAGE", Some(LONE)),
            ],
        ),
    ] {
        let query = change(&set, before["revision"].as_str().unwrap());
        assert_eq!(
            refusal(&schema, &query).await,
            json!({"code": INVERTED, "inverted": places})
        );
    }
    let refused = refusal(
        &schema,
        &change(&itself, before["revision"].as_str().unwrap()),
    )
    .await;
    assert_eq!(refused["code"], INVERTED);
    assert_eq!(refused["inverted"][0], place("STORAGE_LOSS", None));
    assert_eq!(installation(&schema).await, before);

    // The change of a host is judged with the levels it follows.
    let stored = host(&schema, HOST_B).await;
    let query = change_host(
        HOST_B,
        "cpuUsage: {critical: {state: ON, value: 79}}",
        stored["revision"].as_str().unwrap(),
    );
    assert_eq!(
        refusal(&schema, &query).await,
        json!({"code": INVERTED, "inverted": [place("CPU_USAGE", Some(HOST_B))]})
    );
    assert_eq!(host(&schema, HOST_B).await, stored);

    let listed = admin(&schema, ADMIN_ONLY).await;
    assert_eq!(
        listed["hostsWithHealthAlertThresholds"],
        json!([{"hostname": HOST_A}, {"hostname": HOST_B}, {"hostname": LONE}])
    );
}

#[tokio::test]
async fn an_old_revision_is_refused_and_a_host_must_exist() {
    let schema = three_hosts().await;
    let new = set(&schema, &defaults()).await;
    for old in [FIRST, "not a revision", ""] {
        assert_stale(&schema, &change(&defaults(), old), &new).await;
    }
    let new = set_host(&schema, HOST_A, "").await;
    for old in [FIRST, "not a revision"] {
        assert_stale(&schema, &change_host(HOST_A, "", old), &new).await;
    }
    for hostname in [UNKNOWN, ""] {
        let query = change_host(hostname, "", FIRST);
        assert_refused(&schema, &query, "HOST_NOT_FOUND").await;
    }
    set_host(&schema, LONE, "linkDown: {critical: OFF}").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_changes_at_once_one_succeeds() {
    let schema = three_hosts().await;
    let queries = [
        change(&defaults(), FIRST),
        change_host(HOST_A, "linkDown: {critical: OFF}", FIRST),
    ];
    for query in queries {
        assert_one_succeeds(&schema, &query).await;
    }
}

#[tokio::test]
async fn a_caller_gets_the_hosts_it_may_see_and_no_hint_of_the_others() {
    let schema = three_hosts().await;
    // A host that got its node later follows the node, also while it is still on
    // the list of hosts without one.
    schema
        .store()
        .monitored_hosts_map()
        .record_unregistered(HOST_B, 1)
        .unwrap();
    for hostname in [HOST_A, HOST_B, LONE] {
        set_host(&schema, hostname, "linkDown: {critical: OFF}").await;
    }
    let query = "{ hostHealthAlertThresholds(hostnames: \
                 [\"b.example.com\", \"unknown.example.com\", \"lone.example.com\", \"\", \
                  \"a.example.com\", \"b.example.com\"]) { hostname } }";
    let expected = |hostnames: &[&str]| {
        let hosts: Vec<_> = hostnames
            .iter()
            .map(|hostname| json!({"hostname": hostname}))
            .collect();
        json!({"hostHealthAlertThresholds": hosts})
    };
    for (customers, hosts) in [
        (Some(&[][..]), &[][..]),
        (Some(&[1]), &[HOST_A]),
        (Some(&[2]), &[HOST_B]),
        (Some(&[1, 2]), &[HOST_B, HOST_A]),
        (None, &[HOST_B, HOST_A]),
    ] {
        assert_eq!(scoped(&schema, query, customers).await, expected(hosts));
    }
    assert_eq!(
        admin(&schema, query).await,
        expected(&[HOST_B, LONE, HOST_A])
    );
    // The set of the installation is for everybody.
    let installation = "{ healthAlertThresholds { revision } }";
    assert_eq!(
        scoped(&schema, installation, Some(&[])).await,
        json!({"healthAlertThresholds": {"revision": FIRST}})
    );
}
