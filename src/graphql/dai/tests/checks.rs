//! The checks: their settings, what their evaluation found, the devices that
//! match them, and the checks of the device reads. The check of the members of
//! privileged groups is in `group_checks`.

use std::collections::BTreeSet;

use bincode::Options;
use review_database::{
    DaiCriticality, DaiDeviceContextEdit, DaiImportOutcome, DaiImportRow, DaiValueChange, Store,
};
use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};
use uuid::Uuid;

use super::classification::{apply_pack_with_eol, set};
use super::device_endpoints::join;
use super::devices::{collecting, device_of_mac};
use super::endpoints::{id, interfaces, office, process, status};
use super::{
    Agent, CUSTOMER, DAY, MINUTE, ack, activity, apply_all, code, data, data_at, default_site,
    edited, enable, extension, ip, mac, named_ack, refused, rfc3339, sensor, wall_clock,
};
use crate::graphql::TestSchema;

pub(super) const KINDS: [&str; 6] = [
    "EOL_OS",
    "ENDPOINT_MISSING",
    "CRITICAL_WITHOUT_OWNER",
    "MOBILE_IN_SERVER_RANGE",
    "PRIVILEGED_GROUP_ADDED",
    "DEVICE_SILENT",
];
const CHECKS: &str = "revision checks { kind enabled hasSource gradeFloor days hours includeServers \
    ranges { site network } evaluation { finishedAt matched notJudged { reason devices } } }";
const EOL_ON: &str = "eolOs: { enabled: true, gradeFloor: MEDIUM }";
const EOL_OFF: &str = "eolOs: { enabled: false, gradeFloor: MEDIUM }";
const ENDPOINT_OFF: &str = "endpointMissing: { enabled: false, days: 7, gradeFloor: MEDIUM }";
const OWNER_ON: &str = "criticalWithoutOwner: { enabled: true }";
const OWNER_OFF: &str = "criticalWithoutOwner: { enabled: false }";
const MOBILE_OFF: &str = "mobileInServerRange: { enabled: false, ranges: [], gradeFloor: MEDIUM }";
/// The defaults, as an input without the two optional checks.
pub(super) const DEFAULTS: [&str; 4] = [EOL_ON, ENDPOINT_OFF, OWNER_ON, MOBILE_OFF];

pub(super) fn checks_query() -> String {
    format!(r#"{{ daiChecks(customerId: "{CUSTOMER}") {{ {CHECKS} }} }}"#)
}

/// Returns the save of `input`, which leaves out the two optional checks.
fn save(revision: u64, input: [&str; 4]) -> String {
    save_all(revision, &input)
}

/// Returns the save of the settings of each check in `input`.
pub(super) fn save_all(revision: u64, input: &[&str]) -> String {
    format!(
        r#"mutation {{ updateDaiCheckSettings(customerId: "{CUSTOMER}", revision: "{revision}", input: {{ {} }}) {{ {CHECKS} }} }}"#,
        input.join(", ")
    )
}

fn mobile(enabled: bool, ranges: &[(&str, &str)]) -> String {
    let ranges: Vec<String> = ranges
        .iter()
        .map(|(site, network)| format!(r#"{{ site: "{site}", network: "{network}" }}"#))
        .collect();
    format!(
        "mobileInServerRange: {{ enabled: {enabled}, ranges: [{}], gradeFloor: HIGH }}",
        ranges.join(", ")
    )
}

fn endpoint(enabled: bool, days: i64) -> String {
    format!("endpointMissing: {{ enabled: {enabled}, days: {days}, gradeFloor: HIGH }}")
}

pub(super) fn matches(check: &str, page: &str) -> String {
    format!(
        r#"{{ daiCheckMatches(customerId: "{CUSTOMER}", check: {check}{page}) {{
            totalCount pageInfo {{ hasPreviousPage hasNextPage }}
            edges {{ cursor node {{
                device {{ deviceId name currentAddresses {{ site ip }} }}
                firstMatched osName osVersion endOfSupport checkedFrom checkedTo
                address {{ site ip }} network
                account {{ accountId name }} group {{ domainSid sid name }} addedAt
                changedBy {{ name domain sid }} memberIsGroup lastHeard
            }} }}
        }} }}"#
    )
}

/// Returns the matches of `check` at `now`, without their cursors.
pub(super) async fn matches_at(schema: &TestSchema, check: &str, now: i64) -> Vec<Value> {
    let value = data_at(schema, &matches(check, ""), now).await;
    let found: Vec<Value> = value["daiCheckMatches"]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["node"].clone())
        .collect();
    assert_eq!(
        value["daiCheckMatches"]["totalCount"],
        found.len().to_string()
    );
    found
}

/// Returns the entry of `kind` in the checks at `now`.
pub(super) async fn check_at(schema: &TestSchema, kind: &str, now: i64) -> Value {
    data_at(schema, &checks_query(), now).await["daiChecks"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["kind"] == kind)
        .unwrap()
        .clone()
}

pub(super) fn evaluate(store: &Store, now: i64) {
    store.evaluate_dai_checks(CUSTOMER, now).unwrap();
}

/// Records that an endpoint of [`CUSTOMER`] on no device reported `addr` at `time`.
fn report(store: &Store, addr: &str, time: i64) {
    store
        .senta_endpoint_ip_history_map()
        .record(CUSTOMER, Uuid::from_u128(1), &[ip(addr)], time)
        .unwrap();
}

/// Applies a pack by which every version of `Ubuntu` and version `22H2` of
/// `Windows 11` are out of support, and version `23H2` is not.
fn apply_eol_pack(store: &Store, n: u8) {
    apply_pack_with_eol(
        store,
        n,
        &json!([
            {"id": "eol-ubuntu", "os_name": "Ubuntu", "eol": "2020-04-30"},
            {"id": "eol-22h2", "os_name": "Windows 11", "os_version": "22H2", "eol": "2024-10-08"},
            {"id": "eol-23h2", "os_name": "Windows 11", "os_version": "23H2", "eol": "2200-01-01"},
        ]),
    );
}

/// Imports a device of the asset id `asset`, critical if `critical`, named
/// `name`, and returns its id.
pub(super) fn import(store: &Store, asset: &str, critical: bool, name: Option<&str>) -> String {
    let outcome = store
        .import_dai_devices(
            CUSTOMER,
            &[DaiImportRow {
                asset_id: asset.to_string(),
                name: name.map(ToString::to_string),
                criticality: if critical {
                    DaiValueChange::Set(DaiCriticality::Critical)
                } else {
                    DaiValueChange::Keep
                },
                ..DaiImportRow::default()
            }],
        )
        .unwrap();
    match outcome.first().unwrap() {
        DaiImportOutcome::Created { device } => device.to_string(),
        other => panic!("a new asset id creates a device: {other:?}"),
    }
}

/// Sets the owner of `device`.
async fn set_owner(schema: &TestSchema, device: &str) {
    data(
        schema,
        &format!(
            r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{device}"], input: {{ owner: "Kim" }}) }}"#
        ),
    )
    .await;
}

/// Returns the entry of a check that was not evaluated, with its thresholds
/// taken from `thresholds`.
pub(super) fn unevaluated(
    kind: &str,
    enabled: bool,
    has_source: bool,
    thresholds: &Value,
) -> Value {
    json!({
        "kind": kind, "enabled": enabled, "hasSource": has_source, "evaluation": null,
        "gradeFloor": thresholds["gradeFloor"], "days": thresholds["days"],
        "ranges": thresholds["ranges"], "hours": thresholds["hours"],
        "includeServers": thresholds["includeServers"],
    })
}

#[tokio::test]
async fn a_customer_that_never_saved_has_the_defaults() {
    let schema = TestSchema::new().await;
    assert_eq!(
        data(&schema, &checks_query()).await["daiChecks"],
        json!({ "revision": "0", "checks": [
            unevaluated("EOL_OS", true, false, &json!({ "gradeFloor": "MEDIUM" })),
            unevaluated("ENDPOINT_MISSING", false, false, &json!({ "gradeFloor": "MEDIUM", "days": 7 })),
            unevaluated("CRITICAL_WITHOUT_OWNER", true, true, &json!({})),
            unevaluated("MOBILE_IN_SERVER_RANGE", false, true, &json!({ "gradeFloor": "MEDIUM", "ranges": [] })),
            unevaluated("PRIVILEGED_GROUP_ADDED", true, false, &json!({ "days": 7 })),
            unevaluated("DEVICE_SILENT", true, true, &json!({ "hours": 24, "includeServers": false, "gradeFloor": "MEDIUM" })),
        ] })
    );
    for kind in KINDS {
        assert_eq!(
            matches_at(&schema, kind, wall_clock()).await,
            Vec::<Value>::new()
        );
    }
}

#[tokio::test]
async fn a_save_returns_what_is_read_and_its_revision_is_the_next_one() {
    let schema = TestSchema::new().await;
    let site = default_site(&schema.store(), CUSTOMER);
    let now = wall_clock();
    apply_eol_pack(&schema.store(), 1);
    report(&schema.store(), "10.9.9.9", now - DAY);
    let mobile_on = mobile(true, &[(&site, "10.0.0.0/24")]);
    let endpoint_on = [endpoint(true, 1), endpoint(true, 30)];
    // Each check is turned off and on.
    for (revision, input, enabled) in [
        (0, DEFAULTS, [true, false, true, false]),
        (
            1,
            [EOL_OFF, ENDPOINT_OFF, OWNER_ON, MOBILE_OFF],
            [false, false, true, false],
        ),
        (
            2,
            [EOL_ON, &endpoint_on[0], OWNER_OFF, MOBILE_OFF],
            [true, true, false, false],
        ),
        (
            3,
            [EOL_OFF, &endpoint_on[1], OWNER_ON, &mobile_on],
            [false, true, true, true],
        ),
        (4, DEFAULTS, [true, false, true, false]),
    ] {
        let value = data(&schema, &save(revision, input)).await;
        let saved = &value["updateDaiCheckSettings"];
        assert_eq!(saved["revision"], (revision + 1).to_string());
        for ((check, kind), enabled) in saved["checks"]
            .as_array()
            .unwrap()
            .iter()
            .zip(KINDS)
            .zip(enabled)
        {
            assert_eq!(check["kind"], kind);
            assert_eq!(check["enabled"], enabled, "{kind} {revision}");
            assert_eq!(check["hasSource"], true, "{kind}");
        }
        // The input leaves this one out.
        assert_eq!(
            saved["checks"][4],
            unevaluated(KINDS[4], true, false, &json!({ "days": 7 }))
        );
        assert_eq!(&data(&schema, &checks_query()).await["daiChecks"], saved);
        if revision == 3 {
            assert_eq!(saved["checks"][1]["days"], 30);
            assert_eq!(saved["checks"][1]["gradeFloor"], "HIGH");
            assert_eq!(saved["checks"][3]["gradeFloor"], "HIGH");
            assert_eq!(
                saved["checks"][3]["ranges"],
                json!([{ "site": site, "network": "10.0.0.0/24" }])
            );
        }
    }
}

/// Returns the settings of the silent-device check as an input.
fn silent(enabled: bool, hours: i64, include_servers: bool) -> String {
    format!(
        "deviceSilent: {{ enabled: {enabled}, hours: {hours}, includeServers: {include_servers}, gradeFloor: HIGH }}"
    )
}

#[tokio::test]
async fn silent_settings_can_be_changed_or_kept_and_hours_have_limits() {
    let schema = TestSchema::new().await;
    let save_silent = |revision, own: &str| {
        let mut input = DEFAULTS.to_vec();
        input.push(own);
        save_all(revision, &input)
    };
    let value = data(&schema, &save_silent(0, &silent(false, 72, true))).await;
    let expected = unevaluated(
        "DEVICE_SILENT",
        false,
        true,
        &json!({ "hours": 72, "includeServers": true, "gradeFloor": "HIGH" }),
    );
    assert_eq!(value["updateDaiCheckSettings"]["checks"][5], expected);
    for (revision, own) in [(1, ""), (2, "deviceSilent: null")] {
        let value = data(&schema, &save_silent(revision, own)).await;
        assert_eq!(value["updateDaiCheckSettings"]["checks"][5], expected);
        assert_eq!(
            data(&schema, &checks_query()).await["daiChecks"],
            value["updateDaiCheckSettings"]
        );
        let stored = schema.store().dai_checks(CUSTOMER, wall_clock()).unwrap();
        assert_eq!(
            stored.settings.checks.device_silent,
            review_database::DaiDeviceSilentSettings {
                enabled: false,
                hours: 72,
                include_servers: true,
                grade_floor: review_database::DaiGradeFloor::High,
            }
        );
    }
    let before = data(&schema, &checks_query()).await;
    for hours in [-1, 0, 721, 5_000_000_000] {
        let error = refused(&schema, &save_silent(3, &silent(true, hours, false))).await;
        assert_eq!(code(&error).as_deref(), Some("INVALID_DAI_CHECK_SETTINGS"));
        assert_eq!(data(&schema, &checks_query()).await, before);
    }
    // The endpoints of the allowed range work, including turning the check on.
    for (revision, hours) in [(3, 1), (4, 720)] {
        let value = data(&schema, &save_silent(revision, &silent(true, hours, false))).await;
        assert_eq!(
            value["updateDaiCheckSettings"]["checks"][5],
            unevaluated(
                "DEVICE_SILENT",
                true,
                true,
                &json!({ "hours": hours, "includeServers": false, "gradeFloor": "HIGH" }),
            )
        );
    }
}

#[tokio::test]
async fn silent_evaluations_expose_reasons_and_last_heard_and_keep_an_unjudged_match() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let seen = agent.at(6);
    let now = agent.at(75);
    let device = {
        let store = schema.store();
        agent.send(
            &store,
            vec![ack(seen, "10.0.0.1", 1), activity(seen, seen, "10.0.0.1")],
        );
        agent.reach(&store, &[Kind::IpActivity, Kind::Service], agent.at(65));
        apply_all(&store);
        import(&store, "never-heard", true, None);
        device_of_mac(&store, 1)
    };
    data(&schema, &format!(
        r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{device}"], input: {{ criticality: CRITICAL }}) }}"#
    )).await;
    let mut input = DEFAULTS.to_vec();
    let own = silent(true, 1, false);
    input.push(&own);
    data(&schema, &save_all(0, &input)).await;

    // There is an hour of wall time, but not an hour watched since last hearing.
    evaluate(&schema.store(), now);
    let evaluation = |matched: &str, missing: &str, at| {
        json!({
            "finishedAt": rfc3339(at), "matched": matched, "notJudged": [
                { "reason": "NEVER_HEARD", "devices": "1" },
                { "reason": "SENSOR_DATA_MISSING", "devices": missing },
            ],
        })
    };
    assert_eq!(
        check_at(&schema, "DEVICE_SILENT", now).await["evaluation"],
        evaluation("0", "1", now)
    );
    assert_eq!(
        matches_at(&schema, "DEVICE_SILENT", now).await,
        Vec::<Value>::new()
    );

    agent.reach(&schema.store(), &[Kind::IpActivity, Kind::Service], now);
    evaluate(&schema.store(), now);
    assert_eq!(
        check_at(&schema, "DEVICE_SILENT", now).await["evaluation"],
        evaluation("1", "0", now)
    );
    let expected = found(
        &json!({ "deviceId": device, "name": null, "currentAddresses": [] }),
        now,
        &json!({ "lastHeard": rfc3339(seen) }),
    );
    assert_eq!(
        matches_at(&schema, "DEVICE_SILENT", now).await,
        std::slice::from_ref(&expected)
    );

    // Raising the threshold leaves too little watched time. The stored match stays.
    let own = silent(true, 2, false);
    let mut input = DEFAULTS.to_vec();
    input.push(&own);
    data(&schema, &save_all(1, &input)).await;
    let later = now + DAY;
    evaluate(&schema.store(), later);
    assert_eq!(
        check_at(&schema, "DEVICE_SILENT", later).await["evaluation"],
        evaluation("1", "0", later)
    );
    assert_eq!(
        matches_at(&schema, "DEVICE_SILENT", later).await,
        [expected]
    );
}

#[tokio::test]
async fn silent_settings_choose_critical_devices_and_optionally_servers() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let seen = agent.at(6);
    let now = agent.at(75);
    let (critical, server, workstation) = {
        let store = schema.store();
        let mut observations = Vec::new();
        for n in 1..=3 {
            let address = format!("10.0.0.{n}");
            observations.push(ack(seen, &address, n));
            observations.push(activity(seen, seen, &address));
        }
        agent.send(&store, observations);
        agent.reach(&store, &[Kind::IpActivity, Kind::Service], now);
        apply_all(&store);
        (
            device_of_mac(&store, 1),
            device_of_mac(&store, 2),
            device_of_mac(&store, 3),
        )
    };
    data(&schema, &format!(
        r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{critical}"], input: {{ criticality: CRITICAL }}) }}"#
    )).await;
    set(&schema, &server, "deviceType: SERVER").await;
    set(&schema, &workstation, "deviceType: WORKSTATION").await;

    for (revision, include_servers, expected) in [
        (0, false, vec![critical.clone()]),
        (1, true, vec![critical.clone(), server]),
        (2, false, vec![critical]),
    ] {
        let own = silent(true, 1, include_servers);
        let mut input = DEFAULTS.to_vec();
        input.push(&own);
        data(&schema, &save_all(revision, &input)).await;
        evaluate(&schema.store(), now);
        let mut matched: Vec<String> = matches_at(&schema, "DEVICE_SILENT", now)
            .await
            .iter()
            .map(|row| row["device"]["deviceId"].as_str().unwrap().to_owned())
            .collect();
        matched.sort_unstable();
        let mut expected = expected;
        expected.sort_unstable();
        assert_eq!(matched, expected, "includeServers: {include_servers}");
        assert_eq!(
            listed(&schema, "checks: [DEVICE_SILENT]", now).await,
            expected
        );
    }
}

/// A stored match is exposed through every device read and the check filter.
#[tokio::test]
#[allow(clippy::too_many_lines)] // One stored match, checked through every device read.
async fn stored_device_silent_matches_are_exposed_in_device_and_resolve_reads() {
    // The check byte in review-database's (customer, check, device) key.
    const DEVICE_SILENT_CHECK_ID: u8 = 6;
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let seen = agent.at(1);
    let now = agent.at(30);
    let device = {
        let store = schema.store();
        let device = join(&store, 1, 1, seen);
        agent.send(&store, vec![ack(seen, "10.0.0.1", 1)]);
        apply_all(&store);
        assert_eq!(device_of_mac(&store, 1), device);
        device
    };
    data(
        &schema,
        &format!(
            r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{device}"], input: {{ criticality: CRITICAL }}) }}"#
        ),
    )
    .await;
    evaluate(&schema.store(), now);
    let device_id: Uuid = device.parse().unwrap();
    let schema = edited(schema, |db| {
        let matches = db.cf_handle("dai check matches").unwrap();
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.push(DEVICE_SILENT_CHECK_ID);
        key.extend_from_slice(device_id.as_bytes());
        // MatchRow is stored as (first_matched_at, reason).
        let row = (
            now,
            review_database::DaiCheckReason::DeviceSilent { last_heard: seen },
        );
        db.put_cf(
            matches,
            key,
            bincode::DefaultOptions::new().serialize(&row).unwrap(),
        )
        .unwrap();
    })
    .await;
    assert_eq!(
        schema
            .store()
            .dai_device(CUSTOMER, device_id, now)
            .unwrap()
            .unwrap()
            .checks,
        BTreeSet::from([
            review_database::DaiDeviceCheck::CriticalWithoutOwner,
            review_database::DaiDeviceCheck::DeviceSilent,
        ]),
    );
    let endpoint = id(1);
    let at = rfc3339(seen);
    let query = format!(
        r#"{{
            daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{ checks }}
            daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{device}"]) {{ device {{ checks }} }}
            daiDevices(customerId: "{CUSTOMER}") {{ nodes {{ deviceId checks }} }}
            daiResolve(customerId: "{CUSTOMER}", items: [{{ip: "10.0.0.1", at: "{at}"}}]) {{
                ... on DaiResolveAnswer {{ subjectId checks }}
            }}
            daiResolveHost(customerId: "{CUSTOMER}", requests: [{{endpointId: "{endpoint}", at: "{at}"}}]) {{
                ... on DaiResolveHostAnswer {{ deviceId checks }}
            }}
        }}"#,
    );
    let value = data_at(&schema, &query, now).await;
    let expected = json!(["CRITICAL_WITHOUT_OWNER", "DEVICE_SILENT"]);
    assert_eq!(value["daiDevice"]["checks"], expected);
    assert_eq!(value["daiDevicesById"][0]["device"]["checks"], expected);
    assert_eq!(
        value["daiDevices"]["nodes"],
        json!([{ "deviceId": device, "checks": expected }])
    );
    assert_eq!(
        value["daiResolve"][0],
        json!({ "subjectId": format!("dev:{device}"), "checks": expected })
    );
    assert_eq!(
        value["daiResolveHost"][0],
        json!({ "deviceId": device, "checks": expected })
    );
    assert_eq!(
        listed(&schema, "checks: [CRITICAL_WITHOUT_OWNER]", now).await,
        vec![device.clone()]
    );
    assert_eq!(
        listed(&schema, "checks: [DEVICE_SILENT]", now).await,
        vec![device.clone()]
    );
    assert_eq!(
        listed(&schema, "checks: [EOL_OS]", now).await,
        Vec::<String>::new(),
    );

    // Turning it off hides an existing match immediately, before another evaluation.
    let own = silent(false, 24, false);
    let mut input = DEFAULTS.to_vec();
    input.push(&own);
    let saved = data(&schema, &save_all(0, &input)).await;
    assert_eq!(
        saved["updateDaiCheckSettings"]["checks"][5]["enabled"],
        false
    );
    assert_eq!(
        saved["updateDaiCheckSettings"]["checks"][5]["evaluation"],
        Value::Null
    );
    assert_eq!(
        matches_at(&schema, "DEVICE_SILENT", now).await,
        Vec::<Value>::new()
    );
    assert_eq!(
        listed(&schema, "checks: [DEVICE_SILENT]", now).await,
        Vec::<String>::new()
    );
    let value = data_at(&schema, &query, now).await;
    let expected = json!(["CRITICAL_WITHOUT_OWNER"]);
    assert_eq!(value["daiDevice"]["checks"], expected);
    assert_eq!(value["daiDevicesById"][0]["device"]["checks"], expected);
    assert_eq!(
        value["daiDevices"]["nodes"],
        json!([{ "deviceId": device, "checks": expected }])
    );
    assert_eq!(value["daiResolve"][0]["checks"], expected);
    assert_eq!(value["daiResolveHost"][0]["checks"], expected);
}

#[tokio::test]
async fn ranges_are_networks_each_once_in_order_and_outlive_their_site() {
    let schema = TestSchema::new().await;
    let site = default_site(&schema.store(), CUSTOMER);
    let gone = schema
        .store()
        .create_dai_site(CUSTOMER, "Gone", &[], &[])
        .unwrap();
    let given = mobile(
        true,
        &[
            (&site, "fd00::1/64"),
            (&gone, "10.0.0.0/8"),
            (&site, "192.168.0.0/16"),
            (&site, " 10.0.0.77/24 "),
            (&site, "10.0.0.0/24"),
        ],
    );
    let mut expected: Vec<(&str, &str)> = vec![
        (&site, "10.0.0.0/24"),
        (&site, "192.168.0.0/16"),
        (&site, "fd00::/64"),
    ];
    expected.insert(if gone < site { 0 } else { 3 }, (&gone, "10.0.0.0/8"));
    let expected: Vec<Value> = expected
        .into_iter()
        .map(|(site, network)| json!({ "site": site, "network": network }))
        .collect();
    let value = data(&schema, &save(0, [EOL_ON, ENDPOINT_OFF, OWNER_ON, &given])).await;
    assert_eq!(
        value["updateDaiCheckSettings"]["checks"][3]["ranges"],
        json!(expected)
    );

    schema.store().remove_dai_site(CUSTOMER, &gone).unwrap();
    let check = check_at(&schema, "MOBILE_IN_SERVER_RANGE", wall_clock()).await;
    assert_eq!(check["ranges"], json!(expected));
    // Such a range may stay, but not be added.
    data(&schema, &save(1, [EOL_ON, ENDPOINT_OFF, OWNER_ON, &given])).await;
    let added = mobile(true, &[(&gone, "10.1.0.0/16")]);
    let error = refused(&schema, &save(2, [EOL_ON, ENDPOINT_OFF, OWNER_ON, &added])).await;
    assert_eq!(code(&error).as_deref(), Some("UNKNOWN_DAI_SITE"));
}

#[tokio::test]
async fn a_refused_save_has_its_code_and_changes_nothing() {
    let schema = TestSchema::new().await;
    let site = default_site(&schema.store(), CUSTOMER);
    data(
        &schema,
        &save(0, [EOL_OFF, ENDPOINT_OFF, OWNER_ON, MOBILE_OFF]),
    )
    .await;
    let stored = data(&schema, &checks_query()).await;
    let networks: Vec<String> = (0..101).map(|n| format!("10.0.{n}.0/24")).collect();
    let ranges: Vec<(&str, &str)> = networks
        .iter()
        .map(|network| (site.as_str(), network.as_str()))
        .collect();
    let with_endpoint = |days| {
        [
            EOL_OFF.to_string(),
            endpoint(false, days),
            MOBILE_OFF.into(),
        ]
    };
    let with_ranges = |ranges: &[(&str, &str)]| {
        [
            EOL_OFF.to_string(),
            ENDPOINT_OFF.into(),
            mobile(false, ranges),
        ]
    };
    let mobile_off = || MOBILE_OFF.to_string();
    let invalid = "INVALID_DAI_CHECK_SETTINGS";
    for (revision, [eol, endpoint, mobile], expected) in [
        (
            0,
            with_endpoint(7),
            json!({ "code": "STALE_REVISION", "storedRevision": "1" }),
        ),
        (
            2,
            with_endpoint(7),
            json!({ "code": "STALE_REVISION", "storedRevision": "1" }),
        ),
        (
            1,
            [EOL_ON.to_string(), ENDPOINT_OFF.into(), mobile_off()],
            json!({ "code": "CHECK_SOURCE_MISSING", "check": "EOL_OS" }),
        ),
        (
            1,
            [EOL_OFF.to_string(), endpoint(true, 7), mobile_off()],
            json!({ "code": "CHECK_SOURCE_MISSING", "check": "ENDPOINT_MISSING" }),
        ),
        (
            1,
            with_ranges(&[(&site, "10.0.0.0/24"), ("nosuchst", "10.0.0.0/24")]),
            json!({ "code": "UNKNOWN_DAI_SITE", "site": "nosuchst" }),
        ),
        (1, with_endpoint(-1), json!({ "code": invalid })),
        (1, with_endpoint(0), json!({ "code": invalid })),
        (1, with_endpoint(31), json!({ "code": invalid })),
        (1, with_endpoint(5_000_000_000), json!({ "code": invalid })),
        (1, with_ranges(&ranges), json!({ "code": invalid })),
        (
            1,
            with_ranges(&[(&site, "10.0.0.0/33")]),
            json!({ "code": invalid }),
        ),
        (
            1,
            with_ranges(&[(&site, "10.0.0.1")]),
            json!({ "code": invalid }),
        ),
        (
            1,
            with_ranges(&[(&site, "servers")]),
            json!({ "code": invalid }),
        ),
    ] {
        let mutation = save(revision, [&eol, &endpoint, OWNER_OFF, &mobile]);
        let error = refused(&schema, &mutation).await;
        for name in ["code", "storedRevision", "check", "site"] {
            assert_eq!(extension(&error, name), expected[name], "{name} {mutation}");
        }
        assert!(!error.message.contains("servers"), "{}", error.message);
        assert_eq!(data(&schema, &checks_query()).await, stored, "{mutation}");
    }

    // The limits themselves are accepted, a repeated range counting once.
    let mut repeated = ranges[..100].to_vec();
    repeated.push(ranges[0]);
    let mobile = mobile(false, &repeated);
    let value = data(
        &schema,
        &save(1, [EOL_OFF, &endpoint(false, 30), OWNER_ON, &mobile]),
    )
    .await;
    let checks = &value["updateDaiCheckSettings"]["checks"];
    assert_eq!(checks[3]["ranges"].as_array().unwrap().len(), 100);
    let value = data(
        &schema,
        &save(2, [EOL_OFF, &endpoint(false, 1), OWNER_ON, MOBILE_OFF]),
    )
    .await;
    assert_eq!(value["updateDaiCheckSettings"]["checks"][1]["days"], 1);
}

#[tokio::test]
async fn a_check_has_a_source_while_there_is_data_to_judge_by() {
    let schema = TestSchema::new().await;
    let now = wall_clock();

    // On by default without a source, it may stay on, but once off it cannot
    // be turned on.
    data(&schema, &save(0, DEFAULTS)).await;
    data(
        &schema,
        &save(1, [EOL_OFF, ENDPOINT_OFF, OWNER_ON, MOBILE_OFF]),
    )
    .await;
    let error = refused(&schema, &save(2, DEFAULTS)).await;
    assert_eq!(extension(&error, "check"), "EOL_OS");
    // A pack without end-of-support dates is no source.
    apply_pack_with_eol(&schema.store(), 1, &json!([]));
    assert_eq!(check_at(&schema, "EOL_OS", now).await["hasSource"], false);
    apply_eol_pack(&schema.store(), 2);
    assert_eq!(check_at(&schema, "EOL_OS", now).await["hasSource"], true);
    data(&schema, &save(2, DEFAULTS)).await;

    report(&schema.store(), "10.0.0.1", now - DAY);
    for (elapsed, has_source) in [(0, true), (29 * DAY, true), (29 * DAY + 1, false)] {
        let check = check_at(&schema, "ENDPOINT_MISSING", now + elapsed).await;
        assert_eq!(check["hasSource"], has_source, "{elapsed}");
    }
    data(
        &schema,
        &save(3, [EOL_ON, &endpoint(true, 7), OWNER_ON, MOBILE_OFF]),
    )
    .await;
}

#[tokio::test]
async fn an_evaluation_counts_the_devices_that_match_and_those_not_judged() {
    let schema = TestSchema::new().await;
    enable(&schema.store(), CUSTOMER);
    let now = wall_clock();
    apply_eol_pack(&schema.store(), 1);
    report(&schema.store(), "10.9.9.9", now);
    data(
        &schema,
        &save(
            0,
            [EOL_ON, &endpoint(true, 7), OWNER_ON, &mobile(true, &[])],
        ),
    )
    .await;
    let evaluation = |matched: &str, not_judged: Value| json!({ "finishedAt": rfc3339(now), "matched": matched, "notJudged": not_judged });

    // No device: every reason of the check is listed.
    evaluate(&schema.store(), now);
    let nothing_judged = json!([
        { "reason": "OS_UNKNOWN", "devices": "0" },
        { "reason": "VERSION_UNKNOWN", "devices": "0" },
    ]);
    for (kind, not_judged) in [
        ("EOL_OS", nothing_judged),
        (
            "ENDPOINT_MISSING",
            json!([
                { "reason": "SITE_AMBIGUOUS", "devices": "0" },
                { "reason": "ENDPOINT_UNDECIDED", "devices": "0" },
            ]),
        ),
        ("CRITICAL_WITHOUT_OWNER", json!([])),
        ("MOBILE_IN_SERVER_RANGE", json!([])),
        (
            "DEVICE_SILENT",
            json!([
                { "reason": "NEVER_HEARD", "devices": "0" },
                { "reason": "SENSOR_DATA_MISSING", "devices": "0" },
            ]),
        ),
    ] {
        let check = check_at(&schema, kind, now).await;
        assert_eq!(check["evaluation"], evaluation("0", not_judged), "{kind}");
    }

    let (old, family) = {
        let store = schema.store();
        import(&store, "unknown-1", true, None);
        import(&store, "unknown-2", false, None);
        (
            import(&store, "old", false, None),
            import(&store, "family", false, None),
        )
    };
    set(&schema, &old, r#"osName: "Ubuntu""#).await;
    set(&schema, &family, "osFamily: LINUX").await;
    // The counts are as of the last evaluation.
    let before = data_at(&schema, &checks_query(), now + MINUTE).await;
    assert_eq!(
        before["daiChecks"]["checks"][0]["evaluation"]["matched"],
        "0"
    );
    evaluate(&schema.store(), now);
    assert_eq!(
        check_at(&schema, "EOL_OS", now + MINUTE).await["evaluation"],
        evaluation(
            "1",
            json!([
                { "reason": "OS_UNKNOWN", "devices": "2" },
                { "reason": "VERSION_UNKNOWN", "devices": "1" },
            ])
        )
    );
    assert_eq!(
        check_at(&schema, "CRITICAL_WITHOUT_OWNER", now).await["evaluation"],
        evaluation("1", json!([]))
    );
}

/// Returns the match of `device` first found at `first`, with the fields of
/// `given` and no other.
pub(super) fn found(device: &Value, first: i64, given: &Value) -> Value {
    let mut row = json!({
        "device": device, "firstMatched": rfc3339(first), "osName": null, "osVersion": null,
        "endOfSupport": null, "checkedFrom": null, "checkedTo": null, "address": null,
        "network": null, "account": null, "group": null, "addedAt": null, "changedBy": null,
        "memberIsGroup": null, "lastHeard": null,
    });
    for (name, value) in given.as_object().unwrap() {
        assert!(row.get(name).is_some(), "{name}");
        row[name] = value.clone();
    }
    row
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture, checked against every check in turn.
async fn a_match_has_the_fields_of_its_check_and_no_other() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let ids: Vec<String> = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(agent.at(20), "10.0.0.1", 1, "old-version"),
                named_ack(agent.at(20), "10.0.0.2", 2, "old-name"),
                named_ack(agent.at(20), "10.0.0.3", 3, "new-version"),
                named_ack(agent.at(20), "10.0.0.4", 4, "phone"),
                named_ack(agent.at(20), "10.0.1.5", 5, "phone-elsewhere"),
                // Seen again, for a check that looks back a day.
                ack(agent.at(40), "10.0.0.1", 1),
                ack(agent.at(40), "10.0.0.2", 2),
                ack(agent.at(40), "10.0.0.3", 3),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
        apply_all(&store);
        apply_eol_pack(&store, 1);
        report(&store, "10.0.0.2", agent.at(40));
        store
            .import_dai_devices(
                CUSTOMER,
                &[DaiImportRow {
                    asset_id: "crown-jewel".to_string(),
                    macs: vec![mac(3)],
                    criticality: DaiValueChange::Set(DaiCriticality::Critical),
                    ..DaiImportRow::default()
                }],
            )
            .unwrap();
        (1..=5).map(|n| device_of_mac(&store, n)).collect()
    };
    for (id, input) in ids.iter().zip([
        r#"osName: "Windows 11", osVersion: "22H2""#,
        r#"osName: "Ubuntu", osVersion: "24.04""#,
        r#"osName: "Windows 11", osVersion: "23H2""#,
        "deviceType: MOBILE",
        "deviceType: MOBILE",
    ]) {
        set(&schema, id, input).await;
    }
    let ranges = mobile(true, &[(&site, "10.0.0.0/24")]);
    data(
        &schema,
        &save(0, [EOL_ON, &endpoint(true, 1), OWNER_ON, &ranges]),
    )
    .await;

    let now = agent.at(25);
    evaluate(&schema.store(), now);
    let device = |n: usize, name: &str, addr: &str| {
        json!({
            "deviceId": ids[n - 1], "name": name,
            "currentAddresses": [{ "site": site, "ip": addr }],
        })
    };
    let mut expected = vec![
        found(
            &device(1, "old-version", "10.0.0.1"),
            now,
            &json!({ "osName": "Windows 11", "osVersion": "22H2", "endOfSupport": "2024-10-08" }),
        ),
        // The date is that of the name, whatever the version.
        found(
            &device(2, "old-name", "10.0.0.2"),
            now,
            &json!({ "osName": "Ubuntu", "endOfSupport": "2020-04-30" }),
        ),
    ];
    expected.sort_unstable_by_key(|row| row["device"]["deviceId"].as_str().unwrap().to_string());
    assert_eq!(matches_at(&schema, "EOL_OS", now).await, expected);
    assert_eq!(
        matches_at(&schema, "CRITICAL_WITHOUT_OWNER", now).await,
        [found(
            &device(3, "new-version", "10.0.0.3"),
            now,
            &json!({})
        )]
    );
    assert_eq!(
        matches_at(&schema, "MOBILE_IN_SERVER_RANGE", now).await,
        [found(
            &device(4, "phone", "10.0.0.4"),
            now,
            &json!({
                "address": { "site": site, "ip": "10.0.0.4" }, "network": "10.0.0.0/24",
            }),
        )]
    );
    // No device is a day old yet.
    assert_eq!(
        matches_at(&schema, "ENDPOINT_MISSING", now).await,
        Vec::<Value>::new()
    );

    // A day later the endpoint was seen on the second device alone.
    let from = agent.at(30);
    let later = from + DAY;
    evaluate(&schema.store(), later);
    let period = json!({ "checkedFrom": rfc3339(from), "checkedTo": rfc3339(later) });
    let without_address = |n: usize, name: &str| json!({ "deviceId": ids[n - 1], "name": name, "currentAddresses": [] });
    let mut expected = vec![
        found(&without_address(1, "old-version"), later, &period),
        found(&without_address(3, "new-version"), later, &period),
    ];
    expected.sort_unstable_by_key(|row| row["device"]["deviceId"].as_str().unwrap().to_string());
    assert_eq!(
        matches_at(&schema, "ENDPOINT_MISSING", later).await,
        expected
    );
    // The phone has no address any more.
    assert_eq!(
        matches_at(&schema, "MOBILE_IN_SERVER_RANGE", later).await,
        Vec::<Value>::new()
    );
}

#[tokio::test]
async fn a_device_whose_endpoint_cannot_be_told_is_counted_by_the_reason() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let ids: Vec<String> = {
        let store = schema.store();
        let b = sensor(&store, "b.example.com", CUSTOMER);
        store
            .create_dai_site(CUSTOMER, "North", std::slice::from_ref(&b), &[])
            .unwrap();
        let mut north = Agent::start(&store, &b, CUSTOMER);
        let seen = |minute: i64| -> Vec<_> {
            (1..=5)
                .map(|n| ack(agent.at(minute), &format!("10.0.0.{n}"), n))
                .collect()
        };
        // Seen again, for a check that looks back a day.
        let (first, again) = (seen(6), seen(40));
        agent.send(&store, first);
        agent.send(&store, again);
        // The third address is active at both sites.
        let time = agent.at(40);
        agent.send(&store, vec![activity(time, time, "10.0.0.3")]);
        north.send(&store, vec![activity(time, time, "10.0.0.3")]);
        apply_all(&store);
        // Asset ids keep the first two devices, whose adapters endpoint 1 says
        // it has both, from being merged.
        let rows = [1, 2].map(|n| DaiImportRow {
            asset_id: format!("A-{n}"),
            macs: vec![mac(n)],
            ..DaiImportRow::default()
        });
        store.import_dai_devices(CUSTOMER, &rows).unwrap();
        let adapters = [(1, "10.0.0.1"), (2, "10.0.0.2")];
        interfaces(&store, CUSTOMER, 1, time, &adapters);
        store
            .store_dai_endpoint_report(&status(1, time, &["10.0.0.1"]))
            .unwrap();
        process(&store, CUSTOMER, &[1], time);
        // An endpoint without a device reported the third address, and the one
        // of the first device the fourth, at a site nothing tells.
        for (n, address) in [(3, "10.0.0.3"), (1, "10.0.0.4")] {
            store
                .senta_endpoint_ip_history_map()
                .record(CUSTOMER, id(n), &[ip(address)], time)
                .unwrap();
        }
        (1..=5).map(|n| device_of_mac(&store, n)).collect()
    };
    for id in &ids {
        set(&schema, id, "osFamily: LINUX").await;
    }
    data(
        &schema,
        &save(0, [EOL_ON, &endpoint(true, 1), OWNER_ON, MOBILE_OFF]),
    )
    .await;
    let now = agent.at(30) + DAY;
    evaluate(&schema.store(), now);
    let kind = "ENDPOINT_MISSING";
    assert_eq!(
        check_at(&schema, kind, now).await["evaluation"],
        json!({ "finishedAt": rfc3339(now), "matched": "1", "notJudged": [
            { "reason": "SITE_AMBIGUOUS", "devices": "2" },
            { "reason": "ENDPOINT_UNDECIDED", "devices": "1" },
        ] })
    );
    let rows = matches_at(&schema, kind, now).await;
    assert_eq!(rows[0]["device"]["deviceId"], ids[4]);
}

#[tokio::test]
async fn matches_page_latest_first_then_by_device_and_past_an_ended_one() {
    let schema = TestSchema::new().await;
    enable(&schema.store(), CUSTOMER);
    let now = wall_clock();
    let mut listed = Vec::new();
    for (batch, size) in [(0, 3), (1, 4)] {
        let store = schema.store();
        let mut ids: Vec<String> = (0..size)
            .map(|n| import(&store, &format!("{batch}-{n}"), true, None))
            .collect();
        ids.sort_unstable();
        evaluate(&store, now + batch * MINUTE);
        // The later batch comes first.
        ids.extend(listed);
        listed = ids;
    }
    let read = now + 2 * MINUTE;
    let first_page = matches("CRITICAL_WITHOUT_OWNER", "");
    let ids_of = |value: &Value| -> Vec<String> {
        value["daiCheckMatches"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| {
                let id = &edge["node"]["device"]["deviceId"];
                id.as_str().unwrap().to_string()
            })
            .collect()
    };
    assert_eq!(ids_of(&data_at(&schema, &first_page, read).await), listed);

    let mut paged = Vec::new();
    let mut after = String::new();
    loop {
        let page = format!(", first: 2{after}");
        let query = matches("CRITICAL_WITHOUT_OWNER", &page);
        let value = data_at(&schema, &query, read).await;
        let connection = &value["daiCheckMatches"];
        assert_eq!(connection["totalCount"], "7");
        assert_eq!(connection["pageInfo"]["hasPreviousPage"], !after.is_empty());
        paged.extend(ids_of(&value));
        if connection["pageInfo"]["hasNextPage"] == false {
            break;
        }
        let edges = connection["edges"].as_array().unwrap();
        after = format!(", after: {}", edges.last().unwrap()["cursor"]);
    }
    assert_eq!(paged, listed);

    // The match a page ended with ends before the next page is read.
    let value = data_at(
        &schema,
        &matches("CRITICAL_WITHOUT_OWNER", ", first: 2"),
        read,
    )
    .await;
    let cursor = &value["daiCheckMatches"]["edges"][1]["cursor"];
    set_owner(&schema, &listed[1]).await;
    evaluate(&schema.store(), read);
    let next = matches("CRITICAL_WITHOUT_OWNER", &format!(", after: {cursor}"));
    let value = data_at(&schema, &next, read).await;
    assert_eq!(value["daiCheckMatches"]["totalCount"], "6");
    assert_eq!(ids_of(&value), listed[2..]);

    for page in [
        ", first: 101",
        ", first: -1",
        r#", after: "bm90IGEgY3Vyc29y""#,
    ] {
        refused(&schema, &matches("CRITICAL_WITHOUT_OWNER", page)).await;
    }
}

#[tokio::test]
async fn the_device_of_a_match_is_the_current_one_and_only_an_id_once_gone() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let now = agent.at(30);
    let (survivor, absorbed, unnamed) = {
        let store = schema.store();
        // Without an asset id, which would stand in the way of the merge.
        agent.send(&store, vec![ack(agent.at(1), "10.0.0.1", 1)]);
        apply_all(&store);
        let absorbed = device_of_mac(&store, 1);
        let critical = DaiDeviceContextEdit {
            criticality: DaiValueChange::Set(DaiCriticality::Critical),
            ..DaiDeviceContextEdit::default()
        };
        let id = absorbed.parse().unwrap();
        store
            .set_dai_device_context(CUSTOMER, id, 1, &critical)
            .unwrap();
        evaluate(&store, now);
        (
            import(&store, "survivor", true, Some("server-01")),
            absorbed,
            import(&store, "unnamed", true, None),
        )
    };
    evaluate(&schema.store(), now + MINUTE);
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{survivor}", others: ["{absorbed}"]) }}"#
        ),
    )
    .await;
    let none = json!({});
    let expected = |unnamed_addresses: Value| {
        [
            found(
                &json!({ "deviceId": unnamed, "name": null, "currentAddresses": unnamed_addresses }),
                now + MINUTE,
                &none,
            ),
            // The merge keeps the earliest time.
            found(
                &json!({ "deviceId": survivor, "name": "server-01", "currentAddresses": [] }),
                now,
                &none,
            ),
        ]
    };
    let read = now + 2 * MINUTE;
    assert_eq!(
        matches_at(&schema, "CRITICAL_WITHOUT_OWNER", read).await,
        expected(json!([]))
    );

    let gone: Uuid = unnamed.parse().unwrap();
    let schema = edited(schema, |db| {
        let devices = db.cf_handle("dai devices").unwrap();
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.extend_from_slice(gone.as_bytes());
        assert!(db.get_cf(devices, &key).unwrap().is_some());
        db.delete_cf(devices, &key).unwrap();
    })
    .await;
    assert_eq!(
        matches_at(&schema, "CRITICAL_WITHOUT_OWNER", read).await,
        expected(Value::Null)
    );
}

pub(super) fn devices(filter: &str, page: &str) -> String {
    format!(
        r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ {filter} }}{page}) {{
            totalCount pageInfo {{ hasNextPage }} edges {{ cursor node {{ deviceId checks }} }}
        }} }}"#
    )
}

/// Returns the ids of the devices `filter` lists at `now`, in order,
/// asserting that the total is their number.
pub(super) async fn listed(schema: &TestSchema, filter: &str, now: i64) -> Vec<String> {
    let value = data_at(schema, &devices(filter, ""), now).await;
    let edges = value["daiDevices"]["edges"].as_array().unwrap();
    assert_eq!(value["daiDevices"]["totalCount"], edges.len().to_string());
    edges
        .iter()
        .map(|edge| edge["node"]["deviceId"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture, checked against every read and filter.
async fn device_reads_give_the_checks_and_the_filter_follows_them() {
    let schema = TestSchema::new().await;
    enable(&schema.store(), CUSTOMER);
    let now = wall_clock();
    apply_eol_pack(&schema.store(), 1);
    let (neither, old, critical, both) = {
        let store = schema.store();
        (
            import(&store, "neither", false, None),
            import(&store, "old", false, None),
            import(&store, "critical", true, None),
            import(&store, "both", true, None),
        )
    };
    for id in [&old, &both] {
        set(&schema, id, r#"osName: "Ubuntu""#).await;
    }
    evaluate(&schema.store(), now);
    let sorted = |ids: &[&String]| {
        let mut ids: Vec<String> = ids.iter().map(ToString::to_string).collect();
        ids.sort_unstable();
        ids
    };

    let eol_os = json!(["EOL_OS"]);
    let without_owner = json!(["CRITICAL_WITHOUT_OWNER"]);
    let all = json!(["EOL_OS", "CRITICAL_WITHOUT_OWNER"]);
    for (id, expected) in [
        (&neither, &json!([])),
        (&old, &eol_os),
        (&critical, &without_owner),
        (&both, &all),
    ] {
        let value = data(
            &schema,
            &format!(
                r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{id}") {{ checks }}
                    daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{id}"]) {{ device {{ checks }} }}
                    daiDevices(customerId: "{CUSTOMER}") {{ nodes {{ deviceId checks }} }} }}"#
            ),
        )
        .await;
        assert_eq!(&value["daiDevice"]["checks"], expected);
        assert_eq!(&value["daiDevicesById"][0]["device"]["checks"], expected);
        let nodes = value["daiDevices"]["nodes"].as_array().unwrap();
        let node = nodes.iter().find(|node| node["deviceId"] == **id).unwrap();
        assert_eq!(&node["checks"], expected);
        for kind in KINDS {
            let matching = matches_at(&schema, kind, now).await;
            assert_eq!(
                matching.iter().any(|row| row["device"]["deviceId"] == **id),
                expected.as_array().unwrap().contains(&json!(kind)),
                "{kind} {id}"
            );
        }
    }

    for (filter, expected) in [
        ("checks: null", sorted(&[&neither, &old, &critical, &both])),
        ("checks: []", vec![]),
        ("checks: [EOL_OS]", sorted(&[&old, &both])),
        (
            "checks: [CRITICAL_WITHOUT_OWNER]",
            sorted(&[&critical, &both]),
        ),
        (
            "checks: [CRITICAL_WITHOUT_OWNER, EOL_OS, EOL_OS]",
            sorted(&[&old, &critical, &both]),
        ),
        ("checks: [ENDPOINT_MISSING, MOBILE_IN_SERVER_RANGE]", vec![]),
        (
            "checks: [EOL_OS], criticalities: [CRITICAL]",
            sorted(&[&both]),
        ),
        ("checks: [EOL_OS], osFamilies: [WINDOWS]", vec![]),
    ] {
        assert_eq!(listed(&schema, filter, now).await, expected, "{filter}");
    }

    // Pages under the filter.
    let filter = "checks: [EOL_OS]";
    let value = data_at(&schema, &devices(filter, ", first: 1"), now).await;
    assert_eq!(value["daiDevices"]["totalCount"], "2");
    assert_eq!(value["daiDevices"]["pageInfo"]["hasNextPage"], true);
    let first = &value["daiDevices"]["edges"][0];
    let page = format!(", first: 1, after: {}", first["cursor"]);
    let value = data_at(&schema, &devices(filter, &page), now).await;
    assert_eq!(value["daiDevices"]["totalCount"], "2");
    assert_eq!(value["daiDevices"]["pageInfo"]["hasNextPage"], false);
    let second = &value["daiDevices"]["edges"][0];
    assert_eq!(
        json!([first["node"]["deviceId"], second["node"]["deviceId"]]),
        json!(sorted(&[&old, &both]))
    );

    // A check turned off is in no read from the save on.
    data(
        &schema,
        &save(0, [EOL_OFF, ENDPOINT_OFF, OWNER_ON, MOBILE_OFF]),
    )
    .await;
    let check = check_at(&schema, "EOL_OS", now).await;
    assert_eq!(check["enabled"], false);
    assert_eq!(check["evaluation"], Value::Null);
    assert_eq!(
        matches_at(&schema, "EOL_OS", now).await,
        Vec::<Value>::new()
    );
    assert_eq!(listed(&schema, filter, now).await, Vec::<String>::new());
    let value = data(
        &schema,
        &format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{both}") {{ checks }}
                daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{both}"]) {{ device {{ checks }} }} }}"#
        ),
    )
    .await;
    assert_eq!(value["daiDevice"]["checks"], without_owner);
    assert_eq!(
        value["daiDevicesById"][0]["device"]["checks"],
        without_owner
    );
}

#[tokio::test]
async fn a_check_turned_off_and_on_again_shows_its_earlier_results_until_evaluated() {
    let schema = TestSchema::new().await;
    enable(&schema.store(), CUSTOMER);
    let first = wall_clock();
    let (holding, ending) = {
        let store = schema.store();
        (
            import(&store, "holding", true, None),
            import(&store, "ending", true, None),
        )
    };
    evaluate(&schema.store(), first);

    let kind = "CRITICAL_WITHOUT_OWNER";
    let filter = "checks: [CRITICAL_WITHOUT_OWNER]";
    let read = first + MINUTE;
    let evaluation = |finished: i64, matched: &str| json!({ "finishedAt": rfc3339(finished), "matched": matched, "notJudged": [] });
    let row = |id: &str| {
        found(
            &json!({ "deviceId": id, "name": null, "currentAddresses": [] }),
            first,
            &json!({}),
        )
    };
    let device_checks = async |id: &str| {
        let query =
            format!(r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{id}") {{ checks }} }}"#);
        data(&schema, &query).await["daiDevice"]["checks"].clone()
    };
    let mut both = [holding.as_str(), ending.as_str()];
    both.sort_unstable();
    let earlier = both.map(row);

    assert_eq!(matches_at(&schema, kind, read).await, earlier);
    assert_eq!(listed(&schema, filter, read).await, both);
    assert_eq!(
        check_at(&schema, kind, read).await["evaluation"],
        evaluation(first, "2")
    );
    for id in both {
        assert_eq!(device_checks(id).await, json!([kind]));
    }

    // Off, it is in no read.
    data(
        &schema,
        &save(0, [EOL_ON, ENDPOINT_OFF, OWNER_OFF, MOBILE_OFF]),
    )
    .await;
    assert_eq!(matches_at(&schema, kind, read).await, Vec::<Value>::new());
    assert_eq!(listed(&schema, filter, read).await, Vec::<String>::new());
    assert_eq!(
        check_at(&schema, kind, read).await["evaluation"],
        Value::Null
    );
    for id in both {
        assert_eq!(device_checks(id).await, json!([]));
    }

    // On again without an evaluation in between, it shows what the last one
    // found, also of a device that would not match any more.
    set_owner(&schema, &ending).await;
    data(&schema, &save(1, DEFAULTS)).await;
    assert_eq!(matches_at(&schema, kind, read).await, earlier);
    assert_eq!(listed(&schema, filter, read).await, both);
    assert_eq!(
        check_at(&schema, kind, read).await["evaluation"],
        evaluation(first, "2")
    );
    for id in both {
        assert_eq!(device_checks(id).await, json!([kind]));
    }

    // The next evaluation ends that match; the other keeps its first time.
    evaluate(&schema.store(), read);
    assert_eq!(matches_at(&schema, kind, read).await, [row(&holding)]);
    assert_eq!(listed(&schema, filter, read).await, [holding.as_str()]);
    assert_eq!(
        check_at(&schema, kind, read).await["evaluation"],
        evaluation(read, "1")
    );
    assert_eq!(device_checks(&holding).await, json!([kind]));
    assert_eq!(device_checks(&ending).await, json!([]));
}

/// Resolves `items` at `now`, and returns the answers.
async fn resolved(schema: &TestSchema, items: &[String], now: i64) -> Vec<Value> {
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [{}]) {{ ... on DaiResolveAnswer {{
            kind subjectId classification {{ os }} criticality checks sharedIpOwner {{ deviceId }} }} }} }}"#,
        items.join(", ")
    );
    data_at(schema, &query, now).await["daiResolve"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One fixture, resolved to each kind of subject.
async fn a_resolve_answer_has_the_criticality_and_the_checks_of_its_device_only() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = collecting(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let now = t(61);
    apply_eol_pack(&schema.store(), 1);
    let ids = {
        let store = schema.store();
        let mut seen: Vec<_> = (1..=5)
            .map(|n| ack(t(55), &format!("10.0.0.{n}"), n))
            .collect();
        // Two devices at one address.
        seen.push(ack(t(30), "10.0.0.5", 6));
        agent.send(&store, seen);
        agent.reach(&store, &[Kind::DhcpLease], t(60));
        apply_all(&store);
        [1, 2, 3, 4, 5].map(|n| device_of_mac(&store, n))
    };
    let criticalities = [Some("CRITICAL"), Some("NORMAL"), Some("LOW"), None, None];
    for (id, criticality) in ids.iter().zip(criticalities) {
        let Some(criticality) = criticality else {
            continue;
        };
        data(
            &schema,
            &format!(
                r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{id}"], input: {{ criticality: {criticality} }}) }}"#
            ),
        )
        .await;
    }
    set(&schema, &ids[0], r#"osName: "Ubuntu""#).await;
    set(&schema, &ids[1], r#"osName: "Ubuntu""#).await;
    // In support, so it is classified and matches no check.
    set(
        &schema,
        &ids[3],
        r#"osName: "Windows 11", osVersion: "23H2""#,
    )
    .await;
    evaluate(&schema.store(), now);

    let expected = [
        (
            json!("CRITICAL"),
            json!(["EOL_OS", "CRITICAL_WITHOUT_OWNER"]),
        ),
        (json!("NORMAL"), json!(["EOL_OS"])),
        (json!("LOW"), json!([])),
        (Value::Null, json!([])),
    ];
    let at = |addr: &str, time: i64| format!(r#"{{ ip: "{addr}", at: "{}" }}"#, rfc3339(time));
    let window = |addr: &str, from: i64, to: i64| {
        format!(
            r#"{{ ip: "{addr}", from: "{}", to: "{}" }}"#,
            rfc3339(from),
            rfc3339(to)
        )
    };
    for ((n, id), (criticality, checks)) in (1..).zip(&ids).zip(&expected) {
        let by_id = data_at(
            &schema,
            &format!(
                r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{id}"]) {{ device {{ criticality checks }} }} }}"#
            ),
            now,
        )
        .await;
        assert_eq!(
            by_id["daiDevicesById"][0]["device"],
            json!({ "criticality": criticality, "checks": checks })
        );
        let addr = format!("10.0.0.{n}");
        let items = [
            at(&addr, t(56)),
            window(&addr, t(56), t(57)),
            at(&addr, t(62)),
        ];
        let answers = resolved(&schema, &items, now).await;
        for (answer, kind) in answers.iter().zip(["DEVICE", "DEVICE", "EVIDENCE_GAP"]) {
            assert_eq!(answer["kind"], kind, "{answer}");
            assert_eq!(answer["subjectId"], format!("dev:{id}"), "{answer}");
            assert!(!answer["classification"].is_null(), "{answer}");
            assert_eq!(&answer["criticality"], criticality, "{answer}");
            assert_eq!(&answer["checks"], checks, "{answer}");
        }
        assert_eq!(answers.len(), items.len());
        if n == 4 {
            assert_eq!(answers[0]["classification"]["os"], "Windows 11 23H2");
        }
    }

    // The address of the critical device with checks is declared shared, and
    // that device owns it.
    data_at(
        &schema,
        &format!(
            r#"mutation {{ replaceDaiSharedIps(customerId: "{CUSTOMER}", revision: "0", entries: [
                {{ site: "{site}", ip: "10.0.0.1", memo: "", ownerDeviceId: "{}" }}]) }}"#,
            ids[0]
        ),
        now,
    )
    .await;
    let answers = resolved(
        &schema,
        &[
            at("10.0.0.1", t(56)),
            at("10.0.0.1", t(62)),
            window("10.0.0.5", t(29), t(57)),
            at("10.0.0.9", t(56)),
            at("10.0.0.9", t(62)),
        ],
        now,
    )
    .await;
    for (answer, (kind, owned)) in answers.iter().zip([
        ("IP_SUBJECT", true),
        ("EVIDENCE_GAP", true),
        ("AMBIGUOUS", false),
        ("IP_SUBJECT", false),
        ("EVIDENCE_GAP", false),
    ]) {
        assert_eq!(answer["kind"], kind, "{answer}");
        assert_eq!(!answer["sharedIpOwner"].is_null(), owned, "{answer}");
        assert_eq!(answer["criticality"], Value::Null, "{answer}");
        assert_eq!(answer["checks"], json!([]), "{answer}");
    }
    assert_eq!(answers.len(), 5);
}
