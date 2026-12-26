//! The device identification settings of a customer.

use review_protocol::types::DaiObservationKind as Kind;
use serde_json::json;

use super::{CUSTOMER, OTHER, code, data, extension, refused, sensor, wall_clock};
use crate::graphql::TestSchema;

const FIELDS: &str = "customerId deviceAccountIdentification lastEnabledTime \
    inactivityMultiplier noLeaseInactivitySecs evidenceAgingSecs kerberosPreauthRealms \
    coverageAlertPercent historyRetentionDays revision relayRevision \
    observationKinds { kind enabled enabledAt } hostObservationKinds { kind enabled enabledAt }";

fn update(revision: u64, enabled: bool, realms: &str) -> String {
    format!(
        r#"mutation {{ updateDaiCustomerSettings(customerId: "{CUSTOMER}", revision: "{revision}", input: {{
            observationKinds: [], deviceAccountIdentification: {enabled}, inactivityMultiplier: 3,
            noLeaseInactivitySecs: "7200", evidenceAgingSecs: "86400",
            kerberosPreauthRealms: {realms}
        }}) {{ {FIELDS} }} }}"#
    )
}

fn settings_query(customers: &[u32]) -> String {
    let ids = customers
        .iter()
        .map(|customer| format!("\"{customer}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{ daiCustomerSettings(customerIds: [{ids}]) {{ {FIELDS} }} }}")
}

#[tokio::test]
async fn settings_never_written_read_as_the_defaults_in_order() {
    let schema = TestSchema::new().await;
    let defaults = |customer: u32| {
        json!({
            "customerId": customer.to_string(),
            "deviceAccountIdentification": false,
            "lastEnabledTime": null,
            "inactivityMultiplier": 2,
            "noLeaseInactivitySecs": "86400",
            "evidenceAgingSecs": "15552000",
            "kerberosPreauthRealms": [],
            "coverageAlertPercent": 50,
            "historyRetentionDays": 180,
            "revision": "0",
            "relayRevision": "0",
            "observationKinds": [
                {"kind": "DHCP_FINGERPRINT", "enabled": true, "enabledAt": null},
                {"kind": "ACCOUNT_STRING", "enabled": true, "enabledAt": null},
                {"kind": "MDNS_ADVERT", "enabled": true, "enabledAt": null},
                {"kind": "ARP_PAIR", "enabled": true, "enabledAt": null},
                {"kind": "SYN_FINGERPRINT", "enabled": false, "enabledAt": null},
                {"kind": "RADIUS_SESSION", "enabled": true, "enabledAt": null},
                {"kind": "NBNS_LLMNR_NAME", "enabled": true, "enabledAt": null},
                {"kind": "SSDP_ADVERT", "enabled": true, "enabledAt": null},
                {"kind": "DHCPV6_LEASE", "enabled": true, "enabledAt": null},
                {"kind": "NEIGHBOR_DISCOVERY", "enabled": true, "enabledAt": null}
            ],
            "hostObservationKinds": [
                {"kind": "DC_LOG", "enabled": true, "enabledAt": null},
                {"kind": "WINDOWS_LOGON", "enabled": true, "enabledAt": null},
                {"kind": "LINUX_LOGON", "enabled": true, "enabledAt": null},
                {"kind": "HOST_STATE", "enabled": true, "enabledAt": null}
            ],
        })
    };
    assert_eq!(
        data(&schema, &settings_query(&[OTHER, CUSTOMER])).await,
        json!({ "daiCustomerSettings": [defaults(OTHER), defaults(CUSTOMER)] })
    );
}

#[tokio::test]
async fn the_first_write_at_revision_0_stores_the_settings_and_a_default_site() {
    let schema = TestSchema::new().await;
    sensor(&schema.store(), "a.example.com", CUSTOMER);
    let before = wall_clock();
    let value = data(&schema, &update(0, true, r#"["CORP.EXAMPLE"]"#)).await;
    let after = wall_clock();

    let settings = &value["updateDaiCustomerSettings"];
    assert_eq!(settings["deviceAccountIdentification"], json!(true));
    assert_eq!(settings["inactivityMultiplier"], json!(3));
    assert_eq!(settings["noLeaseInactivitySecs"], json!("7200"));
    assert_eq!(settings["evidenceAgingSecs"], json!("86400"));
    assert_eq!(settings["kerberosPreauthRealms"], json!(["CORP.EXAMPLE"]));
    assert_eq!(settings["revision"], json!("1"));
    assert_eq!(settings["relayRevision"], json!("0"));
    let enabled_text = settings["lastEnabledTime"].clone();
    let enabled: jiff::Timestamp = settings["lastEnabledTime"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let enabled = i64::try_from(enabled.as_nanosecond()).unwrap();
    assert!((before..=after).contains(&enabled));

    // The default site is stored, with its token.
    let sites = schema.store().dai_sites(CUSTOMER).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(sites[0].is_default);
    let sites = data(
        &schema,
        &format!(r#"{{ daiSites(customerId: "{CUSTOMER}") {{ token isDefault }} }}"#),
    )
    .await;
    assert_eq!(
        sites["daiSites"],
        json!([{ "token": schema.store().dai_sites(CUSTOMER).unwrap()[0].token, "isDefault": true }])
    );

    // Turning it off keeps the last-enabled time.
    let value = data(&schema, &update(1, false, "[]")).await;
    let settings = &value["updateDaiCustomerSettings"];
    assert_eq!(settings["deviceAccountIdentification"], json!(false));
    assert_eq!(settings["lastEnabledTime"], enabled_text);
    assert_eq!(
        schema
            .store()
            .dai_settings(CUSTOMER)
            .unwrap()
            .last_enabled_time,
        Some(enabled)
    );
    assert_eq!(settings["revision"], json!("2"));
}

#[tokio::test]
async fn a_stale_revision_is_refused_with_the_stored_one() {
    let schema = TestSchema::new().await;
    data(&schema, &update(0, true, "[]")).await;
    let stored = schema.store().dai_settings(CUSTOMER).unwrap();

    for revision in [0, 2] {
        let error = refused(&schema, &update(revision, false, "[]")).await;
        assert_eq!(code(&error).as_deref(), Some("STALE_REVISION"));
        assert_eq!(extension(&error, "storedRevision"), json!("1"));
    }
    assert_eq!(schema.store().dai_settings(CUSTOMER).unwrap(), stored);
}

#[tokio::test]
async fn a_value_out_of_range_is_refused_naming_it() {
    let schema = TestSchema::new().await;
    for (input, named) in [
        (
            r#"inactivityMultiplier: 0, noLeaseInactivitySecs: "1", evidenceAgingSecs: "1", kerberosPreauthRealms: []"#,
            "inactivity_multiplier",
        ),
        (
            r#"inactivityMultiplier: 1, noLeaseInactivitySecs: "0", evidenceAgingSecs: "1", kerberosPreauthRealms: []"#,
            "no_lease_inactivity_secs",
        ),
        (
            r#"inactivityMultiplier: 1, noLeaseInactivitySecs: "1", evidenceAgingSecs: "0", kerberosPreauthRealms: []"#,
            "evidence_aging_secs",
        ),
        (
            r#"inactivityMultiplier: 1, noLeaseInactivitySecs: "1", evidenceAgingSecs: "1", kerberosPreauthRealms: ["A", ""]"#,
            "kerberos_preauth_realms",
        ),
    ] {
        let mutation = format!(
            r#"mutation {{ updateDaiCustomerSettings(customerId: "{CUSTOMER}", revision: "0",
                input: {{ observationKinds: [], deviceAccountIdentification: true, {input} }}) {{ revision }} }}"#
        );
        let error = refused(&schema, &mutation).await;
        assert!(error.message.contains(named), "{}", error.message);
    }
    // A negative value does not parse.
    let mutation = format!(
        r#"mutation {{ updateDaiCustomerSettings(customerId: "{CUSTOMER}", revision: "0",
            input: {{ observationKinds: [], deviceAccountIdentification: true, inactivityMultiplier: -1,
            noLeaseInactivitySecs: "1", evidenceAgingSecs: "1", kerberosPreauthRealms: [] }}) {{ revision }} }}"#
    );
    refused(&schema, &mutation).await;

    let store = schema.store();
    assert_eq!(store.dai_settings(CUSTOMER).unwrap().revision, 0);
    assert_eq!(store.dai_sites(CUSTOMER).unwrap(), Vec::new());
}

fn with_kinds(revision: u64, kinds: &str) -> String {
    update(revision, true, "[]").replace(
        "observationKinds: []",
        &format!("observationKinds: [{kinds}]"),
    )
}

fn kinds(value: &serde_json::Value) -> &serde_json::Value {
    &value["updateDaiCustomerSettings"]["observationKinds"]
}

#[tokio::test]
async fn all_new_kinds_can_be_enabled_and_read_back_in_kind_order() {
    let schema = TestSchema::new().await;
    let names = [
        "DHCP_FINGERPRINT",
        "ACCOUNT_STRING",
        "MDNS_ADVERT",
        "ARP_PAIR",
        "SYN_FINGERPRINT",
        "RADIUS_SESSION",
        "NBNS_LLMNR_NAME",
        "SSDP_ADVERT",
        "DHCPV6_LEASE",
        "NEIGHBOR_DISCOVERY",
    ];
    let input = names.iter().rev().copied().collect::<Vec<_>>().join(" ");
    let before = wall_clock();
    let written = data(&schema, &with_kinds(0, &input)).await;
    let after = wall_clock();
    let rows = kinds(&written).as_array().unwrap();
    assert_eq!(rows.len(), names.len());
    for (row, name) in rows.iter().zip(names) {
        assert_eq!(row["kind"], name);
        assert_eq!(row["enabled"], true);
        if name == "SYN_FINGERPRINT" {
            let enabled_at: jiff::Timestamp = row["enabledAt"].as_str().unwrap().parse().unwrap();
            assert!((before..=after).contains(&i64::try_from(enabled_at.as_nanosecond()).unwrap()));
        } else {
            assert!(row["enabledAt"].is_null());
        }
    }
    let read = data(&schema, &settings_query(&[CUSTOMER])).await;
    assert_eq!(
        read["daiCustomerSettings"][0],
        written["updateDaiCustomerSettings"]
    );
}

#[tokio::test]
async fn kind_settings_track_enable_disable_and_reenable_times() {
    let schema = TestSchema::new().await;
    let value = data(&schema, &with_kinds(0, "DHCP_FINGERPRINT SYN_FINGERPRINT")).await;
    let rows = kinds(&value).as_array().unwrap();
    assert_eq!(rows.len(), 10);
    assert_eq!(
        rows[0],
        json!({"kind": "DHCP_FINGERPRINT", "enabled": true, "enabledAt": null})
    );
    let first = rows[4]["enabledAt"].clone();
    assert_eq!(first, value["updateDaiCustomerSettings"]["lastEnabledTime"]);
    assert!(!first.is_null());
    for (i, row) in rows.iter().enumerate() {
        if i != 0 && i != 4 {
            assert_eq!(row["enabled"], false);
            assert!(row["enabledAt"].is_null());
        }
    }
    let value = data(&schema, &with_kinds(1, "DHCP_FINGERPRINT SYN_FINGERPRINT")).await;
    assert_eq!(kinds(&value)[4]["enabledAt"], first);
    assert!(kinds(&value)[0]["enabledAt"].is_null());
    let value = data(&schema, &with_kinds(2, "")).await;
    assert!(
        kinds(&value)
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["enabled"] == false && row["enabledAt"].is_null())
    );
    let before = wall_clock();
    let value = data(&schema, &with_kinds(3, "SYN_FINGERPRINT")).await;
    let after = wall_clock();
    let later: jiff::Timestamp = kinds(&value)[4]["enabledAt"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((before..=after).contains(&i64::try_from(later.as_nanosecond()).unwrap()));
    assert_ne!(kinds(&value)[4]["enabledAt"], first);
}

#[tokio::test]
async fn neighbor_discovery_can_be_turned_off_and_on() {
    let schema = TestSchema::new().await;
    let kind = |value: &serde_json::Value| {
        let mut rows = kinds(value).as_array().unwrap().iter();
        rows.find(|row| row["kind"] == "NEIGHBOR_DISCOVERY")
            .unwrap()
            .clone()
    };
    let off = json!({"kind": "NEIGHBOR_DISCOVERY", "enabled": false, "enabledAt": null});
    // It is on by default, so leaving it on gives it no time.
    let value = data(&schema, &with_kinds(0, "NEIGHBOR_DISCOVERY")).await;
    assert_eq!(
        kind(&value),
        json!({"kind": "NEIGHBOR_DISCOVERY", "enabled": true, "enabledAt": null})
    );
    let value = data(&schema, &with_kinds(1, "ARP_PAIR")).await;
    assert_eq!(kind(&value), off);
    let before = wall_clock();
    let value = data(&schema, &with_kinds(2, "ARP_PAIR NEIGHBOR_DISCOVERY")).await;
    let after = wall_clock();
    let on = kind(&value);
    assert_eq!(on["enabled"], true);
    let enabled_at: jiff::Timestamp = on["enabledAt"].as_str().unwrap().parse().unwrap();
    assert!((before..=after).contains(&i64::try_from(enabled_at.as_nanosecond()).unwrap()));
    let read = data(&schema, &settings_query(&[CUSTOMER])).await;
    assert_eq!(
        read["daiCustomerSettings"][0]["observationKinds"],
        *kinds(&value)
    );
}

#[tokio::test]
async fn invalid_kind_lists_do_not_write_settings_or_revision() {
    let schema = TestSchema::new().await;
    data(&schema, &with_kinds(0, "ARP_PAIR")).await;
    let stored = schema.store().dai_settings(CUSTOMER).unwrap();
    for list in [
        "DHCP_LEASE",
        "ARP_PAIR ARP_PAIR",
        "DC_LOG",
        "WINDOWS_LOGON",
        "LINUX_LOGON",
        "HOST_STATE",
        "ARP_PAIR ENDPOINT_REPORT",
    ] {
        let error = refused(&schema, &with_kinds(1, list)).await;
        assert_eq!(error.message, "invalid observationKinds", "{list}");
        assert_eq!(schema.store().dai_settings(CUSTOMER).unwrap(), stored);
    }
}

/// Writes the default settings of [`CUSTOMER`] with `coverage_alert_percent`,
/// 200 days of history and only one host kind on.
fn store_settings_of_the_store(store: &review_database::Store, coverage_alert_percent: u8) {
    let stored = store.dai_settings(CUSTOMER).unwrap();
    store
        .set_dai_settings(
            CUSTOMER,
            stored.revision,
            &review_database::DaiSettingsUpdate {
                observation_kinds: stored.enabled_observation_kinds(),
                device_account_identification: false,
                inactivity_multiplier: stored.inactivity_multiplier,
                no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
                evidence_aging_secs: stored.evidence_aging_secs,
                kerberos_preauth_realms: Vec::new(),
                coverage_alert_percent: Some(coverage_alert_percent),
                history_retention_days: Some(200),
                host_kinds: Some(vec![Kind::DcLog]),
            },
        )
        .unwrap();
}

fn with_host_kinds(revision: u64, kinds: &str) -> String {
    update(revision, true, "[]").replace(
        "observationKinds: []",
        &format!("observationKinds: [], hostObservationKinds: {kinds}"),
    )
}

/// Returns the names of the host kinds that are on in the answer `value` of a
/// save, asserting that all four are listed in order.
fn host_kinds_on(value: &serde_json::Value) -> Vec<&str> {
    let rows = value["updateDaiCustomerSettings"]["hostObservationKinds"]
        .as_array()
        .unwrap();
    let names: Vec<&str> = rows
        .iter()
        .map(|row| row["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["DC_LOG", "WINDOWS_LOGON", "LINUX_LOGON", "HOST_STATE"]
    );
    names
        .into_iter()
        .zip(rows)
        .filter_map(|(name, row)| (row["enabled"] == true).then_some(name))
        .collect()
}

#[tokio::test]
async fn the_host_kinds_are_kept_unless_given_and_are_then_exactly_those_given() {
    let schema = TestSchema::new().await;
    // Never set, all four stay on.
    let value = data(&schema, &update(0, true, "[]")).await;
    let all = ["DC_LOG", "WINDOWS_LOGON", "LINUX_LOGON", "HOST_STATE"];
    assert_eq!(host_kinds_on(&value), all);

    let mut revision = 1;
    for (given, on) in [
        ("[LINUX_LOGON]", &["LINUX_LOGON"][..]),
        ("[]", &[]),
        ("[HOST_STATE, LINUX_LOGON, DC_LOG, WINDOWS_LOGON]", &all),
        ("[HOST_STATE, DC_LOG]", &["DC_LOG", "HOST_STATE"]),
    ] {
        let value = data(&schema, &with_host_kinds(revision, given)).await;
        assert_eq!(host_kinds_on(&value), on, "{given}");
        let rows = value["updateDaiCustomerSettings"]["hostObservationKinds"].clone();
        // Left out, null, and a variable that is declared but not sent.
        for kept in [
            update(revision + 1, true, "[]"),
            with_host_kinds(revision + 2, "null"),
            with_host_kinds(revision + 3, "$kinds").replace(
                "mutation {",
                "mutation($kinds: [DaiHostObservationKind!]) {",
            ),
        ] {
            let value = data(&schema, &kept).await;
            assert_eq!(
                value["updateDaiCustomerSettings"]["hostObservationKinds"], rows,
                "{kept}"
            );
        }
        revision += 4;
    }
    let read = data(&schema, &settings_query(&[CUSTOMER, OTHER])).await;
    let on = |customer: usize| {
        let rows = read["daiCustomerSettings"][customer]["hostObservationKinds"].clone();
        rows.as_array()
            .unwrap()
            .iter()
            .filter(|row| row["enabled"] == true)
            .count()
    };
    assert_eq!((on(0), on(1)), (2, 4));

    let stored = schema.store().dai_settings(CUSTOMER).unwrap();
    let error = refused(&schema, &with_host_kinds(revision, "[DC_LOG, DC_LOG]")).await;
    assert_eq!(error.message, "invalid hostObservationKinds");
    assert_eq!(schema.store().dai_settings(CUSTOMER).unwrap(), stored);
}

#[tokio::test]
async fn a_host_kind_turned_off_and_on_again_has_the_time_of_that() {
    let schema = TestSchema::new().await;
    let enabled_at = |value: &serde_json::Value, kind: usize| {
        value["updateDaiCustomerSettings"]["hostObservationKinds"][kind]["enabledAt"].clone()
    };
    let value = data(&schema, &with_host_kinds(0, "[WINDOWS_LOGON]")).await;
    for kind in 0..4 {
        assert_eq!(enabled_at(&value, kind), json!(null));
    }
    let before = wall_clock();
    let value = data(&schema, &with_host_kinds(1, "[DC_LOG, WINDOWS_LOGON]")).await;
    let after = wall_clock();
    let first = enabled_at(&value, 0);
    let time: jiff::Timestamp = first.as_str().unwrap().parse().unwrap();
    assert!((before..=after).contains(&i64::try_from(time.as_nanosecond()).unwrap()));
    assert_eq!(enabled_at(&value, 1), json!(null));

    // A kind left on keeps its time, and one turned off loses it.
    let value = data(&schema, &with_host_kinds(2, "[DC_LOG]")).await;
    assert_eq!(enabled_at(&value, 0), first);
    let value = data(&schema, &with_host_kinds(3, "[]")).await;
    assert_eq!(enabled_at(&value, 0), json!(null));
}

fn with_percent(revision: u64, percent: &str) -> String {
    update(revision, true, "[]").replace(
        "observationKinds: []",
        &format!("observationKinds: [], coverageAlertPercent: {percent}"),
    )
}

#[tokio::test]
async fn the_coverage_alert_percent_is_kept_unless_given_and_is_0_to_100() {
    let schema = TestSchema::new().await;
    let percent = |value: &serde_json::Value| {
        value["updateDaiCustomerSettings"]["coverageAlertPercent"].clone()
    };
    store_settings_of_the_store(&schema.store(), 35);

    // Left out, null, and a variable that is declared but not sent.
    let value = data(&schema, &update(1, true, "[]")).await;
    assert_eq!(percent(&value), json!(35));
    let value = data(&schema, &with_percent(2, "null")).await;
    assert_eq!(percent(&value), json!(35));
    let unsent = with_percent(3, "$percent").replace("mutation {", "mutation($percent: Int) {");
    let value = data(&schema, &unsent).await;
    assert_eq!(percent(&value), json!(35));

    let mut revision = 4;
    for accepted in [0, 100, 1] {
        let value = data(&schema, &with_percent(revision, &accepted.to_string())).await;
        assert_eq!(percent(&value), json!(accepted));
        let read = data(&schema, &settings_query(&[CUSTOMER])).await;
        assert_eq!(
            read["daiCustomerSettings"][0],
            value["updateDaiCustomerSettings"]
        );
        revision += 1;
    }

    let stored = schema.store().dai_settings(CUSTOMER).unwrap();
    for outside in ["-1", "101", "256", "300", "-9999999999"] {
        let error = refused(&schema, &with_percent(revision, outside)).await;
        assert_eq!(
            error.message,
            "the DAI setting coverage_alert_percent is out of range, empty or repeats a value",
            "{outside}"
        );
        assert_eq!(schema.store().dai_settings(CUSTOMER).unwrap(), stored);
    }
}

fn with_days(revision: u64, days: &str) -> String {
    update(revision, true, "[]").replace(
        "observationKinds: []",
        &format!("observationKinds: [], historyRetentionDays: {days}"),
    )
}

#[tokio::test]
async fn the_history_retention_period_is_kept_unless_given_and_is_90_to_365_days() {
    let schema = TestSchema::new().await;
    let days = |value: &serde_json::Value| {
        value["updateDaiCustomerSettings"]["historyRetentionDays"].clone()
    };
    // Never set, it stays the default.
    let value = data(&schema, &update(0, true, "[]")).await;
    assert_eq!(days(&value), json!(180));

    let mut revision = 1;
    for accepted in [90, 365, 200] {
        let value = data(&schema, &with_days(revision, &accepted.to_string())).await;
        assert_eq!(days(&value), json!(accepted));
        // Left out, null, and a variable that is declared but not sent.
        for kept in [
            update(revision + 1, true, "[]"),
            with_days(revision + 2, "null"),
            with_days(revision + 3, "$days").replace("mutation {", "mutation($days: Int) {"),
        ] {
            let value = data(&schema, &kept).await;
            assert_eq!(days(&value), json!(accepted), "{kept}");
        }
        revision += 4;
    }
    let read = data(&schema, &settings_query(&[CUSTOMER])).await;
    assert_eq!(read["daiCustomerSettings"][0]["historyRetentionDays"], 200);

    let stored = schema.store().dai_settings(CUSTOMER).unwrap();
    for outside in ["89", "366", "0", "-1", "9999999999"] {
        let error = refused(&schema, &with_days(revision, outside)).await;
        assert_eq!(
            error.message,
            "the DAI setting history_retention_days is out of range, empty or repeats a value",
            "{outside}"
        );
        assert_eq!(schema.store().dai_settings(CUSTOMER).unwrap(), stored);
    }
}

#[tokio::test]
async fn sites_in_use_are_the_stores_judgement_even_with_dai_off() {
    let schema = TestSchema::new().await;
    let query = format!(
        r#"{{ daiCustomerSettings(customerIds: ["{CUSTOMER}"]) {{ multiSite siteInUse }} }}"#
    );
    assert_eq!(
        data(&schema, &query).await,
        json!({"daiCustomerSettings": [{"multiSite": false, "siteInUse": null}]})
    );
    let a = sensor(&schema.store(), "a.example.com", CUSTOMER);
    let default = super::default_site(&schema.store(), CUSTOMER);
    assert_eq!(
        data(&schema, &query).await["daiCustomerSettings"][0],
        json!({"multiSite": false, "siteInUse": default})
    );
    let north = schema
        .store()
        .create_dai_site(CUSTOMER, "North", std::slice::from_ref(&a), &[])
        .unwrap();
    assert_eq!(
        data(&schema, &query).await["daiCustomerSettings"][0],
        json!({"multiSite": false, "siteInUse": north})
    );
    // The second site is in use only through a single channel.
    schema
        .store()
        .update_dai_site(
            CUSTOMER,
            &default,
            &review_database::DaiSiteUpdate {
                name: None,
                sensors: None,
                channels: Some(&[review_database::ChannelMember {
                    sensor: a,
                    input_port: "port".to_string(),
                    channel_vlan: None,
                }]),
            },
        )
        .unwrap();
    assert_eq!(
        data(&schema, &query).await["daiCustomerSettings"][0],
        json!({"multiSite": true, "siteInUse": null})
    );
    assert!(
        !schema
            .store()
            .dai_settings(CUSTOMER)
            .unwrap()
            .device_account_identification
    );
}
