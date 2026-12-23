//! The device identification settings of a customer.

use review_protocol::types::DaiObservationKind as Kind;
use serde_json::json;

use super::{CUSTOMER, OTHER, code, data, extension, refused, sensor, wall_clock};
use crate::graphql::TestSchema;

const FIELDS: &str = "customerId deviceAccountIdentification lastEnabledTime \
    inactivityMultiplier noLeaseInactivitySecs evidenceAgingSecs kerberosPreauthRealms \
    revision relayRevision observationKinds { kind enabled enabledAt }";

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
                {"kind": "DHCPV6_LEASE", "enabled": true, "enabledAt": null}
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
    assert_eq!(rows.len(), 9);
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
async fn invalid_kind_lists_do_not_write_settings_or_revision() {
    let schema = TestSchema::new().await;
    data(&schema, &with_kinds(0, "ARP_PAIR")).await;
    let stored = schema.store().dai_settings(CUSTOMER).unwrap();
    for list in ["DHCP_LEASE", "ARP_PAIR ARP_PAIR"] {
        let error = refused(&schema, &with_kinds(1, list)).await;
        assert!(error.message.contains("observationKinds"));
        assert_eq!(schema.store().dai_settings(CUSTOMER).unwrap(), stored);
    }
}

#[tokio::test]
async fn a_settings_update_keeps_the_stored_settings_graphql_does_not_have() {
    const PERCENT: u8 = 35;
    const RETENTION_DAYS: u32 = 200;
    const HOST_KIND: Kind = Kind::HostState;
    let schema = TestSchema::new().await;
    let stored = schema.store().dai_settings(CUSTOMER).unwrap();
    assert_ne!(stored.coverage_alert_percent, PERCENT);
    assert_ne!(stored.history_retention_days, RETENTION_DAYS);
    assert_ne!(stored.enabled_host_kinds(), [HOST_KIND]);
    schema
        .store()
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
                coverage_alert_percent: Some(PERCENT),
                history_retention_days: Some(RETENTION_DAYS),
                host_kinds: Some(vec![HOST_KIND]),
            },
        )
        .unwrap();

    data(&schema, &update(1, true, r#"["CORP.EXAMPLE"]"#)).await;
    let updated = schema.store().dai_settings(CUSTOMER).unwrap();
    assert_eq!(updated.revision, 2);
    assert_eq!(updated.inactivity_multiplier, 3);
    assert_eq!(updated.coverage_alert_percent, PERCENT);
    assert_eq!(updated.history_retention_days, RETENTION_DAYS);
    assert_eq!(updated.enabled_host_kinds(), [HOST_KIND]);
}
