//! The network-to-site table.

use serde_json::{Value, json};

use super::endpoints::{enroll, id};
use super::{CUSTOMER, OTHER, code, data, default_site, enable, extension, refused};
use crate::graphql::TestSchema;

/// A row to store: its network, the text of its `server` and its site.
pub(super) type Row<'a> = (&'a str, Option<&'a str>, &'a str);

pub(super) fn replace(revision: u64, rows: &[Row<'_>]) -> String {
    let rows = rows
        .iter()
        .map(|(network, server, site)| {
            let server = server.map_or_else(String::new, |server| format!("server: {server:?}, "));
            format!("{{ network: {network:?}, {server}site: {site:?} }}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"mutation {{ replaceDaiNetworkSites(customerId: "{CUSTOMER}", revision: "{revision}", rows: [{rows}]) }}"#
    )
}

async fn table(schema: &TestSchema, customer: u32) -> Value {
    let query = format!(
        r#"{{ daiNetworkSites(customerId: "{customer}") {{ revision rows {{ network server site }} }} }}"#
    );
    data(schema, &query).await["daiNetworkSites"].clone()
}

fn none() -> Value {
    json!({ "revision": "0", "rows": [] })
}

/// Returns the revisions of the settings and of the relay sites.
async fn other_revisions(schema: &TestSchema) -> Value {
    let query = format!(
        r#"{{ daiCustomerSettings(customerIds: ["{CUSTOMER}"]) {{ revision relayRevision }} }}"#
    );
    data(schema, &query).await["daiCustomerSettings"][0].clone()
}

#[tokio::test]
async fn a_replacement_stores_the_rows_in_order_without_host_bits() {
    let schema = TestSchema::new().await;
    assert_eq!(table(&schema, CUSTOMER).await, none());
    let (default, north) = {
        let store = schema.store();
        enroll(&store, CUSTOMER, &[1, 2]);
        (
            default_site(&store, CUSTOMER),
            store.create_dai_site(CUSTOMER, "North", &[], &[]).unwrap(),
        )
    };
    let (one, two) = (id(1).to_string(), id(2).to_string());
    let rows = [
        ("fd00:0:0:1::7/64", None, north.as_str()),
        ("10.1.2.3/16", Some(two.as_str()), &north),
        ("10.1.0.0/24", None, &default),
        ("10.1.255.255/16", Some(&one), &default),
        ("10.1.0.0/16", None, &north),
        ("9.0.0.1/32", None, &default),
    ];
    assert_eq!(
        data(&schema, &replace(0, &rows)).await,
        json!({ "replaceDaiNetworkSites": "1" })
    );
    let row = |network: &str, server: Option<&str>, site: &str| json!({ "network": network, "server": server, "site": site });
    assert_eq!(
        table(&schema, CUSTOMER).await,
        json!({ "revision": "1", "rows": [
            row("9.0.0.1/32", None, &default),
            row("10.1.0.0/16", None, &north),
            row("10.1.0.0/16", Some(&one), &default),
            row("10.1.0.0/16", Some(&two), &north),
            row("10.1.0.0/24", None, &default),
            row("fd00:0:0:1::/64", None, &north),
        ] })
    );
    assert_eq!(table(&schema, OTHER).await, none());

    // A replacement replaces the whole table, also by an empty one.
    data(&schema, &replace(1, &[("10.9.0.0/16", None, &north)])).await;
    assert_eq!(
        table(&schema, CUSTOMER).await,
        json!({ "revision": "2", "rows": [row("10.9.0.0/16", None, &north)] })
    );
    assert_eq!(
        data(&schema, &replace(2, &[])).await,
        json!({ "replaceDaiNetworkSites": "3" })
    );
    assert_eq!(
        table(&schema, CUSTOMER).await,
        json!({ "revision": "3", "rows": [] })
    );
}

#[tokio::test]
async fn a_refused_replacement_names_its_cause_and_changes_nothing() {
    let schema = TestSchema::new().await;
    let site = {
        let store = schema.store();
        enroll(&store, CUSTOMER, &[1]);
        enroll(&store, OTHER, &[9]);
        default_site(&store, OTHER);
        default_site(&store, CUSTOMER)
    };
    let foreign_site = default_site(&schema.store(), OTHER);
    let (mine, unknown, foreign) = (id(1).to_string(), id(2).to_string(), id(9).to_string());
    data(&schema, &replace(0, &[("10.0.0.0/8", None, &site)])).await;
    let stored = table(&schema, CUSTOMER).await;

    for revision in [0, 2] {
        let error = refused(&schema, &replace(revision, &[])).await;
        assert_eq!(code(&error).as_deref(), Some("STALE_REVISION"));
        assert_eq!(extension(&error, "storedRevision"), json!("1"));
        assert_eq!(table(&schema, CUSTOMER).await, stored);
    }

    let good = ("10.5.0.0/16", None, site.as_str());
    let mine = Some(mine.as_str());
    let cases: [(Vec<Row<'_>>, &str); 11] = [
        // The host bits are cleared before the rows are compared.
        (
            vec![("10.1.0.1/16", None, &site), ("10.1.0.2/16", None, &site)],
            "10.1.0.0/16",
        ),
        (
            vec![("10.1.0.0/16", mine, &site), ("10.1.0.0/16", mine, &site)],
            "10.1.0.0/16",
        ),
        (vec![("10.1.0.0/16", None, "nosuchst")], "nosuchst"),
        (vec![("10.1.0.0/16", None, &foreign_site)], &foreign_site),
        (vec![("10.1.0.0/16", Some(&unknown), &site)], &unknown),
        (vec![("10.1.0.0/16", Some(&foreign), &site)], &foreign),
        (vec![("10.1.0.0/16", Some("dc-1"), &site)], "dc-1"),
        (vec![("10.1.0.7", None, &site)], "10.1.0.7"),
        (vec![("10.1.0.0/33", None, &site)], "10.1.0.0/33"),
        (vec![("fd00::", None, &site)], "fd00::"),
        (vec![("office", None, &site)], "office"),
    ];
    for (rows, cause) in cases {
        // A good row before them is not stored either.
        let rows = [vec![good], rows].concat();
        let error = refused(&schema, &replace(1, &rows)).await;
        assert!(error.message.contains(cause), "{cause}: {}", error.message);
        assert_eq!(table(&schema, CUSTOMER).await, stored, "{cause}");
    }
}

#[tokio::test]
async fn a_table_has_at_most_1000_rows() {
    let schema = TestSchema::new().await;
    let site = default_site(&schema.store(), CUSTOMER);
    let networks: Vec<String> = (0..1001)
        .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256))
        .collect();
    let rows: Vec<Row<'_>> = networks
        .iter()
        .map(|network| (network.as_str(), None, site.as_str()))
        .collect();
    let error = refused(&schema, &replace(0, &rows)).await;
    assert!(error.message.contains("1001"), "{}", error.message);
    assert_eq!(table(&schema, CUSTOMER).await, none());

    data(&schema, &replace(0, &rows[..1000])).await;
    let stored = table(&schema, CUSTOMER).await;
    assert_eq!(stored["revision"], "1");
    assert_eq!(stored["rows"].as_array().unwrap().len(), 1000);
}

#[tokio::test]
async fn an_empty_table_needs_a_stored_site() {
    let schema = TestSchema::new().await;
    let error = refused(&schema, &replace(0, &[])).await;
    assert_eq!(error.message, "the customer has no stored site");
    assert_eq!(table(&schema, CUSTOMER).await, none());

    enable(&schema.store(), CUSTOMER);
    assert_eq!(
        data(&schema, &replace(0, &[])).await,
        json!({ "replaceDaiNetworkSites": "1" })
    );
}

#[tokio::test]
async fn the_revision_of_the_table_is_its_own() {
    let schema = TestSchema::new().await;
    enable(&schema.store(), CUSTOMER);
    let site = default_site(&schema.store(), CUSTOMER);
    let before = other_revisions(&schema).await;
    assert_eq!(before, json!({ "revision": "1", "relayRevision": "0" }));
    data(&schema, &replace(0, &[("10.0.0.0/8", None, &site)])).await;
    assert_eq!(other_revisions(&schema).await, before);

    let stored = table(&schema, CUSTOMER).await;
    let relay = format!(
        r#"mutation {{ replaceDaiRelaySites(customerId: "{CUSTOMER}", revision: "0", entries: []) }}"#
    );
    data(&schema, &relay).await;
    enable(&schema.store(), CUSTOMER);
    assert_eq!(
        other_revisions(&schema).await,
        json!({ "revision": "2", "relayRevision": "1" })
    );
    assert_eq!(table(&schema, CUSTOMER).await, stored);
}

#[tokio::test]
async fn a_site_a_row_names_is_removed_only_once_no_row_does() {
    let schema = TestSchema::new().await;
    let north = schema
        .store()
        .create_dai_site(CUSTOMER, "North", &[], &[])
        .unwrap();
    let remove =
        format!(r#"mutation {{ removeDaiSite(customerId: "{CUSTOMER}", token: "{north}") }}"#);
    data(&schema, &replace(0, &[("10.0.0.0/8", None, &north)])).await;
    let error = refused(&schema, &remove).await;
    assert_eq!(
        error.message,
        format!("the network-to-site table names site {north:?}")
    );
    assert!(schema.store().dai_site(CUSTOMER, &north).unwrap().is_some());

    data(&schema, &replace(1, &[])).await;
    assert_eq!(
        data(&schema, &remove).await,
        json!({ "removeDaiSite": north })
    );
}

#[tokio::test]
async fn an_endpoint_uses_the_network_table_with_dai_off() {
    let schema = TestSchema::new().await;
    assert!(
        !schema
            .store()
            .dai_settings(CUSTOMER)
            .unwrap()
            .device_account_identification
    );
    assert_eq!(table(&schema, CUSTOMER).await, none());
    let error = refused(&schema, &replace(0, &[])).await;
    assert!(error.message.contains("no stored site"), "{error:?}");
    let a = super::sensor(&schema.store(), "a.example.com", CUSTOMER);
    crate::graphql::time_series_generation_test_support::insert_internal_network(
        &schema.store(),
        CUSTOMER,
    );
    enroll(&schema.store(), CUSTOMER, &[1]);
    let north = schema
        .store()
        .create_dai_site(
            CUSTOMER,
            "North",
            &[],
            &[review_database::ChannelMember {
                sensor: a,
                input_port: "port".to_string(),
                channel_vlan: None,
            }],
        )
        .unwrap();
    let endpoint = id(1).to_string();
    data(
        &schema,
        &replace(0, &[("10.0.0.0/8", Some(&endpoint), &north)]),
    )
    .await;
    let now = super::wall_clock() + 2 * super::SLOT;
    let item = super::resolve::with_sensors(
        &super::resolve::at("10.0.0.1", now),
        &format!("[{endpoint:?}]"),
    );
    let answer = super::data_at(
        &schema,
        &super::resolve::resolve(CUSTOMER, &[item], false),
        now,
    )
    .await;
    assert_eq!(answer["daiResolve"][0]["site"], north);
    assert_eq!(answer["daiResolve"][0]["kind"], "IP_SUBJECT");
    assert_eq!(
        answer["daiResolve"][0]["subjectId"],
        format!("ip:{north}/10.0.0.1")
    );
    assert!(
        !schema
            .store()
            .dai_settings(CUSTOMER)
            .unwrap()
            .device_account_identification
    );
}
