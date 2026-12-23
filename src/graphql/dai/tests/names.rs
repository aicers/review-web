//! The names lookup.

use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::devices::{collecting, device_of_mac};
use super::{CUSTOMER, OTHER, REALM, ack, apply_all, data, kerberos, named_ack, ntlm, refused};
use crate::graphql::TestSchema;

const UNKNOWN: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";

fn names(customer: u32, devices: &[&str], accounts: &[&str]) -> String {
    format!(
        r#"{{ daiNames(customerId: "{customer}", deviceIds: {devices:?}, accountIds: {accounts:?}) {{
            devices {{ askedId deviceId name }} accounts {{ askedId accountId name }}
        }} }}"#
    )
}

/// Returns the current id of the customer's account whose name is `name`.
pub(super) async fn account_named(schema: &TestSchema, name: &str) -> String {
    let value = data(
        schema,
        &format!(r#"{{ daiAccounts(customerId: "{CUSTOMER}") {{ nodes {{ accountId name }} }} }}"#),
    )
    .await;
    let accounts = value["daiAccounts"]["nodes"].as_array().unwrap();
    accounts
        .iter()
        .find(|account| account["name"] == json!(name))
        .unwrap_or_else(|| panic!("{name} is not in {value}"))["accountId"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Merges the accounts of the domain `CORP` with those of the realm
/// [`REALM`].
pub(super) async fn merge_accounts(schema: &TestSchema) {
    data(
        schema,
        &format!(
            r#"mutation {{ replaceDaiNetbiosRealms(customerId: "{CUSTOMER}", revision: "0", entries: [{{ domain: "CORP", realm: "{REALM}" }}]) }}"#
        ),
    )
    .await;
}

#[tokio::test]
async fn each_id_gives_what_it_names_now_in_the_order_asked() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let ids: Vec<String> = {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                named_ack(agent.at(1), "10.0.0.1", 1, "desk-01"),
                ack(agent.at(1), "10.0.0.2", 2),
                ack(agent.at(1), "10.0.0.3", 3),
                kerberos(agent.at(1), "10.0.0.1", "alice", REALM),
                ntlm(agent.at(2), "10.0.0.2", "CORP\\alice", "CORP", ""),
            ],
        );
        agent.reach(
            &store,
            &[Kind::DhcpLease, Kind::Kerberos, Kind::Ntlm],
            agent.at(60),
        );
        apply_all(&store);
        (1..=3).map(|n| device_of_mac(&store, n)).collect()
    };
    let before = data(
        &schema,
        &format!(r#"{{ daiAccounts(customerId: "{CUSTOMER}") {{ nodes {{ accountId }} }} }}"#),
    )
    .await;
    let accounts: Vec<&str> = before["daiAccounts"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| account["accountId"].as_str().unwrap())
        .collect();
    assert_eq!(accounts.len(), 2);
    merge_accounts(&schema).await;
    let account = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{}", others: ["{}"]) }}"#,
            ids[0], ids[1]
        ),
    )
    .await;

    let device = |asked: &str, id: Option<&str>, name: Option<&str>| {
        (
            asked.to_string(),
            json!({ "askedId": asked, "deviceId": id, "name": name }),
        )
    };
    let current = Some(ids[0].as_str());
    let some_devices = [
        // Merged, current, without a name, unknown, malformed and repeated.
        device(&ids[1], current, Some("desk-01")),
        device(&ids[0], current, Some("desk-01")),
        device(&ids[2], Some(&ids[2]), None),
        device(UNKNOWN, None, None),
        device("desk-01", None, None),
        device("", None, None),
        device(&ids[1], current, Some("desk-01")),
    ];
    let named = |asked: &str, id: Option<&str>| {
        (
            asked.to_string(),
            json!({ "askedId": asked, "accountId": id, "name": id.map(|_| "ALICE@CORP.EXAMPLE") }),
        )
    };
    let some_accounts = [
        named(accounts[0], Some(&account)),
        named("ALICE@CORP.EXAMPLE", None),
        named(accounts[1], Some(&account)),
        named(UNKNOWN, None),
        named(accounts[0], Some(&account)),
    ];

    // 100 ids of each kind.
    let (asked_devices, expected_devices): (Vec<String>, Vec<Value>) =
        some_devices.iter().cloned().cycle().take(100).unzip();
    let (asked_accounts, expected_accounts): (Vec<String>, Vec<Value>) =
        some_accounts.iter().cloned().cycle().take(100).unzip();
    let asked_devices: Vec<&str> = asked_devices.iter().map(String::as_str).collect();
    let asked_accounts: Vec<&str> = asked_accounts.iter().map(String::as_str).collect();
    let value = data(&schema, &names(CUSTOMER, &asked_devices, &asked_accounts)).await;
    assert_eq!(value["daiNames"]["devices"], json!(expected_devices));
    assert_eq!(value["daiNames"]["accounts"], json!(expected_accounts));

    // The ids of another customer are unknown.
    let value = data(&schema, &names(OTHER, &[&ids[0]], &[&account])).await;
    assert_eq!(
        value["daiNames"],
        json!({
            "devices": [device(&ids[0], None, None).1],
            "accounts": [named(&account, None).1],
        })
    );
}

#[tokio::test]
async fn an_empty_list_gives_no_entry_and_101_ids_of_either_kind_refuse_the_call() {
    let schema = TestSchema::new().await;
    let value = data(&schema, &names(CUSTOMER, &[], &[])).await;
    assert_eq!(value["daiNames"], json!({ "devices": [], "accounts": [] }));
    let value = data(&schema, &names(CUSTOMER, &[UNKNOWN], &[])).await;
    assert_eq!(value["daiNames"]["accounts"], json!([]));

    // The malformed ids count too, and no text asked is repeated.
    for asked in [UNKNOWN, "printer"] {
        let ids = vec![asked; 101];
        for (query, kind) in [
            (names(CUSTOMER, &ids, &[]), "device"),
            (names(CUSTOMER, &[], &ids), "account"),
        ] {
            let error = refused(&schema, &query).await;
            assert_eq!(
                error.message,
                format!("a by-id name read takes at most 100 {kind} ids, not 101")
            );
        }
        let ids = vec![asked; 100];
        data(&schema, &names(CUSTOMER, &ids, &ids)).await;
    }
}
