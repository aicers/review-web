//! Account reads, operator edits, machine marks and realm mappings.
//!
//! Coverage includes exact stored forms and order, direct removal of a linked
//! machine account independently of replacement, and complete refusal messages,
//! extensions and import error objects with private-value checks.
use async_graphql::connection::{CursorType, OpaqueCursor};
use review_database::{DaiAccountFilter, DaiPageDirection, DaiPageRequest};
use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::devices::collecting;
use super::{CUSTOMER, REALM, apply_all, data, data_at, kerberos, ntlm, refused};
use crate::graphql::TestSchema;

const ROW: &str = "accountId aliasIds name kind kindSource privileged machineDeviceId firstSeen lastSeen revision";

async fn fixture(schema: &TestSchema) -> (i64, Vec<review_database::DaiAccountListRow>) {
    let (mut agent, _) = collecting(schema);
    let now = agent.at(55);
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                kerberos(agent.at(1), "10.0.0.1", "alice", REALM),
                kerberos(agent.at(2), "10.0.0.2", "bob", REALM),
                kerberos(agent.at(3), "10.0.0.3", "PC01$", REALM),
            ],
        );
        agent.reach(&store, &[Kind::Kerberos], agent.at(60));
        apply_all(&store);
    }
    let rows = schema
        .store()
        .dai_accounts(
            CUSTOMER,
            &DaiAccountFilter::default(),
            &DaiPageRequest {
                from: None,
                direction: DaiPageDirection::Forward,
                limit: 100,
            },
            now,
        )
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 3);
    (now, rows)
}

fn list(filter: &str, page: &str) -> String {
    format!(
        r#"{{ daiAccounts(customerId: "{CUSTOMER}", filter: {{ {filter} }} {page}) {{ totalCount pageInfo {{ hasNextPage hasPreviousPage }} edges {{ cursor node {{ {ROW} }} }} }} }}"#
    )
}
fn edit(id: &str, revision: u64, fields: &str) -> String {
    format!(
        r#"mutation {{ updateDaiAccount(customerId: "{CUSTOMER}", accountId: "{id}", revision: "{revision}" {fields}) {{ {ROW} }} }}"#
    )
}
pub(super) fn assert_refusal(
    error: &async_graphql::ServerError,
    message: &str,
    extensions: &Value,
    secrets: &[&str],
) {
    assert_eq!(error.message, message);
    assert_eq!(
        &serde_json::to_value(&error.extensions).unwrap(),
        extensions
    );
    safe(error, secrets);
}
fn safe(error: &async_graphql::ServerError, secrets: &[&str]) {
    let text = format!("{} {:?}", error.message, error.extensions);
    for secret in secrets {
        assert!(!text.contains(secret), "{text}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn list_pages_filters_details_and_by_id() {
    let schema = TestSchema::new().await;
    let (now, rows) = fixture(&schema).await;
    let all = data_at(&schema, &list("", ""), now).await;
    let edges = all["daiAccounts"]["edges"].as_array().unwrap();
    assert_eq!(all["daiAccounts"]["totalCount"], "3");
    for (edge, row) in edges.iter().zip(&rows) {
        let node = &edge["node"];
        assert_eq!(node["accountId"], row.account.to_string());
        assert_eq!(node["name"], row.name);
        assert_eq!(node["aliasIds"], json!([]));
        assert_eq!(node["machineDeviceId"], Value::Null);
        let detail = data_at(&schema, &format!(r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{}") {{ {ROW} requestedId aliasFollowed forms bindings {{ site ip start end endEstimated }} deviceSessions {{ deviceId start end endEstimated nasId nasPort nasPortId }} logons {{ totalCount edges {{ node {{ date sourceSubject targetSubject protocol success failure unknown firstSeen lastSeen }} }} }} }} }}"#, row.account), now).await;
        assert_eq!(detail["daiAccount"]["requestedId"], row.account.to_string());
        assert_eq!(detail["daiAccount"]["aliasFollowed"], false);
        assert_eq!(
            detail["daiAccount"]["forms"],
            json!([match row.name.as_str() {
                "ALICE@CORP.EXAMPLE" => "alice",
                "BOB@CORP.EXAMPLE" => "bob",
                "PC01$@CORP.EXAMPLE" => "PC01$",
                name => panic!("unexpected fixture account {name}"),
            }])
        );
        for field in ROW.split_whitespace() {
            assert_eq!(detail["daiAccount"][field], node[field]);
        }
    }
    let mut paged = Vec::new();
    let mut after = String::new();
    loop {
        let got = data_at(&schema, &list("", &format!("first: 1 {after}")), now).await;
        let page = &got["daiAccounts"];
        assert_eq!(page["totalCount"], "3");
        assert_eq!(page["pageInfo"]["hasPreviousPage"], !paged.is_empty());
        let edge = &page["edges"][0];
        paged.push(edge["node"].clone());
        after = format!("after: {}", edge["cursor"]);
        if page["pageInfo"]["hasNextPage"] == false {
            break;
        }
    }
    assert_eq!(
        paged,
        edges.iter().map(|e| e["node"].clone()).collect::<Vec<_>>()
    );
    let backward = data_at(
        &schema,
        &list("", &format!("last: 1 before: {}", edges[2]["cursor"])),
        now,
    )
    .await;
    assert_eq!(
        backward["daiAccounts"]["edges"][0]["node"],
        edges[1]["node"]
    );
    assert_eq!(
        backward["daiAccounts"]["pageInfo"],
        json!({"hasNextPage": true, "hasPreviousPage": true})
    );
    for (filter, expected) in [
        ("kinds: [MACHINE]", 1),
        ("kinds: [USER]", 2),
        ("privileged: true", 0),
        ("namePart: \"LiC\"", 1),
    ] {
        assert_eq!(
            data_at(&schema, &list(filter, ""), now).await["daiAccounts"]["totalCount"],
            expected.to_string()
        );
    }
    let id = rows[0].account.to_string();
    let ids = json!([id, "invalid", id, "00000000-0000-0000-0000-000000000000"]);
    let lookup = |ids: &Value| {
        format!(
            r#"{{ daiAccountsById(customerId: "{CUSTOMER}", accountIds: {ids}) {{ askedId account {{ {ROW} }} }} }}"#
        )
    };
    let got = data_at(&schema, &lookup(&ids), now).await;
    for (row, asked) in got["daiAccountsById"]
        .as_array()
        .unwrap()
        .iter()
        .zip(ids.as_array().unwrap())
    {
        assert_eq!(&row["askedId"], asked);
    }
    assert_eq!(got["daiAccountsById"][0]["account"], edges[0]["node"]);
    assert_eq!(
        got["daiAccountsById"][0]["account"],
        got["daiAccountsById"][2]["account"]
    );
    assert_eq!(got["daiAccountsById"][1]["account"], Value::Null);
    assert_eq!(got["daiAccountsById"][3]["account"], Value::Null);
    assert_eq!(
        data_at(&schema, &lookup(&json!(vec![id.clone(); 1000])), now).await["daiAccountsById"]
            .as_array()
            .unwrap()
            .len(),
        1000
    );
    assert_refusal(
        &refused(&schema, &lookup(&json!(vec![id; 1001]))).await,
        "a by-id account read takes at most 1000 ids, not 1001",
        &Value::Null,
        &["alice", "PC01$"],
    );
    let malformed = refused(&schema, &format!(r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "private-account-form") {{ accountId }} }}"#)).await;
    assert_refusal(
        &malformed,
        "invalid account id",
        &Value::Null,
        &["private-account-form"],
    );
    let unknown = data(&schema, &format!(r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "00000000-0000-0000-0000-000000000000") {{ accountId }} }}"#)).await;
    assert_eq!(unknown["daiAccount"], Value::Null);
}

#[tokio::test]
async fn account_edits_and_search() {
    let schema = TestSchema::new().await;
    let (_, rows) = fixture(&schema).await;
    let row = rows.iter().find(|r| r.name.starts_with("ALICE@")).unwrap();
    let id = row.account.to_string();
    let updated = data(
        &schema,
        &edit(&id, row.revision, "kind: SERVICE privilege: PRIVILEGED"),
    )
    .await;
    assert_eq!(updated["updateDaiAccount"]["kind"], "SERVICE");
    assert_eq!(updated["updateDaiAccount"]["kindSource"], "OPERATOR");
    assert_eq!(updated["updateDaiAccount"]["privileged"], true);
    assert_eq!(
        updated["updateDaiAccount"]["revision"],
        (row.revision + 1).to_string()
    );
    let read =
        format!(r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{id}") {{ {ROW} }} }}"#);
    let stored = data(&schema, &read).await;
    let error = refused(
        &schema,
        &edit(&id, row.revision, "privilege: NOT_PRIVILEGED"),
    )
    .await;
    assert_refusal(
        &error,
        "stale revision",
        &json!({"code": "STALE_REVISION", "storedRevision": (row.revision + 1).to_string()}),
        &["ALICE", "alice", "ALICE@CORP.EXAMPLE"],
    );
    assert_eq!(data(&schema, &read).await, stored);
    for (query, message) in [
        (
            edit("private-account-form", 0, "privilege: PRIVILEGED"),
            "invalid account id",
        ),
        (
            edit(&id, row.revision + 1, ""),
            "at least one of kind and privilege is required",
        ),
        (
            edit(&id, row.revision + 1, "kind: null privilege: null"),
            "at least one of kind and privilege is required",
        ),
        (
            edit(&id, row.revision + 1, "kind: MACHINE"),
            "Invalid value for argument \"kind\", enumeration type \"DaiAccountKindInput\" does not contain the value \"MACHINE\"",
        ),
        (
            edit(
                "00000000-0000-0000-0000-000000000000",
                0,
                "privilege: PRIVILEGED",
            ),
            "no account has id 00000000-0000-0000-0000-000000000000",
        ),
        (
            edit(
                &rows
                    .iter()
                    .find(|r| r.name.starts_with("PC01$"))
                    .unwrap()
                    .account
                    .to_string(),
                0,
                "kind: USER",
            ),
            "a machine account kind cannot be edited or assigned",
        ),
    ] {
        assert_refusal(
            &refused(&schema, &query).await,
            message,
            &Value::Null,
            &[
                "ALICE",
                "alice",
                "PC01$",
                "ALICE@CORP.EXAMPLE",
                "private-account-form",
            ],
        );
        assert_eq!(data(&schema, &read).await, stored);
    }
    let search = |arg: &str| {
        format!(
            r#"{{ daiSearch(customerId: "{CUSTOMER}", text: "alice" {arg}) {{ matches {{ matched target {{ __typename ... on DaiSearchAccount {{ accountId }} }} }} truncated }} }}"#
        )
    };
    let absent = data(&schema, &search("")).await;
    assert_eq!(
        absent,
        data(&schema, &search("includeAccounts: false")).await
    );
    assert_eq!(absent["daiSearch"]["matches"], json!([]));
    let got = data(&schema, &search("includeAccounts: true")).await;
    assert_eq!(
        got["daiSearch"]["matches"],
        json!([{"matched":"ACCOUNT","target":{"__typename":"DaiSearchAccount","accountId":id}}])
    );
}

fn set(device: &str, version: u64, account: &str) -> String {
    format!(
        r#"mutation {{ setDaiDeviceMachineAccount(customerId: "{CUSTOMER}", deviceId: "{device}", version: "{version}", account: {}) }}"#,
        json!(account)
    )
}
fn remove(device: &str, version: u64) -> String {
    format!(
        r#"mutation {{ removeDaiDeviceMachineAccount(customerId: "{CUSTOMER}", deviceId: "{device}", version: "{version}") }}"#
    )
}
async fn imported(schema: &TestSchema, asset: &str) -> String {
    data(schema,&format!(r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{assetId: "{asset}", macs: [], fixedIps: []}}]) {{ deviceId }} }}"#)).await["importDaiDevices"][0]["deviceId"].as_str().unwrap().to_string()
}
async fn device(schema: &TestSchema, id: &str) -> Value {
    data(schema,&format!(r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{id}") {{ version identifiers {{ kind value accountId }} }} }}"#)).await["daiDevice"].clone()
}
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn machine_marks_normalization_refusals_and_links() {
    let schema = TestSchema::new().await;
    let (_, rows) = fixture(&schema).await;
    let machine = rows.iter().find(|r| r.name.starts_with("PC01$")).unwrap();
    let first = imported(&schema, "first").await;
    let other = imported(&schema, "other").await;
    let version = |d: &Value| d["version"].as_str().unwrap().parse::<u64>().unwrap();
    let v = version(&device(&schema, &first).await);
    data(&schema, &set(&first, v, " pc01$@corp.example ")).await;
    let stored = device(&schema, &first).await;
    let marks: Vec<_> = stored["identifiers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "MACHINE_ACCOUNT")
        .collect();
    assert_eq!(marks.len(), 1);
    assert_eq!(marks[0]["value"], "PC01$@CORP.EXAMPLE");
    assert_eq!(marks[0]["accountId"], machine.account.to_string());
    let account = data(
        &schema,
        &format!(
            r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{}") {{ machineDeviceId }} }}"#,
            machine.account
        ),
    )
    .await;
    assert_eq!(account["daiAccount"]["machineDeviceId"], first);
    let listed = data(&schema, &list("kinds: [MACHINE]", "")).await;
    assert_eq!(
        listed["daiAccounts"]["edges"][0]["node"]["machineDeviceId"],
        first
    );
    let stale = refused(&schema, &set(&first, v, "SECOND$@CORP.EXAMPLE")).await;
    assert_refusal(
        &stale,
        "stale version",
        &json!({"code": "STALE_VERSION", "storedVersion": stored["version"]}),
        &["SECOND$@CORP.EXAMPLE", "PC01$@CORP.EXAMPLE"],
    );
    assert_eq!(device(&schema, &first).await, stored);
    let stale_remove = refused(&schema, &remove(&first, v)).await;
    assert_refusal(
        &stale_remove,
        "stale version",
        &json!({"code": "STALE_VERSION", "storedVersion": stored["version"]}),
        &["PC01$", "CORP.EXAMPLE"],
    );
    assert_eq!(device(&schema, &first).await, stored);
    let held = refused(
        &schema,
        &set(
            &other,
            version(&device(&schema, &other).await),
            "PC01$@CORP.EXAMPLE",
        ),
    )
    .await;
    assert_refusal(
        &held,
        "machine account is held by another device",
        &json!({"code": "MACHINE_ACCOUNT_HELD", "deviceId": first}),
        &["PC01$", "CORP.EXAMPLE"],
    );
    assert_eq!(device(&schema, &first).await, stored);
    for invalid in [
        "PC01@CORP.LOCAL",
        "$@CORP.LOCAL",
        "CORP\\PC01$@CORP.LOCAL",
        "PC01$",
        "PC01$@",
        "PC01$@A@B",
    ] {
        let error = refused(&schema, &set(&first, version(&stored), invalid)).await;
        assert_refusal(
            &error,
            "invalid machine account form",
            &json!({"code": "INVALID_MACHINE_ACCOUNT"}),
            &[invalid, "PC01$@CORP.EXAMPLE"],
        );
        assert_eq!(device(&schema, &first).await, stored);
    }
    data(&schema, &remove(&first, version(&stored))).await;
    let removed = device(&schema, &first).await;
    assert!(
        removed["identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["kind"] != "MACHINE_ACCOUNT")
    );
    let read_account = format!(
        r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{}") {{ machineDeviceId }} }}"#,
        machine.account
    );
    assert_eq!(
        data(&schema, &read_account).await["daiAccount"]["machineDeviceId"],
        Value::Null
    );
    data(
        &schema,
        &set(&first, version(&removed), "PC01$@CORP.EXAMPLE"),
    )
    .await;
    assert_eq!(
        data(&schema, &read_account).await["daiAccount"]["machineDeviceId"],
        first
    );
    let stored = device(&schema, &first).await;
    data(
        &schema,
        &set(&first, version(&stored), "UNKNOWN$@CORP.EXAMPLE"),
    )
    .await;
    let cleared = data(
        &schema,
        &format!(
            r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{}") {{ machineDeviceId }} }}"#,
            machine.account
        ),
    )
    .await;
    assert_eq!(cleared["daiAccount"]["machineDeviceId"], Value::Null);
    let replaced = device(&schema, &first).await;
    assert!(
        replaced["identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["accountId"].is_null())
    );
    data(&schema, &remove(&first, version(&replaced))).await;
    assert!(
        device(&schema, &first).await["identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["kind"] != "MACHINE_ACCOUNT")
    );
}

#[tokio::test]
async fn imports_keep_machine_accounts_on_refused_and_imported_placeholders() {
    for unstored in [false, true] {
        let schema = TestSchema::new().await;
        if !unstored {
            super::default_site(&schema.store(), CUSTOMER);
        }
        let fixed = if unstored {
            r#"[{ip: "10.0.0.1"}]"#
        } else {
            "[]"
        };
        let query = format!(
            r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [
            {{assetId: "a", macs: ["invalid"], fixedIps: [], machineAccount: "REPEAT$@REALM"}},
            {{assetId: "b", macs: [], fixedIps: [], machineAccount: " repeat$@realm "}},
            {{assetId: "c", macs: [], fixedIps: {fixed}, machineAccount: "VALID$@REALM"}},
            {{assetId: "d", macs: ["invalid"], fixedIps: [], machineAccount: "VALID$@REALM"}},
            {{assetId: "e", macs: [], fixedIps: [], machineAccount: "BAD"}}
        ]) {{ outcome deviceId error {{ reason message deviceIds }} }} }}"#
        );
        let got = data(&schema, &query).await;
        let results = got["importDaiDevices"].as_array().unwrap();
        for (index, reason, message) in [
            (0, "INVALID_MAC", "\"invalid\" is not a MAC address"),
            (
                1,
                "DUPLICATE_MACHINE_ACCOUNT",
                "machine account is used by an earlier row",
            ),
            (
                3,
                "DUPLICATE_MACHINE_ACCOUNT",
                "machine account is used by an earlier row",
            ),
            (4, "INVALID_MACHINE_ACCOUNT", "invalid machine account form"),
        ] {
            assert_eq!(results[index]["outcome"], "ERROR");
            assert_eq!(
                results[index]["error"],
                json!({"reason": reason, "message": message, "deviceIds": []})
            );
            let text = results[index]["error"].to_string();
            for secret in ["REPEAT$", "VALID$", "BAD"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
        let holder = results[2]["deviceId"].as_str().unwrap();
        let held = data(&schema,&format!(r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{assetId: "held", macs: [], fixedIps: [], machineAccount: "VALID$@REALM"}}]) {{ outcome error {{ reason message deviceIds }} }} }}"#)).await;
        assert_eq!(
            held["importDaiDevices"][0],
            json!({"outcome": "ERROR", "error": {"reason": "MACHINE_ACCOUNT_HELD", "message": format!("machine account is held by device {holder}"), "deviceIds": [holder]}})
        );
        for response in [&got, &held] {
            let text = response.to_string();
            for secret in ["REPEAT$", "repeat$", "VALID$", "BAD", "@REALM", "@realm"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }
}

#[tokio::test]
async fn netbios_replace_refusals_and_aliases() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let now = agent.at(55);
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                kerberos(agent.at(1), "10.0.0.1", "alice", REALM),
                ntlm(agent.at(2), "10.0.0.2", "CORP\\alice", "CORP", ""),
            ],
        );
        agent.reach(&store, &[Kind::Kerberos, Kind::Ntlm], agent.at(60));
        apply_all(&store);
    }
    let before = data_at(&schema, &list("", ""), now).await;
    assert_eq!(before["daiAccounts"]["totalCount"], "2");
    let replace = |rev, entries: &str| {
        format!(
            r#"mutation {{ replaceDaiNetbiosRealms(customerId: "{CUSTOMER}", revision: "{rev}", entries: [{entries}]) }}"#
        )
    };
    data(
        &schema,
        &replace(0, r#"{domain: "corp", realm: "corp.example"}"#),
    )
    .await;
    let read = format!(
        r#"{{ daiNetbiosRealms(customerId: "{CUSTOMER}") {{ entries {{ domain realm }} learned {{ domain realm users proposed firstSeen lastSeen }} revision }} }}"#
    );
    let stored = data(&schema, &read).await;
    assert_eq!(
        stored["daiNetbiosRealms"]["entries"],
        json!([{"domain":"CORP","realm":"CORP.EXAMPLE"}])
    );
    assert_eq!(stored["daiNetbiosRealms"]["revision"], "1");
    let stale = refused(&schema, &replace(0, "")).await;
    assert_refusal(
        &stale,
        "stale revision",
        &json!({"code": "STALE_REVISION", "storedRevision": "1"}),
        &["alice", "ALICE", "CORP\\alice", "ALICE@CORP.EXAMPLE"],
    );
    assert_eq!(data(&schema, &read).await, stored);
    for (entries, message) in [
        (
            r#"{domain: "", realm: "R"}"#,
            r#"the NetBIOS realm entry "" -> "R" has an empty or invalid name"#,
        ),
        (
            r#"{domain: "D", realm: "R"}, {domain: "d", realm: "Q"}"#,
            r#"NetBIOS domain "D" is listed twice"#,
        ),
    ] {
        assert_refusal(
            &refused(&schema, &replace(1, entries)).await,
            message,
            &Value::Null,
            &["alice", "ALICE", "CORP\\alice", "ALICE@CORP.EXAMPLE"],
        );
        assert_eq!(data(&schema, &read).await, stored);
    }
    let merged = data_at(&schema, &list("", ""), now).await;
    assert_eq!(merged["daiAccounts"]["totalCount"], "1");
    let row = &merged["daiAccounts"]["edges"][0]["node"];
    let old = row["aliasIds"][0].as_str().unwrap();
    let detail = data_at(&schema,&format!(r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{old}") {{ requestedId accountId aliasFollowed forms }} daiAccountsById(customerId: "{CUSTOMER}", accountIds: ["{old}"]) {{ account {{ accountId }} }} }}"#),now).await;
    assert_eq!(
        detail["daiAccount"]["forms"],
        json!(["alice", "CORP\\alice"])
    );
    assert_eq!(detail["daiAccount"]["requestedId"], old);
    assert_eq!(detail["daiAccount"]["aliasFollowed"], true);
    assert_eq!(detail["daiAccount"]["accountId"], row["accountId"]);
    assert_eq!(
        detail["daiAccountsById"][0]["account"]["accountId"],
        row["accountId"]
    );
}

#[tokio::test]
async fn logons_page_without_gaps_and_use_the_request_utc_window() {
    const NAME: &str = "PRIVATE-LOGON-USER@PRIVATE.EXAMPLE";
    const FORM: &str = "PRIVATE\\private-logon-user";
    const MACHINE: &str = "PRIVATE-LOGON-PC$@PRIVATE.EXAMPLE";
    const SEARCH: &str = "private-logon-search-text";

    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let time = agent.at(1);
    {
        let store = schema.store();
        agent.send(
            &store,
            (1..=130)
                .map(|n| kerberos(time, &format!("10.0.0.{n}"), "logon-user", REALM))
                .collect(),
        );
        agent.reach(&store, &[Kind::Kerberos], agent.at(60));
        apply_all(&store);
    }
    let account = schema
        .store()
        .dai_accounts(
            CUSTOMER,
            &DaiAccountFilter::default(),
            &DaiPageRequest {
                from: None,
                direction: DaiPageDirection::Forward,
                limit: 100,
            },
            time,
        )
        .unwrap()
        .rows[0]
        .account;
    let query = |args: &str| {
        let args = if args.is_empty() {
            String::new()
        } else {
            format!("({args})")
        };
        format!(
            r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{account}") {{ logons{args} {{ totalCount pageInfo {{ hasNextPage hasPreviousPage }} edges {{ cursor node {{ date sourceSubject targetSubject protocol success failure unknown firstSeen lastSeen }} }} }} }} }}"#
        )
    };
    // Omitting first still uses the connection default of 100.
    let initial = data_at(&schema, &query(""), time).await;
    assert_eq!(
        initial["daiAccount"]["logons"]["edges"]
            .as_array()
            .unwrap()
            .len(),
        100
    );
    let mut after = String::new();
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let got = data_at(&schema, &query(&format!("first: 37 {after}")), time).await;
        let page = &got["daiAccount"]["logons"];
        assert_eq!(page["totalCount"], "130");
        assert_eq!(page["pageInfo"]["hasPreviousPage"], !seen.is_empty());
        for edge in page["edges"].as_array().unwrap() {
            assert!(seen.insert(edge["cursor"].as_str().unwrap().to_string()));
            assert_eq!(edge["node"]["protocol"], "KERBEROS");
            assert_eq!(edge["node"]["success"], "1");
            assert_eq!(edge["node"]["failure"], "0");
            assert_eq!(edge["node"]["unknown"], "0");
            after = format!("after: {}", edge["cursor"]);
        }
        if page["pageInfo"]["hasNextPage"] == false {
            break;
        }
    }
    assert_eq!(seen.len(), 130);
    for (days, count) in [(29, "130"), (30, "0")] {
        let got = data_at(&schema, &query(""), time + days * super::DAY).await;
        assert_eq!(got["daiAccount"]["logons"]["totalCount"], count);
    }
    let error = refused(&schema, &query("first: 101")).await;
    assert_refusal(
        &error,
        "The value of first and last must be within 0-100",
        &Value::Null,
        &["logon-user", "LOGON-USER"],
    );

    let payload = serde_json::to_vec(&json!({
        "name": NAME,
        "form": FORM,
        "machineAccount": MACHINE,
        "search": SEARCH,
    }))
    .unwrap();
    // The outer cursor is valid; its object payload cannot be a logon-key tuple.
    let after = OpaqueCursor(payload).encode_cursor();
    let error = refused(&schema, &query(&format!(r#"after: "{after}""#))).await;
    assert_refusal(
        &error,
        "invalid cursor",
        &Value::Null,
        &[NAME, FORM, MACHINE, SEARCH],
    );
}

#[tokio::test]
async fn learned_netbios_realms_include_counts_proposals_and_times() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                super::ack(agent.at(0), "10.0.0.1", 1),
                super::ack(agent.at(0), "10.0.0.2", 2),
                kerberos(agent.at(1), "10.0.0.1", "first", REALM),
                ntlm(agent.at(1), "10.0.0.1", "first", "CORP", ""),
                kerberos(agent.at(2), "10.0.0.2", "second", REALM),
                ntlm(agent.at(2), "10.0.0.2", "second", "CORP", ""),
            ],
        );
        agent.reach(
            &store,
            &[Kind::DhcpLease, Kind::Kerberos, Kind::Ntlm],
            agent.at(60),
        );
        apply_all(&store);
    }
    let got = data(&schema,&format!(r#"{{ daiNetbiosRealms(customerId: "{CUSTOMER}") {{ learned {{ domain realm users proposed firstSeen lastSeen }} }} }}"#)).await;
    let learned = got["daiNetbiosRealms"]["learned"].as_array().unwrap();
    assert_eq!(learned.len(), 1);
    assert_eq!(learned[0]["domain"], "CORP");
    assert_eq!(learned[0]["realm"], REALM);
    assert_eq!(learned[0]["users"], 2);
    assert_eq!(learned[0]["proposed"], true);
    assert!(learned[0]["firstSeen"].is_string());
    assert!(learned[0]["lastSeen"].is_string());
}

#[tokio::test]
async fn account_history_returns_fifty_newest_rows_and_open_nas_sessions() {
    use review_protocol::types::{DaiAcctStatus, DaiObservationBody};
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    let now = agent.at(56);
    {
        let store = schema.store();
        let devices: Vec<_> = (1..=55)
            .map(|n| review_database::DaiImportRow {
                asset_id: format!("radius-device-{n}"),
                macs: vec![super::mac(n)],
                ..review_database::DaiImportRow::default()
            })
            .collect();
        store.import_dai_devices(CUSTOMER, &devices).unwrap();
        let observations = (1u8..=55)
            .flat_map(|n| {
                let time = agent.at(i64::from(n));
                let start = super::Seen {
                    first: time,
                    last: time,
                    body: DaiObservationBody::RadiusSession {
                        time,
                        status: DaiAcctStatus::Start,
                        session_id: format!("session-{n}"),
                        user: "radius-user@corp.example".to_string(),
                        calling_station_id: super::mac_text(n),
                        calling_mac: Some([2, 0, 0, 0, 0, n]),
                        called_station_id: String::new(),
                        framed_ip: Some(super::ip(&format!("10.0.0.{n}"))),
                        nas_ip: super::ip("10.0.0.254"),
                        nas_id: if n == 54 {
                            "switch-54".to_string()
                        } else {
                            String::new()
                        },
                        nas_port: if n == 54 { u32::MAX } else { 0 },
                        nas_port_id: if n == 54 {
                            "port-54".to_string()
                        } else {
                            String::new()
                        },
                        nas_port_type: 0,
                        server_ip: super::ip("10.0.0.253"),
                    },
                };
                if n == 54 {
                    let mut body = start.body.clone();
                    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut body {
                        *time = now;
                        *status = DaiAcctStatus::Stop;
                    }
                    vec![
                        start,
                        super::Seen {
                            first: now,
                            last: now,
                            body,
                        },
                    ]
                } else {
                    vec![start]
                }
            })
            .collect();
        agent.send(&store, observations);
        agent.reach(&store, &[Kind::RadiusSession], agent.at(60));
        apply_all(&store);
    }
    let listed = data_at(&schema, &list("namePart: \"radius-user\"", ""), now).await;
    let id = listed["daiAccounts"]["edges"][0]["node"]["accountId"]
        .as_str()
        .unwrap();
    let got = data_at(&schema,&format!(r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{id}") {{ bindings {{ site ip start end endEstimated }} deviceSessions {{ deviceId start end endEstimated nasId nasPort nasPortId }} }} }}"#),now).await;
    for field in ["bindings", "deviceSessions"] {
        let rows = got["daiAccount"][field].as_array().unwrap();
        assert_eq!(rows.len(), 50, "{field}: {got}");
        for pair in rows.windows(2) {
            let first = &pair[0]["start"];
            let second = &pair[1]["start"];
            assert!(
                super::timestamp(first) >= super::timestamp(second),
                "{field} is not newest first: first={first}, second={second}"
            );
        }
        assert_eq!(rows[0]["end"], Value::Null);
    }
    let session = &got["daiAccount"]["deviceSessions"][0];
    assert_eq!(session["nasId"], "");
    assert_eq!(session["nasPort"], "0");
    assert_eq!(session["nasPortId"], "");
    let closed = &got["daiAccount"]["deviceSessions"][1];
    assert!(closed["end"].is_string());
    assert_eq!(closed["endEstimated"], false);
    assert_eq!(closed["nasId"], "switch-54");
    assert_eq!(closed["nasPort"], u32::MAX.to_string());
    assert_eq!(closed["nasPortId"], "port-54");
    let binding = &got["daiAccount"]["bindings"][1];
    assert!(binding["end"].is_string());
    assert_eq!(binding["endEstimated"], false);
}

#[tokio::test]
async fn both_administrator_roles_can_complete_every_new_mutation() {
    for role in [
        review_database::Role::SystemAdministrator,
        review_database::Role::SecurityAdministrator,
    ] {
        let schema = TestSchema::new().await;
        let (_, rows) = fixture(&schema).await;
        let row = rows.iter().find(|r| r.name.starts_with("ALICE@")).unwrap();
        let device_id = imported(&schema, "administrator-device").await;
        let schema_ref = &schema;
        let run = |query: String| async move {
            let response = super::run_as(schema_ref, &query, role, &[CUSTOMER]).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            response.data.into_json().unwrap()
        };
        // A privilege-only edit preserves kind and its source.
        let edited = run(edit(
            &row.account.to_string(),
            row.revision,
            "privilege: PRIVILEGED",
        ))
        .await;
        assert_eq!(edited["updateDaiAccount"]["kind"], "USER");
        assert_eq!(edited["updateDaiAccount"]["kindSource"], "NAME");
        assert_eq!(edited["updateDaiAccount"]["privileged"], true);
        assert_eq!(
            edited["updateDaiAccount"]["revision"],
            (row.revision + 1).to_string()
        );
        let stored = device(&schema, &device_id).await;
        let version = stored["version"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            run(set(&device_id, version, "ADMIN$@CORP.EXAMPLE")).await["setDaiDeviceMachineAccount"],
            true
        );
        let stored = device(&schema, &device_id).await;
        let version = stored["version"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            run(remove(&device_id, version)).await["removeDaiDeviceMachineAccount"],
            true
        );
        let query = format!(
            r#"mutation {{ replaceDaiNetbiosRealms(customerId: "{CUSTOMER}", revision: "0", entries: [{{domain: "CORP", realm: "CORP.EXAMPLE"}}]) }}"#
        );
        assert_eq!(run(query).await["replaceDaiNetbiosRealms"], "1");
    }
}
