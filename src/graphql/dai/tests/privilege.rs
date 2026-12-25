//! What makes accounts privileged: the operator's decision and the privileged
//! groups, the domains with such groups, the edits, and the change history of
//! accounts.

use async_graphql::connection::{CursorType, OpaqueCursor};
use review_database::Store;
use review_protocol::types::{
    DaiHostGroupRow, DaiHostObservation, DaiHostObservationBody, DaiHostTicket,
    DaiObservationKind as Kind, HostAccountName,
};
use serde_json::{Value, json};

use super::accounts::assert_refusal;
use super::endpoints::{DOMAIN_SID, id, office, os_table};
use super::host::switch;
use super::logons::{Logon, group_table, log_on, record};
use super::names::account_named;
use super::{Agent, CUSTOMER, MINUTE, data, data_at, edited, refused, rfc3339, wall_clock};
use crate::graphql::TestSchema;

/// The SID of another domain.
const OTHER_SID: &str = "S-1-5-21-7-8-9";
pub(super) const ADMINISTRATORS: &str = "S-1-5-32-544";
const BACKUP_OPERATORS: &str = "S-1-5-32-551";
const ACCOUNT: &str = "accountId name kind kindSource privileged revision privilege { effective operator groups { domainSid sid name since lastConfirmed } }";
const CHANGE: &str = "accountId time causedAt kind origin privilegeBefore { effective operator groups { domainSid sid } } privilegeAfter { effective operator groups { domainSid sid } } kindBefore kindAfter otherAccount { accountId name } otherIsNewName nameBefore nameAfter mergedAccountId mergedAccountName discardedOperatorPrivilege";

/// Returns the SID of `rid` in the domain [`DOMAIN_SID`].
pub(super) fn sid(rid: u32) -> String {
    format!("{DOMAIN_SID}-{rid}")
}

/// Returns the start of the slot after the one `agent` starts in. A group table
/// counts only if it is confirmed after the collection was turned on.
pub(super) fn start(agent: &Agent) -> i64 {
    agent.at(5)
}

// ---- What domain controllers send ----

/// Returns the row of the group `group`, named after its SID, with `members`.
fn group(group: &str, members: &[String]) -> DaiHostGroupRow {
    DaiHostGroupRow {
        name: Some(format!("group {group}")),
        sid: Some(group.to_string()),
        gid: None,
        privileged: Some(true),
        members: Some(members.to_vec()),
        member_names: None,
    }
}

/// Has endpoint `n` be a domain controller of [`DOMAIN_SID`] at `time` whose
/// groups are `groups`, with Domain Admins, empty, if they lack it.
pub(super) fn domain_controller(store: &Store, n: u8, time: i64, groups: &[(&str, &[String])]) {
    os_table(
        store,
        CUSTOMER,
        n,
        time,
        ("domain_controller", "corp.example"),
    );
    group_rows(store, n, DOMAIN_SID, time, groups);
}

fn group_rows(store: &Store, n: u8, domain: &str, time: i64, groups: &[(&str, &[String])]) {
    let admins = format!("{domain}-512");
    let mut rows: Vec<_> = groups
        .iter()
        .map(|(sid, members)| group(sid, members))
        .collect();
    if !groups.iter().any(|(sid, _)| *sid == admins) {
        rows.push(group(&admins, &[]));
    }
    group_table(store, n, time, rows, false);
}

/// Has the log of the domain controller `n` name the account `name` of
/// `domain` with the SID of `rid` at `time`.
pub(super) fn named(store: &Store, n: u8, (domain, name): (&str, &str), rid: u32, time: i64) {
    let ticket = DaiHostObservation {
        endpoint: id(n),
        first_seen: time,
        last_seen: time,
        count: 1,
        body: DaiHostObservationBody::DcKerberos {
            account: HostAccountName {
                name: name.to_string(),
                domain: Some(domain.to_string()),
                sid: Some(sid(rid)),
            },
            client_ip: super::ip("10.0.0.1"),
            ticket: DaiHostTicket::Tgt {
                preauth_type: Some(2),
            },
        },
    };
    record(store, [ticket], time);
}

/// Has the log of the domain controller `n` tell that `member` was added to
/// the group `group` at `time`, without a name of who did it.
fn added(store: &Store, n: u8, group: &str, member: &str, time: i64) {
    let nobody = HostAccountName {
        name: String::new(),
        domain: None,
        sid: None,
    };
    changed(store, n, (group, member, true), nobody, time);
}

/// Has the log of the domain controller `n` tell that `actor` added `member` to
/// the group `group` at `time`, or removed it.
pub(super) fn changed(
    store: &Store,
    n: u8,
    (group, member, added): (&str, &str, bool),
    actor: HostAccountName,
    time: i64,
) {
    let event = DaiHostObservation {
        endpoint: id(n),
        first_seen: time,
        last_seen: time,
        count: 1,
        body: DaiHostObservationBody::DcGroupMember {
            group_sid: group.to_string(),
            member_sid: member.to_string(),
            added,
            actor,
            time: Some(time),
        },
    };
    record(store, [event], time);
}

// ---- Queries ----

async fn account(schema: &TestSchema, id: &str) -> Value {
    let query =
        format!(r#"{{ daiAccount(customerId: "{CUSTOMER}", accountId: "{id}") {{ {ACCOUNT} }} }}"#);
    data(schema, &query).await["daiAccount"].clone()
}

/// Returns the edit of the account `id` at its stored revision.
async fn edit(schema: &TestSchema, id: &str, fields: &str) -> String {
    let revision = account(schema, id).await["revision"].clone();
    format!(
        r#"mutation {{ updateDaiAccount(customerId: "{CUSTOMER}", accountId: "{id}", revision: {revision}, {fields}) {{ {ACCOUNT} }} }}"#
    )
}

async fn edited_account(schema: &TestSchema, id: &str, fields: &str) -> Value {
    let edit = edit(schema, id, fields).await;
    data(schema, &edit).await["updateDaiAccount"].clone()
}

async fn domains(schema: &TestSchema) -> Value {
    let query = format!(
        r#"{{ daiPrivilegedDomains(customerId: "{CUSTOMER}") {{ domainSid dnsName baseline members groupMembers }} }}"#
    );
    data(schema, &query).await["daiPrivilegedDomains"].clone()
}

fn changes(id: &str, page: &str) -> String {
    format!(
        r#"{{ daiAccountChanges(customerId: "{CUSTOMER}", accountId: "{id}" {page}) {{
            totalCount pageInfo {{ hasNextPage hasPreviousPage }}
            edges {{ cursor node {{ {CHANGE} }} }}
        }} }}"#
    )
}

fn nodes(connection: &Value) -> Vec<Value> {
    connection["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["node"].clone())
        .collect()
}

/// Returns every change of the account `id`, newest first.
async fn history(schema: &TestSchema, id: &str) -> Vec<Value> {
    let value = data(schema, &changes(id, "")).await["daiAccountChanges"].clone();
    let rows = nodes(&value);
    assert_eq!(value["totalCount"], rows.len().to_string());
    rows
}

/// Returns the only change of `rows` of the kind `kind`.
fn only<'a>(rows: &'a [Value], kind: &str) -> &'a Value {
    let mut found = rows.iter().filter(|row| row["kind"] == kind);
    let change = found.next().unwrap_or_else(|| panic!("no {kind}"));
    assert!(found.next().is_none(), "more than one {kind}");
    change
}

/// Returns a change of `account` without anything but `given`.
fn nothing_but(account: &str, time: &Value, given: &Value) -> Value {
    let mut value = json!({
        "accountId": account, "time": time, "causedAt": null, "kind": null, "origin": null,
        "privilegeBefore": null, "privilegeAfter": null, "kindBefore": null, "kindAfter": null,
        "otherAccount": null, "otherIsNewName": null, "nameBefore": null, "nameAfter": null,
        "mergedAccountId": null, "mergedAccountName": null, "discardedOperatorPrivilege": null,
    });
    for (name, field) in given.as_object().unwrap() {
        assert!(value.get(name).is_some(), "{name}");
        value[name] = field.clone();
    }
    value
}

/// Maps the domains `CORP`, and `LAB` if it is among them, to the realm.
pub(super) async fn map(schema: &TestSchema, revision: u64, domains: &[&str], now: i64) {
    let entries: Vec<String> = domains
        .iter()
        .map(|domain| format!(r#"{{ domain: "{domain}", realm: "CORP.EXAMPLE" }}"#))
        .collect();
    let entries = entries.join(", ");
    data_at(
        schema,
        &format!(
            r#"mutation {{ replaceDaiNetbiosRealms(customerId: "{CUSTOMER}", revision: "{revision}", entries: [{entries}]) }}"#
        ),
        now,
    )
    .await;
}

// ---- Privilege ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // Each operator value with no group, one and several.
async fn an_operator_overrules_the_groups_until_the_decision_is_taken_back() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| start(&agent) + minutes * MINUTE;
    {
        let store = schema.store();
        let schema_admins = sid(518);
        let groups: [(&str, &[String]); 2] = [
            (&sid(512), &[sid(1101), sid(1102)]),
            (&schema_admins, &[sid(1102)]),
        ];
        domain_controller(&store, 1, t(1), &groups);
        for (name, rid) in [("none", 1100), ("solo", 1101), ("two", 1102)] {
            named(&store, 1, ("corp.example", name), rid, t(2));
        }
    }
    let state = |account: &Value| {
        assert_eq!(account["privileged"], account["privilege"]["effective"]);
        json!([
            account["privilege"]["effective"],
            account["privilege"]["operator"],
            account["privilege"]["groups"].as_array().unwrap().len(),
        ])
    };
    for (name, groups) in [("NONE", 0), ("SOLO", 1), ("TWO", 2)] {
        let id = account_named(&schema, &format!("{name}@CORP.EXAMPLE")).await;
        let in_group = groups > 0;
        assert_eq!(
            state(&account(&schema, &id).await),
            json!([in_group, "UNSET", groups])
        );
        for (operator, effective) in [
            ("PRIVILEGED", true),
            ("NOT_PRIVILEGED", false),
            ("UNSET", in_group),
        ] {
            let edited = edited_account(&schema, &id, &format!("privilege: {operator}")).await;
            let expected = json!([effective, operator, groups]);
            assert_eq!(state(&edited), expected);
            if operator == "PRIVILEGED" {
                assert_eq!(edited["kindSource"], "NAME", "no kind was given yet");
            }
            assert_eq!(account(&schema, &id).await, edited);

            // An edit of the kind alone keeps it, whether `privilege` is left
            // out or null.
            for (kind, rest) in [("SERVICE", ""), ("USER", "privilege: null")] {
                let edited = edited_account(&schema, &id, &format!("kind: {kind} {rest}")).await;
                assert_eq!(edited["kind"], kind);
                assert_eq!(state(&edited), expected);
            }

            // The filter goes by the effective value.
            for privileged in [true, false] {
                let query = format!(
                    r#"{{ daiAccounts(customerId: "{CUSTOMER}", filter: {{ privileged: {privileged}, namePart: "{name}" }}) {{ nodes {{ accountId privileged }} }} }}"#
                );
                let listed = data(&schema, &query).await["daiAccounts"]["nodes"].clone();
                let expected = if privileged == effective {
                    json!([{ "accountId": id, "privileged": privileged }])
                } else {
                    json!([])
                };
                assert_eq!(listed, expected, "{name} {operator} {privileged}");
            }

            // Without either nothing changes.
            let stored = account(&schema, &id).await;
            let edit = edit(&schema, &id, "kind: null, privilege: null").await;
            let error = refused(&schema, &edit).await;
            assert_refusal(
                &error,
                "at least one of kind and privilege is required",
                &Value::Null,
                &[name],
            );
            assert_eq!(account(&schema, &id).await, stored);
        }
        // Both at once.
        let edited = edited_account(&schema, &id, "kind: SERVICE, privilege: PRIVILEGED").await;
        assert_eq!(edited["kind"], "SERVICE");
        assert_eq!(state(&edited), json!([true, "PRIVILEGED", groups]));
    }
}

#[tokio::test]
async fn a_machine_account_and_a_local_one_are_edited_and_a_change_of_the_groups_is_a_revision() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| start(&agent) + minutes * MINUTE;
    {
        let store = schema.store();
        domain_controller(&store, 1, t(1), &[(BACKUP_OPERATORS, &[sid(1100)])]);
        named(&store, 1, ("corp.example", "srv01$"), 1100, t(2));
        named(&store, 1, ("corp.example", "alice"), 1101, t(2));
        log_on(&store, [Logon::linux(2, 1, 10, t(2))], t(3));
    }
    let machine = account_named(&schema, "SRV01$@CORP.EXAMPLE").await;
    assert_eq!(account(&schema, &machine).await["privileged"], true);
    let edited = edited_account(&schema, &machine, "privilege: NOT_PRIVILEGED").await;
    assert_eq!(edited["kind"], "MACHINE");
    assert_eq!(edited["privileged"], false);
    let kind = edit(&schema, &machine, "kind: USER, privilege: UNSET").await;
    let error = refused(&schema, &kind).await;
    assert_refusal(
        &error,
        "a machine account kind cannot be edited or assigned",
        &Value::Null,
        &["SRV01"],
    );
    assert_eq!(account(&schema, &machine).await, edited);

    let local = account_named(&schema, "ROOT").await;
    assert_eq!(account(&schema, &local).await["privileged"], false);
    let edited = edited_account(&schema, &local, "privilege: PRIVILEGED").await;
    assert_eq!(edited["privilege"]["groups"], json!([]));
    assert_eq!(edited["privileged"], true);

    let alice = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let stale = edit(&schema, &alice, "privilege: NOT_PRIVILEGED").await;
    domain_controller(
        &schema.store(),
        1,
        t(10),
        &[(BACKUP_OPERATORS, &[sid(1101)])],
    );
    let stored = account(&schema, &alice).await;
    assert_eq!(stored["privileged"], true);
    let error = refused(&schema, &stale).await;
    assert_refusal(
        &error,
        "stale revision",
        &json!({ "code": "STALE_REVISION", "storedRevision": stored["revision"] }),
        &["ALICE", DOMAIN_SID],
    );
    assert_eq!(account(&schema, &alice).await, stored);
}

#[tokio::test]
async fn groups_have_their_domain_their_name_and_their_times() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| start(&agent) + minutes * MINUTE;
    {
        let store = schema.store();
        let member = [sid(1100)];
        domain_controller(&store, 1, t(1), &[(ADMINISTRATORS, &member)]);
        named(&store, 1, ("corp.example", "alice"), 1100, t(2));
        // One that another domain controller, of another domain, has in its
        // group of the same SID.
        os_table(
            &store,
            CUSTOMER,
            2,
            t(3),
            ("domain_controller", "lab.example"),
        );
        group_rows(&store, 2, OTHER_SID, t(3), &[(ADMINISTRATORS, &member)]);
        // The table of the first one is confirmed with a further group.
        let further: [(&str, &[String]); 2] =
            [(ADMINISTRATORS, &member), (BACKUP_OPERATORS, &member)];
        domain_controller(&store, 1, t(10), &further);
        // No table has this one, which the log alone tells of.
        added(&store, 1, &sid(519), &sid(1100), t(20));
    }
    let alice = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let name = |sid: &str| Some(format!("group {sid}"));
    let group = |domain: &str, sid: &str, name: Option<String>, since: i64, last: Option<i64>| {
        json!({
            "domainSid": domain, "sid": sid, "name": name, "since": rfc3339(since),
            "lastConfirmed": last.map(rfc3339),
        })
    };
    assert_eq!(
        account(&schema, &alice).await["privilege"]["groups"],
        json!([
            group(DOMAIN_SID, &sid(519), None, t(20), None),
            // First seen then, as it was a member before.
            group(
                DOMAIN_SID,
                ADMINISTRATORS,
                name(ADMINISTRATORS),
                t(1),
                Some(t(10))
            ),
            group(
                DOMAIN_SID,
                BACKUP_OPERATORS,
                name(BACKUP_OPERATORS),
                t(10),
                Some(t(10))
            ),
            group(
                OTHER_SID,
                ADMINISTRATORS,
                name(ADMINISTRATORS),
                t(3),
                Some(t(3))
            ),
        ])
    );
}

#[tokio::test]
async fn domains_count_each_member_once_and_the_privileged_groups_not_at_all() {
    let row = |domain: &str, name: Option<&str>, baseline: Option<i64>, members, groups| {
        json!({
            "domainSid": domain, "dnsName": name, "baseline": baseline.map(rfc3339),
            "members": members, "groupMembers": groups,
        })
    };
    let [user, other_user, nested, nested_too] = [1100, 1101, 2000, 2001].map(sid);
    let own = [sid(512), sid(518), sid(519)];
    let with_own: Vec<String> = [sid(512), nested.clone(), user.clone()].into();
    let several = [nested.clone(), user.clone()];
    let users = [user.clone(), other_user.clone()];
    let nested_groups = [nested.clone(), nested_too.clone()];
    for (administrators, operators, members, groups) in [
        // No member, only accounts, and only the domain's own groups.
        (&[][..], &[][..], "0", "0"),
        (&users, &[], "2", "0"),
        (&own, &[], "0", "0"),
        // A group and an account in two groups, beside Domain Admins.
        (&with_own, &several, "2", "1"),
        // One group in two of them and one in one.
        (&nested_groups, &nested_groups[..1], "2", "2"),
    ] {
        let schema = TestSchema::new().await;
        let (agent, _) = office(&schema);
        assert_eq!(domains(&schema).await, json!([]));
        let time = start(&agent);
        {
            let store = schema.store();
            domain_controller(
                &store,
                1,
                time,
                &[
                    (ADMINISTRATORS, administrators),
                    (BACKUP_OPERATORS, operators),
                    (&nested, &[]),
                    (&nested_too, &[]),
                ],
            );
            named(&store, 1, ("corp.example", "alice"), 1100, time);
        }
        assert_eq!(
            domains(&schema).await,
            json!([row(
                DOMAIN_SID,
                Some("CORP.EXAMPLE"),
                Some(time),
                members,
                groups
            )])
        );
        // The one with a member known by the log alone has neither a baseline
        // nor a name.
        {
            let store = schema.store();
            let role = ("domain_controller", "lab.example");
            os_table(&store, CUSTOMER, 2, time, role);
            added(&store, 2, &format!("{OTHER_SID}-512"), &user, time + MINUTE);
        }
        assert_eq!(
            domains(&schema).await[1],
            row(OTHER_SID, None, None, "1", "0")
        );
    }
}

#[tokio::test]
async fn a_baseline_is_that_of_the_time_the_collection_is_on() {
    let schema = TestSchema::new().await;
    office(&schema);
    // The settings are saved at the time of the clock, and only a table
    // confirmed since then counts.
    let time = wall_clock();
    let members = [sid(1100)];
    let groups = [(ADMINISTRATORS, &members[..])];
    let row = |baseline: Option<i64>| {
        json!([{
            "domainSid": DOMAIN_SID, "dnsName": "CORP.EXAMPLE",
            "baseline": baseline.map(rfc3339), "members": "1", "groupMembers": "0",
        }])
    };
    let all = [
        Kind::DcLog,
        Kind::WindowsLogon,
        Kind::LinuxLogon,
        Kind::HostState,
    ];
    let without_host_state = &all[..3];
    domain_controller(&schema.store(), 1, time, &groups);
    named(&schema.store(), 1, ("corp.example", "alice"), 1100, time);
    assert_eq!(domains(&schema).await, row(Some(time)));

    // The log of the domain controllers alone keeps the members, and turning
    // the tables on again brings no baseline by itself.
    for kinds in [without_host_state, &all] {
        switch(&schema.store(), CUSTOMER, true, kinds);
        assert_eq!(domains(&schema).await, row(None));
    }
    // The next complete table does.
    let later = wall_clock();
    domain_controller(&schema.store(), 1, later, &groups);
    assert_eq!(domains(&schema).await, row(Some(later)));

    // The same holds for device identification as a whole.
    for on in [false, true] {
        switch(&schema.store(), CUSTOMER, on, &all);
        assert_eq!(domains(&schema).await, row(None));
    }
    let last = wall_clock();
    domain_controller(&schema.store(), 1, last, &groups);
    assert_eq!(domains(&schema).await, row(Some(last)));
}

// ---- History ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // One account with a change of each kind and origin.
async fn each_change_has_the_fields_of_its_kind_and_its_origin() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| start(&agent) + minutes * MINUTE;
    {
        let store = schema.store();
        domain_controller(&store, 1, t(1), &[(ADMINISTRATORS, &[sid(1100)])]);
        named(&store, 1, ("corp.example", "alice"), 1100, t(2));
    }
    let old = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let group = json!([{ "domainSid": DOMAIN_SID, "sid": ADMINISTRATORS }]);
    let state = |effective: bool, operator: &str, groups: &Value| json!({ "effective": effective, "operator": operator, "groups": groups });
    let none = json!([]);
    let rows = history(&schema, &old).await;
    assert_eq!(
        rows,
        [nothing_but(
            &old,
            &rfc3339(t(2)).into(),
            &json!({
                "causedAt": rfc3339(t(2)), "kind": "PRIVILEGE", "origin": "OBSERVATION",
                "privilegeBefore": state(false, "UNSET", &none),
                "privilegeAfter": state(true, "UNSET", &group),
            })
        )]
    );

    edited_account(&schema, &old, "privilege: NOT_PRIVILEGED").await;
    edited_account(&schema, &old, "kind: SERVICE").await;
    let rows = history(&schema, &old).await;
    assert_eq!(rows.len(), 3);
    let expected = json!({
        "kind": "KIND", "origin": "OPERATOR", "kindBefore": "USER", "kindAfter": "SERVICE",
    });
    assert_eq!(rows[0], nothing_but(&old, &rows[0]["time"], &expected));
    let expected = json!({
        "kind": "PRIVILEGE", "origin": "OPERATOR",
        "privilegeBefore": state(true, "UNSET", &group),
        "privilegeAfter": state(false, "NOT_PRIVILEGED", &group),
    });
    assert_eq!(rows[1], nothing_but(&old, &rows[1]["time"], &expected));

    // The SID has another name in the directory, which is a new account here.
    named(
        &schema.store(),
        1,
        ("corp.example", "alice.new"),
        1100,
        t(30),
    );
    let new = account_named(&schema, "ALICE.NEW@CORP.EXAMPLE").await;
    let names = [
        (&old, "ALICE@CORP.EXAMPLE"),
        (&new, "ALICE.NEW@CORP.EXAMPLE"),
    ];
    for (this, other, other_is_new) in [(&old, names[1], true), (&new, names[0], false)] {
        let rows = history(&schema, this).await;
        let expected = json!({
            "causedAt": rfc3339(t(30)), "kind": "RENAMED_IN_DIRECTORY", "origin": "OBSERVATION",
            "otherAccount": { "accountId": other.0, "name": other.1 },
            "otherIsNewName": other_is_new,
        });
        assert_eq!(
            *only(&rows, "RENAMED_IN_DIRECTORY"),
            nothing_but(this, &rfc3339(t(30)).into(), &expected)
        );
    }

    // An account of a domain that is mapped is renamed.
    let logon = Logon {
        domain: Some("CORP"),
        name: "carol",
        ..Logon::windows(2, 1, t(31))
    };
    log_on(&schema.store(), [logon], t(32));
    let carol = account_named(&schema, "CORP\\CAROL").await;
    map(&schema, 0, &["CORP"], t(40)).await;
    let expected = json!({
        "kind": "RENAMED_BY_MAPPING", "origin": "MAPPING",
        "nameBefore": "CORP\\CAROL", "nameAfter": "CAROL@CORP.EXAMPLE",
    });
    assert_eq!(
        history(&schema, &carol).await,
        [nothing_but(&carol, &rfc3339(t(40)).into(), &expected)]
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Two merges, read by each of the three ids.
async fn a_history_has_the_changes_of_all_merged_accounts_by_any_of_their_ids() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| start(&agent) + minutes * MINUTE;
    {
        let store = schema.store();
        let of = |domain, number| Logon {
            name: "alice",
            domain: Some(domain),
            ..Logon::windows(2, number, t(1))
        };
        log_on(
            &store,
            [of("LAB", 1), of("CORP", 2), Logon::windows(2, 3, t(1))],
            t(2),
        );
    }
    let lab = account_named(&schema, "LAB\\ALICE").await;
    let corp = account_named(&schema, "CORP\\ALICE").await;
    let alice = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    assert_eq!(history(&schema, &alice).await, Vec::<Value>::new());
    // The one that stays has a decision of its own, and one of the two others.
    edited_account(&schema, &alice, "privilege: PRIVILEGED").await;
    edited_account(&schema, &lab, "privilege: NOT_PRIVILEGED").await;
    edited_account(&schema, &corp, "kind: SERVICE").await;

    map(&schema, 0, &["CORP"], t(50)).await;
    // A cursor from before the second merge stays valid after it.
    let page = data(&schema, &changes(&corp, "first: 1")).await["daiAccountChanges"].clone();
    assert_eq!(page["totalCount"], "3");
    let after = page["edges"][0]["cursor"].clone();
    let lab_page = data(&schema, &changes(&lab, "first: 1")).await["daiAccountChanges"].clone();
    let lab_after = lab_page["edges"][0]["cursor"].clone();
    map(&schema, 1, &["CORP", "LAB"], t(60)).await;

    let rows = history(&schema, &alice).await;
    for id in [&corp, &lab] {
        assert_eq!(history(&schema, id).await, rows);
    }
    let merged = |time: i64, id: &str, name: &str, discarded: Option<&str>| {
        nothing_but(
            &alice,
            &rfc3339(time).into(),
            &json!({
                "kind": "MERGED", "origin": "MAPPING", "mergedAccountId": id,
                "mergedAccountName": name, "discardedOperatorPrivilege": discarded,
            }),
        )
    };
    assert_eq!(
        rows[..2],
        [
            merged(t(60), &lab, "LAB\\ALICE", Some("NOT_PRIVILEGED")),
            merged(t(50), &corp, "CORP\\ALICE", None),
        ]
    );
    // Each of the others under the id it was recorded under.
    let recorded: Vec<_> = rows[2..]
        .iter()
        .map(|row| (row["accountId"].as_str().unwrap(), row["kind"].clone()))
        .collect();
    assert_eq!(
        recorded,
        [
            (corp.as_str(), json!("KIND")),
            (lab.as_str(), json!("PRIVILEGE")),
            (alice.as_str(), json!("PRIVILEGE")),
        ]
    );

    let rest = |after: &Value| changes(&corp, &format!("first: 100 after: {after}"));
    let value = data(&schema, &rest(&after)).await["daiAccountChanges"].clone();
    assert_eq!(nodes(&value), rows[2..]);
    assert_eq!(value["pageInfo"]["hasPreviousPage"], true);
    let value = data(&schema, &rest(&lab_after)).await["daiAccountChanges"].clone();
    assert_eq!(nodes(&value), rows[4..]);

    let mut after = String::new();
    let mut paged = Vec::new();
    loop {
        let page = changes(&lab, &format!("first: 2 {after}"));
        let value = data(&schema, &page).await["daiAccountChanges"].clone();
        assert_eq!(value["totalCount"], "5");
        paged.extend(nodes(&value));
        let last = value["edges"].as_array().unwrap().last().unwrap();
        after = format!("after: {}", last["cursor"]);
        if value["pageInfo"]["hasNextPage"] == false {
            break;
        }
    }
    assert_eq!(paged, rows);

    // An account merged into one that was merged itself. No mapping makes such
    // a chain, so the alias of the one is led to the other here.
    let [first, middle, last] = [&lab, &corp, &alice].map(|id| id.parse::<uuid::Uuid>().unwrap());
    let schema = edited(schema, |db| {
        let aliases = db.cf_handle("dai account aliases").unwrap();
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.extend_from_slice(first.as_bytes());
        let mut alias = db.get_cf(aliases, &key).unwrap().unwrap();
        let at = alias
            .windows(16)
            .position(|bytes| bytes == last.as_bytes())
            .unwrap();
        alias[at..at + 16].copy_from_slice(middle.as_bytes());
        db.put_cf(aliases, &key, alias).unwrap();
    })
    .await;
    for id in [&lab, &corp, &alice] {
        assert_eq!(history(&schema, id).await, rows);
    }
}

#[tokio::test]
async fn the_other_account_of_a_rename_is_the_current_one_or_only_its_id() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| start(&agent) + minutes * MINUTE;
    {
        let store = schema.store();
        // Without a known domain the log names `CORP\…`.
        let role = ("domain_controller", "");
        os_table(&store, CUSTOMER, 1, t(1), role);
        named(&store, 1, ("CORP", "alice"), 1100, t(2));
        named(&store, 1, ("CORP", "alice.new"), 1100, t(10));
        let current = Logon::windows(2, 1, t(3));
        log_on(&store, [current], t(11));
    }
    let old = account_named(&schema, "CORP\\ALICE").await;
    let new = account_named(&schema, "CORP\\ALICE.NEW").await;
    let current = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    let other = async |schema: &TestSchema| {
        only(&history(schema, &new).await, "RENAMED_IN_DIRECTORY")["otherAccount"].clone()
    };
    assert_eq!(
        other(&schema).await,
        json!({ "accountId": old, "name": "CORP\\ALICE" })
    );
    map(&schema, 0, &["CORP"], t(20)).await;
    assert_eq!(
        other(&schema).await,
        json!({ "accountId": current, "name": "ALICE@CORP.EXAMPLE" })
    );

    // Without its row the account is gone, as after its retention.
    let gone: uuid::Uuid = current.parse().unwrap();
    let schema = edited(schema, |db| {
        let accounts = db.cf_handle("dai accounts").unwrap();
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.extend_from_slice(gone.as_bytes());
        assert!(db.get_cf(accounts, &key).unwrap().is_some());
        db.delete_cf(accounts, &key).unwrap();
    })
    .await;
    assert_eq!(
        other(&schema).await,
        json!({ "accountId": old, "name": null })
    );
}

#[tokio::test]
async fn a_history_is_refused_for_a_malformed_id_a_bad_cursor_and_a_large_page() {
    const UNKNOWN: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";
    let schema = TestSchema::new().await;
    assert_eq!(history(&schema, UNKNOWN).await, Vec::<Value>::new());
    let cursor = OpaqueCursor(br#"{"name":"secret-name"}"#.to_vec()).encode_cursor();
    for (query, message) in [
        (changes("secret-name", ""), "invalid account id"),
        (
            changes(UNKNOWN, &format!(r#"after: "{cursor}""#)),
            "invalid cursor",
        ),
        (
            changes(UNKNOWN, "first: 101"),
            "The value of first and last must be within 0-100",
        ),
    ] {
        let error = refused(&schema, &query).await;
        assert_refusal(&error, message, &Value::Null, &["secret-name"]);
    }
}
