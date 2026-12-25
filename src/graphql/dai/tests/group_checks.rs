//! The check of the members added to privileged groups: its settings, its
//! matches and changes, and that no read of a device gives it.

use async_graphql::connection::{CursorType, OpaqueCursor};
use review_database::Store;
use review_protocol::types::{DaiHostGroupRow, DaiObservationKind as Kind, HostAccountName};
use serde_json::{Value, json};

use super::checks::{
    DEFAULTS, KINDS, check_at, checks_query, devices, evaluate, found, import, listed, matches,
    matches_at, save_all, unevaluated,
};
use super::device_endpoints::join;
use super::endpoints::{DOMAIN_SID, id, office, os_table};
use super::logons::{Logon, group_table, log_on};
use super::names::account_named;
use super::privilege::{ADMINISTRATORS, changed, domain_controller, map, named, sid, start};
use super::resolve::at;
use super::{
    Agent, CUSTOMER, DAY, HOUR, MINUTE, ack, apply_all, data, data_at, edited, extension, refused,
    rfc3339, wall_clock,
};
use crate::graphql::TestSchema;

const KIND: &str = "PRIVILEGED_GROUP_ADDED";
/// How long after a group table a log record that a member was removed counts:
/// a recent table outweighs it.
const TABLE_IS_OLD: i64 = 4 * HOUR;

/// Returns the settings of the check, as an input.
fn group_added(enabled: bool, days: i64) -> String {
    format!("privilegedGroupAdded: {{ enabled: {enabled}, days: {days} }}")
}

/// Returns a save of the defaults of the other checks with `own` for this one.
fn save(revision: u64, own: &str) -> String {
    let mut input = DEFAULTS.to_vec();
    input.push(own);
    save_all(revision, &input)
}

/// Returns an actor as a domain controller logs it.
fn actor(name: &str, domain: Option<&str>, sid: Option<String>) -> HostAccountName {
    HostAccountName {
        name: name.to_string(),
        domain: domain.map(ToString::to_string),
        sid,
    }
}

fn admin() -> HostAccountName {
    actor("admin", None, None)
}

/// Has endpoint 1 log that `actor` added the member of `rid` to `group` at
/// `time`.
fn add(store: &Store, group: &str, rid: u32, actor: HostAccountName, time: i64) {
    changed(store, 1, (group, &sid(rid), true), actor, time);
}

/// A customer whose endpoint 1 is a domain controller that gave its groups,
/// without a member, at the time returned.
fn watched(schema: &TestSchema) -> (Agent, i64) {
    let (agent, _) = office(schema);
    let time = start(&agent);
    domain_controller(&schema.store(), 1, time, &[(ADMINISTRATORS, &[])]);
    (agent, time)
}

/// Returns the group `sid` of the tests' domain as a match gives it, with its
/// name unless no table has it.
fn group(sid: &str, is_named: bool) -> Value {
    let name = is_named.then(|| format!("group {sid}"));
    json!({ "domainSid": DOMAIN_SID, "sid": sid, "name": name })
}

/// Returns the time a match says its member was added at.
fn added_at(row: &Value) -> String {
    row["addedAt"].as_str().unwrap().to_string()
}

/// Returns the settings of the check as the store has them.
fn stored(schema: &TestSchema) -> (bool, u32) {
    let checks = schema.store().dai_checks(CUSTOMER, wall_clock()).unwrap();
    let own = checks.settings.checks.privileged_group_added;
    (own.enabled, own.days)
}

// ---- Settings ----

#[tokio::test]
async fn a_save_without_the_check_keeps_its_settings_and_one_on_without_a_source_stays() {
    let schema = TestSchema::new().await;
    // On by default without a source, it hinders no save.
    data(&schema, &save(0, "")).await;
    assert_eq!(stored(&schema), (true, 7));
    data(&schema, &save(1, &group_added(true, 8))).await;
    assert_eq!(stored(&schema), (true, 8));

    let value = data(&schema, &save(2, &group_added(false, 21))).await;
    let expected = unevaluated(KIND, false, false, &json!({ "days": 21 }));
    assert_eq!(value["updateDaiCheckSettings"]["checks"][4], expected);
    for (revision, own) in [(3, ""), (4, "privilegedGroupAdded: null")] {
        let value = data(&schema, &save(revision, own)).await;
        assert_eq!(value["updateDaiCheckSettings"]["checks"][4], expected);
        assert_eq!(stored(&schema), (false, 21));
    }

    // An old revision is refused, whatever the input has of the check.
    let before = data(&schema, &checks_query()).await;
    for own in [
        "",
        "privilegedGroupAdded: null",
        &group_added(false, 7) as &str,
    ] {
        let error = refused(&schema, &save(4, own)).await;
        assert_eq!(extension(&error, "code"), "STALE_REVISION");
        assert_eq!(extension(&error, "storedRevision"), "5");
    }
    // Off, it cannot be turned on without a source.
    let error = refused(&schema, &save(5, &group_added(true, 7))).await;
    assert_eq!(extension(&error, "code"), "CHECK_SOURCE_MISSING");
    assert_eq!(extension(&error, "check"), KIND);
    assert_eq!(data(&schema, &checks_query()).await, before);
}

#[tokio::test]
async fn days_are_1_to_30_and_a_domain_controller_is_the_source() {
    let schema = TestSchema::new().await;
    let (_, time) = watched(&schema);
    for (elapsed, has_source) in [(0, true), (30 * DAY, true), (30 * DAY + 1, false)] {
        let check = check_at(&schema, KIND, time + elapsed).await;
        assert_eq!(check["hasSource"], has_source, "{elapsed}");
    }
    let mut revision = 0;
    for (enabled, days) in [(false, 1), (true, 1), (false, 30), (true, 30)] {
        let value = data(&schema, &save(revision, &group_added(enabled, days))).await;
        let check = &value["updateDaiCheckSettings"]["checks"][4];
        assert_eq!(
            *check,
            unevaluated(KIND, enabled, true, &json!({ "days": days }))
        );
        revision += 1;
    }
    let before = data(&schema, &checks_query()).await;
    for days in [-1, 0, 31, 5_000_000_000] {
        for enabled in [false, true] {
            let error = refused(&schema, &save(revision, &group_added(enabled, days))).await;
            assert_eq!(extension(&error, "code"), "INVALID_DAI_CHECK_SETTINGS");
            assert_eq!(data(&schema, &checks_query()).await, before, "{days}");
        }
    }
}

// ---- Matches ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // One group, with a member for each form of a match.
async fn a_match_has_its_account_its_group_and_who_added_the_member() {
    const BY_TABLE: u32 = 1109;
    let schema = TestSchema::new().await;
    let (_, time) = watched(&schema);
    let t = |minutes: u32| time + i64::from(minutes) * MINUTE;
    let admins = sid(512);
    let admin_sid = || Some(sid(500));
    let corp = Some("CORP");
    let given = |name: &str, domain: Option<&str>, sid: Option<String>| json!({ "name": name, "domain": domain, "sid": sid });
    // Each member with who added it as logged, and as given.
    let members = [
        (1100, actor("admin", None, None), given("admin", None, None)),
        (1101, actor("admin", corp, None), given("admin", corp, None)),
        (
            1102,
            actor("admin", None, admin_sid()),
            given("admin", None, admin_sid()),
        ),
        (
            1103,
            actor("admin", corp, admin_sid()),
            given("admin", corp, admin_sid()),
        ),
        // The record lacks the name, or all of it.
        (
            1104,
            actor("", None, admin_sid()),
            given("", None, admin_sid()),
        ),
        (1105, actor("", None, None), Value::Null),
        // It added itself, and its SID is given nowhere.
        (
            1106,
            actor("mallory", corp, Some(sid(1106))),
            given("mallory", corp, None),
        ),
        (1107, actor("", None, Some(sid(1107))), Value::Null),
        // Domain Users.
        (513, admin(), given("admin", None, None)),
    ];
    {
        let store = schema.store();
        for (name, rid) in [("alice", 1100), ("bob", 1101)] {
            named(&store, 1, ("corp.example", name), rid, t(1));
        }
        for (minutes, (rid, actor, _)) in (2..).zip(&members) {
            add(&store, &admins, *rid, actor.clone(), t(minutes));
        }
        // One that only a table shows.
        let mut all: Vec<String> = members.iter().map(|(rid, ..)| sid(*rid)).collect();
        all.push(sid(BY_TABLE));
        domain_controller(&store, 1, t(20), &[(&admins, &all)]);
        evaluate(&store, t(21));
    }
    let account =
        async |name: &str| json!({ "accountId": account_named(&schema, name).await, "name": name });
    let alice = account("ALICE@CORP.EXAMPLE").await;
    let bob = account("BOB@CORP.EXAMPLE").await;
    let row = |rid: u32, minutes: u32, changed_by: &Value| {
        let account = match rid {
            1100 => &alice,
            1101 => &bob,
            _ => &Value::Null,
        };
        found(
            &Value::Null,
            t(21),
            &json!({
                "account": account, "group": group(&admins, true),
                "addedAt": rfc3339(t(minutes)), "changedBy": changed_by,
                "memberIsGroup": rid == 513,
            }),
        )
    };
    let mut expected: Vec<Value> = (2..)
        .zip(&members)
        .map(|(minutes, (rid, _, changed_by))| row(*rid, minutes, changed_by))
        .collect();
    expected.push(row(BY_TABLE, 20, &Value::Null));

    let mut rows = matches_at(&schema, KIND, t(22)).await;
    rows.sort_unstable_by_key(added_at);
    assert_eq!(rows, expected);
    let check = check_at(&schema, KIND, t(22)).await;
    assert_eq!(
        check["evaluation"],
        json!({ "finishedAt": rfc3339(t(21)), "matched": "10", "notJudged": [] })
    );

    // Neither the entries nor their cursors have the SID of a member.
    let value = data_at(&schema, &matches(KIND, ""), t(22)).await;
    let mut texts = vec![value.to_string()];
    for edge in value["daiCheckMatches"]["edges"].as_array().unwrap() {
        let cursor = edge["cursor"].as_str().unwrap();
        let cursor = OpaqueCursor::<Vec<u8>>::decode_cursor(cursor).unwrap();
        texts.push(String::from_utf8(cursor.0).unwrap());
    }
    for text in texts {
        assert!(text.contains(&admins), "{text}");
        for (rid, ..) in &members {
            assert!(!text.contains(&sid(*rid)), "{rid} {text}");
        }
        assert!(!text.contains(&sid(BY_TABLE)), "{text}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One listing, read in pages of each size.
async fn a_member_of_two_groups_has_two_entries_counts_once_and_is_paged_once_each() {
    let schema = TestSchema::new().await;
    let (_, time) = watched(&schema);
    let t = |minutes: i64| time + minutes * MINUTE;
    let (admins, enterprise) = (sid(512), sid(519));
    {
        let store = schema.store();
        add(&store, &admins, 1100, admin(), t(1));
        // No table has this group, so it has no name.
        add(&store, &enterprise, 1100, admin(), t(2));
        evaluate(&store, t(3));
    }
    let matched =
        async |now: i64| check_at(&schema, KIND, now).await["evaluation"]["matched"].clone();
    let entry = |group: Value, first: i64, added: i64| {
        found(
            &Value::Null,
            first,
            &json!({
                "group": group, "addedAt": rfc3339(added), "memberIsGroup": false,
                "changedBy": { "name": "admin", "domain": null, "sid": null },
            }),
        )
    };
    let two = [
        entry(group(&admins, true), t(3), t(1)),
        entry(group(&enterprise, false), t(3), t(2)),
    ];
    // `matches_at` asserts that the total is the number of entries.
    assert_eq!(matches_at(&schema, KIND, t(4)).await, two);
    assert_eq!(matched(t(4)).await, "1");

    // Later ones come first, those of an equal time by group.
    {
        let store = schema.store();
        for rid in 1101..=1103 {
            add(&store, &admins, rid, admin(), t(5));
        }
        add(&store, ADMINISTRATORS, 1101, admin(), t(5));
        evaluate(&store, t(6));
    }
    let all = matches_at(&schema, KIND, t(7)).await;
    assert_eq!(matched(t(7)).await, "4");
    let groups: Vec<_> = all.iter().map(|row| row["group"]["sid"].clone()).collect();
    assert_eq!(
        json!(groups),
        json!([admins, admins, admins, ADMINISTRATORS, admins, enterprise])
    );
    assert_eq!(all[4..], two);

    let listed = data_at(&schema, &matches(KIND, ""), t(7)).await;
    let edges = listed["daiCheckMatches"]["edges"].as_array().unwrap();
    for size in 1..=7 {
        let mut paged = Vec::new();
        let mut after = String::new();
        loop {
            let page = matches(KIND, &format!(", first: {size}{after}"));
            let value = data_at(&schema, &page, t(7)).await;
            let connection = &value["daiCheckMatches"];
            assert_eq!(connection["totalCount"], "6");
            assert_eq!(connection["pageInfo"]["hasPreviousPage"], !after.is_empty());
            paged.extend(connection["edges"].as_array().unwrap().iter().cloned());
            if connection["pageInfo"]["hasNextPage"] == false {
                break;
            }
            after = format!(", after: {}", paged.last().unwrap()["cursor"]);
        }
        // The cursors tell apart the entries that show alike.
        assert_eq!(&paged, edges, "{size}");
    }

    // The match a page ended with ends before the next page is read. The
    // member stays in the other group, so it still counts.
    let later = time + TABLE_IS_OLD;
    {
        let store = schema.store();
        changed(&store, 1, (&admins, &sid(1100), false), admin(), later);
        evaluate(&store, later);
    }
    let next = matches(KIND, &format!(", after: {}", edges[4]["cursor"]));
    let value = data_at(&schema, &next, later).await;
    assert_eq!(value["daiCheckMatches"]["edges"], json!([edges[5]]));
    assert_eq!(value["daiCheckMatches"]["totalCount"], "5");
    assert_eq!(matched(later).await, "4");
}

#[tokio::test]
async fn a_cursor_of_another_check_and_a_malformed_one_are_refused() {
    let schema = TestSchema::new().await;
    let (_, time) = watched(&schema);
    {
        let store = schema.store();
        import(&store, "critical", true, None);
        add(&store, &sid(512), 1100, admin(), time + MINUTE);
        evaluate(&store, time + 2 * MINUTE);
    }
    let of_device = "CRITICAL_WITHOUT_OWNER";
    let cursor = async |check: &str| {
        let value = data(&schema, &matches(check, "")).await;
        value["daiCheckMatches"]["edges"][0]["cursor"].clone()
    };
    let malformed = OpaqueCursor(br#"[1,"S-1","S-2",[0]]"#.to_vec()).encode_cursor();
    for (check, after) in [
        (KIND, cursor(of_device).await),
        (of_device, cursor(KIND).await),
        (KIND, json!(malformed)),
    ] {
        let error = refused(&schema, &matches(check, &format!(", after: {after}"))).await;
        assert_eq!(error.message, "invalid cursor");
    }
    for page in [", first: 101", ", first: -1"] {
        refused(&schema, &matches(KIND, page)).await;
    }
}

#[tokio::test]
async fn members_before_the_first_table_never_match_and_one_added_again_is_a_new_match() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let t = |minutes: i64| start(&agent) + minutes * MINUTE;
    let admins = sid(512);
    let before = [sid(1100)];
    domain_controller(&schema.store(), 1, t(0), &[(&admins, &before)]);
    evaluate(&schema.store(), t(1));
    assert_eq!(matches_at(&schema, KIND, t(1)).await, Vec::<Value>::new());

    let first_and_added = async |now: i64| {
        let rows = matches_at(&schema, KIND, now).await;
        assert_eq!(rows.len(), 1);
        (rows[0]["firstMatched"].clone(), rows[0]["addedAt"].clone())
    };
    add(&schema.store(), &admins, 1101, admin(), t(2));
    evaluate(&schema.store(), t(3));
    evaluate(&schema.store(), t(4));
    let expected = (json!(rfc3339(t(3))), json!(rfc3339(t(2))));
    assert_eq!(first_and_added(t(4)).await, expected);

    let later = t(0) + TABLE_IS_OLD;
    changed(
        &schema.store(),
        1,
        (&admins, &sid(1101), false),
        admin(),
        later,
    );
    evaluate(&schema.store(), later);
    assert_eq!(matches_at(&schema, KIND, later).await, Vec::<Value>::new());
    let (added, found) = (later + MINUTE, later + 2 * MINUTE);
    add(&schema.store(), &admins, 1101, admin(), added);
    evaluate(&schema.store(), found);
    let expected = (json!(rfc3339(found)), json!(rfc3339(added)));
    assert_eq!(first_and_added(found).await, expected);
}

#[tokio::test]
async fn the_check_turned_off_shows_nothing() {
    let schema = TestSchema::new().await;
    let (_, time) = watched(&schema);
    let now = time + 2 * MINUTE;
    add(&schema.store(), &sid(512), 1100, admin(), time + MINUTE);
    evaluate(&schema.store(), now);
    let earlier = matches_at(&schema, KIND, now).await;
    assert_eq!(earlier.len(), 1);
    data(&schema, &save(0, &group_added(false, 7))).await;
    assert_eq!(matches_at(&schema, KIND, now).await, Vec::<Value>::new());
    let check = check_at(&schema, KIND, now).await;
    assert_eq!(check, unevaluated(KIND, false, true, &json!({ "days": 7 })));
    data(&schema, &save(1, &group_added(true, 7))).await;
    assert_eq!(matches_at(&schema, KIND, now).await, earlier);
}

// ---- Accounts and changes ----

#[tokio::test]
#[allow(clippy::too_many_lines)] // One account, read before and after it was merged and was gone.
async fn a_match_and_a_change_show_the_account_as_it_is_now_or_none() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    // After the first week of the customer, in which no match is reported.
    let first = start(&agent) + 8 * DAY;
    let t = |minutes: i64| first + minutes * MINUTE;
    let admins = sid(512);
    {
        let store = schema.store();
        // Without a known domain the log names `CORP\…`.
        os_table(&store, CUSTOMER, 1, t(0), ("domain_controller", ""));
        let row = DaiHostGroupRow {
            name: None,
            sid: Some(admins.clone()),
            gid: None,
            privileged: Some(true),
            members: Some(Vec::new()),
            member_names: None,
        };
        group_table(&store, 1, t(0), vec![row], false);
        named(&store, 1, ("CORP", "alice"), 1100, t(0));
        log_on(&store, [Logon::windows(2, 1, t(0))], t(0));
        // The first evaluation reports nothing.
        evaluate(&store, t(1));
        add(&store, &admins, 1100, admin(), t(2));
        add(&store, &admins, 1101, admin(), t(3));
        evaluate(&store, t(4));
    }
    let read = async |schema: &TestSchema| {
        let mut rows = matches_at(schema, KIND, t(10)).await;
        rows.sort_unstable_by_key(added_at);
        let matched: Vec<Value> = rows.iter().map(|row| row["account"].clone()).collect();
        let query = format!(
            r#"{{ daiChanges(customerId: "{CUSTOMER}", order: OLDEST_FIRST, limit: 500, kinds: [CHECK_MATCHED]) {{
                changes {{ kind check groupSid account {{ accountId name }} devices {{ deviceId }} coveredByDetection }}
            }} }}"#
        );
        let value = data_at(schema, &query, t(10)).await;
        assert!(!value.to_string().contains(&sid(1101)), "{value}");
        (matched, value["daiChanges"]["changes"].clone())
    };
    let change = |account: &Value| {
        json!({
            "kind": "CHECK_MATCHED", "check": KIND, "groupSid": admins, "account": account,
            "devices": [], "coveredByDetection": null,
        })
    };
    let assert_read = |(matched, changes): (Vec<Value>, Value), account: &Value| {
        assert_eq!(matched, [account.clone(), Value::Null]);
        // The changes of one evaluation are in the order of the SIDs.
        assert_eq!(changes, json!([change(account), change(&Value::Null)]));
    };
    let reference = |id: &str, name: Option<&str>| json!({ "accountId": id, "name": name });
    let old = account_named(&schema, "CORP\\ALICE").await;
    let current = account_named(&schema, "ALICE@CORP.EXAMPLE").await;
    assert_read(read(&schema).await, &reference(&old, Some("CORP\\ALICE")));
    map(&schema, 0, &["CORP"], t(5)).await;
    assert_read(
        read(&schema).await,
        &reference(&current, Some("ALICE@CORP.EXAMPLE")),
    );

    // The unknown member becomes known: its match says so from the next
    // evaluation on, and the change stays as it was recorded.
    named(&schema.store(), 1, ("CORP", "bob"), 1101, t(6));
    evaluate(&schema.store(), t(7));
    let bob = account_named(&schema, "BOB@CORP.EXAMPLE").await;
    let alice = reference(&current, Some("ALICE@CORP.EXAMPLE"));
    let (matched, changes) = read(&schema).await;
    assert_eq!(
        matched,
        [alice.clone(), reference(&bob, Some("BOB@CORP.EXAMPLE"))]
    );
    assert_eq!(changes, json!([change(&alice), change(&Value::Null)]));

    // Without its row the account is gone.
    let gone: uuid::Uuid = current.parse().unwrap();
    let schema = edited(schema, |db| {
        let accounts = db.cf_handle("dai accounts").unwrap();
        let mut key = CUSTOMER.to_be_bytes().to_vec();
        key.extend_from_slice(gone.as_bytes());
        assert!(db.get_cf(accounts, &key).unwrap().is_some());
        db.delete_cf(accounts, &key).unwrap();
    })
    .await;
    let (matched, changes) = read(&schema).await;
    let bare = reference(&current, None);
    assert_eq!(matched[0], bare);
    assert_eq!(changes[0], change(&bare));
}

// ---- Devices ----

#[tokio::test]
async fn no_read_of_a_device_gives_the_check_and_the_filter_matches_no_device_by_it() {
    let schema = TestSchema::new().await;
    let (mut agent, time) = watched(&schema);
    let now = time + 3 * MINUTE;
    let (device, critical) = {
        let store = schema.store();
        agent.send(&store, vec![ack(time, "10.0.0.9", 9)]);
        agent.reach(&store, &[Kind::DhcpLease], now + 5 * MINUTE);
        apply_all(&store);
        // The device of the domain controller, whose machine account was
        // added.
        let device = join(&store, 1, 9, time + MINUTE);
        let critical = import(&store, "critical", true, None);
        named(&store, 1, ("corp.example", "host-1$"), 1100, time + MINUTE);
        add(&store, &sid(512), 1100, admin(), time + 2 * MINUTE);
        evaluate(&store, now);
        (device, critical)
    };
    data(
        &schema,
        &format!(
            r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{device}"], input: {{ criticality: CRITICAL }}) }}"#
        ),
    )
    .await;
    evaluate(&schema.store(), now);
    assert_eq!(matches_at(&schema, KIND, now).await.len(), 1);

    let other = "CRITICAL_WITHOUT_OWNER";
    let mut both = [device.clone(), critical];
    both.sort_unstable();
    for (filter, expected) in [
        (format!("checks: [{KIND}]"), &[][..]),
        (format!("checks: [{KIND}, {other}]"), &both),
        (format!("checks: [{other}]"), &both),
        (format!("checks: [{}]", KINDS.join(", ")), &both),
    ] {
        // `listed` asserts that the total is the number of devices.
        assert_eq!(listed(&schema, &filter, now).await, expected, "{filter}");
    }
    let all = data_at(&schema, &devices("", ""), now).await;
    for edge in all["daiDevices"]["edges"].as_array().unwrap() {
        assert_eq!(edge["node"]["checks"], json!([other]));
    }
    let endpoint = id(1);
    let query = format!(
        r#"{{
            daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{ checks }}
            daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{device}"]) {{ device {{ checks }} }}
            daiResolve(customerId: "{CUSTOMER}", items: [{}]) {{ ... on DaiResolveAnswer {{ subjectId checks }} }}
            daiResolveHost(customerId: "{CUSTOMER}", requests: [{{ endpointId: "{endpoint}", at: "{}" }}]) {{
                ... on DaiResolveHostAnswer {{ deviceId checks }}
            }}
        }}"#,
        at("10.0.0.9", now),
        rfc3339(now)
    );
    assert_eq!(
        data_at(&schema, &query, now).await,
        json!({
            "daiDevice": { "checks": [other] },
            "daiDevicesById": [{ "device": { "checks": [other] } }],
            "daiResolve": [{ "subjectId": format!("dev:{device}"), "checks": [other] }],
            "daiResolveHost": [{ "deviceId": device, "checks": [other] }],
        })
    );
}
