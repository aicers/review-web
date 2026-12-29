//! The conditions of `EventListFilterInput` on the text of a raw event body,
//! `keywords`, `hostnames` and `userNames`, and the conditions it refuses.
//!
//! Which fields each condition looks at is tested in `event::text`.

use review_protocol::types::{
    FtpBruteForceDetail, PrimarySubject, RawEventBody, RawEventKind, ThreatRole, raw_event,
};
use serde_json::{Value, json};

use super::*;
use crate::graphql::event_test_support::{dns_body, raw_event, subject_event};

pub(super) fn at(second: i64) -> Timestamp {
    Timestamp::from_second(1_700_000_000 + second).expect("a test time")
}

/// Returns a body with every field at its zero value.
pub(super) fn zero_body<T: serde::de::DeserializeOwned>() -> T {
    bincode::deserialize(&[0; 1024]).expect("a body decodable from zero bytes")
}

/// Stores one event of each kind, a second apart, and returns their keys.
fn seed(schema: &TestSchema) -> Vec<i128> {
    let orig = "10.0.0.1".parse().unwrap();
    let resp = "10.0.0.2".parse().unwrap();
    let mut http: raw_event::Http = zero_body();
    http.orig_addr = orig;
    http.resp_addr = resp;
    http.host = "Portal.Example.com:8443".to_string();
    http.username = r"CORP\Alice".to_string();
    http.password = "hidden-value".to_string();
    http.user_agent = "curl/8".to_string();
    let mut ntlm: raw_event::Ntlm = zero_body();
    ntlm.orig_addr = orig;
    ntlm.resp_addr = resp;
    ntlm.hostname = "PORTAL.example.com".to_string();
    ntlm.username = "alice".to_string();
    let mut ftp: raw_event::Ftp = zero_body();
    ftp.orig_addr = orig;
    ftp.resp_addr = resp;
    ftp.user = "JÜRGEN".to_string();
    let mut dns = dns_body(orig, resp);
    dns.query = "portal.example.com".to_string();
    let mut sysmon = super::detection_event::process_create_body();
    sysmon.user = r"CORP\ALICE".to_string();

    let mut events: Vec<_> = [
        (RawEventKind::Http, RawEventBody::Http(http)),
        (RawEventKind::Ntlm, RawEventBody::Ntlm(ntlm)),
        (RawEventKind::Ftp, RawEventBody::Ftp(ftp)),
        (RawEventKind::Dns, RawEventBody::Dns(dns)),
        (
            RawEventKind::ProcessCreate,
            RawEventBody::ProcessCreate(sysmon),
        ),
    ]
    .into_iter()
    .zip(0..)
    .map(|((kind, body), second)| {
        raw_event(
            at(second),
            SENSOR1_EVENT_SENSOR,
            kind,
            body,
            Detail::NonBrowser,
        )
    })
    .collect();
    // An event about a subject, whose detail holds a name the conditions
    // look for.
    events.push(subject_event(
        at(5),
        Some(SENSOR1_EVENT_SENSOR),
        PrimarySubject::Host {
            ip: orig,
            role: ThreatRole::Actor,
        },
        Vec::new(),
        Detail::FtpBruteForce(FtpBruteForceDetail {
            resp_port: 21,
            proto: 6,
            user_list: vec!["alice".to_string(), "portal.example.com".to_string()],
            is_internal: true,
            refused_logins: 300,
        }),
    ));
    let store = schema.store();
    let db = store.events();
    events
        .iter()
        .map(|event| db.put_event(event).unwrap())
        .collect()
}

/// The queries that take the filter, each with the aliased root field it
/// answers under.
pub(super) fn queries(filter: &str) -> Vec<(&'static str, String)> {
    let mut queries = vec![
        (
            "eventList",
            format!("{{ eventList(filter: {{ {filter} }}) {{ edges {{ cursor }} totalCount }} }}"),
        ),
        (
            "eventFrequencySeries",
            format!("{{ eventFrequencySeries(filter: {{ {filter} }}, slotSize: 1) }}"),
        ),
    ];
    for name in [
        "eventCountsByCategory",
        "eventCountsByCountry",
        "eventCountsByIpAddress",
        "eventCountsByIpAddressPair",
        "eventCountsByIpAddressPairAndDetectionModel",
        "eventCountsByOriginatorIpAddress",
        "eventCountsByResponderIpAddress",
        "eventCountsByDetectionModel",
        "eventCountsByNetwork",
    ] {
        queries.push((
            name,
            format!("{{ {name}(filter: {{ {filter} }}, first: 100) {{ values counts }} }}"),
        ));
    }
    queries
}

/// Returns `filter` with a time range over every seeded event, the six
/// seconds from `at(0)`.
fn ranged(filter: &str) -> String {
    format!(r#"start: "{}", end: "{}", {filter}"#, at(0), at(6))
}

/// Returns what every query answers with `filter`, its counts sorted, since
/// equal counts come in no fixed order.
pub(super) async fn answers(schema: &TestSchema, filter: &str) -> Vec<(&'static str, Value)> {
    answers_to(schema, Role::SystemAdministrator, None, filter).await
}

/// Returns what [`answers`] does, for a caller of `role` limited to `customers`.
pub(super) async fn answers_to(
    schema: &TestSchema,
    role: Role,
    customers: Option<Vec<u32>>,
    filter: &str,
) -> Vec<(&'static str, Value)> {
    answers_in_range(schema, role, customers, filter, at(0), at(6)).await
}

/// Returns every filtered read over the given half-open time range.
pub(super) async fn answers_in_range(
    schema: &TestSchema,
    role: Role,
    customers: Option<Vec<u32>>,
    filter: &str,
    start: Timestamp,
    end: Timestamp,
) -> Vec<(&'static str, Value)> {
    let mut answers = Vec::new();
    for (name, query) in queries(&format!(r#"start: "{start}", end: "{end}", {filter}"#)) {
        let res = schema
            .execute_as_scoped_user(&query, role, customers.clone())
            .await;
        assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
        let mut answer = res.data.into_json().unwrap()[name].take();
        if let Some(values) = answer.get("values").and_then(Value::as_array) {
            let mut counts: Vec<_> = values
                .iter()
                .zip(answer["counts"].as_array().unwrap())
                .map(|(value, count)| (value.to_string(), count.to_string()))
                .collect();
            counts.sort_unstable();
            answer = json!(counts);
        }
        answers.push((name, answer));
    }
    answers
}

/// The query fields of the schema that take an `EventListFilterInput` are
/// exactly those of [`queries`].
#[tokio::test]
async fn every_query_that_takes_the_filter_is_covered() {
    let schema = TestSchema::new().await;
    let res = schema
        .execute_as_system_admin(
            "{ __type(name: \"Query\") { fields { name args { type { ofType { name } } } } } }",
        )
        .await;
    let data = res.data.into_json().unwrap();
    let mut taking: Vec<_> = data["__type"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|field| {
            field["args"]
                .as_array()
                .unwrap()
                .iter()
                .any(|arg| arg["type"]["ofType"]["name"] == "EventListFilterInput")
        })
        .map(|field| field["name"].as_str().unwrap())
        .collect();
    let mut covered: Vec<_> = queries("").into_iter().map(|(name, _)| name).collect();
    taking.sort_unstable();
    covered.sort_unstable();
    assert_eq!(taking, covered);
}

/// Every query answers a text condition as it answers the listing of the raw
/// event kinds the condition selects.
#[tokio::test]
async fn every_query_applies_the_conditions() {
    let schema = TestSchema::new().await;
    seed(&schema);
    let res = schema
        .execute_as_system_admin(
            r#"mutation { insertNetwork(name: "n", description: "",
                networks: { hosts: [], networks: ["10.0.0.0/8"], ranges: [] }) }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    for (filter, kinds, count) in [
        (r#"hostnames: ["portal.example.com"]"#, "HTTP, NTLM", 2),
        (r#"hostnames: ["portal.example.com:8443"]"#, "HTTP", 1),
        (r#"hostnames: ["example.com"]"#, "", 0),
        (r#"userNames: ["alice"]"#, "HTTP, NTLM, PROCESS_CREATE", 3),
        (r#"userNames: ["ALICE"]"#, "HTTP, NTLM, PROCESS_CREATE", 3),
        (
            r#"userNames: ["nobody", "corp\\alice"]"#,
            "HTTP, PROCESS_CREATE",
            2,
        ),
        (r#"userNames: ["jürgen"]"#, "FTP", 1),
        (r#"userNames: [" alice"]"#, "", 0),
        (r#"keywords: ["Example.COM"]"#, "HTTP, NTLM, DNS", 3),
        (r#"keywords: ["hidden", "CURL"]"#, "HTTP", 1),
        (r#"keywords: ["hidden"]"#, "", 0),
        // The conditions combine with each other and with the others by AND.
        (
            r#"keywords: ["curl"], hostnames: ["portal.example.com"], userNames: ["alice"]"#,
            "HTTP",
            1,
        ),
        (r#"keywords: ["curl"], userNames: ["jürgen"]"#, "", 0),
        (
            r#"userNames: ["alice"], rawEventKinds: [NTLM, DNS]"#,
            "NTLM",
            1,
        ),
        // An empty list selects nothing, and an empty string matches nothing.
        ("keywords: []", "", 0),
        ("hostnames: []", "", 0),
        ("userNames: []", "", 0),
        (r#"keywords: [""]"#, "", 0),
        (r#"hostnames: [""]"#, "", 0),
        (r#"userNames: [""]"#, "", 0),
        (r#"userNames: ["alice"], keywords: []"#, "", 0),
        (
            r#"userNames: ["", "alice"]"#,
            "HTTP, NTLM, PROCESS_CREATE",
            3,
        ),
    ] {
        let answered = answers(&schema, filter).await;
        assert_eq!(
            answered[0].1["totalCount"],
            count.to_string(),
            "{filter}: {answered:?}"
        );
        assert_eq!(
            answered[0].1["edges"].as_array().unwrap().len(),
            count,
            "{filter}"
        );
        assert_eq!(
            answered,
            answers(&schema, &format!("rawEventKinds: [{kinds}]")).await,
            "{filter}"
        );
    }
}

#[tokio::test]
async fn a_null_condition_changes_nothing() {
    let schema = TestSchema::new().await;
    let keys = seed(&schema);
    let unfiltered = answers(&schema, "").await;
    assert_eq!(unfiltered[0].1["totalCount"], keys.len().to_string());
    assert_eq!(
        answers(
            &schema,
            "keywords: null, hostnames: null, userNames: null, userIds: null,
             userDepartments: null, os: null, devices: null"
        )
        .await,
        unfiltered
    );
}

/// Refused-login counts and detail user names do not change how raw FTP
/// events meet the existing text and traffic conditions.
#[tokio::test]
async fn ftp_refused_login_counts_do_not_change_filter_matches() {
    let schema = TestSchema::new().await;
    let mut keys = Vec::new();
    {
        let store = schema.store();
        let events = store.events();
        for refused_logins in [0, 300, u64::MAX] {
            for (user, port, user_list) in [
                ("alice", 21, vec!["carol".to_string()]),
                ("bob", 22, Vec::new()),
            ] {
                let mut body: raw_event::Ftp = zero_body();
                body.user = user.to_string();
                body.resp_port = port;
                body.proto = 6;
                let event = raw_event(
                    at(i64::try_from(keys.len()).unwrap()),
                    SENSOR1_EVENT_SENSOR,
                    RawEventKind::Ftp,
                    RawEventBody::Ftp(body),
                    Detail::FtpBruteForce(FtpBruteForceDetail {
                        resp_port: port,
                        proto: 6,
                        user_list,
                        is_internal: true,
                        refused_logins,
                    }),
                );
                keys.push(events.put_event(&event).unwrap());
            }
        }
    }
    for (filter, positions) in [
        ("detectionModels: [FTP_BRUTE_FORCE]", vec![0, 1, 2, 3, 4, 5]),
        (r#"userNames: ["alice"]"#, vec![0, 2, 4]),
        (r#"userNames: ["bob"]"#, vec![1, 3, 5]),
        (r#"userNames: ["carol"]"#, vec![]),
        (r#"keywords: ["300", "18446744073709551615"]"#, vec![]),
        (
            r#"userNames: ["alice"], destinationPorts: [{ start: 21, end: 21 }], protocols: [6]"#,
            vec![0, 2, 4],
        ),
        (
            r#"userNames: ["bob"], destinationPorts: [{ start: 21, end: 21 }]"#,
            vec![],
        ),
        ("protocols: [17]", vec![]),
    ] {
        let result = schema
            .execute_as_system_admin(&format!(
                "{{ eventList(filter: {{ {filter} }}) {{ edges {{ cursor }} totalCount }} }}"
            ))
            .await;
        assert!(result.errors.is_empty(), "{filter}: {:?}", result.errors);
        let expected: Vec<_> = positions
            .iter()
            .map(|position| json!({ "cursor": keys.get(*position).unwrap().to_string() }))
            .collect();
        assert_eq!(
            result.data.into_json().unwrap()["eventList"],
            json!({ "edges": expected, "totalCount": positions.len().to_string() }),
            "{filter}",
        );
    }
}

/// Reads all pages of `filter`, two events at a time, and returns the cursors
/// in the order read.
async fn pages(schema: &TestSchema, filter: &str, forward: bool) -> Vec<Vec<String>> {
    let mut pages: Vec<Vec<String>> = Vec::new();
    loop {
        let (size, position, more) = if forward {
            ("first", "after", "hasNextPage")
        } else {
            ("last", "before", "hasPreviousPage")
        };
        let cursor = pages.last().map_or(String::new(), |page| {
            let cursor = if forward { page.last() } else { page.first() };
            format!(r#", {position}: "{}""#, cursor.expect("a page with events"))
        });
        let query = format!(
            "{{ eventList(filter: {{ {filter} }}, {size}: 2{cursor}) {{
                edges {{ cursor }} pageInfo {{ {more} }} }} }}"
        );
        let res = schema.execute_as_system_admin(&query).await;
        assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        pages.push(
            data["eventList"]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .map(|edge| edge["cursor"].as_str().unwrap().to_string())
                .collect(),
        );
        assert!(pages.len() < 10, "{query}");
        if data["eventList"]["pageInfo"][more] == false {
            return pages;
        }
    }
}

#[tokio::test]
async fn paging_returns_every_matching_event_once() {
    let schema = TestSchema::new().await;
    let mut keys = seed(&schema);
    // A second round of the same events, later in time.
    {
        let store = schema.store();
        let db = store.events();
        let again: Vec<_> = db
            .iter_forward()
            .map(|item| item.unwrap().1.event().clone())
            .collect();
        for mut event in again {
            event.time += jiff::SignedDuration::from_secs(100);
            keys.push(db.put_event(&event).unwrap());
        }
    }
    // Each filter with the positions, in one round, of the events it selects.
    for (filter, selected) in [
        (r#"keywords: ["example.com"]"#, vec![0, 1, 3]),
        (r#"hostnames: ["portal.example.com"]"#, vec![0, 1]),
        (r#"userNames: ["alice"]"#, vec![0, 1, 4]),
    ] {
        let expected: Vec<String> = [0, 6]
            .iter()
            .flat_map(|round| selected.iter().map(move |position| round + position))
            .map(|position| keys[position].to_string())
            .collect();
        // The last page is full, so only a correct flag ends the reading.
        assert_eq!(expected.len() % 2, 0);

        let forward = pages(&schema, filter, true).await;
        assert_eq!(forward.len(), expected.len() / 2, "{filter}");
        assert_eq!(forward.concat(), expected, "{filter}");

        let mut backward = pages(&schema, filter, false).await;
        assert_eq!(backward.len(), expected.len() / 2, "{filter}");
        backward.reverse();
        assert_eq!(backward.concat(), expected, "{filter}");
    }
}

#[tokio::test]
async fn unsupported_conditions_are_refused_by_every_query() {
    let schema = TestSchema::new().await;
    // An open range and an empty one, both without any stored event.
    let ranges = [
        ranged(""),
        format!(r#"start: "{0}", end: "{0}", "#, at(0)),
        String::new(),
    ];
    for field in ["userIds", "userDepartments", "os", "devices"] {
        for value in ["[]", r#"["1"]"#] {
            for range in &ranges {
                for (name, query) in queries(&format!("{range}{field}: {value}")) {
                    let res = schema.execute_as_system_admin(&query).await;
                    assert_eq!(res.errors.len(), 1, "{query}");
                    assert_eq!(
                        res.errors[0].message,
                        format!("not supported in an event filter: `{field}`"),
                        "{name}"
                    );
                }
            }
        }
    }

    let res = schema
        .execute_as_system_admin(
            r#"{ eventList(filter: { os: ["1"], userIds: [], devices: null }) { totalCount } }"#,
        )
        .await;
    assert_eq!(
        res.errors[0].message,
        "not supported in an event filter: `userIds`, `os`"
    );
}

/// The conditions select no event outside the caller's customers.
#[tokio::test]
async fn the_conditions_keep_the_customer_scope() {
    let schema = TestSchema::new().await;
    let keys = seed(&schema);
    // The same events of the same sensor, stored for another customer.
    {
        let store = schema.store();
        let db = store.events();
        let others: Vec<_> = db
            .iter_forward()
            .map(|item| item.unwrap().1.event().clone())
            .collect();
        for event in others {
            db.put_event_of(2, &event).unwrap();
        }
    }
    for (filter, selected) in [
        ("", vec![0, 1, 2, 3, 4, 5]),
        (r#"keywords: ["example.com"]"#, vec![0, 1, 3]),
        (r#"hostnames: ["portal.example.com"]"#, vec![0, 1]),
        (r#"userNames: ["alice"]"#, vec![0, 1, 4]),
    ] {
        let query = format!(
            "{{ eventList(filter: {{ {filter} }}) {{ edges {{ cursor }} totalCount }}
                eventCountsByDetectionModel(filter: {{ {filter} }}, first: 10) {{ counts }} }}"
        );
        let expected: Vec<_> = selected
            .iter()
            .map(|&position: &usize| json!({ "cursor": keys[position].to_string() }))
            .collect();
        let count = |data: &Value| -> u64 {
            data["eventCountsByDetectionModel"]["counts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|count| count.as_u64().unwrap())
                .sum()
        };

        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![1]))
            .await;
        assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        assert_eq!(data["eventList"]["edges"], json!(expected), "{filter}");
        assert_eq!(
            data["eventList"]["totalCount"],
            expected.len().to_string(),
            "{filter}"
        );
        assert_eq!(count(&data), u64::try_from(expected.len()).unwrap());

        let res = schema.execute_as_system_admin(&query).await;
        let data = res.data.into_json().unwrap();
        assert_eq!(
            data["eventList"]["totalCount"],
            (2 * expected.len()).to_string(),
            "{filter}"
        );
    }
}

#[tokio::test]
async fn pipe_substrings_are_keywords_but_not_hostnames_or_user_names() {
    let schema = TestSchema::new().await;
    let body = raw_event::DceRpc {
        pipe: r"\host\pipe\UniquePipeName".into(),
        ..zero_body()
    };
    schema
        .store()
        .events()
        .put_event(&raw_event(
            at(0),
            SENSOR1_EVENT_SENSOR,
            RawEventKind::DceRpc,
            RawEventBody::DceRpc(body),
            Detail::NonBrowser,
        ))
        .unwrap();
    for (condition, count) in [("keywords", "1"), ("hostnames", "0"), ("userNames", "0")] {
        let response = schema
            .execute_as_system_admin(&format!(
                "{{eventList(filter:{{{condition}:[\"iquepipe\"]}}){{totalCount}}}}"
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()["eventList"]["totalCount"],
            count
        );
    }
}
