//! The conditions of `EventListFilterInput` on the traffic of an event:
//! `destinationPorts`, `protocols`, `vlans` and `channels`.

use review_database::{ChannelFields, ChannelMember, ChannelSegment};
use review_protocol::types::{
    DetectionOrigin, FtpBruteForceDetail, PrimarySubject, RawEventBody, RawEventKind, ThreatRole,
    raw_event::{self, CaptureOrigin},
};
use serde_json::{Value, json};

use super::{
    text_conditions::{answers, answers_to, at, queries, zero_body},
    *,
};
use crate::graphql::{
    event_test_support::{conn_body, dns_body, raw_event, subject_event},
    logging_test_support::CapturedEvents,
    store_failure::test_support::{assert_fixed_answer, assert_store_failure},
    time_series_generation_test_support::{insert_generator_node, sensor_name},
};

const HOST_A: &str = "a.example.com";
const HOST_B: &str = "b.example.com";
const PORT: &str = "0000:3b:00.0";
const CUSTOMER_A: u32 = 1;
const CUSTOMER_B: u32 = 2;
/// A customer that nothing but its channels names.
const CUSTOMER_C: u32 = 3;

fn origin(input_port: &str, channel_vlan: Option<u16>, vlan: Option<u16>) -> CaptureOrigin {
    CaptureOrigin {
        input_port: input_port.to_string(),
        channel_vlan,
        vlan,
    }
}

fn member(sensor: &str, input_port: &str, channel_vlan: Option<u16>) -> ChannelMember {
    ChannelMember {
        sensor: sensor.to_string(),
        input_port: input_port.to_string(),
        channel_vlan,
    }
}

fn fields(name: &str, members: &[ChannelMember]) -> ChannelFields {
    ChannelFields {
        name: name.to_string(),
        segment: ChannelSegment::Unspecified,
        members: members.to_vec(),
        store_all: None,
    }
}

fn add_channel(schema: &TestSchema, customer: u32, name: &str, members: &[ChannelMember]) -> u32 {
    schema
        .store()
        .channels_map()
        .add(customer, &fields(name, members))
        .unwrap()
}

/// Stores one event of each of these raw event kinds, all of `HOST_A`'s
/// sensor.
fn seed(schema: &TestSchema) {
    let orig = "10.0.0.1".parse().unwrap();
    let resp = "10.0.0.2".parse().unwrap();
    let sensor = sensor_name(HOST_A);

    let mut http: raw_event::Http = zero_body();
    http.orig_addr = orig;
    http.resp_addr = resp;
    http.resp_port = 443;
    http.proto = 6;
    http.user_agent = "curl/8".to_string();
    http.origin = origin(PORT, Some(100), Some(10));
    let mut dns = dns_body(orig, resp);
    dns.origin = origin(PORT, None, Some(20));
    let mut icmp: raw_event::Icmp = zero_body();
    icmp.proto = 1;
    icmp.origin = origin(PORT, Some(100), None);
    let mut icmp6: raw_event::Conn = conn_body(orig, resp);
    icmp6.resp_port = 0;
    icmp6.proto = 58;
    icmp6.origin = origin("", None, Some(0));
    let mut arp: raw_event::Arp = zero_body();
    arp.origin = origin(PORT, Some(200), Some(10));
    let mut netflow: raw_event::Netflow5 = zero_body();
    netflow.dst_port = 444;
    netflow.prot = 6;
    let mut connect: raw_event::NetworkConnect = zero_body();
    connect.destination_port = 65535;
    connect.protocol = "UDP".to_string();

    let mut events: Vec<_> = [
        (RawEventKind::Http, RawEventBody::Http(http)),
        (RawEventKind::Dns, RawEventBody::Dns(dns)),
        (RawEventKind::Icmp, RawEventBody::Icmp(icmp)),
        (RawEventKind::Conn, RawEventBody::Conn(icmp6)),
        (RawEventKind::Arp, RawEventBody::Arp(arp)),
        (RawEventKind::Netflow5, RawEventBody::Netflow5(netflow)),
        (
            RawEventKind::NetworkConnect,
            RawEventBody::NetworkConnect(connect),
        ),
        (
            RawEventKind::ProcessCreate,
            RawEventBody::ProcessCreate(zero_body()),
        ),
    ]
    .into_iter()
    .map(|(kind, body)| raw_event(at(0), &sensor, kind, body, Detail::NonBrowser))
    .collect();
    // Events about a subject, told apart by the kind of raw events they
    // cover, whose detail holds a port and a protocol.
    events.extend(
        [
            (RawEventKind::Tls, Some(Some(100))),
            (RawEventKind::Ssh, Some(None)),
            (RawEventKind::Ftp, None),
        ]
        .map(|(kind, channel_vlan)| {
            let mut event = subject_event(
                at(0),
                Some(&sensor),
                PrimarySubject::Host {
                    ip: orig,
                    role: ThreatRole::Actor,
                },
                Vec::new(),
                Detail::FtpBruteForce(FtpBruteForceDetail {
                    resp_port: 443,
                    proto: 6,
                    user_list: Vec::new(),
                    is_internal: true,
                    refused_logins: 300,
                }),
            );
            event.raw_event_kind = kind;
            event.origin = channel_vlan.map(|channel_vlan| DetectionOrigin {
                input_port: PORT.to_string(),
                channel_vlan,
            });
            event
        }),
    );
    let store = schema.store();
    let db = store.events();
    for (mut event, second) in events.into_iter().zip((0..6).cycle()) {
        event.time = at(second);
        if let review_protocol::types::Target::RawEvent { time, .. } = &mut event.target {
            *time = at(second);
        }
        db.put_event(&event).unwrap();
    }
}

/// A schema with a sensor node of each of two customers.
async fn schema() -> TestSchema {
    let schema = TestSchema::new().await;
    insert_generator_node(&schema.store(), HOST_A, CUSTOMER_A);
    insert_generator_node(&schema.store(), HOST_B, CUSTOMER_B);
    schema
}

/// Every query answers a condition as it answers the listing of the raw event
/// kinds the condition selects.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn every_query_applies_the_conditions() {
    let schema = schema().await;
    seed(&schema);
    let sensor = sensor_name(HOST_A);
    let tagged = add_channel(
        &schema,
        CUSTOMER_A,
        "tagged",
        &[member(&sensor, PORT, Some(100))],
    );
    let untagged = add_channel(
        &schema,
        CUSTOMER_A,
        "untagged",
        &[member(&sensor, PORT, None)],
    );
    let mixed = add_channel(
        &schema,
        CUSTOMER_A,
        "mixed",
        &[
            member(&sensor, "", None),
            member(&sensor, PORT, Some(200)),
            member(&sensor_name(HOST_B), PORT, Some(300)),
        ],
    );
    let empty = add_channel(&schema, CUSTOMER_A, "empty", &[]);
    let removed = add_channel(
        &schema,
        CUSTOMER_A,
        "removed",
        &[member(&sensor, PORT, Some(4))],
    );
    schema
        .store()
        .channels_map()
        .remove(CUSTOMER_A, removed)
        .unwrap();
    let res = schema
        .execute_as_system_admin(
            r#"mutation { insertNetwork(name: "n", description: "",
                networks: { hosts: [], networks: ["10.0.0.0/8"], ranges: [] }) }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    let all_kinds = "HTTP, DNS, ICMP, CONN, ARP, NETFLOW_5, NETWORK_CONNECT, PROCESS_CREATE, \
                     TLS, SSH, FTP";
    for (filter, kinds) in [
        // Both ends of a range are included, and a range can be one port.
        (
            "destinationPorts: [{ start: 443, end: 443 }]".to_string(),
            "HTTP",
        ),
        (
            "destinationPorts: [{ start: 443, end: 444 }]".to_string(),
            "HTTP, NETFLOW_5",
        ),
        (
            "destinationPorts: [{ start: 54, end: 442 }]".to_string(),
            "",
        ),
        (
            "destinationPorts: [{ start: 0, end: 0 }, { start: 65535, end: 65535 }]".to_string(),
            "CONN, NETWORK_CONNECT",
        ),
        (
            "destinationPorts: [{ start: 0, end: 65535 }]".to_string(),
            "HTTP, DNS, CONN, NETFLOW_5, NETWORK_CONNECT",
        ),
        ("destinationPorts: []".to_string(), ""),
        ("protocols: [6]".to_string(), "HTTP, NETFLOW_5"),
        ("protocols: [17]".to_string(), "DNS, NETWORK_CONNECT"),
        ("protocols: [1, 58]".to_string(), "ICMP, CONN"),
        ("protocols: [0, 255]".to_string(), ""),
        ("protocols: []".to_string(), ""),
        ("vlans: [10]".to_string(), "HTTP, ARP"),
        ("vlans: [20, 0]".to_string(), "DNS, CONN"),
        // The tag of a channel is not the VLAN of the original network.
        ("vlans: [100, 200]".to_string(), ""),
        ("vlans: []".to_string(), ""),
        (format!("channels: [{tagged}]"), "HTTP, ICMP, TLS"),
        (format!("channels: [\"{untagged}\"]"), "DNS, SSH"),
        (format!("channels: [{mixed}]"), "CONN, ARP"),
        (
            format!("channels: [{tagged}, {empty}, {removed}, {untagged}, 999, {tagged}]"),
            "HTTP, ICMP, TLS, DNS, SSH",
        ),
        (format!("channels: [{empty}]"), ""),
        (format!("channels: [{removed}]"), ""),
        ("channels: [999]".to_string(), ""),
        // A number no channel can have.
        ("channels: [99999999999]".to_string(), ""),
        ("channels: []".to_string(), ""),
        // The conditions combine with each other and with the others by AND.
        (
            "destinationPorts: [{ start: 1, end: 65535 }], protocols: [6]".to_string(),
            "HTTP, NETFLOW_5",
        ),
        (
            format!(
                "destinationPorts: [{{ start: 443, end: 443 }}], protocols: [6], vlans: [10],
                 channels: [{tagged}], keywords: [\"CURL\"]"
            ),
            "HTTP",
        ),
        (format!("channels: [{tagged}], keywords: [\"none\"]"), ""),
        (
            format!("channels: [{tagged}], detectionModels: [FTP_BRUTE_FORCE]"),
            "TLS",
        ),
        (format!("channels: [{tagged}], vlans: [20]"), ""),
        (format!("channels: [{tagged}], protocols: []"), ""),
        ("protocols: [17], rawEventKinds: [DNS]".to_string(), "DNS"),
        // Null is no condition.
        (
            "destinationPorts: null, protocols: null, vlans: null, channels: null".to_string(),
            all_kinds,
        ),
        ("protocols: null, vlans: [10]".to_string(), "HTTP, ARP"),
    ] {
        let answered = answers(&schema, &filter).await;
        let count = kinds.split(", ").filter(|kind| !kind.is_empty()).count();
        assert_eq!(
            answered[0].1["totalCount"],
            count.to_string(),
            "{filter}: {answered:?}"
        );
        assert_eq!(
            answered,
            answers(&schema, &format!("rawEventKinds: [{kinds}]")).await,
            "{filter}"
        );
    }
}

#[tokio::test]
async fn values_out_of_range_are_refused() {
    let schema = schema().await;
    seed(&schema);
    for filter in [
        "destinationPorts: [{ start: -1, end: 5 }]",
        "destinationPorts: [{ start: 5, end: 65536 }]",
        "destinationPorts: [{ start: 1, end: 2 }, { start: 5, end: 4 }]",
        "protocols: [256]",
        "protocols: [6, -1]",
        "vlans: [65536]",
        "vlans: [-1]",
        r#"channels: ["web"]"#,
        r#"channels: ["1", ""]"#,
    ] {
        for query in [
            format!("{{ eventList(filter: {{ {filter} }}) {{ totalCount }} }}"),
            format!(
                "{{ eventCountsByDetectionModel(filter: {{ {filter} }}, first: 1) {{ counts }} }}"
            ),
        ] {
            let res = schema.execute_as_system_admin(&query).await;
            assert_eq!(res.errors.len(), 1, "{query}");
        }
    }
    let res = schema
        .execute_as_system_admin(
            "{ eventList(filter: { destinationPorts: [{ start: 5, end: 4 }] }) { totalCount } }",
        )
        .await;
    assert_eq!(
        res.errors[0].message,
        "invalid port range: start 5 is after end 4"
    );
}

/// Returns the sensors of the events a caller of `role`, scoped to
/// `customers`, gets with `filter`.
async fn sensors(
    schema: &TestSchema,
    role: Role,
    customers: Option<Vec<u32>>,
    filter: &str,
) -> Value {
    let query = format!(
        "{{ eventList(filter: {{ {filter} }}) {{ edges {{ node {{ sensor }} }} totalCount }} }}"
    );
    let res = if role == Role::SystemAdministrator {
        schema.execute_as_system_admin(&query).await
    } else {
        schema.execute_as_scoped_user(&query, role, customers).await
    };
    assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["eventList"]["edges"].as_array().unwrap();
    assert_eq!(data["eventList"]["totalCount"], edges.len().to_string());
    edges
        .iter()
        .map(|edge| edge["node"]["sensor"].clone())
        .collect()
}

/// Stores a detection about a connection on `PORT`, tagged 100, of `sensor`
/// at `time`, for `customer`.
fn put_tagged(schema: &TestSchema, time: Timestamp, sensor: &str, customer: u32) {
    let mut conn = conn_body("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
    conn.origin = origin(PORT, Some(100), None);
    let event = raw_event(
        time,
        sensor,
        RawEventKind::Conn,
        RawEventBody::Conn(conn),
        Detail::TorExitNode,
    );
    schema
        .store()
        .events()
        .put_event_of(customer, &event)
        .unwrap();
}

#[tokio::test]
async fn channels_are_those_of_the_callers_customers() {
    let schema = schema().await;
    let (a, b) = (sensor_name(HOST_A), sensor_name(HOST_B));
    put_tagged(&schema, at(0), &a, CUSTOMER_A);
    put_tagged(&schema, at(1), &b, CUSTOMER_B);
    let of_a = add_channel(&schema, CUSTOMER_A, "x", &[member(&a, PORT, Some(100))]);
    let of_b = add_channel(&schema, CUSTOMER_B, "x", &[member(&b, PORT, Some(100))]);
    // Another channel of customer A names the sensor of customer B, which it
    // had before, and one of customer B names that of customer A.
    let moved_b = add_channel(&schema, CUSTOMER_A, "old", &[member(&b, PORT, Some(100))]);
    let moved_a = add_channel(&schema, CUSTOMER_B, "old", &[member(&a, PORT, Some(100))]);

    let every = format!("channels: [{of_a}, {of_b}, {moved_a}, {moved_b}]");
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for (customers, filter, expected) in [
            (vec![CUSTOMER_A], format!("channels: [{of_a}]"), json!([a])),
            // Of another customer, though the sensor is the caller's own.
            (
                vec![CUSTOMER_A],
                format!("channels: [{moved_a}]"),
                json!([]),
            ),
            (vec![CUSTOMER_A], format!("channels: [{of_b}]"), json!([])),
            (vec![CUSTOMER_A], "channels: [999]".to_string(), json!([])),
            // Of the caller, but the only event of the sensor is not.
            (
                vec![CUSTOMER_A],
                format!("channels: [{moved_b}]"),
                json!([]),
            ),
            (vec![CUSTOMER_A], every.clone(), json!([a])),
            (vec![CUSTOMER_B], every.clone(), json!([b])),
            (vec![CUSTOMER_A, CUSTOMER_B], every.clone(), json!([a, b])),
            (vec![], every.clone(), json!([])),
        ] {
            assert_eq!(
                sensors(&schema, role, Some(customers.clone()), &filter).await,
                expected,
                "{role:?} {customers:?} {filter}"
            );
        }
    }
    let admin = Role::SystemAdministrator;
    for (filter, expected) in [
        (format!("channels: [{of_a}]"), json!([a])),
        (format!("channels: [{moved_a}]"), json!([a])),
        (format!("channels: [{of_b}]"), json!([b])),
        (every, json!([a, b])),
    ] {
        assert_eq!(sensors(&schema, admin, None, &filter).await, expected);
    }
}

/// A channel with a sensor that belongs to another customer now selects the
/// events stored for the caller's customer, and none of the other one's.
#[tokio::test]
async fn a_channel_selects_by_the_stored_customer_after_a_sensor_moved() {
    let schema = schema().await;
    let moved = sensor_name(HOST_B);
    put_tagged(&schema, at(0), &moved, CUSTOMER_A);
    put_tagged(&schema, at(1), &moved, CUSTOMER_B);
    put_tagged(&schema, at(2), &moved, CUSTOMER_B);
    let members = [member(&moved, PORT, Some(100))];
    let of_a = add_channel(&schema, CUSTOMER_A, "x", &members);
    let of_b = add_channel(&schema, CUSTOMER_B, "x", &members);
    let role = Role::SecurityMonitor;
    for (customers, channel, count) in [
        (vec![CUSTOMER_A], of_a, 1),
        (vec![CUSTOMER_A], of_b, 0),
        (vec![CUSTOMER_B], of_b, 2),
        (vec![CUSTOMER_B], of_a, 0),
        (vec![CUSTOMER_A, CUSTOMER_B], of_a, 3),
    ] {
        let filter = format!("channels: [{channel}]");
        assert_eq!(
            sensors(&schema, role, Some(customers.clone()), &filter).await,
            json!(vec![&moved; count]),
            "{customers:?} {filter}"
        );
    }
    // The customers of the filter choose among the events of the channel.
    let filter = format!("channels: [{of_a}], customers: [{CUSTOMER_B}]");
    assert_eq!(
        sensors(&schema, Role::SystemAdministrator, None, &filter).await,
        json!([moved, moved])
    );
}

#[tokio::test]
async fn an_edited_channel_filters_by_its_new_members() {
    let schema = schema().await;
    let (a, b) = (sensor_name(HOST_A), sensor_name(HOST_B));
    put_tagged(&schema, at(0), &a, CUSTOMER_A);
    put_tagged(&schema, at(1), &b, CUSTOMER_B);
    let id = add_channel(&schema, CUSTOMER_A, "x", &[member(&a, PORT, Some(100))]);
    let filter = format!("channels: [{id}]");
    let admin = Role::SystemAdministrator;
    assert_eq!(sensors(&schema, admin, None, &filter).await, json!([a]));
    for (new, expected) in [
        (member(&b, PORT, Some(100)), json!([b])),
        (member(&a, PORT, Some(101)), json!([])),
        (member(&a, PORT, None), json!([])),
        (member(&a, "", Some(100)), json!([])),
        (member(&a, PORT, Some(100)), json!([a])),
    ] {
        {
            let store = schema.store();
            let map = store.channels_map();
            let old = map.get(CUSTOMER_A, id).unwrap().unwrap();
            map.update(CUSTOMER_A, &old, &fields("x", &[new])).unwrap();
        }
        assert_eq!(sensors(&schema, admin, None, &filter).await, expected);
    }
}

/// Asserts that with the channels `ids`, every query answers a caller of `role`
/// limited to customer A by the events of the seconds `of_a`, and one limited to
/// both customers by those of `of_both`.
///
/// The event of second 1 is that of `HOST_B`'s sensor, and any other is of
/// `HOST_A`'s.
async fn assert_channels_select(
    schema: &TestSchema,
    role: Role,
    ids: &[u32],
    of_a: &[i64],
    of_both: &[i64],
) {
    let filter = format!("channels: {ids:?}");
    for (customers, seconds) in [
        (vec![CUSTOMER_A], of_a),
        (vec![CUSTOMER_A, CUSTOMER_B], of_both),
    ] {
        let context = format!("{role:?} {customers:?} {filter}");
        let expected: Vec<String> = seconds
            .iter()
            .map(|second| sensor_name(if *second == 1 { HOST_B } else { HOST_A }))
            .collect();
        let found = sensors(schema, role, Some(customers.clone()), &filter).await;
        assert_eq!(found, json!(expected), "{context}");
        for (name, answer) in answers_to(schema, role, Some(customers), &filter).await {
            let rows = || answer.as_array().unwrap().iter();
            match name {
                "eventList" => {
                    assert_eq!(answer["totalCount"], seconds.len().to_string(), "{context}");
                }
                "eventFrequencySeries" => {
                    let series: Vec<_> = rows().map(|count| count.as_u64().unwrap()).collect();
                    let expected: Vec<_> = (0..6)
                        .map(|second| u64::from(seconds.contains(&second)))
                        .collect();
                    assert_eq!(series, expected, "{context}");
                }
                // Each event counts under one value here.
                "eventCountsByCategory"
                | "eventCountsByDetectionModel"
                | "eventCountsByNetwork"
                | "eventCountsByOriginatorIpAddress"
                | "eventCountsByResponderIpAddress"
                | "eventCountsByIpAddressPair" => {
                    let count: usize = rows()
                        .map(|row| row[1].as_str().unwrap().trim_matches('"'))
                        .map(|count| count.parse::<usize>().unwrap())
                        .sum();
                    assert_eq!(count, seconds.len(), "{context} {name}: {answer}");
                }
                _ => assert_eq!(
                    rows().next().is_none(),
                    seconds.is_empty(),
                    "{context} {name}: {answer}"
                ),
            }
        }
    }
}

/// A caller limited to customers finds a channel under these customers only, and
/// as it is when the query runs.
#[tokio::test]
async fn a_limited_caller_filters_by_the_channels_as_they_are_now() {
    let (a, b) = (sensor_name(HOST_A), sensor_name(HOST_B));
    let tagged = |sensor: &str| member(sensor, PORT, Some(100));
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        let schema = schema().await;
        let res = schema
            .execute_as_system_admin(
                r#"mutation { insertNetwork(name: "n", description: "",
                    networks: { hosts: [], networks: ["10.0.0.0/8"], ranges: [] }) }"#,
            )
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        put_tagged(&schema, at(0), &a, CUSTOMER_A);
        put_tagged(&schema, at(1), &b, CUSTOMER_B);
        let mut conn = conn_body("10.0.0.3".parse().unwrap(), "10.0.0.4".parse().unwrap());
        conn.origin = origin(PORT, None, None);
        let untagged = raw_event(
            at(2),
            &a,
            RawEventKind::Conn,
            RawEventBody::Conn(conn),
            Detail::TorExitNode,
        );
        schema
            .store()
            .events()
            .put_event_of(CUSTOMER_A, &untagged)
            .unwrap();
        let edited = add_channel(&schema, CUSTOMER_A, "edited", &[tagged(&a)]);
        let empty = add_channel(&schema, CUSTOMER_A, "empty", &[]);
        let of_b = add_channel(&schema, CUSTOMER_B, "x", &[tagged(&b)]);

        // One without members adds nothing, alone and beside others.
        assert_channels_select(&schema, role, &[empty], &[], &[]).await;
        assert_channels_select(&schema, role, &[empty, edited, of_b], &[0], &[0, 1]).await;

        // An edit counts for the events stored before it, too. A member with a sensor
        // of another customer shows nothing of that one to a caller who is limited to
        // the customer of the channel.
        for (members, of_a, of_both) in [
            (vec![member(&a, PORT, None)], &[2][..], &[2][..]),
            (vec![member(&a, "", Some(100))], &[], &[]),
            (vec![], &[], &[]),
            (vec![tagged(&b)], &[], &[1]),
            (vec![tagged(&a), member(&a, PORT, None)], &[0, 2], &[0, 2]),
        ] {
            {
                let store = schema.store();
                let channels = store.channels_map();
                let old = channels.get(CUSTOMER_A, edited).unwrap().unwrap();
                channels
                    .update(CUSTOMER_A, &old, &fields("edited", &members))
                    .unwrap();
            }
            assert_channels_select(&schema, role, &[edited], of_a, of_both).await;
        }

        // A removed one is an ID like any that was never given.
        schema
            .store()
            .channels_map()
            .remove(CUSTOMER_A, edited)
            .unwrap();
        assert_channels_select(&schema, role, &[edited], &[], &[]).await;
        assert_channels_select(&schema, role, &[edited, of_b], &[], &[1]).await;
    }
}

/// An administrator's channels are found also under a customer without a
/// node, whatever else names the customer and whatever the time range is.
#[tokio::test]
async fn an_administrator_finds_the_channels_of_a_customer_without_a_node() {
    let schema = TestSchema::new().await;
    let admin = Role::SystemAdministrator;
    let gone = sensor_name(HOST_A);
    put_tagged(&schema, at(0), &gone, CUSTOMER_A);
    put_tagged(&schema, at(1), &gone, CUSTOMER_B);
    let stored = add_channel(&schema, CUSTOMER_A, "x", &[member(&gone, PORT, Some(100))]);
    let other = add_channel(&schema, CUSTOMER_B, "x", &[member(&gone, "", None)]);

    for filter in [
        format!("channels: [{stored}]"),
        format!("channels: [{other}, {stored}, 999]"),
    ] {
        assert_eq!(
            sensors(&schema, admin, None, &filter).await,
            json!([gone, gone]),
            "{filter}"
        );
    }
    // No event of customer A is in the range, and nothing else names it.
    let later = format!("start: \"{}\", channels: [{stored}]", at(1));
    assert_eq!(sensors(&schema, admin, None, &later).await, json!([gone]));
    // A time range without any time has no event to select.
    let empty = format!("start: \"{0}\", end: \"{0}\", channels: [{stored}]", at(0));
    assert_eq!(sensors(&schema, admin, None, &empty).await, json!([]));
    // Networks and network lists of the customer make no difference.
    for mutation in [
        r#"replaceCustomerNetworks(customerId: "1", revision: "1", networks: [])"#,
        r#"removeCustomerNetworks(customerId: "1")"#,
        r#"replaceNetworkLists(customerId: "1", revision: "1", exclusionList: [], watchlist: [])"#,
        r#"removeNetworkLists(customerId: "1")"#,
    ] {
        let res = schema
            .execute_as_system_admin(&format!("mutation {{ {mutation} }}"))
            .await;
        assert!(res.errors.is_empty(), "{mutation}: {:?}", res.errors);
        assert_eq!(
            sensors(&schema, admin, None, &later).await,
            json!([gone]),
            "{mutation}"
        );
    }
}

/// An administrator's channels are found under a customer that only the draft
/// profile of a node names, and also before that node exists.
#[tokio::test]
async fn an_administrator_finds_the_channels_of_a_customer_with_a_draft_node() {
    let schema = TestSchema::new().await;
    let sensor = sensor_name(HOST_A);
    put_tagged(&schema, at(0), &sensor, CUSTOMER_B);
    let id = add_channel(
        &schema,
        CUSTOMER_A,
        "x",
        &[member(&sensor, PORT, Some(100))],
    );
    let filter = format!("channels: [{id}]");
    let admin = Role::SystemAdministrator;
    assert_eq!(
        sensors(&schema, admin, None, &filter).await,
        json!([sensor])
    );
    let node = review_database::Node {
        id: u32::MAX,
        name: HOST_A.to_string(),
        name_draft: Some(HOST_A.to_string()),
        host_address: None,
        profile: None,
        profile_draft: Some(review_database::NodeProfile {
            customer_id: CUSTOMER_A,
            description: String::new(),
            hostname: HOST_A.to_string(),
        }),
        agents: vec![],
        external_services: vec![],
        creation_time: Timestamp::UNIX_EPOCH,
    };
    schema.store().node_map().put(&node).unwrap();
    assert_eq!(
        sensors(&schema, admin, None, &filter).await,
        json!([sensor])
    );
}

/// An event record that cannot be decoded has no effect on which channels are
/// found.
#[tokio::test]
async fn an_undecodable_record_does_not_hide_a_channel() {
    let schema = undecodable_event_store().await;
    let gone = sensor_name(HOST_A);
    put_tagged(&schema, at(0), &gone, CUSTOMER_A);
    let id = add_channel(&schema, CUSTOMER_A, "x", &[member(&gone, PORT, Some(100))]);
    let filter = format!("channels: [{id}]");
    assert_eq!(
        sensors(&schema, Role::SystemAdministrator, None, &filter).await,
        json!([gone])
    );
}

/// In every query, an administrator's channel selects the same events whether
/// its customer has a node and events or nothing but the channel, and an ID that
/// no channel has adds nothing.
#[tokio::test]
async fn every_query_finds_the_channel_of_a_customer_with_nothing_else() {
    let schema = schema().await;
    let res = schema
        .execute_as_system_admin(
            r#"mutation { insertNetwork(name: "n", description: "",
                networks: { hosts: [], networks: ["10.0.0.0/8"], ranges: [] }) }"#,
        )
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let a = sensor_name(HOST_A);
    put_tagged(&schema, at(0), &a, CUSTOMER_A);
    let members = [member(&a, PORT, Some(100))];
    let of_a = add_channel(&schema, CUSTOMER_A, "x", &members);
    let of_c = add_channel(&schema, CUSTOMER_C, "x", &members);
    let removed = add_channel(&schema, CUSTOMER_C, "removed", &members[..0]);
    schema
        .store()
        .channels_map()
        .remove(CUSTOMER_C, removed)
        .unwrap();

    let expected = answers(&schema, &format!("channels: [{of_a}]")).await;
    let nothing = answers(&schema, "channels: []").await;
    for ((name, some), (_, none)) in expected.iter().zip(&nothing) {
        assert_ne!(some, none, "{name}");
    }
    for (ids, expected) in [
        (vec![of_c], &expected),
        (vec![999, of_c, removed], &expected),
        (vec![999], &nothing),
        (vec![removed], &nothing),
    ] {
        let filter = format!("channels: {ids:?}");
        assert_eq!(&answers(&schema, &filter).await, expected, "{filter}");
    }
}

/// The search for a channel reads no event, even for an ID no channel has: the
/// one record is read by the listing alone.
#[tokio::test]
async fn no_event_is_read_to_find_a_channel() {
    if CapturedEvents::run_isolated(module_path!(), "no_event_is_read_to_find_a_channel") {
        return;
    }
    let schema = undecodable_event_store().await;
    let id = add_channel(&schema, CUSTOMER_C, "x", &[]);
    for filter in [String::new(), format!("channels: [{id}, 999]")] {
        let (events, _guard) = CapturedEvents::start();
        let res = schema
            .execute_as_system_admin(&format!(
                "{{ eventList(filter: {{ {filter} }}) {{ edges {{ cursor }} }} }}"
            ))
            .await;
        assert!(res.errors.is_empty(), "{filter}: {:?}", res.errors);
        let reads = events
            .messages()
            .iter()
            .filter(|message| message.starts_with("Invalid event"))
            .count();
        assert_eq!(reads, 1, "{filter}");
    }
}

/// A schema whose `channels` table has a row for customer B that cannot be
/// decoded.
async fn undecodable_channels_store() -> TestSchema {
    const STATES_DIRECTORY: &str = "states.db";
    const CHANNELS_COLUMN_FAMILY: &str = "channels";

    let db_dir = tempfile::tempdir().unwrap();
    {
        // Match review-database's layout, and close the raw database before
        // Store opens it and creates the remaining tables.
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let db = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_cf(
            &options,
            db_dir.path().join(STATES_DIRECTORY),
            [CHANNELS_COLUMN_FAMILY],
        )
        .unwrap();
        let channels = db.cf_handle(CHANNELS_COLUMN_FAMILY).unwrap();
        db.put_cf(channels, CUSTOMER_B.to_be_bytes(), [0xff])
            .unwrap();
    }
    TestSchema::new_in(Arc::new(crate::graphql::MockAgentManager {}), db_dir).await
}

/// A row of channels that cannot be read fails an administrator's query only if
/// a channel is not found in the other rows, and is logged once either way.
#[tokio::test]
async fn an_unreadable_row_fails_only_a_search_that_misses_a_channel() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_row_fails_only_a_search_that_misses_a_channel",
    ) {
        return;
    }
    let schema = undecodable_channels_store().await;
    let a = sensor_name(HOST_A);
    put_tagged(&schema, at(0), &a, CUSTOMER_A);
    let members = [member(&a, PORT, Some(100))];
    // The rows before and after the one that cannot be read.
    let before = add_channel(&schema, CUSTOMER_A, "x", &members);
    let after = add_channel(&schema, CUSTOMER_C, "x", &members);

    for ids in [vec![before], vec![after], vec![before, after]] {
        let filter = format!("channels: {ids:?}");
        let (events, _guard) = CapturedEvents::start();
        assert_eq!(
            sensors(&schema, Role::SystemAdministrator, None, &filter).await,
            json!([a]),
            "{filter}"
        );
        let logged = events.errors();
        assert_eq!(logged.len(), 1, "{filter}: {logged:?}");
        assert!(
            logged
                .iter()
                .all(|message| message.starts_with("cannot read the channels: ")),
            "{filter}: {logged:?}"
        );
    }
    for ids in [vec![999], vec![before, 999, after]] {
        let filter = format!("channels: {ids:?}");
        for (_, query) in queries(&filter) {
            let (events, _guard) = CapturedEvents::start();
            let res = schema.execute_as_system_admin(&query).await;
            assert_store_failure(&res.errors, &events, "cannot read the channels");
        }
    }
    // Without a channel to find, no row is read.
    let (events, _guard) = CapturedEvents::start();
    assert_eq!(
        sensors(&schema, Role::SystemAdministrator, None, "channels: []").await,
        json!([])
    );
    assert_eq!(events.errors(), [""; 0]);
}

/// A row of channels that cannot be read has no effect on a caller limited to
/// other customers, and fails the query of one who has its customer.
#[tokio::test]
async fn an_unreadable_row_of_another_customer_does_not_affect_a_limited_caller() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_unreadable_row_of_another_customer_does_not_affect_a_limited_caller",
    ) {
        return;
    }
    let schema = undecodable_channels_store().await;
    let a = sensor_name(HOST_A);
    put_tagged(&schema, at(0), &a, CUSTOMER_A);
    let members = [member(&a, PORT, Some(100))];
    let of_a = add_channel(&schema, CUSTOMER_A, "x", &members);
    let of_c = add_channel(&schema, CUSTOMER_C, "x", &members);
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        let (events, guard) = CapturedEvents::start();
        for (ids, expected) in [
            (vec![of_a], json!([a])),
            (vec![of_a, of_c, 999], json!([a])),
            // Of a customer that the caller does not have.
            (vec![of_c], json!([])),
            (vec![999], json!([])),
        ] {
            let filter = format!("channels: {ids:?}");
            assert_eq!(
                sensors(&schema, role, Some(vec![CUSTOMER_A]), &filter).await,
                expected,
                "{role:?} {filter}"
            );
        }
        assert_eq!(events.errors(), [""; 0], "{role:?}");
        drop(guard);

        let res = schema
            .execute_as_scoped_user(
                "{ eventList(filter: { channels: [999] }) { totalCount } }",
                role,
                Some(vec![CUSTOMER_A, CUSTOMER_B]),
            )
            .await;
        assert_fixed_answer(&res.errors);
    }
}
