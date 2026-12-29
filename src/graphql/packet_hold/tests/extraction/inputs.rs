use super::*;

#[tokio::test]
// Keeps the complete input matrix next to its forwarding/refusal assertions.
#[allow(clippy::too_many_lines)]
async fn full_and_minimal_starts_forward_every_value() {
    let test = ExtractionFixture::new().await;
    let channels = json!([{"inputPort": "port-α", "channelVlan": 65535}, {"inputPort": "p"}]);
    let mut r = range();
    r["hosts"] = json!([{"first": "192.0.2.0", "last": "192.0.2.255"}, {"first": "2001:db8::", "last": "2001:db8::ffff"}]);
    r["ports"] = json!([{"first": 0, "last": 65535}, {"first": 7, "last": 7}]);
    r["protocols"] = json!([0, 255]);
    r["channels"] = channels.clone();
    r["margin"] = json!("9007199254740993");
    r["matchOuter"] = json!(true);
    let mut s = session();
    s["channels"] = channels;
    s["margin"] = json!("9007199254740993");
    let mut sessions = vec![s.clone()];
    for vlan in [
        Value::Null,
        json!({}),
        json!({"channelVlan": 0}),
        json!({"vlan": 65535}),
        json!({"channelVlan": 65535, "vlan": 0}),
    ] {
        let mut s = s.clone();
        s["vlan"] = vlan;
        sessions.push(s);
    }
    let values = json!([
        extraction(A, ID1, json!({"sessions": sessions})),
        extraction(B, ID2, json!({"range": r})),
        extraction(A, ID3, json!({"range": range()}))
    ]);
    data(test.run(start(values)).await);
    let calls = test.manager.calls();
    assert_eq!(calls.len(), 3);
    for (i, call) in calls.into_iter().enumerate() {
        let ExtractionCall::Start(sensor, request) = call else {
            panic!("{call:?}")
        };
        assert_eq!(sensor, [A, B, A][i]);
        assert_eq!(request.job_id.as_u128(), u128::try_from(i + 1).unwrap());
        assert_eq!(request.max_file_bytes, u64::MAX);
        assert_eq!(request.part_bytes, (1 << 53) + 1);
        assert_eq!(
            request.time_left.as_secs(),
            u64::from(i32::MAX.unsigned_abs())
        );
        match request.conditions {
            p::PacketConditions::Sessions(s) => {
                assert_eq!(s.len(), 6);
                assert_eq!(
                    s[0].orig_addr,
                    "2001:db8::1".parse::<std::net::IpAddr>().unwrap()
                );
                assert_eq!(
                    s[0].resp_addr,
                    "192.0.2.2".parse::<std::net::IpAddr>().unwrap()
                );
                assert_eq!(
                    (s[0].orig_port, s[0].resp_port, s[0].proto),
                    (0, 65535, 255)
                );
                assert_eq!(
                    i128::from(s[0].range.start),
                    START.parse::<jiff::Timestamp>().unwrap().as_nanosecond()
                );
                assert_eq!(
                    i128::from(s[0].range.end),
                    END.parse::<jiff::Timestamp>().unwrap().as_nanosecond()
                );
                assert_eq!(s[0].margin, (1 << 53) + 1);
                assert_eq!(s[0].channels[0].input_port, "port-α");
                assert_eq!(s[0].channels[0].channel_vlan, Some(65535));
                assert_eq!(s[0].channels[1].channel_vlan, None);
                assert_eq!(
                    s.iter().map(|s| s.vlans).collect::<Vec<_>>(),
                    vec![
                        None,
                        None,
                        Some(p::PacketSessionVlans {
                            channel_vlan: None,
                            vlan: None
                        }),
                        Some(p::PacketSessionVlans {
                            channel_vlan: Some(0),
                            vlan: None
                        }),
                        Some(p::PacketSessionVlans {
                            channel_vlan: None,
                            vlan: Some(65535)
                        }),
                        Some(p::PacketSessionVlans {
                            channel_vlan: Some(65535),
                            vlan: Some(0)
                        })
                    ]
                );
            }
            p::PacketConditions::Range(r) => {
                if i == 1 {
                    assert_eq!(
                        r.hosts,
                        [
                            p::PacketAddrRange {
                                first: "192.0.2.0".parse().unwrap(),
                                last: "192.0.2.255".parse().unwrap(),
                            },
                            p::PacketAddrRange {
                                first: "2001:db8::".parse().unwrap(),
                                last: "2001:db8::ffff".parse().unwrap(),
                            },
                        ]
                    );
                    assert_eq!(
                        r.ports,
                        [
                            p::PacketPortRange {
                                first: 0,
                                last: 65535,
                            },
                            p::PacketPortRange { first: 7, last: 7 },
                        ]
                    );
                    assert_eq!(
                        i128::from(r.range.start),
                        START.parse::<jiff::Timestamp>().unwrap().as_nanosecond()
                    );
                    assert_eq!(
                        i128::from(r.range.end),
                        END.parse::<jiff::Timestamp>().unwrap().as_nanosecond()
                    );
                    assert_eq!(r.protocols, [0, 255]);
                    assert!(r.match_outer);
                    assert_eq!(r.margin, (1 << 53) + 1);
                    assert_eq!(
                        r.channels,
                        [
                            p::PacketChannel {
                                input_port: "port-α".into(),
                                channel_vlan: Some(65535),
                            },
                            p::PacketChannel {
                                input_port: "p".into(),
                                channel_vlan: None,
                            },
                        ]
                    );
                } else {
                    assert!(
                        r.hosts.is_empty()
                            && r.ports.is_empty()
                            && r.protocols.is_empty()
                            && r.channels.is_empty()
                    );
                    assert_eq!(r.margin, 0);
                    assert!(!r.match_outer);
                }
            }
        }
    }
    data(
        test.run(start(json!([extraction(
            A,
            ID1,
            json!({"sessions": vec![session(); 1000]})
        )])))
        .await,
    );
    let ExtractionCall::Start(_, request) = test.manager.calls().remove(0) else {
        panic!()
    };
    let p::PacketConditions::Sessions(s) = request.conditions else {
        panic!()
    };
    assert_eq!(s.len(), 1000);
}

#[tokio::test]
// Keeps the complete input matrix next to its forwarding/refusal assertions.
#[allow(clippy::too_many_lines)]
async fn every_invalid_input_names_its_field_without_contacting_sensors() {
    let test = ExtractionFixture::new().await;
    let base = extraction(A, ID1, json!({"range": range()}));
    let mut cases = Vec::new();
    for (pointer, value, field) in [
        ("/partBytes", json!("0"), "partBytes"),
        ("/secondsLeft", json!(-1), "secondsLeft"),
        (
            "/conditions/range/start",
            json!(END),
            "conditions.range.start",
        ),
        (
            "/conditions/range/start",
            json!("1600-01-01T00:00:00Z"),
            "conditions.range.start",
        ),
        (
            "/conditions/range/end",
            json!("2400-01-01T00:00:00Z"),
            "conditions.range.end",
        ),
        (
            "/conditions/range/margin",
            json!(u64::MAX.to_string()),
            "conditions.range.margin",
        ),
        (
            "/conditions/range/protocols",
            json!([256]),
            "conditions.range.protocols.0",
        ),
        (
            "/conditions/range/protocols",
            json!([-1]),
            "conditions.range.protocols.0",
        ),
        (
            "/conditions/range/hosts",
            json!([{"first": "::1", "last": "192.0.2.1"}]),
            "conditions.range.hosts.0.first",
        ),
        (
            "/conditions/range/hosts",
            json!([{"first": "192.0.2.2", "last": "192.0.2.1"}]),
            "conditions.range.hosts.0.first",
        ),
        (
            "/conditions/range/hosts",
            json!([{"first": "::2", "last": "::1"}]),
            "conditions.range.hosts.0.first",
        ),
        (
            "/conditions/range/ports",
            json!([{"first": 2, "last": 1}]),
            "conditions.range.ports.0.first",
        ),
        (
            "/conditions/range/ports",
            json!([{"first": -1, "last": 1}]),
            "conditions.range.ports.0.first",
        ),
        (
            "/conditions/range/ports",
            json!([{"first": 0, "last": 65536}]),
            "conditions.range.ports.0.last",
        ),
        (
            "/conditions/range/channels",
            json!([{"inputPort": "p", "channelVlan": 65536}]),
            "conditions.range.channels.0.channelVlan",
        ),
    ] {
        let mut e = base.clone();
        *e.pointer_mut(pointer).unwrap() = value;
        cases.push((e, field.to_string()));
    }
    for sessions in [vec![], vec![session(); 1001]] {
        cases.push((
            extraction(A, ID1, json!({"sessions": sessions})),
            "conditions.sessions".into(),
        ));
    }
    for (field, value) in [
        ("srcPort", json!(65536)),
        ("dstPort", json!(-1)),
        ("protocol", json!(256)),
        ("start", json!(END)),
        ("end", json!(START)),
        ("margin", json!(u64::MAX.to_string())),
        ("vlan", json!({"vlan": 65536})),
        ("vlan", json!({"channelVlan": -1})),
        ("channels", json!([{"inputPort": "p", "channelVlan": -1}])),
    ] {
        let mut s = session();
        s[field] = value;
        let suffix = match field {
            "vlan" if s["vlan"].get("vlan").is_some() => "vlan.vlan",
            "vlan" => "vlan.channelVlan",
            "channels" => "channels.0.channelVlan",
            "end" => "start",
            field => field,
        };
        cases.push((
            extraction(A, ID1, json!({"sessions": [s]})),
            format!("conditions.sessions.0.{suffix}"),
        ));
    }
    for (invalid, field) in cases {
        test.refused(start(json!([invalid])), json!({"code": "PACKET_EXTRACTION_INVALID", "field": format!("extractions.0.{field}"), "id": ID1})).await;
    }
    for request in [
        statuses(json!([job(A, "bad")])),
        cancel(json!([job(A, "bad")])),
        upload(job(A, "bad"), parts()),
    ] {
        let field = if request.query.contains("uploadPacketExtraction") {
            "job.id"
        } else {
            "jobs.0.id"
        };
        test.refused(
            request,
            json!({"code": "PACKET_EXTRACTION_INVALID", "field": field}),
        )
        .await;
    }
    test.refused(
        start(json!([extraction(A, "bad", json!({"range": range()}))])),
        json!({"code": "PACKET_EXTRACTION_INVALID", "field": "extractions.0.id"}),
    )
    .await;
    for request in [
        statuses(json!([job(A, ID1), job(B, ID1)])),
        cancel(json!([job(A, ID1), job(B, ID1)])),
        start(json!([base.clone(), base])),
    ] {
        let field = if request.query.contains("startPacketExtractions") {
            "extractions.1.id"
        } else {
            "jobs.1.id"
        };
        test.refused(
            request,
            json!({"code": "PACKET_EXTRACTION_INVALID", "field": field, "id": ID1}),
        )
        .await;
    }
}

#[tokio::test]
async fn invalid_later_jobs_refuse_the_whole_list_before_dispatch() {
    let test = ExtractionFixture::new().await;
    let valid = extraction(A, ID1, json!({"range": range()}));
    let mut invalid = extraction(B, ID2, json!({"range": range()}));
    invalid["conditions"]["range"]["ports"] = json!([{"first": 0, "last": 65536}]);
    test.refused(
        start(json!([valid.clone(), invalid])),
        json!({"code": "PACKET_EXTRACTION_INVALID", "field": "extractions.1.conditions.range.ports.0.last", "id": ID2}),
    )
    .await;
    for request in [
        start(json!([
            valid,
            extraction(B, "bad", json!({"range": range()}))
        ])),
        statuses(json!([job(A, ID1), job(B, "bad")])),
        cancel(json!([job(A, ID1), job(B, "bad")])),
    ] {
        let argument = if request.query.contains("startPacketExtractions") {
            "extractions"
        } else {
            "jobs"
        };
        test.refused(
            request,
            json!({"code": "PACKET_EXTRACTION_INVALID", "field": format!("{argument}.1.id")}),
        )
        .await;
    }
    // UUID spellings identify the same job even when their text differs.
    let same_id = Uuid::parse_str(ID1).unwrap().simple().to_string();
    for request in [
        start(json!([
            extraction(A, ID1, json!({"range": range()})),
            extraction(B, &same_id, json!({"range": range()}))
        ])),
        statuses(json!([job(A, ID1), job(B, &same_id)])),
        cancel(json!([job(A, ID1), job(B, &same_id)])),
    ] {
        let argument = if request.query.contains("startPacketExtractions") {
            "extractions"
        } else {
            "jobs"
        };
        test.refused(
            request,
            json!({"code": "PACKET_EXTRACTION_INVALID", "field": format!("{argument}.1.id"), "id": same_id}),
        )
        .await;
    }
}

/// Converts JSON into a literal without changing the value's GraphQL shape.
pub(super) fn literal(value: &Value) -> String {
    match value {
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(k, v)| format!("{k}:{}", literal(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Array(values) => format!(
            "[{}]",
            values.iter().map(literal).collect::<Vec<_>>().join(",")
        ),
        v => v.to_string(),
    }
}

pub(super) fn inline(mut request: Request) -> Request {
    let begin = request.query.find('(').unwrap();
    let end = request.query.find(')').unwrap();
    request.query.replace_range(begin..=end, "");
    for (name, value) in std::mem::take(&mut request.variables).iter() {
        let value = serde_json::to_value(value).unwrap();
        request.query = request.query.replace(&format!("${name}"), &literal(&value));
    }
    request
}

#[tokio::test]
async fn wrong_graphql_types_get_ordinary_errors_as_literals_and_variables() {
    let test = ExtractionFixture::new().await;
    for (pointer, value) in [
        ("/conditions", json!({})),
        (
            "/conditions",
            json!({"sessions": [session()], "range": range()}),
        ),
        ("/secondsLeft", json!(2_147_483_648_u64)),
        ("/maxFileBytes", json!("18446744073709551616")),
        ("/partBytes", json!("-1")),
        ("/conditions/range/start", json!("not a time")),
        (
            "/conditions/range/hosts",
            json!([{"first": "not an address", "last": "::1"}]),
        ),
        ("/conditions/range/margin", json!("x")),
    ] {
        let mut e = extraction(A, ID1, json!({"range": range()}));
        *e.pointer_mut(pointer).unwrap() = value;
        for request in [start(json!([e.clone()])), inline(start(json!([e])))] {
            let answer = test.run(request).await;
            assert!(!answer.errors.is_empty(), "{answer:?}");
            for e in answer.errors {
                assert!(e.extensions.as_ref().and_then(|e| e.get("code")).is_none());
            }
            assert!(test.manager.calls().is_empty());
        }
    }
    let mut missing = extraction(A, ID1, json!({"range": range()}));
    missing.as_object_mut().unwrap().remove("partBytes");
    for request in [
        start(json!([missing.clone()])),
        inline(start(json!([missing]))),
    ] {
        let answer = test.run(request).await;
        assert!(!answer.errors.is_empty(), "{answer:?}");
        assert!(test.manager.calls().is_empty());
    }
}

#[tokio::test]
async fn nanosecond_and_margin_boundaries_are_checked_without_rounding() {
    let test = ExtractionFixture::new().await;
    for (first, last, margin) in [
        (i64::MIN, i64::MAX, 0_u64),
        (-1, 1, i64::MAX.unsigned_abs() - 1),
    ] {
        for sessions in [false, true] {
            let mut r = if sessions { session() } else { range() };
            r["start"] = json!(super::super::super::from_nanos(first).to_string());
            r["end"] = json!(super::super::super::from_nanos(last).to_string());
            r["margin"] = json!(margin.to_string());
            let c = if sessions {
                json!({"sessions": [r]})
            } else {
                json!({"range": r})
            };
            let mut e = extraction(A, ID1, c);
            e["maxFileBytes"] = json!("0");
            e["partBytes"] = json!("1");
            e["secondsLeft"] = json!(0);
            data(test.run(start(json!([e]))).await);
            let ExtractionCall::Start(_, request) = test.manager.calls().remove(0) else {
                panic!()
            };
            assert_eq!(request.max_file_bytes, 0);
            assert_eq!(request.part_bytes, 1);
            assert_eq!(request.time_left, Duration::ZERO);
        }
    }
    for (field, time) in [
        ("start", i128::from(i64::MIN) - 1),
        ("end", i128::from(i64::MAX) + 1),
    ] {
        let mut r = range();
        r[field] = json!(jiff::Timestamp::from_nanosecond(time).unwrap().to_string());
        test.refused(start(json!([extraction(A, ID1, json!({"range": r}))])), json!({
            "code": "PACKET_EXTRACTION_INVALID", "field": format!("extractions.0.conditions.range.{field}"), "id": ID1
        })).await;
    }
}
