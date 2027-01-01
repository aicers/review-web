//! Reverse connection details and capture provenance are returned as stored.

use review_protocol::types as protocol;

use super::*;

const FIELDS: &str = "sensor origin { inputPort channelVlan }
 target { ... on SubjectTarget { relatedIps { ip role } } }
 detail { __typename ... on ReverseConnectionDetail {
 peer inboundPeer port proto
 inbound { origPort respPort proto service startTime endTime origBytes respBytes sensor inputPort channelVlan vlan }
 outbound { origPort respPort proto service startTime endTime origBytes respBytes sensor inputPort channelVlan vlan }
 result delayNs inboundConnections newDestinations usualReverseConnections openedDestinations
 hostAcceptingSince limitReached technique repeated suppressedDetections truncatedRelatedIps } }";

fn leg(outbound: bool, present: bool) -> (protocol::ReverseConnectionLeg, Value) {
    let leg = protocol::ReverseConnectionLeg {
        orig_port: if outbound { 65535 } else { 12345 },
        resp_port: if outbound { 443 } else { 8443 },
        proto: if outbound { 6 } else { 17 },
        service: if present {
            if outbound { "https" } else { "inbound-service" }
        } else {
            ""
        }
        .into(),
        start_time: if outbound {
            i64::MAX - 1
        } else {
            1_700_000_000_123_456_789
        },
        end_time: if outbound {
            i64::MAX
        } else {
            1_700_000_001_987_654_321
        },
        orig_bytes: if outbound { u64::MAX } else { u64::MAX - 2 },
        resp_bytes: if outbound { u64::MAX - 1 } else { u64::MAX - 3 },
        sensor: if outbound {
            "sensor-outbound"
        } else {
            "sensor-inbound"
        }
        .into(),
        origin: raw_event::CaptureOrigin {
            input_port: if outbound {
                "outbound-port"
            } else {
                "inbound-port"
            }
            .into(),
            channel_vlan: present.then_some(if outbound { 20 } else { 10 }),
            vlan: present.then_some(if outbound { 21 } else { 11 }),
        },
    };
    let expected = json!({
        "origPort":leg.orig_port, "respPort":leg.resp_port, "proto":leg.proto,
        "service":leg.service,
        "startTime":if outbound { "2262-04-11T23:47:16.854775806Z" } else { "2023-11-14T22:13:20.123456789Z" },
        "endTime":if outbound { "2262-04-11T23:47:16.854775807Z" } else { "2023-11-14T22:13:21.987654321Z" },
        "origBytes":leg.orig_bytes.to_string(), "respBytes":leg.resp_bytes.to_string(),
        "sensor":leg.sensor, "inputPort":leg.origin.input_port,
        "channelVlan":leg.origin.channel_vlan, "vlan":leg.origin.vlan,
    });
    (leg, expected)
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One query checks every stored field across the result variants.
async fn details_preserve_every_result_field_and_grouped_peer_and_outbound_origin() {
    let schema = TestSchema::new().await;
    let mut expected = Vec::new();
    for (result, name) in [
        (protocol::ReverseConnectionResult::Unanswered, "UNANSWERED"),
        (protocol::ReverseConnectionResult::Refused, "REFUSED"),
        (protocol::ReverseConnectionResult::Connected, "CONNECTED"),
        (
            protocol::ReverseConnectionResult::DataExchanged,
            "DATA_EXCHANGED",
        ),
    ] {
        for present in [false, true] {
            let (inbound, inbound_json) = leg(false, present);
            let (outbound, outbound_json) = leg(true, present);
            let detail = protocol::ReverseConnectionDetail {
                peer: addr(if present {
                    "2001:db8::2"
                } else {
                    "198.51.100.2"
                }),
                inbound_peer: present.then(|| addr("2001:db8::3")),
                port: 443,
                proto: 6,
                inbound,
                outbound,
                result,
                delay_ns: if present { i64::MAX } else { 0 },
                inbound_connections: u64::MAX,
                new_destinations: u64::MAX - 1,
                usual_reverse_connections: if present { u64::MAX - 2 } else { 0 },
                opened_destinations: u64::MAX - 3,
                host_accepting_since: if present { i64::MAX } else { i64::MIN },
                limit_reached: !present,
                technique: if present { "T1071" } else { "" }.into(),
                repeated: present,
                suppressed_detections: u64::MAX - 4,
                truncated_related_ips: u64::MAX - 5,
            };
            let related_ips = vec![
                protocol::RelatedIp {
                    ip: detail.peer,
                    role: EndpointRole::Destination,
                },
                related("2001:db8::3", EndpointRole::Destination),
                related("198.51.100.9", EndpointRole::Destination),
            ];
            let projected = json!({
                "sensor":"sensor-outbound",
                "origin":{"inputPort":"outbound-port","channelVlan":detail.outbound.origin.channel_vlan},
                "target":{"relatedIps":related_ips.iter().map(|r| json!({"ip":r.ip.to_string(),"role":"DESTINATION"})).collect::<Vec<_>>()},
                "detail": {
                    "__typename":"ReverseConnectionDetail", "peer":detail.peer.to_string(),
                    "inboundPeer":detail.inbound_peer.map(|ip|ip.to_string()), "port":443, "proto":6,
                    "inbound":inbound_json,"outbound":outbound_json,"result":name,
                    "delayNs":detail.delay_ns.to_string(),"inboundConnections":u64::MAX.to_string(),
                    "newDestinations":(u64::MAX-1).to_string(),"usualReverseConnections":detail.usual_reverse_connections.to_string(),
                    "openedDestinations":(u64::MAX-3).to_string(),
                    "hostAcceptingSince":if present { "2262-04-11T23:47:16.854775807Z" } else { "1677-09-21T00:12:43.145224192Z" },
                    "limitReached":!present,"technique":detail.technique,"repeated":present,
                    "suppressedDetections":(u64::MAX-4).to_string(),"truncatedRelatedIps":(u64::MAX-5).to_string(),
                }
            });
            let origin = protocol::DetectionOrigin {
                input_port: detail.outbound.origin.input_port.clone(),
                channel_vlan: detail.outbound.origin.channel_vlan,
            };
            let mut event = subject_event(
                at(i64::try_from(expected.len()).unwrap()),
                Some("sensor-outbound"),
                PrimarySubject::Host {
                    ip: addr("192.0.2.1"),
                    role: ThreatRole::Actor,
                },
                related_ips,
                Detail::ReverseConnection(detail),
            );
            event.raw_event_kind = RawEventKind::Conn;
            event.category = Some(protocol::EventCategory::CommandAndControl);
            event.origin = Some(origin);
            event.validate().unwrap();
            schema.store().events().put_event(&event).unwrap();
            expected.push(projected);
        }
    }
    assert_eq!(nodes(&schema, FIELDS).await, expected);
    schema
        .store()
        .events()
        .put_event(&subject_event(
            at(30),
            Some("sensor1"),
            PrimarySubject::Sensor,
            vec![],
            Detail::TorExitNode,
        ))
        .unwrap();
    for (model, count) in [("REVERSE_CONNECTION", 8), ("TOR_EXIT_NODE", 1)] {
        assert_eq!(data(&schema,&format!("{{
            eventList(filter:{{detectionModels:[{model}]}}) {{totalCount edges{{node{{detectionModel}}}}}}
            eventCountsByDetectionModel(filter:{{detectionModels:[{model}]}},first:10){{values counts}}
        }}")).await, json!({
            "eventList":{"totalCount":count.to_string(),"edges":vec![json!({"node":{"detectionModel":model}});count]},
            "eventCountsByDetectionModel":{"values":[model],"counts":[count]},
        }));
    }
    let counts = data(
        &schema,
        "{eventCountsByDetectionModel(filter:{},first:10){values counts}}",
    )
    .await;
    assert_eq!(
        counts["eventCountsByDetectionModel"],
        json!({"values":["REVERSE_CONNECTION","TOR_EXIT_NODE"],"counts":[8,1]})
    );
}
