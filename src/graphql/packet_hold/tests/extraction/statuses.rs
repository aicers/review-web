use super::*;

fn result(file: bool, times: bool) -> p::PacketExtractionResult {
    p::PacketExtractionResult {
        packets: if file { u64::MAX } else { 0 },
        first_packet_time: times.then_some(-1),
        last_packet_time: times.then_some(123_456_789),
        truncated_at: times.then_some(900_000_001),
        file: file.then_some(p::PacketFile {
            size: (1 << 53) + 1,
            sha256: [0xab; 32],
            parts: vec![
                p::PacketFilePart {
                    size: u64::MAX,
                    sha256: [0x12; 32],
                },
                p::PacketFilePart {
                    size: 1,
                    sha256: [0xff; 32],
                },
            ],
        }),
        availability: p::PacketAvailability {
            segments: vec![
                p::PacketSegment {
                    range: p::PacketTimeRange {
                        start: -1000,
                        end: 1000,
                    },
                    state: p::PacketSegmentState::Stored {
                        other_channels: p::PacketCoverage::ParsedOnly,
                        channels: vec![
                            p::PacketChannelCoverage {
                                channel: p::PacketChannel {
                                    input_port: "p".into(),
                                    channel_vlan: Some(65535),
                                },
                                coverage: p::PacketCoverage::AllFrames,
                            },
                            p::PacketChannelCoverage {
                                channel: p::PacketChannel {
                                    input_port: "q".into(),
                                    channel_vlan: None,
                                },
                                coverage: p::PacketCoverage::Nothing,
                            },
                        ],
                    },
                },
                p::PacketSegment {
                    range: p::PacketTimeRange {
                        start: 1000,
                        end: 1001,
                    },
                    state: p::PacketSegmentState::Stopped,
                },
            ],
        },
        losses: p::PacketLosses {
            not_stored: u64::MAX,
            not_received: (1 << 53) + 1,
            stopped: u64::MAX - 1,
        },
    }
}

fn expected_result(file: bool, times: bool) -> Value {
    json!({
        "packets": if file { u64::MAX.to_string() } else { "0".into() },
        "firstPacketTime": times.then_some("1969-12-31T23:59:59.999999999Z"),
        "lastPacketTime": times.then_some("1970-01-01T00:00:00.123456789Z"),
        "truncatedAt": times.then_some("1970-01-01T00:00:00.900000001Z"),
        "file": file.then(|| json!({ "bytes": "9007199254740993", "sha256": "ab".repeat(32),
            "parts": [{"number": 1, "bytes": u64::MAX.to_string(), "sha256": "12".repeat(32)},
                {"number": 2, "bytes": "1", "sha256": "ff".repeat(32)}] })),
        "availability": [
            {"start": "1969-12-31T23:59:59.999999Z", "end": "1970-01-01T00:00:00.000001Z", "stopped": false, "coverage": "PARSED_ONLY",
                "channels": [{"inputPort": "p", "channelVlan": 65535, "coverage": "ALL"}, {"inputPort": "q", "channelVlan": null, "coverage": "NONE"}]},
            {"start": "1970-01-01T00:00:00.000001Z", "end": "1970-01-01T00:00:00.000001001Z", "stopped": true, "coverage": null, "channels": []},
        ],
        "losses": {"notStored": u64::MAX.to_string(), "notReceived": "9007199254740993", "stoppedNanoseconds": (u64::MAX - 1).to_string()},
    })
}

#[tokio::test]
async fn every_state_has_only_its_fields_and_preserves_sensor_values() {
    let test = ExtractionFixture::new().await;
    let empty = json!({"state": "UNKNOWN", "waitingFor": null, "scannedBytes": null, "foundPackets": null,
        "foundBytes": null, "result": null, "remainingParts": null, "partUrlsNeeded": null, "error": null});
    let mut cases = vec![
        (p::PacketJobStatus::Unknown, "UNKNOWN", json!({})),
        (
            p::PacketJobStatus::Queued(p::PacketQueueReason::AnotherJob),
            "QUEUED",
            json!({"waitingFor": "OTHER_EXTRACTION"}),
        ),
        (
            p::PacketJobStatus::Queued(p::PacketQueueReason::DiskSpace),
            "QUEUED",
            json!({"waitingFor": "DISK_SPACE"}),
        ),
        (
            p::PacketJobStatus::Scanning {
                scanned_bytes: u64::MAX,
                packets: (1 << 53) + 1,
                packet_bytes: 0,
            },
            "SCANNING",
            json!({"scannedBytes": u64::MAX.to_string(), "foundPackets": "9007199254740993", "foundBytes": "0"}),
        ),
        (
            p::PacketJobStatus::Failed(p::PacketJobFailure::DeadlinePassed),
            "FAILED",
            json!({"error": {"reason": "DEADLINE_PASSED", "message": null}}),
        ),
        (
            p::PacketJobStatus::Failed(p::PacketJobFailure::ExtractionFailed(
                "extract detail".into(),
            )),
            "FAILED",
            json!({"error": {"reason": "EXTRACTION_FAILED", "message": "extract detail"}}),
        ),
        (
            p::PacketJobStatus::Failed(p::PacketJobFailure::UploadFailed("upload detail".into())),
            "FAILED",
            json!({"error": {"reason": "UPLOAD_FAILED", "message": "upload detail"}}),
        ),
    ];
    for file in [false, true] {
        for times in [false, true] {
            for state in ["FILE_READY", "UPLOADING", "FINISHED"] {
                let r = result(file, times);
                let protocol = match state {
                    "FILE_READY" => p::PacketJobStatus::FileReady(r),
                    "UPLOADING" => p::PacketJobStatus::Uploading {
                        result: r,
                        remaining_parts: vec![3, 2_147_483_647, 1],
                        needs_urls: true,
                    },
                    _ => p::PacketJobStatus::Finished(r),
                };
                let mut fields = json!({"result": expected_result(file, times)});
                if state == "UPLOADING" {
                    fields["remainingParts"] = json!([3, i32::MAX, 1]);
                    fields["partUrlsNeeded"] = json!(true);
                }
                cases.push((protocol, state, fields));
            }
        }
    }
    cases.push((p::PacketJobStatus::Uploading { result: result(false, false), remaining_parts: vec![], needs_urls: false }, "UPLOADING",
        json!({"result": expected_result(false, false), "remainingParts": [], "partUrlsNeeded": false})));
    for (protocol, state, fields) in cases {
        test.manager
            .replies
            .lock()
            .unwrap()
            .insert(A.into(), Reply::Status(protocol));
        let mut expected = empty.clone();
        expected["state"] = json!(state);
        expected
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let answer = data(test.run(statuses(json!([job(A, ID1)]))).await);
        assert_eq!(
            answer["packetExtractionStatuses"],
            json!([{"sensor": A, "id": ID1, "failure": null, "status": expected}])
        );
    }
}

#[tokio::test]
async fn every_new_schema_item_and_operation_is_described() {
    let test = ExtractionFixture::new().await;
    let answer = data(test.run(Request::new("{ __schema { types { name description fields { name description } inputFields { name description } enumValues { name description } } } }")).await);
    let names = [
        "PacketExtractionJobInput",
        "PacketExtractionReply",
        "SensorPacketExtraction",
        "PacketExtractionInput",
        "PacketConditionsInput",
        "PacketSessionInput",
        "PacketRangeInput",
        "PacketChannelInput",
        "PacketVlanInput",
        "PacketAddressRangeInput",
        "PacketPortRangeInput",
        "PacketExtractionStatus",
        "PacketExtractionResult",
        "PacketExtractionFile",
        "PacketExtractionPart",
        "PacketExtractionLosses",
        "PacketExtractionError",
        "PacketExtractionErrorReason",
        "PacketExtractionWait",
        "PacketPartUrlsInput",
        "PacketExtractionState",
    ];
    let types = answer["__schema"]["types"].as_array().unwrap();
    for name in names {
        let t = types.iter().find(|t| t["name"] == name).unwrap();
        assert!(
            t["description"].as_str().is_some_and(|s| !s.is_empty()),
            "{name}"
        );
        for fields in ["fields", "inputFields", "enumValues"] {
            if let Some(items) = t[fields].as_array() {
                for item in items {
                    assert!(
                        item["description"].as_str().is_some_and(|s| !s.is_empty()),
                        "{name}: {item}"
                    );
                }
            }
        }
    }
    for name in [
        "startPacketExtractions",
        "packetExtractionStatuses",
        "uploadPacketExtraction",
        "cancelPacketExtractions",
    ] {
        let field = types
            .iter()
            .filter_map(|t| t["fields"].as_array())
            .flatten()
            .find(|f| f["name"] == name)
            .unwrap();
        assert!(
            field["description"]
                .as_str()
                .unwrap()
                .contains("PACKET_EXTRACTION_INVALID")
        );
    }
}

#[tokio::test]
async fn remaining_part_numbers_outside_graphql_int_fail_only_their_job() {
    let test = ExtractionFixture::new().await;
    for number in [2_147_483_648, u32::MAX] {
        test.manager.replies.lock().unwrap().insert(
            A.into(),
            Reply::Status(p::PacketJobStatus::Uploading {
                result: result(true, true),
                remaining_parts: vec![1, number],
                needs_urls: false,
            }),
        );
        let answer = data(test.run(statuses(json!([job(A, ID1), job(B, ID2)]))).await);
        let jobs = answer["packetExtractionStatuses"].as_array().unwrap();
        assert_eq!(jobs[0]["failure"]["reason"], "ERROR");
        assert!(jobs[0]["status"].is_null());
        assert_eq!(jobs[1]["status"]["state"], "UNKNOWN");
        assert!(jobs[1]["failure"].is_null());
    }
}
