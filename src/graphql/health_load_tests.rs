//! Opt-in workload benchmark with concurrent lightweight query measurements.

use std::time::{Duration, Instant};

use serde_json::json;

use super::{Role, TestSchema, health_api_tests};

fn node(host: &str) -> review_database::Node {
    serde_json::from_value(json!({
        "id":u32::MAX,"name":host,"name_draft":null,
        "profile":{"customer_id":1,"description":"","hostname":host},
        "profile_draft":null,"external_services":[],"creation_time":jiff::Timestamp::now(),"host_address":null,
        "agents":[{"node_id":u32::MAX,"key":"sensor","kind":"Sensor","status":"Enabled","config":null,"draft":null,"installed_version":null,"installed_commit":null,"lifecycle":"Running","bound_addrs":[],"instance":null,"run_as_root":false,"run_as_root_draft":null,"privilege_profile":null}]
    })).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // Keep benchmark setup and both polling rounds together.
#[ignore = "large local load benchmark; run separately from builds and other tests"]
async fn health_load_and_concurrent_query_latency() {
    let schema = std::sync::Arc::new(TestSchema::new().await);
    let start = Instant::now();
    let mut minute = health_api_tests::sensor_minute("Integrated", true);
    let port = minute.metrics.ports.first().unwrap().clone();
    minute.metrics.ports = (0..4)
        .map(|i| {
            let mut p = port.clone();
            p.input_port = format!("p{i}");
            p
        })
        .collect();
    let channel = minute.metrics.channels.first().unwrap().clone();
    minute.metrics.channels = (0..4)
        .flat_map(|p| {
            let value = channel.clone();
            (0..129).map(move |v| {
                let mut c = value.clone();
                c.channel.input_port = format!("p{p}");
                c.channel.channel_vlan = if v == 128 { Some(4095) } else { Some(v) };
                c
            })
        })
        .collect();
    let hour_ns = 3_600_000_000_000_i64;
    let latest = ((i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap() / hour_ns)
        + 24 * 8)
        * hour_ns;
    let mut hour = serde_json::to_value(&minute.metrics).unwrap();
    hour["minutes"] = json!(60);
    hour["ports"] = json!([]);
    hour["channels"] = json!([]);
    hour["records"]["disconnected_minutes"] = json!(0);
    hour["storage"]["minutes"] = json!(60);
    hour["storage"]["length"] = json!({"secs":3600,"nanos":0});
    hour["storage"]["usage"] = json!(null);
    hour["storage"]["actual_retention"] = json!(null);
    let hour: review_database::SensorHour = serde_json::from_value(hour).unwrap();
    {
        let store = schema.store();
        for sensor in 0..300 {
            let host = format!("load-{sensor:03}");
            store.node_map().put(&node(&host)).unwrap();
            let table = store.metrics_map();
            for back in 0..168 {
                let end = latest - back * hour_ns;
                minute.metrics.end = end;
                table
                    .store_sensor_minute(&host, "sensor", end, &minute)
                    .unwrap();
                let marked = review_database::MarkedMetricHour {
                    source: review_database::MetricSource {
                        host: host.clone(),
                        kind: review_database::MetricSourceKind::Sensor("sensor".into()),
                    },
                    end,
                };
                let reading = table.read_marked_hour(&marked).unwrap().unwrap();
                table
                    .settle_hour(
                        &reading,
                        Some(&review_database::MetricHourValues::Sensor(Box::new(
                            hour.clone(),
                        ))),
                    )
                    .unwrap();
            }
            for back in 1..60 {
                let end = latest - back * 60_000_000_000;
                minute.metrics.end = end;
                table
                    .store_sensor_minute(&host, "sensor", end, &minute)
                    .unwrap();
            }
        }
        // The minute rows used to settle older hours are not part of the
        // latest-hour workload. Keep exactly its 60 one-minute samples.
        let table = store.metrics_map();
        let mut retention =
            review_database::MetricRetentionRun::new(latest - 59 * 60_000_000_000, 0);
        while !table.retention_step(&mut retention).unwrap() {}
        for sensor in 0..300 {
            let source = review_database::MetricSource {
                host: format!("load-{sensor:03}"),
                kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
            };
            let minutes = table
                .minutes(
                    &source,
                    latest - hour_ns,
                    latest,
                    rocksdb::Direction::Forward,
                    None,
                )
                .unwrap();
            assert_eq!(minutes.len(), 60);
            assert!(
                minutes
                    .windows(2)
                    .all(|pair| pair[1].end - pair[0].end == 60_000_000_000)
            );
            assert_eq!(
                table
                    .minutes(&source, 0, latest, rocksdb::Direction::Forward, None)
                    .unwrap()
                    .len(),
                60
            );
            assert_eq!(
                table
                    .hours(&source, 0, latest, rocksdb::Direction::Forward, None)
                    .unwrap()
                    .len(),
                168
            );
        }
    }
    println!(
        "seeded 300 sensors x 4 ports x 129 channels, 60 minute and 168 hour rows each in {:?}",
        start.elapsed()
    );
    let fields = "edges{node{hostname agents{latest{writeRate remainingTime storableTime values{... on HealthSensorMinute{metrics{ports{inputPort storageLoss} channels{channel{inputPort channelVlan} rxPackets storageLoss writeRate}}}}}}}}";
    let query = format!(
        "{{{}}}",
        (0..3)
            .map(|page| {
                let names = (page * 100..(page + 1) * 100)
                    .map(|i| format!("\"load-{i:03}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("page{page}:healthHostList(first:100,hostnames:[{names}]){{{fields}}}")
            })
            .collect::<Vec<_>>()
            .join(" ")
    );
    for round in 0..2 {
        if round == 1 {
            let store = schema.store();
            for sensor in 0..300 {
                minute.metrics.end = latest + 60_000_000_000;
                store
                    .metrics_map()
                    .store_sensor_minute(
                        &format!("load-{sensor:03}"),
                        "sensor",
                        minute.metrics.end,
                        &minute,
                    )
                    .unwrap();
            }
        }
        let start = Instant::now();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let monitor_schema = std::sync::Arc::clone(&schema);
        let monitor_stop = std::sync::Arc::clone(&stop);
        let monitor = tokio::spawn(async move {
            let mut maximum = Duration::ZERO;
            let mut samples = 0;
            while !monitor_stop.load(std::sync::atomic::Ordering::Relaxed) {
                let scheduled = Instant::now();
                tokio::time::sleep(Duration::from_millis(20)).await;
                let response = monitor_schema
                    .execute_as_system_admin("{healthHostList(first:1){nodes{hostname}}}")
                    .await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                maximum = maximum.max(
                    scheduled
                        .elapsed()
                        .saturating_sub(Duration::from_millis(20)),
                );
                samples += 1;
            }
            (maximum, samples)
        });
        let calls = (0..10).map(|_| schema.execute_as_system_admin(&query));
        let result =
            tokio::time::timeout(Duration::from_secs(120), futures::future::join_all(calls)).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (maximum, samples) = monitor.await.unwrap();
        println!(
            "round {round}: lightweight query maximum latency including scheduling {maximum:?}, {samples} samples"
        );
        let responses = result.expect("ten callers complete in 120 seconds");
        for response in responses {
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            for page in 0..3 {
                assert_eq!(
                    data[format!("page{page}")]["edges"]
                        .as_array()
                        .unwrap()
                        .len(),
                    100
                );
            }
        }
        println!("load round {round}: ten callers {:?}", start.elapsed());
    }
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityMonitor,
        Role::SecurityManager,
    ] {
        for q in [
            "{healthHostList(first:1){edges{node{hostname}}}}",
            "{healthValues(hostname:\"unknown\",source:HOST,resolution:MINUTE,after:\"0\",until:\"1\"){end}}",
        ] {
            let response = schema.execute_as_scoped_user(q, role, None).await;
            assert_eq!(
                response.errors.is_empty(),
                role != Role::SecurityManager,
                "{role:?}: {:?}",
                response.errors
            );
        }
    }
    assert!(schema.store.try_write().is_ok());
}
