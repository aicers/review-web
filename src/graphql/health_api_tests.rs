//! Authorization and exact stored-value integration tests for health queries.

use review_database::{HostMinute, PolledMinute};
use serde_json::json;

use super::{Role, TestSchema};

#[tokio::test]
async fn data_store_periods_return_answered_and_unanswered_minutes_and_hours() {
    const HOUR: i64 = 3_600_000_000_000;
    let schema = TestSchema::new().await;
    for answered in [false, true] {
        let key = answered.to_string();
        {
            let store = schema.store();
            let table = store.metrics_map();
            table
                .store_polled_minutes(&[PolledMinute::DataStore {
                    host: "data-store".to_owned(),
                    key: key.clone(),
                    end: HOUR,
                    values: review_database::DataStoreMinute {
                        customer_id: Some(1),
                        answered,
                    },
                }])
                .unwrap();
            let marked = review_database::MarkedMetricHour {
                source: review_database::MetricSource {
                    host: "data-store".to_owned(),
                    kind: review_database::MetricSourceKind::DataStore(key.clone()),
                },
                end: HOUR,
            };
            let reading = table.read_marked_hour(&marked).unwrap().unwrap();
            table
                .settle_hour(
                    &reading,
                    Some(&review_database::MetricHourValues::DataStore(
                        review_database::DataStoreHour {
                            customer_id: Some(1),
                            minutes: 1,
                            unanswered_minutes: u32::from(!answered),
                        },
                    )),
                )
                .unwrap();
        }
        for (resolution, fields, expected) in [
            (
                "MINUTE",
                "... on HealthDataStoreMinute{customerId answered}",
                json!({"customerId":1,"answered":answered}),
            ),
            (
                "HOUR",
                "... on HealthDataStoreHour{customerId minutes unansweredMinutes}",
                json!({"customerId":1,"minutes":1,"unansweredMinutes":u32::from(!answered)}),
            ),
        ] {
            let query = format!(
                r#"{{healthValues(hostname:"data-store",source:DATA_STORE,key:"{key}",resolution:{resolution},after:"0",until:"{HOUR}"){{end values{{{fields}}}}}}}"#
            );
            for customer in [1, 2] {
                let response = schema
                    .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![customer]))
                    .await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let rows = if customer == 1 {
                    vec![json!({"end":HOUR.to_string(),"values":expected})]
                } else {
                    vec![]
                };
                assert_eq!(
                    response.data.into_json().unwrap(),
                    json!({"healthValues":rows})
                );
            }
        }
    }
}

#[tokio::test]
async fn unowned_host_rows_are_exact_and_visible_only_to_system_administrators() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        store
            .monitored_hosts_map()
            .record_unregistered("orphan", 1)
            .unwrap();
        store
            .metrics_map()
            .store_polled_minutes(&[PolledMinute::Host {
                host: "orphan".to_owned(),
                end: 123_456_789,
                values: HostMinute {
                    total_memory: Some(9_007_199_254_740_993),
                    used_memory: Some(0),
                    clock_offset_micros: Some(-1),
                    ..HostMinute::default()
                },
            }])
            .unwrap();
    }
    let query = r"{healthHostList{edges{node{hostname nodeId customerId hostAgentConnected lifecyclesRead latest{end values{... on HealthHostMinute{cpuUsage totalMemory usedMemory memoryUsage clockOffsetMicros}}}}}}}";
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthHostList":{"edges":[{"node":{
            "hostname":"orphan","nodeId":null,"customerId":null,"hostAgentConnected":null,"lifecyclesRead":null,
            "latest":{"end":"123456789","values":{"cpuUsage":null,"totalMemory":"9007199254740993","usedMemory":"0","memoryUsage":0.0,"clockOffsetMicros":"-1"}}
        }}]}})
    );
    for scope in [None, Some(vec![1])] {
        let response = schema
            .execute_as_scoped_user(query, Role::SecurityMonitor, scope)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"healthHostList":{"edges":[]}})
        );
    }
}

#[tokio::test]
async fn latest_host_row_is_last_stored_even_after_the_clock_moves_back() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        store
            .monitored_hosts_map()
            .record_unregistered("clock", 1)
            .unwrap();
        store
            .metrics_map()
            .store_polled_minutes(&[
                PolledMinute::Host {
                    host: "clock".to_owned(),
                    end: 200,
                    values: HostMinute {
                        cpu_usage: Some(80.0),
                        ..HostMinute::default()
                    },
                },
                PolledMinute::Host {
                    host: "clock".to_owned(),
                    end: 100,
                    values: HostMinute {
                        cpu_usage: Some(20.0),
                        ..HostMinute::default()
                    },
                },
            ])
            .unwrap();
    }
    let response = schema
        .execute_as_system_admin(
            r"{healthHostList{edges{node{latest{end values{... on HealthHostMinute{cpuUsage}}}}}}}",
        )
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthHostList":{"edges":[{"node":{"latest":{"end":"100","values":{"cpuUsage":20.0}}}}]}})
    );
}

#[tokio::test]
async fn period_scope_uses_each_hosts_stored_customer_including_removed_nodes() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        store
            .metrics_map()
            .store_polled_minutes(&[
                PolledMinute::Host {
                    host: "moved".to_owned(),
                    end: 100,
                    values: HostMinute {
                        customer_id: Some(1),
                        ..HostMinute::default()
                    },
                },
                PolledMinute::Host {
                    host: "moved".to_owned(),
                    end: 200,
                    values: HostMinute {
                        customer_id: Some(2),
                        ..HostMinute::default()
                    },
                },
                PolledMinute::Host {
                    host: "moved".to_owned(),
                    end: 300,
                    values: HostMinute::default(),
                },
            ])
            .unwrap();
    }
    let query = r#"{healthValues(hostname:"moved",source:HOST,resolution:MINUTE,after:"0",until:"300"){end}}"#;
    for (scope, expected) in [
        (Some(vec![1]), json!([{"end":"100"}])),
        (Some(vec![2]), json!([{"end":"200"}])),
        (None, json!([{"end":"100"},{"end":"200"}])),
    ] {
        let response = schema
            .execute_as_scoped_user(query, Role::SecurityMonitor, scope)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"healthValues":expected})
        );
    }
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthValues":[{"end":"100"},{"end":"200"},{"end":"300"}]})
    );
}

struct LiveManager(std::sync::atomic::AtomicUsize);
impl_test_agent_manager!(LiveManager {
    async fn host_live_states(&self) -> anyhow::Result<std::collections::HashMap<String, crate::backend::HostLiveState>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(std::collections::HashMap::from([("live".to_owned(), crate::backend::HostLiveState {
            host_agent_connected: true,
            agents: std::collections::HashMap::from([
                ("ready".to_owned(), crate::backend::AgentConnectionState::Ready),
                ("waiting".to_owned(), crate::backend::AgentConnectionState::Waiting),
                ("log-online".to_owned(), crate::backend::AgentConnectionState::Ready),
            ]),
            lifecycles_read: Some(123_456_789),
        })]))
    }
});

#[tokio::test]
async fn live_state_is_read_once_and_does_not_follow_enabled_status() {
    let manager = std::sync::Arc::new(LiveManager(std::sync::atomic::AtomicUsize::new(0)));
    let agent_manager: super::SharedAgentManager = manager.clone();
    let schema = TestSchema::new_with_params(agent_manager, None).await;
    {
        let agents = [
            ("ready", review_database::AgentKind::Sensor),
            ("waiting", review_database::AgentKind::Sensor),
            ("offline", review_database::AgentKind::Sensor),
            ("log-offline", review_database::AgentKind::LogCollector),
            ("log-online", review_database::AgentKind::LogCollector),
        ]
        .into_iter()
        .map(|(key, kind)| review_database::Agent {
            node_id: u32::MAX,
            key: key.to_owned(),
            kind,
            status: review_database::AgentStatus::Enabled,
            config: None,
            draft: None,
            installed_version: None,
            installed_commit: None,
            lifecycle: review_database::Lifecycle::Running,
            bound_addrs: vec![],
            instance: None,
            run_as_root: false,
            run_as_root_draft: None,
            privilege_profile: None,
        })
        .collect();
        schema
            .store()
            .node_map()
            .put(&review_database::Node {
                id: u32::MAX,
                name: "live node".to_owned(),
                name_draft: None,
                profile: Some(review_database::NodeProfile {
                    customer_id: 1,
                    description: String::new(),
                    hostname: "live".to_owned(),
                }),
                profile_draft: None,
                agents,
                external_services: vec![review_database::ExternalService {
                    node_id: u32::MAX,
                    key: "unpackaged".to_owned(),
                    kind: review_database::ExternalServiceKind::TiContainer,
                    status: review_database::ExternalServiceStatus::Enabled,
                    draft: None,
                    installed_version: None,
                    installed_commit: None,
                    lifecycle: review_database::Lifecycle::Stopped,
                    bound_addrs: vec![],
                    instance: None,
                    applied_config_digest: None,
                    applied_listen_port: None,
                }],
                creation_time: jiff::Timestamp::now(),
                host_address: None,
            })
            .unwrap();
    }
    let response = schema.execute_as_system_admin(r"{healthHostList{edges{node{hostAgentConnected lifecyclesRead agents{key connection lifecycle} externalServices{key lifecycle}}}} second:healthHostList{edges{node{hostname}}}}").await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let value = response.data.into_json().unwrap();
    let host = &value["healthHostList"]["edges"][0]["node"];
    assert_eq!(host["hostAgentConnected"], true);
    assert_eq!(host["lifecyclesRead"], "123456789");
    assert_eq!(
        host["externalServices"],
        json!([{"key":"unpackaged","lifecycle":"STOPPED"}])
    );
    let agents = host["agents"].as_array().unwrap();
    for (key, expected) in [
        ("ready", json!("READY")),
        ("waiting", json!("WAITING")),
        ("offline", json!("NOT_CONNECTED")),
        ("log-offline", json!(null)),
        ("log-online", json!("READY")),
    ] {
        let agent = agents.iter().find(|agent| agent["key"] == key).unwrap();
        assert_eq!(agent["connection"], expected);
        assert_eq!(agent["lifecycle"], "RUNNING");
    }
    assert_eq!(manager.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

pub(super) fn sensor_minute(role: &str, storage: bool) -> review_database::SensorMinute {
    serde_json::from_value(json!({
        "received": 123_456_789,
        "metrics": {
            "process_start": 1, "start": 0, "end": 60, "length": {"secs":60,"nanos":1}, "age":{"secs":120,"nanos":0}, "role":role,
            "ports":[{"input_port":"p","link":"Up","link_down":null,"link_changes":null,"rx_packets":100,"rx_bytes":9_007_199_254_740_993_u64,"ierrors":1,"imissed":3,"rx_nombuf":2,"ring_dropped":7,"duplicates":0,"excess_vlan_tags":0,"unparsed":0,"malformed":0,"files_not_stored":0}],
            "channels":[
                {"channel":{"input_port":"p","channel_vlan":4095},"rx_packets":90,"rx_bytes":9_007_199_254_740_993_u64,"ring_dropped":4,"stored_packets":90,"stored_bytes":90,"not_stored_packets":3,"storing":true},
                {"channel":{"input_port":"p","channel_vlan":null},"rx_packets":10,"rx_bytes":10,"ring_dropped":3,"stored_packets":0,"stored_bytes":0,"not_stored_packets":0,"storing":false}
            ],
            "records":{"created":1,"unsent":0,"not_created":0,"pending_memory_percent":null,"giganto_name":null,"disconnected":false},
            "storage": if storage { json!({"path":"/packets","device":1,"total_bytes":100,"used_bytes":99,"packet_bytes":80,"expired_file_bytes":5,"held_bytes":10,"written_bytes":60,"retention_hours":168,"first_stored":1,"oldest_packet":10,"last_early_deletion":null,"channels":[{"channel":{"input_port":"p","channel_vlan":4095},"bytes":9_007_199_254_740_993_u64}],"unknown_channel_bytes":null}) } else { json!(null) }
        }
    })).unwrap()
}

#[tokio::test]
async fn sensor_roles_and_channel_filters_preserve_port_loss_and_exact_values() {
    for role in ["Integrated", "Collector", "Storage"] {
        let schema = TestSchema::new().await;
        schema
            .store()
            .metrics_map()
            .store_sensor_minute(
                "sensor-host",
                "sensor",
                60,
                &sensor_minute(role, role != "Collector"),
            )
            .unwrap();
        for filter in [
            "",
            ",channels:[]",
            ",channels:[{inputPort:\"p\",channelVlan:4095}]",
        ] {
            let query = format!(
                r#"{{healthValues(hostname:"sensor-host",source:SENSOR,key:"sensor",resolution:MINUTE,after:"0",until:"60"{filter}){{end remainingTime storableTime values{{... on HealthSensorMinute{{received metrics{{length age late actualRetention ports{{rxBytes captureLoss storageLoss}} channels{{channel{{channelVlan}} rxBytes storageLoss}} storage{{channels{{bytes}}}}}}}}}}}}}}"#
            );
            let response = schema.execute_as_system_admin(&query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            let row = &data["healthValues"][0];
            assert_eq!(row["end"], "60");
            assert_eq!(row["remainingTime"], json!(null));
            assert_eq!(row["storableTime"], json!(null));
            let values = &row["values"]["metrics"];
            assert_eq!(values["length"], "60000000001");
            assert_eq!(values["age"], "120000000000");
            assert_eq!(values["late"], false);
            assert_eq!(
                values["actualRetention"],
                if role == "Collector" {
                    json!(null)
                } else {
                    json!("50")
                }
            );
            assert_eq!(values["ports"][0]["rxBytes"], "9007199254740993");
            assert_eq!(
                values["ports"][0]["captureLoss"],
                if role == "Storage" { "5" } else { "12" }
            );
            assert_eq!(
                values["ports"][0]["storageLoss"],
                if role == "Storage" { "7" } else { "3" }
            );
            assert_eq!(
                values["channels"].as_array().unwrap().len(),
                if filter == ",channels:[]" {
                    0
                } else if filter.is_empty() {
                    2
                } else {
                    1
                }
            );
        }
    }
}

#[tokio::test]
async fn hourly_retention_and_usage_are_returned_as_stored() {
    const HOUR: i64 = 3_600_000_000_000;
    let schema = TestSchema::new().await;
    let mut minute = sensor_minute("Integrated", true);
    minute.metrics.end = 11 * HOUR - 18 * 60_000_000_000;
    minute.metrics.storage.as_mut().unwrap().oldest_packet = Some(minute.metrics.end - 2 * HOUR);
    let mut storage = serde_json::to_value(minute.metrics.storage.as_ref().unwrap()).unwrap();
    storage["minutes"] = json!(1);
    storage["length"] = json!({"secs":60,"nanos":1});
    storage["usage"] = json!({"mean":17.0,"max":91.0});
    storage["actual_retention"] = json!(2 * HOUR);
    let mut records = serde_json::to_value(&minute.metrics.records).unwrap();
    records["disconnected_minutes"] = json!(0);
    let hour: review_database::SensorHour = serde_json::from_value(json!({
        "minutes":1,"length":{"secs":60,"nanos":1},"role":"Integrated",
        "ports":minute.metrics.ports,"channels":minute.metrics.channels,"records":records,"storage":storage,
    })).unwrap();
    {
        let store = schema.store();
        let table = store.metrics_map();
        table
            .store_sensor_minute("hour", "sensor", minute.metrics.end, &minute)
            .unwrap();
        let marked = table.marked_hours(11 * HOUR, None, 1).unwrap();
        let reading = table
            .read_marked_hour(marked.first().unwrap())
            .unwrap()
            .unwrap();
        table
            .settle_hour(
                &reading,
                Some(&review_database::MetricHourValues::Sensor(Box::new(hour))),
            )
            .unwrap();
    }
    let response = schema.execute_as_system_admin(r#"{healthValues(hostname:"hour",source:SENSOR,key:"sensor",resolution:HOUR,after:"36000000000000",until:"39600000000000"){values{... on HealthSensorHour{minutes storage{actualRetention usage{mean max} totalBytes usedBytes}}}}}"#).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthValues":[{"values":{"minutes":1,"storage":{"actualRetention":"7200000000000","usage":{"mean":17.0,"max":91.0},"totalBytes":"100","usedBytes":"99"}}}]})
    );
}

#[tokio::test]
async fn packet_filesystems_use_paths_before_device_numbers() {
    let schema = TestSchema::new().await;
    let mut first = sensor_minute("Integrated", true);
    first.received = jiff::Timestamp::now().as_nanosecond().try_into().unwrap();
    let mut second = first.clone();
    second.metrics.storage.as_mut().unwrap().path = "/unlisted".to_owned();
    second.metrics.storage.as_mut().unwrap().device = Some(2);
    {
        let store = schema.store();
        store
            .monitored_hosts_map()
            .record_unregistered("volumes", 1)
            .unwrap();
        let table = store.metrics_map();
        table
            .store_sensor_minute("volumes", "one", 60, &first)
            .unwrap();
        let mut older_receipt = first.clone();
        older_receipt.received -= 2 * 86_400_000_000_000;
        table
            .store_sensor_minute("volumes", "one", 59, &older_receipt)
            .unwrap();
        table
            .store_sensor_minute("volumes", "two", 60, &second)
            .unwrap();
        table
            .store_polled_minutes(&[PolledMinute::Host {
                host: "volumes".to_owned(),
                end: 60,
                values: HostMinute {
                    filesystems: Some(
                        [("/packets", 999), ("/wrong", 1), ("/other", 2)]
                            .into_iter()
                            .map(
                                |(path, device)| review_protocol::types::node::FilesystemUsage {
                                    path: path.to_owned(),
                                    device: Some(device),
                                    total_bytes: Some(100),
                                    used_bytes: Some(50),
                                },
                            )
                            .collect(),
                    ),
                    ..HostMinute::default()
                },
            }])
            .unwrap();
    }
    let response = schema.execute_as_system_admin(r"{healthHostList{edges{node{latest{values{... on HealthHostMinute{filesystems{path keepsPackets}}}}}}}}").await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthHostList":{"edges":[{"node":{"latest":{"values":{"filesystems":[{"path":"/packets","keepsPackets":true},{"path":"/wrong","keepsPackets":false},{"path":"/other","keepsPackets":true}]}}}}]}})
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn latest_late_volume_uses_nonlate_recent_rate_and_storage_only_weekly_rate() {
    use std::time::Duration;
    const HOUR: i64 = 3_600_000_000_000;
    let schema = TestSchema::new().await;
    let latest;
    {
        let store = schema.store();
        store
            .node_map()
            .put(&review_database::Node {
                id: u32::MAX,
                name: "rates".to_owned(),
                name_draft: None,
                profile: Some(review_database::NodeProfile {
                    customer_id: 1,
                    description: String::new(),
                    hostname: "rates".to_owned(),
                }),
                profile_draft: None,
                agents: vec![review_database::Agent {
                    node_id: u32::MAX,
                    key: "sensor".to_owned(),
                    kind: review_database::AgentKind::Sensor,
                    status: review_database::AgentStatus::Enabled,
                    config: None,
                    draft: None,
                    installed_version: None,
                    installed_commit: None,
                    lifecycle: review_database::Lifecycle::Running,
                    bound_addrs: vec![],
                    instance: None,
                    run_as_root: false,
                    run_as_root_draft: None,
                    privilege_profile: None,
                }],
                external_services: vec![],
                creation_time: jiff::Timestamp::now(),
                host_address: None,
            })
            .unwrap();
        let registered = store
            .sensors_of_customer(1)
            .unwrap()
            .first()
            .unwrap()
            .registered
            .unwrap();
        latest = (registered / HOUR + 1) * HOUR + 8 * 24 * HOUR + HOUR / 2;
        let mut minute = sensor_minute("Integrated", true);
        let mut storage = serde_json::to_value(minute.metrics.storage.as_ref().unwrap()).unwrap();
        storage["minutes"] = json!(50);
        storage["length"] = json!({"secs":3000,"nanos":0});
        storage["written_bytes"] = json!(6000);
        storage["usage"] = json!({"mean":20.0,"max":50.0});
        storage["actual_retention"] = json!(2 * HOUR);
        let hour = review_database::SensorHour {
            minutes: 60,
            length: Duration::from_secs(3600),
            role: review_protocol::types::SensorRole::Integrated,
            ports: vec![],
            channels: vec![],
            records: review_database::RecordHour {
                created: 0,
                unsent: 0,
                not_created: 0,
                pending_memory_percent: None,
                giganto_name: None,
                disconnected_minutes: 0,
            },
            storage: Some(serde_json::from_value(storage).unwrap()),
        };
        let table = store.metrics_map();
        minute.metrics.age = Duration::new(120, 1);
        for back in 0..168 {
            let end = latest - HOUR / 2 - back * HOUR;
            minute.metrics.end = end;
            table
                .store_sensor_minute("rates", "sensor", end, &minute)
                .unwrap();
            let marked = review_database::MarkedMetricHour {
                source: review_database::MetricSource {
                    host: "rates".to_owned(),
                    kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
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
        minute.metrics.end = latest - 60_000_000_000;
        minute.metrics.length = Duration::from_secs(60);
        minute.metrics.age = Duration::ZERO;
        minute.metrics.channels.first_mut().unwrap().stored_bytes = 120;
        table
            .store_sensor_minute("rates", "sensor", minute.metrics.end, &minute)
            .unwrap();
        minute.metrics.end = latest;
        minute.metrics.age = Duration::new(120, 1);
        minute.metrics.channels.first_mut().unwrap().stored_bytes = 600;
        let storage = minute.metrics.storage.as_mut().unwrap();
        storage.written_bytes = 600;
        storage.used_bytes = Some(80);
        storage.packet_bytes = Some(60);
        table
            .store_sensor_minute("rates", "sensor", latest, &minute)
            .unwrap();
    }
    let response = schema.execute_as_system_admin(r"{healthHostList{edges{node{agents{latest{end writeRate remainingTime storableTime values{... on HealthSensorMinute{metrics{late channels{writeRate}}}}}}}}}}").await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let row = &data["healthHostList"]["edges"][0]["node"]["agents"][0]["latest"];
    assert_eq!(row["end"], latest.to_string());
    assert_eq!(row["writeRate"], 1.0);
    assert_eq!(row["remainingTime"], 10.0);
    assert_eq!(row["storableTime"], 32.5);
    assert_eq!(row["values"]["metrics"]["late"], true);
    assert_eq!(row["values"]["metrics"]["channels"][0]["writeRate"], 2.0);
}

#[tokio::test]
async fn security_manager_cannot_read_either_health_query() {
    let schema = TestSchema::new().await;
    for query in [
        r"{healthHostList{edges{cursor}}}",
        r#"{healthValues(hostname:"unknown",source:HOST,resolution:MINUTE,after:"0",until:"1"){end}}"#,
    ] {
        let response = schema
            .execute_as_scoped_user(query, Role::SecurityManager, None)
            .await;
        assert_eq!(response.errors.len(), 1, "{:?}", response.errors);
    }
}

struct ReceiptManager(std::sync::atomic::AtomicBool);
impl_test_agent_manager!(ReceiptManager {
    async fn host_live_states(&self) -> anyhow::Result<std::collections::HashMap<String, crate::backend::HostLiveState>> {
        let agents = if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            std::collections::HashMap::from([("sensor".to_owned(), crate::backend::AgentConnectionState::Ready)])
        } else {
            std::collections::HashMap::new()
        };
        Ok(std::collections::HashMap::from([("receipt".to_owned(), crate::backend::HostLiveState {
            agents,
            ..Default::default()
        })]))
    }
});

/// Orphan recency requires a retained receipt timestamp; connected sensors can
/// still supply their path from an hourly row after minute retention.
#[tokio::test]
async fn minute_retention_discards_the_only_sensor_receipt_timestamp() {
    const HOUR: i64 = 3_600_000_000_000;
    const DAY: i64 = 24 * HOUR;
    let manager = std::sync::Arc::new(ReceiptManager(std::sync::atomic::AtomicBool::new(false)));
    let schema = TestSchema::new_with_params(manager.clone(), None).await;
    let now: i64 = jiff::Timestamp::now().as_nanosecond().try_into().unwrap();
    let old_end = (now / HOUR - 31 * 24) * HOUR;
    let mut minute = sensor_minute("Integrated", true);
    minute.received = now;
    minute.metrics.end = old_end;
    let mut hour = serde_json::to_value(&minute.metrics).unwrap();
    hour["minutes"] = json!(1);
    hour["records"]["disconnected_minutes"] = json!(0);
    hour["storage"]["minutes"] = json!(1);
    hour["storage"]["length"] = serde_json::to_value(minute.metrics.length).unwrap();
    hour["storage"]["usage"] = json!(null);
    hour["storage"]["actual_retention"] = json!(null);
    let hour: review_database::SensorHour = serde_json::from_value(hour).unwrap();
    {
        let store = schema.store();
        let table = store.metrics_map();
        table
            .store_sensor_minute("receipt", "sensor", old_end, &minute)
            .unwrap();
        let marked = table.marked_hours(old_end, None, 1).unwrap();
        let marked = marked.first().unwrap();
        let reading = table.read_marked_hour(marked).unwrap().unwrap();
        table
            .settle_hour(
                &reading,
                Some(&review_database::MetricHourValues::Sensor(Box::new(hour))),
            )
            .unwrap();
        assert_eq!(
            table
                .last_stored_minute(&marked.source)
                .unwrap()
                .unwrap()
                .values,
            review_database::MetricMinuteValues::Sensor(Box::new(minute))
        );
        let mut run = review_database::MetricRetentionRun::new(now - 30 * DAY, now - 366 * DAY);
        while !table.retention_step(&mut run).unwrap() {}
        assert_eq!(table.minute_sources(Some("receipt")).unwrap(), []);
        assert!(table.last_stored_minute(&marked.source).unwrap().is_none());
        let retained = table.latest_hour(&marked.source).unwrap().unwrap();
        assert_eq!(retained.end, old_end);
        let review_database::MetricHourValues::Sensor(sensor) = retained.values else {
            panic!("stored sensor hour")
        };
        assert_eq!(sensor.storage.as_ref().unwrap().path, "/packets");
        assert!(
            serde_json::to_value(sensor)
                .unwrap()
                .get("received")
                .is_none()
        );
        store
            .monitored_hosts_map()
            .record_unregistered("receipt", now)
            .unwrap();
        table
            .store_polled_minutes(&[PolledMinute::Host {
                host: "receipt".to_owned(),
                end: now,
                values: HostMinute {
                    filesystems: Some(vec![review_protocol::types::node::FilesystemUsage {
                        path: "/packets".to_owned(),
                        device: Some(1),
                        total_bytes: Some(100),
                        used_bytes: Some(50),
                    }]),
                    ..Default::default()
                },
            }])
            .unwrap();
    }
    let query = r"{healthHostList{edges{node{latest{values{... on HealthHostMinute{filesystems{keepsPackets}}}}}}}}";
    for connected in [false, true] {
        manager
            .0
            .store(connected, std::sync::atomic::Ordering::SeqCst);
        let response = schema.execute_as_system_admin(query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        assert_eq!(
            data["healthHostList"]["edges"][0]["node"]["latest"]["values"]["filesystems"][0]["keepsPackets"],
            connected
        );
    }
}

/// Historical reads must follow the sensor-name history, including a move back.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sensor_history_boundaries_remain_scoped_after_moves_and_removal() {
    const HOUR: i64 = 3_600_000_000_000;
    let schema = TestSchema::new().await;
    let (registered, moved, returned) = {
        let store = schema.store();
        let node: review_database::Node = serde_json::from_value(json!({
            "id":u32::MAX,"name":"history","name_draft":null,
            "profile":{"customer_id":1,"description":"","hostname":"history"},
            "profile_draft":null,"external_services":[],
            "creation_time":jiff::Timestamp::now(),"host_address":null,
            "agents":[{"node_id":u32::MAX,"key":"sensor","kind":"Sensor",
                "status":"Enabled","config":null,"draft":null,
                "installed_version":null,"installed_commit":null,"lifecycle":"Running",
                "bound_addrs":[],"instance":null,"run_as_root":false,
                "run_as_root_draft":null,"privilege_profile":null}]
        }))
        .unwrap();
        let mut nodes = store.node_map();
        let id = nodes.put(&node).unwrap();
        let registered = store.sensors_of_customer(1).unwrap()[0].registered.unwrap();
        for customer in [2, 1] {
            let old = nodes.get_by_id(id).unwrap().unwrap().0;
            let mut new = old.clone();
            new.profile.as_mut().unwrap().customer_id = customer;
            nodes.update(id, &old.into(), &new.into()).unwrap();
        }
        let owners = store
            .sensor_customers_map()
            .owners("piglet.history", registered..i64::MAX)
            .unwrap();
        let moved = owners[1].times.start;
        let returned = owners[2].times.start;
        nodes.remove(id).unwrap();
        for end in [registered - 1, registered, moved, returned] {
            let mut minute = sensor_minute("Integrated", true);
            minute.metrics.end = end;
            store
                .metrics_map()
                .store_sensor_minute("history", "sensor", end, &minute)
                .unwrap();
        }
        (registered, moved, returned)
    };
    let query = format!(
        r#"{{healthValues(hostname:"history",source:SENSOR,key:"sensor",resolution:MINUTE,after:"{}",until:"{returned}"){{end}}}}"#,
        registered - 2
    );
    for (scope, expected) in [
        (Some(vec![1]), vec![registered, returned]),
        (Some(vec![2]), vec![moved]),
        (Some(vec![1, 2]), vec![registered, moved, returned]),
        (None, vec![registered, moved, returned]),
    ] {
        let response = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, scope)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let expected: Vec<_> = expected
            .into_iter()
            .map(|end| json!({"end":end.to_string()}))
            .collect();
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"healthValues":expected})
        );
    }
    let response = schema.execute_as_system_admin(&query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let expected: Vec<_> = [registered - 1, registered, moved, returned]
        .into_iter()
        .map(|end| json!({"end":end.to_string()}))
        .collect();
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthValues":expected})
    );
    let registration_hour = (registered / HOUR + 1) * HOUR;
    assert!(returned < registration_hour);
    let hour_ends = [
        registration_hour - HOUR,
        registration_hour,
        registration_hour + HOUR,
    ];
    {
        let store = schema.store();
        let table = store.metrics_map();
        let mut minute = sensor_minute("Integrated", true);
        let mut hour = serde_json::to_value(&minute.metrics).unwrap();
        hour["minutes"] = json!(1);
        hour["records"]["disconnected_minutes"] = json!(0);
        hour["storage"]["minutes"] = json!(1);
        hour["storage"]["length"] = serde_json::to_value(minute.metrics.length).unwrap();
        hour["storage"]["usage"] = json!(null);
        hour["storage"]["actual_retention"] = json!(null);
        let hour: review_database::SensorHour = serde_json::from_value(hour).unwrap();
        for end in hour_ends {
            minute.metrics.end = end;
            table
                .store_sensor_minute("history", "sensor", end, &minute)
                .unwrap();
            let marked = review_database::MarkedMetricHour {
                source: review_database::MetricSource {
                    host: "history".to_owned(),
                    kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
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
    }
    let query = format!(
        r#"{{healthValues(hostname:"history",source:SENSOR,key:"sensor",resolution:HOUR,after:"{}",until:"{}",channels:[]){{end}}}}"#,
        hour_ends[0] - 1,
        hour_ends[2]
    );
    for (scope, expected) in [
        (Some(vec![1]), vec![hour_ends[2]]),
        (Some(vec![2]), vec![]),
        (None, vec![hour_ends[2]]),
    ] {
        let response = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, scope)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let expected: Vec<_> = expected
            .into_iter()
            .map(|end| json!({"end":end.to_string()}))
            .collect();
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"healthValues":expected})
        );
    }
    let response = schema.execute_as_system_admin(&query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let expected: Vec<_> = hour_ends
        .into_iter()
        .map(|end| json!({"end":end.to_string()}))
        .collect();
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthValues":expected})
    );
}
