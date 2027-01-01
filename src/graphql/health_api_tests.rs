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

pub(crate) fn sensor_minute(role: &str, storage: bool) -> review_database::SensorMinute {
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
    let nodes = schema.execute_as_system_admin(r"{healthHostList{nodes{latest{values{... on HealthHostMinute{filesystems{path keepsPackets}}}}}}}").await;
    assert!(nodes.errors.is_empty(), "{:?}", nodes.errors);
    let nodes = nodes.data.into_json().unwrap();
    let response = schema.execute_as_system_admin(r"{healthHostList{edges{node{latest{values{... on HealthHostMinute{filesystems{path keepsPackets}}}}}}}}").await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthHostList":{"edges":[{"node":{"latest":{"values":{"filesystems":[{"path":"/packets","keepsPackets":true},{"path":"/wrong","keepsPackets":false},{"path":"/other","keepsPackets":true}]}}}}]}})
    );
    for query in [
        r"{healthHostList{nodes{latest{values{... on HealthHostMinute{filesystems{path keepsPackets}}}}} edges{node{latest{values{... on HealthHostMinute{filesystems{path keepsPackets}}}}}}}}",
        r"query {healthHostList{nodes{... PacketFiles} edges{node{... PacketFiles}}}} fragment PacketFiles on HealthHost {latest{values{... on HealthHostMinute{filesystems{path keepsPackets}}}}}",
    ] {
        let response = schema.execute_as_system_admin(query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let both = response.data.into_json().unwrap();
        assert_eq!(
            both["healthHostList"]["nodes"],
            nodes["healthHostList"]["nodes"]
        );
        assert_eq!(
            both["healthHostList"]["edges"][0]["node"],
            nodes["healthHostList"]["nodes"][0]
        );
    }
    assert_eq!(
        nodes["healthHostList"]["nodes"][0]["latest"]["values"]["filesystems"],
        json!([{"path":"/packets","keepsPackets":true},{"path":"/wrong","keepsPackets":false},{"path":"/other","keepsPackets":true}])
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn latest_late_volume_uses_nonlate_recent_rate_and_storage_only_weekly_rate() {
    use std::time::Duration;
    const HOUR: i64 = 3_600_000_000_000;
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RecentRows {
        Mixed,
        OnlyLatest,
        LateWithOlderNonlate,
    }
    for mode in [
        RecentRows::Mixed,
        RecentRows::OnlyLatest,
        RecentRows::LateWithOlderNonlate,
    ] {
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
            let mut storage =
                serde_json::to_value(minute.metrics.storage.as_ref().unwrap()).unwrap();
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
            if mode != RecentRows::Mixed {
                let mut retention = review_database::MetricRetentionRun::new(latest, 0);
                while !table.retention_step(&mut retention).unwrap() {}
            }
            minute.metrics.end = latest
                - if mode == RecentRows::LateWithOlderNonlate {
                    HOUR + 1
                } else {
                    60_000_000_000
                };
            minute.metrics.length = Duration::from_secs(60);
            minute.metrics.age = Duration::ZERO;
            minute.metrics.channels.first_mut().unwrap().stored_bytes = 120;
            if mode != RecentRows::OnlyLatest {
                table
                    .store_sensor_minute("rates", "sensor", minute.metrics.end, &minute)
                    .unwrap();
            }
            if mode == RecentRows::LateWithOlderNonlate {
                minute.metrics.end = latest - 60_000_000_000;
                minute.metrics.age = Duration::new(120, 1);
                table
                    .store_sensor_minute("rates", "sensor", minute.metrics.end, &minute)
                    .unwrap();
            }
            minute.metrics.end = latest;
            minute.metrics.age = Duration::new(120, 1);
            minute.metrics.channels.first_mut().unwrap().stored_bytes = 600;
            let mut late_only = minute.metrics.channels.first().unwrap().clone();
            late_only.channel.channel_vlan = Some(1234);
            minute.metrics.channels.push(late_only);
            let storage = minute.metrics.storage.as_mut().unwrap();
            storage.written_bytes = 600;
            storage.used_bytes = Some(80);
            storage.packet_bytes = Some(60);
            table
                .store_sensor_minute("rates", "sensor", latest, &minute)
                .unwrap();
        }
        // Polling again must reuse the recent and weekly results consistently.
        for _ in 0..2 {
            let response = schema.execute_as_system_admin(r"{healthHostList{edges{node{agents{latest{end writeRate remainingTime storableTime values{... on HealthSensorMinute{metrics{late channels{storedBytes writeRate}}}}}}}}}}").await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            let row = &data["healthHostList"]["edges"][0]["node"]["agents"][0]["latest"];
            assert_eq!(row["end"], latest.to_string());
            assert_eq!(
                row["writeRate"],
                if mode == RecentRows::Mixed {
                    json!(1.0)
                } else {
                    json!(null)
                }
            );
            assert_eq!(
                row["remainingTime"],
                if mode == RecentRows::Mixed {
                    json!(10.0)
                } else {
                    json!(null)
                }
            );
            assert_eq!(row["storableTime"], 32.5);
            assert_eq!(row["values"]["metrics"]["late"], true);
            assert_eq!(
                row["values"]["metrics"]["channels"][0]["storedBytes"],
                "600"
            );
            if mode != RecentRows::Mixed {
                assert!(
                    row["values"]["metrics"]["channels"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|channel| channel["writeRate"].is_null())
                );
            }
            assert_eq!(
                row["values"]["metrics"]["channels"][0]["writeRate"],
                if mode == RecentRows::Mixed {
                    json!(2.0)
                } else {
                    json!(null)
                }
            );
            assert_eq!(
                row["values"]["metrics"]["channels"][2]["writeRate"],
                if mode == RecentRows::Mixed {
                    json!(0.0)
                } else {
                    json!(null)
                }
            );
        }
    }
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

// Select the full wire representation: adding a field here must preserve exact
// counters and distinguish unknown measurements from measured zero values.
const PORT_FIELDS: &str = "inputPort rxPackets rxBytes ierrors imissed rxNombuf ringDropped duplicates excessVlanTags unparsed malformed filesNotStored receivedBitsPerSecond receivedPacketsPerSecond receiveErrorRate captureLoss captureLossRate storageLoss storageLossRate";
const CHANNEL_FIELDS: &str = "channel{inputPort channelVlan} rxPackets rxBytes ringDropped storedPackets storedBytes notStoredPackets storing receivedBitsPerSecond receivedPacketsPerSecond writeRate storageLoss storageLossRate";
const STORAGE_FIELDS: &str = "path device totalBytes usedBytes packetBytes expiredFileBytes heldBytes writtenBytes retentionHours firstStored oldestPacket lastEarlyDeletion channels{channel{inputPort channelVlan} bytes} unknownChannelBytes";

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn complete_sensor_rows_preserve_counters_and_resolution_specific_values() {
    const HOUR: i64 = 3_600_000_000_000;
    let schema = TestSchema::new().await;
    let mut minute = sensor_minute("Storage", true);
    minute.metrics.length = std::time::Duration::from_secs(60);
    minute.metrics.ports[0].link_down = Some(std::time::Duration::new(2, 1));
    minute.metrics.ports[0].link_changes = Some(3);
    minute.metrics.records.pending_memory_percent = Some(25.0);
    minute.metrics.records.giganto_name = Some("archive".to_owned());
    let storage = minute.metrics.storage.as_mut().unwrap();
    storage.last_early_deletion = Some(9);
    storage.unknown_channel_bytes = Some(0);
    let mut hour = serde_json::to_value(&minute.metrics).unwrap();
    hour["minutes"] = json!(1);
    hour["records"]["pending_memory_percent"] = json!({"mean":12.0,"max":25.0});
    hour["records"]["disconnected_minutes"] = json!(1);
    hour["storage"]["minutes"] = json!(1);
    hour["storage"]["length"] = json!({"secs":30,"nanos":0});
    hour["storage"]["usage"] = json!({"mean":50.0,"max":99.0});
    hour["storage"]["actual_retention"] = json!(42);
    let hour: review_database::SensorHour = serde_json::from_value(hour).unwrap();
    {
        let store = schema.store();
        let table = store.metrics_map();
        table
            .store_sensor_minute("complete", "sensor", HOUR, &minute)
            .unwrap();
        let marked = table.marked_hours(HOUR, None, 1).unwrap();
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
    for resolution in ["MINUTE", "HOUR"] {
        let (variant, fields) = if resolution == "MINUTE" {
            (
                "HealthSensorMinute",
                format!(
                    "received metrics{{processStart start end length age late actualRetention role ports{{{PORT_FIELDS} link linkDown linkChanges}} channels{{{CHANNEL_FIELDS}}} records{{created unsent notCreated pendingMemoryPercent gigantoName disconnected}} storage{{{STORAGE_FIELDS} usage}}}}"
                ),
            )
        } else {
            (
                "HealthSensorHour",
                format!(
                    "minutes length role writeRate ports{{{PORT_FIELDS} linkDown linkChanges}} channels{{{CHANNEL_FIELDS}}} records{{created unsent notCreated pendingMemoryPercent{{mean max}} gigantoName disconnectedMinutes}} storage{{{STORAGE_FIELDS} minutes length usage{{mean max}} actualRetention}}"
                ),
            )
        };
        let query = format!(
            r#"{{healthValues(hostname:"complete",source:SENSOR,key:"sensor",resolution:{resolution},after:"0",until:"{HOUR}"){{writeRate values{{... on {variant}{{{fields}}}}}}}}}"#
        );
        let response = schema.execute_as_system_admin(&query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        assert_eq!(
            data["healthValues"][0]["writeRate"],
            if resolution == "MINUTE" { 1.0 } else { 2.0 }
        );
        let row = &data["healthValues"][0]["values"];
        let values = if resolution == "MINUTE" {
            assert_eq!(row["received"], "123456789");
            let metrics = &row["metrics"];
            for (field, expected) in [
                ("processStart", "1"),
                ("start", "0"),
                ("end", "60"),
                ("age", "120000000000"),
                ("actualRetention", "50"),
            ] {
                assert_eq!(metrics[field], expected, "{field}");
            }
            assert_eq!(metrics["late"], false);
            assert_eq!(metrics["ports"][0]["link"], "UP");
            assert_eq!(metrics["ports"][0]["linkDown"], "2000000001");
            assert_eq!(metrics["ports"][0]["linkChanges"], 3);
            assert_eq!(
                metrics["records"],
                json!({"created":"1","unsent":"0","notCreated":"0","pendingMemoryPercent":25.0,"gigantoName":"archive","disconnected":false})
            );
            assert_eq!(metrics["storage"]["usage"], 99.0);
            metrics
        } else {
            assert_eq!(row["minutes"], 1);
            assert_eq!(row["writeRate"], 2.0);
            assert_eq!(
                row["records"],
                json!({"created":"1","unsent":"0","notCreated":"0","pendingMemoryPercent":{"mean":12.0,"max":25.0},"gigantoName":"archive","disconnectedMinutes":1})
            );
            assert_eq!(row["storage"]["minutes"], 1);
            assert_eq!(row["storage"]["length"], "30000000000");
            assert_eq!(row["storage"]["usage"], json!({"mean":50.0,"max":99.0}));
            assert_eq!(row["storage"]["actualRetention"], "42");
            row
        };
        assert_eq!(values["length"], "60000000000");
        assert_eq!(values["role"], "STORAGE");
        let port = &values["ports"][0];
        for (field, expected) in [
            ("inputPort", "p"),
            ("rxPackets", "100"),
            ("rxBytes", "9007199254740993"),
            ("ierrors", "1"),
            ("imissed", "3"),
            ("rxNombuf", "2"),
            ("ringDropped", "7"),
            ("duplicates", "0"),
            ("excessVlanTags", "0"),
            ("unparsed", "0"),
            ("malformed", "0"),
            ("filesNotStored", "0"),
            ("captureLoss", "5"),
            ("storageLoss", "7"),
        ] {
            assert_eq!(port[field], expected, "{field}");
        }
        assert_eq!(port["receivedPacketsPerSecond"], 100.0 / 60.0);
        assert_eq!(
            port["receivedBitsPerSecond"],
            9_007_199_254_740_992_f64 * 8.0 / 60.0
        );
        assert_eq!(port["receiveErrorRate"], 1.0 / 104.0 * 100.0);
        assert_eq!(port["captureLossRate"], 5.0 / 105.0 * 100.0);
        assert_eq!(port["storageLossRate"], 7.0 / 97.0 * 100.0);
        let channel = &values["channels"][0];
        assert_eq!(
            channel,
            &json!({"channel":{"inputPort":"p","channelVlan":4095},"rxPackets":"90","rxBytes":"9007199254740993","ringDropped":"4","storedPackets":"90","storedBytes":"90","notStoredPackets":"3","storing":true,"receivedBitsPerSecond":9_007_199_254_740_992_f64 * 8.0 / 60.0,"receivedPacketsPerSecond":1.5,"writeRate":1.5,"storageLoss":"7","storageLossRate":7.0 / 97.0 * 100.0})
        );
        assert_eq!(values["channels"][1]["channel"]["channelVlan"], json!(null));
        assert_eq!(values["channels"][1]["storageLossRate"], json!(null));
        let mut storage = values["storage"].clone();
        for field in ["minutes", "length", "usage", "actualRetention"] {
            storage.as_object_mut().unwrap().remove(field);
        }
        assert_eq!(
            storage,
            json!({"path":"/packets","device":"1","totalBytes":"100","usedBytes":"99","packetBytes":"80","expiredFileBytes":"5","heldBytes":"10","writtenBytes":"60","retentionHours":168,"firstStored":"1","oldestPacket":"10","lastEarlyDeletion":"9","channels":[{"channel":{"inputPort":"p","channelVlan":4095},"bytes":"9007199254740993"}],"unknownChannelBytes":"0"})
        );
    }
}

#[tokio::test]
async fn complete_host_rows_keep_hourly_statistics_and_null_measurements() {
    const HOUR: i64 = 3_600_000_000_000;
    let schema = TestSchema::new().await;
    let minute = HostMinute {
        customer_id: Some(7),
        cpu_usage: Some(25.0),
        total_memory: Some(100),
        used_memory: Some(40),
        filesystems: Some(vec![review_protocol::types::node::FilesystemUsage {
            path: "/data".to_owned(),
            device: Some(9_007_199_254_740_993),
            total_bytes: Some(200),
            used_bytes: Some(100),
        }]),
        clock_synchronized: Some(false),
        clock_offset_micros: Some(-9_007_199_254_740_993),
    };
    let hour: review_database::HostHour = serde_json::from_value(json!({"customer_id":7,"minutes":3,"cpu_usage":{"mean":10.0,"max":25.0},"memory_usage":{"mean":20.0,"max":40.0},"total_memory":100,"used_memory":40,"filesystems":[{"path":"/data","total_bytes":200,"used_bytes":100,"usage":{"mean":30.0,"max":50.0}}],"clock_synchronized":false,"clock_offset_micros":-9_007_199_254_740_993_i64})).unwrap();
    {
        let store = schema.store();
        let table = store.metrics_map();
        table
            .store_polled_minutes(&[PolledMinute::Host {
                host: "full-host".to_owned(),
                end: HOUR,
                values: minute,
            }])
            .unwrap();
        let marked = table.marked_hours(HOUR, None, 1).unwrap();
        let reading = table
            .read_marked_hour(marked.first().unwrap())
            .unwrap()
            .unwrap();
        table
            .settle_hour(
                &reading,
                Some(&review_database::MetricHourValues::Host(hour)),
            )
            .unwrap();
    }
    for (resolution, variant, fields, expected) in [
        (
            "MINUTE",
            "HealthHostMinute",
            "customerId cpuUsage totalMemory usedMemory memoryUsage clockSynchronized clockOffsetMicros filesystems{path device totalBytes usedBytes usage keepsPackets}",
            json!({"customerId":7,"cpuUsage":25.0,"totalMemory":"100","usedMemory":"40","memoryUsage":40.0,"clockSynchronized":false,"clockOffsetMicros":"-9007199254740993","filesystems":[{"path":"/data","device":"9007199254740993","totalBytes":"200","usedBytes":"100","usage":50.0,"keepsPackets":null}]}),
        ),
        (
            "HOUR",
            "HealthHostHour",
            "customerId minutes cpuUsage{mean max} totalMemory usedMemory memoryUsage{mean max} clockSynchronized clockOffsetMicros filesystems{path totalBytes usedBytes usage{mean max}}",
            json!({"customerId":7,"minutes":3,"cpuUsage":{"mean":10.0,"max":25.0},"totalMemory":"100","usedMemory":"40","memoryUsage":{"mean":20.0,"max":40.0},"clockSynchronized":false,"clockOffsetMicros":"-9007199254740993","filesystems":[{"path":"/data","totalBytes":"200","usedBytes":"100","usage":{"mean":30.0,"max":50.0}}]}),
        ),
    ] {
        let query = format!(
            r#"{{healthValues(hostname:"full-host",source:HOST,resolution:{resolution},after:"0",until:"{HOUR}"){{writeRate values{{... on {variant}{{{fields}}}}}}}}}"#
        );
        let response = schema.execute_as_system_admin(&query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"healthValues":[{"writeRate":null,"values":expected}]})
        );
    }
}

#[tokio::test]
async fn host_pagination_and_filters_hide_unknown_hosts() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        for host in ["a", "b", "c"] {
            store
                .monitored_hosts_map()
                .record_unregistered(host, 1)
                .unwrap();
        }
    }
    let response = schema.execute_as_system_admin(r"{healthHostList(first:1){pageInfo{hasPreviousPage hasNextPage endCursor} nodes{hostname} edges{node{hostname name manager agents{key} externalServices{key}}}}}").await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let list = &data["healthHostList"];
    assert_eq!(list["nodes"], json!([{"hostname":"a"}]));
    assert_eq!(
        list["edges"],
        json!([{"node":{"hostname":"a","name":null,"manager":false,"agents":[],"externalServices":[]}}])
    );
    assert_eq!(list["pageInfo"]["hasPreviousPage"], false);
    assert_eq!(list["pageInfo"]["hasNextPage"], true);
    let cursor = list["pageInfo"]["endCursor"].as_str().unwrap();
    let query = format!(
        r#"{{healthHostList(after:"{cursor}",first:1,hostnames:["a","b","c","unknown"],channels:[{{inputPort:"p",channelVlan:null}}]){{pageInfo{{hasPreviousPage hasNextPage startCursor}} edges{{node{{hostname}}}}}}}}"#
    );
    let response = schema.execute_as_system_admin(&query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let list = &data["healthHostList"];
    assert_eq!(list["edges"], json!([{"node":{"hostname":"b"}}]));
    assert_eq!(list["pageInfo"]["hasPreviousPage"], true);
    assert_eq!(list["pageInfo"]["hasNextPage"], true);
    let cursor = list["pageInfo"]["startCursor"].as_str().unwrap();
    let query =
        format!(r#"{{healthHostList(before:"{cursor}",last:1){{edges{{node{{hostname}}}}}}}}"#);
    let response = schema.execute_as_system_admin(&query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthHostList":{"edges":[{"node":{"hostname":"a"}}]}})
    );
    for source in ["SENSOR", "DATA_STORE"] {
        let query = format!(
            r#"{{healthValues(hostname:"unknown",source:{source},resolution:MINUTE,after:"0",until:"1"){{end}}}}"#
        );
        let response = schema.execute_as_system_admin(&query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap(),
            json!({"healthValues":[]})
        );
    }
}

#[tokio::test]
async fn latest_services_and_agents_survive_unsupported_live_state_and_owner_changes() {
    let schema = TestSchema::new().await;
    let node: review_database::Node = serde_json::from_value(json!({
        "id":u32::MAX,"name":"stored","name_draft":null,
        "profile":{"customer_id":1,"description":"","hostname":"stored"},
        "profile_draft":null,"creation_time":jiff::Timestamp::now(),"host_address":null,
        "agents":[{"node_id":u32::MAX,"key":"sensor","kind":"Sensor","status":"Enabled","config":null,"draft":null,"installed_version":null,"installed_commit":null,"lifecycle":"Running","bound_addrs":[],"instance":null,"run_as_root":false,"run_as_root_draft":null,"privilege_profile":null}],
        "external_services":[{"node_id":u32::MAX,"key":"store","kind":"DataStore","status":"Enabled","draft":null,"installed_version":null,"installed_commit":null,"lifecycle":"Running","bound_addrs":[],"instance":null,"applied_config_digest":null,"applied_listen_port":null}]
    })).unwrap();
    let id = schema.store().node_map().put(&node).unwrap();
    let end = schema.store().sensors_of_customer(1).unwrap()[0]
        .registered
        .unwrap()
        + 1;
    let mut minute = sensor_minute("Collector", false);
    minute.metrics.end = end;
    // Loss on the hidden untagged channel still contributes to its port.
    minute
        .metrics
        .channels
        .iter_mut()
        .find(|channel| channel.channel.channel_vlan.is_none())
        .unwrap()
        .not_stored_packets = 5;
    {
        let store = schema.store();
        let table = store.metrics_map();
        table
            .store_sensor_minute("stored", "sensor", end, &minute)
            .unwrap();
        table
            .store_polled_minutes(&[
                PolledMinute::Host {
                    host: "stored".to_owned(),
                    end,
                    values: HostMinute {
                        customer_id: Some(1),
                        ..Default::default()
                    },
                },
                PolledMinute::DataStore {
                    host: "stored".to_owned(),
                    key: "store".to_owned(),
                    end,
                    values: review_database::DataStoreMinute {
                        customer_id: Some(1),
                        answered: false,
                    },
                },
            ])
            .unwrap();
    }
    let query = r#"{healthHostList(inputPorts:["p"],channels:[{inputPort:"p",channelVlan:4095}]){edges{node{nodeId name customerId hostAgentConnected latest{writeRate remainingTime storableTime values{... on HealthHostMinute{filesystems{keepsPackets}}}} agents{key kind connection latest{writeRate remainingTime storableTime values{... on HealthSensorMinute{metrics{ports{storageLoss} channels{writeRate}}}}}} externalServices{key kind latest{end writeRate remainingTime storableTime}}}}}}"#;
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let host = &data["healthHostList"]["edges"][0]["node"];
    assert_eq!(host["nodeId"], id.to_string());
    assert_eq!(host["name"], "stored");
    assert_eq!(host["customerId"], "1");
    assert_eq!(host["hostAgentConnected"], json!(null));
    assert_eq!(
        host["latest"],
        json!({"writeRate":null,"remainingTime":null,"storableTime":null,"values":{"filesystems":null}})
    );
    assert_eq!(
        host["agents"],
        json!([{"key":"sensor","kind":"SENSOR","connection":null,"latest":{"writeRate":null,"remainingTime":null,"storableTime":null,"values":{"metrics":{"ports":[{"storageLoss":"8"}],"channels":[{"writeRate":90.0 / 60.000_000_001}]}}}}])
    );
    assert_eq!(
        host["externalServices"],
        json!([{"key":"store","kind":"DATA_STORE","latest":{"end":end.to_string(),"writeRate":null,"remainingTime":null,"storableTime":null}}])
    );
    {
        let store = schema.store();
        let mut nodes = store.node_map();
        let old = nodes.get_by_id(id).unwrap().unwrap().0;
        let mut new = old.clone();
        new.profile.as_mut().unwrap().customer_id = 2;
        nodes.update(id, &old.into(), &new.into()).unwrap();
    }
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let host = &data["healthHostList"]["edges"][0]["node"];
    assert!(host["latest"].is_null());
    assert!(host["agents"][0]["latest"].is_null());
    assert!(host["externalServices"][0]["latest"].is_null());
}

#[tokio::test]
async fn period_reads_continue_after_a_full_page() {
    let schema = TestSchema::new().await;
    let rows: Vec<_> = (1..=129)
        .map(|end| PolledMinute::Host {
            host: "paged".to_owned(),
            end,
            values: HostMinute::default(),
        })
        .collect();
    schema
        .store()
        .metrics_map()
        .store_polled_minutes(&rows)
        .unwrap();
    let response = schema.execute_as_system_admin(r#"{healthValues(hostname:"paged",source:HOST,resolution:MINUTE,after:"0",until:"129"){end}}"#).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let expected: Vec<_> = (1..=129)
        .map(|end| json!({"end":end.to_string()}))
        .collect();
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthValues":expected})
    );
}

#[tokio::test]
async fn draft_nodes_and_claimed_hosts_never_bypass_customer_scope() {
    let schema = TestSchema::new().await;
    {
        let store = schema.store();
        for applied in [false, true] {
            let node: review_database::Node = serde_json::from_value(json!({
                "id":u32::MAX,"name":format!("node-{applied}"),"name_draft":null,
                "profile":if applied {json!({"customer_id":2,"description":"","hostname":"claimed"})} else {json!(null)},
                "profile_draft":{"customer_id":2,"description":"","hostname":format!("draft-{applied}")},
                "agents":[],"external_services":[],"creation_time":jiff::Timestamp::now(),"host_address":null
            })).unwrap();
            store.node_map().put(&node).unwrap();
        }
        store
            .monitored_hosts_map()
            .record_unregistered("claimed", 1)
            .unwrap();
    }
    let query = "{healthHostList{edges{node{hostname}}}}";
    let response = schema
        .execute_as_scoped_user(query, Role::SecurityMonitor, Some(vec![1]))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthHostList":{"edges":[]}})
    );
    let response = schema.execute_as_system_admin(query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"healthHostList":{"edges":[{"node":{"hostname":"claimed"}}]}})
    );
}

/// Fixtures deliberately put end times ahead of the owner change: clocks can run ahead.
pub(super) fn race_node() -> review_database::Node {
    serde_json::from_value(json!({
        "id":u32::MAX,"name":"race","name_draft":null,
        "profile":{"customer_id":1,"description":"","hostname":"race"},
        "profile_draft":null,"external_services":[],
        "creation_time":jiff::Timestamp::now(),"host_address":null,
        "agents":[{"node_id":u32::MAX,"key":"sensor","kind":"Sensor",
            "status":"Enabled","config":null,"draft":null,
            "installed_version":null,"installed_commit":null,"lifecycle":"Running",
            "bound_addrs":[],"instance":null,"run_as_root":false,
            "run_as_root_draft":null,"privilege_profile":null}]
    }))
    .unwrap()
}

pub(super) fn race_row(store: &review_database::Store, end: i64, hourly: bool) {
    let mut minute = sensor_minute("Integrated", true);
    minute.metrics.end = end;
    minute.metrics.age = std::time::Duration::ZERO;
    let table = store.metrics_map();
    table
        .store_sensor_minute("race", "sensor", end, &minute)
        .unwrap();
    if hourly {
        let mut hour = serde_json::to_value(&minute.metrics).unwrap();
        hour["minutes"] = json!(60);
        hour["ports"] = json!([]);
        hour["channels"] = json!([]);
        hour["records"]["disconnected_minutes"] = json!(0);
        hour["storage"]["minutes"] = json!(60);
        hour["storage"]["length"] = json!({"secs":3600,"nanos":0});
        hour["storage"]["usage"] = json!(null);
        hour["storage"]["actual_retention"] = json!(null);
        let marked = review_database::MarkedMetricHour {
            source: review_database::MetricSource {
                host: "race".to_owned(),
                kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
            },
            end,
        };
        let reading = table.read_marked_hour(&marked).unwrap().unwrap();
        table
            .settle_hour(
                &reading,
                Some(&review_database::MetricHourValues::Sensor(Box::new(
                    serde_json::from_value(hour).unwrap(),
                ))),
            )
            .unwrap();
    }
}

pub(super) fn move_race_sensor(store: &review_database::Store, id: u32) {
    let mut nodes = store.node_map();
    let old = nodes.get_by_id(id).unwrap().unwrap().0;
    let mut new = old.clone();
    new.profile.as_mut().unwrap().customer_id = 2;
    nodes.update(id, &old.into(), &new.into()).unwrap();
}

#[tokio::test]
async fn period_revalidates_earlier_pages_after_an_owner_move() {
    const HOUR: i64 = 3_600_000_000_000;
    for hourly in [false, true] {
        for customer in [1, 2] {
            let schema = TestSchema::new().await;
            let id = schema.store().node_map().put(&race_node()).unwrap();
            let base =
                (i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap() / HOUR + 2) * HOUR;
            let step = if hourly { HOUR } else { 60_000_000_000 };
            for n in 1..=128 {
                race_row(&schema.store(), base + n * step, hourly);
            }
            let store = schema.store.clone();
            let mut moved = false;
            super::health_cache::READ_HOOK.with_borrow_mut(|hook| {
                *hook = Some(Box::new(move || {
                    if !moved {
                        moved = true;
                        let guard = store.read().unwrap();
                        move_race_sensor(&guard, id);
                        race_row(&guard, base + 129 * step, hourly);
                    }
                }));
            });
            let resolution = if hourly { "HOUR" } else { "MINUTE" };
            let query = format!(
                r#"{{healthValues(hostname:"race",source:SENSOR,key:"sensor",resolution:{resolution},after:"{base}",until:"{}",channels:[]){{end}}}}"#,
                base + 129 * step
            );
            let response = schema
                .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![customer]))
                .await;
            super::health_cache::READ_HOOK.with_borrow_mut(|hook| *hook = None);
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            assert_eq!(
                data["healthValues"].as_array().unwrap().len(),
                if customer == 1 { 0 } else { 129 }
            );
            let settled = schema
                .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![customer]))
                .await;
            assert_eq!(settled.data.into_json().unwrap(), data);
            let injected = schema.store.clone();
            let attempts = std::rc::Rc::new(std::cell::Cell::new(0));
            let count = attempts.clone();
            super::health_cache::READ_HOOK.with_borrow_mut(|hook| {
                *hook = Some(Box::new(move || {
                    count.set(count.get() + 1);
                    let guard = injected.read().unwrap();
                    let mut nodes = guard.node_map();
                    let old = nodes.get_by_id(id).unwrap().unwrap().0;
                    let mut new = old.clone();
                    let profile = new.profile.as_mut().unwrap();
                    profile.customer_id = if profile.customer_id == 1 { 2 } else { 1 };
                    nodes.update(id, &old.into(), &new.into()).unwrap();
                }));
            });
            let query = format!(
                r#"{{healthValues(hostname:"race",source:SENSOR,key:"sensor",resolution:{resolution},after:"{base}",until:"{}",channels:[]){{end}}}}"#,
                base + step
            );
            let response = schema
                .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![customer]))
                .await;
            super::health_cache::READ_HOOK.with_borrow_mut(|hook| *hook = None);
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({"healthValues":[]})
            );
            assert_eq!(attempts.get(), super::health_cache::OWNERSHIP_ATTEMPTS);
            assert!(schema.store.try_write().is_ok());
        }
    }
}

/// Seeds exact nanosecond boundaries without relying on the wall clock of a move.
pub(super) fn hourly_history(change: i64) -> tempfile::TempDir {
    use bincode::Options;
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    {
        let store = review_database::Store::new(dir.path(), backup.path(), None).unwrap();
        let mut node = race_node();
        node.profile.as_mut().unwrap().customer_id = 2;
        store.node_map().put(&node).unwrap();
    }
    let path = dir.path().join("states.db");
    let options = rocksdb::Options::default();
    let families = rocksdb::DB::list_cf(&options, &path).unwrap();
    let raw = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_cf(
        &options, &path, families,
    )
    .unwrap();
    // SensorCustomerTable serializes a sequence of (time, customer_id) entries.
    let history = bincode::DefaultOptions::new()
        .serialize(&vec![(i64::MIN, Some(1_u32)), (change, Some(2_u32))])
        .unwrap();
    raw.put_cf(
        raw.cf_handle("sensor_customers").unwrap(),
        b"piglet.race",
        history,
    )
    .unwrap();
    drop(raw);
    dir
}

#[tokio::test]
async fn hourly_ownership_uses_only_the_inclusive_hour_for_values_and_packet_paths() {
    const HOUR: i64 = 3_600_000_000_000;
    let end = 100 * HOUR;
    for (change, owner) in [
        (end - HOUR, Some(2)),
        (end - HOUR + 1, Some(2)),
        (end - HOUR + 2, None),
        (end, None),
        (end + 1, Some(1)),
    ] {
        let schema = TestSchema::new_in(
            std::sync::Arc::new(super::MockAgentManager {}),
            hourly_history(change),
        )
        .await;
        {
            let store = schema.store();
            race_row(&store, end, true);
            // Leave the hourly fallback as the only sensor packet path.
            let mut retention = review_database::MetricRetentionRun::new(end + 1, 0);
            while !store.metrics_map().retention_step(&mut retention).unwrap() {}
            store
                .metrics_map()
                .store_polled_minutes(&[PolledMinute::Host {
                    host: "race".to_owned(),
                    end: end + 1,
                    values: HostMinute {
                        customer_id: Some(2),
                        filesystems: Some(vec![review_protocol::types::node::FilesystemUsage {
                            path: "/packets".to_owned(),
                            device: None,
                            total_bytes: Some(100),
                            used_bytes: Some(50),
                        }]),
                        ..HostMinute::default()
                    },
                }])
                .unwrap();
        }
        let query = format!(
            r#"{{healthValues(hostname:"race",source:SENSOR,key:"sensor",resolution:HOUR,after:"{}",until:"{end}"){{end}}}}"#,
            end - 1
        );
        for customer in [1, 2] {
            let response = schema
                .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![customer]))
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let rows = response.data.into_json().unwrap();
            assert_eq!(
                rows["healthValues"].as_array().unwrap().len(),
                usize::from(owner == Some(customer)),
                "change={change}"
            );
        }
        let response = schema.execute_as_system_admin(&query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()["healthValues"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let response = schema.execute_as_system_admin(r"{healthHostList{edges{node{latest{values{... on HealthHostMinute{filesystems{keepsPackets}}}}}}}}").await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        // The node's present customer is 2. Customer 1's historical rows must
        // never contribute a packet path to that node.
        assert_eq!(
            data["healthHostList"]["edges"][0]["node"]["latest"]["values"]["filesystems"][0]["keepsPackets"],
            owner == Some(2),
            "change={change}"
        );
    }
}

#[tokio::test]
async fn storable_time_completes_newest_and_older_parts_without_a_new_minute() {
    const HOUR: i64 = 3_600_000_000_000;
    let end = 300 * HOUR;
    for part in 0..7 {
        let schema = TestSchema::new_in(
            std::sync::Arc::new(super::MockAgentManager {}),
            hourly_history(0),
        )
        .await;
        let missing = end - part * 24 * HOUR - 10 * HOUR;
        {
            let store = schema.store();
            for day in 0..7 {
                for hour in 0..20 {
                    let time = end - day * 24 * HOUR - hour * HOUR;
                    if time != missing {
                        race_row(&store, time, true);
                    }
                }
            }
            // Store the missing hour's input before the latest report. Settling
            // it later changes neither the latest end nor its receipt time.
            race_row(&store, missing, false);
            race_row(&store, end + 1, false);
        }
        let query = r"{healthHostList{edges{node{agents{latest{end storableTime}}}}}}";
        for filled in [false, true] {
            if filled {
                race_row(&schema.store(), missing, true);
            }
            let response = schema.execute_as_system_admin(query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            let row = &data["healthHostList"]["edges"][0]["node"]["agents"][0]["latest"];
            assert_eq!(row["end"], (end + 1).to_string());
            assert_eq!(row["storableTime"].is_number(), filled, "{data}");
            let expected = {
                let store = schema.store();
                let hours = store
                    .metrics_map()
                    .hours(
                        &review_database::MetricSource {
                            host: "race".to_owned(),
                            kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
                        },
                        end - 7 * 24 * HOUR,
                        end + 1,
                        review_database::event::Direction::Forward,
                        None,
                    )
                    .unwrap();
                let storage = sensor_minute("Integrated", true).metrics.storage.unwrap();
                crate::metrics::storable_time(
                    storage.total_bytes,
                    storage.used_bytes,
                    storage.packet_bytes,
                    storage.expired_file_bytes,
                    storage.held_bytes,
                    crate::metrics::seven_day_write_rate(end + 1, &hours),
                )
            };
            assert_eq!(row["storableTime"], json!(expected), "part={part}");
        }
    }
}

#[tokio::test]
async fn manager_matches_configured_or_os_hostname_with_and_without_nodes() {
    const CONFIGURED: &str = "manager.customer.test";
    let os = gethostname::gethostname().to_string_lossy().into_owned();
    assert_ne!(os, CONFIGURED);
    for configured in [false, true] {
        for with_node in [false, true] {
            let schema = TestSchema::new_with_manager_node_hostname(
                std::sync::Arc::new(super::MockAgentManager {}),
                configured.then(|| CONFIGURED.to_owned()),
            )
            .await;
            for host in [&os, CONFIGURED] {
                let store = schema.store();
                if with_node {
                    let mut node = race_node();
                    node.name = host.to_owned();
                    node.profile.as_mut().unwrap().hostname = host.to_owned();
                    store.node_map().put(&node).unwrap();
                } else {
                    store
                        .monitored_hosts_map()
                        .record_unregistered(host, 1)
                        .unwrap();
                }
            }
            let response = schema
                .execute_as_system_admin("{healthHostList{nodes{hostname manager}}}")
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            let hosts = data["healthHostList"]["nodes"].as_array().unwrap();
            assert_eq!(hosts.len(), 2);
            for host in hosts {
                assert_eq!(
                    host["manager"],
                    host["hostname"] == if configured { CONFIGURED } else { &os }
                );
            }
            if with_node {
                let response = schema
                    .execute_as_system_admin("{nodeStatusList{nodes{manager profile{hostname}}}}")
                    .await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let data = response.data.into_json().unwrap();
                let nodes = data["nodeStatusList"]["nodes"].as_array().unwrap();
                assert_eq!(nodes.len(), 2);
                for node in nodes {
                    let host = hosts
                        .iter()
                        .find(|host| host["hostname"] == node["profile"]["hostname"])
                        .unwrap();
                    assert_eq!(node["manager"], host["manager"]);
                }
            }
        }
    }
}

#[tokio::test]
async fn hostname_filter_does_not_disclose_another_customers_host() {
    let schema = TestSchema::new().await;
    for (host, customer) in [("a-host", 1), ("b-host", 2)] {
        let mut node = race_node();
        node.name = host.to_owned();
        let profile = node.profile.as_mut().unwrap();
        profile.hostname = host.to_owned();
        profile.customer_id = customer;
        schema.store().node_map().put(&node).unwrap();
    }
    let mut answers = Vec::new();
    for names in [
        r#""a-host","b-host","unknown""#,
        r#""b-host""#,
        r#""unknown""#,
    ] {
        let query = format!(
            "{{healthHostList(first:1,hostnames:[{names}]){{nodes{{hostname}} edges{{cursor node{{hostname}}}} pageInfo{{hasPreviousPage hasNextPage startCursor endCursor}}}}}}"
        );
        let response = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![1]))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        answers.push(response.data.into_json().unwrap());
    }
    assert_eq!(
        answers[0]["healthHostList"]["nodes"],
        json!([{"hostname":"a-host"}])
    );
    assert_eq!(answers[1], answers[2]);
    assert_eq!(answers[1]["healthHostList"]["nodes"], json!([]));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn period_port_and_untagged_channel_restrictions_preserve_rows_and_port_loss() {
    const HOUR: i64 = 3_600_000_000_000;
    let schema = TestSchema::new().await;
    let mut minute = sensor_minute("Integrated", false);
    minute.metrics.end = HOUR;
    minute
        .metrics
        .channels
        .last_mut()
        .unwrap()
        .not_stored_packets = 5;
    let mut port = minute.metrics.ports.first().unwrap().clone();
    port.input_port = "q".to_owned();
    minute.metrics.ports.push(port);
    let mut channel = minute.metrics.channels.first().unwrap().clone();
    channel.channel.input_port = "q".to_owned();
    minute.metrics.channels.push(channel);
    let mut hour = serde_json::to_value(&minute.metrics).unwrap();
    hour["minutes"] = json!(1);
    hour["records"]["disconnected_minutes"] = json!(0);
    {
        let store = schema.store();
        let table = store.metrics_map();
        table
            .store_sensor_minute("filters", "sensor", HOUR, &minute)
            .unwrap();
        let marked = review_database::MarkedMetricHour {
            source: review_database::MetricSource {
                host: "filters".to_owned(),
                kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
            },
            end: HOUR,
        };
        let reading = table.read_marked_hour(&marked).unwrap().unwrap();
        table
            .settle_hour(
                &reading,
                Some(&review_database::MetricHourValues::Sensor(Box::new(
                    serde_json::from_value(hour).unwrap(),
                ))),
            )
            .unwrap();
    }
    for (resolution, variant, wrapper) in [
        ("MINUTE", "HealthSensorMinute", true),
        ("HOUR", "HealthSensorHour", false),
    ] {
        for (filter, ports, channels) in [
            (
                r#",inputPorts:["p"]"#,
                json!([{"inputPort":"p","storageLoss":"8"}]),
                json!([{"channel":{"inputPort":"p","channelVlan":4095}},{"channel":{"inputPort":"p","channelVlan":null}}]),
            ),
            (
                r#",channels:[{inputPort:"p",channelVlan:null}]"#,
                json!([{"inputPort":"p","storageLoss":"8"},{"inputPort":"q","storageLoss":"3"}]),
                json!([{"channel":{"inputPort":"p","channelVlan":null}}]),
            ),
            (r#",inputPorts:["absent"]"#, json!([]), json!([])),
            (
                r#",channels:[{inputPort:"p",channelVlan:123}]"#,
                json!([{"inputPort":"p","storageLoss":"8"},{"inputPort":"q","storageLoss":"3"}]),
                json!([]),
            ),
        ] {
            let fields = "ports{inputPort storageLoss} channels{channel{inputPort channelVlan}}";
            let fields = if wrapper {
                format!("metrics{{{fields}}}")
            } else {
                fields.to_owned()
            };
            let query = format!(
                r#"{{healthValues(hostname:"filters",source:SENSOR,key:"sensor",resolution:{resolution},after:"0",until:"{HOUR}"{filter}){{end values{{... on {variant}{{{fields}}}}}}}}}"#
            );
            let response = schema.execute_as_system_admin(&query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let values = json!({"ports":ports,"channels":channels});
            assert_eq!(
                response.data.into_json().unwrap(),
                json!({"healthValues":[{"end":HOUR.to_string(),"values":if wrapper { json!({"metrics":values}) } else { values }}]}),
                "{resolution} {filter}"
            );
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Check both historical values and current sensor times across every scope.
async fn a_mark_cuts_sensor_values_for_all_customer_scopes_and_preserves_earlier_values() {
    use super::{
        run_test_support::mark_restored_sensor,
        time_series_generation_test_support::{SENSOR_KEY, insert_generator_node},
    };
    for explicit in [false, true] {
        let schema = TestSchema::new().await;
        let instance = insert_generator_node(&schema.store(), "marked.example", 1);
        let now = review_database::timestamp::to_i64_nanos(jiff::Timestamp::now()).unwrap();
        let boundary = mark_restored_sensor(
            &schema.store(),
            "piglet.marked.example",
            explicit.then_some(now),
        );
        let mut ends = vec![boundary - 1, boundary, boundary + 1];
        let mut new_start = None;
        for stage in 0..4 {
            if stage > 0 {
                let store = schema.store();
                let (node, _, _) = store
                    .node_map()
                    .get_by_id(instance.node_id)
                    .unwrap()
                    .unwrap();
                let old = review_database::NodeUpdate::from(node.clone());
                let mut new = review_database::NodeUpdate::from(node);
                match stage {
                    1 => new.profile.as_mut().unwrap().description = "changed".into(),
                    2 => new.name = Some("renamed".into()),
                    3 => new.profile.as_mut().unwrap().customer_id = 2,
                    _ => unreachable!(),
                }
                store
                    .node_map()
                    .update(instance.node_id, &old, &new)
                    .unwrap();
                if stage == 3 {
                    let start = store
                        .sensor_customers_map()
                        .parts(2, "piglet.marked.example", 0..i64::MAX)
                        .unwrap()
                        .parts[0]
                        .start;
                    assert!(start >= boundary);
                    if explicit {
                        assert_eq!(start, boundary);
                    }
                    new_start = Some(start);
                    ends.push(start + 2);
                }
            }
            for end in &ends {
                let mut minute = sensor_minute("Collector", false);
                minute.metrics.end = *end;
                minute.received = *end;
                schema
                    .store()
                    .metrics_map()
                    .store_sensor_minute("marked.example", SENSOR_KEY, *end, &minute)
                    .unwrap();
            }
            let query = format!(
                "{{healthValues(hostname:\"marked.example\",source:SENSOR,key:{SENSOR_KEY:?},resolution:MINUTE,after:\"{}\",until:\"{}\"){{end}}}}",
                boundary - 2,
                ends.last().unwrap(),
            );
            for customers in [vec![1], vec![2], vec![3], vec![1, 2, 3]] {
                let response = schema
                    .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(customers.clone()))
                    .await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let expected: Vec<_> = ends
                    .iter()
                    .filter(|end| {
                        (customers.contains(&1) && **end < boundary)
                            || (customers.contains(&2)
                                && new_start.is_some_and(|start| **end >= start))
                    })
                    .map(|end| json!({"end":end.to_string()}))
                    .collect();
                assert_eq!(
                    response.data.into_json().unwrap()["healthValues"],
                    json!(expected)
                );
                let response = schema.execute_as_scoped_user(
                    "{healthHostList(hostnames:[\"marked.example\"]){edges{node{agents{kind latest{end}}}}}}",
                    Role::SecurityMonitor, Some(customers.clone()),
                ).await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let data = response.data.into_json().unwrap();
                let hosts = data["healthHostList"]["edges"].as_array().unwrap();
                let owner = if stage == 3 { 2 } else { 1 };
                if customers.contains(&owner) {
                    let sensor = hosts[0]["node"]["agents"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|agent| agent["kind"] == "SENSOR")
                        .unwrap();
                    assert_eq!(
                        sensor["latest"],
                        if stage == 3 {
                            json!({"end":ends.last().unwrap().to_string()})
                        } else {
                            json!(null)
                        }
                    );
                } else {
                    assert_eq!(hosts, &Vec::<serde_json::Value>::new());
                }
            }
        }
    }
}
