//! Classification reads, replacement overrides and refusal atomicity.

use review_database::{
    ClassificationPack, ClassificationPackOrigin, DaiImportOutcome, DaiImportRow,
    NewClassificationPack, Store,
};
use serde_json::{Value, json};

use super::{CUSTOMER, data, refused};
use crate::graphql::TestSchema;

pub(super) fn apply_pack(store: &Store, n: u8) {
    apply_pack_with_eol(store, n, &json!([]));
}

/// Applies a pack whose end-of-support rows are `eol`.
pub(super) fn apply_pack_with_eol(store: &Store, n: u8, eol: &Value) {
    let pack: ClassificationPack = serde_json::from_value(json!({
        "manifest": {"format":3,"version":format!("20261218.{n}"),"built_at":"2026-12-18T00:00:00Z","sources":[],"files":{}},
        "changes":{"previous_version":null,"rules":{"added":[],"changed":[],"removed":[]},"sources":[]},
        "notice":"Test", "eol":eol,"oui":[],"dhcp":[],"dhcp_vendor_class":[],"mdns":[],"syn":[],"ssh":[
            {"id":"ssh-a","pattern":"^Acme_([0-9.]+)","result":{"device_type":"server","os_family":"windows","os_name":"Windows 11","os_version":"23H2","vendor":"Acme"},"product":"acme:agent","version_group":1,"grade":"high"},
            {"id":"ssh-os-conflict","pattern":"^OtherOs","result":{"os_family":"linux"},"grade":"high"},
            {"id":"ssh-vendor-conflict","pattern":"^OtherVendor","result":{"vendor":format!("Zed {n}")},"grade":"high"},
            {"id":"ssh-b","pattern":"^Printer","result":{"device_type":"printer"},"grade":"high"},
            {"id":"ssh-c","pattern":"^Unversioned","product":"acme:agent","grade":"medium"},
            {"id":"ssh-low","pattern":"^Low","result":{"device_type":"mobile","os_family":"windows","os_name":"Windows 11","os_version":"23H2"},"grade":"low"},
            {"id":"ssh-family","pattern":"^Family","result":{"os_family":"windows"},"grade":"medium"},
            {"id":"ssh-name","pattern":"^Name","result":{"device_type":"server","os_name":"Windows 11"},"grade":"medium"}
        ],"ssdp":[],
        "ua_regexes":{"user_agent_parsers":[],"os_parsers":[],"device_parsers":[]},"ua_map":[],"roles":[{"id":"dns","role":"dns_server","any_service":[{"port":53,"proto":"tcp"}],"grade":"medium"}],
        "products":[{"source":"ssh_banner","name":"Acme","product":"acme:agent"},{"source":"ssh_banner","name":"Unversioned","product":"acme:agent"}],
        "normalize":[
            {"kind":"os_family","value":"windows","display":"Windows"},
            {"kind":"os_family","value":"linux","display":"Linux"},
            {"kind":"os_family","value":"macos","display":"macOS"},
            {"kind":"os_family","value":"ios","display":"iOS"},
            {"kind":"os_family","value":"android","display":"Android"},
            {"kind":"os_family","value":"bsd","display":"BSD"},
            {"kind":"os_family","value":"chromeos","display":"ChromeOS"},
            {"kind":"os_family","value":"embedded","display":"Embedded"},
            {"kind":"os_name","value":"Windows 11","family":"windows"},
            {"kind":"os_name","value":"Ubuntu","family":"linux"},
            {"kind":"os_version","value":"23H2","os_name":"Windows 11"},
            {"kind":"os_version","value":"22H2","os_name":"Windows 11"},
            {"kind":"os_version","value":"24.04","os_name":"Ubuntu"},
            {"kind":"vendor","value":format!("Zed {n}")},
            {"kind":"vendor","value":"Acme"},
            {"kind":"product","value":"acme:agent","display":"Acme Agent"}
        ],
        "host_vendor":[{"id":"host-vendor","match":"Acme Incorporated","vendor":"Acme"}],
        "host_os":[{"id":"host-os","os_family":"windows","name":"Windows 11","build":22631,"os_name":"Windows 11","os_version":"23H2"}]
    })).unwrap();
    store
        .stage_classification_pack(&NewClassificationPack {
            pack: &pack,
            archive: b"test archive",
            archive_sha256: [0; 32],
            origin: ClassificationPackOrigin::Upload,
            fetched_url: None,
            received_at: jiff::Timestamp::UNIX_EPOCH,
        })
        .unwrap();
    store
        .apply_classification_pack(pack.manifest.version, jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
}

fn import(store: &Store, asset: &str) -> String {
    let result = store
        .import_dai_devices(
            CUSTOMER,
            &[DaiImportRow {
                asset_id: asset.into(),
                ..Default::default()
            }],
        )
        .unwrap();
    match result.first().unwrap() {
        DaiImportOutcome::Created { device } => device.to_string(),
        _ => panic!("fresh asset creates a device"),
    }
}
fn detail(id: &str) -> String {
    format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{id}") {{
        version operatorClassification {{ deviceType osFamily osName osVersion vendor addRoles removeRoles }}
        classification {{ deviceType {{ value grade origin evidence {{ input ruleId observedValue }} conflicts {{ value grade evidence {{ input }} }} }}
            osFamily {{ value }} osName {{ value }} osVersion {{ value }} vendor {{ value }}
            roles {{ role grade origin evidence {{ input }} }} packVersion computedAt }}
        softwareProducts {{ product displayName hostVersions versions {{ version firstSeen lastSeen }} }}
    }} }}"#
    )
}
pub(super) async fn set(schema: &TestSchema, id: &str, input: &str) {
    let version = data(schema, &detail(id)).await["daiDevice"]["version"]
        .as_str()
        .unwrap()
        .to_owned();
    let value = data(schema, &mutation(id, &version, input)).await;
    assert_eq!(value["setDaiDeviceClassification"], true);
}
fn mutation(id: &str, version: &str, input: &str) -> String {
    format!(
        r#"mutation {{ setDaiDeviceClassification(customerId: "{CUSTOMER}", deviceId: "{id}", version: "{version}", input: {{ {input} }}) }}"#
    )
}

#[tokio::test]
async fn vocabulary_tracks_apply_and_keeps_version_order() {
    let schema = TestSchema::new().await;
    let query = "{ daiClassificationVocabulary { osNames { name family versions } vendors } }";
    assert_eq!(
        data(&schema, query).await["daiClassificationVocabulary"],
        json!({"osNames":[],"vendors":[]})
    );
    for n in [1, 2] {
        apply_pack(&schema.store(), n);
        let value = data(&schema, query).await;
        assert_eq!(
            value["daiClassificationVocabulary"],
            json!({
                "osNames":[{"name":"Ubuntu","family":"LINUX","versions":["24.04"]},
                    {"name":"Windows 11","family":"WINDOWS","versions":["23H2","22H2"]}],
                "vendors":["Acme",format!("Zed {n}")]
            })
        );
    }
}

#[allow(clippy::too_many_lines)] // Keeps each classification scenario and its checks together.
#[tokio::test]
async fn override_sets_replaces_removes_and_refusals_write_nothing() {
    let schema = TestSchema::new().await;
    let id = import(&schema.store(), "one");
    let initial = data(&schema, &detail(&id)).await;
    assert!(initial["daiDevice"]["operatorClassification"].is_null());
    assert!(initial["daiDevice"]["classification"]["computedAt"].is_null());
    assert_eq!(initial["daiDevice"]["softwareProducts"], json!([]));
    for input in [
        r#"osName: "Windows 11""#,
        r#"osName: "Windows 11", osVersion: "23H2""#,
        r#"vendor: "Acme""#,
    ] {
        let res = refused(&schema, &mutation(&id, "1", input)).await;
        assert_eq!(
            res.extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from("INVALID_DAI_CLASSIFICATION"))
        );
        assert_eq!(data(&schema, &detail(&id)).await, initial);
    }
    set(
        &schema,
        &id,
        "deviceType: SERVER, osFamily: WINDOWS, addRoles: [DNS_SERVER, DNS_SERVER]",
    )
    .await;
    let value = data(&schema, &detail(&id)).await;
    assert_eq!(
        value["daiDevice"]["classification"]["deviceType"]["value"],
        "SERVER"
    );
    assert_eq!(
        value["daiDevice"]["classification"]["deviceType"]["origin"],
        "DEVICE_OPERATOR"
    );
    assert!(value["daiDevice"]["classification"]["deviceType"]["grade"].is_null());
    assert_eq!(
        value["daiDevice"]["operatorClassification"]["addRoles"],
        json!(["DNS_SERVER"])
    );
    let stale = refused(&schema, &mutation(&id, "1", "deviceType: MOBILE")).await;
    let ext = stale.extensions.as_ref().unwrap();
    assert_eq!(stale.message, "stale version");
    assert_eq!(
        ext.get("code"),
        Some(&async_graphql::Value::from("STALE_VERSION"))
    );
    assert_eq!(
        ext.get("storedVersion"),
        Some(&async_graphql::Value::from(
            value["daiDevice"]["version"].as_str().unwrap()
        ))
    );
    assert_eq!(data(&schema, &detail(&id)).await, value);
    apply_pack(&schema.store(), 1);
    set(
        &schema,
        &id,
        r#"osName: "Windows 11", osVersion: "23H2", vendor: "Acme""#,
    )
    .await;
    let value = data(&schema, &detail(&id)).await;
    assert!(value["daiDevice"]["operatorClassification"]["deviceType"].is_null());
    assert_eq!(
        value["daiDevice"]["operatorClassification"]["osFamily"],
        "WINDOWS"
    );
    let version = value["daiDevice"]["version"].as_str().unwrap();
    for input in [
        r#"osName: "unknown""#,
        r#"osName: "Windows 11", osVersion: "unknown""#,
        r#"vendor: " Acme""#,
        r#"osName: "Windows 11", osFamily: LINUX"#,
        r#"osVersion: "23H2""#,
        r#"osName: "Windows 11", osVersion: "24.04""#,
        "addRoles: [SHARED_IP_OWNER]",
        "removeRoles: [SHARED_IP_OWNER]",
        "addRoles: [PRINTER], removeRoles: [PRINTER]",
    ] {
        let res = refused(&schema, &mutation(&id, version, input)).await;
        assert_eq!(
            res.extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from("INVALID_DAI_CLASSIFICATION")),
            "{input}"
        );
        assert_eq!(data(&schema, &detail(&id)).await, value);
    }
    set(&schema, &id, "").await;
    assert!(data(&schema, &detail(&id)).await["daiDevice"]["operatorClassification"].is_null());
    for bad in ["bad", "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e"] {
        let res = refused(&schema, &mutation(bad, "1", "")).await;
        assert_ne!(res.message, "");
    }
}

fn listing(filter: &str, page: &str) -> String {
    format!(
        r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ {filter} }} {page}) {{ totalCount edges {{ cursor node {{ deviceId deviceType osFamily osName vendor roles classificationMarks {{ deviceType {{ grade origin conflicted }} osFamily {{ grade origin conflicted }} osName {{ grade origin conflicted }} vendor {{ grade origin conflicted }} }} }} }} }} }}"#
    )
}

#[tokio::test]
async fn stored_filters_counts_pagination_and_by_id_projection() {
    let schema = TestSchema::new().await;
    apply_pack(&schema.store(), 1);
    let a = import(&schema.store(), "a");
    let b = import(&schema.store(), "b");
    let empty = import(&schema.store(), "empty");
    for id in [&a, &b] {
        set(
            &schema,
            id,
            r#"deviceType: SERVER, osFamily: WINDOWS, vendor: "Acme", addRoles: [DNS_SERVER]"#,
        )
        .await;
    }
    for (filter, count) in [
        ("deviceTypes: [SERVER]", 2),
        ("deviceTypes: [MOBILE]", 0),
        ("osFamilies: [WINDOWS]", 2),
        ("osFamilies: [LINUX]", 0),
        ("roles: [PRINTER, DNS_SERVER]", 2),
        ("roles: [PRINTER]", 0),
        (r#"vendor: "cM""#, 2),
        (r#"vendor: "missing""#, 0),
        ("classificationUnknown: true", 1),
        ("classificationUnknown: false", 2),
        ("", 3),
        (
            "deviceTypes: [SERVER], osFamilies: [WINDOWS], roles: [DNS_SERVER], vendor: \"ac\", classificationUnknown: false, verdicts: [OBSERVED]",
            2,
        ),
    ] {
        let value = data(&schema, &listing(filter, "")).await;
        assert_eq!(
            value["daiDevices"]["totalCount"],
            count.to_string(),
            "{filter}"
        );
    }
    let first = data(&schema, &listing("deviceTypes: [SERVER]", ", first: 1")).await;
    let cursor = first["daiDevices"]["edges"][0]["cursor"].as_str().unwrap();
    let next = data(
        &schema,
        &listing(
            "deviceTypes: [SERVER]",
            &format!(", first: 1, after: \"{cursor}\""),
        ),
    )
    .await;
    let next_cursor = next["daiDevices"]["edges"][0]["cursor"].as_str().unwrap();
    let back = data(
        &schema,
        &listing(
            "deviceTypes: [SERVER]",
            &format!(", last: 1, before: \"{next_cursor}\""),
        ),
    )
    .await;
    assert_eq!(back["daiDevices"]["edges"], first["daiDevices"]["edges"]);
    assert_eq!(next["daiDevices"]["totalCount"], "2");
    let query = format!(
        r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{a}", "{empty}"]) {{ device {{ deviceType osFamily vendor roles classificationMarks {{ deviceType {{ grade origin conflicted }} vendor {{ grade origin conflicted }} }} }} }} }}"#
    );
    let value = data(&schema, &query).await;
    assert_eq!(
        value["daiDevicesById"][0]["device"]["classificationMarks"]["deviceType"],
        json!({"grade":null,"origin":"DEVICE_OPERATOR","conflicted":false})
    );
    assert_eq!(
        value["daiDevicesById"][1]["device"]["classificationMarks"]["deviceType"],
        json!({"grade":null,"origin":null,"conflicted":false})
    );
}

#[tokio::test]
async fn resolve_distinguishes_never_computed_from_computed_empty() {
    use super::devices::collecting;
    use super::{data_at, ip, rfc3339};

    let schema = TestSchema::new().await;
    let (agent, site) = collecting(&schema);
    let result = schema
        .store()
        .import_dai_devices(
            CUSTOMER,
            &[DaiImportRow {
                asset_id: "never-computed".into(),
                fixed_ips: vec![(site, ip("10.0.0.1"))],
                ..Default::default()
            }],
        )
        .unwrap();
    let DaiImportOutcome::Created { device } = result.first().unwrap() else {
        panic!("fresh asset creates a device");
    };
    let id = device.to_string();
    let stored = schema
        .store()
        .dai_device(CUSTOMER, *device, agent.at(61))
        .unwrap()
        .unwrap();
    // The store returns default when there is no stored classification.
    assert_eq!(
        stored.classification,
        review_database::DaiDeviceClassification::default()
    );
    assert!(
        data(&schema, &detail(&id)).await["daiDevice"]["classification"]["computedAt"].is_null()
    );
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [{{ ip: "10.0.0.1", at: "{}" }}]) {{
        ... on DaiResolveAnswer {{ subjectId classification {{ deviceType os roles }} }}
    }} }}"#,
        rfc3339(agent.at(56))
    );
    let expected = json!({"deviceType":null,"os":null,"roles":[]});
    let resolved = data_at(&schema, &query, agent.at(61)).await;
    assert_eq!(resolved["daiResolve"][0]["subjectId"], format!("dev:{id}"));
    assert_eq!(resolved["daiResolve"][0]["classification"], expected);

    apply_pack(&schema.store(), 1);
    assert!(
        schema
            .store()
            .recompute_dai_customer(CUSTOMER, agent.at(60))
            .unwrap()
    );
    let computed = data(&schema, &detail(&id)).await;
    assert_eq!(
        computed["daiDevice"]["classification"]["computedAt"],
        rfc3339(agent.at(60))
    );
    assert_eq!(
        computed["daiDevice"]["classification"]["packVersion"],
        "20261218.1"
    );
    assert_eq!(
        data_at(&schema, &query, agent.at(61)).await["daiResolve"][0]["classification"],
        expected
    );
}

#[tokio::test]
async fn conflicted_os_family_and_vendor_match_no_filter() {
    use review_protocol::types::{
        DaiObservationBody, DaiObservationKind as Kind, DaiSide, DaiSoftwareSource,
    };

    use super::devices::{collecting, device_of_mac};
    use super::{Seen, ack, apply_all, data_at, ip};

    for (text, field, candidates, filters) in [
        (
            "OtherOs",
            "osFamily",
            vec!["WINDOWS", "LINUX"],
            vec![
                "osFamilies: [WINDOWS]",
                "osFamilies: [LINUX]",
                "osFamilies: [WINDOWS, MACOS, IOS, ANDROID, LINUX, BSD, CHROMEOS, EMBEDDED]",
            ],
        ),
        (
            "OtherVendor",
            "vendor",
            vec!["Acme", "Zed 1"],
            vec![r#"vendor: "Acme""#, r#"vendor: "Zed 1""#, r#"vendor: "e""#],
        ),
    ] {
        let schema = TestSchema::new().await;
        apply_pack(&schema.store(), 1);
        let (mut agent, _) = collecting(&schema);
        let time = agent.at(55);
        let mut observations = vec![ack(time, "10.0.0.1", 1)];
        for banner in ["Acme_1.0", text] {
            observations.push(Seen {
                first: time,
                last: time,
                body: DaiObservationBody::SoftwareString {
                    ip: ip("10.0.0.1"),
                    side: DaiSide::Server,
                    source: DaiSoftwareSource::Ssh,
                    text: format!("SSH-2.0-{banner}"),
                },
            });
        }
        {
            let store = schema.store();
            agent.send(&store, observations);
            agent.reach(
                &store,
                &[Kind::DhcpLease, Kind::SoftwareString],
                agent.at(60),
            );
            apply_all(&store);
        }
        let id = device_of_mac(&schema.store(), 1);
        let query = format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{id}") {{ classification {{ {field} {{ value conflicts {{ value }} }} }} }} }}"#
        );
        let detail = data(&schema, &query).await;
        let classified = &detail["daiDevice"]["classification"][field];
        assert!(classified["value"].is_null());
        let mut actual: Vec<_> = classified["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["value"].as_str().unwrap())
            .collect();
        actual.sort_unstable();
        let mut candidates = candidates;
        candidates.sort_unstable();
        assert_eq!(actual, candidates);
        let all = data_at(&schema, &listing("", ""), agent.at(61)).await;
        assert_eq!(all["daiDevices"]["totalCount"], "1");
        assert_eq!(
            all["daiDevices"]["edges"][0]["node"]["classificationMarks"][field]["conflicted"],
            true
        );
        for filter in filters {
            let value = data_at(&schema, &listing(filter, ""), agent.at(61)).await;
            assert_eq!(value["daiDevices"]["totalCount"], "0", "{filter}");
            assert_eq!(value["daiDevices"]["edges"], json!([]), "{filter}");
        }
    }
}

#[tokio::test]
async fn resolve_uses_current_classification_for_devices_and_device_gaps() {
    use review_protocol::types::DaiObservationKind as Kind;

    use super::devices::{collecting, device_of_mac};
    use super::{ack, apply_all, data_at, rfc3339};
    let schema = TestSchema::new().await;
    let (mut agent, _) = collecting(&schema);
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(agent.at(55), "10.0.0.1", 1),
                ack(agent.at(55), "10.0.0.3", 2),
                ack(agent.at(57), "10.0.0.3", 3),
            ],
        );
        agent.reach(&store, &[Kind::DhcpLease], agent.at(60));
        apply_all(&store);
    }
    let id = device_of_mac(&schema.store(), 1);
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [
        {{ ip: "10.0.0.1", at: "{}" }}, {{ ip: "10.0.0.1", at: "{}" }},
        {{ ip: "10.0.0.9", at: "{}" }}, {{ ip: "10.0.0.9", at: "{}" }},
        {{ ip: "10.0.0.3", from: "{}", to: "{}" }}
    ]) {{ ... on DaiResolveAnswer {{ subjectId classification {{ deviceType os roles }} }} }} }}"#,
        rfc3339(agent.at(56)),
        rfc3339(agent.at(62)),
        rfc3339(agent.at(56)),
        rfc3339(agent.at(62)),
        rfc3339(agent.at(55)),
        rfc3339(agent.at(59))
    );
    let empty = json!({"deviceType":null,"os":null,"roles":[]});
    let value = data_at(&schema, &query, agent.at(61)).await;
    assert_eq!(value["daiResolve"][0]["classification"], empty);
    assert_eq!(value["daiResolve"][1]["classification"], empty);
    assert!(value["daiResolve"][2]["classification"].is_null());
    assert!(value["daiResolve"][3]["classification"].is_null());
    assert!(value["daiResolve"][4]["classification"].is_null());
    set(
        &schema,
        &id,
        "deviceType: SERVER, osFamily: WINDOWS, addRoles: [DNS_SERVER]",
    )
    .await;
    let value = data_at(&schema, &query, agent.at(61)).await;
    assert_eq!(
        value["daiResolve"][0]["classification"],
        json!({"deviceType":"SERVER","os":null,"roles":["DNS_SERVER"]})
    );
    apply_pack(&schema.store(), 1);
    let family = data_at(&schema, &query, agent.at(61)).await;
    assert_eq!(family["daiResolve"][0]["classification"]["os"], "Windows");
    set(&schema, &id, r#"osName: "Windows 11", osVersion: "23H2""#).await;
    let value = data_at(&schema, &query, agent.at(61)).await;
    assert_eq!(
        value["daiResolve"][0]["classification"]["os"],
        "Windows 11 23H2"
    );
    assert_eq!(
        value["daiResolve"][1]["classification"]["os"],
        "Windows 11 23H2"
    );
}

#[allow(clippy::too_many_lines)] // Keeps each classification scenario and its checks together.
#[tokio::test]
async fn observed_classification_conflicts_roles_products_and_old_id_override() {
    use review_protocol::types::{
        DaiObservationBody, DaiObservationKind as Kind, DaiSide, DaiSoftwareSource,
    };

    use super::devices::{collecting, device_of_mac};
    use super::{Seen, ack, apply_all, data_at, ip, rfc3339, service};
    let schema = TestSchema::new().await;
    apply_pack(&schema.store(), 1);
    let (mut agent, _) = collecting(&schema);
    let time = agent.at(55);
    let software = |addr: &str, text: &str| Seen {
        first: time,
        last: time,
        body: DaiObservationBody::SoftwareString {
            ip: ip(addr),
            side: DaiSide::Server,
            source: DaiSoftwareSource::Ssh,
            text: text.into(),
        },
    };
    {
        let store = schema.store();
        agent.send(
            &store,
            vec![
                ack(time, "10.0.0.1", 1),
                ack(time, "10.0.0.2", 2),
                service(time, "10.0.0.1", 53),
                software("10.0.0.1", "SSH-2.0-Acme_2.0"),
                software("10.0.0.1", "SSH-2.0-Acme_1.0"),
                software("10.0.0.1", "SSH-2.0-Unversioned"),
                software("10.0.0.2", "SSH-2.0-Acme_2.0"),
                software("10.0.0.2", "SSH-2.0-Printer"),
            ],
        );
        agent.reach(
            &store,
            &[Kind::DhcpLease, Kind::Service, Kind::SoftwareString],
            agent.at(60),
        );
        apply_all(&store);
    }
    let a = device_of_mac(&schema.store(), 1);
    let b = device_of_mac(&schema.store(), 2);
    let value = data(&schema, &detail(&a)).await;
    let c = &value["daiDevice"]["classification"];
    assert_eq!(c["deviceType"]["value"], "SERVER");
    assert_eq!(c["deviceType"]["grade"], "HIGH");
    assert_eq!(c["deviceType"]["origin"], "PACK");
    assert_eq!(c["packVersion"], "20261218.1");
    assert_eq!(c["roles"][0]["role"], "DNS_SERVER");
    assert_eq!(
        value["daiDevice"]["softwareProducts"][0]["displayName"],
        "Acme Agent"
    );
    // No endpoint is on the device.
    assert_eq!(
        value["daiDevice"]["softwareProducts"][0]["hostVersions"],
        json!([])
    );
    let versions = value["daiDevice"]["softwareProducts"][0]["versions"]
        .as_array()
        .unwrap();
    assert_eq!(
        versions
            .iter()
            .map(|v| v["version"].clone())
            .collect::<Vec<_>>(),
        vec![json!("1.0"), json!("2.0"), Value::Null]
    );
    assert_eq!(versions[0]["firstSeen"], rfc3339(time));
    let conflicted = data(&schema, &detail(&b)).await;
    assert!(conflicted["daiDevice"]["classification"]["deviceType"]["value"].is_null());
    assert_eq!(
        conflicted["daiDevice"]["classification"]["deviceType"]["conflicts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let rows = data_at(
        &schema,
        &listing("classificationUnknown: true", ""),
        agent.at(61),
    )
    .await;
    assert_eq!(rows["daiDevices"]["totalCount"], "1");
    assert_eq!(
        rows["daiDevices"]["edges"][0]["node"]["classificationMarks"]["deviceType"],
        json!({"grade":null,"origin":null,"conflicted":true})
    );
    let query = format!(
        r#"{{ daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{a}", "{b}"]) {{
            device {{ deviceType osFamily osName vendor classificationMarks {{
                deviceType {{ grade origin conflicted }}
            }} }}
        }} }}"#
    );
    let by_id = data_at(&schema, &query, agent.at(61)).await;
    assert_eq!(
        by_id["daiDevicesById"][0]["device"],
        json!({
            "deviceType":"SERVER", "osFamily":"WINDOWS", "osName":"Windows 11", "vendor":"Acme",
            "classificationMarks":{"deviceType":{"grade":"HIGH","origin":"PACK","conflicted":false}}
        })
    );
    assert!(by_id["daiDevicesById"][1]["device"]["deviceType"].is_null());
    assert_eq!(
        by_id["daiDevicesById"][1]["device"]["classificationMarks"]["deviceType"],
        json!({"grade":null,"origin":null,"conflicted":true})
    );
    let filtered = data_at(&schema, &listing("deviceTypes: [SERVER]", ""), agent.at(61)).await;
    assert_eq!(filtered["daiDevices"]["totalCount"], "1");
    assert_eq!(filtered["daiDevices"]["edges"][0]["node"]["deviceId"], a);
    assert_eq!(
        filtered["daiDevices"]["edges"][0]["node"]["classificationMarks"]["deviceType"],
        by_id["daiDevicesById"][0]["device"]["classificationMarks"]["deviceType"]
    );
    set(&schema, &a, "addRoles: [PRINTER]").await;
    let roles = data(&schema, &detail(&a)).await;
    assert_eq!(
        roles["daiDevice"]["classification"]["roles"][0]["origin"],
        "PACK"
    );
    assert_eq!(
        roles["daiDevice"]["classification"]["roles"][1]["origin"],
        "DEVICE_OPERATOR"
    );
    data(&schema,&format!(r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{a}", others: ["{b}"]) }}"#)).await;
    set(&schema, &b, "deviceType: NETWORK").await;
    assert_eq!(
        data(&schema, &detail(&a)).await["daiDevice"]["classification"]["deviceType"]["value"],
        "NETWORK"
    );
}

#[tokio::test]
async fn list_keeps_low_values_while_resolve_checks_name_and_version_independently() {
    use review_protocol::types::{
        DaiObservationBody, DaiObservationKind as Kind, DaiSide, DaiSoftwareSource,
    };

    use super::devices::collecting;
    use super::{Seen, ack, apply_all, data_at, ip, rfc3339};
    let schema = TestSchema::new().await;
    apply_pack(&schema.store(), 1);
    let (mut agent, _) = collecting(&schema);
    let time = agent.at(55);
    let mut observations = Vec::new();
    for (mac, addr, texts) in [
        (1, "10.0.0.1", vec!["Low"]),
        (2, "10.0.0.2", vec!["Low", "Family"]),
        (3, "10.0.0.3", vec!["Low", "Name"]),
        (4, "10.0.0.4", vec!["Acme_1.0", "Printer"]),
    ] {
        observations.push(ack(time, addr, mac));
        for text in texts {
            observations.push(Seen {
                first: time,
                last: time,
                body: DaiObservationBody::SoftwareString {
                    ip: ip(addr),
                    side: DaiSide::Server,
                    source: DaiSoftwareSource::Ssh,
                    text: format!("SSH-2.0-{text}"),
                },
            });
        }
    }
    {
        let store = schema.store();
        agent.send(&store, observations);
        agent.reach(
            &store,
            &[Kind::DhcpLease, Kind::SoftwareString],
            agent.at(60),
        );
        apply_all(&store);
    }
    let at = rfc3339(agent.at(56));
    let items = (1..=4)
        .map(|n| format!(r#"{{ ip: "10.0.0.{n}", at: "{at}" }}"#))
        .collect::<Vec<_>>()
        .join(",");
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", items: [{items}]) {{
        ... on DaiResolveAnswer {{ classification {{ deviceType os roles }} }}
    }} }}"#
    );
    let value = data_at(&schema, &query, agent.at(61)).await;
    for (index, expected) in [
        json!({"deviceType":null,"os":null,"roles":[]}),
        json!({"deviceType":null,"os":"Windows","roles":[]}),
        json!({"deviceType":"SERVER","os":"Windows 11","roles":[]}),
        json!({"deviceType":null,"os":"Windows 11 23H2","roles":[]}),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(value["daiResolve"][index]["classification"], expected);
    }
    let low = data_at(
        &schema,
        &listing("deviceTypes: [MOBILE], osFamilies: [WINDOWS]", ""),
        agent.at(61),
    )
    .await;
    assert_eq!(low["daiDevices"]["totalCount"], "2");
    for edge in low["daiDevices"]["edges"].as_array().unwrap() {
        assert_eq!(edge["node"]["deviceType"], "MOBILE");
        assert_eq!(edge["node"]["osFamily"], "WINDOWS");
        assert_eq!(edge["node"]["osName"], "Windows 11");
        assert_eq!(
            edge["node"]["classificationMarks"]["deviceType"],
            json!({"grade":"LOW","origin":"PACK","conflicted":false})
        );
    }
}
