//! Unknown fingerprints: the list, the device filter, the labels and the
//! export.

use review_database::{
    ClassificationPack, ClassificationPackOrigin, DaiPageDirection, DaiPageRequest,
    DaiSettingsUpdate, NewClassificationPack, Store,
};
use review_protocol::types::{
    DaiDhcpClientMsg, DaiObservationBody as Body, DaiObservationKind as Kind,
};
use serde_json::{Value, json};

use super::devices::{collecting, device_of_mac};
use super::{
    Agent, CUSTOMER, DAY, Seen, ack, apply_all, code, data, data_at, ip, mac_text, refused, rfc3339,
};
use crate::graphql::{TEST_PRODUCT_VERSION, TestSchema};

/// A memo no response, error or export line may carry.
const MEMO: &str = "private label memo";
/// A well-formed hash of no fingerprint.
const NO_SUCH_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Returns a DHCP request of MAC `mac_n` with the parameter request list
/// `param_req_list` and the vendor class `class_id`.
pub(super) fn dhcp(mac_n: u8, param_req_list: &[u8], class_id: &[u8]) -> Body {
    Body::DhcpFingerprint {
        mac: [2, 0, 0, 0, 0, mac_n],
        msg: DaiDhcpClientMsg::Request,
        param_req_list: param_req_list.to_vec(),
        class_id: class_id.to_vec(),
        client_id_type: None,
        client_arch: Vec::new(),
        lease_secs: None,
        htype: 1,
        hops: 0,
        flags: 0,
        sname: String::new(),
        file: String::new(),
        ip_ttl: None,
        renewing: false,
    }
}

/// Returns a TCP SYN from `addr`.
pub(super) fn syn(
    addr: &str,
    ip_ttl: u8,
    df: bool,
    window: u16,
    window_scale: Option<u8>,
    mss: Option<u16>,
    options: &[u8],
) -> Body {
    Body::SynFingerprint {
        ip: ip(addr),
        mac: None,
        ip_ttl,
        df,
        tcp_flags: 2,
        window,
        window_scale,
        mss,
        options: options.to_vec(),
    }
}

/// Turns on the collection of both fingerprint kinds for the customer
/// `collecting` set up, and returns an agent started after that.
pub(super) fn fingerprinting(store: &Store, sensor: &str) -> Agent {
    let settings = store.dai_settings(CUSTOMER).unwrap();
    store
        .set_dai_settings(
            CUSTOMER,
            settings.revision,
            &DaiSettingsUpdate {
                device_account_identification: true,
                observation_kinds: vec![Kind::DhcpFingerprint, Kind::SynFingerprint],
                inactivity_multiplier: 2,
                no_lease_inactivity_secs: 3600,
                evidence_aging_secs: 86_400,
                kerberos_preauth_realms: vec![],
                coverage_alert_percent: None,
                history_retention_days: None,
                host_kinds: None,
            },
        )
        .unwrap();
    Agent::start(store, sensor, CUSTOMER)
}

/// Applies the classification pack `20261218.{n}`: OS names, versions and
/// vendors to label with, and, when `match_a` is set, a DHCP rule that
/// matches the fingerprint `A` and gives the vendor `Zed`.
pub(super) fn apply_pack(store: &Store, n: u8, match_a: bool, syn: &[(u16, &str)]) {
    let dhcp = if match_a {
        json!([{"id":"dhcp-a","param_req_list":[1,3,6,15],"class_id":"^MSFT","result":{"vendor":"Zed"},"grade":"high"}])
    } else {
        json!([])
    };
    let syn: Vec<Value> = syn
        .iter()
        .map(|(window, family)| {
            json!({"id": format!("syn-{window}"), "ttl": 64, "df": true, "window": window,
                "window_scale": null, "mss": null, "options": [],
                "result": {"os_family": family}, "grade": "medium"})
        })
        .collect();
    let pack: ClassificationPack = serde_json::from_value(json!({
        "manifest": {"format":2,"version":format!("20261218.{n}"),"built_at":"2026-12-18T00:00:00Z","sources":[],"files":{}},
        "changes":{"previous_version":null,"rules":{"added":[],"changed":[],"removed":[]},"sources":[]},
        "notice":"Test", "eol":[],"oui":[],"dhcp":dhcp,"dhcp_vendor_class":[],"mdns":[],"syn":syn,"ssh":[],"ssdp":[],
        "ua_regexes":{"user_agent_parsers":[],"os_parsers":[],"device_parsers":[]},"ua_map":[],"roles":[],
        "products":[],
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
            {"kind":"os_version","value":"24.04","os_name":"Ubuntu"},
            {"kind":"vendor","value":"Acme"},
            {"kind":"vendor","value":"Zed"}
        ]
    }))
    .unwrap();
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

/// Four fingerprints on three devices, with no classification pack applied:
///
/// - `A`, DHCP with a vendor class, on the devices of MACs 1 and 2;
/// - `B`, DHCP without a vendor class, on the device of MAC 3;
/// - `S1`, SYN with every value, on the device of MAC 1;
/// - `S2`, SYN without its nullable values, on the device of MAC 3.
struct Fixture {
    schema: TestSchema,
    site: String,
    /// The time the fingerprints were seen.
    seen: i64,
    /// The time of the requests.
    now: i64,
    /// The devices of MACs 1, 2 and 3.
    devices: [String; 3],
}

impl Fixture {
    async fn new() -> Self {
        let schema = TestSchema::new().await;
        let (initial, site) = collecting(&schema);
        let (seen, now, devices) = {
            let store = schema.store();
            let mut agent = fingerprinting(&store, &initial.sensor);
            let seen = agent.at(2);
            let mut observations = vec![
                ack(agent.at(1), "10.0.0.1", 1),
                ack(agent.at(1), "10.0.0.2", 2),
                ack(agent.at(1), "10.0.0.3", 3),
            ];
            observations.extend(
                [
                    dhcp(1, &[1, 3, 6, 15], b"MSFT 5.0"),
                    dhcp(2, &[1, 3, 6, 15], b"MSFT 5.0"),
                    dhcp(3, &[1, 3], b""),
                    syn(
                        "10.0.0.1",
                        57,
                        true,
                        64240,
                        Some(7),
                        Some(1460),
                        &[2, 4, 8, 1, 3],
                    ),
                    syn("10.0.0.3", 120, false, 12345, None, None, &[]),
                ]
                .into_iter()
                .map(|body| Seen {
                    first: seen,
                    last: seen,
                    body,
                }),
            );
            agent.send(&store, observations);
            agent.reach(
                &store,
                &[Kind::DhcpLease, Kind::DhcpFingerprint, Kind::SynFingerprint],
                agent.at(60),
            );
            apply_all(&store);
            let devices = [1, 2, 3].map(|n| device_of_mac(&store, n));
            (seen, agent.at(55), devices)
        };
        Self {
            schema,
            site,
            seen,
            now,
            devices,
        }
    }

    /// Returns the store's list, in its order.
    fn stored(&self) -> Vec<review_database::DaiUnknownFingerprint> {
        self.schema
            .store()
            .dai_unknown_fingerprints(
                CUSTOMER,
                None,
                None,
                &DaiPageRequest {
                    from: None,
                    direction: DaiPageDirection::Forward,
                    limit: usize::MAX,
                },
            )
            .unwrap()
            .rows
    }

    /// Returns the hash of the listed fingerprint of `kind` that has the
    /// value `field` = `value`.
    fn hash(&self, kind: &str, field: &str, value: &Value) -> String {
        self.stored()
            .into_iter()
            .find(|row| {
                format!("{:?}", row.kind).eq_ignore_ascii_case(kind)
                    && row.fingerprint[field] == *value
            })
            .unwrap()
            .fingerprint_hash
    }

    fn a(&self) -> String {
        self.hash("dhcp", "class_id", &json!("MSFT 5.0"))
    }

    fn b(&self) -> String {
        self.hash("dhcp", "class_id", &Value::Null)
    }

    fn s1(&self) -> String {
        self.hash("syn", "window", &json!(64240))
    }

    fn s2(&self) -> String {
        self.hash("syn", "window", &json!(12345))
    }

    async fn list(&self, args: &str) -> Value {
        data(&self.schema, &list(args)).await["daiUnknownFingerprints"].clone()
    }

    /// Returns the list as nodes.
    async fn nodes(&self, args: &str) -> Vec<Value> {
        self.list(args).await["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect()
    }

    /// Returns the listed fingerprint `hash`, or null.
    async fn node(&self, hash: &str) -> Value {
        self.nodes("first: 100")
            .await
            .into_iter()
            .find(|node| node["fingerprintHash"] == hash)
            .unwrap_or(Value::Null)
    }

    /// Returns the classification of the device `n` (0 to 2) as
    /// `field: [value, origin]`.
    async fn classification(&self, n: usize) -> Value {
        let query = format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{}") {{ version classification {{
                deviceType {{ value origin }} osFamily {{ value origin }} osName {{ value origin }}
                osVersion {{ value origin }} vendor {{ value origin }} }} }} }}"#,
            self.devices[n]
        );
        let value = data_at(&self.schema, &query, self.now).await;
        let classification = &value["daiDevice"]["classification"];
        let mut fields = serde_json::Map::new();
        for field in ["deviceType", "osFamily", "osName", "osVersion", "vendor"] {
            let field_value = &classification[field];
            fields.insert(
                field.to_string(),
                json!([field_value["value"], field_value["origin"]]),
            );
        }
        Value::Object(fields)
    }

    async fn version(&self, n: usize) -> String {
        let query = format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{}") {{ version }} }}"#,
            self.devices[n]
        );
        data_at(&self.schema, &query, self.now).await["daiDevice"]["version"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Sets the label of the fingerprint `hash` of `kind` to `label`.
    async fn set(&self, kind: &str, hash: &str, label: &str) {
        let value = data(&self.schema, &set(kind, hash, label)).await;
        assert_eq!(value["setDaiFingerprintLabel"], true);
    }

    async fn remove(&self, kind: &str, hash: &str) {
        let value = data(&self.schema, &remove(kind, hash)).await;
        assert_eq!(value["removeDaiFingerprintLabel"], true);
    }

    /// Returns everything a refused label change must leave as it was: the
    /// list and the classification of each device.
    async fn everything(&self) -> Value {
        let mut devices = Vec::new();
        for n in 0..3 {
            devices.push(self.classification(n).await);
            devices.push(json!(self.version(n).await));
        }
        json!({"list": self.list("first: 100").await, "devices": devices})
    }
}

const NODE: &str = "kind fingerprintHash devices firstSeen lastSeen matchedByPack
    fingerprint { __typename
        ... on DaiDhcpFingerprintValue { paramReqList classId }
        ... on DaiSynFingerprintValue { ttl df window windowScale mss options } }
    label { deviceType osFamily osName osVersion vendor memo labeledAt }";

fn list(args: &str) -> String {
    format!(
        r#"{{ daiUnknownFingerprints(customerId: "{CUSTOMER}" {args}) {{
            totalCount pageInfo {{ hasPreviousPage hasNextPage endCursor }}
            edges {{ cursor node {{ {NODE} }} }} }} }}"#
    )
}

fn set(kind: &str, hash: &str, label: &str) -> String {
    format!(
        r#"mutation {{ setDaiFingerprintLabel(customerId: "{CUSTOMER}", kind: {kind}, fingerprintHash: "{hash}", label: {{ {label} }}) }}"#
    )
}

fn remove(kind: &str, hash: &str) -> String {
    format!(
        r#"mutation {{ removeDaiFingerprintLabel(customerId: "{CUSTOMER}", kind: {kind}, fingerprintHash: "{hash}") }}"#
    )
}

fn export() -> String {
    format!(r#"{{ daiUnknownFingerprintExport(customerId: "{CUSTOMER}") }}"#)
}

/// Returns the UTC date of `nanos`.
fn date(nanos: i64) -> String {
    jiff::Timestamp::from_nanosecond(i128::from(nanos))
        .unwrap()
        .strftime("%Y-%m-%d")
        .to_string()
}

/// Asserts that `error` has the `extensions.code` `expected` and carries no
/// memo.
fn assert_code(error: &async_graphql::ServerError, expected: &str) {
    assert_eq!(code(error).as_deref(), Some(expected), "{error:?}");
    assert!(!format!("{error:?}").contains(MEMO), "{error:?}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Every field of every row, checked together.
async fn the_list_shows_every_field_of_both_kinds_in_the_store_order() {
    let f = Fixture::new().await;
    let day = date(f.seen);
    let stored = f.stored();
    let nodes = f.nodes("first: 100").await;
    assert_eq!(
        nodes
            .iter()
            .map(|node| node["fingerprintHash"].as_str().unwrap().to_string())
            .collect::<Vec<_>>(),
        stored
            .iter()
            .map(|row| row.fingerprint_hash.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(nodes.len(), 4);
    // Most devices first, then DHCP before SYN.
    assert_eq!(nodes[0]["fingerprintHash"], f.a());
    assert_eq!(nodes[1]["fingerprintHash"], f.b());
    let common = |kind: &str, hash: String, devices: &str, fingerprint: Value| {
        json!({
            "kind": kind, "fingerprintHash": hash, "devices": devices,
            "firstSeen": day, "lastSeen": day, "matchedByPack": false,
            "fingerprint": fingerprint, "label": null,
        })
    };
    for expected in [
        common(
            "DHCP",
            f.a(),
            "2",
            json!({"__typename": "DaiDhcpFingerprintValue", "paramReqList": [1, 3, 6, 15], "classId": "MSFT 5.0"}),
        ),
        common(
            "DHCP",
            f.b(),
            "1",
            json!({"__typename": "DaiDhcpFingerprintValue", "paramReqList": [1, 3], "classId": null}),
        ),
        common(
            "SYN",
            f.s1(),
            "1",
            json!({"__typename": "DaiSynFingerprintValue", "ttl": 64, "df": true, "window": 64240,
                "windowScale": 7, "mss": 1460, "options": [2, 4, 8, 1, 3]}),
        ),
        common(
            "SYN",
            f.s2(),
            "1",
            json!({"__typename": "DaiSynFingerprintValue", "ttl": 128, "df": false, "window": 12345,
                "windowScale": null, "mss": null, "options": []}),
        ),
    ] {
        assert!(nodes.contains(&expected), "{expected} not in {nodes:?}");
    }
    for node in &nodes {
        let hash = node["fingerprintHash"].as_str().unwrap();
        assert_eq!(hash.len(), 64);
        assert!(
            hash.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }

    // Pages of one continue without gaps or repeats across the three
    // fingerprints of one device each.
    let mut paged = Vec::new();
    let mut after = String::new();
    loop {
        let page = f.list(&format!("first: 1 {after}")).await;
        assert_eq!(page["totalCount"], "4");
        let edges = page["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);
        paged.push(edges[0]["node"].clone());
        assert_eq!(page["pageInfo"]["hasPreviousPage"], !after.is_empty());
        if page["pageInfo"]["hasNextPage"] == false {
            break;
        }
        after = format!(
            r#", after: "{}""#,
            page["pageInfo"]["endCursor"].as_str().unwrap()
        );
    }
    assert_eq!(paged, nodes);
    let page = f.list("first: 2").await;
    let cursor = page["pageInfo"]["endCursor"].as_str().unwrap();
    let rest = f.nodes(&format!(r#"first: 2, after: "{cursor}""#)).await;
    assert_eq!(rest, nodes[2..]);

    // The filters, alone and together.
    let a = f.a();
    f.set("DHCP", &a, "deviceType: SERVER").await;
    for (args, expected) in [
        ("kind: DHCP", vec![f.a(), f.b()]),
        (
            "kind: SYN",
            vec![
                nodes[2]["fingerprintHash"].as_str().unwrap().into(),
                nodes[3]["fingerprintHash"].as_str().unwrap().into(),
            ],
        ),
        ("labeled: true", vec![f.a()]),
        (
            "labeled: false",
            vec![
                f.b(),
                nodes[2]["fingerprintHash"].as_str().unwrap().into(),
                nodes[3]["fingerprintHash"].as_str().unwrap().into(),
            ],
        ),
        ("kind: DHCP, labeled: false", vec![f.b()]),
        ("kind: DHCP, labeled: true", vec![f.a()]),
        ("kind: SYN, labeled: true", vec![]),
    ] {
        let page = f.list(&format!("{args}, first: 100")).await;
        let hashes: Vec<String> = page["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| {
                edge["node"]["fingerprintHash"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(hashes, expected, "{args}");
        assert_eq!(page["totalCount"], expected.len().to_string(), "{args}");
    }
    let page = f.list("kind: SYN, labeled: false, first: 1").await;
    assert_eq!(page["totalCount"], "2");
    assert_eq!(page["pageInfo"]["hasNextPage"], true);

    let error = refused(&f.schema, &list(r#", after: "not a cursor", first: 1"#)).await;
    assert_ne!(error.message, "");
}

#[tokio::test]
async fn the_device_list_selects_the_devices_counted_for_a_fingerprint() {
    let f = Fixture::new().await;
    let devices = |filter: String| {
        let schema = &f.schema;
        let now = f.now;
        async move {
            let query = format!(
                r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ {filter} }}, first: 100) {{ totalCount edges {{ node {{ deviceId }} }} }} }}"#
            );
            let value = data_at(schema, &query, now).await;
            let mut ids: Vec<String> = value["daiDevices"]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .map(|edge| edge["node"]["deviceId"].as_str().unwrap().to_string())
                .collect();
            ids.sort_unstable();
            assert_eq!(value["daiDevices"]["totalCount"], ids.len().to_string());
            ids
        }
    };
    let fingerprint = |kind: &str, hash: &str| {
        format!(r#"fingerprint: {{ kind: {kind}, fingerprintHash: "{hash}" }}"#)
    };
    let mut two = vec![f.devices[0].clone(), f.devices[1].clone()];
    two.sort_unstable();
    assert_eq!(devices(fingerprint("DHCP", &f.a())).await, two);
    assert_eq!(f.node(&f.a()).await["devices"], "2");
    assert_eq!(
        devices(fingerprint("SYN", &f.s2())).await,
        vec![f.devices[2].clone()]
    );
    // With the other filters.
    let site = &f.site;
    assert_eq!(
        devices(format!(
            r#"{}, sites: ["{site}"]"#,
            fingerprint("DHCP", &f.a())
        ))
        .await,
        two
    );
    assert_eq!(
        devices(format!(
            r#"{}, sites: ["nosuchst"]"#,
            fingerprint("DHCP", &f.a())
        ))
        .await,
        Vec::<String>::new()
    );
    assert_eq!(
        devices(format!(
            r#"{}, network: "10.0.0.2/32""#,
            fingerprint("DHCP", &f.a())
        ))
        .await,
        vec![f.devices[1].clone()]
    );
    // The hash of A under the other kind, and a hash of nothing, select none.
    assert_eq!(
        devices(fingerprint("SYN", &f.a())).await,
        Vec::<String>::new()
    );
    assert_eq!(
        devices(fingerprint("DHCP", NO_SUCH_HASH)).await,
        Vec::<String>::new()
    );
    for malformed in [
        "abc".to_string(),
        f.a().to_uppercase(),
        format!("{}0", f.a()),
        format!("{}g", &f.a()[1..]),
    ] {
        let query = format!(
            r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ {} }}) {{ totalCount }} }}"#,
            fingerprint("DHCP", &malformed)
        );
        let error = refused(&f.schema, &query).await;
        assert!(error.message.contains("fingerprintHash"), "{error:?}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One sequence of label changes and the classifications after each.
async fn labels_classify_their_devices_until_removed() {
    let f = Fixture::new().await;
    let (a, b, s1) = (f.a(), f.b(), f.s1());

    // Without a pack, a type alone is a label; the memo may be left out.
    f.set("DHCP", &b, "deviceType: PRINTER").await;
    let label = f.node(&b).await["label"].clone();
    assert_eq!(
        json!({"deviceType": label["deviceType"], "osFamily": label["osFamily"], "osName": label["osName"],
            "osVersion": label["osVersion"], "vendor": label["vendor"], "memo": label["memo"]}),
        json!({"deviceType": "PRINTER", "osFamily": null, "osName": null, "osVersion": null, "vendor": null, "memo": ""})
    );
    assert_eq!(
        f.classification(2).await["deviceType"],
        json!(["PRINTER", "FINGERPRINT_OPERATOR"])
    );
    f.set(
        "DHCP",
        &a,
        &format!("deviceType: WORKSTATION, memo: {MEMO:?}"),
    )
    .await;

    // The pack matches A from now on; it stays listed as it is labelled.
    apply_pack(&f.schema.store(), 1, true, &[]);
    while !f
        .schema
        .store()
        .recompute_dai_customer(CUSTOMER, f.now)
        .unwrap()
    {}
    let node = f.node(&a).await;
    assert_eq!(node["matchedByPack"], true);
    assert_eq!(node["label"]["memo"], MEMO);
    assert_eq!(node["label"]["deviceType"], "WORKSTATION");
    assert_eq!(f.node(&b).await["matchedByPack"], false);
    for n in [0, 1] {
        let classification = f.classification(n).await;
        assert_eq!(
            classification["deviceType"],
            json!(["WORKSTATION", "FINGERPRINT_OPERATOR"])
        );
        assert_eq!(classification["vendor"], json!(["Zed", "PACK"]));
    }

    // A replacement sets every field and a new time; the family is the
    // name's.
    let first = node["label"]["labeledAt"].clone();
    let full = format!(
        r#"deviceType: SERVER, osName: "Windows 11", osVersion: "23H2", vendor: "Acme", memo: {MEMO:?}"#
    );
    f.set("DHCP", &a, &full).await;
    let label = f.node(&a).await["label"].clone();
    assert_ne!(label["labeledAt"], first);
    assert_eq!(label["osFamily"], "WINDOWS");
    assert_eq!(label["osName"], "Windows 11");
    assert_eq!(label["osVersion"], "23H2");
    assert_eq!(label["vendor"], "Acme");
    let labelled = json!({
        "deviceType": ["SERVER", "FINGERPRINT_OPERATOR"],
        "osFamily": ["WINDOWS", "FINGERPRINT_OPERATOR"],
        "osName": ["Windows 11", "FINGERPRINT_OPERATOR"],
        "osVersion": ["23H2", "FINGERPRINT_OPERATOR"],
        "vendor": ["Acme", "FINGERPRINT_OPERATOR"],
    });
    assert_eq!(f.classification(0).await, labelled);
    assert_eq!(f.classification(1).await, labelled);

    // A change of the memo alone keeps the time.
    let versions = [f.version(0).await, f.version(1).await];
    f.set(
        "DHCP",
        &a,
        r#"deviceType: SERVER, osName: "Windows 11", osVersion: "23H2", vendor: "Acme", memo: "edited""#,
    )
    .await;
    let edited = f.node(&a).await["label"].clone();
    assert_eq!(edited["labeledAt"], label["labeledAt"]);
    assert_eq!(edited["memo"], "edited");
    assert_eq!([f.version(0).await, f.version(1).await], versions);

    // A replacement with fewer fields drops the others.
    f.set("DHCP", &a, "deviceType: SERVER").await;
    let fewer = f.node(&a).await["label"].clone();
    assert_eq!(fewer["osName"], Value::Null);
    assert_eq!(fewer["vendor"], Value::Null);
    assert_eq!(fewer["memo"], "");
    let classification = f.classification(0).await;
    assert_eq!(classification["osName"], json!([null, null]));
    assert_eq!(classification["vendor"], json!(["Zed", "PACK"]));

    // Each refused check writes nothing.
    f.set("DHCP", &a, &full).await;
    let before = f.everything().await;
    for (kind, hash, fields, expected) in [
        ("DHCP", a.as_str(), "", "INVALID_DAI_CLASSIFICATION"),
        (
            "DHCP",
            a.as_str(),
            r#"osName: "Unknown OS""#,
            "INVALID_DAI_CLASSIFICATION",
        ),
        (
            "DHCP",
            a.as_str(),
            r#"osName: "Windows 11", osVersion: "1.0""#,
            "INVALID_DAI_CLASSIFICATION",
        ),
        (
            "DHCP",
            a.as_str(),
            r#"vendor: "Globex""#,
            "INVALID_DAI_CLASSIFICATION",
        ),
        (
            "DHCP",
            a.as_str(),
            r#"osName: "Windows 11", osFamily: LINUX"#,
            "INVALID_DAI_CLASSIFICATION",
        ),
        (
            "DHCP",
            a.as_str(),
            r#"osVersion: "23H2""#,
            "INVALID_DAI_CLASSIFICATION",
        ),
        (
            "DHCP",
            a.as_str(),
            r#"osName: "Ubuntu", osVersion: "23H2""#,
            "INVALID_DAI_CLASSIFICATION",
        ),
        (
            "DHCP",
            NO_SUCH_HASH,
            "deviceType: SERVER",
            "UNKNOWN_DAI_FINGERPRINT",
        ),
        (
            "SYN",
            a.as_str(),
            "deviceType: SERVER",
            "UNKNOWN_DAI_FINGERPRINT",
        ),
    ] {
        for label in [format!("{fields} memo: {MEMO:?}"), fields.to_string()] {
            let error = refused(&f.schema, &set(kind, hash, &label)).await;
            assert_code(&error, expected);
            assert_eq!(f.everything().await, before, "{label}");
        }
    }
    let error = refused(&f.schema, &remove("DHCP", NO_SUCH_HASH)).await;
    assert_code(&error, "UNKNOWN_DAI_FINGERPRINT");
    for malformed in ["abc".to_string(), a.to_uppercase()] {
        for mutation in [
            set("DHCP", &malformed, "deviceType: SERVER"),
            remove("DHCP", &malformed),
        ] {
            let error = refused(&f.schema, &mutation).await;
            assert!(error.message.contains("fingerprintHash"), "{error:?}");
            assert!(!error.message.contains(&malformed), "{error:?}");
        }
    }
    assert_eq!(f.everything().await, before);

    // A device override decides the type and, as it sets a family, every OS
    // field; the label still decides the vendor.
    let version = f.version(1).await;
    let mutation = format!(
        r#"mutation {{ setDaiDeviceClassification(customerId: "{CUSTOMER}", deviceId: "{}", version: "{version}", input: {{ deviceType: MOBILE, osFamily: LINUX }}) }}"#,
        f.devices[1]
    );
    data(&f.schema, &mutation).await;
    assert_eq!(
        f.classification(1).await,
        json!({
            "deviceType": ["MOBILE", "DEVICE_OPERATOR"],
            "osFamily": ["LINUX", "DEVICE_OPERATOR"],
            "osName": [null, null],
            "osVersion": [null, null],
            "vendor": ["Acme", "FINGERPRINT_OPERATOR"],
        })
    );
    assert_eq!(f.classification(0).await, labelled);

    // A removal leaves another label's value, the pack's value or nothing.
    f.set("SYN", &s1, r#"deviceType: PRINTER, osName: "Ubuntu""#)
        .await;
    assert_eq!(f.classification(0).await, labelled);
    f.remove("DHCP", &a).await;
    assert_eq!(
        f.classification(0).await,
        json!({
            "deviceType": ["PRINTER", "FINGERPRINT_OPERATOR"],
            "osFamily": ["LINUX", "FINGERPRINT_OPERATOR"],
            "osName": ["Ubuntu", "FINGERPRINT_OPERATOR"],
            "osVersion": [null, null],
            "vendor": ["Zed", "PACK"],
        })
    );
    assert_eq!(
        f.classification(1).await,
        json!({
            "deviceType": ["MOBILE", "DEVICE_OPERATOR"],
            "osFamily": ["LINUX", "DEVICE_OPERATOR"],
            "osName": [null, null],
            "osVersion": [null, null],
            "vendor": ["Zed", "PACK"],
        })
    );
    // The pack matches A, so it left the list with its label.
    assert_eq!(f.node(&a).await, Value::Null);
    let error = refused(&f.schema, &remove("DHCP", &a)).await;
    assert_code(&error, "UNKNOWN_DAI_FINGERPRINT");

    // S1 has a device and the pack does not match it: it stays, unlabelled,
    // and a second removal changes nothing.
    f.remove("SYN", &s1).await;
    let node = f.node(&s1).await;
    assert_eq!(node["label"], Value::Null);
    assert_eq!(node["devices"], "1");
    let after_removal = f.everything().await;
    f.remove("SYN", &s1).await;
    assert_eq!(f.everything().await, after_removal);
    assert_eq!(
        f.classification(0).await,
        json!({
            "deviceType": [null, null],
            "osFamily": [null, null],
            "osName": [null, null],
            "osVersion": [null, null],
            "vendor": ["Zed", "PACK"],
        })
    );
}

#[tokio::test]
async fn a_labelled_fingerprint_without_devices_leaves_with_its_label() {
    let f = Fixture::new().await;
    let (b, s2) = (f.b(), f.s2());
    f.set("DHCP", &b, "deviceType: PRINTER").await;
    // Retention removes the evidence of every device.
    f.schema
        .store()
        .apply_dai_retention(f.seen + 400 * DAY)
        .unwrap();
    let node = f.node(&b).await;
    assert_eq!(node["devices"], "0");
    assert_eq!(node["label"]["deviceType"], "PRINTER");
    assert_eq!(f.node(&s2).await, Value::Null);
    f.remove("DHCP", &b).await;
    assert_eq!(f.node(&b).await, Value::Null);
    assert_eq!(f.list("first: 10").await["totalCount"], "0");
}

/// Returns the lines of an export, each parsed, asserting that every line
/// ends with a newline.
fn lines(text: &str) -> Vec<Value> {
    assert!(text.ends_with('\n'), "{text:?}");
    text.split_terminator('\n')
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Returns the keys of `value`, sorted.
fn keys(value: &Value) -> Vec<String> {
    let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort_unstable();
    keys
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // The header and every row form, checked together.
async fn the_export_has_a_header_and_one_portable_row_per_fingerprint() {
    // Without fingerprints, the first line only.
    let schema = TestSchema::new().await;
    let now = super::wall_clock();
    let value = data_at(&schema, &export(), now).await;
    let text = value["daiUnknownFingerprintExport"].as_str().unwrap();
    assert_eq!(
        lines(text),
        vec![json!({
            "format": 1, "exported_at": rfc3339(now), "product_version": TEST_PRODUCT_VERSION,
            "pack_version": null,
        })]
    );
    assert_eq!(text.matches('\n').count(), 1);

    let f = Fixture::new().await;
    let day = date(f.seen);
    let (a, b, s1, s2) = (f.a(), f.b(), f.s1(), f.s2());
    // Without a pack, and without labels.
    let value = data_at(&f.schema, &export(), f.now).await;
    let rows = lines(value["daiUnknownFingerprintExport"].as_str().unwrap());
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0]["pack_version"], Value::Null);
    let stored = f.stored();
    for (row, stored) in rows[1..].iter().zip(&stored) {
        assert_eq!(row["fingerprint_hash"], stored.fingerprint_hash);
        assert_eq!(
            keys(row),
            [
                "devices",
                "fingerprint",
                "fingerprint_hash",
                "first_seen",
                "kind",
                "last_seen"
            ]
        );
    }
    let row = |hash: &str| {
        rows[1..]
            .iter()
            .find(|row| row["fingerprint_hash"] == hash)
            .unwrap()
            .clone()
    };
    assert_eq!(
        row(&a),
        json!({"kind": "dhcp", "fingerprint": {"param_req_list": [1, 3, 6, 15], "class_id": "MSFT 5.0"},
            "fingerprint_hash": a, "devices": 2, "first_seen": day, "last_seen": day})
    );
    assert_eq!(
        row(&b)["fingerprint"],
        json!({"param_req_list": [1, 3], "class_id": null})
    );
    assert_eq!(
        row(&s1),
        json!({"kind": "syn", "fingerprint": {"ttl": 64, "df": true, "window": 64240, "window_scale": 7,
            "mss": 1460, "options": [2, 4, 8, 1, 3]},
            "fingerprint_hash": s1, "devices": 1, "first_seen": day, "last_seen": day})
    );
    assert_eq!(
        row(&s2)["fingerprint"],
        json!({"ttl": 128, "df": false, "window": 12345, "window_scale": null, "mss": null, "options": []})
    );
    assert_eq!(keys(&row(&s2)["fingerprint"]).len(), 6);

    // With a pack, a full label, a partial label and none.
    apply_pack(&f.schema.store(), 2, false, &[]);
    f.set(
        "DHCP",
        &a,
        &format!(
            r#"deviceType: WORKSTATION, osFamily: WINDOWS, osName: "Windows 11", osVersion: "23H2", vendor: "Acme", memo: {MEMO:?}"#
        ),
    )
    .await;
    f.set("SYN", &s2, &format!(r#"osName: "Ubuntu", memo: {MEMO:?}"#))
        .await;
    let now = f.now + 7;
    let value = data_at(&f.schema, &export(), now).await;
    let text = value["daiUnknownFingerprintExport"].as_str().unwrap();
    let rows = lines(text);
    assert_eq!(
        rows[0],
        json!({
            "format": 1, "exported_at": rfc3339(now), "product_version": TEST_PRODUCT_VERSION,
            "pack_version": "20261218.2",
        })
    );
    assert_eq!(keys(&rows[0]).len(), 4);
    let row = |hash: &str| {
        rows[1..]
            .iter()
            .find(|row| row["fingerprint_hash"] == hash)
            .unwrap()
            .clone()
    };
    assert_eq!(
        row(&a)["label"],
        json!({"device_type": "workstation", "os_family": "windows", "os_name": "Windows 11",
            "os_version": "23H2", "vendor": "Acme"})
    );
    assert_eq!(
        row(&s2)["label"],
        json!({"os_family": "linux", "os_name": "Ubuntu"})
    );
    assert_eq!(keys(&row(&a)).len(), 7);
    for hash in [&b, &s1] {
        assert!(row(hash).get("label").is_none());
    }
    // Nothing of the installation leaves.
    for forbidden in [
        MEMO.to_string(),
        "memo".to_string(),
        f.site.clone(),
        "10.0.0.".to_string(),
        mac_text(1),
        "customer".to_string(),
        "site".to_string(),
        "labeled".to_string(),
        "set_at".to_string(),
    ]
    .into_iter()
    .chain(f.devices.iter().cloned())
    {
        assert!(!text.contains(&forbidden), "{forbidden} in {text}");
    }
}
