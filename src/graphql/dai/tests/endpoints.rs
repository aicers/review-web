//! What endpoints report, as the reads of devices, conflicts, duplicate
//! candidates and resolve answers show it, and the endpoints, reports and
//! tables the tests need.

use review_database::{
    DAI_HOST_APPLY_DEFAULT_MAX_COUNT, DAI_MERGE_DEFAULT_MAX_COUNT, DaiAuditPolicyState,
    DaiEndpointHardware, DaiEndpointReport, DaiEndpointReportTimes, DaiHostSnapshotOutcome,
    DaiImportRow, HostNetworkGroup, OwnedNetwork, SentaEndpoint, SentaEndpointCustomer,
    SentaEndpointEnrollmentAttempt, SentaEndpointEnrollmentResult, SentaEndpointKeysetDocument,
    SentaEndpointKeysetVersion, Store, event::NetworkType,
};
use review_protocol::types::{
    DaiHostGroupRow, DaiHostInterfaceRow, DaiHostObservation, DaiHostObservationBatch,
    DaiHostObservationBody, DaiHostOsFamily, DaiHostOsRow, DaiHostRows, DaiHostSnapshot,
    DaiHostTicket, DaiObservationKind as Kind, HostAccountName,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::devices::{collecting, device_of_mac};
use super::{
    Agent, CUSTOMER, MINUTE, SLOT, ack, apply_all, data, data_at, ip, mac, mac_text, refused,
    rfc3339,
};
use crate::graphql::TestSchema;

/// The install every customer of [`enroll`] is registered with.
const INSTALL: &str = "install-1";
/// The SID of the domain the domain controllers of the tests state.
pub(super) const DOMAIN_SID: &str = "S-1-5-21-1-2-3";
/// How long after the time of a report the store applies it.
pub(super) const APPLY_DELAY: i64 = 15 * MINUTE;

// ---- Endpoints and what they send ----

/// Returns the id of endpoint `n`.
pub(super) fn id(n: u8) -> Uuid {
    Uuid::from_u128(u128::from(n))
}

/// Stores `10.0.0.0/8` and `fd00::/8` as the internal networks of
/// `customer`.
pub(super) fn internal_networks(store: &Store, customer: u32) {
    let networks = ["10.0.0.0/8", "fd00::/8"].map(|network| network.parse().unwrap());
    let network = OwnedNetwork {
        name: "office".to_string(),
        network_type: NetworkType::Intranet,
        group: HostNetworkGroup::new(vec![], networks.to_vec(), vec![]),
    };
    store
        .customer_networks_map()
        .replace(customer, 1, vec![network])
        .unwrap();
}

/// Registers `customer` for endpoints and enrolls `endpoints`, none of them a
/// virtual desktop.
pub(super) fn enroll(store: &Store, customer: u32, endpoints: &[u8]) {
    let installs = store.senta_endpoint_install_map();
    if installs.get(INSTALL).unwrap().is_none() {
        installs.register(INSTALL, "{}", 1).unwrap();
    }
    let recovery_key_version = installs
        .get(INSTALL)
        .unwrap()
        .unwrap()
        .current_recovery_key_version;
    let customer_endpoint_id = Uuid::from_u128(u128::from(customer) << 64);
    store
        .register_senta_endpoint_customer(
            &SentaEndpointCustomer {
                customer_id: customer,
                trust_state: vec![1],
                customer_endpoint_id,
                customer_key_name: "customer-key".to_string(),
                install_id: INSTALL.to_string(),
                last_keyset: SentaEndpointKeysetVersion::default(),
                recovery_key_version,
            },
            &SentaEndpointKeysetDocument {
                customer_id: customer,
                recovery_epoch: 0,
                keyset_version: 1,
                signing_kid: "kid".to_string(),
                jws: "k.s.d".to_string(),
            },
        )
        .unwrap();
    for &n in endpoints {
        enroll_as(store, customer, n, &format!("host-{n}"), "windows", false);
    }
}

/// Enrolls endpoint `n` of `customer`, which [`enroll`] registered, with a host
/// name, a system and whether it is a virtual desktop.
pub(super) fn enroll_as(store: &Store, customer: u32, n: u8, host_name: &str, os: &str, vdi: bool) {
    let spki_hash = [n; 32];
    let attempt_id = Uuid::from_u128(!id(n).as_u128());
    store
        .senta_endpoint_enrollment_attempt_map()
        .insert(&SentaEndpointEnrollmentAttempt {
            spki_hash,
            attempt_id,
            customer_id: customer,
            request: vec![1],
            source_address: ip("127.0.0.1"),
            received_at: 1,
            result: SentaEndpointEnrollmentResult::Pending {
                reason: "awaiting_approval".to_string(),
            },
        })
        .unwrap();
    store
        .approve_senta_endpoint_enrollment(
            &spki_hash,
            attempt_id,
            "e.r.j",
            &SentaEndpoint {
                endpoint_id: id(n),
                customer_id: customer,
                customer_endpoint_id: Uuid::from_u128(u128::from(customer) << 64),
                spki_hash,
                standing: "active".to_string(),
                host_name: host_name.to_string(),
                os: os.to_string(),
                senta_version: "1.0.0".to_string(),
                bundle: "bundle".to_string(),
                // One of a higher number is enrolled later.
                enrolled_at: i64::from(n),
                last_connected_at: 1,
                connected: true,
            },
            vdi,
        )
        .unwrap();
}

/// Returns the hardware whose machine id hash repeats `machine` and whose
/// SMBIOS UUID, if it has one, ends in `smbios`.
pub(super) fn hardware(machine: u8, smbios: Option<u8>) -> DaiEndpointHardware {
    DaiEndpointHardware {
        machine_id_hash: [machine; 32],
        smbios_uuid: smbios.map(smbios_text),
        smbios_serial: None,
    }
}

fn smbios_text(n: u8) -> String {
    format!("4c4c4544-0000-0000-0000-0000000000{n:02x}")
}

fn machine_text(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// Returns a status report of the Windows endpoint `n` at `time` with
/// hardware of its own and `addresses`.
pub(super) fn status(n: u8, time: i64, addresses: &[&str]) -> DaiEndpointReport {
    DaiEndpointReport {
        endpoint: id(n),
        received_at: time,
        hardware: hardware(n, Some(n)),
        audit_policy: DaiAuditPolicyState::Applied,
        os_family: DaiHostOsFamily::Windows,
        addresses: addresses.iter().map(|address| ip(address)).collect(),
    }
}

/// Processes the reports and tables of `endpoints` of `customer` at `now`.
pub(super) fn process(store: &Store, customer: u32, endpoints: &[u8], now: i64) {
    let mut times = DaiEndpointReportTimes::default();
    process_with(store, customer, endpoints, &mut times, now);
}

pub(super) fn process_with(
    store: &Store,
    customer: u32,
    endpoints: &[u8],
    times: &mut DaiEndpointReportTimes,
    now: i64,
) {
    let endpoints: Vec<Uuid> = endpoints.iter().copied().map(id).collect();
    store
        .process_dai_endpoints(customer, &endpoints, times, now)
        .unwrap();
}

/// Stores the complete table `rows` of endpoint `n`, taken and received at
/// `time`.
pub(super) fn table(
    store: &Store,
    customer: u32,
    n: u8,
    time: i64,
    host_name: &str,
    rows: DaiHostRows,
) {
    table_as(store, customer, n, time, host_name, rows, false);
}

/// Stores the table `rows` of endpoint `n`, taken and received at `time`, as a
/// partial one if `partial`.
pub(super) fn table_as(
    store: &Store,
    customer: u32,
    n: u8,
    time: i64,
    host_name: &str,
    rows: DaiHostRows,
    partial: bool,
) {
    let outcome = store
        .store_dai_host_snapshot(
            &DaiHostSnapshot {
                customer_id: customer,
                endpoint: id(n),
                taken_at: time,
                host_name: host_name.to_string(),
                content_hash: format!("{rows:?}"),
                partial,
                part: 0,
                part_count: 1,
                rows,
            },
            time,
        )
        .unwrap();
    assert_eq!(outcome, DaiHostSnapshotOutcome::Stored);
}

/// Stores the interface table of endpoint `n`, which has a wired adapter with
/// the MAC and the static address of each of `adapters`.
pub(super) fn interfaces(store: &Store, customer: u32, n: u8, time: i64, adapters: &[(u8, &str)]) {
    let rows = adapters
        .iter()
        .map(|&(mac_n, address)| DaiHostInterfaceRow {
            name: format!("eth{mac_n}"),
            r#type: Some("ethernet".to_string()),
            mac: Some(mac(mac_n).try_into().unwrap()),
            up: Some(true),
            address: Some(ip(address)),
            prefix_len: Some(24),
            dhcp: Some(false),
            default_route: Some(true),
        })
        .collect();
    let host_name = format!("host-{n}");
    table(
        store,
        customer,
        n,
        time,
        &host_name,
        DaiHostRows::Interface(rows),
    );
}

/// Stores the os table of endpoint `n`, which gives it `role` in `domain`.
pub(super) fn os_table(
    store: &Store,
    customer: u32,
    n: u8,
    time: i64,
    (role, domain): (&str, &str),
) {
    let rows = DaiHostRows::Os(vec![DaiHostOsRow {
        name: Some("an OS".to_string()),
        version: None,
        build: None,
        last_boot: None,
        kernel_release: None,
        edition: None,
        install_time: None,
        domain: Some(domain.to_string()),
        domain_role: Some(role.to_string()),
    }]);
    table(store, customer, n, time, &format!("host-{n}"), rows);
}

/// Stores the tables by which endpoint `n` is a confirmed domain controller
/// that states `domain` for [`DOMAIN_SID`].
pub(super) fn controller(store: &Store, customer: u32, n: u8, time: i64, domain: &str) {
    os_table(store, customer, n, time, ("domain_controller", domain));
    let rows = DaiHostRows::Group(vec![DaiHostGroupRow {
        name: None,
        sid: Some(format!("{DOMAIN_SID}-512")),
        gid: None,
        privileged: None,
        members: None,
        member_names: None,
    }]);
    table(store, customer, n, time, &format!("host-{n}"), rows);
}

/// Returns a ticket for `account` that the domain controller `n` issued to a
/// client at `client` at `time`.
pub(super) fn ticket(n: u8, time: i64, account: &str, client: &str) -> DaiHostObservation {
    DaiHostObservation {
        endpoint: id(n),
        first_seen: time,
        last_seen: time,
        count: 1,
        body: DaiHostObservationBody::DcKerberos {
            account: HostAccountName {
                name: account.to_string(),
                domain: Some("corp.example".to_string()),
                sid: None,
            },
            client_ip: ip(client),
            ticket: DaiHostTicket::Tgt {
                preauth_type: Some(2),
            },
        },
    }
}

/// Stores `observations` of `kind`, all of one slot, received at `now`.
pub(super) fn send(
    store: &Store,
    customer: u32,
    kind: Kind,
    observations: Vec<DaiHostObservation>,
    now: i64,
) {
    let first = observations.first().unwrap().first_seen;
    let batch = DaiHostObservationBatch {
        customer_id: customer,
        kind,
        slot_start: first - first.rem_euclid(SLOT),
        send_id: u64::try_from(now).unwrap(),
        part: 0,
        part_count: 1,
        observations,
    };
    assert_eq!(store.store_dai_host_observations(&batch, now).unwrap(), 0);
}

/// Applies every observation of the endpoints of `customer` that does not
/// wait.
pub(super) fn apply_host(store: &Store, customer: u32, now: i64) {
    while store
        .apply_dai_host_observations(customer, DAI_HOST_APPLY_DEFAULT_MAX_COUNT, now)
        .unwrap()
    {}
}

/// Returns the device endpoint `n` of [`CUSTOMER`] is on.
pub(super) fn device_of(store: &Store, n: u8) -> String {
    store
        .dai_endpoint_device(CUSTOMER, id(n))
        .unwrap()
        .unwrap()
        .to_string()
}

/// Has endpoint `n` of [`CUSTOMER`], whose interface table was stored at
/// `from` at the latest, report `address` every 5 minutes from `from` to
/// `to`, each report being applied in time.
pub(super) fn report_from(store: &Store, n: u8, address: &str, from: i64, to: i64) {
    let mut time = from;
    while time <= to {
        store
            .store_dai_endpoint_report(&status(n, time, &[address]))
            .unwrap();
        process(store, CUSTOMER, &[n], time + APPLY_DELAY);
        time += SLOT;
    }
}

/// A customer as [`collecting`] gives it with internal networks and the
/// endpoints 1 to 4.
pub(super) fn office(schema: &TestSchema) -> (Agent, String) {
    let (agent, site) = collecting(schema);
    let store = schema.store();
    internal_networks(&store, CUSTOMER);
    enroll(&store, CUSTOMER, &[1, 2, 3, 4]);
    (agent, site)
}

// ---- What the reads show ----

fn detail(device: &str) -> String {
    format!(
        r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
            identifiers {{ kind value }} earlierIdentifiers {{ kind value }}
            representativeName names {{ value source }} verdict firstSeen lastSeen
            classification {{ deviceType {{ value grade origin }} roles {{ role origin }} }}
            ipHistory {{ ip evidenceKind }}
        }} }}"#
    )
}

/// Returns the source and the observation kind of each change of `device`,
/// newest first.
async fn changes(schema: &TestSchema, device: &str) -> Vec<Value> {
    let query = format!(
        r#"{{ daiDeviceChanges(customerId: "{CUSTOMER}", deviceId: "{device}") {{
            nodes {{ kind source observationKind reason {{ endpointId mac }} }}
        }} }}"#
    );
    data(schema, &query).await["daiDeviceChanges"]["nodes"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One device, read in each way it can be.
async fn a_device_shows_what_its_endpoint_reported() {
    let schema = TestSchema::new().await;
    let (mut agent, site) = office(&schema);
    let start = agent.start;
    let t = |minutes: i64| start + minutes * MINUTE;
    let device = {
        let store = schema.store();
        os_table(
            &store,
            CUSTOMER,
            1,
            t(0),
            ("domain_controller", "corp.example"),
        );
        interfaces(&store, CUSTOMER, 1, t(0), &[(9, "10.0.0.50")]);
        report_from(&store, 1, "10.0.0.50", t(5), t(60));
        device_of(&store, 1)
    };

    let value = data(&schema, &detail(&device)).await;
    let device_value = &value["daiDevice"];
    // Every identifier the store has, in its order.
    let stored: Vec<Value> = schema
        .store()
        .dai_device(CUSTOMER, device.parse().unwrap(), t(80))
        .unwrap()
        .unwrap()
        .identifiers
        .iter()
        .map(|identifier| json!(identifier.identifier.value))
        .collect();
    let listed = device_value["identifiers"].as_array().unwrap();
    let values: Vec<Value> = listed.iter().map(|row| row["value"].clone()).collect();
    assert_eq!(values, stored);
    for expected in [
        json!({ "kind": "ENDPOINT_ID", "value": id(1).to_string() }),
        json!({ "kind": "MACHINE_ID_HASH", "value": machine_text(1) }),
        json!({ "kind": "SMBIOS", "value": smbios_text(1) }),
        json!({ "kind": "MAC", "value": mac_text(9) }),
    ] {
        assert!(listed.contains(&expected), "{expected} in {listed:?}");
    }
    assert_eq!(device_value["representativeName"], "host-1");
    // No observation has applied to it, but its endpoint shows it.
    assert_eq!(device_value["verdict"], "OBSERVED");
    assert_eq!(device_value["firstSeen"], rfc3339(t(0)));
    assert_eq!(device_value["lastSeen"], rfc3339(t(5)));
    assert_eq!(
        device_value["names"],
        json!([{ "value": "host-1", "source": "HOST" }])
    );
    assert_eq!(
        device_value["classification"],
        json!({
            "deviceType": { "value": "SERVER", "grade": "HIGH", "origin": "SELF_REPORT" },
            "roles": [{ "role": "DOMAIN_CONTROLLER", "origin": "SELF_REPORT" }],
        })
    );
    assert_eq!(
        device_value["ipHistory"],
        json!([{ "ip": "10.0.0.50", "evidenceKind": "ENDPOINT_REPORT" }])
    );
    let history = changes(&schema, &device).await;
    assert_eq!(
        history.last().unwrap(),
        &json!({ "kind": "CREATED", "source": "OBSERVATION", "observationKind": "HOST_STATE", "reason": null })
    );

    // Other hardware replaces the identifiers, which the device held before.
    {
        let store = schema.store();
        let mut report = status(1, t(65), &["10.0.0.50"]);
        report.hardware = hardware(7, None);
        store.store_dai_endpoint_report(&report).unwrap();
        process(&store, CUSTOMER, &[1], t(65));
    }
    let value = data(&schema, &detail(&device)).await;
    let mut earlier = value["daiDevice"]["earlierIdentifiers"]
        .as_array()
        .unwrap()
        .clone();
    earlier.sort_unstable_by_key(|row| row["kind"].to_string());
    assert_eq!(
        earlier,
        [
            json!({ "kind": "MACHINE_ID_HASH", "value": machine_text(1) }),
            json!({ "kind": "SMBIOS", "value": smbios_text(1) }),
        ]
    );
    assert_eq!(
        changes(&schema, &device).await[0],
        json!({ "kind": "CHANGED", "source": "OBSERVATION", "observationKind": "ENDPOINT_REPORT", "reason": null })
    );

    // The resolve answer of the time between.
    agent.reach(
        &schema.store(),
        &[
            Kind::DhcpLease,
            Kind::Kerberos,
            Kind::Ntlm,
            Kind::ArpPair,
            Kind::RadiusSession,
            Kind::Dhcpv6Lease,
        ],
        t(80),
    );
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", withExplanation: true, items: [
            {{ ip: "10.0.0.50", at: "{}" }}
        ]) {{ ... on DaiResolveAnswer {{
            kind site deviceIds deviceName evidenceSources
            explanation {{ bindings {{ deviceId evidenceKind evidence {{ kind }} }} }}
        }} }} }}"#,
        rfc3339(t(40))
    );
    assert_eq!(
        data_at(&schema, &query, t(80)).await,
        json!({ "daiResolve": [{
            "kind": "DEVICE", "site": site, "deviceIds": [device], "deviceName": "host-1",
            "evidenceSources": ["ENDPOINT_REPORT"],
            "explanation": { "bindings": [{
                "deviceId": device, "evidenceKind": "ENDPOINT_REPORT", "evidence": [],
            }] },
        }] })
    );
}

pub(super) fn split(device: &str, identifiers: &[(&str, &str)]) -> String {
    let identifiers = identifiers
        .iter()
        .map(|(kind, value)| format!(r#"{{ kind: {kind}, value: "{value}" }}"#))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"mutation {{ splitDaiDevice(customerId: "{CUSTOMER}", deviceId: "{device}", identifiers: [{identifiers}]) }}"#
    )
}

/// Returns the kinds of the identifiers of `device`, sorted.
async fn kinds_of(schema: &TestSchema, device: &str) -> Vec<String> {
    let value = data(schema, &detail(device)).await;
    let mut kinds: Vec<String> = value["daiDevice"]["identifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["kind"].as_str().unwrap().to_string())
        .collect();
    kinds.sort_unstable();
    kinds
}

#[tokio::test]
async fn a_split_by_an_endpoint_id_takes_the_hardware_identifiers_along() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let device = {
        let store = schema.store();
        interfaces(&store, CUSTOMER, 1, agent.at(0), &[(9, "10.0.0.50")]);
        store
            .store_dai_endpoint_report(&status(1, agent.at(1), &[]))
            .unwrap();
        process(&store, CUSTOMER, &[1], agent.at(1));
        device_of(&store, 1)
    };
    let all = ["ENDPOINT_ID", "MAC", "MACHINE_ID_HASH", "SMBIOS"];
    assert_eq!(kinds_of(&schema, &device).await, all);

    // With what goes along these are all identifiers.
    let endpoint = id(1).to_string();
    refused(
        &schema,
        &split(
            &device,
            &[("ENDPOINT_ID", &endpoint), ("MAC", &mac_text(9))],
        ),
    )
    .await;
    assert_eq!(kinds_of(&schema, &device).await, all);

    let value = data(&schema, &split(&device, &[("ENDPOINT_ID", &endpoint)])).await;
    let new = value["splitDaiDevice"].as_str().unwrap();
    assert_eq!(device_of(&schema.store(), 1), new);
    assert_eq!(
        kinds_of(&schema, new).await,
        ["ENDPOINT_ID", "MACHINE_ID_HASH", "SMBIOS"]
    );
    assert_eq!(kinds_of(&schema, &device).await, ["MAC"]);
}

#[tokio::test]
async fn a_conflict_over_cloned_hardware_gives_its_kind_and_the_detachment_is_automatic() {
    for (smbios, kind, value) in [
        (Some(5), "SMBIOS", smbios_text(5)),
        (None, "MACHINE_ID_HASH", machine_text(5)),
    ] {
        let schema = TestSchema::new().await;
        let (agent, _) = office(&schema);
        {
            let store = schema.store();
            interfaces(&store, CUSTOMER, 1, agent.at(0), &[(9, "10.0.0.50")]);
            // The two take turns, so they are alive at the same time.
            let mut times = DaiEndpointReportTimes::default();
            for (minute, n) in (1..).zip([1, 2, 1, 2]) {
                let mut report = status(n, agent.at(minute), &[]);
                report.hardware = hardware(5, smbios);
                store.store_dai_endpoint_report(&report).unwrap();
                process_with(&store, CUSTOMER, &[n], &mut times, agent.at(minute));
            }
            assert_ne!(device_of(&store, 1), device_of(&store, 2));
        }
        let query = format!(
            r#"{{
                daiConflicts(customerId: "{CUSTOMER}") {{ nodes {{ id identifierKind identifierValue }} }}
                daiChanges(customerId: "{CUSTOMER}", order: NEWEST_FIRST, limit: 10, kinds: [CONFLICT_OPENED]) {{
                    changes {{ conflictId identifierKind }}
                }}
            }}"#
        );
        let answer = data(&schema, &query).await;
        let conflict = &answer["daiConflicts"]["nodes"][0];
        assert_eq!(
            answer,
            json!({
                "daiConflicts": { "nodes": [{
                    "id": conflict["id"], "identifierKind": kind, "identifierValue": value,
                }] },
                "daiChanges": { "changes": [{
                    "conflictId": conflict["id"], "identifierKind": kind,
                }] },
            })
        );
        let detached = device_of(&schema.store(), 2);
        assert_eq!(
            changes(&schema, &detached).await[0],
            json!({ "kind": "SPLIT", "source": "AUTOMATIC", "observationKind": null, "reason": null }),
            "{kind}"
        );
    }
}

/// Two devices, of the MACs 1 and 2, whose adapters endpoint 1 says it has
/// both, with its report processed at the time returned. If `named`, each has
/// an asset id of its own.
pub(super) fn two_adapters(schema: &TestSchema, named: bool) -> ([String; 2], i64) {
    let (mut agent, _) = office(schema);
    let store = schema.store();
    agent.send(
        &store,
        vec![
            ack(agent.at(6), "10.0.0.1", 1),
            ack(agent.at(6), "10.0.0.2", 2),
        ],
    );
    apply_all(&store);
    if named {
        let rows = [1, 2].map(|n| DaiImportRow {
            asset_id: format!("A-{n}"),
            macs: vec![mac(n)],
            ..DaiImportRow::default()
        });
        store.import_dai_devices(CUSTOMER, &rows).unwrap();
    }
    let devices = [1, 2].map(|n| device_of_mac(&store, n));
    let now = agent.at(8);
    interfaces(
        &store,
        CUSTOMER,
        1,
        now,
        &[(1, "10.0.0.1"), (2, "10.0.0.2")],
    );
    store
        .store_dai_endpoint_report(&status(1, now, &["10.0.0.1", "10.0.0.2"]))
        .unwrap();
    process(&store, CUSTOMER, &[1], now);
    (devices, now)
}

const CANDIDATES: &str = "nodes { evidence first { device { deviceId } identifiers { kind value } } \
    second { device { deviceId } identifiers { kind value } } }";

fn candidates() -> String {
    format!(r#"{{ daiDuplicateCandidates(customerId: "{CUSTOMER}") {{ {CANDIDATES} }} }}"#)
}

#[tokio::test]
async fn an_endpoint_makes_two_devices_with_its_macs_a_candidate_without_a_shared_name() {
    let schema = TestSchema::new().await;
    let (mut devices, now) = two_adapters(&schema, true);
    devices.sort_unstable();
    let value = data_at(&schema, &candidates(), now).await;
    let [pair] = value["daiDuplicateCandidates"]["nodes"]
        .as_array()
        .unwrap()
        .as_slice()
    else {
        panic!("one pair: {value}");
    };
    assert_eq!(pair["evidence"], json!(["SAME_ENDPOINT"]));
    let sides = ["first", "second"].map(|side| &pair[side]);
    assert_eq!(
        sides.map(|side| side["device"]["deviceId"].clone()),
        devices
    );
    // The device of the endpoint lists what the endpoint reports, in the
    // order of the store.
    let holder = device_of(&schema.store(), 1);
    let side = sides
        .into_iter()
        .find(|side| side["device"]["deviceId"] == holder.as_str())
        .unwrap();
    let stored: Vec<Value> = schema
        .store()
        .dai_device(CUSTOMER, holder.parse().unwrap(), now)
        .unwrap()
        .unwrap()
        .identifiers
        .iter()
        .map(|identifier| json!(identifier.identifier.value))
        .collect();
    let listed = side["identifiers"].as_array().unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|row| row["value"].clone())
            .collect::<Vec<_>>(),
        stored
    );
    for kind in ["ENDPOINT_ID", "MACHINE_ID_HASH", "SMBIOS"] {
        assert!(listed.iter().any(|row| row["kind"] == kind), "{listed:?}");
    }
}

#[tokio::test]
async fn an_automatic_merge_waits_in_the_queue_and_is_a_change_of_the_source_automatic() {
    let schema = TestSchema::new().await;
    let (devices, now) = two_adapters(&schema, false);
    let holder = device_of(&schema.store(), 1);
    let queued = format!(r#"{{ daiHostCollection(customerId: "{CUSTOMER}") {{ queuedMerges }} }}"#);
    assert_eq!(
        data_at(&schema, &queued, now).await,
        json!({ "daiHostCollection": { "queuedMerges": "1" } })
    );
    let run = schema
        .store()
        .merge_dai_queued_devices(CUSTOMER, DAI_MERGE_DEFAULT_MAX_COUNT, now)
        .unwrap();
    assert_eq!((run.merged, run.left), (1, 0));
    assert_eq!(
        data_at(&schema, &queued, now).await,
        json!({ "daiHostCollection": { "queuedMerges": "0" } })
    );
    let survivor = device_of(&schema.store(), 1);
    assert!(devices.contains(&survivor));
    // The history has the entries of both devices, each with what led to the
    // merge: the endpoint and the MAC the device it was not on held.
    let endpoint = id(1).to_string();
    let mac = mac_text(if holder == devices[0] { 2 } else { 1 });
    let merged: Vec<Value> = changes(&schema, &survivor)
        .await
        .into_iter()
        .filter(|change| change["kind"] == "MERGED")
        .collect();
    let expected = json!({
        "kind": "MERGED", "source": "AUTOMATIC", "observationKind": null,
        "reason": { "endpointId": endpoint, "mac": mac },
    });
    assert_eq!(merged, [expected.clone(), expected]);
    assert_eq!(
        data_at(&schema, &candidates(), now).await,
        json!({ "daiDuplicateCandidates": { "nodes": [] } })
    );
}

#[tokio::test]
async fn an_imported_row_keeps_a_mac_an_endpoint_reported() {
    let schema = TestSchema::new().await;
    let (agent, _) = office(&schema);
    let device = {
        let store = schema.store();
        interfaces(&store, CUSTOMER, 1, agent.at(0), &[(9, "10.0.0.50")]);
        store
            .store_dai_endpoint_report(&status(1, agent.at(1), &[]))
            .unwrap();
        process(&store, CUSTOMER, &[1], agent.at(1));
        device_of(&store, 1)
    };
    let import = |macs: &[String]| {
        format!(
            r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [
                {{ assetId: "A-1", macs: {macs:?}, fixedIps: [] }}
            ]) {{ outcome deviceId }} }}"#
        )
    };
    let value = data(&schema, &import(&[mac_text(8), mac_text(9)])).await;
    assert_eq!(
        value,
        json!({ "importDaiDevices": [{ "outcome": "ATTACHED", "deviceId": device }] })
    );
    data(&schema, &import(&[])).await;
    let value = data(&schema, &detail(&device)).await;
    let macs: Vec<&Value> = value["daiDevice"]["identifiers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["kind"] == "MAC")
        .map(|row| &row["value"])
        .collect();
    assert_eq!(macs, [&json!(mac_text(9))]);
}

#[tokio::test]
async fn a_ticket_in_the_log_of_a_domain_controller_is_evidence_of_an_account() {
    let schema = TestSchema::new().await;
    let (mut agent, _) = office(&schema);
    let time = agent.at(7);
    {
        let store = schema.store();
        agent.send(&store, vec![ack(agent.at(6), "10.0.0.1", 1)]);
        apply_all(&store);
        controller(&store, CUSTOMER, 1, agent.at(0), "corp.example");
        send(
            &store,
            CUSTOMER,
            Kind::DcLog,
            vec![ticket(1, time, "alice", "10.0.0.1")],
            time,
        );
        apply_host(&store, CUSTOMER, time);
    }
    let query = format!(
        r#"{{ daiResolve(customerId: "{CUSTOMER}", withAccounts: true, items: [
            {{ ip: "10.0.0.1", at: "{}" }}
        ]) {{ ... on DaiResolveAnswer {{ accounts {{ name evidenceSources }} }} }} }}"#,
        rfc3339(time)
    );
    assert_eq!(
        data_at(&schema, &query, agent.at(8)).await,
        json!({ "daiResolve": [{ "accounts": [
            { "name": "ALICE@CORP.EXAMPLE", "evidenceSources": ["DC_KERBEROS"] },
        ] }] })
    );
}
