//! Tests of the device identification API, and the stores, sensors and
//! observations they need.
//!
//! Observations reach review-database the way an agent sends them: the
//! cursors are read, each slot is sent as one batch, and the pending
//! observations are applied. review-database takes the time of its own
//! writes from the clock, and device identification collects from the time
//! it was turned on, so the observations are timed from the slot the first
//! cursor read opens, and the requests are made "now" at a time a test
//! chooses with [`RequestTime`].

mod access;
mod accounts;
mod active_query;
mod changes;
mod channel_sites;
mod checks;
mod classification;
mod collection;
mod conflicts;
mod context;
mod coverage;
mod device_endpoints;
mod device_hosts;
mod devices;
mod duplicates;
mod earlier;
mod endpoints;
mod fingerprints;
mod group_checks;
mod history;
mod host;
mod ipv6;
mod logons;
mod names;
mod network_sites;
mod operator;
mod policy;
mod privilege;
mod resolve;
mod resolve_host;
mod settings;
mod shared_adapters;
mod shared_ips;
mod sites;

use std::{collections::BTreeMap, net::IpAddr};

use review_database::{
    DAI_APPLY_DEFAULT_MAX_COUNT, DaiResolveError, DaiSettings, DaiSettingsUpdate, DaiStoreOutcome,
    Store, dai_network_digest,
};
use review_protocol::types::{
    DaiDhcpMsg, DaiObservation, DaiObservationBatch, DaiObservationBody,
    DaiObservationKind as Kind, DaiSide,
};
use serde_json::Value;

use super::{RequestTime, dai_refusal};
use crate::graphql::{
    Role, TestSchema,
    logging_test_support::CapturedEvents,
    store_failure::test_support::{answered, assert_store_failure},
    time_series_generation_test_support::{insert_generator_node, sensor_name},
};

pub(super) const NS: i64 = 1_000_000_000;
pub(super) const MINUTE: i64 = 60 * NS;
pub(super) const HOUR: i64 = 60 * MINUTE;
pub(super) const DAY: i64 = 24 * HOUR;
/// The length of a slot.
pub(super) const SLOT: i64 = 5 * MINUTE;
/// The customer most tests use.
pub(super) const CUSTOMER: u32 = 1;
/// Another customer.
pub(super) const OTHER: u32 = 2;
/// The Kerberos realm [`enable`] confirms.
pub(super) const REALM: &str = "CORP.EXAMPLE";
/// The DHCP server of the observations.
const SERVER: &str = "10.0.0.254";
/// The lease time of an ACK from [`ack`], in seconds; a binding it starts is
/// in effect for twice as long after its last ACK.
pub(super) const LEASE_SECS: u32 = 300;

/// Returns the address `text`.
pub(super) fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Returns the RFC 3339 text of `nanos`.
pub(super) fn rfc3339(nanos: i64) -> String {
    jiff::Timestamp::from_nanosecond(i128::from(nanos))
        .unwrap()
        .to_string()
}

/// Returns the timestamp in a JSON string.
pub(super) fn timestamp(value: &Value) -> jiff::Timestamp {
    value.as_str().unwrap().parse().unwrap()
}

#[test]
fn timestamp_order_ignores_fractional_precision() {
    let before = serde_json::json!("2026-12-27T05:00:00.1Z");
    let after = serde_json::json!("2026-12-27T05:00:00.100000001Z");
    // Trimming trailing zeros reverses the lexical order of these instants.
    assert!(after.as_str().unwrap() < before.as_str().unwrap());
    assert!(
        timestamp(&after) > timestamp(&before),
        "{after} <= {before}"
    );
}

/// Returns the MAC `n`, a locally administered unicast address, as bytes.
pub(super) fn mac(n: u8) -> Vec<u8> {
    vec![0x02, 0, 0, 0, 0, n]
}

/// Returns the MAC `n` as review-database lists it.
pub(super) fn mac_text(n: u8) -> String {
    format!("02:00:00:00:00:{n:02x}")
}

/// Returns the current time, in nanoseconds since the UNIX epoch.
pub(super) fn wall_clock() -> i64 {
    i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap()
}

/// Applies the DAI retention rules at the time `now`, step by step to the end.
pub(super) fn apply_retention(store: &Store, now: i64) {
    let mut run = review_database::DaiRetentionRun::new(now);
    while !store.apply_dai_retention_step(&mut run).unwrap() {}
}

/// A raw key and value.
type RawRow = (Box<[u8]>, Box<[u8]>);

/// An observation and the time it was seen.
pub(super) struct Seen {
    first: i64,
    last: i64,
    body: DaiObservationBody,
}

impl Seen {
    fn kind(&self) -> Kind {
        match self.body {
            DaiObservationBody::DhcpLease { .. } => Kind::DhcpLease,
            DaiObservationBody::DhcpServer { .. } => Kind::DhcpServer,
            DaiObservationBody::Kerberos { .. } => Kind::Kerberos,
            DaiObservationBody::Ntlm { .. } => Kind::Ntlm,
            DaiObservationBody::Service { .. } => Kind::Service,
            DaiObservationBody::SoftwareString { .. } => Kind::SoftwareString,
            DaiObservationBody::DnsName { .. } => Kind::DnsName,
            DaiObservationBody::IpActivity { .. } => Kind::IpActivity,
            DaiObservationBody::DhcpFingerprint { .. } => Kind::DhcpFingerprint,
            DaiObservationBody::AccountString { .. } => Kind::AccountString,
            DaiObservationBody::MdnsAdvert { .. } => Kind::MdnsAdvert,
            DaiObservationBody::ArpPair { .. } => Kind::ArpPair,
            DaiObservationBody::SynFingerprint { .. } => Kind::SynFingerprint,
            DaiObservationBody::RadiusSession { .. } => Kind::RadiusSession,
            DaiObservationBody::NbnsLlmnrName { .. } => Kind::NbnsLlmnrName,
            DaiObservationBody::SsdpAdvert { .. } => Kind::SsdpAdvert,
            DaiObservationBody::Dhcpv6Lease { .. } => Kind::Dhcpv6Lease,
            DaiObservationBody::NeighborDiscovery { .. } => Kind::NeighborDiscovery,
        }
    }
}

fn lease(time: i64, msg: DaiDhcpMsg, addr: &str, mac_n: u8, hostname: Option<&str>) -> Seen {
    Seen {
        first: time,
        last: time,
        body: DaiObservationBody::DhcpLease {
            time,
            msg,
            ip: ip(addr),
            chaddr: mac(mac_n),
            xid: 1,
            server_ip: ip(SERVER),
            server_id: Some(ip(SERVER)),
            giaddr: ip("0.0.0.0"),
            client_id: None,
            hostname: hostname.map(ToString::to_string),
            lease_secs: Some(LEASE_SECS),
            subnet_mask: None,
            routers: Vec::new(),
        },
    }
}

/// Returns a DHCP ACK of `addr` to MAC `mac_n` at `time`.
pub(super) fn ack(time: i64, addr: &str, mac_n: u8) -> Seen {
    lease(time, DaiDhcpMsg::Ack, addr, mac_n, None)
}

/// Returns a DHCP ACK of `addr` to MAC `mac_n` at `time` carrying the DHCP
/// hostname `hostname`.
pub(super) fn named_ack(time: i64, addr: &str, mac_n: u8, hostname: &str) -> Seen {
    lease(time, DaiDhcpMsg::Ack, addr, mac_n, Some(hostname))
}

/// Returns a verified Kerberos AS-REP for `cname` under `realm` from `addr`
/// at `time`.
pub(super) fn kerberos(time: i64, addr: &str, cname: &str, realm: &str) -> Seen {
    Seen {
        first: time,
        last: time,
        body: DaiObservationBody::Kerberos {
            client_ip: ip(addr),
            realm: realm.to_string(),
            cname: vec![cname.to_string()],
            sname: vec!["krbtgt".to_string()],
            msg_type: 11,
            accepted: true,
            preauth: 2,
            error_code: None,
            server_ip: ip(SERVER),
        },
    }
}

/// Returns a successful NTLM authentication of `user` in `domain` from
/// workstation `workstation` at `addr` at `time`.
pub(super) fn ntlm(time: i64, addr: &str, user: &str, domain: &str, workstation: &str) -> Seen {
    Seen {
        first: time,
        last: time,
        body: DaiObservationBody::Ntlm {
            ip: ip(addr),
            workstation: workstation.to_string(),
            user: user.to_string(),
            domain: domain.to_string(),
            success: true,
            server_ip: ip(SERVER),
        },
    }
}

/// Returns a TCP service on `port` of `addr` seen at `time`.
pub(super) fn service(time: i64, addr: &str, port: u16) -> Seen {
    Seen {
        first: time,
        last: time,
        body: DaiObservationBody::Service {
            server_ip: ip(addr),
            port,
            proto: 6,
            external_client: false,
        },
    }
}

/// Returns the activity of `addr` from `first` to `last`.
pub(super) fn activity(first: i64, last: i64, addr: &str) -> Seen {
    Seen {
        first,
        last,
        body: DaiObservationBody::IpActivity {
            ip: ip(addr),
            side: DaiSide::Client,
        },
    }
}

/// Writes the settings of `customer`: device account identification on, an
/// inactivity multiplier of 2, an hour without a lease, 180 days of
/// evidence aging and the realm [`REALM`].
pub(super) fn enable(store: &Store, customer: u32) {
    let revision = store.dai_settings(customer).unwrap().revision;
    store
        .set_dai_settings(
            customer,
            revision,
            &DaiSettingsUpdate {
                observation_kinds: DaiSettings::default().enabled_observation_kinds(),
                device_account_identification: true,
                inactivity_multiplier: 2,
                no_lease_inactivity_secs: 3600,
                evidence_aging_secs: 180 * 86_400,
                kerberos_preauth_realms: vec![REALM.to_string()],
                coverage_alert_percent: None,
                history_retention_days: None,
                host_kinds: None,
            },
        )
        .unwrap();
}

/// Stores the node `host` of `customer` with a Sensor, and returns the
/// sensor's name.
pub(super) fn sensor(store: &Store, host: &str, customer: u32) -> String {
    insert_generator_node(store, host, customer);
    sensor_name(host)
}

/// The agent of one sensor: its read position per kind, and the sends that
/// move it.
pub(super) struct Agent {
    pub(super) sensor: String,
    customer: u32,
    /// The start of the next slot to send, per kind.
    next: BTreeMap<u8, i64>,
    /// The start of the slot the first cursor read opened, which every
    /// observation of a test is timed from.
    pub(super) start: i64,
}

impl Agent {
    /// Reads the cursors of `sensor`, a sensor of `customer` with device
    /// identification on, as an agent starting does.
    pub(super) fn start(store: &Store, sensor: &str, customer: u32) -> Self {
        let cursors = store
            .dai_cursors(&[sensor.to_string()], wall_clock())
            .unwrap();
        let next: BTreeMap<u8, i64> = cursors
            .entries
            .iter()
            .filter(|entry| entry.sensor == sensor)
            .map(|entry| (entry.kind as u8, entry.cursor))
            .collect();
        let start = *next
            .get(&(Kind::DhcpLease as u8))
            .expect("the cursor read creates a cursor of every kind");
        Self {
            sensor: sensor.to_string(),
            customer,
            next,
            start,
        }
    }

    /// Returns the time `minutes` minutes after [`start`](Self::start).
    pub(super) fn at(&self, minutes: i64) -> i64 {
        self.start + minutes * MINUTE
    }

    /// Sends `seen`, each observation in the slot of its first seen time,
    /// every slot of its kind before it that was not sent yet sent empty.
    pub(super) fn send(&mut self, store: &Store, seen: Vec<Seen>) {
        let mut by_kind: BTreeMap<u8, (Kind, BTreeMap<i64, Vec<DaiObservation>>)> = BTreeMap::new();
        for seen in seen {
            let kind = seen.kind();
            let slot = seen.first - seen.first.rem_euclid(SLOT);
            by_kind
                .entry(kind as u8)
                .or_insert_with(|| (kind, BTreeMap::new()))
                .1
                .entry(slot)
                .or_default()
                .push(DaiObservation {
                    first_seen: seen.first,
                    last_seen: seen.last,
                    count: 1,
                    channel: None,
                    body: seen.body,
                });
        }
        for (kind, slots) in by_kind.into_values() {
            let last = *slots.keys().last().expect("a kind is listed with a slot");
            let mut slots = slots;
            while self.next(kind) <= last {
                let slot = self.next(kind);
                self.send_slot(
                    store,
                    kind,
                    slot,
                    slots.remove(&slot).unwrap_or_default(),
                    None,
                    (0, 0),
                );
            }
        }
    }

    /// Sends every slot of `kinds` not sent yet that starts before `until`,
    /// empty, so their cursors reach `until`.
    pub(super) fn reach(&mut self, store: &Store, kinds: &[Kind], until: i64) {
        for &kind in kinds {
            while self.next(kind) < until {
                let slot = self.next(kind);
                self.send_slot(store, kind, slot, Vec::new(), None, (0, 0));
            }
        }
    }

    /// Sends the slot of `kind` starting at `lost_before`, a slot boundary,
    /// empty, telling the store that the agent skipped everything of the
    /// kind before it, the slots not sent yet becoming a catch-up gap.
    pub(super) fn skip(&mut self, store: &Store, kind: Kind, lost_before: i64) {
        assert_eq!(lost_before.rem_euclid(SLOT), 0, "a slot boundary");
        self.send_slot(
            store,
            kind,
            lost_before,
            Vec::new(),
            Some(lost_before),
            (0, 0),
        );
    }

    /// Sends the next slot empty with the agent's approximate counts of
    /// observations left out, over many devices and for one device.
    pub(super) fn cut_slot(&mut self, store: &Store, kind: Kind, counts: (u64, u64)) {
        self.send_slot(store, kind, self.next(kind), Vec::new(), None, counts);
    }

    fn next(&self, kind: Kind) -> i64 {
        self.next
            .get(&(kind as u8))
            .copied()
            .expect("the cursor read creates a cursor of every kind")
    }

    fn send_slot(
        &mut self,
        store: &Store,
        kind: Kind,
        slot_start: i64,
        observations: Vec<DaiObservation>,
        lost_before: Option<i64>,
        (left_out, left_out_one_device): (u64, u64),
    ) {
        let networks = store.customer_networks_map().get(self.customer).unwrap();
        let batch = DaiObservationBatch {
            restore_generation: store.dai_restore_generation().unwrap(),
            config_epoch: store.dai_sensor_config_epoch(&self.sensor).unwrap(),
            network_digest: dai_network_digest(networks.as_ref()).unwrap().digest,
            sensor: self.sensor.clone(),
            kind,
            slot_start,
            slot_len_secs: 300,
            send_id: u64::try_from(slot_start).unwrap() ^ u64::from(kind as u8),
            part: 0,
            part_count: 1,
            observations,
            last_record_time: Some(slot_start + SLOT),
            late_slots: Vec::new(),
            reextract_mark: None,
            lost_before,
            counted_from: slot_start,
            left_out,
            left_out_one_device,
        };
        let outcome = store.store_dai_observations(&batch, wall_clock()).unwrap();
        assert!(
            matches!(outcome, DaiStoreOutcome::Stored { .. }),
            "{outcome:?}"
        );
        self.next.insert(kind as u8, slot_start + SLOT);
    }
}

/// Applies every pending observation of every sensor.
pub(super) fn apply_all(store: &Store) {
    while let Some(head) = store.dai_pending_heads().unwrap().into_iter().next() {
        store
            .apply_dai_slot(
                &head.sensor,
                head.slot_start,
                DAI_APPLY_DEFAULT_MAX_COUNT,
                wall_clock(),
            )
            .unwrap();
    }
}

/// Runs `query` as a System Administrator, and returns its data, asserting
/// it has no error.
pub(super) async fn data(schema: &TestSchema, query: &str) -> Value {
    let res = schema.execute_as_system_admin(query).await;
    assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
    res.data.into_json().unwrap()
}

/// Runs `query` as a System Administrator at the request time `now`, and
/// returns its data, asserting it has no error.
pub(super) async fn data_at(schema: &TestSchema, query: &str, now: i64) -> Value {
    let res = schema
        .execute_as_system_admin_with_data(query, RequestTime(now))
        .await;
    assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
    res.data.into_json().unwrap()
}

/// Runs `query` as a System Administrator, and returns its one error.
pub(super) async fn refused(schema: &TestSchema, query: &str) -> async_graphql::ServerError {
    let res = schema.execute_as_system_admin(query).await;
    assert_eq!(res.errors.len(), 1, "{query}: {:?}", res.errors);
    res.errors.into_iter().next().unwrap()
}

/// Returns the `extensions.code` of `error`.
pub(super) fn code(error: &async_graphql::ServerError) -> Option<String> {
    match error.extensions.as_ref()?.get("code")? {
        async_graphql::Value::String(code) => Some(code.clone()),
        _ => None,
    }
}

/// Returns the extension `name` of `error` as JSON.
pub(super) fn extension(error: &async_graphql::ServerError, name: &str) -> Value {
    error
        .extensions
        .as_ref()
        .and_then(|extensions| extensions.get(name))
        .cloned()
        .unwrap_or(async_graphql::Value::Null)
        .into_json()
        .unwrap()
}

/// Runs `query` as `role` scoped to `customers`.
pub(super) async fn run_as(
    schema: &TestSchema,
    query: &str,
    role: Role,
    customers: &[u32],
) -> async_graphql::Response {
    schema
        .execute_as_scoped_user(query, role, Some(customers.to_vec()))
        .await
}

/// Returns the default site token of `customer`, creating it if needed.
pub(super) fn default_site(store: &Store, customer: u32) -> String {
    store.ensure_default_site(customer).unwrap()
}

/// Closes the store of `schema`, moves every row of the sensor site
/// history `elapsed` nanoseconds earlier, and opens it again, as if that
/// much time had passed since the site changes.
///
/// review-database takes the time of a site change from the clock, and a
/// change takes effect from the next 5-minute boundary, so a test that
/// checks what holds once a change is in effect moves the change instead of
/// waiting. A row's key ends with its effective time, an `i64` written
/// big-endian with its sign bit flipped, and the customer, a `u32`; its value
/// is left as it is.
pub(super) async fn after(schema: TestSchema, elapsed: i64) -> TestSchema {
    const SENSOR_SITES: &str = "dai sensor site history";
    const SIGN_BIT: u64 = 1 << 63;

    edited(schema, |db| {
        let sensor_sites = db.cf_handle(SENSOR_SITES).unwrap();
        let rows: Vec<RawRow> = db
            .iterator_cf(sensor_sites, rocksdb::IteratorMode::Start)
            .map(Result::unwrap)
            .collect();
        for (key, _) in &rows {
            db.delete_cf(sensor_sites, key).unwrap();
        }
        for (key, value) in rows {
            let (key, customer) = key.split_at(key.len() - 4);
            let (prefix, time) = key.split_at(key.len() - 8);
            let time = u64::from_be_bytes(time.try_into().unwrap()) ^ SIGN_BIT;
            let time = i64::from_be_bytes(time.to_be_bytes()) - elapsed;
            let time = u64::from_be_bytes(time.to_be_bytes()) ^ SIGN_BIT;
            let mut moved = prefix.to_vec();
            moved.extend_from_slice(&time.to_be_bytes());
            moved.extend_from_slice(customer);
            db.put_cf(sensor_sites, moved, value).unwrap();
        }
    })
    .await
}

/// Closes the store of `schema`, changes its database by `edit`, and opens
/// it again.
pub(super) async fn edited(
    schema: TestSchema,
    edit: impl FnOnce(&rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>),
) -> TestSchema {
    const STATES_DIRECTORY: &str = "states.db";

    let TestSchema {
        dir,
        store,
        schema: graphql,
        ..
    } = schema;
    drop(graphql);
    drop(store);
    {
        // Every column family of an existing database has to be opened with
        // it.
        let path = dir.path().join(STATES_DIRECTORY);
        let options = rocksdb::Options::default();
        let column_families = rocksdb::DB::list_cf(&options, &path).unwrap();
        let db = rocksdb::OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_cf(
            &options,
            &path,
            column_families,
        )
        .unwrap();
        edit(&db);
    }
    TestSchema::new_in(
        std::sync::Arc::new(crate::graphql::MockAgentManager {}),
        dir,
    )
    .await
}

#[test]
fn a_refusal_names_its_cause_and_no_context() {
    let error = dai_refusal(anyhow::Error::new(DaiResolveError::TooManyItems {
        count: 1001,
    }));
    assert!(error.message.contains("1001"), "{}", error.message);
    assert!(error.extensions.is_none());

    let error = dai_refusal(
        anyhow::Error::new(review_database::DaiDevicesByIdError::TooManyIds { count: 1001 })
            .context("reading device rows"),
    );
    assert_eq!(
        error.message,
        "a by-id device read takes at most 1000 ids, not 1001"
    );
    assert!(error.extensions.is_none());
}

#[test]
fn an_untyped_error_is_logged_and_answered_with_the_fixed_text() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "an_untyped_error_is_logged_and_answered_with_the_fixed_text",
    ) {
        return;
    }
    let (events, _guard) = CapturedEvents::start();
    let error = dai_refusal(
        anyhow::anyhow!("no row of alice at 192.0.2.7").context("reading the sites of bob"),
    );
    assert_store_failure(
        &answered(error),
        &events,
        "cannot complete a DAI read or write: reading the sites of bob",
    );
    assert_eq!(
        events.errors(),
        [
            "cannot complete a DAI read or write: reading the sites of bob: no row of alice at \
             192.0.2.7"
        ]
    );
}

/// The refusals of each type `dai_refusal` maps, with every code it sets.
#[test]
// The length is that of the table of cases.
#[allow(clippy::too_many_lines)]
fn each_typed_refusal_has_its_text_and_extensions() {
    use review_database::{
        DaiAccountError, DaiActiveQueryError, DaiCheckError, DaiConfigError, DaiDeviceError,
        DaiDevicesByIdError, DaiDuplicateCandidateError, DaiFingerprintLabelError, DaiMergeValue,
        DaiSharedIpCandidateError,
    };
    use serde_json::json;

    let device = uuid::Uuid::from_u128(5);
    let stale_revision = json!({ "code": "STALE_REVISION", "storedRevision": "3" });
    let stale_version = json!({ "code": "STALE_VERSION", "storedVersion": "3" });
    let code = |code: &str| json!({ "code": code });
    let cases: Vec<(anyhow::Error, &str, Value)> = vec![
        (
            DaiActiveQueryError::StaleRevision { stored: 3 }.into(),
            "stale revision",
            stale_revision.clone(),
        ),
        (
            DaiActiveQueryError::RangesOverlap {
                ranges: vec!["192.0.2.0/24".parse().unwrap()],
            }
            .into(),
            "active query ranges overlap",
            json!({ "code": "ACTIVE_QUERY_RANGES_OVERLAP", "ranges": ["192.0.2.0/24"] }),
        ),
        (
            DaiActiveQueryError::SiteNotFound {
                token: "s1".to_string(),
            }
            .into(),
            "active query site not found: s1",
            Value::Null,
        ),
        (
            DaiAccountError::StaleRevision { stored: 3 }.into(),
            "stale revision",
            stale_revision.clone(),
        ),
        (
            DaiAccountError::MachineKind.into(),
            "a machine account kind cannot be edited or assigned",
            Value::Null,
        ),
        (
            DaiCheckError::StaleRevision { stored: 3 }.into(),
            "stale revision",
            stale_revision.clone(),
        ),
        (
            DaiCheckError::UnknownRangeSite {
                site: "s1".to_string(),
            }
            .into(),
            "no site has token \"s1\"",
            json!({ "code": "UNKNOWN_DAI_SITE", "site": "s1" }),
        ),
        (
            DaiConfigError::StaleRevision { stored: 3 }.into(),
            "stale revision",
            stale_revision,
        ),
        (
            DaiConfigError::InvalidSettings {
                field: "observation_kinds",
            }
            .into(),
            "invalid observationKinds",
            Value::Null,
        ),
        (
            DaiConfigError::InvalidSettings {
                field: "host_kinds",
            }
            .into(),
            "invalid hostObservationKinds",
            Value::Null,
        ),
        (
            DaiConfigError::UnknownEndpoint { endpoint: device }.into(),
            "the customer has no endpoint with this id",
            code("UNKNOWN_DAI_ENDPOINT"),
        ),
        (
            DaiConfigError::PoliciesLoseSensors {
                policies: vec![(2, "p2".to_string())],
            }
            .into(),
            "",
            json!({
                "code": "SITE_CHANGE_BREAKS_POLICY",
                "policies": [{ "id": "2", "name": "p2" }],
            }),
        ),
        (
            DaiConfigError::NoStoredSite.into(),
            "the customer has no stored site",
            Value::Null,
        ),
        (
            DaiDeviceError::InvalidMachineAccount.into(),
            "invalid machine account form",
            code("INVALID_MACHINE_ACCOUNT"),
        ),
        (
            DaiDeviceError::MachineAccountHeld { device }.into(),
            "machine account is held by another device",
            json!({ "code": "MACHINE_ACCOUNT_HELD", "deviceId": device.to_string() }),
        ),
        (
            DaiDeviceError::StaleDeviceVersion { stored: 3 }.into(),
            "stale version",
            stale_version.clone(),
        ),
        (
            DaiDeviceError::UnknownVendor.into(),
            "the vendor is not in the vocabulary of the applied classification pack",
            code("INVALID_DAI_CLASSIFICATION"),
        ),
        (
            DaiDeviceError::TagAddedAndRemoved.into(),
            "a tag is both added and removed",
            code("TAG_ADDED_AND_REMOVED"),
        ),
        (
            DaiDeviceError::MergeChoiceNeeded {
                values: vec![DaiMergeValue::Owner],
            }
            .into(),
            "",
            json!({ "code": "CONTEXT_CHOICE_REQUIRED", "fields": ["owner"] }),
        ),
        (
            DaiDeviceError::UnknownConflict { conflict: device }.into(),
            "the customer has no conflict with this id",
            code("UNKNOWN_DAI_CONFLICT"),
        ),
        (
            DaiDeviceError::StaleConflictVersion { stored: 3 }.into(),
            "stale version",
            stale_version,
        ),
        (
            DaiDeviceError::EmptySplit.into(),
            "a split needs at least one identifier to move",
            Value::Null,
        ),
        (
            DaiFingerprintLabelError::UnknownFingerprint.into(),
            "unknown fingerprint",
            code("UNKNOWN_DAI_FINGERPRINT"),
        ),
        (
            DaiFingerprintLabelError::EmptyLabel.into(),
            "a fingerprint label must set a classification field",
            code("INVALID_DAI_CLASSIFICATION"),
        ),
        (
            DaiSharedIpCandidateError::NotFound.into(),
            "no shared IP candidate exists at the address",
            code("UNKNOWN_DAI_SHARED_IP_CANDIDATE"),
        ),
        (
            DaiDuplicateCandidateError::NotFound.into(),
            "no duplicate candidate exists of the two devices",
            code("UNKNOWN_DAI_DUPLICATE_CANDIDATE"),
        ),
        (
            DaiDuplicateCandidateError::SameDevice.into(),
            "both ids name the same device",
            code("UNKNOWN_DAI_DUPLICATE_CANDIDATE"),
        ),
        (
            DaiDevicesByIdError::TooManyIds { count: 1001 }.into(),
            "a by-id device read takes at most 1000 ids, not 1001",
            Value::Null,
        ),
        (
            DaiResolveError::TooManyItems { count: 1001 }.into(),
            "a resolve takes at most 1000 items, not 1001",
            Value::Null,
        ),
    ];
    for (refusal, message, extensions) in cases {
        // Two refusals have a long text of review-database, passed on whole.
        let message = if message.is_empty() {
            refusal.to_string()
        } else {
            message.to_string()
        };
        let error = dai_refusal(refusal);
        assert_eq!(error.message, message);
        assert_eq!(
            serde_json::to_value(&error.extensions).unwrap(),
            extensions,
            "{message}"
        );
    }
}

#[test]
fn new_observation_kinds_convert_both_ways_and_keep_their_graphql_names() {
    use async_graphql::InputType;
    for (kind, gql, name) in [
        (
            Kind::DhcpFingerprint,
            super::DaiObservationKind::DhcpFingerprint,
            "DHCP_FINGERPRINT",
        ),
        (
            Kind::AccountString,
            super::DaiObservationKind::AccountString,
            "ACCOUNT_STRING",
        ),
        (
            Kind::MdnsAdvert,
            super::DaiObservationKind::MdnsAdvert,
            "MDNS_ADVERT",
        ),
        (
            Kind::ArpPair,
            super::DaiObservationKind::ArpPair,
            "ARP_PAIR",
        ),
        (
            Kind::SynFingerprint,
            super::DaiObservationKind::SynFingerprint,
            "SYN_FINGERPRINT",
        ),
        (
            Kind::RadiusSession,
            super::DaiObservationKind::RadiusSession,
            "RADIUS_SESSION",
        ),
        (
            Kind::NbnsLlmnrName,
            super::DaiObservationKind::NbnsLlmnrName,
            "NBNS_LLMNR_NAME",
        ),
        (
            Kind::SsdpAdvert,
            super::DaiObservationKind::SsdpAdvert,
            "SSDP_ADVERT",
        ),
        (
            Kind::Dhcpv6Lease,
            super::DaiObservationKind::Dhcpv6Lease,
            "DHCPV6_LEASE",
        ),
        (
            Kind::NeighborDiscovery,
            super::DaiObservationKind::NeighborDiscovery,
            "NEIGHBOR_DISCOVERY",
        ),
        (Kind::DcLog, super::DaiObservationKind::DcLog, "DC_LOG"),
        (
            Kind::WindowsLogon,
            super::DaiObservationKind::WindowsLogon,
            "WINDOWS_LOGON",
        ),
        (
            Kind::LinuxLogon,
            super::DaiObservationKind::LinuxLogon,
            "LINUX_LOGON",
        ),
        (
            Kind::HostState,
            super::DaiObservationKind::HostState,
            "HOST_STATE",
        ),
        (
            Kind::EndpointReport,
            super::DaiObservationKind::EndpointReport,
            "ENDPOINT_REPORT",
        ),
    ] {
        assert_eq!(super::DaiObservationKind::from(kind), gql);
        assert_eq!(Kind::from(gql), kind);
        assert_eq!(
            gql.to_value(),
            async_graphql::Value::Enum(async_graphql::Name::new(name))
        );
    }
}

#[test]
fn identifier_kinds_convert_both_ways_and_keep_their_graphql_names() {
    use async_graphql::InputType;
    use review_database::DaiIdentifierKind as Stored;

    use super::device::DaiIdentifierKind;
    for (stored, gql, name) in [
        (Stored::Mac, DaiIdentifierKind::Mac, "MAC"),
        (
            Stored::OperatorAssetId,
            DaiIdentifierKind::OperatorAssetId,
            "OPERATOR_ASSET_ID",
        ),
        (
            Stored::MachineAccount,
            DaiIdentifierKind::MachineAccount,
            "MACHINE_ACCOUNT",
        ),
        (
            Stored::EndpointId,
            DaiIdentifierKind::EndpointId,
            "ENDPOINT_ID",
        ),
        (
            Stored::MachineIdHash,
            DaiIdentifierKind::MachineIdHash,
            "MACHINE_ID_HASH",
        ),
        (Stored::Smbios, DaiIdentifierKind::Smbios, "SMBIOS"),
    ] {
        assert_eq!(DaiIdentifierKind::from(stored), gql);
        assert_eq!(Stored::from(gql), stored);
        assert_eq!(
            gql.to_value(),
            async_graphql::Value::Enum(async_graphql::Name::new(name))
        );
    }
}
