//! Detection events by session: the events about raw events that share the
//! capture point and the Community ID.
//!
//! Only an event about a single raw event whose body has a Community ID
//! belongs to a session. The capture point is the event's sensor with the
//! input port and the channel VLAN tag of the body, never the event's own
//! `origin`. The Community ID is computed by review-protocol for the seed a
//! caller gives, and is not stored.
//!
//! A caller scoped to customers names only sensors these have now, and gets
//! only the events stored for these customers.

use std::{
    collections::{BTreeMap, HashSet},
    iter::Peekable,
};

use async_graphql::{Context, Result, SimpleObject};
use review_database::{
    Store, StoredDetectionEvent,
    event::{ArrivalKey, Direction, EventDb, EventFilter, EventIterator, InvalidEvent},
};
use review_protocol::types::{
    DetectionEvent, RawEventBody, Target,
    raw_event::{self, CaptureOrigin},
};
use tracing::error;

use super::{exclusive_range, is_event_read_failure, readable_event, timestamp_nanos};
use crate::{
    error_with_caller,
    graphql::{
        customer_access::{customer_sensor_names, is_member, users_customers},
        dai::coded,
        timestamp::Timestamp,
    },
};

/// The most sessions one `detectionSessionKeys` call returns.
const MAX_SESSIONS: usize = 10_000;
/// The most detection times one `detectionSessionKeys` call returns, over all
/// of its sessions.
const MAX_SESSION_TIMES: usize = 50_000;
/// The most arrival index rows read at once. Their records are held in memory
/// together.
pub(super) const ARRIVAL_PAGE: usize = 1_000;
/// The key of the last arrival index row an arrival time can have: rows are
/// ordered by the bytes of the event key, of which these are the highest.
const LAST_EVENT_KEY_OF_ARRIVAL: i128 = -1;
/// The arrival time returned when no event has arrived yet: one nanosecond
/// before the earliest an event can be given, which is the Unix epoch.
const BEFORE_EVERY_ARRIVAL: i64 = -1;

const TOO_MANY_DETECTIONS: &str = "TOO_MANY_DETECTIONS";

/// The sessions that have detections, and the arrival time up to which
/// detections were considered.
#[derive(SimpleObject)]
pub(super) struct DetectionSessionKeys {
    /// The sessions, each once, in the order of their sensor, input port,
    /// `channelVlan` and Community ID.
    keys: Vec<DetectionSessionKey>,
    /// The arrival time up to which detections were considered: the
    /// `arrivedUntil` that was given, or else the arrival time of the latest
    /// event when the query ran.
    ///
    /// Pass it back unchanged, to the nanosecond, to get the same list again.
    /// It is set also when no event has arrived yet; passing that value back
    /// gives an empty list, whatever arrived since.
    arrived_until: Timestamp,
}

/// A session that has detections: a combination of sensor, input port,
/// `channelVlan` and Community ID.
#[derive(SimpleObject)]
struct DetectionSessionKey {
    /// The sensor name, as in the `sensor` of the detections.
    sensor: String,
    /// The input port of the sensor, as in the raw events. Empty for records
    /// that have no input port.
    input_port: String,
    /// The VLAN tag that marks the channel, as in the raw events. Null means
    /// no channel tag; it does not mean "any tag".
    channel_vlan: Option<u16>,
    /// The Community ID of the raw events for the seed that was given.
    community_id: String,
    /// The time of each detection of the session, in ascending order. Two
    /// detections with the same time, such as two about one raw event, give
    /// that time twice, so the length is the number of detections.
    times: Vec<Timestamp>,
}

/// The arguments of `detectionSessionKeys`.
pub(super) struct SessionKeysInput {
    pub(super) start: Timestamp,
    pub(super) end: Timestamp,
    pub(super) sensors: Vec<String>,
    pub(super) seed: u16,
    pub(super) arrived_until: Option<Timestamp>,
}

/// Returns the sessions that have detections in the time range of `input` on
/// its sensors, among the events the caller may see.
pub(super) fn load_keys(
    ctx: &Context<'_>,
    input: SessionKeysInput,
) -> Result<DetectionSessionKeys> {
    let store = crate::graphql::get_store(ctx)?;
    let customers = check_sensors(ctx, &store, &input.sensors)?;
    let range = exclusive_range(Some(input.start.into()), Some(input.end.into()))?;
    let sensors: HashSet<String> = input.sensors.into_iter().collect();
    let events = store.events();

    // Read before the events, so that every event up to it is among them.
    let arrived_until = match input.arrived_until {
        Some(time) => timestamp_nanos(time.into())?,
        None => events
            .latest_arrival()
            .map_err(|e| read_failure(ctx, "events", &e))?
            .unwrap_or(BEFORE_EVERY_ARRIVAL),
    };
    let sessions = match range {
        // An arrival time is never negative, and a negative one would sort
        // after the others in the index.
        Some(range) if arrived_until >= 0 && !sensors.is_empty() => {
            let selection = KeysSelection {
                customers,
                sensors,
                seed: input.seed,
                arrived_until,
            };
            detected_sessions(ctx, &events, range, &selection)?
        }
        _ => BTreeMap::new(),
    };

    Ok(DetectionSessionKeys {
        keys: sessions
            .into_iter()
            .map(|(key, times)| DetectionSessionKey {
                sensor: key.sensor,
                input_port: key.input_port,
                channel_vlan: key.channel_vlan,
                community_id: key.community_id,
                times,
            })
            .collect(),
        arrived_until: jiff::Timestamp::from_nanosecond(i128::from(arrived_until))?.into(),
    })
}

/// The events `detectionSessionKeys` considers in its time range.
struct KeysSelection {
    /// The customers whose events the caller may see, or `None` for all.
    customers: Option<Vec<u32>>,
    sensors: HashSet<String>,
    seed: u16,
    /// The latest arrival time of the events, which is not negative.
    arrived_until: i64,
}

/// Returns the sessions of the events of `selection` whose key is in `range`,
/// with the times of their events in order.
fn detected_sessions(
    ctx: &Context<'_>,
    events: &EventDb<'_>,
    range: (i128, i128),
    selection: &KeysSelection,
) -> Result<BTreeMap<SessionKey, Vec<Timestamp>>> {
    let arrived = EventSnapshot::new(events, range)
        .and_then(|snapshot| snapshot.arrived_until(selection.arrived_until))
        .map_err(|e| read_failure(ctx, "events", &e))?;

    let mut sessions = BTreeMap::<SessionKey, Vec<Timestamp>>::new();
    let mut count = 0;
    for item in arrived {
        let Some((_, record)) = readable_event(ctx, item)? else {
            continue;
        };
        let event = record.event();
        if !is_member(selection.customers.as_deref(), record.stamp().customer_id)
            || !event
                .sensor
                .as_ref()
                .is_some_and(|sensor| selection.sensors.contains(sensor))
        {
            continue;
        }
        let Some(session) = SessionKey::of(event, selection.seed) else {
            continue;
        };
        count += 1;
        if count > MAX_SESSION_TIMES {
            return Err(too_many(MAX_SESSION_TIMES, "detections"));
        }
        sessions.entry(session).or_default().push(event.time.into());
        if sessions.len() > MAX_SESSIONS {
            return Err(too_many(MAX_SESSIONS, "sessions"));
        }
    }
    Ok(sessions)
}

/// The stored events with a key in a range, as they were at one moment.
///
/// A record does not tell when it arrived, and the arrival index is read from
/// snapshots of its own, each later than that of the records.
/// [`EventSnapshot::arrived_until`] makes up for what changed in between.
pub(super) struct EventSnapshot<'e> {
    events: &'e EventDb<'e>,
    range: (i128, i128),
    records: EventIterator<'e>,
    /// An arrival time no event of the snapshot is later than, or `None` if
    /// none has arrived.
    latest_arrival: Option<i64>,
}

impl<'e> EventSnapshot<'e> {
    /// Takes a snapshot of the events with a key in `range`, both ends
    /// inclusive.
    ///
    /// # Errors
    ///
    /// Returns an error if the arrival time of the latest event cannot be
    /// read.
    pub(super) fn new(events: &'e EventDb<'e>, range: (i128, i128)) -> anyhow::Result<Self> {
        // The arrival time is read after the snapshot is taken, to cover it.
        let records = events.iter_from(range.0, Direction::Forward);
        Ok(Self {
            events,
            range,
            records,
            latest_arrival: events.latest_arrival()?,
        })
    }

    /// Returns the events of the snapshot that arrived up to `arrived_until`,
    /// which is not negative, without those removed since the snapshot.
    ///
    /// The index row of an event goes when the event is removed, so a late
    /// event of the snapshot can be missing from the index. It is then missing
    /// from the records read after the index, too, and only an event found in
    /// both reads of the records is returned.
    ///
    /// A removed event also frees its key, which another event can be stored
    /// under before the second read. That event arrived after the snapshot, so
    /// the index is read on for the arrivals up to the second read. Only a key
    /// that is freed twice during the call, around that read, escapes this:
    /// the store has no read of records along with their arrival times that
    /// would rule it out.
    ///
    /// Each read of the index ends at an arrival time taken before it, so that
    /// events that keep arriving do not prolong it.
    ///
    /// # Errors
    ///
    /// Returns an error if the arrival index cannot be read.
    pub(super) fn arrived_until(self, arrived_until: i64) -> anyhow::Result<ArrivedEvents<'e>> {
        let mut late = LateEvents::new(self.range, arrived_until);
        let kept = match self.latest_arrival {
            Some(latest) if latest > arrived_until => {
                late.read(self.events, latest)?;
                let kept = self.events.iter_from(self.range.0, Direction::Forward);
                if let Some(latest) = self.events.latest_arrival()? {
                    late.read(self.events, latest)?;
                }
                Some(kept.peekable())
            }
            // The snapshot holds no late event.
            _ => None,
        };
        Ok(ArrivedEvents {
            last_key: self.range.1,
            records: self.records,
            late: late.keys,
            kept,
        })
    }
}

/// An iterator over the events [`EventSnapshot::arrived_until`] returns, in
/// key order, and over the errors of reading them.
pub(super) struct ArrivedEvents<'e> {
    last_key: i128,
    records: EventIterator<'e>,
    /// The keys of the events that arrived too late.
    late: HashSet<i128>,
    /// The events stored after `late` was read, or `None` if `records` holds
    /// no late event.
    kept: Option<Peekable<EventIterator<'e>>>,
}

impl ArrivedEvents<'_> {
    /// Returns whether the event `key` was still stored after the late events
    /// were read. The keys have to be asked for in ascending order.
    fn is_kept(&mut self, key: i128) -> Result<bool, InvalidEvent> {
        let Some(kept) = &mut self.kept else {
            return Ok(true);
        };
        // A record that cannot be decoded is passed over: `records` reports
        // it.
        while let Some(item) =
            kept.next_if(|item| !matches!(item, Ok((kept_key, _)) if *kept_key >= key))
        {
            if let Err(e) = item
                && is_event_read_failure(&e)
            {
                return Err(e);
            }
        }
        Ok(matches!(kept.peek(), Some(Ok((kept_key, _))) if *kept_key == key))
    }
}

impl Iterator for ArrivedEvents<'_> {
    type Item = Result<(i128, StoredDetectionEvent), InvalidEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (key, record) = match self.records.next()? {
                Ok(event) => event,
                Err(e) => return Some(Err(e)),
            };
            if key > self.last_key {
                return None;
            }
            if self.late.contains(&key) {
                continue;
            }
            match self.is_kept(key) {
                Ok(true) => return Some(Ok((key, record))),
                Ok(false) => {}
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

/// The keys in a range of the events that arrived after a given time.
pub(super) struct LateEvents {
    range: (i128, i128),
    /// The position in the arrival index up to which it was read.
    read_until: ArrivalKey,
    pub(super) keys: HashSet<i128>,
}

impl LateEvents {
    /// Creates the empty set of the events in `range` that arrived after
    /// `arrived_until`, which is not negative.
    pub(super) fn new(range: (i128, i128), arrived_until: i64) -> Self {
        Self {
            range,
            read_until: ArrivalKey::new(arrived_until, LAST_EVENT_KEY_OF_ARRIVAL),
            keys: HashSet::new(),
        }
    }

    /// Adds the events that arrived since the last read, up to the arrival
    /// time `latest`. The last page read can add some that arrived later.
    ///
    /// # Errors
    ///
    /// Returns an error if the arrival index cannot be read.
    pub(super) fn read(&mut self, events: &EventDb<'_>, latest: i64) -> anyhow::Result<()> {
        let every_event = EventFilter::new(
            None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            None, None, None, None,
        );
        let (earliest, last_key) = self.range;
        // No two events have the same arrival time, so none is left at
        // `latest` once it is reached.
        while self.read_until.arrival() < latest {
            let page = events.read_by_arrival(
                &every_event,
                Some(self.read_until),
                ARRIVAL_PAGE,
                ARRIVAL_PAGE,
            )?;
            self.keys.extend(
                page.events
                    .iter()
                    .map(|(key, _)| *key)
                    .filter(|key| (earliest..=last_key).contains(key)),
            );
            if let Some(last) = page.last_scanned {
                self.read_until = last;
            }
            if !page.has_more {
                break;
            }
        }
        Ok(())
    }
}

/// What identifies a session, for one seed of the Community ID.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct SessionKey {
    sensor: String,
    input_port: String,
    channel_vlan: Option<u16>,
    community_id: String,
}

impl SessionKey {
    /// Returns the session `event` belongs to, or `None` if it belongs to
    /// none.
    fn of(event: &DetectionEvent, seed: u16) -> Option<Self> {
        let (sensor, origin, body) = capture_point(event)?;
        Some(Self {
            community_id: body.community_id(seed)?,
            sensor: sensor.to_string(),
            input_port: origin.input_port.clone(),
            channel_vlan: origin.channel_vlan,
        })
    }
}

/// The selection of the events of one session that the caller may see.
pub(super) struct Session {
    /// The customers whose events the caller may see, or `None` for all.
    customers: Option<Vec<u32>>,
    key: SessionKey,
    seed: u16,
}

impl Session {
    /// Creates the selection of a session on `sensor`, which the caller has
    /// to have access to.
    pub(super) fn new(
        ctx: &Context<'_>,
        store: &Store,
        sensor: String,
        input_port: String,
        channel_vlan: Option<u16>,
        community_id: String,
        seed: u16,
    ) -> Result<Self> {
        let customers = check_sensors(ctx, store, std::slice::from_ref(&sensor))?;
        Ok(Self {
            customers,
            key: SessionKey {
                sensor,
                input_port,
                channel_vlan,
                community_id,
            },
            seed,
        })
    }

    /// Returns whether `event` belongs to the session and the caller may see
    /// it.
    pub(super) fn contains(&self, event: &StoredDetectionEvent) -> bool {
        if !is_member(self.customers.as_deref(), event.stamp().customer_id) {
            return false;
        }
        let Some((sensor, origin, body)) = capture_point(event.event()) else {
            return false;
        };
        // The Community ID is a hash, so it is computed last.
        sensor == self.key.sensor
            && origin.input_port == self.key.input_port
            && origin.channel_vlan == self.key.channel_vlan
            && body.community_id(self.seed).as_deref() == Some(self.key.community_id.as_str())
    }
}

/// Refuses a list of sensors of which one is outside the caller's scope, and
/// returns the customers whose events the caller may see, or `None` for all.
///
/// A sensor in scope may have events of an earlier customer, so the events
/// have to be checked against the customers as well.
///
/// # Errors
///
/// Returns `Forbidden` for a sensor the caller may not read, also one that no
/// node has, and an error if the scope cannot be read.
fn check_sensors(ctx: &Context<'_>, store: &Store, sensors: &[String]) -> Result<Option<Vec<u32>>> {
    let Some(customers) = users_customers(ctx)? else {
        return Ok(None);
    };
    let mut scope = HashSet::new();
    for &customer_id in &customers {
        scope.extend(customer_sensor_names(store, customer_id)?);
        // The id of an endpoint is the sensor of the events about it.
        let endpoints = store
            .senta_endpoint_map()
            .of_customer(customer_id)
            .map_err(|e| read_failure(ctx, "endpoints", &e))?;
        scope.extend(
            endpoints
                .into_iter()
                .map(|endpoint| endpoint.endpoint_id.to_string()),
        );
    }
    if sensors.iter().all(|sensor| scope.contains(sensor)) {
        Ok(Some(customers))
    } else {
        Err("Forbidden".into())
    }
}

/// Returns the sensor, the capture origin and the body of an event about a
/// single raw event, or `None` for an event that lacks one of them.
fn capture_point(event: &DetectionEvent) -> Option<(&str, &CaptureOrigin, &RawEventBody)> {
    let Target::RawEvent { body, .. } = &event.target else {
        return None;
    };
    Some((event.sensor.as_deref()?, capture_origin(body)?, body))
}

/// Returns the capture origin of a network body, or `None` for another body.
///
/// The match has no wildcard, so a body added to review-protocol must be
/// placed here.
fn capture_origin(body: &RawEventBody) -> Option<&CaptureOrigin> {
    let origin = match body {
        RawEventBody::Conn(raw_event::Conn { origin, .. })
        | RawEventBody::Dns(raw_event::Dns { origin, .. })
        | RawEventBody::Http(raw_event::Http { origin, .. })
        | RawEventBody::Rdp(raw_event::Rdp { origin, .. })
        | RawEventBody::Smtp(raw_event::Smtp { origin, .. })
        | RawEventBody::Ntlm(raw_event::Ntlm { origin, .. })
        | RawEventBody::Kerberos(raw_event::Kerberos { origin, .. })
        | RawEventBody::Ssh(raw_event::Ssh { origin, .. })
        | RawEventBody::DceRpc(raw_event::DceRpc { origin, .. })
        | RawEventBody::Ftp(raw_event::Ftp { origin, .. })
        | RawEventBody::Mqtt(raw_event::Mqtt { origin, .. })
        | RawEventBody::Ldap(raw_event::Ldap { origin, .. })
        | RawEventBody::Tls(raw_event::Tls { origin, .. })
        | RawEventBody::Smb(raw_event::Smb { origin, .. })
        | RawEventBody::Nfs(raw_event::Nfs { origin, .. })
        | RawEventBody::Bootp(raw_event::Bootp { origin, .. })
        | RawEventBody::Dhcp(raw_event::Dhcp { origin, .. })
        | RawEventBody::Radius(raw_event::Radius { origin, .. })
        | RawEventBody::MalformedDns(raw_event::MalformedDns { origin, .. })
        | RawEventBody::Icmp(raw_event::Icmp { origin, .. })
        | RawEventBody::Arp(raw_event::Arp { origin, .. }) => origin,
        RawEventBody::ProcessCreate(_)
        | RawEventBody::FileCreateTime(_)
        | RawEventBody::NetworkConnect(_)
        | RawEventBody::ProcessTerminate(_)
        | RawEventBody::ImageLoad(_)
        | RawEventBody::FileCreate(_)
        | RawEventBody::RegistryValueSet(_)
        | RawEventBody::RegistryKeyRename(_)
        | RawEventBody::FileCreateStreamHash(_)
        | RawEventBody::PipeEvent(_)
        | RawEventBody::DnsQuery(_)
        | RawEventBody::FileDelete(_)
        | RawEventBody::ProcessTamper(_)
        | RawEventBody::FileDeleteDetected(_)
        | RawEventBody::Netflow5(_)
        | RawEventBody::Netflow9(_)
        | RawEventBody::DriverLoad(_)
        | RawEventBody::CreateRemoteThread(_)
        | RawEventBody::RawAccessRead(_)
        | RawEventBody::ProcessAccess(_)
        | RawEventBody::RegistryObjectAddDel(_)
        | RawEventBody::WindowsEventLog(_)
        | RawEventBody::Journald(_)
        | RawEventBody::Auditd(_)
        | RawEventBody::SysmonServiceStateChange(_)
        | RawEventBody::SysmonConfigChange(_)
        | RawEventBody::SysmonError(_)
        | RawEventBody::Amsi(_)
        | RawEventBody::Etw(_)
        | RawEventBody::EndpointVerdict(_) => return None,
    };
    Some(origin)
}

/// Returns the refusal of a list that would hold more than `limit` of `what`.
fn too_many(limit: usize, what: &str) -> async_graphql::Error {
    coded(
        format!("more than {limit} {what} match; narrow the time range or the sensors"),
        TOO_MANY_DETECTIONS,
    )
}

/// Logs `error` of a read of `what`, and returns the error a caller gets for
/// it.
fn read_failure(ctx: &Context<'_>, what: &str, error: &anyhow::Error) -> async_graphql::Error {
    error_with_caller!(ctx, "Failed to read {what}: {error:#}");
    async_graphql::Error::new(format!("failed to read {what}"))
}
