mod arrival;
mod body;
mod channel_filter;
mod detail;
mod detection;
mod group;
mod session;
#[cfg(test)]
// The tests hold the store's read guard while running queries that only read
// it too, so the guard cannot block them.
#[allow(clippy::await_holding_lock)]
mod tests;
mod text;

use std::{
    cmp,
    collections::{HashMap, HashSet},
    ops::RangeInclusive,
};

use anyhow::{Context as AnyhowContext, anyhow, bail};
use async_graphql::{
    Context, ID, InputObject, Object, Result, StringNumber,
    connection::{Connection, Edge, EmptyFields},
};
use num_traits::FromPrimitive;
use review_database::{
    self as database, IndexedTable, MAX_RAW_EVENT_KEYS, RawEventKey, Store, StoredDetectionEvent,
    TriagePolicyInput as DbTriagePolicyInput,
    event::{Direction, EventFilter, EventIterator, InternalNetworks, InvalidEvent},
    types::{Endpoint, EventCategory},
};
use tracing::{error, warn};

use self::arrival::DetectionEventArrivalPage;
use self::channel_filter::channel_members;
use self::detection::DetectionEvent;
pub(super) use self::detection::{EndpointRole, ThreatRole};
pub(super) use self::group::EventGroupQuery;
use self::session::{DetectionSessionKeys, Session, SessionKeysInput};
use self::text::TextConditions;
use super::{
    Role, RoleGuard,
    customer::HostNetworkGroupInput,
    customer_access::{event_sensor_names, is_member, users_customers},
    filter::{DetectionModel, FlowKind, LearningMethod, RawEventKind, TrafficDirection},
    timestamp::Timestamp,
    triage::{PacketAttrInput, ResponseInput, ScoreConditionInput},
};
use crate::graphql::store_failure::StoreResultExt;
use crate::{error_with_caller, graphql::query, warn_with_caller};

const DEFAULT_CONNECTION_SIZE: usize = 100;
#[derive(Default)]
pub(super) struct EventQuery;

#[Object]
impl EventQuery {
    /// Looks up a single detection event by its opaque `id`.
    ///
    /// `id` is the value previously returned from `DetectionEvent.id`.
    /// Decoding the `id` is internal; consumers must not parse it.
    ///
    /// Returns `null` when no event with the given `id` exists, or when the
    /// caller is limited to customers and the event's `customerId` is not one
    /// of them. The same role guard and tenant scoping used by `eventList`
    /// apply here.
    ///
    /// IDs are stable for as long as the event is retained under the current
    /// storage key format. Retention drop or a future key-format migration
    /// may invalidate them.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn event(&self, ctx: &Context<'_>, id: ID) -> Result<Option<DetectionEvent>> {
        load_event(ctx, &id).await
    }

    /// A list of detection events with timestamp on or after `start` and
    /// before `end`.
    ///
    /// A caller limited to customers gets only the events whose `customerId`
    /// is one of them, whichever customer their sensors belong to now.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn event_list(
        &self,
        ctx: &Context<'_>,
        filter: EventListFilterInput,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, DetectionEvent, EventTotalCount, EmptyFields>> {
        query(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                load(ctx, &filter, after, before, first, last).await
            },
        )
        .await
    }

    /// Reads the detection events of the customer `customerId`, in the order
    /// they arrived, from after the cursor `after`.
    ///
    /// These are the events whose own `customerId` is this customer, with or
    /// without a sensor. The sensors, endpoints and policies the customer has
    /// now do not matter: an event from before its sensor moved to another
    /// customer stays with the earlier customer. No other condition applies;
    /// `policies` only scores the events and never removes one.
    ///
    /// One call scans at most 10,000 arrival index rows and returns at most
    /// `first` events (1 to 100, 100 when absent). `cursor` is the last row
    /// scanned, not the last event returned, so it moves forward across rows
    /// of other customers too; pass it as `after` to read on. A late event,
    /// stored after events with later detection times, is read after them.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn detection_events_by_arrival(
        &self,
        ctx: &Context<'_>,
        #[graphql(desc = "The customer whose events to read.")] customer_id: ID,
        #[graphql(desc = "The `cursor` of a previous page, or absent to read from the start.")]
        after: Option<String>,
        #[graphql(desc = "The most events to return, from 1 to 100. Absent means 100.")]
        first: Option<i32>,
        #[graphql(
            desc = "Triage policies to score each event returned by `detectionEventsByArrival` against."
        )]
        policies: Option<Vec<EventTriagePolicyInput>>,
    ) -> Result<DetectionEventArrivalPage> {
        arrival::load_by_arrival(
            ctx,
            &customer_id,
            after.as_deref(),
            first,
            policies.as_deref(),
        )
    }

    /// The detection time of the earliest stored detection event, of any
    /// customer, or null when none is stored.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn oldest_detection_event_time(&self, ctx: &Context<'_>) -> Result<Option<Timestamp>> {
        arrival::oldest_event_time(ctx)
    }

    /// Returns, for each raw event key and at its position, every detection
    /// event, of any detection model, whose target is the raw event of that
    /// kind, sensor and time.
    ///
    /// A caller limited to customers gets only the events whose `customerId`
    /// is one of them; an event of another customer is left out of its key's
    /// list. A key with no event left gets an empty list. More than 1000 keys
    /// is an error.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn detection_events_by_raw_event_keys(
        &self,
        ctx: &Context<'_>,
        keys: Vec<RawEventKeyInput>,
    ) -> Result<Vec<Vec<DetectionEvent>>> {
        if keys.len() > MAX_RAW_EVENT_KEYS {
            return Err(format!(
                "{} raw event keys exceed the maximum of {MAX_RAW_EVENT_KEYS}",
                keys.len()
            )
            .into());
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let scope = users_customers(ctx)?;
        let store = crate::graphql::get_store(ctx)?;
        let keys: Vec<RawEventKey> = keys.into_iter().map(Into::into).collect();
        let found = store.events().find_by_raw_event_keys(&keys).map_err(|e| {
            error_with_caller!(ctx, "Failed to look up events by raw event keys: {e:#}");
            async_graphql::Error::new("failed to read events")
        })?;
        Ok(found
            .into_iter()
            .map(|records| {
                records
                    .into_iter()
                    .filter(|(_, record)| is_member(scope.as_deref(), record.stamp().customer_id))
                    .map(|(key, record)| DetectionEvent::new(key, record))
                    .collect()
            })
            .collect())
    }

    /// Returns the sessions that have detections with a time on or after
    /// `start` and before `end`, on the listed sensors.
    ///
    /// A session is a combination of sensor, input port, `channelVlan` and
    /// Community ID, and has one entry. Only detections about a single raw
    /// event whose body has a Community ID are considered. This leaves out
    /// detections about a subject, such as a port scan, and those about `Arp`,
    /// Netflow and host events. The input port and `channelVlan` are those of
    /// the raw event's body.
    ///
    /// To get the same list again, for example for every page of a list of
    /// network records, call without `arrivedUntil` first and pass the
    /// `arrivedUntil` of the answer to every later call. The later calls leave
    /// out what arrived in between, so the list is the same except for events
    /// that have since been removed.
    ///
    /// The query fails with the `extensions.code` `TOO_MANY_DETECTIONS`, and
    /// returns no partial list, if there are more than 10,000 entries or more
    /// than 50,000 times over all entries. Events that arrived after
    /// `arrivedUntil` do not count. Both limits may change.
    ///
    /// A caller scoped to customers gets the error `Forbidden` if any listed
    /// sensor is outside its scope, also one that no node has any more. Of the
    /// sensors in its scope, only the detections whose `customerId` is one of
    /// its customers are considered: those from before a sensor came from
    /// another customer are left out, and do not count towards the limits. A
    /// System Administrator may name any sensor, and gets the detections of
    /// every customer.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn detection_session_keys(
        &self,
        ctx: &Context<'_>,
        #[graphql(desc = "The earliest detection time, inclusive.")] start: Timestamp,
        #[graphql(desc = "The end of the detection times, exclusive.")] end: Timestamp,
        #[graphql(
            desc = "The names of the sensors, as a detection event's `sensor` holds them. An empty list gives no session."
        )]
        sensors: Vec<String>,
        #[graphql(default, desc = "The seed of the Community IDs, from 0 to 65535.")]
        community_id_seed: u16,
        #[graphql(
            desc = "The `arrivedUntil` of an earlier answer, to leave out the events that arrived after it. Absent or null means the arrival time of the latest event when the query runs."
        )]
        arrived_until: Option<Timestamp>,
    ) -> Result<DetectionSessionKeys> {
        session::load_keys(
            ctx,
            SessionKeysInput {
                start,
                end,
                sensors,
                seed: community_id_seed,
                arrived_until,
            },
        )
    }

    /// The detection events of one session with a time on or after `start`
    /// and on or before `end`, in the order and with the paging of
    /// `eventList`. `totalCount` counts the events of the session in the time
    /// range.
    ///
    /// Unlike in `eventList` and `detectionSessionKeys`, `end` is inclusive: a
    /// connection is recorded under the time it ended, so a detection about
    /// that record has exactly the end of the session as its time.
    ///
    /// Only detections about a single raw event whose body has a Community ID
    /// are considered. This leaves out detections about a subject, such as a
    /// port scan, and those about `Arp`, Netflow and host events. The input
    /// port and `channelVlan` are those of the raw event's body.
    ///
    /// A caller scoped to customers gets the error `Forbidden` if the sensor
    /// is outside its scope, also one that no node has any more. Of a sensor
    /// in its scope, it gets only the detections whose `customerId` is one of
    /// its customers. A System Administrator may name any sensor, and gets the
    /// detections of every customer.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    // One argument per part of the session, and those of a connection.
    #[allow(clippy::too_many_arguments)]
    async fn detection_events_by_session(
        &self,
        ctx: &Context<'_>,
        #[graphql(desc = "The name of the sensor, as a detection event's `sensor` holds it.")]
        sensor: String,
        #[graphql(
            desc = "The input port of the raw events. Empty selects only raw events without an input port."
        )]
        input_port: String,
        #[graphql(
            desc = "The VLAN tag that marks the channel of the raw events. Absent or null selects only raw events without a channel tag, not those with any tag."
        )]
        channel_vlan: Option<u16>,
        #[graphql(desc = "The Community ID of the raw events for `communityIdSeed`.")]
        community_id: String,
        #[graphql(
            default,
            desc = "The seed `communityId` was computed with, from 0 to 65535."
        )]
        community_id_seed: u16,
        #[graphql(desc = "The earliest detection time, inclusive.")] start: Timestamp,
        #[graphql(desc = "The latest detection time, inclusive.")] end: Timestamp,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, DetectionEvent, EventTotalCount, EmptyFields>> {
        query(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                let store = crate::graphql::get_store(ctx)?;
                let session = Session::new(
                    ctx,
                    &store,
                    sensor,
                    input_port,
                    channel_vlan,
                    community_id,
                    community_id_seed,
                )?;
                let range = inclusive_range(start.into(), end.into())?;
                let page = Page {
                    after,
                    before,
                    first,
                    last,
                };
                load_page(ctx, &store, range, &page, EventSelection::Session(session))
            },
        )
        .await
    }
}

/// A raw event, named by its kind, the name of its sensor and its time.
#[derive(InputObject)]
struct RawEventKeyInput {
    raw_event_kind: RawEventKind,
    /// The sensor name, as a detection event's `sensor` holds it.
    sensor: String,
    /// The time of the raw event, its Giganto key timestamp.
    time: Timestamp,
}

impl From<RawEventKeyInput> for RawEventKey {
    fn from(input: RawEventKeyInput) -> Self {
        Self {
            raw_event_kind: input.raw_event_kind.into(),
            sensor: input.sensor,
            time: input.time.into(),
        }
    }
}

/// An endpoint of a network flow. One of `predefined`, `side`, and `custom` is
/// required. Set `negate` to `true` to negate the endpoint. By default, the
/// endpoint is not negated.
#[derive(Clone, InputObject)]
pub(super) struct EndpointInput {
    pub(super) direction: Option<TrafficDirection>,
    pub(super) predefined: Option<ID>,
    pub(super) custom: Option<HostNetworkGroupInput>,
}

/// Encodes an event's storage key as an opaque GraphQL `ID`.
///
/// The encoding is opaque to consumers; do not parse it on the client side.
/// IDs are stable for as long as the event is retained under the current
/// storage key format.
pub(super) fn opaque_event_id(key: i128) -> ID {
    ID::from(key.to_string())
}

fn parse_event_id(id: &ID) -> Result<i128> {
    id.as_str()
        .parse::<i128>()
        .map_err(|_| "invalid event id".into())
}

/// A range of port numbers, both ends included.
#[derive(InputObject)]
struct PortRangeInput {
    /// The first port, from 0 to 65535 and not after `end`.
    start: u16,
    /// The last port, from 0 to 65535.
    end: u16,
}

impl TryFrom<&PortRangeInput> for RangeInclusive<u16> {
    type Error = anyhow::Error;

    fn try_from(input: &PortRangeInput) -> anyhow::Result<Self> {
        if input.start > input.end {
            bail!(
                "invalid port range: start {} is after end {}",
                input.start,
                input.end
            );
        }
        Ok(input.start..=input.end)
    }
}

#[derive(Default, InputObject)]
struct EventListFilterInput {
    start: Option<Timestamp>,
    end: Option<Timestamp>,
    /// Selects an event when some listed endpoint's network contains one of
    /// its originator-side addresses (`FROM`), responder-side addresses
    /// (`TO`), or either. The originator side is a raw event body's
    /// originator address, or a subject's related IPs observed as the
    /// source; the responder side is the body's responder address, or the
    /// related IPs observed as the destination. A host subject's IP is on
    /// both sides, and a body without both addresses has none.
    endpoints: Option<Vec<EndpointInput>>,
    directions: Option<Vec<FlowKind>>,
    source: Option<String>,
    destination: Option<String>,
    /// Selects an event about a single raw event when some text field of the
    /// raw event's body contains one of the listed values. Case is ignored,
    /// values are compared as given, without trimming, and each string is
    /// searched on its own. An event about a subject, such as a port scan,
    /// never matches. An empty list selects nothing, and an empty string
    /// matches nothing.
    ///
    /// The text fields are all string fields and lists of strings, including
    /// those of nested records, of the endpoint header, of the evidence record
    /// of an `EndpointVerdictBody` and of DNS record data, but not DNS TXT
    /// data. Numbers, addresses, UUIDs, times, byte fields and enumerated
    /// values are not searched, even where the API returns them as strings,
    /// such as `reason` of `EndpointVerdictBody`. Nor is `inputPort`, which
    /// tells where the traffic of a network body was captured.
    ///
    /// Fields that can carry credentials are never searched, wherever the
    /// record occurs, also as the evidence record of an `EndpointVerdictBody`:
    /// `uri`, `referer`, `password`, `cookie` and `body` of `HttpBody`;
    /// `password` of `FtpBody`; `argument` of `LdapBody`; `commandLine` and
    /// `parentCommandLine` of `ProcessCreateBody`; `details` of
    /// `RegistryValueSetBody`; `contents` of `FileCreateStreamHashBody`;
    /// `contentName` and `contentText` of `AmsiBody`;
    /// `commandLine`, `args` and `parentCommandLine` of `MacosProcessExecBody`;
    /// `userDataXml` of `WindowsEventLogBody` and the `value` of each of its
    /// `eventData`; and the `value` of each log field, as in `JournaldBody`,
    /// `AuditdBody` and the `properties` of `EtwBody` and the `fields` of
    /// `MacosEventBody`.
    ///
    /// A client that hides some values from its users must not offer them this
    /// condition, since the result shows whether a value is present.
    keywords: Option<Vec<String>>,
    /// The customers whose events to select.
    ///
    /// An event is selected when its `customerId` is listed, with or without
    /// a sensor, and whichever customer its sensor belongs to now. An empty
    /// list selects nothing. If absent or null, the events of all customers
    /// the caller may see are selected. A caller limited to customers may list
    /// only these; any other is refused. For a caller without that limit, a
    /// customer that does not exist selects nothing.
    customers: Option<Vec<ID>>,
    /// Selects an event whose sensor is the sensor of one of the listed nodes.
    /// An event without a sensor is selected only when it is a time series
    /// detection whose policy still exists and names one of these sensors. An
    /// empty list without `sensorNames` selects nothing. Together with
    /// `sensorNames`, events of either choice are selected. A caller limited
    /// to customers may list only nodes that belong to one of them now; any
    /// other is refused.
    ///
    /// This is only a choice of sensors and does not tell whose events are
    /// meant: a sensor that moved between customers has events of each, of
    /// which only those of `customers`, or else of the customers the caller
    /// may see, are selected.
    sensors: Option<Vec<ID>>,
    /// The names of the sensors whose events to select.
    ///
    /// Together with `sensors`, selects events of either choice. An empty
    /// list without `sensors` selects nothing. Events without a sensor are
    /// selected through their time series policy, as with `sensors`.
    ///
    /// This is only a choice of sensors: `customers` and the caller's scope
    /// still select by the customer stored with each event. A caller limited
    /// to customers may name only sensors one of these customers has or had;
    /// any other is refused. For an unlimited caller, an unknown name selects
    /// nothing.
    sensor_names: Option<Vec<String>>,
    /// Not supported: a detection event carries no operating system id to
    /// compare with. A query that gives a value other than null, even an empty
    /// list, fails.
    os: Option<Vec<ID>>,
    /// Not supported: a detection event carries no device id to compare with. A
    /// query that gives a value other than null, even an empty list, fails.
    devices: Option<Vec<ID>>,
    /// Selects an event about a single raw event when one of the listed values
    /// equals a host name of the raw event's body: `host` of `HttpBody`, with
    /// or without its trailing `:` and port number, `hostname` of `NtlmBody`,
    /// or `hostname` of the endpoint header of a host event. Case is ignored,
    /// and values are compared as given, without trimming. An event about a
    /// subject, such as a port scan, never matches. An empty list selects
    /// nothing, and an empty string matches nothing.
    ///
    /// A client that hides some values from its users must not offer them this
    /// condition, since the result shows whether a value is present.
    hostnames: Option<Vec<String>>,
    /// Not supported: a detection event carries no user id to compare with. A
    /// query that gives a value other than null, even an empty list, fails.
    user_ids: Option<Vec<String>>,
    /// Selects an event about a single raw event when one of the listed values
    /// equals a user name of the raw event's body: `username` of `HttpBody` or
    /// `NtlmBody`, `user` of `FtpBody`, or `user` of a Sysmon record, whether
    /// it is the body itself or the evidence record of an
    /// `EndpointVerdictBody`, or `user` of `MacosProcessExecBody`,
    /// `MacosProcessExitBody`, `MacosFileBody`, `MacosNetworkBody` or
    /// `MacosEventBody`. A value without a backslash also matches the part
    /// after the last backslash, so `alice` matches `CORP\alice`. Case is
    /// ignored, and values are compared as given, without trimming. An event
    /// about a subject, such as a port scan, never matches. An empty list
    /// selects nothing, and an empty string matches nothing.
    ///
    /// A client that hides some values from its users must not offer them this
    /// condition, since the result shows whether a value is present.
    user_names: Option<Vec<String>>,
    /// Not supported: a detection event carries no user department to compare
    /// with. A query that gives a value other than null, even an empty list,
    /// fails.
    user_departments: Option<Vec<String>>,
    /// Filters by the two-letter country codes recorded on events. `"ZZ"`
    /// selects events whose country could not be determined, and `"XX"`
    /// selects events recorded without country information.
    countries: Option<Vec<String>>,
    /// Selects an event whose category is listed; a null entry selects an
    /// event with no category.
    categories: Option<Vec<Option<u8>>>,
    /// Selects an event exactly when its detection model is listed, so an
    /// empty list selects nothing.
    detection_models: Option<Vec<DetectionModel>>,
    /// Selects only `SCENARIO_MATCH` and `POLICY_SCENARIO_MATCH` detections whose
    /// scenario UUID is listed, together with every other condition and the
    /// caller's customer scope. Empty or unknown IDs select nothing; a scenario
    /// of another customer looks unknown. Malformed UUIDs are refused.
    scenario_ids: Option<Vec<ID>>,
    /// Selects an event exactly when its raw event kind is listed, so an
    /// empty list selects nothing.
    raw_event_kinds: Option<Vec<RawEventKind>>,
    /// Selects an event whose detection model has one of the listed learning
    /// methods.
    learning_methods: Option<Vec<LearningMethod>>,
    /// The inclusive lower bound on an event's score.
    score_min: Option<f64>,
    /// The inclusive upper bound on an event's score.
    score_max: Option<f64>,
    /// Selects an event about a single raw event when its destination port is
    /// in one of the listed ranges: the responder port of a network or
    /// Netflow body, or the destination port of a `NetworkConnectBody`. An
    /// event without one is never selected: one about ICMP or ARP, about
    /// any other host event, or about a subject, such as a port scan, even if
    /// its detail holds a port. Null is no condition, and an empty list
    /// selects nothing. A range whose start is after its end is refused.
    destination_ports: Option<Vec<PortRangeInput>>,
    /// Selects an event about a single raw event when its transport protocol
    /// number, such as 6 for TCP, is listed: that of a network or Netflow
    /// body, or 6 or 17 for a `NetworkConnectBody` whose protocol is `tcp` or
    /// `udp`. An event without one is never selected: one about ARP, about any
    /// other host event, or about a subject, such as a port scan, even if its
    /// detail holds a protocol. Null is no condition, and an empty list
    /// selects nothing. The numbers are from 0 to 255.
    protocols: Option<Vec<u8>>,
    /// Selects an event about a single raw event when the VLAN ID of its
    /// original network, the `vlan` of a network body, is listed. The VLAN tag
    /// that marks a channel, `channelVlan`, is not compared. An event without
    /// a VLAN ID is never selected, not even by 0, and neither is one about a
    /// Netflow or host event or about a subject, such as a port scan. Null is
    /// no condition, and an empty list selects nothing. The numbers are from 0
    /// to 65535.
    vlans: Option<Vec<u16>>,
    /// Selects an event when its sensor, input port and `channelVlan` equal
    /// those of a member of one of the listed channels, given by their IDs.
    /// The input port and `channelVlan` are those of the raw event's body or,
    /// for an event about a subject, such as a port scan, those of its own
    /// `origin`; one whose `origin` is null is never selected, and neither is
    /// an event about a Netflow or host event. A member without a
    /// `channelVlan` selects only events without a channel tag.
    ///
    /// The channels are read when the query runs, so the current members of an
    /// edited channel also select events stored before the edit. They are
    /// looked for among the channels of each customer in the caller's scope,
    /// or of every customer for a System Administrator. An ID that is not
    /// found there, or whose channel has no members, adds nothing and is not
    /// an error, so a channel of another customer cannot be told from a
    /// removed one. A channel never lets a caller see events of customers
    /// outside its scope, whichever sensors it names.
    ///
    /// Null is no condition, and an empty list selects nothing. An ID that is
    /// not a number is refused.
    channels: Option<Vec<ID>>,
}

/// Inline triage policy input for `detectionEventsByArrival`.
///
/// `id` is constrained to non-negative `i32` (`0..=i32::MAX`) and is echoed
/// back unchanged as `TriageScore.policyId`.
#[derive(InputObject)]
struct EventTriagePolicyInput {
    id: i32,
    packet_attr: Vec<PacketAttrInput>,
    score: Vec<ScoreConditionInput>,
    response: Vec<ResponseInput>,
}

struct TriageScore<'a> {
    inner: &'a database::event::TriageScore,
}

#[Object]
impl TriageScore<'_> {
    async fn policy_id(&self) -> ID {
        ID(self.inner.policy_id.to_string())
    }

    async fn score(&self) -> f64 {
        self.inner.score
    }
}

impl<'a> From<&'a database::event::TriageScore> for TriageScore<'a> {
    fn from(inner: &'a database::event::TriageScore) -> Self {
        Self { inner }
    }
}

/// The conditions of an [`EventListFilterInput`].
struct EventConditions {
    /// The conditions review-database evaluates.
    stored: EventFilter,
    /// The conditions on the text of the raw event body, if any is given.
    text: Option<TextConditions>,
}

impl EventConditions {
    /// Returns whether `event` meets every condition.
    fn matches(&self, event: &StoredDetectionEvent) -> anyhow::Result<bool> {
        // The text is searched last, only in an event the rest selects.
        Ok(event.matches(&self.stored)?.0
            && self
                .text
                .as_ref()
                .is_none_or(|text| text.matches(event.event())))
    }

    /// Returns whether a counting function of review-database, which
    /// evaluates the `stored` conditions itself, has to leave `event` out
    /// because of another condition.
    fn excludes_from_count(&self, event: &StoredDetectionEvent) -> anyhow::Result<bool> {
        Ok(self.text.is_some() && !self.matches(event)?)
    }
}

/// Which events a connection holds.
enum EventSelection {
    /// Those that meet the conditions of a filter.
    Filter(Box<EventConditions>),
    /// Those of a session.
    Session(Session),
}

impl EventSelection {
    fn matches(&self, event: &StoredDetectionEvent) -> anyhow::Result<bool> {
        match self {
            Self::Filter(conditions) => conditions.matches(event),
            Self::Session(session) => Ok(session.contains(event)),
        }
    }
}

struct EventTotalCount {
    /// The first and the last key of the time range, or `None` if it is empty.
    range: Option<(i128, i128)>,
    selection: EventSelection,
}

#[Object]
impl EventTotalCount {
    /// The total number of events.
    async fn total_count(&self, ctx: &Context<'_>) -> Result<StringNumber<usize>> {
        let Some((earliest, latest)) = self.range else {
            return Ok(StringNumber(0));
        };
        let store = crate::graphql::get_store(ctx)?;

        let mut count = 0;
        for item in store.events().iter_from(earliest, Direction::Forward) {
            let Some((key, event)) = readable_event(ctx, item)? else {
                continue;
            };
            if key > latest {
                break;
            }
            if self.selection.matches(&event)? {
                count += 1;
            }
        }
        Ok(StringNumber(count))
    }
}

/// Refuses a filter that gives a condition a detection event has nothing to
/// compare with, naming each such field.
fn refuse_unsupported_conditions(input: &EventListFilterInput) -> anyhow::Result<()> {
    let given: Vec<_> = [
        ("userIds", input.user_ids.is_some()),
        ("userDepartments", input.user_departments.is_some()),
        ("os", input.os.is_some()),
        ("devices", input.devices.is_some()),
    ]
    .into_iter()
    .filter(|&(_, given)| given)
    .map(|(field, _)| format!("`{field}`"))
    .collect();
    if !given.is_empty() {
        bail!("not supported in an event filter: {}", given.join(", "));
    }
    Ok(())
}

// One conversion per condition, which read best in order.
#[allow(clippy::too_many_lines)]
fn from_filter_input(
    ctx: &Context<'_>,
    store: &Store,
    input: &EventListFilterInput,
) -> anyhow::Result<EventConditions> {
    refuse_unsupported_conditions(input)?;

    let scope = users_customers(ctx).map_err(|e| anyhow!("{}", e.message))?;
    let customers = input
        .customers
        .as_deref()
        .map(|customers| convert_customers(customers, scope.as_deref()))
        .transpose()?;

    let networks = if let Some(endpoints_input) = &input.endpoints {
        let map = store.network_map();
        Some(convert_endpoint_input(&map, endpoints_input)?)
    } else {
        None
    };

    let directions = if let Some(directions) = &input.directions {
        Some((
            directions.iter().map(|&kind| kind.into()).collect(),
            internal_networks(store, customers.as_deref().or(scope.as_deref()))?,
        ))
    } else {
        None
    };

    let source = if let Some(addr) = &input.source {
        Some(
            addr.parse()
                .map_err(|_| anyhow!("invalid source IP address"))?,
        )
    } else {
        None
    };

    let destination = if let Some(addr) = &input.destination {
        Some(
            addr.parse()
                .map_err(|_| anyhow!("invalid destination IP address"))?,
        )
    } else {
        None
    };

    let countries = if let Some(countries_input) = &input.countries {
        let mut countries = Vec::with_capacity(countries_input.len());
        for country in countries_input {
            countries.push(
                country
                    .as_bytes()
                    .try_into()
                    .context("invalid country code")?,
            );
        }
        Some(countries)
    } else {
        None
    };

    let categories = if let Some(categories_input) = &input.categories {
        let mut categories = Vec::with_capacity(categories_input.len());
        for category in categories_input {
            categories.push(
                category
                    .map(|c| EventCategory::from_u8(c).ok_or_else(|| anyhow!("Invalid category")))
                    .transpose()?,
            );
        }
        Some(categories)
    } else {
        None
    };

    let detection_models = input
        .detection_models
        .as_ref()
        .map(|v| v.iter().map(|&model| model.into()).collect());

    let raw_event_kinds = input
        .raw_event_kinds
        .as_ref()
        .map(|v| v.iter().map(|&kind| kind.into()).collect());

    let sensors = if input.sensors.is_some() || input.sensor_names.is_some() {
        let mut sensors = if let Some(sensors_input) = &input.sensors {
            convert_sensors(&store.node_map(), sensors_input, scope.as_deref())?
        } else {
            Vec::new()
        };
        if let Some(names) = &input.sensor_names {
            check_sensor_names(store, names, scope.as_deref())?;
            sensors.extend_from_slice(names);
        }
        sensors.sort_unstable();
        sensors.dedup();
        Some((
            sensors,
            store
                .time_series_policy_sensors()
                .map_store_failure_as_anyhow("cannot read time series policy sensors")?,
        ))
    } else {
        None
    };

    let destination_ports = input
        .destination_ports
        .as_ref()
        .map(|ranges| ranges.iter().map(TryInto::try_into).collect())
        .transpose()?;
    let channels = input
        .channels
        .as_ref()
        .map(|ids| channel_members(ctx, store, ids))
        .transpose()?;

    let stored = EventFilter::new(
        networks,
        directions,
        source,
        destination,
        countries,
        categories,
        detection_models,
        raw_event_kinds,
        input
            .learning_methods
            .as_ref()
            .map(|v| v.iter().map(|v| (*v).into()).collect()),
        // The customer stored with an event alone says who may see it.
        customers.or(scope),
        sensors,
        input.score_min,
        input.score_max,
        None,
        destination_ports,
        input.protocols.clone(),
        input.vlans.clone(),
        channels,
        input
            .scenario_ids
            .as_ref()
            .map(|ids| {
                ids.iter()
                    .map(|id| {
                        uuid::Uuid::parse_str(id).map_err(|_| anyhow!("invalid scenario UUID"))
                    })
                    .collect()
            })
            .transpose()?,
    );
    let text = TextConditions::new(
        input.keywords.as_deref(),
        input.hostnames.as_deref(),
        input.user_names.as_deref(),
    );
    Ok(EventConditions { stored, text })
}

fn convert_endpoint_input(
    network_map: &IndexedTable<database::Network>,
    endpoints: &[EndpointInput],
) -> anyhow::Result<Vec<Endpoint>> {
    let mut networks = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        if let Some(id) = &endpoint.predefined {
            if endpoint.custom.is_some() {
                bail!("only one of `predefined` and `custom` should be provided");
            }
            let i = id
                .as_str()
                .parse::<u32>()
                .context(format!("invalid ID: {}", id.as_str()))?;
            let Some(network) = network_map
                .get_by_id(i)
                .map_store_failure_as_anyhow("cannot read network")?
            else {
                bail!("no such network")
            };
            networks.push(Endpoint {
                direction: endpoint.direction.map(Into::into),
                network: network.networks,
            });
        } else if let Some(custom) = &endpoint.custom {
            let network = custom.try_into()?;
            networks.push(Endpoint {
                direction: endpoint.direction.map(Into::into),
                network,
            });
        } else {
            bail!("one of `predefined` and `custom` must be specified");
        }
    }
    Ok(networks)
}

/// Returns, by customer, the networks an event is tested against for
/// `directions`: the addresses internal to the customer stored with the event.
/// An address is internal when the narrowest network of the customer that
/// contains it is an `Intranet` or `Gateway` network, so an `Extranet` network
/// nested inside an `Intranet` network is outside.
///
/// Only the networks of `customers` are read, or those of every customer if it
/// is `None`. An event of a customer without networks matches no direction.
fn internal_networks(store: &Store, customers: Option<&[u32]>) -> anyhow::Result<InternalNetworks> {
    let table = store.customer_networks_map();
    let mut groups = HashMap::new();
    if let Some(customers) = customers {
        for &customer_id in customers {
            if let Some(set) = table
                .get(customer_id)
                .map_store_failure_as_anyhow("cannot read customer networks")?
            {
                groups.insert(customer_id, set.internal_groups());
            }
        }
    } else {
        for row in table.iter() {
            let (customer_id, set) =
                row.map_store_failure_as_anyhow("cannot read customer networks")?;
            groups.insert(customer_id, set.internal_groups());
        }
    }
    Ok(InternalNetworks::PerCustomer(groups))
}

/// Returns the customer IDs `customers` lists, refusing one that is not a
/// number and one outside `users_customers`.
fn convert_customers(
    customers: &[ID],
    users_customers: Option<&[u32]>,
) -> anyhow::Result<Vec<u32>> {
    customers
        .iter()
        .map(|id| {
            let customer_id = id
                .as_str()
                .parse::<u32>()
                .with_context(|| format!("invalid ID: {}", id.as_str()))?;
            if !is_member(users_customers, customer_id) {
                bail!("Forbidden");
            }
            Ok(customer_id)
        })
        .collect()
}

fn check_sensor_names(
    store: &Store,
    names: &[String],
    scope: Option<&[u32]>,
) -> anyhow::Result<()> {
    let Some(customers) = scope else {
        return Ok(());
    };
    if names.is_empty() {
        return Ok(());
    }
    let mut allowed = HashSet::new();
    for customer_id in customers {
        allowed.extend(
            store
                .sensors_of_customer(*customer_id)
                .with_context(|| format!("reading sensor history for customer {customer_id}"))
                .map_store_failure_as_anyhow("cannot read sensor history")?
                .into_iter()
                .map(|sensor| sensor.sensor),
        );
    }
    if names.iter().any(|name| !allowed.contains(name)) {
        bail!("Forbidden");
    }
    Ok(())
}

fn convert_sensors(
    map: &database::NodeTable,
    sensors: &[ID],
    users_customers: Option<&[u32]>,
) -> anyhow::Result<Vec<String>> {
    let mut converted_sensors: Vec<String> = Vec::with_capacity(sensors.len());
    for id in sensors {
        let i = id
            .as_str()
            .parse::<u32>()
            .context(format!("invalid ID: {}", id.as_str()))?;
        let Some((node, _invalid_agents, _invalid_external_services)) = map
            .get_by_id(i)
            .map_store_failure_as_anyhow("cannot read a node")?
        else {
            bail!("no such sensor")
        };

        if let Some(allowed) = users_customers {
            let customer_id = node
                .profile
                .as_ref()
                .map(|profile| profile.customer_id)
                .ok_or_else(|| anyhow!("Forbidden"))?;
            if !allowed.contains(&customer_id) {
                bail!("Forbidden");
            }
        }

        converted_sensors.extend(event_sensor_names(&node));
    }
    Ok(converted_sensors)
}

async fn load_event(ctx: &Context<'_>, id: &ID) -> Result<Option<DetectionEvent>> {
    let key = parse_event_id(id)?;
    let scope = users_customers(ctx)?;
    let store = crate::graphql::get_store(ctx)?;
    let db = store.events();
    let mut iter = db.iter_from(key, Direction::Forward);
    let Some(item) = iter.next() else {
        return Ok(None);
    };
    let Some((found_key, event)) = readable_event(ctx, item)? else {
        return Ok(None);
    };
    if found_key != key {
        return Ok(None);
    }
    if !is_member(scope.as_deref(), event.stamp().customer_id) {
        return Ok(None);
    }
    Ok(Some(DetectionEvent::new(found_key, event)))
}

fn earliest(start: Option<jiff::Timestamp>) -> Result<i128> {
    start
        .map(event_key_prefix)
        .transpose()
        .map(|start| start.unwrap_or(i128::MIN))
}

fn latest(end: Option<jiff::Timestamp>) -> Result<i128> {
    if let Some(end) = end {
        Ok(event_key_prefix(end)?.saturating_sub(1))
    } else {
        Ok(i128::MAX)
    }
}

/// Returns the first and the last key an event on or after `start` and before
/// `end` can have, or `None` if there is no time in between.
fn exclusive_range(
    start: Option<jiff::Timestamp>,
    end: Option<jiff::Timestamp>,
) -> Result<Option<(i128, i128)>> {
    if empty_time_range(start, end)? {
        return Ok(None);
    }
    Ok(Some((earliest(start)?, latest(end)?)))
}

/// Returns the first and the last key an event on or after `start` and on or
/// before `end` can have, or `None` if `start` is after `end`.
fn inclusive_range(start: jiff::Timestamp, end: jiff::Timestamp) -> Result<Option<(i128, i128)>> {
    let earliest = event_key_prefix(start)?;
    let latest = event_key_prefix(end)? | i128::from(u64::MAX);
    Ok((earliest <= latest).then_some((earliest, latest)))
}

/// Narrows the range of keys to those after the cursor `after` and before the
/// cursor `before`, or returns `None` if none is left.
fn page_range(
    (mut earliest, mut latest): (i128, i128),
    after: Option<&str>,
    before: Option<&str>,
) -> Result<Option<(i128, i128)>> {
    if let Some(after) = after {
        let Some(after) = earliest_after(after)? else {
            return Ok(None);
        };
        earliest = cmp::max(earliest, after);
    }
    if let Some(before) = before {
        let Some(before) = latest_before(before)? else {
            return Ok(None);
        };
        latest = cmp::min(latest, before);
    }
    Ok((earliest <= latest).then_some((earliest, latest)))
}

fn empty_time_range(start: Option<jiff::Timestamp>, end: Option<jiff::Timestamp>) -> Result<bool> {
    let Some(end) = end else {
        return Ok(false);
    };
    Ok(earliest(start)? >= event_key_prefix(end)?)
}

fn timestamp_nanos(timestamp: jiff::Timestamp) -> Result<i64> {
    i64::try_from(timestamp.as_nanosecond())
        .map_err(|_| "event timestamp is outside the supported nanosecond range".into())
}

fn event_key_prefix(timestamp: jiff::Timestamp) -> Result<i128> {
    Ok(i128::from(timestamp_nanos(timestamp)?) << 64)
}

fn earliest_after(after: &str) -> Result<Option<i128>> {
    let after = after
        .parse::<i128>()
        .map_err(|_| "invalid cursor `after`")?;
    Ok(after.checked_add(1))
}

fn latest_before(before: &str) -> Result<Option<i128>> {
    let before = before
        .parse::<i128>()
        .map_err(|_| "invalid cursor `before`")?;
    Ok(before.checked_sub(1))
}

fn is_event_read_failure(error: &InvalidEvent) -> bool {
    matches!(error, InvalidEvent::Iteration(_))
}

fn readable_event(
    ctx: &Context<'_>,
    item: std::result::Result<(i128, StoredDetectionEvent), InvalidEvent>,
) -> anyhow::Result<Option<(i128, StoredDetectionEvent)>> {
    match item {
        Ok(event) => Ok(Some(event)),
        Err(e) if is_event_read_failure(&e) => {
            error_with_caller!(ctx, "Failed to read events: {e:?}");
            Err(anyhow!("failed to read events"))
        }
        Err(e) => {
            warn_with_caller!(ctx, "Invalid event: {e:?}");
            Ok(None)
        }
    }
}

fn convert_event_triage_policies(
    policies: &[EventTriagePolicyInput],
) -> anyhow::Result<Vec<DbTriagePolicyInput>> {
    let now = jiff::Timestamp::now();
    let mut result = Vec::with_capacity(policies.len());
    for policy in policies {
        let id: u32 = policy
            .id
            .try_into()
            .map_err(|_| anyhow!("triage policy id must be non-negative"))?;
        result.push(DbTriagePolicyInput {
            id,
            name: id.to_string(),
            creation_time: now,
            packet_attr: policy.packet_attr.iter().map(Into::into).collect(),
            score: policy.score.iter().map(Into::into).collect(),
            response: policy.response.iter().map(Into::into).collect(),
        });
    }
    Ok(result)
}

/// Loads a page of the events `filter` selects.
async fn load(
    ctx: &Context<'_>,
    filter: &EventListFilterInput,
    after: Option<String>,
    before: Option<String>,
    first: Option<usize>,
    last: Option<usize>,
) -> Result<Connection<String, DetectionEvent, EventTotalCount, EmptyFields>> {
    let store = crate::graphql::get_store(ctx)?;
    let conditions = from_filter_input(ctx, &store, filter)?;
    let range = exclusive_range(filter.start.map(Into::into), filter.end.map(Into::into))?;
    let page = Page {
        after,
        before,
        first,
        last,
    };
    load_page(
        ctx,
        &store,
        range,
        &page,
        EventSelection::Filter(Box::new(conditions)),
    )
}

/// The paging arguments of a connection.
struct Page {
    after: Option<String>,
    before: Option<String>,
    first: Option<usize>,
    last: Option<usize>,
}

/// Loads a page of the events `selection` holds whose keys are in `range`.
fn load_page(
    ctx: &Context<'_>,
    store: &Store,
    range: Option<(i128, i128)>,
    page: &Page,
    selection: EventSelection,
) -> Result<Connection<String, DetectionEvent, EventTotalCount, EmptyFields>> {
    let db = store.events();
    let bounds = match range {
        Some(range) => page_range(range, page.after.as_deref(), page.before.as_deref())?,
        None => None,
    };
    let (events, has_previous, has_next) = if let Some((earliest, latest)) = bounds {
        if let Some(last) = page.last {
            let iter = db.iter_from(latest, Direction::Reverse);
            let (events, has_more) =
                iter_to_events(ctx, iter, earliest, cmp::Ordering::is_ge, last, &selection)
                    .map_err(|e| format!("{e}"))?;
            (events.into_iter().rev().collect(), has_more, false)
        } else {
            let first = page.first.unwrap_or(DEFAULT_CONNECTION_SIZE);
            let iter = db.iter_from(earliest, Direction::Forward);
            let (events, has_more) =
                iter_to_events(ctx, iter, latest, cmp::Ordering::is_le, first, &selection)
                    .map_err(|e| format!("{e}"))?;
            (events, false, has_more)
        }
    } else {
        (Vec::new(), false, false)
    };

    let mut connection = Connection::with_additional_fields(
        has_previous,
        has_next,
        EventTotalCount { range, selection },
    );
    connection.edges.extend(
        events
            .into_iter()
            .map(|(k, ev)| Edge::new(k.to_string(), ev)),
    );
    Ok(connection)
}

fn iter_to_events(
    ctx: &Context<'_>,
    iter: EventIterator,
    to: i128,
    cond: fn(cmp::Ordering) -> bool,
    len: usize,
    selection: &EventSelection,
) -> anyhow::Result<(Vec<(i128, DetectionEvent)>, bool)> {
    let mut events = Vec::new();
    let mut exceeded = false;
    for item in iter {
        let Some((key, event)) = readable_event(ctx, item)? else {
            continue;
        };
        if !(cond)(key.cmp(&to)) {
            break;
        }
        if !selection.matches(&event)? {
            continue;
        }
        events.push((key, DetectionEvent::new(key, event)));
        exceeded = events.len() > len;
        if exceeded {
            break;
        }
    }
    if exceeded {
        events.pop();
    }
    Ok((events, exceeded))
}
