//! Stored reverse connection evidence exposed in GraphQL.

use async_graphql::{Enum, Object, StringNumber};
use review_protocol::types as protocol;

use super::time_of;
use crate::graphql::timestamp::Timestamp;

/// An internal host accepted a connection from an external address and opened a
/// connection back. This is something to check; it does not by itself show that
/// the host is compromised. In a grouped detection, `peer` through
/// `inboundConnections` describe the highest-scoring peer not reported yet.
/// The event's related IPs name the others, up to a maximum.
pub(in crate::graphql::event) struct ReverseConnectionDetail<'a>(
    pub(super) &'a protocol::ReverseConnectionDetail,
);

/// An internal host accepted a connection from an external address and opened a
/// connection back. This is something to check; it does not by itself show that
/// the host is compromised. In a grouped detection, `peer` through
/// `inboundConnections` describe the highest-scoring peer not reported yet.
/// The event's related IPs name the others, up to a maximum.
#[Object]
impl ReverseConnectionDetail<'_> {
    /// The external address of `outbound`; describes one peer in a grouped detection.
    async fn peer(&self) -> String {
        self.0.peer.to_string()
    }

    /// The external address of `inbound` when it differs from `peer`, which happens
    /// only for IPv6 addresses of the same network; otherwise null. Describes one
    /// peer in a grouped detection.
    async fn inbound_peer(&self) -> Option<String> {
        self.0.inbound_peer.map(|peer| peer.to_string())
    }

    /// The destination port of `outbound`; describes one peer in a grouped detection.
    async fn port(&self) -> u16 {
        self.0.port
    }

    /// The IP protocol number of `outbound`; describes one peer in a grouped detection.
    async fn proto(&self) -> u8 {
        self.0.proto
    }

    /// The connection that the external address opened to the host; describes one
    /// peer in a grouped detection.
    async fn inbound(&self) -> ReverseConnectionLeg<'_> {
        ReverseConnectionLeg(&self.0.inbound)
    }

    /// The connection that the host opened back. When a peer is reported again
    /// because data was exchanged later, the connection that exchanged data.
    /// Describes one peer in a grouped detection.
    async fn outbound(&self) -> ReverseConnectionLeg<'_> {
        ReverseConnectionLeg(&self.0.outbound)
    }

    /// How `outbound` went. `CONNECTED` means established, but at most one side
    /// sent data. Describes one peer in a grouped detection.
    async fn result(&self) -> ReverseConnectionResult {
        self.0.result.into()
    }

    /// Nanoseconds from the end of `inbound` to the start of `outbound`; 0 when
    /// `outbound` started while `inbound` was still open. Describes one peer in a
    /// grouped detection.
    async fn delay_ns(&self) -> StringNumber<i64> {
        StringNumber(self.0.delay_ns)
    }

    /// Connections from the peer to the host in the same period of contact,
    /// `inbound` included; describes one peer in a grouped detection.
    async fn inbound_connections(&self) -> StringNumber<u64> {
        StringNumber(self.0.inbound_connections)
    }

    /// External peers in this grouped detection; 1 when it is not grouped.
    async fn new_destinations(&self) -> StringNumber<u64> {
        StringNumber(self.0.new_destinations)
    }

    /// Other peers to which this host recently connected back in the same way;
    /// a lower bound because counting is limited. 0 means that the engine counted
    /// no other such peer. When `limitReached` is true, 0 can also mean that the
    /// engine could not tell, so it does not show that this is unusual for the host.
    async fn usual_reverse_connections(&self) -> StringNumber<u64> {
        StringNumber(self.0.usual_reverse_connections)
    }

    /// An estimate of external addresses that this host recently opened connections to.
    async fn opened_destinations(&self) -> StringNumber<u64> {
        StringNumber(self.0.opened_destinations)
    }

    /// When the engine first saw this host accept a connection from outside,
    /// as far as it remembers, in UTC.
    async fn host_accepting_since(&self) -> async_graphql::Result<Timestamp> {
        time_of(self.0.host_accepting_since)
    }

    /// A limit kept the engine from remembering everything, so it is uncertain
    /// whether the connection is new or which inbound connection led to it.
    async fn limit_reached(&self) -> bool {
        self.0.limit_reached
    }

    /// The MITRE ATT&CK technique ID: `T1071` when data was exchanged and the sensor
    /// recognized the service of `outbound`, `T1095` when data was exchanged and it
    /// did not; empty when no data was exchanged.
    async fn technique(&self) -> &str {
        &self.0.technique
    }

    /// Reports again something already reported because it grew or went on; also
    /// true when data was exchanged with a peer reported earlier without data.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model at this site dropped by the engine's output limit
    /// since the last one it sent for them.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Addresses omitted from the event's related IPs because of the model's
    /// maximum. An address omitted more than once can count more than once.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// A connection leg. `orig` is the side that opened this connection: the external
/// address in `inbound` and the host in `outbound`. A connection can span several
/// records and be seen by several sensors; `sensor`, `inputPort`, `channelVlan`
/// and `vlan` say where it was captured.
struct ReverseConnectionLeg<'a>(&'a protocol::ReverseConnectionLeg);

/// A connection leg. `orig` is the side that opened this connection: the external
/// address in `inbound` and the host in `outbound`. A connection can span several
/// records and be seen by several sensors; `sensor`, `inputPort`, `channelVlan`
/// and `vlan` say where it was captured.
#[Object]
impl ReverseConnectionLeg<'_> {
    /// The port of the side that opened the connection.
    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    /// The port of the side that received the connection.
    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    /// The IP protocol number.
    async fn proto(&self) -> u8 {
        self.0.proto
    }

    /// The service as in the `Conn` record, empty when not recognized.
    async fn service(&self) -> &str {
        &self.0.service
    }

    /// The earliest start, in UTC, with nanosecond precision.
    async fn start_time(&self) -> async_graphql::Result<Timestamp> {
        time_of(self.0.start_time)
    }

    /// The latest end, in UTC, with nanosecond precision.
    async fn end_time(&self) -> async_graphql::Result<Timestamp> {
        time_of(self.0.end_time)
    }

    /// Bytes sent by the side that opened the connection.
    async fn orig_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_bytes)
    }

    /// Bytes sent by the side that received the connection.
    async fn resp_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_bytes)
    }

    /// The sensor where the connection was captured.
    async fn sensor(&self) -> &str {
        &self.0.sensor
    }

    /// The device name of the sensor's input port. Empty when there is none,
    /// as for imported data.
    async fn input_port(&self) -> &str {
        &self.0.origin.input_port
    }

    /// The ID of the outermost VLAN tag when the sensor reads it as a channel
    /// tag, else null.
    async fn channel_vlan(&self) -> Option<u16> {
        self.0.origin.channel_vlan
    }

    /// The VLAN ID of the original network. Null when untagged; a priority tag
    /// (ID 0) counts as untagged.
    async fn vlan(&self) -> Option<u16> {
        self.0.origin.vlan
    }
}

/// The outcome of the outbound connection.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::ReverseConnectionResult")]
enum ReverseConnectionResult {
    /// No answer came.
    Unanswered,
    /// The peer refused.
    Refused,
    /// Established, but at most one side sent data.
    Connected,
    /// Both sides sent data.
    DataExchanged,
}
