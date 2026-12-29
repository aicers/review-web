//! Converts GraphQL inputs only after validating the whole operation.

use std::{collections::HashSet, ops::Range, time::Duration};

use async_graphql::{
    Error, ErrorExtensions, ID, InputObject, InputValueError, InputValueResult, OneofObject,
    Result, Scalar, ScalarType, StringNumber, Value,
};
use review_protocol::types as protocol;
use uuid::Uuid;

use crate::graphql::{IpAddress, timestamp::Timestamp};

const INVALID: &str = "PACKET_EXTRACTION_INVALID";
const MAX_SESSIONS: usize = 1_000;

/// A sensor job, identified by the UUID chosen by the caller.
#[derive(InputObject)]
pub(super) struct PacketExtractionJobInput {
    /// The sensor name carried by events, such as `piglet.sensor.example.com`.
    pub(super) sensor: String,
    /// The job UUID. Repeating a request with this ID is safe.
    pub(super) id: ID,
}

/// A request to start one sensor's share of an extraction.
#[derive(InputObject)]
pub(super) struct PacketExtractionInput {
    /// The sensor name carried by events, of any sensor role.
    pub(super) sensor: String,
    /// The job UUID chosen by the caller; an existing ID starts nothing new.
    pub(super) id: ID,
    /// The conditions applied by the sensor without changes here.
    conditions: PacketConditionsInput,
    /// The size limit in bytes. Reaching it stops extraction and sets `truncatedAt`.
    max_file_bytes: StringNumber<u64>,
    /// The upload part size in bytes, greater than zero; the last may be shorter.
    part_bytes: StringNumber<u64>,
    /// The time left until the deadline, in nonnegative whole seconds.
    seconds_left: i32,
}

/// Exactly one form of packet selection, applied by the sensor.
///
/// A time range includes its start and excludes its end. The margin widens it
/// on both sides in nanoseconds; availability and losses cover only the time
/// without the margin. When ports are compared and a first IP fragment matches,
/// other fragments of its datagram within 60 seconds before or after it are
/// also extracted, even outside the widened range. Those fragments need no
/// separate ownership check.
#[derive(OneofObject)]
enum PacketConditionsInput {
    /// Packets matching any of 1 to 1,000 sessions.
    Sessions(Vec<PacketSessionInput>),
    /// Packets in a time range that meet every nonempty condition.
    Range(PacketRangeInput),
}

/// A bidirectional session. Ports are compared only for TCP and UDP.
/// In a tunnel, either outer headers or headers inside one tunnel layer may match.
#[derive(InputObject)]
struct PacketSessionInput {
    /// The source IPv4 or IPv6 address.
    src_addr: IpAddress,
    /// The source port, from 0 to 65535.
    src_port: i32,
    /// The destination IPv4 or IPv6 address.
    dst_addr: IpAddress,
    /// The destination port, from 0 to 65535.
    dst_port: i32,
    /// The IP protocol number, from 0 to 255.
    protocol: i32,
    /// The included start, with nanosecond precision.
    start: Timestamp,
    /// The excluded end, with nanosecond precision; strictly after `start`.
    end: Timestamp,
    /// Nanoseconds added on each side for extraction, but not availability or losses.
    margin: StringNumber<u64>,
    /// Channels to search; empty searches all channels.
    channels: Vec<PacketChannelInput>,
    /// Omitted or null compares no VLANs. An object applies the VLAN rules.
    vlan: Option<PacketVlanInput>,
}

/// Conditions for a time range. Source or destination may match an address or
/// port range. Empty lists impose no condition. With hosts, ports and protocols
/// all empty, every frame in the time and channels matches, including ARP.
#[derive(InputObject)]
struct PacketRangeInput {
    /// The included start, with nanosecond precision.
    start: Timestamp,
    /// The excluded end, with nanosecond precision; strictly after `start`.
    end: Timestamp,
    /// Nanoseconds added on each side for extraction, but not availability or losses.
    margin: StringNumber<u64>,
    /// Inclusive address ranges; source or destination may match. Empty imposes no condition.
    hosts: Vec<PacketAddressRangeInput>,
    /// Inclusive port ranges; source or destination may match. Empty imposes no condition.
    ports: Vec<PacketPortRangeInput>,
    /// IP protocol numbers, from 0 to 255. Empty imposes no condition.
    protocols: Vec<i32>,
    /// Channels to search; empty searches all channels.
    channels: Vec<PacketChannelInput>,
    /// False compares only innermost tunnel headers; true accepts either innermost or outer headers.
    match_outer: bool,
}

/// A channel matches only frames of its input port. With `channelVlan`, the
/// outermost VLAN must match. Without it, only untagged frames match if the
/// sensor read channel tags on that port when storing the frame, and every
/// frame otherwise. If no historical setting is recorded, the present setting counts.
#[derive(InputObject)]
struct PacketChannelInput {
    /// The sensor's input port name, passed unchanged.
    input_port: String,
    /// The outermost VLAN ID, from 0 to 65535, or no channel tag condition.
    channel_vlan: Option<i32>,
}

/// Session VLAN selection. With `channelVlan`, the outermost VLAN must be that
/// one regardless of `vlan`. With neither field the packet must be untagged.
/// With only `vlan` it must be untagged or have that outermost VLAN.
#[derive(InputObject)]
struct PacketVlanInput {
    /// The outermost channel VLAN, from 0 to 65535.
    channel_vlan: Option<i32>,
    /// The original network VLAN, from 0 to 65535.
    vlan: Option<i32>,
}

/// An inclusive address range, entirely IPv4 or entirely IPv6, in ascending order.
#[derive(InputObject)]
struct PacketAddressRangeInput {
    /// The first address, included.
    first: IpAddress,
    /// The last address, included.
    last: IpAddress,
}

/// An inclusive port range in ascending order.
#[derive(InputObject)]
struct PacketPortRangeInput {
    /// The first port, included, from 0 to 65535.
    first: i32,
    /// The last port, included, from 0 to 65535.
    last: i32,
}

#[derive(Debug)]
pub(super) struct PacketPartUrlsInput(pub(super) Vec<protocol::PacketPartUrl>);

/// A list of objects with exactly `number` (a positive integer fitting an
/// unsigned 32-bit request part number) and `url` (a signed URL string).
/// URLs are forwarded character for character, including percent encoding.
/// They authorize uploading and are never returned or included in diagnostics.
/// Variables used in `parts`, or declared with this scalar type, may only be
/// used in `parts` throughout the document, including unselected operations.
/// Reuse in another argument or a directive gives an ordinary GraphQL error
/// before any sensor request, to prevent disclosure through request logging.
#[Scalar]
impl ScalarType for PacketPartUrlsInput {
    fn parse(value: Value) -> InputValueResult<Self> {
        let invalid = || InputValueError::custom("invalid parts shape");
        let Value::List(values) = value else {
            return Err(invalid());
        };
        let mut parts = Vec::with_capacity(values.len());
        for value in values {
            let Value::Object(mut fields) = value else {
                return Err(invalid());
            };
            if fields.len() != 2 {
                return Err(invalid());
            }
            let Some(Value::Number(number)) = fields.shift_remove("number") else {
                return Err(invalid());
            };
            let number = number
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or_else(invalid)?;
            let Some(Value::String(url)) = fields.shift_remove("url") else {
                return Err(invalid());
            };
            parts.push(protocol::PacketPartUrl {
                number,
                url: protocol::PacketUploadUrl::new(url),
            });
        }
        Ok(Self(parts))
    }

    fn to_value(&self) -> Value {
        Value::String("<redacted>".into())
    }
}

/// An invalid input that has the correct GraphQL type, without echoing values.
fn invalid(id: Option<&ID>, field: &str) -> Error {
    Error::new("invalid packet extraction input").extend_with(|_, e| {
        e.set("code", INVALID);
        e.set("field", field);
        if let Some(id) = id {
            e.set("id", id.as_str());
        }
    })
}

pub(super) fn job_id(id: &ID, field: &str) -> Result<Uuid> {
    Uuid::parse_str(id).map_err(|_| invalid(None, field))
}

pub(super) fn ids<'a>(jobs: impl IntoIterator<Item = &'a ID>, argument: &str) -> Result<Vec<Uuid>> {
    let mut seen = HashSet::new();
    jobs.into_iter()
        .enumerate()
        .map(|(index, id)| {
            let field = format!("{argument}.{index}.id");
            let uuid = job_id(id, &field)?;
            if !seen.insert(uuid) {
                return Err(invalid(Some(id), &field));
            }
            Ok(uuid)
        })
        .collect()
}

struct Check<'a> {
    id: &'a ID,
}

impl Check<'_> {
    fn integer<T: TryFrom<i32>>(&self, value: i32, field: &str) -> Result<T> {
        T::try_from(value).map_err(|_| invalid(Some(self.id), field))
    }

    fn optional(&self, value: Option<i32>, field: &str) -> Result<Option<u16>> {
        value.map(|v| self.integer(v, field)).transpose()
    }

    fn range(
        &self,
        start: Timestamp,
        end: Timestamp,
        margin: u64,
        field: &str,
    ) -> Result<protocol::PacketTimeRange> {
        let start = i64::try_from(start.as_nanosecond())
            .map_err(|_| invalid(Some(self.id), &format!("{field}.start")))?;
        let end = i64::try_from(end.as_nanosecond())
            .map_err(|_| invalid(Some(self.id), &format!("{field}.end")))?;
        if start >= end {
            return Err(invalid(Some(self.id), &format!("{field}.start")));
        }
        widened(protocol::PacketTimeRange { start, end }, margin)
            .ok_or_else(|| invalid(Some(self.id), &format!("{field}.margin")))?;
        Ok(protocol::PacketTimeRange { start, end })
    }

    fn channels(
        &self,
        channels: Vec<PacketChannelInput>,
        field: &str,
    ) -> Result<Vec<protocol::PacketChannel>> {
        channels
            .into_iter()
            .enumerate()
            .map(|(i, channel)| {
                Ok(protocol::PacketChannel {
                    input_port: channel.input_port,
                    channel_vlan: self
                        .optional(channel.channel_vlan, &format!("{field}.{i}.channelVlan"))?,
                })
            })
            .collect()
    }
}

pub(super) fn widened(range: protocol::PacketTimeRange, margin: u64) -> Option<Range<i64>> {
    Some(
        i64::try_from(i128::from(range.start) - i128::from(margin)).ok()?
            ..i64::try_from(i128::from(range.end) + i128::from(margin)).ok()?,
    )
}

impl PacketExtractionInput {
    // Keeps both condition forms and their precise validation paths together.
    #[allow(clippy::too_many_lines)]
    pub(super) fn request(
        self,
        id: Uuid,
        index: usize,
    ) -> Result<protocol::PacketExtractionRequest> {
        let check = Check { id: &self.id };
        let field = format!("extractions.{index}");
        let seconds: u64 = check.integer(self.seconds_left, &format!("{field}.secondsLeft"))?;
        if self.part_bytes.0 == 0 {
            return Err(invalid(Some(&self.id), &format!("{field}.partBytes")));
        }
        let conditions = match self.conditions {
            PacketConditionsInput::Sessions(sessions) => {
                let field = format!("{field}.conditions.sessions");
                if sessions.is_empty() || sessions.len() > MAX_SESSIONS {
                    return Err(invalid(Some(&self.id), &field));
                }
                protocol::PacketConditions::Sessions(
                    sessions
                        .into_iter()
                        .enumerate()
                        .map(|(i, s)| {
                            let field = format!("{field}.{i}");
                            Ok(protocol::PacketSession {
                                orig_addr: s.src_addr.0,
                                orig_port: check
                                    .integer(s.src_port, &format!("{field}.srcPort"))?,
                                resp_addr: s.dst_addr.0,
                                resp_port: check
                                    .integer(s.dst_port, &format!("{field}.dstPort"))?,
                                proto: check.integer(s.protocol, &format!("{field}.protocol"))?,
                                range: check.range(s.start, s.end, s.margin.0, &field)?,
                                margin: s.margin.0,
                                channels: check
                                    .channels(s.channels, &format!("{field}.channels"))?,
                                vlans: s
                                    .vlan
                                    .map(|v| {
                                        Ok::<_, Error>(protocol::PacketSessionVlans {
                                            channel_vlan: check.optional(
                                                v.channel_vlan,
                                                &format!("{field}.vlan.channelVlan"),
                                            )?,
                                            vlan: check
                                                .optional(v.vlan, &format!("{field}.vlan.vlan"))?,
                                        })
                                    })
                                    .transpose()?,
                            })
                        })
                        .collect::<Result<_>>()?,
                )
            }
            PacketConditionsInput::Range(r) => {
                let field = format!("{field}.conditions.range");
                protocol::PacketConditions::Range(protocol::PacketRangeConditions {
                    range: check.range(r.start, r.end, r.margin.0, &field)?,
                    margin: r.margin.0,
                    hosts: r
                        .hosts
                        .into_iter()
                        .enumerate()
                        .map(|(i, r)| {
                            if r.first.0.is_ipv4() != r.last.0.is_ipv4() || r.first.0 > r.last.0 {
                                return Err(invalid(
                                    Some(&self.id),
                                    &format!("{field}.hosts.{i}.first"),
                                ));
                            }
                            Ok(protocol::PacketAddrRange {
                                first: r.first.0,
                                last: r.last.0,
                            })
                        })
                        .collect::<Result<_>>()?,
                    ports: r
                        .ports
                        .into_iter()
                        .enumerate()
                        .map(|(i, r)| {
                            let first =
                                check.integer(r.first, &format!("{field}.ports.{i}.first"))?;
                            let last = check.integer(r.last, &format!("{field}.ports.{i}.last"))?;
                            if first > last {
                                return Err(invalid(
                                    Some(&self.id),
                                    &format!("{field}.ports.{i}.first"),
                                ));
                            }
                            Ok(protocol::PacketPortRange { first, last })
                        })
                        .collect::<Result<_>>()?,
                    protocols: r
                        .protocols
                        .into_iter()
                        .enumerate()
                        .map(|(i, n)| check.integer(n, &format!("{field}.protocols.{i}")))
                        .collect::<Result<_>>()?,
                    channels: check.channels(r.channels, &format!("{field}.channels"))?,
                    match_outer: r.match_outer,
                })
            }
        };
        Ok(protocol::PacketExtractionRequest {
            job_id: id,
            conditions,
            max_file_bytes: self.max_file_bytes.0,
            part_bytes: self.part_bytes.0,
            time_left: Duration::from_secs(seconds),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_scalar_debug_and_value_are_redacted() {
        let input = PacketPartUrlsInput::parse(async_graphql::value!([
            {"number": 1, "url": "signed-url-marker"}
        ]))
        .unwrap();
        assert!(!format!("{input:?}").contains("signed-url-marker"));
        assert!(!input.to_value().to_string().contains("signed-url-marker"));
    }
}
