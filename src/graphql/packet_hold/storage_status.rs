//! What the sensors of a customer still have of the packets they stored.
//!
//! A sensor keeps its disk when it moves to another customer, and it does not
//! know its customers. So its answer is cut here to the time in which it
//! belonged to the customer that asks.

use std::{collections::HashSet, ops::Range};

use anyhow::Context as _;
use async_graphql::{Context, Enum, Object, Result, SimpleObject, StringNumber, types::ID};
use futures::future::join_all;
use review_database::{AgentKind, SensorCustomerParts};
use review_protocol::types as protocol;
use tokio::time::timeout;

use super::{
    ANSWER_TIMEOUT, check_sensors,
    closed_times::{ALL_TIME, closed},
    from_nanos, sensor_parts, to_nanos,
};
use crate::backend::{self, SharedAgentManager};
use crate::graphql::{
    Role, RoleGuard,
    customer_access::{check_customer_membership, check_hostnames_access},
    customer_deletion_guard::check_customer_read,
    customer_network::parse_customer_id,
    timestamp::Timestamp,
};

const PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER: &str = "PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER";

/// The longest time an extraction runs, in nanoseconds. For as long after a
/// move, an unfinished one can be that of the earlier customer.
const LONGEST_EXTRACTION: i64 = 24 * 60 * 60 * 1_000_000_000;

#[derive(Default)]
pub(in crate::graphql) struct PacketStorageStatusQuery;

#[Object]
impl PacketStorageStatusQuery {
    /// The packet storage status of sensors of the customer: which times each
    /// stored and still has, how full its disk is, how much is held, and which
    /// extractions are unfinished.
    ///
    /// `sensors` are the sensor names that events carry, such as
    /// `piglet.sensor.example.com`. A sensor of every role is accepted,
    /// because one that no longer stores packets may still have some. The
    /// answer has one entry per sensor, in the order given. A sensor named
    /// twice is asked and returned once, and an empty list gives an empty
    /// answer.
    ///
    /// All sensors are asked at the same time, each with 10 seconds to answer.
    /// One that fails has the reason in its entry and does not affect the
    /// entries of the others. Nothing is stored.
    ///
    /// A sensor can have packets, holds and extractions of a customer it
    /// belonged to earlier. Only what is of the time in which it belonged to
    /// this customer is returned, as the fields describe, and nothing in the
    /// answer tells that something was left out. `packetClosedTimes` tells
    /// which time is that of other customers. The disk sizes and held bytes
    /// count everything on the disk.
    ///
    /// System Administrators, Security Administrators, Security Managers and
    /// Security Monitors can use the query.
    ///
    /// A caller scoped to customers gets `Forbidden` for a customer that is
    /// not in scope, and for a sensor whose host is not one of a customer in
    /// scope, whether or not there is such a sensor. Other refusals have one of
    /// these error codes in `extensions.code`:
    ///
    /// - `PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER`: a sensor is not a sensor name
    ///   of the customer: one that a node whose applied profile belongs to the
    ///   customer gives to its events. This holds for every caller, and the
    ///   answer does not tell whether the sensor exists elsewhere. The
    ///   `sensor` extension holds it.
    /// - `CUSTOMER_DELETION_IN_PROGRESS`: a data deletion of the customer is
    ///   unfinished, also while it is stopped.
    ///
    /// Every refusal is of the whole query, and no sensor is asked. If a sensor
    /// left the customer, or a deletion started, while the sensors were asked,
    /// the query is refused with the same codes afterwards.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn packet_storage_statuses(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        mut sensors: Vec<String>,
    ) -> Result<Vec<SensorPacketStorage>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        check_access(ctx, customer_id, &sensors)?;

        let mut seen = HashSet::new();
        sensors.retain(|sensor| seen.insert(sensor.clone()));
        let manager = ctx.data::<SharedAgentManager>()?;
        let asked_at = to_nanos(jiff::Timestamp::now())?;
        let answers = join_all(sensors.iter().map(async |sensor| {
            timeout(ANSWER_TIMEOUT, manager.packet_storage_status(sensor))
                .await
                .unwrap_or(Err(backend::PacketStorageFailure::NoAnswer))
        }))
        .await;

        // The sensors had time to move, and a deletion to start.
        check_access(ctx, customer_id, &sensors)?;
        // An extraction that was unfinished when the sensor answered may have
        // reached its end by now, so the time before the question counts.
        let recent = asked_at.saturating_sub(LONGEST_EXTRACTION)..to_nanos(jiff::Timestamp::now())?;
        let store = crate::graphql::get_store(ctx)?;
        sensors
            .into_iter()
            .zip(answers)
            .map(|(sensor, answer)| {
                let answer = match answer {
                    Ok(status) => {
                        let owned = sensor_parts(&store, customer_id, &sensor, ALL_TIME)?;
                        PacketStorageStatus::new(status, &owned, &recent)
                    }
                    Err(failure) => Err(failure),
                };
                let (status, failure) = match answer {
                    Ok(status) => (Some(status), None),
                    Err(failure) => (None, Some(failure.into())),
                };
                Ok(SensorPacketStorage {
                    sensor,
                    status,
                    failure,
                })
            })
            .collect()
    }
}

/// Checks that the status of `sensors` may be read for customer `customer_id`,
/// which the caller may access.
///
/// # Errors
///
/// Returns `CUSTOMER_DELETION_IN_PROGRESS`, `Forbidden` or
/// `PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER`, and an error if the store cannot be
/// read.
pub(super) fn check_access(ctx: &Context<'_>, customer_id: u32, sensors: &[String]) -> Result<()> {
    // The store is locked anew for each check, because the one in the middle
    // locks it itself.
    check_customer_read(
        &*crate::graphql::get_store(ctx)?,
        customer_id,
        "the packet storage status of its sensors",
    )?;
    let hosts: Vec<String> = sensors.iter().map(|sensor| host(sensor).into()).collect();
    check_hostnames_access(ctx, &hosts)?;
    check_sensors(
        &*crate::graphql::get_store(ctx)?,
        customer_id,
        sensors,
        PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER,
    )
}

/// Returns the hostname in the sensor name `sensor`, or all of a text that is
/// not a sensor name.
fn host(sensor: &str) -> &str {
    AgentKind::Sensor
        .package_id()
        .and_then(|service| sensor.strip_prefix(service)?.strip_prefix('.'))
        .unwrap_or(sensor)
}

/// The packet storage status of one sensor, or why there is none. Exactly one
/// of `status` and `failure` is set.
#[derive(SimpleObject)]
struct SensorPacketStorage {
    /// The sensor name that events carry, such as
    /// `piglet.sensor.example.com`.
    sensor: String,
    /// What the sensor answered, or null if it failed.
    status: Option<PacketStorageStatus>,
    /// Why there is no status, or null if there is one.
    failure: Option<PacketStorageFailure>,
}

/// What a sensor still has of the packets it stored, cut to the time in which
/// it belonged to the customer.
#[derive(SimpleObject)]
struct PacketStorageStatus {
    /// What the sensor stored and still has, in segments in order of time that
    /// do not overlap.
    ///
    /// Time that no segment covers is time whose packets were deleted or never
    /// stored. Time in which the sensor did not belong to the customer, or was
    /// not registered yet, is left out too: a segment that spans a move is cut
    /// at the move and keeps its other values.
    availability: Vec<PacketStorageSegment>,
    /// The total bytes of the file system that holds the packets.
    disk_total_bytes: StringNumber<u64>,
    /// The used bytes of the file system that holds the packets, whatever uses
    /// them.
    disk_used_bytes: StringNumber<u64>,
    /// All bytes the sensor holds, those of unlisted holds and of holds of
    /// other customers included.
    held_bytes: StringNumber<u64>,
    /// The most bytes the sensor holds.
    hold_limit_bytes: StringNumber<u64>,
    /// The holds that the sensor still has although the list it was last sent
    /// lacks them, as after a database was restored from a backup.
    ///
    /// A hold whose range is not entirely in time in which the sensor belonged
    /// to the customer is left out.
    unlisted_holds: Vec<UnlistedPacketHold>,
    /// The extractions that are unfinished.
    ///
    /// Empty if the sensor belonged to another customer at any time in the
    /// last 24 hours, because an extraction, which ends after at most 24
    /// hours, can be that customer's until then. The customer's own are not
    /// listed in that time either. Time before the registration of the sensor
    /// does not count as that of another customer here.
    extractions: Vec<PacketExtractionSummary>,
}

impl PacketStorageStatus {
    /// Returns what of `status` is that of the customer to which the sensor
    /// belonged in the parts of `owned`, which are those of [`ALL_TIME`].
    ///
    /// `recent` is the time in which an extraction that was unfinished when the
    /// sensor answered can have started.
    ///
    /// # Errors
    ///
    /// Returns an error if a value that is that of the customer does not fit
    /// its field.
    fn new(
        status: protocol::PacketStorageStatus,
        owned: &SensorCustomerParts,
        recent: &Range<i64>,
    ) -> Result<Self, backend::PacketStorageFailure> {
        let moved_recently = closed(owned, &ALL_TIME)
            .iter()
            .any(|closed| closed.start < recent.end && recent.start < closed.end);
        Ok(Self {
            availability: status
                .availability
                .segments
                .iter()
                .flat_map(|segment| {
                    owned
                        .parts
                        .iter()
                        .filter_map(|part| PacketStorageSegment::within(segment, part))
                })
                .collect(),
            disk_total_bytes: StringNumber(status.total_bytes),
            disk_used_bytes: StringNumber(status.used_bytes),
            held_bytes: StringNumber(status.held_bytes),
            hold_limit_bytes: StringNumber(status.held_limit_bytes),
            unlisted_holds: status
                .unlisted_holds
                .into_iter()
                .filter(|unlisted| {
                    let range = unlisted.hold.range;
                    // No two parts touch, so a range in several is in one.
                    owned
                        .parts
                        .iter()
                        .any(|part| part.start <= range.start && range.end <= part.end)
                })
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?,
            extractions: if moved_recently {
                Vec::new()
            } else {
                status
                    .unfinished_jobs
                    .iter()
                    .filter_map(PacketExtractionSummary::of_unfinished)
                    .collect()
            },
        })
    }
}

/// A hold that a sensor still has although the list it was last sent lacks it.
///
/// The sensor releases it after some more time in which it is connected. To
/// keep the packets, add a hold for the range.
#[derive(SimpleObject)]
struct UnlistedPacketHold {
    /// The ID of the hold, a UUID.
    id: ID,
    /// The start of the time range, which is in the range.
    start: Timestamp,
    /// The end of the time range, which is not in the range.
    end: Timestamp,
    /// After how many more seconds the sensor releases the hold. Only time in
    /// which the sensor is connected counts.
    ///
    /// A sensor that sends more seconds than an `Int` can have gets no status,
    /// but a failure with the reason `ERROR`.
    released_after_seconds: i32,
}

impl TryFrom<protocol::UnlistedPacketHold> for UnlistedPacketHold {
    type Error = backend::PacketStorageFailure;

    fn try_from(unlisted: protocol::UnlistedPacketHold) -> Result<Self, Self::Error> {
        let protocol::UnlistedPacketHold {
            hold,
            remaining_seconds,
        } = unlisted;
        let released_after_seconds = i32::try_from(remaining_seconds).with_context(|| {
            format!(
                "the sensor releases the unlisted hold {} after {remaining_seconds} seconds, \
                 which is more than can be returned",
                hold.id
            )
        })?;
        Ok(Self {
            id: ID(hold.id.to_string()),
            start: from_nanos(hold.range.start).into(),
            end: from_nanos(hold.range.end).into(),
            released_after_seconds,
        })
    }
}

/// A range of time and what a sensor stored and still has of it.
///
/// Neither time with `stopped` nor a coverage of `NONE` counts as time whose
/// packets are still there.
#[derive(SimpleObject)]
pub(super) struct PacketStorageSegment {
    /// The start, which is in the segment.
    start: Timestamp,
    /// The end, which is not in the segment.
    end: Timestamp,
    /// Whether the sensor was not running, so that nothing was stored.
    /// `coverage` is then null and `channels` is empty. This does not count as
    /// time whose packets are still there.
    stopped: bool,
    /// What was stored of every channel that is not in `channels`, or null if
    /// the sensor was stopped.
    coverage: Option<PacketCoverage>,
    /// What was stored of each channel that had a storage rule.
    channels: Vec<PacketChannelCoverage>,
}

impl PacketStorageSegment {
    /// Returns what of `segment` is in `part`, or `None` if nothing is.
    fn within(segment: &protocol::PacketSegment, part: &Range<i64>) -> Option<Self> {
        let start = segment.range.start.max(part.start);
        let end = segment.range.end.min(part.end);
        if start >= end {
            return None;
        }
        let (coverage, channels) = match &segment.state {
            protocol::PacketSegmentState::Stored {
                other_channels,
                channels,
            } => (
                Some((*other_channels).into()),
                channels.iter().map(Into::into).collect(),
            ),
            protocol::PacketSegmentState::Stopped => (None, Vec::new()),
        };
        Some(Self {
            start: from_nanos(start).into(),
            end: from_nanos(end).into(),
            stopped: coverage.is_none(),
            coverage,
            channels,
        })
    }
}

impl From<&protocol::PacketSegment> for PacketStorageSegment {
    fn from(segment: &protocol::PacketSegment) -> Self {
        let (coverage, channels) = match &segment.state {
            protocol::PacketSegmentState::Stored {
                other_channels,
                channels,
            } => (
                Some((*other_channels).into()),
                channels.iter().map(Into::into).collect(),
            ),
            protocol::PacketSegmentState::Stopped => (None, Vec::new()),
        };
        Self {
            start: from_nanos(segment.range.start).into(),
            end: from_nanos(segment.range.end).into(),
            stopped: coverage.is_none(),
            coverage,
            channels,
        }
    }
}

/// What a sensor stored of a channel that had a storage rule.
#[derive(SimpleObject)]
struct PacketChannelCoverage {
    /// The device name of the sensor's input port, such as `0000:3b:00.0`.
    input_port: String,
    /// The outermost VLAN ID that the sensor reads as a channel tag, or null
    /// for a channel without one.
    channel_vlan: Option<u16>,
    /// What was stored of the channel.
    coverage: PacketCoverage,
}

impl From<&protocol::PacketChannelCoverage> for PacketChannelCoverage {
    fn from(covered: &protocol::PacketChannelCoverage) -> Self {
        Self {
            input_port: covered.channel.input_port.clone(),
            channel_vlan: covered.channel.channel_vlan,
            coverage: covered.coverage.into(),
        }
    }
}

/// Which frames of a channel a sensor stored.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum PacketCoverage {
    /// Every frame was stored.
    All,
    /// Only the packets the sensor parsed were stored.
    ParsedOnly,
    /// Nothing was stored. This does not count as time whose packets are still
    /// there.
    None,
}

impl From<protocol::PacketCoverage> for PacketCoverage {
    fn from(coverage: protocol::PacketCoverage) -> Self {
        match coverage {
            protocol::PacketCoverage::AllFrames => Self::All,
            protocol::PacketCoverage::ParsedOnly => Self::ParsedOnly,
            protocol::PacketCoverage::Nothing => Self::None,
        }
    }
}

/// An unfinished extraction of stored packets into a file on the sensor.
#[derive(SimpleObject)]
struct PacketExtractionSummary {
    /// The ID of the extraction on this sensor, a UUID.
    id: ID,
    /// What the sensor is doing for it.
    state: PacketExtractionState,
}

impl PacketExtractionSummary {
    /// Returns the summary of `job`, or `None` if it is not unfinished.
    fn of_unfinished(job: &protocol::PacketJob) -> Option<Self> {
        let state = match job.status {
            protocol::PacketJobStatus::Queued(_) => PacketExtractionState::Queued,
            protocol::PacketJobStatus::Scanning { .. } => PacketExtractionState::Scanning,
            protocol::PacketJobStatus::FileReady(_) => PacketExtractionState::FileReady,
            protocol::PacketJobStatus::Uploading { .. } => PacketExtractionState::Uploading,
            protocol::PacketJobStatus::Unknown
            | protocol::PacketJobStatus::Finished(_)
            | protocol::PacketJobStatus::Failed(_) => return None,
        };
        Some(Self {
            id: ID(job.id.to_string()),
            state,
        })
    }
}

/// What a sensor is doing for an unfinished extraction.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
pub(super) enum PacketExtractionState {
    /// The sensor has no job with this ID.
    Unknown,
    /// The file is uploaded, or the extraction found no packets.
    Finished,
    /// The job failed; its error gives the reason.
    Failed,
    /// The extraction has not started yet. It waits for another one or for
    /// free disk space.
    Queued,
    /// The sensor is searching its stored packets.
    Scanning,
    /// The file is complete and waits to be uploaded.
    FileReady,
    /// The sensor is uploading the file.
    Uploading,
}

/// Why the packet storage status of a sensor could not be read.
#[derive(SimpleObject)]
pub(super) struct PacketStorageFailure {
    /// The kind of failure.
    reason: PacketStorageFailureReason,
    /// The text of the failure if `reason` is `ERROR`, and null otherwise.
    message: Option<String>,
}

impl From<backend::PacketStorageFailure> for PacketStorageFailure {
    fn from(failure: backend::PacketStorageFailure) -> Self {
        let (reason, message) = match failure {
            backend::PacketStorageFailure::NotConnected => {
                (PacketStorageFailureReason::NotConnected, None)
            }
            backend::PacketStorageFailure::NoAnswer => (PacketStorageFailureReason::NoAnswer, None),
            backend::PacketStorageFailure::Unsupported => {
                (PacketStorageFailureReason::Unsupported, None)
            }
            backend::PacketStorageFailure::Other(e) => {
                (PacketStorageFailureReason::Error, Some(format!("{e:#}")))
            }
        };
        Self { reason, message }
    }
}

/// The kinds of failure to read the packet storage status of a sensor.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum PacketStorageFailureReason {
    /// The sensor is not connected.
    NotConnected,
    /// The sensor did not answer within 10 seconds.
    NoAnswer,
    /// The sensor or the manager does not support the request.
    Unsupported,
    /// Anything else. `message` has the text.
    Error,
}
