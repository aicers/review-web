//! Sensor answers, with no filtering, rounding, or recomputation.

use std::fmt::Write as _;

use anyhow::Context as _;
use async_graphql::{Enum, ID, SimpleObject, StringNumber};
use review_protocol::types as protocol;

use super::super::{
    from_nanos,
    storage_status::{PacketExtractionState, PacketStorageFailure, PacketStorageSegment},
};
use crate::{backend, graphql::timestamp::Timestamp};

/// The sensor's acceptance of one request, or the reason it failed.
/// After `NO_ANSWER` it may have accepted the request nevertheless. Every
/// request can be repeated with the same UUID: starting an existing job starts
/// nothing new, and cancelling an unknown job succeeds.
#[derive(SimpleObject)]
pub(super) struct PacketExtractionReply {
    /// The sensor name carried by events.
    sensor: String,
    /// The caller's job UUID, as supplied.
    id: ID,
    /// Null when accepted; otherwise why the request failed.
    failure: Option<PacketStorageFailure>,
}

impl PacketExtractionReply {
    pub(super) fn new(
        sensor: String,
        id: ID,
        answer: Result<(), backend::PacketStorageFailure>,
    ) -> Self {
        Self {
            sensor,
            id,
            failure: answer.err().map(Into::into),
        }
    }
}

/// One sensor job's status or failure. Exactly one of `status` and `failure` is set.
#[derive(SimpleObject)]
pub(super) struct SensorPacketExtraction {
    /// The sensor name carried by events.
    sensor: String,
    /// The caller's job UUID, as supplied.
    id: ID,
    /// The unchanged sensor status, or null on request failure.
    status: Option<PacketExtractionStatus>,
    /// Why no status was read; null on success. A sensor part number above
    /// GraphQL Int (2147483647) gives this job `ERROR` without affecting others.
    /// After `NO_ANSWER` a request may have been accepted nevertheless; it can
    /// be repeated with the same ID.
    failure: Option<PacketStorageFailure>,
}

impl SensorPacketExtraction {
    pub(super) fn new(
        sensor: String,
        id: ID,
        answer: Result<protocol::PacketJobStatus, backend::PacketStorageFailure>,
    ) -> Self {
        let (status, failure) = match answer.and_then(PacketExtractionStatus::try_from) {
            Ok(status) => (Some(status), None),
            Err(failure) => (None, Some(failure.into())),
        };
        Self {
            sensor,
            id,
            status,
            failure,
        }
    }
}

/// The sensor job's state. Only the fields documented for that state are set.
#[derive(SimpleObject)]
struct PacketExtractionStatus {
    /// UNKNOWN has no other fields; FINISHED has `result`; FAILED has `error`.
    state: PacketExtractionState,
    /// Set only for QUEUED: why the extraction waits.
    waiting_for: Option<PacketExtractionWait>,
    /// Set only for SCANNING: stored bytes scanned so far.
    scanned_bytes: Option<StringNumber<u64>>,
    /// Set only for SCANNING: matching packets found so far.
    found_packets: Option<StringNumber<u64>>,
    /// Set only for SCANNING: matching packet bytes found so far.
    found_bytes: Option<StringNumber<u64>>,
    /// Set only for `FILE_READY`, `UPLOADING` and `FINISHED`: the extraction result.
    result: Option<PacketExtractionResult>,
    /// Set only for UPLOADING: remaining part numbers, counted from 1.
    remaining_parts: Option<Vec<i32>>,
    /// Set only for UPLOADING: whether new signed URLs are needed.
    part_urls_needed: Option<bool>,
    /// Set only for FAILED: why the job failed.
    error: Option<PacketExtractionError>,
}

impl TryFrom<protocol::PacketJobStatus> for PacketExtractionStatus {
    type Error = backend::PacketStorageFailure;

    fn try_from(status: protocol::PacketJobStatus) -> Result<Self, Self::Error> {
        let mut out = Self {
            state: PacketExtractionState::Unknown,
            waiting_for: None,
            scanned_bytes: None,
            found_packets: None,
            found_bytes: None,
            result: None,
            remaining_parts: None,
            part_urls_needed: None,
            error: None,
        };
        out.state = match status {
            protocol::PacketJobStatus::Unknown => PacketExtractionState::Unknown,
            protocol::PacketJobStatus::Queued(wait) => {
                out.waiting_for = Some(match wait {
                    protocol::PacketQueueReason::AnotherJob => {
                        PacketExtractionWait::OtherExtraction
                    }
                    protocol::PacketQueueReason::DiskSpace => PacketExtractionWait::DiskSpace,
                });
                PacketExtractionState::Queued
            }
            protocol::PacketJobStatus::Scanning {
                scanned_bytes,
                packets,
                packet_bytes,
            } => {
                out.scanned_bytes = Some(StringNumber(scanned_bytes));
                out.found_packets = Some(StringNumber(packets));
                out.found_bytes = Some(StringNumber(packet_bytes));
                PacketExtractionState::Scanning
            }
            protocol::PacketJobStatus::FileReady(result) => {
                out.result = Some(result.try_into()?);
                PacketExtractionState::FileReady
            }
            protocol::PacketJobStatus::Uploading {
                result,
                remaining_parts,
                needs_urls,
            } => {
                out.result = Some(result.try_into()?);
                out.remaining_parts = Some(
                    remaining_parts
                        .into_iter()
                        .map(|number| {
                            i32::try_from(number).with_context(|| {
                                format!("converting sensor remaining part number {number} to GraphQL Int")
                            })
                        })
                        .collect::<anyhow::Result<_>>()?,
                );
                out.part_urls_needed = Some(needs_urls);
                PacketExtractionState::Uploading
            }
            protocol::PacketJobStatus::Finished(result) => {
                out.result = Some(result.try_into()?);
                PacketExtractionState::Finished
            }
            protocol::PacketJobStatus::Failed(error) => {
                out.error = Some(error.into());
                PacketExtractionState::Failed
            }
        };
        Ok(out)
    }
}

/// Why a queued extraction has not started.
#[derive(Clone, Copy, Eq, PartialEq, Enum)]
enum PacketExtractionWait {
    /// Another extraction is running.
    OtherExtraction,
    /// The sensor needs free disk space.
    DiskSpace,
}

/// The extraction result sent by the sensor. A zero-packet extraction finishes
/// without a file. Times retain nanosecond precision.
#[derive(SimpleObject)]
struct PacketExtractionResult {
    /// The number of packets extracted.
    packets: StringNumber<u64>,
    /// The time of the first packet, or null when there is no packet.
    first_packet_time: Option<Timestamp>,
    /// The time of the last packet, or null when there is no packet.
    last_packet_time: Option<Timestamp>,
    /// The file, or null when there is no packet.
    file: Option<PacketExtractionFile>,
    /// Availability within the requested time without margin, for the requested
    /// channels, taken after scanning. No time is cut here.
    availability: Vec<PacketStorageSegment>,
    /// Losses within the requested time without margin. The sensor records
    /// losses about once a minute, so losses just outside that time may count.
    /// Time whose packets were deleted later is not a loss.
    losses: PacketExtractionLosses,
    /// When the size limit stopped extraction. Every matching packet before
    /// this instant is in the file, and none at or after it.
    truncated_at: Option<Timestamp>,
}

impl TryFrom<protocol::PacketExtractionResult> for PacketExtractionResult {
    type Error = backend::PacketStorageFailure;

    fn try_from(r: protocol::PacketExtractionResult) -> Result<Self, Self::Error> {
        Ok(Self {
            packets: StringNumber(r.packets),
            first_packet_time: r.first_packet_time.map(|n| from_nanos(n).into()),
            last_packet_time: r.last_packet_time.map(|n| from_nanos(n).into()),
            file: r.file.map(PacketExtractionFile::try_from).transpose()?,
            availability: r
                .availability
                .segments
                .iter()
                .map(PacketStorageSegment::from)
                .collect(),
            losses: PacketExtractionLosses {
                not_stored: StringNumber(r.losses.not_stored),
                not_received: StringNumber(r.losses.not_received),
                stopped_nanoseconds: StringNumber(r.losses.stopped),
            },
            truncated_at: r.truncated_at.map(|n| from_nanos(n).into()),
        })
    }
}

/// The file prepared by the sensor for upload.
#[derive(SimpleObject)]
struct PacketExtractionFile {
    /// The complete file size, in bytes.
    bytes: StringNumber<u64>,
    /// The file's SHA-256, as 64 lowercase hexadecimal characters.
    sha256: String,
    /// Upload parts in order, numbered from 1.
    parts: Vec<PacketExtractionPart>,
}

impl TryFrom<protocol::PacketFile> for PacketExtractionFile {
    type Error = backend::PacketStorageFailure;

    fn try_from(file: protocol::PacketFile) -> Result<Self, Self::Error> {
        let parts = file
            .parts
            .into_iter()
            .enumerate()
            .map(|(i, part)| {
                let number = i32::try_from(i + 1).map_err(|e| {
                    backend::PacketStorageFailure::Other(
                        anyhow::Error::new(e).context("numbering sensor upload parts"),
                    )
                })?;
                Ok(PacketExtractionPart {
                    number,
                    bytes: StringNumber(part.size),
                    sha256: hex(&part.sha256),
                })
            })
            .collect::<Result<_, Self::Error>>()?;
        Ok(Self {
            bytes: StringNumber(file.size),
            sha256: hex(&file.sha256),
            parts,
        })
    }
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        write!(s, "{b:02x}").expect("writing into a String is infallible");
        s
    })
}

/// One part of the extraction file.
#[derive(SimpleObject)]
struct PacketExtractionPart {
    /// The part number, counted from 1.
    number: i32,
    /// The part size, in bytes.
    bytes: StringNumber<u64>,
    /// The part's SHA-256, as 64 lowercase hexadecimal characters.
    sha256: String,
}

/// Packet losses over the requested time, excluding the margin.
#[derive(SimpleObject)]
struct PacketExtractionLosses {
    /// Packets received but not stored.
    not_stored: StringNumber<u64>,
    /// Packets not received.
    not_received: StringNumber<u64>,
    /// Time the sensor was stopped, in nanoseconds.
    stopped_nanoseconds: StringNumber<u64>,
}

/// Why a sensor job failed.
#[derive(SimpleObject)]
struct PacketExtractionError {
    /// The kind of failure.
    reason: PacketExtractionErrorReason,
    /// The sensor's text, or null for `DEADLINE_PASSED`. Contains no part URLs.
    message: Option<String>,
}

/// The kind of failure of a sensor job.
#[derive(Clone, Copy, Eq, PartialEq, Enum)]
enum PacketExtractionErrorReason {
    /// The job's deadline passed.
    DeadlinePassed,
    /// Extraction failed.
    ExtractionFailed,
    /// Upload failed.
    UploadFailed,
}

impl From<protocol::PacketJobFailure> for PacketExtractionError {
    fn from(e: protocol::PacketJobFailure) -> Self {
        let (reason, message) = match e {
            protocol::PacketJobFailure::DeadlinePassed => {
                (PacketExtractionErrorReason::DeadlinePassed, None)
            }
            protocol::PacketJobFailure::ExtractionFailed(m) => {
                (PacketExtractionErrorReason::ExtractionFailed, Some(m))
            }
            protocol::PacketJobFailure::UploadFailed(m) => {
                (PacketExtractionErrorReason::UploadFailed, Some(m))
            }
        };
        Self { reason, message }
    }
}
