//! The check that a training definition or a detector reads a network sensor
//! only of the time in which it belonged to the customer.
//!
//! A sensor can move to another customer while the Data Store keeps its
//! records from before the move.

use std::collections::HashSet;

use async_graphql::{ErrorExtensions, Result, Value};
use jiff::Timestamp;
use review_database::Store;

use super::{
    dai::object,
    packet_hold::{UnreadableTime, unreadable_times},
    refusal::{RefusalCode, refusal},
    rfc3339::LeapAwareTime,
};

/// The time of which an engine reads the records of its sources.
#[derive(Clone, Copy, Debug)]
pub(super) enum ReadTime {
    /// The window of a training definition, both ends included.
    Window {
        start: Timestamp,
        end: LeapAwareTime,
    },
    /// All time from the `start` of a detector on.
    From(Timestamp),
}

impl ReadTime {
    fn start(self) -> Timestamp {
        match self {
            Self::Window { start, .. } | Self::From(start) => start,
        }
    }

    /// Returns whether `time` is not after the end.
    fn reaches(self, time: Timestamp) -> bool {
        match self {
            Self::Window { end, .. } => LeapAwareTime::from(time) <= end,
            Self::From(_) => true,
        }
    }

    /// Returns whether the start could be `time`, which must be before the
    /// end.
    fn can_start_at(self, time: Timestamp) -> bool {
        match self {
            Self::Window { end, .. } => LeapAwareTime::from(time) < end,
            Self::From(_) => true,
        }
    }

    /// Returns the last of `times`, which are in order, that begins before or
    /// at the end, or `None` if that one is over before the start.
    ///
    /// No other of `times` is included if that one is not, since each ends
    /// before the next begins.
    fn last_included(self, times: &[UnreadableTime]) -> Option<UnreadableTime> {
        times
            .iter()
            .rfind(|unreadable| unreadable.start.is_none_or(|start| self.reaches(start)))
            .filter(|last| last.end.is_none_or(|end| end > self.start()))
            .copied()
    }

    /// Returns the refusal message for the sources `refused`, each with its
    /// earliest start.
    fn message(self, refused: &[(&str, Option<Timestamp>)]) -> String {
        let (reader, key, never) = match self {
            Self::Window { .. } => (
                "the training window includes",
                "window_start",
                "no window_start is possible with this window_end",
            ),
            Self::From(_) => ("the detector reads", "start", "no start is possible"),
        };
        let sources: Vec<String> = refused
            .iter()
            .map(|(source, earliest)| match earliest {
                Some(earliest) => format!("{source:?} ({key} must be {earliest} or later)"),
                None => format!("{source:?} ({never})"),
            })
            .collect();
        format!(
            "{reader} time whose records of these sources the customer may not read: {}",
            sources.join(", ")
        )
    }
}

/// Checks that `time` has no time in which one of `sources` that is in
/// `sensors`, the network sensors that belong to customer `customer_id` now,
/// belonged to another customer. Other sources are not checked.
///
/// The time before the registration of a sensor counts as such a time unless
/// the customer had the sensor first.
///
/// # Errors
///
/// Returns a refusal with `SOURCE_OF_ANOTHER_CUSTOMER` at the first source
/// concerned, whose `sources` extension lists every one with its
/// `earliestStart`, or an error if the store cannot be read.
pub(super) fn check_source_times(
    store: &Store,
    customer_id: u32,
    sources: &[String],
    sensors: &HashSet<String>,
    time: ReadTime,
) -> Result<()> {
    let mut first = None;
    let mut refused = Vec::new();
    for (i, source) in sources.iter().enumerate() {
        if !sensors.contains(source) {
            continue;
        }
        let times = unreadable_times(store, customer_id, source)?;
        let Some(last) = time.last_included(&times) else {
            continue;
        };
        first.get_or_insert((i, source));
        refused.push((
            source.as_str(),
            last.end.filter(|end| time.can_start_at(*end)),
        ));
    }
    let Some((i, source)) = first else {
        return Ok(());
    };
    let entries = refused
        .iter()
        .map(|(source, earliest)| {
            object([
                ("source", Value::from(*source)),
                (
                    "earliestStart",
                    earliest.map_or(Value::Null, |earliest| Value::from(earliest.to_string())),
                ),
            ])
        })
        .collect();
    Err(refusal(
        RefusalCode::SourceOfAnotherCustomer,
        time.message(&refused),
        &format!("sources[{i}]"),
        source.as_str(),
    )
    .extend_with(|_, extensions| extensions.set("sources", Value::List(entries))))
}

#[cfg(test)]
mod tests;
