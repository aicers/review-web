//! The rule that tells whether a watched channel can be judged.

use std::{collections::HashMap, ops::RangeInclusive, time::Duration};

use review_database::{
    AgentKind, Channel, ChannelMember, MetricMinuteValues, MetricSource, MetricSourceKind,
    SensorMinute, Store, event::Direction,
};
use review_protocol::types::LinkState;

use super::is_late;

const MINUTE: i64 = 60_000_000_000;
/// How long ago a row may have arrived.
const ARRIVED_WITHIN: i64 = 3 * MINUTE;
/// How far from an anchor the end times of the rows that count are looked for.
///
/// A row that counts arrived at most three minutes ago and was at most two
/// minutes old then, so its end is five minutes back by the server's clock.
/// The rest is a margin for its way here and for a clock that is off.
const SEARCHED: i64 = 10 * MINUTE;

/// Why a watched channel cannot be judged.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ChannelObstacleReason {
    /// The channel has no members.
    NoMembers,
    /// No sensor on the member's host has a one-minute row that belongs to the
    /// customer, contains the input port, arrived in the last three minutes and
    /// was not late.
    NoValues,
    /// In the one of these rows that arrived last, the link of the input port
    /// is down, or was down during a part of the minute. An unknown link counts
    /// as up.
    LinkDown,
    /// The one of these rows that arrived last has no entry for the member's
    /// channel VLAN, because the sensor counted its packets under 4095.
    NotCountedApart,
}

/// Something that keeps a watched channel from being judged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelObstacle {
    /// The member of the channel concerned, or `None` for a channel without
    /// members.
    pub member: Option<ChannelMember>,
    /// The reason: for a member, the first that applies in the order of
    /// [`ChannelObstacleReason`].
    pub reason: ChannelObstacleReason,
}

/// A row that counts, with its end time.
struct Row {
    end: i64,
    values: Box<SensorMinute>,
}

/// Returns, for each of `channels` of customer `customer_id` in their order,
/// what keeps it from being judged at `now`, in the order of its members.
///
/// A channel can be judged exactly if its list is empty. `now` is the server's
/// time in nanoseconds since the Unix epoch. Only stored rows are read; no host
/// is asked. An alert for a watched channel without traffic may be opened only
/// for a channel that can be judged.
///
/// # Errors
///
/// Returns an error if the stored rows or the owners of a sensor cannot be read.
pub fn channel_obstacles(
    store: &Store,
    customer_id: u32,
    channels: &[Channel],
    now: i64,
) -> anyhow::Result<Vec<Vec<ChannelObstacle>>> {
    let mut hosts: HashMap<&str, Vec<Row>> = HashMap::new();
    let mut all = Vec::with_capacity(channels.len());
    for channel in channels {
        if channel.members.is_empty() {
            all.push(vec![ChannelObstacle {
                member: None,
                reason: ChannelObstacleReason::NoMembers,
            }]);
            continue;
        }
        let mut obstacles = Vec::new();
        for member in &channel.members {
            let sensor = member.sensor.as_str();
            if !hosts.contains_key(sensor) {
                hosts.insert(sensor, counting_rows(store, customer_id, sensor, now)?);
            }
            let rows = hosts.get(sensor).map_or(&[][..], Vec::as_slice);
            if let Some(reason) = member_obstacle(member, rows) {
                obstacles.push(ChannelObstacle {
                    member: Some(member.clone()),
                    reason,
                });
            }
        }
        all.push(obstacles);
    }
    Ok(all)
}

/// Returns why `member` cannot be judged from `rows`, those of its host that
/// count, or `None` if it can.
fn member_obstacle(member: &ChannelMember, rows: &[Row]) -> Option<ChannelObstacleReason> {
    let latest = rows
        .iter()
        .filter_map(|row| {
            let port = row
                .values
                .metrics
                .ports
                .iter()
                .find(|port| port.input_port == member.input_port)?;
            Some((row, port))
        })
        .max_by_key(|(row, _)| (row.values.received, row.end));
    let Some((row, port)) = latest else {
        return Some(ChannelObstacleReason::NoValues);
    };
    if port.link == LinkState::Down || port.link_down.is_some_and(|down| down > Duration::ZERO) {
        return Some(ChannelObstacleReason::LinkDown);
    }
    let counted = row.values.metrics.channels.iter().any(|entry| {
        entry.channel.input_port == member.input_port
            && entry.channel.channel_vlan == member.channel_vlan
    });
    (!counted).then_some(ChannelObstacleReason::NotCountedApart)
}

/// Returns the rows of all sensors on the host of the sensor name `sensor` that
/// belong to `customer_id`, arrived in the last three minutes and were not late.
fn counting_rows(
    store: &Store,
    customer_id: u32,
    sensor: &str,
    now: i64,
) -> anyhow::Result<Vec<Row>> {
    let Some(host) = AgentKind::Sensor
        .package_id()
        .and_then(|service| sensor.strip_prefix(service))
        .and_then(|rest| rest.strip_prefix('.'))
    else {
        return Ok(Vec::new());
    };
    let arrived = now.saturating_sub(ARRIVED_WITHIN)..=now;
    let metrics = store.metrics_map();
    let owners = store.sensor_customers_map();
    let mut counting = Vec::new();
    for source in metrics.minute_sources(Some(host))? {
        if !matches!(source.kind, MetricSourceKind::Sensor(_)) {
            continue;
        }
        for ends in searched_ends(store, &source, now)? {
            // The range of the table excludes its start.
            let after = ends.start().saturating_sub(1);
            for row in metrics.minutes(&source, after, *ends.end(), Direction::Forward, None)? {
                let MetricMinuteValues::Sensor(values) = row.values else {
                    continue;
                };
                if !arrived.contains(&values.received) || is_late(values.metrics.age) {
                    continue;
                }
                let owner = owners
                    .owners(sensor, row.end..row.end.saturating_add(1))?
                    .first()
                    .and_then(|part| part.customer_id);
                if owner == Some(customer_id) {
                    counting.push(Row {
                        end: row.end,
                        values,
                    });
                }
            }
        }
    }
    Ok(counting)
}

/// Returns the end times among which the rows of `source` that arrived lately
/// are, in order and without overlaps.
///
/// Rows are found by their end time, which can come from a sensor's clock that is
/// off. So they are looked for around the server's time, and around the row stored
/// last and the one with the latest end, which tell what the sensor's clock says.
/// Only a clock that was set several times within minutes, by more than
/// [`SEARCHED`] each, can keep a row from being found.
fn searched_ends(
    store: &Store,
    source: &MetricSource,
    now: i64,
) -> anyhow::Result<Vec<RangeInclusive<i64>>> {
    let metrics = store.metrics_map();
    let mut anchors = vec![now];
    anchors.extend(metrics.last_stored_minute(source)?.map(|row| row.end));
    anchors.extend(metrics.latest_minute(source)?.map(|row| row.end));
    anchors.sort_unstable();
    let mut ranges: Vec<RangeInclusive<i64>> = Vec::with_capacity(anchors.len());
    for anchor in anchors {
        let (start, end) = (
            anchor.saturating_sub(SEARCHED),
            anchor.saturating_add(SEARCHED),
        );
        match ranges.last_mut() {
            Some(last) if start <= *last.end() => *last = *last.start()..=end,
            _ => ranges.push(start..=end),
        }
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests;
