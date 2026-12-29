//! The rule that tells whether a watched channel can be judged.

use std::{
    collections::{HashMap, hash_map::Entry},
    ops::Range,
    time::Duration,
};

use review_database::{
    AgentKind, Channel, ChannelMember, MetricMinute, MetricMinuteValues, MetricSource,
    MetricSourceKind, SensorMinute, Store, event::Direction,
};
use review_protocol::types::{LinkState, PortMetrics};

use super::is_late;

const MINUTE: i64 = 60_000_000_000;
/// How long ago a row may have arrived.
const ARRIVED_WITHIN: i64 = 3 * MINUTE;
/// How long before the end of an on-time row stored last a row may end that is
/// looked for because the one stored last lacks the input port.
const BEFORE_LAST: i64 = 10 * MINUTE;
/// How far from now a row may end that is looked for because the one stored last
/// is late or missing.
const AROUND_NOW: i64 = 60 * MINUTE;

#[cfg(test)]
thread_local! {
    /// How many rows [`counting_rows`] has read on this thread.
    static ROWS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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

/// A sensor on the host of a member, with what was read of its rows.
struct Sensor {
    source: MetricSource,
    /// The row stored last, if it counts.
    last: Option<Row>,
    /// The end times of the other rows that are looked at, without the first time
    /// and with the last.
    window: (i64, i64),
    /// The rows in the window that count, or `None` if they were not read yet.
    counting: Option<Vec<Row>>,
}

/// The sensors on a host whose rows may count for a customer at a time.
struct Host {
    sensors: Vec<Sensor>,
    /// The end times for which the sensors belonged to the customer.
    owned: Vec<Range<i64>>,
}

/// Returns, for each of `channels` of customer `customer_id` in their order,
/// what keeps it from being judged at `now`, in the order of its members.
///
/// A channel can be judged exactly if its list is empty. `now` is the server's
/// time in nanoseconds since the Unix epoch. Only stored rows are read; no host
/// is asked. An alert for a watched channel without traffic may be opened only
/// for a channel that can be judged.
///
/// The rows of a sensor have to be stored in the order in which they arrived. So
/// the row stored last decides if it counts and contains the input port, and if it
/// arrived too long ago, none counts. In every other case only a part of the rows
/// is read, however many the sensor has:
///
/// - If the row stored last was on time, but lacks the port or does not belong to
///   the customer, those that end in the ten minutes up to its end. This is so all
///   the time for a port of another sensor on the host.
/// - If the row stored last was late, or was deleted, those that end at most one
///   hour before or after `now`.
///
/// So a row that would count is missed if it ends elsewhere: after a late row, if
/// the sensor's clock is off by more than an hour, and before a row without the
/// port, if the clock was changed between the two. The member then has
/// [`ChannelObstacleReason::NoValues`], and no alert opens for the channel, until
/// a row that counts and contains the port is stored last or ends where rows are
/// read.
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
    let mut hosts: HashMap<&str, Host> = HashMap::new();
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
            let host = match hosts.entry(sensor) {
                Entry::Occupied(host) => host.into_mut(),
                Entry::Vacant(host) => host.insert(Host::read(store, customer_id, sensor, now)?),
            };
            if let Some(reason) = member_obstacle(store, member, host, now)? {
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

/// Returns why `member` cannot be judged from the rows of `host`, its host, that
/// count at `now`, or `None` if it can.
fn member_obstacle(
    store: &Store,
    member: &ChannelMember,
    host: &mut Host,
    now: i64,
) -> anyhow::Result<Option<ChannelObstacleReason>> {
    let mut latest: Option<&Row> = None;
    for sensor in &mut host.sensors {
        let row = sensor.latest_with_port(store, &host.owned, &member.input_port, now)?;
        latest = latest.into_iter().chain(row).max_by_key(|row| row.order());
    }
    let Some((row, port)) =
        latest.and_then(|row| row.port(&member.input_port).map(|port| (row, port)))
    else {
        return Ok(Some(ChannelObstacleReason::NoValues));
    };
    if port.link == LinkState::Down || port.link_down.is_some_and(|down| down > Duration::ZERO) {
        return Ok(Some(ChannelObstacleReason::LinkDown));
    }
    let counted = row.values.metrics.channels.iter().any(|entry| {
        entry.channel.input_port == member.input_port
            && entry.channel.channel_vlan == member.channel_vlan
    });
    Ok((!counted).then_some(ChannelObstacleReason::NotCountedApart))
}

impl Row {
    /// Returns `row` if it is that of a sensor, arrived in the last three minutes
    /// before `now` and was not late.
    fn on_time(row: MetricMinute, now: i64) -> Option<Self> {
        let MetricMinuteValues::Sensor(values) = row.values else {
            return None;
        };
        let arrived = now.saturating_sub(ARRIVED_WITHIN)..=now;
        (arrived.contains(&values.received) && !is_late(values.metrics.age)).then_some(Self {
            end: row.end,
            values,
        })
    }

    /// Returns what tells which of two rows arrived last.
    fn order(&self) -> (i64, i64) {
        (self.values.received, self.end)
    }

    /// Returns the values of the input port `name`.
    fn port(&self, name: &str) -> Option<&PortMetrics> {
        self.values
            .metrics
            .ports
            .iter()
            .find(|port| port.input_port == name)
    }
}

impl Host {
    /// Reads the sensors on the host of the sensor name `sensor`, without those of
    /// which no row counts for `customer_id` at `now` because the last one arrived
    /// too long ago.
    fn read(store: &Store, customer_id: u32, sensor: &str, now: i64) -> anyhow::Result<Self> {
        let mut read = Self {
            sensors: Vec::new(),
            owned: Vec::new(),
        };
        let Some(host) = AgentKind::Sensor
            .package_id()
            .and_then(|service| sensor.strip_prefix(service))
            .and_then(|rest| rest.strip_prefix('.'))
        else {
            return Ok(read);
        };
        read.owned = store
            .sensor_customers_map()
            .owners(sensor, i64::MIN..i64::MAX)?
            .into_iter()
            .filter(|part| part.customer_id == Some(customer_id))
            .map(|part| part.times)
            .collect();
        if read.owned.is_empty() {
            return Ok(read);
        }
        let metrics = store.metrics_map();
        for source in metrics.minute_sources(Some(host))? {
            if !matches!(source.kind, MetricSourceKind::Sensor(_)) {
                continue;
            }
            // There is none if the row stored last was deleted. Others can be left.
            let last = metrics.last_stored_minute(&source)?;
            if let Some(MetricMinuteValues::Sensor(values)) = last.as_ref().map(|row| &row.values)
                && values.received < now.saturating_sub(ARRIVED_WITHIN)
            {
                continue;
            }
            let window = match last.as_ref().map(|row| (row.end, &row.values)) {
                Some((end, MetricMinuteValues::Sensor(values))) if !is_late(values.metrics.age) => {
                    (end.saturating_sub(BEFORE_LAST), end)
                }
                _ => (
                    now.saturating_sub(AROUND_NOW).saturating_sub(1),
                    now.saturating_add(AROUND_NOW),
                ),
            };
            read.sensors.push(Sensor {
                source,
                window,
                last: last
                    .filter(|row| read.owned.iter().any(|times| times.contains(&row.end)))
                    .and_then(|row| Row::on_time(row, now)),
                counting: None,
            });
        }
        Ok(read)
    }
}

impl Sensor {
    /// Returns, of the rows that count and contain the input port `port`, the one
    /// that arrived last.
    fn latest_with_port(
        &mut self,
        store: &Store,
        owned: &[Range<i64>],
        port: &str,
        now: i64,
    ) -> anyhow::Result<Option<&Row>> {
        if self
            .last
            .as_ref()
            .is_some_and(|row| row.port(port).is_some())
        {
            return Ok(self.last.as_ref());
        }
        let counting = match &mut self.counting {
            Some(counting) => counting,
            none => none.insert(counting_rows(store, &self.source, self.window, owned, now)?),
        };
        Ok(counting
            .iter()
            .filter(|row| row.port(port).is_some())
            .max_by_key(|row| row.order()))
    }
}

/// Returns the rows of `source` that end after the first time of `window` and not
/// after its last, and in one of the times `owned`, arrived in the last three
/// minutes before `now` and were not late.
fn counting_rows(
    store: &Store,
    source: &MetricSource,
    window: (i64, i64),
    owned: &[Range<i64>],
    now: i64,
) -> anyhow::Result<Vec<Row>> {
    let metrics = store.metrics_map();
    let mut counting = Vec::new();
    for times in owned {
        // The range of the table excludes its start and includes its end.
        let after = times.start.saturating_sub(1).max(window.0);
        let until = times.end.saturating_sub(1).min(window.1);
        if after >= until {
            continue;
        }
        let rows = metrics.minutes(source, after, until, Direction::Forward, None)?;
        #[cfg(test)]
        ROWS_READ.set(ROWS_READ.get() + rows.len());
        counting.extend(rows.into_iter().filter_map(|row| Row::on_time(row, now)));
    }
    Ok(counting)
}

#[cfg(test)]
mod tests;
