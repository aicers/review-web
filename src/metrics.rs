//! Calculations shared by health screens and alert evaluation.

// Rates are approximate; all input and output counts remain exact integers.
#![allow(clippy::cast_precision_loss)]

use std::time::Duration;

use review_protocol::types::SensorRole;

/// Lost packets and their denominator, before aggregation over rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketLoss {
    /// The number of lost packets.
    pub lost: u128,
    /// The number of packets against which loss is measured.
    pub total: u128,
}

/// Returns whether a report's monotonic age exceeds two minutes.
#[must_use]
pub fn is_late(age: Duration) -> bool {
    age > Duration::from_secs(120)
}

/// Returns receive errors in percent, or none for an unknown counter or zero denominator.
#[must_use]
pub fn receive_error_rate(
    received: Option<u64>,
    errors: Option<u64>,
    missed: Option<u64>,
) -> Option<f64> {
    let errors = u128::from(errors?);
    loss_rate(errors, u128::from(received?) + errors + u128::from(missed?))
}

/// Returns actual retention in nanoseconds, or none without an oldest packet.
/// Both times are the sensor's Unix nanoseconds; the stored row's end is not used.
#[must_use]
pub fn actual_retention(end: i64, oldest_packet: Option<i64>) -> Option<i128> {
    Some(i128::from(end) - i128::from(oldest_packet?))
}

/// Returns written bytes and measured duration for one non-late storage minute.
/// Returns none for a late report or a minute without storage. These counts can
/// be summed before calling `per_second` to obtain a recent write rate.
#[must_use]
pub fn on_time_write_counts(
    metrics: &review_protocol::types::SensorMetrics,
) -> Option<(u64, Duration)> {
    if is_late(metrics.age) {
        return None;
    }
    Some((metrics.storage.as_ref()?.written_bytes, metrics.length))
}

/// Returns capture loss in packets, or none if either loss counter is unknown.
/// The received-packet counter is not needed to return this number.
#[must_use]
pub fn capture_lost_packets(
    role: SensorRole,
    missed: Option<u64>,
    no_buffer: Option<u64>,
    ring_dropped: u64,
) -> Option<u128> {
    Some(
        u128::from(missed?)
            + u128::from(no_buffer?)
            + if role == SensorRole::Storage {
                0
            } else {
                u128::from(ring_dropped)
            },
    )
}

/// Returns capture loss counts, or none when a required counter is unknown.
#[must_use]
pub fn capture_loss(
    role: SensorRole,
    received: Option<u64>,
    missed: Option<u64>,
    no_buffer: Option<u64>,
    ring_dropped: u64,
) -> Option<PacketLoss> {
    let (received, missed, no_buffer) = (
        u128::from(received?),
        u128::from(missed?),
        u128::from(no_buffer?),
    );
    Some(PacketLoss {
        lost: missed
            + no_buffer
            + if role == SensorRole::Storage {
                0
            } else {
                u128::from(ring_dropped)
            },
        total: received + missed + no_buffer,
    })
}

/// Returns channel storage loss counts, including a storage sensor's stored ring drops.
#[must_use]
pub fn storage_loss(
    role: SensorRole,
    storing: bool,
    stored: u64,
    not_stored: u64,
    ring_dropped: u64,
) -> PacketLoss {
    let lost = u128::from(not_stored)
        + if role == SensorRole::Storage && storing {
            u128::from(ring_dropped)
        } else {
            0
        };
    PacketLoss {
        lost,
        total: u128::from(stored) + lost,
    }
}

/// Returns loss in percent from counts summed over any number of rows.
/// Returns none for an empty denominator.
#[must_use]
pub fn loss_rate(lost: u128, total: u128) -> Option<f64> {
    // Display rates may round; the packet counts remain exact integers.
    (total != 0).then_some((lost as f64) / (total as f64) * 100.0)
}

/// Returns bytes or packets per second, or none for a zero measured duration.
#[must_use]
pub fn per_second(count: u128, length: Duration) -> Option<f64> {
    // Rates are approximate floating point values; stored counters stay exact.
    (!length.is_zero()).then_some((count as f64) / length.as_secs_f64())
}

/// Returns usage in percent, or none if a size is unknown or zero.
#[must_use]
pub fn usage(used: Option<u64>, total: Option<u64>) -> Option<f64> {
    loss_rate(u128::from(used?), u128::from(total?))
}

/// Returns remaining writable seconds to 90 percent volume usage.
/// Returns none for unknown sizes or a missing or zero write rate.
#[must_use]
pub fn remaining_time(
    total: Option<u64>,
    used: Option<u64>,
    write_rate: Option<f64>,
) -> Option<f64> {
    let rate = write_rate.filter(|rate| rate.is_finite() && *rate > 0.0)?;
    // Seconds are approximate; conversion does not affect stored byte counters.
    Some(((total? as f64 * 0.9 - used? as f64) / rate).max(0.0))
}

/// Returns storable seconds using the current volume and the seven-day write rate.
/// Returns none if any size or a positive write rate is unavailable.
#[must_use]
pub fn storable_time(
    total: Option<u64>,
    used: Option<u64>,
    packets: Option<u64>,
    expired: Option<u64>,
    held: Option<u64>,
    write_rate: Option<f64>,
) -> Option<f64> {
    let rate = write_rate.filter(|rate| rate.is_finite() && *rate > 0.0)?;
    // Use signed wide arithmetic for other data: subtraction must not wrap.
    let other = i128::from(used?) - i128::from(packets?) - i128::from(expired?);
    Some(((total? as f64 * 0.9 - held? as f64 - other as f64) / rate).max(0.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lateness_uses_only_monotonic_age() {
        assert!(!is_late(Duration::from_secs(120)));
        assert!(is_late(Duration::new(120, 1)));
    }

    #[test]
    fn retention_and_error_rate_preserve_unknown_values_and_wide_times() {
        assert_eq!(
            actual_retention(i64::MAX, Some(i64::MIN)),
            Some(i128::from(u64::MAX))
        );
        assert_eq!(actual_retention(0, None), None);
        assert_eq!(receive_error_rate(Some(90), Some(5), Some(5)), Some(5.0));
        for counters in [
            (None, Some(0), Some(0)),
            (Some(0), None, Some(0)),
            (Some(0), Some(0), None),
            (Some(0), Some(0), Some(0)),
        ] {
            assert_eq!(receive_error_rate(counters.0, counters.1, counters.2), None);
        }
        assert_eq!(
            capture_lost_packets(SensorRole::Integrated, Some(3), Some(2), 7),
            Some(12)
        );
    }

    #[test]
    fn losses_follow_sensor_role_and_preserve_absence() {
        for role in [
            SensorRole::Integrated,
            SensorRole::Collector,
            SensorRole::Storage,
        ] {
            let loss = capture_loss(role, Some(100), Some(3), Some(2), 7).unwrap();
            assert_eq!(loss.total, 105);
            assert_eq!(loss.lost, if role == SensorRole::Storage { 5 } else { 12 });
            assert_eq!(
                storage_loss(role, true, 100, 3, 7).lost,
                if role == SensorRole::Storage { 10 } else { 3 }
            );
            assert_eq!(storage_loss(role, false, 100, 3, 7).lost, 3);
            assert!(capture_loss(role, None, Some(0), Some(0), 0).is_none());
        }
        assert_eq!(loss_rate(1, 4), Some(25.0));
        assert_eq!(loss_rate(0, 0), None);
        assert_eq!(usage(None, Some(100)), None);
        assert_eq!(usage(Some(0), Some(100)), Some(0.0));
        assert_eq!(per_second(1, Duration::ZERO), None);
    }

    #[test]
    fn volume_times_use_the_supplied_rate_and_clamp_at_zero() {
        assert_eq!(remaining_time(Some(100), Some(95), Some(2.0)), Some(0.0));
        assert_eq!(remaining_time(Some(100), Some(50), Some(2.0)), Some(20.0));
        assert_eq!(remaining_time(Some(100), Some(50), Some(0.0)), None);
        assert_eq!(
            storable_time(Some(100), Some(80), Some(60), Some(5), Some(10), Some(5.0)),
            Some(13.0)
        );
        assert_eq!(
            storable_time(Some(100), None, Some(60), Some(5), Some(10), Some(5.0)),
            None
        );
    }
}

/// Returns the seven-day average byte write rate from stored hourly rows.
/// The seven 24-hour parts end at `latest_end`, in Unix nanoseconds. Each must
/// contain at least 1,200 minutes with storage. Rows outside them never substitute
/// for missing rows, and minutes without storage affect neither sum nor duration.
#[must_use]
pub fn seven_day_write_rate(latest_end: i64, rows: &[review_database::MetricHour]) -> Option<f64> {
    seven_day_write_rate_parts(
        latest_end,
        rows.iter().filter_map(|row| {
            let review_database::MetricHourValues::Sensor(sensor) = &row.values else {
                return None;
            };
            let storage = sensor.storage.as_ref()?;
            Some((
                row.end,
                storage.minutes,
                storage.written_bytes,
                storage.length,
            ))
        }),
    )
}

/// Returns the seven-day average from hourly storage projections.
/// Each tuple holds end time in Unix nanoseconds, storage minutes, written bytes,
/// and the measured storage duration. Each 24-hour part ending at `latest_end`
/// needs 1,200 storage minutes. Returns none for an incomplete part or zero duration.
#[must_use]
pub fn seven_day_write_rate_parts(
    latest_end: i64,
    rows: impl IntoIterator<Item = (i64, u32, u64, Duration)>,
) -> Option<f64> {
    const DAY: i128 = 86_400_000_000_000;
    let mut minutes = [0_u64; 7];
    let mut bytes = 0_u128;
    let mut length = Duration::ZERO;
    for (end, count, written, measured) in rows {
        let distance = i128::from(latest_end) - i128::from(end);
        if !(0..7 * DAY).contains(&distance) {
            continue;
        }
        let part = usize::try_from(distance / DAY).ok()?;
        *minutes.get_mut(part)? += u64::from(count);
        bytes += u128::from(written);
        length = length.checked_add(measured)?;
    }
    if minutes.iter().any(|minutes| *minutes < 1_200) {
        return None;
    }
    per_second(bytes, length)
}

#[cfg(test)]
mod seven_day_tests {
    use super::*;

    #[test]
    fn lagging_hours_are_measured_against_the_latest_minute() {
        const HOUR: i64 = 3_600_000_000_000;
        let aligned = 9 * 24 * HOUR;
        for offset in [0, HOUR / 2] {
            let latest = aligned + offset;
            for lag in [0, 3, 5, 168] {
                let rows = (lag..200)
                    .map(|back| (aligned - back * HOUR, 60, 7200, Duration::from_secs(3600)));
                assert_eq!(
                    seven_day_write_rate_parts(latest, rows),
                    if lag <= 3 { Some(2.0) } else { None },
                    "minute offset={offset}, hourly lag={lag}"
                );
            }
        }
    }

    #[test]
    fn each_part_needs_1200_storage_minutes_and_older_hours_never_substitute() {
        const DAY: i64 = 86_400_000_000_000;
        let latest = 8 * DAY + 1_800_000_000_000;
        let mut rows: Vec<_> = (0..7)
            .map(|day| (latest - day * DAY, 1200, 72000, Duration::from_hours(20)))
            .collect();
        assert_eq!(
            seven_day_write_rate_parts(latest, rows.iter().copied()),
            Some(1.0)
        );
        rows[3].1 = 1199;
        rows.push((latest - 7 * DAY, 1440, 86400, Duration::from_hours(24)));
        assert_eq!(
            seven_day_write_rate_parts(latest, rows.iter().copied()),
            None
        );
        rows[3].1 = 1200;
        assert_eq!(
            seven_day_write_rate_parts(latest, rows.iter().copied()),
            Some(1.0)
        );
        assert_eq!(seven_day_write_rate_parts(latest + DAY, rows), None);
    }
}

#[cfg(test)]
mod stored_average_tests {
    use super::*;

    #[test]
    fn public_average_ignores_non_sensor_and_non_storage_rows() {
        use review_database::{MetricHour, MetricHourValues};
        const DAY: i64 = 86_400_000_000_000;
        let sensor: review_database::SensorHour = serde_json::from_value(serde_json::json!({
            "minutes":1440,"length":{"secs":86400,"nanos":0},"role":"Storage",
            "ports":[],"channels":[],
            "records":{"created":0,"unsent":0,"not_created":0,"pending_memory_percent":null,"giganto_name":null,"disconnected_minutes":0},
            "storage":{"minutes":1200,"length":{"secs":72000,"nanos":0},"written_bytes":144_000,"usage":null,"actual_retention":null,"path":"/packets","device":null,"total_bytes":null,"used_bytes":null,"packet_bytes":null,"expired_file_bytes":null,"held_bytes":null,"retention_hours":168,"first_stored":null,"oldest_packet":null,"last_early_deletion":null,"channels":[],"unknown_channel_bytes":null}
        })).unwrap();
        let mut rows: Vec<_> = (1..=7)
            .map(|day| MetricHour {
                end: day * DAY,
                values: MetricHourValues::Sensor(Box::new(sensor.clone())),
            })
            .collect();
        assert_eq!(seven_day_write_rate(7 * DAY, &rows), Some(2.0));
        let mut no_storage = sensor;
        no_storage.storage = None;
        rows.push(MetricHour {
            end: 7 * DAY,
            values: MetricHourValues::Sensor(Box::new(no_storage)),
        });
        rows.push(MetricHour {
            end: 7 * DAY,
            values: MetricHourValues::Host(review_database::HostHour::default()),
        });
        assert_eq!(seven_day_write_rate(7 * DAY, &rows), Some(2.0));
        rows.remove(0);
        assert_eq!(seven_day_write_rate(7 * DAY, &rows), None);
    }
}
