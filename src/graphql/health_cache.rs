//! Owner-sensitive projections for the latest values' write rates.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_graphql::{Context, Result};
use review_database::{MetricHourValues, MetricMinuteValues, MetricSource, event::Direction};

use super::store_failure::StoreResultExt;

const HOUR: i64 = 3_600_000_000_000;
const DAY: i64 = HOUR * 24;
const BATCH: usize = 128;
const CAPACITY: usize = 2048;

#[derive(Clone, Copy)]
struct HourWrite {
    end: i64,
    minutes: u32,
    bytes: u64,
    length: Duration,
}

struct Rates {
    minute_end: i64,
    received: i64,
    recent: Option<f64>,
    channels: HashMap<review_protocol::types::PacketChannel, (u128, Duration)>,
    hours: Vec<HourWrite>,
    hours_read: Option<Instant>,
    hours_until: i64,
}

type Key = (
    usize,
    MetricSource,
    Option<u32>,
    Vec<(i64, i64, Option<u32>)>,
);
struct CacheEntry {
    // Keep the allocation reserved without keeping the store open, so another
    // store cannot reuse this cache identity after the original is dropped.
    _store: std::sync::Weak<std::sync::RwLock<review_database::Store>>,
    rates: Mutex<Option<Rates>>,
}
type Entry = Arc<CacheEntry>;
static CACHE: OnceLock<Mutex<HashMap<Key, Entry>>> = OnceLock::new();

pub(super) async fn rates(
    ctx: &Context<'_>,
    source: &MetricSource,
    customer: Option<u32>,
    end: i64,
    received: i64,
    include_average: bool,
    channel: Option<review_protocol::types::PacketChannel>,
) -> Result<(Option<f64>, Option<f64>)> {
    let store = Arc::clone(ctx.data::<Arc<std::sync::RwLock<review_database::Store>>>()?);
    let source = source.clone();
    let worker = tokio::task::spawn_blocking(move || {
        cached_rates(
            &store,
            &source,
            customer,
            end,
            received,
            include_average,
            channel.as_ref(),
        )
    });
    worker
        .await
        .map_err(|_| async_graphql::Error::new("health rate calculation worker failed"))?
}

fn read_store(
    store: &std::sync::RwLock<review_database::Store>,
) -> Result<std::sync::RwLockReadGuard<'_, review_database::Store>> {
    store
        .read()
        .map_err(|_| async_graphql::Error::new("health store is unavailable"))
}

#[allow(clippy::too_many_lines)]
fn cached_rates(
    store: &Arc<std::sync::RwLock<review_database::Store>>,
    source: &MetricSource,
    customer: Option<u32>,
    end: i64,
    received: i64,
    include_average: bool,
    channel: Option<&review_protocol::types::PacketChannel>,
) -> Result<(Option<f64>, Option<f64>)> {
    let owners = read_store(store)?
        .sensor_customers_map()
        .owners(&format!("piglet.{}", source.host), i64::MIN..i64::MAX)
        .map_store_failure("cannot read write-rate ownership")?;
    let key = (
        Arc::as_ptr(store).addr(),
        source.clone(),
        customer,
        owners
            .iter()
            .map(|part| (part.times.start, part.times.end, part.customer_id))
            .collect(),
    );
    let entry = {
        let mut cache = CACHE
            .get_or_init(Mutex::default)
            .lock()
            .map_err(|_| async_graphql::Error::new("health cache is unavailable"))?;
        if cache.len() >= CAPACITY && !cache.contains_key(&key) {
            cache.retain(|_, entry| Arc::strong_count(entry) > 1);
        }
        Arc::clone(cache.entry(key).or_insert_with(|| {
            Arc::new(CacheEntry {
                _store: Arc::downgrade(store),
                rates: Mutex::new(None),
            })
        }))
    };
    let mut entry = entry
        .rates
        .lock()
        .map_err(|_| async_graphql::Error::new("health rate cache is unavailable"))?;
    let owns = |start: i64, end: i64| {
        owners.iter().any(|part| {
            part.times.start <= start && part.times.end > end && part.customer_id == customer
        })
    };
    let mut rates = entry.take().unwrap_or_else(|| Rates {
        minute_end: i64::MIN,
        received: i64::MIN,
        recent: None,
        channels: HashMap::new(),
        hours: Vec::new(),
        hours_read: None,
        hours_until: end,
    });
    if !include_average && (rates.minute_end != end || rates.received != received) {
        let mut cursor = end.saturating_sub(HOUR);
        let mut bytes = 0_u128;
        let mut length = Duration::ZERO;
        rates.channels.clear();
        loop {
            let rows = read_store(store)?
                .metrics_map()
                .minutes(source, cursor, end, Direction::Forward, Some(BATCH))
                .map_store_failure("cannot read recent sensor write rate")?;
            let count = rows.len();
            for row in rows {
                cursor = row.end;
                if !owns(row.end, row.end) {
                    continue;
                }
                let MetricMinuteValues::Sensor(sensor) = row.values else {
                    continue;
                };
                if !crate::metrics::is_late(sensor.metrics.age) {
                    for channel in &sensor.metrics.channels {
                        let counts = rates.channels.entry(channel.channel.clone()).or_default();
                        counts.0 += u128::from(channel.stored_bytes);
                        counts.1 =
                            counts.1.checked_add(sensor.metrics.length).ok_or_else(|| {
                                async_graphql::Error::new("channel write duration overflow")
                            })?;
                    }
                }
                let Some((written, measured)) =
                    crate::metrics::on_time_write_counts(&sensor.metrics)
                else {
                    continue;
                };
                bytes += u128::from(written);
                length = length
                    .checked_add(measured)
                    .ok_or_else(|| async_graphql::Error::new("sensor write duration overflow"))?;
            }
            if count < BATCH {
                break;
            }
        }
        rates.recent = crate::metrics::per_second(bytes, length);
        rates.minute_end = end;
        rates.received = received;
    }
    if !include_average {
        let recent = channel.map_or(rates.recent, |channel| {
            rates
                .channels
                .get(channel)
                .and_then(|(bytes, length)| crate::metrics::per_second(*bytes, *length))
        });
        *entry = Some(rates);
        return Ok((recent, None));
    }
    if end < rates.hours_until.saturating_sub(DAY)
        || end > rates.hours_until.saturating_add(HOUR)
        || rates
            .hours_read
            .is_none_or(|read| read.elapsed() >= Duration::from_secs(3600))
    {
        let mut cursor = end.saturating_sub(8 * DAY);
        let mut hours = Vec::new();
        loop {
            let rows = read_store(store)?
                .metrics_map()
                .hours(source, cursor, end, Direction::Forward, Some(BATCH))
                .map_store_failure("cannot read seven-day sensor write rate")?;
            let count = rows.len();
            for row in rows {
                cursor = row.end;
                if !owns(row.end.saturating_sub(HOUR), row.end) {
                    continue;
                }
                let MetricHourValues::Sensor(sensor) = row.values else {
                    continue;
                };
                let Some(storage) = sensor.storage else {
                    continue;
                };
                hours.push(HourWrite {
                    end: row.end,
                    minutes: storage.minutes,
                    bytes: storage.written_bytes,
                    length: storage.length,
                });
            }
            if count < BATCH {
                break;
            }
        }
        rates.hours = hours;
        rates.hours_read = Some(Instant::now());
        rates.hours_until = end;
    }
    let average = crate::metrics::seven_day_write_rate_parts(
        end,
        rates
            .hours
            .iter()
            .map(|hour| (hour.end, hour.minutes, hour.bytes, hour.length)),
    );
    let recent = rates.recent;
    *entry = Some(rates);
    Ok((recent, average))
}
