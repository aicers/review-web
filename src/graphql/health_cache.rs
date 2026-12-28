//! Shared projections for write rates and retained sensor receipt times.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_graphql::{Context, Result};
use review_database::{MetricHourValues, MetricMinuteValues, MetricSource, event::Direction};

use super::store_failure::StoreResultExt;

const HOUR: i64 = 3_600_000_000_000;
const DAY: i64 = HOUR * 24;
const BATCH: usize = 128;
const CAPACITY: usize = 2048;
pub(super) const OWNERSHIP_ATTEMPTS: usize = 3;

pub(super) fn ownership(
    store: &std::sync::RwLock<review_database::Store>,
    source: &MetricSource,
    range: std::ops::Range<i64>,
) -> Result<Vec<(i64, i64, Option<u32>)>> {
    Ok(read_store(store)?
        .sensor_customers_map()
        .owners(&format!("piglet.{}", source.host), range)
        .map_store_failure("cannot read health metric ownership")?
        .into_iter()
        .map(|part| (part.times.start, part.times.end, part.customer_id))
        .collect())
}

#[cfg(test)]
thread_local! {
    static HOUR_ROWS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static READ_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(super) fn read_checkpoint() {
    READ_HOOK.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
}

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
    channels: HashMap<review_protocol::types::PacketChannel, u128>,
    channel_length: Duration,
    hours: Vec<HourWrite>,
    // Include rows without storage and rows owned by other customers. Their
    // presence, rather than their contribution, determines which gaps to probe.
    seen_hours: BTreeSet<i64>,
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

pub(super) struct RateProjection {
    pub(super) recent: Option<f64>,
    pub(super) average: Option<f64>,
    pub(super) channels: HashMap<review_protocol::types::PacketChannel, Option<f64>>,
    pub(super) missing_channel_rate: Option<f64>,
}

pub(super) async fn rates(
    ctx: &Context<'_>,
    source: &MetricSource,
    customer: Option<u32>,
    end: i64,
    received: i64,
    include_average: bool,
) -> Result<RateProjection> {
    let store = Arc::clone(ctx.data::<Arc<std::sync::RwLock<review_database::Store>>>()?);
    let source = source.clone();
    let worker = tokio::task::spawn_blocking(move || {
        cached_rates(&store, &source, customer, end, received, include_average)
    });
    worker
        .await
        .map_err(|_| async_graphql::Error::new("health rate calculation worker failed"))?
}

pub(super) fn read_store(
    store: &std::sync::RwLock<review_database::Store>,
) -> Result<std::sync::RwLockReadGuard<'_, review_database::Store>> {
    store
        .read()
        .map_err(|_| async_graphql::Error::new("health store is unavailable"))
}

fn cached_rates(
    store: &Arc<std::sync::RwLock<review_database::Store>>,
    source: &MetricSource,
    customer: Option<u32>,
    end: i64,
    received: i64,
    include_average: bool,
) -> Result<RateProjection> {
    for _ in 0..OWNERSHIP_ATTEMPTS {
        if let Some(rates) =
            cached_rates_attempt(store, source, customer, end, received, include_average)?
        {
            return Ok(rates);
        }
    }
    // Do not reveal whether an inaccessible source exists or changed owners.
    Ok(RateProjection {
        recent: None,
        average: None,
        channels: HashMap::new(),
        missing_channel_rate: None,
    })
}

#[allow(clippy::too_many_lines)]
fn cached_rates_attempt(
    store: &Arc<std::sync::RwLock<review_database::Store>>,
    source: &MetricSource,
    customer: Option<u32>,
    end: i64,
    received: i64,
    include_average: bool,
) -> Result<Option<RateProjection>> {
    let owners = ownership(store, source, i64::MIN..i64::MAX)?;
    #[cfg(test)]
    read_checkpoint();
    let key = (
        Arc::as_ptr(store).addr(),
        source.clone(),
        customer,
        owners.clone(),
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
        owners
            .iter()
            .any(|part| part.0 <= start && part.1 > end && part.2 == customer)
    };
    let mut rates = entry.take().unwrap_or_else(|| Rates {
        minute_end: i64::MIN,
        received: i64::MIN,
        recent: None,
        channels: HashMap::new(),
        channel_length: Duration::ZERO,
        hours: Vec::new(),
        seen_hours: BTreeSet::new(),
        hours_read: None,
        hours_until: end,
    });
    if !include_average && (rates.minute_end != end || rates.received != received) {
        let mut cursor = end.saturating_sub(HOUR);
        let mut bytes = 0_u128;
        let mut length = Duration::ZERO;
        rates.channels.clear();
        rates.channel_length = Duration::ZERO;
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
                    rates.channel_length = rates
                        .channel_length
                        .checked_add(sensor.metrics.length)
                        .ok_or_else(|| {
                            async_graphql::Error::new("channel write duration overflow")
                        })?;
                    for channel in &sensor.metrics.channels {
                        let counts = rates.channels.entry(channel.channel.clone()).or_default();
                        *counts += u128::from(channel.stored_bytes);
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
        let recent = rates.recent;
        let channels = rates
            .channels
            .iter()
            .map(|(channel, bytes)| {
                (
                    channel.clone(),
                    crate::metrics::per_second(*bytes, rates.channel_length),
                )
            })
            .collect();
        let missing_channel_rate = crate::metrics::per_second(0, rates.channel_length);
        if ownership(store, source, i64::MIN..i64::MAX)? != owners {
            return Ok(None);
        }
        *entry = Some(rates);
        return Ok(Some(RateProjection {
            recent,
            average: None,
            channels,
            missing_channel_rate,
        }));
    }
    if end < rates.hours_until.saturating_sub(DAY)
        || end > rates.hours_until.saturating_add(HOUR)
        || rates
            .hours_read
            .is_none_or(|read| read.elapsed() >= Duration::from_secs(3600))
    {
        rates.hours.clear();
        rates.seen_hours.clear();
        rates.hours_read = Some(Instant::now());
        rates.hours_until = end;
    }
    let after = end.saturating_sub(8 * DAY);
    // Probe only absent keys, including gaps in older parts. A last-stored or
    // latest-hour pointer cannot detect an insertion in the middle of a gap.
    // Known rows are refreshed only by the hourly expiry above.
    let mut cursor = after;
    let mut gaps = Vec::new();
    for &known in rates.seen_hours.range((
        std::ops::Bound::Excluded(after),
        std::ops::Bound::Included(end),
    )) {
        if cursor < known.saturating_sub(1) {
            gaps.push((cursor, known - 1));
        }
        cursor = known;
    }
    if cursor < end {
        gaps.push((cursor, end));
    }
    for (mut cursor, until) in gaps {
        // Stored hour keys end on UTC hour boundaries. Adjacent known hours
        // leave no possible key to probe, even though nanoseconds lie between.
        if review_database::metric_hour_end(cursor.saturating_add(1))
            .is_none_or(|next| next > until)
        {
            continue;
        }
        loop {
            // Release the store between pages; never hold it for a week-long read.
            let rows = read_store(store)?
                .metrics_map()
                .hours(source, cursor, until, Direction::Forward, Some(BATCH))
                .map_store_failure("cannot read seven-day sensor write rate")?;
            #[cfg(test)]
            HOUR_ROWS_READ.with(|count| count.set(count.get() + rows.len()));
            let count = rows.len();
            for row in rows {
                cursor = row.end;
                rates.seen_hours.insert(row.end);
                if !owns(row.end.saturating_sub(HOUR - 1), row.end) {
                    continue;
                }
                let MetricHourValues::Sensor(sensor) = row.values else {
                    continue;
                };
                let Some(storage) = sensor.storage else {
                    continue;
                };
                rates.hours.push(HourWrite {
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
    }
    let average = crate::metrics::seven_day_write_rate_parts(
        end,
        rates
            .hours
            .iter()
            .map(|hour| (hour.end, hour.minutes, hour.bytes, hour.length)),
    );
    let recent = rates.recent;
    if ownership(store, source, i64::MIN..i64::MAX)? != owners {
        return Ok(None);
    }
    *entry = Some(rates);
    Ok(Some(RateProjection {
        recent,
        average,
        channels: HashMap::new(),
        missing_channel_rate: None,
    }))
}

#[derive(Default)]
struct Receipt {
    // A negative result remains valid until another report is stored. A positive
    // result keeps a witness, checked again because retention can delete it.
    latest: Option<(i64, i64)>,
    witness: Option<(i64, i64)>,
    scanned: bool,
}
struct ReceiptEntry {
    _store: std::sync::Weak<std::sync::RwLock<review_database::Store>>,
    receipt: Mutex<Receipt>,
}
type ReceiptKey = (usize, MetricSource);
type ReceiptCache = Mutex<HashMap<ReceiptKey, Arc<ReceiptEntry>>>;
static RECEIPTS: OnceLock<ReceiptCache> = OnceLock::new();

/// Checks retained receipt times without re-scanning history for every caller.
/// Ownership is intentionally not cached here; packet paths check it separately.
pub(super) fn recent_report(
    store: &Arc<std::sync::RwLock<review_database::Store>>,
    source: &MetricSource,
    since: i128,
) -> Result<bool> {
    let latest = read_store(store)?
        .metrics_map()
        .last_stored_minute(source)
        .map_store_failure("cannot read latest sensor receipt")?
        .and_then(|row| match row.values {
            MetricMinuteValues::Sensor(sensor) => Some((row.end, sensor.received)),
            _ => None,
        });
    if latest.is_some_and(|(_, received)| i128::from(received) >= since) {
        return Ok(true);
    }
    let key = (Arc::as_ptr(store).addr(), source.clone());
    let entry = {
        let mut cache = RECEIPTS
            .get_or_init(Mutex::default)
            .lock()
            .map_err(|_| async_graphql::Error::new("sensor receipt cache is unavailable"))?;
        if cache.len() >= CAPACITY && !cache.contains_key(&key) {
            cache.retain(|_, entry| Arc::strong_count(entry) > 1);
        }
        Arc::clone(cache.entry(key).or_insert_with(|| {
            Arc::new(ReceiptEntry {
                _store: Arc::downgrade(store),
                receipt: Mutex::new(Receipt::default()),
            })
        }))
    };
    let mut cached = entry
        .receipt
        .lock()
        .map_err(|_| async_graphql::Error::new("sensor receipt entry is unavailable"))?;
    // A deleted last-stored pointer can become None again after new writes.
    // It cannot identify an unchanged history, so never cache a negative read
    // under that marker.
    if latest.is_some() && cached.scanned && cached.latest == latest {
        if let Some((end, received)) = cached.witness {
            if i128::from(received) < since {
                // The witness has the maximum receipt time of the scanned rows.
                return Ok(false);
            }
            let retained = read_store(store)?
                .metrics_map()
                .minutes(
                    source,
                    end.saturating_sub(1),
                    end,
                    Direction::Forward,
                    Some(1),
                )
                .map_store_failure("cannot check retained sensor receipt")?;
            if retained.iter().any(|row| {
                matches!(&row.values,
                MetricMinuteValues::Sensor(sensor) if sensor.received == received)
            }) {
                return Ok(true);
            }
        } else {
            return Ok(false);
        }
    }
    let witness = scan_receipts(|cursor| {
        let rows = read_store(store)?
            .metrics_map()
            .minutes(source, cursor, i64::MAX, Direction::Forward, Some(BATCH))
            .map_store_failure("cannot read recent sensor reports")?;
        Ok(rows
            .into_iter()
            .filter_map(|row| match row.values {
                MetricMinuteValues::Sensor(sensor) => Some((row.end, sensor.received)),
                _ => None,
            })
            .collect())
    })?;
    *cached = Receipt {
        latest,
        witness,
        scanned: true,
    };
    Ok(witness.is_some_and(|(_, received)| i128::from(received) >= since))
}

fn scan_receipts(
    mut read: impl FnMut(i64) -> Result<Vec<(i64, i64)>>,
) -> Result<Option<(i64, i64)>> {
    let mut cursor = i64::MIN;
    let mut witness = None;
    loop {
        // Each read owns and releases its store guard, including on errors.
        let rows = read(cursor)?;
        for &(end, received) in &rows {
            cursor = end;
            if witness.is_none_or(|(_, maximum)| received > maximum) {
                witness = Some((end, received));
            }
        }
        if rows.len() < BATCH {
            return Ok(witness);
        }
    }
}

#[cfg(test)]
mod receipt_tests {
    use super::*;

    fn source() -> MetricSource {
        MetricSource {
            host: "race".to_owned(),
            kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
        }
    }

    fn stored_average(
        store: &Arc<std::sync::RwLock<review_database::Store>>,
        end: i64,
    ) -> Option<f64> {
        let rows = read_store(store)
            .unwrap()
            .metrics_map()
            .hours(&source(), end - 8 * DAY, end, Direction::Forward, None)
            .unwrap();
        crate::metrics::seven_day_write_rate(end, &rows)
    }

    fn replace_hour(store: &review_database::Store, end: i64, bytes: Option<u64>) {
        let table = store.metrics_map();
        let mut row = table
            .hours(&source(), end - 1, end, Direction::Forward, None)
            .unwrap()
            .pop()
            .unwrap()
            .values;
        let MetricHourValues::Sensor(sensor) = &mut row else {
            panic!("sensor fixture")
        };
        if let Some(bytes) = bytes {
            sensor.storage.as_mut().unwrap().written_bytes = bytes;
        } else {
            sensor.storage = None;
        }
        let mut minute = crate::graphql::health_api_tests::sensor_minute("Integrated", true);
        minute.metrics.end = end - 1;
        minute.received += 1;
        table
            .store_sensor_minute("race", "sensor", end - 1, &minute)
            .unwrap();
        let reading = table
            .read_marked_hour(&review_database::MarkedMetricHour {
                source: source(),
                end,
            })
            .unwrap()
            .unwrap();
        table.settle_hour(&reading, Some(&row)).unwrap();
    }

    #[test]
    fn new_hours_fill_any_part_and_are_read_only_once() {
        use crate::graphql::health_api_tests::{hourly_history, race_row};
        let end = 300 * HOUR;
        for part in [0, 4] {
            let data = hourly_history(0);
            let backup = tempfile::tempdir().unwrap();
            let store = Arc::new(std::sync::RwLock::new(
                review_database::Store::new(data.path(), backup.path(), None).unwrap(),
            ));
            let missing = end - part * DAY - 10 * HOUR;
            for day in 0..7 {
                for hour in 0..20 {
                    let time = end - day * DAY - hour * HOUR;
                    if time != missing {
                        race_row(&read_store(&store).unwrap(), time, true);
                    }
                }
            }
            // Include a storage-less row in a gap.
            race_row(&read_store(&store).unwrap(), end - 22 * HOUR, true);
            replace_hour(&read_store(&store).unwrap(), end - 22 * HOUR, None);
            HOUR_ROWS_READ.with(|n| n.set(0));
            let rate = || {
                cached_rates(&store, &source(), Some(2), end, end, true)
                    .unwrap()
                    .average
            };
            assert_eq!(rate(), None);
            let initial_reads = HOUR_ROWS_READ.with(std::cell::Cell::get);
            for _ in 0..3 {
                assert_eq!(rate(), None);
            }
            assert_eq!(HOUR_ROWS_READ.with(std::cell::Cell::get), initial_reads);
            race_row(&read_store(&store).unwrap(), missing, true);
            assert_eq!(rate(), stored_average(&store, end));
            assert!(rate().is_some());
            assert_eq!(HOUR_ROWS_READ.with(std::cell::Cell::get), initial_reads + 1);
            let before = rate();
            // A second first-time row changes an already present value.
            race_row(&read_store(&store).unwrap(), end - 21 * HOUR, true);
            replace_hour(&read_store(&store).unwrap(), end - 21 * HOUR, Some(999_999));
            assert_eq!(rate(), stored_average(&store, end));
            assert_ne!(rate(), before);
            assert_eq!(HOUR_ROWS_READ.with(std::cell::Cell::get), initial_reads + 2);
            // A replacement remains cached, then appears at the hourly expiry.
            let before = rate();
            replace_hour(&read_store(&store).unwrap(), missing, Some(888_888));
            assert_eq!(rate(), before);
            let key = (
                Arc::as_ptr(&store).addr(),
                source(),
                Some(2),
                ownership(&store, &source(), i64::MIN..i64::MAX).unwrap(),
            );
            CACHE
                .get()
                .unwrap()
                .lock()
                .unwrap()
                .get(&key)
                .unwrap()
                .rates
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .hours_read = Some(
                Instant::now()
                    .checked_sub(Duration::from_secs(3600))
                    .unwrap(),
            );
            assert_eq!(rate(), stored_average(&store, end));
            assert_ne!(rate(), before);
            // Reusing exactly the same latest minute must still invalidate owner history.
            read_store(&store)
                .unwrap()
                .sensor_customers_map()
                .forget_customer(2)
                .unwrap();
            assert_eq!(rate(), None);
            let reads = HOUR_ROWS_READ.with(std::cell::Cell::get);
            assert_eq!(rate(), None);
            assert_eq!(HOUR_ROWS_READ.with(std::cell::Cell::get), reads);
            assert!(store.try_write().is_ok());
        }
    }

    #[test]
    fn average_hour_ownership_matches_the_inclusive_hour() {
        use crate::graphql::health_api_tests::{hourly_history, race_row};
        let first = 100 * HOUR;
        let end = first + 6 * DAY + 19 * HOUR;
        for (change, included) in [
            (first - HOUR, true),
            (first - HOUR + 1, true),
            (first - HOUR + 2, false),
            (first, false),
            (first + 1, false),
        ] {
            let data = hourly_history(change);
            let backup = tempfile::tempdir().unwrap();
            let store = Arc::new(std::sync::RwLock::new(
                review_database::Store::new(data.path(), backup.path(), None).unwrap(),
            ));
            for day in 0..7 {
                for hour in 0..20 {
                    race_row(
                        &read_store(&store).unwrap(),
                        first + day * DAY + hour * HOUR,
                        true,
                    );
                }
            }
            let rate = || {
                cached_rates(&store, &source(), Some(2), end, end, true)
                    .unwrap()
                    .average
            };
            assert_eq!(rate().is_some(), included, "change={change}");
            let reads = HOUR_ROWS_READ.with(std::cell::Cell::get);
            assert_eq!(rate().is_some(), included);
            assert_eq!(HOUR_ROWS_READ.with(std::cell::Cell::get), reads);
        }
    }

    #[test]
    fn rates_discard_cached_counts_when_ownership_is_forgotten() {
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Arc::new(std::sync::RwLock::new(
            review_database::Store::new(data.path(), backup.path(), None).unwrap(),
        ));
        let node: review_database::Node = serde_json::from_value(serde_json::json!({
            "id":u32::MAX,"name":"rates","name_draft":null,
            "profile":{"customer_id":1,"description":"","hostname":"rates"},
            "profile_draft":null,"external_services":[],
            "creation_time":jiff::Timestamp::now(),"host_address":null,
            "agents":[{"node_id":u32::MAX,"key":"sensor","kind":"Sensor",
                "status":"Enabled","config":null,"draft":null,
                "installed_version":null,"installed_commit":null,"lifecycle":"Running",
                "bound_addrs":[],"instance":null,"run_as_root":false,
                "run_as_root_draft":null,"privilege_profile":null}]
        }))
        .unwrap();
        let end = {
            let guard = read_store(&store).unwrap();
            guard.node_map().put(&node).unwrap();
            guard.sensors_of_customer(1).unwrap()[0].registered.unwrap() + 600_000_000_000
        };
        let source = MetricSource {
            host: "rates".to_owned(),
            kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
        };
        let mut minute = crate::graphql::health_api_tests::sensor_minute("Integrated", true);
        minute.metrics.end = end;
        minute.metrics.length = Duration::from_secs(60);
        let first_channel = minute.metrics.channels.first_mut().unwrap();
        first_channel.stored_bytes = 90;
        let channel = first_channel.channel.clone();
        for index in 0..10 {
            let mut row = minute.clone();
            row.metrics.end = end - (9 - index) * 60_000_000_000;
            if index < 9 {
                row.metrics.channels.clear();
            }
            read_store(&store)
                .unwrap()
                .metrics_map()
                .store_sensor_minute("rates", "sensor", row.metrics.end, &row)
                .unwrap();
        }
        for _ in 0..2 {
            assert_eq!(
                {
                    let rates = cached_rates(&store, &source, Some(1), end, minute.received, false)
                        .unwrap();
                    assert_eq!(rates.channels.get(&channel), Some(&Some(0.15)));
                    (rates.recent, rates.average)
                },
                (Some(1.0), None)
            );
        }
        // Keep the source, customer and latest row identical: only the owner
        // history changes, so the previously cached positive rate must expire.
        read_store(&store)
            .unwrap()
            .sensor_customers_map()
            .forget_customer(1)
            .unwrap();
        assert_eq!(
            {
                let rates =
                    cached_rates(&store, &source, Some(1), end, minute.received, false).unwrap();
                (rates.recent, rates.average)
            },
            (None, None)
        );
        assert!(store.try_write().is_ok());
    }

    #[test]
    fn rate_reads_retry_owner_changes_before_caching_minutes_and_hours() {
        use crate::graphql::health_api_tests::{move_race_sensor, race_node, race_row};
        for hourly in [false, true] {
            for customer in [1, 2] {
                let data = tempfile::tempdir().unwrap();
                let backup = tempfile::tempdir().unwrap();
                let store = Arc::new(std::sync::RwLock::new(
                    review_database::Store::new(data.path(), backup.path(), None).unwrap(),
                ));
                let id = read_store(&store)
                    .unwrap()
                    .node_map()
                    .put(&race_node())
                    .unwrap();
                let base = (i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap() / HOUR
                    + 2)
                    * HOUR;
                let end = if hourly {
                    base + 168 * HOUR
                } else {
                    base + HOUR
                };
                if hourly {
                    for n in 1..168 {
                        race_row(&read_store(&store).unwrap(), base + n * HOUR, true);
                    }
                } else {
                    race_row(&read_store(&store).unwrap(), end - 60_000_000_000, false);
                }
                let injected = Arc::clone(&store);
                let mut moved = false;
                READ_HOOK.with_borrow_mut(|hook| {
                    *hook = Some(Box::new(move || {
                        if !moved {
                            moved = true;
                            let guard = read_store(&injected).unwrap();
                            move_race_sensor(&guard, id);
                            race_row(&guard, end, hourly);
                        }
                    }));
                });
                let source = MetricSource {
                    host: "race".to_owned(),
                    kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
                };
                let raced =
                    cached_rates(&store, &source, Some(customer), end, end, hourly).unwrap();
                READ_HOOK.with_borrow_mut(|hook| *hook = None);
                let settled =
                    cached_rates(&store, &source, Some(customer), end, end, hourly).unwrap();
                assert_eq!(raced.recent, settled.recent);
                assert_eq!(raced.average, settled.average);
                assert_eq!(raced.channels, settled.channels);
                let value = if hourly { raced.average } else { raced.recent };
                assert_eq!(value.is_some(), customer == 2);
                let owners = ownership(&store, &source, i64::MIN..i64::MAX).unwrap();
                let cache = CACHE.get().unwrap().lock().unwrap();
                for ((identity, key_source, _, history), entry) in cache.iter() {
                    if *identity == Arc::as_ptr(&store).addr()
                        && *key_source == source
                        && *history != owners
                    {
                        assert!(
                            entry.rates.lock().unwrap().is_none(),
                            "changed ownership must not publish a projection"
                        );
                    }
                }
                assert!(store.try_write().is_ok());
            }
        }
    }

    #[test]
    fn unsettled_rates_stop_after_three_attempts_without_publishing() {
        use crate::graphql::health_api_tests::{race_node, race_row};
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Arc::new(std::sync::RwLock::new(
            review_database::Store::new(data.path(), backup.path(), None).unwrap(),
        ));
        let id = read_store(&store)
            .unwrap()
            .node_map()
            .put(&race_node())
            .unwrap();
        let end = i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap() + HOUR;
        race_row(&read_store(&store).unwrap(), end, false);
        let injected = Arc::clone(&store);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&attempts);
        READ_HOOK.with_borrow_mut(|hook| {
            *hook = Some(Box::new(move || {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let guard = read_store(&injected).unwrap();
                let mut nodes = guard.node_map();
                let old = nodes.get_by_id(id).unwrap().unwrap().0;
                let mut new = old.clone();
                let profile = new.profile.as_mut().unwrap();
                profile.customer_id = if profile.customer_id == 1 { 2 } else { 1 };
                nodes.update(id, &old.into(), &new.into()).unwrap();
            }));
        });
        let source = MetricSource {
            host: "race".to_owned(),
            kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
        };
        let rates = cached_rates(&store, &source, Some(1), end, end, false).unwrap();
        READ_HOOK.with_borrow_mut(|hook| *hook = None);
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            OWNERSHIP_ATTEMPTS
        );
        assert_eq!(rates.recent, None);
        assert_eq!(rates.average, None);
        assert_eq!(rates.missing_channel_rate, None);
        assert!(rates.channels.is_empty());
        assert!(store.try_write().is_ok());
    }

    #[test]
    fn receipt_scan_uses_bounded_pages_and_the_server_clock() {
        let rows: Vec<_> = (1..=300_i64)
            .map(|end| (end, if end == 3 { 999 } else { end }))
            .collect();
        let mut reads = 0;
        let witness = scan_receipts(|cursor| {
            reads += 1;
            Ok(rows
                .iter()
                .copied()
                .filter(|(end, _)| *end > cursor)
                .take(BATCH)
                .collect())
        })
        .unwrap();
        assert_eq!(reads, 3);
        assert_eq!(witness, Some((3, 999)));
        assert!(
            scan_receipts(|_| Err(async_graphql::Error::new("injected read failure"))).is_err()
        );
    }

    #[test]
    fn receipts_refresh_after_insert_retention_and_expiry() {
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Arc::new(std::sync::RwLock::new(
            review_database::Store::new(data.path(), backup.path(), None).unwrap(),
        ));
        let source = MetricSource {
            host: "receipts".to_owned(),
            kind: review_database::MetricSourceKind::Sensor("sensor".to_owned()),
        };
        let mut minute = crate::graphql::health_api_tests::sensor_minute("Integrated", true);
        for (end, received) in [(1, 1000), (2, 10)] {
            minute.metrics.end = end;
            minute.received = received;
            read_store(&store)
                .unwrap()
                .metrics_map()
                .store_sensor_minute("receipts", "sensor", end, &minute)
                .unwrap();
        }
        assert!(recent_report(&store, &source, 900).unwrap());
        assert!(recent_report(&store, &source, 900).unwrap());
        assert!(!recent_report(&store, &source, 1001).unwrap());
        // Removing the witness must invalidate the positive cached result even
        // though the last-stored row at end=2 has not changed.
        let mut retention = review_database::MetricRetentionRun::new(2, 0);
        while !read_store(&store)
            .unwrap()
            .metrics_map()
            .retention_step(&mut retention)
            .unwrap()
        {}
        assert!(!recent_report(&store, &source, 900).unwrap());
        minute.metrics.end = 3;
        minute.received = 2000;
        read_store(&store)
            .unwrap()
            .metrics_map()
            .store_sensor_minute("receipts", "sensor", 3, &minute)
            .unwrap();
        assert!(recent_report(&store, &source, 900).unwrap());
        let mut retention = review_database::MetricRetentionRun::new(4, 0);
        while !read_store(&store)
            .unwrap()
            .metrics_map()
            .retention_step(&mut retention)
            .unwrap()
        {}
        assert!(!recent_report(&store, &source, 900).unwrap());
        // A missing last-stored pointer is not a generation: it can disappear
        // again while a newly received row with a later end remains retained.
        for (end, received) in [(5, 3000), (0, 10)] {
            minute.metrics.end = end;
            minute.received = received;
            read_store(&store)
                .unwrap()
                .metrics_map()
                .store_sensor_minute("receipts", "sensor", end, &minute)
                .unwrap();
        }
        let mut retention = review_database::MetricRetentionRun::new(1, 0);
        while !read_store(&store)
            .unwrap()
            .metrics_map()
            .retention_step(&mut retention)
            .unwrap()
        {}
        assert!(recent_report(&store, &source, 900).unwrap());
        assert!(store.try_write().is_ok());
    }
}
