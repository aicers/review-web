use std::sync::Arc;
use std::sync::RwLock;

use async_graphql::{
    ComplexObject, Context, Enum, Object, Result, SimpleObject, StringNumber,
    connection::{Connection, Edge, EmptyFields, OpaqueCursor},
    types::ID,
};
use database::Store;
use num_traits::ToPrimitive;
use review_database as database;

use super::{
    CutoffRate, DEFAULT_CUTOFF_RATE, DEFAULT_TRENDI_ORDER, MAX_TRENDI_ORDER, Role, RoleGuard,
    SeriesBudget,
    category::Category,
    check_series_budget, customer_access, fill_vacant_time_slots, get_trend, hex,
    model::{ModelDigest, TopElementCountsByColumn},
    qualifier::Qualifier,
    rule_likeness::{RuleComparison, RulesInUse},
    slicing,
    status::Status,
    training_result::{self, read_training_result},
    zero_filled_length,
};
use crate::graphql::store_failure::{EntryKind, StoreResultExt};
use crate::graphql::{query, statistics::i64_to_timestamp, timestamp::Timestamp};

mod training_sample;

use training_sample::TrainingSample;

#[derive(Default)]
pub(super) struct ClusterQuery;

#[Object]
impl ClusterQuery {
    /// A list of clusters in descending order of cluster size, then of
    /// cluster id.
    ///
    /// With `previous`, the clusters of the model's previous training result.
    /// An unknown model is refused with `extensions.code` `NOT_FOUND`, and a
    /// model of none of the caller's customers with `Forbidden`.
    #[allow(clippy::too_many_arguments)]
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn clusters(
        &self,
        ctx: &Context<'_>,
        model: ID,
        categories: Option<Vec<ID>>,
        detectors: Option<Vec<ID>>,
        qualifiers: Option<Vec<ID>>,
        statuses: Option<Vec<ID>>,
        #[graphql(
            desc = "Keeps clusters whose numeric id is in this list, together with every other condition. An empty list matches nothing; a nonnumeric id is refused."
        )]
        ids: Option<Vec<ID>>,
        #[graphql(
            desc = "Keeps clusters made by an analysis round at or after this time, to the nanosecond. Training clusters and clusters with an unknown first-seen time do not match. Times outside the stored i64 nanosecond range are refused."
        )]
        first_seen_since: Option<Timestamp>,
        #[graphql(
            desc = "Searches stored signatures and most frequent column values, ignoring case and excluding the column named proto in this result's trained definition. Digits alone must equal a whole value but may be part of a signature; other text may be part of either. Surrounding whitespace is trimmed; blank text adds no condition. One trailing /tcp, /udp or /icmp is removed, ignoring case, unless nothing would remain. Combined with every other condition; values are neither masked nor translated."
        )]
        search: Option<String>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        #[graphql(default_with = "Some(false)")] previous: Option<bool>,
    ) -> Result<Connection<OpaqueCursor<(u32, i64)>, Cluster, ClusterTotalCount, EmptyFields>> {
        let previous = previous.unwrap_or_default();
        let model = model.as_str().parse()?;
        customer_access::load_accessible_model(ctx, "model", model)?;
        let categories = try_id_args_into_ints::<i32>(categories)?;
        let detectors = try_id_args_into_ints::<i32>(detectors)?;
        let qualifiers = try_id_args_into_ints::<i32>(qualifiers)?;
        let statuses = try_id_args_into_ints::<i32>(statuses)?;
        let ids = try_id_args_into_ints::<u32>(ids)?;
        let first_seen_since = first_seen_since
            .map(super::outlier::timestamp_nanos)
            .transpose()?;
        let search = prepare_search(search.as_deref());

        query(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                load(
                    ctx,
                    model,
                    ClusterFilter {
                        categories,
                        detectors,
                        qualifiers,
                        statuses,
                        ids,
                        first_seen_since,
                        search,
                    },
                    previous,
                    after,
                    before,
                    first,
                    last,
                )
                .await
            },
        )
        .await
    }

    /// The stored sample of the events the model's current training result was
    /// trained on, with every list in its stored order, for drawing a picture
    /// of the result. Null if the model has no sample. There is no sample of
    /// the previous training result.
    ///
    /// The texts, in `texts` and in `common`, come from raw events and are not
    /// masked. The caller must mask what a user may not see.
    ///
    /// An unknown model is refused with `extensions.code` `NOT_FOUND`, and a
    /// model of none of the caller's customers with `Forbidden`, whether or
    /// not the model has a sample.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn training_sample(
        &self,
        ctx: &Context<'_>,
        model: ID,
    ) -> Result<Option<TrainingSample>> {
        let model = model.as_str().parse()?;
        customer_access::load_accessible_model(ctx, "model", model)?;
        let store = crate::graphql::get_store(ctx)?;
        training_sample::load(&store, model)
    }

    /// The digest of the rule outlines now in use, in lowercase hexadecimal;
    /// null before there is one. A cluster whose `rulesDigest` differs was
    /// compared with other rules.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn current_rules_digest(&self, ctx: &Context<'_>) -> Result<Option<String>> {
        Ok(crate::graphql::get_store(ctx)?
            .rule_outlines_digest()
            .map_store_failure("cannot read the rule outlines digest")?
            .map(|digest| hex(&digest)))
    }

    /// The top IP addresses of a cluster, by column.
    ///
    /// With `previous`, the cluster and its column statistics are those of
    /// the model's previous training result. Typed addresses count in any
    /// column. Text, enum and UTF-8 byte addresses also count in the columns
    /// named `orig_addr` or `resp_addr` in that result's trained definition.
    ///
    /// An unknown model is refused with `extensions.code` `NOT_FOUND`, and a
    /// model of none of the caller's customers with `Forbidden`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn top_ip_addresses_of_cluster(
        &self,
        ctx: &Context<'_>,
        model: ID,
        cluster_id: ID,
        size: Option<i32>,
        #[graphql(default_with = "Some(false)")] previous: Option<bool>,
    ) -> Result<Vec<TopElementCountsByColumn>> {
        const DEFAULT_SIZE: i32 = 30;
        let previous = previous.unwrap_or_default();
        let size = size
            .unwrap_or(DEFAULT_SIZE)
            .to_usize()
            .ok_or("invalid size")?;
        let model_id = model
            .as_str()
            .parse::<u32>()
            .map_err(|_| "invalid model id(u32)")?;
        let cluster_id = cluster_id
            .as_str()
            .parse::<u32>()
            .map_err(|_| "invalid cluster id")?;
        let (_, counts) = read_training_result(
            || customer_access::load_accessible_model(ctx, "model", model_id),
            |model| {
                let address_columns =
                    super::training::columns_of(training_result::definition(model, previous))
                        .addresses;
                let store = crate::graphql::get_store(ctx)?;
                let cluster_ids = load_cluster_ids(&store, model_id, Some(cluster_id), previous)?;
                let map = training_result::column_stats_map(&store, previous);
                map.get_top_ip_addresses_of_cluster(model_id, &cluster_ids, size, &address_columns)
                    .map_store_failure("cannot read cluster IP address statistics")
            },
        )?;
        Ok(counts.into_iter().map(Into::into).collect())
    }

    /// The time series of a cluster, by column, with vacant time slots filled
    /// with 0.
    ///
    /// With both `start` and `end`, the series covers that period. With one of
    /// them, it covers two hours from that bound, and with neither, the two
    /// hours up to the latest value stored for the cluster.
    ///
    /// An unknown model is refused with `extensions.code` `NOT_FOUND`, and a
    /// model of none of the caller's customers with `Forbidden`. A column whose
    /// vacant slots cannot be filled, such as one with two values more than
    /// the `i64` nanosecond range apart, is refused with `cannot zero-fill
    /// column {columnIndex}: {error}`. A request whose filled series would
    /// together hold more than 100,000 points is refused, before any series
    /// is filled and whichever fields are selected, with `response budget
    /// exceeded: series length sum {sum}, limit 100000; narrow the query
    /// period using start and end`.
    #[allow(clippy::too_many_arguments)]
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn top_time_series_of_cluster(
        &self,
        ctx: &Context<'_>,
        model: ID,
        cluster_id: ID,
        #[graphql(
            desc = "The dimensionless cutoff rate, greater than 0 and less than or equal to 1. Omitted or null values use 0.1.",
            validator(custom = "CutoffRate")
        )]
        cutoff_rate: Option<f64>,
        #[graphql(
            desc = "The dimensionless trend filter order, from 0 to 20 inclusive. Omitted or null values use 4.",
            validator(
                minimum = 0,
                custom = "|value: &i32| async_graphql::validators::maximum(value, MAX_TRENDI_ORDER)"
            )
        )]
        trendi_order: Option<i32>,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<TimeSeriesResult> {
        let start = start.map(super::outlier::timestamp_nanos).transpose()?;
        let end = end.map(super::outlier::timestamp_nanos).transpose()?;
        let id = cluster_id
            .as_str()
            .parse::<u32>()
            .map_err(|_| "invalid cluster id")?;
        let model = model
            .as_str()
            .parse::<u32>()
            .map_err(|_| "invalid model id")?;
        customer_access::load_accessible_model(ctx, "model", model)?;
        let store = crate::graphql::get_store(ctx)?;
        let map = store.time_series_map();
        let (earliest, latest, columns) = map
            .get_top_time_series_of_cluster(model, id, super::time_series_range(start, end))
            .map_store_failure("cannot read cluster time series")?;

        check_response_budget(&columns)?;
        // Fill once here so that `series` and `seriesTrend` share the result,
        // and a filling error fails the query rather than a non-null field.
        let columns = columns
            .into_iter()
            .map(|column| {
                let time_counts = fill_vacant_time_slots(&column.time_counts)
                    .map_err(|error| zero_fill_error(column.index, &error))?;
                Ok(database::ColumnTimeSeries {
                    index: column.index,
                    time_counts,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(TimeSeriesResult::from_database(
            (earliest, latest, columns),
            cutoff_rate.unwrap_or(DEFAULT_CUTOFF_RATE),
            trendi_order.unwrap_or(DEFAULT_TRENDI_ORDER),
        ))
    }
}

#[derive(Default)]
pub(super) struct ClusterMutation;

#[Object]
impl ClusterMutation {
    /// Updates the given cluster.
    ///
    /// An unknown model is refused with `extensions.code` `NOT_FOUND`, and a
    /// model of none of the caller's customers with `Forbidden`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_cluster(
        &self,
        ctx: &Context<'_>,
        model: ID,
        id: ID,
        category: Option<ID>,
        qualifier: Option<ID>,
        status: Option<ID>,
    ) -> Result<ID> {
        let id_to_i32 = |v: ID| v.as_str().parse().ok();
        let category = category.and_then(id_to_i32);
        let qualifier = qualifier.and_then(id_to_i32);
        let status = status.and_then(id_to_i32);
        if category.is_none() && qualifier.is_none() && status.is_none() {
            return Err("no update fields provided".into());
        }
        let model = model
            .as_str()
            .parse::<u32>()
            .map_err(|_| "invalid model id")?;
        customer_access::load_accessible_model(ctx, "model", model)?;
        let store = crate::graphql::get_store(ctx)?;
        let map = store.cluster_map();
        map.update_cluster(model, id.as_str().parse()?, category, qualifier, status)
            .map_store_write("cannot update a cluster", EntryKind::Cluster)?;
        Ok(id)
    }
}

#[derive(Debug, SimpleObject)]
#[graphql(complex)]
struct Cluster {
    #[graphql(skip)]
    id: u32,
    #[graphql(skip)]
    category: i32,
    detector: i32,
    #[graphql(skip)]
    events: Vec<i64>,
    labels: Option<Vec<String>>,
    #[graphql(skip)]
    qualifier: i32,
    #[graphql(skip)]
    status: i32,
    signature: String,
    size: i64,
    score: Option<f64>,
    #[graphql(skip)]
    model_id: u32,
    last_modification_time: Option<Timestamp>,
    /// The latest comparison of the cluster with the words of the signature
    /// rules, without the rules that are turned off now; null until the
    /// cluster was compared for the first time. It is returned also while the
    /// detector's switch is off. The rules did not match, and this does not
    /// identify an attack.
    rule_likeness: Option<RuleComparison>,
    /// When this cluster was made: TRAINING during model training, ROUND with
    /// its stored nanosecond time in a later analysis round, or UNKNOWN when
    /// not recorded. Read from the selected current or previous result.
    first_seen: ClusterFirstSeen,
    /// The stored column summaries, in stored order, of members when the
    /// cluster was made. Empty when none are recorded. Read from the selected
    /// current or previous result, without masking or translation.
    column_values: Vec<ClusterColumnValue>,
    /// The stored sample events, with nanosecond times and their stored
    /// sensors, in the order of `events`, from the selected current or previous
    /// result.
    samples: Vec<ClusterSampleEvent>,
}

/// The recorded origin of a cluster.
#[derive(Debug, SimpleObject)]
struct ClusterFirstSeen {
    /// Whether the cluster was made during training, by a later round, or at
    /// an unknown time.
    kind: ClusterFirstSeenKind,
    /// The stored nanosecond time for ROUND; null for TRAINING and UNKNOWN.
    time: Option<Timestamp>,
}

/// When a cluster first appeared.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum ClusterFirstSeenKind {
    /// Made when the model was trained.
    Training,
    /// Made by a later analysis round, at the stored time.
    Round,
    /// No first-seen time is recorded.
    Unknown,
}

impl From<database::ClusterFirstSeen> for ClusterFirstSeen {
    fn from(value: database::ClusterFirstSeen) -> Self {
        let (kind, time) = match value {
            database::ClusterFirstSeen::Training => (ClusterFirstSeenKind::Training, None),
            database::ClusterFirstSeen::At(time) => {
                (ClusterFirstSeenKind::Round, Some(i64_to_timestamp(time)))
            }
            database::ClusterFirstSeen::Unknown => (ClusterFirstSeenKind::Unknown, None),
        };
        Self { kind, time }
    }
}

/// A stored summary of a clustering column when the cluster was made.
#[derive(Debug, SimpleObject)]
struct ClusterColumnValue {
    /// The zero-based position in the trained definition's CSV format, the
    /// same number as `column_index` in `columnStatistics`.
    column_index: StringNumber<u32>,
    /// The most frequent enum value, possibly empty, and whether every member
    /// has it. Null for numeric columns or when no member had a usable value.
    common: Option<ClusterCommonValue>,
    /// The numeric median in its original unit. Null for enum columns, when
    /// no member had a usable value, or when nonfinite. Never set with common.
    median: Option<f64>,
}

/// The most frequent stored value of an enum column.
#[derive(Debug, SimpleObject)]
struct ClusterCommonValue {
    /// The most frequent value, which may be empty.
    value: String,
    /// Whether every member has this value.
    uniform: bool,
}

impl From<database::ClusterColumnValue> for ClusterColumnValue {
    fn from(column: database::ClusterColumnValue) -> Self {
        let (common, median) = match column.value {
            database::ClusterValue::Common { value, uniform } => {
                (Some(ClusterCommonValue { value, uniform }), None)
            }
            database::ClusterValue::Median(value) => (None, value.is_finite().then_some(value)),
            database::ClusterValue::Missing => (None, None),
        };
        Self {
            column_index: StringNumber(column.column),
            common,
            median,
        }
    }
}

/// A stored cluster sample identifying a raw event.
#[derive(Debug, SimpleObject)]
struct ClusterSampleEvent {
    /// The raw event time, to the nanosecond.
    time: Timestamp,
    /// The sensor stored with this raw event.
    sensor: String,
}

#[ComplexObject]
impl Cluster {
    async fn id(&self) -> ID {
        ID(self.id.to_string())
    }

    async fn category(&self, ctx: &Context<'_>) -> Result<Category> {
        let db = ctx
            .data::<Arc<RwLock<Store>>>()?
            .read()
            .unwrap_or_else(|e| panic!("RwLock poisoned: {e}"));
        let map = db.category_map();
        let Some(res) = map
            .get_by_id(u32::try_from(self.category)?)
            .map_store_failure("cannot read category")?
        else {
            return Err("no such category".into());
        };
        Ok(res.into())
    }

    async fn events(&self) -> Result<Vec<Timestamp>> {
        Ok(self
            .events
            .iter()
            .filter_map(|e| super::outlier::datetime_from_ts_nano(*e))
            .map(Into::into)
            .collect::<Vec<_>>())
    }

    async fn model(&self, ctx: &Context<'_>) -> Result<ModelDigest> {
        Ok(customer_access::load_accessible_model(ctx, "modelId", self.model_id)?.into())
    }

    async fn qualifier(&self, ctx: &Context<'_>) -> Result<Qualifier> {
        let db = ctx
            .data::<Arc<RwLock<Store>>>()?
            .read()
            .unwrap_or_else(|e| panic!("RwLock poisoned: {e}"));
        let map = db.qualifier_map();
        let Some(res) = map
            .get_by_id(u32::try_from(self.qualifier).expect("invalid id"))
            .map_store_failure("cannot read qualifier")?
        else {
            return Err("no such qualifier".into());
        };
        Ok(res.into())
    }

    async fn status(&self, ctx: &Context<'_>) -> Result<Status> {
        let db = ctx
            .data::<Arc<RwLock<Store>>>()?
            .read()
            .unwrap_or_else(|e| panic!("RwLock poisoned: {e}"));
        let map = db.status_map();
        let Some(res) = map
            .get_by_id(u32::try_from(self.status).expect("invalid id"))
            .map_store_failure("cannot read status")?
        else {
            return Err("no such status".into());
        };
        Ok(res.into())
    }
}

/// The filters of a `clusters` query.
struct ClusterFilter {
    categories: Option<Vec<i32>>,
    detectors: Option<Vec<i32>>,
    qualifiers: Option<Vec<i32>>,
    statuses: Option<Vec<i32>>,
    ids: Option<Vec<u32>>,
    first_seen_since: Option<i64>,
    search: Option<String>,
}

struct ClusterTotalCount {
    total_count: usize,
    trained_run_id: u32,
}

#[Object]
impl ClusterTotalCount {
    /// The total number of edges.
    async fn total_count(&self) -> StringNumber<usize> {
        StringNumber(self.total_count)
    }

    /// The run that trained the model's current result, also with `previous:
    /// true`. The clusters and their trained definition are read while this
    /// run is current; with `previous`, they belong to the result it replaced.
    async fn trained_run_id(&self) -> ID {
        ID(self.trained_run_id.to_string())
    }
}

fn prepare_search(text: Option<&str>) -> Option<String> {
    let text = text?.trim();
    if text.is_empty() {
        return None;
    }
    let text = ["/tcp", "/udp", "/icmp"]
        .into_iter()
        .find_map(|suffix| {
            let split = text.len().checked_sub(suffix.len())?;
            (split > 0 && text.get(split..)?.eq_ignore_ascii_case(suffix)).then(|| &text[..split])
        })
        .unwrap_or(text);
    Some(text.to_string())
}

fn zero_fill_error(index: Option<i32>, error: &anyhow::Error) -> async_graphql::Error {
    async_graphql::Error::new(format!(
        "cannot zero-fill column {}: {error}",
        column_index(index)
    ))
}

/// Refuses columns whose zero-filled series would together exceed the
/// response budget, without filling any of them.
fn check_response_budget(columns: &[database::ColumnTimeSeries]) -> Result<()> {
    // Each series has at most 2^64 slots over i64 timestamps. The in-memory
    // collection has fewer than 2^64 columns, so u128 preserves the exact sum.
    let mut sum = 0_u128;
    for column in columns {
        sum += zero_filled_length(&column.time_counts)
            .map_err(|error| zero_fill_error(column.index, &error))?;
    }
    // Every filled series is returned, so the larger computation budget
    // cannot be exceeded without exceeding this one.
    check_series_budget(sum, SeriesBudget::Response, false, false)
}

/// Returns the `columnIndex` of a column with the given stored index.
fn column_index(index: Option<i32>) -> usize {
    // 100_000 means counting events themselves, not any other column values.
    index.map_or(100_000, |i| i.to_usize().expect("safe: positive"))
}

struct TimeSeriesResult {
    inner: (Option<i64>, Option<i64>, Vec<database::ColumnTimeSeries>), //earliest, latest, series
    cutoff_rate: f64,
    trendi_order: i32,
}

#[Object]
impl TimeSeriesResult {
    async fn earliest(&self) -> Option<Timestamp> {
        self.inner.0.map(i64_to_timestamp)
    }

    async fn latest(&self) -> Option<Timestamp> {
        self.inner.1.map(i64_to_timestamp)
    }

    async fn series(&self) -> Vec<ColumnTimeSeries<'_>> {
        self.inner
            .2
            .iter()
            .map(|s| ColumnTimeSeries::from_database(s, self.cutoff_rate, self.trendi_order))
            .collect()
    }
}

impl TimeSeriesResult {
    fn from_database(
        inner: (Option<i64>, Option<i64>, Vec<database::ColumnTimeSeries>),
        cutoff_rate: f64,
        trendi_order: i32,
    ) -> Self {
        Self {
            inner,
            cutoff_rate,
            trendi_order,
        }
    }
}

struct ColumnTimeSeries<'a> {
    inner: &'a database::ColumnTimeSeries,
    cutoff_rate: f64,
    trendi_order: i32,
}

#[Object]
impl ColumnTimeSeries<'_> {
    /// The column index of the time series in string within the representable
    /// range of `usize`.
    async fn column_index(&self) -> StringNumber<usize> {
        StringNumber(column_index(self.inner.index))
    }

    async fn series(&self) -> Vec<TimeCount> {
        self.inner.time_counts.iter().map(Into::into).collect()
    }

    /// The trend with negative counts mapped to 0 and other counts rounded to
    /// the nearest integer, with exact halves toward the larger integer.
    /// Empty when the trend cannot be computed.
    async fn series_trend(&self) -> Vec<TimeCount> {
        let Ok(trend) = get_trend(&self.inner.time_counts, self.cutoff_rate, self.trendi_order)
        else {
            return Vec::new();
        };
        trend
            .iter()
            .enumerate()
            .map(|(index, t)| TimeCount {
                time: i64_to_timestamp(self.inner.time_counts[index].0),
                count: super::trend_count(*t).expect("get_trend validated every count"),
            })
            .collect::<Vec<_>>()
    }
}

impl<'a> ColumnTimeSeries<'a> {
    fn from_database(
        inner: &'a database::ColumnTimeSeries,
        cutoff_rate: f64,
        trendi_order: i32,
    ) -> Self {
        Self {
            inner,
            cutoff_rate,
            trendi_order,
        }
    }
}

#[derive(SimpleObject)]
pub(super) struct TimeCount {
    pub(super) time: Timestamp,
    pub(super) count: usize,
}

impl From<&super::TimeCount> for TimeCount {
    fn from(inner: &super::TimeCount) -> Self {
        Self {
            time: i64_to_timestamp(inner.0),
            count: inner.1,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn load(
    ctx: &Context<'_>,
    model: u32,
    filter: ClusterFilter,
    previous: bool,
    after: Option<OpaqueCursor<(u32, i64)>>,
    before: Option<OpaqueCursor<(u32, i64)>>,
    first: Option<usize>,
    last: Option<usize>,
) -> Result<Connection<OpaqueCursor<(u32, i64)>, Cluster, ClusterTotalCount, EmptyFields>> {
    let is_first = first.is_some();
    let limit = slicing::len(first, last)?;
    let (trained_run_id, (mut rows, total_count)) = read_training_result(
        || customer_access::load_accessible_model(ctx, "model", model),
        |digest| {
            let store = crate::graphql::get_store(ctx)?;
            let columns =
                super::training::columns_of(training_result::definition(digest, previous));
            let search = filter.search.as_deref().map(|text| (text, columns.proto));
            let map = training_result::cluster_map(&store, previous);
            // Read all matches before cutting the page: the database limits in
            // id order before sorting by size. Count before the second run-id
            // read so deferred GraphQL fields cannot observe another training.
            let rows = map
                .load_clusters(
                    model,
                    filter.categories.as_deref(),
                    filter.detectors.as_deref(),
                    filter.qualifiers.as_deref(),
                    filter.statuses.as_deref(),
                    filter.ids.as_deref(),
                    filter.first_seen_since,
                    search,
                    &after.as_ref().map(|c| c.0),
                    &before.as_ref().map(|c| c.0),
                    is_first,
                    usize::MAX,
                )
                .map_store_failure("cannot load clusters")?;
            let count = map
                .count_clusters(
                    model,
                    filter.categories.as_deref(),
                    filter.detectors.as_deref(),
                    filter.qualifiers.as_deref(),
                    filter.statuses.as_deref(),
                    filter.ids.as_deref(),
                    filter.first_seen_since,
                    search,
                )
                .map_store_failure("cannot count clusters")?;
            Ok((rows, count))
        },
    )?;
    rows.truncate(limit.saturating_add(1));
    if !is_first {
        rows.reverse();
    }

    let (rows, has_previous, has_next) = slicing::page_info(is_first, limit, rows);
    // Read once, so that every cluster of the answer is read against the same
    // rules, and only for an answer that has a result to read.
    let store = crate::graphql::get_store(ctx)?;
    let rules_in_use = rows
        .iter()
        .any(|c| c.rule_likeness.is_some())
        .then(|| RulesInUse::load(&store))
        .transpose()?;
    let mut connection = Connection::with_additional_fields(
        has_previous,
        has_next,
        ClusterTotalCount {
            total_count,
            trained_run_id,
        },
    );
    connection.edges.extend(rows.into_iter().map(|c| {
        Edge::new(
            OpaqueCursor((c.id, c.size)),
            Cluster {
                id: c.id,
                category: c.category_id,
                detector: c.detector_id,
                samples: c
                    .event_ids
                    .iter()
                    .zip(c.sensors)
                    .map(|(&time, sensor)| ClusterSampleEvent {
                        time: i64_to_timestamp(time),
                        sensor,
                    })
                    .collect(),
                events: c.event_ids,
                first_seen: c.first_seen.into(),
                column_values: c.column_values.into_iter().map(Into::into).collect(),
                labels: c.labels,
                qualifier: c.qualifier_id,
                status: c.status_id,
                signature: c.signature,
                size: c.size,
                score: c.score,
                model_id: c.model_id,
                last_modification_time: c.last_modification_time.map(Into::into),
                rule_likeness: c
                    .rule_likeness
                    .as_ref()
                    .zip(rules_in_use.as_ref())
                    .and_then(|(likeness, rules)| rules.cluster_comparison(likeness)),
            },
        )
    }));
    Ok(connection)
}

pub(super) fn try_id_args_into_ints<T>(ids: Option<Vec<ID>>) -> Result<Option<Vec<T>>>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    if let Some(ids) = ids {
        let mut ints = Vec::with_capacity(ids.len());
        for id in ids {
            ints.push(id.as_str().parse()?);
        }
        Ok(Some(ints))
    } else {
        Ok(None)
    }
}

const UNCATEGORIZED: i32 = 2;

/// Loads cluster IDs for the given model, excluding "Uncategorized" clusters.
///
/// # Errors
///
/// Returns an error if a database operation fails.
fn load_cluster_ids(
    store: &database::Store,
    model_id: u32,
    cluster_id: Option<u32>,
    previous: bool,
) -> Result<Vec<u32>> {
    let map = training_result::cluster_map(store, previous);
    let clusters = map
        .load_clusters(
            model_id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &None,
            &None,
            true,
            usize::MAX,
        )
        .map_store_failure("cannot load clusters")?;

    let ids: Vec<u32> = clusters
        .into_iter()
        .filter(|c| c.category_id != UNCATEGORIZED)
        .filter(|c| cluster_id.is_none_or(|id| c.id == id))
        .map(|c| c.id)
        .collect();

    Ok(ids)
}

#[cfg(test)]
mod time_series_tests;

#[cfg(test)]
mod metadata_tests;

#[cfg(test)]
mod tests {
    use review_database::Store;
    use serde_json::Value;

    use crate::graphql::model_test_support::{data, replace_model};
    use crate::graphql::{Role, TestSchema};

    const CUSTOMER: u32 = 1;
    const CATEGORY: i32 = 1;
    const OTHER_CATEGORY: i32 = 3;

    /// Stores clusters `ids` of `model` whose sizes grow with their ids, so
    /// size order runs opposite to id order. Every third cluster is of
    /// another category.
    fn put_clusters(store: &Store, model: u32, ids: std::ops::RangeInclusive<u32>) {
        for id in ids {
            store
                .cluster_map()
                .put(&review_database::Cluster {
                    model_id: model,
                    id,
                    category_id: if id % 3 == 0 {
                        OTHER_CATEGORY
                    } else {
                        CATEGORY
                    },
                    detector_id: 1,
                    event_ids: vec![],
                    sensors: vec![],
                    labels: None,
                    qualifier_id: 1,
                    status_id: 1,
                    signature: String::new(),
                    size: i64::from(id) * 10,
                    score: None,
                    last_modification_time: None,
                    rule_likeness: None,
                    first_seen: review_database::ClusterFirstSeen::Unknown,
                    column_values: Vec::new(),
                })
                .unwrap();
        }
    }

    struct Page {
        ids: Vec<u32>,
        has_next: bool,
        has_previous: bool,
        start: Option<String>,
        end: Option<String>,
    }

    async fn page(schema: &TestSchema, model: u32, filter: &str, arguments: &str) -> Page {
        let query = format!(
            "{{ clusters(model: {model}{filter}, {arguments}) {{ nodes {{ id }}
                pageInfo {{ hasNextPage hasPreviousPage startCursor endCursor }} }} }}"
        );
        let res = schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![CUSTOMER]))
            .await;
        let json = data(res);
        let connection = &json["clusters"];
        let cursor = |name: &str| connection["pageInfo"][name].as_str().map(str::to_string);
        Page {
            ids: connection["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|node| node["id"].as_str().unwrap().parse().unwrap())
                .collect(),
            has_next: connection["pageInfo"]["hasNextPage"] == Value::Bool(true),
            has_previous: connection["pageInfo"]["hasPreviousPage"] == Value::Bool(true),
            start: cursor("startCursor"),
            end: cursor("endCursor"),
        }
    }

    /// Pages forward and backward through the clusters, two at a time,
    /// checking the page info, and returns the ids in the order read.
    async fn walk(schema: &TestSchema, model: u32, filter: &str) -> (Vec<u32>, Vec<u32>) {
        let mut forward = Vec::new();
        let mut arguments = "first: 2".to_string();
        loop {
            let next = page(schema, model, filter, &arguments).await;
            forward.extend(&next.ids);
            if !next.has_next {
                break;
            }
            assert_eq!(next.ids.len(), 2);
            arguments = format!("first: 2, after: \"{}\"", next.end.unwrap());
        }

        let mut backward = Vec::new();
        let mut arguments = "last: 2".to_string();
        loop {
            let next = page(schema, model, filter, &arguments).await;
            let mut ids = next.ids.clone();
            ids.extend(backward);
            backward = ids;
            if !next.has_previous {
                break;
            }
            assert_eq!(next.ids.len(), 2);
            arguments = format!("last: 2, before: \"{}\"", next.start.unwrap());
        }
        (forward, backward)
    }

    #[tokio::test]
    async fn clusters_page_in_size_order() {
        let schema = TestSchema::new().await;
        let model = {
            let store = schema.store();
            let model = replace_model(&store, "model", CUSTOMER);
            put_clusters(&store, model, 1..=9);
            replace_model(&store, "model", CUSTOMER);
            put_clusters(&store, model, 1..=7);
            model
        };
        let categories = format!(", categories: [\"{CATEGORY}\"]");
        for (filter, expected) in [
            (String::new(), vec![7, 6, 5, 4, 3, 2, 1]),
            (categories.clone(), vec![7, 5, 4, 2, 1]),
            (
                ", previous: true".to_string(),
                vec![9, 8, 7, 6, 5, 4, 3, 2, 1],
            ),
            (
                format!("{categories}, previous: true"),
                vec![8, 7, 5, 4, 2, 1],
            ),
        ] {
            let (forward, backward) = walk(&schema, model, &filter).await;
            assert_eq!(forward, expected, "{filter}");
            assert_eq!(backward, expected, "{filter}");
        }
    }
}

#[cfg(test)]
mod empty_update_tests {
    #[tokio::test]
    async fn no_effective_cluster_fields_are_refused_before_reading_the_store() {
        use async_graphql::{EmptySubscription, Request, Schema};

        let schema = Schema::build(
            super::ClusterQuery,
            super::ClusterMutation,
            EmptySubscription,
        )
        .finish();
        for fields in [
            "",
            "category: \"invalid\", qualifier: \"invalid\", status: \"invalid\"",
        ] {
            let request = Request::new(format!(
                "mutation {{ updateCluster(model: \"0\", id: \"0\", {fields}) }}"
            ))
            .data(crate::graphql::RoleGuard::Role(
                crate::graphql::Role::SystemAdministrator,
            ));
            let response = schema.execute(request).await;
            assert_eq!(response.errors.len(), 1, "{response:?}");
            assert_eq!(response.errors[0].message, "no update fields provided");
            assert!(response.errors[0].extensions.is_none());
        }
    }
}
