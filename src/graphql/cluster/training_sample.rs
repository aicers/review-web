//! The stored sample of the events a clustering model was trained on.

use anyhow::anyhow;
use async_graphql::{ComplexObject, Object, Result, SimpleObject, StringNumber, types::ID};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use review_database::{ClusterSample, SampleCluster, SampleColumn, SampleColumnKind, Store};

use super::ClusterColumnValue;
use crate::graphql::store_failure::StoreResultExt;

/// Returns the stored sample of the model's current training result, or `None`
/// if it has none. The caller must have checked the access to the model.
///
/// # Errors
///
/// Returns the fixed store failure if the sample cannot be read.
pub(super) fn load(store: &Store, model: u32) -> Result<Option<TrainingSample>> {
    let sample = store
        .model_sample(model)
        .map_err(without_contents)
        .map_store_failure("cannot read training sample")?;
    Ok(sample.map(TrainingSample::from))
}

/// Drops the cause of a decoding error, which may quote a stored value, so
/// that it does not reach the log. Other errors hold nothing of the row.
fn without_contents(error: anyhow::Error) -> anyhow::Error {
    if error.is::<bincode::Error>() {
        // Without `#`, this is only the outermost context, which names the model.
        anyhow!("{error}: the stored sample is malformed")
    } else {
        error
    }
}

/// A stored sample of the events a clustering model was trained on, with the
/// totals of the training.
#[derive(SimpleObject)]
#[graphql(complex)]
pub(super) struct TrainingSample {
    /// The run that trained the result the sample belongs to, stored with the
    /// sample. It equals `trainedRunId` of the model unless the model was
    /// trained again between the two reads.
    trained_run_id: ID,
    /// The number of events in the training, including those not in the sample.
    event_count: StringNumber<u64>,
    /// The number of clusters at the end of the training, including those not
    /// in the sample.
    cluster_count: StringNumber<u64>,
    /// The number of outliers at the end of the training, including those not
    /// in the sample.
    outlier_count: StringNumber<u64>,
    /// The sampled columns, in stored order, which is also the order of the
    /// numbers in `records`.
    columns: Vec<TrainingSampleColumn>,
    /// The clusters that have events in the sample, in stored order.
    clusters: Vec<TrainingSampleCluster>,
    #[graphql(skip)]
    records: Vec<u8>,
}

#[ComplexObject]
impl TrainingSample {
    /// The sampled events as one text in standard padded base64; empty if
    /// there are none. Decoded, it holds one record after another without
    /// separators, all of the same length and little-endian. A record holds,
    /// in this order:
    ///
    /// 1. the cluster number as `u32`, which is `clusterId` of the event's
    ///    cluster, or 4294967295 for an outlier;
    /// 2. one `f32` for each column with `scale`, in the order of `columns`;
    /// 3. one `u8` for each column with `texts`, in the order of `columns`:
    ///    the number of the text, or 255 for every text that is not in
    ///    `texts`.
    ///
    /// With n columns with `scale` and m columns with `texts`, a record is
    /// 4 + 4n + m bytes long.
    async fn records(&self) -> String {
        STANDARD.encode(&self.records)
    }
}

impl From<(u32, ClusterSample)> for TrainingSample {
    fn from((run_id, sample): (u32, ClusterSample)) -> Self {
        Self {
            trained_run_id: ID(run_id.to_string()),
            event_count: StringNumber(sample.event_count),
            cluster_count: StringNumber(sample.cluster_count),
            outlier_count: StringNumber(sample.outlier_count),
            columns: sample.columns.into_iter().map(Into::into).collect(),
            clusters: sample.clusters.into_iter().map(Into::into).collect(),
            records: sample.records,
        }
    }
}

/// A sampled column. Exactly one of `scale` and `texts` is set.
#[derive(SimpleObject)]
struct TrainingSampleColumn {
    /// The zero-based position of the column in the training definition, the
    /// same number as `columnIndex` in `columnValues`.
    column_index: StringNumber<u32>,
    /// How a value of a numeric column became the number in `records`. Null
    /// for an enum column.
    scale: Option<TrainingSampleScale>,
    /// The texts that the numbers in `records` stand for, the first one being
    /// number 0. A text may be empty. Null for a numeric column.
    texts: Option<Vec<String>>,
}

impl From<SampleColumn> for TrainingSampleColumn {
    fn from(SampleColumn { column, kind }: SampleColumn) -> Self {
        let (scale, texts) = match kind {
            SampleColumnKind::Number {
                log,
                subtract,
                multiply,
            } => (
                Some(TrainingSampleScale {
                    column,
                    log,
                    subtract,
                    multiply,
                }),
                None,
            ),
            SampleColumnKind::Enum { values } => (None, Some(values)),
        };
        Self {
            column_index: StringNumber(column),
            scale,
            texts,
        }
    }
}

struct TrainingSampleScale {
    column: u32,
    log: bool,
    subtract: f64,
    multiply: f64,
}

impl TrainingSampleScale {
    /// Returns `value`, which would be answered as null if it were not finite.
    fn finite(&self, field: &str, value: f64) -> Result<f64> {
        if value.is_finite() {
            Ok(value)
        } else {
            Err(format!(
                "the stored `{field}` of column {} is not finite",
                self.column
            )
            .into())
        }
    }
}

/// How a value `v` of a numeric column became the number in `records`:
/// `(t - subtract) * multiply`, where `t` is `ln(max(v, 0) + 1)` if `log` is
/// true and `v` if not. An event without a usable number counts as `v = 0`.
#[Object]
impl TrainingSampleScale {
    /// Whether `t` is `ln(max(v, 0) + 1)`, with the natural logarithm, rather
    /// than `v`.
    async fn log(&self) -> bool {
        self.log
    }

    /// The number subtracted from `t`. An error that names the column number
    /// if the stored number is not finite.
    async fn subtract(&self) -> Result<f64> {
        self.finite("subtract", self.subtract)
    }

    /// The number the difference is multiplied by. An error that names the
    /// column number if the stored number is not finite.
    async fn multiply(&self) -> Result<f64> {
        self.finite("multiply", self.multiply)
    }
}

/// A cluster that has events in a training sample.
#[derive(SimpleObject)]
struct TrainingSampleCluster {
    /// The id of the cluster, the same as `id` of `Cluster`.
    cluster_id: ID,
    /// The number of events the cluster had at the end of the training,
    /// including those not in the sample.
    size: StringNumber<u64>,
    /// The column summaries, in stored order, of the members the cluster had
    /// at the end of the training. The texts are not masked.
    column_values: Vec<ClusterColumnValue>,
}

impl From<SampleCluster> for TrainingSampleCluster {
    fn from(cluster: SampleCluster) -> Self {
        Self {
            cluster_id: ID(cluster.cluster_id.to_string()),
            size: StringNumber(cluster.size),
            column_values: cluster.values.into_iter().map(Into::into).collect(),
        }
    }
}

#[cfg(test)]
mod tests;
