//! The tables of a model's current or previous training result.
//!
//! A replace of a model moves its current per-model rows to mirror tables,
//! which [`Store::previous_training_results`] reads with the same table
//! types. The helpers select matching tables and trained definitions, and
//! retry reads when a retraining changes the current run.

use review_database::{BatchInfo, Cluster, ColumnStats, OutlierInfo, Store, Table};

/// Retries the entire read if training changed, including the definition.
///
/// # Errors
///
/// Returns an error or refusal from either callback, including when the model
/// is deleted between the reads.
pub(super) fn read_training_result<T>(
    mut model: impl FnMut() -> async_graphql::Result<review_database::ModelDigest>,
    mut read: impl FnMut(&review_database::ModelDigest) -> async_graphql::Result<T>,
) -> async_graphql::Result<(u32, T)> {
    loop {
        let before = model()?;
        let result = read(&before);
        let after = model()?;
        if before.trained_run_id == after.trained_run_id {
            return result.map(|result| (after.trained_run_id, result));
        }
    }
}

/// Returns the definition stored with the selected training result; empty if
/// there is no previous result.
#[must_use]
pub(super) fn definition(model: &review_database::ModelDigest, previous: bool) -> &str {
    if previous {
        model
            .previous
            .as_ref()
            .map_or("", |result| result.trained_definition.as_str())
    } else {
        &model.trained_definition
    }
}

/// Returns the clusters of the current or the previous training results.
pub(super) fn cluster_map(store: &Store, previous: bool) -> Table<'_, Cluster> {
    if previous {
        store.previous_training_results().cluster_map()
    } else {
        store.cluster_map()
    }
}

/// Returns the outliers of the current or the previous training results.
pub(super) fn outlier_map(store: &Store, previous: bool) -> Table<'_, OutlierInfo> {
    if previous {
        store.previous_training_results().outlier_map()
    } else {
        store.outlier_map()
    }
}

/// Returns the rounds of the current or the previous training results.
pub(super) fn batch_info_map(store: &Store, previous: bool) -> Table<'_, BatchInfo> {
    if previous {
        store.previous_training_results().batch_info_map()
    } else {
        store.batch_info_map()
    }
}

/// Returns the column statistics of the current or the previous training
/// results.
pub(super) fn column_stats_map(store: &Store, previous: bool) -> Table<'_, ColumnStats> {
    if previous {
        store.previous_training_results().column_stats_map()
    } else {
        store.column_stats_map()
    }
}
