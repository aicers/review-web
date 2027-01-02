//! The answer to a request that an untyped error of the store failed.
//!
//! Nobody chooses the text of such an error for a caller, and its context may
//! name a host, an account or an address. The caller gets one fixed text, and
//! the server's log gets the cause.

use std::fmt::Display;

use tracing::error;

/// The message of every answer [`store_failure`] returns.
pub(crate) const STORE_FAILURE: &str =
    "the request failed inside the server; the server's log has the cause";

/// Logs `error`, an error of the store that is not a typed refusal, with its
/// whole chain, and returns the error a resolver answers the caller with,
/// which holds no part of it.
///
/// `operation` says what failed, as in "cannot read label DB", and is only
/// logged. Call this once for one failure, where the error becomes an answer.
/// A `LoggedStoreFailure` keeps a worker stop message after its cause was
/// logged; mapping it to an answer does not log that same failure again.
pub(crate) fn store_failure(
    operation: impl Display,
    error: &anyhow::Error,
) -> async_graphql::Error {
    if error.downcast_ref::<LoggedStoreFailure>().is_none() {
        error!("{operation}: {error:#}");
    }
    async_graphql::Error::new(STORE_FAILURE)
}

#[cfg(test)]
pub(crate) mod test_support {
    use async_graphql::ServerError;

    use super::STORE_FAILURE;
    use crate::graphql::logging_test_support::CapturedEvents;

    /// Overwrites the value of every row in the column family `family` of the
    /// closed store in `dir` with one that cannot be decoded, and returns how
    /// many rows it has.
    pub(crate) fn damage_rows(dir: &std::path::Path, family: &str) -> usize {
        overwrite_rows(dir, family, &[0xff])
    }

    /// Overwrites the value of every row in the column family `family` of the
    /// closed store in `dir` with `value`, and returns how many rows it has.
    pub(crate) fn overwrite_rows(dir: &std::path::Path, family: &str, value: &[u8]) -> usize {
        type Db = rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>;

        let path = dir.join("states.db");
        let options = rocksdb::Options::default();
        let families = Db::list_cf(&options, &path).unwrap();
        let db = Db::open_cf(&options, &path, families).unwrap();
        let rows = db.cf_handle(family).unwrap();
        let keys: Vec<_> = db
            .iterator_cf(rows, rocksdb::IteratorMode::Start)
            .map(|row| row.unwrap().0)
            .collect();
        for key in &keys {
            db.put_cf(rows, key, value).unwrap();
        }
        keys.len()
    }

    /// Asserts that `errors` is one error with the fixed text and nothing
    /// else, and that `events` holds one event at the level `error`, which
    /// says `operation` and then the cause.
    pub(crate) fn assert_store_failure(
        errors: &[ServerError],
        events: &CapturedEvents,
        operation: &str,
    ) {
        assert_fixed_answer(errors);
        let logged = events.errors();
        let [message] = logged.as_slice() else {
            panic!("{operation}: one log entry expected: {logged:?}");
        };
        let cause = message.strip_prefix(&format!("{operation}: "));
        assert!(
            cause.is_some_and(|cause| !cause.is_empty()),
            "{operation}: {message}"
        );
    }

    /// Asserts that `errors` is one error with the fixed text and nothing
    /// else.
    pub(crate) fn assert_fixed_answer(errors: &[ServerError]) {
        let [error] = errors else {
            panic!("one error expected: {errors:?}");
        };
        assert_eq!(error.message, STORE_FAILURE);
        assert!(error.extensions.is_none(), "{error:?}");
    }

    /// Returns `error` as a response holds it.
    pub(crate) fn answered(error: async_graphql::Error) -> [ServerError; 1] {
        [error.into_server_error(async_graphql::Pos::default())]
    }
}

/// The caller-selected shared entry whose write may be refused.
#[derive(Clone, Copy)]
pub(crate) enum EntryKind {
    CsvColumnExtra,
    Category,
    Cluster,
    CustomerNetwork,
    LabelDb,
    Network,
    NetworkList,
    Node,
    Outlier,
    Qualifier,
    Status,
    Template,
    TrafficFilter,
    TrustedDomain,
    TrustedUserAgent,
    WorkflowTag,
}

impl EntryKind {
    fn taken_message(self) -> String {
        match self {
            Self::TrafficFilter => {
                "the network equals or overlaps that of a rule of the host; choose another network"
                    .to_owned()
            }
            Self::CsvColumnExtra => {
                "the model already has CSV column extras; update them instead".to_owned()
            }
            _ => format!("the {self} name is used already; choose another one"),
        }
    }
}

impl Display for EntryKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::CsvColumnExtra => "CSV column extra",
            Self::Category => "category",
            Self::Cluster => "cluster",
            Self::CustomerNetwork => "customer network",
            Self::LabelDb => "label db",
            Self::Network => "network",
            Self::NetworkList => "network list",
            Self::Node => "node",
            Self::Outlier => "outlier",
            Self::Qualifier => "qualifier",
            Self::Status => "status",
            Self::Template => "template",
            Self::TrafficFilter => "traffic filter",
            Self::TrustedDomain => "trusted domain",
            Self::TrustedUserAgent => "trusted user agent",
            Self::WorkflowTag => "workflow tag",
        })
    }
}

/// Maps a shared-table write whose entry the caller selected. Only typed
/// refusals use repository-owned sentences; all other errors are failures.
#[must_use]
pub(crate) fn store_write(
    operation: impl Display,
    kind: EntryKind,
    error: &anyhow::Error,
) -> async_graphql::Error {
    use async_graphql::ErrorExtensions;
    use review_database::{EntryError, HostnameInUse};

    use super::refusal::RefusalCode;

    let (code, message) = if let Some(hostname) = error.downcast_ref::<HostnameInUse>() {
        (
            RefusalCode::HostnameTaken,
            format!(
                "another node has hostname {:?}; choose another one",
                hostname.hostname
            ),
        )
    } else if let Some(refused) = error.downcast_ref::<EntryError>() {
        match refused {
            EntryError::Taken => (RefusalCode::NameTaken, kind.taken_message()),
            EntryError::Empty => (
                RefusalCode::NameInvalid,
                format!("the {kind} name must not be empty"),
            ),
            EntryError::Changed => (
                RefusalCode::EntryChanged,
                format!("somebody changed the {kind} in the meantime; read it again"),
            ),
            EntryError::NotFound => (RefusalCode::NotFound, format!("there is no such {kind}")),
        }
    } else {
        return store_failure(operation, error);
    };
    async_graphql::Error::new(message).extend_with(|_, extensions| {
        extensions.set("code", code.as_str());
    })
}

/// Logs a failure at a mixed input/store helper's database boundary.
/// The helper keeps its input errors while a store error carries only the fixed text.
pub(crate) fn store_failure_as_anyhow(operation: &str, error: &anyhow::Error) -> anyhow::Error {
    anyhow::Error::msg(store_failure(operation, error).message)
}

/// Store results mapped at the resolver or mixed-helper boundary.
pub(crate) trait StoreResultExt<T> {
    /// Returns a fixed answer and logs the cause if the store failed.
    ///
    /// # Errors
    /// Returns the fixed GraphQL error on any store error, including bookkeeping refusals.
    fn map_store_failure(self, operation: &str) -> async_graphql::Result<T>;

    /// Maps caller-selected writes to typed refusals or a logged failure.
    ///
    /// # Errors
    /// Returns a coded refusal for a typed entry error, or the fixed error otherwise.
    fn map_store_write(self, operation: &str, kind: EntryKind) -> async_graphql::Result<T>;

    /// Keeps a mixed helper's result type while sanitizing store failures.
    ///
    /// # Errors
    /// Returns an anyhow error holding only the fixed text on a store error.
    fn map_store_failure_as_anyhow(self, operation: &str) -> anyhow::Result<T>;
}

impl<T> StoreResultExt<T> for anyhow::Result<T> {
    fn map_store_failure(self, operation: &str) -> async_graphql::Result<T> {
        self.map_err(|error| store_failure(operation, &error))
    }

    fn map_store_write(self, operation: &str, kind: EntryKind) -> async_graphql::Result<T> {
        self.map_err(|error| store_write(operation, kind, &error))
    }

    fn map_store_failure_as_anyhow(self, operation: &str) -> anyhow::Result<T> {
        self.map_err(|error| store_failure_as_anyhow(operation, &error))
    }
}

/// A chosen worker stop message whose store cause has already been logged.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct LoggedStoreFailure(pub(crate) String);

#[cfg(test)]
mod tests;
