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
pub(crate) fn store_failure(
    operation: impl Display,
    error: &anyhow::Error,
) -> async_graphql::Error {
    error!("{operation}: {error:#}");
    async_graphql::Error::new(STORE_FAILURE)
}

#[cfg(test)]
pub(crate) mod test_support {
    use async_graphql::ServerError;

    use super::STORE_FAILURE;
    use crate::graphql::logging_test_support::CapturedEvents;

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

#[cfg(test)]
mod tests;
