//! The Clumit Endpoint (`senta`) write mutations and shell subscription.
//!
//! Each mutation decodes its arguments, refusing malformed input before the
//! [`EndpointManager`](crate::backend::EndpointManager) is called, and passes
//! them to the manager, which verifies the documents, keys and list updates.
//! Every mutation and the shell subscription are for a System Administrator
//! only; a System Administrator is unscoped, so no customer-scope check follows
//! the role guard.
//!
//! An [`EndpointManagerError`] crosses GraphQL as an error whose
//! `extensions.code` names the refusal: the active list refusal's reason, with
//! `extensions.version` set to `REview`'s current version as a decimal string
//! or `null`; `CUSTOMER_DELETION_IN_PROGRESS` and
//! `CUSTOMER_DATA_ALREADY_DELETED` for a customer with a deletion job;
//! `ENDPOINT_TRUST_UNREADABLE`; `REview`'s own refusal code; and
//! `ENDPOINT_NOT_SUPPORTED`; `SHELL_SESSION_UNKNOWN`, `SHELL_ENDPOINT_OFFLINE`
//! and `SHELL_RELAY_OVERFLOW`; and `ENDPOINT_RULE_PACK_TOO_LARGE`. Any other
//! refusal the store gives a type is an error with its text and no code, and
//! any other failure is logged and answered with the fixed text of
//! [`store_failure`].
//!
//! `registerEndpointCustomer`, and `resolveEndpointEnrollment` approving an
//! attempt, add no endpoint to a customer that has a data deletion job: they
//! read the job before the manager is called, and refuse, without calling
//! it, with the refusal `REview` itself would return:
//! `CUSTOMER_DELETION_IN_PROGRESS` while a result of the job is not
//! `Succeeded`, and `CUSTOMER_DATA_ALREADY_DELETED` once every result is. The
//! read is not one transaction with `REview`'s write; the store's own
//! transaction refuses a job created in between.
//!
//! The read queries are in [`query`], and the endpoint rules, rule packs and
//! signed-pack records in [`rule_pack`].

mod query;
mod rule_pack;

use async_graphql::{
    Context, ErrorExtensions, ID, Object, OneofObject, Result, SimpleObject, StringNumber,
    Subscription, Union, Value,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::{Stream, StreamExt};
use review_database::{EndpointPackError, SentaEndpointError};
use tracing::info;
use uuid::Uuid;

pub(super) use self::query::SentaEndpointQuery;
pub(super) use self::rule_pack::{EndpointRulePackMutation, EndpointRulePackQuery};
use super::customer_deletion_guard::{CUSTOMER_DELETION_IN_PROGRESS, unfinished};
use super::store_failure::store_failure;
use super::{Role, RoleGuard, get_store};
use crate::backend::{
    EndpointDocumentOutcome, EndpointEnrollmentAttemptKey, EndpointEnrollmentResolution,
    EndpointManagerError, EndpointRefusal, EndpointShellEvent, SharedEndpointManager,
};
use crate::customer_data_deletion::CUSTOMER_DATA_ALREADY_DELETED;
use crate::info_with_caller;

/// The `extensions.code` of a request refused because the customer's endpoint
/// trust state cannot be read.
const ENDPOINT_TRUST_UNREADABLE: &str = "ENDPOINT_TRUST_UNREADABLE";
/// The `extensions.code` of a request this `REview` does not support.
const ENDPOINT_NOT_SUPPORTED: &str = "ENDPOINT_NOT_SUPPORTED";
const SHELL_SESSION_UNKNOWN: &str = "SHELL_SESSION_UNKNOWN";
const SHELL_ENDPOINT_OFFLINE: &str = "SHELL_ENDPOINT_OFFLINE";
const SHELL_RELAY_OVERFLOW: &str = "SHELL_RELAY_OVERFLOW";
/// The length of a SHA-256 hash, such as an SPKI hash or a certificate
/// fingerprint, in hexadecimal characters.
const SPKI_HASH_HEX_LEN: usize = 64;

/// The outcome of one document of `putEndpointDocuments`.
#[derive(Debug, SimpleObject)]
struct SentaEndpointDocumentResult {
    /// The document's position in the input, from 0.
    index: i32,
    /// Whether the document was accepted.
    accepted: bool,
    /// The code of the refusal; `null` when the document was accepted.
    reason: Option<String>,
}

/// How an enrollment attempt is resolved: exactly one of `approve`, `pending`
/// and `reject`.
#[derive(Debug, OneofObject)]
enum SentaEndpointEnrollmentResolution {
    /// Approves the attempt with the enrollment-result JWS.
    Approve(String),
    /// Leaves the attempt pending, with a reason tag such as
    /// `awaiting_approval` or `license_pending`.
    Pending(String),
    /// Rejects the attempt, with a reason tag such as `denied` or
    /// `bad_token`.
    Reject(String),
}

impl From<SentaEndpointEnrollmentResolution> for EndpointEnrollmentResolution {
    fn from(resolution: SentaEndpointEnrollmentResolution) -> Self {
        match resolution {
            SentaEndpointEnrollmentResolution::Approve(jws) => Self::Approve(jws),
            SentaEndpointEnrollmentResolution::Pending(tag) => Self::Pending(tag),
            SentaEndpointEnrollmentResolution::Reject(tag) => Self::Reject(tag),
        }
    }
}

#[derive(Default)]
pub(super) struct SentaEndpointMutation;

#[Object]
impl SentaEndpointMutation {
    /// Registers a customer for Clumit Endpoint with its trust anchor: the
    /// customer endpoint id, the customer key name, the install the customer
    /// belongs to and the first keyset JWS.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn register_endpoint_customer(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        customer_endpoint_id: ID,
        key_name: String,
        install_id: String,
        keyset: String,
    ) -> Result<bool> {
        let customer_id = parse_customer_id(&customer_id)?;
        let customer_endpoint_id = parse_uuid("customerEndpointId", &customer_endpoint_id)?;
        info_with_caller!(
            ctx,
            "Received a request to register customer {customer_id} for Clumit Endpoint"
        );
        refuse_customer_with_deletion_job(ctx, customer_id)?;
        manager(ctx)?
            .register_customer(
                customer_id,
                customer_endpoint_id,
                &key_name,
                &install_id,
                &keyset,
            )
            .await
            .map_err(graphql_error)?;
        Ok(true)
    }

    /// Registers a Clumit Endpoint install with its first recovery public key,
    /// a JWK as JSON text, and that key's version.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn register_endpoint_install(
        &self,
        ctx: &Context<'_>,
        install_id: String,
        recovery_key: String,
        version: StringNumber<u64>,
    ) -> Result<bool> {
        info_with_caller!(
            ctx,
            "Received a request to register Clumit Endpoint install {install_id:?}"
        );
        manager(ctx)?
            .register_install(&install_id, &recovery_key, version.0)
            .await
            .map_err(graphql_error)?;
        Ok(true)
    }

    /// Applies an active list update and returns the version applied.
    ///
    /// `update` is the CBOR bytes of senta-protocol's `ListUpdate::encode` as
    /// standard padded base64; a full list and a diff are told apart inside
    /// it.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn set_endpoint_active_list(
        &self,
        ctx: &Context<'_>,
        update: String,
    ) -> Result<StringNumber<u64>> {
        let update = STANDARD
            .decode(&update)
            .map_err(|_| async_graphql::Error::new("update is not standard padded base64"))?;
        info_with_caller!(
            ctx,
            "Received a request to set the Clumit Endpoint active list"
        );
        let version = manager(ctx)?
            .set_active_list(update)
            .await
            .map_err(graphql_error)?;
        Ok(StringNumber(version))
    }

    /// Puts signed documents, and returns one result per document in input
    /// order.
    ///
    /// A refused document fails neither the call nor another document; its
    /// `reason` is the code of its refusal.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn put_endpoint_documents(
        &self,
        ctx: &Context<'_>,
        documents: Vec<String>,
    ) -> Result<Vec<SentaEndpointDocumentResult>> {
        info_with_caller!(
            ctx,
            "Received a request to put {} Clumit Endpoint documents",
            documents.len()
        );
        let count = documents.len();
        let outcomes = manager(ctx)?
            .put_documents(documents)
            .await
            .map_err(graphql_error)?;
        if outcomes.len() != count {
            return Err(async_graphql::Error::new(format!(
                "the endpoint manager returned {} outcomes for {count} documents",
                outcomes.len()
            )));
        }
        outcomes
            .into_iter()
            .enumerate()
            .map(|(index, outcome)| {
                let index = i32::try_from(index).map_err(|_| {
                    async_graphql::Error::new(format!("document index {index} is out of range"))
                })?;
                Ok(match outcome {
                    EndpointDocumentOutcome::Accepted => SentaEndpointDocumentResult {
                        index,
                        accepted: true,
                        reason: None,
                    },
                    EndpointDocumentOutcome::Refused(refusal) => SentaEndpointDocumentResult {
                        index,
                        accepted: false,
                        reason: Some(refusal_code(&refusal).to_string()),
                    },
                })
            })
            .collect()
    }

    /// Resolves an enrollment attempt, keyed by the SPKI hash of the
    /// enrolling endpoint (64 lowercase hexadecimal characters) and the
    /// attempt id.
    ///
    /// Approving an attempt of a customer with a data deletion job is
    /// refused, with `CUSTOMER_DELETION_IN_PROGRESS` or
    /// `CUSTOMER_DATA_ALREADY_DELETED`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn resolve_endpoint_enrollment(
        &self,
        ctx: &Context<'_>,
        spki_hash: String,
        attempt_id: ID,
        resolution: SentaEndpointEnrollmentResolution,
    ) -> Result<bool> {
        let attempt = EndpointEnrollmentAttemptKey {
            spki_hash: parse_spki_hash(&spki_hash)?,
            attempt_id: parse_uuid("attemptId", &attempt_id)?,
        };
        info_with_caller!(
            ctx,
            "Received a request to resolve Clumit Endpoint enrollment attempt {}",
            attempt.attempt_id
        );
        if matches!(resolution, SentaEndpointEnrollmentResolution::Approve(_)) {
            // An attempt with no row is passed on; `REview` refuses it.
            let customer_id = get_store(ctx)?
                .senta_endpoint_enrollment_attempt_map()
                .get(&attempt.spki_hash, attempt.attempt_id)
                .map_err(|e| {
                    store_failure(
                        format_args!("reading enrollment attempt {}", attempt.attempt_id),
                        &e,
                    )
                })?
                .map(|row| row.customer_id);
            if let Some(customer_id) = customer_id {
                refuse_customer_with_deletion_job(ctx, customer_id)?;
            }
        }
        manager(ctx)?
            .resolve_enrollment(attempt, resolution.into())
            .await
            .map_err(graphql_error)?;
        Ok(true)
    }

    /// Sends an ordered, non-empty batch of standard padded base64 `shell_data` bodies.
    ///
    /// The session emits the open result first, then frame batches, then at most
    /// one close; if closed without a stored result, it emits only the close.
    /// review-web neither decodes nor verifies frames, results or statements,
    /// beyond decoding the base64 transport encoding.
    /// Errors include `SHELL_SESSION_UNKNOWN`, `SHELL_ENDPOINT_OFFLINE`,
    /// `SHELL_RELAY_OVERFLOW`, `ENDPOINT_NOT_SUPPORTED` and `REview`'s refusal codes.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn send_endpoint_shell_frames(
        &self,
        ctx: &Context<'_>,
        session_id: ID,
        frames: Vec<String>,
    ) -> Result<bool> {
        let session_id = parse_uuid("sessionId", &session_id)?;
        if frames.is_empty() {
            return Err(async_graphql::Error::new("frames must not be empty"));
        }
        let frames = frames
            .into_iter()
            .map(|frame| {
                STANDARD
                    .decode(frame)
                    .map_err(|_| async_graphql::Error::new("frame is not standard padded base64"))
            })
            .collect::<Result<Vec<_>>>()?;
        manager(ctx)?
            .send_shell_frames(session_id, frames)
            .await
            .map_err(graphql_error)?;
        Ok(true)
    }

    /// Submits a signed command and returns its command id.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn submit_endpoint_command(&self, ctx: &Context<'_>, command: String) -> Result<ID> {
        info_with_caller!(
            ctx,
            "Received a request to submit a Clumit Endpoint command"
        );
        let command_id = manager(ctx)?
            .submit_command(&command)
            .await
            .map_err(graphql_error)?;
        Ok(ID(command_id.hyphenated().to_string()))
    }
}

/// Refuses a write that would add an endpoint to customer `customer_id` if
/// the customer has a data deletion job, with the refusal `REview` returns
/// for it.
fn refuse_customer_with_deletion_job(ctx: &Context<'_>, customer_id: u32) -> Result<()> {
    let job = get_store(ctx)?
        .customer_data_deletion_map()
        .get(customer_id)
        .map_err(|e| {
            store_failure(
                format_args!("reading the deletion job of customer {customer_id}"),
                &e,
            )
        })?;
    let Some(job) = job else {
        return Ok(());
    };
    let refusal = if unfinished(&job) {
        EndpointRefusal::CustomerDeletionInProgress { customer_id }
    } else {
        EndpointRefusal::CustomerDataAlreadyDeleted { customer_id }
    };
    Err(graphql_error(EndpointManagerError::Refused(refusal)))
}

#[derive(SimpleObject)]
struct EndpointShellOpenResult {
    command_id: ID,
    /// The opaque result as standard padded base64.
    result: String,
}

#[derive(SimpleObject)]
struct EndpointShellFrames {
    /// The opaque `shell_data` bodies as standard padded base64, in order.
    frames: Vec<String>,
}

#[derive(SimpleObject)]
struct EndpointShellClosed {
    /// The unauthenticated outer reason.
    reason: String,
    /// The close statement JWS, as received.
    statement: String,
}

#[derive(Union)]
enum EndpointShellSessionEvent {
    OpenResult(EndpointShellOpenResult),
    Frames(EndpointShellFrames),
    Closed(EndpointShellClosed),
}

impl From<EndpointShellEvent> for EndpointShellSessionEvent {
    fn from(event: EndpointShellEvent) -> Self {
        match event {
            EndpointShellEvent::OpenResult { command_id, result } => {
                Self::OpenResult(EndpointShellOpenResult {
                    command_id: ID(command_id.hyphenated().to_string()),
                    result: STANDARD.encode(result),
                })
            }
            EndpointShellEvent::Frames(frames) => Self::Frames(EndpointShellFrames {
                frames: frames
                    .into_iter()
                    .map(|frame| STANDARD.encode(frame))
                    .collect(),
            }),
            EndpointShellEvent::Closed { reason, statement } => {
                Self::Closed(EndpointShellClosed { reason, statement })
            }
        }
    }
}

#[derive(Default)]
pub(super) struct SentaEndpointSubscription;

#[Subscription]
impl SentaEndpointSubscription {
    /// Relays one session's events in `REview`'s delivery order.
    ///
    /// The open command result is first, then zero or more frame batches, then
    /// at most one close. If closed without a stored result, the close is the
    /// only event. Ends with the manager's stream or after its first error.
    /// review-web neither decodes nor verifies frames, results or statements;
    /// bytes use standard padded base64. Errors include `SHELL_SESSION_UNKNOWN`,
    /// `SHELL_ENDPOINT_OFFLINE`, `SHELL_RELAY_OVERFLOW`, `ENDPOINT_NOT_SUPPORTED`
    /// and `REview`'s refusal codes.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn endpoint_shell_session(
        &self,
        ctx: &Context<'_>,
        session_id: ID,
    ) -> Result<impl Stream<Item = Result<EndpointShellSessionEvent>>> {
        let session_id = parse_uuid("sessionId", &session_id)?;
        let events = manager(ctx)?
            .subscribe_shell_session(session_id)
            .await
            .map_err(graphql_error)?;
        info_with_caller!(
            ctx,
            "Received a request to subscribe to Clumit Endpoint shell session {session_id}"
        );
        Ok(futures::stream::unfold(Some(events), |events| async move {
            let mut events = events?;
            let event = events.next().await?;
            Some(match event {
                Ok(event) => (Ok(event.into()), Some(events)),
                Err(error) => (Err(graphql_error(error)), None),
            })
        }))
    }
}

fn manager<'a>(ctx: &Context<'a>) -> Result<&'a SharedEndpointManager> {
    ctx.data::<SharedEndpointManager>()
}

fn parse_customer_id(id: &ID) -> Result<u32> {
    id.as_str()
        .parse::<u32>()
        .map_err(|_| async_graphql::Error::new(format!("invalid customer id: {:?}", id.as_str())))
}

fn parse_uuid(argument: &str, id: &ID) -> Result<Uuid> {
    Uuid::try_parse(id.as_str()).map_err(|_| {
        async_graphql::Error::new(format!("{argument} is not a UUID: {:?}", id.as_str()))
    })
}

/// Decodes an SPKI hash given as 64 lowercase hexadecimal characters.
fn parse_spki_hash(text: &str) -> Result<[u8; 32]> {
    parse_hash("spkiHash", text)
}

/// Decodes the SHA-256 hash given as `argument`, as 64 lowercase hexadecimal
/// characters.
fn parse_hash(argument: &str, text: &str) -> Result<[u8; 32]> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }

    let invalid = || {
        async_graphql::Error::new(format!(
            "{argument} is not {SPKI_HASH_HEX_LEN} lowercase hexadecimal characters"
        ))
    };
    if text.len() != SPKI_HASH_HEX_LEN {
        return Err(invalid());
    }
    let mut hash = [0_u8; 32];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (byte, &[high, low]) in hash.iter_mut().zip(pairs) {
        *byte = (nibble(high).ok_or_else(invalid)? << 4) | nibble(low).ok_or_else(invalid)?;
    }
    Ok(hash)
}

/// Returns the code a refusal crosses GraphQL with.
fn refusal_code(refusal: &EndpointRefusal) -> &str {
    match refusal {
        EndpointRefusal::CustomerDeletionInProgress { .. } => CUSTOMER_DELETION_IN_PROGRESS,
        EndpointRefusal::CustomerDataAlreadyDeleted { .. } => CUSTOMER_DATA_ALREADY_DELETED,
        EndpointRefusal::TrustUnreadable { .. } => ENDPOINT_TRUST_UNREADABLE,
        EndpointRefusal::Code(code) => code.as_str(),
    }
}

fn graphql_error(error: EndpointManagerError) -> async_graphql::Error {
    let with_code = |message: String, code: &str| {
        async_graphql::Error::new(message).extend_with(|_, extensions| {
            extensions.set("code", code);
        })
    };
    match error {
        EndpointManagerError::ActiveListRefused {
            reason,
            current_version,
        } => {
            let message = error.to_string();
            async_graphql::Error::new(message).extend_with(|_, extensions| {
                extensions.set("code", reason.code());
                extensions.set(
                    "version",
                    current_version.map_or(Value::Null, |version| Value::from(version.to_string())),
                );
            })
        }
        EndpointManagerError::Refused(ref refusal) => {
            with_code(error.to_string(), refusal_code(refusal))
        }
        EndpointManagerError::NotSupported => with_code(error.to_string(), ENDPOINT_NOT_SUPPORTED),
        EndpointManagerError::ShellSessionUnknown => {
            with_code(error.to_string(), SHELL_SESSION_UNKNOWN)
        }
        EndpointManagerError::ShellEndpointOffline => {
            with_code(error.to_string(), SHELL_ENDPOINT_OFFLINE)
        }
        EndpointManagerError::ShellRelayOverflow => {
            with_code(error.to_string(), SHELL_RELAY_OVERFLOW)
        }
        EndpointManagerError::RulePackTooLarge => {
            with_code(error.to_string(), rule_pack::ENDPOINT_RULE_PACK_TOO_LARGE)
        }
        EndpointManagerError::Other(error) if is_typed_refusal(&error) => {
            async_graphql::Error::new(format!("{error:#}"))
        }
        EndpointManagerError::Other(error) => {
            store_failure("a Clumit Endpoint operation failed", &error)
        }
    }
}

/// Returns whether `error` is a refusal the store gives a type, whose text is
/// for the caller, rather than a failure.
fn is_typed_refusal(error: &anyhow::Error) -> bool {
    match error.downcast_ref::<SentaEndpointError>() {
        // Both wrap an untyped error, and their texts are that error's.
        Some(SentaEndpointError::Database(_) | SentaEndpointError::InvalidDeletionJob(_)) => false,
        Some(_) => true,
        None => error.is::<EndpointPackError>(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_graphql::Value;
    use async_trait::async_trait;
    use review_database::{
        EndpointPackError, Role, SentaEndpointDeletionState, SentaEndpointError,
    };
    use uuid::Uuid;

    use super::{ENDPOINT_NOT_SUPPORTED, ENDPOINT_TRUST_UNREADABLE};
    use crate::backend::{
        ActiveListRefusalReason, EndpointDocumentOutcome, EndpointEnrollmentAttemptKey,
        EndpointEnrollmentResolution, EndpointManager, EndpointManagerError, EndpointRefusal,
        EndpointRefusalCode, EndpointRuleKey, EndpointRulePack, EndpointRuleSelection,
        EndpointRuleSeverity, EndpointShellEvent, EndpointShellEvents, SharedEndpointManager,
    };
    use crate::customer_data_deletion::CUSTOMER_DATA_ALREADY_DELETED;
    use crate::graphql::TestSchema;
    use crate::graphql::customer_deletion_guard::{
        CUSTOMER_DELETION_IN_PROGRESS,
        test_support::{put_completed_job, put_running_job, put_stopped_job},
    };
    use crate::graphql::logging_test_support::CapturedEvents;
    use crate::graphql::store_failure::test_support::{assert_fixed_answer, assert_store_failure};

    const CUSTOMER_ENDPOINT_ID: &str = "0b5d3c1e-7a4f-4e8b-9c2d-1f3a5b7c9d0e";
    const ATTEMPT_ID: &str = "6f1e2d3c-4b5a-4987-8a6b-5c4d3e2f1a0b";
    const COMMAND_ID: &str = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
    const SPKI_HASH: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const APPLIED_VERSION: u64 = 18_446_744_073_709_551_615;

    /// A mutation with arguments that decode, the field it answers in, and
    /// the call the manager receives for it.
    struct Case {
        query: &'static str,
        field: &'static str,
        call: Call,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum Call {
        RegisterCustomer {
            customer_id: u32,
            customer_endpoint_id: Uuid,
            key_name: String,
            install_id: String,
            keyset: String,
        },
        RegisterInstall {
            install_id: String,
            recovery_key: String,
            version: u64,
        },
        SetActiveList(Vec<u8>),
        PutDocuments(Vec<String>),
        ResolveEnrollment(EndpointEnrollmentAttemptKey, EndpointEnrollmentResolution),
        SubmitCommand(String),
        CustomerEndpointDataDeleted(u32),
        SubscribeShell(Uuid),
        SendShell(Uuid, Vec<Vec<u8>>),
        BuildEndpointRulePack(u32, EndpointRuleSelection),
    }

    type ErrorFactory = Box<dyn Fn() -> EndpointManagerError + Send + Sync>;

    /// A manager that records every call and answers with `error`, or
    /// succeeds when there is none.
    #[derive(Default)]
    struct FakeEndpointManager {
        calls: Mutex<Vec<Call>>,
        error: Option<ErrorFactory>,
        outcomes: Vec<EndpointDocumentOutcome>,
        shell_events: Mutex<Vec<Result<EndpointShellEvent, EndpointManagerError>>>,
    }

    impl FakeEndpointManager {
        fn failing(error: impl Fn() -> EndpointManagerError + Send + Sync + 'static) -> Self {
            Self {
                error: Some(Box::new(error)),
                ..Self::default()
            }
        }

        fn with_outcomes(outcomes: Vec<EndpointDocumentOutcome>) -> Self {
            Self {
                outcomes,
                ..Self::default()
            }
        }

        fn record(&self, call: Call) -> Result<(), EndpointManagerError> {
            self.calls.lock().unwrap().push(call);
            match &self.error {
                Some(error) => Err(error()),
                None => Ok(()),
            }
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl EndpointManager for FakeEndpointManager {
        async fn register_customer(
            &self,
            customer_id: u32,
            customer_endpoint_id: Uuid,
            key_name: &str,
            install_id: &str,
            keyset: &str,
        ) -> Result<(), EndpointManagerError> {
            self.record(Call::RegisterCustomer {
                customer_id,
                customer_endpoint_id,
                key_name: key_name.to_string(),
                install_id: install_id.to_string(),
                keyset: keyset.to_string(),
            })
        }

        async fn register_install(
            &self,
            install_id: &str,
            recovery_key: &str,
            version: u64,
        ) -> Result<(), EndpointManagerError> {
            self.record(Call::RegisterInstall {
                install_id: install_id.to_string(),
                recovery_key: recovery_key.to_string(),
                version,
            })
        }

        async fn set_active_list(&self, update: Vec<u8>) -> Result<u64, EndpointManagerError> {
            self.record(Call::SetActiveList(update))?;
            Ok(APPLIED_VERSION)
        }

        async fn put_documents(
            &self,
            documents: Vec<String>,
        ) -> Result<Vec<EndpointDocumentOutcome>, EndpointManagerError> {
            self.record(Call::PutDocuments(documents))?;
            Ok(self.outcomes.clone())
        }

        async fn resolve_enrollment(
            &self,
            attempt: EndpointEnrollmentAttemptKey,
            resolution: EndpointEnrollmentResolution,
        ) -> Result<(), EndpointManagerError> {
            self.record(Call::ResolveEnrollment(attempt, resolution))
        }

        async fn submit_command(&self, command: &str) -> Result<Uuid, EndpointManagerError> {
            self.record(Call::SubmitCommand(command.to_string()))?;
            Ok(Uuid::parse_str(COMMAND_ID).unwrap())
        }

        async fn subscribe_shell_session(
            &self,
            session_id: Uuid,
        ) -> Result<EndpointShellEvents, EndpointManagerError> {
            self.record(Call::SubscribeShell(session_id))?;
            Ok(Box::pin(futures::stream::iter(std::mem::take(
                &mut *self.shell_events.lock().unwrap(),
            ))))
        }

        async fn send_shell_frames(
            &self,
            session_id: Uuid,
            frames: Vec<Vec<u8>>,
        ) -> Result<(), EndpointManagerError> {
            self.record(Call::SendShell(session_id, frames))
        }

        async fn build_endpoint_rule_pack(
            &self,
            customer_id: u32,
            selection: EndpointRuleSelection,
        ) -> Result<EndpointRulePack, EndpointManagerError> {
            self.record(Call::BuildEndpointRulePack(customer_id, selection))?;
            Ok(built_pack())
        }

        async fn customer_endpoint_data_deleted(
            &self,
            customer_id: u32,
        ) -> Result<(), EndpointManagerError> {
            self.record(Call::CustomerEndpointDataDeleted(customer_id))
        }
    }

    /// The pack the fake manager builds.
    fn built_pack() -> EndpointRulePack {
        EndpointRulePack {
            pack_sha256: spki_hash(),
            size: u64::MAX,
            rule_count: 4_000,
            sources: vec![
                review_database::EndpointPackSource {
                    source: review_protocol::types::SignatureSource::SigmaHq,
                    source_version: "r2026-12-01".to_string(),
                    converter_version: "1.2.3".to_string(),
                    applied_at: jiff::Timestamp::from_second(1_700_000_000).unwrap(),
                },
                review_database::EndpointPackSource {
                    source: review_protocol::types::SignatureSource::SigmaHqEmerging,
                    source_version: "e2026-12-02".to_string(),
                    converter_version: "1.2.4".to_string(),
                    applied_at: jiff::Timestamp::from_second(1_700_000_001).unwrap(),
                },
            ],
            signature_revision: u64::MAX - 1,
            endpoint_revision: 12,
        }
    }

    /// The selection [`BUILD_RULE_PACK`] decodes to.
    fn selection() -> EndpointRuleSelection {
        use review_protocol::types::SignatureSource::{SigmaHq, SigmaHqEmerging};

        EndpointRuleSelection {
            sources: vec![SigmaHqEmerging, SigmaHq],
            severity_threshold: EndpointRuleSeverity::Medium,
            included_rules: vec![
                EndpointRuleKey {
                    source: SigmaHq,
                    rule_id: "inc-1".to_string(),
                },
                EndpointRuleKey {
                    source: SigmaHqEmerging,
                    rule_id: "inc-2".to_string(),
                },
            ],
            excluded_rules: vec![EndpointRuleKey {
                source: SigmaHq,
                rule_id: "exc-1".to_string(),
            }],
        }
    }

    const BUILD_RULE_PACK: &str = r#"mutation { buildEndpointRulePack(customerId: "7", selection: { sources: [SIGMA_HQ_EMERGING, SIGMA_HQ], severityThreshold: MEDIUM, includedRules: [{ source: SIGMA_HQ, ruleId: "inc-1" }, { source: SIGMA_HQ_EMERGING, ruleId: "inc-2" }], excludedRules: [{ source: SIGMA_HQ, ruleId: "exc-1" }] }) { packSha256 size ruleCount sources { source sourceVersion converterVersion appliedAt } signatureRevision endpointRevision } }"#;

    fn spki_hash() -> [u8; 32] {
        let mut hash = [0_u8; 32];
        for (byte, value) in hash.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        hash
    }

    fn attempt() -> EndpointEnrollmentAttemptKey {
        EndpointEnrollmentAttemptKey {
            spki_hash: spki_hash(),
            attempt_id: Uuid::parse_str(ATTEMPT_ID).unwrap(),
        }
    }

    /// One call of each mutation, with arguments that decode.
    fn cases() -> Vec<Case> {
        vec![
            Case {
                query: r#"mutation { registerEndpointCustomer(customerId: "7", customerEndpointId: "0b5d3c1e-7a4f-4e8b-9c2d-1f3a5b7c9d0e", keyName: "customer-key-1", installId: "install-1", keyset: "h.p.s") }"#,
                field: "registerEndpointCustomer",
                call: Call::RegisterCustomer {
                    customer_id: 7,
                    customer_endpoint_id: Uuid::parse_str(CUSTOMER_ENDPOINT_ID).unwrap(),
                    key_name: "customer-key-1".to_string(),
                    install_id: "install-1".to_string(),
                    keyset: "h.p.s".to_string(),
                },
            },
            Case {
                query: r#"mutation { registerEndpointInstall(installId: "install-1", recoveryKey: "{\"kty\":\"OKP\"}", version: "18446744073709551615") }"#,
                field: "registerEndpointInstall",
                call: Call::RegisterInstall {
                    install_id: "install-1".to_string(),
                    recovery_key: r#"{"kty":"OKP"}"#.to_string(),
                    version: u64::MAX,
                },
            },
            Case {
                query: r#"mutation { setEndpointActiveList(update: "AAEC/w==") }"#,
                field: "setEndpointActiveList",
                call: Call::SetActiveList(vec![0, 1, 2, 255]),
            },
            Case {
                query: r#"mutation { putEndpointDocuments(documents: ["d.o.c"]) { index accepted reason } }"#,
                field: "putEndpointDocuments",
                call: Call::PutDocuments(vec!["d.o.c".to_string()]),
            },
            Case {
                query: r#"mutation { resolveEndpointEnrollment(spkiHash: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", attemptId: "6f1e2d3c-4b5a-4987-8a6b-5c4d3e2f1a0b", resolution: { approve: "r.e.s" }) }"#,
                field: "resolveEndpointEnrollment",
                call: Call::ResolveEnrollment(
                    attempt(),
                    EndpointEnrollmentResolution::Approve("r.e.s".to_string()),
                ),
            },
            Case {
                query: r#"mutation { submitEndpointCommand(command: "c.m.d") }"#,
                field: "submitEndpointCommand",
                call: Call::SubmitCommand("c.m.d".to_string()),
            },
            Case {
                query: BUILD_RULE_PACK,
                field: "buildEndpointRulePack",
                call: Call::BuildEndpointRulePack(7, selection()),
            },
        ]
    }

    async fn execute_as_system_admin(
        schema: &TestSchema,
        query: &str,
        manager: &Arc<FakeEndpointManager>,
    ) -> async_graphql::Response {
        let shared: SharedEndpointManager = manager.clone();
        schema
            .execute_as_system_admin_with_data(query, shared)
            .await
    }

    fn codes(response: &async_graphql::Response) -> Vec<Option<Value>> {
        response
            .errors
            .iter()
            .map(|error| {
                error
                    .extensions
                    .as_ref()
                    .and_then(|extensions| extensions.get("code"))
                    .cloned()
            })
            .collect()
    }

    #[tokio::test]
    async fn system_administrator_reaches_the_manager_with_decoded_arguments() {
        let schema = TestSchema::new().await;
        for case in cases() {
            let manager = Arc::new(FakeEndpointManager::with_outcomes(vec![
                EndpointDocumentOutcome::Accepted,
            ]));
            let response = execute_as_system_admin(&schema, case.query, &manager).await;
            assert!(response.errors.is_empty(), "{}: {:?}", case.field, response);
            assert_eq!(manager.calls(), [case.call], "{}", case.field);
        }
    }

    #[tokio::test]
    async fn mutations_return_their_results() {
        let schema = TestSchema::new().await;
        let manager = Arc::new(FakeEndpointManager::default());
        let expected = [
            ("registerEndpointCustomer", "true".to_string()),
            ("registerEndpointInstall", "true".to_string()),
            ("setEndpointActiveList", format!("\"{APPLIED_VERSION}\"")),
            ("resolveEndpointEnrollment", "true".to_string()),
            ("submitEndpointCommand", format!("\"{COMMAND_ID}\"")),
        ];
        for case in cases() {
            let Some((_, value)) = expected.iter().find(|(field, _)| *field == case.field) else {
                continue;
            };
            let response = execute_as_system_admin(&schema, case.query, &manager).await;
            assert!(response.errors.is_empty(), "{}: {:?}", case.field, response);
            assert_eq!(
                response.data.to_string(),
                format!("{{{}: {value}}}", case.field)
            );
        }
    }

    #[tokio::test]
    async fn other_roles_are_refused_without_a_manager_call() {
        let schema = TestSchema::new().await;
        for case in cases() {
            for role in [
                Role::SecurityAdministrator,
                Role::SecurityManager,
                Role::SecurityMonitor,
            ] {
                for customer_ids in [None, Some(vec![7]), Some(vec![0, 7])] {
                    let manager = Arc::new(FakeEndpointManager::default());
                    let shared: SharedEndpointManager = manager.clone();
                    let response = schema
                        .execute_as_scoped_user_with_data(
                            case.query,
                            role,
                            customer_ids.clone(),
                            shared,
                        )
                        .await;
                    assert_eq!(
                        response
                            .errors
                            .iter()
                            .map(|error| error.message.as_str())
                            .collect::<Vec<_>>(),
                        ["Forbidden"],
                        "{} as {role:?} with {customer_ids:?}",
                        case.field
                    );
                    assert!(manager.calls().is_empty(), "{}", case.field);
                }
            }
        }
    }

    #[tokio::test]
    async fn a_caller_with_no_role_is_refused_without_a_manager_call() {
        let schema = TestSchema::new().await;
        for case in cases() {
            let manager = Arc::new(FakeEndpointManager::default());
            let shared: SharedEndpointManager = manager.clone();
            let request = async_graphql::Request::new(case.query).data(shared);
            let response = schema.schema.execute(request).await;
            assert!(!response.errors.is_empty(), "{}", case.field);
            assert!(manager.calls().is_empty(), "{}", case.field);
        }
    }

    #[tokio::test]
    async fn active_list_refusal_carries_its_reason_and_the_current_version() {
        let schema = TestSchema::new().await;
        let reasons = [
            (ActiveListRefusalReason::VersionMismatch, "VERSION_MISMATCH"),
            (
                ActiveListRefusalReason::VersionNotAdvanced,
                "VERSION_NOT_ADVANCED",
            ),
            (ActiveListRefusalReason::UnknownReason, "UNKNOWN_REASON"),
            (
                ActiveListRefusalReason::RepeatedEndpoint,
                "REPEATED_ENDPOINT",
            ),
            (ActiveListRefusalReason::DuplicateSpki, "DUPLICATE_SPKI"),
            (ActiveListRefusalReason::Unknown, "UNKNOWN"),
        ];
        for (reason, code) in reasons {
            for (current_version, expected_version) in [
                (
                    Some(APPLIED_VERSION),
                    Value::from(APPLIED_VERSION.to_string()),
                ),
                (Some(0), Value::from("0")),
                (None, Value::Null),
            ] {
                let manager = Arc::new(FakeEndpointManager::failing(move || {
                    EndpointManagerError::ActiveListRefused {
                        reason,
                        current_version,
                    }
                }));
                let response = execute_as_system_admin(
                    &schema,
                    r#"mutation { setEndpointActiveList(update: "AAEC/w==") }"#,
                    &manager,
                )
                .await;
                assert_eq!(response.data, Value::Null);
                let [error] = response.errors.as_slice() else {
                    panic!("one error expected: {:?}", response.errors);
                };
                let extensions = error.extensions.as_ref().unwrap();
                assert_eq!(extensions.get("code"), Some(&Value::from(code)));
                assert_eq!(extensions.get("version"), Some(&expected_version));
            }
        }
    }

    /// Every error case but the active list refusal, with the code it crosses
    /// GraphQL with.
    fn coded_errors() -> Vec<(ErrorFactory, Option<&'static str>)> {
        vec![
            (
                Box::new(|| {
                    SentaEndpointError::CustomerDeletion {
                        customer_id: 7,
                        state: SentaEndpointDeletionState::InProgress,
                    }
                    .into()
                }),
                Some("CUSTOMER_DELETION_IN_PROGRESS"),
            ),
            (
                Box::new(|| {
                    SentaEndpointError::CustomerDeletion {
                        customer_id: 7,
                        state: SentaEndpointDeletionState::AlreadyDeleted,
                    }
                    .into()
                }),
                Some("CUSTOMER_DATA_ALREADY_DELETED"),
            ),
            (
                Box::new(|| EndpointRefusal::CustomerDeletionInProgress { customer_id: 7 }.into()),
                Some("CUSTOMER_DELETION_IN_PROGRESS"),
            ),
            (
                Box::new(|| EndpointRefusal::CustomerDataAlreadyDeleted { customer_id: 7 }.into()),
                Some("CUSTOMER_DATA_ALREADY_DELETED"),
            ),
            (
                Box::new(|| EndpointRefusal::TrustUnreadable { customer_id: 7 }.into()),
                Some("ENDPOINT_TRUST_UNREADABLE"),
            ),
            (
                Box::new(|| {
                    EndpointRefusal::Code(EndpointRefusalCode::new("EPOCH_MISMATCH").unwrap())
                        .into()
                }),
                Some("EPOCH_MISMATCH"),
            ),
            (
                Box::new(|| EndpointManagerError::NotSupported),
                Some("ENDPOINT_NOT_SUPPORTED"),
            ),
            (
                Box::new(|| EndpointManagerError::RulePackTooLarge),
                Some("ENDPOINT_RULE_PACK_TOO_LARGE"),
            ),
            (
                Box::new(|| SentaEndpointError::CustomerExists { customer_id: 7 }.into()),
                None,
            ),
            (
                Box::new(|| EndpointManagerError::Other(EndpointPackError::HashMismatch.into())),
                None,
            ),
        ]
    }

    #[tokio::test]
    async fn every_mutation_renders_each_error_with_its_code() {
        let schema = TestSchema::new().await;
        for case in cases() {
            for (error, code) in coded_errors() {
                let message = error().to_string();
                let manager = Arc::new(FakeEndpointManager::failing(error));
                let response = execute_as_system_admin(&schema, case.query, &manager).await;
                assert_eq!(response.data, Value::Null, "{}: {response:?}", case.field);
                assert_eq!(
                    codes(&response),
                    [code.map(Value::from)],
                    "{}: {:?}",
                    case.field,
                    response.errors
                );
                assert_eq!(response.errors[0].message, message, "{}", case.field);
                assert_eq!(
                    manager.calls(),
                    std::slice::from_ref(&case.call),
                    "{}",
                    case.field
                );
            }
        }
    }

    #[tokio::test]
    async fn an_untyped_failure_is_logged_and_answered_with_the_fixed_text() {
        fn untyped() -> anyhow::Error {
            anyhow::anyhow!("no row of alice at 192.0.2.7").context("reading the endpoint of bob")
        }

        if CapturedEvents::run_isolated(
            module_path!(),
            "an_untyped_failure_is_logged_and_answered_with_the_fixed_text",
        ) {
            return;
        }
        let schema = TestSchema::new().await;
        let failures: [ErrorFactory; 3] = [
            Box::new(|| untyped().into()),
            Box::new(|| SentaEndpointError::Database(untyped()).into()),
            Box::new(|| SentaEndpointError::InvalidDeletionJob(untyped()).into()),
        ];
        for failure in failures {
            let manager = Arc::new(FakeEndpointManager::failing(failure));
            let (events, _guard) = CapturedEvents::start();
            let response = execute_as_system_admin(
                &schema,
                r#"mutation { submitEndpointCommand(command: "c.m.d") }"#,
                &manager,
            )
            .await;
            assert_store_failure(
                &response.errors,
                &events,
                "a Clumit Endpoint operation failed",
            );
            let logged = events.errors().concat();
            assert!(
                logged.ends_with("reading the endpoint of bob: no row of alice at 192.0.2.7"),
                "{logged}"
            );
        }
    }

    #[tokio::test]
    async fn a_typed_refusal_of_no_code_has_its_message_and_no_extensions() {
        let schema = TestSchema::new().await;
        let manager = Arc::new(FakeEndpointManager::failing(|| {
            SentaEndpointError::InstallNotFound {
                install_id: "install-1".to_string(),
            }
            .into()
        }));
        let response = execute_as_system_admin(
            &schema,
            r#"mutation { submitEndpointCommand(command: "c.m.d") }"#,
            &manager,
        )
        .await;
        assert_eq!(response.errors.len(), 1, "{:?}", response.errors);
        let error = &response.errors[0];
        assert_eq!(error.message, "no senta endpoint install \"install-1\"");
        assert!(error.extensions.is_none(), "{error:?}");
    }

    #[tokio::test]
    async fn documents_have_results_in_input_order() {
        let schema = TestSchema::new().await;
        let manager = Arc::new(FakeEndpointManager::with_outcomes(vec![
            EndpointDocumentOutcome::Accepted,
            EndpointDocumentOutcome::Refused(EndpointRefusal::CustomerDeletionInProgress {
                customer_id: 7,
            }),
            EndpointDocumentOutcome::Refused(EndpointRefusal::CustomerDataAlreadyDeleted {
                customer_id: 8,
            }),
            EndpointDocumentOutcome::Accepted,
            EndpointDocumentOutcome::Refused(EndpointRefusal::TrustUnreadable { customer_id: 9 }),
            EndpointDocumentOutcome::Refused(EndpointRefusal::Code(
                EndpointRefusalCode::new("BAD_SIGNATURE").unwrap(),
            )),
            EndpointDocumentOutcome::Refused(EndpointRefusal::Code(
                EndpointRefusalCode::new("UNKNOWN_KID").unwrap(),
            )),
        ]));
        let response = execute_as_system_admin(
            &schema,
            r#"mutation { putEndpointDocuments(documents: ["a", "b", "c", "d", "e", "f", "g"]) { index accepted reason } }"#,
            &manager,
        )
        .await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(
            manager.calls(),
            [Call::PutDocuments(
                ["a", "b", "c", "d", "e", "f", "g"]
                    .map(str::to_string)
                    .to_vec()
            )]
        );
        let results = response.data.into_json().unwrap();
        assert_eq!(
            results,
            serde_json::json!({ "putEndpointDocuments": [
                { "index": 0, "accepted": true, "reason": null },
                { "index": 1, "accepted": false, "reason": "CUSTOMER_DELETION_IN_PROGRESS" },
                { "index": 2, "accepted": false, "reason": "CUSTOMER_DATA_ALREADY_DELETED" },
                { "index": 3, "accepted": true, "reason": null },
                { "index": 4, "accepted": false, "reason": ENDPOINT_TRUST_UNREADABLE },
                { "index": 5, "accepted": false, "reason": "BAD_SIGNATURE" },
                { "index": 6, "accepted": false, "reason": "UNKNOWN_KID" },
            ]})
        );
    }

    #[tokio::test]
    async fn a_failure_of_the_whole_document_call_has_no_document_results() {
        let schema = TestSchema::new().await;
        let failures: [(ErrorFactory, Option<&str>); 2] = [
            (
                Box::new(|| EndpointManagerError::NotSupported),
                Some(ENDPOINT_NOT_SUPPORTED),
            ),
            (
                Box::new(|| anyhow::anyhow!("store unavailable").into()),
                None,
            ),
        ];
        for (error, code) in failures {
            let manager = Arc::new(FakeEndpointManager::failing(error));
            let response = execute_as_system_admin(
                &schema,
                r#"mutation { putEndpointDocuments(documents: ["a", "b"]) { index accepted reason } }"#,
                &manager,
            )
            .await;
            assert_eq!(response.data, Value::Null);
            assert_eq!(codes(&response), [code.map(Value::from)]);
        }
    }

    #[tokio::test]
    async fn a_wrong_number_of_document_outcomes_fails_the_call() {
        let schema = TestSchema::new().await;
        let manager = Arc::new(FakeEndpointManager::with_outcomes(vec![
            EndpointDocumentOutcome::Accepted,
        ]));
        let response = execute_as_system_admin(
            &schema,
            r#"mutation { putEndpointDocuments(documents: ["a", "b"]) { index accepted reason } }"#,
            &manager,
        )
        .await;
        assert_eq!(response.data, Value::Null);
        assert_eq!(codes(&response), [None]);
    }

    #[tokio::test]
    async fn every_resolution_reaches_the_manager() {
        let schema = TestSchema::new().await;
        for (input, resolution) in [
            (
                r#"{ approve: "r.e.s" }"#,
                EndpointEnrollmentResolution::Approve("r.e.s".to_string()),
            ),
            (
                r#"{ pending: "license_pending" }"#,
                EndpointEnrollmentResolution::Pending("license_pending".to_string()),
            ),
            (
                r#"{ reject: "denied" }"#,
                EndpointEnrollmentResolution::Reject("denied".to_string()),
            ),
        ] {
            let manager = Arc::new(FakeEndpointManager::default());
            let query = format!(
                r#"mutation {{ resolveEndpointEnrollment(spkiHash: "{SPKI_HASH}", attemptId: "{ATTEMPT_ID}", resolution: {input}) }}"#
            );
            let response = execute_as_system_admin(&schema, &query, &manager).await;
            assert!(response.errors.is_empty(), "{input}: {response:?}");
            assert_eq!(
                manager.calls(),
                [Call::ResolveEnrollment(attempt(), resolution)]
            );
        }
    }

    #[tokio::test]
    async fn an_empty_document_list_has_no_results() {
        let schema = TestSchema::new().await;
        let manager = Arc::new(FakeEndpointManager::default());
        let response = execute_as_system_admin(
            &schema,
            r"mutation { putEndpointDocuments(documents: []) { index accepted reason } }",
            &manager,
        )
        .await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(response.data.to_string(), "{putEndpointDocuments: []}");
        assert_eq!(manager.calls(), [Call::PutDocuments(Vec::new())]);
    }

    #[tokio::test]
    async fn malformed_input_is_refused_without_a_manager_call() {
        let schema = TestSchema::new().await;
        let customer = |customer_id: &str, customer_endpoint_id: &str| {
            format!(
                r#"mutation {{ registerEndpointCustomer(customerId: "{customer_id}", customerEndpointId: "{customer_endpoint_id}", keyName: "k", installId: "i", keyset: "h.p.s") }}"#
            )
        };
        let enrollment = |spki_hash: &str, attempt_id: &str, resolution: &str| {
            format!(
                r#"mutation {{ resolveEndpointEnrollment(spkiHash: "{spki_hash}", attemptId: "{attempt_id}", resolution: {resolution}) }}"#
            )
        };
        let approve = r#"{ approve: "r.e.s" }"#;
        let build = |customer_id: &str, selection: &str| {
            format!(
                r#"mutation {{ buildEndpointRulePack(customerId: "{customer_id}", selection: {selection}) {{ size }} }}"#
            )
        };
        let selection = |sources: &str, included: &str, excluded: &str| {
            format!(
                "{{ sources: [{sources}], severityThreshold: HIGH, includedRules: [{included}], excludedRules: [{excluded}] }}"
            )
        };
        let rule =
            |source: &str, rule_id: &str| format!(r#"{{ source: {source}, ruleId: "{rule_id}" }}"#);
        let valid = selection("SIGMA_HQ", "", "");
        let queries = [
            build("x", &valid),
            build("-1", &valid),
            build("4294967296", &valid),
            build("", &valid),
            build("7", &selection("ET_OPEN", "", "")),
            build("7", &selection("SIGMA_HQ, AGENTIC_ATTACK_DETECTIONS", "", "")),
            build("7", &selection("SIGMA_HQ", &rule("ET_OPEN", "r"), "")),
            build("7", &selection("SIGMA_HQ", "", &rule("AGENTIC_ATTACK_DETECTIONS", "r"))),
            build("7", &selection("SIGMA_HQ", &rule("SIGMA_HQ", ""), "")),
            build("7", &selection("SIGMA_HQ", "", &rule("SIGMA_HQ_EMERGING", ""))),
            build("7", &selection("SIGMA_HQ", "", "").replace("HIGH", "SEVERE")),
            customer("x", CUSTOMER_ENDPOINT_ID),
            customer("-1", CUSTOMER_ENDPOINT_ID),
            customer("4294967296", CUSTOMER_ENDPOINT_ID),
            customer("", CUSTOMER_ENDPOINT_ID),
            customer("7", "not-a-uuid"),
            customer("7", "0b5d3c1e-7a4f-4e8b-9c2d-1f3a5b7c9d0"),
            r#"mutation { registerEndpointInstall(installId: "i", recoveryKey: "{}", version: "-1") }"#.to_string(),
            r#"mutation { registerEndpointInstall(installId: "i", recoveryKey: "{}", version: "18446744073709551616") }"#.to_string(),
            r#"mutation { registerEndpointInstall(installId: "i", recoveryKey: "{}", version: "one") }"#.to_string(),
            r#"mutation { setEndpointActiveList(update: "not base64!") }"#.to_string(),
            r#"mutation { setEndpointActiveList(update: "AAEC/w") }"#.to_string(),
            r#"mutation { setEndpointActiveList(update: "AAEC_w==") }"#.to_string(),
            enrollment(&SPKI_HASH[..62], ATTEMPT_ID, approve),
            enrollment(&format!("{SPKI_HASH}00"), ATTEMPT_ID, approve),
            enrollment(&SPKI_HASH.to_uppercase(), ATTEMPT_ID, approve),
            enrollment(&format!("{}zz", &SPKI_HASH[..62]), ATTEMPT_ID, approve),
            enrollment(SPKI_HASH, "not-a-uuid", approve),
            enrollment(SPKI_HASH, ATTEMPT_ID, "{}"),
            enrollment(
                SPKI_HASH,
                ATTEMPT_ID,
                r#"{ approve: "r.e.s", reject: "denied" }"#,
            ),
        ];
        for query in queries {
            let manager = Arc::new(FakeEndpointManager::default());
            let response = execute_as_system_admin(&schema, &query, &manager).await;
            assert!(!response.errors.is_empty(), "{query}");
            assert!(manager.calls().is_empty(), "{query}");
        }

        for source in ["SNORT_COMMUNITY", "YARA_FORGE"] {
            for selection in [
                selection(source, "", ""),
                selection("SIGMA_HQ", &rule(source, "r"), ""),
                selection("SIGMA_HQ", "", &rule(source, "r")),
            ] {
                let manager = Arc::new(FakeEndpointManager::default());
                let response =
                    execute_as_system_admin(&schema, &build("7", &selection), &manager).await;
                assert_eq!(response.errors.len(), 1, "{response:?}");
                assert_eq!(
                    response.errors[0].message,
                    format!("{source} is not a Sigma source")
                );
                assert_eq!(manager.calls(), Vec::<Call>::new());
            }
        }

        // A non-Sigma source is named as the GraphQL value the caller sent.
        let manager = Arc::new(FakeEndpointManager::default());
        let response = execute_as_system_admin(
            &schema,
            &build("7", &selection("ET_OPEN", "", "")),
            &manager,
        )
        .await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
        assert_eq!(response.errors[0].message, "ET_OPEN is not a Sigma source");
    }

    #[test]
    fn spki_hash_decodes_lowercase_hex() {
        assert_eq!(super::parse_spki_hash(SPKI_HASH).unwrap(), spki_hash());
        assert_eq!(
            super::parse_spki_hash(&"f".repeat(64)).unwrap(),
            [0xff_u8; 32]
        );
        assert!(super::parse_spki_hash(&"é".repeat(32)).is_err());
    }

    #[test]
    fn refusal_codes_are_upper_snake_case() {
        for code in [
            "EPOCH_MISMATCH",
            "BAD_SIGNATURE",
            "UNKNOWN_KID",
            "A",
            "E2E_1",
        ] {
            assert_eq!(EndpointRefusalCode::new(code).unwrap().as_str(), code);
        }
        for code in [
            "",
            "epoch_mismatch",
            "EpochMismatch",
            "_EPOCH",
            "EPOCH_",
            "EPOCH__MISMATCH",
            "1EPOCH",
            "EPOCH-MISMATCH",
            "EPOCH MISMATCH",
        ] {
            assert!(EndpointRefusalCode::new(code).is_err(), "{code:?}");
        }
    }

    #[test]
    fn other_review_database_errors_are_internal_failures() {
        let error: EndpointManagerError = SentaEndpointError::DeletionJobExists {
            customer_id: 7,
            state: SentaEndpointDeletionState::InProgress,
        }
        .into();
        assert!(matches!(error, EndpointManagerError::Other(_)), "{error:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mutations_log_the_request_with_the_caller() {
        if CapturedEvents::run_isolated(module_path!(), "mutations_log_the_request_with_the_caller")
        {
            return;
        }
        let schema = TestSchema::new().await;
        let messages = [
            (
                "registerEndpointCustomer",
                "Received a request to register customer 7 for Clumit Endpoint",
            ),
            (
                "registerEndpointInstall",
                "Received a request to register Clumit Endpoint install \"install-1\"",
            ),
            (
                "setEndpointActiveList",
                "Received a request to set the Clumit Endpoint active list",
            ),
            (
                "putEndpointDocuments",
                "Received a request to put 1 Clumit Endpoint documents",
            ),
            (
                "resolveEndpointEnrollment",
                "Received a request to resolve Clumit Endpoint enrollment attempt 6f1e2d3c-4b5a-4987-8a6b-5c4d3e2f1a0b",
            ),
            (
                "submitEndpointCommand",
                "Received a request to submit a Clumit Endpoint command",
            ),
            (
                "buildEndpointRulePack",
                "Received a request to build an endpoint rule pack for customer 7",
            ),
        ];
        for case in cases() {
            let (_, message) = messages
                .iter()
                .find(|(field, _)| *field == case.field)
                .unwrap();
            let manager = Arc::new(FakeEndpointManager::with_outcomes(vec![
                EndpointDocumentOutcome::Accepted,
            ]));
            let (events, _guard) = CapturedEvents::start();
            let response = execute_as_system_admin(&schema, case.query, &manager).await;
            assert!(response.errors.is_empty(), "{}: {:?}", case.field, response);
            assert_eq!(events.messages(), [*message], "{}", case.field);
            events.assert_fields(
                message,
                "an unauthenticated caller",
                Some("SystemAdministrator"),
            );
        }
    }

    #[tokio::test]
    async fn the_default_test_manager_is_not_supported() {
        let schema = TestSchema::new().await;
        for case in cases() {
            let response = schema.execute_as_system_admin(case.query).await;
            assert_eq!(
                codes(&response),
                [Some(Value::from(ENDPOINT_NOT_SUPPORTED))],
                "{}: {:?}",
                case.field,
                response.errors
            );
        }
        let error = crate::graphql::MockEndpointManager
            .customer_endpoint_data_deleted(7)
            .await
            .unwrap_err();
        assert!(
            matches!(error, EndpointManagerError::NotSupported),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_built_rule_pack_is_returned_whole() {
        let schema = TestSchema::new().await;
        let manager = Arc::new(FakeEndpointManager::default());
        let response = execute_as_system_admin(&schema, BUILD_RULE_PACK, &manager).await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(
            manager.calls(),
            [Call::BuildEndpointRulePack(7, selection())]
        );
        assert_eq!(
            response.data.into_json().unwrap(),
            serde_json::json!({ "buildEndpointRulePack": {
                "packSha256": SPKI_HASH,
                "size": u64::MAX.to_string(),
                "ruleCount": "4000",
                "sources": [
                    {
                        "source": "SIGMA_HQ",
                        "sourceVersion": "r2026-12-01",
                        "converterVersion": "1.2.3",
                        "appliedAt": "2023-11-14T22:13:20Z",
                    },
                    {
                        "source": "SIGMA_HQ_EMERGING",
                        "sourceVersion": "e2026-12-02",
                        "converterVersion": "1.2.4",
                        "appliedAt": "2023-11-14T22:13:21Z",
                    },
                ],
                "signatureRevision": (u64::MAX - 1).to_string(),
                "endpointRevision": "12",
            }})
        );
    }

    #[tokio::test]
    async fn every_severity_threshold_decodes() {
        let schema = TestSchema::new().await;
        for (name, severity) in [
            ("INFORMATIONAL", EndpointRuleSeverity::Informational),
            ("LOW", EndpointRuleSeverity::Low),
            ("MEDIUM", EndpointRuleSeverity::Medium),
            ("HIGH", EndpointRuleSeverity::High),
            ("CRITICAL", EndpointRuleSeverity::Critical),
        ] {
            let manager = Arc::new(FakeEndpointManager::default());
            let query = format!(
                r#"mutation {{ buildEndpointRulePack(customerId: "0", selection: {{ sources: [], severityThreshold: {name}, includedRules: [], excludedRules: [] }}) {{ size }} }}"#
            );
            let response = execute_as_system_admin(&schema, &query, &manager).await;
            assert!(response.errors.is_empty(), "{name}: {response:?}");
            assert_eq!(
                manager.calls(),
                [Call::BuildEndpointRulePack(
                    0,
                    EndpointRuleSelection {
                        sources: Vec::new(),
                        severity_threshold: severity,
                        included_rules: Vec::new(),
                        excluded_rules: Vec::new(),
                    }
                )],
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn the_fake_manager_records_customer_endpoint_data_deleted() {
        let manager = FakeEndpointManager::default();
        manager.customer_endpoint_data_deleted(7).await.unwrap();
        assert_eq!(manager.calls(), [Call::CustomerEndpointDataDeleted(7)]);
    }

    /// Stores a pending enrollment attempt of `customer_id` under the key of
    /// [`attempt`].
    fn put_attempt(store: &review_database::Store, customer_id: u32) {
        store
            .senta_endpoint_enrollment_attempt_map()
            .insert(&review_database::SentaEndpointEnrollmentAttempt {
                spki_hash: spki_hash(),
                attempt_id: Uuid::parse_str(ATTEMPT_ID).unwrap(),
                customer_id,
                request: vec![1],
                source_address: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                received_at: 1,
                result: review_database::SentaEndpointEnrollmentResult::Pending {
                    reason: "awaiting_approval".to_string(),
                },
            })
            .unwrap();
    }

    fn resolution_query(resolution: &str) -> String {
        format!(
            r#"mutation {{ resolveEndpointEnrollment(spkiHash: "{SPKI_HASH}", attemptId: "{ATTEMPT_ID}", resolution: {{ {resolution}: "tag" }}) }}"#
        )
    }

    #[tokio::test]
    async fn a_customer_with_a_deletion_job_gets_no_new_endpoint() {
        type PutJob = fn(&review_database::Store, u32, &[&str]);
        let jobs: [(&str, PutJob, &str, &str); 3] = [
            (
                "in progress",
                put_running_job,
                CUSTOMER_DELETION_IN_PROGRESS,
                "the data deletion of customer 7 is unfinished",
            ),
            (
                "failed",
                put_stopped_job,
                CUSTOMER_DELETION_IN_PROGRESS,
                "the data deletion of customer 7 is unfinished",
            ),
            (
                "succeeded",
                put_completed_job,
                CUSTOMER_DATA_ALREADY_DELETED,
                "the data of customer 7 was already deleted",
            ),
        ];
        let writes: Vec<String> = cases()
            .into_iter()
            .filter(|case| {
                [
                    "registerEndpointCustomer",
                    "resolveEndpointEnrollment",
                    "buildEndpointRulePack",
                ]
                .contains(&case.field)
            })
            .map(|case| case.query.to_string())
            .collect();
        assert_eq!(writes.len(), 3);
        for (job, put_job, code, message) in jobs {
            let schema = TestSchema::new().await;
            put_job(&schema.store(), 7, &["a.example.com"]);
            put_attempt(&schema.store(), 7);
            for query in &writes {
                let manager = Arc::new(FakeEndpointManager::default());
                let response = execute_as_system_admin(&schema, query, &manager).await;
                assert_eq!(
                    codes(&response),
                    [Some(Value::from(code))],
                    "{job}: {query}"
                );
                assert_eq!(response.errors[0].message, message, "{job}: {query}");
                assert!(manager.calls().is_empty(), "{job}: {query}");
            }
            // Leaving the attempt pending or rejecting it adds no endpoint.
            for (resolution, expected) in [
                (
                    "pending",
                    EndpointEnrollmentResolution::Pending("tag".to_string()),
                ),
                (
                    "reject",
                    EndpointEnrollmentResolution::Reject("tag".to_string()),
                ),
            ] {
                let manager = Arc::new(FakeEndpointManager::default());
                let response =
                    execute_as_system_admin(&schema, &resolution_query(resolution), &manager).await;
                assert!(response.errors.is_empty(), "{job}: {response:?}");
                assert_eq!(
                    manager.calls(),
                    [Call::ResolveEnrollment(attempt(), expected)],
                    "{job}"
                );
            }
        }
    }

    #[tokio::test]
    async fn only_the_customer_with_the_job_is_refused() {
        let schema = TestSchema::new().await;
        // Customer 7, of the attempt and of the registration, has no job.
        put_running_job(&schema.store(), 8, &["a.example.com"]);
        put_attempt(&schema.store(), 7);
        for case in cases().into_iter().filter(|case| {
            [
                "registerEndpointCustomer",
                "resolveEndpointEnrollment",
                "buildEndpointRulePack",
            ]
            .contains(&case.field)
        }) {
            let manager = Arc::new(FakeEndpointManager::default());
            let response = execute_as_system_admin(&schema, case.query, &manager).await;
            assert!(response.errors.is_empty(), "{}: {response:?}", case.field);
            assert_eq!(manager.calls(), [case.call], "{}", case.field);
        }
    }

    #[tokio::test]
    async fn an_approval_of_an_attempt_with_no_row_reaches_the_manager() {
        let schema = TestSchema::new().await;
        put_running_job(&schema.store(), 7, &["a.example.com"]);
        let manager = Arc::new(FakeEndpointManager::default());
        let response =
            execute_as_system_admin(&schema, &resolution_query("approve"), &manager).await;
        assert!(response.errors.is_empty(), "{response:?}");
        assert_eq!(
            manager.calls(),
            [Call::ResolveEnrollment(
                attempt(),
                EndpointEnrollmentResolution::Approve("tag".to_string())
            )]
        );
    }

    mod shell_tests {
        use std::sync::Arc;

        use futures::StreamExt as _;
        use serde_json::json;

        use super::super::{SHELL_ENDPOINT_OFFLINE, SHELL_RELAY_OVERFLOW, SHELL_SESSION_UNKNOWN};
        use super::*;
        use crate::graphql::{RoleGuard, TestSchema};

        const SESSION: &str = "00000000-0000-0000-0000-000000000001";
        const SEND: &str = r#"mutation { sendEndpointShellFrames(sessionId: "00000000-0000-0000-0000-000000000001", frames: ["AP8=", "AQ=="]) }"#;
        const SUBSCRIBE: &str = r#"subscription { endpointShellSession(sessionId: "00000000-0000-0000-0000-000000000001") { __typename ... on EndpointShellOpenResult { commandId result } ... on EndpointShellFrames { frames } ... on EndpointShellClosed { reason statement } } }"#;

        async fn subscription(
            schema: &TestSchema,
            query: &str,
            manager: Arc<FakeEndpointManager>,
        ) -> Vec<async_graphql::Response> {
            let shared: SharedEndpointManager = manager;
            let request = schema
                .request_with_context(
                    query.into(),
                    RoleGuard::Role(Role::SystemAdministrator),
                    None,
                )
                .data(shared);
            schema.schema.execute_stream(request).collect().await
        }

        #[tokio::test(flavor = "current_thread")]
        async fn shell_logging_records_only_subscription_acceptance() {
            if CapturedEvents::run_isolated(
                module_path!(),
                "shell_logging_records_only_subscription_acceptance",
            ) {
                return;
            }
            let schema = TestSchema::new().await;
            let manager = Arc::new(FakeEndpointManager::default());
            let (events, _guard) = CapturedEvents::start();
            let response = execute_as_system_admin(&schema, SEND, &manager).await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert!(events.messages().is_empty(), "unexpected audit log");
            *manager.shell_events.lock().unwrap() = vec![
                Ok(EndpointShellEvent::OpenResult {
                    command_id: Uuid::nil(),
                    result: b"secret-result".to_vec(),
                }),
                Ok(EndpointShellEvent::Frames(vec![b"secret-frame".to_vec()])),
                Ok(EndpointShellEvent::Closed {
                    reason: "secret-reason".into(),
                    statement: "secret-statement".into(),
                }),
            ];
            assert_eq!(subscription(&schema, SUBSCRIBE, manager).await.len(), 3);
            let message = format!(
                "Received a request to subscribe to Clumit Endpoint shell session {SESSION}"
            );
            assert_eq!(events.messages(), [message.as_str()]);
            events.assert_fields(
                &message,
                "an unauthenticated caller",
                Some("SystemAdministrator"),
            );
            assert!(!events.rendered().contains("secret"));
        }

        #[tokio::test]
        async fn shell_operations_require_system_administrator() {
            let schema = TestSchema::new().await;
            for role in [
                None,
                Some(Role::SecurityAdministrator),
                Some(Role::SecurityManager),
                Some(Role::SecurityMonitor),
            ] {
                for query in [SEND, SUBSCRIBE] {
                    let manager = Arc::new(FakeEndpointManager::default());
                    let shared: SharedEndpointManager = manager.clone();
                    let mut request = async_graphql::Request::new(query).data(shared);
                    if let Some(role) = role {
                        request = request.data(RoleGuard::Role(role));
                    }
                    let responses: Vec<_> = schema.schema.execute_stream(request).collect().await;
                    assert_eq!(responses.len(), 1);
                    assert!(!responses[0].errors.is_empty(), "{responses:?}");
                    assert!(manager.calls().is_empty(), "unexpected manager call");
                }
            }
        }

        #[tokio::test]
        async fn shell_events_preserve_order_batches_and_closed_only_streams() {
            let schema = TestSchema::new().await;
            let close = EndpointShellEvent::Closed {
                reason: "done".into(),
                statement: "opaque.jws.text".into(),
            };
            for closed_only in [false, true] {
                let manager = Arc::new(FakeEndpointManager::default());
                let mut events = vec![Ok(close.clone())];
                if !closed_only {
                    events = vec![
                        Ok(EndpointShellEvent::OpenResult {
                            command_id: Uuid::nil(),
                            result: vec![0, 255],
                        }),
                        Ok(EndpointShellEvent::Frames(vec![vec![1], vec![2, 255]])),
                        Ok(EndpointShellEvent::Frames(vec![vec![3]])),
                        Ok(close.clone()),
                    ];
                }
                *manager.shell_events.lock().unwrap() = events;
                let responses = subscription(&schema, SUBSCRIBE, manager.clone()).await;
                let mut expected = vec![
                    json!({"endpointShellSession": {"__typename": "EndpointShellClosed", "reason": "done", "statement": "opaque.jws.text"}}),
                ];
                if !closed_only {
                    expected.splice(0..0, [
                    json!({"endpointShellSession": {"__typename": "EndpointShellOpenResult", "commandId": Uuid::nil().to_string(), "result": "AP8="}}),
                    json!({"endpointShellSession": {"__typename": "EndpointShellFrames", "frames": ["AQ==", "Av8="]}}),
                    json!({"endpointShellSession": {"__typename": "EndpointShellFrames", "frames": ["Aw=="]}}),
                ]);
                }
                assert_eq!(responses.len(), expected.len());
                for (response, expected) in responses.into_iter().zip(expected) {
                    assert!(response.errors.is_empty(), "{response:?}");
                    assert_eq!(response.data.into_json().unwrap(), expected);
                }
                assert_eq!(
                    manager.calls(),
                    [Call::SubscribeShell(Uuid::parse_str(SESSION).unwrap())]
                );
            }
            assert_eq!(
                subscription(&schema, SUBSCRIBE, Arc::new(FakeEndpointManager::default()))
                    .await
                    .len(),
                0
            );
        }

        #[tokio::test]
        async fn shell_stream_errors_end_the_subscription() {
            let schema = TestSchema::new().await;
            for (factory, code) in [
                (
                    (|| EndpointManagerError::ShellRelayOverflow) as fn() -> EndpointManagerError,
                    Some(SHELL_RELAY_OVERFLOW),
                ),
                (
                    || EndpointManagerError::NotSupported,
                    Some(ENDPOINT_NOT_SUPPORTED),
                ),
                (
                    || {
                        EndpointRefusal::Code(EndpointRefusalCode::new("SCHEMA_ERROR").unwrap())
                            .into()
                    },
                    Some("SCHEMA_ERROR"),
                ),
                (
                    || EndpointManagerError::Other(anyhow::anyhow!("internal")),
                    None,
                ),
            ] {
                for first_item_is_error in [false, true] {
                    let manager = Arc::new(FakeEndpointManager::default());
                    let mut events = vec![
                        Err(factory()),
                        Ok(EndpointShellEvent::Frames(vec![vec![1]])),
                    ];
                    if !first_item_is_error {
                        events.insert(0, Ok(EndpointShellEvent::Frames(vec![vec![0]])));
                    }
                    *manager.shell_events.lock().unwrap() = events;
                    let responses = subscription(&schema, SUBSCRIBE, manager).await;
                    let error_index = usize::from(!first_item_is_error);
                    assert_eq!(responses.len(), error_index + 1);
                    if !first_item_is_error {
                        assert!(responses[0].errors.is_empty(), "{responses:?}");
                    }
                    assert_eq!(codes(&responses[error_index]), [code.map(Value::from)]);
                }
            }
        }

        #[tokio::test]
        async fn shell_internal_call_failures_have_no_error_code() {
            let schema = TestSchema::new().await;
            for query in [SEND, SUBSCRIBE] {
                let manager = Arc::new(FakeEndpointManager::failing(|| {
                    EndpointManagerError::Other(anyhow::anyhow!("internal"))
                }));
                let responses = subscription(&schema, query, manager.clone()).await;
                assert_eq!(responses.len(), 1);
                assert_eq!(codes(&responses[0]), [None]);
                assert_fixed_answer(&responses[0].errors);
                assert_eq!(manager.calls().len(), 1);
            }
        }

        #[tokio::test]
        async fn send_decodes_frames_in_order_and_invalid_arguments_never_call_manager() {
            let schema = TestSchema::new().await;
            let manager = Arc::new(FakeEndpointManager::default());
            let response = execute_as_system_admin(&schema, SEND, &manager).await;
            assert!(response.errors.is_empty(), "{response:?}");
            assert_eq!(
                response.data,
                async_graphql::value!({"sendEndpointShellFrames": true})
            );
            assert_eq!(
                manager.calls(),
                [Call::SendShell(
                    Uuid::parse_str(SESSION).unwrap(),
                    vec![vec![0, 255], vec![1]]
                )]
            );
            for frames in ["[]", r#"["AQ==", "bad!"]"#, r#"["AQ"]"#, r#"["_w=="]"#] {
                let manager = Arc::new(FakeEndpointManager::default());
                let query = format!(
                    r#"mutation {{ sendEndpointShellFrames(sessionId: "{SESSION}", frames: {frames}) }}"#
                );
                let response = execute_as_system_admin(&schema, &query, &manager).await;
                assert!(!response.errors.is_empty(), "{response:?}");
                assert!(manager.calls().is_empty(), "unexpected manager call");
            }
            for query in [SEND, SUBSCRIBE] {
                let manager = Arc::new(FakeEndpointManager::default());
                let query = query.replace(SESSION, "not-a-uuid");
                let shared: SharedEndpointManager = manager.clone();
                let request = schema
                    .request_with_context(
                        query.into(),
                        RoleGuard::Role(Role::SystemAdministrator),
                        None,
                    )
                    .data(shared);
                let responses: Vec<_> = schema.schema.execute_stream(request).collect().await;
                assert_eq!(responses.len(), 1);
                assert!(!responses[0].errors.is_empty(), "{responses:?}");
                assert!(manager.calls().is_empty(), "unexpected manager call");
            }
        }

        #[tokio::test]
        async fn shell_call_errors_use_endpoint_error_codes() {
            let schema = TestSchema::new().await;
            for (factory, code) in [
                (
                    (|| EndpointManagerError::ShellSessionUnknown) as fn() -> EndpointManagerError,
                    SHELL_SESSION_UNKNOWN,
                ),
                (
                    || EndpointManagerError::ShellEndpointOffline,
                    SHELL_ENDPOINT_OFFLINE,
                ),
                (
                    || EndpointManagerError::ShellRelayOverflow,
                    SHELL_RELAY_OVERFLOW,
                ),
                (
                    || EndpointManagerError::NotSupported,
                    ENDPOINT_NOT_SUPPORTED,
                ),
                (
                    || {
                        EndpointRefusal::Code(
                            crate::backend::EndpointRefusalCode::new("SCHEMA_ERROR").unwrap(),
                        )
                        .into()
                    },
                    "SCHEMA_ERROR",
                ),
            ] {
                for query in [SEND, SUBSCRIBE] {
                    let manager = Arc::new(FakeEndpointManager::failing(factory));
                    let shared: SharedEndpointManager = manager;
                    let request = schema
                        .request_with_context(
                            query.into(),
                            RoleGuard::Role(Role::SystemAdministrator),
                            None,
                        )
                        .data(shared);
                    let responses: Vec<_> = schema.schema.execute_stream(request).collect().await;
                    assert_eq!(responses.len(), 1);
                    assert_eq!(codes(&responses[0]), [Some(Value::from(code))]);
                }
            }
        }

        #[test]
        fn shell_event_debug_redacts_payloads() {
            let events = [
                EndpointShellEvent::OpenResult {
                    command_id: Uuid::nil(),
                    result: b"secret-result".to_vec(),
                },
                EndpointShellEvent::Frames(vec![b"secret-frame".to_vec()]),
                EndpointShellEvent::Closed {
                    reason: "secret-reason".into(),
                    statement: "secret-statement".into(),
                },
            ];
            for event in events {
                let debug = format!("{event:?}");
                assert!(!debug.contains("secret"));
                assert!(!debug.contains("115, 101"));
            }
        }
    }
}
