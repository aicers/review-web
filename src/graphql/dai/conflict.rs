//! The identifier conflicts of a customer's devices and their states.
//!
//! No error and no log line here holds the name of a device or the value of
//! an identifier.

use async_graphql::{
    Context, Enum, Object, Result, StringNumber,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use review_database::{DaiConflictKey, DaiDeviceError};

use super::device::{DaiIdentifierKind, DaiTotalCount, PageRequest};
use super::name::{DaiDeviceRef, GoneDevices};
use super::{accessible_customer, coded, dai_refusal, request_time, timestamp, writable_customer};
use crate::graphql::customer_network::stale_version;
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// The refusal code of an id that names no conflict of the customer.
const UNKNOWN_DAI_CONFLICT: &str = "UNKNOWN_DAI_CONFLICT";

/// What an operator made of an identifier conflict.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiConflictState")]
enum DaiConflictState {
    /// Nobody has looked at it, or a device joined it since. It lowers the
    /// certainty of the resolve answers that name the holder of the
    /// identifier.
    Open,
    /// An operator considers it a real conflict. It still lowers the
    /// certainty of resolve answers. A device that joins later sets it back
    /// to `OPEN`.
    Acknowledged,
    /// An operator considers its cause normal. It no longer lowers the
    /// certainty of resolve answers. A device that joins later sets it back
    /// to `OPEN`.
    Dismissed,
}

#[derive(Default)]
pub(super) struct DaiConflictQuery;

#[Object]
impl DaiConflictQuery {
    /// The customer's identifier conflicts, the latest `lastSeen` first.
    ///
    /// A conflict arises when a device claims an identifier that another one
    /// holds, or when two endpoints in use at the same time have the same
    /// hardware identifier, as those of a cloned host do. The holder keeps the
    /// identifier.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_conflicts(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(
            desc = "The states to return; left out or null, every state, and empty, no conflict."
        )]
        states: Option<Vec<DaiConflictState>>,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiConflict, DaiTotalCount, EmptyFields>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let states: Option<Vec<review_database::DaiConflictState>> =
            states.map(|states| states.into_iter().map(Into::into).collect());
        let now = request_time(ctx)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(conflict_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let asked = request.with_key(from);
                let (page, gone) = GoneDevices::read_with(
                    &store,
                    customer_id,
                    || {
                        store
                            .dai_conflicts(customer_id, states.as_deref(), &asked, now)
                            .map_err(dai_refusal)
                    },
                    |page| {
                        page.rows
                            .iter()
                            .flat_map(|conflict| &conflict.devices)
                            .collect()
                    },
                )?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |conflict| conflict_cursor(&conflict.key()),
                    |conflict| DaiConflict::new(conflict, &gone),
                ))
            },
        )
        .await
    }
}

/// Returns the cursor of the conflict at `key`.
fn conflict_cursor(key: &DaiConflictKey) -> Vec<u8> {
    serde_json::to_vec(&(key.last_seen, key.id.to_string()))
        .expect("a pair of a number and a text serializes")
}

/// Returns the position a conflict cursor holds.
fn conflict_key(cursor: &[u8]) -> Result<DaiConflictKey> {
    let (last_seen, id): (i64, String) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    let id = id.parse().map_err(|_| "invalid cursor")?;
    Ok(DaiConflictKey { last_seen, id })
}

#[derive(Default)]
pub(super) struct DaiConflictMutation;

#[Object]
impl DaiConflictMutation {
    /// Sets the state of the identifier conflict `conflictId`, given the
    /// `version` the caller read, and returns `true`, also if the conflict
    /// has that state already.
    ///
    /// Any of the three states can be set from any other. `ACKNOWLEDGED` says
    /// that the conflict is real, and `DISMISSED` that its cause is normal; a
    /// dismissed conflict no longer lowers the certainty of resolve answers.
    /// A device that joins the conflict later sets either back to `OPEN`.
    ///
    /// A `version` other than the stored one, as after a device joined, is
    /// refused with `STALE_VERSION`, whose `storedVersion` extension holds
    /// the stored version. An id that names no conflict of the customer, a
    /// malformed one included, is refused with `UNKNOWN_DAI_CONFLICT`.
    /// Refusals change nothing.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn set_dai_conflict_state(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        conflict_id: ID,
        #[graphql(desc = "The version of the conflict the caller read.")] version: StringNumber<
            u64,
        >,
        state: DaiConflictState,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let conflict = conflict_id.trim().parse().map_err(|_| unknown_conflict())?;
        store
            .set_dai_conflict_state(customer_id, conflict, version.0, state.into())
            .map_err(dai_refusal)?;
        Ok(true)
    }
}

/// Returns the refusal of an id that names no conflict of the customer.
fn unknown_conflict() -> async_graphql::Error {
    coded(
        "the customer has no conflict with this id".to_string(),
        UNKNOWN_DAI_CONFLICT,
    )
}

/// Returns the error of `refusal` if it is one of a write of a conflict.
pub(super) fn conflict_refusal(refusal: &DaiDeviceError) -> Option<async_graphql::Error> {
    match refusal {
        DaiDeviceError::UnknownConflict { .. } => Some(unknown_conflict()),
        DaiDeviceError::StaleConflictVersion { stored } => Some(stale_version(*stored)),
        _ => None,
    }
}

/// A conflict, with its devices as they are now.
struct DaiConflict {
    inner: review_database::DaiConflict,
    devices: Vec<DaiDeviceRef>,
}

impl DaiConflict {
    /// Returns the conflict `inner`, of whose devices `gone` tells which no
    /// longer exist.
    fn new(mut inner: review_database::DaiConflict, gone: &GoneDevices) -> Self {
        let devices = std::mem::take(&mut inner.devices)
            .into_iter()
            .map(|device| gone.reference(device))
            .collect();
        Self { inner, devices }
    }
}

/// An identifier several devices claim.
#[Object]
impl DaiConflict {
    /// The conflict id. One that arises over the same identifier after this
    /// one was deleted has another.
    async fn id(&self) -> ID {
        ID(self.inner.id.to_string())
    }

    /// Raised by each change of the devices or the state; the version
    /// `setDaiConflictState` takes.
    async fn version(&self) -> StringNumber<u64> {
        StringNumber(self.inner.version)
    }

    /// The kind of the identifier.
    async fn identifier_kind(&self) -> DaiIdentifierKind {
        self.inner.identifier.kind.into()
    }

    /// The value in dispute, in the form its kind describes.
    async fn identifier_value(&self) -> &str {
        &self.inner.identifier.value
    }

    /// The device that holds the identifier and every device that claimed
    /// it, as they are now. For a `MACHINE_ID_HASH` or `SMBIOS`, the devices of
    /// the endpoints that share it: only one if an operator put these
    /// endpoints on one device.
    async fn devices(&self) -> &[DaiDeviceRef] {
        &self.devices
    }

    /// The earliest time an observation or an endpoint's report showed the
    /// conflict.
    async fn first_seen(&self) -> Timestamp {
        timestamp(self.inner.first_seen)
    }

    /// The latest time an observation or an endpoint's report showed the
    /// conflict.
    async fn last_seen(&self) -> Timestamp {
        timestamp(self.inner.last_seen)
    }

    async fn state(&self) -> DaiConflictState {
        self.inner.state.into()
    }

    /// When the state was last set, by an operator or by a device that made
    /// or joined the conflict.
    async fn state_time(&self) -> Timestamp {
        timestamp(self.inner.state_time)
    }
}

#[cfg(test)]
mod tests {
    use super::{DaiConflictKey, conflict_cursor, conflict_key};

    #[test]
    fn a_cursor_gives_its_position_back_and_another_text_is_refused() {
        for last_seen in [i64::MIN, 0, i64::MAX] {
            let key = DaiConflictKey {
                last_seen,
                id: uuid::Uuid::from_u128(7),
            };
            assert_eq!(conflict_key(&conflict_cursor(&key)).unwrap(), key);
        }
        for cursor in ["", "7", "[7]", r#"[7,"x"]"#, r#"["7","x"]"#] {
            let error = conflict_key(cursor.as_bytes()).unwrap_err();
            assert_eq!(error.message, "invalid cursor");
        }
    }
}
