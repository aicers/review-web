//! The duplicate candidates of each customer: the pairs of devices that may
//! be the same one, and their dismissal.
//!
//! The embedding application searches for the pairs; nothing here does.
//!
//! No error and no log line here holds the name of a device or the value of
//! an identifier.

use std::{cmp::Reverse, collections::BTreeSet};

use async_graphql::{
    Context, Enum, Object, Result, SimpleObject,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use review_database as db;
use serde::Deserialize;
use uuid::Uuid;

use super::device::{DaiIdentifierKind, DaiNameEntry, DaiTotalCount, PageRequest, cursor_text};
use super::fingerprint::DaiDhcpFingerprintValue;
use super::name::{DaiDeviceRef, GoneDevices};
use super::{
    accessible_customer, dai_refusal, parse_device_id, request_time, timestamp, writable_customer,
};
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// Whether an operator dismissed a duplicate candidate.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiDuplicateCandidateState")]
enum DaiDuplicateCandidateState {
    /// Waits for an operator to merge the devices or to dismiss the pair.
    Open,
    /// An operator judged the devices to be two.
    Dismissed,
}

/// What suggests that two devices are the same one.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiDuplicateEvidence")]
enum DaiDuplicateEvidence {
    /// Both devices have the same name from DHCP, mDNS or NBNS, ignoring case
    /// and a trailing `.local` of an mDNS name, that at most three devices of
    /// the customer have, and their OS families do not differ.
    SameName,
    /// The two also have the same DHCP fingerprint. Only given in addition to
    /// `SAME_NAME`.
    SameFingerprint,
}

#[derive(Default)]
pub(super) struct DaiDuplicateQuery;

#[Object]
impl DaiDuplicateQuery {
    /// The customer's duplicate candidates: pairs of devices that may be the
    /// same one, such as a device that changed its network card. Latest
    /// `firstRaised` first, then by the device ids. Dismissed pairs are
    /// listed only with `includeDismissed`.
    ///
    /// Pages go forward only, with at most 100 pairs each. A cursor stays
    /// valid when its pair is dismissed or gone.
    ///
    /// The pairs are searched for about once a day, and at most 1,000 open
    /// ones are kept per customer. Devices are never merged automatically:
    /// merge the two with `mergeDaiDevices`, or dismiss the pair with
    /// `dismissDaiDuplicateCandidate`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_duplicate_candidates(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(default = false)] include_dismissed: bool,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiDuplicateCandidate, DaiTotalCount, EmptyFields>>
    {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(page_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let asked = request.with_key(from);
                let (page, gone) = GoneDevices::read_with(
                    &store,
                    customer_id,
                    || {
                        store
                            .dai_duplicate_candidates(customer_id, include_dismissed, &asked, now)
                            .map_err(dai_refusal)
                    },
                    |page| {
                        page.rows
                            .iter()
                            .flat_map(|pair| [&pair.first.device, &pair.second.device])
                            .collect()
                    },
                )?;
                Ok::<_, async_graphql::Error>(
                    request
                        .connection(page, cursor, |pair| DaiDuplicateCandidate::new(pair, &gone)),
                )
            },
        )
        .await
    }
}

#[derive(Default)]
pub(super) struct DaiDuplicateMutation;

#[Object]
impl DaiDuplicateMutation {
    /// Dismisses the customer's duplicate candidate of the two devices
    /// `deviceIds`, and returns `true`. Dismissing a dismissed pair changes
    /// nothing, its `dismissedAt` included.
    ///
    /// The ids are given in any order, and old ids are followed to the
    /// current devices. A dismissed pair cannot be reopened, and is not
    /// raised again for 365 days.
    ///
    /// Two devices that are no pair, and two ids of one device, are refused
    /// with `UNKNOWN_DAI_DUPLICATE_CANDIDATE`; an id that is unknown or of
    /// another customer's device is in no pair. Refused with
    /// `CUSTOMER_DELETION_IN_PROGRESS` during customer data deletion.
    /// Refusals write nothing.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn dismiss_dai_duplicate_candidate(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(desc = "The ids of the two devices, exactly two.")] device_ids: Vec<ID>,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let [first, second] = device_ids.as_slice() else {
            return Err(format!("deviceIds takes exactly 2 ids, not {}", device_ids.len()).into());
        };
        let first = parse_id(first, 0)?;
        let second = parse_id(second, 1)?;
        let now = request_time(ctx)?;
        store
            .dismiss_dai_duplicate_candidate(customer_id, first, second, now)
            .map_err(dai_refusal)?;
        Ok(true)
    }
}

/// Parses the id at `index` of the ids to dismiss.
///
/// The error does not repeat the text, which may be a name or an identifier
/// given by mistake.
fn parse_id(id: &str, index: usize) -> Result<Uuid> {
    parse_device_id(id).map_err(|_| format!("deviceIds[{index}] is not a device id").into())
}

/// Returns the cursor of `pair`.
fn cursor(pair: &db::DaiDuplicateCandidate) -> Vec<u8> {
    let (first, second) = (pair.first.device.device, pair.second.device.device);
    format!("{}/{first}/{second}", pair.first_raised).into_bytes()
}

/// Returns the place in the list of pairs a cursor holds.
fn page_key(cursor: &[u8]) -> Result<db::DaiDuplicateCandidatePageKey> {
    let invalid = "invalid cursor";
    let (first_raised, devices) = cursor_text(cursor)?.split_once('/').ok_or(invalid)?;
    let (first, second) = devices.split_once('/').ok_or(invalid)?;
    Ok((
        Reverse(first_raised.parse().map_err(|_| invalid)?),
        first.parse().map_err(|_| invalid)?,
        second.parse().map_err(|_| invalid)?,
    ))
}

/// Two devices of a customer that may be the same one.
struct DaiDuplicateCandidate {
    first: DaiDuplicateDevice,
    second: DaiDuplicateDevice,
    evidence: BTreeSet<db::DaiDuplicateEvidence>,
    first_raised: i64,
    state: db::DaiDuplicateCandidateState,
    dismissed_at: Option<i64>,
    shared_names: Vec<DaiDuplicateSharedName>,
    shared_fingerprints: Vec<db::DaiSharedFingerprint>,
    seen_together: bool,
}

impl DaiDuplicateCandidate {
    /// Returns the pair `inner`, of whose devices `gone` tells which no longer
    /// exist.
    fn new(inner: db::DaiDuplicateCandidate, gone: &GoneDevices) -> Self {
        Self {
            first: DaiDuplicateDevice::new(inner.first, gone),
            second: DaiDuplicateDevice::new(inner.second, gone),
            evidence: inner.evidence,
            first_raised: inner.first_raised,
            state: inner.state,
            dismissed_at: inner.dismissed_at,
            shared_names: inner
                .shared_names
                .into_iter()
                .map(DaiDuplicateSharedName)
                .collect(),
            shared_fingerprints: inner.shared_fingerprints,
            seen_together: inner.seen_together,
        }
    }
}

/// Two devices of a customer that may be the same one.
///
/// `evidence` is as of the last daily search for pairs. The names, the
/// fingerprints, the identifiers and `seenTogether` are as of the request, so
/// a listed pair may have nothing in common any more.
#[Object]
impl DaiDuplicateCandidate {
    /// The device with the smaller id.
    async fn first(&self) -> &DaiDuplicateDevice {
        &self.first
    }

    /// The device with the larger id.
    async fn second(&self) -> &DaiDuplicateDevice {
        &self.second
    }

    /// What suggested the pair at the last daily search, in the order of
    /// `DaiDuplicateEvidence`.
    async fn evidence(&self) -> Vec<DaiDuplicateEvidence> {
        self.evidence.iter().copied().map(Into::into).collect()
    }

    /// The time of the search that first found the pair.
    async fn first_raised(&self) -> Timestamp {
        timestamp(self.first_raised)
    }

    async fn state(&self) -> DaiDuplicateCandidateState {
        self.state.into()
    }

    /// The time of the first dismissal; null for an open pair.
    async fn dismissed_at(&self) -> Option<Timestamp> {
        self.dismissed_at.map(timestamp)
    }

    /// The names from DHCP, mDNS and NBNS that both devices have, ignoring
    /// case and a trailing `.local` of an mDNS name. Names that more than
    /// three devices have are listed too.
    async fn shared_names(&self) -> &[DaiDuplicateSharedName] {
        &self.shared_names
    }

    /// The DHCP fingerprints both devices have.
    async fn shared_dhcp_fingerprints(&self) -> Result<Vec<DaiDhcpFingerprintValue>> {
        self.shared_fingerprints
            .iter()
            .map(|shared| {
                DaiDhcpFingerprintValue::deserialize(&shared.fingerprint).map_err(|_| {
                    // The message does not repeat the value.
                    "a stored fingerprint value does not have the form of its kind".into()
                })
            })
            .collect()
    }

    /// Whether both devices were in use at the same time at some moment of
    /// the last 30 days. Two devices seen together are different devices, or
    /// one device with two network cards.
    async fn seen_together(&self) -> bool {
        self.seen_together
    }
}

/// A device of a duplicate candidate.
#[derive(SimpleObject)]
struct DaiDuplicateDevice {
    device: DaiDeviceRef,
    /// The strong identifiers the device holds now: its MACs, machine
    /// accounts and operator asset id, in the order they were added.
    identifiers: Vec<DaiDuplicateIdentifier>,
}

impl DaiDuplicateDevice {
    fn new(inner: db::DaiDuplicateDevice, gone: &GoneDevices) -> Self {
        Self {
            device: gone.reference(inner.device),
            identifiers: DaiDuplicateIdentifier::list(inner.identifiers),
        }
    }
}

/// A strong identifier of a device of a duplicate candidate.
#[derive(SimpleObject)]
struct DaiDuplicateIdentifier {
    kind: DaiIdentifierKind,
    /// The value, in the form its kind describes.
    value: String,
}

impl DaiDuplicateIdentifier {
    /// Returns those of `identifiers` whose kind the API has, in their order.
    fn list(identifiers: impl IntoIterator<Item = db::DaiIdentifier>) -> Vec<Self> {
        identifiers
            .into_iter()
            .filter_map(|identifier| {
                Some(Self {
                    kind: identifier.kind.try_into().ok()?,
                    value: identifier.value,
                })
            })
            .collect()
    }
}

/// A name both devices of a duplicate candidate have.
struct DaiDuplicateSharedName(db::DaiSharedName);

/// A name both devices of a duplicate candidate have, with each spelling,
/// source and last seen time it has on either of them.
#[Object]
impl DaiDuplicateSharedName {
    /// The names of the candidate's `first` device that count as this one.
    async fn first(&self) -> Vec<DaiNameEntry<'_>> {
        self.0.first.iter().map(DaiNameEntry::new).collect()
    }

    /// The names of the candidate's `second` device that count as this one.
    async fn second(&self) -> Vec<DaiNameEntry<'_>> {
        self.0.second.iter().map(DaiNameEntry::new).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_of_endpoints_are_left_out() {
        use review_database::DaiIdentifierKind as Kind;
        let identifiers = [
            Kind::EndpointId,
            Kind::Mac,
            Kind::MachineIdHash,
            Kind::OperatorAssetId,
            Kind::Smbios,
            Kind::MachineAccount,
        ]
        .map(|kind| db::DaiIdentifier {
            kind,
            value: format!("{kind:?}"),
        });
        let listed = DaiDuplicateIdentifier::list(identifiers);
        let values: Vec<&str> = listed
            .iter()
            .map(|identifier| identifier.value.as_str())
            .collect();
        assert_eq!(values, ["Mac", "OperatorAssetId", "MachineAccount"]);
    }
}
