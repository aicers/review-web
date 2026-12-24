//! The change history of an account: its privilege, its kind, its names and
//! the accounts merged into it.
//!
//! No error and no log line here holds the name of an account or a SID.

use async_graphql::{
    Context, Enum, Object, Result, SimpleObject,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use review_database::{self as db, DaiAccountChangeKey};

use super::account::{DaiAccountKind, parse_account_id};
use super::device::{DaiTotalCount, PageRequest, empty_page};
use super::name::{CurrentAccounts, DaiAccountRef};
use super::privilege::DaiOperatorPrivilege;
use super::{accessible_customer, dai_refusal, timestamp};
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// Returns the cursor of the change at `key`.
fn change_cursor(key: &DaiAccountChangeKey) -> Vec<u8> {
    serde_json::to_vec(&(key.time, key.number, key.account.to_string()))
        .expect("a tuple of numbers and a text serializes")
}

/// Returns the position a change cursor holds.
fn change_key(cursor: &[u8]) -> Result<DaiAccountChangeKey> {
    let (time, number, account): (i64, u32, String) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    let account = account.parse().map_err(|_| "invalid cursor")?;
    Ok(DaiAccountChangeKey {
        time,
        number,
        account,
    })
}

#[derive(Default)]
pub(super) struct DaiAccountChangeQuery;

#[Object]
impl DaiAccountChangeQuery {
    /// The change history of the account `accountId` names, newest first, with
    /// the changes of every account that was merged into it.
    ///
    /// An old id, one a merge made an alias, is followed to the current
    /// account, and an id that names no account of the customer gives an empty
    /// connection; a malformed one is refused. A cursor stays valid when the
    /// account is merged into another between two pages.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_account_changes(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        #[graphql(desc = "The account, by its current or an old id.")] account_id: ID,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiAccountChange, DaiTotalCount, EmptyFields>>
    {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let account = parse_account_id(&account_id)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(change_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let page = store
                    .dai_account_changes(customer_id, account, &request.with_key(from))
                    .map_err(dai_refusal)?
                    .unwrap_or_else(empty_page);
                let others = page.rows.iter().filter_map(|change| match change.change {
                    db::DaiAccountChangeKind::RenamedInDirectory { other, .. } => Some(other),
                    _ => None,
                });
                let others = CurrentAccounts::read(&store, customer_id, others)?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |change| change_cursor(&change.key),
                    |change| DaiAccountChange::new(change, &others),
                ))
            },
        )
        .await
    }
}

/// What changed of an account.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum DaiAccountChangeKind {
    /// The operator's decision or the privileged groups of the account.
    Privilege,
    /// The kind of the account.
    Kind,
    /// The account has another name in the directory. That makes a new account
    /// here, and both have this change.
    RenamedInDirectory,
    /// An operator's `NetBIOS` mapping changed the name of the account.
    RenamedByMapping,
    /// Another account was merged into this one.
    Merged,
}

/// What made a change of an account.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiAccountChangeOrigin")]
enum DaiAccountChangeOrigin {
    /// A table a domain controller sent, or a record of its log.
    Observation,
    /// An operator: an edit of the account, the mark of an endpoint as not a
    /// domain controller, or a change of the settings.
    Operator,
    /// An operator's `NetBIOS` mapping.
    Mapping,
}

/// A change of an account. A field that does not belong to the `kind` is null.
#[derive(SimpleObject)]
struct DaiAccountChange {
    /// The id the change was recorded under, which is an old one if that
    /// account was merged into this one since.
    account_id: ID,
    /// When the change was made here.
    time: Timestamp,
    /// The time of the event, table or record behind the change; set only for
    /// the origin `OBSERVATION`.
    caused_at: Option<Timestamp>,
    kind: DaiAccountChangeKind,
    origin: DaiAccountChangeOrigin,
    /// Set for `PRIVILEGE`.
    privilege_before: Option<DaiAccountPrivilegeState>,
    /// Set for `PRIVILEGE`.
    privilege_after: Option<DaiAccountPrivilegeState>,
    /// Set for `KIND`.
    kind_before: Option<DaiAccountKind>,
    /// Set for `KIND`.
    kind_after: Option<DaiAccountKind>,
    /// The other of the two accounts of a rename in the directory, with its
    /// current id and name; only the id if it no longer exists. Set for
    /// `RENAMED_IN_DIRECTORY`.
    other_account: Option<DaiAccountRef>,
    /// Whether `otherAccount` is the one with the new name, as it is on the old
    /// account. Set for `RENAMED_IN_DIRECTORY`.
    other_is_new_name: Option<bool>,
    /// Set for `RENAMED_BY_MAPPING`.
    name_before: Option<String>,
    /// Set for `RENAMED_BY_MAPPING`.
    name_after: Option<String>,
    /// The id of the account merged into this one, as recorded. Set for
    /// `MERGED`.
    merged_account_id: Option<ID>,
    /// The name of the account merged into this one, as recorded. Set for
    /// `MERGED`.
    merged_account_name: Option<String>,
    /// The operator's decision on the merged account that the merge dropped,
    /// because this account had one of its own. Null if the merge dropped none;
    /// set only for `MERGED`.
    discarded_operator_privilege: Option<DaiOperatorPrivilege>,
}

impl DaiAccountChange {
    /// Returns `change`, with the other account of a rename as `others`, read
    /// for it, gives it.
    fn new(change: db::DaiAccountChange, others: &CurrentAccounts) -> Self {
        let mut entry = Self {
            account_id: ID(change.key.account.to_string()),
            time: timestamp(change.key.time),
            caused_at: change.observed_at.map(timestamp),
            kind: DaiAccountChangeKind::Privilege,
            origin: change.origin.into(),
            privilege_before: None,
            privilege_after: None,
            kind_before: None,
            kind_after: None,
            other_account: None,
            other_is_new_name: None,
            name_before: None,
            name_after: None,
            merged_account_id: None,
            merged_account_name: None,
            discarded_operator_privilege: None,
        };
        match change.change {
            db::DaiAccountChangeKind::Privilege { before, after } => {
                entry.kind = DaiAccountChangeKind::Privilege;
                entry.privilege_before = Some(before.into());
                entry.privilege_after = Some(after.into());
            }
            db::DaiAccountChangeKind::Kind { before, after } => {
                entry.kind = DaiAccountChangeKind::Kind;
                entry.kind_before = Some(before.into());
                entry.kind_after = Some(after.into());
            }
            db::DaiAccountChangeKind::RenamedInDirectory { other, is_new_name } => {
                entry.kind = DaiAccountChangeKind::RenamedInDirectory;
                entry.other_account = Some(others.reference(other));
                // review-database tells it of the account that has the change.
                entry.other_is_new_name = Some(!is_new_name);
            }
            db::DaiAccountChangeKind::RenamedByMapping { before, after } => {
                entry.kind = DaiAccountChangeKind::RenamedByMapping;
                entry.name_before = Some(before);
                entry.name_after = Some(after);
            }
            db::DaiAccountChangeKind::Merged {
                account,
                name,
                discarded,
            } => {
                entry.kind = DaiAccountChangeKind::Merged;
                entry.merged_account_id = Some(ID(account.to_string()));
                entry.merged_account_name = Some(name);
                entry.discarded_operator_privilege = discarded.map(Into::into);
            }
        }
        entry
    }
}

/// The privilege of an account before or after a change.
#[derive(SimpleObject)]
struct DaiAccountPrivilegeState {
    /// The operator's decision if there was one, and otherwise whether `groups`
    /// has any entry.
    effective: bool,
    operator: DaiOperatorPrivilege,
    /// The privileged groups that had the account as a direct member, ordered
    /// by domain and group.
    groups: Vec<DaiPrivilegedGroupId>,
}

impl From<db::DaiAccountPrivilege> for DaiAccountPrivilegeState {
    fn from(privilege: db::DaiAccountPrivilege) -> Self {
        Self {
            effective: privilege.privileged,
            operator: privilege.operator.into(),
            groups: privilege
                .groups
                .into_iter()
                .map(|group| DaiPrivilegedGroupId {
                    domain_sid: group.domain,
                    sid: group.group,
                })
                .collect(),
        }
    }
}

/// What identifies a privileged group of a domain.
#[derive(SimpleObject)]
struct DaiPrivilegedGroupId {
    /// The SID of the domain. It tells groups such as Administrators apart,
    /// which have the same SID in every domain.
    domain_sid: String,
    /// The SID of the group.
    sid: String,
}
