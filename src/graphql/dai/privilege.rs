//! What makes an account privileged: an operator's decision, and the
//! privileged groups of the customer's directory domains.
//!
//! No error and no log line here holds the name of an account or a domain, or
//! a SID.

use async_graphql::{Context, Enum, Object, Result, SimpleObject, StringNumber, types::ID};
use review_database as db;

use super::{accessible_customer, dai_refusal, timestamp};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

#[derive(Default)]
pub(super) struct DaiPrivilegeQuery;

#[Object]
impl DaiPrivilegeQuery {
    /// The customer's directory domains whose privileged groups are known,
    /// ordered by SID.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_privileged_domains(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Vec<DaiPrivilegedDomain>> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(store
            .dai_privileged_domains(customer_id)
            .map_err(dai_refusal)?
            .into_iter()
            .map(Into::into)
            .collect())
    }
}

/// What an operator decided on the privilege of an account.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiOperatorPrivilege {
    /// Nothing, so the privileged groups of the account decide.
    Unset,
    /// The account is privileged, whatever its groups are.
    Privileged,
    /// The account is not privileged, whatever its groups are.
    NotPrivileged,
}

impl From<db::DaiOperatorPrivilege> for DaiOperatorPrivilege {
    fn from(privilege: db::DaiOperatorPrivilege) -> Self {
        match privilege {
            db::DaiOperatorPrivilege::NotSet => Self::Unset,
            db::DaiOperatorPrivilege::Privileged => Self::Privileged,
            db::DaiOperatorPrivilege::NotPrivileged => Self::NotPrivileged,
        }
    }
}

impl From<DaiOperatorPrivilege> for db::DaiOperatorPrivilege {
    fn from(privilege: DaiOperatorPrivilege) -> Self {
        match privilege {
            DaiOperatorPrivilege::Unset => Self::NotSet,
            DaiOperatorPrivilege::Privileged => Self::Privileged,
            DaiOperatorPrivilege::NotPrivileged => Self::NotPrivileged,
        }
    }
}

/// Whether an account is privileged, and why.
///
/// An administrator of a single host is not privileged by that.
#[derive(SimpleObject)]
pub(super) struct DaiAccountPrivilege {
    /// The operator's decision if there is one, and otherwise whether `groups`
    /// has any entry.
    effective: bool,
    operator: DaiOperatorPrivilege,
    /// The privileged groups of a domain that have the account as a direct
    /// member, listed also if the operator decided otherwise: Domain Admins,
    /// Schema Admins and Enterprise Admins, and Administrators and Backup
    /// Operators of the domain controllers. Ordered by domain and group.
    groups: Vec<DaiPrivilegedGroup>,
}

impl From<&db::DaiAccountListRow> for DaiAccountPrivilege {
    fn from(row: &db::DaiAccountListRow) -> Self {
        Self {
            effective: row.privileged,
            operator: row.operator_privilege.into(),
            groups: row.groups.iter().map(Into::into).collect(),
        }
    }
}

/// A privileged group of a domain that an account is a direct member of.
#[derive(SimpleObject)]
struct DaiPrivilegedGroup {
    /// The SID of the domain. It tells groups such as Administrators apart,
    /// which have the same SID in every domain.
    domain_sid: String,
    /// The SID of the group.
    sid: String,
    /// The name of the group; null if no domain controller gave one.
    name: Option<String>,
    /// When the account was added or, where that is not known, first seen in
    /// the group.
    since: Timestamp,
    /// When a domain controller last confirmed the membership; null if none
    /// has. A membership stays while no domain controller reports, so a client
    /// should show this time.
    last_confirmed: Option<Timestamp>,
}

impl From<&db::DaiAccountGroup> for DaiPrivilegedGroup {
    fn from(group: &db::DaiAccountGroup) -> Self {
        Self {
            domain_sid: group.domain.clone(),
            sid: group.group.clone(),
            name: group.name.clone(),
            since: timestamp(group.added.unwrap_or(group.first_seen)),
            last_confirmed: group.last_confirmed.map(timestamp),
        }
    }
}

/// A directory domain with its privileged groups: Domain Admins, Schema Admins
/// and Enterprise Admins, and Administrators and Backup Operators of its
/// domain controllers.
#[derive(SimpleObject)]
struct DaiPrivilegedDomain {
    /// The SID of the domain.
    domain_sid: String,
    /// The DNS name of the domain, in upper case; null if it is not known.
    dns_name: Option<String>,
    /// When the first complete group table of the domain arrived since device
    /// identification and the collection of host state were last both turned
    /// on; null if none has. Turning either off clears it, also while the
    /// members stay.
    baseline: Option<Timestamp>,
    /// The number of current members of the privileged groups. A member of
    /// several of them counts once.
    ///
    /// The five privileged groups themselves are not counted, because every
    /// domain has some of them in others by default, such as Domain Admins in
    /// Administrators. They are those with the SIDs `<domain SID>-512`, `-518`
    /// and `-519`, `S-1-5-32-544` and `S-1-5-32-551`.
    members: StringNumber<usize>,
    /// How many of `members` are groups themselves, each counted once and the
    /// five privileged groups left out as there.
    ///
    /// Such a group is not expanded, so the accounts in it are not marked as
    /// privileged. A member that is a group of a domain without a reporting
    /// domain controller cannot be told from an unknown account, so it counts in
    /// `members` but not here.
    group_members: StringNumber<usize>,
}

impl From<db::DaiPrivilegedDomain> for DaiPrivilegedDomain {
    fn from(domain: db::DaiPrivilegedDomain) -> Self {
        Self {
            domain_sid: domain.sid,
            dns_name: domain.name,
            baseline: domain.baseline.map(timestamp),
            members: StringNumber(domain.members),
            group_members: StringNumber(domain.group_members),
        }
    }
}
