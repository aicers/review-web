//! Operator `NetBIOS` mappings and learned proposals.

use async_graphql::{Context, InputObject, Object, Result, StringNumber, types::ID};

use super::{accessible_customer, dai_refusal, timestamp, writable_customer};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};
/// The `NetBIOS` mapping read.
#[derive(Default)]
pub(super) struct DaiNetbiosQuery;
#[Object]
impl DaiNetbiosQuery {
    /// Returns operator mappings and learned proposals in stored order.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator)).or(RoleGuard::new(Role::SecurityManager)).or(RoleGuard::new(Role::SecurityMonitor))"
    )]
    async fn dai_netbios_realms(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<DaiNetbiosRealms> {
        let customer = accessible_customer(ctx, &customer_id)?;
        let store = crate::graphql::get_store(ctx)?;
        Ok(DaiNetbiosRealms(
            store.dai_netbios_realms(customer).map_err(dai_refusal)?,
        ))
    }
}
/// The `NetBIOS` mapping replacement.
#[derive(Default)]
pub(super) struct DaiNetbiosMutation;
#[Object]
impl DaiNetbiosMutation {
    /// Replaces operator mappings given the stored revision and returns the new revision.
    /// Refused during customer data deletion.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn replace_dai_netbios_realms(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        revision: StringNumber<u64>,
        entries: Vec<DaiNetbiosRealmInput>,
    ) -> Result<StringNumber<u64>> {
        let (customer, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let entries: Vec<_> = entries
            .into_iter()
            .map(|e| review_database::DaiNetbiosRealm {
                domain: e.domain,
                realm: e.realm,
            })
            .collect();
        Ok(StringNumber(
            store
                .replace_dai_netbios_realms(
                    customer,
                    revision.0,
                    &entries,
                    super::request_time(ctx)?,
                )
                .map_err(dai_refusal)?,
        ))
    }
}
#[derive(InputObject)]
struct DaiNetbiosRealmInput {
    domain: String,
    realm: String,
}
struct DaiNetbiosRealms(review_database::DaiNetbiosRealms);
#[Object]
impl DaiNetbiosRealms {
    async fn revision(&self) -> StringNumber<u64> {
        StringNumber(self.0.revision)
    }
    async fn entries(&self) -> Vec<DaiNetbiosRealm<'_>> {
        self.0.entries.iter().map(DaiNetbiosRealm).collect()
    }
    async fn learned(&self) -> Vec<DaiNetbiosLearned<'_>> {
        self.0.learned.iter().map(DaiNetbiosLearned).collect()
    }
}
struct DaiNetbiosRealm<'a>(&'a review_database::DaiNetbiosRealm);
#[Object]
impl DaiNetbiosRealm<'_> {
    async fn domain(&self) -> &str {
        &self.0.domain
    }
    async fn realm(&self) -> &str {
        &self.0.realm
    }
}
struct DaiNetbiosLearned<'a>(&'a review_database::DaiNetbiosLearned);
#[Object]
impl DaiNetbiosLearned<'_> {
    async fn domain(&self) -> &str {
        &self.0.domain
    }
    async fn realm(&self) -> &str {
        &self.0.realm
    }
    async fn users(&self) -> u32 {
        self.0.users
    }
    async fn proposed(&self) -> bool {
        self.0.proposed
    }
    async fn first_seen(&self) -> Timestamp {
        timestamp(self.0.first_seen)
    }
    async fn last_seen(&self) -> Timestamp {
        timestamp(self.0.last_seen)
    }
}
