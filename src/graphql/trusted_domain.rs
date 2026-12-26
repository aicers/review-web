use async_graphql::connection::OpaqueCursor;
use async_graphql::{
    Context, InputObject, Object, Result, SimpleObject, StringNumber,
    connection::{Connection, EmptyFields},
};
use database::{Iterable, event::Direction};
use review_database as database;
use tracing::info;

use super::{Role, RoleGuard, SharedAgentManager};
use crate::graphql::query_with_constraints;
use crate::info_with_caller;

#[derive(Default)]
pub(super) struct TrustedDomainQuery;

#[Object]
impl TrustedDomainQuery {
    /// A list of trusted domains.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn trusted_domain_list(
        &self,
        ctx: &Context<'_>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<
        Connection<OpaqueCursor<Vec<u8>>, TrustedDomain, TrustedDomainTotalCount, EmptyFields>,
    > {
        query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move { load(ctx, after, before, first, last).await },
        )
        .await
    }
}

#[derive(Default)]
pub(super) struct TrustedDomainMutation;

#[Object]
impl TrustedDomainMutation {
    /// Inserts a new trusted domain, returning the last remarks if it was set.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn insert_trusted_domain(
        &self,
        ctx: &Context<'_>,
        name: String,
        remarks: String,
    ) -> Result<String> {
        let entry_name = {
            let store = crate::graphql::get_store(ctx)?;
            let map = store.trusted_domain_map();
            let entry = review_database::TrustedDomain { name, remarks };
            map.put(&entry).map_err(|e| {
                crate::graphql::store_failure::store_write(
                    "cannot write trusted domain",
                    "trusted domain",
                    &e,
                )
            })?;
            entry.name
        };

        let agent_manager = ctx.data::<SharedAgentManager>()?;
        agent_manager.broadcast_trusted_domains().await?;
        info_with_caller!(ctx, "Trusted domain {} has been registered", entry_name);
        Ok(entry_name)
    }

    /// Updates a trusted domain, returning the new value.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_trusted_domain(
        &self,
        ctx: &Context<'_>,
        old: TrustedDomainInput,
        new: TrustedDomainInput,
    ) -> Result<String> {
        let (old_name, new_name) = {
            let store = crate::graphql::get_store(ctx)?;
            let map = store.trusted_domain_map();
            let old = review_database::TrustedDomain::from(old);
            let new = review_database::TrustedDomain::from(new);
            map.update(&old, &new).map_err(|e| {
                crate::graphql::store_failure::store_write(
                    "cannot write trusted domain",
                    "trusted domain",
                    &e,
                )
            })?;
            (old.name, new.name)
        };

        let agent_manager = ctx.data::<SharedAgentManager>()?;
        agent_manager.broadcast_trusted_domains().await?;
        info_with_caller!(
            ctx,
            "Trusted domain {} has been updated to {}",
            old_name,
            new_name
        );
        Ok(new_name)
    }

    /// Removes multiple trusted domains, returning the removed values.
    ///
    /// On error, some trusted domains may have been removed.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_trusted_domains(
        &self,
        ctx: &Context<'_>,
        #[graphql(validator(min_items = 1))] names: Vec<String>,
    ) -> Result<Vec<String>> {
        let (removed, count) = {
            let store = crate::graphql::get_store(ctx)?;
            let map = store.trusted_domain_map();

            let count = names.len();
            let removed = names
                .into_iter()
                .try_fold(Vec::with_capacity(count), |mut removed, name| {
                    if map.remove(&name).is_ok() {
                        info_with_caller!(ctx, "Trusted domain {name} has been deleted");
                        removed.push(name);
                        Ok(removed)
                    } else {
                        Err(removed)
                    }
                })
                .unwrap_or_else(|r| r);

            if removed.is_empty() {
                return Err("None of the specified trusted domains was removed.".into());
            }

            (removed, count)
        };

        let agent_manager = ctx.data::<SharedAgentManager>()?;
        agent_manager.broadcast_trusted_domains().await?;

        if removed.len() < count {
            return Err("Some trusted domains were removed, but not all.".into());
        }

        Ok(removed)
    }
}

#[derive(SimpleObject)]
pub(super) struct TrustedDomain {
    name: String,
    remarks: String,
}

impl From<review_database::TrustedDomain> for TrustedDomain {
    fn from(input: review_database::TrustedDomain) -> Self {
        Self {
            name: input.name,
            remarks: input.remarks,
        }
    }
}

#[derive(InputObject)]
pub(super) struct TrustedDomainInput {
    name: String,
    remarks: String,
}

impl From<TrustedDomainInput> for review_database::TrustedDomain {
    fn from(input: TrustedDomainInput) -> Self {
        Self {
            name: input.name,
            remarks: input.remarks,
        }
    }
}

struct TrustedDomainTotalCount;

#[Object]
impl TrustedDomainTotalCount {
    /// The total number of edges.
    async fn total_count(&self, ctx: &Context<'_>) -> Result<StringNumber<usize>> {
        let store = crate::graphql::get_store(ctx)?;
        let map = store.trusted_domain_map();

        Ok(StringNumber(map.iter(Direction::Forward, None).count()))
    }
}

async fn load(
    ctx: &Context<'_>,
    after: Option<OpaqueCursor<Vec<u8>>>,
    before: Option<OpaqueCursor<Vec<u8>>>,
    first: Option<usize>,
    last: Option<usize>,
) -> Result<Connection<OpaqueCursor<Vec<u8>>, TrustedDomain, TrustedDomainTotalCount, EmptyFields>>
{
    let store = crate::graphql::get_store(ctx)?;
    let map = store.trusted_domain_map();
    super::load_edges(&map, after, before, first, last, TrustedDomainTotalCount)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use crate::graphql::{MockAgentManager, SharedAgentManager, TestSchema};

    #[tokio::test]
    async fn trusted_domain_list() {
        let schema = TestSchema::new().await;
        let res = schema
            .execute_as_system_admin(r"{trustedDomainList{totalCount,edges{node{name}}}}")
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{trustedDomainList: {totalCount: "0", edges: []}}"#
        );

        let res = schema
            .execute_as_system_admin(
                r#"mutation{insertTrustedDomain(name:"example1.com",remarks:"test")}"#,
            )
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{insertTrustedDomain: "example1.com"}"#
        );
        let res = schema
            .execute_as_system_admin(
                r#"mutation{insertTrustedDomain(name:"example2.org",remarks:"test")}"#,
            )
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{insertTrustedDomain: "example2.org"}"#
        );
        let res = schema
            .execute_as_system_admin(
                r#"mutation{insertTrustedDomain(name:"example3.org",remarks:"test")}"#,
            )
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{insertTrustedDomain: "example3.org"}"#
        );

        let res = schema
            .execute_as_system_admin(r"{trustedDomainList{totalCount,edges{node{name}}}}")
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{trustedDomainList: {totalCount: "3", edges: [{node: {name: "example1.com"}}, {node: {name: "example2.org"}}, {node: {name: "example3.org"}}]}}"#
        );

        let res = schema
            .execute_as_system_admin(
                r#"mutation{removeTrustedDomains(names:["example1.com", "example2.org"])}"#,
            )
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{removeTrustedDomains: ["example1.com", "example2.org"]}"#
        );

        let res = schema
            .execute_as_system_admin(r"{trustedDomainList{totalCount,edges{node{name}}}}")
            .await;
        assert_eq!(
            res.data.to_string(),
            r#"{trustedDomainList: {totalCount: "1", edges: [{node: {name: "example3.org"}}]}}"#
        );
    }

    #[tokio::test]
    async fn update_trusted_domain() {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {});
        let test_addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let schema = TestSchema::new_with_params(agent_manager, Some(test_addr)).await;
        let insert_query = r#"
              mutation {
                insertTrustedDomain(
                    name: "test.com"
                    remarks: "origin_remarks"
                )
              }
              "#;
        let update_query = r#"
              mutation {
                updateTrustedDomain(
                    old: {
                        name: "test.com"
                        remarks: "origin_remarks"
                    }
                    new: {
                        name: "test2.com"
                        remarks: "updated_remarks"
                    }
                )
              }
              "#;

        let res = schema.execute_as_system_admin(update_query).await;
        assert_eq!(
            res.errors
                .first()
                .unwrap()
                .extensions
                .as_ref()
                .unwrap()
                .get("code"),
            Some(&async_graphql::Value::from("NOT_FOUND"))
        );

        let res = schema.execute_as_system_admin(insert_query).await;
        assert_eq!(res.data.to_string(), r#"{insertTrustedDomain: "test.com"}"#);

        let res = schema.execute_as_system_admin(update_query).await;
        assert_eq!(
            res.data.to_string(),
            r#"{updateTrustedDomain: "test2.com"}"#
        );
    }
}
