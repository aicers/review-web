use async_graphql::{Context, ID, Object, Result};

use super::Tag;

#[derive(Default)]
pub(in crate::graphql) struct WorkflowTagQuery;

#[Object]
impl WorkflowTagQuery {
    /// A list of workflow tags.
    async fn workflow_tag_list(&self, ctx: &Context<'_>) -> Result<Vec<Tag>> {
        let store = crate::graphql::get_store(ctx)?;
        let set = store.workflow_tag_set().map_err(|e| {
            crate::graphql::store_failure::store_failure("cannot read workflow tag", &e)
        })?;
        Ok(set
            .tags()
            .map(|tag| Tag {
                id: tag.id,
                name: tag.name.clone(),
            })
            .collect())
    }
}

#[derive(Default)]
pub(in crate::graphql) struct WorkflowTagMutation;

#[Object]
impl WorkflowTagMutation {
    /// Inserts a new workflow tag, returning the ID of the new tag.
    async fn insert_workflow_tag(&self, ctx: &Context<'_>, name: String) -> Result<ID> {
        let store = crate::graphql::get_store(ctx)?;
        let mut set = store.workflow_tag_set().map_err(|e| {
            crate::graphql::store_failure::store_failure("cannot read workflow tag", &e)
        })?;
        let id = set.insert(&name).map_err(|e| {
            crate::graphql::store_failure::store_write(
                "cannot write workflow tag",
                "workflow tag",
                &e,
            )
        })?;
        Ok(ID(id.to_string()))
    }

    /// Removes a workflow tag for the given ID, returning the name of the removed
    /// tag.
    async fn remove_workflow_tag(&self, ctx: &Context<'_>, id: ID) -> Result<Option<String>> {
        let store = crate::graphql::get_store(ctx)?;
        // TODO: Delete the tag from workflows when assigning tags to a workflow
        // is implemented.
        let mut set = store.workflow_tag_set().map_err(|e| {
            crate::graphql::store_failure::store_failure("cannot read workflow tag", &e)
        })?;
        let name = set.remove_workflow_tag(id.0.parse()?).map_err(|e| {
            crate::graphql::store_failure::store_write(
                "cannot write workflow tag",
                "workflow tag",
                &e,
            )
        })?;
        Ok(Some(name))
    }

    /// Updates the name of a workflow tag for the given ID.
    ///
    /// It returns `true` if the name was updated, `false` if the tag was
    /// different or not found.
    async fn update_workflow_tag(
        &self,
        ctx: &Context<'_>,
        id: ID,
        old: String,
        new: String,
    ) -> Result<bool> {
        let store = crate::graphql::get_store(ctx)?;
        let mut set = store.workflow_tag_set().map_err(|e| {
            crate::graphql::store_failure::store_failure("cannot read workflow tag", &e)
        })?;
        set.update(id.0.parse()?, &old, &new).map_err(|e| {
            crate::graphql::store_failure::store_write(
                "cannot write workflow tag",
                "workflow tag",
                &e,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn a_missing_workflow_tag_returns_not_found() {
        let schema = crate::graphql::TestSchema::new().await;
        let response = schema
            .execute_as_system_admin(r#"mutation { removeWorkflowTag(id: "999") }"#)
            .await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
        assert_eq!(
            response.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from("NOT_FOUND"))
        );
        assert_eq!(response.errors[0].message, "there is no such workflow tag");
    }
}
