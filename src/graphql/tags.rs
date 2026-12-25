mod workflow_tag;

use async_graphql::{ComplexObject, ID, SimpleObject};
pub(super) use workflow_tag::WorkflowTagMutation;
pub(super) use workflow_tag::WorkflowTagQuery;

#[derive(SimpleObject)]
#[graphql(complex)]
struct Tag {
    #[graphql(skip)]
    id: u32,
    name: String,
}

#[ComplexObject]
impl Tag {
    async fn id(&self) -> ID {
        ID(self.id.to_string())
    }
}
