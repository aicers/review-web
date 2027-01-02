use super::{
    Arc, CUSTOMER_DATA_ALREADY_DELETED, Context, CustomerDataAlreadyDeletedError,
    CustomerDataDeletionRequestStatus, CustomerDataDeletionTaskManager, DATA_STORE_IN_USE,
    DataStoreInUseError, DeletionResult, DeletionServiceResult, ENDPOINTS_ACTIVE,
    EndpointsActiveError, ErrorExtensions, GiveUp, GiveUpError, GraphqlResult, ID,
    MARKED_NODE_IN_USE, MarkedNodeInUseError, MtlsIdentity, Object, Role, RoleGuard, RwLock,
    SIRO_OR_FLARED_ON_CUSTOMER_NODES, SharedAgentManager, SharedEndpointManager,
    SharedPackageDeployer, SiroOrFlaredOnCustomerNodesError, Store,
    customer_numbers::CustomerNumbers, read_store, request_deletion, store_failure,
};
use crate::graphql::store_failure::StoreResultExt;

#[derive(Default)]
pub(crate) struct CustomerDataDeletionQuery;

#[Object]
impl CustomerDataDeletionQuery {
    /// Returns persisted deletion results; null means no persisted job exists.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn customer_data_deletion_result(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> GraphqlResult<Option<DeletionResult>> {
        let customer_id = customer_id
            .as_str()
            .parse::<u32>()
            .map_err(|_| async_graphql::Error::new("invalid customer ID"))?;
        let store = ctx.data::<Arc<RwLock<Store>>>()?;
        let store = read_store(store)?;
        let job = store
            .customer_data_deletion_map()
            .get(customer_id)
            .map_store_failure("cannot read customer data deletion job")?;
        job.map(|job| {
            Ok(DeletionResult {
                customer_id: job.customer_id.into(),
                service_results: job
                    .service_results
                    .into_iter()
                    .map(DeletionServiceResult::try_from)
                    .collect::<anyhow::Result<_>>()?,
            })
        })
        .transpose()
    }

    /// Returns the highest customer number in use and the customers that hold
    /// data.
    ///
    /// Stored health metrics and alerts are not searched.
    ///
    /// Both fields describe the same moment: a change made while the request
    /// runs is in both of them or in neither.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn customer_numbers(&self, ctx: &Context<'_>) -> GraphqlResult<CustomerNumbers> {
        let store = ctx.data::<Arc<RwLock<Store>>>()?;
        CustomerNumbers::read(store)
            .map_err(|error| store_failure("cannot read the customer numbers", &error))
    }
}

#[derive(Default)]
pub struct CustomerDataDeletionMutation;

#[Object]
impl CustomerDataDeletionMutation {
    /// Requests the deletion of a customer's data, or a retry of its stopped
    /// deletion.
    ///
    /// Refused before anything is written, with `extensions.code`
    /// `ENDPOINTS_ACTIVE`, while an entry of the active list, whatever its
    /// state, is one of the customer's Clumit Endpoint endpoints. The message
    /// names those endpoints.
    ///
    /// Refused the same way, with `DATA_STORE_IN_USE`, while a Data Store on
    /// one of the customer's nodes is named by an agent on another node, a
    /// training definition of another customer, or a system log collector,
    /// or has received data from an endpoint of another customer. The
    /// message names each such Data Store, its users, and how to free it.
    ///
    /// A request that would create a new deletion, because no deletion of the
    /// customer exists, is refused the same way, with
    /// `SIRO_OR_FLARED_ON_CUSTOMER_NODES`, while a node whose applied profile
    /// is the customer's has a `SIRO` or `FLARED` row, with or without an
    /// instance number. Siro and `flared` are shared by every customer, and
    /// the deletion would delete the node they run on. The message names each
    /// such node's hostname; remove Siro or `flared` from those nodes, or move
    /// the nodes to another customer, then retry. A retry of an existing
    /// deletion is not refused this way, and a deletion never removes a Siro
    /// or `flared` row.
    ///
    /// A new deletion preserves a node whose sensor was marked as moved after
    /// a restore, even if its sensor agent has since been removed. Its modules,
    /// traffic filter rules and files, including packets from before the move,
    /// stay. No module on it is asked to delete files. Data Stores delete only
    /// the sensor periods before the move; post-move records and sensor metrics
    /// stay, and so does the mark. The host is not saved as a deletion target.
    /// Data Stores delete the node's log collector records within the same saved
    /// sensor periods before the move and keep later records, even though the
    /// collector remains a current source of the earlier customer. Collector records
    /// under an earlier host name of a renamed node stay, including marked nodes.
    /// An existing deletion that already saved that host keeps its original targets,
    /// including the node and the sensor's later data, after restart or retry.
    ///
    /// A new deletion is refused before anything is written with
    /// `MARKED_NODE_IN_USE` while an applied or draft engine document on a
    /// marked node names a model or indicator of the customer, a training run
    /// for it is active there, or one of its generation policies is assigned
    /// there. The message names the hosts. Remove these uses and retry.
    /// Marked nodes count as other customers' nodes for Data Store and
    /// Siro/flared checks. Host metrics still follow their stored customer.
    ///
    /// Refused the same way, with `CUSTOMER_DATA_ALREADY_DELETED`, when the
    /// customer's data was already deleted and it holds sensor history, nodes,
    /// time series generation policies, models or training definitions created
    /// since. The nodes, policies, models and definitions can be removed.
    /// Sensor history cannot be removed and keeps the request refused, even
    /// after nodes are removed or sensors move to another customer. Only when
    /// none of these remain is the request answered `ALREADY_COMPLETED`. A
    /// retained marked node alone does not prevent that answer.
    ///
    /// `abandonHosts` and `abandonDataStores` give up, on a retry of a
    /// stopped deletion, hosts and Data Stores that are gone for good. The
    /// Central Manager never decides on its own that one is gone. Each host
    /// is a host of the deletion; each Data Store is the server name of a
    /// `DATA_STORE` result that is `FAILED`. Nothing is sent to them again,
    /// and their work is recorded `SUCCEEDED` with an error text starting
    /// "abandoned: " that names what is left on the host. The modules
    /// installed on a given-up host are given up without reaching it. Left
    /// out or empty, the lists change nothing, and duplicates are dropped.
    ///
    /// A request naming either is refused before anything is written, with
    /// no `extensions.code`: while the deletion runs, with "the deletion is
    /// still running; give up hosts or Data Stores only once it has stopped";
    /// and when there is no stopped deletion to retry, or a host or a Data
    /// Store is outside it, with "abandonHosts and abandonDataStores apply
    /// only to retrying a failed deletion, and only to its hosts and failed
    /// Data Stores".
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn delete_customer_data(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        abandon_hosts: Option<Vec<String>>,
        abandon_data_stores: Option<Vec<String>>,
    ) -> GraphqlResult<CustomerDataDeletionRequestStatus> {
        let customer_id = customer_id
            .as_str()
            .parse::<u32>()
            .map_err(|_| async_graphql::Error::new("invalid customer ID"))?;
        let task_manager = ctx.data::<Arc<CustomerDataDeletionTaskManager>>()?;
        let store = ctx.data::<Arc<RwLock<Store>>>()?;
        let agent_manager = ctx.data::<SharedAgentManager>()?;
        let endpoint_manager = ctx.data::<SharedEndpointManager>()?;
        let deployer = ctx.data::<SharedPackageDeployer>()?;
        let give_up = GiveUp::new(
            abandon_hosts.unwrap_or_default(),
            abandon_data_stores.unwrap_or_default(),
        );
        let caller = ctx.data_opt::<MtlsIdentity>();
        request_deletion(
            customer_id,
            store,
            agent_manager,
            endpoint_manager,
            deployer,
            task_manager,
            give_up,
            caller,
        )
        .await
        .map_err(|error| {
            if let Some(DataStoreInUseError(message)) = error.downcast_ref() {
                async_graphql::Error::new(message)
                    .extend_with(|_, extensions| extensions.set("code", DATA_STORE_IN_USE))
            } else if let Some(EndpointsActiveError(message)) = error.downcast_ref() {
                async_graphql::Error::new(message)
                    .extend_with(|_, extensions| extensions.set("code", ENDPOINTS_ACTIVE))
            } else if let Some(SiroOrFlaredOnCustomerNodesError(message)) = error.downcast_ref() {
                async_graphql::Error::new(message).extend_with(|_, extensions| {
                    extensions.set("code", SIRO_OR_FLARED_ON_CUSTOMER_NODES);
                })
            } else if let Some(MarkedNodeInUseError(message)) = error.downcast_ref() {
                async_graphql::Error::new(message).extend_with(|_, extensions| {
                    extensions.set("code", MARKED_NODE_IN_USE);
                })
            } else if let Some(CustomerDataAlreadyDeletedError(message)) = error.downcast_ref() {
                async_graphql::Error::new(message).extend_with(|_, extensions| {
                    extensions.set("code", CUSTOMER_DATA_ALREADY_DELETED);
                })
            } else if let Some(GiveUpError(message)) = error.downcast_ref() {
                async_graphql::Error::new(*message)
            } else {
                store_failure("cannot start customer data deletion", &error)
            }
        })
    }
}
