//! The GraphQL API schema and implementation.
// async-graphql generates async resolvers and enum trait implementations without awaits.
// Remove `unused_async_trait_impl` after async-graphql issue #1832 is fixed and released.
#![allow(clippy::unused_async, clippy::unused_async_trait_impl)]

#[cfg(test)]
pub(crate) mod logging_test_support;
#[cfg(test)]
mod logging_tests;

mod category;
mod cert;
mod channel;
mod cluster;
mod clustering_model_type;
mod config_revision;
mod confirmation;
mod core_component;
mod customer_data_deletion {
    pub(super) use crate::customer_data_deletion::{
        CustomerDataDeletionMutation, CustomerDataDeletionQuery,
    };
}
pub mod customer;
pub mod customer_access;
mod customer_deletion_guard;
mod customer_network;
mod dai;
mod db_management;
mod detection_arrivals;
mod detection_model;
mod detection_scenario;
mod engine_config;
mod engine_document;
mod engine_instance;
mod event;
#[cfg(test)]
pub(crate) mod event_test_support;
mod filter;
mod filter_report;
mod health;
mod health_alert;
#[cfg(test)]
pub(crate) mod health_api_tests;
mod health_cache;
#[cfg(test)]
mod health_load_tests;
mod health_values;
mod host_scope;
pub(crate) mod indicator;
mod indicator_list;
mod install_state;
mod installation_backup;
mod ip_location;
pub(crate) mod label_db;
mod model;
#[cfg(test)]
pub(crate) mod model_test_support;
pub(crate) mod network;
mod network_list;
mod node;
mod operation_attempt;
mod outlier;
mod packet_hold;
#[cfg(test)]
mod push_test_support;
mod qualifier;
mod refusal;
mod rfc3339;
mod rule_likeness;
#[cfg(test)]
pub(crate) mod run_test_support;
mod secret_document_errors;
mod senta_endpoint;
mod signature;
mod slicing;
mod source_time;
mod statistics;
mod status;
pub(crate) mod store_failure;
mod system_log_collector;
mod tags;
mod template;
mod time_series_generation;
#[cfg(test)]
mod time_series_generation_test_support;
mod time_series_type;
pub(crate) mod timestamp;
mod toml_refusal;
mod tor_exit_node;
mod traffic_filter;
mod training;
mod training_result;
#[cfg(test)]
pub(crate) mod training_test_support;
mod triage;
mod trusted_domain;
mod trusted_user_agent;
mod unsupervised;

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::RwLock;
#[cfg(test)]
use std::sync::atomic::Ordering;

use async_graphql::connection::{
    Connection, ConnectionNameType, CursorType, Edge, EdgeNameType, EmptyFields, OpaqueCursor,
};
use async_graphql::{
    Context, Guard, InputValueError, InputValueResult, MergedObject, MergedSubscription,
    ObjectType, OutputType, Result, Scalar, ScalarType, Value,
};
use num_traits::ToPrimitive;
use review_database::{self as database, Role, Store, event::Direction};
#[cfg(test)]
use review_database::{BuildSelector, ListenerBinding, ListenerTransport, PortOwner};
pub use review_protocol::types::ResourceUsage;
// `review_database::Lifecycle` and `review_protocol::types::node::Lifecycle`
// share a name, so the protocol one is renamed at the import rather than
// glob-imported or shadowed.
#[cfg(test)]
use review_protocol::types::node::{
    BootstrapMaterial, DeliveryMode, FailurePolicy, Lifecycle as ProtocolLifecycle, PackageState,
};
use tokio::sync::Notify;
use vinum::signal;

pub use self::cert::ParsedCertificate;
pub use self::customer::{
    NetworkListItemsTargetAgentLookupKeysPair, NetworksTargetAgentLookupKeysPair,
    get_customer_networks,
};
pub(crate) use self::customer_deletion_guard::{data_store_in_use_message, data_stores_in_use};
pub use self::network_list::{get_exclusion_list, get_watchlist};
pub(crate) use self::node::deletion_rows;
pub use self::node::{
    agent_lookup_key_service_token, agent_lookup_keys_by_customer_id, gen_agent_lookup_key,
};
pub(crate) use self::operation_attempt::read_operator_installs;
pub(crate) use self::packet_hold::{PacketHoldOperations, tell_packet_holds_changed};
pub(crate) use self::time_series_generation::TimeSeriesGenerationPoliciesLock;
pub use self::time_series_generation::{
    SlotSize, TimeSeriesGenerationPolicy, WindowSize, time_series_generation_policies_for_generator,
};
#[cfg(test)]
use crate::backend::AgentManager;
#[cfg(test)]
use crate::backend::{
    BindAddrInput, BuildId, DeployError, DeployOutcome, HostOnboardingTicket, JoinToken,
    OperationId, PackageDeployer, RunningRoxydBuild,
};
use crate::backend::{CertManager, HostOnboarder, SharedEndpointManager};
pub(crate) use crate::backend::{SharedAgentManager, SharedPackageDeployer};
use crate::customer_data_deletion::CustomerDataDeletionTaskManager;
use crate::graphql::store_failure::StoreResultExt;
use crate::maintenance::{MaintenanceExtension, MaintenanceGate};

/// GraphQL schema type.
pub type Schema = async_graphql::Schema<Query, Mutation, Subscription>;

type BoxedHostOnboarder = Box<dyn HostOnboarder>;

/// Builds a GraphQL schema with the given database store as its context.
///
/// The store is stored in `async_graphql::Context` and passed to every
/// GraphQL API function.
// Each argument is a distinct piece of the schema's context supplied by
// `serve`; grouping them into a struct would only restate `serve`'s own
// parameters and `ServerConfig`.
#[allow(clippy::too_many_arguments)]
pub(super) fn schema<O>(
    store: Arc<RwLock<Store>>,
    agent_manager: SharedAgentManager,
    package_deployer: SharedPackageDeployer,
    host_onboarder: O,
    ip_locator: Option<Arc<ip2location::DB>>,
    cert_manager: Arc<dyn CertManager>,
    endpoint_manager: SharedEndpointManager,
    manager_node_hostname: Option<String>,
    tls_reload_handle: Arc<Notify>,
    maintenance_gate: MaintenanceGate,
    confirmation_mode: crate::confirmation::ConfirmationMode,
    active_query_send_gate: crate::active_query::ActiveQuerySendGate,
    customer_data_deletion_manager: Arc<CustomerDataDeletionTaskManager>,
    detection_arrivals: tokio::sync::watch::Receiver<crate::DetectionArrivalTable>,
    product_version: String,
) -> Schema
where
    O: HostOnboarder + 'static,
{
    build_schema(
        store,
        agent_manager,
        package_deployer,
        Box::new(host_onboarder),
        ip_locator,
        cert_manager,
        endpoint_manager,
        manager_node_hostname,
        tls_reload_handle,
        maintenance_gate,
        confirmation_mode,
        active_query_send_gate,
        customer_data_deletion_manager,
        detection_arrivals,
        product_version,
        Arc::new(network_list::NetworkListsLock::default()),
        Arc::new(engine_config::EngineConfigLock::default()),
        Arc::new(traffic_filter::TrafficFiltersLock::default()),
        Arc::new(health_alert::PauseReasonsLock::default()),
        Arc::new(dai::DaiWritesLock::default()),
    )
}

/// Builds the schema served by `schema()` and used by `TestSchema`.
///
/// Both paths insert their context data and extensions only here, and this
/// function finishes the schema, so a key cannot be added to one path alone.
#[allow(clippy::too_many_arguments)]
fn build_schema(
    store: Arc<RwLock<Store>>,
    agent_manager: SharedAgentManager,
    package_deployer: SharedPackageDeployer,
    host_onboarder: BoxedHostOnboarder,
    ip_locator: Option<Arc<ip2location::DB>>,
    cert_manager: Arc<dyn CertManager>,
    endpoint_manager: SharedEndpointManager,
    manager_node_hostname: Option<String>,
    tls_reload_handle: Arc<Notify>,
    maintenance_gate: MaintenanceGate,
    confirmation_mode: crate::confirmation::ConfirmationMode,
    active_query_send_gate: crate::active_query::ActiveQuerySendGate,
    customer_data_deletion_manager: Arc<CustomerDataDeletionTaskManager>,
    detection_arrivals: tokio::sync::watch::Receiver<crate::DetectionArrivalTable>,
    product_version: String,
    network_lists_lock: Arc<network_list::NetworkListsLock>,
    engine_config_lock: Arc<engine_config::EngineConfigLock>,
    traffic_filters_lock: Arc<traffic_filter::TrafficFiltersLock>,
    pause_reasons_lock: Arc<health_alert::PauseReasonsLock>,
    dai_writes_lock: Arc<dai::DaiWritesLock>,
) -> Schema {
    let mut builder = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .data(store)
    .data(detection_arrivals)
    .data(active_query_send_gate)
    .data(agent_manager)
    .data(package_deployer)
    .data(host_onboarder)
    .data(cert_manager)
    .data(endpoint_manager)
    .data(node::ManagerNodeHostname(manager_node_hostname))
    .data(tls_reload_handle)
    .data(Arc::clone(
        customer_data_deletion_manager.time_series_generation_policies_lock(),
    ))
    .data(Arc::clone(
        customer_data_deletion_manager.packet_hold_operations(),
    ))
    .data(customer_data_deletion_manager)
    .data(network_lists_lock)
    .data(engine_config_lock)
    .data(traffic_filters_lock)
    .data(pause_reasons_lock)
    .data(dai_writes_lock)
    .data(dai::ProductVersion(product_version))
    .extension(health::LiveStateExtension)
    .extension(install_state::LatestBuildMemoExtension)
    .extension(dai::UnechoedCriticalityExtension)
    .extension(MaintenanceExtension::with_confirmation(
        maintenance_gate,
        confirmation_mode.enabled,
    ))
    .data(confirmation_mode)
    .extension(crate::confirmation::DeliveryExtension)
    // Keep this last so parser errors are safe before other extensions see them.
    .extension(secret_document_errors::SecretDocumentErrors);
    if let Some(ip_locator) = ip_locator {
        builder = builder.data(ip_locator);
    }
    builder.finish()
}

/// A set of queries defined in the schema.
///
/// Queries and subscriptions remain available in confirmation mode. The
/// restoreRecord query reports the persisted record, which may already be
/// released while the running server still refuses changes.
#[derive(MergedObject, Default)]
pub struct Query(
    SubQueryOneA,
    SubQueryOneB,
    SubQueryTwoA,
    SubQueryTwoB,
    dai::DaiQuery,
);

#[derive(MergedObject, Default)]
struct SubQueryOneA(
    category::CategoryQuery,
    cluster::ClusterQuery,
    clustering_model_type::ClusteringModelTypeQuery,
    customer_data_deletion::CustomerDataDeletionQuery,
    db_management::DbManagementQuery,
    detection_model::DetectionModelQuery,
    engine_instance::EngineInstanceQuery,
    event::EventQuery,
    event::EventGroupQuery,
    senta_endpoint::SentaEndpointQuery,
    senta_endpoint::EndpointRulePackQuery,
);

#[derive(MergedObject, Default)]
struct SubQueryOneB(
    customer_network::CustomerNetworkQuery,
    channel::ChannelQuery,
    network_list::NetworkListQuery,
    detection_scenario::DetectionScenarioQuery,
    indicator::IndicatorQuery,
    ip_location::IpLocationQuery,
    model::ModelQuery,
    network::NetworkQuery,
    node::NodeQuery,
    node::NodeStatusQuery,
    health::HealthQuery,
    health::HealthHostQuery,
    packet_hold::PacketClosedTimeQuery,
    packet_hold::PacketHoldQuery,
    packet_hold::PacketStorageStatusQuery,
    qualifier::QualifierQuery,
    outlier::OutlierQuery,
);

#[derive(MergedObject, Default)]
struct SubQueryTwoA(
    packet_hold::PacketExtractionQuery,
    config_revision::ConfigRevisionQuery,
    health_alert::HealthAlertQueries,
    time_series_generation::TimeSeriesGenerationPolicyQuery,
    statistics::StatisticsQuery,
    status::StatusQuery,
    tags::WorkflowTagQuery,
    template::TemplateQuery,
    tor_exit_node::TorExitNodeQuery,
    label_db::LabelDbQuery,
    training::TrainingQuery,
);

#[derive(MergedObject, Default)]
struct SubQueryTwoB(
    confirmation::ConfirmationQuery,
    signature::SignatureQuery,
    indicator_list::IndicatorListQuery,
    core_component::CoreComponentQuery,
    operation_attempt::OperationAttemptQuery,
    trusted_domain::TrustedDomainQuery,
    traffic_filter::TrafficFilterQuery,
    trusted_user_agent::UserAgentQuery,
    node::BindAddrQuery,
    node::OnboardingQuery,
    node::TimeSyncQuery,
    system_log_collector::SystemLogCollectorQuery,
);

/// A set of mutations defined in the schema.
///
/// Caller-selected shared entries can be refused with `NAME_TAKEN`,
/// `NAME_INVALID`, `ENTRY_CHANGED` or `NOT_FOUND` in `extensions.code`.
/// Node hostname conflicts return `HOSTNAME_TAKEN`.
///
/// On a server started in confirmation mode, every mutation document is
/// refused before resolvers run with `CONFIRMATION_MODE` (HTTP 409), except
/// answerSensor, confirmSensors, setEndpointActiveList and
/// releaseConfirmationMode. Every operation and fragment is checked, even
/// when unselected. A mixed document is refused as a whole. Maintenance
/// remains independent, applies to the exceptions and takes precedence with
/// MAINTENANCE (HTTP 503). After release, changes stay refused until restart.
#[derive(MergedObject, Default)]
pub struct Mutation(
    SubMutationOneA,
    SubMutationOneB,
    SubMutationTwoA,
    SubMutationTwoB,
    dai::DaiMutation,
);

#[derive(MergedObject, Default)]
struct SubMutationOneA(
    category::CategoryMutation,
    cert::CertMutation,
    cluster::ClusterMutation,
    customer_data_deletion::CustomerDataDeletionMutation,
    db_management::DbManagementMutation,
    engine_instance::EngineInstanceMutation,
    senta_endpoint::SentaEndpointMutation,
    senta_endpoint::EndpointRulePackMutation,
);

#[derive(MergedObject, Default)]
struct SubMutationOneB(
    customer_network::CustomerNetworkMutation,
    channel::ChannelMutation,
    network_list::NetworkListMutation,
    detection_scenario::DetectionScenarioMutation,
    indicator::IndicatorMutation,
    model::ModelMutation,
    network::NetworkMutation,
    node::NodeControlMutation,
    node::NodeMutation,
    outlier::OutlierMutation,
    packet_hold::PacketHoldMutation,
    packet_hold::PacketExtractionMutation,
);

#[derive(MergedObject, Default)]
struct SubMutationTwoA(
    health_alert::HealthAlertMutations,
    qualifier::QualifierMutation,
    time_series_generation::TimeSeriesGenerationPolicyMutation,
    status::StatusMutation,
    tags::WorkflowTagMutation,
    template::TemplateMutation,
    tor_exit_node::TorExitNodeMutation,
    training::TrainingMutation,
);

#[derive(MergedObject, Default)]
struct SubMutationTwoB(
    confirmation::ConfirmationMutation,
    signature::SignatureMutation,
    indicator_list::IndicatorListMutation,
    label_db::LabelDbMutation,
    node::DeployMutation,
    trusted_domain::TrustedDomainMutation,
    traffic_filter::TrafficFilterMutation,
    trusted_user_agent::UserAgentMutation,
    node::TimeSyncMutation,
    system_log_collector::SystemLogCollectorMutation,
);

/// A set of subscription defined in the schema.
#[derive(MergedSubscription, Default)]
pub struct Subscription(
    detection_arrivals::DetectionArrivalSubscription,
    senta_endpoint::SentaEndpointSubscription,
);

#[derive(Debug)]
pub struct ParseEnumError;

async fn query<Name, EdgeName, Cursor, Node, ConnectionFields, F, R, E>(
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    f: F,
) -> Result<Connection<Cursor, Node, ConnectionFields, EmptyFields, Name, EdgeName>>
where
    Name: ConnectionNameType,
    EdgeName: EdgeNameType,
    Cursor: CursorType + Send + Sync,
    <Cursor as CursorType>::Error: fmt::Display + Send + Sync + 'static,
    Node: OutputType,
    ConnectionFields: ObjectType,
    F: FnOnce(Option<Cursor>, Option<Cursor>, Option<usize>, Option<usize>) -> R,
    R: Future<
        Output = Result<Connection<Cursor, Node, ConnectionFields, EmptyFields, Name, EdgeName>, E>,
    >,
    E: Into<async_graphql::Error>,
{
    let (first, last) = connection_size(after.is_some(), before.is_some(), first, last)?;

    async_graphql::connection::query(after, before, first, last, |after, before, first, last| {
        f(after, before, first, last)
    })
    .await
}

async fn query_with_constraints<Node, ConnectionFields, Name, F, R, E>(
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    f: F,
) -> Result<Connection<OpaqueCursor<Vec<u8>>, Node, ConnectionFields, EmptyFields, Name>>
where
    Node: OutputType,
    ConnectionFields: ObjectType,
    Name: ConnectionNameType,
    F: FnOnce(
        Option<OpaqueCursor<Vec<u8>>>,
        Option<OpaqueCursor<Vec<u8>>>,
        Option<usize>,
        Option<usize>,
    ) -> R,
    R: Future<
        Output = Result<
            Connection<OpaqueCursor<Vec<u8>>, Node, ConnectionFields, EmptyFields, Name>,
            E,
        >,
    >,
    E: Into<async_graphql::Error>,
{
    extra_validate_pagination_params(
        after.is_some(),
        before.is_some(),
        first.is_some(),
        last.is_some(),
    )?;
    let (first, last) = connection_size(after.is_some(), before.is_some(), first, last)?;

    async_graphql::connection::query(after, before, first, last, |after, before, first, last| {
        f(after, before, first, last)
    })
    .await
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("The value of first and last must be within 0-100")]
    InvalidLimitValue,
    #[error("You must provide a `first` or `last` value to properly paginate a connection.")]
    InvalidPaginationArgumentsAfterBefore,
    #[error("`after` and `last` should not be provided at the same time")]
    InvalidPaginationArgumentsAfterLast,
    #[error("`before` and `first` should not be provided at the same time")]
    InvalidPaginationArgumentsBeforeFirst,
    #[error("Missing validation")]
    MissingValidation,
}

const MAX_CONNECTION_SIZE: i32 = 100;

fn connection_size(
    after: bool,
    before: bool,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<(Option<i32>, Option<i32>), Error> {
    match (after, before, first, last) {
        (true, true, None, None) | (_, false, None, None) => Ok((Some(MAX_CONNECTION_SIZE), None)),
        (false, true, None, None) => Ok((None, Some(MAX_CONNECTION_SIZE))),
        (_, _, Some(first), _) => Ok((Some(limit(first)?), None)),
        (_, _, _, Some(last)) => Ok((None, Some(limit(last)?))),
    }
}

fn limit(len: i32) -> Result<i32, Error> {
    if (0..=MAX_CONNECTION_SIZE).contains(&len) {
        Ok(len)
    } else {
        Err(Error::InvalidLimitValue)
    }
}

#[allow(clippy::fn_params_excessive_bools)]
fn extra_validate_pagination_params(
    after: bool,
    before: bool,
    first: bool,
    last: bool,
) -> Result<(), Error> {
    match (after, before, first, last) {
        (true, true, _, _) => Err(Error::InvalidPaginationArgumentsAfterBefore),
        (true, _, _, true) => Err(Error::InvalidPaginationArgumentsAfterLast),
        (_, true, true, _) => Err(Error::InvalidPaginationArgumentsBeforeFirst),
        _ => Ok(()),
    }
}

// parameters for trend
const DEFAULT_CUTOFF_RATE: f64 = 0.1;
const DEFAULT_TRENDI_ORDER: i32 = 4;
// 20 is an initial value chosen to limit trend-filter design cost and may be
// changed if the allowed range needs to change.
const MAX_TRENDI_ORDER: i32 = 20;
// The width of the window a time-series query covers when a bound is omitted.
const DEFAULT_TIME_SERIES_WIDTH_NANOS: u64 = 2 * 60 * 60 * 1_000_000_000;
// Limits on the sum of zero-filled series lengths a time-series query may
// compute and return, respectively.
const COMPUTATION_SERIES_BUDGET: u128 = 1_000_000;
const RESPONSE_SERIES_BUDGET: u128 = 100_000;

struct CutoffRate;

impl async_graphql::validators::CustomValidator<f64> for CutoffRate {
    fn check(&self, value: &f64) -> Result<(), InputValueError<f64>> {
        if *value > 1.0 {
            Err(InputValueError::custom(format!(
                "the value is {value}, must be less than or equal to 1"
            )))
        } else if *value > 0.0 {
            Ok(())
        } else {
            Err(InputValueError::custom(format!(
                "the value is {value}, must be greater than 0"
            )))
        }
    }
}

pub(crate) fn get_store<'a>(ctx: &'a Context<'a>) -> Result<std::sync::RwLockReadGuard<'a, Store>> {
    Ok(ctx
        .data::<Arc<RwLock<Store>>>()?
        .read()
        .unwrap_or_else(|e| panic!("RwLock poisoned: {e}")))
}

/// Returns `bytes` as lowercase hexadecimal characters, an empty string for no
/// bytes.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            write!(text, "{byte:02x}").expect("writing to a String does not fail");
            text
        })
}

pub(crate) fn process_load_edges<'a, T, I, R>(
    table: &'a T,
    after: Option<OpaqueCursor<Vec<u8>>>,
    before: Option<OpaqueCursor<Vec<u8>>>,
    first: Option<usize>,
    last: Option<usize>,
    prefix: Option<&[u8]>,
    predicate: impl Fn(&R) -> bool,
) -> (Vec<anyhow::Result<R>>, bool, bool)
where
    T: database::Iterable<'a, I>,
    I: Iterator<Item = anyhow::Result<R>>,
    R: database::UniqueKey,
{
    let after = after.map(|cursor| cursor.0);
    let before = before.map(|cursor| cursor.0);

    let (nodes, has_previous, has_next) = if let Some(first) = first {
        let (nodes, has_more) = collect_edges(
            table,
            Direction::Forward,
            after.as_deref(),
            before.as_deref(),
            prefix,
            first,
            predicate,
        );
        (nodes, false, has_more)
    } else {
        let Some(last) = last else { unreachable!() };
        let (mut nodes, has_more) = collect_edges(
            table,
            Direction::Reverse,
            before.as_deref(),
            after.as_deref(),
            prefix,
            last,
            predicate,
        );
        nodes.reverse();
        (nodes, has_more, false)
    };

    (nodes, has_previous, has_next)
}

fn load_edges_interim<'a, T, I, R>(
    table: &'a T,
    operation: &'static str,
    after: Option<OpaqueCursor<Vec<u8>>>,
    before: Option<OpaqueCursor<Vec<u8>>>,
    first: Option<usize>,
    last: Option<usize>,
    prefix: Option<&[u8]>,
) -> Result<(Vec<R>, bool, bool)>
where
    T: database::Iterable<'a, I>,
    I: Iterator<Item = anyhow::Result<R>>,
    R: database::UniqueKey,
{
    let (nodes, has_previous, has_next) =
        process_load_edges(table, after, before, first, last, prefix, |_| true);

    let nodes = nodes
        .into_iter()
        .map(|res| res.map_store_failure(operation))
        .collect::<Result<Vec<_>>>()?;
    Ok((nodes, has_previous, has_next))
}

#[allow(clippy::type_complexity)]
fn load_edges<'a, T, I, R, N, A, NodesField>(
    table: &'a T,
    operation: &'static str,
    after: Option<OpaqueCursor<Vec<u8>>>,
    before: Option<OpaqueCursor<Vec<u8>>>,
    first: Option<usize>,
    last: Option<usize>,
    additional_fields: A,
) -> Result<Connection<OpaqueCursor<Vec<u8>>, N, A, EmptyFields, NodesField>>
where
    T: database::Iterable<'a, I>,
    I: Iterator<Item = anyhow::Result<R>>,
    R: database::UniqueKey,
    N: From<R> + OutputType,
    A: ObjectType,
    NodesField: ConnectionNameType,
{
    let (nodes, has_previous, has_next) =
        process_load_edges(table, after, before, first, last, None, |_| true);

    for node in &nodes {
        let Err(e) = node else { continue };
        return Err(store_failure::store_failure(operation, e));
    }

    let mut connection =
        Connection::with_additional_fields(has_previous, has_next, additional_fields);
    connection.edges.extend(nodes.into_iter().map(|node| {
        let Ok(node) = node else { unreachable!() };
        let key = node.unique_key().as_ref().to_vec();
        Edge::new(OpaqueCursor(key), node.into())
    }));
    Ok(connection)
}

fn collect_edges<'a, T, I, R>(
    table: &'a T,
    dir: Direction,
    from: Option<&[u8]>,
    to: Option<&[u8]>,
    prefix: Option<&[u8]>,
    count: usize,
    predicate: impl Fn(&R) -> bool,
) -> (Vec<anyhow::Result<R>>, bool)
where
    T: database::Iterable<'a, I>,
    I: Iterator<Item = anyhow::Result<R>>,
    R: database::UniqueKey,
{
    let iter = if let Some(prefix) = prefix {
        table.prefix_iter(dir, from, prefix)
    } else {
        table.iter(dir, from)
    };

    let edges = iter
        .skip_while(|item| {
            from.is_some_and(|cursor| {
                item.as_ref()
                    .is_ok_and(|row| row.unique_key().as_ref() == cursor)
            })
        })
        .take_while(|item| {
            to.is_none_or(|cursor| {
                item.as_ref()
                    .is_ok_and(|row| row.unique_key().as_ref() < cursor)
            })
        });

    let mut nodes = edges
        .filter(|item| match item {
            Ok(node) => predicate(node),
            Err(_) => true, // Errors will be handled by the caller
        })
        .take(count + 1)
        .collect::<Vec<_>>();
    let has_more = nodes.len() > count;
    if has_more {
        nodes.pop();
    }
    (nodes, has_more)
}

#[derive(Debug, PartialEq)]
pub(crate) enum RoleGuard {
    Role(database::Role),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomerIds(pub Option<Vec<u32>>);

impl RoleGuard {
    pub(crate) fn new(role: database::Role) -> Self {
        Self::Role(role)
    }
}

impl Guard for RoleGuard {
    async fn check(&self, ctx: &Context<'_>) -> Result<()> {
        if ctx.data_opt::<Self>() == Some(self) {
            Ok(())
        } else {
            Err("Forbidden".into())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAddress(pub IpAddr);

#[Scalar]
impl ScalarType for IpAddress {
    fn parse(value: Value) -> InputValueResult<Self> {
        match value {
            Value::String(s) => s
                .parse::<IpAddr>()
                .map(IpAddress)
                .map_err(|_| InputValueError::custom(format!("Invalid IP address: {s}"))),
            _ => Err(InputValueError::expected_type(value)),
        }
    }

    fn to_value(&self) -> Value {
        Value::String(self.0.to_string())
    }
}

type TimeCount = (i64, usize); // (utc_timestamp_nano, count)

// Validate even two-point series, which do not otherwise need filling.
fn minimum_time_interval(series: &[TimeCount]) -> anyhow::Result<Option<i64>> {
    series.windows(2).try_fold(None, |minimum, pair| {
        let interval = pair[1]
            .0
            .checked_sub(pair[0].0)
            .ok_or_else(|| anyhow::anyhow!("timestamp interval overflow"))?;
        anyhow::ensure!(
            interval > 0,
            "timestamps must be strictly increasing (no duplicates)"
        );
        Ok(Some(
            minimum.map_or(interval, |value: i64| value.min(interval)),
        ))
    })
}

/// Returns the range a time-series query selects for the given bounds.
///
/// Both bounds are used as given. A single bound covers
/// `DEFAULT_TIME_SERIES_WIDTH_NANOS` from it, saturating at the `i64` limits,
/// and no bound covers that width up to the latest stored value.
fn time_series_range(start: Option<i64>, end: Option<i64>) -> database::TimeSeriesRange {
    match (start, end) {
        (Some(_), Some(_)) => database::TimeSeriesRange::Between { start, end },
        (Some(start), None) => database::TimeSeriesRange::Between {
            start: Some(start),
            end: Some(start.saturating_add_unsigned(DEFAULT_TIME_SERIES_WIDTH_NANOS)),
        },
        (None, Some(end)) => database::TimeSeriesRange::Between {
            start: Some(end.saturating_sub_unsigned(DEFAULT_TIME_SERIES_WIDTH_NANOS)),
            end: Some(end),
        },
        (None, None) => database::TimeSeriesRange::Latest {
            width: DEFAULT_TIME_SERIES_WIDTH_NANOS,
        },
    }
}

#[derive(Clone, Copy)]
enum SeriesBudget {
    Computation,
    Response,
}

/// Refuses a series length `sum` over `budget`, advising the arguments the
/// query can narrow: `start` and `end` unless `has_time`, and `size` for the
/// response budget when `has_size`.
fn check_series_budget(
    sum: u128,
    budget: SeriesBudget,
    has_time: bool,
    has_size: bool,
) -> async_graphql::Result<()> {
    let (name, limit) = match budget {
        SeriesBudget::Computation => ("computation", COMPUTATION_SERIES_BUDGET),
        SeriesBudget::Response => ("response", RESPONSE_SERIES_BUDGET),
    };
    if sum > limit {
        let mut message = format!("{name} budget exceeded: series length sum {sum}, limit {limit}");
        if !has_time {
            message.push_str("; narrow the query period using start and end");
        }
        if has_size && matches!(budget, SeriesBudget::Response) {
            message.push_str("; lower size");
        }
        return Err(async_graphql::Error::new(message));
    }
    Ok(())
}

fn zero_filled_length(series: &[TimeCount]) -> anyhow::Result<u128> {
    let interval = minimum_time_interval(series)?;
    let mut length = u128::try_from(series.len())?;
    if series.len() >= 3
        && let Some(interval) = interval
    {
        for pair in series.windows(2) {
            // Subtraction and ordering were checked by minimum_time_interval.
            let slots = (pair[1].0 - pair[0].0) / interval;
            length += u128::try_from(slots - 1)?;
        }
    }
    Ok(length)
}

fn fill_vacant_time_slots(series: &[TimeCount]) -> anyhow::Result<Vec<TimeCount>> {
    let length = usize::try_from(zero_filled_length(series)?)?;
    let mut filled = Vec::new();
    filled.try_reserve_exact(length)?;
    let interval = minimum_time_interval(series)?;
    for (index, element) in series.iter().enumerate() {
        if series.len() >= 3
            && index > 0
            && let Some(interval) = interval
        {
            let previous = series[index - 1].0;
            let slots = (element.0 - previous) / interval;
            for slot in 1..slots {
                let offset = slot
                    .checked_mul(interval)
                    .ok_or_else(|| anyhow::anyhow!("timestamp offset overflow"))?;
                let time = previous
                    .checked_add(offset)
                    .ok_or_else(|| anyhow::anyhow!("filled timestamp overflow"))?;
                filled.push((time, 0));
            }
        }
        filled.push(*element);
    }
    Ok(filled)
}

fn get_trend(
    series: &[TimeCount],
    cutoff_rate: f64,
    trendi_order: i32,
) -> Result<Vec<f64>, vinum::InvalidInput> {
    let original: Vec<f64> = series
        .iter()
        .map(|s| s.1.to_f64().expect("safe: usize -> f64"))
        .collect();
    let cutoff_len = cutoff_rate * original.len().to_f64().expect("safe: usize -> f64");
    let cutoff_frequency = 1.0 / cutoff_len;
    let sections = signal::filter::design::butter(trendi_order, cutoff_frequency)?;
    let trend = signal::filter::filtfilt(&sections, &original)?;
    if trend.iter().any(|&value| trend_count(value).is_none()) {
        return Err(vinum::InvalidInput::Value(
            "trend contains a non-finite or unrepresentable count".to_owned(),
        ));
    }
    Ok(trend)
}

// Keep this conversion shared by validation and both response builders.
fn trend_count(value: f64) -> Option<usize> {
    if !value.is_finite() {
        return None;
    }
    value.max(0.0).round().to_usize()
}

#[cfg(test)]
struct MockAgentManager {}

#[cfg(test)]
impl_test_agent_manager! { MockAgentManager {
    async fn request_customer_data_deletion(
        &self,
        _targets: &[crate::customer_data_deletion::CustomerDataDeletionTarget],
    ) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn broadcast_trusted_domains(&self) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn send_agent_specific_internal_networks(
        &self,
        _networks: &[customer::NetworksTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        Ok(vec!["semi-supervised@hostA".to_string()])
    }

    async fn send_agent_specific_exclusion_list(
        &self,
        _networks: &[customer::NetworkListItemsTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        Ok(vec![
            "semi-supervised@hostA".to_string(),
            "semi-supervised@hostB".to_string(),
        ])
    }

    async fn send_agent_specific_watchlist(
        &self,
        _networks: &[customer::NetworkListItemsTargetAgentLookupKeysPair],
    ) -> Result<Vec<String>, anyhow::Error> {
        Ok(vec![
            "semi-supervised@hostA".to_string(),
            "semi-supervised@hostB".to_string(),
            "semi-supervised@hostC".to_string(),
        ])
    }

    async fn online_apps_by_host_id(
        &self,
    ) -> Result<std::collections::HashMap<String, Vec<(String, String)>>, anyhow::Error> {
        Ok(std::collections::HashMap::new())
    }

    // The mock host advertises the rollback supervisor, so the deployment
    // mutations' default `ROLLBACK` is not refused by the capability gate. A
    // test about the gate itself substitutes its own manager.
    async fn capabilities(
        &self,
        _hostname: &str,
    ) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
        Ok(
            std::iter::once(review_protocol::types::capability::ROLLBACK_SUPERVISOR.to_string())
                .collect(),
        )
    }

    // A mock host reports no resource usage and answers no ping. Both are
    // errors rather than `unimplemented!()` because the status read path calls
    // them for every node it renders and discards the failure, so a panic here
    // would make `nodeStatusList` untestable through this schema for reasons
    // that have nothing to do with what a test is asserting.
    async fn get_resource_usage(&self, _hostname: &str) -> Result<ResourceUsage, anyhow::Error> {
        anyhow::bail!("the mock host reports no resource usage")
    }

    async fn ping(&self, _hostname: &str) -> Result<std::time::Duration, anyhow::Error> {
        anyhow::bail!("the mock host answers no ping")
    }

} }

/// What a [`MockPackageDeployer`] does with the four operations that fail with
/// [`DeployError`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum MockDeployFailure {
    /// Every operation succeeds.
    #[default]
    None,
    PortAllocationConflict,
    HostPortOccupied,
    HostOccupancyUnavailable,
    RequestKey,
    CleanupPending,
    BuildNotServable,
    /// An arbitrary `anyhow::Error`, which reaches the caller as
    /// [`DeployError::Other`] through `?` rather than by being named.
    Arbitrary,
}

/// Fails with an arbitrary `anyhow::Error`, so that a caller's `?` is what
/// turns it into [`DeployError::Other`].
#[cfg(test)]
fn arbitrary_deploy_failure() -> Result<(), anyhow::Error> {
    Err(anyhow::anyhow!(
        "the host answered something this stub does not model"
    ))
}

/// The installed build an `update_target` call names, as the stub keys it:
/// `(version, commit)`, or `None` when nothing is installed.
#[cfg(test)]
type InstalledKey = Option<(String, String)>;

/// Turns a borrowed installed build into the stub's key.
#[cfg(test)]
fn installed_key(installed: Option<(&str, &str)>) -> InstalledKey {
    installed.map(|(version, commit)| (version.to_string(), commit.to_string()))
}

/// The `update_target` and `servable_builds` answers a [`MockPackageDeployer`]
/// gives, and the record of what `update_target` was asked.
///
/// A test holds an `Arc` of the same stub it hands the schema, so it can read
/// the call log back afterwards: the read path promises one lookup per
/// package-id and installed build per query however many rows carry that
/// build, and only a counting stub can hold it to that.
#[cfg(test)]
#[derive(Default)]
struct LatestBuildStub {
    /// The `update_target` answer for each package-id and installed build. A
    /// pair absent from the map answers `Ok(None)` unless its package-id is in
    /// `failing`.
    answers: std::collections::HashMap<(String, InstalledKey), BuildId>,
    /// The package-ids whose lookups fail, whatever build is installed.
    failing: std::collections::HashSet<String>,
    /// The package-id and installed build pairs whose lookup fails, while
    /// other installed builds of the same package answer.
    failing_builds: std::collections::HashSet<(String, InstalledKey)>,
    /// The `servable_builds` answer for each package-id; absent is empty.
    servable: std::collections::HashMap<String, Vec<crate::backend::ServableBuild>>,
    /// Every `update_target` call, as the package-id and installed build it
    /// named, in the order it was made.
    calls: std::sync::Mutex<Vec<(String, InstalledKey)>>,
    /// The package-id and installed build whose lookup parks until the test
    /// releases it, which is how a test holds one lookup open while another
    /// runs.
    gates: std::collections::HashMap<(String, InstalledKey), Arc<tokio::sync::Notify>>,
}

#[cfg(test)]
impl LatestBuildStub {
    /// Answers `update_target(package_id, installed)` with `target`.
    fn with_update(
        mut self,
        package_id: &str,
        installed: Option<(&str, &str)>,
        (version, commit): (&str, &str),
    ) -> Self {
        self.answers.insert(
            (package_id.to_string(), installed_key(installed)),
            BuildId {
                version: version.to_string(),
                commit: commit.to_string(),
            },
        );
        self
    }

    /// Fails every lookup of `package_id`, and its `servable_builds`.
    fn with_failure(mut self, package_id: &str) -> Self {
        self.failing.insert(package_id.to_string());
        self
    }

    /// Fails the lookup of `installed` of `package_id` alone.
    fn with_failing_build(mut self, package_id: &str, installed: Option<(&str, &str)>) -> Self {
        self.failing_builds
            .insert((package_id.to_string(), installed_key(installed)));
        self
    }

    /// Answers `servable_builds(package_id)` with `builds`.
    fn with_servable(
        mut self,
        package_id: &str,
        builds: Vec<crate::backend::ServableBuild>,
    ) -> Self {
        self.servable.insert(package_id.to_string(), builds);
        self
    }

    /// Parks the lookup of `installed` of `package_id` until `gate` is
    /// notified.
    fn with_gate(
        mut self,
        package_id: &str,
        installed: Option<(&str, &str)>,
        gate: Arc<tokio::sync::Notify>,
    ) -> Self {
        self.gates
            .insert((package_id.to_string(), installed_key(installed)), gate);
        self
    }

    async fn update_target(
        &self,
        package_id: &str,
        installed: Option<&BuildId>,
    ) -> Result<Option<BuildId>, anyhow::Error> {
        let key = (
            package_id.to_string(),
            installed.map(|build| (build.version.clone(), build.commit.clone())),
        );
        self.calls
            .lock()
            .unwrap_or_else(|e| panic!("Mutex poisoned: {e}"))
            .push(key.clone());
        if let Some(gate) = self.gates.get(&key) {
            gate.notified().await;
        }
        if self.failing.contains(package_id) || self.failing_builds.contains(&key) {
            anyhow::bail!("the build store could not be read");
        }
        Ok(self.answers.get(&key).cloned())
    }

    fn servable_builds(
        &self,
        package_id: &str,
    ) -> Result<Vec<crate::backend::ServableBuild>, anyhow::Error> {
        if self.failing.contains(package_id) {
            anyhow::bail!("the build store could not be read");
        }
        Ok(self.servable.get(package_id).cloned().unwrap_or_default())
    }

    /// Returns how many lookups named `package_id`, whatever was installed.
    fn calls(&self, package_id: &str) -> usize {
        self.calls
            .lock()
            .unwrap_or_else(|e| panic!("Mutex poisoned: {e}"))
            .iter()
            .filter(|(asked, _)| asked.as_str() == package_id)
            .count()
    }

    /// Returns the installed builds the lookups of `package_id` named, in the
    /// order they were made.
    fn installed_asked(&self, package_id: &str) -> Vec<InstalledKey> {
        self.calls
            .lock()
            .unwrap_or_else(|e| panic!("Mutex poisoned: {e}"))
            .iter()
            .filter(|(asked, _)| asked.as_str() == package_id)
            .map(|(_, installed)| installed.clone())
            .collect()
    }

    /// Returns how many lookups were made in total.
    fn total_calls(&self) -> usize {
        self.calls
            .lock()
            .unwrap_or_else(|e| panic!("Mutex poisoned: {e}"))
            .len()
    }
}

/// The `is_build_withdrawn` answers a [`MockPackageDeployer`] gives, and the
/// record of what it was asked.
///
/// It is a sibling of [`LatestBuildStub`] rather than part of it, so that each
/// call log counts one method and a test can tell the two checks apart. A
/// build absent from `withdrawn` and `failing` answers `Ok(false)`.
#[cfg(test)]
#[derive(Default)]
struct WithdrawalStub {
    /// The `(package-id, version, commit)` triples that are withdrawn.
    withdrawn: std::collections::HashSet<(String, String, String)>,
    /// The `(package-id, version, commit)` triples whose check fails.
    failing: std::collections::HashSet<(String, String, String)>,
    /// Every `(package-id, version, commit)` asked about, in the order it was
    /// asked.
    calls: std::sync::Mutex<Vec<(String, String, String)>>,
    /// The triples whose check parks until the test releases it.
    gates: std::collections::HashMap<(String, String, String), Arc<tokio::sync::Notify>>,
}

#[cfg(test)]
impl WithdrawalStub {
    fn key(package_id: &str, version: &str, commit: &str) -> (String, String, String) {
        (
            package_id.to_string(),
            version.to_string(),
            commit.to_string(),
        )
    }

    fn with_withdrawn(mut self, package_id: &str, version: &str, commit: &str) -> Self {
        self.withdrawn
            .insert(Self::key(package_id, version, commit));
        self
    }

    fn with_failure(mut self, package_id: &str, version: &str, commit: &str) -> Self {
        self.failing.insert(Self::key(package_id, version, commit));
        self
    }

    /// Parks the check of the given build until `gate` is notified.
    fn with_gate(
        mut self,
        package_id: &str,
        version: &str,
        commit: &str,
        gate: Arc<tokio::sync::Notify>,
    ) -> Self {
        self.gates
            .insert(Self::key(package_id, version, commit), gate);
        self
    }

    async fn is_build_withdrawn(
        &self,
        package_id: &str,
        build: &BuildId,
    ) -> Result<bool, anyhow::Error> {
        let key = Self::key(package_id, &build.version, &build.commit);
        self.calls
            .lock()
            .unwrap_or_else(|e| panic!("Mutex poisoned: {e}"))
            .push(key.clone());
        if let Some(gate) = self.gates.get(&key) {
            gate.notified().await;
        }
        if self.failing.contains(&key) {
            anyhow::bail!("the trust tree could not be read");
        }
        Ok(self.withdrawn.contains(&key))
    }

    /// Returns how many times the given build was asked about.
    fn calls(&self, package_id: &str, version: &str, commit: &str) -> usize {
        let key = Self::key(package_id, version, commit);
        self.calls
            .lock()
            .unwrap_or_else(|e| panic!("Mutex poisoned: {e}"))
            .iter()
            .filter(|asked| **asked == key)
            .count()
    }

    /// Returns how many checks were made in total.
    fn total_calls(&self) -> usize {
        self.calls
            .lock()
            .unwrap_or_else(|e| panic!("Mutex poisoned: {e}"))
            .len()
    }
}

#[cfg(test)]
#[derive(Default)]
struct MockPackageDeployer {
    failure: MockDeployFailure,
    builds: Arc<LatestBuildStub>,
    withdrawals: Arc<WithdrawalStub>,
}

#[cfg(test)]
impl MockPackageDeployer {
    fn failing(failure: MockDeployFailure) -> Self {
        Self {
            failure,
            ..Self::default()
        }
    }

    /// Builds a deployer answering `update_target` and `servable_builds` from
    /// the given stub.
    fn with_builds(builds: Arc<LatestBuildStub>) -> Self {
        Self {
            builds,
            ..Self::default()
        }
    }

    /// Answers `is_build_withdrawn` from the given stub rather than with
    /// `Ok(false)` for every build.
    fn with_withdrawals(mut self, withdrawals: Arc<WithdrawalStub>) -> Self {
        self.withdrawals = withdrawals;
        self
    }

    fn check(&self) -> Result<(), DeployError> {
        match self.failure {
            MockDeployFailure::None => Ok(()),
            MockDeployFailure::PortAllocationConflict => Err(DeployError::PortAllocationConflict {
                host: "host1".to_string(),
                transport: ListenerTransport::Tcp,
                port: 38_370,
                owner: PortOwner {
                    component: "giganto".to_string(),
                    instance: 1,
                    listener_key: "ingest".to_string(),
                },
            }),
            MockDeployFailure::HostPortOccupied => Err(DeployError::HostPortOccupied {
                listener_key: "ingest".to_string(),
                transport: ListenerTransport::Udp,
                port: 38_371,
            }),
            MockDeployFailure::HostOccupancyUnavailable => {
                Err(DeployError::HostOccupancyUnavailable {
                    host: "host1".to_string(),
                    reason: "the host did not answer".to_string(),
                })
            }
            MockDeployFailure::RequestKey => Err(DeployError::RequestKey(
                review_database::RequestKeyError::MalformedRequestKey {
                    request_key: "not-a-uuid".to_string(),
                },
            )),
            MockDeployFailure::CleanupPending => Err(DeployError::CleanupPending {
                host: "host1".to_string(),
                target: "giganto".to_string(),
                instance: Some(1),
                operation_id: OperationId::new("b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e".to_string()),
            }),
            MockDeployFailure::BuildNotServable => Err(DeployError::BuildNotServable {
                target: "giganto".to_string(),
            }),
            MockDeployFailure::Arbitrary => {
                arbitrary_deploy_failure()?;
                Ok(())
            }
        }
    }

    fn operation_id() -> OperationId {
        OperationId::new("11111111-2222-4333-8444-555555555555".to_string())
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl PackageDeployer for MockPackageDeployer {
    async fn apply_managed_config(
        &self,
        _host: &str,
        _target: &str,
        _instance: u32,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
        _secrets_only: bool,
        _request_key: &str,
    ) -> Result<crate::backend::ManagedConfigApplyOutcome, DeployError> {
        self.check()?;
        Ok(crate::backend::ManagedConfigApplyOutcome::Applied { digest: None })
    }

    async fn install(
        &self,
        _host: &str,
        _target: &str,
        _selector: BuildSelector,
        _on_failure: FailurePolicy,
        _bind_addrs: Option<Vec<BindAddrInput>>,
        _config_template: Option<String>,
        _request_key: &str,
        _run_as_root: bool,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(DeployOutcome, OperationId), DeployError> {
        self.check()?;
        Ok((DeployOutcome::Applied, Self::operation_id()))
    }

    async fn update(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
        _selector: BuildSelector,
        _on_failure: FailurePolicy,
        _secrets: Vec<review_protocol::types::node::ManagedSecret>,
    ) -> Result<(DeployOutcome, OperationId), DeployError> {
        self.check()?;
        Ok((DeployOutcome::Accepted, Self::operation_id()))
    }

    async fn reapply(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
        _profile: String,
    ) -> Result<(DeployOutcome, OperationId), DeployError> {
        self.check()?;
        Ok((DeployOutcome::Applied, Self::operation_id()))
    }

    async fn remove(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
    ) -> Result<OperationId, DeployError> {
        self.check()?;
        Ok(Self::operation_id())
    }

    async fn recommend_bind_addrs(
        &self,
        _host: &str,
        _target: &str,
    ) -> Result<Vec<ListenerBinding>, DeployError> {
        self.check()?;
        Ok(vec![ListenerBinding {
            listener_key: "ingest".to_string(),
            transport: ListenerTransport::Tcp,
            addr: SocketAddr::from(([127, 0, 0, 1], 38_370)),
        }])
    }

    // Answers from the stub the deployer was built with, which offers no
    // update at all unless a test put one there.
    async fn update_target(
        &self,
        target: &str,
        installed: Option<&BuildId>,
    ) -> Result<Option<BuildId>, anyhow::Error> {
        self.builds.update_target(target, installed).await
    }

    async fn config_templates(
        &self,
        _target: &str,
    ) -> Result<crate::backend::ConfigTemplateCatalog, anyhow::Error> {
        Ok(crate::backend::ConfigTemplateCatalog {
            required: false,
            templates: vec![],
        })
    }

    // Answers from the same stub, which lists no build unless a test put some
    // there. It leaves the stub's call log alone: that log counts
    // `update_target` lookups only.
    async fn servable_builds(
        &self,
        target: &str,
    ) -> Result<Vec<crate::backend::ServableBuild>, anyhow::Error> {
        self.builds.servable_builds(target)
    }

    // Answers from the withdrawal stub, which withdraws nothing unless a test
    // put a build there.
    async fn is_build_withdrawn(
        &self,
        target: &str,
        build: &BuildId,
    ) -> Result<bool, anyhow::Error> {
        self.withdrawals.is_build_withdrawn(target, build).await
    }

    async fn package_status(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
    ) -> Result<PackageState, anyhow::Error> {
        Ok(PackageState {
            version: "0.1.0".to_string(),
            commit: "0123456789abcdef".to_string(),
            lifecycle: ProtocolLifecycle::Running,
            bound_addrs: vec![],
            privilege_profile: None,
            managed_config_digest: None,
            managed_config_listen_port: None,
        })
    }

    async fn read_version(
        &self,
        _host: &str,
        _target: &str,
        _instance: Option<u32>,
    ) -> Result<Option<BuildId>, anyhow::Error> {
        Ok(None)
    }

    async fn register(
        &self,
        _service_name: &str,
        _host: &str,
        _instance: Option<u32>,
        _mode: DeliveryMode,
    ) -> Result<BootstrapMaterial, anyhow::Error> {
        Ok(BootstrapMaterial {
            role_id: "giganto".to_string(),
            wrapped_secret_id: "wrapped".to_string(),
            ca_anchor: vec![0x30, 0x82],
            expires_at: jiff::Timestamp::from_second(1_700_000_000)?,
            bootstrap_artifact: br#"{"registration_id":"giganto"}"#.to_vec(),
        })
    }

    async fn deregister(
        &self,
        _service_name: &str,
        _host: &str,
        _instance: Option<u32>,
    ) -> Result<(), anyhow::Error> {
        Ok(())
    }
}

/// An endpoint manager of a `REview` without Clumit Endpoint support.
#[cfg(test)]
struct MockEndpointManager;

#[cfg(test)]
#[async_trait::async_trait]
impl crate::backend::EndpointManager for MockEndpointManager {
    async fn register_customer(
        &self,
        _customer_id: u32,
        _customer_endpoint_id: uuid::Uuid,
        _key_name: &str,
        _install_id: &str,
        _keyset: &str,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn register_install(
        &self,
        _install_id: &str,
        _recovery_key: &str,
        _version: u64,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn set_active_list(
        &self,
        _update: Vec<u8>,
    ) -> Result<u64, crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn put_documents(
        &self,
        _documents: Vec<String>,
    ) -> Result<Vec<crate::backend::EndpointDocumentOutcome>, crate::backend::EndpointManagerError>
    {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn resolve_enrollment(
        &self,
        _attempt: crate::backend::EndpointEnrollmentAttemptKey,
        _resolution: crate::backend::EndpointEnrollmentResolution,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn submit_command(
        &self,
        _command: &str,
    ) -> Result<uuid::Uuid, crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn subscribe_shell_session(
        &self,
        _session_id: uuid::Uuid,
    ) -> Result<crate::backend::EndpointShellEvents, crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn send_shell_frames(
        &self,
        _session_id: uuid::Uuid,
        _frames: Vec<Vec<u8>>,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn build_endpoint_rule_pack(
        &self,
        _customer_id: u32,
        _selection: crate::backend::EndpointRuleSelection,
    ) -> Result<crate::backend::EndpointRulePack, crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }

    async fn customer_endpoint_data_deleted(
        &self,
        _customer_id: u32,
    ) -> Result<(), crate::backend::EndpointManagerError> {
        Err(crate::backend::EndpointManagerError::NotSupported)
    }
}

#[cfg(test)]
struct MockHostOnboarder {}

#[cfg(test)]
#[async_trait::async_trait]
impl HostOnboarder for MockHostOnboarder {
    async fn running_roxyd_builds(&self) -> Result<Vec<RunningRoxydBuild>, anyhow::Error> {
        Ok(vec![])
    }

    async fn onboard_host(
        &self,
        _host: &str,
        _build: &BuildId,
    ) -> Result<(HostOnboardingTicket, OperationId), anyhow::Error> {
        Ok((
            HostOnboardingTicket::new(
                JoinToken::new("s3cret-join-token".to_string()),
                "roxyd join --token <token>".to_string(),
                jiff::Timestamp::from_second(1_700_000_000)?,
                "clumit-security".to_string(),
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            ),
            OperationId::new("99999999-8888-4777-8666-555555555555".to_string()),
        ))
    }
}

#[cfg(test)]
#[derive(Default)]
struct TestCertManager {
    fail: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl CertManager for TestCertManager {
    fn cert_path(&self) -> std::result::Result<std::path::PathBuf, anyhow::Error> {
        Ok(std::path::PathBuf::new())
    }

    fn key_path(&self) -> std::result::Result<std::path::PathBuf, anyhow::Error> {
        Ok(std::path::PathBuf::new())
    }

    fn update_certificate(
        &self,
        _cert: String,
        _key: String,
    ) -> std::result::Result<Vec<ParsedCertificate>, anyhow::Error> {
        if self.fail.load(Ordering::SeqCst) {
            anyhow::bail!("certificate update failed");
        }
        Ok(vec![ParsedCertificate {
            common_name: Some("example.test".to_owned()),
            subject_alternative_name: Some(vec!["www.example.test".to_owned()]),
        }])
    }
}

/// The product version a [`TestSchema`] serves, as an embedding application
/// sets `ServerConfig::product_version`.
#[cfg(test)]
const TEST_PRODUCT_VERSION: &str = "1.2.3-test";

#[cfg(test)]
struct TestSchema {
    dir: tempfile::TempDir,        // to delete the data directory when dropped
    backup_dir: tempfile::TempDir, // to delete the backup directory when dropped
    store: Arc<RwLock<Store>>,
    schema: Schema,
    cert_manager: Arc<TestCertManager>,
    tls_reload_handle: Arc<Notify>,
    test_addr: Option<SocketAddr>, // to simulate the client address
    network_lists_lock: Arc<network_list::NetworkListsLock>,
    engine_config_lock: Arc<engine_config::EngineConfigLock>,
    traffic_filters_lock: Arc<traffic_filter::TrafficFiltersLock>,
    pause_reasons_lock: Arc<health_alert::PauseReasonsLock>,
    dai_writes_lock: Arc<dai::DaiWritesLock>,
    active_query_send_gate: crate::active_query::ActiveQuerySendGate,
    time_series_generation_policies_lock:
        Arc<time_series_generation::TimeSeriesGenerationPoliciesLock>,
    packet_hold_operations: Arc<PacketHoldOperations>,
    maintenance_gate: MaintenanceGate,
}

#[cfg(test)]
impl TestSchema {
    async fn new() -> Self {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {});
        Self::new_with_params(agent_manager, None).await
    }

    async fn new_with_event_country_locator(locator: Arc<ip2location::DB>) -> Self {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {});
        Self::new_with_params_and_event_country_locator(agent_manager, None, Some(locator)).await
    }

    async fn new_with_params(
        agent_manager: SharedAgentManager,
        test_addr: Option<SocketAddr>,
    ) -> Self {
        Self::new_with_params_and_event_country_locator(agent_manager, test_addr, None).await
    }

    /// Builds a schema whose package deployer is the given one.
    ///
    /// The install-state read path drives `update_target` through the deployer,
    /// so a test that exercises it substitutes a stub here rather than taking
    /// the default one's answers.
    async fn new_with_package_deployer(package_deployer: SharedPackageDeployer) -> Self {
        let agent_manager: SharedAgentManager = Arc::new(MockAgentManager {});
        Self::new_with_all(agent_manager, package_deployer, None, None).await
    }

    async fn new_with_params_and_event_country_locator(
        agent_manager: SharedAgentManager,
        test_addr: Option<SocketAddr>,
        event_country_locator: Option<Arc<ip2location::DB>>,
    ) -> Self {
        Self::new_with_all(
            agent_manager,
            Arc::new(MockPackageDeployer::default()),
            test_addr,
            event_country_locator,
        )
        .await
    }

    async fn new_with_all(
        agent_manager: SharedAgentManager,
        package_deployer: SharedPackageDeployer,
        test_addr: Option<SocketAddr>,
        event_country_locator: Option<Arc<ip2location::DB>>,
    ) -> Self {
        Self::build(
            agent_manager,
            package_deployer,
            test_addr,
            event_country_locator,
            None,
        )
        .await
    }

    /// Builds a schema whose host program names the Central Manager's node
    /// `manager_node_hostname`, as `ServerConfig::manager_node_hostname` does.
    async fn new_with_manager_node_hostname(
        agent_manager: SharedAgentManager,
        manager_node_hostname: Option<String>,
    ) -> Self {
        Self::build(
            agent_manager,
            Arc::new(MockPackageDeployer::default()),
            None,
            None,
            manager_node_hostname,
        )
        .await
    }

    /// Builds a schema on the data directory `db_dir`, which a test prepares
    /// before the store opens it, for example with a row the store cannot
    /// decode.
    async fn new_in(agent_manager: SharedAgentManager, db_dir: tempfile::TempDir) -> Self {
        Self::build_in(
            db_dir,
            agent_manager,
            Arc::new(MockPackageDeployer::default()),
            None,
            None,
            None,
        )
        .await
    }

    async fn build(
        agent_manager: SharedAgentManager,
        package_deployer: SharedPackageDeployer,
        test_addr: Option<SocketAddr>,
        event_country_locator: Option<Arc<ip2location::DB>>,
        manager_node_hostname: Option<String>,
    ) -> Self {
        Self::build_in(
            tempfile::tempdir().unwrap(),
            agent_manager,
            package_deployer,
            test_addr,
            event_country_locator,
            manager_node_hostname,
        )
        .await
    }

    async fn build_in(
        db_dir: tempfile::TempDir,
        agent_manager: SharedAgentManager,
        package_deployer: SharedPackageDeployer,
        test_addr: Option<SocketAddr>,
        event_country_locator: Option<Arc<ip2location::DB>>,
        manager_node_hostname: Option<String>,
    ) -> Self {
        Self::build_in_mode(
            db_dir,
            agent_manager,
            package_deployer,
            test_addr,
            event_country_locator,
            manager_node_hostname,
            crate::confirmation::ConfirmationMode::default(),
        )
        .await
    }

    async fn new_in_confirmation_mode(mode: crate::confirmation::ConfirmationMode) -> Self {
        Self::build_in_mode(
            tempfile::tempdir().unwrap(),
            Arc::new(MockAgentManager {}),
            Arc::new(MockPackageDeployer::default()),
            None,
            None,
            None,
            mode,
        )
        .await
    }

    async fn build_in_mode(
        db_dir: tempfile::TempDir,
        agent_manager: SharedAgentManager,
        package_deployer: SharedPackageDeployer,
        test_addr: Option<SocketAddr>,
        event_country_locator: Option<Arc<ip2location::DB>>,
        manager_node_hostname: Option<String>,
        confirmation_mode: crate::confirmation::ConfirmationMode,
    ) -> Self {
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Store::new(db_dir.path(), backup_dir.path(), event_country_locator).unwrap();
        let store = Arc::new(RwLock::new(store));
        let network_lists_lock = Arc::new(network_list::NetworkListsLock::default());
        let engine_config_lock = Arc::new(engine_config::EngineConfigLock::default());
        let traffic_filters_lock = Arc::new(traffic_filter::TrafficFiltersLock::default());
        let pause_reasons_lock = Arc::new(health_alert::PauseReasonsLock::default());
        let dai_writes_lock = Arc::new(dai::DaiWritesLock::default());
        let active_query_send_gate = crate::active_query::ActiveQuerySendGate::default();
        let customer_data_deletion_manager = Arc::new(CustomerDataDeletionTaskManager::default());
        let time_series_generation_policies_lock =
            Arc::clone(customer_data_deletion_manager.time_series_generation_policies_lock());
        let packet_hold_operations =
            Arc::clone(customer_data_deletion_manager.packet_hold_operations());
        let maintenance_gate = MaintenanceGate::new();

        let cert_manager = Arc::new(TestCertManager::default());
        let tls_reload_handle = Arc::new(Notify::new());
        let (_, detection_arrivals) =
            tokio::sync::watch::channel(crate::DetectionArrivalTable::default());
        let schema = build_schema(
            Arc::clone(&store),
            agent_manager,
            package_deployer,
            Box::new(MockHostOnboarder {}),
            None,
            cert_manager.clone(),
            Arc::new(MockEndpointManager),
            manager_node_hostname,
            Arc::clone(&tls_reload_handle),
            maintenance_gate.clone(),
            confirmation_mode,
            active_query_send_gate.clone(),
            customer_data_deletion_manager,
            detection_arrivals,
            TEST_PRODUCT_VERSION.to_string(),
            Arc::clone(&network_lists_lock),
            Arc::clone(&engine_config_lock),
            Arc::clone(&traffic_filters_lock),
            Arc::clone(&pause_reasons_lock),
            Arc::clone(&dai_writes_lock),
        );

        Self {
            dir: db_dir,
            backup_dir,
            store,
            schema,
            cert_manager,
            tls_reload_handle,
            test_addr,
            network_lists_lock,
            engine_config_lock,
            traffic_filters_lock,
            pause_reasons_lock,
            dai_writes_lock,
            active_query_send_gate,
            time_series_generation_policies_lock,
            packet_hold_operations,
            maintenance_gate,
        }
    }

    fn store(&self) -> std::sync::RwLockReadGuard<'_, Store> {
        self.store
            .read()
            .unwrap_or_else(|e| panic!("RwLock poisoned: {e}"))
    }

    /// Returns how many operations hold or wait for the network lists lock.
    fn network_lists_lock_users(&self) -> usize {
        self.network_lists_lock.users()
    }

    /// Takes the engine configuration lock, as a writer holding it would.
    async fn hold_engine_config_lock(&self) -> engine_config::EngineConfigGuard<'_> {
        self.engine_config_lock.hold().await
    }

    /// Returns how many operations hold or wait for the engine configuration
    /// lock.
    fn engine_config_lock_users(&self) -> usize {
        self.engine_config_lock.users()
    }

    /// Returns how many operations hold or wait for the traffic filters lock.
    fn traffic_filters_lock_users(&self) -> usize {
        self.traffic_filters_lock.users()
    }

    /// Takes the device identification writes lock, as a DAI write holding it
    /// would.
    async fn hold_dai_writes_lock(&self) -> dai::DaiWritesGuard<'_> {
        self.dai_writes_lock.hold().await
    }

    /// Returns how many operations hold or wait for the device identification
    /// writes lock.
    fn dai_writes_lock_users(&self) -> usize {
        self.dai_writes_lock.users()
    }

    /// Takes the time series generation policies lock, as a removal or update
    /// holding it would.
    async fn hold_time_series_generation_policies_lock(
        &self,
    ) -> time_series_generation::TimeSeriesGenerationPoliciesGuard<'_> {
        self.time_series_generation_policies_lock.hold().await
    }

    /// Returns how many operations hold or wait for the time series generation
    /// policies lock.
    fn time_series_generation_policies_lock_users(&self) -> usize {
        self.time_series_generation_policies_lock.users()
    }

    async fn execute_as_system_admin(&self, query: &str) -> async_graphql::Response {
        self.execute_with_guard(query, RoleGuard::Role(Role::SystemAdministrator))
            .await
    }

    async fn execute_with_guard(&self, query: &str, guard: RoleGuard) -> async_graphql::Response {
        self.execute_with_context(query, guard, None).await
    }

    async fn execute_with_guard_and_data(
        &self,
        query: &str,
        guard: RoleGuard,
        data: impl Send + Sync + 'static,
    ) -> async_graphql::Response {
        let request: async_graphql::Request = query.into();
        let request = self.request_with_context(request, guard, None).data(data);
        self.schema.execute(request).await
    }

    async fn execute_as_system_admin_with_data(
        &self,
        query: &str,
        data: impl Send + Sync + 'static,
    ) -> async_graphql::Response {
        self.execute_with_guard_and_data(query, RoleGuard::Role(Role::SystemAdministrator), data)
            .await
    }

    /// Executes a query with the given role guard and optional `CustomerIds`.
    async fn execute_with_context(
        &self,
        query: &str,
        guard: RoleGuard,
        customer_ids: Option<CustomerIds>,
    ) -> async_graphql::Response {
        let request: async_graphql::Request = query.into();
        let request = self.request_with_context(request, guard, customer_ids);
        self.schema.execute(request).await
    }

    async fn execute_as_scoped_user(
        &self,
        query: &str,
        role: Role,
        customer_ids: Option<Vec<u32>>,
    ) -> async_graphql::Response {
        self.execute_with_context(
            query,
            RoleGuard::Role(role),
            Some(CustomerIds(customer_ids)),
        )
        .await
    }

    /// Executes a query as a scoped user with one extra piece of request-scoped
    /// data.
    ///
    /// Request data wins over schema data of the same type, which is what lets
    /// a test substitute its own stub for one the test schema already carries.
    async fn execute_as_scoped_user_with_data(
        &self,
        query: &str,
        role: Role,
        customer_ids: Option<Vec<u32>>,
        data: impl Send + Sync + 'static,
    ) -> async_graphql::Response {
        {
            let request: async_graphql::Request = query.into();
            let request = self
                .request_with_context(
                    request,
                    RoleGuard::Role(role),
                    Some(CustomerIds(customer_ids)),
                )
                .data(data);
            self.schema.execute(request).await
        }
    }

    fn request_with_guard(
        &self,
        request: async_graphql::Request,
        guard: RoleGuard,
    ) -> async_graphql::Request {
        let request = if let Some(addr) = self.test_addr {
            request.data(addr)
        } else {
            request
        };
        request.data(guard)
    }

    fn request_with_context(
        &self,
        request: async_graphql::Request,
        guard: RoleGuard,
        customer_ids: Option<CustomerIds>,
    ) -> async_graphql::Request {
        let request = self.request_with_guard(request, guard);
        if let Some(customer_ids) = customer_ids {
            request.data(customer_ids)
        } else {
            request
        }
    }
}

#[cfg(test)]
pub(crate) fn assert_deletion_hostname_is_available(
    store: &review_database::Store,
    hostname: &str,
) {
    assert!(customer_deletion_guard::check_hostnames(store, [hostname]).is_ok());
}

#[cfg(test)]
mod tests {
    use super::{AgentManager, Direction, MockPackageDeployer, OpaqueCursor, TestSchema, database};

    #[test]
    fn time_series_range_covers_two_hours_from_an_omitted_bound() {
        use database::TimeSeriesRange::{Between, Latest};

        const WIDTH: i64 = 7_200_000_000_000;
        for (start, end, expected) in [
            (
                Some(-5),
                Some(5),
                Between {
                    start: Some(-5),
                    end: Some(5),
                },
            ),
            (
                Some(5),
                Some(-5),
                Between {
                    start: Some(5),
                    end: Some(-5),
                },
            ),
            (
                Some(1),
                None,
                Between {
                    start: Some(1),
                    end: Some(1 + WIDTH),
                },
            ),
            (
                None,
                Some(1),
                Between {
                    start: Some(1 - WIDTH),
                    end: Some(1),
                },
            ),
            (
                Some(i64::MAX - 1),
                None,
                Between {
                    start: Some(i64::MAX - 1),
                    end: Some(i64::MAX),
                },
            ),
            (
                None,
                Some(i64::MIN + 1),
                Between {
                    start: Some(i64::MIN),
                    end: Some(i64::MIN + 1),
                },
            ),
            (
                None,
                None,
                Latest {
                    width: 7_200_000_000_000,
                },
            ),
        ] {
            assert_eq!(super::time_series_range(start, end), expected);
        }
    }

    #[test]
    fn vacant_slots_use_nanoseconds() {
        for (times, expected) in [
            (vec![], vec![]),
            (vec![1], vec![1]),
            (vec![0, 4], vec![0, 4]),
            (
                vec![0, 60_000_000_000, 180_000_000_000],
                vec![0, 60_000_000_000, 120_000_000_000, 180_000_000_000],
            ),
            (
                vec![0, 1_900_000_000, 5_700_000_000],
                vec![0, 1_900_000_000, 3_800_000_000, 5_700_000_000],
            ),
            (
                vec![0, 500_000_000, 1_500_000_000, 2_500_000_000],
                vec![
                    0,
                    500_000_000,
                    1_000_000_000,
                    1_500_000_000,
                    2_000_000_000,
                    2_500_000_000,
                ],
            ),
            (
                vec![0, 2_000_000_000, 7_000_000_000],
                vec![0, 2_000_000_000, 4_000_000_000, 7_000_000_000],
            ),
        ] {
            let series: Vec<_> = times.iter().map(|&time| (time, 7)).collect();
            let filled = super::fill_vacant_time_slots(&series).unwrap();
            assert_eq!(
                super::zero_filled_length(&series).unwrap(),
                u128::try_from(filled.len()).unwrap()
            );
            assert_eq!(
                filled.iter().map(|point| point.0).collect::<Vec<_>>(),
                expected
            );
            for point in filled {
                assert_eq!(point.1, if times.contains(&point.0) { 7 } else { 0 });
            }
        }
    }

    #[test]
    fn vacant_slots_reject_invalid_timestamps() {
        for times in [
            vec![0, 0],
            vec![1, 0],
            vec![0, 1, 1],
            vec![0, 2, 1],
            vec![i64::MIN, 0, i64::MAX],
            vec![i64::MIN, i64::MAX],
        ] {
            let series: Vec<_> = times.into_iter().map(|time| (time, 1)).collect();
            assert!(super::zero_filled_length(&series).is_err());
            assert!(super::fill_vacant_time_slots(&series).is_err());
        }
    }

    #[test]
    fn trend_count_rounding_and_validation() {
        for (value, expected) in [
            (1.0 - f64::EPSILON, 1),
            (1.0 + f64::EPSILON, 1),
            (-0.1, 0),
            (-1.5, 0),
            (-f64::MAX, 0),
            (0.5, 1),
            (1.5, 2),
            (2.5, 3),
            (0.49, 0),
        ] {
            assert_eq!(super::trend_count(value), Some(expected), "{value}");
        }
        let upper = 2_f64.powi(i32::try_from(usize::BITS).unwrap());
        for value in [
            upper,
            upper * 2.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(super::trend_count(value), None, "{value}");
        }
        let below = upper.next_down();
        assert!(super::trend_count(below).is_some());
        assert!(super::get_trend(&[(0, usize::MAX); 20], 0.1, 0).is_err());
    }

    #[test]
    fn trend_is_finite_for_large_cutoff_rates() {
        let series = vec![(0, 1); 100];
        for (order, cutoff_rate) in [(3, 10_000.0), (8, 40.0)] {
            let result = std::panic::catch_unwind(|| super::get_trend(&series, cutoff_rate, order));
            let trend = result.expect("trend computation must not panic").unwrap();
            assert_eq!(trend.len(), 100);
            assert!(trend.iter().all(|value| value.is_finite()));
        }
    }

    #[test]
    fn trend_rejects_cutoff_products_at_or_below_one() {
        let series = vec![(0, 1); 20];
        for cutoff_rate in [0.01, 0.05] {
            assert!(super::get_trend(&series, cutoff_rate, 4).is_err());
        }
        let trend = super::get_trend(&series, 0.1, 4).unwrap();
        assert_eq!(trend.len(), 20);
    }

    #[test]
    fn trend_is_finite_at_order_boundaries() {
        let series = vec![(0, 1); 100];
        for order in [1, 20] {
            let trend = super::get_trend(&series, 0.1, order).unwrap();
            assert_eq!(trend.len(), 100);
            assert!(trend.iter().all(|value| value.is_finite()));
        }
    }

    #[derive(Clone, Debug)]
    struct MockRow {
        key: Vec<u8>,
        value: u32,
    }

    impl database::UniqueKey for MockRow {
        type AsBytes<'a> = Vec<u8>;

        fn unique_key(&self) -> Self::AsBytes<'_> {
            self.key.clone()
        }
    }

    struct MockTable {
        rows: Vec<MockRow>,
        invalid_value: Option<u32>,
    }

    impl MockTable {
        fn new(values: &[u32]) -> Self {
            let rows = values
                .iter()
                .map(|&value| MockRow {
                    key: value.to_be_bytes().to_vec(),
                    value,
                })
                .collect();
            Self {
                rows,
                invalid_value: None,
            }
        }

        fn decode_row(&self, row: MockRow) -> anyhow::Result<MockRow> {
            anyhow::ensure!(self.invalid_value != Some(row.value), "invalid row");
            Ok(row)
        }
    }

    impl<'i> database::Iterable<'i, std::vec::IntoIter<anyhow::Result<MockRow>>> for MockTable {
        fn iter(
            &'i self,
            direction: Direction,
            from: Option<&[u8]>,
        ) -> std::vec::IntoIter<anyhow::Result<MockRow>> {
            let mut rows = self.rows.clone();
            rows.sort_by(|a, b| a.key.cmp(&b.key));
            if let Some(from) = from {
                rows.retain(|row| match direction {
                    Direction::Forward => row.key.as_slice() >= from,
                    Direction::Reverse => row.key.as_slice() <= from,
                });
            }
            if matches!(direction, Direction::Reverse) {
                rows.reverse();
            }
            rows.into_iter()
                .map(|row| self.decode_row(row))
                .collect::<Vec<_>>()
                .into_iter()
        }

        fn prefix_iter(
            &'i self,
            direction: Direction,
            from: Option<&[u8]>,
            prefix: &[u8],
        ) -> std::vec::IntoIter<anyhow::Result<MockRow>> {
            let mut rows: Vec<MockRow> = self
                .rows
                .iter()
                .filter(|&row| row.key.starts_with(prefix))
                .cloned()
                .collect();
            rows.sort_by(|a, b| a.key.cmp(&b.key));
            if let Some(from) = from {
                rows.retain(|row| match direction {
                    Direction::Forward => row.key.as_slice() >= from,
                    Direction::Reverse => row.key.as_slice() <= from,
                });
            }
            if matches!(direction, Direction::Reverse) {
                rows.reverse();
            }
            rows.into_iter()
                .map(|row| self.decode_row(row))
                .collect::<Vec<_>>()
                .into_iter()
        }
    }

    struct PaginationCase {
        table_values: Vec<u32>,
        after: Option<u32>,
        before: Option<u32>,
        first: Option<usize>,
        last: Option<usize>,
        predicate: Box<dyn Fn(&MockRow) -> bool>,
        expected_values: Vec<u32>,
        expected_has_previous: bool,
        expected_has_next: bool,
    }

    impl std::fmt::Display for PaginationCase {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "\ntable_values: {:?}, after: {:?}, before: {:?}, first: {:?}, last: {:?}, \
                expected_values: {:?}, expected_has_previous: {}, expected_has_next: {}",
                self.table_values,
                self.after,
                self.before,
                self.first,
                self.last,
                self.expected_values,
                self.expected_has_previous,
                self.expected_has_next,
            )
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn process_load_edges_filtered_various_pagination_cases() {
        let cases = vec![
            // first, no previous or next
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: None,
                before: None,
                first: Some(3),
                last: None,
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![2, 4, 6],
                expected_has_previous: false,
                expected_has_next: false,
            },
            // first with next
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: None,
                before: None,
                first: Some(2),
                last: None,
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![2, 4],
                expected_has_previous: false,
                expected_has_next: true,
            },
            // first after, no previous or next
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: Some(2),
                before: None,
                first: Some(2),
                last: None,
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![4, 6],
                expected_has_previous: false,
                expected_has_next: false,
            },
            // first after with next
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: Some(2),
                before: None,
                first: Some(1),
                last: None,
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![4],
                expected_has_previous: false,
                expected_has_next: true,
            },
            // last, no previous or next
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: None,
                before: None,
                first: None,
                last: Some(3),
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![2, 4, 6],
                expected_has_previous: false,
                expected_has_next: false,
            },
            // last with previous
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: None,
                before: None,
                first: None,
                last: Some(2),
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![4, 6],
                expected_has_previous: true,
                expected_has_next: false,
            },
            // last before, no previous or next
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: None,
                before: Some(5),
                first: None,
                last: Some(2),
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![2, 4],
                expected_has_previous: false,
                expected_has_next: false,
            },
            // last before with previous
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: None,
                before: Some(5),
                first: None,
                last: Some(1),
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![4],
                expected_has_previous: true,
                expected_has_next: false,
            },
            // empty values, no previous or next
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: None,
                before: None,
                first: Some(1),
                last: None,
                predicate: Box::new(|row| row.value > 6),
                expected_values: vec![],
                expected_has_previous: false,
                expected_has_next: false,
            },
            // first before excludes the ending cursor
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: None,
                before: Some(4),
                first: Some(1),
                last: None,
                predicate: Box::new(|row| row.value % 2 == 0),
                expected_values: vec![2],
                expected_has_previous: false,
                expected_has_next: false,
            },
            // last after still uses a strict less-than comparison
            PaginationCase {
                table_values: vec![1, 2, 3, 4, 5, 6],
                after: Some(4),
                before: Some(5),
                first: None,
                last: Some(2),
                predicate: Box::new(|_| true),
                expected_values: vec![],
                expected_has_previous: false,
                expected_has_next: false,
            },
        ];
        for case in cases {
            let table = MockTable::new(&case.table_values);
            let after = case.after.map(|v| OpaqueCursor(v.to_be_bytes().to_vec()));
            let before = case.before.map(|v| OpaqueCursor(v.to_be_bytes().to_vec()));
            let predicate = case.predicate.as_ref();
            let (nodes, has_previous, has_next) = super::process_load_edges(
                &table, after, before, case.first, case.last, None, predicate,
            );

            let values: Vec<u32> = nodes.into_iter().map(|res| res.unwrap().value).collect();
            assert_eq!(values, case.expected_values, "{case}");
            assert_eq!(has_previous, case.expected_has_previous, "{case}");
            assert_eq!(has_next, case.expected_has_next, "{case}");
        }
    }

    #[test]
    fn load_edges_interim_returns_iterator_errors() {
        let mut table = MockTable::new(&[1, 2, 3]);
        table.invalid_value = Some(2);
        let after = || Some(OpaqueCursor(2_u32.to_be_bytes().to_vec()));

        let (nodes, _, _) =
            super::process_load_edges(&table, after(), None, Some(1), None, None, |_| false);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].as_ref().unwrap_err().to_string(), "invalid row");

        let error = super::load_edges_interim(
            &table,
            "cannot read the test rows",
            after(),
            None,
            Some(1),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(error.message, super::store_failure::STORE_FAILURE);

        let before = Some(OpaqueCursor(4_u32.to_be_bytes().to_vec()));
        let (rows, has_previous, has_next) = super::load_edges_interim(
            &table,
            "cannot read the test rows",
            None,
            before,
            Some(2),
            None,
            None,
        )
        .unwrap();
        let values: Vec<_> = rows.into_iter().map(|row| row.value).collect();
        assert_eq!(values, [1]);
        assert!(!has_previous && !has_next);
    }

    /// A resolver reaches both traits through the GraphQL context exactly as it
    /// reaches [`super::AgentManager`].
    ///
    /// The query type lives here rather than in the crate's own
    /// [`super::Query`]: this issue adds no GraphQL field, and a test-only one
    /// on the real schema would show up in the committed SDL.
    mod context {
        use std::sync::Arc;

        use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Result, Schema};

        use crate::{
            backend::BuildId,
            graphql::{
                BoxedHostOnboarder, MockHostOnboarder, MockPackageDeployer, SharedPackageDeployer,
            },
        };

        #[derive(Default)]
        pub(super) struct DeployQuery;

        #[Object]
        impl DeployQuery {
            /// Returns the operation id `install` reported, read through the
            /// deployer in the context.
            async fn installed_operation_id(&self, ctx: &Context<'_>) -> Result<String> {
                let deployer = ctx.data::<SharedPackageDeployer>()?;
                let (_outcome, operation_id) = deployer
                    .install(
                        "host1",
                        "giganto",
                        review_database::BuildSelector::Version("0.1.0".to_string()),
                        review_protocol::types::node::FailurePolicy::Rollback,
                        None,
                        None,
                        "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
                        false,
                        Vec::new(),
                    )
                    .await?;
                Ok(operation_id.into_inner())
            }

            /// Returns the command `onboard_host` reported, read through the
            /// onboarder in the context.
            async fn onboarding_command(&self, ctx: &Context<'_>) -> Result<String> {
                let onboarder = ctx.data::<BoxedHostOnboarder>()?;
                let build = BuildId {
                    version: "1.2.3".to_string(),
                    commit: "0123456789abcdef0123456789abcdef01234567".to_string(),
                };
                let (ticket, _operation_id) = onboarder.onboard_host("host1", &build).await?;
                let (_token, command, _expires_at, _namespace, _binary_sha256) =
                    ticket.into_parts();
                Ok(command)
            }
        }

        pub(super) fn schema() -> Schema<DeployQuery, EmptyMutation, EmptySubscription> {
            Schema::build(DeployQuery, EmptyMutation, EmptySubscription)
                .data(Arc::new(MockPackageDeployer::default()) as SharedPackageDeployer)
                .data(Box::new(MockHostOnboarder {}) as BoxedHostOnboarder)
                .finish()
        }
    }

    /// Proves object safety: both traits are usable behind a `Box<dyn _>`.
    #[test]
    fn both_traits_are_object_safe() {
        let _deployer: Box<dyn super::PackageDeployer> = Box::new(MockPackageDeployer::default());
        let _onboarder: Box<dyn super::HostOnboarder> = Box::new(super::MockHostOnboarder {});
    }

    #[tokio::test]
    async fn a_resolver_reads_the_deployer_from_the_context() {
        let response = context::schema()
            .execute("{ installedOperationId }")
            .await
            .into_result()
            .unwrap();
        assert_eq!(
            response.data.to_string(),
            r#"{installedOperationId: "11111111-2222-4333-8444-555555555555"}"#
        );
    }

    #[tokio::test]
    async fn a_resolver_reads_the_onboarder_from_the_context() {
        let response = context::schema()
            .execute("{ onboardingCommand }")
            .await
            .into_result()
            .unwrap();
        assert_eq!(
            response.data.to_string(),
            r#"{onboardingCommand: "roxyd join --token <token>"}"#
        );
    }

    /// The stubs in the schema context must not disturb the current surface.
    #[tokio::test]
    async fn the_wiring_leaves_an_existing_query_working() {
        let schema = TestSchema::new().await;
        let response = schema.execute_as_system_admin("{ __typename }").await;
        assert_eq!(response.data.to_string(), r#"{__typename: "Query"}"#);
    }

    /// Each named `DeployError` variant reaches the caller through
    /// `Box<dyn PackageDeployer>` and is selected on by kind, never by message.
    ///
    /// The `Arbitrary` case is the one that matters for `Other`: the stub fails
    /// with a bare `anyhow::Error` and its own `?` is what converts it, so
    /// nothing here downcasts and nothing names `DeployError::Other` on the
    /// producing side.
    #[tokio::test]
    async fn each_named_deploy_error_variant_reaches_the_caller() {
        use super::{BuildSelector, DeployError, FailurePolicy, MockDeployFailure};

        let selector = BuildSelector::Version("0.1.0".to_string());
        for failure in [
            MockDeployFailure::PortAllocationConflict,
            MockDeployFailure::HostPortOccupied,
            MockDeployFailure::HostOccupancyUnavailable,
            MockDeployFailure::RequestKey,
            MockDeployFailure::CleanupPending,
            MockDeployFailure::BuildNotServable,
            MockDeployFailure::Arbitrary,
        ] {
            let deployer: Box<dyn super::PackageDeployer> =
                Box::new(MockPackageDeployer::failing(failure));

            let errors = [
                deployer
                    .install(
                        "host1",
                        "giganto",
                        selector.clone(),
                        FailurePolicy::Rollback,
                        None,
                        None,
                        "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
                        false,
                        Vec::new(),
                    )
                    .await
                    .map(|_| ())
                    .expect_err("the stub is configured to fail"),
                deployer
                    .update(
                        "host1",
                        "giganto",
                        Some(1),
                        selector.clone(),
                        FailurePolicy::Hold,
                        Vec::new(),
                    )
                    .await
                    .map(|_| ())
                    .expect_err("the stub is configured to fail"),
                deployer
                    .remove("host1", "giganto", Some(1))
                    .await
                    .map(|_| ())
                    .expect_err("the stub is configured to fail"),
                deployer
                    .recommend_bind_addrs("host1", "giganto")
                    .await
                    .map(|_| ())
                    .expect_err("the stub is configured to fail"),
            ];

            for error in errors {
                let selected = match error {
                    DeployError::PortAllocationConflict { owner, port, .. } => {
                        assert_eq!(port, 38_370);
                        assert_eq!(owner.component, "giganto");
                        MockDeployFailure::PortAllocationConflict
                    }
                    DeployError::HostPortOccupied { listener_key, .. } => {
                        assert_eq!(listener_key, "ingest");
                        MockDeployFailure::HostPortOccupied
                    }
                    DeployError::HostOccupancyUnavailable { host, .. } => {
                        assert_eq!(host, "host1");
                        MockDeployFailure::HostOccupancyUnavailable
                    }
                    DeployError::RequestKey(_) => MockDeployFailure::RequestKey,
                    DeployError::CleanupPending { operation_id, .. } => {
                        assert_eq!(
                            operation_id.as_str(),
                            "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e"
                        );
                        MockDeployFailure::CleanupPending
                    }
                    DeployError::BuildNotServable { target } => {
                        assert_eq!(target, "giganto");
                        MockDeployFailure::BuildNotServable
                    }
                    DeployError::Other(_) => MockDeployFailure::Arbitrary,
                    DeployError::ManagedConfigUnsupported { .. }
                    | DeployError::ManagedConfigInvalid { .. }
                    | DeployError::ConfigTemplateRequired { .. }
                    | DeployError::ConfigTemplateNotApplicable { .. }
                    | DeployError::UnknownConfigTemplate { .. }
                    | DeployError::ManifestFormatUnsupported { .. }
                    | DeployError::SystemInstance { .. }
                    | DeployError::PrivilegeProfileNotDeclared { .. }
                    | DeployError::ReapplyRolledBack { .. }
                    | DeployError::UnderMaintenance => {
                        panic!(
                            "this mock does not script configuration template, manifest-format, \
                             system-instance, privilege-profile or maintenance refusals"
                        )
                    }
                };
                assert_eq!(selected, failure);
            }
        }
    }

    /// A host with nothing installed is `Ok(None)`, expressible without a
    /// placeholder version or commit.
    #[tokio::test]
    async fn read_version_expresses_an_absent_build_as_none() {
        let deployer: Box<dyn super::PackageDeployer> = Box::new(MockPackageDeployer::default());
        assert_eq!(
            deployer
                .read_version("host1", "giganto", Some(1))
                .await
                .unwrap(),
            None
        );
        assert_eq!(deployer.update_target("giganto", None).await.unwrap(), None);
        assert_eq!(deployer.servable_builds("giganto").await.unwrap(), vec![]);
    }

    /// The mock answers `update_target` per package-id and installed build,
    /// records each call with the build it named, and lists the servable
    /// builds the stub holds; a failing package-id fails both, whatever is
    /// installed.
    #[tokio::test]
    async fn the_mock_answers_per_package_and_installed_build() {
        use std::sync::Arc;

        use super::LatestBuildStub;
        use crate::backend::{BuildId, ServableBuild};

        let release = BuildId {
            version: "1.2.0".to_string(),
            commit: "abcabc".to_string(),
        };
        let test_build = BuildId {
            version: "1.2.0".to_string(),
            commit: "dddddd".to_string(),
        };
        let servable = vec![
            ServableBuild {
                build: test_build.clone(),
                release: false,
            },
            ServableBuild {
                build: release.clone(),
                release: true,
            },
        ];
        let builds = Arc::new(
            LatestBuildStub::default()
                .with_update("hog", None, ("1.2.0", "abcabc"))
                .with_update("hog", Some(("1.1.0", "yyyyyy")), ("1.2.0", "abcabc"))
                .with_servable("hog", servable.clone())
                .with_failure("giganto"),
        );
        let deployer: Box<dyn super::PackageDeployer> =
            Box::new(MockPackageDeployer::with_builds(builds.clone()));
        let older = BuildId {
            version: "1.1.0".to_string(),
            commit: "yyyyyy".to_string(),
        };

        assert_eq!(
            deployer.update_target("hog", None).await.unwrap(),
            Some(release.clone())
        );
        assert_eq!(
            deployer.update_target("hog", Some(&older)).await.unwrap(),
            Some(release.clone())
        );
        assert_eq!(
            deployer.update_target("hog", Some(&release)).await.unwrap(),
            None
        );
        assert!(deployer.update_target("giganto", None).await.is_err());
        assert!(
            deployer
                .update_target("giganto", Some(&older))
                .await
                .is_err()
        );
        assert_eq!(deployer.servable_builds("hog").await.unwrap(), servable);
        assert!(deployer.servable_builds("giganto").await.is_err());

        assert_eq!(
            builds.installed_asked("hog"),
            vec![
                None,
                Some(("1.1.0".to_string(), "yyyyyy".to_string())),
                Some(("1.2.0".to_string(), "abcabc".to_string())),
            ]
        );
        assert_eq!(builds.calls("giganto"), 2);
        assert_eq!(builds.total_calls(), 5);
    }

    #[tokio::test]
    async fn a_successful_operation_pairs_its_outcome_with_an_id() {
        use super::{BuildSelector, DeployOutcome, FailurePolicy};

        let deployer: Box<dyn super::PackageDeployer> = Box::new(MockPackageDeployer::default());
        let (outcome, operation_id) = deployer
            .install(
                "host1",
                "giganto",
                BuildSelector::Version("0.1.0".to_string()),
                FailurePolicy::Rollback,
                Some(vec![super::BindAddrInput {
                    listener_key: "ingest".to_string(),
                    addr: std::net::SocketAddr::from(([127, 0, 0, 1], 38_370)),
                }]),
                None,
                "b0a6f6aa-7f7a-4b7c-9a3f-3f9b1a2c4d5e",
                false,
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, DeployOutcome::Applied);
        assert_eq!(
            operation_id.as_str(),
            "11111111-2222-4333-8444-555555555555"
        );

        let (outcome, _) = deployer
            .update(
                "host1",
                "giganto",
                Some(1),
                BuildSelector::Commit("0123456789abcdef".to_string()),
                FailurePolicy::Hold,
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, DeployOutcome::Accepted);

        let operation_id = deployer.remove("host1", "giganto", Some(1)).await.unwrap();
        assert_eq!(
            operation_id.as_str(),
            "11111111-2222-4333-8444-555555555555"
        );
    }

    #[tokio::test]
    async fn unimplemented_agent_manager() {
        let agent_manager = super::MockAgentManager {};
        assert!(agent_manager.broadcast_trusted_domains().await.is_ok());
        assert!(
            agent_manager
                .broadcast_trusted_user_agent_list(&[])
                .await
                .is_err()
        );
        assert!(
            agent_manager
                .update_traffic_filter_rules("", &[(ipnet::IpNet::default(), None, None)])
                .await
                .is_err()
        );
    }
}
