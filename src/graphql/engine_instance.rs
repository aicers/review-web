//! The operations on an Unsupervised Engine instance (RFC 0006 §5.8): running
//! a detector once, starting and stopping the instance, and reading its
//! stopped state and its detectors' statuses.
//!
//! None of these takes the engine configuration lock: they write nothing to
//! the store and check no reference. The stopped state is written only by the
//! [`AgentManager`](crate::backend::AgentManager), after the Host Agent
//! confirms a start or a stop.

use async_graphql::{
    ComplexObject, Context, Enum, ErrorExtensions, Object, Result, SimpleObject, StringNumber,
    types::ID,
};
use review_database as database;
use review_protocol::types::{self as protocol, RoundFilterReport};
use tracing::info;

use super::{
    Role, RoleGuard, SharedAgentManager,
    customer_access::{load_accessible_node, model_by_name, users_customers},
    filter::DetectionModel,
    gen_agent_lookup_key,
    model::TIMESERIES_KIND,
    refusal::{RefusalCode, refusal},
    store_failure::store_failure,
    time_series_generation::{SourceDelivery, source_deliveries},
    training::{TargetInstance, relay_refusal, resolve_instance},
};
use crate::graphql::store_failure::StoreResultExt;
use crate::graphql::timestamp::Timestamp;
use crate::info_with_caller;

#[derive(Default)]
pub(super) struct EngineInstanceQuery;

#[Object]
impl EngineInstanceQuery {
    /// The engine instance `agentKey` of node `nodeId`: whether it is
    /// stopped, the highest detector id its documents have named, and the
    /// last status each of its detectors reported.
    ///
    /// Scope is the node's customer: a node of none of the caller's customers
    /// is refused with `Forbidden`, and an unknown node with `no such node`.
    ///
    /// Refusals carry `extensions.code`: `INSTANCE_NOT_ELIGIBLE` unless
    /// `agentKey` is an installed Unsupervised Engine instance of the node and
    /// the node has an applied profile with a hostname.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn engine_instance(
        &self,
        ctx: &Context<'_>,
        node_id: ID,
        agent_key: String,
    ) -> Result<EngineInstance> {
        let target = eligible_instance(ctx, &node_id, &agent_key)?;
        let store = super::get_store(ctx)?;
        let state = store
            .engine_instance_state(&target.instance)
            .map_store_failure("cannot read engine instance")?;
        let mut detectors = Vec::new();
        for (detector_id, status) in store
            .detector_statuses(&target.instance)
            .map_store_failure("cannot read the detector statuses")?
        {
            let applied = state
                .applied
                .detectors
                .iter()
                .find(|detector| detector.id == detector_id);
            let (sources, timeseries) = match applied {
                Some(detector) => (
                    detector.sources.clone(),
                    model_by_name(&store, &detector.model)?
                        .is_some_and(|model| model.kind == TIMESERIES_KIND),
                ),
                None => (Vec::new(), false),
            };
            let round_filter_report = match applied {
                Some(detector) => {
                    round_filter_report(&store, &target.instance, detector_id, &detector.model)?
                        .filter(|report| {
                            status.finished_at.is_some_and(|time| {
                                time.as_nanosecond() == i128::from(report.finished_at)
                            })
                        })
                        .map(Into::into)
                }
                None => None,
            };
            let mut current = DetectorStatus::new(
                detector_id,
                status,
                AppliedSources {
                    customer_id: target.customer_id,
                    sources,
                    timeseries,
                },
            );
            current.round_filter_report = round_filter_report;
            detectors.push(current);
        }
        Ok(EngineInstance {
            node_id: ID(target.instance.node_id.to_string()),
            agent_key,
            stopped: state.stopped,
            last_detector_id: state.last_detector_id,
            detectors,
        })
    }
}

/// Reads the filter report of the current round of detector `detector_id` of
/// `instance`, whose applied document gives it `model`.
///
/// # Errors
///
/// Returns the fixed answer of a store failure if the report cannot be read.
pub(super) fn round_filter_report(
    store: &database::Store,
    instance: &database::ModelInstance,
    detector_id: i32,
    model: &str,
) -> Result<Option<RoundFilterReport>> {
    store
        .round_filter_report(instance, detector_id, model)
        .map_err(|e| {
            store_failure(
                format_args!(
                    "cannot read round filter report for node {}, agent {:?}, \
                     detector {detector_id}, model {model:?}",
                    instance.node_id, instance.agent_key
                ),
                &e,
            )
        })
}

#[derive(Default)]
pub(super) struct EngineInstanceMutation;

#[Object]
impl EngineInstanceMutation {
    /// Asks the engine instance `agentKey` of node `nodeId` to run one round
    /// of its detector `detectorId` now, returning `true` once the instance
    /// accepts.
    ///
    /// A detector of the applied document is relayed whether or not it is
    /// enabled. Scope is the node's customer: a node of none of the caller's
    /// customers is refused with `Forbidden`, and an unknown node with
    /// `no such node`.
    ///
    /// Refusals carry `extensions.code`: `INSTANCE_NOT_ELIGIBLE`;
    /// `INSTANCE_STOPPED` for a stopped instance; `DETECTOR_NOT_FOUND` for a
    /// `detectorId` that is not an id of the applied document, with
    /// `detectorId` when it is an integer; and, with `detectorId`,
    /// `ENGINE_REFUSED` with the engine's reason in `value` (a round is
    /// running, or the detector is paused for a run) or
    /// `INSTANCE_UNREACHABLE` when the request did not reach the instance or
    /// the instance was stopped meanwhile.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn run_detector_once(
        &self,
        ctx: &Context<'_>,
        node_id: ID,
        agent_key: String,
        detector_id: ID,
    ) -> Result<bool> {
        let (agent_lookup_key, id) = {
            let target = eligible_instance(ctx, &node_id, &agent_key)?;
            let store = super::get_store(ctx)?;
            let state = store
                .engine_instance_state(&target.instance)
                .map_store_failure("cannot read engine instance")?;
            if state.stopped {
                return Err(refusal(
                    RefusalCode::InstanceStopped,
                    format!(
                        "engine instance {agent_key:?} of node {} is stopped",
                        target.instance.node_id
                    ),
                    "agentKey",
                    agent_key.as_str(),
                ));
            }
            let not_found = || {
                refusal(
                    RefusalCode::DetectorNotFound,
                    format!(
                        "detector {} is not in the applied document of engine instance \
                         {agent_key:?} of node {}",
                        detector_id.as_str(),
                        target.instance.node_id
                    ),
                    "detectorId",
                    detector_id.as_str(),
                )
            };
            let id = detector_id
                .as_str()
                .parse::<i32>()
                .map_err(|_| not_found())?;
            if !state.applied.detectors.iter().any(|d| d.id == id) {
                return Err(not_found().extend_with(|_, e| e.set("detectorId", id)));
            }
            (gen_agent_lookup_key(&agent_key, &target.hostname), id)
        };

        let agent_manager = ctx.data::<SharedAgentManager>()?;
        info_with_caller!(
            ctx,
            "Run once request of detector {id} sent to {agent_lookup_key}"
        );
        agent_manager
            .run_detector_once(&agent_lookup_key, id)
            .await
            .map_err(|e| {
                relay_refusal(&e, "detectorId", &agent_lookup_key)
                    .extend_with(|_, e| e.set("detectorId", id))
            })?;
        Ok(true)
    }

    /// Starts the engine instance `agentKey` of node `nodeId` through the
    /// node's Host Agent, returning `true` once the Host Agent confirms.
    ///
    /// The instance fetches its engine document itself when it starts. Scope
    /// is the node's customer: a node of none of the caller's customers is
    /// refused with `Forbidden`, and an unknown node with `no such node`.
    ///
    /// Refusals carry `extensions.code`: `INSTANCE_NOT_ELIGIBLE`, and
    /// `INSTANCE_UNREACHABLE` when the start did not complete, with the
    /// backend's error text as the message.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn start_engine_instance(
        &self,
        ctx: &Context<'_>,
        node_id: ID,
        agent_key: String,
    ) -> Result<bool> {
        let node_id = eligible_instance(ctx, &node_id, &agent_key)?
            .instance
            .node_id;
        let agent_manager = ctx.data::<SharedAgentManager>()?;
        info_with_caller!(
            ctx,
            "Start request of engine instance {agent_key} sent to node {node_id}"
        );
        agent_manager
            .start_engine_instance(node_id, &agent_key)
            .await
            .map_err(|e| unit_refusal(&e, &agent_key))?;
        Ok(true)
    }

    /// Stops and disables the engine instance `agentKey` of node `nodeId`
    /// through the node's Host Agent, returning `true` once the Host Agent
    /// confirms.
    ///
    /// Scope is the node's customer: a node of none of the caller's customers
    /// is refused with `Forbidden`, and an unknown node with `no such node`.
    ///
    /// Refusals carry `extensions.code`: `INSTANCE_NOT_ELIGIBLE`, and
    /// `INSTANCE_UNREACHABLE` when the stop did not complete, with the
    /// backend's error text as the message.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn stop_engine_instance(
        &self,
        ctx: &Context<'_>,
        node_id: ID,
        agent_key: String,
    ) -> Result<bool> {
        let node_id = eligible_instance(ctx, &node_id, &agent_key)?
            .instance
            .node_id;
        let agent_manager = ctx.data::<SharedAgentManager>()?;
        info_with_caller!(
            ctx,
            "Stop request of engine instance {agent_key} sent to node {node_id}"
        );
        agent_manager
            .stop_engine_instance(node_id, &agent_key)
            .await
            .map_err(|e| unit_refusal(&e, &agent_key))?;
        Ok(true)
    }
}

/// Loads node `node_id` within the caller's scope and resolves its engine
/// instance `agent_key`.
///
/// Refuses an unknown node with `no such node`, a node of none of the
/// caller's customers with `Forbidden`, and an instance that is not eligible
/// with `INSTANCE_NOT_ELIGIBLE`, before anything reads the instance's
/// records.
fn eligible_instance(ctx: &Context<'_>, node_id: &ID, agent_key: &str) -> Result<TargetInstance> {
    let node = load_accessible_node(ctx, node_id)?;
    let users_customers = users_customers(ctx)?;
    let store = super::get_store(ctx)?;
    resolve_instance(&store, users_customers.as_deref(), node.id, agent_key)
}

/// Returns the `INSTANCE_UNREACHABLE` refusal of a start or stop of the
/// instance `agent_key` that did not complete, with the error's text as the
/// message.
fn unit_refusal(error: &anyhow::Error, agent_key: &str) -> async_graphql::Error {
    refusal(
        RefusalCode::InstanceUnreachable,
        format!("{error:#}"),
        "agentKey",
        agent_key,
    )
}

/// An Unsupervised Engine instance's stopped state, detector-id mark and
/// detector statuses.
#[derive(SimpleObject)]
struct EngineInstance {
    /// The node of the instance.
    node_id: ID,
    /// The key of the instance's agent on the node.
    agent_key: String,
    /// Whether the instance is stopped.
    stopped: bool,
    /// The highest detector id any applied or draft document of the instance
    /// has named, or 0 if none has. A new detector takes an id above it: an
    /// id at most this that neither stored document names belonged to a
    /// removed detector and is refused.
    last_detector_id: i32,
    /// The last status of each detector that has reported one, ordered by
    /// detector id.
    detectors: Vec<DetectorStatus>,
}

/// The status a detector of an engine instance last reported.
#[derive(SimpleObject)]
#[graphql(complex)]
struct DetectorStatus {
    /// The report for this same applied model and current round, or null.
    round_filter_report: Option<super::filter_report::RoundFilterReport>,
    /// The detector's id in the engine document.
    detector_id: ID,
    /// The detector's state, which says why it does not run if it does not.
    state: DetectorState,
    /// When the detector's last round finished, or null before its first.
    finished_at: Option<Timestamp>,
    /// The outcome of the detector's last round, or null before its first.
    outcome: Option<RoundOutcome>,
    /// The failure reason of the detector's last round.
    reason: Option<String>,
    /// The number of events the detector's last round analysed.
    events: StringNumber<u64>,
    /// The state of each of the detector's sources in its last round.
    sources: Vec<DetectorSourceStatus>,
    /// The status of each detection model in the detector's last round, as the
    /// engine reported it. Empty before the first round.
    detection_models: Vec<DetectionModelRoundStatus>,
    /// When the Central Manager stored the report.
    reported_at: Timestamp,
    #[graphql(skip)]
    applied: AppliedSources,
}

/// The sources the applied document's detector reads.
struct AppliedSources {
    /// The customer of the instance.
    customer_id: u32,
    /// The detector's sources, none if the applied document has no detector
    /// of its id.
    sources: Vec<String>,
    /// Whether the detector's model is a timeseries model.
    timeseries: bool,
}

impl DetectorStatus {
    fn new(detector_id: i32, status: database::DetectorStatus, applied: AppliedSources) -> Self {
        Self {
            round_filter_report: None,
            detector_id: ID(detector_id.to_string()),
            state: status.state.into(),
            finished_at: status.finished_at.map(Into::into),
            outcome: status.outcome.map(Into::into),
            reason: status.reason,
            events: StringNumber(status.events),
            sources: status.sources.into_iter().map(Into::into).collect(),
            detection_models: status
                .detection_models
                .into_iter()
                .map(Into::into)
                .collect(),
            reported_at: status.reported_at.into(),
            applied,
        }
    }
}

#[ComplexObject]
impl DetectorStatus {
    /// The delivery of each source of the applied document's detector, in its
    /// order; empty if the applied document has no detector of this id. Only a
    /// timeseries model's sources are time series generation policies; any
    /// other source's `delivery` is null.
    async fn source_delivery(&self, ctx: &Context<'_>) -> Result<Vec<SourceDelivery>> {
        source_deliveries(
            ctx,
            self.applied.customer_id,
            &self.applied.sources,
            self.applied.timeseries,
        )
        .await
    }
}

/// Why a detector does or does not run.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::DetectorState")]
enum DetectorState {
    /// The detector is scheduled and runs its rounds.
    Running,
    /// The detector is disabled.
    Disabled,
    /// The detector has no model to run.
    NoModel,
    /// The detector is paused for a training or clone run of its model.
    PausedForRun,
}

/// The outcome of a detector's round.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::RoundOutcome")]
enum RoundOutcome {
    /// The round succeeded.
    Succeeded,
    /// The round failed; the status's `reason` says why.
    Failed,
}

/// The status of one source of a detector.
#[derive(SimpleObject)]
struct DetectorSourceStatus {
    /// The source's name.
    source: String,
    /// The source's state.
    state: SourceState,
    /// Why the source failed, when it did.
    reason: Option<String>,
}

impl From<database::DetectorSourceStatus> for DetectorSourceStatus {
    fn from(status: database::DetectorSourceStatus) -> Self {
        Self {
            source: status.source,
            state: status.state.into(),
            reason: status.reason,
        }
    }
}

/// The state of a detector's source in its last round.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::SourceState")]
enum SourceState {
    /// A Data Store node served the source's events.
    Served,
    /// No Data Store node served the source; the round went on and the
    /// source kept its read position.
    ServedByNoNode,
    /// Reading the source's events failed, which failed the round.
    Failed,
}

/// The status of one detection model in a detector's last round.
#[derive(SimpleObject)]
struct DetectionModelRoundStatus {
    /// The detection model.
    detection_model: DetectionModel,
    /// Why the engine skipped the model in that round, in the engine's own
    /// words, or null if the model ran.
    skipped: Option<String>,
    /// How many detections of the model the limit per round left out.
    truncated: StringNumber<u64>,
}

impl From<protocol::DetectionModelStatus> for DetectionModelRoundStatus {
    fn from(status: protocol::DetectionModelStatus) -> Self {
        Self {
            detection_model: status.detection_model.into(),
            skipped: status.skipped,
            truncated: StringNumber(status.truncated),
        }
    }
}

#[cfg(test)]
mod tests;
