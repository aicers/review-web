//! Customer scenario lists, rule checks and the last report of each engine.

use std::collections::HashSet;

use async_graphql::{
    Context, Enum, ErrorExtensions, ID, InputObject, Object, Result, SimpleObject, StringNumber,
    Value, value,
};
use review_protocol::types as protocol;
use tracing::{info, warn};
use uuid::Uuid;

use super::{
    Role, RoleGuard, SharedAgentManager,
    customer_access::check_customer_membership,
    customer_network::{parse_customer_id, stale_revision},
    get_store,
    store_failure::StoreResultExt,
    timestamp::Timestamp,
    triage::ThreatCategory,
};
use crate::{
    backend::{self, DetectionScenariosReplaceOutcome},
    info_with_caller,
};

const CODE_UNAVAILABLE: &str = "DETECTION_SCENARIO_BACKEND_UNAVAILABLE";

/// The state of a scenario that an engine runs.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::ScenarioState")]
enum DetectionScenarioState {
    /// Counts as usual, but sends no detection.
    Trial,
    /// Counts and sends detections.
    On,
}

/// One scenario of the customer's complete list.
#[derive(InputObject)]
struct DetectionScenarioInput {
    /// The scenario's UUID.
    id: ID,
    /// The revision of this scenario's content, not of the list; changing only
    /// its state does not change this revision.
    revision: StringNumber<u64>,
    name: String,
    /// The MITRE tactic of a threat scenario; null for a policy scenario.
    category: Option<ThreatCategory>,
    state: DetectionScenarioState,
    /// The scenario's YAML rule, checked by `REview`.
    rule: String,
}

/// A problem that prevents a scenario rule from being used.
#[derive(SimpleObject)]
struct DetectionScenarioProblem {
    /// The rule location, such as `detection.c2` or `correlation.condition.gte`;
    /// null when the problem has no single location.
    location: Option<String>,
    message: String,
}

impl From<backend::DetectionScenarioProblem> for DetectionScenarioProblem {
    fn from(problem: backend::DetectionScenarioProblem) -> Self {
        Self {
            location: problem.location,
            message: problem.message,
        }
    }
}

/// The last report of a customer's Semi-supervised Engine.
///
/// An engine reports after applying a list and every 10 minutes. Only reports
/// stored for this customer from nodes that still belong to it are returned;
/// scenarios absent from the customer's stored list are left out.
#[derive(SimpleObject)]
struct DetectionScenarioEngineStatus {
    node_id: ID,
    agent_key: String,
    /// When `REview` received this report.
    received_at: Timestamp,
    /// The revision of the list the engine applied, as reported.
    list_revision: StringNumber<u64>,
    /// The reported entries that are in the customer's stored list.
    scenarios: Vec<DetectionScenarioStatus>,
}

impl From<review_database::EngineScenarioStatus> for DetectionScenarioEngineStatus {
    fn from(status: review_database::EngineScenarioStatus) -> Self {
        Self {
            node_id: ID(status.instance.node_id.to_string()),
            agent_key: status.instance.agent_key,
            received_at: status.received_at.into(),
            list_revision: StringNumber(status.report.list_revision),
            scenarios: status
                .report
                .scenarios
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }
}

/// What one engine reports about a scenario.
#[derive(SimpleObject)]
struct DetectionScenarioStatus {
    /// The scenario's UUID.
    id: ID,
    /// The revision of the scenario's content.
    revision: StringNumber<u64>,
    state: DetectionScenarioState,
    /// Why this engine cannot run the scenario; null when this revision runs.
    error: Option<DetectionScenarioError>,
    /// Counts for at most the last 8 UTC dates.
    days: Vec<DetectionScenarioDayCount>,
    /// At most 20 detections with the largest observed values that would have
    /// been emitted. Filled only in TRIAL.
    samples: Vec<DetectionScenarioSample>,
}

impl From<protocol::ScenarioStatus> for DetectionScenarioStatus {
    fn from(status: protocol::ScenarioStatus) -> Self {
        Self {
            id: ID(status.id.to_string()),
            revision: StringNumber(status.revision),
            state: status.state.into(),
            error: status.error.map(Into::into),
            days: status.days.into_iter().map(Into::into).collect(),
            samples: status.samples.into_iter().map(Into::into).collect(),
        }
    }
}

/// Why an engine cannot run a scenario.
#[derive(SimpleObject)]
struct DetectionScenarioError {
    kind: DetectionScenarioErrorKind,
    /// The field the engine does not know, or the reason compilation failed.
    message: String,
}

/// The kind of problem that prevents an engine from running a scenario.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum DetectionScenarioErrorKind {
    /// The scenario uses a field the engine does not know.
    UnknownField,
    /// The scenario does not compile for another reason.
    Compile,
}

impl From<protocol::ScenarioError> for DetectionScenarioError {
    fn from(error: protocol::ScenarioError) -> Self {
        let (kind, message) = match error {
            protocol::ScenarioError::UnknownField(message) => {
                (DetectionScenarioErrorKind::UnknownField, message)
            }
            protocol::ScenarioError::Compile(message) => {
                (DetectionScenarioErrorKind::Compile, message)
            }
        };
        Self { kind, message }
    }
}

/// What an engine counted for one scenario on one UTC date.
#[derive(SimpleObject)]
struct DetectionScenarioDayCount {
    /// The UTC date as YYYY-MM-DD.
    day: String,
    /// The number of records that met the condition.
    matched: StringNumber<u64>,
    /// Detections emitted, or in TRIAL those that would have been emitted.
    detections: StringNumber<u64>,
    /// Detections cut by the hourly cap.
    truncated: StringNumber<u64>,
    /// Keys removed because of the memory limit.
    evicted_keys: StringNumber<u64>,
    /// Records not counted because they came too late or lay too far in the future.
    dropped_records: StringNumber<u64>,
}

impl From<protocol::ScenarioDayCount> for DetectionScenarioDayCount {
    fn from(day: protocol::ScenarioDayCount) -> Self {
        Self {
            day: day.day.to_string(),
            matched: StringNumber(day.matched),
            detections: StringNumber(day.detections),
            truncated: StringNumber(day.truncated),
            evicted_keys: StringNumber(day.evicted_keys),
            dropped_records: StringNumber(day.dropped_records),
        }
    }
}

/// A detection a scenario in TRIAL would have emitted.
#[derive(SimpleObject)]
struct DetectionScenarioSample {
    /// The key's source IP; null when grouping by destination.
    source: Option<String>,
    /// The key's destination IP; null when grouping by source. Only PAIR has both.
    destination: Option<String>,
    /// The time the detection would have had.
    time: Timestamp,
    /// What was counted for the key in the window.
    observed: StringNumber<u64>,
    /// Whether distinct values reached the engine's limit; the real count can be higher.
    observed_capped: bool,
}

impl From<protocol::ScenarioSample> for DetectionScenarioSample {
    fn from(sample: protocol::ScenarioSample) -> Self {
        Self {
            source: sample.source.map(|ip| ip.to_string()),
            destination: sample.destination.map(|ip| ip.to_string()),
            time: sample.time.into(),
            observed: StringNumber(sample.observed),
            observed_capped: sample.observed_capped,
        }
    }
}

fn unavailable(_: anyhow::Error) -> async_graphql::Error {
    // Do not log the backend error: it can contain a rule or its problems.
    warn!("the detection scenario backend is unavailable");
    async_graphql::Error::new("the detection scenario backend is unavailable")
        .extend_with(|_, extensions| extensions.set("code", CODE_UNAVAILABLE))
}

#[derive(Default)]
pub(super) struct DetectionScenarioQuery;

#[Object]
impl DetectionScenarioQuery {
    /// The stored revision of the customer's scenario list; null without a list.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn detection_scenarios_revision(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Option<StringNumber<u64>>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        Ok(get_store(ctx)?
            .detection_scenarios_map()
            .get(customer_id)
            .map_store_failure("cannot read detection scenarios")?
            .map(|list| StringNumber(list.revision)))
    }

    /// Checks a YAML rule without storing anything. An empty list means it can be used.
    /// An unavailable `REview` returns `DETECTION_SCENARIO_BACKEND_UNAVAILABLE`.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn check_detection_scenario(
        &self,
        ctx: &Context<'_>,
        rule: String,
    ) -> Result<Vec<DetectionScenarioProblem>> {
        Ok(ctx
            .data::<SharedAgentManager>()?
            .check_detection_scenario(&rule)
            .await
            .map_err(unavailable)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// The last scenario report of each engine whose node still belongs to this customer,
    /// in node ID and agent key order, as returned by review-database.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator)).or(RoleGuard::new(Role::SecurityManager)).or(RoleGuard::new(Role::SecurityMonitor))"
    )]
    async fn detection_scenario_status(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<Vec<DetectionScenarioEngineStatus>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        Ok(get_store(ctx)?
            .scenario_statuses(customer_id)
            .map_store_failure("cannot read detection scenario status")?
            .into_iter()
            .map(Into::into)
            .collect())
    }
}

#[derive(Default)]
pub(super) struct DetectionScenarioMutation;

#[Object]
impl DetectionScenarioMutation {
    /// Replaces the customer's whole scenario list, returning the stored revision.
    /// Equal revisions are written again; a lower one returns `STALE_REVISION` with
    /// storedRevision. Invalid UUIDs and duplicate IDs are refused before `REview` is
    /// asked. Rule refusals return `INVALID_DETECTION_SCENARIOS` with each refused
    /// scenario's id and problems in the scenarios extension; nothing is stored.
    /// An unavailable `REview` returns `DETECTION_SCENARIO_BACKEND_UNAVAILABLE`.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn replace_detection_scenarios(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        revision: StringNumber<u64>,
        scenarios: Vec<DetectionScenarioInput>,
    ) -> Result<StringNumber<u64>> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let mut ids = HashSet::with_capacity(scenarios.len());
        let scenarios = scenarios
            .into_iter()
            .map(|scenario| {
                let id = Uuid::parse_str(&scenario.id)
                    .map_err(|_| async_graphql::Error::new("invalid scenario UUID"))?;
                if !ids.insert(id) {
                    return Err(async_graphql::Error::new("duplicate scenario ID"));
                }
                Ok(protocol::DetectionScenario {
                    id,
                    revision: scenario.revision.0,
                    name: scenario.name,
                    category: scenario.category.map(Into::into),
                    state: scenario.state.into(),
                    rule: scenario.rule,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        match ctx
            .data::<SharedAgentManager>()?
            .replace_detection_scenarios(customer_id, revision.0, &scenarios)
            .await
            .map_err(unavailable)?
        {
            DetectionScenariosReplaceOutcome::Stored { revision } => {
                info_with_caller!(
                    ctx,
                    "Detection scenarios of customer {customer_id} have been replaced at revision {revision}"
                );
                Ok(StringNumber(revision))
            }
            DetectionScenariosReplaceOutcome::Stale { stored } => Err(stale_revision(stored)),
            DetectionScenariosReplaceOutcome::Refused { scenarios } => {
                let scenarios: Vec<Value> = scenarios
                    .into_iter()
                    .map(|scenario| {
                        let problems: Vec<Value> = scenario
                            .problems
                            .into_iter()
                            .map(|problem| {
                                value!({ "location": problem.location, "message": problem.message })
                            })
                            .collect();
                        value!({ "id": scenario.id.to_string(), "problems": problems })
                    })
                    .collect();
                Err(
                    async_graphql::Error::new("the detection scenarios are invalid").extend_with(
                        |_, extensions| {
                            extensions.set("code", "INVALID_DETECTION_SCENARIOS");
                            extensions.set("scenarios", scenarios);
                        },
                    ),
                )
            }
        }
    }

    /// Removes the customer's scenario list and sends an empty list to its engines.
    /// Returns whether a list was stored. An unavailable `REview` returns
    /// `DETECTION_SCENARIO_BACKEND_UNAVAILABLE`.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn remove_detection_scenarios(&self, ctx: &Context<'_>, customer_id: ID) -> Result<bool> {
        check_customer_membership(ctx, &customer_id)?;
        let customer_id = parse_customer_id(&customer_id)?;
        let removed = ctx
            .data::<SharedAgentManager>()?
            .remove_detection_scenarios(customer_id)
            .await
            .map_err(unavailable)?;
        if removed {
            info_with_caller!(
                ctx,
                "Detection scenarios of customer {customer_id} have been removed"
            );
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests;
