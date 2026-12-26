//! The time series generation policies a Semi-supervised Engine (Hog)
//! document selects (RFC 0050 §7.1): the rules of a write that adds or
//! changes such a document, and the customer change guard of a node whose
//! Hog selects one.
//!
//! review-database completes the selection, filling `time_series_policies`
//! from `time_series_sources`, but does not refuse one; these checks do, with
//! the engine configuration lock held, before the store write.

use std::collections::HashMap;

use async_graphql::{Error, ErrorExtensions, Result};
use review_database::{
    Agent, AgentKind, CompletionMode, DetectionModelsSectionError, Node, NodeUpdate, Store,
    TimeSeriesGenerationPolicy, complete_engine_document,
};

use super::{Slot, TIME_SERIES_POLICIES, TIME_SERIES_SOURCES, detection_models_refusal};
use crate::graphql::{
    refusal::{RefusalCode, refusal},
    store_failure::store_failure,
    time_series_generation::check_hog_sources,
};

/// The root key of the Data Store a Hog reads.
const GIGANTO_NAME: &str = "giganto_name";

/// Returns the Semi-supervised Engine agents of `new` whose `slot` document
/// the write adds or changes: those with no stored agent of the same key and
/// kind, or whose `slot` document differs from that agent's.
pub(in crate::graphql::node) fn changed_hogs<'a>(
    stored: &Node,
    new: &'a NodeUpdate,
    slot: Slot,
) -> Vec<&'a Agent> {
    new.agents
        .iter()
        .filter(|agent| agent.kind == AgentKind::SemiSupervised)
        .filter(|agent| {
            stored
                .agents
                .iter()
                .find(|s| s.key == agent.key && s.kind == AgentKind::SemiSupervised)
                .is_none_or(|s| slot.of(s) != slot.of(agent))
        })
        .collect()
}

/// Checks the `slot` document of each of `agents`, Semi-supervised Engine
/// agents of a node whose applied customer is `customer_id` (`None` for a
/// node with no applied profile), as [`check_hog_document`] does, with the
/// lock held.
///
/// # Errors
///
/// Returns the first refusal, carrying the extension `agentKey`, or an error
/// if the store cannot be read.
pub(in crate::graphql::node) fn validate_hog_documents<'a>(
    store: &Store,
    customer_id: Option<u32>,
    agents: impl IntoIterator<Item = &'a Agent>,
    slot: Slot,
) -> Result<()> {
    for agent in agents {
        if let Some(text) = slot.of(agent) {
            check_hog_document(store, customer_id, &agent.key, text.as_ref())?;
        }
    }
    Ok(())
}

/// Checks the time series generation policies the Semi-supervised Engine
/// document `text` of agent `agent_key` selects, for the customer
/// `customer_id`, in this order:
///
/// 1. The shape of `time_series_sources` and `time_series_policies`, as
///    review-database's completion in [`CompletionMode::Apply`] takes it:
///    `INVALID_DOCUMENT`, as [`detection_models_refusal`] maps the
///    completion's refusal. The completion reads these keys only once
///    `detection_models` passes. A document it refuses before them is
///    refused that way only when either key is malformed, since Apply
///    refuses the section first; with a well-formed selection it is checked
///    as below, and its section is left to the store write, as for a
///    document that selects nothing.
/// 2. Its entries and the Hog's `giganto_name`, as
///    [`check_hog_sources`] checks them.
/// 3. A present `time_series_policies` equals, as a value, the one the
///    completion writes for the selection; otherwise `SOURCES_INCOMPATIBLE`
///    at `time_series_policies`, with an empty value.
///
/// # Errors
///
/// Returns the refusal, carrying the extension `agentKey`, or an error if
/// the store cannot be read.
fn check_hog_document(
    store: &Store,
    customer_id: Option<u32>,
    agent_key: &str,
    text: &str,
) -> Result<()> {
    let with_agent =
        |error: Error| error.extend_with(|_, extensions| extensions.set("agentKey", agent_key));
    let no_type = |_: &str| None;
    let no_policy = |_: u32| None;
    let table = match complete_engine_document(
        AgentKind::SemiSupervised,
        text,
        &no_type,
        &no_policy,
        CompletionMode::Apply,
    ) {
        // The completion parsed the document and took both keys' shape.
        Ok(_) => text
            .parse::<toml::Table>()
            .map_err(|e| format!("cannot parse the engine document of agent {agent_key:?}: {e}"))?,
        Err(
            refused @ (DetectionModelsSectionError::TimeSeriesSourcesNotAnArray
            | DetectionModelsSectionError::TimeSeriesSourceNotAString { .. }
            | DetectionModelsSectionError::TimeSeriesPoliciesNotATable),
        ) => return Err(detection_models_refusal(&refused, agent_key, text)),
        Err(refused) => {
            // A document that is not TOML is left to the TOML check and the
            // store write.
            let Ok(table) = text.parse::<toml::Table>() else {
                return Ok(());
            };
            if !well_formed_selection(&table) {
                return Err(detection_models_refusal(&refused, agent_key, text));
            }
            table
        }
    };
    let sources: Vec<String> = table
        .get(TIME_SERIES_SOURCES)
        .and_then(toml::Value::as_array)
        .map_or_default(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry.as_str().map(str::to_string))
                .collect()
        });
    let giganto_name = table
        .get(GIGANTO_NAME)
        .and_then(toml::Value::as_str)
        .unwrap_or_default();
    let policies = match check_hog_sources(store, customer_id, &sources, giganto_name)
        .map_err(|e| store_failure("cannot read time series generation policies", &e))?
    {
        Ok(policies) => policies,
        Err(refused) => return Err(with_agent(refused.into_hog_error())),
    };

    if let Some(present) = table.get(TIME_SERIES_POLICIES) {
        let by_id: HashMap<u32, TimeSeriesGenerationPolicy> = policies
            .into_iter()
            .map(|policy| (policy.id, policy))
            .collect();
        let policy = |id: u32| by_id.get(&id).cloned();
        // The completed `time_series_policies` depends only on the
        // selection, so completing the selection alone gives it even when
        // the rest of the document does not complete.
        let selection = format!(
            "{TIME_SERIES_SOURCES} = {}\n",
            toml::Value::Array(sources.into_iter().map(toml::Value::String).collect())
        );
        let completed = complete_engine_document(
            AgentKind::SemiSupervised,
            &selection,
            &no_type,
            &policy,
            CompletionMode::Apply,
        )
        .map_err(|e| format!("cannot complete the selection of agent {agent_key:?}: {e}"))?;
        let expected = completed
            .parse::<toml::Table>()
            .ok()
            .and_then(|mut completed| completed.remove(TIME_SERIES_POLICIES));
        if expected.as_ref() != Some(present) {
            return Err(with_agent(refusal(
                RefusalCode::SourcesIncompatible,
                "time_series_policies differs from the time series generation policies \
                 time_series_sources selects; remove it, and Apply fills it in"
                    .to_string(),
                TIME_SERIES_POLICIES,
                "",
            )));
        }
    }
    Ok(())
}

/// Returns whether `table` has a well-formed selection, as review-database's
/// completion takes it: no `time_series_sources` or an array of strings, and
/// no `time_series_policies` or a table.
///
/// An array of strings can only be written as an inline array, and an array
/// of tables is never a table, so the completion accepts exactly these.
fn well_formed_selection(table: &toml::Table) -> bool {
    let sources = table.get(TIME_SERIES_SOURCES).is_none_or(|sources| {
        sources
            .as_array()
            .is_some_and(|entries| entries.iter().all(toml::Value::is_str))
    });
    let policies = table
        .get(TIME_SERIES_POLICIES)
        .is_none_or(toml::Value::is_table);
    sources && policies
}

/// Refuses a customer change of a node while, after the write, a
/// Semi-supervised Engine agent of `agents`, the node's agents after the
/// write, has a `config` or `draft` whose `time_series_sources` names a
/// stored time series generation policy, with `CUSTOMER_CHANGE_REFUSED` at
/// `customer_id` and that entry as the value.
///
/// An entry names a policy as review-database counts it a use of the
/// policy: a string that parses as a `u32` id of a stored policy.
///
/// # Errors
///
/// Returns the refusal, or an error if the store cannot be read.
pub(in crate::graphql::node) fn check_hog_selections(
    store: &Store,
    node_id: u32,
    agents: &[Agent],
) -> Result<()> {
    let map = store.time_series_generation_policy_map();
    for agent in agents
        .iter()
        .filter(|agent| agent.kind == AgentKind::SemiSupervised)
    {
        for document in [agent.config.as_ref(), agent.draft.as_ref()]
            .into_iter()
            .flatten()
        {
            for entry in selected_entries(document.as_ref()) {
                let Ok(id) = entry.parse::<u32>() else {
                    continue;
                };
                if map
                    .get_by_id(id)
                    .map_err(|e| {
                        crate::graphql::store_failure::store_failure("cannot read hog", &e)
                    })?
                    .is_some()
                {
                    return Err(refusal(
                        RefusalCode::CustomerChangeRefused,
                        format!(
                            "Semi-supervised Engine agent `{}` of node {node_id} selects time \
                             series generation policy {entry:?}, so the node's customer cannot \
                             change",
                            agent.key
                        ),
                        "customer_id",
                        entry,
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Returns the string entries of the `time_series_sources` of `text`, empty
/// if it does not parse or has no such array.
fn selected_entries(text: &str) -> Vec<String> {
    text.parse::<toml::Table>()
        .ok()
        .and_then(|mut table| table.remove(TIME_SERIES_SOURCES))
        .and_then(|sources| match sources {
            toml::Value::Array(entries) => Some(entries),
            _ => None,
        })
        .map_or_default(|entries| {
            entries
                .into_iter()
                .filter_map(|entry| match entry {
                    toml::Value::String(entry) => Some(entry),
                    _ => None,
                })
                .collect()
        })
}
