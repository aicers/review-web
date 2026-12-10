use std::{collections::HashMap, fmt};

use anyhow::Context as AnyhowContext;
use async_graphql::{Error, InputObject, Result, types::ID};

use super::{
    AgentKind, AgentStatus, ExternalServiceKind, ExternalServiceStatus, engine_write::NotToml,
};

#[allow(clippy::module_name_repetitions)]
#[derive(Clone, InputObject, PartialEq)]
pub struct NodeProfileInput {
    pub customer_id: ID,
    pub description: String,
    pub hostname: String,
}

impl TryFrom<NodeProfileInput> for review_database::NodeProfile {
    type Error = anyhow::Error;

    fn try_from(input: NodeProfileInput) -> Result<Self, Self::Error> {
        Ok(Self {
            customer_id: input.customer_id.parse().context("invalid customer ID")?,
            description: input.description.clone(),
            hostname: input.hostname.clone(),
        })
    }
}

impl fmt::Display for NodeProfileInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{{ customer_id: {}, description: {}, hostname: {} }}",
            *self.customer_id, self.description, self.hostname
        )
    }
}

#[allow(clippy::module_name_repetitions)]
#[derive(Clone, InputObject)]
pub struct AgentInput {
    pub(super) kind: AgentKind,
    /// Agent identity segment combined with the node profile hostname to form the
    /// runtime agent lookup key used for routing and notifications.
    ///
    /// Use `{instance}.{service}` (e.g. `001.hog`, `002.hog`), matching the
    /// certificate identity prefix before the DNS SAN hostname.
    pub(super) key: String,
    status: AgentStatus,
    pub(super) config: Option<String>,
    pub(super) draft: Option<String>,
    /// The applied "run as root" switch, as read from the node. A client that
    /// does not send it sends `false`.
    #[graphql(default)]
    pub(super) run_as_root: bool,
    /// The unapplied "run as root" switch change, as read from the node, or
    /// null when there is none.
    pub(super) run_as_root_draft: Option<bool>,
}

impl From<AgentInput> for review_database::Agent {
    fn from(input: AgentInput) -> Self {
        Self {
            node_id: u32::MAX,
            key: input.key,
            kind: input.kind.into(),
            status: input.status.into(),
            // NodeInput is only an optimistic-concurrency snapshot for apply. TOML is
            // validated at insert/update write boundaries, so a parse failure here
            // cannot introduce malformed stored configuration.
            config: input.config.and_then(|config| config.try_into().ok()),
            draft: input.draft.and_then(|draft| draft.try_into().ok()),
            installed_version: None,
            installed_commit: None,
            lifecycle: review_database::Lifecycle::NotInstalled,
            bound_addrs: vec![],
            instance: None,
            run_as_root: input.run_as_root,
            run_as_root_draft: input.run_as_root_draft,
            privilege_profile: None,
        }
    }
}

#[allow(clippy::module_name_repetitions)]
#[derive(Clone, InputObject)]
pub struct AgentDraftInput {
    pub(super) kind: AgentKind,
    /// Agent identity segment combined with the node profile hostname to form the
    /// runtime agent lookup key used for routing and notifications.
    ///
    /// Use `{instance}.{service}` (e.g. `001.hog`, `002.hog`), matching the
    /// certificate identity prefix before the DNS SAN hostname.
    pub(super) key: String,
    pub(super) status: AgentStatus,
    pub(super) draft: Option<String>,
    /// The unapplied "run as root" switch change, or null when there is none.
    /// Refused on an agent whose kind is not `SENSOR`.
    pub(super) run_as_root_draft: Option<bool>,
}

#[derive(Clone, InputObject)]
pub struct ExternalServiceInput {
    pub(super) kind: ExternalServiceKind,
    pub(super) key: String,
    pub(super) status: ExternalServiceStatus,
    pub(super) draft: Option<String>,
}

impl From<ExternalServiceInput> for review_database::ExternalService {
    fn from(input: ExternalServiceInput) -> Self {
        Self {
            node_id: u32::MAX,
            key: input.key,
            kind: input.kind.into(),
            status: input.status.into(),
            // NodeInput is only an optimistic-concurrency snapshot for apply. TOML is
            // validated at insert/update write boundaries, so a parse failure here
            // cannot introduce malformed stored configuration.
            draft: input.draft.and_then(|draft| draft.try_into().ok()),
            installed_version: None,
            installed_commit: None,
            lifecycle: review_database::Lifecycle::NotInstalled,
            bound_addrs: vec![],
            instance: None,
            // Observed state the host reports; `merge_installation_state`
            // fills both in from the stored row.
            applied_config_digest: None,
            applied_listen_port: None,
        }
    }
}

#[allow(clippy::module_name_repetitions)]
#[derive(Clone, InputObject)]
pub(super) struct NodeInput {
    pub name: String,
    pub name_draft: Option<String>,
    pub profile: Option<NodeProfileInput>,
    pub profile_draft: Option<NodeProfileInput>,
    pub agents: Vec<AgentInput>,
    pub external_services: Vec<ExternalServiceInput>,
}

impl TryFrom<NodeInput> for review_database::NodeUpdate {
    type Error = anyhow::Error;

    fn try_from(input: NodeInput) -> Result<Self, Self::Error> {
        Ok(Self {
            name: Some(input.name),
            name_draft: input.name_draft,
            profile: input.profile.map(TryInto::try_into).transpose()?,
            profile_draft: input.profile_draft.map(TryInto::try_into).transpose()?,
            agents: input.agents.into_iter().map(Into::into).collect(),
            external_services: input
                .external_services
                .into_iter()
                .map(Into::into)
                .collect(),
        })
    }
}

#[allow(clippy::module_name_repetitions)]
#[derive(Clone, InputObject)]
pub(super) struct NodeDraftInput {
    pub name_draft: String,
    pub profile_draft: Option<NodeProfileInput>,
    pub agents: Option<Vec<AgentDraftInput>>,
    pub external_services: Option<Vec<ExternalServiceInput>>,
}

/// Converts the draft of agent `key` of `kind` to TOML.
///
/// # Errors
///
/// Returns `INVALID_DOCUMENT` for an Unsupervised Engine draft that is not
/// TOML, and a plain error for another agent's.
pub(super) fn agent_draft(
    kind: AgentKind,
    key: &str,
    draft: Option<String>,
) -> Result<Option<review_database::AgentConfig>> {
    let Some(draft) = draft else {
        return Ok(None);
    };
    if kind == AgentKind::Unsupervised {
        super::engine_write::check_toml(&draft)?;
    }
    let draft = draft.try_into().map_err(|_| {
        Error::new(format!(
            "Failed to convert the draft to TOML for the agent: {key}"
        ))
    })?;
    Ok(Some(draft))
}

/// Checks the "run as root" switch change of agent `key` of `kind`: the switch
/// exists only for the Sensor.
///
/// # Errors
///
/// Returns an error for a switch change on an agent that is not a Sensor.
pub(super) fn check_run_as_root_draft(
    kind: AgentKind,
    key: &str,
    run_as_root_draft: Option<bool>,
) -> Result<()> {
    if run_as_root_draft.is_some() && kind != AgentKind::Sensor {
        return Err(Error::new(format!(
            "runAsRootDraft is only for a Sensor, not for the agent: {key}"
        )));
    }
    Ok(())
}

/// Converts the draft of agent `key` of `kind` like [`agent_draft`], except
/// that an Unsupervised Engine draft that is not TOML converts to no draft,
/// its refusal set aside in `not_toml`.
fn deferred_agent_draft(
    kind: AgentKind,
    key: &str,
    draft: Option<String>,
    not_toml: &mut Vec<NotToml>,
) -> Result<Option<review_database::AgentConfig>> {
    match agent_draft(kind, key, draft) {
        Err(refusal) if kind == AgentKind::Unsupervised => {
            not_toml.push(NotToml {
                agent_key: key.to_string(),
                refusal,
            });
            Ok(None)
        }
        draft => draft,
    }
}

/// Converts the draft input `new` of a node read as `old` to a node update.
///
/// An Unsupervised Engine draft that is not TOML is not refused here, so that
/// a request from a stale `old` is refused as stale rather than as an invalid
/// document: its agent carries no draft in the update, and its refusal is
/// returned beside it for [`check_not_toml`](super::engine_write::check_not_toml)
/// once the stored node has been read.
///
/// # Errors
///
/// Returns an error for an input that does not convert, other than such a
/// draft.
#[allow(clippy::too_many_lines)]
pub(super) fn create_draft_update(
    old: &NodeInput,
    new: NodeDraftInput,
) -> Result<(review_database::NodeUpdate, Vec<NotToml>)> {
    if new.name_draft.is_empty() {
        return Err("missing name draft".into());
    }

    let profile_draft = if let Some(draft) = new.profile_draft {
        Some(draft.try_into()?)
    } else {
        None
    };

    let old_agents: HashMap<&str, &AgentInput> = old
        .agents
        .iter()
        .map(|agent| (agent.key.as_str(), agent))
        .collect();

    let mut not_toml = Vec::new();
    let agents: Vec<review_database::Agent> = new
        .agents
        .map(|new_agents| {
            new_agents
                .into_iter()
                .map(|new_agent| {
                    check_run_as_root_draft(
                        new_agent.kind,
                        &new_agent.key,
                        new_agent.run_as_root_draft,
                    )?;

                    let old_agent = old_agents.get(new_agent.key.as_str());
                    let config = match old_agent.and_then(|agent| agent.config.as_ref()) {
                        Some(c) => Some(c.clone().try_into().map_err(|_| {
                            Error::new(format!(
                                "Failed to convert the config to TOML for the agent: {}",
                                new_agent.key
                            ))
                        })?),
                        None => None,
                    };
                    let run_as_root = old_agent.is_some_and(|agent| agent.run_as_root);

                    let draft = deferred_agent_draft(
                        new_agent.kind,
                        &new_agent.key,
                        new_agent.draft,
                        &mut not_toml,
                    )?;

                    Ok(review_database::Agent {
                        node_id: u32::MAX,
                        key: new_agent.key,
                        kind: new_agent.kind.into(),
                        status: new_agent.status.into(),
                        config,
                        draft,
                        installed_version: None,
                        installed_commit: None,
                        lifecycle: review_database::Lifecycle::NotInstalled,
                        bound_addrs: vec![],
                        instance: None,
                        run_as_root,
                        run_as_root_draft: new_agent.run_as_root_draft,
                        privilege_profile: None,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()
        })
        .transpose()?
        .unwrap_or_default();

    let external_services: Vec<review_database::ExternalService> = new
        .external_services
        .map(|new_external_services| {
            new_external_services
                .into_iter()
                .map(|new_external_service| {
                    let draft = match new_external_service.draft {
                        Some(draft) => Some(draft.try_into().map_err(|_| {
                            Error::new(format!(
                                "Failed to convert the draft to TOML for the external service: {}",
                                new_external_service.key
                            ))
                        })?),
                        None => None,
                    };

                    Ok(review_database::ExternalService {
                        node_id: u32::MAX,
                        key: new_external_service.key,
                        kind: new_external_service.kind.into(),
                        status: new_external_service.status.into(),
                        draft,
                        installed_version: None,
                        installed_commit: None,
                        lifecycle: review_database::Lifecycle::NotInstalled,
                        bound_addrs: vec![],
                        instance: None,
                        applied_config_digest: None,
                        applied_listen_port: None,
                    })
                })
                .collect::<Result<Vec<_>, async_graphql::Error>>()
        })
        .transpose()?
        .unwrap_or_default();

    let update = review_database::NodeUpdate {
        name: Some(old.name.clone()),
        name_draft: Some(new.name_draft),
        profile: old.profile.clone().map(TryInto::try_into).transpose()?,
        profile_draft,
        agents,
        external_services,
    };
    Ok((update, not_toml))
}
