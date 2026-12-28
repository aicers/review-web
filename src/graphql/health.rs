//! Stored health queries; these never ask a host or a Data Store.

use std::{collections::HashMap, sync::Arc};

use async_graphql::{
    Context, Enum, ErrorExtensions, InputObject, Object, Result, SimpleObject, StringNumber, Union,
};
use review_database::{
    MetricHourValues, MetricMinuteValues, MetricSource, MetricSourceKind, event::Direction,
};

use super::store_failure::StoreResultExt;
use super::{
    Role, RoleGuard, customer_access, get_store,
    health_values::{
        HealthDataStoreHour, HealthDataStoreMinute, HealthHostHour, HealthHostMinute,
        HealthSensorHour, HealthSensorMinute,
    },
};

const HOUR: i64 = 3_600_000_000_000;
const DAY: i64 = 24 * HOUR;
const BATCH: usize = 128;

/// The source of health values on a host.
#[derive(Enum, Clone, Copy, Eq, PartialEq)]
pub(super) enum HealthSourceKind {
    /// The host itself; no key is needed.
    Host,
    /// A sensor identified by its agent key.
    Sensor,
    /// A Data Store identified by its service key.
    DataStore,
}

/// The stored time resolution.
#[derive(Enum, Clone, Copy, Eq, PartialEq)]
pub(super) enum HealthResolution {
    /// One-minute rows, for at most seven days.
    Minute,
    /// One-hour rows, for at most 366 days.
    Hour,
}

/// One channel identity, including untagged channels and VLAN 4095.
#[derive(InputObject, Clone)]
pub(super) struct HealthChannelInput {
    /// The input port name.
    input_port: String,
    /// The VLAN tag, or null for untagged traffic.
    channel_vlan: Option<u16>,
}

/// Stored row values, with absent measurements represented as null.
#[derive(Union)]
pub(super) enum HealthValues {
    SensorMinute(HealthSensorMinute),
    HostMinute(HealthHostMinute),
    DataStoreMinute(HealthDataStoreMinute),
    SensorHour(HealthSensorHour),
    HostHour(HealthHostHour),
    DataStoreHour(HealthDataStoreHour),
}

/// One stored health row, without any interpolation of missing minutes or hours.
#[derive(SimpleObject)]
#[graphql(complex)]
pub(super) struct HealthRow {
    /// The stored row end, in exact nanoseconds since the Unix epoch.
    end: StringNumber<i64>,
    /// All measurements stored in this row; absent measurements are null.
    values: HealthValues,
    #[graphql(skip)]
    latest_source: Option<(MetricSource, Option<u32>)>,
}

#[derive(Default)]
pub(super) struct HealthQuery;

fn refusal(code: &'static str, message: &'static str) -> async_graphql::Error {
    async_graphql::Error::new(message).extend_with(|_, extensions| extensions.set("code", code))
}

#[Object]
impl HealthQuery {
    /// Stored values with end after `after` and at or before `until`, oldest first.
    /// Times are exact Unix nanoseconds. Missing and unauthorized rows are omitted.
    /// Retries an ownership change up to three times; returns no rows if ownership
    /// remains unsettled, without revealing source existence or omitted data.
    /// Refuses a nonpositive interval with `HEALTH_INVALID_PERIOD`, a period above
    /// seven days (minute) or 366 days (hour) with `HEALTH_PERIOD_TOO_LONG`, and
    /// an unrestricted sensor channel read above one hour with `HEALTH_CHANNELS_REQUIRED`.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator)).or(RoleGuard::new(Role::SecurityMonitor))"
    )]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // The source, time range and independent filters form one read.
    async fn health_values(
        &self,
        ctx: &Context<'_>,
        hostname: String,
        source: HealthSourceKind,
        key: Option<String>,
        resolution: HealthResolution,
        after: StringNumber<i64>,
        until: StringNumber<i64>,
        input_ports: Option<Vec<String>>,
        channels: Option<Vec<HealthChannelInput>>,
    ) -> Result<Vec<HealthRow>> {
        let (after, until) = (after.0, until.0);
        let length = i128::from(until) - i128::from(after);
        if length <= 0 {
            return Err(refusal(
                "HEALTH_INVALID_PERIOD",
                "the period must end after its start",
            ));
        }
        let limit = if resolution == HealthResolution::Minute {
            7 * DAY
        } else {
            366 * DAY
        };
        if length > i128::from(limit) {
            return Err(refusal(
                "HEALTH_PERIOD_TOO_LONG",
                "the period exceeds the resolution limit",
            ));
        }
        if source == HealthSourceKind::Sensor && channels.is_none() && length > i128::from(HOUR) {
            return Err(refusal(
                "HEALTH_CHANNELS_REQUIRED",
                "sensor periods above one hour require a channel restriction",
            ));
        }
        let kind = match source {
            HealthSourceKind::Host => MetricSourceKind::Host,
            HealthSourceKind::Sensor => {
                let Some(key) = key else {
                    return Ok(Vec::new());
                };
                MetricSourceKind::Sensor(key)
            }
            HealthSourceKind::DataStore => {
                let Some(key) = key else {
                    return Ok(Vec::new());
                };
                MetricSourceKind::DataStore(key)
            }
        };
        let selection = super::health_values::HealthSelection {
            latest: None,
            port_losses: HashMap::default(),
            ports: input_ports.map(|ports| std::sync::Arc::new(ports.into_iter().collect())),
            channels: channels.map(|channels| {
                channels
                    .into_iter()
                    .map(|item| review_protocol::types::PacketChannel {
                        input_port: item.input_port,
                        channel_vlan: item.channel_vlan,
                    })
                    .collect::<std::collections::HashSet<_>>()
                    .into()
            }),
        };
        let source = MetricSource {
            host: hostname,
            kind,
        };
        let scope = customer_access::users_customers(ctx)?;
        let admin = customer_access::is_system_admin(ctx);
        let visible = |customer: Option<u32>| {
            customer.map_or(admin, |id| customer_access::is_member(scope.as_deref(), id))
        };
        let store = ctx.data::<std::sync::Arc<std::sync::RwLock<review_database::Store>>>()?;
        let ownership = || {
            if matches!(source.kind, MetricSourceKind::Sensor(_)) {
                let start = if resolution == HealthResolution::Hour {
                    after.saturating_sub(HOUR)
                } else {
                    after
                };
                super::health_cache::ownership(store, &source, start..until.saturating_add(1))
            } else {
                Ok(Vec::new())
            }
        };
        for _ in 0..super::health_cache::OWNERSHIP_ATTEMPTS {
            let owners = ownership()?;
            let sensor_owner = |end: i64| {
                let start = if resolution == HealthResolution::Hour {
                    end.saturating_sub(HOUR - 1)
                } else {
                    end
                };
                owners
                    .iter()
                    .find(|part| part.0 <= start && part.1 > end)
                    .and_then(|part| part.2)
            };
            let mut rows = Vec::new();
            let mut cursor = after;
            loop {
                let batch = {
                    let store = get_store(ctx)?;
                    let map = store.metrics_map();
                    if resolution == HealthResolution::Minute {
                        map.minutes(&source, cursor, until, Direction::Forward, Some(BATCH))
                            .map_store_failure("cannot read minute health values")?
                            .into_iter()
                            .map(|row| {
                                let customer = match &row.values {
                                    MetricMinuteValues::Sensor(_) => sensor_owner(row.end),
                                    MetricMinuteValues::Host(v) => v.customer_id,
                                    MetricMinuteValues::DataStore(v) => v.customer_id,
                                };
                                let values = row.values;

                                let values = match values {
                                    MetricMinuteValues::Sensor(mut v) => {
                                        let mut selection = selection.clone();
                                        selection.trim_minute(&mut v);
                                        HealthValues::SensorMinute(HealthSensorMinute(
                                            *v, selection,
                                        ))
                                    }
                                    MetricMinuteValues::Host(v) => {
                                        HealthValues::HostMinute(HealthHostMinute(v, None))
                                    }
                                    MetricMinuteValues::DataStore(v) => {
                                        HealthValues::DataStoreMinute(HealthDataStoreMinute(v))
                                    }
                                };
                                (
                                    row.end,
                                    visible(customer).then_some(HealthRow {
                                        end: StringNumber(row.end),
                                        values,
                                        latest_source: None,
                                    }),
                                )
                            })
                            .collect::<Vec<_>>()
                    } else {
                        map.hours(&source, cursor, until, Direction::Forward, Some(BATCH))
                            .map_store_failure("cannot read hourly health values")?
                            .into_iter()
                            .map(|row| {
                                let customer = match &row.values {
                                    MetricHourValues::Sensor(_) => sensor_owner(row.end),
                                    MetricHourValues::Host(v) => v.customer_id,
                                    MetricHourValues::DataStore(v) => v.customer_id,
                                };
                                let values = row.values;

                                let values = match values {
                                    MetricHourValues::Sensor(mut v) => {
                                        let mut selection = selection.clone();
                                        selection.trim_hour(&mut v);
                                        HealthValues::SensorHour(HealthSensorHour(*v, selection))
                                    }
                                    MetricHourValues::Host(v) => {
                                        HealthValues::HostHour(HealthHostHour(v))
                                    }
                                    MetricHourValues::DataStore(v) => {
                                        HealthValues::DataStoreHour(HealthDataStoreHour(v))
                                    }
                                };
                                (
                                    row.end,
                                    visible(customer).then_some(HealthRow {
                                        end: StringNumber(row.end),
                                        values,
                                        latest_source: None,
                                    }),
                                )
                            })
                            .collect::<Vec<_>>()
                    }
                };
                #[cfg(test)]
                super::health_cache::read_checkpoint();
                let count = batch.len();
                for (end, row) in batch {
                    cursor = end;
                    if let Some(row) = row {
                        rows.push(row);
                    }
                }
                if count < BATCH {
                    break;
                }
                tokio::task::yield_now().await;
            }
            // Re-read after all pages, including those already filtered. A store
            // read guard does not serialize writes through database map handles.
            if ownership()? == owners {
                return Ok(rows);
            }
        }
        Ok(Vec::new())
    }
}

/// An agent's current server connection, independent of its stored enabled status.
#[derive(Enum, Clone, Copy, Eq, PartialEq)]
enum HealthConnection {
    /// Connected with an accepted configuration.
    Ready,
    /// Connected and waiting for an acceptable configuration.
    Waiting,
    /// No current connection. Never returned for a disconnected Log Collector.
    NotConnected,
}

/// A node agent with its stored lifecycle and current connection.
#[derive(SimpleObject)]
struct HealthAgent {
    /// The stored agent key.
    key: String,
    /// The agent's kind.
    kind: super::node::AgentKind,
    /// The stored lifecycle, including unknown states.
    lifecycle: super::install_state::Lifecycle,
    /// Live connection; null when unavailable or for a disconnected Log Collector.
    connection: Option<HealthConnection>,
    /// The latest sensor row, or null if absent or owned by an earlier customer.
    latest: Option<HealthRow>,
}

/// An external service, with stored lifecycle and latest Data Store response.
#[derive(SimpleObject)]
struct HealthService {
    /// The stored service key.
    key: String,
    /// The service kind.
    kind: super::node::ExternalServiceKind,
    /// The stored lifecycle, including services without a package lifecycle.
    lifecycle: super::install_state::Lifecycle,
    /// The latest Data Store row, or null for other kinds or absent current-owner data.
    latest: Option<HealthRow>,
}

/// A host visible to the caller, with stored health values and cached live state.
#[derive(SimpleObject)]
struct HealthHost {
    /// The exact hostname.
    hostname: String,
    /// The node ID, or null for an unregistered host.
    node_id: Option<async_graphql::ID>,
    /// The node name, or null for an unregistered host.
    name: Option<String>,
    /// The current customer ID, or null for an unregistered host.
    customer_id: Option<async_graphql::ID>,
    /// Whether this server runs on this host, using the nodeStatusList rule.
    manager: bool,
    /// Whether the Host Agent is connected; null if the manager cannot report live state.
    host_agent_connected: Option<bool>,
    /// The last lifecycle read, in Unix nanoseconds, or null if unknown.
    lifecycles_read: Option<StringNumber<i64>>,
    /// The latest host row, or null if absent or owned by an earlier customer.
    latest: Option<HealthRow>,
    /// Every agent registered on the node; empty without a node.
    agents: Vec<HealthAgent>,
    /// Every external service registered on the node; empty without a node.
    external_services: Vec<HealthService>,
}

fn latest_row(
    ctx: &Context<'_>,
    source: MetricSource,
    customer: Option<u32>,
    selection: &super::health_values::HealthSelection,
) -> Result<Option<HealthRow>> {
    let store = get_store(ctx)?;
    let Some(row) = store
        .metrics_map()
        .last_stored_minute(&source)
        .map_store_failure("cannot read latest health row")?
    else {
        return Ok(None);
    };
    let (owner, values) = match row.values {
        MetricMinuteValues::Sensor(mut v) => {
            let owner = store
                .sensor_customers_map()
                .owners(
                    &format!("piglet.{}", source.host),
                    row.end..row.end.saturating_add(1),
                )
                .map_store_failure("cannot read latest sensor ownership")?
                .first()
                .and_then(|part| part.customer_id);
            let mut selection = selection.clone();
            selection.latest = Some(super::health_values::LatestSensor {
                source: source.clone(),
                customer,
                end: row.end,
                received: v.received,
                rates: Arc::default(),
            });
            selection.trim_minute(&mut v);
            (
                owner,
                HealthValues::SensorMinute(HealthSensorMinute(*v, selection)),
            )
        }

        MetricMinuteValues::Host(v) => (
            v.customer_id,
            HealthValues::HostMinute(HealthHostMinute(v, None)),
        ),
        MetricMinuteValues::DataStore(v) => (
            v.customer_id,
            HealthValues::DataStoreMinute(HealthDataStoreMinute(v)),
        ),
    };
    Ok((owner == customer).then_some(HealthRow {
        end: StringNumber(row.end),
        values,
        latest_source: Some((source, customer)),
    }))
}

#[Object]
impl HealthHostQuery {
    /// Hosts with applied profiles in scope and, for System Administrators only,
    /// unregistered hosts. Reads only stored values and cached live states.
    /// Unknown and unauthorized hostnames are omitted. Live fields are null if
    /// the manager cannot supply cached state. Uses the usual list pagination.
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator)).or(RoleGuard::new(Role::SecurityMonitor))"
    )]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One paginated list with an optional hostname filter.
    async fn health_host_list(
        &self,
        ctx: &Context<'_>,
        hostnames: Option<Vec<String>>,
        input_ports: Option<Vec<String>>,
        channels: Option<Vec<HealthChannelInput>>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<HealthHostConnection> {
        super::query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                let after = after.map(|cursor| cursor.0);
                let before = before.map(|cursor| cursor.0);
                let selection = super::health_values::HealthSelection {
                    latest: None,
                    port_losses: HashMap::default(),
                    ports: input_ports
                        .map(|ports| std::sync::Arc::new(ports.into_iter().collect())),
                    channels: channels.map(|channels| {
                        channels
                            .into_iter()
                            .map(|item| review_protocol::types::PacketChannel {
                                input_port: item.input_port,
                                channel_vlan: item.channel_vlan,
                            })
                            .collect::<std::collections::HashSet<_>>()
                            .into()
                    }),
                };
                let scope = customer_access::users_customers(ctx)?;
                let mut hosts = std::collections::BTreeMap::new();
                {
                    let store = get_store(ctx)?;
                    let mut registered = std::collections::HashSet::new();
                    for node in store.node_map().iter(Direction::Forward, None) {
                        let node = node.map_store_failure("cannot read health hosts")?;
                        let Some(profile) = &node.profile else {
                            continue;
                        };
                        registered.insert(profile.hostname.clone());
                        if customer_access::is_member(scope.as_deref(), profile.customer_id) {
                            hosts.insert(profile.hostname.clone(), Some(node));
                        }
                    }
                    if customer_access::is_system_admin(ctx) {
                        for host in store
                            .monitored_hosts_map()
                            .unregistered()
                            .map_store_failure("cannot read unregistered health hosts")?
                        {
                            if !registered.contains(&host.host) {
                                hosts.insert(host.host, None);
                            }
                        }
                    }
                }
                hosts.retain(|hostname, _| {
                    hostnames
                        .as_ref()
                        .is_none_or(|names| names.contains(hostname))
                });
                let keys: Vec<_> = hosts.keys().cloned().collect();
                let mut selected: Vec<_> = keys
                    .iter()
                    .filter(|hostname| {
                        after
                            .as_ref()
                            .is_none_or(|after| hostname.as_bytes() > after.as_slice())
                            && before
                                .as_ref()
                                .is_none_or(|before| hostname.as_bytes() < before.as_slice())
                    })
                    .cloned()
                    .collect();
                if let Some(first) = first {
                    selected.truncate(first);
                }
                if let Some(last) = last {
                    selected = selected.split_off(selected.len().saturating_sub(last));
                }
                let previous = selected
                    .first()
                    .is_some_and(|first| keys.first().is_some_and(|key| key < first));
                let next = selected
                    .last()
                    .is_some_and(|last| keys.last().is_some_and(|key| key > last));
                let agent_manager = ctx.data::<super::SharedAgentManager>()?;
                let states = ctx
                    .data::<LiveStateMemo>()?
                    .0
                    .get_or_init(|| async {
                        match agent_manager.host_live_states().await {
                            Ok(states) => Some(states),
                            Err(error) => {
                                tracing::warn!("cannot read cached host live state: {error:#}");
                                None
                            }
                        }
                    })
                    .await;
                let manager = ctx.data::<super::node::ManagerNodeHostname>()?;
                let mut connection = async_graphql::connection::Connection::new(previous, next);
                for hostname in selected {
                    let Some(node) = hosts.remove(&hostname) else {
                        continue;
                    };
                    let customer = node
                        .as_ref()
                        .and_then(|node| node.profile.as_ref())
                        .map(|profile| profile.customer_id);
                    let state = states.as_ref().and_then(|states| states.get(&hostname));
                    let mut agents = Vec::new();
                    let mut services = Vec::new();
                    if let Some(node) = &node {
                        for agent in &node.agents {
                            let connection = if states.is_none() {
                                None
                            } else {
                                match state.and_then(|state| state.agents.get(&agent.key)) {
                                    Some(crate::backend::AgentConnectionState::Ready) => {
                                        Some(HealthConnection::Ready)
                                    }
                                    Some(crate::backend::AgentConnectionState::Waiting) => {
                                        Some(HealthConnection::Waiting)
                                    }
                                    None if agent.kind
                                        == review_database::AgentKind::LogCollector =>
                                    {
                                        None
                                    }
                                    None => Some(HealthConnection::NotConnected),
                                }
                            };
                            let latest = if agent.kind == review_database::AgentKind::Sensor {
                                latest_row(
                                    ctx,
                                    MetricSource {
                                        host: hostname.clone(),
                                        kind: MetricSourceKind::Sensor(agent.key.clone()),
                                    },
                                    customer,
                                    &selection,
                                )?
                            } else {
                                None
                            };
                            agents.push(HealthAgent {
                                key: agent.key.clone(),
                                kind: agent.kind.into(),
                                lifecycle: agent.lifecycle.into(),
                                connection,
                                latest,
                            });
                        }
                        for service in &node.external_services {
                            let latest = if service.kind
                                == review_database::ExternalServiceKind::DataStore
                            {
                                latest_row(
                                    ctx,
                                    MetricSource {
                                        host: hostname.clone(),
                                        kind: MetricSourceKind::DataStore(service.key.clone()),
                                    },
                                    customer,
                                    &selection,
                                )?
                            } else {
                                None
                            };
                            services.push(HealthService {
                                key: service.key.clone(),
                                kind: service.kind.into(),
                                lifecycle: service.lifecycle.into(),
                                latest,
                            });
                        }
                    }
                    let mut latest = latest_row(
                        ctx,
                        MetricSource {
                            host: hostname.clone(),
                            kind: MetricSourceKind::Host,
                        },
                        customer,
                        &selection,
                    )?;
                    if let Some(HealthRow {
                        values: HealthValues::HostMinute(values),
                        ..
                    }) = &mut latest
                        && [
                            ctx.look_ahead().field("edges").field("node"),
                            ctx.look_ahead().field("nodes"),
                        ]
                        .iter()
                        .any(|host| {
                            host.field("latest")
                                .field("values")
                                .field("filesystems")
                                .field("keepsPackets")
                                .exists()
                        })
                    {
                        values.1 = Some(
                            packet_paths(ctx, &hostname, node.as_ref(), state, customer).await?,
                        );
                    }
                    let host = HealthHost {
                        manager: super::node::matches_manager_hostname(manager, &hostname),
                        hostname: hostname.clone(),
                        node_id: node
                            .as_ref()
                            .map(|node| async_graphql::ID(node.id.to_string())),
                        name: node.map(|node| node.name),
                        customer_id: customer.map(|id| async_graphql::ID(id.to_string())),
                        host_agent_connected: states
                            .as_ref()
                            .map(|_| state.is_some_and(|state| state.host_agent_connected)),
                        lifecycles_read: state
                            .and_then(|state| state.lifecycles_read)
                            .map(StringNumber),
                        latest,
                        agents,
                        external_services: services,
                    };
                    connection.edges.push(async_graphql::connection::Edge::new(
                        async_graphql::connection::OpaqueCursor(hostname.into_bytes()),
                        host,
                    ));
                }
                Ok::<_, async_graphql::Error>(connection)
            },
        )
        .await
        .map(HealthHostConnection)
    }
}

type HostConnection = async_graphql::connection::Connection<
    async_graphql::connection::OpaqueCursor<Vec<u8>>,
    HealthHost,
>;

pub(super) struct HealthHostConnection(HostConnection);

/// A page of visible hosts; unknown and unauthorized hosts are omitted.
#[Object]
impl HealthHostConnection {
    /// Cursor boundaries and whether more hosts exist before or after this page.
    async fn page_info(&self) -> async_graphql::connection::PageInfo {
        use async_graphql::connection::CursorType;
        async_graphql::connection::PageInfo {
            has_previous_page: self.0.has_previous_page,
            has_next_page: self.0.has_next_page,
            start_cursor: self.0.edges.first().map(|edge| edge.cursor.encode_cursor()),
            end_cursor: self.0.edges.last().map(|edge| edge.cursor.encode_cursor()),
        }
    }

    /// Visible hosts and their cursors, in hostname order; empty when none match.
    async fn edges(
        &self,
    ) -> &[async_graphql::connection::Edge<
        async_graphql::connection::OpaqueCursor<Vec<u8>>,
        HealthHost,
        async_graphql::connection::EmptyFields,
    >] {
        &self.0.edges
    }

    /// Visible hosts in hostname order; empty when none match.
    async fn nodes(&self) -> Vec<&HealthHost> {
        self.0.edges.iter().map(|edge| &edge.node).collect()
    }
}

#[derive(Default)]
pub(super) struct HealthHostQuery;

#[cfg(test)]
mod tests {
    use crate::graphql::TestSchema;

    #[tokio::test]
    async fn period_refusals_have_distinct_codes() {
        let schema = TestSchema::new().await;
        for (after, until, resolution, channels, code) in [
            (1_i64, 1_i64, "MINUTE", "", "HEALTH_INVALID_PERIOD"),
            (
                0,
                604_800_000_000_001,
                "MINUTE",
                ",channels:[]",
                "HEALTH_PERIOD_TOO_LONG",
            ),
            (
                0,
                31_622_400_000_000_001,
                "HOUR",
                ",channels:[]",
                "HEALTH_PERIOD_TOO_LONG",
            ),
            (
                0,
                3_600_000_000_001,
                "MINUTE",
                "",
                "HEALTH_CHANNELS_REQUIRED",
            ),
        ] {
            let query = format!(
                "{{healthValues(hostname:\"unknown\",source:SENSOR,key:\"sensor\",resolution:{resolution},after:\"{after}\",until:\"{until}\"{channels}){{end}}}}"
            );
            let response = schema.execute_as_system_admin(&query).await;
            assert_eq!(response.errors.len(), 1, "{:?}", response.errors);
            assert_eq!(
                response.errors[0].extensions.as_ref().unwrap().get("code"),
                Some(&async_graphql::Value::from(code))
            );
        }
    }

    #[tokio::test]
    async fn exact_limits_and_empty_channels_allow_unknown_sources() {
        let schema = TestSchema::new().await;
        for (until, resolution, channels) in [
            (3_600_000_000_000_i64, "MINUTE", ""),
            (604_800_000_000_000, "MINUTE", ",channels:[]"),
            (31_622_400_000_000_000, "HOUR", ",channels:[]"),
        ] {
            let query = format!(
                "{{healthValues(hostname:\"unknown\",source:SENSOR,key:\"sensor\",resolution:{resolution},after:\"0\",until:\"{until}\"{channels}){{end}}}}"
            );
            let response = schema.execute_as_system_admin(&query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json().unwrap(),
                serde_json::json!({"healthValues":[]})
            );
        }
    }
}

#[async_graphql::ComplexObject]
impl HealthRow {
    /// Sensor write rate in bytes per second; latest values use only non-late
    /// storage minutes in their last hour. Null without a sensor or measured duration,
    /// or if ownership changes throughout three read attempts.
    async fn write_rate(&self, ctx: &Context<'_>) -> Result<Option<f64>> {
        if let HealthValues::SensorHour(sensor) = &self.values {
            return Ok(sensor.0.storage.as_ref().and_then(|storage| {
                crate::metrics::per_second(u128::from(storage.written_bytes), storage.length)
            }));
        }
        let HealthValues::SensorMinute(sensor) = &self.values else {
            return Ok(None);
        };
        if self.latest_source.is_some() {
            return sensor
                .1
                .latest
                .as_ref()
                .expect("latest sensor rows have rate context")
                .rates(ctx)
                .await
                .map(|rates| rates.recent);
        }
        Ok(sensor.0.metrics.storage.as_ref().and_then(|storage| {
            crate::metrics::per_second(u128::from(storage.written_bytes), sensor.0.metrics.length)
        }))
    }

    /// Remaining seconds before the packet volume reaches 90 percent usage.
    /// Latest sensor values only; null without sizes or a positive recent write rate.
    async fn remaining_time(&self, ctx: &Context<'_>) -> Result<Option<f64>> {
        if self.latest_source.is_none() {
            return Ok(None);
        }
        let HealthValues::SensorMinute(sensor) = &self.values else {
            return Ok(None);
        };
        let Some(storage) = &sensor.0.metrics.storage else {
            return Ok(None);
        };
        Ok(crate::metrics::remaining_time(
            storage.total_bytes,
            storage.used_bytes,
            self.write_rate(ctx).await?,
        ))
    }

    /// Storable seconds from the latest packet volume and the seven-day write rate.
    /// Latest sensor values only; null unless every 24-hour part has at least
    /// 1,200 storage minutes, all required sizes exist and the write rate is positive.
    /// Also null if the sensor owner changes throughout all three read attempts.
    async fn storable_time(&self, ctx: &Context<'_>) -> Result<Option<f64>> {
        let Some((source, customer)) = &self.latest_source else {
            return Ok(None);
        };
        let HealthValues::SensorMinute(sensor) = &self.values else {
            return Ok(None);
        };
        let Some(storage) = &sensor.0.metrics.storage else {
            return Ok(None);
        };
        let rates =
            super::health_cache::rates(ctx, source, *customer, self.end.0, sensor.0.received, true)
                .await?;
        Ok(crate::metrics::storable_time(
            storage.total_bytes,
            storage.used_bytes,
            storage.packet_bytes,
            storage.expired_file_bytes,
            storage.held_bytes,
            rates.average,
        ))
    }
}

async fn packet_paths(
    ctx: &Context<'_>,
    hostname: &str,
    node: Option<&review_database::Node>,
    live: Option<&crate::backend::HostLiveState>,
    customer: Option<u32>,
) -> Result<Vec<(String, Option<u64>)>> {
    let mut keys = std::collections::BTreeSet::new();
    if let Some(node) = node {
        keys.extend(
            node.agents
                .iter()
                .filter(|agent| agent.kind == review_database::AgentKind::Sensor)
                .map(|agent| agent.key.clone()),
        );
    }
    if let Some(live) = live {
        keys.extend(live.agents.keys().cloned());
    }
    let store_lock = std::sync::Arc::clone(
        ctx.data::<std::sync::Arc<std::sync::RwLock<review_database::Store>>>()?,
    );
    let hostname = hostname.to_owned();
    let unregistered = node.is_none();
    let worker = tokio::task::spawn_blocking(move || {
        if unregistered {
            let since = jiff::Timestamp::now().as_nanosecond() - i128::from(DAY);
            let sources = super::health_cache::read_store(&store_lock)?
                .metrics_map()
                .minute_sources(Some(&hostname))
                .map_store_failure("cannot read recent host sensors")?;
            for source in sources {
                if let MetricSourceKind::Sensor(key) = &source.kind
                    && !keys.contains(key)
                    && super::health_cache::recent_report(&store_lock, &source, since)?
                {
                    keys.insert(key.clone());
                }
            }
        }
        let mut paths = Vec::new();
        for key in keys {
            let store = super::health_cache::read_store(&store_lock)?;
            let map = store.metrics_map();
            let source = MetricSource {
                host: hostname.clone(),
                kind: MetricSourceKind::Sensor(key),
            };
            if let Some(row) = map
                .last_stored_minute(&source)
                .map_store_failure("cannot read sensor packet volume")?
            {
                let owner = store
                    .sensor_customers_map()
                    .owners(
                        &format!("piglet.{hostname}"),
                        row.end..row.end.saturating_add(1),
                    )
                    .map_store_failure("cannot read packet volume ownership")?
                    .first()
                    .and_then(|part| part.customer_id);
                if owner != customer {
                    continue;
                }
                if let MetricMinuteValues::Sensor(sensor) = row.values
                    && let Some(storage) = sensor.metrics.storage
                {
                    paths.push((storage.path, storage.device));
                }
            } else if let Some(row) = map
                .latest_hour(&source)
                .map_store_failure("cannot read hourly packet volume")?
            {
                let owners = store
                    .sensor_customers_map()
                    .owners(
                        &format!("piglet.{hostname}"),
                        row.end.saturating_sub(HOUR - 1)..row.end.saturating_add(1),
                    )
                    .map_store_failure("cannot read hourly packet volume ownership")?;
                if owners.len() != 1
                    || owners
                        .first()
                        .is_none_or(|part| part.customer_id != customer)
                {
                    continue;
                }
                if let MetricHourValues::Sensor(sensor) = row.values
                    && let Some(storage) = sensor.storage
                {
                    paths.push((storage.path, storage.device));
                }
            }
        }
        Ok(paths)
    });
    worker
        .await
        .map_err(|_| async_graphql::Error::new("packet filesystem worker failed"))?
}

#[derive(Default)]
struct LiveStateMemo(
    tokio::sync::OnceCell<Option<std::collections::HashMap<String, crate::backend::HostLiveState>>>,
);

/// Installs one live-state snapshot per request, shared by aliased host queries.
pub(super) struct LiveStateExtension;
impl async_graphql::extensions::ExtensionFactory for LiveStateExtension {
    fn create(&self) -> std::sync::Arc<dyn async_graphql::extensions::Extension> {
        std::sync::Arc::new(Self)
    }
}
#[async_trait::async_trait]
impl async_graphql::extensions::Extension for LiveStateExtension {
    async fn prepare_request(
        &self,
        ctx: &async_graphql::extensions::ExtensionContext<'_>,
        request: async_graphql::Request,
        next: async_graphql::extensions::NextPrepareRequest<'_>,
    ) -> async_graphql::ServerResult<async_graphql::Request> {
        Ok(next.run(ctx, request).await?.data(LiveStateMemo::default()))
    }
}
