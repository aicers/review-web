//! The thresholds of the alerts: one set for the installation, and an own set of
//! each host that differs.
//!
//! The types of a set have a field for every level that a kind of alert has and
//! for no other, so a level that does not exist cannot be asked for.

use async_graphql::{
    Context, Enum, ErrorExtensions, InputObject, Object, Result, SimpleObject, Value,
    resolver_utils::enum_value,
};
use review_database::{
    self as database, AlertKind, AlertLevel, AlertSetting, AlertSettingRevision, AlertThreshold,
    AlertThresholdError, AlertThresholdSet, HostAlertThresholds, Store,
};
use tracing::info;

use super::super::{
    Role, RoleGuard,
    dai::{coded, object},
    get_store,
    store_failure::{StoreResultExt, store_failure},
};
use super::{HealthAlertKind, HealthAlertLevel, based_on, host, stale};
use crate::info_with_caller;

const OUT_OF_RANGE: &str = "HEALTH_ALERT_THRESHOLD_OUT_OF_RANGE";
const VALUE_MISMATCH: &str = "HEALTH_ALERT_THRESHOLD_VALUE_MISMATCH";
const INVERTED: &str = "HEALTH_ALERT_THRESHOLDS_INVERTED";

/// A level that has a value to set.
#[derive(Clone, Copy, InputObject, SimpleObject)]
#[graphql(input_name = "HealthAlertValueLevelInput")]
struct HealthAlertValueLevel {
    /// Whether the level is on.
    on: bool,
    /// The value at which the level begins, in the unit of the kind. It is
    /// required in a change, also for a level that is off. It is null only in the
    /// resulting set of a host, for a level that the host's own set turns off.
    value: Option<f64>,
}

/// The levels of a kind that both have a value to set.
#[derive(Clone, Copy, InputObject, SimpleObject)]
#[graphql(input_name = "HealthAlertValueLevelsInput")]
struct HealthAlertValueLevels {
    /// The warning. While both levels are on, it must not be above the critical
    /// level.
    warning: HealthAlertValueLevel,
    /// The critical level.
    critical: HealthAlertValueLevel,
}

/// The levels of a kind whose warning can only be turned on and off.
#[derive(Clone, Copy, InputObject, SimpleObject)]
#[graphql(input_name = "HealthAlertSwitchAndValueLevelsInput")]
struct HealthAlertSwitchAndValueLevels {
    /// Whether the warning is on.
    warning: bool,
    /// The critical level.
    critical: HealthAlertValueLevel,
}

/// The levels of the alert for no traffic, which can only be turned on and off.
#[derive(Clone, Copy, InputObject, SimpleObject)]
#[graphql(input_name = "HealthAlertNoTrafficLevelsInput")]
struct HealthAlertNoTrafficLevels {
    /// Whether the warning, for watched channels, is on. Such an alert has no
    /// host, so this is set for the installation only.
    warning: bool,
    /// Whether the critical level, for input ports, is on.
    critical: bool,
}

/// The level of a kind that only has a warning, which can only be turned on and
/// off.
#[derive(Clone, Copy, InputObject, SimpleObject)]
#[graphql(input_name = "HealthAlertWarningOnlyInput")]
struct HealthAlertWarningOnly {
    /// Whether the warning is on.
    warning: bool,
}

/// The level of a kind that only has a critical level, which can only be turned
/// on and off.
#[derive(Clone, Copy, InputObject, SimpleObject)]
#[graphql(input_name = "HealthAlertCriticalOnlyInput")]
struct HealthAlertCriticalOnly {
    /// Whether the critical level is on.
    critical: bool,
}

/// A complete set of thresholds: that of the installation, or the one that
/// results for a host.
///
/// Every level is on by default, with the default value stated for its kind, and
/// can be turned off on its own. The allowed values include both limits. Two
/// things cannot be set here: how long a condition must last before an alert
/// opens or closes, and the retention period that the warning for packet
/// retention compares with, which is configured on the sensor.
#[derive(InputObject, SimpleObject)]
#[graphql(input_name = "HealthAlertThresholdSetInput")]
struct HealthAlertThresholdSet {
    /// CPU usage in percent, 10 to 100. By default, the warning is at 80 and the
    /// critical level at 95.
    cpu_usage: HealthAlertValueLevels,
    /// Memory usage in percent, 10 to 100. By default, the warning is at 80 and
    /// the critical level at 95.
    memory_usage: HealthAlertValueLevels,
    /// Usage of a file system in percent, 10 to 100. By default, the warning is
    /// at 80 and the critical level at 95.
    disk_usage: HealthAlertValueLevels,
    /// Receive errors of an input port in percent, 0.001 to 100. By default, the
    /// warning is at 0.01 and the critical level at 0.1.
    receive_errors: HealthAlertValueLevels,
    /// Capture loss of an input port in percent, 0.001 to 100. By default, the
    /// warning is at 0.1 and the critical level at 1.
    capture_loss: HealthAlertValueLevels,
    /// Storage loss of a sensor in percent, 0.001 to 100. By default, the warning
    /// is at 0.1 and the critical level at 1.
    storage_loss: HealthAlertValueLevels,
    /// Offset of the clock of a host in seconds, 0.1 to 60. By default, the
    /// warning is at 0.5 and the critical level at 1.
    clock: HealthAlertValueLevels,
    /// Traffic records that a sensor did not send: the warning is for any, and
    /// the critical level for a share of the records created, in percent, 0.001
    /// to 100, by default 1.
    unsent_records: HealthAlertSwitchAndValueLevels,
    /// Packet retention of a sensor: the warning is for less than the retention
    /// period configured on the sensor, which is not set here, and the critical
    /// level for less than a number of hours, 24 to 8,760, by default 168.
    packet_retention: HealthAlertSwitchAndValueLevels,
    /// No traffic on a watched channel or an input port.
    no_traffic: HealthAlertNoTrafficLevels,
    /// The link of an input port is down.
    link_down: HealthAlertCriticalOnly,
    /// A component, a Data Store or a host stopped.
    component_stopped: HealthAlertCriticalOnly,
    /// A sensor has no connection to the Data Store.
    no_data_store_connection: HealthAlertCriticalOnly,
    /// The metrics of a sensor or a host are missing.
    metrics_missing: HealthAlertWarningOnly,
}

impl HealthAlertThresholdSet {
    /// Returns the API's form of `set`. The value of a level that `own` turns off
    /// is left out, because a host's own set holds none.
    fn new(set: &AlertThresholdSet, own: Option<&HostAlertThresholds>) -> Self {
        use AlertLevel::{Critical, Warning};

        let on = |kind, level| set.get(kind, level).is_some_and(|threshold| threshold.on);
        let level = |kind, level| {
            let off_by_host = own
                .and_then(|own| own.levels.get(&(kind, level)))
                .is_some_and(|threshold| !threshold.on);
            HealthAlertValueLevel {
                on: on(kind, level),
                value: set
                    .get(kind, level)
                    .and_then(|threshold| threshold.value)
                    .filter(|_| !off_by_host),
            }
        };
        let values = |kind| HealthAlertValueLevels {
            warning: level(kind, Warning),
            critical: level(kind, Critical),
        };
        let switch_and_value = |kind| HealthAlertSwitchAndValueLevels {
            warning: on(kind, Warning),
            critical: level(kind, Critical),
        };
        let critical_only = |kind| HealthAlertCriticalOnly {
            critical: on(kind, Critical),
        };
        Self {
            cpu_usage: values(AlertKind::CpuUsage),
            memory_usage: values(AlertKind::MemoryUsage),
            disk_usage: values(AlertKind::DiskUsage),
            receive_errors: values(AlertKind::ReceiveErrors),
            capture_loss: values(AlertKind::CaptureLoss),
            storage_loss: values(AlertKind::StorageLoss),
            clock: values(AlertKind::Clock),
            unsent_records: switch_and_value(AlertKind::UnsentRecords),
            packet_retention: switch_and_value(AlertKind::PacketRetention),
            no_traffic: HealthAlertNoTrafficLevels {
                warning: on(AlertKind::NoTraffic, Warning),
                critical: on(AlertKind::NoTraffic, Critical),
            },
            link_down: critical_only(AlertKind::LinkDown),
            component_stopped: critical_only(AlertKind::ComponentStopped),
            no_data_store_connection: critical_only(AlertKind::NoDataStoreConnection),
            metrics_missing: HealthAlertWarningOnly {
                warning: on(AlertKind::MetricsMissing, Warning),
            },
        }
    }

    /// Returns the store's form of this set.
    fn into_store(self) -> AlertThresholdSet {
        use AlertLevel::{Critical, Warning};

        let mut set = AlertThresholdSet::default();
        for (kind, levels) in [
            (AlertKind::CpuUsage, self.cpu_usage),
            (AlertKind::MemoryUsage, self.memory_usage),
            (AlertKind::DiskUsage, self.disk_usage),
            (AlertKind::ReceiveErrors, self.receive_errors),
            (AlertKind::CaptureLoss, self.capture_loss),
            (AlertKind::StorageLoss, self.storage_loss),
            (AlertKind::Clock, self.clock),
        ] {
            set.set(kind, Warning, levels.warning.into());
            set.set(kind, Critical, levels.critical.into());
        }
        for (kind, levels) in [
            (AlertKind::UnsentRecords, self.unsent_records),
            (AlertKind::PacketRetention, self.packet_retention),
        ] {
            set.set(kind, Warning, AlertThreshold::switch(levels.warning));
            set.set(kind, Critical, levels.critical.into());
        }
        for (kind, level, on) in [
            (AlertKind::NoTraffic, Warning, self.no_traffic.warning),
            (AlertKind::NoTraffic, Critical, self.no_traffic.critical),
            (AlertKind::LinkDown, Critical, self.link_down.critical),
            (
                AlertKind::ComponentStopped,
                Critical,
                self.component_stopped.critical,
            ),
            (
                AlertKind::NoDataStoreConnection,
                Critical,
                self.no_data_store_connection.critical,
            ),
            (
                AlertKind::MetricsMissing,
                Warning,
                self.metrics_missing.warning,
            ),
        ] {
            set.set(kind, level, AlertThreshold::switch(on));
        }
        set
    }
}

impl From<HealthAlertValueLevel> for AlertThreshold {
    fn from(level: HealthAlertValueLevel) -> Self {
        Self {
            on: level.on,
            value: level.value,
        }
    }
}

/// How a host's own set has a level.
#[derive(Clone, Copy, Debug, Default, Enum, Eq, PartialEq)]
enum HostHealthAlertLevelState {
    /// The level follows the installation, also when that changes later.
    #[default]
    Follows,
    /// The level is off for the host.
    Off,
    /// The level is on for the host, with the host's own value if the level has
    /// one.
    On,
}

/// A level that has a value to set, in a host's own set.
#[derive(Clone, Copy, Default, InputObject, SimpleObject)]
#[graphql(input_name = "HostHealthAlertValueLevelInput")]
struct HostHealthAlertValueLevel {
    /// How the host has the level.
    #[graphql(default)]
    state: HostHealthAlertLevelState,
    /// The host's own value, in the unit and range that
    /// `HealthAlertThresholdSet` states for the kind. It is there exactly for
    /// `ON`, and null for `FOLLOWS` and `OFF`.
    value: Option<f64>,
}

/// The levels of a kind that both have a value to set, in a host's own set.
#[derive(Clone, Copy, Default, InputObject, SimpleObject)]
#[graphql(input_name = "HostHealthAlertValueLevelsInput")]
struct HostHealthAlertValueLevels {
    /// The warning. By default, it follows the installation. While both resulting
    /// levels are on, it must not be above the critical level.
    #[graphql(default)]
    warning: HostHealthAlertValueLevel,
    /// The critical level. By default, it follows the installation.
    #[graphql(default)]
    critical: HostHealthAlertValueLevel,
}

/// The levels of a kind whose warning can only be turned on and off, in a host's
/// own set.
#[derive(Clone, Copy, Default, InputObject, SimpleObject)]
#[graphql(input_name = "HostHealthAlertSwitchAndValueLevelsInput")]
struct HostHealthAlertSwitchAndValueLevels {
    /// The warning. By default, it follows the installation.
    #[graphql(default)]
    warning: HostHealthAlertLevelState,
    /// The critical level. By default, it follows the installation.
    #[graphql(default)]
    critical: HostHealthAlertValueLevel,
}

/// The only level of a kind that a host can set and that can only be turned on
/// and off: the critical one.
#[derive(Clone, Copy, Default, InputObject, SimpleObject)]
#[graphql(input_name = "HostHealthAlertCriticalOnlyInput")]
struct HostHealthAlertCriticalOnly {
    /// The critical level. By default, it follows the installation.
    #[graphql(default)]
    critical: HostHealthAlertLevelState,
}

/// The only level of a kind, which can only be turned on and off: the warning.
#[derive(Clone, Copy, Default, InputObject, SimpleObject)]
#[graphql(input_name = "HostHealthAlertWarningOnlyInput")]
struct HostHealthAlertWarningOnly {
    /// The warning. By default, it follows the installation.
    #[graphql(default)]
    warning: HostHealthAlertLevelState,
}

/// An input port of a sensor of a host.
#[derive(InputObject, SimpleObject)]
#[graphql(input_name = "HealthAlertSensorPortInput")]
struct HealthAlertSensorPort {
    /// The agent key of the sensor.
    sensor: String,
    /// The name of the input port.
    port: String,
}

/// The own thresholds of a host: what differs from the installation. Units,
/// defaults and allowed values are those of `HealthAlertThresholdSet`.
///
/// In a change, whatever is left out follows the installation, so an empty set
/// makes the host follow it in everything.
#[derive(Default, InputObject, SimpleObject)]
#[graphql(input_name = "HostHealthAlertThresholdSetInput")]
struct HostHealthAlertThresholdSet {
    /// CPU usage, in percent.
    #[graphql(default)]
    cpu_usage: HostHealthAlertValueLevels,
    /// Memory usage, in percent.
    #[graphql(default)]
    memory_usage: HostHealthAlertValueLevels,
    /// Usage of a file system, in percent.
    #[graphql(default)]
    disk_usage: HostHealthAlertValueLevels,
    /// Receive errors of an input port, in percent.
    #[graphql(default)]
    receive_errors: HostHealthAlertValueLevels,
    /// Capture loss of an input port, in percent.
    #[graphql(default)]
    capture_loss: HostHealthAlertValueLevels,
    /// Storage loss of a sensor, in percent.
    #[graphql(default)]
    storage_loss: HostHealthAlertValueLevels,
    /// Offset of the clock, in seconds.
    #[graphql(default)]
    clock: HostHealthAlertValueLevels,
    /// Unsent traffic records of a sensor; the critical level in percent.
    #[graphql(default)]
    unsent_records: HostHealthAlertSwitchAndValueLevels,
    /// Packet retention of a sensor; the critical level in hours.
    #[graphql(default)]
    packet_retention: HostHealthAlertSwitchAndValueLevels,
    /// No traffic on an input port. The warning for watched channels is set for
    /// the installation only, because such an alert has no host.
    #[graphql(default)]
    no_traffic: HostHealthAlertCriticalOnly,
    /// The link of an input port is down.
    #[graphql(default)]
    link_down: HostHealthAlertCriticalOnly,
    /// A component, a Data Store or the host stopped.
    #[graphql(default)]
    component_stopped: HostHealthAlertCriticalOnly,
    /// A sensor has no connection to the Data Store.
    #[graphql(default)]
    no_data_store_connection: HostHealthAlertCriticalOnly,
    /// The metrics of a sensor or the host are missing.
    #[graphql(default)]
    metrics_missing: HostHealthAlertWarningOnly,
    /// The input ports for which the alert for no traffic is off, whatever the
    /// level is. They are stored as given, each once, and returned in order of
    /// the agent keys and names, because a sensor can be removed while its name
    /// is still here.
    #[graphql(default)]
    no_traffic_off: Vec<HealthAlertSensorPort>,
}

impl HostHealthAlertThresholdSet {
    fn new(own: HostAlertThresholds) -> Self {
        use AlertLevel::{Critical, Warning};

        let state = |kind, level| match own.levels.get(&(kind, level)) {
            None => HostHealthAlertLevelState::Follows,
            Some(AlertThreshold { on: false, .. }) => HostHealthAlertLevelState::Off,
            Some(AlertThreshold { on: true, .. }) => HostHealthAlertLevelState::On,
        };
        let level = |kind, level| HostHealthAlertValueLevel {
            state: state(kind, level),
            // What the store holds as the value of a level that is off was made up
            // by `store_level`.
            value: own
                .levels
                .get(&(kind, level))
                .filter(|threshold| threshold.on)
                .and_then(|threshold| threshold.value),
        };
        let values = |kind| HostHealthAlertValueLevels {
            warning: level(kind, Warning),
            critical: level(kind, Critical),
        };
        let switch_and_value = |kind| HostHealthAlertSwitchAndValueLevels {
            warning: state(kind, Warning),
            critical: level(kind, Critical),
        };
        let critical_only = |kind| HostHealthAlertCriticalOnly {
            critical: state(kind, Critical),
        };
        Self {
            cpu_usage: values(AlertKind::CpuUsage),
            memory_usage: values(AlertKind::MemoryUsage),
            disk_usage: values(AlertKind::DiskUsage),
            receive_errors: values(AlertKind::ReceiveErrors),
            capture_loss: values(AlertKind::CaptureLoss),
            storage_loss: values(AlertKind::StorageLoss),
            clock: values(AlertKind::Clock),
            unsent_records: switch_and_value(AlertKind::UnsentRecords),
            packet_retention: switch_and_value(AlertKind::PacketRetention),
            no_traffic: critical_only(AlertKind::NoTraffic),
            link_down: critical_only(AlertKind::LinkDown),
            component_stopped: critical_only(AlertKind::ComponentStopped),
            no_data_store_connection: critical_only(AlertKind::NoDataStoreConnection),
            metrics_missing: HostHealthAlertWarningOnly {
                warning: state(AlertKind::MetricsMissing, Warning),
            },
            no_traffic_off: own
                .no_traffic_off
                .into_iter()
                .map(|port| HealthAlertSensorPort {
                    sensor: port.sensor,
                    port: port.port,
                })
                .collect(),
        }
    }

    /// Returns the store's form of this set.
    ///
    /// # Errors
    ///
    /// Returns `HEALTH_ALERT_THRESHOLD_VALUE_MISMATCH` for a level that is on
    /// without its value, or has a value without being on.
    fn into_store(self) -> Result<HostAlertThresholds> {
        use AlertLevel::{Critical, Warning};

        let mut own = HostAlertThresholds::default();
        for (kind, levels) in [
            (AlertKind::CpuUsage, self.cpu_usage),
            (AlertKind::MemoryUsage, self.memory_usage),
            (AlertKind::DiskUsage, self.disk_usage),
            (AlertKind::ReceiveErrors, self.receive_errors),
            (AlertKind::CaptureLoss, self.capture_loss),
            (AlertKind::StorageLoss, self.storage_loss),
            (AlertKind::Clock, self.clock),
        ] {
            store_level(&mut own, kind, Warning, levels.warning)?;
            store_level(&mut own, kind, Critical, levels.critical)?;
        }
        for (kind, levels) in [
            (AlertKind::UnsentRecords, self.unsent_records),
            (AlertKind::PacketRetention, self.packet_retention),
        ] {
            store_switch(&mut own, kind, Warning, levels.warning);
            store_level(&mut own, kind, Critical, levels.critical)?;
        }
        for (kind, level, state) in [
            (AlertKind::NoTraffic, Critical, self.no_traffic.critical),
            (AlertKind::LinkDown, Critical, self.link_down.critical),
            (
                AlertKind::ComponentStopped,
                Critical,
                self.component_stopped.critical,
            ),
            (
                AlertKind::NoDataStoreConnection,
                Critical,
                self.no_data_store_connection.critical,
            ),
            (
                AlertKind::MetricsMissing,
                Warning,
                self.metrics_missing.warning,
            ),
        ] {
            store_switch(&mut own, kind, level, state);
        }
        own.no_traffic_off = self
            .no_traffic_off
            .into_iter()
            .map(|port| database::AlertSensorPort {
                sensor: port.sensor,
                port: port.port,
            })
            .collect();
        Ok(own)
    }
}

/// Puts a level that can only be turned on and off into `own`.
fn store_switch(
    own: &mut HostAlertThresholds,
    kind: AlertKind,
    level: AlertLevel,
    state: HostHealthAlertLevelState,
) {
    let on = match state {
        HostHealthAlertLevelState::Follows => return,
        HostHealthAlertLevelState::Off => false,
        HostHealthAlertLevelState::On => true,
    };
    own.levels.insert((kind, level), AlertThreshold::switch(on));
}

/// Puts a level that has a value into `own`.
fn store_level(
    own: &mut HostAlertThresholds,
    kind: AlertKind,
    level: AlertLevel,
    of: HostHealthAlertValueLevel,
) -> Result<()> {
    let threshold = match (of.state, of.value) {
        (HostHealthAlertLevelState::Follows, None) => return Ok(()),
        // The store wants a value also for a level that is off. The default is
        // always allowed, and it is never returned.
        (HostHealthAlertLevelState::Off, None) => AlertThreshold {
            on: false,
            value: AlertThresholdSet::default()
                .get(kind, level)
                .and_then(|default| default.value),
        },
        (HostHealthAlertLevelState::On, Some(value)) => AlertThreshold::at(value),
        _ => return Err(value_mismatch(kind, level)),
    };
    own.levels.insert((kind, level), threshold);
    Ok(())
}

/// The thresholds of the installation with their revision.
#[derive(SimpleObject)]
struct HealthAlertThresholds {
    /// The thresholds.
    thresholds: HealthAlertThresholdSet,
    /// The revision, which a change has to state. It is there also if nobody ever
    /// changed the set.
    revision: String,
}

/// The thresholds of a host.
#[derive(SimpleObject)]
struct HostHealthAlertThresholds {
    /// The hostname.
    hostname: String,
    /// The own set of the host. Without one, everything in it follows the
    /// installation.
    own: HostHealthAlertThresholdSet,
    /// The set that results from the own set and that of the installation. In
    /// addition, the alert for no traffic is off for the input ports that the own
    /// set lists.
    resulting: HealthAlertThresholdSet,
    /// The revision of the own set, which a change has to state. It is there also
    /// without an own set. A change of the installation's set does not change it.
    revision: String,
}

impl HostHealthAlertThresholds {
    fn new(
        hostname: String,
        own: AlertSetting<HostAlertThresholds>,
        installation: &AlertThresholdSet,
    ) -> Self {
        let mut resulting = installation.clone();
        for (&(kind, level), threshold) in &own.value.levels {
            resulting.set(kind, level, *threshold);
        }
        Self {
            hostname,
            resulting: HealthAlertThresholdSet::new(&resulting, Some(&own.value)),
            own: HostHealthAlertThresholdSet::new(own.value),
            revision: own.revision.to_string(),
        }
    }
}

#[derive(Default)]
pub(super) struct HealthAlertThresholdQuery;

#[Object]
impl HealthAlertThresholdQuery {
    /// The alert thresholds of the installation with their revision. They are for
    /// every caller who may read them, whatever customers the caller is limited
    /// to.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn health_alert_thresholds(&self, ctx: &Context<'_>) -> Result<HealthAlertThresholds> {
        let stored = installation(&*get_store(ctx)?)?;
        Ok(HealthAlertThresholds {
            thresholds: HealthAlertThresholdSet::new(&stored.value, None),
            revision: stored.revision.to_string(),
        })
    }

    /// The alert thresholds of the hosts with these hostnames, each host once and
    /// in the order given, also of a host without an own set.
    ///
    /// A hostname that is not that of a host is left out, and so is a host that
    /// the caller may not see: one whose node belongs to a customer out of
    /// scope, and for everybody but a System Administrator one without a node.
    /// The answer does not tell the two apart.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn host_health_alert_thresholds(
        &self,
        ctx: &Context<'_>,
        hostnames: Vec<String>,
    ) -> Result<Vec<HostHealthAlertThresholds>> {
        let store = get_store(ctx)?;
        let installation = installation(&store)?.value;
        let thresholds = store.alert_thresholds_map();
        host::visible_hosts(ctx, &store, hostnames)?
            .into_iter()
            .map(|hostname| {
                let own = thresholds
                    .host(&hostname)
                    .map_store_failure("cannot read the alert thresholds of a host")?;
                Ok(HostHealthAlertThresholds::new(hostname, own, &installation))
            })
            .collect()
    }

    /// The alert thresholds of every host that has an own set, in order of the
    /// hostnames, for System Administrators only.
    ///
    /// It includes a hostname that is no longer that of a host, whose set a
    /// failed removal left behind; `removeHost` clears it.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn hosts_with_health_alert_thresholds(
        &self,
        ctx: &Context<'_>,
    ) -> Result<Vec<HostHealthAlertThresholds>> {
        let store = get_store(ctx)?;
        let installation = installation(&store)?.value;
        Ok(store
            .alert_thresholds_map()
            .hosts()
            .map_store_failure("cannot read the alert thresholds of the hosts")?
            .into_iter()
            .map(|(hostname, own)| HostHealthAlertThresholds::new(hostname, own, &installation))
            .collect())
    }
}

#[derive(Default)]
pub(super) struct HealthAlertThresholdMutation;

#[Object]
impl HealthAlertThresholdMutation {
    /// Replaces the alert thresholds of the installation as a whole, returning
    /// their new revision. `revision` is that of `healthAlertThresholds`.
    ///
    /// Every level that a host follows changes with it. A refused call changes
    /// nothing and has one of these error codes in `extensions.code`; if several
    /// apply, any one of them is returned:
    ///
    /// - `STALE_REVISION`: the thresholds have changed since `revision`. The
    ///   `storedRevision` extension holds the stored revision.
    /// - `HEALTH_ALERT_THRESHOLD_OUT_OF_RANGE`: a value is outside its allowed
    ///   range or not a number, also of a level that is off. The extensions
    ///   `kind` and `level` name the level, and `min` and `max` the limits.
    /// - `HEALTH_ALERT_THRESHOLD_VALUE_MISMATCH`: a level has no value. The
    ///   extensions `kind` and `level` name it.
    /// - `HEALTH_ALERT_THRESHOLDS_INVERTED`: a warning would be above the
    ///   critical level while both are on, for the installation or for a host
    ///   with an own set. Equal values are allowed. The `inverted` extension
    ///   lists every place as `{ kind, host }`, with a null `host` for the
    ///   installation's own values.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn update_health_alert_thresholds(
        &self,
        ctx: &Context<'_>,
        thresholds: HealthAlertThresholdSet,
        revision: String,
    ) -> Result<String> {
        let new = {
            let store = get_store(ctx)?;
            set_installation(&store, &thresholds.into_store(), &revision)?
        };
        info_with_caller!(
            ctx,
            "The alert thresholds of the installation have been changed"
        );
        Ok(new.to_string())
    }

    /// Replaces the own alert thresholds of a host as a whole, returning their
    /// new revision. An empty set makes the host follow the installation in
    /// everything. `revision` is that of `hostHealthAlertThresholds`.
    ///
    /// An unfinished deletion of the customer's data does not refuse the change;
    /// the deletion removes the set with the host. A refused call changes nothing
    /// and has one of these error codes in `extensions.code`; if several apply,
    /// any one of them is returned:
    ///
    /// - `HOST_NOT_FOUND`: the hostname is neither that of a node's applied
    ///   profile nor that of a host without a node.
    /// - `STALE_REVISION`: the own set has changed since `revision`, or the host
    ///   was removed. The `storedRevision` extension holds the stored revision.
    /// - `HEALTH_ALERT_THRESHOLD_OUT_OF_RANGE`: a value is outside its allowed
    ///   range or not a number. The extensions `kind` and `level` name the level,
    ///   and `min` and `max` the limits.
    /// - `HEALTH_ALERT_THRESHOLD_VALUE_MISMATCH`: a level that is `ON` has no
    ///   value, or one that is not has a value. The extensions `kind` and `level`
    ///   name it.
    /// - `HEALTH_ALERT_THRESHOLDS_INVERTED`: in the set that would result, a
    ///   warning is above the critical level while both are on. Equal values are
    ///   allowed. The `inverted` extension lists every place as
    ///   `{ kind, host }`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn update_host_health_alert_thresholds(
        &self,
        ctx: &Context<'_>,
        hostname: String,
        own: HostHealthAlertThresholdSet,
        revision: String,
    ) -> Result<String> {
        let own = own.into_store()?;
        let new = {
            // The host must not change its node between the check and the write.
            let store = host::exclusive_store(ctx)?;
            set_host(&store, &hostname, &own, &revision)?
        };
        info_with_caller!(
            ctx,
            "The alert thresholds of host {hostname} have been changed"
        );
        Ok(new.to_string())
    }
}

fn installation(store: &Store) -> Result<AlertSetting<AlertThresholdSet>> {
    store
        .alert_thresholds_map()
        .installation()
        .map_store_failure("cannot read the alert thresholds of the installation")
}

/// Stores `set` for the installation, based on `revision`.
pub(super) fn set_installation(
    store: &Store,
    set: &AlertThresholdSet,
    revision: &str,
) -> Result<AlertSettingRevision> {
    let based_on = based_on(revision, || Ok(installation(store)?.revision))?;
    store
        .alert_thresholds_map()
        .set_installation(set, based_on)
        .map_err(|e| threshold_refusal(&e))
}

/// Stores `own` for the host `hostname`, based on `revision`.
fn set_host(
    store: &Store,
    hostname: &str,
    own: &HostAlertThresholds,
    revision: &str,
) -> Result<AlertSettingRevision> {
    host::check_host(store, hostname)?;
    let thresholds = store.alert_thresholds_map();
    let based_on = based_on(revision, || {
        Ok(thresholds
            .host(hostname)
            .map_store_failure("cannot read the alert thresholds of a host")?
            .revision)
    })?;
    thresholds
        .set_host(hostname, own, based_on)
        .map_err(|e| threshold_refusal(&e))
}

/// Maps a refusal of the `alert thresholds` table to the error a resolver
/// returns, and every other error to the fixed text of [`store_failure`].
fn threshold_refusal(error: &anyhow::Error) -> async_graphql::Error {
    if let Some(stale) = stale(error) {
        return stale;
    }
    match error.downcast_ref::<AlertThresholdError>() {
        Some(AlertThresholdError::OutOfRange {
            kind,
            level,
            value,
            min,
            max,
        }) => of_level(
            &format!("{value} is not from {min} through {max}"),
            OUT_OF_RANGE,
            *kind,
            *level,
        )
        .extend_with(|_, extensions| {
            extensions.set("min", *min);
            extensions.set("max", *max);
        }),
        Some(AlertThresholdError::ValueMismatch { kind, level }) => value_mismatch(*kind, *level),
        Some(
            refusal @ AlertThresholdError::Inverted {
                installation,
                hosts,
            },
        ) => {
            let place =
                |kind: AlertKind, host: Value| object([("kind", kind_value(kind)), ("host", host)]);
            let places = installation
                .iter()
                .map(|kind| place(*kind, Value::Null))
                .chain(
                    hosts
                        .iter()
                        .map(|of| place(of.kind, Value::from(of.host.as_str()))),
                )
                .collect();
            coded(refusal.to_string(), INVERTED).extend_with(|_, extensions| {
                extensions.set("inverted", Value::List(places));
            })
        }
        // The types of a set have no field for a level that a kind, or a host, does
        // not have.
        Some(
            AlertThresholdError::NoSuchLevel { .. } | AlertThresholdError::InstallationOnly { .. },
        )
        | None => store_failure("cannot write the alert thresholds", error),
    }
}

/// Returns the refusal of a level that lacks its value or has one it must not.
fn value_mismatch(kind: AlertKind, level: AlertLevel) -> async_graphql::Error {
    of_level(
        "the level lacks its value, or has a value without being on",
        VALUE_MISMATCH,
        kind,
        level,
    )
}

/// Returns the refusal of one level, which its text and extensions name.
fn of_level(
    message: &str,
    code: &'static str,
    kind: AlertKind,
    level: AlertLevel,
) -> async_graphql::Error {
    let (kind, level) = (kind_value(kind), enum_value(HealthAlertLevel::from(level)));
    coded(format!("{kind} {level}: {message}"), code).extend_with(|_, extensions| {
        extensions.set("kind", kind);
        extensions.set("level", level);
    })
}

/// Returns `kind` as the API names it.
fn kind_value(kind: AlertKind) -> Value {
    enum_value(HealthAlertKind::from(kind))
}
