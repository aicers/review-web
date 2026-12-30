//! The alerts of the health of sensors, hosts, Data Stores and watched
//! channels and installation backups, and the settings that decide when they open.
//!
//! The server that embeds this crate judges the stored health values, and opens,
//! changes and closes the alerts. The queries and mutations here only read and
//! write the store: they ask no host and tell no agent.
//!
//! An alert belongs to the customer it holds. The settings of a host belong to
//! the customer of the node that has the hostname now; see [`host`].

mod host;
mod pause;
mod threshold;
mod watched_channel;

#[cfg(test)]
mod tests;

use async_graphql::{
    Context, Enum, ID, InputObject, MergedObject, Object, Result, SimpleObject, StringNumber,
    Union,
    connection::{Connection, CursorType, Edge, EmptyFields, OpaqueCursor, PageInfo},
};
use review_database::{
    self as database, AlertCondition, AlertFilter, AlertPosition, AlertScope, MetricsMissingTarget,
    NoTrafficTarget, StoppedTarget, event::Direction,
};

#[cfg(test)]
pub(super) use self::host::BEFORE_CLEANUP;
pub(super) use self::host::{
    PauseReasonsLock, follow_changed_node, lock_pause_reasons, remove_host_of_deleted_node,
};
use super::{
    Role, RoleGuard, customer_access,
    customer_network::stale_revision,
    dai::coded,
    get_store,
    installation_backup::{InstallationBackupData, InstallationBackupKind},
    query_with_constraints,
    store_failure::StoreResultExt,
};

/// The queries of the alerts and their settings.
///
/// One member of a merged object of the schema, since each member makes the
/// resolvers of those before it nest deeper, and the compiler limits that depth.
#[derive(Default, MergedObject)]
pub(super) struct HealthAlertQueries(
    HealthAlertQuery,
    threshold::HealthAlertThresholdQuery,
    pause::HealthAlertPauseQuery,
    watched_channel::WatchedChannelQuery,
);

/// The mutations of the settings of the alerts, and the removal of a host.
#[derive(Default, MergedObject)]
pub(super) struct HealthAlertMutations(
    threshold::HealthAlertThresholdMutation,
    pause::HealthAlertPauseMutation,
    watched_channel::WatchedChannelMutation,
    host::HostMutation,
);

const HEALTH_ALERT_INVALID_PERIOD: &str = "HEALTH_ALERT_INVALID_PERIOD";
/// The most alerts `recentlyClosedHealthAlerts` returns.
const MAX_RECENTLY_CLOSED: usize = 100;
/// The length of a time or a number in a cursor.
const CURSOR_PART: usize = 8;

/// How serious an alert is.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::AlertLevel")]
pub(super) enum HealthAlertLevel {
    /// The lower level.
    Warning,
    /// The higher level.
    Critical,
}

/// The kind of an alert.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::AlertKind")]
pub(super) enum HealthAlertKind {
    /// The CPU usage of a host is high.
    CpuUsage,
    /// The memory usage of a host is high.
    MemoryUsage,
    /// The usage of a file system of a host is high.
    DiskUsage,
    /// An input port of a sensor has receive errors.
    ReceiveErrors,
    /// Packets are lost at an input port of a sensor.
    CaptureLoss,
    /// A sensor does not store all packets it should.
    StorageLoss,
    /// A sensor has traffic records that it did not send.
    UnsentRecords,
    /// A sensor keeps packets for a shorter time than it should.
    PacketRetention,
    /// The link of an input port of a sensor is down.
    LinkDown,
    /// An input port of a sensor or a watched channel has no traffic.
    NoTraffic,
    /// A component of a host, a Data Store or a host itself has stopped.
    ComponentStopped,
    /// A sensor has no connection to the Data Store.
    NoDataStoreConnection,
    /// The metrics of a sensor or of a host are missing.
    MetricsMissing,
    /// The clock of a host is wrong or not synchronized.
    Clock,
    /// No full installation backup has completed for too long.
    BackupSetOverdue,
    /// No installation backup delta has completed for too long.
    BackupDeltaOverdue,
    /// Large data of a host has been missing from completed sets for too long.
    BackupDataIncomplete,
}

/// Why an alert closed.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::AlertCloseReason")]
enum HealthAlertCloseReason {
    /// The value is back.
    Recovered,
    /// The alerts of the host were paused.
    AlertsPaused,
    /// The thresholds changed.
    ThresholdsChanged,
    /// The target is gone.
    TargetGone,
    /// The customer of the target changed.
    CustomerChanged,
    /// A larger cause explains it.
    LargerCause,
}

/// The cause of an alert, of the kinds that have one.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum HealthAlertCause {
    /// `PACKET_RETENTION`: the volume is too small for the configured period.
    VolumeTooSmall,
    /// `PACKET_RETENTION`: packets were deleted early.
    DeletedEarly,
    /// `COMPONENT_STOPPED`, a component or Data Store: it is not connected.
    NotConnected,
    /// `COMPONENT_STOPPED`, a component or Data Store: it did not accept its
    /// configuration.
    ConfigurationNotAccepted,
    /// `COMPONENT_STOPPED`, a component or Data Store: it stopped or failed.
    StoppedOrFailed,
    /// `COMPONENT_STOPPED`, a component or Data Store: it does not answer.
    NoAnswer,
    /// `COMPONENT_STOPPED`, a component or Data Store: it reconnects
    /// repeatedly.
    ReconnectsRepeatedly,
    /// `COMPONENT_STOPPED`, the host itself: its Host Agent stopped.
    HostAgentStopped,
    /// `COMPONENT_STOPPED`, the host itself: its Host Agent reconnects
    /// repeatedly.
    HostAgentReconnectsRepeatedly,
    /// `COMPONENT_STOPPED`, the host itself: it does not answer.
    HostNotAnswering,
    /// `CLOCK`: the clock is not synchronized.
    ClockNotSynchronized,
    /// `CLOCK`: the clock is off.
    ClockOffset,
}

impl From<database::PacketRetentionCause> for HealthAlertCause {
    fn from(cause: database::PacketRetentionCause) -> Self {
        match cause {
            database::PacketRetentionCause::VolumeTooSmall => Self::VolumeTooSmall,
            database::PacketRetentionCause::DeletedEarly => Self::DeletedEarly,
        }
    }
}

impl From<database::ComponentStopCause> for HealthAlertCause {
    fn from(cause: database::ComponentStopCause) -> Self {
        use database::ComponentStopCause as Cause;
        match cause {
            Cause::NotConnected => Self::NotConnected,
            Cause::ConfigurationNotAccepted => Self::ConfigurationNotAccepted,
            Cause::StoppedOrFailed => Self::StoppedOrFailed,
            Cause::NoAnswer => Self::NoAnswer,
            Cause::ReconnectsRepeatedly => Self::ReconnectsRepeatedly,
        }
    }
}

impl From<database::HostStopCause> for HealthAlertCause {
    fn from(cause: database::HostStopCause) -> Self {
        use database::HostStopCause as Cause;
        match cause {
            Cause::HostAgentStopped => Self::HostAgentStopped,
            Cause::HostAgentReconnectsRepeatedly => Self::HostAgentReconnectsRepeatedly,
            Cause::HostNotAnswering => Self::HostNotAnswering,
        }
    }
}

impl From<database::ClockCause> for HealthAlertCause {
    fn from(cause: database::ClockCause) -> Self {
        match cause {
            database::ClockCause::NotSynchronized => Self::ClockNotSynchronized,
            database::ClockCause::Offset => Self::ClockOffset,
        }
    }
}

/// A host as the target of an alert: of its CPU, memory or clock, or the host
/// itself.
#[derive(SimpleObject)]
struct HealthAlertHostTarget {
    /// The hostname.
    host: String,
}

/// A file system of a host as the target of an alert.
#[derive(SimpleObject)]
struct HealthAlertFileSystemTarget {
    /// The hostname.
    host: String,
    /// The mount point of the file system.
    mount_point: String,
}

/// A sensor as the target of an alert.
#[derive(SimpleObject)]
struct HealthAlertSensorTarget {
    /// The hostname.
    host: String,
    /// The agent key of the sensor.
    sensor: String,
}

/// An input port of a sensor as the target of an alert.
#[derive(SimpleObject)]
struct HealthAlertPortTarget {
    /// The hostname.
    host: String,
    /// The agent key of the sensor.
    sensor: String,
    /// The name of the input port.
    port: String,
}

/// A watched channel as the target of an alert. It can span several hosts, so
/// such an alert has no host.
#[derive(SimpleObject)]
struct HealthAlertChannelTarget {
    /// The customer of the channel, which is also that of the alert.
    customer_id: ID,
    /// The ID of the channel, which may have been removed since.
    channel_id: ID,
    /// The name of the channel when the alert opened.
    name: String,
}

/// A component of a host as the target of an alert.
#[derive(SimpleObject)]
struct HealthAlertComponentTarget {
    /// The hostname.
    host: String,
    /// The key of the agent or external service, or the package ID of the core
    /// component.
    component: String,
}

/// A Data Store as the target of an alert.
#[derive(SimpleObject)]
struct HealthAlertDataStoreTarget {
    /// The hostname.
    host: String,
    /// The key of the Data Store.
    data_store: String,
}

/// A full installation backup or a delta as the target of an overdue alert.
/// These alerts belong to no customer and have no host.
#[derive(SimpleObject)]
struct HealthAlertInstallationBackupTarget {
    /// The kind of backup that is overdue.
    backup: InstallationBackupKind,
}

/// Large data of a host as the target of an incomplete-backup alert.
/// These alerts belong to no customer.
#[derive(SimpleObject)]
struct HealthAlertBackupDataTarget {
    /// The host of the data.
    host: String,
    /// The incomplete data.
    data: InstallationBackupData,
}

/// What an alert is about. The kinds have these targets:
///
/// - a host: `CPU_USAGE`, `MEMORY_USAGE`, `CLOCK`, and, for the host itself,
///   `COMPONENT_STOPPED` and `METRICS_MISSING`;
/// - a file system: `DISK_USAGE`;
/// - an input port: `RECEIVE_ERRORS`, `CAPTURE_LOSS`, `LINK_DOWN` and
///   `NO_TRAFFIC`;
/// - a sensor: `STORAGE_LOSS`, `UNSENT_RECORDS`, `PACKET_RETENTION`,
///   `NO_DATA_STORE_CONNECTION` and `METRICS_MISSING`;
/// - a watched channel: `NO_TRAFFIC`;
/// - a component or a Data Store: `COMPONENT_STOPPED`;
/// - installation backups: `BACKUP_SET_OVERDUE` and `BACKUP_DELTA_OVERDUE`;
/// - large data of a host: `BACKUP_DATA_INCOMPLETE`.
#[derive(Union)]
enum HealthAlertTarget {
    Host(HealthAlertHostTarget),
    FileSystem(HealthAlertFileSystemTarget),
    Sensor(HealthAlertSensorTarget),
    Port(HealthAlertPortTarget),
    Channel(HealthAlertChannelTarget),
    Component(HealthAlertComponentTarget),
    DataStore(HealthAlertDataStoreTarget),
    InstallationBackup(HealthAlertInstallationBackupTarget),
    BackupData(HealthAlertBackupDataTarget),
}

impl HealthAlertTarget {
    fn host(host: String) -> Self {
        Self::Host(HealthAlertHostTarget { host })
    }

    fn sensor(database::AlertSensor { host, sensor }: database::AlertSensor) -> Self {
        Self::Sensor(HealthAlertSensorTarget { host, sensor })
    }

    fn port(database::AlertPort { host, sensor, port }: database::AlertPort) -> Self {
        Self::Port(HealthAlertPortTarget { host, sensor, port })
    }
}

/// A fraction that an alert is about. The unit is that of the field.
#[derive(SimpleObject)]
struct HealthAlertFraction {
    /// The value when the alert opened, or null if it was not known.
    opening: Option<f64>,
    /// The worst value so far, or null if none is known.
    worst: Option<f64>,
}

impl From<database::AlertValue<f64>> for HealthAlertFraction {
    fn from(value: database::AlertValue<f64>) -> Self {
        Self {
            opening: value.opening,
            worst: value.worst,
        }
    }
}

/// A number of traffic records that an alert is about.
#[derive(SimpleObject)]
struct HealthAlertRecordCount {
    /// The number when the alert opened, or null if it was not known.
    opening: Option<StringNumber<u64>>,
    /// The worst number so far, or null if none is known.
    worst: Option<StringNumber<u64>>,
}

/// An offset of a clock that an alert is about, in microseconds.
#[derive(SimpleObject)]
struct HealthAlertClockOffset {
    /// The offset when the alert opened, or null if it was not known.
    opening: Option<StringNumber<i64>>,
    /// The worst offset so far, or null if none is known.
    worst: Option<StringNumber<i64>>,
}

/// A channel over the threshold in an alert for storage loss.
#[derive(SimpleObject)]
struct HealthAlertChannelLoss {
    /// The name of the input port.
    input_port: String,
    /// The VLAN tag of the channel, or null for traffic without one. 4095
    /// stands for all channels of the port that the sensor does not count
    /// apart.
    channel_vlan: Option<u16>,
    /// The number of packets that were not stored.
    lost_packets: StringNumber<u64>,
    /// The rate of the loss, in percent.
    percent: f64,
}

/// A level as it was set when an alert opened.
#[derive(SimpleObject)]
struct HealthAlertThreshold {
    /// Whether the level was on.
    on: bool,
    /// The value at which the level begins: percent, for `PACKET_RETENTION`
    /// hours, and for `CLOCK` seconds. Null for a level that can only be turned
    /// on and off.
    value: Option<f64>,
}

impl From<database::AlertThreshold> for HealthAlertThreshold {
    fn from(threshold: database::AlertThreshold) -> Self {
        Self {
            on: threshold.on,
            value: threshold.value,
        }
    }
}

/// The thresholds in effect when an alert opened.
#[derive(SimpleObject)]
struct HealthAlertOpeningThresholds {
    /// The warning, or null if the kind does not have it.
    warning: Option<HealthAlertThreshold>,
    /// The critical level, or null if the kind does not have it.
    critical: Option<HealthAlertThreshold>,
}

/// An alert.
///
/// The server opens it when a health condition or overdue or incomplete backup
/// warrants it, and closes it when that condition clears. Nobody closes or
/// acknowledges it by hand. All times are exact
/// nanoseconds since the Unix epoch. What the kind of the alert does not have is
/// null, never 0.
#[derive(SimpleObject)]
struct HealthAlert {
    /// The number of the alert, ascending from 1. It is not given to another
    /// alert, unless a backup is restored.
    number: StringNumber<u64>,
    /// The kind.
    kind: HealthAlertKind,
    /// What the alert is about.
    target: HealthAlertTarget,
    /// The hostname of the target, including incomplete backup data. Null for
    /// watched channels and overdue installation backups.
    host: Option<String>,
    /// The customer the alert belongs to, whoever has the host now, or null if
    /// it belongs to none. Only a System Administrator gets one that belongs to
    /// none.
    customer_id: Option<ID>,
    /// The current level; for a closed alert, the one it closed from.
    level: HealthAlertLevel,
    /// The highest level the alert had.
    highest_level: HealthAlertLevel,
    /// The value in percent: of the usage for `CPU_USAGE`, `MEMORY_USAGE` and
    /// `DISK_USAGE`; of the packets for `RECEIVE_ERRORS`, `CAPTURE_LOSS` and
    /// `STORAGE_LOSS`; and of the traffic records created for `UNSENT_RECORDS`.
    /// Null for every other kind.
    percent: Option<HealthAlertFraction>,
    /// The number of traffic records that were not sent. Null for every kind
    /// but `UNSENT_RECORDS`.
    unsent_records: Option<HealthAlertRecordCount>,
    /// How long packets are kept, in hours. Null for every kind but
    /// `PACKET_RETENTION`.
    retention_hours: Option<HealthAlertFraction>,
    /// The retention period configured on the sensor when the alert opened, in
    /// hours. Null for every kind but `PACKET_RETENTION`.
    configured_retention_hours: Option<u32>,
    /// The offset of the clock, in microseconds. The thresholds of the kind are
    /// in seconds. Null for every kind but `CLOCK`.
    clock_offset_micros: Option<HealthAlertClockOffset>,
    /// The cause. Null for every kind but `PACKET_RETENTION`,
    /// `COMPONENT_STOPPED` and `CLOCK`.
    cause: Option<HealthAlertCause>,
    /// Channels with a storage loss over the threshold, at most 10. Null for
    /// every kind but `STORAGE_LOSS`.
    channels: Option<Vec<HealthAlertChannelLoss>>,
    /// The name of the Data Store that the sensor reported. Null if it reported
    /// none, and for every kind but `NO_DATA_STORE_CONNECTION`.
    data_store_name: Option<String>,
    /// When the last backup of this kind completed for `BACKUP_SET_OVERDUE` and
    /// `BACKUP_DELTA_OVERDUE`, or when a completed set last held the data whole
    /// for `BACKUP_DATA_INCOMPLETE`, as of the alert's opening. Exact nanoseconds
    /// since the Unix epoch. Null if none existed and for every other kind.
    last_backup: Option<StringNumber<i64>>,
    /// The thresholds in effect when the alert opened. Both levels are null
    /// for backup alerts, which have no configurable thresholds.
    thresholds: HealthAlertOpeningThresholds,
    /// When the alert opened, by the server's clock.
    opened: StringNumber<i64>,
    /// When the alert closed, by the server's clock, or null if it is open.
    closed: Option<StringNumber<i64>>,
    /// Why the alert closed, or null if it is open.
    close_reason: Option<HealthAlertCloseReason>,
    /// The time of the last value. It tells how old the state of an open alert
    /// is, because an alert stays open while no values arrive. It can come from
    /// the clock of a sensor, so it can differ from the server's time.
    last_value: StringNumber<i64>,
}

impl HealthAlert {
    /// Returns the alert with what it is about, and without anything that only
    /// some kinds hold.
    fn new(alert: &database::Alert, target: HealthAlertTarget) -> Self {
        Self {
            number: StringNumber(alert.number),
            kind: alert.condition.kind().into(),
            target,
            host: alert.condition.host().map(ToString::to_string),
            customer_id: alert.customer_id.map(|id| ID(id.to_string())),
            level: alert.level.into(),
            highest_level: alert.highest_level.into(),
            percent: None,
            unsent_records: None,
            retention_hours: None,
            configured_retention_hours: None,
            clock_offset_micros: None,
            cause: None,
            channels: None,
            data_store_name: None,
            last_backup: None,
            thresholds: HealthAlertOpeningThresholds {
                warning: alert.thresholds.warning.map(Into::into),
                critical: alert.thresholds.critical.map(Into::into),
            },
            opened: StringNumber(alert.opened),
            closed: alert.closed.map(|closing| StringNumber(closing.time)),
            close_reason: alert.closed.map(|closing| closing.reason.into()),
            last_value: StringNumber(alert.last_value),
        }
    }
}

impl From<database::Alert> for HealthAlert {
    #[allow(clippy::too_many_lines)] // One arm for each kind of alert.
    fn from(alert: database::Alert) -> Self {
        match alert.condition.clone() {
            AlertCondition::CpuUsage { host, percent }
            | AlertCondition::MemoryUsage { host, percent } => Self {
                percent: Some(percent.into()),
                ..Self::new(&alert, HealthAlertTarget::host(host))
            },
            AlertCondition::DiskUsage {
                host,
                mount_point,
                percent,
            } => {
                let target = HealthAlertFileSystemTarget { host, mount_point };
                Self {
                    percent: Some(percent.into()),
                    ..Self::new(&alert, HealthAlertTarget::FileSystem(target))
                }
            }
            AlertCondition::ReceiveErrors { port, percent }
            | AlertCondition::CaptureLoss { port, percent } => Self {
                percent: Some(percent.into()),
                ..Self::new(&alert, HealthAlertTarget::port(port))
            },
            AlertCondition::StorageLoss {
                sensor,
                percent,
                channels,
            } => Self {
                percent: Some(percent.into()),
                channels: Some(
                    channels
                        .into_iter()
                        .map(|loss| HealthAlertChannelLoss {
                            input_port: loss.channel.input_port,
                            channel_vlan: loss.channel.channel_vlan,
                            lost_packets: StringNumber(loss.lost_packets),
                            percent: loss.percent,
                        })
                        .collect(),
                ),
                ..Self::new(&alert, HealthAlertTarget::sensor(sensor))
            },
            AlertCondition::UnsentRecords {
                sensor,
                records,
                percent,
            } => Self {
                percent: Some(percent.into()),
                unsent_records: Some(HealthAlertRecordCount {
                    opening: records.opening.map(StringNumber),
                    worst: records.worst.map(StringNumber),
                }),
                ..Self::new(&alert, HealthAlertTarget::sensor(sensor))
            },
            AlertCondition::PacketRetention {
                sensor,
                hours,
                cause,
                configured_hours,
            } => Self {
                retention_hours: Some(hours.into()),
                configured_retention_hours: Some(configured_hours),
                cause: Some(cause.into()),
                ..Self::new(&alert, HealthAlertTarget::sensor(sensor))
            },
            AlertCondition::LinkDown { port } => Self::new(&alert, HealthAlertTarget::port(port)),
            AlertCondition::NoTraffic { target } => {
                let target = match target {
                    NoTrafficTarget::Port(port) => HealthAlertTarget::port(port),
                    NoTrafficTarget::Channel {
                        customer_id,
                        channel_id,
                        name,
                    } => HealthAlertTarget::Channel(HealthAlertChannelTarget {
                        customer_id: ID(customer_id.to_string()),
                        channel_id: ID(channel_id.to_string()),
                        name,
                    }),
                };
                Self::new(&alert, target)
            }
            AlertCondition::ComponentStopped { target } => {
                let (target, cause) = match target {
                    StoppedTarget::Component {
                        host,
                        component,
                        cause,
                    } => (
                        HealthAlertTarget::Component(HealthAlertComponentTarget {
                            host,
                            component,
                        }),
                        cause.into(),
                    ),
                    StoppedTarget::DataStore {
                        host,
                        data_store,
                        cause,
                    } => (
                        HealthAlertTarget::DataStore(HealthAlertDataStoreTarget {
                            host,
                            data_store,
                        }),
                        cause.into(),
                    ),
                    StoppedTarget::Host { host, cause } => {
                        (HealthAlertTarget::host(host), cause.into())
                    }
                };
                Self {
                    cause: Some(cause),
                    ..Self::new(&alert, target)
                }
            }
            AlertCondition::NoDataStoreConnection { sensor, data_store } => Self {
                data_store_name: data_store,
                ..Self::new(&alert, HealthAlertTarget::sensor(sensor))
            },
            AlertCondition::MetricsMissing { target } => {
                let target = match target {
                    MetricsMissingTarget::Sensor(sensor) => HealthAlertTarget::sensor(sensor),
                    MetricsMissingTarget::Host { host } => HealthAlertTarget::host(host),
                };
                Self::new(&alert, target)
            }
            AlertCondition::Clock {
                host,
                offset_micros,
                cause,
            } => Self {
                clock_offset_micros: Some(HealthAlertClockOffset {
                    opening: offset_micros.opening.map(StringNumber),
                    worst: offset_micros.worst.map(StringNumber),
                }),
                cause: Some(cause.into()),
                ..Self::new(&alert, HealthAlertTarget::host(host))
            },
            AlertCondition::BackupSetOverdue { last_completed }
            | AlertCondition::BackupDeltaOverdue { last_completed } => Self {
                last_backup: last_completed.map(StringNumber),
                ..Self::new(
                    &alert,
                    HealthAlertTarget::InstallationBackup(HealthAlertInstallationBackupTarget {
                        backup: if matches!(
                            alert.condition,
                            AlertCondition::BackupSetOverdue { .. }
                        ) {
                            InstallationBackupKind::Set
                        } else {
                            InstallationBackupKind::Delta
                        },
                    }),
                )
            },
            AlertCondition::BackupDataIncomplete {
                host,
                data,
                last_complete,
            } => Self {
                last_backup: last_complete.map(StringNumber),
                ..Self::new(
                    &alert,
                    HealthAlertTarget::BackupData(HealthAlertBackupDataTarget {
                        host,
                        data: data.into(),
                    }),
                )
            },
        }
    }
}

/// What happened to an alert.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum HealthAlertEventKind {
    /// It opened.
    Opened,
    /// Its level changed.
    LevelChanged,
    /// It closed.
    Closed,
}

/// An event of an alert: its opening, a change of its level, or its closing.
#[derive(SimpleObject)]
struct HealthAlertEvent {
    /// When it happened by the server's clock, in exact nanoseconds since the
    /// Unix epoch.
    time: StringNumber<i64>,
    /// What happened.
    kind: HealthAlertEventKind,
    /// The level of the alert after the event; for a closing, the one it closed
    /// from.
    level: HealthAlertLevel,
    /// Why the alert closed, or null for an event that is not its closing.
    reason: Option<HealthAlertCloseReason>,
}

impl From<database::AlertEvent> for HealthAlertEvent {
    fn from(event: database::AlertEvent) -> Self {
        let (kind, reason) = match event.kind {
            database::AlertEventKind::Opened => (HealthAlertEventKind::Opened, None),
            database::AlertEventKind::LevelChanged => (HealthAlertEventKind::LevelChanged, None),
            database::AlertEventKind::Closed(reason) => {
                (HealthAlertEventKind::Closed, Some(reason.into()))
            }
        };
        Self {
            time: StringNumber(event.time),
            kind,
            level: event.level.into(),
            reason,
        }
    }
}

/// An alert with its events.
#[derive(SimpleObject)]
struct HealthAlertHistory {
    /// The alert.
    alert: HealthAlert,
    /// Its events, the opening first.
    events: Vec<HealthAlertEvent>,
}

/// The number of open alerts by their current level.
#[derive(SimpleObject)]
struct HealthAlertCount {
    /// The open alerts whose level is now warning.
    warning: usize,
    /// The open alerts whose level is now critical.
    critical: usize,
}

/// A period of time, in exact nanoseconds since the Unix epoch.
#[derive(InputObject)]
struct HealthAlertPeriodInput {
    /// The start, which belongs to the period.
    start: StringNumber<i64>,
    /// The end, after the start, which does not belong to the period.
    end: StringNumber<i64>,
}

/// Which alerts to list: those that match every filter given. A filter that is
/// null or left out does not restrict the list, and an empty list matches no
/// alert.
#[derive(Default, InputObject)]
struct HealthAlertFilterInput {
    /// Alerts that were open at any time in the period.
    period: Option<HealthAlertPeriodInput>,
    /// Alerts of these hostnames, including incomplete backup data. Watched
    /// channels and overdue installation backups have no host and never match.
    hosts: Option<Vec<String>>,
    /// Alerts of these kinds.
    kinds: Option<Vec<HealthAlertKind>>,
    /// Alerts whose highest level was this one, whatever the level is now.
    highest_level: Option<HealthAlertLevel>,
}

impl HealthAlertFilterInput {
    /// Converts the filter to that of the store, for the alerts in `scope`.
    ///
    /// # Errors
    ///
    /// Returns `HEALTH_ALERT_INVALID_PERIOD` if the period does not end after
    /// its start.
    fn into_filter(self, scope: AlertScope) -> Result<AlertFilter> {
        let period = self.period.map(|period| period.start.0..period.end.0);
        if period.as_ref().is_some_and(std::ops::Range::is_empty) {
            return Err(coded(
                "the period must end after its start".to_string(),
                HEALTH_ALERT_INVALID_PERIOD,
            ));
        }
        Ok(AlertFilter {
            scope,
            period,
            hosts: self.hosts.map(|hosts| hosts.into_iter().collect()),
            kinds: self
                .kinds
                .map(|kinds| kinds.into_iter().map(Into::into).collect()),
            highest_level: self.highest_level.map(Into::into),
        })
    }
}

type AlertConnection = Connection<OpaqueCursor<Vec<u8>>, HealthAlert>;
type AlertEdge = Edge<OpaqueCursor<Vec<u8>>, HealthAlert, EmptyFields>;

struct HealthAlertConnection(AlertConnection);

/// A page of alerts that match the filter and are in the caller's scope, the
/// latest opened first.
#[Object]
impl HealthAlertConnection {
    /// The cursors of the first and the last alert of the page, and whether there
    /// are more alerts in the direction in which the pages are read.
    async fn page_info(&self) -> PageInfo {
        PageInfo {
            has_previous_page: self.0.has_previous_page,
            has_next_page: self.0.has_next_page,
            start_cursor: self.0.edges.first().map(|edge| edge.cursor.encode_cursor()),
            end_cursor: self.0.edges.last().map(|edge| edge.cursor.encode_cursor()),
        }
    }

    /// The alerts of the page with their cursors; empty if none match.
    async fn edges(&self) -> &[AlertEdge] {
        &self.0.edges
    }

    /// The alerts of the page; empty if none match.
    async fn nodes(&self) -> Vec<&HealthAlert> {
        self.0.edges.iter().map(|edge| &edge.node).collect()
    }
}

#[derive(Default)]
struct HealthAlertQuery;

#[Object]
impl HealthAlertQuery {
    /// The open and closed alerts that match the filter, in pages, the latest
    /// opened first. Of alerts that opened at the same time, the one with the
    /// highest number comes first. Without `first` and `last`, a page has at
    /// most 100 alerts, which is also the most that can be asked for.
    ///
    /// An alert belongs to the customer it holds, whoever has the host now. A
    /// caller limited to customers gets the alerts of these customers only, and
    /// one that belongs to no customer is for System Administrators only. The
    /// answer does not tell that something was left out.
    ///
    /// Refused with `HEALTH_ALERT_INVALID_PERIOD` if the period of the filter
    /// does not end after its start.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn health_alert_list(
        &self,
        ctx: &Context<'_>,
        filter: Option<HealthAlertFilterInput>,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<HealthAlertConnection> {
        let filter = filter.unwrap_or_default().into_filter(alert_scope(ctx)?)?;
        query_with_constraints(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                load(ctx, &filter, after, before, first, last)
            },
        )
        .await
        .map(HealthAlertConnection)
    }

    /// All open alerts of the caller's scope, the latest opened first. The scope
    /// is that of `healthAlertList`.
    ///
    /// An alert stays open while no values arrive; `lastValue` tells how old its
    /// state is.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn open_health_alerts(&self, ctx: &Context<'_>) -> Result<Vec<HealthAlert>> {
        let mut alerts = open_alerts(ctx)?;
        alerts.reverse();
        Ok(alerts.into_iter().map(Into::into).collect())
    }

    /// The number of open alerts of the caller's scope by their current level.
    /// It counts exactly what `openHealthAlerts` returns to the same caller, and
    /// does not go through closed alerts.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn open_health_alert_count(&self, ctx: &Context<'_>) -> Result<HealthAlertCount> {
        let alerts = open_alerts(ctx)?;
        let critical = alerts
            .iter()
            .filter(|alert| alert.level == database::AlertLevel::Critical)
            .count();
        Ok(HealthAlertCount {
            warning: alerts.len() - critical,
            critical,
        })
    }

    /// The alerts of the caller's scope that closed after `after`, the latest
    /// closed first, at most 100. The scope is that of `healthAlertList`.
    ///
    /// `after` is in exact nanoseconds since the Unix epoch, by the server's
    /// clock. An alert that closed at that very time is not returned.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn recently_closed_health_alerts(
        &self,
        ctx: &Context<'_>,
        after: StringNumber<i64>,
    ) -> Result<Vec<HealthAlert>> {
        let scope = alert_scope(ctx)?;
        let store = get_store(ctx)?;
        Ok(store
            .alerts_map()
            .closed_alerts(&scope, after.0, MAX_RECENTLY_CLOSED)
            .map_store_failure("cannot read the closed alerts")?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// The alert with this number and its events, or null if there is none, also
    /// when the caller may not see it. The scope is that of `healthAlertList`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn health_alert(
        &self,
        ctx: &Context<'_>,
        number: StringNumber<u64>,
    ) -> Result<Option<HealthAlertHistory>> {
        let scope = alert_scope(ctx)?;
        let store = get_store(ctx)?;
        Ok(store
            .alerts_map()
            .get(number.0)
            .map_store_failure("cannot read an alert")?
            .filter(|(alert, _)| in_scope(&scope, alert.customer_id))
            .map(|(alert, events)| HealthAlertHistory {
                alert: alert.into(),
                events: events.into_iter().map(Into::into).collect(),
            }))
    }
}

/// Returns the scope of the alerts that the caller may read.
fn alert_scope(ctx: &Context<'_>) -> Result<AlertScope> {
    if customer_access::is_system_admin(ctx) {
        return Ok(AlertScope::all());
    }
    Ok(AlertScope {
        customers: customer_access::users_customers(ctx)?
            .map(|customers| customers.into_iter().collect()),
        without_customer: false,
    })
}

/// Returns whether `scope` includes the alerts of `customer_id`.
fn in_scope(scope: &AlertScope, customer_id: Option<u32>) -> bool {
    customer_id.map_or(scope.without_customer, |id| {
        scope
            .customers
            .as_ref()
            .is_none_or(|customers| customers.contains(&id))
    })
}

/// Returns the open alerts that the caller may read, the earliest opened first.
fn open_alerts(ctx: &Context<'_>) -> Result<Vec<database::Alert>> {
    let scope = alert_scope(ctx)?;
    get_store(ctx)?
        .alerts_map()
        .open_alerts(&scope)
        .map_store_failure("cannot read the open alerts")
}

fn load(
    ctx: &Context<'_>,
    filter: &AlertFilter,
    after: Option<OpaqueCursor<Vec<u8>>>,
    before: Option<OpaqueCursor<Vec<u8>>>,
    first: Option<usize>,
    last: Option<usize>,
) -> Result<AlertConnection> {
    // The list goes from the latest opening to the earliest.
    let (direction, cursor, count) = match (first, last) {
        (Some(first), _) => (Direction::Reverse, after, first),
        (None, last) => (Direction::Forward, before, last.unwrap_or_default()),
    };
    let from = cursor.map(|cursor| position(&cursor.0)).transpose()?;
    let mut alerts = get_store(ctx)?
        .alerts_map()
        .list(filter, direction, from, count.saturating_add(1))
        .map_store_failure("cannot read the alerts")?;
    let has_more = alerts.len() > count;
    alerts.truncate(count);
    let backwards = matches!(direction, Direction::Forward);
    if backwards {
        alerts.reverse();
    }
    let mut connection = Connection::new(backwards && has_more, !backwards && has_more);
    connection.edges.extend(
        alerts
            .into_iter()
            .map(|alert| Edge::new(cursor_of(alert.position()), alert.into())),
    );
    Ok(connection)
}

/// Returns the cursor of the alert at `position`.
fn cursor_of(position: AlertPosition) -> OpaqueCursor<Vec<u8>> {
    let mut cursor = position.opened.to_be_bytes().to_vec();
    cursor.extend(position.number.to_be_bytes());
    OpaqueCursor(cursor)
}

/// Reads the position that [`cursor_of`] wrote.
fn position(cursor: &[u8]) -> Result<AlertPosition> {
    cursor
        .split_first_chunk::<CURSOR_PART>()
        .and_then(|(opened, number)| {
            Some(AlertPosition {
                opened: i64::from_be_bytes(*opened),
                number: u64::from_be_bytes(number.try_into().ok()?),
            })
        })
        .ok_or_else(|| "invalid cursor".into())
}

/// Reads the revision that a change of settings states.
///
/// # Errors
///
/// Returns `STALE_REVISION` with the revision that `stored` returns if `text` is
/// not a revision, since none that is stored equals it, and the error of `stored`.
fn based_on(
    text: &str,
    stored: impl FnOnce() -> Result<database::AlertSettingRevision>,
) -> Result<database::AlertSettingRevision> {
    match text.parse() {
        Ok(revision) => Ok(revision),
        Err(database::InvalidAlertSettingRevision) => Err(stale_revision(stored()?)),
    }
}

/// Returns the refusal of a change of settings that is based on an old revision,
/// or `None` if `error` is another one.
fn stale(error: &anyhow::Error) -> Option<async_graphql::Error> {
    error
        .downcast_ref::<database::AlertSettingChanged>()
        .map(|changed| stale_revision(changed.current))
}
