//! Stored health values; integer counters and nanosecond durations are strings.
use async_graphql::{Enum, Object, StringNumber};
/// The reported `SensorRole`; never inferred from missing values.
#[derive(Enum, Clone, Copy, Eq, PartialEq)]
#[graphql(remote = "review_protocol::types::SensorRole")]
pub(super) enum HealthSensorRole {
    /// The reported integrated state.
    Integrated,
    /// The reported collector state.
    Collector,
    /// The reported storage state.
    Storage,
}
/// The reported `LinkState`; never inferred from missing values.
#[derive(Enum, Clone, Copy, Eq, PartialEq)]
#[graphql(remote = "review_protocol::types::LinkState")]
pub(super) enum HealthLinkState {
    /// The reported up state.
    Up,
    /// The reported down state.
    Down,
    /// The reported unknown state.
    Unknown,
}
/// Stored `ChannelHour` values. Absent measurements remain null.
pub(super) struct HealthChannelHour(
    pub(super) review_database::ChannelHour,
    review_protocol::types::SensorRole,
    std::time::Duration,
);
/// Stored `ChannelHour` values. Absent measurements remain null.
#[Object]
impl HealthChannelHour {
    /// Received bits per second, or null for a zero measured duration.
    async fn received_bits_per_second(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.rx_bytes) * 8, self.2)
    }
    /// Received packets per second, or null for a zero measured duration.
    async fn received_packets_per_second(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.rx_packets), self.2)
    }
    /// Stored bytes per second, or null for a zero measured duration.
    async fn write_rate(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.stored_bytes), self.2)
    }
    /// Storage loss in packets, including stored-channel ring drops for storage sensors.
    async fn storage_loss(&self) -> StringNumber<u128> {
        StringNumber(
            crate::metrics::storage_loss(
                self.1,
                self.0.storing,
                self.0.stored_packets,
                self.0.not_stored_packets,
                self.0.ring_dropped,
            )
            .lost,
        )
    }
    /// Storage loss in percent, or null for an empty denominator.
    async fn storage_loss_rate(&self) -> Option<f64> {
        let loss = crate::metrics::storage_loss(
            self.1,
            self.0.storing,
            self.0.stored_packets,
            self.0.not_stored_packets,
            self.0.ring_dropped,
        );
        crate::metrics::loss_rate(loss.lost, loss.total)
    }

    /// The stored channel.
    async fn channel(&self) -> HealthPacketChannel {
        HealthPacketChannel(self.0.channel.clone())
    }
    /// The stored rx packets. Packets.
    async fn rx_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.rx_packets)
    }
    /// The stored rx bytes. Bytes.
    async fn rx_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.rx_bytes)
    }
    /// The stored ring dropped. Packets.
    async fn ring_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.ring_dropped)
    }
    /// The stored stored packets. Packets.
    async fn stored_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.stored_packets)
    }
    /// The stored stored bytes. Bytes.
    async fn stored_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.stored_bytes)
    }
    /// The stored not stored packets. Packets.
    async fn not_stored_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.not_stored_packets)
    }
    /// The stored storing.
    async fn storing(&self) -> bool {
        self.0.storing
    }
}
/// Stored `ChannelMetrics` values. Absent measurements remain null.
pub(super) struct HealthChannelMetrics(
    pub(super) review_protocol::types::ChannelMetrics,
    review_protocol::types::SensorRole,
    std::time::Duration,
    Option<LatestSensor>,
);
/// Stored `ChannelMetrics` values. Absent measurements remain null.
#[Object]
impl HealthChannelMetrics {
    /// Received bits per second, or null for a zero measured duration.
    async fn received_bits_per_second(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.rx_bytes) * 8, self.2)
    }
    /// Received packets per second, or null for a zero measured duration.
    async fn received_packets_per_second(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.rx_packets), self.2)
    }
    /// Stored bytes per second; latest values use non-late minutes in the last hour.
    /// Null without a measured duration or eligible recent rows.
    async fn write_rate(
        &self,
        ctx: &async_graphql::Context<'_>,
    ) -> async_graphql::Result<Option<f64>> {
        if let Some(latest) = &self.3 {
            return super::health_cache::rates(
                ctx,
                &latest.source,
                latest.customer,
                latest.end,
                latest.received,
                false,
                Some(self.0.channel.clone()),
            )
            .await
            .map(|rates| rates.0);
        }
        Ok(crate::metrics::per_second(
            u128::from(self.0.stored_bytes),
            self.2,
        ))
    }
    /// Storage loss in packets, including stored-channel ring drops for storage sensors.
    async fn storage_loss(&self) -> StringNumber<u128> {
        StringNumber(
            crate::metrics::storage_loss(
                self.1,
                self.0.storing,
                self.0.stored_packets,
                self.0.not_stored_packets,
                self.0.ring_dropped,
            )
            .lost,
        )
    }
    /// Storage loss in percent, or null for an empty denominator.
    async fn storage_loss_rate(&self) -> Option<f64> {
        let loss = crate::metrics::storage_loss(
            self.1,
            self.0.storing,
            self.0.stored_packets,
            self.0.not_stored_packets,
            self.0.ring_dropped,
        );
        crate::metrics::loss_rate(loss.lost, loss.total)
    }

    /// The stored channel.
    async fn channel(&self) -> HealthPacketChannel {
        HealthPacketChannel(self.0.channel.clone())
    }
    /// The stored rx packets. Packets.
    async fn rx_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.rx_packets)
    }
    /// The stored rx bytes. Bytes.
    async fn rx_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.rx_bytes)
    }
    /// The stored ring dropped. Packets.
    async fn ring_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.ring_dropped)
    }
    /// The stored stored packets. Packets.
    async fn stored_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.stored_packets)
    }
    /// The stored stored bytes. Bytes.
    async fn stored_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.stored_bytes)
    }
    /// The stored not stored packets. Packets.
    async fn not_stored_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.not_stored_packets)
    }
    /// The stored storing.
    async fn storing(&self) -> bool {
        self.0.storing
    }
}
/// Stored `ChannelStorage` values. Absent measurements remain null.
pub(super) struct HealthChannelStorage(pub(super) review_protocol::types::ChannelStorage);
/// Stored `ChannelStorage` values. Absent measurements remain null.
#[Object]
impl HealthChannelStorage {
    /// The stored channel.
    async fn channel(&self) -> HealthPacketChannel {
        HealthPacketChannel(self.0.channel.clone())
    }
    /// The stored bytes. Bytes.
    async fn bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.bytes)
    }
}
/// Stored `DataStoreHour` values. Absent measurements remain null.
pub(super) struct HealthDataStoreHour(pub(super) review_database::DataStoreHour);
/// Stored `DataStoreHour` values. Absent measurements remain null.
#[Object]
impl HealthDataStoreHour {
    /// The stored customer id. Null when not reported.
    async fn customer_id(&self) -> Option<u32> {
        self.0.customer_id.as_ref().copied()
    }
    /// The stored minutes. Number of minutes.
    async fn minutes(&self) -> u32 {
        self.0.minutes
    }
    /// The stored unanswered minutes. Minutes.
    async fn unanswered_minutes(&self) -> u32 {
        self.0.unanswered_minutes
    }
}
/// Stored `DataStoreMinute` values. Absent measurements remain null.
pub(super) struct HealthDataStoreMinute(pub(super) review_database::DataStoreMinute);
/// Stored `DataStoreMinute` values. Absent measurements remain null.
#[Object]
impl HealthDataStoreMinute {
    /// The stored customer id. Null when not reported.
    async fn customer_id(&self) -> Option<u32> {
        self.0.customer_id.as_ref().copied()
    }
    /// The stored answered.
    async fn answered(&self) -> bool {
        self.0.answered
    }
}
/// Stored `FilesystemHour` values. Absent measurements remain null.
pub(super) struct HealthFilesystemHour(pub(super) review_database::FilesystemHour);
/// Stored `FilesystemHour` values. Absent measurements remain null.
#[Object]
impl HealthFilesystemHour {
    /// The stored path.
    async fn path(&self) -> String {
        self.0.path.clone()
    }
    /// The stored usage. Null when not reported.
    async fn usage(&self) -> Option<HealthHourPercent> {
        self.0.usage.as_ref().map(|value| HealthHourPercent(*value))
    }
    /// The stored total bytes. Bytes. Null when not reported.
    async fn total_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored used bytes. Bytes. Null when not reported.
    async fn used_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.used_bytes.as_ref().map(|value| StringNumber(*value))
    }
}
/// Stored `FilesystemUsage` values. Absent measurements remain null.
pub(super) struct HealthFilesystemUsage(
    pub(super) review_protocol::types::node::FilesystemUsage,
    Option<bool>,
);
/// Stored `FilesystemUsage` values. Absent measurements remain null.
#[Object]
impl HealthFilesystemUsage {
    /// Whether this host's sensors keep packets here, matching mount points first.
    /// Device numbers are used only if no listed file system has the sensor path.
    /// Null for period rows. Latest rows include sensors registered on the node
    /// or connected now. On a host without a node, also includes sensors with a
    /// retained minute received by this server in the last 24 hours. Row end
    /// times never establish recency. Retained hours supply paths only for
    /// sensors known by registration or a live connection after minutes are deleted.
    async fn keeps_packets(&self) -> Option<bool> {
        self.1
    }

    /// File system usage in percent; null if either size is absent or total size is zero.
    async fn usage(&self) -> Option<f64> {
        crate::metrics::usage(self.0.used_bytes, self.0.total_bytes)
    }

    /// The stored path.
    async fn path(&self) -> String {
        self.0.path.clone()
    }
    /// The stored device. Null when not reported.
    async fn device(&self) -> Option<StringNumber<u64>> {
        self.0.device.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored total bytes. Bytes. Null when not reported.
    async fn total_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored used bytes. Bytes. Null when not reported.
    async fn used_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.used_bytes.as_ref().map(|value| StringNumber(*value))
    }
}
/// Stored `HostHour` values. Absent measurements remain null.
pub(super) struct HealthHostHour(pub(super) review_database::HostHour);
/// Stored `HostHour` values. Absent measurements remain null.
#[Object]
impl HealthHostHour {
    /// The stored customer id. Null when not reported.
    async fn customer_id(&self) -> Option<u32> {
        self.0.customer_id.as_ref().copied()
    }
    /// The stored minutes. Number of minutes.
    async fn minutes(&self) -> u32 {
        self.0.minutes
    }
    /// The stored cpu usage. Percent. Null when not reported.
    async fn cpu_usage(&self) -> Option<HealthHourPercent> {
        self.0
            .cpu_usage
            .as_ref()
            .map(|value| HealthHourPercent(*value))
    }
    /// The stored memory usage. Null when not reported.
    async fn memory_usage(&self) -> Option<HealthHourPercent> {
        self.0
            .memory_usage
            .as_ref()
            .map(|value| HealthHourPercent(*value))
    }
    /// The stored total memory. Bytes. Null when not reported.
    async fn total_memory(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_memory
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored used memory. Bytes. Null when not reported.
    async fn used_memory(&self) -> Option<StringNumber<u64>> {
        self.0
            .used_memory
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored filesystems. Null when not reported.
    async fn filesystems(&self) -> Option<Vec<HealthFilesystemHour>> {
        self.0.filesystems.as_ref().map(|value| {
            value
                .iter()
                .map(|value| HealthFilesystemHour(value.clone()))
                .collect()
        })
    }
    /// The stored clock synchronized. Null when not reported.
    async fn clock_synchronized(&self) -> Option<bool> {
        self.0.clock_synchronized.as_ref().copied()
    }
    /// The clock offset in microseconds, or null when not reported.
    async fn clock_offset_micros(&self) -> Option<StringNumber<i64>> {
        self.0
            .clock_offset_micros
            .as_ref()
            .map(|value| StringNumber(*value))
    }
}
/// Stored `HostMinute` values. Absent measurements remain null.
pub(super) struct HealthHostMinute(
    pub(super) review_database::HostMinute,
    pub(super) Option<Vec<(String, Option<u64>)>>,
);
/// Stored `HostMinute` values. Absent measurements remain null.
#[Object]
impl HealthHostMinute {
    /// Memory usage in percent; null if either size is absent or total memory is zero.
    async fn memory_usage(&self) -> Option<f64> {
        crate::metrics::usage(self.0.used_memory, self.0.total_memory)
    }

    /// The stored customer id. Null when not reported.
    async fn customer_id(&self) -> Option<u32> {
        self.0.customer_id.as_ref().copied()
    }
    /// The stored cpu usage. Percent. Null when not reported.
    async fn cpu_usage(&self) -> Option<f32> {
        self.0.cpu_usage.as_ref().copied()
    }
    /// The stored total memory. Bytes. Null when not reported.
    async fn total_memory(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_memory
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored used memory. Bytes. Null when not reported.
    async fn used_memory(&self) -> Option<StringNumber<u64>> {
        self.0
            .used_memory
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored filesystems. Null when not reported.
    async fn filesystems(&self) -> Option<Vec<HealthFilesystemUsage>> {
        self.0.filesystems.as_ref().map(|value| {
            value
                .iter()
                .map(|value| {
                    HealthFilesystemUsage(
                        value.clone(),
                        self.1.as_ref().map(|paths| {
                            paths.iter().any(|(path, device)| {
                                if self.0.filesystems.as_ref().is_some_and(|filesystems| {
                                    filesystems
                                        .iter()
                                        .any(|filesystem| filesystem.path == *path)
                                }) {
                                    value.path == *path
                                } else {
                                    device.is_some() && value.device == *device
                                }
                            })
                        }),
                    )
                })
                .collect()
        })
    }
    /// The stored clock synchronized. Null when not reported.
    async fn clock_synchronized(&self) -> Option<bool> {
        self.0.clock_synchronized.as_ref().copied()
    }
    /// The clock offset in microseconds, or null when not reported.
    async fn clock_offset_micros(&self) -> Option<StringNumber<i64>> {
        self.0
            .clock_offset_micros
            .as_ref()
            .map(|value| StringNumber(*value))
    }
}
/// Stored `HourPercent` values. Absent measurements remain null.
pub(super) struct HealthHourPercent(pub(super) review_database::HourPercent);
/// Stored `HourPercent` values. Absent measurements remain null.
#[Object]
impl HealthHourPercent {
    /// The stored mean. Percent.
    async fn mean(&self) -> f32 {
        self.0.mean
    }
    /// The stored max. Percent.
    async fn max(&self) -> f32 {
        self.0.max
    }
}
/// Stored `PacketChannel` values. Absent measurements remain null.
pub(super) struct HealthPacketChannel(pub(super) review_protocol::types::PacketChannel);
/// Stored `PacketChannel` values. Absent measurements remain null.
#[Object]
impl HealthPacketChannel {
    /// The stored input port.
    async fn input_port(&self) -> String {
        self.0.input_port.clone()
    }
    /// The VLAN tag, or null for an untagged channel; 4095 represents other channels.
    async fn channel_vlan(&self) -> Option<u16> {
        self.0.channel_vlan.as_ref().copied()
    }
}
/// Stored `PortHour` values. Absent measurements remain null.
pub(super) struct HealthPortHour(
    pub(super) review_database::PortHour,
    review_protocol::types::SensorRole,
    std::time::Duration,
    crate::metrics::PacketLoss,
);
/// Stored `PortHour` values. Absent measurements remain null.
#[Object]
impl HealthPortHour {
    /// Storage loss summed over all channels of this port, in packets.
    async fn storage_loss(&self) -> StringNumber<u128> {
        StringNumber(self.3.lost)
    }
    /// Storage loss over all channels in percent; null for an empty denominator.
    async fn storage_loss_rate(&self) -> Option<f64> {
        crate::metrics::loss_rate(self.3.lost, self.3.total)
    }

    /// Received bits per second, or null if bytes or duration are unavailable.
    async fn received_bits_per_second(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.rx_bytes?) * 8, self.2)
    }
    /// Received packets per second, or null if packets or duration are unavailable.
    async fn received_packets_per_second(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.rx_packets?), self.2)
    }
    /// Receive errors in percent, or null if any counter is absent or the denominator is zero.
    async fn receive_error_rate(&self) -> Option<f64> {
        crate::metrics::receive_error_rate(self.0.rx_packets, self.0.ierrors, self.0.imissed)
    }
    /// Capture loss in packets, or null if a required hardware counter is absent.
    async fn capture_loss(&self) -> Option<StringNumber<u128>> {
        crate::metrics::capture_lost_packets(
            self.1,
            self.0.imissed,
            self.0.rx_nombuf,
            self.0.ring_dropped,
        )
        .map(StringNumber)
    }
    /// Capture loss in percent, or null if a counter is absent or the denominator is zero.
    async fn capture_loss_rate(&self) -> Option<f64> {
        let loss = crate::metrics::capture_loss(
            self.1,
            self.0.rx_packets,
            self.0.imissed,
            self.0.rx_nombuf,
            self.0.ring_dropped,
        )?;
        crate::metrics::loss_rate(loss.lost, loss.total)
    }

    /// The stored input port.
    async fn input_port(&self) -> String {
        self.0.input_port.clone()
    }
    /// The stored link.
    async fn link(&self) -> HealthLinkState {
        self.0.link.into()
    }
    /// The stored link down. Nanoseconds. Null when not reported.
    async fn link_down(&self) -> Option<StringNumber<u128>> {
        self.0
            .link_down
            .as_ref()
            .map(|value| StringNumber(value.as_nanos()))
    }
    /// The stored link changes. Null when not reported.
    async fn link_changes(&self) -> Option<StringNumber<u64>> {
        self.0
            .link_changes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored rx packets. Packets. Null when not reported.
    async fn rx_packets(&self) -> Option<StringNumber<u64>> {
        self.0.rx_packets.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored rx bytes. Bytes. Null when not reported.
    async fn rx_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.rx_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored ierrors. Frames. Null when not reported.
    async fn ierrors(&self) -> Option<StringNumber<u64>> {
        self.0.ierrors.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored imissed. Packets. Null when not reported.
    async fn imissed(&self) -> Option<StringNumber<u64>> {
        self.0.imissed.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored rx nombuf. Failed allocations. Null when not reported.
    async fn rx_nombuf(&self) -> Option<StringNumber<u64>> {
        self.0.rx_nombuf.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored ring dropped. Packets.
    async fn ring_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.ring_dropped)
    }
    /// The stored duplicates. Packets.
    async fn duplicates(&self) -> StringNumber<u64> {
        StringNumber(self.0.duplicates)
    }
    /// The stored excess vlan tags. Packets.
    async fn excess_vlan_tags(&self) -> StringNumber<u64> {
        StringNumber(self.0.excess_vlan_tags)
    }
    /// The stored unparsed. Frames.
    async fn unparsed(&self) -> StringNumber<u64> {
        StringNumber(self.0.unparsed)
    }
    /// The stored malformed. Frames.
    async fn malformed(&self) -> StringNumber<u64> {
        StringNumber(self.0.malformed)
    }
    /// The stored files not stored. Files.
    async fn files_not_stored(&self) -> StringNumber<u64> {
        StringNumber(self.0.files_not_stored)
    }
}
/// Stored `PortMetrics` values. Absent measurements remain null.
pub(super) struct HealthPortMetrics(
    pub(super) review_protocol::types::PortMetrics,
    review_protocol::types::SensorRole,
    std::time::Duration,
    crate::metrics::PacketLoss,
);
/// Stored `PortMetrics` values. Absent measurements remain null.
#[Object]
impl HealthPortMetrics {
    /// Storage loss summed over all channels of this port, in packets.
    async fn storage_loss(&self) -> StringNumber<u128> {
        StringNumber(self.3.lost)
    }
    /// Storage loss over all channels in percent; null for an empty denominator.
    async fn storage_loss_rate(&self) -> Option<f64> {
        crate::metrics::loss_rate(self.3.lost, self.3.total)
    }

    /// Received bits per second, or null if bytes or duration are unavailable.
    async fn received_bits_per_second(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.rx_bytes?) * 8, self.2)
    }
    /// Received packets per second, or null if packets or duration are unavailable.
    async fn received_packets_per_second(&self) -> Option<f64> {
        crate::metrics::per_second(u128::from(self.0.rx_packets?), self.2)
    }
    /// Receive errors in percent, or null if any counter is absent or the denominator is zero.
    async fn receive_error_rate(&self) -> Option<f64> {
        crate::metrics::receive_error_rate(self.0.rx_packets, self.0.ierrors, self.0.imissed)
    }
    /// Capture loss in packets, or null if a required hardware counter is absent.
    async fn capture_loss(&self) -> Option<StringNumber<u128>> {
        crate::metrics::capture_lost_packets(
            self.1,
            self.0.imissed,
            self.0.rx_nombuf,
            self.0.ring_dropped,
        )
        .map(StringNumber)
    }
    /// Capture loss in percent, or null if a counter is absent or the denominator is zero.
    async fn capture_loss_rate(&self) -> Option<f64> {
        let loss = crate::metrics::capture_loss(
            self.1,
            self.0.rx_packets,
            self.0.imissed,
            self.0.rx_nombuf,
            self.0.ring_dropped,
        )?;
        crate::metrics::loss_rate(loss.lost, loss.total)
    }

    /// The stored input port.
    async fn input_port(&self) -> String {
        self.0.input_port.clone()
    }
    /// The stored link.
    async fn link(&self) -> HealthLinkState {
        self.0.link.into()
    }
    /// The stored link down. Nanoseconds. Null when not reported.
    async fn link_down(&self) -> Option<StringNumber<u128>> {
        self.0
            .link_down
            .as_ref()
            .map(|value| StringNumber(value.as_nanos()))
    }
    /// The stored link changes. Null when not reported.
    async fn link_changes(&self) -> Option<u32> {
        self.0.link_changes.as_ref().copied()
    }
    /// The stored rx packets. Packets. Null when not reported.
    async fn rx_packets(&self) -> Option<StringNumber<u64>> {
        self.0.rx_packets.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored rx bytes. Bytes. Null when not reported.
    async fn rx_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.rx_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored ierrors. Frames. Null when not reported.
    async fn ierrors(&self) -> Option<StringNumber<u64>> {
        self.0.ierrors.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored imissed. Packets. Null when not reported.
    async fn imissed(&self) -> Option<StringNumber<u64>> {
        self.0.imissed.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored rx nombuf. Failed allocations. Null when not reported.
    async fn rx_nombuf(&self) -> Option<StringNumber<u64>> {
        self.0.rx_nombuf.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored ring dropped. Packets.
    async fn ring_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.ring_dropped)
    }
    /// The stored duplicates. Packets.
    async fn duplicates(&self) -> StringNumber<u64> {
        StringNumber(self.0.duplicates)
    }
    /// The stored excess vlan tags. Packets.
    async fn excess_vlan_tags(&self) -> StringNumber<u64> {
        StringNumber(self.0.excess_vlan_tags)
    }
    /// The stored unparsed. Frames.
    async fn unparsed(&self) -> StringNumber<u64> {
        StringNumber(self.0.unparsed)
    }
    /// The stored malformed. Frames.
    async fn malformed(&self) -> StringNumber<u64> {
        StringNumber(self.0.malformed)
    }
    /// The stored files not stored. Files.
    async fn files_not_stored(&self) -> StringNumber<u64> {
        StringNumber(self.0.files_not_stored)
    }
}
/// Stored `RecordHour` values. Absent measurements remain null.
pub(super) struct HealthRecordHour(pub(super) review_database::RecordHour);
/// Stored `RecordHour` values. Absent measurements remain null.
#[Object]
impl HealthRecordHour {
    /// The stored created. Records.
    async fn created(&self) -> StringNumber<u64> {
        StringNumber(self.0.created)
    }
    /// The stored unsent. Records.
    async fn unsent(&self) -> StringNumber<u64> {
        StringNumber(self.0.unsent)
    }
    /// The stored not created. Records.
    async fn not_created(&self) -> StringNumber<u64> {
        StringNumber(self.0.not_created)
    }
    /// The stored pending memory percent. Percent. Null when not reported.
    async fn pending_memory_percent(&self) -> Option<HealthHourPercent> {
        self.0
            .pending_memory_percent
            .as_ref()
            .map(|value| HealthHourPercent(*value))
    }
    /// The stored giganto name. Null when not reported.
    async fn giganto_name(&self) -> Option<String> {
        self.0.giganto_name.clone()
    }
    /// The stored disconnected minutes. Minutes.
    async fn disconnected_minutes(&self) -> u32 {
        self.0.disconnected_minutes
    }
}
/// Stored `RecordMetrics` values. Absent measurements remain null.
pub(super) struct HealthRecordMetrics(pub(super) review_protocol::types::RecordMetrics);
/// Stored `RecordMetrics` values. Absent measurements remain null.
#[Object]
impl HealthRecordMetrics {
    /// The stored created. Records.
    async fn created(&self) -> StringNumber<u64> {
        StringNumber(self.0.created)
    }
    /// The stored unsent. Records.
    async fn unsent(&self) -> StringNumber<u64> {
        StringNumber(self.0.unsent)
    }
    /// The stored not created. Records.
    async fn not_created(&self) -> StringNumber<u64> {
        StringNumber(self.0.not_created)
    }
    /// The stored pending memory percent. Percent. Null when not reported.
    async fn pending_memory_percent(&self) -> Option<f32> {
        self.0.pending_memory_percent.as_ref().copied()
    }
    /// The stored giganto name. Null when not reported.
    async fn giganto_name(&self) -> Option<String> {
        self.0.giganto_name.clone()
    }
    /// The stored disconnected.
    async fn disconnected(&self) -> bool {
        self.0.disconnected
    }
}
/// Stored `SensorHour` values. Absent measurements remain null.
pub(super) struct HealthSensorHour(
    pub(super) review_database::SensorHour,
    pub(super) HealthSelection,
);
/// Stored `SensorHour` values. Absent measurements remain null.
#[Object]
impl HealthSensorHour {
    /// The hour's packet write rate in bytes per second, using only minutes with storage; null without them or their duration.
    async fn write_rate(&self) -> Option<f64> {
        self.0.storage.as_ref().and_then(|storage| {
            crate::metrics::per_second(u128::from(storage.written_bytes), storage.length)
        })
    }

    /// The stored minutes. Number of minutes.
    async fn minutes(&self) -> u32 {
        self.0.minutes
    }
    /// The stored length. Nanoseconds.
    async fn length(&self) -> StringNumber<u128> {
        StringNumber(self.0.length.as_nanos())
    }
    /// The stored role.
    async fn role(&self) -> HealthSensorRole {
        self.0.role.into()
    }
    /// The stored ports.
    async fn ports(&self) -> Vec<HealthPortHour> {
        self.0
            .ports
            .iter()
            .filter(|value| self.1.port(&value.input_port))
            .map(|value| {
                HealthPortHour(
                    value.clone(),
                    self.0.role,
                    self.0.length,
                    self.0
                        .channels
                        .iter()
                        .filter(|channel| channel.channel.input_port == value.input_port)
                        .fold(
                            crate::metrics::PacketLoss { lost: 0, total: 0 },
                            |sum, channel| {
                                let loss = crate::metrics::storage_loss(
                                    self.0.role,
                                    channel.storing,
                                    channel.stored_packets,
                                    channel.not_stored_packets,
                                    channel.ring_dropped,
                                );
                                crate::metrics::PacketLoss {
                                    lost: sum.lost + loss.lost,
                                    total: sum.total + loss.total,
                                }
                            },
                        ),
                )
            })
            .collect()
    }
    /// The stored channels.
    async fn channels(&self) -> Vec<HealthChannelHour> {
        self.0
            .channels
            .iter()
            .filter(|value| self.1.channel(&value.channel))
            .map(|value| HealthChannelHour(value.clone(), self.0.role, self.0.length))
            .collect()
    }
    /// The stored records.
    async fn records(&self) -> HealthRecordHour {
        HealthRecordHour(self.0.records.clone())
    }
    /// The stored storage. Null when not reported.
    async fn storage(&self) -> Option<HealthStorageHour> {
        self.0
            .storage
            .as_ref()
            .map(|value| HealthStorageHour(value.clone(), self.1.clone()))
    }
}
/// Stored `SensorMetrics` values. Absent measurements remain null.
pub(super) struct HealthSensorMetrics(
    pub(super) review_protocol::types::SensorMetrics,
    pub(super) HealthSelection,
);
/// Stored `SensorMetrics` values. Absent measurements remain null.
#[Object]
impl HealthSensorMetrics {
    /// Actual retention in nanoseconds, or null without an oldest packet.
    async fn actual_retention(&self) -> Option<StringNumber<i128>> {
        crate::metrics::actual_retention(
            self.0.end,
            self.0
                .storage
                .as_ref()
                .and_then(|storage| storage.oldest_packet),
        )
        .map(StringNumber)
    }
    /// Whether monotonic report age exceeds two minutes.
    async fn late(&self) -> bool {
        crate::metrics::is_late(self.0.age)
    }
    /// The stored process start. Nanoseconds since the Unix epoch.
    async fn process_start(&self) -> StringNumber<i64> {
        StringNumber(self.0.process_start)
    }
    /// The stored start. Nanoseconds since the Unix epoch.
    async fn start(&self) -> StringNumber<i64> {
        StringNumber(self.0.start)
    }
    /// The stored end. Nanoseconds since the Unix epoch.
    async fn end(&self) -> StringNumber<i64> {
        StringNumber(self.0.end)
    }
    /// The stored length. Nanoseconds.
    async fn length(&self) -> StringNumber<u128> {
        StringNumber(self.0.length.as_nanos())
    }
    /// The stored age. Nanoseconds.
    async fn age(&self) -> StringNumber<u128> {
        StringNumber(self.0.age.as_nanos())
    }
    /// The stored role.
    async fn role(&self) -> HealthSensorRole {
        self.0.role.into()
    }
    /// The stored ports.
    async fn ports(&self) -> Vec<HealthPortMetrics> {
        self.0
            .ports
            .iter()
            .filter(|value| self.1.port(&value.input_port))
            .map(|value| {
                HealthPortMetrics(
                    value.clone(),
                    self.0.role,
                    self.0.length,
                    self.0
                        .channels
                        .iter()
                        .filter(|channel| channel.channel.input_port == value.input_port)
                        .fold(
                            crate::metrics::PacketLoss { lost: 0, total: 0 },
                            |sum, channel| {
                                let loss = crate::metrics::storage_loss(
                                    self.0.role,
                                    channel.storing,
                                    channel.stored_packets,
                                    channel.not_stored_packets,
                                    channel.ring_dropped,
                                );
                                crate::metrics::PacketLoss {
                                    lost: sum.lost + loss.lost,
                                    total: sum.total + loss.total,
                                }
                            },
                        ),
                )
            })
            .collect()
    }
    /// The stored channels.
    async fn channels(&self) -> Vec<HealthChannelMetrics> {
        self.0
            .channels
            .iter()
            .filter(|value| self.1.channel(&value.channel))
            .map(|value| {
                HealthChannelMetrics(
                    value.clone(),
                    self.0.role,
                    self.0.length,
                    self.1.latest.clone(),
                )
            })
            .collect()
    }
    /// The stored records.
    async fn records(&self) -> HealthRecordMetrics {
        HealthRecordMetrics(self.0.records.clone())
    }
    /// The stored storage. Null when not reported.
    async fn storage(&self) -> Option<HealthStorageMetrics> {
        self.0
            .storage
            .as_ref()
            .map(|value| HealthStorageMetrics(value.clone(), self.1.clone()))
    }
}
/// Stored `SensorMinute` values. Absent measurements remain null.
pub(super) struct HealthSensorMinute(
    pub(super) review_database::SensorMinute,
    pub(super) HealthSelection,
);
/// Stored `SensorMinute` values. Absent measurements remain null.
#[Object]
impl HealthSensorMinute {
    /// The stored received. Nanoseconds since the Unix epoch.
    async fn received(&self) -> StringNumber<i64> {
        StringNumber(self.0.received)
    }
    /// The stored metrics.
    async fn metrics(&self) -> HealthSensorMetrics {
        HealthSensorMetrics(self.0.metrics.clone(), self.1.clone())
    }
}
/// Stored `StorageHour` values. Absent measurements remain null.
pub(super) struct HealthStorageHour(
    pub(super) review_database::StorageHour,
    pub(super) HealthSelection,
);
/// Stored `StorageHour` values. Absent measurements remain null.
#[Object]
impl HealthStorageHour {
    /// The stored minutes. Number of minutes.
    async fn minutes(&self) -> u32 {
        self.0.minutes
    }
    /// The stored length. Nanoseconds.
    async fn length(&self) -> StringNumber<u128> {
        StringNumber(self.0.length.as_nanos())
    }
    /// The stored written bytes. Bytes.
    async fn written_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.written_bytes)
    }
    /// The stored usage. Null when not reported.
    async fn usage(&self) -> Option<HealthHourPercent> {
        self.0.usage.as_ref().map(|value| HealthHourPercent(*value))
    }
    /// Stored actual retention in nanoseconds, or null when no minute had it.
    async fn actual_retention(&self) -> Option<StringNumber<i64>> {
        self.0
            .actual_retention
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored path.
    async fn path(&self) -> String {
        self.0.path.clone()
    }
    /// The stored device. Null when not reported.
    async fn device(&self) -> Option<StringNumber<u64>> {
        self.0.device.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored total bytes. Bytes. Null when not reported.
    async fn total_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored used bytes. Bytes. Null when not reported.
    async fn used_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.used_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored packet bytes. Bytes. Null when not reported.
    async fn packet_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .packet_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored expired file bytes. Bytes. Null when not reported.
    async fn expired_file_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .expired_file_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored held bytes. Bytes. Null when not reported.
    async fn held_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.held_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored retention hours. Hours.
    async fn retention_hours(&self) -> u32 {
        self.0.retention_hours
    }
    /// The stored first stored. Nanoseconds since the Unix epoch. Null when not reported.
    async fn first_stored(&self) -> Option<StringNumber<i64>> {
        self.0
            .first_stored
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored oldest packet. Nanoseconds since the Unix epoch. Null when not reported.
    async fn oldest_packet(&self) -> Option<StringNumber<i64>> {
        self.0
            .oldest_packet
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored last early deletion. Nanoseconds since the Unix epoch. Null when not reported.
    async fn last_early_deletion(&self) -> Option<StringNumber<i64>> {
        self.0
            .last_early_deletion
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored channels.
    async fn channels(&self) -> Vec<HealthChannelStorage> {
        self.0
            .channels
            .iter()
            .filter(|value| self.1.channel(&value.channel))
            .map(|value| HealthChannelStorage(value.clone()))
            .collect()
    }
    /// The stored unknown channel bytes. Bytes. Null when not reported.
    async fn unknown_channel_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .unknown_channel_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
}
/// Stored `StorageMetrics` values. Absent measurements remain null.
pub(super) struct HealthStorageMetrics(
    pub(super) review_protocol::types::StorageMetrics,
    pub(super) HealthSelection,
);
/// Stored `StorageMetrics` values. Absent measurements remain null.
#[Object]
impl HealthStorageMetrics {
    /// Packet volume usage in percent; null if either size is absent or total size is zero.
    async fn usage(&self) -> Option<f64> {
        crate::metrics::usage(self.0.used_bytes, self.0.total_bytes)
    }

    /// The stored path.
    async fn path(&self) -> String {
        self.0.path.clone()
    }
    /// The stored device. Null when not reported.
    async fn device(&self) -> Option<StringNumber<u64>> {
        self.0.device.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored total bytes. Bytes. Null when not reported.
    async fn total_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored used bytes. Bytes. Null when not reported.
    async fn used_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.used_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored packet bytes. Bytes. Null when not reported.
    async fn packet_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .packet_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored expired file bytes. Bytes. Null when not reported.
    async fn expired_file_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .expired_file_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored held bytes. Bytes. Null when not reported.
    async fn held_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.held_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// The stored written bytes. Bytes.
    async fn written_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.written_bytes)
    }
    /// The stored retention hours. Hours.
    async fn retention_hours(&self) -> u32 {
        self.0.retention_hours
    }
    /// The stored first stored. Nanoseconds since the Unix epoch. Null when not reported.
    async fn first_stored(&self) -> Option<StringNumber<i64>> {
        self.0
            .first_stored
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored oldest packet. Nanoseconds since the Unix epoch. Null when not reported.
    async fn oldest_packet(&self) -> Option<StringNumber<i64>> {
        self.0
            .oldest_packet
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored last early deletion. Nanoseconds since the Unix epoch. Null when not reported.
    async fn last_early_deletion(&self) -> Option<StringNumber<i64>> {
        self.0
            .last_early_deletion
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// The stored channels.
    async fn channels(&self) -> Vec<HealthChannelStorage> {
        self.0
            .channels
            .iter()
            .filter(|value| self.1.channel(&value.channel))
            .map(|value| HealthChannelStorage(value.clone()))
            .collect()
    }
    /// The stored unknown channel bytes. Bytes. Null when not reported.
    async fn unknown_channel_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .unknown_channel_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
}

/// Filters applied only while presenting entries; calculations retain all channels.
#[derive(Clone)]
pub(super) struct LatestSensor {
    pub(super) source: review_database::MetricSource,
    pub(super) customer: Option<u32>,
    pub(super) end: i64,
    pub(super) received: i64,
}

#[derive(Clone, Default)]
pub(super) struct HealthSelection {
    pub(super) latest: Option<LatestSensor>,
    pub(super) ports: Option<Vec<String>>,
    pub(super) channels: Option<Vec<review_protocol::types::PacketChannel>>,
}
impl HealthSelection {
    fn port(&self, port: &str) -> bool {
        self.ports
            .as_ref()
            .is_none_or(|ports| ports.iter().any(|value| value == port))
    }
    fn channel(&self, channel: &review_protocol::types::PacketChannel) -> bool {
        self.port(&channel.input_port)
            && self
                .channels
                .as_ref()
                .is_none_or(|channels| channels.contains(channel))
    }
}
