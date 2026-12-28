//! Stored health values; integer counters and nanosecond durations are strings.
use async_graphql::{Enum, Object, StringNumber};
/// The reported sensor operating role; never inferred from missing values.
#[derive(Enum, Clone, Copy, Eq, PartialEq)]
#[graphql(remote = "review_protocol::types::SensorRole")]
pub(super) enum HealthSensorRole {
    /// Captures traffic and stores packets.
    Integrated,
    /// Captures traffic without packet storage.
    Collector,
    /// Stores packets received from collectors.
    Storage,
}
/// The reported network link state; never inferred from missing values.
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
/// Hourly traffic and storage counters for one channel. Absent measurements remain null.
pub(super) struct HealthChannelHour(
    pub(super) review_database::ChannelHour,
    review_protocol::types::SensorRole,
    std::time::Duration,
);
/// Hourly traffic and storage counters for one channel. Absent measurements remain null.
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

    /// Input port and VLAN identifying this channel.
    async fn channel(&self) -> HealthPacketChannel {
        HealthPacketChannel(self.0.channel.clone())
    }
    /// Received packet count.
    async fn rx_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.rx_packets)
    }
    /// Received byte count.
    async fn rx_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.rx_bytes)
    }
    /// Packets received and then dropped between sensor queues.
    async fn ring_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.ring_dropped)
    }
    /// Packets successfully written to packet storage.
    async fn stored_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.stored_packets)
    }
    /// Bytes successfully written to packet storage.
    async fn stored_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.stored_bytes)
    }
    /// Packets lost before being written to packet storage.
    async fn not_stored_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.not_stored_packets)
    }
    /// Whether this channel is selected for packet storage.
    async fn storing(&self) -> bool {
        self.0.storing
    }
}
/// One-minute traffic and storage counters for one channel. Absent measurements remain null.
pub(super) struct HealthChannelMetrics(
    pub(super) review_protocol::types::ChannelMetrics,
    review_protocol::types::SensorRole,
    std::time::Duration,
    Option<LatestSensor>,
);
/// One-minute traffic and storage counters for one channel. Absent measurements remain null.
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
            return latest
                .rates(ctx)
                .await
                .map(|rates| rates.channels.get(&self.0.channel).copied().flatten());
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

    /// Input port and VLAN identifying this channel.
    async fn channel(&self) -> HealthPacketChannel {
        HealthPacketChannel(self.0.channel.clone())
    }
    /// Received packet count.
    async fn rx_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.rx_packets)
    }
    /// Received byte count.
    async fn rx_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.rx_bytes)
    }
    /// Packets received and then dropped between sensor queues.
    async fn ring_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.ring_dropped)
    }
    /// Packets successfully written to packet storage.
    async fn stored_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.stored_packets)
    }
    /// Bytes successfully written to packet storage.
    async fn stored_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.stored_bytes)
    }
    /// Packets lost before being written to packet storage.
    async fn not_stored_packets(&self) -> StringNumber<u64> {
        StringNumber(self.0.not_stored_packets)
    }
    /// Whether this channel is selected for packet storage.
    async fn storing(&self) -> bool {
        self.0.storing
    }
}
/// Packet volume bytes held for one channel. Absent measurements remain null.
pub(super) struct HealthChannelStorage(pub(super) review_protocol::types::ChannelStorage);
/// Packet volume bytes held for one channel. Absent measurements remain null.
#[Object]
impl HealthChannelStorage {
    /// Input port and VLAN identifying this channel.
    async fn channel(&self) -> HealthPacketChannel {
        HealthPacketChannel(self.0.channel.clone())
    }
    /// Packet bytes retained for this channel.
    async fn bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.bytes)
    }
}
/// Hourly response counts for a Data Store. Absent measurements remain null.
pub(super) struct HealthDataStoreHour(pub(super) review_database::DataStoreHour);
/// Hourly response counts for a Data Store. Absent measurements remain null.
#[Object]
impl HealthDataStoreHour {
    /// Customer owning this row, or null when the row belongs to nobody.
    async fn customer_id(&self) -> Option<u32> {
        self.0.customer_id.as_ref().copied()
    }
    /// Minutes. Number of minutes.
    async fn minutes(&self) -> u32 {
        self.0.minutes
    }
    /// Unanswered minutes. Minutes.
    async fn unanswered_minutes(&self) -> u32 {
        self.0.unanswered_minutes
    }
}
/// One-minute response status of a Data Store. Absent measurements remain null.
pub(super) struct HealthDataStoreMinute(pub(super) review_database::DataStoreMinute);
/// One-minute response status of a Data Store. Absent measurements remain null.
#[Object]
impl HealthDataStoreMinute {
    /// Customer owning this row, or null when the row belongs to nobody.
    async fn customer_id(&self) -> Option<u32> {
        self.0.customer_id.as_ref().copied()
    }
    /// Whether the Data Store answered the health poll.
    async fn answered(&self) -> bool {
        self.0.answered
    }
}
/// Hourly file system sizes and usage statistics. Absent measurements remain null.
pub(super) struct HealthFilesystemHour(pub(super) review_database::FilesystemHour);
/// Hourly file system sizes and usage statistics. Absent measurements remain null.
#[Object]
impl HealthFilesystemHour {
    /// Mount point of the file system.
    async fn path(&self) -> String {
        self.0.path.clone()
    }
    /// Stored mean and maximum usage in percent; null when usage was not measured.
    async fn usage(&self) -> Option<HealthHourPercent> {
        self.0.usage.as_ref().map(|value| HealthHourPercent(*value))
    }
    /// Total bytes. Bytes. Null when not reported.
    async fn total_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Used bytes. Bytes. Null when not reported.
    async fn used_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.used_bytes.as_ref().map(|value| StringNumber(*value))
    }
}
/// One-minute file system sizes and packet storage status. Absent measurements remain null.
pub(super) struct HealthFilesystemUsage(
    pub(super) review_protocol::types::node::FilesystemUsage,
    Option<bool>,
);
/// One-minute file system sizes and packet storage status. Absent measurements remain null.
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

    /// Mount point of the file system.
    async fn path(&self) -> String {
        self.0.path.clone()
    }
    /// File system device number; null when not reported. It may change after a restart.
    async fn device(&self) -> Option<StringNumber<u64>> {
        self.0.device.as_ref().map(|value| StringNumber(*value))
    }
    /// Total bytes. Bytes. Null when not reported.
    async fn total_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Used bytes. Bytes. Null when not reported.
    async fn used_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.used_bytes.as_ref().map(|value| StringNumber(*value))
    }
}
/// Hourly host measurements and stored usage statistics. Absent measurements remain null.
pub(super) struct HealthHostHour(pub(super) review_database::HostHour);
/// Hourly host measurements and stored usage statistics. Absent measurements remain null.
#[Object]
impl HealthHostHour {
    /// Customer owning this row, or null when the row belongs to nobody.
    async fn customer_id(&self) -> Option<u32> {
        self.0.customer_id.as_ref().copied()
    }
    /// Minutes. Number of minutes.
    async fn minutes(&self) -> u32 {
        self.0.minutes
    }
    /// Cpu usage. Percent. Null when not reported.
    async fn cpu_usage(&self) -> Option<HealthHourPercent> {
        self.0
            .cpu_usage
            .as_ref()
            .map(|value| HealthHourPercent(*value))
    }
    /// Stored mean and maximum memory usage in percent; null when memory usage was not measured.
    async fn memory_usage(&self) -> Option<HealthHourPercent> {
        self.0
            .memory_usage
            .as_ref()
            .map(|value| HealthHourPercent(*value))
    }
    /// Total memory. Bytes. Null when not reported.
    async fn total_memory(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_memory
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Used memory. Bytes. Null when not reported.
    async fn used_memory(&self) -> Option<StringNumber<u64>> {
        self.0
            .used_memory
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Mounted file systems and their measurements; null when file systems could not be read.
    async fn filesystems(&self) -> Option<Vec<HealthFilesystemHour>> {
        self.0.filesystems.as_ref().map(|value| {
            value
                .iter()
                .map(|value| HealthFilesystemHour(value.clone()))
                .collect()
        })
    }
    /// Whether the host clock is synchronized; null when synchronization status was unavailable.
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
/// One-minute host measurements. Absent measurements remain null.
pub(super) struct HealthHostMinute(
    pub(super) review_database::HostMinute,
    pub(super) Option<Vec<(String, Option<u64>)>>,
);
/// One-minute host measurements. Absent measurements remain null.
#[Object]
impl HealthHostMinute {
    /// Memory usage in percent; null if either size is absent or total memory is zero.
    async fn memory_usage(&self) -> Option<f64> {
        crate::metrics::usage(self.0.used_memory, self.0.total_memory)
    }

    /// Customer owning this row, or null when the row belongs to nobody.
    async fn customer_id(&self) -> Option<u32> {
        self.0.customer_id.as_ref().copied()
    }
    /// Cpu usage. Percent. Null when not reported.
    async fn cpu_usage(&self) -> Option<f32> {
        self.0.cpu_usage.as_ref().copied()
    }
    /// Total memory. Bytes. Null when not reported.
    async fn total_memory(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_memory
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Used memory. Bytes. Null when not reported.
    async fn used_memory(&self) -> Option<StringNumber<u64>> {
        self.0
            .used_memory
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Mounted file systems and their measurements; null when file systems could not be read.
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
    /// Whether the host clock is synchronized; null when synchronization status was unavailable.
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
/// Stored hourly mean and maximum percentages. Absent measurements remain null.
pub(super) struct HealthHourPercent(pub(super) review_database::HourPercent);
/// Stored hourly mean and maximum percentages. Absent measurements remain null.
#[Object]
impl HealthHourPercent {
    /// Mean. Percent.
    async fn mean(&self) -> f32 {
        self.0.mean
    }
    /// Max. Percent.
    async fn max(&self) -> f32 {
        self.0.max
    }
}
/// Input port and optional VLAN identifying a channel. Absent measurements remain null.
pub(super) struct HealthPacketChannel(pub(super) review_protocol::types::PacketChannel);
/// Input port and optional VLAN identifying a channel. Absent measurements remain null.
#[Object]
impl HealthPacketChannel {
    /// Name of the input port.
    async fn input_port(&self) -> String {
        self.0.input_port.clone()
    }
    /// The VLAN tag, or null for an untagged channel; 4095 represents other channels.
    async fn channel_vlan(&self) -> Option<u16> {
        self.0.channel_vlan.as_ref().copied()
    }
}
/// Hourly input port counters and link status. Absent measurements remain null.
pub(super) struct HealthPortHour(
    pub(super) review_database::PortHour,
    review_protocol::types::SensorRole,
    std::time::Duration,
    crate::metrics::PacketLoss,
);
/// Hourly input port counters and link status. Absent measurements remain null.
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

    /// Name of the input port.
    async fn input_port(&self) -> String {
        self.0.input_port.clone()
    }
    /// Reported network link state.
    async fn link(&self) -> HealthLinkState {
        self.0.link.into()
    }
    /// Time the link was down, in nanoseconds; null when not reported.
    async fn link_down(&self) -> Option<StringNumber<u128>> {
        self.0
            .link_down
            .as_ref()
            .map(|value| StringNumber(value.as_nanos()))
    }
    /// Number of link state transitions; null when the device did not report a counter.
    async fn link_changes(&self) -> Option<StringNumber<u64>> {
        self.0
            .link_changes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Received packet count. Null when not reported.
    async fn rx_packets(&self) -> Option<StringNumber<u64>> {
        self.0.rx_packets.as_ref().map(|value| StringNumber(*value))
    }
    /// Received byte count. Null when not reported.
    async fn rx_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.rx_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// Erroneous received frames; null when the device did not report a counter.
    async fn ierrors(&self) -> Option<StringNumber<u64>> {
        self.0.ierrors.as_ref().map(|value| StringNumber(*value))
    }
    /// Packets missed by the device; null when the device did not report a counter.
    async fn imissed(&self) -> Option<StringNumber<u64>> {
        self.0.imissed.as_ref().map(|value| StringNumber(*value))
    }
    /// Failed receive buffer allocations; null when the device did not report a counter.
    async fn rx_nombuf(&self) -> Option<StringNumber<u64>> {
        self.0.rx_nombuf.as_ref().map(|value| StringNumber(*value))
    }
    /// Packets received and then dropped between sensor queues.
    async fn ring_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.ring_dropped)
    }
    /// Duplicate packets detected.
    async fn duplicates(&self) -> StringNumber<u64> {
        StringNumber(self.0.duplicates)
    }
    /// Packets with more VLAN tags than supported.
    async fn excess_vlan_tags(&self) -> StringNumber<u64> {
        StringNumber(self.0.excess_vlan_tags)
    }
    /// Frames that could not be parsed.
    async fn unparsed(&self) -> StringNumber<u64> {
        StringNumber(self.0.unparsed)
    }
    /// Malformed frames detected.
    async fn malformed(&self) -> StringNumber<u64> {
        StringNumber(self.0.malformed)
    }
    /// Packet files that could not be stored.
    async fn files_not_stored(&self) -> StringNumber<u64> {
        StringNumber(self.0.files_not_stored)
    }
}
/// One-minute input port counters and link status. Absent measurements remain null.
pub(super) struct HealthPortMetrics(
    pub(super) review_protocol::types::PortMetrics,
    review_protocol::types::SensorRole,
    std::time::Duration,
    crate::metrics::PacketLoss,
);
/// One-minute input port counters and link status. Absent measurements remain null.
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

    /// Name of the input port.
    async fn input_port(&self) -> String {
        self.0.input_port.clone()
    }
    /// Reported network link state.
    async fn link(&self) -> HealthLinkState {
        self.0.link.into()
    }
    /// Time the link was down, in nanoseconds; null when not reported.
    async fn link_down(&self) -> Option<StringNumber<u128>> {
        self.0
            .link_down
            .as_ref()
            .map(|value| StringNumber(value.as_nanos()))
    }
    /// Number of link state transitions; null when the device did not report a counter.
    async fn link_changes(&self) -> Option<u32> {
        self.0.link_changes.as_ref().copied()
    }
    /// Received packet count. Null when not reported.
    async fn rx_packets(&self) -> Option<StringNumber<u64>> {
        self.0.rx_packets.as_ref().map(|value| StringNumber(*value))
    }
    /// Received byte count. Null when not reported.
    async fn rx_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.rx_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// Erroneous received frames; null when the device did not report a counter.
    async fn ierrors(&self) -> Option<StringNumber<u64>> {
        self.0.ierrors.as_ref().map(|value| StringNumber(*value))
    }
    /// Packets missed by the device; null when the device did not report a counter.
    async fn imissed(&self) -> Option<StringNumber<u64>> {
        self.0.imissed.as_ref().map(|value| StringNumber(*value))
    }
    /// Failed receive buffer allocations; null when the device did not report a counter.
    async fn rx_nombuf(&self) -> Option<StringNumber<u64>> {
        self.0.rx_nombuf.as_ref().map(|value| StringNumber(*value))
    }
    /// Packets received and then dropped between sensor queues.
    async fn ring_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.ring_dropped)
    }
    /// Duplicate packets detected.
    async fn duplicates(&self) -> StringNumber<u64> {
        StringNumber(self.0.duplicates)
    }
    /// Packets with more VLAN tags than supported.
    async fn excess_vlan_tags(&self) -> StringNumber<u64> {
        StringNumber(self.0.excess_vlan_tags)
    }
    /// Frames that could not be parsed.
    async fn unparsed(&self) -> StringNumber<u64> {
        StringNumber(self.0.unparsed)
    }
    /// Malformed frames detected.
    async fn malformed(&self) -> StringNumber<u64> {
        StringNumber(self.0.malformed)
    }
    /// Packet files that could not be stored.
    async fn files_not_stored(&self) -> StringNumber<u64> {
        StringNumber(self.0.files_not_stored)
    }
}
/// Hourly event record counters and Data Store connection status. Absent measurements remain null.
pub(super) struct HealthRecordHour(pub(super) review_database::RecordHour);
/// Hourly event record counters and Data Store connection status. Absent measurements remain null.
#[Object]
impl HealthRecordHour {
    /// Event records created.
    async fn created(&self) -> StringNumber<u64> {
        StringNumber(self.0.created)
    }
    /// Event records created but not sent.
    async fn unsent(&self) -> StringNumber<u64> {
        StringNumber(self.0.unsent)
    }
    /// Event records that could not be created.
    async fn not_created(&self) -> StringNumber<u64> {
        StringNumber(self.0.not_created)
    }
    /// Memory used by pending records, in percent; null when not reported.
    async fn pending_memory_percent(&self) -> Option<HealthHourPercent> {
        self.0
            .pending_memory_percent
            .as_ref()
            .map(|value| HealthHourPercent(*value))
    }
    /// Destination Data Store name; null when not reported.
    async fn giganto_name(&self) -> Option<String> {
        self.0.giganto_name.clone()
    }
    /// Disconnected minutes. Minutes.
    async fn disconnected_minutes(&self) -> u32 {
        self.0.disconnected_minutes
    }
}
/// One-minute event record counters and Data Store connection status. Absent measurements remain null.
pub(super) struct HealthRecordMetrics(pub(super) review_protocol::types::RecordMetrics);
/// One-minute event record counters and Data Store connection status. Absent measurements remain null.
#[Object]
impl HealthRecordMetrics {
    /// Event records created.
    async fn created(&self) -> StringNumber<u64> {
        StringNumber(self.0.created)
    }
    /// Event records created but not sent.
    async fn unsent(&self) -> StringNumber<u64> {
        StringNumber(self.0.unsent)
    }
    /// Event records that could not be created.
    async fn not_created(&self) -> StringNumber<u64> {
        StringNumber(self.0.not_created)
    }
    /// Memory used by pending records, in percent; null when not reported.
    async fn pending_memory_percent(&self) -> Option<f32> {
        self.0.pending_memory_percent.as_ref().copied()
    }
    /// Destination Data Store name; null when not reported.
    async fn giganto_name(&self) -> Option<String> {
        self.0.giganto_name.clone()
    }
    /// Whether the sensor was disconnected from its Data Store.
    async fn disconnected(&self) -> bool {
        self.0.disconnected
    }
}
/// Hourly sensor traffic, record and packet storage measurements. Absent measurements remain null.
pub(super) struct HealthSensorHour(
    pub(super) review_database::SensorHour,
    pub(super) HealthSelection,
);
/// Hourly sensor traffic, record and packet storage measurements. Absent measurements remain null.
#[Object]
impl HealthSensorHour {
    /// The hour's packet write rate in bytes per second, using only minutes with storage; null without them or their duration.
    async fn write_rate(&self) -> Option<f64> {
        self.0.storage.as_ref().and_then(|storage| {
            crate::metrics::per_second(u128::from(storage.written_bytes), storage.length)
        })
    }

    /// Minutes. Number of minutes.
    async fn minutes(&self) -> u32 {
        self.0.minutes
    }
    /// Total measured duration in nanoseconds.
    async fn length(&self) -> StringNumber<u128> {
        StringNumber(self.0.length.as_nanos())
    }
    /// Sensor operating role reported for this row.
    async fn role(&self) -> HealthSensorRole {
        self.0.role.into()
    }
    /// Input ports selected by the query; an empty list when none match.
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
                    self.1
                        .port_losses
                        .get(&value.input_port)
                        .copied()
                        .unwrap_or_else(|| {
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
                                )
                        }),
                )
            })
            .collect()
    }
    /// Channels selected by the query; an empty list when none match.
    async fn channels(&self) -> Vec<HealthChannelHour> {
        self.0
            .channels
            .iter()
            .filter(|value| self.1.channel(&value.channel))
            .map(|value| HealthChannelHour(value.clone(), self.0.role, self.0.length))
            .collect()
    }
    /// Event record delivery counters and Data Store connection status.
    async fn records(&self) -> HealthRecordHour {
        HealthRecordHour(self.0.records.clone())
    }
    /// Packet storage measurements; null for a sensor report without storage values.
    async fn storage(&self) -> Option<HealthStorageHour> {
        self.0
            .storage
            .as_ref()
            .map(|value| HealthStorageHour(value.clone(), self.1.clone()))
    }
}
/// One-minute sensor traffic, record and packet storage measurements. Absent measurements remain null.
pub(super) struct HealthSensorMetrics<'a>(
    pub(super) &'a review_protocol::types::SensorMetrics,
    pub(super) HealthSelection,
);
/// One-minute sensor traffic, record and packet storage measurements. Absent measurements remain null.
#[Object]
impl HealthSensorMetrics<'_> {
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
    /// Process start. Nanoseconds since the Unix epoch.
    async fn process_start(&self) -> StringNumber<i64> {
        StringNumber(self.0.process_start)
    }
    /// Start. Nanoseconds since the Unix epoch.
    async fn start(&self) -> StringNumber<i64> {
        StringNumber(self.0.start)
    }
    /// End. Nanoseconds since the Unix epoch.
    async fn end(&self) -> StringNumber<i64> {
        StringNumber(self.0.end)
    }
    /// Total measured duration in nanoseconds.
    async fn length(&self) -> StringNumber<u128> {
        StringNumber(self.0.length.as_nanos())
    }
    /// Monotonic age of the report in nanoseconds; independent of wall clock offset.
    async fn age(&self) -> StringNumber<u128> {
        StringNumber(self.0.age.as_nanos())
    }
    /// Sensor operating role reported for this row.
    async fn role(&self) -> HealthSensorRole {
        self.0.role.into()
    }
    /// Input ports selected by the query; an empty list when none match.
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
                    self.1
                        .port_losses
                        .get(&value.input_port)
                        .copied()
                        .unwrap_or_else(|| {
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
                                )
                        }),
                )
            })
            .collect()
    }
    /// Channels selected by the query; an empty list when none match.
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
    /// Event record delivery counters and Data Store connection status.
    async fn records(&self) -> HealthRecordMetrics {
        HealthRecordMetrics(self.0.records.clone())
    }
    /// Packet storage measurements; null for a sensor report without storage values.
    async fn storage(&self) -> Option<HealthStorageMetrics> {
        self.0
            .storage
            .as_ref()
            .map(|value| HealthStorageMetrics(value.clone(), self.1.clone()))
    }
}
/// A received sensor report and server receipt time. Absent measurements remain null.
pub(super) struct HealthSensorMinute(
    pub(super) review_database::SensorMinute,
    pub(super) HealthSelection,
);
/// A received sensor report and server receipt time. Absent measurements remain null.
#[Object]
impl HealthSensorMinute {
    /// Time this server received the report, in nanoseconds since the Unix epoch.
    async fn received(&self) -> StringNumber<i64> {
        StringNumber(self.0.received)
    }
    /// Measurements carried by this sensor report.
    async fn metrics(&self) -> HealthSensorMetrics<'_> {
        HealthSensorMetrics(&self.0.metrics, self.1.clone())
    }
}
/// Hourly packet volume measurements and stored usage statistics. Absent measurements remain null.
pub(super) struct HealthStorageHour(
    pub(super) review_database::StorageHour,
    pub(super) HealthSelection,
);
/// Hourly packet volume measurements and stored usage statistics. Absent measurements remain null.
#[Object]
impl HealthStorageHour {
    /// Minutes. Number of minutes.
    async fn minutes(&self) -> u32 {
        self.0.minutes
    }
    /// Total measured duration in nanoseconds.
    async fn length(&self) -> StringNumber<u128> {
        StringNumber(self.0.length.as_nanos())
    }
    /// Written bytes. Bytes.
    async fn written_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.written_bytes)
    }
    /// Stored mean and maximum usage in percent; null when usage was not measured.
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
    /// Mount point of the file system.
    async fn path(&self) -> String {
        self.0.path.clone()
    }
    /// File system device number; null when not reported. It may change after a restart.
    async fn device(&self) -> Option<StringNumber<u64>> {
        self.0.device.as_ref().map(|value| StringNumber(*value))
    }
    /// Total bytes. Bytes. Null when not reported.
    async fn total_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Used bytes. Bytes. Null when not reported.
    async fn used_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.used_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// Packet bytes. Bytes. Null when not reported.
    async fn packet_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .packet_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Expired file bytes. Bytes. Null when not reported.
    async fn expired_file_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .expired_file_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Held bytes. Bytes. Null when not reported.
    async fn held_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.held_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// Configured packet retention period, in hours.
    async fn retention_hours(&self) -> u32 {
        self.0.retention_hours
    }
    /// Time packet storage first began, in Unix nanoseconds; null when not reported.
    async fn first_stored(&self) -> Option<StringNumber<i64>> {
        self.0
            .first_stored
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Timestamp of the oldest retained packet, in Unix nanoseconds; null when not reported.
    async fn oldest_packet(&self) -> Option<StringNumber<i64>> {
        self.0
            .oldest_packet
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Last deletion before the retention period elapsed, in Unix nanoseconds; null if none was reported.
    async fn last_early_deletion(&self) -> Option<StringNumber<i64>> {
        self.0
            .last_early_deletion
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Channels selected by the query; an empty list when none match.
    async fn channels(&self) -> Vec<HealthChannelStorage> {
        self.0
            .channels
            .iter()
            .filter(|value| self.1.channel(&value.channel))
            .map(|value| HealthChannelStorage(value.clone()))
            .collect()
    }
    /// Packet bytes whose channel could not be identified; null when not reported.
    async fn unknown_channel_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .unknown_channel_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
}
/// One-minute packet volume measurements. Absent measurements remain null.
pub(super) struct HealthStorageMetrics(
    pub(super) review_protocol::types::StorageMetrics,
    pub(super) HealthSelection,
);
/// One-minute packet volume measurements. Absent measurements remain null.
#[Object]
impl HealthStorageMetrics {
    /// Packet volume usage in percent; null if either size is absent or total size is zero.
    async fn usage(&self) -> Option<f64> {
        crate::metrics::usage(self.0.used_bytes, self.0.total_bytes)
    }

    /// Mount point of the file system.
    async fn path(&self) -> String {
        self.0.path.clone()
    }
    /// File system device number; null when not reported. It may change after a restart.
    async fn device(&self) -> Option<StringNumber<u64>> {
        self.0.device.as_ref().map(|value| StringNumber(*value))
    }
    /// Total bytes. Bytes. Null when not reported.
    async fn total_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .total_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Used bytes. Bytes. Null when not reported.
    async fn used_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.used_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// Packet bytes. Bytes. Null when not reported.
    async fn packet_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .packet_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Expired file bytes. Bytes. Null when not reported.
    async fn expired_file_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .expired_file_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Held bytes. Bytes. Null when not reported.
    async fn held_bytes(&self) -> Option<StringNumber<u64>> {
        self.0.held_bytes.as_ref().map(|value| StringNumber(*value))
    }
    /// Written bytes. Bytes.
    async fn written_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.written_bytes)
    }
    /// Configured packet retention period, in hours.
    async fn retention_hours(&self) -> u32 {
        self.0.retention_hours
    }
    /// Time packet storage first began, in Unix nanoseconds; null when not reported.
    async fn first_stored(&self) -> Option<StringNumber<i64>> {
        self.0
            .first_stored
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Timestamp of the oldest retained packet, in Unix nanoseconds; null when not reported.
    async fn oldest_packet(&self) -> Option<StringNumber<i64>> {
        self.0
            .oldest_packet
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Last deletion before the retention period elapsed, in Unix nanoseconds; null if none was reported.
    async fn last_early_deletion(&self) -> Option<StringNumber<i64>> {
        self.0
            .last_early_deletion
            .as_ref()
            .map(|value| StringNumber(*value))
    }
    /// Channels selected by the query; an empty list when none match.
    async fn channels(&self) -> Vec<HealthChannelStorage> {
        self.0
            .channels
            .iter()
            .filter(|value| self.1.channel(&value.channel))
            .map(|value| HealthChannelStorage(value.clone()))
            .collect()
    }
    /// Packet bytes whose channel could not be identified; null when not reported.
    async fn unknown_channel_bytes(&self) -> Option<StringNumber<u64>> {
        self.0
            .unknown_channel_bytes
            .as_ref()
            .map(|value| StringNumber(*value))
    }
}

/// Latest row identity and a shared, lazily resolved recent rate projection.
#[derive(Clone)]
pub(super) struct LatestSensor {
    pub(super) source: review_database::MetricSource,
    pub(super) customer: Option<u32>,
    pub(super) end: i64,
    pub(super) received: i64,
    pub(super) rates: std::sync::Arc<tokio::sync::OnceCell<super::health_cache::RateProjection>>,
}
impl LatestSensor {
    pub(super) async fn rates(
        &self,
        ctx: &async_graphql::Context<'_>,
    ) -> async_graphql::Result<&super::health_cache::RateProjection> {
        self.rates
            .get_or_try_init(|| {
                super::health_cache::rates(
                    ctx,
                    &self.source,
                    self.customer,
                    self.end,
                    self.received,
                    false,
                )
            })
            .await
    }
}

/// Output filters and port losses computed before unselected channels are discarded.
#[derive(Clone, Default)]
pub(super) struct HealthSelection {
    pub(super) latest: Option<LatestSensor>,
    pub(super) port_losses: std::collections::HashMap<String, crate::metrics::PacketLoss>,
    pub(super) ports: Option<Vec<String>>,
    pub(super) channels: Option<Vec<review_protocol::types::PacketChannel>>,
}
impl HealthSelection {
    pub(super) fn trim_minute(&mut self, sensor: &mut review_database::SensorMinute) {
        self.record_losses(
            sensor.metrics.role,
            sensor.metrics.channels.iter().map(|c| {
                (
                    c.channel.input_port.as_str(),
                    c.storing,
                    c.stored_packets,
                    c.not_stored_packets,
                    c.ring_dropped,
                )
            }),
        );
        sensor.metrics.channels.retain(|c| self.channel(&c.channel));
        sensor.metrics.channels.shrink_to_fit();
        sensor.metrics.ports.retain(|p| self.port(&p.input_port));
        if let Some(storage) = &mut sensor.metrics.storage {
            storage.channels.retain(|c| self.channel(&c.channel));
            storage.channels.shrink_to_fit();
        }
    }
    pub(super) fn trim_hour(&mut self, sensor: &mut review_database::SensorHour) {
        self.record_losses(
            sensor.role,
            sensor.channels.iter().map(|c| {
                (
                    c.channel.input_port.as_str(),
                    c.storing,
                    c.stored_packets,
                    c.not_stored_packets,
                    c.ring_dropped,
                )
            }),
        );
        sensor.channels.retain(|c| self.channel(&c.channel));
        sensor.channels.shrink_to_fit();
        sensor.ports.retain(|p| self.port(&p.input_port));
        if let Some(storage) = &mut sensor.storage {
            storage.channels.retain(|c| self.channel(&c.channel));
            storage.channels.shrink_to_fit();
        }
    }
    fn record_losses<'a>(
        &mut self,
        role: review_protocol::types::SensorRole,
        channels: impl Iterator<Item = (&'a str, bool, u64, u64, u64)>,
    ) {
        self.port_losses.clear();
        for (port, storing, stored, lost, ring) in channels {
            let loss = crate::metrics::storage_loss(role, storing, stored, lost, ring);
            let sum = self
                .port_losses
                .entry(port.to_owned())
                .or_insert(crate::metrics::PacketLoss { lost: 0, total: 0 });
            sum.lost += loss.lost;
            sum.total += loss.total;
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_channel_selection_releases_payload_but_keeps_port_loss() {
        let mut minute = crate::graphql::health_api_tests::sensor_minute("Storage", true);
        let mut selection = HealthSelection {
            channels: Some(Vec::new()),
            ..Default::default()
        };
        let mut hour: review_database::SensorHour = serde_json::from_value(serde_json::json!({
            "minutes":1,"length":minute.metrics.length,"role":"Storage","ports":[],
            "channels":minute.metrics.channels,"records":{"created":0,"unsent":0,"not_created":0,
            "pending_memory_percent":null,"giganto_name":null,"disconnected_minutes":0},"storage":null
        })).unwrap();
        selection.trim_hour(&mut hour);
        assert_eq!(hour.channels.capacity(), 0);
        assert_eq!(selection.port_losses.get("p").unwrap().lost, 7);
        selection.trim_minute(&mut minute);
        assert_eq!(minute.metrics.channels.capacity(), 0);
        assert_eq!(
            minute.metrics.storage.as_ref().unwrap().channels.capacity(),
            0
        );
        assert_eq!(selection.port_losses.get("p").unwrap().lost, 7);
    }
}
