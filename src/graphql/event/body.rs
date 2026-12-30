//! The GraphQL types of raw event bodies, one per review-protocol
//! `RawEventBody` variant, each exposing every field of its body struct.
//!
//! An integer type wider than a signed 32-bit integer is a `StringNumber`,
//! so that every value keeps its full range. A time is one too, except the
//! `time` of an FTP command, the `times` of an LDAP body and the `minute` of an
//! endpoint verdict, which are `DateTime`.
//!
//! The types tied to the host header of a Clumit Endpoint record start with
//! `SentaEndpoint`. In them, a UUID is a lowercase hyphenated string, and a
//! process key and a byte log value are lowercase hexadecimal characters.

use async_graphql::{Object, SimpleObject, StringNumber, Union};
use review_protocol::types::{self as protocol, raw_event};

use crate::graphql::{hex, timestamp::Timestamp};

/// The body of the raw event a detection event is about.
#[derive(Union)]
pub(super) enum RawEventBody<'a> {
    Conn(ConnBody<'a>),
    Dns(DnsBody<'a>),
    Http(HttpBody<'a>),
    Rdp(RdpBody<'a>),
    Smtp(SmtpBody<'a>),
    Ntlm(NtlmBody<'a>),
    Kerberos(KerberosBody<'a>),
    Ssh(SshBody<'a>),
    DceRpc(DceRpcBody<'a>),
    Ftp(FtpBody<'a>),
    Mqtt(MqttBody<'a>),
    Ldap(LdapBody<'a>),
    Tls(TlsBody<'a>),
    Smb(SmbBody<'a>),
    Nfs(NfsBody<'a>),
    Bootp(BootpBody<'a>),
    Dhcp(DhcpBody<'a>),
    Radius(RadiusBody<'a>),
    MalformedDns(MalformedDnsBody<'a>),
    Icmp(IcmpBody<'a>),
    ProcessCreate(ProcessCreateBody<'a>),
    FileCreateTime(FileCreateTimeBody<'a>),
    NetworkConnect(NetworkConnectBody<'a>),
    ProcessTerminate(ProcessTerminateBody<'a>),
    ImageLoad(ImageLoadBody<'a>),
    FileCreate(FileCreateBody<'a>),
    RegistryValueSet(RegistryValueSetBody<'a>),
    RegistryKeyRename(RegistryKeyRenameBody<'a>),
    FileCreateStreamHash(FileCreateStreamHashBody<'a>),
    PipeEvent(PipeEventBody<'a>),
    DnsQuery(DnsQueryBody<'a>),
    FileDelete(FileDeleteBody<'a>),
    ProcessTamper(ProcessTamperBody<'a>),
    FileDeleteDetected(FileDeleteDetectedBody<'a>),
    Netflow5(Netflow5Body<'a>),
    Netflow9(Netflow9Body<'a>),
    DriverLoad(DriverLoadBody<'a>),
    CreateRemoteThread(CreateRemoteThreadBody<'a>),
    RawAccessRead(RawAccessReadBody<'a>),
    ProcessAccess(ProcessAccessBody<'a>),
    RegistryObjectAddDel(RegistryObjectAddDelBody<'a>),
    WindowsEventLog(WindowsEventLogBody<'a>),
    Journald(JournaldBody<'a>),
    Auditd(AuditdBody<'a>),
    Arp(ArpBody<'a>),
    SysmonServiceStateChange(SysmonServiceStateChangeBody<'a>),
    SysmonConfigChange(SysmonConfigChangeBody<'a>),
    SysmonError(SysmonErrorBody<'a>),
    Amsi(AmsiBody<'a>),
    Etw(EtwBody<'a>),
    EndpointVerdict(EndpointVerdictBody<'a>),
    MacosProcessExec(MacosProcessExecBody<'a>),
    MacosProcessExit(MacosProcessExitBody<'a>),
    MacosFile(MacosFileBody<'a>),
    MacosNetwork(MacosNetworkBody<'a>),
    MacosEvent(MacosEventBody<'a>),
}

impl<'a> From<&'a protocol::RawEventBody> for RawEventBody<'a> {
    fn from(body: &'a protocol::RawEventBody) -> Self {
        // No wildcard arm: a body added to review-protocol must be mapped.
        match body {
            protocol::RawEventBody::Conn(body) => Self::Conn(ConnBody(body)),
            protocol::RawEventBody::Dns(body) => Self::Dns(DnsBody(body)),
            protocol::RawEventBody::Http(body) => Self::Http(HttpBody(body)),
            protocol::RawEventBody::Rdp(body) => Self::Rdp(RdpBody(body)),
            protocol::RawEventBody::Smtp(body) => Self::Smtp(SmtpBody(body)),
            protocol::RawEventBody::Ntlm(body) => Self::Ntlm(NtlmBody(body)),
            protocol::RawEventBody::Kerberos(body) => Self::Kerberos(KerberosBody(body)),
            protocol::RawEventBody::Ssh(body) => Self::Ssh(SshBody(body)),
            protocol::RawEventBody::DceRpc(body) => Self::DceRpc(DceRpcBody(body)),
            protocol::RawEventBody::Ftp(body) => Self::Ftp(FtpBody(body)),
            protocol::RawEventBody::Mqtt(body) => Self::Mqtt(MqttBody(body)),
            protocol::RawEventBody::Ldap(body) => Self::Ldap(LdapBody(body)),
            protocol::RawEventBody::Tls(body) => Self::Tls(TlsBody(body)),
            protocol::RawEventBody::Smb(body) => Self::Smb(SmbBody(body)),
            protocol::RawEventBody::Nfs(body) => Self::Nfs(NfsBody(body)),
            protocol::RawEventBody::Bootp(body) => Self::Bootp(BootpBody(body)),
            protocol::RawEventBody::Dhcp(body) => Self::Dhcp(DhcpBody(body)),
            protocol::RawEventBody::Radius(body) => Self::Radius(RadiusBody(body)),
            protocol::RawEventBody::MalformedDns(body) => {
                Self::MalformedDns(MalformedDnsBody(body))
            }
            protocol::RawEventBody::Icmp(body) => Self::Icmp(IcmpBody(body)),
            protocol::RawEventBody::ProcessCreate(body) => {
                Self::ProcessCreate(ProcessCreateBody(body))
            }
            protocol::RawEventBody::FileCreateTime(body) => {
                Self::FileCreateTime(FileCreateTimeBody(body))
            }
            protocol::RawEventBody::NetworkConnect(body) => {
                Self::NetworkConnect(NetworkConnectBody(body))
            }
            protocol::RawEventBody::ProcessTerminate(body) => {
                Self::ProcessTerminate(ProcessTerminateBody(body))
            }
            protocol::RawEventBody::ImageLoad(body) => Self::ImageLoad(ImageLoadBody(body)),
            protocol::RawEventBody::FileCreate(body) => Self::FileCreate(FileCreateBody(body)),
            protocol::RawEventBody::RegistryValueSet(body) => {
                Self::RegistryValueSet(RegistryValueSetBody(body))
            }
            protocol::RawEventBody::RegistryKeyRename(body) => {
                Self::RegistryKeyRename(RegistryKeyRenameBody(body))
            }
            protocol::RawEventBody::FileCreateStreamHash(body) => {
                Self::FileCreateStreamHash(FileCreateStreamHashBody(body))
            }
            protocol::RawEventBody::PipeEvent(body) => Self::PipeEvent(PipeEventBody(body)),
            protocol::RawEventBody::DnsQuery(body) => Self::DnsQuery(DnsQueryBody(body)),
            protocol::RawEventBody::FileDelete(body) => Self::FileDelete(FileDeleteBody(body)),
            protocol::RawEventBody::ProcessTamper(body) => {
                Self::ProcessTamper(ProcessTamperBody(body))
            }
            protocol::RawEventBody::FileDeleteDetected(body) => {
                Self::FileDeleteDetected(FileDeleteDetectedBody(body))
            }
            protocol::RawEventBody::Netflow5(body) => Self::Netflow5(Netflow5Body(body)),
            protocol::RawEventBody::Netflow9(body) => Self::Netflow9(Netflow9Body(body)),
            protocol::RawEventBody::DriverLoad(body) => Self::DriverLoad(DriverLoadBody(body)),
            protocol::RawEventBody::CreateRemoteThread(body) => {
                Self::CreateRemoteThread(CreateRemoteThreadBody(body))
            }
            protocol::RawEventBody::RawAccessRead(body) => {
                Self::RawAccessRead(RawAccessReadBody(body))
            }
            protocol::RawEventBody::ProcessAccess(body) => {
                Self::ProcessAccess(ProcessAccessBody(body))
            }
            protocol::RawEventBody::RegistryObjectAddDel(body) => {
                Self::RegistryObjectAddDel(RegistryObjectAddDelBody(body))
            }
            protocol::RawEventBody::WindowsEventLog(body) => {
                Self::WindowsEventLog(WindowsEventLogBody(body))
            }
            protocol::RawEventBody::Journald(body) => Self::Journald(JournaldBody(body)),
            protocol::RawEventBody::Auditd(body) => Self::Auditd(AuditdBody(body)),
            protocol::RawEventBody::Arp(body) => Self::Arp(ArpBody(body)),
            protocol::RawEventBody::SysmonServiceStateChange(body) => {
                Self::SysmonServiceStateChange(SysmonServiceStateChangeBody(body))
            }
            protocol::RawEventBody::SysmonConfigChange(body) => {
                Self::SysmonConfigChange(SysmonConfigChangeBody(body))
            }
            protocol::RawEventBody::SysmonError(body) => Self::SysmonError(SysmonErrorBody(body)),
            protocol::RawEventBody::Amsi(body) => Self::Amsi(AmsiBody(body)),
            protocol::RawEventBody::Etw(body) => Self::Etw(EtwBody(body)),
            protocol::RawEventBody::MacosProcessExec(body) => {
                Self::MacosProcessExec(MacosProcessExecBody(body))
            }
            protocol::RawEventBody::MacosProcessExit(body) => {
                Self::MacosProcessExit(MacosProcessExitBody(body))
            }
            protocol::RawEventBody::MacosFile(body) => Self::MacosFile(MacosFileBody(body)),
            protocol::RawEventBody::MacosNetwork(body) => {
                Self::MacosNetwork(MacosNetworkBody(body))
            }
            protocol::RawEventBody::MacosEvent(body) => Self::MacosEvent(MacosEventBody(body)),
            protocol::RawEventBody::EndpointVerdict(body) => {
                Self::EndpointVerdict(EndpointVerdictBody(body))
            }
        }
    }
}

/// The evidence record an endpoint verdict carries, as the body of a raw
/// event of the record's kind.
#[derive(Union)]
pub(super) enum EndpointVerdictRecord<'a> {
    ProcessCreate(ProcessCreateBody<'a>),
    FileCreateTime(FileCreateTimeBody<'a>),
    NetworkConnect(NetworkConnectBody<'a>),
    ProcessTerminate(ProcessTerminateBody<'a>),
    DriverLoad(DriverLoadBody<'a>),
    ImageLoad(ImageLoadBody<'a>),
    CreateRemoteThread(CreateRemoteThreadBody<'a>),
    RawAccessRead(RawAccessReadBody<'a>),
    ProcessAccess(ProcessAccessBody<'a>),
    FileCreate(FileCreateBody<'a>),
    RegistryObjectAddDel(RegistryObjectAddDelBody<'a>),
    RegistryValueSet(RegistryValueSetBody<'a>),
    RegistryKeyRename(RegistryKeyRenameBody<'a>),
    FileCreateStreamHash(FileCreateStreamHashBody<'a>),
    PipeEvent(PipeEventBody<'a>),
    DnsQuery(DnsQueryBody<'a>),
    FileDelete(FileDeleteBody<'a>),
    ProcessTamper(ProcessTamperBody<'a>),
    FileDeleteDetected(FileDeleteDetectedBody<'a>),
    SysmonServiceStateChange(SysmonServiceStateChangeBody<'a>),
    SysmonConfigChange(SysmonConfigChangeBody<'a>),
    SysmonError(SysmonErrorBody<'a>),
    WindowsEventLog(WindowsEventLogBody<'a>),
    Journald(JournaldBody<'a>),
    Auditd(AuditdBody<'a>),
    Amsi(AmsiBody<'a>),
}

impl<'a> From<&'a raw_event::EndpointVerdictRecord> for EndpointVerdictRecord<'a> {
    fn from(record: &'a raw_event::EndpointVerdictRecord) -> Self {
        use raw_event::EndpointVerdictRecord as Record;

        // No wildcard arm: a record kind added to review-protocol must be
        // mapped.
        match record {
            Record::ProcessCreate(body) => Self::ProcessCreate(ProcessCreateBody(body)),
            Record::FileCreateTime(body) => Self::FileCreateTime(FileCreateTimeBody(body)),
            Record::NetworkConnect(body) => Self::NetworkConnect(NetworkConnectBody(body)),
            Record::ProcessTerminate(body) => Self::ProcessTerminate(ProcessTerminateBody(body)),
            Record::DriverLoad(body) => Self::DriverLoad(DriverLoadBody(body)),
            Record::ImageLoad(body) => Self::ImageLoad(ImageLoadBody(body)),
            Record::CreateRemoteThread(body) => {
                Self::CreateRemoteThread(CreateRemoteThreadBody(body))
            }
            Record::RawAccessRead(body) => Self::RawAccessRead(RawAccessReadBody(body)),
            Record::ProcessAccess(body) => Self::ProcessAccess(ProcessAccessBody(body)),
            Record::FileCreate(body) => Self::FileCreate(FileCreateBody(body)),
            Record::RegistryObjectAddDel(body) => {
                Self::RegistryObjectAddDel(RegistryObjectAddDelBody(body))
            }
            Record::RegistryValueSet(body) => Self::RegistryValueSet(RegistryValueSetBody(body)),
            Record::RegistryKeyRename(body) => Self::RegistryKeyRename(RegistryKeyRenameBody(body)),
            Record::FileCreateStreamHash(body) => {
                Self::FileCreateStreamHash(FileCreateStreamHashBody(body))
            }
            Record::PipeEvent(body) => Self::PipeEvent(PipeEventBody(body)),
            Record::DnsQuery(body) => Self::DnsQuery(DnsQueryBody(body)),
            Record::FileDelete(body) => Self::FileDelete(FileDeleteBody(body)),
            Record::ProcessTamper(body) => Self::ProcessTamper(ProcessTamperBody(body)),
            Record::FileDeleteDetected(body) => {
                Self::FileDeleteDetected(FileDeleteDetectedBody(body))
            }
            Record::SysmonServiceStateChange(body) => {
                Self::SysmonServiceStateChange(SysmonServiceStateChangeBody(body))
            }
            Record::SysmonConfigChange(body) => {
                Self::SysmonConfigChange(SysmonConfigChangeBody(body))
            }
            Record::SysmonError(body) => Self::SysmonError(SysmonErrorBody(body)),
            Record::WindowsEventLog(body) => Self::WindowsEventLog(WindowsEventLogBody(body)),
            Record::Journald(body) => Self::Journald(JournaldBody(body)),
            Record::Auditd(body) => Self::Auditd(AuditdBody(body)),
            Record::Amsi(body) => Self::Amsi(AmsiBody(body)),
        }
    }
}

/// The `EndpointVerdict` raw event body: a rule verdict Clumit Endpoint
/// evaluated, or a per-minute summary of the verdicts it dropped.
///
/// A summary has no `rule`, `matchedKind`, `valueTruncated`, `dedupKey` or
/// `action`, and is the only form with a `minute` and `dropped` counts.
pub(super) struct EndpointVerdictBody<'a>(&'a raw_event::EndpointVerdict);

#[Object]
impl EndpointVerdictBody<'_> {
    /// The id of the verdict, a lowercase hyphenated UUID.
    async fn verdict_id(&self) -> String {
        self.0.verdict_id.hyphenated().to_string()
    }

    /// Why the verdict was sent: `not_sent`, `fields_excluded`,
    /// `fields_changed`, `summary`, or another value as received.
    async fn reason(&self) -> String {
        self.0.reason.to_string()
    }

    /// The SHA-256 of the rule pack, as 64 lowercase hexadecimal characters.
    async fn pack_sha256(&self) -> &str {
        &self.0.pack_sha256
    }

    /// The version of the signed document pointing at the pack.
    async fn pack_version(&self) -> StringNumber<u64> {
        StringNumber(self.0.pack_version)
    }

    /// The signature rule revision the pack was built from.
    async fn hog_revision(&self) -> StringNumber<u64> {
        StringNumber(self.0.hog_revision)
    }

    /// The matching rule; null only in a summary.
    async fn rule(&self) -> Option<EndpointVerdictRule<'_>> {
        self.0.rule.as_ref().map(EndpointVerdictRule)
    }

    /// The senta kind number of the evidence record; null only in a summary.
    async fn matched_kind(&self) -> Option<u16> {
        self.0.matched_kind
    }

    /// The names of the matching fields, without their values.
    async fn matched_fields(&self) -> &[String] {
        &self.0.matched_fields
    }

    /// Whether a matched value hit the endpoint's length limit; null only in
    /// a summary.
    async fn value_truncated(&self) -> Option<bool> {
        self.0.value_truncated
    }

    /// The endpoint's repetition key, as lowercase hexadecimal characters;
    /// null only in a summary.
    async fn dedup_key(&self) -> Option<String> {
        self.0.dedup_key.as_deref().map(hex)
    }

    /// The process GUID of the evidence, when available.
    async fn process_guid(&self) -> Option<&str> {
        self.0.process_guid.as_deref()
    }

    /// The parent process GUID of the evidence, when available.
    async fn parent_process_guid(&self) -> Option<&str> {
        self.0.parent_process_guid.as_deref()
    }

    /// The image of the evidence, when available.
    async fn image(&self) -> Option<&str> {
        self.0.image.as_deref()
    }

    /// The target file name of the evidence, when available.
    async fn target_filename(&self) -> Option<&str> {
        self.0.target_filename.as_deref()
    }

    /// The SHA-256 of the evidence, as 64 lowercase hexadecimal characters,
    /// when available.
    async fn sha256(&self) -> Option<&str> {
        self.0.sha256.as_deref()
    }

    /// The event log record id of the evidence, when available.
    async fn event_record_id(&self) -> Option<StringNumber<u64>> {
        self.0.event_record_id.map(StringNumber)
    }

    /// The evidence record, as the body of a raw event of its kind; present
    /// only for a `not_sent` verdict whose endpoint supplied it.
    async fn record(&self) -> Option<EndpointVerdictRecord<'_>> {
        self.0.record.as_ref().map(EndpointVerdictRecord::from)
    }

    /// Whether the evidence record was truncated; present exactly when
    /// `record` is.
    async fn record_truncated(&self) -> Option<bool> {
        self.0.record_truncated
    }

    /// The action the endpoint took: `none`, or another value as received;
    /// null only in a summary.
    async fn action(&self) -> Option<String> {
        self.0.action.as_ref().map(ToString::to_string)
    }

    /// The start of the summarized minute; present only in a summary.
    async fn minute(&self) -> async_graphql::Result<Option<Timestamp>> {
        self.0.minute.map(timestamp).transpose()
    }

    /// The number of dropped verdicts per rule; non-empty only in a summary.
    async fn dropped(&self) -> Vec<EndpointVerdictDroppedCount<'_>> {
        self.0
            .dropped
            .iter()
            .map(EndpointVerdictDroppedCount)
            .collect()
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The rule an endpoint verdict matched, its strings as received.
pub(super) struct EndpointVerdictRule<'a>(&'a raw_event::EndpointVerdictRule);

#[Object]
impl EndpointVerdictRule<'_> {
    /// The rule's source, such as `sigma_hq` or `sigma_hq_emerging`.
    async fn source(&self) -> &str {
        &self.0.source
    }

    /// The rule's id within its source.
    async fn source_rule_id(&self) -> &str {
        &self.0.source_rule_id
    }

    /// The version of the source rule.
    async fn source_version(&self) -> &str {
        &self.0.source_version
    }

    async fn title(&self) -> &str {
        &self.0.title
    }

    /// The severity, such as `informational`, `low`, `medium`, `high` or
    /// `critical`.
    async fn severity(&self) -> &str {
        &self.0.severity
    }

    async fn author(&self) -> Option<&str> {
        self.0.author.as_deref()
    }

    async fn license(&self) -> Option<&str> {
        self.0.license.as_deref()
    }

    async fn techniques(&self) -> &[String] {
        &self.0.techniques
    }

    async fn tactics(&self) -> &[String] {
        &self.0.tactics
    }
}

/// The number of verdicts of one rule an endpoint dropped in a summarized
/// minute.
pub(super) struct EndpointVerdictDroppedCount<'a>(&'a raw_event::DroppedVerdicts);

#[Object]
impl EndpointVerdictDroppedCount<'_> {
    /// The rule's source, as received.
    async fn source(&self) -> &str {
        &self.0.source
    }

    /// The rule's id within its source.
    async fn source_rule_id(&self) -> &str {
        &self.0.source_rule_id
    }

    async fn count(&self) -> StringNumber<u64> {
        StringNumber(self.0.count)
    }
}

/// The point where the traffic of a network raw event was captured, and its
/// original VLAN. Its fields are flattened into each network body.
struct CaptureOrigin<'a>(&'a raw_event::CaptureOrigin);

#[Object]
impl CaptureOrigin<'_> {
    /// The device name of the sensor's input port, such as `0000:3b:00.0`.
    /// Empty when there is none.
    async fn input_port(&self) -> &str {
        &self.0.input_port
    }

    /// The ID of the outermost VLAN tag when the sensor reads it as a channel
    /// tag, else null.
    async fn channel_vlan(&self) -> Option<u16> {
        self.0.channel_vlan
    }

    /// The VLAN ID of the original network. Null when untagged.
    async fn vlan(&self) -> Option<u16> {
        self.0.vlan
    }
}

/// The `Conn` raw event body.
pub(super) struct ConnBody<'a>(&'a raw_event::Conn);

#[Object]
impl ConnBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn conn_state(&self) -> &str {
        &self.0.conn_state
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn service(&self) -> &str {
        &self.0.service
    }

    async fn orig_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_bytes)
    }

    async fn resp_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_bytes)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    /// Whether this TCP record continues an earlier record of the same
    /// connection that the idle timer closed. False when unknown.
    async fn continued(&self) -> bool {
        self.0.continued
    }

    /// The bytes from the originator that the sensor did not see, 0 when
    /// unknown. For TCP, `origBytes` includes them.
    async fn orig_missed_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_missed_bytes)
    }

    /// The bytes from the responder that the sensor did not see, 0 when
    /// unknown. For TCP, `respBytes` includes them.
    async fn resp_missed_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_missed_bytes)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Dns` raw event body.
pub(super) struct DnsBody<'a>(&'a raw_event::Dns);

#[Object]
impl DnsBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn query(&self) -> &str {
        &self.0.query
    }

    async fn trans_id(&self) -> u16 {
        self.0.trans_id
    }

    async fn rtt(&self) -> StringNumber<i64> {
        StringNumber(self.0.rtt)
    }

    async fn qclass(&self) -> u16 {
        self.0.qclass
    }

    async fn qtype(&self) -> u16 {
        self.0.qtype
    }

    async fn rcode(&self) -> u16 {
        self.0.rcode
    }

    async fn aa_flag(&self) -> bool {
        self.0.aa_flag
    }

    async fn tc_flag(&self) -> bool {
        self.0.tc_flag
    }

    async fn rd_flag(&self) -> bool {
        self.0.rd_flag
    }

    async fn ra_flag(&self) -> bool {
        self.0.ra_flag
    }

    /// The authenticated data (AD) header flag.
    async fn ad_flag(&self) -> bool {
        self.0.ad_flag
    }

    /// The checking disabled (CD) header flag.
    async fn cd_flag(&self) -> bool {
        self.0.cd_flag
    }

    /// The resource records in the DNS answer section, in wire order.
    async fn answers(&self) -> Vec<DnsResourceRecord<'_>> {
        self.0.answers.iter().map(DnsResourceRecord).collect()
    }

    /// The resource records in the DNS authority section, in wire order.
    async fn authorities(&self) -> Vec<DnsResourceRecord<'_>> {
        self.0.authorities.iter().map(DnsResourceRecord).collect()
    }

    /// The resource records in the DNS additional section, in wire order, excluding OPT.
    async fn additionals(&self) -> Vec<DnsResourceRecord<'_>> {
        self.0.additionals.iter().map(DnsResourceRecord).collect()
    }

    /// The EDNS OPT pseudo-record, carried here and never in `additionals`.
    async fn edns(&self) -> Option<DnsEdns<'_>> {
        self.0.edns.as_ref().map(DnsEdns)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// A DNS resource record with its owner, metadata and value as text.
struct DnsResourceRecord<'a>(&'a raw_event::DnsResourceRecord);

#[Object]
impl DnsResourceRecord<'_> {
    /// The owner name.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// The resource record type code.
    async fn rtype(&self) -> u16 {
        self.0.rtype
    }

    /// The resource record class code.
    async fn class(&self) -> u16 {
        self.0.class
    }

    /// The time to live in seconds.
    async fn ttl(&self) -> StringNumber<u32> {
        StringNumber(self.0.ttl)
    }

    /// The record value as text, formatted by review-protocol's `DnsRecordData` Display.
    async fn data(&self) -> String {
        self.0.data.to_string()
    }
}

/// EDNS metadata from an OPT pseudo-record.
struct DnsEdns<'a>(&'a raw_event::DnsEdns);

#[Object]
impl DnsEdns<'_> {
    /// The advertised UDP payload size in bytes.
    async fn udp_payload_size(&self) -> u16 {
        self.0.udp_payload_size
    }

    /// The extended response code.
    async fn extended_rcode(&self) -> u8 {
        self.0.extended_rcode
    }

    /// The EDNS version.
    async fn version(&self) -> u8 {
        self.0.version
    }

    /// The DNSSEC OK (DO) flag.
    async fn dnssec_ok(&self) -> bool {
        self.0.dnssec_ok
    }

    /// The EDNS options in wire order.
    async fn options(&self) -> Vec<DnsEdnsOption<'_>> {
        self.0.options.iter().map(DnsEdnsOption).collect()
    }
}

/// An EDNS option's code and raw payload.
struct DnsEdnsOption<'a>(&'a raw_event::DnsEdnsOption);

#[Object]
impl DnsEdnsOption<'_> {
    /// The option code.
    async fn code(&self) -> u16 {
        self.0.code
    }

    /// The raw option bytes as integers.
    async fn data(&self) -> &[u8] {
        &self.0.data
    }
}

/// The `Http` raw event body.
pub(super) struct HttpBody<'a>(&'a raw_event::Http);

#[Object]
impl HttpBody<'_> {
    async fn request_header_names(&self) -> &[String] {
        &self.0.request_header_names
    }

    async fn accept(&self) -> &str {
        &self.0.accept
    }

    async fn connection(&self) -> &str {
        &self.0.connection
    }

    async fn accept_encoding(&self) -> &str {
        &self.0.accept_encoding
    }

    async fn accept_language(&self) -> &str {
        &self.0.accept_language
    }

    async fn pragma(&self) -> &str {
        &self.0.pragma
    }

    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn method(&self) -> &str {
        &self.0.method
    }

    async fn host(&self) -> &str {
        &self.0.host
    }

    async fn uri(&self) -> &str {
        &self.0.uri
    }

    async fn referer(&self) -> &str {
        &self.0.referer
    }

    async fn version(&self) -> &str {
        &self.0.version
    }

    async fn user_agent(&self) -> &str {
        &self.0.user_agent
    }

    async fn request_len(&self) -> StringNumber<usize> {
        StringNumber(self.0.request_len)
    }

    async fn response_len(&self) -> StringNumber<usize> {
        StringNumber(self.0.response_len)
    }

    async fn status_code(&self) -> u16 {
        self.0.status_code
    }

    async fn status_msg(&self) -> &str {
        &self.0.status_msg
    }

    async fn username(&self) -> &str {
        &self.0.username
    }

    async fn password(&self) -> &str {
        &self.0.password
    }

    async fn cookie(&self) -> &str {
        &self.0.cookie
    }

    async fn content_encoding(&self) -> &str {
        &self.0.content_encoding
    }

    async fn content_type(&self) -> &str {
        &self.0.content_type
    }

    async fn cache_control(&self) -> &str {
        &self.0.cache_control
    }

    async fn filenames(&self) -> &[String] {
        &self.0.filenames
    }

    async fn mime_types(&self) -> &[String] {
        &self.0.mime_types
    }

    async fn body(&self) -> &[u8] {
        &self.0.body
    }

    async fn state(&self) -> &str {
        &self.0.state
    }

    /// The SHA-256 of each file, as 64 lowercase hexadecimal characters, at
    /// the same position as in `filenames`. An empty string where unknown.
    async fn file_sha256(&self) -> &[String] {
        &self.0.file_sha256
    }

    /// The number of entries left out at the end of each of `filenames`,
    /// `mimeTypes` and `fileSha256`. 0 when none was.
    async fn omitted_files(&self) -> StringNumber<u64> {
        StringNumber(self.0.omitted_files)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Rdp` raw event body.
pub(super) struct RdpBody<'a>(&'a raw_event::Rdp);

#[Object]
impl RdpBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn cookie(&self) -> &str {
        &self.0.cookie
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Smtp` raw event body.
pub(super) struct SmtpBody<'a>(&'a raw_event::Smtp);

#[Object]
impl SmtpBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn mailfrom(&self) -> &str {
        &self.0.mailfrom
    }

    async fn date(&self) -> &str {
        &self.0.date
    }

    async fn from(&self) -> &str {
        &self.0.from
    }

    async fn to(&self) -> &str {
        &self.0.to
    }

    async fn subject(&self) -> &str {
        &self.0.subject
    }

    async fn agent(&self) -> &str {
        &self.0.agent
    }

    async fn state(&self) -> &str {
        &self.0.state
    }

    /// The SHA-256 of the whole mail message, not of an attachment, as 64
    /// lowercase hexadecimal characters. Empty when unknown.
    async fn message_sha256(&self) -> &str {
        &self.0.message_sha256
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Ntlm` raw event body.
pub(super) struct NtlmBody<'a>(&'a raw_event::Ntlm);

#[Object]
impl NtlmBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn protocol(&self) -> &str {
        &self.0.protocol
    }

    async fn username(&self) -> &str {
        &self.0.username
    }

    async fn hostname(&self) -> &str {
        &self.0.hostname
    }

    async fn domainname(&self) -> &str {
        &self.0.domainname
    }

    async fn success(&self) -> &str {
        &self.0.success
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Kerberos` raw event body.
pub(super) struct KerberosBody<'a>(&'a raw_event::Kerberos);

#[Object]
impl KerberosBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn client_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.client_time)
    }

    async fn server_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.server_time)
    }

    async fn error_code(&self) -> StringNumber<u32> {
        StringNumber(self.0.error_code)
    }

    async fn client_realm(&self) -> &str {
        &self.0.client_realm
    }

    async fn cname_type(&self) -> u8 {
        self.0.cname_type
    }

    async fn cname(&self) -> &[String] {
        &self.0.cname
    }

    async fn realm(&self) -> &str {
        &self.0.realm
    }

    async fn sname_type(&self) -> u8 {
        self.0.sname_type
    }

    async fn sname(&self) -> &[String] {
        &self.0.sname
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Ssh` raw event body.
pub(super) struct SshBody<'a>(&'a raw_event::Ssh);

#[Object]
impl SshBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn client(&self) -> &str {
        &self.0.client
    }

    async fn server(&self) -> &str {
        &self.0.server
    }

    async fn cipher_alg(&self) -> &str {
        &self.0.cipher_alg
    }

    async fn mac_alg(&self) -> &str {
        &self.0.mac_alg
    }

    async fn compression_alg(&self) -> &str {
        &self.0.compression_alg
    }

    async fn kex_alg(&self) -> &str {
        &self.0.kex_alg
    }

    async fn host_key_alg(&self) -> &str {
        &self.0.host_key_alg
    }

    async fn hassh_algorithms(&self) -> &str {
        &self.0.hassh_algorithms
    }

    async fn hassh(&self) -> &str {
        &self.0.hassh
    }

    async fn hassh_server_algorithms(&self) -> &str {
        &self.0.hassh_server_algorithms
    }

    async fn hassh_server(&self) -> &str {
        &self.0.hassh_server
    }

    async fn client_shka(&self) -> &str {
        &self.0.client_shka
    }

    async fn server_shka(&self) -> &str {
        &self.0.server_shka
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `DceRpc` raw event body. Inside an SMB pipe, a record covers one open pipe,
/// not a connection, and a pipe can have several records. Addresses and ports are
/// those of the SMB connection; all four packet and byte counts are 0.
pub(super) struct DceRpcBody<'a>(&'a raw_event::DceRpc);

/// The `DceRpc` raw event body. Inside an SMB pipe, a record covers one open pipe,
/// not a connection, and a pipe can have several records. Addresses and ports are
/// those of the SMB connection; all four packet and byte counts are 0.
#[Object]
impl DceRpcBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    /// Later records of a pipe repeat accepted contexts and those whose response was not seen.
    async fn context(&self) -> Vec<DceRpcContext<'_>> {
        self.0.context.iter().map(DceRpcContext).collect()
    }

    async fn request(&self) -> &[String] {
        &self.0.request
    }

    /// The number of entries left out at the end of `context`. 0 when none was.
    async fn omitted_contexts(&self) -> StringNumber<u64> {
        StringNumber(self.0.omitted_contexts)
    }

    /// The number of entries left out at the end of `request`. 0 when none was.
    async fn omitted_requests(&self) -> StringNumber<u64> {
        StringNumber(self.0.omitted_requests)
    }

    /// The SMB named pipe name as in the open request; it can contain a host name. Empty over TCP
    /// or when the pipe open was not seen.
    async fn pipe(&self) -> &str {
        &self.0.pipe
    }

    /// The SMB session that opened the pipe. 0 when unknown or over TCP.
    async fn session_id(&self) -> StringNumber<u64> {
        StringNumber(self.0.session_id)
    }

    /// The SMB2 file ID, written as `SmbBody.fid`. All 0 over TCP. Any other value means the record
    /// was inside a pipe, even when `pipe` is empty.
    async fn fid(&self) -> String {
        hex(&self.0.fid)
    }

    /// The SMB server GUID, written as `SmbBody.serverGuid`. All 0 over TCP or when unknown.
    async fn server_guid(&self) -> String {
        hex(&self.0.server_guid)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Ftp` raw event body.
pub(super) struct FtpBody<'a>(&'a raw_event::Ftp);

#[Object]
impl FtpBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn password(&self) -> &str {
        &self.0.password
    }

    async fn commands(&self) -> Vec<FtpCommand<'_>> {
        self.0.commands.iter().map(FtpCommand).collect()
    }

    /// The number of this record among the records of its connection, starting
    /// at 1. 1 when unknown.
    ///
    /// A connection can be written as several records, its parts. This body
    /// covers only this part of the connection, with its own times, counts and
    /// lists. Only a record with `part` 1 counts as a connection. `user` and
    /// `password` are those sent during this part.
    async fn part(&self) -> StringNumber<u32> {
        StringNumber(self.0.part)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Mqtt` raw event body.
pub(super) struct MqttBody<'a>(&'a raw_event::Mqtt);

#[Object]
impl MqttBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn protocol(&self) -> &str {
        &self.0.protocol
    }

    async fn version(&self) -> u8 {
        self.0.version
    }

    async fn client_id(&self) -> &str {
        &self.0.client_id
    }

    async fn connack_reason(&self) -> u8 {
        self.0.connack_reason
    }

    async fn subscribe(&self) -> &[String] {
        &self.0.subscribe
    }

    async fn suback_reason(&self) -> &[u8] {
        &self.0.suback_reason
    }

    /// The number of entries left out at the end of each of `subscribe` and
    /// `subackReason`. 0 when none was.
    async fn omitted_subscriptions(&self) -> StringNumber<u64> {
        StringNumber(self.0.omitted_subscriptions)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Ldap` raw event body.
pub(super) struct LdapBody<'a>(&'a raw_event::Ldap);

#[Object]
impl LdapBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn message_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.message_id)
    }

    async fn version(&self) -> u8 {
        self.0.version
    }

    async fn opcode(&self) -> &[String] {
        &self.0.opcode
    }

    async fn result(&self) -> &[String] {
        &self.0.result
    }

    async fn diagnostic_message(&self) -> &[String] {
        &self.0.diagnostic_message
    }

    async fn object(&self) -> &[String] {
        &self.0.object
    }

    async fn argument(&self) -> &[String] {
        &self.0.argument
    }

    /// The time of each operation, at the same position as in `opcode`. An
    /// empty list when unknown.
    async fn times(&self) -> async_graphql::Result<Vec<Timestamp>> {
        self.0.times.iter().copied().map(timestamp).collect()
    }

    /// The number of entries left out at the end of each of the six lists of
    /// operations: `opcode`, `result`, `diagnosticMessage`, `object`,
    /// `argument` and `times`. 0 when none was.
    async fn omitted_operations(&self) -> StringNumber<u64> {
        StringNumber(self.0.omitted_operations)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Tls` raw event body.
pub(super) struct TlsBody<'a>(&'a raw_event::Tls);

#[Object]
impl TlsBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn server_name(&self) -> &str {
        &self.0.server_name
    }

    async fn alpn_protocol(&self) -> &str {
        &self.0.alpn_protocol
    }

    async fn ja3(&self) -> &str {
        &self.0.ja3
    }

    async fn version(&self) -> &str {
        &self.0.version
    }

    async fn client_cipher_suites(&self) -> &[u16] {
        &self.0.client_cipher_suites
    }

    async fn client_extensions(&self) -> &[u16] {
        &self.0.client_extensions
    }

    async fn cipher(&self) -> u16 {
        self.0.cipher
    }

    async fn extensions(&self) -> &[u16] {
        &self.0.extensions
    }

    async fn ja3s(&self) -> &str {
        &self.0.ja3s
    }

    async fn serial(&self) -> &str {
        &self.0.serial
    }

    async fn subject_country(&self) -> &str {
        &self.0.subject_country
    }

    async fn subject_org_name(&self) -> &str {
        &self.0.subject_org_name
    }

    async fn subject_common_name(&self) -> &str {
        &self.0.subject_common_name
    }

    async fn validity_not_before(&self) -> StringNumber<i64> {
        StringNumber(self.0.validity_not_before)
    }

    async fn validity_not_after(&self) -> StringNumber<i64> {
        StringNumber(self.0.validity_not_after)
    }

    async fn subject_alt_name(&self) -> &str {
        &self.0.subject_alt_name
    }

    async fn issuer_country(&self) -> &str {
        &self.0.issuer_country
    }

    async fn issuer_org_name(&self) -> &str {
        &self.0.issuer_org_name
    }

    async fn issuer_org_unit_name(&self) -> &str {
        &self.0.issuer_org_unit_name
    }

    async fn issuer_common_name(&self) -> &str {
        &self.0.issuer_common_name
    }

    async fn last_alert(&self) -> u8 {
        self.0.last_alert
    }

    /// The JA4 TLS client fingerprint. Empty when unknown.
    async fn ja4(&self) -> &str {
        &self.0.ja4
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Smb` raw event body.
pub(super) struct SmbBody<'a>(&'a raw_event::Smb);

#[Object]
impl SmbBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    /// The SMB1 or SMB2 command number; `dialect` tells which. 65535 when
    /// encryption hides it.
    async fn command(&self) -> u16 {
        self.0.command
    }

    async fn path(&self) -> &str {
        &self.0.path
    }

    async fn service(&self) -> &str {
        &self.0.service
    }

    /// A file opened by number instead of name reads as `#` followed by lowercase hexadecimal
    /// digits.
    async fn file_name(&self) -> &str {
        &self.0.file_name
    }

    /// The file size. 0 also when the open was not seen; `status` and `createAction` are then both
    /// 4294967295.
    async fn file_size(&self) -> StringNumber<u64> {
        StringNumber(self.0.file_size)
    }

    /// The resource type. 0 also when the open was not seen; `status` and `createAction` are then
    /// both 4294967295. In SMB2 and SMB3: 0 for a disk or when unknown, 2 for a pipe, 3 for a
    /// printer.
    async fn resource_type(&self) -> u16 {
        self.0.resource_type
    }

    /// The file ID: the 16 bytes in order, as 32 lowercase hexadecimal
    /// digits. An SMB1 file ID is the first 2 bytes, little-endian, and the
    /// rest are 0. All 0 when the record is not about a file.
    async fn fid(&self) -> String {
        hex(&self.0.fid)
    }

    async fn create_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.create_time)
    }

    async fn access_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.access_time)
    }

    async fn write_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.write_time)
    }

    async fn change_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.change_time)
    }

    /// The negotiated dialect: 1 for SMB1; 767 (0x02ff) when known to be SMB2 or SMB3 but the
    /// version is unknown; 0 when not even that is known.
    async fn dialect(&self) -> u16 {
        self.0.dialect
    }

    /// The NT status of the final response to the command that started the
    /// record. 4294967295 when unknown.
    async fn status(&self) -> StringNumber<u32> {
        StringNumber(self.0.status)
    }

    /// The session ID, the UID in SMB1. 0 when unknown.
    async fn session_id(&self) -> StringNumber<u64> {
        StringNumber(self.0.session_id)
    }

    /// The tree connect ID, the TID in SMB1. 0 when unknown.
    async fn tree_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.tree_id)
    }

    /// The account name seen in the session setup. Empty when unknown.
    async fn user(&self) -> &str {
        &self.0.user
    }

    /// The account domain seen in the session setup. Empty when unknown.
    async fn domain(&self) -> &str {
        &self.0.domain
    }

    /// The access mask requested by the open. 0 when unknown.
    async fn desired_access(&self) -> StringNumber<u32> {
        StringNumber(self.0.desired_access)
    }

    /// The create disposition requested by the open. 0 when unknown, which is
    /// also a real value (supersede).
    async fn create_disposition(&self) -> StringNumber<u32> {
        StringNumber(self.0.create_disposition)
    }

    /// The result of the open: 0 superseded, 1 opened, 2 created, 3
    /// overwritten. 4294967295 when unknown.
    async fn create_action(&self) -> StringNumber<u32> {
        StringNumber(self.0.create_action)
    }

    /// The bytes read from the file during this record, only as answered with success by the
    /// server. 0 when unknown.
    async fn read_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.read_bytes)
    }

    /// The bytes written to the file during this record, only as answered with success by the
    /// server. 0 when unknown.
    async fn write_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.write_bytes)
    }

    /// The last new name if the server accepted one or several renames. Empty otherwise. A hard
    /// link made with a request to replace an existing file reads like a rename.
    async fn new_file_name(&self) -> &str {
        &self.0.new_file_name
    }

    /// Whether the server accepted a request to delete the file. False when
    /// unknown.
    async fn deleted(&self) -> bool {
        self.0.deleted
    }

    /// Whether SMB3 encryption hides the content, also true when compression covers the command
    /// header so the content cannot be read. False when unknown.
    async fn encrypted(&self) -> bool {
        self.0.encrypted
    }

    /// Whether this is a later record of a file before it is closed; true for every record of a
    /// file whose open was not seen. In session setup, true means not a new successful logon; a
    /// refused setup is an attempt of its own whatever the value.
    async fn continued(&self) -> bool {
        self.0.continued
    }

    /// The ID of the lost session that this session setup replaces. 0 when
    /// there is none.
    async fn previous_session_id(&self) -> StringNumber<u64> {
        StringNumber(self.0.previous_session_id)
    }

    /// The GUID of the server: the 16 bytes in order, as 32 lowercase
    /// hexadecimal digits. All 0 when unknown.
    async fn server_guid(&self) -> String {
        hex(&self.0.server_guid)
    }

    /// The lowest file offset written during this record, without appending writes, only as
    /// answered with success by the server. 18446744073709551615 when none. When the file open was
    /// seen, a value below `fileSize` means existing content was overwritten.
    async fn min_write_offset(&self) -> StringNumber<u64> {
        StringNumber(self.0.min_write_offset)
    }

    /// The smallest file length set during this record, only as answered with success by the
    /// server. 18446744073709551615 when none was set.
    async fn set_file_size(&self) -> StringNumber<u64> {
        StringNumber(self.0.set_file_size)
    }

    /// Whether the rename in `newFileName`, answered with success by the server, asked to replace a
    /// file already having the new name. It does not say that such a file existed.
    async fn rename_replaces(&self) -> bool {
        self.0.rename_replaces
    }

    /// The create options requested by the open, as a bit mask. 0 when unknown.
    async fn create_options(&self) -> StringNumber<u32> {
        StringNumber(self.0.create_options)
    }

    /// The file attributes reported by the open response, as a bit mask. 0 when unknown.
    async fn file_attributes(&self) -> StringNumber<u32> {
        StringNumber(self.0.file_attributes)
    }

    /// The response `SessionFlags` in session setup, or `ShareFlags` in tree connect; `command`
    /// tells which. 0 in every other record, and also a real value.
    async fn server_flags(&self) -> StringNumber<u32> {
        StringNumber(self.0.server_flags)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Nfs` raw event body.
pub(super) struct NfsBody<'a>(&'a raw_event::Nfs);

#[Object]
impl NfsBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn read_files(&self) -> &[String] {
        &self.0.read_files
    }

    async fn write_files(&self) -> &[String] {
        &self.0.write_files
    }

    /// The number of this record among the records of its connection, starting
    /// at 1. 1 when unknown.
    ///
    /// A connection can be written as several records, its parts. This body
    /// covers only this part of the connection, with its own times, counts and
    /// lists. Only a record with `part` 1 counts as a connection.
    async fn part(&self) -> StringNumber<u32> {
        StringNumber(self.0.part)
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Bootp` raw event body.
pub(super) struct BootpBody<'a>(&'a raw_event::Bootp);

#[Object]
impl BootpBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn op(&self) -> u8 {
        self.0.op
    }

    async fn htype(&self) -> u8 {
        self.0.htype
    }

    async fn hops(&self) -> u8 {
        self.0.hops
    }

    async fn xid(&self) -> StringNumber<u32> {
        StringNumber(self.0.xid)
    }

    async fn ciaddr(&self) -> String {
        self.0.ciaddr.to_string()
    }

    async fn yiaddr(&self) -> String {
        self.0.yiaddr.to_string()
    }

    async fn siaddr(&self) -> String {
        self.0.siaddr.to_string()
    }

    async fn giaddr(&self) -> String {
        self.0.giaddr.to_string()
    }

    async fn chaddr(&self) -> &[u8] {
        &self.0.chaddr
    }

    async fn sname(&self) -> &str {
        &self.0.sname
    }

    async fn file(&self) -> &str {
        &self.0.file
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Dhcp` raw event body.
pub(super) struct DhcpBody<'a>(&'a raw_event::Dhcp);

#[Object]
impl DhcpBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn msg_type(&self) -> u8 {
        self.0.msg_type
    }

    async fn ciaddr(&self) -> String {
        self.0.ciaddr.to_string()
    }

    async fn yiaddr(&self) -> String {
        self.0.yiaddr.to_string()
    }

    async fn siaddr(&self) -> String {
        self.0.siaddr.to_string()
    }

    async fn giaddr(&self) -> String {
        self.0.giaddr.to_string()
    }

    async fn subnet_mask(&self) -> String {
        self.0.subnet_mask.to_string()
    }

    async fn router(&self) -> Vec<String> {
        self.0.router.iter().map(ToString::to_string).collect()
    }

    async fn domain_name_server(&self) -> Vec<String> {
        self.0
            .domain_name_server
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    async fn req_ip_addr(&self) -> String {
        self.0.req_ip_addr.to_string()
    }

    async fn lease_time(&self) -> StringNumber<u32> {
        StringNumber(self.0.lease_time)
    }

    async fn server_id(&self) -> String {
        self.0.server_id.to_string()
    }

    async fn param_req_list(&self) -> &[u8] {
        &self.0.param_req_list
    }

    async fn message(&self) -> &str {
        &self.0.message
    }

    async fn renewal_time(&self) -> StringNumber<u32> {
        StringNumber(self.0.renewal_time)
    }

    async fn rebinding_time(&self) -> StringNumber<u32> {
        StringNumber(self.0.rebinding_time)
    }

    async fn class_id(&self) -> &[u8] {
        &self.0.class_id
    }

    async fn client_id_type(&self) -> u8 {
        self.0.client_id_type
    }

    async fn client_id(&self) -> &[u8] {
        &self.0.client_id
    }

    async fn options(&self) -> Vec<DhcpOption<'_>> {
        self.0
            .options
            .iter()
            .map(|(code, value)| DhcpOption { code: *code, value })
            .collect()
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Radius` raw event body.
pub(super) struct RadiusBody<'a>(&'a raw_event::Radius);

#[Object]
impl RadiusBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn id(&self) -> u8 {
        self.0.id
    }

    async fn code(&self) -> u8 {
        self.0.code
    }

    async fn resp_code(&self) -> u8 {
        self.0.resp_code
    }

    async fn auth(&self) -> &str {
        &self.0.auth
    }

    async fn resp_auth(&self) -> &str {
        &self.0.resp_auth
    }

    async fn user_name(&self) -> &[u8] {
        &self.0.user_name
    }

    async fn user_passwd(&self) -> &[u8] {
        &self.0.user_passwd
    }

    async fn chap_passwd(&self) -> &[u8] {
        &self.0.chap_passwd
    }

    async fn nas_ip(&self) -> String {
        self.0.nas_ip.to_string()
    }

    async fn nas_port(&self) -> StringNumber<u32> {
        StringNumber(self.0.nas_port)
    }

    async fn state(&self) -> &[u8] {
        &self.0.state
    }

    async fn nas_id(&self) -> &[u8] {
        &self.0.nas_id
    }

    async fn nas_port_type(&self) -> StringNumber<u32> {
        StringNumber(self.0.nas_port_type)
    }

    async fn message(&self) -> &str {
        &self.0.message
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `MalformedDns` raw event body.
pub(super) struct MalformedDnsBody<'a>(&'a raw_event::MalformedDns);

#[Object]
impl MalformedDnsBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn trans_id(&self) -> u16 {
        self.0.trans_id
    }

    async fn flags(&self) -> u16 {
        self.0.flags
    }

    async fn question_count(&self) -> u16 {
        self.0.question_count
    }

    async fn answer_count(&self) -> u16 {
        self.0.answer_count
    }

    async fn authority_count(&self) -> u16 {
        self.0.authority_count
    }

    async fn additional_count(&self) -> u16 {
        self.0.additional_count
    }

    async fn query_count(&self) -> StringNumber<u32> {
        StringNumber(self.0.query_count)
    }

    async fn resp_count(&self) -> StringNumber<u32> {
        StringNumber(self.0.resp_count)
    }

    async fn query_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.query_bytes)
    }

    async fn resp_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_bytes)
    }

    async fn query_body(&self) -> &[Vec<u8>] {
        &self.0.query_body
    }

    async fn resp_body(&self) -> &[Vec<u8>] {
        &self.0.resp_body
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `Icmp` raw event body.
pub(super) struct IcmpBody<'a>(&'a raw_event::Icmp);

#[Object]
impl IcmpBody<'_> {
    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn duration(&self) -> StringNumber<i64> {
        StringNumber(self.0.duration)
    }

    async fn orig_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_pkts)
    }

    async fn resp_pkts(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_pkts)
    }

    async fn orig_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.orig_l2_bytes)
    }

    async fn resp_l2_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.resp_l2_bytes)
    }

    async fn icmp_type(&self) -> u8 {
        self.0.icmp_type
    }

    async fn icmp_code(&self) -> u8 {
        self.0.icmp_code
    }

    async fn id(&self) -> u16 {
        self.0.id
    }

    async fn seq_num(&self) -> u16 {
        self.0.seq_num
    }

    async fn data_len(&self) -> u16 {
        self.0.data_len
    }

    async fn payload(&self) -> &[u8] {
        &self.0.payload
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// The `ProcessCreate` raw event body.
pub(super) struct ProcessCreateBody<'a>(&'a raw_event::ProcessCreate);

#[Object]
impl ProcessCreateBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn file_version(&self) -> &str {
        &self.0.file_version
    }

    async fn description(&self) -> &str {
        &self.0.description
    }

    async fn product(&self) -> &str {
        &self.0.product
    }

    async fn company(&self) -> &str {
        &self.0.company
    }

    async fn original_file_name(&self) -> &str {
        &self.0.original_file_name
    }

    async fn command_line(&self) -> &str {
        &self.0.command_line
    }

    async fn current_directory(&self) -> &str {
        &self.0.current_directory
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn logon_guid(&self) -> &str {
        &self.0.logon_guid
    }

    async fn logon_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.logon_id)
    }

    async fn terminal_session_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.terminal_session_id)
    }

    async fn integrity_level(&self) -> &str {
        &self.0.integrity_level
    }

    async fn hashes(&self) -> &[String] {
        &self.0.hashes
    }

    async fn parent_process_guid(&self) -> &str {
        &self.0.parent_process_guid
    }

    async fn parent_process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.parent_process_id)
    }

    async fn parent_image(&self) -> &str {
        &self.0.parent_image
    }

    async fn parent_command_line(&self) -> &str {
        &self.0.parent_command_line
    }

    async fn parent_user(&self) -> &str {
        &self.0.parent_user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }

    async fn logon_id_full(&self) -> Option<StringNumber<u64>> {
        self.0.logon_id_full.map(StringNumber)
    }
}

/// The `FileCreateTime` raw event body.
pub(super) struct FileCreateTimeBody<'a>(&'a raw_event::FileCreateTime);

#[Object]
impl FileCreateTimeBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn target_filename(&self) -> &str {
        &self.0.target_filename
    }

    async fn creation_utc_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.creation_utc_time)
    }

    async fn previous_creation_utc_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.previous_creation_utc_time)
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `NetworkConnect` raw event body.
pub(super) struct NetworkConnectBody<'a>(&'a raw_event::NetworkConnect);

#[Object]
impl NetworkConnectBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn protocol(&self) -> &str {
        &self.0.protocol
    }

    async fn initiated(&self) -> bool {
        self.0.initiated
    }

    async fn source_is_ipv6(&self) -> bool {
        self.0.source_is_ipv6
    }

    async fn source_ip(&self) -> String {
        self.0.source_ip.to_string()
    }

    async fn source_hostname(&self) -> &str {
        &self.0.source_hostname
    }

    async fn source_port(&self) -> u16 {
        self.0.source_port
    }

    async fn source_port_name(&self) -> &str {
        &self.0.source_port_name
    }

    async fn destination_is_ipv6(&self) -> bool {
        self.0.destination_is_ipv6
    }

    async fn destination_ip(&self) -> String {
        self.0.destination_ip.to_string()
    }

    async fn destination_hostname(&self) -> &str {
        &self.0.destination_hostname
    }

    async fn destination_port(&self) -> u16 {
        self.0.destination_port
    }

    async fn destination_port_name(&self) -> &str {
        &self.0.destination_port_name
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `ProcessTerminate` raw event body.
pub(super) struct ProcessTerminateBody<'a>(&'a raw_event::ProcessTerminate);

#[Object]
impl ProcessTerminateBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `ImageLoad` raw event body.
pub(super) struct ImageLoadBody<'a>(&'a raw_event::ImageLoad);

#[Object]
impl ImageLoadBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn image_loaded(&self) -> &str {
        &self.0.image_loaded
    }

    async fn file_version(&self) -> &str {
        &self.0.file_version
    }

    async fn description(&self) -> &str {
        &self.0.description
    }

    async fn product(&self) -> &str {
        &self.0.product
    }

    async fn company(&self) -> &str {
        &self.0.company
    }

    async fn original_file_name(&self) -> &str {
        &self.0.original_file_name
    }

    async fn hashes(&self) -> &[String] {
        &self.0.hashes
    }

    async fn signed(&self) -> bool {
        self.0.signed
    }

    async fn signature(&self) -> &str {
        &self.0.signature
    }

    async fn signature_status(&self) -> &str {
        &self.0.signature_status
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `FileCreate` raw event body.
pub(super) struct FileCreateBody<'a>(&'a raw_event::FileCreate);

#[Object]
impl FileCreateBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn target_filename(&self) -> &str {
        &self.0.target_filename
    }

    async fn creation_utc_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.creation_utc_time)
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `RegistryValueSet` raw event body.
pub(super) struct RegistryValueSetBody<'a>(&'a raw_event::RegistryValueSet);

#[Object]
impl RegistryValueSetBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn event_type(&self) -> &str {
        &self.0.event_type
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn target_object(&self) -> &str {
        &self.0.target_object
    }

    async fn details(&self) -> &str {
        &self.0.details
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `RegistryKeyRename` raw event body.
pub(super) struct RegistryKeyRenameBody<'a>(&'a raw_event::RegistryKeyRename);

#[Object]
impl RegistryKeyRenameBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn event_type(&self) -> &str {
        &self.0.event_type
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn target_object(&self) -> &str {
        &self.0.target_object
    }

    async fn new_name(&self) -> &str {
        &self.0.new_name
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `FileCreateStreamHash` raw event body.
pub(super) struct FileCreateStreamHashBody<'a>(&'a raw_event::FileCreateStreamHash);

#[Object]
impl FileCreateStreamHashBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn target_filename(&self) -> &str {
        &self.0.target_filename
    }

    async fn creation_utc_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.creation_utc_time)
    }

    async fn hash(&self) -> &[String] {
        &self.0.hash
    }

    async fn contents(&self) -> &str {
        &self.0.contents
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `PipeEvent` raw event body.
pub(super) struct PipeEventBody<'a>(&'a raw_event::PipeEvent);

#[Object]
impl PipeEventBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn event_type(&self) -> &str {
        &self.0.event_type
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn pipe_name(&self) -> &str {
        &self.0.pipe_name
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `DnsQuery` raw event body.
pub(super) struct DnsQueryBody<'a>(&'a raw_event::DnsQuery);

#[Object]
impl DnsQueryBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn query_name(&self) -> &str {
        &self.0.query_name
    }

    async fn query_status(&self) -> StringNumber<u32> {
        StringNumber(self.0.query_status)
    }

    async fn query_results(&self) -> &[String] {
        &self.0.query_results
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `FileDelete` raw event body.
pub(super) struct FileDeleteBody<'a>(&'a raw_event::FileDelete);

#[Object]
impl FileDeleteBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn target_filename(&self) -> &str {
        &self.0.target_filename
    }

    async fn hashes(&self) -> &[String] {
        &self.0.hashes
    }

    async fn is_executable(&self) -> bool {
        self.0.is_executable
    }

    async fn archived(&self) -> bool {
        self.0.archived
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `ProcessTamper` raw event body.
pub(super) struct ProcessTamperBody<'a>(&'a raw_event::ProcessTamper);

#[Object]
impl ProcessTamperBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn tamper_type(&self) -> &str {
        &self.0.tamper_type
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `FileDeleteDetected` raw event body.
pub(super) struct FileDeleteDetectedBody<'a>(&'a raw_event::FileDeleteDetected);

#[Object]
impl FileDeleteDetectedBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn target_filename(&self) -> &str {
        &self.0.target_filename
    }

    async fn hashes(&self) -> &[String] {
        &self.0.hashes
    }

    async fn is_executable(&self) -> bool {
        self.0.is_executable
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `Netflow5` raw event body.
pub(super) struct Netflow5Body<'a>(&'a raw_event::Netflow5);

#[Object]
impl Netflow5Body<'_> {
    async fn src_addr(&self) -> String {
        self.0.src_addr.to_string()
    }

    async fn dst_addr(&self) -> String {
        self.0.dst_addr.to_string()
    }

    async fn next_hop(&self) -> String {
        self.0.next_hop.to_string()
    }

    async fn input(&self) -> u16 {
        self.0.input
    }

    async fn output(&self) -> u16 {
        self.0.output
    }

    async fn d_pkts(&self) -> StringNumber<u32> {
        StringNumber(self.0.d_pkts)
    }

    async fn d_octets(&self) -> StringNumber<u32> {
        StringNumber(self.0.d_octets)
    }

    async fn first(&self) -> StringNumber<u32> {
        StringNumber(self.0.first)
    }

    async fn last(&self) -> StringNumber<u32> {
        StringNumber(self.0.last)
    }

    async fn src_port(&self) -> u16 {
        self.0.src_port
    }

    async fn dst_port(&self) -> u16 {
        self.0.dst_port
    }

    async fn tcp_flags(&self) -> u8 {
        self.0.tcp_flags
    }

    async fn prot(&self) -> u8 {
        self.0.prot
    }

    async fn tos(&self) -> u8 {
        self.0.tos
    }

    async fn src_as(&self) -> u16 {
        self.0.src_as
    }

    async fn dst_as(&self) -> u16 {
        self.0.dst_as
    }

    async fn src_mask(&self) -> u8 {
        self.0.src_mask
    }

    async fn dst_mask(&self) -> u8 {
        self.0.dst_mask
    }

    async fn sequence(&self) -> StringNumber<u32> {
        StringNumber(self.0.sequence)
    }

    async fn engine_type(&self) -> u8 {
        self.0.engine_type
    }

    async fn engine_id(&self) -> u8 {
        self.0.engine_id
    }

    async fn sampling_mode(&self) -> u8 {
        self.0.sampling_mode
    }

    async fn sampling_rate(&self) -> u16 {
        self.0.sampling_rate
    }
}

/// The `Netflow9` raw event body.
pub(super) struct Netflow9Body<'a>(&'a raw_event::Netflow9);

#[Object]
impl Netflow9Body<'_> {
    async fn sequence(&self) -> StringNumber<u32> {
        StringNumber(self.0.sequence)
    }

    async fn source_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.source_id)
    }

    async fn template_id(&self) -> u16 {
        self.0.template_id
    }

    async fn orig_addr(&self) -> String {
        self.0.orig_addr.to_string()
    }

    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_addr(&self) -> String {
        self.0.resp_addr.to_string()
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn contents(&self) -> &str {
        &self.0.contents
    }
}

/// The `DriverLoad` raw event body.
pub(super) struct DriverLoadBody<'a>(&'a raw_event::DriverLoad);

#[Object]
impl DriverLoadBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn image_loaded(&self) -> &str {
        &self.0.image_loaded
    }

    async fn hashes(&self) -> &[String] {
        &self.0.hashes
    }

    async fn signed(&self) -> bool {
        self.0.signed
    }

    async fn signature(&self) -> &str {
        &self.0.signature
    }

    async fn signature_status(&self) -> &str {
        &self.0.signature_status
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `CreateRemoteThread` raw event body.
pub(super) struct CreateRemoteThreadBody<'a>(&'a raw_event::CreateRemoteThread);

#[Object]
impl CreateRemoteThreadBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn source_process_guid(&self) -> &str {
        &self.0.source_process_guid
    }

    async fn source_process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.source_process_id)
    }

    async fn source_image(&self) -> &str {
        &self.0.source_image
    }

    async fn target_process_guid(&self) -> &str {
        &self.0.target_process_guid
    }

    async fn target_process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.target_process_id)
    }

    async fn target_image(&self) -> &str {
        &self.0.target_image
    }

    async fn new_thread_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.new_thread_id)
    }

    async fn start_address(&self) -> &str {
        &self.0.start_address
    }

    async fn start_module(&self) -> &str {
        &self.0.start_module
    }

    async fn start_function(&self) -> &str {
        &self.0.start_function
    }

    async fn source_user(&self) -> &str {
        &self.0.source_user
    }

    async fn target_user(&self) -> &str {
        &self.0.target_user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `RawAccessRead` raw event body.
pub(super) struct RawAccessReadBody<'a>(&'a raw_event::RawAccessRead);

#[Object]
impl RawAccessReadBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn device(&self) -> &str {
        &self.0.device
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `ProcessAccess` raw event body.
pub(super) struct ProcessAccessBody<'a>(&'a raw_event::ProcessAccess);

#[Object]
impl ProcessAccessBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn source_process_guid(&self) -> &str {
        &self.0.source_process_guid
    }

    async fn source_process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.source_process_id)
    }

    async fn source_thread_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.source_thread_id)
    }

    async fn source_image(&self) -> &str {
        &self.0.source_image
    }

    async fn target_process_guid(&self) -> &str {
        &self.0.target_process_guid
    }

    async fn target_process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.target_process_id)
    }

    async fn target_image(&self) -> &str {
        &self.0.target_image
    }

    async fn granted_access(&self) -> StringNumber<u64> {
        StringNumber(self.0.granted_access)
    }

    async fn call_trace(&self) -> &str {
        &self.0.call_trace
    }

    async fn source_user(&self) -> &str {
        &self.0.source_user
    }

    async fn target_user(&self) -> &str {
        &self.0.target_user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `RegistryObjectAddDel` raw event body.
pub(super) struct RegistryObjectAddDelBody<'a>(&'a raw_event::RegistryObjectAddDel);

#[Object]
impl RegistryObjectAddDelBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn event_type(&self) -> &str {
        &self.0.event_type
    }

    async fn process_guid(&self) -> &str {
        &self.0.process_guid
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn image(&self) -> &str {
        &self.0.image
    }

    async fn target_object(&self) -> &str {
        &self.0.target_object
    }

    async fn user(&self) -> &str {
        &self.0.user
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `WindowsEventLog` raw event body.
pub(super) struct WindowsEventLogBody<'a>(&'a raw_event::WindowsEventLog);

#[Object]
impl WindowsEventLogBody<'_> {
    async fn channel(&self) -> Option<&str> {
        self.0.channel.as_deref()
    }

    async fn provider(&self) -> Option<&str> {
        self.0.provider.as_deref()
    }

    async fn event_id(&self) -> Option<u16> {
        self.0.event_id
    }

    async fn version(&self) -> Option<u8> {
        self.0.version
    }

    async fn level(&self) -> Option<u8> {
        self.0.level
    }

    async fn task(&self) -> Option<u16> {
        self.0.task
    }

    async fn opcode(&self) -> Option<u8> {
        self.0.opcode
    }

    async fn keywords(&self) -> Option<StringNumber<u64>> {
        self.0.keywords.map(StringNumber)
    }

    async fn record_id(&self) -> Option<StringNumber<u64>> {
        self.0.record_id.map(StringNumber)
    }

    async fn computer(&self) -> Option<&str> {
        self.0.computer.as_deref()
    }

    async fn user_sid(&self) -> Option<&str> {
        self.0.user_sid.as_deref()
    }

    async fn event_data(&self) -> Option<Vec<SentaEndpointEventData<'_>>> {
        self.0
            .event_data
            .as_ref()
            .map(|items| items.iter().map(SentaEndpointEventData).collect())
    }

    async fn user_data_xml(&self) -> Option<&str> {
        self.0.user_data_xml.as_deref()
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The `Journald` raw event body.
pub(super) struct JournaldBody<'a>(&'a raw_event::Journald);

#[Object]
impl JournaldBody<'_> {
    async fn fields(&self) -> Option<Vec<SentaEndpointLogField<'_>>> {
        self.0
            .fields
            .as_ref()
            .map(|fields| fields.iter().map(SentaEndpointLogField).collect())
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The `Auditd` raw event body.
pub(super) struct AuditdBody<'a>(&'a raw_event::Auditd);

#[Object]
impl AuditdBody<'_> {
    async fn serial(&self) -> Option<StringNumber<u64>> {
        self.0.serial.map(StringNumber)
    }

    async fn records(&self) -> Option<Vec<SentaEndpointAuditRecord<'_>>> {
        self.0
            .records
            .as_ref()
            .map(|records| records.iter().map(SentaEndpointAuditRecord).collect())
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The host header of a raw event collected by Clumit Endpoint: the host the
/// record was collected from and the host's network state at the time.
pub(super) struct SentaEndpointHeader<'a>(&'a raw_event::EndpointHeader);

#[Object]
impl SentaEndpointHeader<'_> {
    /// The id of the endpoint, a lowercase hyphenated UUID.
    async fn endpoint_id(&self) -> String {
        self.0.endpoint_id.hyphenated().to_string()
    }

    /// The stream the record was sent on, a lowercase hyphenated UUID.
    async fn stream(&self) -> String {
        self.0.stream.hyphenated().to_string()
    }

    /// The sequence number of the record within its stream.
    async fn seq(&self) -> StringNumber<u64> {
        StringNumber(self.0.seq)
    }

    /// When the event happened, in nanoseconds since the Unix epoch.
    async fn event_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.event_time)
    }

    /// When the record was collected, in nanoseconds since the Unix epoch.
    async fn collected_at(&self) -> StringNumber<i64> {
        StringNumber(self.0.collected_at)
    }

    /// The measured offset of the endpoint's clock, if one was measured.
    async fn clock_offset(&self) -> Option<SentaEndpointClockOffset<'_>> {
        self.0.clock_offset.as_ref().map(SentaEndpointClockOffset)
    }

    /// The host name of the endpoint.
    async fn hostname(&self) -> &str {
        &self.0.hostname
    }

    /// The addresses of the endpoint.
    async fn ips(&self) -> Vec<String> {
        self.0.ips.iter().map(ToString::to_string).collect()
    }

    /// The default route address of the endpoint.
    async fn default_route_ip(&self) -> Option<String> {
        self.0.default_route_ip.map(|ip| ip.to_string())
    }

    /// How the network state was obtained: `observed`, `inferred`, `unknown`
    /// or another value as sent.
    async fn net_state_source(&self) -> &str {
        net_state_source(&self.0.net_state_source)
    }

    /// The operating system family: `windows`, `linux`, `macos` or another
    /// value as sent.
    async fn os_family(&self) -> &str {
        os_family_name(&self.0.os_family)
    }

    /// The operating system version.
    async fn os_version(&self) -> &str {
        &self.0.os_version
    }

    /// The collection mode the endpoint ran in: `extended`, `essential` or
    /// another value as sent.
    async fn collection_mode(&self) -> &str {
        match &self.0.collection_mode {
            raw_event::CollectionMode::Extended => "extended",
            raw_event::CollectionMode::Essential => "essential",
            raw_event::CollectionMode::Other(mode) => mode,
        }
    }

    /// The key of the process the record is about, as lowercase hexadecimal
    /// characters.
    async fn process_key(&self) -> Option<String> {
        self.0.process_key.as_deref().map(hex)
    }

    /// The version of the record's schema.
    async fn schema(&self) -> u16 {
        self.0.schema
    }
}

/// The measured offset of an endpoint's clock.
pub(super) struct SentaEndpointClockOffset<'a>(&'a raw_event::ClockOffset);

#[Object]
impl SentaEndpointClockOffset<'_> {
    /// The offset of the endpoint's clock, in milliseconds.
    async fn offset_ms(&self) -> StringNumber<i64> {
        StringNumber(self.0.offset_ms)
    }

    /// The uncertainty of the offset, in milliseconds.
    async fn uncertainty_ms(&self) -> StringNumber<u32> {
        StringNumber(self.0.uncertainty_ms)
    }

    /// When the offset was measured, in nanoseconds since the Unix epoch.
    async fn measured_at(&self) -> StringNumber<i64> {
        StringNumber(self.0.measured_at)
    }
}

/// One `EventData` item of a Windows event log record.
pub(super) struct SentaEndpointEventData<'a>(&'a raw_event::EventData);

#[Object]
impl SentaEndpointEventData<'_> {
    /// The name of the item, null for an unnamed item.
    async fn name(&self) -> Option<&str> {
        self.0.name.as_deref()
    }

    /// The value of the item.
    async fn value(&self) -> &str {
        &self.0.value
    }
}

/// One named field of a journald entry or an audit record.
pub(super) struct SentaEndpointLogField<'a>(&'a raw_event::LogField);

#[Object]
impl SentaEndpointLogField<'_> {
    /// The name of the field.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// The value of the field: its text, or its bytes as lowercase
    /// hexadecimal characters when `valueIsBytes` is true.
    async fn value(&self) -> String {
        match &self.0.value {
            raw_event::LogValue::Text(text) => text.clone(),
            raw_event::LogValue::Bytes(bytes) => hex(bytes),
        }
    }

    /// Whether the value is bytes rather than text.
    async fn value_is_bytes(&self) -> bool {
        matches!(self.0.value, raw_event::LogValue::Bytes(_))
    }
}

/// One record of an auditd event.
pub(super) struct SentaEndpointAuditRecord<'a>(&'a raw_event::AuditRecord);

#[Object]
impl SentaEndpointAuditRecord<'_> {
    /// The type of the record.
    async fn record_type(&self) -> &str {
        &self.0.record_type
    }

    /// The fields of the record.
    async fn fields(&self) -> Vec<SentaEndpointLogField<'_>> {
        self.0.fields.iter().map(SentaEndpointLogField).collect()
    }
}

/// Returns how an endpoint's network state was obtained: `observed`,
/// `inferred`, `unknown`, or the value of `Other` as sent.
pub(super) fn net_state_source(source: &raw_event::NetStateSource) -> &str {
    match source {
        raw_event::NetStateSource::Observed => "observed",
        raw_event::NetStateSource::Inferred => "inferred",
        raw_event::NetStateSource::Unknown => "unknown",
        raw_event::NetStateSource::Other(source) => source,
    }
}

/// A presentation context of a DCE/RPC raw event. Inside SMB, a record covers
/// one open pipe, which can have several records, rather than a connection;
/// addresses and ports are the SMB connection's and the packet and byte counts are 0.
pub(super) struct DceRpcContext<'a>(&'a raw_event::DceRpcContext);

/// A presentation context of a DCE/RPC raw event. Inside SMB, a record covers
/// one open pipe, which can have several records, rather than a connection;
/// addresses and ports are the SMB connection's and the packet and byte counts are 0.
#[Object]
impl DceRpcContext<'_> {
    async fn id(&self) -> u16 {
        self.0.id
    }

    async fn abstract_syntax(&self) -> StringNumber<u128> {
        StringNumber(self.0.abstract_syntax)
    }

    async fn abstract_major(&self) -> u16 {
        self.0.abstract_major
    }

    async fn abstract_minor(&self) -> u16 {
        self.0.abstract_minor
    }

    /// 0 when the context response was not seen, over TCP as well as SMB.
    async fn transfer_syntax(&self) -> StringNumber<u128> {
        StringNumber(self.0.transfer_syntax)
    }

    async fn transfer_major(&self) -> u16 {
        self.0.transfer_major
    }

    async fn transfer_minor(&self) -> u16 {
        self.0.transfer_minor
    }

    /// 0 both for an accepted context and one whose response was not seen;
    /// for the latter `transferSyntax` is 0. This also holds over TCP.
    async fn acceptance(&self) -> u16 {
        self.0.acceptance
    }

    async fn reason(&self) -> u16 {
        self.0.reason
    }
}

/// A command of an FTP raw event.
pub(super) struct FtpCommand<'a>(&'a raw_event::FtpCommand);

#[Object]
impl FtpCommand<'_> {
    async fn command(&self) -> &str {
        &self.0.command
    }

    async fn reply_code(&self) -> &str {
        &self.0.reply_code
    }

    async fn reply_msg(&self) -> &str {
        &self.0.reply_msg
    }

    async fn data_passive(&self) -> bool {
        self.0.data_passive
    }

    async fn data_orig_addr(&self) -> String {
        self.0.data_orig_addr.to_string()
    }

    async fn data_resp_addr(&self) -> String {
        self.0.data_resp_addr.to_string()
    }

    async fn data_resp_port(&self) -> u16 {
        self.0.data_resp_port
    }

    async fn file(&self) -> &str {
        &self.0.file
    }

    async fn file_size(&self) -> StringNumber<u64> {
        StringNumber(self.0.file_size)
    }

    async fn file_id(&self) -> &str {
        &self.0.file_id
    }

    /// The time of the command. The Unix epoch when unknown.
    async fn time(&self) -> async_graphql::Result<Timestamp> {
        timestamp(self.0.time)
    }

    /// The SHA-256 of the file the command transferred, as 64 lowercase
    /// hexadecimal characters. Empty when unknown.
    async fn file_sha256(&self) -> &str {
        &self.0.file_sha256
    }

    /// The user logged in when the command was issued. Empty when unknown.
    async fn user(&self) -> &str {
        &self.0.user
    }
}

/// A DHCP option, as the sensor recorded it.
#[derive(SimpleObject)]
pub(super) struct DhcpOption<'a> {
    /// The option code.
    code: u8,
    /// The option payload, byte for byte.
    value: &'a [u8],
}

/// The `Arp` raw event body.
pub(super) struct ArpBody<'a>(pub(super) &'a raw_event::Arp);

#[Object]
impl ArpBody<'_> {
    async fn start_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.start_time)
    }

    async fn op(&self) -> u16 {
        self.0.op
    }

    async fn sender_mac(&self) -> String {
        mac_address(self.0.sender_mac)
    }

    async fn sender_ip(&self) -> String {
        self.0.sender_ip.to_string()
    }

    async fn target_mac(&self) -> String {
        mac_address(self.0.target_mac)
    }

    async fn target_ip(&self) -> String {
        self.0.target_ip.to_string()
    }

    async fn eth_src_mac(&self) -> Option<String> {
        self.0.eth_src_mac.map(mac_address)
    }

    async fn eth_dst_mac(&self) -> Option<String> {
        self.0.eth_dst_mac.map(mac_address)
    }

    async fn gratuitous(&self) -> bool {
        self.0.gratuitous
    }

    #[graphql(flatten)]
    async fn origin(&self) -> CaptureOrigin<'_> {
        CaptureOrigin(&self.0.origin)
    }
}

/// Returns the time `nanoseconds` after the Unix epoch.
fn timestamp(nanoseconds: i64) -> async_graphql::Result<Timestamp> {
    Ok(jiff::Timestamp::from_nanosecond(i128::from(nanoseconds))?.into())
}

/// Returns a MAC address as lowercase colon-separated hexadecimal bytes.
pub(super) fn mac_address(mac: [u8; 6]) -> String {
    let [byte0, byte1, byte2, byte3, byte4, byte5] = mac;
    format!("{byte0:02x}:{byte1:02x}:{byte2:02x}:{byte3:02x}:{byte4:02x}:{byte5:02x}")
}

/// The `SysmonServiceStateChange` raw event body.
pub(super) struct SysmonServiceStateChangeBody<'a>(&'a raw_event::SysmonServiceStateChange);

#[Object]
impl SysmonServiceStateChangeBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn state(&self) -> &str {
        &self.0.state
    }

    async fn version(&self) -> &str {
        &self.0.version
    }

    async fn schema_version(&self) -> &str {
        &self.0.schema_version
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `SysmonConfigChange` raw event body.
pub(super) struct SysmonConfigChangeBody<'a>(&'a raw_event::SysmonConfigChange);

#[Object]
impl SysmonConfigChangeBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn configuration(&self) -> &str {
        &self.0.configuration
    }

    async fn configuration_file_hash(&self) -> &str {
        &self.0.configuration_file_hash
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `SysmonError` raw event body.
pub(super) struct SysmonErrorBody<'a>(&'a raw_event::SysmonError);

#[Object]
impl SysmonErrorBody<'_> {
    async fn agent_name(&self) -> &str {
        &self.0.agent_name
    }

    async fn agent_id(&self) -> &str {
        &self.0.agent_id
    }

    async fn id(&self) -> &str {
        &self.0.id
    }

    async fn description(&self) -> &str {
        &self.0.description
    }

    async fn endpoint(&self) -> Option<SentaEndpointHeader<'_>> {
        self.0.endpoint.as_ref().map(SentaEndpointHeader)
    }
}

/// The `Amsi` raw event body.
pub(super) struct AmsiBody<'a>(&'a raw_event::Amsi);

#[Object]
impl AmsiBody<'_> {
    async fn app_name(&self) -> &str {
        &self.0.app_name
    }

    async fn app_family(&self) -> &str {
        &self.0.app_family
    }

    async fn content_name(&self) -> Option<&str> {
        self.0.content_name.as_deref()
    }

    async fn session(&self) -> Option<StringNumber<u64>> {
        self.0.session.map(StringNumber)
    }

    async fn process_id(&self) -> Option<StringNumber<u32>> {
        self.0.process_id.map(StringNumber)
    }

    async fn process_start_time(&self) -> Option<StringNumber<i64>> {
        self.0.process_start_time.map(StringNumber)
    }

    async fn process_image(&self) -> Option<&str> {
        self.0.process_image.as_deref()
    }

    async fn user_sid(&self) -> Option<&str> {
        self.0.user_sid.as_deref()
    }

    async fn content_state(&self) -> &str {
        &self.0.content_state
    }

    async fn content_text(&self) -> Option<&str> {
        self.0.content_text.as_deref()
    }

    async fn content_bytes(&self) -> Option<String> {
        self.0.content_bytes.as_deref().map(hex)
    }

    async fn original_size(&self) -> StringNumber<u64> {
        StringNumber(self.0.original_size)
    }

    async fn truncated(&self) -> bool {
        self.0.truncated
    }

    async fn content_sha256(&self) -> &str {
        &self.0.content_sha256
    }

    async fn stored_sha256(&self) -> Option<&str> {
        self.0.stored_sha256.as_deref()
    }

    async fn suppressed_count(&self) -> Option<StringNumber<u64>> {
        self.0.suppressed_count.map(StringNumber)
    }

    async fn provider_dropped(&self) -> StringNumber<u64> {
        StringNumber(self.0.provider_dropped)
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The `Etw` raw event body.
pub(super) struct EtwBody<'a>(&'a raw_event::Etw);

#[Object]
impl EtwBody<'_> {
    async fn provider(&self) -> &str {
        &self.0.provider
    }

    async fn provider_guid(&self) -> String {
        self.0.provider_guid.hyphenated().to_string()
    }

    async fn event_id(&self) -> u16 {
        self.0.event_id
    }

    async fn version(&self) -> u8 {
        self.0.version
    }

    async fn level(&self) -> u8 {
        self.0.level
    }

    async fn opcode(&self) -> u8 {
        self.0.opcode
    }

    async fn task(&self) -> u16 {
        self.0.task
    }

    async fn keywords(&self) -> StringNumber<u64> {
        StringNumber(self.0.keywords)
    }

    async fn process_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.process_id)
    }

    async fn thread_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.thread_id)
    }

    async fn process_start_time(&self) -> Option<StringNumber<i64>> {
        self.0.process_start_time.map(StringNumber)
    }

    async fn process_image(&self) -> Option<&str> {
        self.0.process_image.as_deref()
    }

    async fn properties(&self) -> Vec<SentaEndpointLogField<'_>> {
        self.0
            .properties
            .iter()
            .map(SentaEndpointLogField)
            .collect()
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// Returns the name of an operating system family: `windows`, `linux`,
/// `macos` or another value as sent.
pub(super) fn os_family_name(family: &raw_event::OsFamily) -> &str {
    match family {
        raw_event::OsFamily::Windows => "windows",
        raw_event::OsFamily::Linux => "linux",
        raw_event::OsFamily::Macos => "macos",
        raw_event::OsFamily::Other(family) => family,
    }
}

/// The `MacosProcessExec` raw event body.
pub(super) struct MacosProcessExecBody<'a>(&'a raw_event::MacosProcessExec);

#[Object]
impl MacosProcessExecBody<'_> {
    async fn action(&self) -> &str {
        &self.0.action
    }

    async fn process_id(&self) -> Option<StringNumber<u32>> {
        self.0.process_id.map(StringNumber)
    }

    async fn image(&self) -> Option<&str> {
        self.0.image.as_deref()
    }

    async fn signing_id(&self) -> Option<&str> {
        self.0.signing_id.as_deref()
    }

    async fn team_id(&self) -> Option<&str> {
        self.0.team_id.as_deref()
    }

    async fn platform_binary(&self) -> Option<bool> {
        self.0.platform_binary
    }

    async fn user_id(&self) -> Option<StringNumber<u32>> {
        self.0.user_id.map(StringNumber)
    }

    async fn user(&self) -> Option<&str> {
        self.0.user.as_deref()
    }

    async fn command_line(&self) -> Option<&str> {
        self.0.command_line.as_deref()
    }

    async fn args(&self) -> &[String] {
        &self.0.args
    }

    async fn args_truncated(&self) -> Option<bool> {
        self.0.args_truncated
    }

    async fn current_directory(&self) -> Option<&str> {
        self.0.current_directory.as_deref()
    }

    async fn script_path(&self) -> Option<&str> {
        self.0.script_path.as_deref()
    }

    async fn tty(&self) -> Option<&str> {
        self.0.tty.as_deref()
    }

    async fn cdhash(&self) -> Option<&str> {
        self.0.cdhash.as_deref()
    }

    async fn sha256(&self) -> Option<&str> {
        self.0.sha256.as_deref()
    }

    async fn quarantined(&self) -> Option<bool> {
        self.0.quarantined
    }

    async fn previous_process_key(&self) -> Option<String> {
        self.0.previous_process_key.as_deref().map(hex)
    }

    async fn parent_process_key(&self) -> Option<String> {
        self.0.parent_process_key.as_deref().map(hex)
    }

    async fn parent_process_id(&self) -> Option<StringNumber<u32>> {
        self.0.parent_process_id.map(StringNumber)
    }

    async fn parent_image(&self) -> Option<&str> {
        self.0.parent_image.as_deref()
    }

    async fn parent_command_line(&self) -> Option<&str> {
        self.0.parent_command_line.as_deref()
    }

    async fn responsible_process_key(&self) -> Option<String> {
        self.0.responsible_process_key.as_deref().map(hex)
    }

    async fn responsible_image(&self) -> Option<&str> {
        self.0.responsible_image.as_deref()
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The `MacosProcessExit` raw event body.
pub(super) struct MacosProcessExitBody<'a>(&'a raw_event::MacosProcessExit);

#[Object]
impl MacosProcessExitBody<'_> {
    async fn action(&self) -> &str {
        &self.0.action
    }

    async fn process_id(&self) -> Option<StringNumber<u32>> {
        self.0.process_id.map(StringNumber)
    }

    async fn image(&self) -> Option<&str> {
        self.0.image.as_deref()
    }

    async fn signing_id(&self) -> Option<&str> {
        self.0.signing_id.as_deref()
    }

    async fn team_id(&self) -> Option<&str> {
        self.0.team_id.as_deref()
    }

    async fn platform_binary(&self) -> Option<bool> {
        self.0.platform_binary
    }

    async fn user_id(&self) -> Option<StringNumber<u32>> {
        self.0.user_id.map(StringNumber)
    }

    async fn user(&self) -> Option<&str> {
        self.0.user.as_deref()
    }

    async fn exit_code(&self) -> Option<i32> {
        self.0.exit_code
    }

    async fn signal(&self) -> Option<i32> {
        self.0.signal
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The `MacosFile` raw event body.
pub(super) struct MacosFileBody<'a>(&'a raw_event::MacosFile);

#[Object]
impl MacosFileBody<'_> {
    async fn action(&self) -> &str {
        &self.0.action
    }

    async fn process_id(&self) -> Option<StringNumber<u32>> {
        self.0.process_id.map(StringNumber)
    }

    async fn image(&self) -> Option<&str> {
        self.0.image.as_deref()
    }

    async fn signing_id(&self) -> Option<&str> {
        self.0.signing_id.as_deref()
    }

    async fn team_id(&self) -> Option<&str> {
        self.0.team_id.as_deref()
    }

    async fn platform_binary(&self) -> Option<bool> {
        self.0.platform_binary
    }

    async fn user_id(&self) -> Option<StringNumber<u32>> {
        self.0.user_id.map(StringNumber)
    }

    async fn user(&self) -> Option<&str> {
        self.0.user.as_deref()
    }

    async fn target_filename(&self) -> Option<&str> {
        self.0.target_filename.as_deref()
    }

    async fn previous_filename(&self) -> Option<&str> {
        self.0.previous_filename.as_deref()
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The `MacosNetwork` raw event body.
pub(super) struct MacosNetworkBody<'a>(&'a raw_event::MacosNetwork);

#[Object]
impl MacosNetworkBody<'_> {
    async fn action(&self) -> &str {
        &self.0.action
    }

    async fn flow_id(&self) -> String {
        self.0.flow_id.hyphenated().to_string()
    }

    async fn process_id(&self) -> Option<StringNumber<u32>> {
        self.0.process_id.map(StringNumber)
    }

    async fn image(&self) -> Option<&str> {
        self.0.image.as_deref()
    }

    async fn signing_id(&self) -> Option<&str> {
        self.0.signing_id.as_deref()
    }

    async fn team_id(&self) -> Option<&str> {
        self.0.team_id.as_deref()
    }

    async fn platform_binary(&self) -> Option<bool> {
        self.0.platform_binary
    }

    async fn user_id(&self) -> Option<StringNumber<u32>> {
        self.0.user_id.map(StringNumber)
    }

    async fn user(&self) -> Option<&str> {
        self.0.user.as_deref()
    }

    async fn via_process_id(&self) -> Option<StringNumber<u32>> {
        self.0.via_process_id.map(StringNumber)
    }

    async fn via_image(&self) -> Option<&str> {
        self.0.via_image.as_deref()
    }

    async fn protocol(&self) -> Option<u8> {
        self.0.protocol
    }

    async fn initiated(&self) -> Option<bool> {
        self.0.initiated
    }

    async fn local_ip(&self) -> Option<String> {
        self.0.local_ip.map(|ip| ip.to_string())
    }

    async fn local_port(&self) -> Option<u16> {
        self.0.local_port
    }

    async fn remote_ip(&self) -> Option<String> {
        self.0.remote_ip.map(|ip| ip.to_string())
    }

    async fn remote_port(&self) -> Option<u16> {
        self.0.remote_port
    }

    async fn remote_hostname(&self) -> Option<&str> {
        self.0.remote_hostname.as_deref()
    }

    async fn dns_query(&self) -> Option<&str> {
        self.0.dns_query.as_deref()
    }

    async fn dns_count(&self) -> Option<StringNumber<u32>> {
        self.0.dns_count.map(StringNumber)
    }

    async fn ended_at(&self) -> Option<StringNumber<i64>> {
        self.0.ended_at.map(StringNumber)
    }

    async fn bytes_in(&self) -> Option<StringNumber<u64>> {
        self.0.bytes_in.map(StringNumber)
    }

    async fn bytes_out(&self) -> Option<StringNumber<u64>> {
        self.0.bytes_out.map(StringNumber)
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}

/// The `MacosEvent` raw event body.
pub(super) struct MacosEventBody<'a>(&'a raw_event::MacosEvent);

#[Object]
impl MacosEventBody<'_> {
    async fn senta_kind(&self) -> u16 {
        self.0.senta_kind
    }

    async fn event(&self) -> &str {
        &self.0.event
    }

    async fn process_id(&self) -> Option<StringNumber<u32>> {
        self.0.process_id.map(StringNumber)
    }

    async fn image(&self) -> Option<&str> {
        self.0.image.as_deref()
    }

    async fn signing_id(&self) -> Option<&str> {
        self.0.signing_id.as_deref()
    }

    async fn team_id(&self) -> Option<&str> {
        self.0.team_id.as_deref()
    }

    async fn platform_binary(&self) -> Option<bool> {
        self.0.platform_binary
    }

    async fn user_id(&self) -> Option<StringNumber<u32>> {
        self.0.user_id.map(StringNumber)
    }

    async fn user(&self) -> Option<&str> {
        self.0.user.as_deref()
    }

    async fn submitter_image(&self) -> Option<&str> {
        self.0.submitter_image.as_deref()
    }

    async fn fields(&self) -> Vec<SentaEndpointLogField<'_>> {
        self.0.fields.iter().map(SentaEndpointLogField).collect()
    }

    async fn endpoint(&self) -> SentaEndpointHeader<'_> {
        SentaEndpointHeader(&self.0.endpoint)
    }
}
