//! The GraphQL types of supported detection event details.
//!
//! A variant holding a struct exposes every field of that struct; a variant
//! holding nothing exposes only its detection model. An integer type wider
//! than a signed 32-bit integer is a `StringNumber`.

use async_graphql::{Enum, Object, SimpleObject, StringNumber, Union};
use review_protocol::types::{self as protocol, raw_event};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};

use super::{
    body::{ArpBody, mac_address, os_family_name},
    detection::EndpointRole,
};
use crate::graphql::{
    filter::{DetectionModel, IndicatorKind, RawEventKind},
    hex,
    rule_likeness::RuleLikeness,
    timestamp::Timestamp,
};

mod account_ipv6;
mod reverse_connection;
mod smb_files;

use account_ipv6::{
    AccountEnumerationDetail, AsRepRoastingDetail, Ipv6AddressConflictDetail,
    NetworkKerberoastingDetail, NetworkPasswordGuessingDetail, NetworkPasswordSprayDetail,
    RogueIpv6RouterDetail,
};
use reverse_connection::ReverseConnectionDetail;
use smb_files::{CredentialStoreReadDetail, RemoteFileEncryptionDetail};

/// What a detection model found, as its own detail.
#[derive(Union)]
pub(super) enum Detail<'a> {
    WatchlistMatch(WatchlistMatchDetail<'a>),
    CryptocurrencyMiningPool(CryptocurrencyMiningPoolDetail<'a>),
    LockyRansomware(LockyRansomwareDetail),
    SuspiciousTlsTraffic(SuspiciousTlsTrafficDetail),
    PortScan(PortScanDetail<'a>),
    MultiHostPortScan(MultiHostPortScanDetail<'a>),
    ExternalDdos(ExternalDdosDetail<'a>),
    RdpBruteForce(RdpBruteForceDetail<'a>),
    FtpBruteForce(FtpBruteForceDetail<'a>),
    RepeatedHttpSessions(RepeatedHttpSessionsDetail<'a>),
    FtpPlainText(FtpPlainTextDetail),
    LdapPlainText(LdapPlainTextDetail),
    NonBrowser(NonBrowserDetail),
    TorExitNode(TorExitNodeDetail),
    DomainGenerationAlgorithm(DomainGenerationAlgorithmDetail),
    DnsCovertChannel(DnsCovertChannelDetail),
    UnusualDestinationPattern(UnusualDestinationPatternDetail<'a>),
    LabelDbMatch(LabelDbMatchDetail<'a>),
    FarOutlier(FarOutlierDetail<'a>),
    WindowOutlier(WindowOutlierDetail<'a>),
    EtSignature(EtSignatureDetail<'a>),
    EtPolicySignature(EtPolicySignatureDetail<'a>),
    SigmaSignature(SigmaSignatureDetail<'a>),
    ArpDhcpMismatch(ArpDhcpMismatchDetail<'a>),
    RogueDhcpServer(RogueDhcpServerDetail<'a>),
    ThreatFeedMatch(ThreatFeedMatchDetail<'a>),
    ScenarioMatch(ScenarioMatchDetail<'a>),
    PolicyScenarioMatch(PolicyScenarioMatchDetail<'a>),
    AgenticAttackSignature(AgenticAttackSignatureDetail<'a>),
    AgenticAttackIndicator(AgenticAttackIndicatorDetail<'a>),
    HostLogonBruteForce(HostLogonBruteForceDetail<'a>),
    PasswordSpray(PasswordSprayDetail<'a>),
    DefenderAlert(DefenderAlertDetail<'a>),
    Kerberoasting(KerberoastingDetail<'a>),
    HostStateChange(HostStateChangeDetail<'a>),
    EndpointTelemetryGap(EndpointTelemetryGapDetail<'a>),
    RepeatedOutlier(RepeatedOutlierDetail<'a>),
    SourceConcentratedOutlier(SourceConcentratedOutlierDetail<'a>),
    ClusterNovelty(ClusterNoveltyDetail<'a>),
    ClusterInflowSurge(ClusterInflowSurgeDetail<'a>),
    EndpointVerdict(EndpointVerdictDetail<'a>),
    CustomerFirstSeenBinary(CustomerFirstSeenBinaryDetail<'a>),
    WindowClusterNovelty(WindowClusterNoveltyDetail<'a>),
    WindowClusterShift(WindowClusterShiftDetail<'a>),
    TimeOfWeekDeviation(TimeOfWeekDeviationDetail<'a>),
    TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail<'a>),
    EmergingPattern(EmergingPatternDetail<'a>),
    PeriodicConnections(PeriodicConnectionsDetail<'a>),
    LargeOutboundTransfer(LargeOutboundTransferDetail<'a>),
    NewDestinationUpload(NewDestinationUploadDetail<'a>),
    RemoteExecutionFirstSeen(RemoteExecutionFirstSeenDetail<'a>),
    RemoteAdminFirstSeen(RemoteAdminFirstSeenDetail<'a>),
    RemoteAdminFanOut(RemoteAdminFanOutDetail<'a>),
    ListedAddressLogon(ListedAddressLogonDetail<'a>),
    RoastedAccountLogon(RoastedAccountLogonDetail<'a>),
    SnortSignature(SnortSignatureDetail<'a>),
    YaraSignature(YaraSignatureDetail<'a>),
    NetworkPasswordSpray(NetworkPasswordSprayDetail<'a>),
    NetworkPasswordGuessing(NetworkPasswordGuessingDetail<'a>),
    AccountEnumeration(AccountEnumerationDetail<'a>),
    NetworkKerberoasting(NetworkKerberoastingDetail<'a>),
    AsRepRoasting(AsRepRoastingDetail<'a>),
    RogueIpv6Router(RogueIpv6RouterDetail<'a>),
    Ipv6AddressConflict(Ipv6AddressConflictDetail<'a>),
    RemoteFileEncryption(RemoteFileEncryptionDetail<'a>),
    CredentialStoreRead(CredentialStoreReadDetail<'a>),
    ReverseConnection(ReverseConnectionDetail<'a>),
}

impl<'a> TryFrom<&'a protocol::Detail> for Detail<'a> {
    type Error = async_graphql::Error;

    // Keep every protocol detail in one exhaustive match.
    #[allow(clippy::too_many_lines)]
    fn try_from(detail: &'a protocol::Detail) -> Result<Self, Self::Error> {
        // No wildcard arm: a detail added to review-protocol must be mapped.
        Ok(match detail {
            protocol::Detail::ReverseConnection(detail) => {
                Self::ReverseConnection(ReverseConnectionDetail(detail))
            }
            protocol::Detail::PeriodicConnections(detail) => {
                Self::PeriodicConnections(PeriodicConnectionsDetail(detail))
            }
            protocol::Detail::LargeOutboundTransfer(detail) => {
                Self::LargeOutboundTransfer(LargeOutboundTransferDetail(detail))
            }
            protocol::Detail::NewDestinationUpload(detail) => {
                Self::NewDestinationUpload(NewDestinationUploadDetail(detail))
            }
            protocol::Detail::RemoteExecutionFirstSeen(detail) => {
                Self::RemoteExecutionFirstSeen(RemoteExecutionFirstSeenDetail(detail))
            }
            protocol::Detail::RemoteAdminFirstSeen(detail) => {
                Self::RemoteAdminFirstSeen(RemoteAdminFirstSeenDetail(detail))
            }
            protocol::Detail::RemoteAdminFanOut(detail) => {
                Self::RemoteAdminFanOut(RemoteAdminFanOutDetail(detail))
            }
            protocol::Detail::EmergingPattern(detail) => {
                Self::EmergingPattern(EmergingPatternDetail(detail))
            }
            protocol::Detail::RepeatedOutlier(detail) => {
                Self::RepeatedOutlier(RepeatedOutlierDetail(detail))
            }
            protocol::Detail::SourceConcentratedOutlier(detail) => {
                Self::SourceConcentratedOutlier(SourceConcentratedOutlierDetail(detail))
            }
            protocol::Detail::ClusterNovelty(detail) => {
                Self::ClusterNovelty(ClusterNoveltyDetail(detail))
            }
            protocol::Detail::ClusterInflowSurge(detail) => {
                Self::ClusterInflowSurge(ClusterInflowSurgeDetail(detail))
            }
            protocol::Detail::EndpointVerdict(detail) => {
                Self::EndpointVerdict(EndpointVerdictDetail(detail))
            }
            protocol::Detail::CustomerFirstSeenBinary(detail) => {
                Self::CustomerFirstSeenBinary(CustomerFirstSeenBinaryDetail(detail))
            }

            protocol::Detail::ArpDhcpMismatch(detail) => {
                Self::ArpDhcpMismatch(ArpDhcpMismatchDetail(detail))
            }
            protocol::Detail::RogueDhcpServer(detail) => {
                Self::RogueDhcpServer(RogueDhcpServerDetail(detail))
            }
            protocol::Detail::EtSignature(detail) => Self::EtSignature(EtSignatureDetail(detail)),
            protocol::Detail::EtPolicySignature(detail) => {
                Self::EtPolicySignature(EtPolicySignatureDetail(detail))
            }
            protocol::Detail::SigmaSignature(detail) => {
                Self::SigmaSignature(SigmaSignatureDetail(detail))
            }
            protocol::Detail::WatchlistMatch(detail) => {
                Self::WatchlistMatch(WatchlistMatchDetail(detail))
            }
            protocol::Detail::CryptocurrencyMiningPool(detail) => {
                Self::CryptocurrencyMiningPool(CryptocurrencyMiningPoolDetail(detail))
            }
            protocol::Detail::LockyRansomware => Self::LockyRansomware(LockyRansomwareDetail),
            protocol::Detail::SuspiciousTlsTraffic => {
                Self::SuspiciousTlsTraffic(SuspiciousTlsTrafficDetail)
            }
            protocol::Detail::PortScan(detail) => Self::PortScan(PortScanDetail(detail)),
            protocol::Detail::MultiHostPortScan(detail) => {
                Self::MultiHostPortScan(MultiHostPortScanDetail(detail))
            }
            protocol::Detail::ExternalDdos(detail) => {
                Self::ExternalDdos(ExternalDdosDetail(detail))
            }
            protocol::Detail::RdpBruteForce(detail) => {
                Self::RdpBruteForce(RdpBruteForceDetail(detail))
            }
            protocol::Detail::FtpBruteForce(detail) => {
                Self::FtpBruteForce(FtpBruteForceDetail(detail))
            }
            protocol::Detail::RepeatedHttpSessions(detail) => {
                Self::RepeatedHttpSessions(RepeatedHttpSessionsDetail(detail))
            }
            protocol::Detail::FtpPlainText => Self::FtpPlainText(FtpPlainTextDetail),
            protocol::Detail::LdapPlainText => Self::LdapPlainText(LdapPlainTextDetail),
            protocol::Detail::NonBrowser => Self::NonBrowser(NonBrowserDetail),
            protocol::Detail::TorExitNode => Self::TorExitNode(TorExitNodeDetail),
            protocol::Detail::DomainGenerationAlgorithm => {
                Self::DomainGenerationAlgorithm(DomainGenerationAlgorithmDetail)
            }
            protocol::Detail::DnsCovertChannel => Self::DnsCovertChannel(DnsCovertChannelDetail),
            protocol::Detail::UnusualDestinationPattern(detail) => {
                Self::UnusualDestinationPattern(UnusualDestinationPatternDetail(detail))
            }
            protocol::Detail::LabelDbMatch(detail) => {
                Self::LabelDbMatch(LabelDbMatchDetail(detail))
            }
            protocol::Detail::FarOutlier(detail) => Self::FarOutlier(FarOutlierDetail(detail)),
            protocol::Detail::WindowOutlier(detail) => {
                Self::WindowOutlier(WindowOutlierDetail(detail))
            }
            protocol::Detail::WindowClusterNovelty(detail) => {
                Self::WindowClusterNovelty(WindowClusterNoveltyDetail(detail))
            }
            protocol::Detail::WindowClusterShift(detail) => {
                Self::WindowClusterShift(WindowClusterShiftDetail(detail))
            }
            protocol::Detail::TimeOfWeekDeviation(detail) => {
                Self::TimeOfWeekDeviation(TimeOfWeekDeviationDetail(detail))
            }
            protocol::Detail::TimeSeriesFirstSeen(detail) => {
                Self::TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail(detail))
            }
            protocol::Detail::ScenarioMatch(detail) => {
                Self::ScenarioMatch(ScenarioMatchDetail(detail))
            }
            protocol::Detail::PolicyScenarioMatch(detail) => {
                Self::PolicyScenarioMatch(PolicyScenarioMatchDetail(detail))
            }
            protocol::Detail::ThreatFeedMatch(detail) => {
                Self::ThreatFeedMatch(ThreatFeedMatchDetail(detail))
            }
            protocol::Detail::AgenticAttackSignature(detail) => {
                Self::AgenticAttackSignature(AgenticAttackSignatureDetail(detail))
            }
            protocol::Detail::AgenticAttackIndicator(detail) => {
                Self::AgenticAttackIndicator(AgenticAttackIndicatorDetail(detail))
            }
            protocol::Detail::HostLogonBruteForce(detail) => {
                Self::HostLogonBruteForce(HostLogonBruteForceDetail(detail))
            }
            protocol::Detail::PasswordSpray(detail) => {
                Self::PasswordSpray(PasswordSprayDetail(detail))
            }
            protocol::Detail::DefenderAlert(detail) => {
                Self::DefenderAlert(DefenderAlertDetail(detail))
            }
            protocol::Detail::Kerberoasting(detail) => {
                Self::Kerberoasting(KerberoastingDetail(detail))
            }
            protocol::Detail::HostStateChange(detail) => {
                Self::HostStateChange(HostStateChangeDetail(detail))
            }
            protocol::Detail::EndpointTelemetryGap(detail) => {
                Self::EndpointTelemetryGap(EndpointTelemetryGapDetail(detail))
            }
            protocol::Detail::ListedAddressLogon(detail) => {
                Self::ListedAddressLogon(ListedAddressLogonDetail(detail))
            }
            protocol::Detail::RoastedAccountLogon(detail) => {
                Self::RoastedAccountLogon(RoastedAccountLogonDetail(detail))
            }
            protocol::Detail::SnortSignature(detail) => {
                Self::SnortSignature(SnortSignatureDetail(detail))
            }
            protocol::Detail::NetworkPasswordSpray(detail) => {
                Self::NetworkPasswordSpray(NetworkPasswordSprayDetail(detail))
            }
            protocol::Detail::NetworkPasswordGuessing(detail) => {
                Self::NetworkPasswordGuessing(NetworkPasswordGuessingDetail(detail))
            }
            protocol::Detail::AccountEnumeration(detail) => {
                Self::AccountEnumeration(AccountEnumerationDetail(detail))
            }
            protocol::Detail::NetworkKerberoasting(detail) => {
                Self::NetworkKerberoasting(NetworkKerberoastingDetail(detail))
            }
            protocol::Detail::AsRepRoasting(detail) => {
                Self::AsRepRoasting(AsRepRoastingDetail(detail))
            }
            protocol::Detail::RogueIpv6Router(detail) => {
                Self::RogueIpv6Router(RogueIpv6RouterDetail(detail))
            }
            protocol::Detail::Ipv6AddressConflict(detail) => {
                Self::Ipv6AddressConflict(Ipv6AddressConflictDetail(detail))
            }
            protocol::Detail::RemoteFileEncryption(detail) => {
                Self::RemoteFileEncryption(RemoteFileEncryptionDetail(detail))
            }
            protocol::Detail::CredentialStoreRead(detail) => {
                Self::CredentialStoreRead(CredentialStoreReadDetail(detail))
            }
            protocol::Detail::YaraSignature(detail) => {
                Self::YaraSignature(YaraSignatureDetail(detail))
            }
        })
    }
}

/// YARA rules matched the content of a script that ran, an AMSI raw event.
/// There is one detection per script content, however many rules matched.
pub(super) struct YaraSignatureDetail<'a>(&'a protocol::YaraSignatureDetail);

/// YARA rules matched the content of a script that ran, an AMSI raw event.
/// There is one detection per script content, however many rules matched.
#[Object]
impl YaraSignatureDetail<'_> {
    /// The source of the rules.
    async fn source(&self) -> crate::graphql::signature::SignatureSource {
        self.0.source.into()
    }

    /// The source package version.
    async fn source_version(&self) -> &str {
        &self.0.source_version
    }

    /// The converter version.
    async fn converter_version(&self) -> &str {
        &self.0.converter_version
    }

    /// At most 16 matched rules, the highest score first, then by id.
    async fn rules(&self) -> Vec<YaraMatchedRule<'_>> {
        self.0.rules.iter().map(YaraMatchedRule).collect()
    }

    /// Further matched rules, grouped by author.
    async fn other_rules(&self) -> Vec<YaraRulesByAuthor<'_>> {
        self.0.other_rules.iter().map(YaraRulesByAuthor).collect()
    }

    /// The number of matched rules in neither list.
    async fn omitted_rules(&self) -> StringNumber<u64> {
        StringNumber(self.0.omitted_rules)
    }

    /// The bytes of content scanned.
    async fn scanned_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.scanned_bytes)
    }

    /// The raw event's own `truncated`, which can be true for text that is complete.
    async fn truncated(&self) -> bool {
        self.0.truncated
    }

    /// This detection reached the engine's limit for the endpoint. Further detections
    /// of this model for the endpoint may be withheld for a while; `detectionsOverCap` counts them.
    async fn endpoint_cap_reached(&self) -> bool {
        self.0.endpoint_cap_reached
    }
}

/// A matched YARA rule and its attribution.
pub(super) struct YaraMatchedRule<'a>(&'a protocol::YaraMatchedRule);

/// A matched YARA rule and its attribution.
#[Object]
impl YaraMatchedRule<'_> {
    /// The rule's name in the package.
    async fn rule_id(&self) -> &str {
        &self.0.id
    }

    /// The rule's title.
    async fn title(&self) -> &str {
        &self.0.title
    }

    /// Some rule licenses require the author to be named: a client that shows or
    /// exports a rule's id or title has to show its author with it.
    async fn author(&self) -> &str {
        &self.0.author
    }

    /// Major, Minor or Informational, derived from the score.
    async fn severity(&self) -> &str {
        &self.0.severity
    }

    /// The rule's score from 0 to 100; null if it has none.
    async fn score(&self) -> Option<u8> {
        self.0.score
    }

    /// The rule's reference, if any.
    async fn reference(&self) -> Option<&str> {
        self.0.reference.as_deref()
    }

    /// The rule's license URL.
    async fn license_url(&self) -> &str {
        &self.0.license_url
    }

    /// At most 8 matched strings.
    async fn strings(&self) -> Vec<YaraMatchedString<'_>> {
        self.0.strings.iter().map(YaraMatchedString).collect()
    }
}

/// A matched string's location in the scanned content.
pub(super) struct YaraMatchedString<'a>(&'a protocol::YaraMatchedString);

/// A matched string's location in the scanned content.
#[Object]
impl YaraMatchedString<'_> {
    /// The string's name in the rule, never its value.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// The offset of its first match in bytes of the scanned content, not characters.
    async fn offset(&self) -> StringNumber<u64> {
        StringNumber(self.0.offset)
    }

    /// The length of its first match in bytes of the scanned content, not characters.
    async fn length(&self) -> StringNumber<u64> {
        StringNumber(self.0.length)
    }
}

/// Further matched YARA rules with their author.
pub(super) struct YaraRulesByAuthor<'a>(&'a protocol::YaraRulesByAuthor);

/// Further matched YARA rules with their author.
#[Object]
impl YaraRulesByAuthor<'_> {
    /// Some rule licenses require the author to be named: a client that shows or
    /// exports a rule's id or title has to show its author with it.
    async fn author(&self) -> &str {
        &self.0.author
    }

    /// The rules' names in the package.
    async fn rule_ids(&self) -> &[String] {
        &self.0.ids
    }
}

/// The detail of a `WatchlistMatch` detection event.
pub(super) struct WatchlistMatchDetail<'a>(&'a protocol::WatchlistMatchDetail);

#[Object]
impl WatchlistMatchDetail<'_> {
    async fn entry_id(&self) -> StringNumber<u64> {
        StringNumber(self.0.entry_id)
    }

    async fn matched_side(&self) -> EndpointRole {
        self.0.matched_side.into()
    }

    async fn raw_event_count(&self) -> StringNumber<u64> {
        StringNumber(self.0.raw_event_count)
    }

    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }

    async fn closed_early(&self) -> bool {
        self.0.closed_early
    }
}

/// The detail of a `CryptocurrencyMiningPool` detection event.
pub(super) struct CryptocurrencyMiningPoolDetail<'a>(&'a protocol::CryptocurrencyMiningPoolDetail);

#[Object]
impl CryptocurrencyMiningPoolDetail<'_> {
    async fn coins(&self) -> &[String] {
        &self.0.coins
    }
}

/// The detail of a `LockyRansomware` detection event, which carries nothing but its
/// detection model.
pub(super) struct LockyRansomwareDetail;

#[Object]
impl LockyRansomwareDetail {
    /// The detection model, always `LOCKY_RANSOMWARE`.
    async fn detection_model(&self) -> DetectionModel {
        DetectionModel::LockyRansomware
    }
}

/// The detail of a `SuspiciousTlsTraffic` detection event, which carries nothing but its
/// detection model.
pub(super) struct SuspiciousTlsTrafficDetail;

#[Object]
impl SuspiciousTlsTrafficDetail {
    /// The detection model, always `SUSPICIOUS_TLS_TRAFFIC`.
    async fn detection_model(&self) -> DetectionModel {
        DetectionModel::SuspiciousTlsTraffic
    }
}

/// The detail of a `PortScan` detection event.
pub(super) struct PortScanDetail<'a>(&'a protocol::PortScanDetail);

#[Object]
impl PortScanDetail<'_> {
    async fn resp_ports(&self) -> &[u16] {
        &self.0.resp_ports
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }
}

/// The detail of a `MultiHostPortScan` detection event.
pub(super) struct MultiHostPortScanDetail<'a>(&'a protocol::MultiHostPortScanDetail);

#[Object]
impl MultiHostPortScanDetail<'_> {
    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `ExternalDdos` detection event.
pub(super) struct ExternalDdosDetail<'a>(&'a protocol::ExternalDdosDetail);

#[Object]
impl ExternalDdosDetail<'_> {
    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `RdpBruteForce` detection event.
pub(super) struct RdpBruteForceDetail<'a>(&'a protocol::RdpBruteForceDetail);

#[Object]
impl RdpBruteForceDetail<'_> {
    async fn proto(&self) -> u8 {
        self.0.proto
    }

    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `FtpBruteForce` detection event.
pub(super) struct FtpBruteForceDetail<'a>(&'a protocol::FtpBruteForceDetail);

#[Object]
impl FtpBruteForceDetail<'_> {
    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }

    /// The distinct user names of the refused logins counted, in the order in which they were first seen. It can be shorter than `refusedLogins`: logins can name the same user, and a login without a user name, or beyond the engine's limit of names, is counted but not listed
    async fn user_list(&self) -> &[String] {
        &self.0.user_list
    }

    async fn is_internal(&self) -> bool {
        self.0.is_internal
    }

    /// The number of logins that the server refused and that the detection counted
    async fn refused_logins(&self) -> StringNumber<u64> {
        StringNumber(self.0.refused_logins)
    }
}

/// The detail of a `RepeatedHttpSessions` detection event.
pub(super) struct RepeatedHttpSessionsDetail<'a>(&'a protocol::RepeatedHttpSessionsDetail);

#[Object]
impl RepeatedHttpSessionsDetail<'_> {
    async fn orig_port(&self) -> u16 {
        self.0.orig_port
    }

    async fn resp_port(&self) -> u16 {
        self.0.resp_port
    }

    async fn proto(&self) -> u8 {
        self.0.proto
    }
}

/// The detail of a `FtpPlainText` detection event, which carries nothing but its
/// detection model.
pub(super) struct FtpPlainTextDetail;

#[Object]
impl FtpPlainTextDetail {
    /// The detection model, always `FTP_PLAIN_TEXT`.
    async fn detection_model(&self) -> DetectionModel {
        DetectionModel::FtpPlainText
    }
}

/// The detail of a `LdapPlainText` detection event, which carries nothing but its
/// detection model.
pub(super) struct LdapPlainTextDetail;

#[Object]
impl LdapPlainTextDetail {
    /// The detection model, always `LDAP_PLAIN_TEXT`.
    async fn detection_model(&self) -> DetectionModel {
        DetectionModel::LdapPlainText
    }
}

/// The detail of a `NonBrowser` detection event, which carries nothing but its
/// detection model.
pub(super) struct NonBrowserDetail;

#[Object]
impl NonBrowserDetail {
    /// The detection model, always `NON_BROWSER`.
    async fn detection_model(&self) -> DetectionModel {
        DetectionModel::NonBrowser
    }
}

/// The detail of a `TorExitNode` detection event, which carries nothing but its
/// detection model.
pub(super) struct TorExitNodeDetail;

#[Object]
impl TorExitNodeDetail {
    /// The detection model, always `TOR_EXIT_NODE`.
    async fn detection_model(&self) -> DetectionModel {
        DetectionModel::TorExitNode
    }
}

/// The detail of a `DomainGenerationAlgorithm` detection event, which carries nothing but its
/// detection model.
pub(super) struct DomainGenerationAlgorithmDetail;

#[Object]
impl DomainGenerationAlgorithmDetail {
    /// The detection model, always `DOMAIN_GENERATION_ALGORITHM`.
    async fn detection_model(&self) -> DetectionModel {
        DetectionModel::DomainGenerationAlgorithm
    }
}

/// The detail of a `DnsCovertChannel` detection event, which carries nothing but its
/// detection model.
pub(super) struct DnsCovertChannelDetail;

#[Object]
impl DnsCovertChannelDetail {
    /// The detection model, always `DNS_COVERT_CHANNEL`.
    async fn detection_model(&self) -> DetectionModel {
        DetectionModel::DnsCovertChannel
    }
}

/// The detail of a `UnusualDestinationPattern` detection event.
pub(super) struct UnusualDestinationPatternDetail<'a>(
    &'a protocol::UnusualDestinationPatternDetail,
);

#[Object]
impl UnusualDestinationPatternDetail<'_> {
    async fn count(&self) -> StringNumber<u64> {
        StringNumber(self.0.count)
    }

    async fn expected_mean(&self) -> f64 {
        self.0.expected_mean
    }

    async fn std_deviation(&self) -> f64 {
        self.0.std_deviation
    }

    async fn z_score(&self) -> f64 {
        self.0.z_score
    }

    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `LabelDbMatch` detection event.
pub(super) struct LabelDbMatchDetail<'a>(&'a protocol::LabelDbMatchDetail);

/// The detail of a `LabelDbMatch` detection event: the label DB rule a raw
/// event matched.
#[Object]
impl LabelDbMatchDetail<'_> {
    /// The name of the label DB that holds the matched rule.
    async fn label_db(&self) -> &str {
        &self.0.label_db
    }

    /// The matched rule's id within `labelDb`.
    async fn rule_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.rule_id)
    }

    /// The matched rule's name.
    async fn rule_name(&self) -> &str {
        &self.0.rule_name
    }

    /// The signature that matched.
    async fn matched_to(&self) -> &str {
        &self.0.matched_to
    }

    /// The cluster of the round that the raw event belongs to.
    async fn cluster_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.cluster_id)
    }

    /// The rule's confidence, 0–1; null when the rule has none.
    async fn rule_confidence(&self) -> Option<f32> {
        self.0.rule_confidence
    }

    /// How well the rule matched, 0–1.
    async fn match_score(&self) -> f32 {
        self.0.match_score
    }
}

/// The detail of a `FarOutlier` detection event, one field per form of the
/// measure; exactly one is non-null.
pub(super) struct FarOutlierDetail<'a>(&'a protocol::FarOutlierDetail);

/// The detail of a `FarOutlier` detection event, one field per form of the
/// measure; exactly one is non-null.
#[Object]
impl FarOutlierDetail<'_> {
    /// The prefix-approach form; non-null exactly for that form.
    async fn prefix(&self) -> Option<FarOutlierPrefixDetail<'_>> {
        // No wildcard arm: a form added to review-protocol must be mapped.
        match self.0 {
            protocol::FarOutlierDetail::Prefix {
                nearest_cluster_id,
                nearest_signature,
                matched_tokens,
                prefix_len,
                diverged_token,
                pattern_count,
                truncated_in_pattern,
                rule_likeness,
            } => Some(FarOutlierPrefixDetail {
                nearest_cluster_id: *nearest_cluster_id,
                nearest_signature: nearest_signature.as_deref(),
                matched_tokens: *matched_tokens,
                prefix_len: *prefix_len,
                diverged_token: diverged_token.as_deref(),
                pattern_count: *pattern_count,
                truncated_in_pattern: *truncated_in_pattern,
                rule_likeness: rule_likeness.as_ref(),
            }),
            protocol::FarOutlierDetail::Centroid { .. }
            | protocol::FarOutlierDetail::Joint { .. } => None,
        }
    }

    /// The centroid form; non-null exactly for that form.
    async fn centroid(&self) -> Option<FarOutlierCentroidDetail<'_>> {
        match self.0 {
            protocol::FarOutlierDetail::Centroid {
                nearest_cluster_id,
                distance,
                eps,
                top_columns,
            } => Some(FarOutlierCentroidDetail {
                nearest_cluster_id: nearest_cluster_id.map(StringNumber),
                distance: *distance,
                eps: *eps,
                top_columns: top_columns
                    .iter()
                    .map(|(name, share)| DistanceColumnShare {
                        name,
                        share: *share,
                    })
                    .collect(),
            }),
            protocol::FarOutlierDetail::Prefix { .. }
            | protocol::FarOutlierDetail::Joint { .. } => None,
        }
    }

    /// The joint form; non-null exactly for that form.
    async fn joint(&self) -> Option<FarOutlierJointDetail<'_>> {
        match self.0 {
            protocol::FarOutlierDetail::Joint {
                nearest_cluster_id,
                distance,
                eps,
                prefix_share,
                numeric_share,
                top_columns,
            } => Some(FarOutlierJointDetail {
                nearest_cluster_id: nearest_cluster_id.map(StringNumber),
                distance: *distance,
                eps: *eps,
                prefix_share: *prefix_share,
                numeric_share: *numeric_share,
                top_columns: top_columns
                    .iter()
                    .map(|(name, share)| DistanceColumnShare {
                        name,
                        share: *share,
                    })
                    .collect(),
            }),
            protocol::FarOutlierDetail::Prefix { .. }
            | protocol::FarOutlierDetail::Centroid { .. } => None,
        }
    }
}

/// The prefix-approach form of a `FarOutlier` detail, measured against the
/// best prefix.
pub(super) struct FarOutlierPrefixDetail<'a> {
    nearest_cluster_id: Option<u32>,
    nearest_signature: Option<&'a str>,
    matched_tokens: u32,
    prefix_len: u32,
    diverged_token: Option<&'a str>,
    pattern_count: u64,
    truncated_in_pattern: u64,
    rule_likeness: Option<&'a protocol::RuleLikeness>,
}

/// The prefix-approach form of a `FarOutlier` detail, measured against the
/// best prefix.
#[Object]
impl FarOutlierPrefixDetail<'_> {
    /// The cluster of the best prefix; null when there is no cluster prefix.
    async fn nearest_cluster_id(&self) -> Option<StringNumber<u32>> {
        self.nearest_cluster_id.map(StringNumber)
    }

    /// The signature of the best prefix's cluster; null when there is no
    /// cluster prefix.
    async fn nearest_signature(&self) -> Option<&str> {
        self.nearest_signature
    }

    /// The number of leading tokens of the outlier's pattern equal to the
    /// best prefix's, which is also the 0-based position where they diverge.
    async fn matched_tokens(&self) -> StringNumber<u32> {
        StringNumber(self.matched_tokens)
    }

    /// The best prefix's length in tokens.
    async fn prefix_len(&self) -> StringNumber<u32> {
        StringNumber(self.prefix_len)
    }

    /// The outlier's token at the position `matchedTokens` names; null when
    /// the pattern has no token there.
    async fn diverged_token(&self) -> Option<&str> {
        self.diverged_token
    }

    /// The number of the round's raw events with this pattern.
    async fn pattern_count(&self) -> StringNumber<u64> {
        StringNumber(self.pattern_count)
    }

    /// The number of this pattern's detection events dropped by the
    /// per-pattern cap.
    async fn truncated_in_pattern(&self) -> StringNumber<u64> {
        StringNumber(self.truncated_in_pattern)
    }

    /// The signature rules with words similar to those of the raw events
    /// behind the detection, as stored with it, a rule turned off since then
    /// included; null when the clustering type has no rule likeness. The rules
    /// did not match, and this does not identify an attack.
    async fn rule_likeness(&self) -> Option<RuleLikeness> {
        self.rule_likeness.map(Into::into)
    }
}

/// The detail of a `WindowOutlier` detection event: a window of a time
/// series that lies far from every cluster of the model.
pub(super) struct WindowOutlierDetail<'a>(&'a protocol::WindowOutlierDetail);

/// The detail of a `WindowOutlier` detection event: a window of a time
/// series that lies far from every cluster of the model.
#[Object]
impl WindowOutlierDetail<'_> {
    /// The time series the window belongs to, `<policy id>/<IP>`.
    async fn time_series_id(&self) -> &str {
        &self.0.time_series_id
    }

    /// The start of the window that is the outlier.
    async fn window_start(&self) -> Timestamp {
        self.0.window_start.into()
    }

    /// The cluster whose centroid is nearest to the window.
    async fn nearest_cluster_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.nearest_cluster_id)
    }

    /// The Euclidean distance from the window, after the time-series type's
    /// input transform, to the centroid of the nearest cluster.
    async fn distance(&self) -> f64 {
        self.0.distance
    }

    /// At most 3 slots of the window that differ most from the centroid.
    async fn top_slots(&self) -> Vec<SlotDeviation<'_>> {
        self.0.top_slots.iter().map(SlotDeviation).collect()
    }

    /// The number of `WindowOutlier` detections of this round and this
    /// policy that the per-round output cap cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }

    /// The number of sessions in the detection's time window that were not
    /// requested as PCAP because of the PCAP request cap; null when the
    /// engine could not look the sessions up.
    async fn pcap_truncated(&self) -> Option<StringNumber<u64>> {
        self.0.pcap_truncated.map(StringNumber)
    }
}

/// One slot of a time-series window or cluster centroid and how far it lies
/// from the centroid it is compared with.
///
/// For `WindowOutlier` the slot is the window's and the compared centroid is
/// the nearest cluster's; for `WindowClusterNovelty` the slot is the new
/// cluster centroid's and the compared centroid is the nearest existing
/// cluster's; for `WindowClusterShift` the slot is the window's and the
/// compared centroid is the host's usual cluster's.
pub(super) struct SlotDeviation<'a>(&'a protocol::SlotDeviation);

/// One slot of a time-series window or cluster centroid and how far it lies
/// from the centroid it is compared with.
///
/// For `WindowOutlier` the slot is the window's and the compared centroid is
/// the nearest cluster's; for `WindowClusterNovelty` the slot is the new
/// cluster centroid's and the compared centroid is the nearest existing
/// cluster's; for `WindowClusterShift` the slot is the window's and the
/// compared centroid is the host's usual cluster's.
#[Object]
impl SlotDeviation<'_> {
    /// The start of the slot.
    async fn slot_start(&self) -> Timestamp {
        self.0.slot_start.into()
    }

    /// The slot's value: a window's before the time-series type's input
    /// transform, a centroid's with the input transform reversed.
    async fn value(&self) -> f64 {
        self.0.value
    }

    /// The compared centroid's value for this slot, with the input transform
    /// reversed: the nearest cluster's for `WindowOutlier`, the nearest
    /// existing cluster's for `WindowClusterNovelty`, and the usual
    /// cluster's for `WindowClusterShift`.
    async fn centroid_value(&self) -> f64 {
        self.0.centroid_value
    }
}

/// The detail of a `WindowClusterNovelty` detection event: a cluster of a
/// time-series clustering model created in a round.
pub(super) struct WindowClusterNoveltyDetail<'a>(&'a protocol::WindowClusterNoveltyDetail);

/// The detail of a `WindowClusterNovelty` detection event: a cluster of a
/// time-series clustering model created in a round.
#[Object]
impl WindowClusterNoveltyDetail<'_> {
    /// The representative window's time series, `<policy id>/<IP>`.
    async fn time_series_id(&self) -> &str {
        &self.0.time_series_id
    }

    /// The representative window's start.
    async fn window_start(&self) -> Timestamp {
        self.0.window_start.into()
    }

    /// The existing cluster whose centroid has the smallest distance from the new cluster's, relative to its limit.
    async fn nearest_cluster_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.nearest_cluster_id)
    }

    /// The distance between the new cluster's centroid and that existing cluster's.
    async fn distance(&self) -> f64 {
        self.0.distance
    }

    /// The limit the distance is measured against: the larger of that existing cluster's radius and the training definition's `eps`.
    async fn eps(&self) -> f64 {
        self.0.eps
    }

    /// The number of member windows, absorbed carried outliers included.
    async fn windows(&self) -> StringNumber<u64> {
        StringNumber(self.0.windows)
    }

    /// The number of distinct member hosts.
    async fn hosts(&self) -> StringNumber<u64> {
        StringNumber(self.0.hosts)
    }

    /// At most 3 slots where the new cluster's centroid differs most from
    /// the nearest existing cluster's.
    async fn top_slots(&self) -> Vec<SlotDeviation<'_>> {
        self.0.top_slots.iter().map(SlotDeviation).collect()
    }

    /// The number of related IPs dropped to stay within the related IP cap.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }

    /// The number of `WindowClusterNovelty` detections of this round that
    /// the per-round output cap cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }

    /// The number of sessions in the detection's time window that were not
    /// requested as PCAP because of the PCAP request cap; null when the
    /// engine could not look the sessions up.
    async fn pcap_truncated(&self) -> Option<StringNumber<u64>> {
        self.0.pcap_truncated.map(StringNumber)
    }
}

/// The detail of a `WindowClusterShift` detection event: a window whose
/// cluster membership left the host's usual cluster.
///
/// When `deviceHistory` is set, a host is a device, or an IP without a known
/// device. For each day, the device's most active IP is chosen separately
/// for IPv4 and IPv6, leaving out IPs another device also used that day.
/// The window is that of a chosen IP, compared only with windows of IPs of
/// the same address family chosen on earlier days. No values are summed:
/// `distance` and `topSlots` are those of the chosen IP's window.
pub(super) struct WindowClusterShiftDetail<'a>(&'a protocol::WindowClusterShiftDetail);

/// The detail of a `WindowClusterShift` detection event: a window whose
/// cluster membership left the host's usual cluster.
///
/// When `deviceHistory` is set, a host is a device, or an IP without a known
/// device. For each day, the device's most active IP is chosen separately
/// for IPv4 and IPv6, leaving out IPs another device also used that day.
/// The window is that of a chosen IP, compared only with windows of IPs of
/// the same address family chosen on earlier days. No values are summed:
/// `distance` and `topSlots` are those of the chosen IP's window.
#[Object]
impl WindowClusterShiftDetail<'_> {
    /// The representative IP's time series, `<policy id>/<IP>`, also when
    /// `deviceHistory` is set.
    async fn time_series_id(&self) -> &str {
        &self.0.time_series_id
    }

    /// The start of the window that left the usual cluster.
    async fn window_start(&self) -> Timestamp {
        self.0.window_start.into()
    }

    /// The host's usual cluster.
    async fn usual_cluster_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.usual_cluster_id)
    }

    /// The number of history windows in the usual cluster.
    async fn usual_windows(&self) -> StringNumber<u32> {
        StringNumber(self.0.usual_windows)
    }

    /// The number of history windows in total.
    async fn history_windows(&self) -> StringNumber<u32> {
        StringNumber(self.0.history_windows)
    }

    /// The cluster the window is in; null when the window is an outlier.
    async fn current_cluster_id(&self) -> Option<StringNumber<u32>> {
        self.0.current_cluster_id.map(StringNumber)
    }

    /// The distance from the window, after the time-series type's input
    /// transform, to the usual cluster's centroid.
    async fn distance(&self) -> f64 {
        self.0.distance
    }

    /// At most 3 slots of the window that differ most from the usual
    /// cluster's centroid.
    async fn top_slots(&self) -> Vec<SlotDeviation<'_>> {
        self.0.top_slots.iter().map(SlotDeviation).collect()
    }

    /// The number of `WindowClusterShift` detections of this round and this
    /// policy that the per-round, per-policy output cap cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }

    /// The number of sessions in the detection's time window that were not
    /// requested as PCAP because of the PCAP request cap; null when the
    /// engine could not look the sessions up.
    async fn pcap_truncated(&self) -> Option<StringNumber<u64>> {
        self.0.pcap_truncated.map(StringNumber)
    }

    /// Set when the engine judged by the device that used the IP. Null when
    /// it judged by IP, as always for a customer with DAI off.
    async fn device_history(&self) -> Option<DeviceHistory<'_>> {
        self.0.device_history.as_ref().map(DeviceHistory)
    }
}

/// Device history that only explains the detection.
///
/// It is what the engine was told when it judged, so a later lookup of the
/// device can give another answer. The addresses in `otherIps` are not
/// related IPs or endpoint addresses of the event, and event filters do not
/// consider them.
pub(super) struct DeviceHistory<'a>(&'a protocol::DeviceHistory);

/// Device history that only explains the detection.
///
/// It is what the engine was told when it judged, so a later lookup of the
/// device can give another answer. The addresses in `otherIps` are not
/// related IPs or endpoint addresses of the event, and event filters do not
/// consider them.
#[Object]
impl DeviceHistory<'_> {
    /// Other IPs that the same device used in the window and that had a
    /// value above 0, largest total first, at most 16. For
    /// `TimeOfWeekDeviation`, only IPs whose values are in the sum.
    async fn other_ips(&self) -> Vec<String> {
        self.0.other_ips.iter().map(ToString::to_string).collect()
    }

    /// The number of such IPs before the cut to 16.
    async fn other_ip_count(&self) -> StringNumber<u64> {
        StringNumber(self.0.other_ip_count)
    }

    /// Whether the values used, in the window or in the history it was
    /// compared with, can include activity over a network adapter that
    /// several computers take turns using, where the computer that used it
    /// was not found. The activity may then be that of another computer.
    /// For `WindowClusterShift` the history is judged by whole days, so this
    /// can be true although nothing happened during the shared time.
    async fn shared_adapter(&self) -> bool {
        self.0.shared_adapter
    }
}

/// The judgement that decided a `TimeOfWeekDeviation` detection's score.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::DeviationBasis")]
pub(super) enum DeviationBasis {
    /// The highest-scoring slot.
    Slot,
    /// The window's day total.
    DayTotal,
}

/// The earlier windows a `TimeOfWeekDeviation` detection's usual values come
/// from.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::DeviationHistory")]
pub(super) enum DeviationHistory {
    /// Windows on the same day of the week.
    SameWeekday,
    /// Weekday windows for a weekday, weekend windows for a weekend day.
    WeekdayOrWeekend,
}

/// The detail of a `TimeOfWeekDeviation` detection event: a host or network whose
/// values deviate from its usual values for the time of the week.
///
/// When `deviceHistory` is set, a host is a device, or an IP without a known
/// device, also in `coDeviatingHosts`. Values, slots, totals and usual values
/// are those of the device, summed over its IPs. The sum can leave out some
/// of the device's IPs. For a network detection, values are counted over the
/// network's addresses.
pub(super) struct TimeOfWeekDeviationDetail<'a>(&'a protocol::TimeOfWeekDeviationDetail);

/// The detail of a `TimeOfWeekDeviation` detection event: a host or network whose
/// values deviate from its usual values for the time of the week.
///
/// When `deviceHistory` is set, a host is a device, or an IP without a known
/// device, also in `coDeviatingHosts`. Values, slots, totals and usual values
/// are those of the device, summed over its IPs. The sum can leave out some
/// of the device's IPs. For a network detection, values are counted over the
/// network's addresses.
#[Object]
impl TimeOfWeekDeviationDetail<'_> {
    /// The time series, `<policy id>/net:<name>` for a network, with the
    /// network's name percent-encoded. For a host, the representative IP's
    /// time series, `<policy id>/<IP>`, also when `deviceHistory` is set.
    async fn time_series_id(&self) -> &str {
        &self.0.time_series_id
    }

    /// The start of the window that deviates.
    async fn window_start(&self) -> Timestamp {
        self.0.window_start.into()
    }

    /// The last time, in the 35 days before `windowStart`, at which the set
    /// of addresses counted for this network changed. Usual values from
    /// before that time were counted over other addresses, so the deviation
    /// can come from the change. Null when there was no such change, and
    /// always for a host.
    async fn range_changed(&self) -> Option<Timestamp> {
        self.0.range_changed.map(Into::into)
    }

    /// Which judgement decided the score; `value` and the `usual*` fields
    /// are that judgement's.
    async fn basis(&self) -> DeviationBasis {
        self.0.basis.into()
    }

    /// Which earlier windows the usual values come from.
    async fn history(&self) -> DeviationHistory {
        self.0.history.into()
    }

    /// The number of windows the usual values were computed from.
    async fn history_windows(&self) -> StringNumber<u32> {
        StringNumber(self.0.history_windows)
    }

    /// The value of `basis`: the top slot's value or the day total.
    async fn value(&self) -> f64 {
        self.0.value
    }

    /// The usual maximum of `basis`.
    async fn usual_max(&self) -> f64 {
        self.0.usual_max
    }

    /// The usual mean of `basis`.
    async fn usual_mean(&self) -> f64 {
        self.0.usual_mean
    }

    /// The usual standard deviation of `basis`.
    async fn usual_std_dev(&self) -> f64 {
        self.0.usual_std_dev
    }

    /// At most 12 deviating slots of the window, highest score first.
    async fn slots(&self) -> Vec<DeviatingSlot<'_>> {
        self.0.slots.iter().map(DeviatingSlot).collect()
    }

    /// The number of all deviating slots of the window.
    async fn slot_count(&self) -> StringNumber<u32> {
        StringNumber(self.0.slot_count)
    }

    /// The window's day total; present for every type for a network, and
    /// only for `sum_orig_bytes` and `sum_resp_bytes` series for a host.
    async fn day_total(&self) -> Option<DayTotal<'_>> {
        self.0.day_total.as_ref().map(DayTotal)
    }

    /// The number of other hosts that qualified in the same slot (basis
    /// `SLOT`) or on the same day total (basis `DAY_TOTAL`), counted before
    /// the output cap. For a network detection, counts other networks.
    async fn co_deviating_hosts(&self) -> StringNumber<u64> {
        StringNumber(self.0.co_deviating_hosts)
    }

    /// The number of `TimeOfWeekDeviation` detections of this window and
    /// this policy that the per-window, per-policy output cap cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }

    /// The number of sessions not requested as PCAP because of the PCAP
    /// request cap; null when the engine could not look the sessions up.
    /// When judged by IP, the sessions are those in the detection's time
    /// window. When `deviceHistory` is set, they are those of only the
    /// device's IPs whose values are in the sum, each while the device used
    /// the IP. They are taken over the time window before it was cut to the
    /// device's use of the representative IP. Always null for a network,
    /// because no packets are requested.
    async fn pcap_truncated(&self) -> Option<StringNumber<u64>> {
        self.0.pcap_truncated.map(StringNumber)
    }

    /// Set when the engine judged by the device that used the IP. Null when
    /// it judged by IP, as always for a customer with DAI off, and always
    /// null for a network.
    async fn device_history(&self) -> Option<DeviceHistory<'_>> {
        self.0.device_history.as_ref().map(DeviceHistory)
    }
}

/// A slot of a `TimeOfWeekDeviation` window that deviates from its usual
/// values.
pub(super) struct DeviatingSlot<'a>(&'a protocol::DeviatingSlot);

/// A slot of a `TimeOfWeekDeviation` window that deviates from its usual
/// values.
#[Object]
impl DeviatingSlot<'_> {
    /// The slot's start.
    async fn slot_start(&self) -> Timestamp {
        self.0.slot_start.into()
    }

    /// The slot's value.
    async fn value(&self) -> f64 {
        self.0.value
    }

    /// The slot's usual maximum.
    async fn usual_max(&self) -> f64 {
        self.0.usual_max
    }

    /// The slot's score.
    async fn score(&self) -> f64 {
        self.0.score
    }
}

/// The day total of a `TimeOfWeekDeviation` window.
pub(super) struct DayTotal<'a>(&'a protocol::DayTotal);

/// The day total of a `TimeOfWeekDeviation` window.
#[Object]
impl DayTotal<'_> {
    /// The window's total.
    async fn value(&self) -> f64 {
        self.0.value
    }

    /// The usual maximum of the total.
    async fn usual_max(&self) -> f64 {
        self.0.usual_max
    }

    /// The usual mean of the total.
    async fn usual_mean(&self) -> f64 {
        self.0.usual_mean
    }

    /// The total's score; null when the day total did not qualify.
    async fn score(&self) -> Option<f64> {
        self.0.score
    }
}

/// The detail of a `TimeSeriesFirstSeen` detection event: a host active in
/// a window after 14 idle completed windows.
///
/// When `deviceHistory` is set, a host is a device, or an IP without a known
/// device, also in `newHosts`. Values, slots and totals are those of the
/// device, summed over its IPs; `lastSeen` and `idleDays` follow the device's
/// history.
pub(super) struct TimeSeriesFirstSeenDetail<'a>(&'a protocol::TimeSeriesFirstSeenDetail);

/// The detail of a `TimeSeriesFirstSeen` detection event: a host active in
/// a window after 14 idle completed windows.
///
/// When `deviceHistory` is set, a host is a device, or an IP without a known
/// device, also in `newHosts`. Values, slots and totals are those of the
/// device, summed over its IPs; `lastSeen` and `idleDays` follow the device's
/// history.
#[Object]
impl TimeSeriesFirstSeenDetail<'_> {
    /// The representative IP's time series, `<policy id>/<IP>`, also when
    /// `deviceHistory` is set.
    async fn time_series_id(&self) -> &str {
        &self.0.time_series_id
    }

    /// The start of the window the host is active in.
    async fn window_start(&self) -> Timestamp {
        self.0.window_start.into()
    }

    /// The start of the last earlier window with a row for the host; null
    /// when there is none in the last 35 days.
    async fn last_seen(&self) -> Option<Timestamp> {
        self.0.last_seen.map(Into::into)
    }

    /// The number of days the host was idle: 14 to 34, or 14 when
    /// `lastSeen` is null.
    async fn idle_days(&self) -> StringNumber<u32> {
        StringNumber(self.0.idle_days)
    }

    /// The start of the first slot with a value greater than 0. When
    /// `deviceHistory` is set, it can come from another IP and be earlier
    /// than the event's `time`.
    async fn first_slot(&self) -> Timestamp {
        self.0.first_slot.into()
    }

    /// The number of slots with a value greater than 0.
    async fn active_slots(&self) -> StringNumber<u32> {
        StringNumber(self.0.active_slots)
    }

    /// The window's total.
    async fn value(&self) -> f64 {
        self.0.value
    }

    /// The number of qualifying hosts of this policy in the window, this one
    /// included, counted before the output cap.
    async fn new_hosts(&self) -> StringNumber<u64> {
        StringNumber(self.0.new_hosts)
    }

    /// The number of `TimeSeriesFirstSeen` detections of this window and
    /// this policy that the per-window, per-policy output cap cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }

    /// The number of sessions not requested as PCAP because of the PCAP
    /// request cap; null when the engine could not look the sessions up.
    /// When judged by IP, the sessions are those in the detection's time
    /// window. When `deviceHistory` is set, they are those of all the device's
    /// IPs, each while the device used the IP. They are taken over the time
    /// window before it was cut to the device's use of the representative IP.
    async fn pcap_truncated(&self) -> Option<StringNumber<u64>> {
        self.0.pcap_truncated.map(StringNumber)
    }

    /// Set when the engine judged by the device that used the IP. Null when
    /// it judged by IP, as always for a customer with DAI off.
    async fn device_history(&self) -> Option<DeviceHistory<'_>> {
        self.0.device_history.as_ref().map(DeviceHistory)
    }
}

// The union needs distinct object names for the signature models even though the
// protocol shares their payload. Borrow the event just like the other details.
macro_rules! signature_detail {
    ($name:ident $(, $description:literal, $rule_id:literal, $revision:literal, $severity:literal)?) => {
        $(#[doc = $description])?
        pub(super) struct $name<'a>(&'a protocol::SignatureMatchDetail);

        $(#[doc = $description])?
        #[Object]
        impl $name<'_> {
            async fn source(&self) -> crate::graphql::signature::SignatureSource {
                self.0.source.into()
            }
            async fn source_version(&self) -> &str {
                &self.0.source_version
            }
            async fn converter_version(&self) -> &str {
                &self.0.converter_version
            }
            $(#[doc = $rule_id])?
            async fn rule_id(&self) -> &str {
                &self.0.rule_id
            }
            $(#[doc = $revision])?
            async fn rule_revision(&self) -> Option<&str> {
                self.0.rule_revision.as_deref()
            }
            async fn rule_title(&self) -> &str {
                &self.0.rule_title
            }
            async fn classification(&self) -> Option<&str> {
                self.0.classification.as_deref()
            }
            async fn techniques(&self) -> &[String] {
                &self.0.techniques
            }
            $(#[doc = $severity])?
            async fn severity(&self) -> &str {
                &self.0.severity
            }
            async fn author(&self) -> Option<&str> {
                self.0.author.as_deref()
            }
            async fn matched_fields(&self) -> &[String] {
                &self.0.matched_fields
            }
            async fn home_net_fallback(&self) -> bool {
                self.0.home_net_fallback
            }
            async fn event_channel(&self) -> Option<&str> {
                self.0.event_channel.as_deref()
            }
            async fn event_id(&self) -> Option<StringNumber<u32>> {
                self.0.event_id.map(StringNumber)
            }
        }
    };
}

signature_detail!(EtSignatureDetail);
signature_detail!(EtPolicySignatureDetail);
signature_detail!(SigmaSignatureDetail);
signature_detail!(AgenticAttackSignatureDetail);
signature_detail!(
    SnortSignatureDetail,
    "A Snort Community rule matched an HTTP raw event.",
    "The rule's `sid`.",
    "The rule's `rev`.",
    "Major, Minor or Informational, derived from the rule's priority because Snort rules have no severity of their own."
);

// As with the signature details, the two indicator models share a payload but
// need distinct object names in the union.
macro_rules! indicator_detail {
    ($name:ident) => {
        pub(super) struct $name<'a>(&'a protocol::IndicatorMatchDetail);

        #[Object]
        impl $name<'_> {
            /// The id of the list holding the indicator.
            async fn list_id(&self) -> &str {
                &self.0.list_id
            }
            /// The list's name.
            async fn list_name(&self) -> &str {
                &self.0.list_name
            }
            /// The version time of the list version that was applied.
            async fn list_version_time(&self) -> async_graphql::Result<Timestamp> {
                Ok(jiff::Timestamp::from_nanosecond(i128::from(self.0.list_version_time))?.into())
            }
            /// The kind of the indicator that matched.
            async fn indicator_kind(&self) -> IndicatorKind {
                self.0.indicator_kind.into()
            }
            /// The normalized list value: the CIDR or matched parent domain,
            /// not the observed address or subdomain.
            async fn indicator(&self) -> &str {
                &self.0.indicator
            }
            /// The raw event kind and field that matched, such as
            /// `conn.orig_addr` or `http.host+uri`.
            async fn matched_field(&self) -> &str {
                &self.0.matched_field
            }
            /// The side of an IP match.
            async fn matched_side(&self) -> Option<EndpointRole> {
                self.0.matched_side.map(Into::into)
            }
            /// The source's reference for the indicator. For a threat feed
            /// match from `manual_indicators`, the writer's entry `id`.
            async fn reference(&self) -> Option<&str> {
                self.0.reference.as_deref()
            }
            /// The source's metadata for the indicator.
            async fn context(&self) -> Option<IndicatorContext<'_>> {
                self.0.context.as_ref().map(IndicatorContext)
            }
        }
    };
}

indicator_detail!(ThreatFeedMatchDetail);
indicator_detail!(AgenticAttackIndicatorDetail);

/// The metadata an agentic attack indicator source gives an indicator; each
/// value is null when the source left it blank.
pub(super) struct IndicatorContext<'a>(&'a protocol::IndicatorContext);

#[Object]
impl IndicatorContext<'_> {
    async fn framework(&self) -> Option<&str> {
        self.0.framework.as_deref()
    }
    async fn actor(&self) -> Option<&str> {
        self.0.actor.as_deref()
    }
    async fn source(&self) -> Option<&str> {
        self.0.source.as_deref()
    }
    async fn source_url(&self) -> Option<&str> {
        self.0.source_url.as_deref()
    }
    /// The source's review date, a UTC `YYYY-MM-DD` date as the source gave
    /// it.
    async fn review_by(&self) -> Option<&str> {
        self.0.review_by.as_deref()
    }
}

/// The detail of an `ArpDhcpMismatch` detection event.
pub(super) struct ArpDhcpMismatchDetail<'a>(&'a protocol::ArpDhcpMismatchDetail);

#[Object]
impl ArpDhcpMismatchDetail<'_> {
    async fn lease_conflict(&self) -> bool {
        self.0.lease_conflict
    }

    async fn role_ip_conflict(&self) -> bool {
        self.0.role_ip_conflict
    }

    async fn claimed_ip(&self) -> String {
        self.0.claimed_ip.to_string()
    }

    async fn claiming_mac(&self) -> String {
        mac_address(self.0.claiming_mac)
    }

    async fn expected_macs(&self) -> Vec<String> {
        self.0
            .expected_macs
            .iter()
            .copied()
            .map(mac_address)
            .collect()
    }

    async fn lease(&self) -> Option<ArpDhcpLease<'_>> {
        self.0.lease.as_ref().map(ArpDhcpLease)
    }

    async fn eth_src_mac_differs(&self) -> Option<bool> {
        self.0.eth_src_mac_differs
    }

    async fn representative(&self) -> ArpBody<'_> {
        ArpBody(&self.0.representative)
    }

    async fn representative_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.representative_time)
    }

    async fn arp_count(&self) -> StringNumber<u64> {
        StringNumber(self.0.arp_count)
    }

    async fn reply_count(&self) -> StringNumber<u64> {
        StringNumber(self.0.reply_count)
    }

    async fn technique_id(&self) -> &str {
        &self.0.technique_id
    }

    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }

    async fn closed_early(&self) -> bool {
        self.0.closed_early
    }
}

/// A DHCP lease matched by an ARP claim conflict.
pub(super) struct ArpDhcpLease<'a>(&'a protocol::ArpDhcpLease);

#[Object]
impl ArpDhcpLease<'_> {
    async fn yiaddr(&self) -> String {
        self.0.yiaddr.to_string()
    }

    async fn chaddr(&self) -> String {
        hex(&self.0.chaddr)
    }

    async fn xid(&self) -> StringNumber<u32> {
        StringNumber(self.0.xid)
    }

    async fn acked_at(&self) -> StringNumber<i64> {
        StringNumber(self.0.acked_at)
    }

    async fn lease_time(&self) -> StringNumber<u32> {
        StringNumber(self.0.lease_time)
    }

    async fn verified(&self) -> bool {
        self.0.verified
    }
}

/// The detail of a `RogueDhcpServer` detection event.
pub(super) struct RogueDhcpServerDetail<'a>(&'a protocol::RogueDhcpServerDetail);

#[Object]
impl RogueDhcpServerDetail<'_> {
    async fn server_ip(&self) -> String {
        self.0.server_ip.to_string()
    }

    async fn src_mac(&self) -> Option<String> {
        self.0.src_mac.map(mac_address)
    }

    async fn server_id(&self) -> String {
        self.0.server_id.to_string()
    }

    async fn giaddr(&self) -> String {
        self.0.giaddr.to_string()
    }

    async fn xid(&self) -> StringNumber<u32> {
        StringNumber(self.0.xid)
    }

    async fn relayed(&self) -> bool {
        self.0.relayed
    }

    async fn unknown_server_ip(&self) -> bool {
        self.0.unknown_server_ip
    }

    async fn mac_mismatch(&self) -> bool {
        self.0.mac_mismatch
    }

    async fn server_id_mismatch(&self) -> bool {
        self.0.server_id_mismatch
    }

    async fn judged_without_mac(&self) -> bool {
        self.0.judged_without_mac
    }

    async fn client_chaddrs(&self) -> Vec<String> {
        self.0
            .client_chaddrs
            .iter()
            .map(|bytes| hex(bytes))
            .collect()
    }

    async fn truncated_client_chaddrs(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_client_chaddrs)
    }

    async fn response_count(&self) -> StringNumber<u64> {
        StringNumber(self.0.response_count)
    }

    async fn technique_id(&self) -> &str {
        &self.0.technique_id
    }

    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }

    async fn closed_early(&self) -> bool {
        self.0.closed_early
    }
}

/// The detail of a `HostLogonBruteForce` detection event: failed logons to
/// one account on one endpoint.
pub(super) struct HostLogonBruteForceDetail<'a>(&'a protocol::HostLogonBruteForceDetail);

/// The detail of a `HostLogonBruteForce` detection event: failed logons to
/// one account on one endpoint.
#[Object]
impl HostLogonBruteForceDetail<'_> {
    /// The endpoint's operating system family: `windows`, `linux`, `macos`
    /// or another value as sent.
    async fn os_family(&self) -> &str {
        os_family_name(&self.0.os_family)
    }

    /// The account the failed logons named.
    async fn account(&self) -> &str {
        &self.0.account
    }

    /// The number of failed logons.
    async fn failures(&self) -> StringNumber<u64> {
        StringNumber(self.0.failures)
    }

    /// The Windows logon types seen; empty on Linux.
    async fn logon_types(&self) -> Vec<StringNumber<u32>> {
        self.0
            .logon_types
            .iter()
            .copied()
            .map(StringNumber)
            .collect()
    }

    /// The Windows `Status` and `SubStatus` pairs seen; empty on Linux.
    async fn statuses(&self) -> Vec<LogonStatus<'_>> {
        self.0
            .statuses
            .iter()
            .map(|(status, sub_status)| LogonStatus { status, sub_status })
            .collect()
    }

    /// When a logon to the account then succeeded, in nanoseconds since the
    /// Unix epoch; null when none did.
    async fn succeeded_at(&self) -> Option<StringNumber<i64>> {
        self.0.succeeded_at.map(StringNumber)
    }

    /// The number of detections of this model that the producer's output
    /// caps cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// A Windows `Status` and `SubStatus` pair of a failed logon.
#[derive(SimpleObject)]
pub(super) struct LogonStatus<'a> {
    /// The `Status` code, as sent.
    status: &'a str,
    /// The `SubStatus` code, as sent.
    sub_status: &'a str,
}

/// The detail of a `PasswordSpray` detection event: failed logons from one
/// remote source to many accounts, across endpoints.
pub(super) struct PasswordSprayDetail<'a>(&'a protocol::PasswordSprayDetail);

/// The detail of a `PasswordSpray` detection event: failed logons from one
/// remote source to many accounts, across endpoints.
#[Object]
impl PasswordSprayDetail<'_> {
    /// The number of distinct accounts tried.
    async fn accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.accounts)
    }

    /// Some of the accounts tried.
    async fn account_sample(&self) -> &[String] {
        &self.0.account_sample
    }

    /// The number of failed logons.
    async fn failures(&self) -> StringNumber<u64> {
        StringNumber(self.0.failures)
    }

    /// Ids of the endpoints the logons targeted, as hyphenated UUIDs.
    async fn endpoints(&self) -> Vec<String> {
        self.0
            .endpoints
            .iter()
            .map(|id| id.hyphenated().to_string())
            .collect()
    }

    /// The number of distinct endpoints the logons targeted.
    async fn endpoints_total(&self) -> StringNumber<u64> {
        StringNumber(self.0.endpoints_total)
    }

    /// The logons that succeeded.
    async fn succeeded(&self) -> Vec<PasswordSpraySuccess<'_>> {
        self.0.succeeded.iter().map(PasswordSpraySuccess).collect()
    }

    /// The number of detections of this model that the producer's output
    /// caps cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// A logon that succeeded during a password spray.
pub(super) struct PasswordSpraySuccess<'a>(&'a protocol::PasswordSpraySuccess);

/// A logon that succeeded during a password spray.
#[Object]
impl PasswordSpraySuccess<'_> {
    /// The id of the endpoint logged on to, as a hyphenated UUID.
    async fn endpoint_id(&self) -> String {
        self.0.endpoint_id.hyphenated().to_string()
    }

    /// The account logged on as.
    async fn account(&self) -> &str {
        &self.0.account
    }

    /// When the logon succeeded, in nanoseconds since the Unix epoch.
    async fn time(&self) -> StringNumber<i64> {
        StringNumber(self.0.time)
    }
}

/// The detail of a `DefenderAlert` detection event: Windows event 1116 or
/// 1117 from Microsoft Defender. Each text field is null when the record
/// lacks it.
pub(super) struct DefenderAlertDetail<'a>(&'a protocol::DefenderAlertDetail);

/// The detail of a `DefenderAlert` detection event: Windows event 1116 or
/// 1117 from Microsoft Defender. Each text field is null when the record
/// lacks it.
#[Object]
impl DefenderAlertDetail<'_> {
    /// The Windows event id, 1116 or 1117.
    async fn event_id(&self) -> StringNumber<u32> {
        StringNumber(self.0.event_id)
    }

    /// The threat's name.
    async fn threat_name(&self) -> Option<&str> {
        self.0.threat_name.as_deref()
    }

    /// The threat's id.
    async fn threat_id(&self) -> Option<&str> {
        self.0.threat_id.as_deref()
    }

    /// The severity name.
    async fn severity(&self) -> Option<&str> {
        self.0.severity.as_deref()
    }

    /// The threat's category.
    async fn category(&self) -> Option<&str> {
        self.0.category.as_deref()
    }

    /// The detection's id.
    async fn detection_id(&self) -> Option<&str> {
        self.0.detection_id.as_deref()
    }

    /// The user the detection names.
    async fn detection_user(&self) -> Option<&str> {
        self.0.detection_user.as_deref()
    }

    /// The process name the detection names.
    async fn process_name(&self) -> Option<&str> {
        self.0.process_name.as_deref()
    }

    /// The action taken.
    async fn action(&self) -> Option<&str> {
        self.0.action.as_deref()
    }

    /// The error code.
    async fn error_code(&self) -> Option<&str> {
        self.0.error_code.as_deref()
    }

    /// The detection origin.
    async fn origin(&self) -> Option<&str> {
        self.0.origin.as_deref()
    }

    /// The engine version.
    async fn engine_version(&self) -> Option<&str> {
        self.0.engine_version.as_deref()
    }

    /// The signature version.
    async fn signature_version(&self) -> Option<&str> {
        self.0.signature_version.as_deref()
    }

    /// The paths the detection names.
    async fn paths(&self) -> &[String] {
        &self.0.paths
    }
}

/// The detail of a `Kerberoasting` detection event: Kerberos service tickets
/// one client requested for many service names.
pub(super) struct KerberoastingDetail<'a>(&'a protocol::KerberoastingDetail);

/// The detail of a `Kerberoasting` detection event: Kerberos service tickets
/// one client requested for many service names.
#[Object]
impl KerberoastingDetail<'_> {
    /// Ids of the domain controllers whose records were counted, as
    /// hyphenated UUIDs.
    async fn dc_endpoint_ids(&self) -> Vec<String> {
        self.0
            .dc_endpoint_ids
            .iter()
            .map(|id| id.hyphenated().to_string())
            .collect()
    }

    /// The account that requested the service tickets.
    async fn account(&self) -> &str {
        &self.0.account
    }

    /// The number of distinct services requested in the window.
    async fn services(&self) -> StringNumber<u64> {
        StringNumber(self.0.services)
    }

    /// At most 100 requested services; fewer than `services` if cut. New services
    /// of `burst` come first, then the others in first-request order.
    async fn services_requested(&self) -> Vec<RequestedService<'_>> {
        self.0
            .services_requested
            .iter()
            .map(RequestedService)
            .collect()
    }

    /// The 60 consecutive seconds in which the most services not reported
    /// before were first requested.
    async fn burst(&self) -> ServiceBurst<'_> {
        ServiceBurst(&self.0.burst)
    }

    /// Since when the engine remembers what it reported, in nanoseconds since
    /// the Unix epoch, UTC.
    async fn history_since(&self) -> StringNumber<i64> {
        StringNumber(self.0.history_since)
    }

    /// The ticket encryption types seen.
    async fn encryption_types(&self) -> &[String] {
        &self.0.encryption_types
    }

    /// The number of detections of this model that the producer's output
    /// caps cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// The kind of a successful logon.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::LogonKind")]
enum LogonKind {
    /// A Windows logon.
    Windows,
    /// An SSH logon.
    Ssh,
}

/// A service requested in a Kerberoasting window.
struct RequestedService<'a>(&'a protocol::RequestedService);

/// A service requested in a Kerberoasting window.
#[Object]
impl RequestedService<'_> {
    /// The service name.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// The first request in the window, in nanoseconds since the Unix epoch, UTC.
    async fn first_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.first_time)
    }

    /// RC4 if any ticket in the window was RC4, otherwise the first encryption type; null
    /// if no record had one.
    async fn encryption_type(&self) -> Option<&str> {
        self.0.encryption_type.as_deref()
    }

    /// Whether an earlier detection of the same account and client contained this
    /// service; can be false for one reported long ago or before `historySince`.
    async fn reported_before(&self) -> bool {
        self.0.reported_before
    }
}

/// The 60 consecutive seconds in which the most services not reported before were first
/// requested.
struct ServiceBurst<'a>(&'a protocol::ServiceBurst);

/// The 60 consecutive seconds in which the most services not reported before were first
/// requested.
#[Object]
impl ServiceBurst<'_> {
    /// The start of the burst, in nanoseconds since the Unix epoch, UTC.
    async fn start(&self) -> StringNumber<i64> {
        StringNumber(self.0.start)
    }

    /// The number of services first requested in these seconds.
    async fn services(&self) -> StringNumber<u64> {
        StringNumber(self.0.services)
    }

    /// The number of these services that were not reported before.
    async fn new_services(&self) -> StringNumber<u64> {
        StringNumber(self.0.new_services)
    }
}

/// A successful logon to an endpoint from an address on an indicator list.
pub(super) struct ListedAddressLogonDetail<'a>(&'a protocol::ListedAddressLogonDetail);

/// A successful logon to an endpoint from an address on an indicator list.
#[Object]
impl ListedAddressLogonDetail<'_> {
    /// The account that logged on.
    async fn account(&self) -> &str {
        &self.0.account
    }

    /// The kind of successful logon.
    async fn logon_kind(&self) -> LogonKind {
        self.0.logon_kind.into()
    }

    /// At most 16 source addresses, highest `listScore` first.
    async fn sources(&self) -> Vec<ListedLogonSource<'_>> {
        self.0.sources.iter().map(ListedLogonSource).collect()
    }

    /// The number of sources, counted up to 64; 64 means 64 or more.
    async fn sources_total(&self) -> StringNumber<u64> {
        StringNumber(self.0.sources_total)
    }

    /// The number of detections of this model dropped before sending since the previous
    /// one sent.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// A source address matched to an indicator list.
struct ListedLogonSource<'a>(&'a protocol::ListedLogonSource);

/// A source address matched to an indicator list.
#[Object]
impl ListedLogonSource<'_> {
    /// The source IP address.
    async fn ip(&self) -> String {
        self.0.ip.to_string()
    }

    /// The first logon, in nanoseconds since the Unix epoch, UTC.
    async fn first_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.first_time)
    }

    /// The last logon, in nanoseconds since the Unix epoch, UTC.
    async fn last_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.last_time)
    }

    /// The number of logons.
    async fn logons(&self) -> StringNumber<u64> {
        StringNumber(self.0.logons)
    }

    /// The indicator list id.
    async fn list_id(&self) -> &str {
        &self.0.list_id
    }

    /// The indicator list name.
    async fn list_name(&self) -> &str {
        &self.0.list_name
    }

    /// The indicator's own score, otherwise the list's.
    async fn list_score(&self) -> f64 {
        self.0.list_score
    }

    /// The normalized list value, not the observed address.
    async fn indicator(&self) -> &str {
        &self.0.indicator
    }
}

/// A logon of an account whose service ticket had been requested, from an address new for
/// that account.
pub(super) struct RoastedAccountLogonDetail<'a>(&'a protocol::RoastedAccountLogonDetail);

/// A logon of an account whose service ticket had been requested, from an address new for
/// that account.
#[Object]
impl RoastedAccountLogonDetail<'_> {
    /// The account in lower case, without domain.
    async fn account(&self) -> &str {
        &self.0.account
    }

    /// Domains seen with the name, at most 4.
    async fn domains(&self) -> &[String] {
        &self.0.domains
    }

    /// Logon counts grouped by record kind.
    async fn logons_by_kind(&self) -> LogonsByKind<'_> {
        LogonsByKind(&self.0.logons_by_kind)
    }

    /// Endpoints whose records were counted, at most 16, as hyphenated UUIDs. For a
    /// Kerberos record this is the domain controller, not the server logged on to.
    async fn endpoint_ids(&self) -> Vec<String> {
        self.0
            .endpoint_ids
            .iter()
            .map(|id| id.hyphenated().to_string())
            .collect()
    }

    /// The number of endpoints, counted up to 64; 64 means 64 or more.
    async fn endpoints_total(&self) -> StringNumber<u64> {
        StringNumber(self.0.endpoints_total)
    }

    /// The first logon, in nanoseconds since the Unix epoch, UTC.
    async fn first_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.first_time)
    }

    /// The last logon, in nanoseconds since the Unix epoch, UTC.
    async fn last_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.last_time)
    }

    /// Who had requested the account's ticket, at most 32; can be empty.
    async fn requests(&self) -> Vec<TicketRequester<'_>> {
        self.0.requests.iter().map(TicketRequester).collect()
    }

    /// Whether requesters may be missing from `requests`.
    async fn requests_truncated(&self) -> bool {
        self.0.requests_truncated
    }

    /// Whether the source is a client that had requested the account's ticket before.
    async fn same_client(&self) -> bool {
        self.0.same_client
    }

    /// The number of detections of this model dropped before sending since the previous
    /// one sent.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// Logon counts grouped by Windows record kind.
struct LogonsByKind<'a>(&'a protocol::LogonsByKind);

/// Logon counts grouped by Windows record kind.
#[Object]
impl LogonsByKind<'_> {
    /// Windows event 4624 logons; null if none was seen.
    async fn windows(&self) -> Option<LogonCount<'_>> {
        self.0.windows.as_ref().map(LogonCount)
    }

    /// Windows event 4768 logons; null if none was seen.
    async fn kerberos(&self) -> Option<LogonCount<'_>> {
        self.0.kerberos.as_ref().map(LogonCount)
    }
}

/// The count and time range of logons.
struct LogonCount<'a>(&'a protocol::LogonCount);

/// The count and time range of logons.
#[Object]
impl LogonCount<'_> {
    /// The number of logons.
    async fn count(&self) -> StringNumber<u64> {
        StringNumber(self.0.count)
    }

    /// The first logon, in nanoseconds since the Unix epoch, UTC.
    async fn first_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.first_time)
    }

    /// The last logon, in nanoseconds since the Unix epoch, UTC.
    async fn last_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.last_time)
    }
}

/// A requester of an account's service ticket.
struct TicketRequester<'a>(&'a protocol::TicketRequester);

/// A requester of an account's service ticket.
#[Object]
impl TicketRequester<'_> {
    /// The account that requested the ticket.
    async fn account(&self) -> &str {
        &self.0.account
    }

    /// The client IP address.
    async fn client(&self) -> String {
        self.0.client.to_string()
    }

    /// The start of the remembered requests, in nanoseconds since the Unix epoch, UTC.
    /// Can precede the first request, back to the start of its UTC day.
    async fn first_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.first_time)
    }

    /// The end of the remembered requests, in nanoseconds since the Unix epoch, UTC.
    async fn last_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.last_time)
    }
}

/// How a host state row departs from the baseline.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::HostStateChange")]
pub(super) enum HostStateChangeKind {
    /// The row is not in the baseline.
    Added,
    /// The row's fields differ from the baseline's.
    Modified,
    /// The row gained a member.
    MemberAdded,
    /// The row became disabled.
    Disabled,
}

/// The detail of a `HostStateChange` detection event: one row of a host state
/// table that departs from the baseline snapshot.
pub(super) struct HostStateChangeDetail<'a>(&'a protocol::HostStateChangeDetail);

/// The detail of a `HostStateChange` detection event: one row of a host state
/// table that departs from the baseline snapshot.
///
/// `key`, `before` and `after` are each one JSON object written as a string,
/// with one member per field in stored order: text as a JSON string, an
/// integer as a JSON integer with every digit kept, a boolean as a JSON
/// boolean, a list as an array and nested fields as a nested object.
#[Object]
impl HostStateChangeDetail<'_> {
    /// The host state table, such as `startup_item` or `listening_port`.
    async fn table(&self) -> &str {
        &self.0.table
    }

    /// How the row departs from the baseline.
    async fn change(&self) -> HostStateChangeKind {
        self.0.change.into()
    }

    /// The row's key fields, as a JSON object.
    async fn key(&self) -> async_graphql::Result<String> {
        Ok(host_state_json(&self.0.key)?)
    }

    /// The row in the baseline, as a JSON object; null when the baseline has
    /// no such row.
    async fn before(&self) -> async_graphql::Result<Option<String>> {
        Ok(self.0.before.as_deref().map(host_state_json).transpose()?)
    }

    /// The row in the current snapshot, as a JSON object.
    async fn after(&self) -> async_graphql::Result<String> {
        Ok(host_state_json(&self.0.after)?)
    }

    /// The baseline snapshot's number.
    async fn baseline_snapshot(&self) -> StringNumber<u64> {
        StringNumber(self.0.baseline_snapshot)
    }

    /// The baseline snapshot's time, in nanoseconds since the Unix epoch.
    async fn baseline_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.baseline_time)
    }

    /// The current snapshot's number.
    async fn snapshot(&self) -> StringNumber<u64> {
        StringNumber(self.0.snapshot)
    }

    /// The number of detections of this model that the producer's output
    /// caps cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// Writes host state fields as one JSON object, one member per field in
/// stored order.
fn host_state_json(fields: &[(String, raw_event::HostStateValue)]) -> serde_json::Result<String> {
    serde_json::to_string(&HostStateFields(fields))
}

/// Host state fields serialized as a JSON object that keeps their order.
struct HostStateFields<'a>(&'a [(String, raw_event::HostStateValue)]);

impl Serialize for HostStateFields<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, value) in self.0 {
            map.serialize_entry(name, &HostStateJsonValue(value))?;
        }
        map.end()
    }
}

/// A host state value serialized as the JSON value of its variant.
struct HostStateJsonValue<'a>(&'a raw_event::HostStateValue);

impl Serialize for HostStateJsonValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            raw_event::HostStateValue::Text(text) => serializer.serialize_str(text),
            raw_event::HostStateValue::Int(int) => serializer.serialize_i64(*int),
            raw_event::HostStateValue::Bool(bool) => serializer.serialize_bool(*bool),
            raw_event::HostStateValue::List(values) => {
                let mut seq = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    seq.serialize_element(&HostStateJsonValue(value))?;
                }
                seq.end()
            }
            raw_event::HostStateValue::Fields(fields) => {
                HostStateFields(fields).serialize(serializer)
            }
        }
    }
}

/// The detail of an `EndpointTelemetryGap` detection event: an endpoint whose
/// host records stopped arriving while its address still made network
/// connections.
pub(super) struct EndpointTelemetryGapDetail<'a>(&'a protocol::EndpointTelemetryGapDetail);

/// The detail of an `EndpointTelemetryGap` detection event: an endpoint whose
/// host records stopped arriving while its address still made network
/// connections.
#[Object]
impl EndpointTelemetryGapDetail<'_> {
    /// When a record from the endpoint was last received, in nanoseconds
    /// since the Unix epoch.
    async fn last_received(&self) -> StringNumber<i64> {
        StringNumber(self.0.last_received)
    }

    /// Since when the endpoint has been quiet, in nanoseconds since the Unix
    /// epoch.
    async fn quiet_since(&self) -> StringNumber<i64> {
        StringNumber(self.0.quiet_since)
    }

    /// The time of the endpoint's last known host header, in nanoseconds
    /// since the Unix epoch.
    async fn last_header_time(&self) -> StringNumber<i64> {
        StringNumber(self.0.last_header_time)
    }

    /// The endpoint address the network connections matched.
    async fn matched_ip(&self) -> String {
        self.0.matched_ip.to_string()
    }

    /// The network sensor that saw the connections.
    async fn network_sensor(&self) -> &str {
        &self.0.network_sensor
    }

    /// The time of the first connection after the gap began, in nanoseconds
    /// since the Unix epoch.
    async fn first_conn_after_gap(&self) -> StringNumber<i64> {
        StringNumber(self.0.first_conn_after_gap)
    }

    /// The number of connections seen during the gap.
    async fn conn_count(&self) -> StringNumber<u64> {
        StringNumber(self.0.conn_count)
    }

    /// The number of detections of this model that the producer's output
    /// caps cut.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// The detail of a `RepeatedOutlier` detection.
pub(super) struct RepeatedOutlierDetail<'a>(&'a protocol::RepeatedOutlierDetail);

/// The detail of a `RepeatedOutlier` detection.
#[Object]
impl RepeatedOutlierDetail<'_> {
    /// The token pattern, its tokens joined by spaces.
    async fn pattern(&self) -> &str {
        &self.0.pattern
    }

    /// The earliest raw event time among the pattern's carried-over
    /// outliers, in nanoseconds since the Unix epoch, UTC.
    /// An approximation: only the carried-over outliers `REview` returned
    /// are seen.
    async fn first_seen(&self) -> async_graphql::Result<Timestamp> {
        Ok(jiff::Timestamp::from_nanosecond(i128::from(self.0.first_seen))?.into())
    }

    /// The number of analysis rounds the pattern has appeared in as an
    /// outlier, this round included; the event's `score`.
    async fn rounds(&self) -> StringNumber<u32> {
        StringNumber(self.0.rounds)
    }

    /// The number of the pattern's outliers: the carried-over ones and this
    /// round's.
    async fn cumulative(&self) -> StringNumber<u64> {
        StringNumber(self.0.cumulative)
    }

    /// The number of the pattern's outliers this round.
    async fn this_round(&self) -> StringNumber<u64> {
        StringNumber(self.0.this_round)
    }

    /// The number of distinct sources, this round and among the carried-over
    /// outliers.
    async fn sources(&self) -> StringNumber<u32> {
        StringNumber(self.0.sources)
    }

    /// The 3 sources with the most raw events, each an IP or an endpoint id
    /// string, ties going to the lower in string order.
    async fn top_sources(&self) -> &[String] {
        &self.0.top_sources
    }

    /// The number of this pattern's detection events dropped by the
    /// per-pattern cap, as in `FarOutlierDetail::Prefix`'s
    /// `truncated_in_pattern`.
    async fn truncated_in_pattern(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_in_pattern)
    }

    /// The signature rules with words similar to those of the raw events
    /// behind the detection, as stored with it, a rule turned off since then
    /// included; null when the clustering type has no rule likeness. The rules
    /// did not match, and this does not identify an attack.
    async fn rule_likeness(&self) -> Option<RuleLikeness> {
        self.0.rule_likeness.as_ref().map(Into::into)
    }
}

/// The detail of a `SourceConcentratedOutlier` detection.
pub(super) struct SourceConcentratedOutlierDetail<'a>(
    &'a protocol::SourceConcentratedOutlierDetail,
);

/// The detail of a `SourceConcentratedOutlier` detection.
#[Object]
impl SourceConcentratedOutlierDetail<'_> {
    /// The number of the source's new outliers this round.
    async fn outliers(&self) -> StringNumber<u64> {
        StringNumber(self.0.outliers)
    }

    /// The number of the source's new raw events this round.
    async fn events(&self) -> StringNumber<u64> {
        StringNumber(self.0.events)
    }

    /// The round's outlier rate.
    async fn base_rate(&self) -> f64 {
        self.0.base_rate
    }

    /// The number of distinct token patterns among the source's outliers for
    /// the prefix approach, and of distinct nearest clusters otherwise.
    async fn distinct_shapes(&self) -> StringNumber<u32> {
        StringNumber(self.0.distinct_shapes)
    }

    /// The 3 most frequent token patterns, or nearest cluster ids as strings.
    async fn top_shapes(&self) -> &[String] {
        &self.0.top_shapes
    }

    /// The 3 most frequent `resp_addr` values for network types; empty for
    /// host-record types.
    async fn top_destinations(&self) -> &[String] {
        &self.0.top_destinations
    }

    /// At most 3 of the source's new outliers this round; never more than
    /// `MAX_REPRESENTATIVES` (`DetectionEvent::validate` rule 14).
    async fn representatives(&self) -> Vec<RepresentativeEvent<'_>> {
        self.0
            .representatives
            .iter()
            .map(RepresentativeEvent)
            .collect()
    }
}

/// The detail of a `ClusterNovelty` detection.
pub(super) struct ClusterNoveltyDetail<'a>(&'a protocol::ClusterNoveltyDetail);

/// The detail of a `ClusterNovelty` detection.
#[Object]
impl ClusterNoveltyDetail<'_> {
    /// When the cluster was created, in nanoseconds since the Unix epoch,
    /// UTC.
    async fn created_at(&self) -> async_graphql::Result<Timestamp> {
        Ok(jiff::Timestamp::from_nanosecond(i128::from(self.0.created_at))?.into())
    }

    /// The cluster's age in seconds.
    async fn age_seconds(&self) -> StringNumber<u64> {
        StringNumber(self.0.age_seconds)
    }

    /// The earliest time of the carried-over outliers absorbed into the
    /// cluster when it was created, in nanoseconds since the Unix epoch, UTC;
    /// `None` when it absorbed none.
    async fn first_seen(&self) -> async_graphql::Result<Option<Timestamp>> {
        Ok(self
            .0
            .first_seen
            .map(|time| jiff::Timestamp::from_nanosecond(i128::from(time)).map(Into::into))
            .transpose()?)
    }

    /// The number of earlier rounds the absorbed carried-over outliers were
    /// outliers in; `None` when the cluster absorbed none.
    async fn outlier_rounds(&self) -> Option<StringNumber<u32>> {
        self.0.outlier_rounds.map(StringNumber)
    }

    /// The number of the cluster's raw events, this round included.
    async fn cumulative(&self) -> StringNumber<u64> {
        StringNumber(self.0.cumulative)
    }

    /// The number of the cluster's raw events this round.
    async fn this_round(&self) -> StringNumber<u64> {
        StringNumber(self.0.this_round)
    }

    /// The number of distinct sources seen; counting stops at 64.
    async fn sources(&self) -> StringNumber<u32> {
        StringNumber(self.0.sources)
    }

    /// The 3 sources with the most raw events this round, ties going to the
    /// lower in string order.
    async fn top_sources(&self) -> &[String] {
        &self.0.top_sources
    }

    /// The number of related IPs dropped to stay within `MAX_RELATED_IPS`;
    /// greater than 0 whenever the related IPs were cut.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }

    /// What the cluster is.
    async fn shape(&self) -> ClusterShape<'_> {
        ClusterShape(&self.0.shape)
    }

    /// The raw events the detection rests on, at most
    /// `MAX_REPRESENTATIVES` (`DetectionEvent::validate` rule 14).
    async fn representatives(&self) -> Vec<RepresentativeEvent<'_>> {
        self.0
            .representatives
            .iter()
            .map(RepresentativeEvent)
            .collect()
    }

    /// The signature rules with words similar to those of the raw events
    /// behind the detection, as stored with it, a rule turned off since then
    /// included; null when the clustering type has no rule likeness. The rules
    /// did not match, and this does not identify an attack.
    async fn rule_likeness(&self) -> Option<RuleLikeness> {
        self.0.rule_likeness.as_ref().map(Into::into)
    }
}

/// The detail of a `ClusterInflowSurge` detection.
pub(super) struct ClusterInflowSurgeDetail<'a>(&'a protocol::ClusterInflowSurgeDetail);

/// The detail of a `ClusterInflowSurge` detection.
#[Object]
impl ClusterInflowSurgeDetail<'_> {
    /// The inflow scored, k.
    async fn inflow(&self) -> StringNumber<u64> {
        StringNumber(self.0.inflow)
    }

    /// The part of `inflow` carried from rounds that could
    /// not be scored.
    async fn carried_inflow(&self) -> StringNumber<u64> {
        StringNumber(self.0.carried_inflow)
    }

    /// The inflow expected from the cluster's learned rate.
    async fn expected(&self) -> f64 {
        self.0.expected
    }

    /// The ratio of the inflow to the expected inflow.
    async fn ratio(&self) -> f64 {
        self.0.ratio
    }

    /// The 5 sources with the most raw events, each with its count, ties
    /// going to the lower in string order.
    async fn top_sources(&self) -> Vec<SourceEventCount<'_>> {
        self.0
            .top_sources
            .iter()
            .map(|(source, count)| SourceEventCount {
                source,
                count: StringNumber(*count),
            })
            .collect()
    }

    /// The number of related IPs dropped to stay within `MAX_RELATED_IPS`;
    /// greater than 0 whenever the related IPs were cut.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }

    /// What the cluster is.
    async fn shape(&self) -> ClusterShape<'_> {
        ClusterShape(&self.0.shape)
    }

    /// The raw events the detection rests on, from this round's members and
    /// the carried inflow, at most `MAX_REPRESENTATIVES`
    /// (`DetectionEvent::validate` rule 14).
    async fn representatives(&self) -> Vec<RepresentativeEvent<'_>> {
        self.0
            .representatives
            .iter()
            .map(RepresentativeEvent)
            .collect()
    }

    /// The signature rules with words similar to those of the raw events
    /// behind the detection, as stored with it, a rule turned off since then
    /// included; null when the clustering type has no rule likeness. The rules
    /// did not match, and this does not identify an attack.
    async fn rule_likeness(&self) -> Option<RuleLikeness> {
        self.0.rule_likeness.as_ref().map(Into::into)
    }
}

/// The detail of an `EmergingPattern` detection.
pub(super) struct EmergingPatternDetail<'a>(&'a protocol::EmergingPatternDetail);

/// The detail of an `EmergingPattern` detection.
#[Object]
impl EmergingPatternDetail<'_> {
    /// The records of the pattern in the target's window.
    async fn records(&self) -> StringNumber<u64> {
        StringNumber(self.0.records)
    }

    /// The records expected there from the cluster's earlier inflow.
    async fn usual_records(&self) -> f64 {
        self.0.usual_records
    }

    /// All records that joined the cluster in the same time.
    async fn cluster_records(&self) -> StringNumber<u64> {
        StringNumber(self.0.cluster_records)
    }

    /// The earlier records the comparison rests on.
    async fn known_records(&self) -> StringNumber<u64> {
        StringNumber(self.0.known_records)
    }

    /// The earliest of the known records.
    async fn known_since(&self) -> Timestamp {
        self.0.known_since.into()
    }

    /// Feature columns with weight greater than zero, in format order.
    async fn columns(&self) -> Vec<PatternColumn<'_>> {
        self.0.columns.iter().map(PatternColumn).collect()
    }

    /// At most 5 sources with the most records, ties going to the lower in string order.
    async fn top_sources(&self) -> Vec<SourceEventCount<'_>> {
        self.0
            .top_sources
            .iter()
            .map(|(source, count)| SourceEventCount {
                source,
                count: StringNumber(*count),
            })
            .collect()
    }

    /// At most 5 destinations with the most records, ties going to the lower in string order.
    ///
    /// Destinations use `address` or `address:port`, with IPv6 addresses formatted
    /// as `[address]:port` when a port is present.
    async fn top_destinations(&self) -> Vec<DestinationEventCount<'_>> {
        self.0
            .top_destinations
            .iter()
            .map(|(destination, count)| DestinationEventCount {
                destination,
                count: StringNumber(*count),
            })
            .collect()
    }

    /// The sources left out of the related IPs to stay within `MAX_RELATED_IPS`.
    async fn truncated_sources(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_sources)
    }

    /// The destinations left out of the related IPs to stay within `MAX_RELATED_IPS`.
    async fn truncated_destinations(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_destinations)
    }

    /// What the cluster is.
    async fn shape(&self) -> ClusterShape<'_> {
        ClusterShape(&self.0.shape)
    }

    /// The raw events of the pattern, at most `MAX_REPRESENTATIVES`.
    async fn representatives(&self) -> Vec<RepresentativeEvent<'_>> {
        self.0
            .representatives
            .iter()
            .map(RepresentativeEvent)
            .collect()
    }

    /// The events cut by the engine's cap for a round.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// A destination and its raw event count.
#[derive(SimpleObject)]
struct DestinationEventCount<'a> {
    destination: &'a str,
    count: StringNumber<u64>,
}

/// One feature column describing an emerging pattern.
struct PatternColumn<'a>(&'a protocol::PatternColumn);

/// One feature column describing an emerging pattern.
#[Object]
impl PatternColumn<'_> {
    /// The column's name in the clustering format.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// The pattern's value and, for a number, the cluster's usual range.
    async fn value(&self) -> PatternValue<'_> {
        match &self.0.value {
            protocol::PatternValue::Same { value } => PatternValue::Same(PatternSame { value }),
            protocol::PatternValue::Range {
                low,
                high,
                usual_low,
                usual_high,
            } => PatternValue::Range(PatternRange {
                low: *low,
                high: *high,
                usual_low: *usual_low,
                usual_high: *usual_high,
            }),
        }
    }
}

/// A shared category or network, or a numeric range of an emerging pattern.
#[derive(Union)]
enum PatternValue<'a> {
    Same(PatternSame<'a>),
    Range(PatternRange),
}

/// A category or network shared by all records of the pattern.
#[derive(SimpleObject)]
struct PatternSame<'a> {
    value: &'a str,
}

/// The pattern's numeric range and the middle 90% of the cluster's known records.
#[derive(SimpleObject)]
struct PatternRange {
    low: f64,
    high: f64,
    usual_low: f64,
    usual_high: f64,
}

/// The key of a raw event a `Target::Subject` detection rests on.
///
/// The raw event's kind is the event's
/// `raw_event_kind` and is not repeated.
pub(super) struct RepresentativeEvent<'a>(&'a protocol::RepresentativeEvent);

/// The key of a raw event a `Target::Subject` detection rests on.
///
/// The raw event's kind is the event's
/// `raw_event_kind` and is not repeated.
#[Object]
impl RepresentativeEvent<'_> {
    /// The sensor the raw event came from.
    async fn sensor(&self) -> &str {
        &self.0.sensor
    }

    /// The raw event's time, in nanoseconds since the Unix epoch, UTC.
    async fn time(&self) -> async_graphql::Result<Timestamp> {
        Ok(jiff::Timestamp::from_nanosecond(i128::from(self.0.time))?.into())
    }
}

/// What a cluster of a clustering model is; exactly one field is non-null.
pub(super) struct ClusterShape<'a>(&'a protocol::ClusterShape);

/// What a cluster of a clustering model is; exactly one field is non-null.
#[Object]
impl ClusterShape<'_> {
    /// The prefix approach: the cluster's signature.
    async fn prefix(&self) -> Option<ClusterShapePrefix<'_>> {
        match self.0 {
            protocol::ClusterShape::Prefix { signature } => Some(ClusterShapePrefix { signature }),
            protocol::ClusterShape::Profile { .. } => None,
        }
    }

    /// The centroid and joint-distance approaches: a summary of this round's members.
    async fn profile(&self) -> Option<ClusterShapeProfile<'_>> {
        match self.0 {
            protocol::ClusterShape::Prefix { .. } => None,
            protocol::ClusterShape::Profile { columns } => Some(ClusterShapeProfile {
                columns: columns
                    .iter()
                    .map(|(name, value)| ClusterShapeColumn { name, value })
                    .collect(),
            }),
        }
    }
}

/// The prefix approach: the cluster's signature.
#[derive(SimpleObject)]
pub(super) struct ClusterShapePrefix<'a> {
    /// The cluster signature.
    signature: &'a str,
}

/// The centroid and joint-distance approaches: a summary of this round's members.
#[derive(SimpleObject)]
pub(super) struct ClusterShapeProfile<'a> {
    /// Feature columns in format order, with a summary of their original values.
    columns: Vec<ClusterShapeColumn<'a>>,
}

/// A feature column and a summary of its original values in the cluster.
#[derive(SimpleObject)]
pub(super) struct ClusterShapeColumn<'a> {
    name: &'a str,
    value: &'a str,
}

/// A source and its raw event count.
#[derive(SimpleObject)]
pub(super) struct SourceEventCount<'a> {
    source: &'a str,
    count: StringNumber<u64>,
}

/// A column and its share of the squared distance.
#[derive(SimpleObject)]
pub(super) struct DistanceColumnShare<'a> {
    name: &'a str,
    share: f64,
}

/// The centroid-approach form, measured against the nearest cluster centroid.
#[derive(SimpleObject)]
pub(super) struct FarOutlierCentroidDetail<'a> {
    /// The cluster with the smallest distance relative to its limit; null when there is no centroid.
    nearest_cluster_id: Option<StringNumber<u32>>,
    /// The distance from the outlier to the centroid of that cluster; 1 when there is no centroid.
    distance: f64,
    /// The limit the distance is measured against: the larger of that cluster's radius and the training definition's `eps`, or `eps` when the event's categories or networks differ from the cluster's or there is no centroid.
    eps: f64,
    /// At most 3 columns, each with its share of the squared distance.
    top_columns: Vec<DistanceColumnShare<'a>>,
}

/// The joint-distance form: prefix token and numeric distances combined into
/// one distance from 0 to 1, measured against the nearest cluster.
#[derive(SimpleObject)]
pub(super) struct FarOutlierJointDetail<'a> {
    /// The nearest cluster by joint distance; null when there is no core row.
    nearest_cluster_id: Option<StringNumber<u32>>,
    /// The joint distance from the outlier to the nearest cluster.
    distance: f64,
    /// The clustering type's `eps`.
    eps: f64,
    /// The share of the weighted squared distance from prefix columns.
    prefix_share: f64,
    /// The share of the weighted squared distance from numeric columns.
    numeric_share: f64,
    /// At most 3 columns, each with its share of the weighted squared distance.
    top_columns: Vec<DistanceColumnShare<'a>>,
}

/// The detail of an `EndpointVerdict` detection: a rule verdict Clumit
/// Endpoint evaluated.
pub(super) struct EndpointVerdictDetail<'a>(&'a protocol::EndpointVerdictDetail);

#[Object]
impl EndpointVerdictDetail<'_> {
    /// The matching rule.
    async fn rule(&self) -> EndpointVerdictRuleDetail<'_> {
        EndpointVerdictRuleDetail(&self.0.rule)
    }

    /// The version of the signed document delivering the rule pack.
    async fn pack_version(&self) -> StringNumber<u64> {
        StringNumber(self.0.pack_version)
    }

    /// The senta kind number of the evidence record.
    async fn matched_kind(&self) -> u16 {
        self.0.matched_kind
    }

    /// The names of the matching fields, never their values.
    async fn matched_fields(&self) -> &[String] {
        &self.0.matched_fields
    }

    /// Why the verdict was sent: `not_sent`, `fields_excluded`,
    /// `fields_changed`, or another value as received.
    async fn reason(&self) -> String {
        self.0.reason.to_string()
    }

    /// The action the endpoint took: `none`, or another value as received.
    async fn action(&self) -> String {
        self.0.action.to_string()
    }

    /// The process GUID of the evidence.
    async fn process_guid(&self) -> Option<&str> {
        self.0.process_guid.as_deref()
    }

    /// The parent process GUID of the evidence.
    async fn parent_process_guid(&self) -> Option<&str> {
        self.0.parent_process_guid.as_deref()
    }

    /// The image of the evidence.
    async fn image(&self) -> Option<&str> {
        self.0.image.as_deref()
    }

    /// The target file name of the evidence.
    async fn target_filename(&self) -> Option<&str> {
        self.0.target_filename.as_deref()
    }

    /// The SHA-256 of the evidence.
    async fn sha256(&self) -> Option<&str> {
        self.0.sha256.as_deref()
    }

    /// The event log record id of the evidence.
    async fn event_record_id(&self) -> Option<StringNumber<u64>> {
        self.0.event_record_id.map(StringNumber)
    }
}

/// The rule of an `EndpointVerdict` detection.
pub(super) struct EndpointVerdictRuleDetail<'a>(&'a protocol::EndpointVerdictRuleDetail);

#[Object]
impl EndpointVerdictRuleDetail<'_> {
    /// The Sigma source of the rule.
    async fn source(&self) -> crate::graphql::signature::SignatureSource {
        self.0.source.into()
    }

    /// The Sigma `id` of the rule.
    async fn rule_id(&self) -> &str {
        &self.0.rule_id
    }

    /// The version of the source rule.
    async fn source_version(&self) -> &str {
        &self.0.source_version
    }

    async fn title(&self) -> &str {
        &self.0.title
    }

    /// The severity, as received.
    async fn severity(&self) -> &str {
        &self.0.severity
    }

    async fn author(&self) -> Option<&str> {
        self.0.author.as_deref()
    }

    async fn license(&self) -> Option<&str> {
        self.0.license.as_deref()
    }

    /// The MITRE technique ids.
    async fn techniques(&self) -> &[String] {
        &self.0.techniques
    }

    /// The MITRE tactic ids, in rule order.
    async fn tactics(&self) -> &[String] {
        &self.0.tactics
    }
}

/// The detail of a `CustomerFirstSeenBinary` detection: a binary SHA-256
/// absent from the customer's baseline.
pub(super) struct CustomerFirstSeenBinaryDetail<'a>(&'a protocol::CustomerFirstSeenBinaryDetail);

#[Object]
impl CustomerFirstSeenBinaryDetail<'_> {
    /// The SHA-256 of the binary, as 64 lowercase hexadecimal characters.
    async fn sha256(&self) -> &str {
        &self.0.sha256
    }

    /// The kind of the record that carried the hash: `PROCESS_CREATE` or
    /// `DRIVER_LOAD`.
    async fn kind(&self) -> RawEventKind {
        self.0.kind.into()
    }

    /// The `image` of a `ProcessCreate` record, or the `imageLoaded` of a
    /// `DriverLoad` record.
    async fn image(&self) -> &str {
        &self.0.image
    }

    /// When the hash was first observed, possibly rounded down to the start
    /// of the UTC day.
    async fn first_seen(&self) -> async_graphql::Result<Timestamp> {
        Ok(jiff::Timestamp::from_nanosecond(i128::from(self.0.first_seen))?.into())
    }

    /// The endpoints that sent the hash, as lowercase hyphenated UUIDs, at
    /// most eight.
    async fn endpoints_seen(&self) -> Vec<String> {
        self.0
            .endpoints_seen
            .iter()
            .map(|id| id.hyphenated().to_string())
            .collect()
    }

    /// Whether more endpoints sent the hash than are listed.
    async fn endpoints_seen_overflow(&self) -> bool {
        self.0.endpoints_seen_overflow
    }

    /// Whether a `DriverLoad` binary is signed; null for `ProcessCreate`.
    async fn signed(&self) -> Option<bool> {
        self.0.signed
    }

    /// The signature of a `DriverLoad` binary; null for `ProcessCreate`.
    async fn signature(&self) -> Option<&str> {
        self.0.signature.as_deref()
    }

    /// The number of detections of this model the output cap cut since the
    /// previous detection.
    async fn truncated(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated)
    }
}

/// What a detection scenario counts for a key.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::ScenarioMethod")]
enum ScenarioMethod {
    /// The number of records.
    EventCount,
    /// The number of distinct values of a field.
    ValueCount,
    /// The sum of the values of a field.
    ValueSum,
}

/// The addresses a scenario counts for separately, together with the site.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::ScenarioGroupBy")]
enum ScenarioGroupBy {
    Source,
    Destination,
    Pair,
}

// Both models have the same protocol payload, but distinct GraphQL union members.
macro_rules! scenario_detail {
    ($name:ident) => {
        pub(super) struct $name<'a>(&'a protocol::ScenarioMatchDetail);

        #[Object]
        impl $name<'_> {
            /// The scenario's UUID.
            async fn scenario_id(&self) -> async_graphql::ID {
                async_graphql::ID(self.0.scenario_id.to_string())
            }
            /// The revision of the scenario's content that made this detection.
            async fn scenario_revision(&self) -> StringNumber<u64> {
                StringNumber(self.0.scenario_revision)
            }
            /// The scenario's name in that revision.
            async fn scenario_name(&self) -> &str {
                &self.0.scenario_name
            }
            /// What the scenario counts.
            async fn method(&self) -> ScenarioMethod {
                self.0.method.into()
            }
            /// The counted field; null for `EVENT_COUNT`.
            async fn field(&self) -> Option<&str> {
                self.0.field.as_deref()
            }
            /// What the scenario counts for separately, always with the site.
            async fn group_by(&self) -> ScenarioGroupBy {
                self.0.group_by.into()
            }
            /// The length of the time window in seconds.
            async fn timespan_secs(&self) -> StringNumber<u32> {
                StringNumber(self.0.timespan_secs)
            }
            /// The scenario's threshold.
            async fn threshold(&self) -> StringNumber<u64> {
                StringNumber(self.0.threshold)
            }
            /// What was counted for the key in the window, at least threshold.
            async fn observed(&self) -> StringNumber<u64> {
                StringNumber(self.0.observed)
            }
            /// Whether distinct values reached the engine's limit; the real count can be higher.
            async fn observed_capped(&self) -> bool {
                self.0.observed_capped
            }
            /// The number of records counted.
            async fn record_count(&self) -> StringNumber<u64> {
                StringNumber(self.0.record_count)
            }
            /// The number of related IPs left out.
            async fn truncated_related_ips(&self) -> StringNumber<u64> {
                StringNumber(self.0.truncated_related_ips)
            }
            /// Whether the engine remembered an earlier detection of the same key.
            async fn repeated(&self) -> bool {
                self.0.repeated
            }
        }
    };
}

scenario_detail!(ScenarioMatchDetail);
scenario_detail!(PolicyScenarioMatchDetail);

/// Returns the time `nanoseconds` after the Unix epoch.
fn time_of(nanoseconds: i64) -> async_graphql::Result<Timestamp> {
    Ok(jiff::Timestamp::from_nanosecond(i128::from(nanoseconds))?.into())
}

/// Where the name of a destination came from.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::DestinationNameSource")]
pub(super) enum DestinationNameSource {
    /// A TLS name.
    Tls,
    /// An HTTP name.
    Http,
    /// A DNS name.
    Dns,
    /// No name; the destination is a network.
    None,
}

/// The span over which an outbound amount was judged.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::TransferBasis")]
pub(super) enum TransferBasis {
    /// An hour.
    Hour,
    /// A day.
    Day,
    /// A week.
    Week,
}

/// A remote administration channel.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::RemoteAdminChannel")]
pub(super) enum RemoteAdminChannel {
    /// Windows Remote Management.
    WinRm,
    /// Remote Desktop Protocol.
    Rdp,
    /// Secure Shell.
    Ssh,
    /// A remote execution interface.
    RemoteExecution,
    /// An accepted connection to `ADMIN$` or a drive administrative share such as `C$`.
    AdminShare,
    /// An SMB session encrypted although the server did not require it; `RemoteAdminFanOut` only.
    EncryptedSmb,
}

/// A remote execution interface.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::RemoteInterface")]
pub(super) enum RemoteInterface {
    /// Service control.
    ServiceControl,
    /// Task scheduler.
    TaskScheduler,
    /// Windows Management Instrumentation.
    Wmi,
    /// The older task scheduler interface, `atsvc`.
    LegacyTask,
    /// Remote registry, `winreg`.
    RemoteRegistry,
}

/// What a remote execution operation does.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::RemoteAction")]
pub(super) enum RemoteAction {
    /// Creates a resource.
    Create,
    /// Starts a resource.
    Start,
    /// Changes a resource.
    Change,
    /// Executes an operation.
    Execute,
}

/// An external destination, grouped by name.
pub(super) struct Destination<'a>(&'a protocol::Destination);

/// An external destination, grouped by name.
#[Object]
impl Destination<'_> {
    /// The group, usually the lowercase registrable domain; a network in CIDR
    /// notation, with `nameSource` `NONE`, when the engine has no name. The
    /// peer chooses a TLS, HTTP or DNS name and can forge it, so display
    /// `nameSource` and the addresses in the event's related IPs beside it.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// Where the name came from.
    async fn name_source(&self) -> DestinationNameSource {
        self.0.name_source.into()
    }

    /// The destination ports, at most 8.
    async fn ports(&self) -> &[u16] {
        &self.0.ports
    }

    /// The number of internal hosts that recently connected to it, this host
    /// included.
    async fn internal_hosts(&self) -> StringNumber<u64> {
        StringNumber(self.0.internal_hosts)
    }

    /// The share of `internalHosts` in the internal hosts that recently
    /// connected to any external destination, 0 to 1.
    async fn internal_share(&self) -> f64 {
        self.0.internal_share
    }

    /// When this host first connected to it, as far as the engine remembers.
    async fn first_seen(&self) -> async_graphql::Result<Timestamp> {
        time_of(self.0.first_seen)
    }
}

/// The detail of a `PeriodicConnections` detection event: a host connects
/// repeatedly to one external destination at regular intervals.
pub(super) struct PeriodicConnectionsDetail<'a>(&'a protocol::PeriodicConnectionsDetail);

/// The detail of a `PeriodicConnections` detection event: a host connects
/// repeatedly to one external destination at regular intervals.
#[Object]
impl PeriodicConnectionsDetail<'_> {
    /// The external destination.
    async fn destination(&self) -> Destination<'_> {
        Destination(&self.0.destination)
    }

    /// The destination port.
    async fn port(&self) -> u16 {
        self.0.port
    }

    /// The IP protocol number.
    async fn proto(&self) -> u8 {
        self.0.proto
    }

    /// The number of check-ins counted; connections started close together
    /// count as one.
    async fn check_ins(&self) -> StringNumber<u64> {
        StringNumber(self.0.check_ins)
    }

    /// The median seconds between the starts of check-ins.
    async fn median_interval_secs(&self) -> f64 {
        self.0.median_interval_secs
    }

    /// How much the intervals scatter for their usual length, as the engine
    /// measures it; 0 is perfectly regular. It cannot be computed from the
    /// other fields.
    async fn dispersion(&self) -> f64 {
        self.0.dispersion
    }

    /// The median bytes sent per check-in.
    async fn median_sent_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.median_sent_bytes)
    }

    /// How much the bytes sent per check-in scatter relative to their median;
    /// 0 when that median is 0.
    async fn sent_dispersion(&self) -> f64 {
        self.0.sent_dispersion
    }

    /// The number of hours of the last 24 with a check-in.
    async fn active_hours(&self) -> u8 {
        self.0.active_hours
    }

    /// The share of check-ins without an answer, 0 to 1.
    async fn unanswered_share(&self) -> f64 {
        self.0.unanswered_share
    }

    /// The number of other hosts that recently did the same to this
    /// destination and port and were not reported.
    async fn other_hosts(&self) -> StringNumber<u64> {
        StringNumber(self.0.other_hosts)
    }

    /// Whether this reports again something already reported, because it grew
    /// or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// The number of detections of this model at this site that the engine's
    /// output limit dropped since the last one it sent for them.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// The number of addresses left out of the event's related IPs because of
    /// the model's maximum. An address left out more than once can count more
    /// than once.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The bytes a host sent to a destination on one day.
#[derive(SimpleObject)]
pub(super) struct DailySentBytes {
    /// The start of the UTC day.
    day: Timestamp,
    /// The bytes sent on that day.
    sent_bytes: StringNumber<u64>,
}

// Both models have the same protocol payload, but distinct GraphQL union
// members. The attributes passed in are the description of the type.
macro_rules! outbound_transfer_detail {
    ($(#[$($doc:tt)*])* $name:ident) => {
        $(#[$($doc)*])*
        pub(super) struct $name<'a>(&'a protocol::OutboundTransferDetail);

        $(#[$($doc)*])*
        #[Object]
        impl $name<'_> {
            /// The span the amount was judged over; always `DAY` for
            /// `NewDestinationUpload`.
            async fn basis(&self) -> TransferBasis {
                self.0.basis.into()
            }

            /// The external destination.
            async fn destination(&self) -> Destination<'_> {
                Destination(&self.0.destination)
            }

            /// The bytes sent to this destination in the span of `basis`; for
            /// `WEEK` only on the days counted, without the days already
            /// reported on their own.
            async fn sent_bytes(&self) -> StringNumber<u64> {
                StringNumber(self.0.sent_bytes)
            }

            /// The bytes received from this destination over the same span and
            /// counted days.
            async fn received_bytes(&self) -> StringNumber<u64> {
                StringNumber(self.0.received_bytes)
            }

            /// Each counted day and the bytes sent on it, oldest first, at
            /// most 7; empty unless `basis` is `WEEK`.
            async fn daily_sent(&self) -> async_graphql::Result<Vec<DailySentBytes>> {
                self.0
                    .daily_sent
                    .iter()
                    .map(|&(day, sent_bytes)| {
                        Ok(DailySentBytes {
                            day: time_of(day)?,
                            sent_bytes: StringNumber(sent_bytes),
                        })
                    })
                    .collect()
            }

            /// The most bytes this host sent to this destination in one
            /// earlier day.
            async fn previous_daily_max(&self) -> StringNumber<u64> {
                StringNumber(self.0.previous_daily_max)
            }

            /// The most bytes this host sent to any one external destination
            /// in one earlier day; for display only.
            async fn host_daily_max(&self) -> StringNumber<u64> {
                StringNumber(self.0.host_daily_max)
            }

            /// The number of other internal hosts that uploaded to this
            /// destination around the same days; an estimate when large.
            async fn other_uploading_hosts(&self) -> StringNumber<u64> {
                StringNumber(self.0.other_uploading_hosts)
            }

            /// When the engine first saw this host.
            async fn host_first_seen(&self) -> async_graphql::Result<Timestamp> {
                time_of(self.0.host_first_seen)
            }

            /// Whether this reports again something already reported, because
            /// it grew or went on.
            async fn repeated(&self) -> bool {
                self.0.repeated
            }

            /// The number of detections of this model at this site that the
            /// engine's output limit dropped since the last one it sent for
            /// them.
            async fn suppressed_detections(&self) -> StringNumber<u64> {
                StringNumber(self.0.suppressed_detections)
            }

            /// The number of addresses left out of the event's related IPs
            /// because of the model's maximum. An address left out more than
            /// once can count more than once.
            async fn truncated_related_ips(&self) -> StringNumber<u64> {
                StringNumber(self.0.truncated_related_ips)
            }
        }
    };
}

outbound_transfer_detail!(
    /// The detail of a `LargeOutboundTransfer` detection event: a host sent a
    /// large amount to one external destination, at once or over several days.
    LargeOutboundTransferDetail
);
outbound_transfer_detail!(
    /// The detail of a `NewDestinationUpload` detection event: a host sent a
    /// large amount to an external destination that is new or unusual for it
    /// and that few other hosts had uploaded to before.
    NewDestinationUploadDetail
);

/// A remote execution operation.
pub(super) struct RemoteOperation<'a>(&'a protocol::RemoteOperation);

/// A remote execution operation.
#[Object]
impl RemoteOperation<'_> {
    /// The remote execution interface.
    async fn interface(&self) -> RemoteInterface {
        self.0.interface.into()
    }

    /// The DCE-RPC operation number.
    async fn opnum(&self) -> u16 {
        self.0.opnum
    }

    /// What the operation does.
    async fn action(&self) -> RemoteAction {
        self.0.action.into()
    }

    /// The MITRE ATT&CK technique ID, such as `T1569.002`.
    async fn technique(&self) -> &str {
        &self.0.technique
    }
}

// The three models have the same protocol payload, but distinct GraphQL union
// members, and count different hosts as new targets. The attributes passed in
// are the descriptions of the type and of `newTargets`.
macro_rules! remote_admin_detail {
    (
        $(#[$($doc:tt)*])* $name:ident,
        $(#[$($new_targets_doc:tt)*])* new_targets $(,)?
    ) => {
        $(#[$($doc)*])*
        pub(super) struct $name<'a>(&'a protocol::RemoteAdminDetail);

        $(#[$($doc)*])*
        #[Object]
        impl $name<'_> {
            /// Each channel used, once.
            async fn channels(&self) -> Vec<RemoteAdminChannel> {
                self.0.channels.iter().map(|&c| c.into()).collect()
            }

            /// The destination ports, at most 8.
            async fn ports(&self) -> &[u16] {
                &self.0.ports
            }

            /// The operations, at most 16; only for the channel
            /// `REMOTE_EXECUTION`.
            async fn operations(&self) -> Vec<RemoteOperation<'_>> {
                self.0.operations.iter().map(RemoteOperation).collect()
            }

            $(#[$($new_targets_doc)*])*
            async fn new_targets(&self) -> StringNumber<u64> {
                StringNumber(self.0.new_targets)
            }

            /// The number of hosts the source administered in the period
            /// before.
            async fn usual_targets(&self) -> StringNumber<u64> {
                StringNumber(self.0.usual_targets)
            }

            /// The source's past baseline of new targets that
            /// `RemoteAdminFanOut` compares with. It is not necessarily the
            /// source's highest past count.
            async fn previous_max(&self) -> StringNumber<u64> {
                StringNumber(self.0.previous_max)
            }

            /// When the engine first saw the source.
            async fn source_first_seen(&self) -> async_graphql::Result<Timestamp> {
                time_of(self.0.source_first_seen)
            }

            /// Whether the engine could not remember every target: whether a
            /// target is new is then uncertain, or `newTargets` is an
            /// estimate.
            async fn target_limit_reached(&self) -> bool {
                self.0.target_limit_reached
            }

            /// The latest executable or other new file seen being written by the source
            /// to an administrative share of the target shortly before the operation.
            /// Supporting evidence; null does not mean nothing was uploaded.
            async fn uploaded_file(&self) -> Option<&str> {
                self.0.uploaded_file.as_deref()
            }

            /// Whether this reports again something already reported, because
            /// it grew or went on.
            async fn repeated(&self) -> bool {
                self.0.repeated
            }

            /// The number of detections of this model at this site that the
            /// engine's output limit dropped since the last one it sent for
            /// them.
            async fn suppressed_detections(&self) -> StringNumber<u64> {
                StringNumber(self.0.suppressed_detections)
            }

            /// The number of addresses left out of the event's related IPs
            /// because of the model's maximum.
            async fn truncated_related_ips(&self) -> StringNumber<u64> {
                StringNumber(self.0.truncated_related_ips)
            }
        }
    };
}

remote_admin_detail!(
    /// The detail of a `RemoteExecutionFirstSeen` detection event: a host used
    /// service control, task scheduler or WMI on an internal host it had not
    /// used that interface on before. Earlier observations extend only as far
    /// as the engine remembers.
    RemoteExecutionFirstSeenDetail,
    /// The number of distinct internal hosts the source had not used this
    /// remote execution interface on before, as far as the engine remembers.
    /// The source may have administered them already, over another channel or
    /// interface.
    new_targets,
);
remote_admin_detail!(
    /// The detail of a `RemoteAdminFirstSeen` detection event: a host used a
    /// remote administration channel it had not used to any internal host
    /// before. Earlier observations extend only as far as the engine
    /// remembers.
    /// `uploadedFile` is always null here.
    RemoteAdminFirstSeenDetail,
    /// The number of distinct internal hosts the source reached over the newly
    /// used channel, up to when the detection was made, as far as the engine
    /// remembers. The source may have administered them already over another
    /// channel.
    new_targets,
);
remote_admin_detail!(
    /// The detail of a `RemoteAdminFanOut` detection event: in a short time, a
    /// host administered more internal hosts new to it than its own past
    /// baseline. Earlier observations extend only as far as the engine
    /// remembers.
    /// `uploadedFile` is always null here.
    RemoteAdminFanOutDetail,
    /// The number of distinct internal hosts the source had not administered
    /// over any channel before, all channels taken together, as far as the
    /// engine remembers.
    new_targets,
);
