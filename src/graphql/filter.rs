use async_graphql::Enum;
use review_database::{self as database};
use review_protocol::types as protocol;

/// Traffic flow direction.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "database::event::FlowKind")]
pub(super) enum FlowKind {
    Inbound,
    Outbound,
    Internal,
}

/// Learning method.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "database::event::LearningMethod")]
pub(super) enum LearningMethod {
    Unsupervised,
    SemiSupervised,
}

#[derive(Enum, Copy, Clone, Eq, PartialEq)]
#[graphql(remote = "database::event::TrafficDirection")]
pub(super) enum TrafficDirection {
    From,
    To,
}

/// The detection model that produced a detection event.
///
/// A `detectionModels` filter matches an event exactly when its detection
/// model is one of the listed values.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::DetectionModel")]
pub(super) enum DetectionModel {
    WatchlistMatch,
    CryptocurrencyMiningPool,
    LockyRansomware,
    SuspiciousTlsTraffic,
    PortScan,
    MultiHostPortScan,
    ExternalDdos,
    RdpBruteForce,
    FtpBruteForce,
    LdapBruteForce,
    RepeatedHttpSessions,
    FtpPlainText,
    LdapPlainText,
    NonBrowser,
    TorExitNode,
    DomainGenerationAlgorithm,
    DnsCovertChannel,
    UnusualDestinationPattern,
    LabelDbMatch,
    FarOutlier,
    WindowOutlier,
    EtSignature,
    EtPolicySignature,
    SigmaSignature,
    ArpDhcpMismatch,
    RogueDhcpServer,
    ThreatFeedMatch,
    AgenticAttackSignature,
    AgenticAttackIndicator,
}

/// The kind of a normalized indicator. The same text in two kinds is two
/// distinct indicators.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::IndicatorKind")]
pub(super) enum IndicatorKind {
    /// An IP network in CIDR notation, a single address included.
    IpNetwork,
    /// A domain, matching its subdomains too.
    Domain,
    Url,
    /// A JA3 TLS fingerprint.
    #[graphql(name = "JA3")]
    Ja3,
    UserAgent,
}

/// The kind of the raw event a detection event is about.
///
/// A `rawEventKinds` filter matches an event exactly when its raw event kind
/// is one of the listed values.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::RawEventKind")]
pub(super) enum RawEventKind {
    Conn,
    Dns,
    Http,
    Rdp,
    Smtp,
    Ntlm,
    Kerberos,
    Ssh,
    DceRpc,
    Ftp,
    Mqtt,
    Ldap,
    Tls,
    Smb,
    Nfs,
    Bootp,
    Dhcp,
    Radius,
    MalformedDns,
    Icmp,
    ProcessCreate,
    FileCreateTime,
    NetworkConnect,
    ProcessTerminate,
    ImageLoad,
    FileCreate,
    RegistryValueSet,
    RegistryKeyRename,
    FileCreateStreamHash,
    PipeEvent,
    DnsQuery,
    FileDelete,
    ProcessTamper,
    FileDeleteDetected,
    Netflow5,
    Netflow9,
    DriverLoad,
    CreateRemoteThread,
    RawAccessRead,
    ProcessAccess,
    RegistryObjectAddDel,
    WindowsEventLog,
    Journald,
    Auditd,
    Arp,
    SysmonServiceStateChange,
    SysmonConfigChange,
    SysmonError,
    Amsi,
    Etw,
}

#[cfg(test)]
mod tests {
    use async_graphql::resolver_utils::EnumType;
    use review_protocol::types as protocol;

    use super::{DetectionModel, IndicatorKind, RawEventKind};

    #[test]
    fn indicator_kinds_round_trip_with_their_graphql_names() {
        use async_graphql::InputType;

        for (kind, name) in [
            (protocol::IndicatorKind::IpNetwork, "IP_NETWORK"),
            (protocol::IndicatorKind::Domain, "DOMAIN"),
            (protocol::IndicatorKind::Url, "URL"),
            (protocol::IndicatorKind::Ja3, "JA3"),
            (protocol::IndicatorKind::UserAgent, "USER_AGENT"),
        ] {
            let graphql = IndicatorKind::from(kind);
            assert_eq!(
                graphql.to_value(),
                async_graphql::Value::Enum(async_graphql::Name::new(name))
            );
            assert_eq!(
                IndicatorKind::parse(Some(graphql.to_value())).unwrap(),
                graphql
            );
            assert_eq!(protocol::IndicatorKind::from(graphql), kind);
        }
        assert_eq!(IndicatorKind::items().len(), 5);
    }

    #[test]
    fn every_detection_model_round_trips() {
        let mut mapped = 0;
        for n in 0..=u32::from(u16::MAX) {
            let Ok(model) = protocol::DetectionModel::try_from(n) else {
                continue;
            };
            let graphql = DetectionModel::from(model);
            assert_eq!(protocol::DetectionModel::from(graphql), model);
            mapped += 1;
        }
        assert_eq!(mapped, DetectionModel::items().len());
    }

    #[test]
    fn security_models_keep_their_wire_numbers_and_graphql_names() {
        use async_graphql::InputType;

        for (model, number, name) in [
            (
                protocol::DetectionModel::ArpDhcpMismatch,
                27,
                "ARP_DHCP_MISMATCH",
            ),
            (
                protocol::DetectionModel::RogueDhcpServer,
                28,
                "ROGUE_DHCP_SERVER",
            ),
            (
                protocol::DetectionModel::ThreatFeedMatch,
                24,
                "THREAT_FEED_MATCH",
            ),
            (
                protocol::DetectionModel::AgenticAttackSignature,
                25,
                "AGENTIC_ATTACK_SIGNATURE",
            ),
            (
                protocol::DetectionModel::AgenticAttackIndicator,
                26,
                "AGENTIC_ATTACK_INDICATOR",
            ),
        ] {
            assert_eq!(u32::from(model), number);
            let graphql = DetectionModel::from(model);
            assert_eq!(
                graphql.to_value(),
                async_graphql::Value::Enum(async_graphql::Name::new(name))
            );
            assert_eq!(protocol::DetectionModel::from(graphql), model);
            assert_eq!(
                DetectionModel::parse(Some(graphql.to_value())).unwrap(),
                graphql
            );
        }
        let arp = RawEventKind::from(protocol::RawEventKind::Arp);
        assert_eq!(
            arp.to_value(),
            async_graphql::Value::Enum(async_graphql::Name::new("ARP"))
        );
        assert_eq!(RawEventKind::parse(Some(arp.to_value())).unwrap(), arp);
        assert_eq!(
            protocol::RawEventKind::from(arp),
            protocol::RawEventKind::Arp
        );
    }

    #[test]
    fn endpoint_depth_kinds_keep_their_names_and_wire_numbers() {
        use async_graphql::InputType;

        for (kind, number, name) in [
            (
                protocol::RawEventKind::SysmonServiceStateChange,
                34,
                "SYSMON_SERVICE_STATE_CHANGE",
            ),
            (
                protocol::RawEventKind::SysmonConfigChange,
                46,
                "SYSMON_CONFIG_CHANGE",
            ),
            (protocol::RawEventKind::SysmonError, 285, "SYSMON_ERROR"),
            (protocol::RawEventKind::Amsi, 84, "AMSI"),
            (protocol::RawEventKind::Etw, 85, "ETW"),
        ] {
            assert_eq!(u32::from(kind), number);
            let graphql = RawEventKind::from(kind);
            assert_eq!(
                graphql.to_value(),
                async_graphql::Value::Enum(async_graphql::Name::new(name))
            );
            assert_eq!(
                RawEventKind::parse(Some(graphql.to_value())).unwrap(),
                graphql
            );
            assert_eq!(protocol::RawEventKind::from(graphql), kind);
        }
    }

    #[test]
    fn every_raw_event_kind_round_trips() {
        let mut mapped = 0;
        for n in 0..=u32::from(u16::MAX) {
            let Ok(kind) = protocol::RawEventKind::try_from(n) else {
                continue;
            };
            let graphql = RawEventKind::from(kind);
            assert_eq!(protocol::RawEventKind::from(graphql), kind);
            mapped += 1;
        }
        assert_eq!(mapped, RawEventKind::items().len());
    }
}
