//! GraphQL classification vocabulary and stored classification projections.

use async_graphql::{Enum, InputObject, SimpleObject};
use review_database as db;

use super::timestamp;
use crate::graphql::timestamp::Timestamp;

/// The store's `DaiDeviceType` vocabulary, with uppercase schema names.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiDeviceType {
    Workstation,
    Server,
    Mobile,
    Printer,
    Network,
    Iot,
    Media,
    Voip,
}

impl From<db::DaiDeviceType> for DaiDeviceType {
    fn from(value: db::DaiDeviceType) -> Self {
        match value {
            db::DaiDeviceType::Workstation => Self::Workstation,
            db::DaiDeviceType::Server => Self::Server,
            db::DaiDeviceType::Mobile => Self::Mobile,
            db::DaiDeviceType::Printer => Self::Printer,
            db::DaiDeviceType::Network => Self::Network,
            db::DaiDeviceType::Iot => Self::Iot,
            db::DaiDeviceType::Media => Self::Media,
            db::DaiDeviceType::Voip => Self::Voip,
        }
    }
}

impl From<DaiDeviceType> for db::DaiDeviceType {
    fn from(value: DaiDeviceType) -> Self {
        match value {
            DaiDeviceType::Workstation => Self::Workstation,
            DaiDeviceType::Server => Self::Server,
            DaiDeviceType::Mobile => Self::Mobile,
            DaiDeviceType::Printer => Self::Printer,
            DaiDeviceType::Network => Self::Network,
            DaiDeviceType::Iot => Self::Iot,
            DaiDeviceType::Media => Self::Media,
            DaiDeviceType::Voip => Self::Voip,
        }
    }
}

/// The store's `DaiOsFamily` vocabulary, with uppercase schema names.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiOsFamily {
    Windows,
    Macos,
    Ios,
    Android,
    Linux,
    Bsd,
    Chromeos,
    Embedded,
}

impl From<db::DaiOsFamily> for DaiOsFamily {
    fn from(value: db::DaiOsFamily) -> Self {
        match value {
            db::DaiOsFamily::Windows => Self::Windows,
            db::DaiOsFamily::Macos => Self::Macos,
            db::DaiOsFamily::Ios => Self::Ios,
            db::DaiOsFamily::Android => Self::Android,
            db::DaiOsFamily::Linux => Self::Linux,
            db::DaiOsFamily::Bsd => Self::Bsd,
            db::DaiOsFamily::Chromeos => Self::Chromeos,
            db::DaiOsFamily::Embedded => Self::Embedded,
        }
    }
}

impl From<DaiOsFamily> for db::DaiOsFamily {
    fn from(value: DaiOsFamily) -> Self {
        match value {
            DaiOsFamily::Windows => Self::Windows,
            DaiOsFamily::Macos => Self::Macos,
            DaiOsFamily::Ios => Self::Ios,
            DaiOsFamily::Android => Self::Android,
            DaiOsFamily::Linux => Self::Linux,
            DaiOsFamily::Bsd => Self::Bsd,
            DaiOsFamily::Chromeos => Self::Chromeos,
            DaiOsFamily::Embedded => Self::Embedded,
        }
    }
}

/// The store's `DaiDeviceRole` vocabulary, with uppercase schema names.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiDeviceRole {
    DomainController,
    DnsServer,
    DhcpServer,
    Printer,
    IotCandidate,
    SharedIpOwner,
}

impl From<db::DaiDeviceRole> for DaiDeviceRole {
    fn from(value: db::DaiDeviceRole) -> Self {
        match value {
            db::DaiDeviceRole::DomainController => Self::DomainController,
            db::DaiDeviceRole::DnsServer => Self::DnsServer,
            db::DaiDeviceRole::DhcpServer => Self::DhcpServer,
            db::DaiDeviceRole::Printer => Self::Printer,
            db::DaiDeviceRole::IotCandidate => Self::IotCandidate,
            db::DaiDeviceRole::SharedIpOwner => Self::SharedIpOwner,
        }
    }
}

impl From<DaiDeviceRole> for db::DaiDeviceRole {
    fn from(value: DaiDeviceRole) -> Self {
        match value {
            DaiDeviceRole::DomainController => Self::DomainController,
            DaiDeviceRole::DnsServer => Self::DnsServer,
            DaiDeviceRole::DhcpServer => Self::DhcpServer,
            DaiDeviceRole::Printer => Self::Printer,
            DaiDeviceRole::IotCandidate => Self::IotCandidate,
            DaiDeviceRole::SharedIpOwner => Self::SharedIpOwner,
        }
    }
}

/// The store's `DaiConfidence` vocabulary, with uppercase schema names.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiClassificationGrade {
    Low,
    Medium,
    High,
}

impl From<db::DaiConfidence> for DaiClassificationGrade {
    fn from(value: db::DaiConfidence) -> Self {
        match value {
            db::DaiConfidence::Low => Self::Low,
            db::DaiConfidence::Medium => Self::Medium,
            db::DaiConfidence::High => Self::High,
        }
    }
}

impl From<DaiClassificationGrade> for db::DaiConfidence {
    fn from(value: DaiClassificationGrade) -> Self {
        match value {
            DaiClassificationGrade::Low => Self::Low,
            DaiClassificationGrade::Medium => Self::Medium,
            DaiClassificationGrade::High => Self::High,
        }
    }
}

/// The store's `DaiInferenceOrigin` vocabulary, with uppercase schema names.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiClassificationOrigin {
    Pack,
    DeviceOperator,
    FingerprintOperator,
    /// A value an endpoint of the device reports about its host. It ranks
    /// below an operator's and above one of the pack, always has the grade
    /// `HIGH`, and has neither evidence nor conflict candidates.
    SelfReport,
}

impl From<db::DaiInferenceOrigin> for DaiClassificationOrigin {
    fn from(value: db::DaiInferenceOrigin) -> Self {
        match value {
            db::DaiInferenceOrigin::Pack => Self::Pack,
            db::DaiInferenceOrigin::DeviceOperator => Self::DeviceOperator,
            db::DaiInferenceOrigin::FingerprintOperator => Self::FingerprintOperator,
            db::DaiInferenceOrigin::SelfReport => Self::SelfReport,
        }
    }
}

impl From<DaiClassificationOrigin> for db::DaiInferenceOrigin {
    fn from(value: DaiClassificationOrigin) -> Self {
        match value {
            DaiClassificationOrigin::Pack => Self::Pack,
            DaiClassificationOrigin::DeviceOperator => Self::DeviceOperator,
            DaiClassificationOrigin::FingerprintOperator => Self::FingerprintOperator,
            DaiClassificationOrigin::SelfReport => Self::SelfReport,
        }
    }
}

/// The store's `DaiInputKind` vocabulary, with uppercase schema names.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DaiClassificationInput {
    Oui,
    Dhcp,
    DhcpVendorClass,
    Mdns,
    Syn,
    Ssdp,
    UserAgent,
    SshBanner,
    Service,
    DhcpServer,
    Role,
}

impl From<db::DaiInputKind> for DaiClassificationInput {
    fn from(value: db::DaiInputKind) -> Self {
        match value {
            db::DaiInputKind::Oui => Self::Oui,
            db::DaiInputKind::Dhcp => Self::Dhcp,
            db::DaiInputKind::DhcpVendorClass => Self::DhcpVendorClass,
            db::DaiInputKind::Mdns => Self::Mdns,
            db::DaiInputKind::Syn => Self::Syn,
            db::DaiInputKind::Ssdp => Self::Ssdp,
            db::DaiInputKind::UserAgent => Self::UserAgent,
            db::DaiInputKind::SshBanner => Self::SshBanner,
            db::DaiInputKind::Service => Self::Service,
            db::DaiInputKind::DhcpServer => Self::DhcpServer,
            db::DaiInputKind::Role => Self::Role,
        }
    }
}

impl From<DaiClassificationInput> for db::DaiInputKind {
    fn from(value: DaiClassificationInput) -> Self {
        match value {
            DaiClassificationInput::Oui => Self::Oui,
            DaiClassificationInput::Dhcp => Self::Dhcp,
            DaiClassificationInput::DhcpVendorClass => Self::DhcpVendorClass,
            DaiClassificationInput::Mdns => Self::Mdns,
            DaiClassificationInput::Syn => Self::Syn,
            DaiClassificationInput::Ssdp => Self::Ssdp,
            DaiClassificationInput::UserAgent => Self::UserAgent,
            DaiClassificationInput::SshBanner => Self::SshBanner,
            DaiClassificationInput::Service => Self::Service,
            DaiClassificationInput::DhcpServer => Self::DhcpServer,
            DaiClassificationInput::Role => Self::Role,
        }
    }
}

/// A stored field's quality. Empty and conflicting fields have no grade or origin.
#[derive(SimpleObject)]
pub(super) struct DaiClassificationMark {
    /// Null for an operator value, an empty field or a conflict.
    grade: Option<DaiClassificationGrade>,
    /// Null for an empty or conflicting field.
    origin: Option<DaiClassificationOrigin>,
    /// Distinguishes a conflict from an empty field.
    conflicted: bool,
}

impl<T> From<&db::DaiInferredSummary<T>> for DaiClassificationMark {
    fn from(field: &db::DaiInferredSummary<T>) -> Self {
        Self {
            grade: field
                .inferred
                .as_ref()
                .and_then(|v| v.grade)
                .map(Into::into),
            origin: field.inferred.as_ref().map(|v| v.origin.into()),
            conflicted: field.in_conflict,
        }
    }
}

/// Quality marks of the stored list values, at any grade and origin.
#[derive(SimpleObject)]
pub(super) struct DaiClassificationMarks {
    device_type: DaiClassificationMark,
    os_family: DaiClassificationMark,
    os_name: DaiClassificationMark,
    vendor: DaiClassificationMark,
}
impl From<&db::DaiClassificationSummary> for DaiClassificationMarks {
    fn from(c: &db::DaiClassificationSummary) -> Self {
        Self {
            device_type: (&c.device_type).into(),
            os_family: (&c.os_family).into(),
            os_name: (&c.os_name).into(),
            vendor: (&c.vendor).into(),
        }
    }
}

/// Evidence of a pack value in the store's order; observed text is never
/// logged.
#[derive(SimpleObject)]
pub(super) struct DaiClassificationEvidence {
    input: DaiClassificationInput,
    rule_id: Option<String>,
    observed_value: String,
}
impl From<&db::DaiInferenceEvidence> for DaiClassificationEvidence {
    fn from(e: &db::DaiInferenceEvidence) -> Self {
        Self {
            input: e.input.into(),
            rule_id: e.rule_id.clone(),
            observed_value: e.observed.clone(),
        }
    }
}

/// One conflicting candidate, retaining its own grade and evidence.
#[derive(SimpleObject)]
pub(super) struct DaiClassificationCandidate {
    value: String,
    grade: DaiClassificationGrade,
    evidence: DaiClassificationEvidence,
}

/// A stored value with evidence and conflicts, all in store order. A value an
/// operator gave or an endpoint of the device reported has neither.
#[derive(SimpleObject)]
pub(super) struct DaiClassifiedValue {
    /// Null when empty or in conflict. Types and OS families use uppercase enum names.
    value: Option<String>,
    /// Null for an operator value or no value.
    grade: Option<DaiClassificationGrade>,
    /// Null for no value.
    origin: Option<DaiClassificationOrigin>,
    evidence: Vec<DaiClassificationEvidence>,
    conflicts: Vec<DaiClassificationCandidate>,
}
impl DaiClassifiedValue {
    fn new<T>(field: &db::DaiInferredField<T>, text: impl Fn(&T) -> String) -> Self {
        Self {
            value: field.inferred.as_ref().map(|v| text(&v.value)),
            grade: field
                .inferred
                .as_ref()
                .and_then(|v| v.grade)
                .map(Into::into),
            origin: field.inferred.as_ref().map(|v| v.origin.into()),
            evidence: field.evidence.iter().map(Into::into).collect(),
            conflicts: field
                .conflict
                .iter()
                .map(|c| DaiClassificationCandidate {
                    value: text(&c.value),
                    grade: c.grade.into(),
                    evidence: (&c.evidence).into(),
                })
                .collect(),
        }
    }
}

/// A classified role in store order; operator roles have no grade or evidence,
/// and self-reported ones have the grade `HIGH` and no evidence.
#[derive(SimpleObject)]
pub(super) struct DaiClassifiedRole {
    role: DaiDeviceRole,
    grade: Option<DaiClassificationGrade>,
    origin: DaiClassificationOrigin,
    evidence: Vec<DaiClassificationEvidence>,
}

/// The current stored classification. A never-computed device has empty fields and roles.
#[derive(SimpleObject)]
pub(super) struct DaiDeviceClassification {
    device_type: DaiClassifiedValue,
    os_family: DaiClassifiedValue,
    os_name: DaiClassifiedValue,
    os_version: DaiClassifiedValue,
    vendor: DaiClassifiedValue,
    roles: Vec<DaiClassifiedRole>,
    /// YYYYMMDD.N; null when computed without a pack.
    pack_version: Option<String>,
    /// Null for a device never computed.
    computed_at: Option<Timestamp>,
}
impl From<&db::DaiDeviceClassification> for DaiDeviceClassification {
    fn from(c: &db::DaiDeviceClassification) -> Self {
        Self {
            device_type: DaiClassifiedValue::new(&c.device_type, |v| v.to_string().to_uppercase()),
            os_family: DaiClassifiedValue::new(&c.os_family, |v| v.to_string().to_uppercase()),
            os_name: DaiClassifiedValue::new(&c.os_name, Clone::clone),
            os_version: DaiClassifiedValue::new(&c.os_version, Clone::clone),
            vendor: DaiClassifiedValue::new(&c.vendor, Clone::clone),
            roles: c
                .roles
                .iter()
                .map(|r| DaiClassifiedRole {
                    role: r.role.into(),
                    grade: r.grade.map(Into::into),
                    origin: r.origin.into(),
                    evidence: r.evidence.iter().map(Into::into).collect(),
                })
                .collect(),
            pack_version: c.pack_version.map(|v| v.to_string()),
            computed_at: c.computed_at.map(timestamp),
        }
    }
}

/// The stored operator override, with roles in store order.
#[derive(SimpleObject)]
pub(super) struct DaiOperatorClassification {
    device_type: Option<DaiDeviceType>,
    /// With a set name, the family recorded by the store, even if omitted in the input.
    os_family: Option<DaiOsFamily>,
    os_name: Option<String>,
    os_version: Option<String>,
    vendor: Option<String>,
    add_roles: Vec<DaiDeviceRole>,
    remove_roles: Vec<DaiDeviceRole>,
}
impl From<&db::DaiOperatorClassification> for DaiOperatorClassification {
    fn from(c: &db::DaiOperatorClassification) -> Self {
        Self {
            device_type: c.device_type.map(Into::into),
            os_family: c.os_family.map(Into::into),
            os_name: c.os_name.clone(),
            os_version: c.os_version.clone(),
            vendor: c.vendor.clone(),
            add_roles: c.add_roles.iter().copied().map(Into::into).collect(),
            remove_roles: c.remove_roles.iter().copied().map(Into::into).collect(),
        }
    }
}

/// Replaces the entire override. Absent and null fields are unset; empty input removes it.
/// Text is passed unchanged. Duplicate roles count once. Names, versions and vendors
/// must be in the applied pack. A version requires its OS name and must belong to it;
/// a given family must match that name. Type and family alone need no applied pack.
#[derive(InputObject)]
pub(super) struct DaiOperatorClassificationInput {
    device_type: Option<DaiDeviceType>,
    os_family: Option<DaiOsFamily>,
    os_name: Option<String>,
    os_version: Option<String>,
    vendor: Option<String>,
    /// `SHARED_IP_OWNER` is forbidden, as is adding and removing the same role.
    add_roles: Option<Vec<DaiDeviceRole>>,
    remove_roles: Option<Vec<DaiDeviceRole>>,
}
impl From<DaiOperatorClassificationInput> for db::DaiOperatorClassification {
    fn from(c: DaiOperatorClassificationInput) -> Self {
        Self {
            device_type: c.device_type.map(Into::into),
            os_family: c.os_family.map(Into::into),
            os_name: c.os_name,
            os_version: c.os_version,
            vendor: c.vendor,
            add_roles: c.add_roles.into_iter().flatten().map(Into::into).collect(),
            remove_roles: c
                .remove_roles
                .into_iter()
                .flatten()
                .map(Into::into)
                .collect(),
        }
    }
}

/// A canonical software product, in store order.
#[derive(SimpleObject)]
pub(super) struct DaiSoftwareProduct {
    product: String,
    display_name: String,
    /// The versions the device's hosts report for the product, those of the
    /// programs installed under its display name, in store order. Only software
    /// tables confirmed in the last 30 days and after the endpoint's key last
    /// counted as duplicated count, so this can be empty while
    /// `daiDeviceInstalledSoftware` still lists the program. Show them before
    /// `versions`.
    host_versions: Vec<String>,
    /// The versions observed in traffic.
    versions: Vec<DaiSoftwareProductVersion>,
}
/// A product version and its observed times, in store order.
#[derive(SimpleObject)]
struct DaiSoftwareProductVersion {
    /// Null when no version is known.
    version: Option<String>,
    first_seen: Timestamp,
    last_seen: Timestamp,
}
impl From<&db::DaiSoftwareProduct> for DaiSoftwareProduct {
    fn from(p: &db::DaiSoftwareProduct) -> Self {
        Self {
            product: p.name.clone(),
            display_name: p.display.clone(),
            host_versions: p.host_versions.clone(),
            versions: p
                .versions
                .iter()
                .map(|v| DaiSoftwareProductVersion {
                    version: v.version.clone(),
                    first_seen: timestamp(v.first_seen),
                    last_seen: timestamp(v.last_seen),
                })
                .collect(),
        }
    }
}

/// The applied pack's choices for the whole installation; both lists are empty without a pack.
#[derive(SimpleObject)]
pub(super) struct DaiClassificationVocabulary {
    /// Sorted by name in Rust string order; versions retain pack order.
    os_names: Vec<DaiOsNameChoice>,
    /// Sorted in Rust string order.
    vendors: Vec<String>,
}
#[derive(SimpleObject)]
struct DaiOsNameChoice {
    name: String,
    family: DaiOsFamily,
    versions: Vec<String>,
}
impl From<&db::ClassificationTables> for DaiClassificationVocabulary {
    fn from(t: &db::ClassificationTables) -> Self {
        let mut os_names: Vec<_> = t
            .os_names()
            .iter()
            .map(|n| DaiOsNameChoice {
                name: n.name.clone(),
                family: n.family.into(),
                versions: n.versions.clone(),
            })
            .collect();
        os_names.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let mut vendors = t.vendors().to_vec();
        vendors.sort_unstable();
        Self { os_names, vendors }
    }
}

/// Current reliable values: medium/high pack values, values of origin
/// `DEVICE_OPERATOR` or `FINGERPRINT_OPERATOR`, and those of origin
/// `SELF_REPORT`, which always have the grade `HIGH`; never low pack values or
/// conflicts.
#[derive(SimpleObject)]
pub(super) struct DaiResolvedClassification {
    device_type: Option<DaiDeviceType>,
    /// Reliable name plus reliable version, else the reliable family's applied-pack display name.
    /// Null if neither is available, including a family without an applied display name.
    os: Option<String>,
    /// Independently reliable roles, in store order.
    roles: Vec<DaiDeviceRole>,
}
fn reliable<T>(v: &db::DaiInferredValue<T>) -> bool {
    matches!(
        v.origin,
        db::DaiInferenceOrigin::DeviceOperator | db::DaiInferenceOrigin::FingerprintOperator
    ) || matches!(
        v.grade,
        Some(db::DaiConfidence::Medium | db::DaiConfidence::High)
    )
}
fn reliable_value<T>(f: &db::DaiInferredSummary<T>) -> Option<&T> {
    f.inferred
        .as_ref()
        .filter(|v| !f.in_conflict && reliable(v))
        .map(|v| &v.value)
}
impl DaiResolvedClassification {
    pub(super) fn new(c: &db::DaiClassificationSummary, tables: &db::ClassificationTables) -> Self {
        let os = if let Some(name) = reliable_value(&c.os_name) {
            Some(
                reliable_value(&c.os_version)
                    .map_or_else(|| name.clone(), |v| format!("{name} {v}")),
            )
        } else {
            reliable_value(&c.os_family)
                .and_then(|f| tables.os_families().iter().find(|r| r.family == *f))
                .map(|f| f.display.clone())
        };
        Self {
            device_type: reliable_value(&c.device_type).copied().map(Into::into),
            os,
            roles: c
                .roles
                .iter()
                .filter(|r| reliable(r))
                .map(|r| r.value.into())
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use async_graphql::InputType;

    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)] // Exercises all six finite vocabularies together.
    fn every_enum_round_trips_with_exact_schema_text() {
        let value = DaiDeviceType::from(db::DaiDeviceType::Workstation);
        assert_eq!(
            db::DaiDeviceType::from(value),
            db::DaiDeviceType::Workstation
        );
        assert_eq!(value.to_value().to_string(), "WORKSTATION");
        let value = DaiDeviceType::from(db::DaiDeviceType::Server);
        assert_eq!(db::DaiDeviceType::from(value), db::DaiDeviceType::Server);
        assert_eq!(value.to_value().to_string(), "SERVER");
        let value = DaiDeviceType::from(db::DaiDeviceType::Mobile);
        assert_eq!(db::DaiDeviceType::from(value), db::DaiDeviceType::Mobile);
        assert_eq!(value.to_value().to_string(), "MOBILE");
        let value = DaiDeviceType::from(db::DaiDeviceType::Printer);
        assert_eq!(db::DaiDeviceType::from(value), db::DaiDeviceType::Printer);
        assert_eq!(value.to_value().to_string(), "PRINTER");
        let value = DaiDeviceType::from(db::DaiDeviceType::Network);
        assert_eq!(db::DaiDeviceType::from(value), db::DaiDeviceType::Network);
        assert_eq!(value.to_value().to_string(), "NETWORK");
        let value = DaiDeviceType::from(db::DaiDeviceType::Iot);
        assert_eq!(db::DaiDeviceType::from(value), db::DaiDeviceType::Iot);
        assert_eq!(value.to_value().to_string(), "IOT");
        let value = DaiDeviceType::from(db::DaiDeviceType::Media);
        assert_eq!(db::DaiDeviceType::from(value), db::DaiDeviceType::Media);
        assert_eq!(value.to_value().to_string(), "MEDIA");
        let value = DaiDeviceType::from(db::DaiDeviceType::Voip);
        assert_eq!(db::DaiDeviceType::from(value), db::DaiDeviceType::Voip);
        assert_eq!(value.to_value().to_string(), "VOIP");
        let value = DaiOsFamily::from(db::DaiOsFamily::Windows);
        assert_eq!(db::DaiOsFamily::from(value), db::DaiOsFamily::Windows);
        assert_eq!(value.to_value().to_string(), "WINDOWS");
        let value = DaiOsFamily::from(db::DaiOsFamily::Macos);
        assert_eq!(db::DaiOsFamily::from(value), db::DaiOsFamily::Macos);
        assert_eq!(value.to_value().to_string(), "MACOS");
        let value = DaiOsFamily::from(db::DaiOsFamily::Ios);
        assert_eq!(db::DaiOsFamily::from(value), db::DaiOsFamily::Ios);
        assert_eq!(value.to_value().to_string(), "IOS");
        let value = DaiOsFamily::from(db::DaiOsFamily::Android);
        assert_eq!(db::DaiOsFamily::from(value), db::DaiOsFamily::Android);
        assert_eq!(value.to_value().to_string(), "ANDROID");
        let value = DaiOsFamily::from(db::DaiOsFamily::Linux);
        assert_eq!(db::DaiOsFamily::from(value), db::DaiOsFamily::Linux);
        assert_eq!(value.to_value().to_string(), "LINUX");
        let value = DaiOsFamily::from(db::DaiOsFamily::Bsd);
        assert_eq!(db::DaiOsFamily::from(value), db::DaiOsFamily::Bsd);
        assert_eq!(value.to_value().to_string(), "BSD");
        let value = DaiOsFamily::from(db::DaiOsFamily::Chromeos);
        assert_eq!(db::DaiOsFamily::from(value), db::DaiOsFamily::Chromeos);
        assert_eq!(value.to_value().to_string(), "CHROMEOS");
        let value = DaiOsFamily::from(db::DaiOsFamily::Embedded);
        assert_eq!(db::DaiOsFamily::from(value), db::DaiOsFamily::Embedded);
        assert_eq!(value.to_value().to_string(), "EMBEDDED");
        let value = DaiDeviceRole::from(db::DaiDeviceRole::DomainController);
        assert_eq!(
            db::DaiDeviceRole::from(value),
            db::DaiDeviceRole::DomainController
        );
        assert_eq!(value.to_value().to_string(), "DOMAIN_CONTROLLER");
        let value = DaiDeviceRole::from(db::DaiDeviceRole::DnsServer);
        assert_eq!(db::DaiDeviceRole::from(value), db::DaiDeviceRole::DnsServer);
        assert_eq!(value.to_value().to_string(), "DNS_SERVER");
        let value = DaiDeviceRole::from(db::DaiDeviceRole::DhcpServer);
        assert_eq!(
            db::DaiDeviceRole::from(value),
            db::DaiDeviceRole::DhcpServer
        );
        assert_eq!(value.to_value().to_string(), "DHCP_SERVER");
        let value = DaiDeviceRole::from(db::DaiDeviceRole::Printer);
        assert_eq!(db::DaiDeviceRole::from(value), db::DaiDeviceRole::Printer);
        assert_eq!(value.to_value().to_string(), "PRINTER");
        let value = DaiDeviceRole::from(db::DaiDeviceRole::IotCandidate);
        assert_eq!(
            db::DaiDeviceRole::from(value),
            db::DaiDeviceRole::IotCandidate
        );
        assert_eq!(value.to_value().to_string(), "IOT_CANDIDATE");
        let value = DaiDeviceRole::from(db::DaiDeviceRole::SharedIpOwner);
        assert_eq!(
            db::DaiDeviceRole::from(value),
            db::DaiDeviceRole::SharedIpOwner
        );
        assert_eq!(value.to_value().to_string(), "SHARED_IP_OWNER");
        let value = DaiClassificationGrade::from(db::DaiConfidence::Low);
        assert_eq!(db::DaiConfidence::from(value), db::DaiConfidence::Low);
        assert_eq!(value.to_value().to_string(), "LOW");
        let value = DaiClassificationGrade::from(db::DaiConfidence::Medium);
        assert_eq!(db::DaiConfidence::from(value), db::DaiConfidence::Medium);
        assert_eq!(value.to_value().to_string(), "MEDIUM");
        let value = DaiClassificationGrade::from(db::DaiConfidence::High);
        assert_eq!(db::DaiConfidence::from(value), db::DaiConfidence::High);
        assert_eq!(value.to_value().to_string(), "HIGH");
        let value = DaiClassificationOrigin::from(db::DaiInferenceOrigin::Pack);
        assert_eq!(
            db::DaiInferenceOrigin::from(value),
            db::DaiInferenceOrigin::Pack
        );
        assert_eq!(value.to_value().to_string(), "PACK");
        let value = DaiClassificationOrigin::from(db::DaiInferenceOrigin::DeviceOperator);
        assert_eq!(
            db::DaiInferenceOrigin::from(value),
            db::DaiInferenceOrigin::DeviceOperator
        );
        assert_eq!(value.to_value().to_string(), "DEVICE_OPERATOR");
        let value = DaiClassificationOrigin::from(db::DaiInferenceOrigin::FingerprintOperator);
        assert_eq!(
            db::DaiInferenceOrigin::from(value),
            db::DaiInferenceOrigin::FingerprintOperator
        );
        assert_eq!(value.to_value().to_string(), "FINGERPRINT_OPERATOR");
        let value = DaiClassificationOrigin::from(db::DaiInferenceOrigin::SelfReport);
        assert_eq!(
            db::DaiInferenceOrigin::from(value),
            db::DaiInferenceOrigin::SelfReport
        );
        assert_eq!(value.to_value().to_string(), "SELF_REPORT");
        let value = DaiClassificationInput::from(db::DaiInputKind::Oui);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::Oui);
        assert_eq!(value.to_value().to_string(), "OUI");
        let value = DaiClassificationInput::from(db::DaiInputKind::Dhcp);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::Dhcp);
        assert_eq!(value.to_value().to_string(), "DHCP");
        let value = DaiClassificationInput::from(db::DaiInputKind::DhcpVendorClass);
        assert_eq!(
            db::DaiInputKind::from(value),
            db::DaiInputKind::DhcpVendorClass
        );
        assert_eq!(value.to_value().to_string(), "DHCP_VENDOR_CLASS");
        let value = DaiClassificationInput::from(db::DaiInputKind::Mdns);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::Mdns);
        assert_eq!(value.to_value().to_string(), "MDNS");
        let value = DaiClassificationInput::from(db::DaiInputKind::Syn);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::Syn);
        assert_eq!(value.to_value().to_string(), "SYN");
        let value = DaiClassificationInput::from(db::DaiInputKind::Ssdp);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::Ssdp);
        assert_eq!(value.to_value().to_string(), "SSDP");
        let value = DaiClassificationInput::from(db::DaiInputKind::UserAgent);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::UserAgent);
        assert_eq!(value.to_value().to_string(), "USER_AGENT");
        let value = DaiClassificationInput::from(db::DaiInputKind::SshBanner);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::SshBanner);
        assert_eq!(value.to_value().to_string(), "SSH_BANNER");
        let value = DaiClassificationInput::from(db::DaiInputKind::Service);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::Service);
        assert_eq!(value.to_value().to_string(), "SERVICE");
        let value = DaiClassificationInput::from(db::DaiInputKind::DhcpServer);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::DhcpServer);
        assert_eq!(value.to_value().to_string(), "DHCP_SERVER");
        let value = DaiClassificationInput::from(db::DaiInputKind::Role);
        assert_eq!(db::DaiInputKind::from(value), db::DaiInputKind::Role);
        assert_eq!(value.to_value().to_string(), "ROLE");
    }
    fn inferred<T>(
        value: T,
        grade: Option<db::DaiConfidence>,
        origin: db::DaiInferenceOrigin,
    ) -> db::DaiInferredValue<T> {
        db::DaiInferredValue {
            value,
            grade,
            origin,
        }
    }

    #[test]
    fn resolve_checks_each_value_independently_and_omits_conflicts() {
        let tables = db::ClassificationTables::default();
        for origin in [
            db::DaiInferenceOrigin::Pack,
            db::DaiInferenceOrigin::DeviceOperator,
            db::DaiInferenceOrigin::FingerprintOperator,
        ] {
            for grade in [
                None,
                Some(db::DaiConfidence::Low),
                Some(db::DaiConfidence::Medium),
                Some(db::DaiConfidence::High),
            ] {
                let accepted = origin != db::DaiInferenceOrigin::Pack
                    || matches!(
                        grade,
                        Some(db::DaiConfidence::Medium | db::DaiConfidence::High)
                    );
                let mut c = db::DaiClassificationSummary::default();
                c.device_type.inferred = Some(inferred(db::DaiDeviceType::Server, grade, origin));
                c.os_name.inferred = Some(inferred("Windows 11".to_owned(), grade, origin));
                c.os_version.inferred = Some(inferred("23H2".to_owned(), grade, origin));
                c.roles
                    .push(inferred(db::DaiDeviceRole::DnsServer, grade, origin));
                let result = DaiResolvedClassification::new(&c, &tables);
                assert_eq!(result.device_type.is_some(), accepted);
                assert_eq!(result.os.as_deref(), accepted.then_some("Windows 11 23H2"));
                assert_eq!(result.roles.len(), usize::from(accepted));
                c.os_version.inferred = Some(inferred(
                    "23H2".to_owned(),
                    Some(db::DaiConfidence::Low),
                    db::DaiInferenceOrigin::Pack,
                ));
                let result = DaiResolvedClassification::new(&c, &tables);
                assert_eq!(result.os.as_deref(), accepted.then_some("Windows 11"));
                c.device_type.in_conflict = true;
                c.os_name.in_conflict = true;
                let result = DaiResolvedClassification::new(&c, &tables);
                assert!(result.device_type.is_none());
                assert!(result.os.is_none());
            }
        }
    }

    #[test]
    fn detail_preserves_evidence_conflict_candidates_and_store_order() {
        let evidence = |input| db::DaiInferenceEvidence {
            input,
            rule_id: Some("rule".into()),
            observed: "observed".into(),
        };
        let mut c = db::DaiDeviceClassification::default();
        c.device_type.evidence = vec![
            evidence(db::DaiInputKind::Dhcp),
            evidence(db::DaiInputKind::Syn),
        ];
        c.device_type.inferred = Some(inferred(
            db::DaiDeviceType::Workstation,
            Some(db::DaiConfidence::High),
            db::DaiInferenceOrigin::Pack,
        ));
        c.os_family.conflict = vec![db::DaiConflictCandidate {
            value: db::DaiOsFamily::Macos,
            grade: db::DaiConfidence::Medium,
            evidence: evidence(db::DaiInputKind::Mdns),
        }];
        c.roles.push(db::DaiInferredRole {
            role: db::DaiDeviceRole::DnsServer,
            grade: Some(db::DaiConfidence::Medium),
            origin: db::DaiInferenceOrigin::Pack,
            evidence: vec![evidence(db::DaiInputKind::Service)],
        });
        c.roles.push(db::DaiInferredRole {
            role: db::DaiDeviceRole::Printer,
            grade: None,
            origin: db::DaiInferenceOrigin::DeviceOperator,
            evidence: vec![],
        });
        c.pack_version = Some("20261218.1".parse().unwrap());
        c.computed_at = Some(0);
        let detail = DaiDeviceClassification::from(&c);
        assert_eq!(detail.device_type.value.as_deref(), Some("WORKSTATION"));
        assert_eq!(
            detail.device_type.evidence[0].input,
            DaiClassificationInput::Dhcp
        );
        assert_eq!(
            detail.device_type.evidence[1].input,
            DaiClassificationInput::Syn
        );
        assert_eq!(detail.os_family.conflicts[0].value, "MACOS");
        assert_eq!(detail.roles[0].role, DaiDeviceRole::DnsServer);
        assert_eq!(
            detail.roles[1].origin,
            DaiClassificationOrigin::DeviceOperator
        );
        assert_eq!(detail.pack_version.as_deref(), Some("20261218.1"));
        assert!(detail.computed_at.is_some());
        let summary = db::DaiClassificationSummary::from(c);
        let marks = DaiClassificationMarks::from(&summary);
        assert_eq!(marks.device_type.grade, Some(DaiClassificationGrade::High));
        assert!(marks.os_family.conflicted);
        assert!(marks.os_family.origin.is_none());
        assert!(!marks.vendor.conflicted);
        assert!(marks.vendor.grade.is_none());
        let product = DaiSoftwareProduct::from(&db::DaiSoftwareProduct {
            name: "google:chrome".into(),
            display: "Chrome".into(),
            host_versions: vec!["10.0".into(), "9.0".into()],
            versions: [Some("2"), Some("1"), None]
                .into_iter()
                .map(|v| db::DaiSoftwareProductVersion {
                    version: v.map(str::to_owned),
                    first_seen: 0,
                    last_seen: 1,
                })
                .collect(),
        });
        assert_eq!(product.product, "google:chrome");
        assert_eq!(product.host_versions, ["10.0", "9.0"]);
        assert_eq!(
            product
                .versions
                .iter()
                .map(|v| v.version.as_deref())
                .collect::<Vec<_>>(),
            [Some("2"), Some("1"), None]
        );
    }
}
