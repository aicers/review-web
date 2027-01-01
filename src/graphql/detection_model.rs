//! The static properties of the detection models.
//!
//! Every value here comes from the table review-database keeps in code,
//! [`database::properties`]; nothing is read from the store.

use async_graphql::{Enum, Object, SimpleObject, resolver_utils::EnumType};
use review_database::{self as database};
use review_protocol::types as protocol;

use super::{
    Role, RoleGuard,
    event::ThreatRole,
    filter::{DetectionModel, LearningMethod, RawEventKind},
    triage::ThreatCategory,
};

#[derive(Default)]
pub(super) struct DetectionModelQuery;

#[Object]
impl DetectionModelQuery {
    /// The static properties of every detection model, one entry per model
    /// in model number order.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn detection_model_properties(&self) -> Vec<DetectionModelProperties> {
        all_models()
            .into_iter()
            .map(DetectionModelProperties::new)
            .collect()
    }
}

/// Returns every detection model, in model number order.
///
/// The GraphQL enum binds the protocol enum as a remote enum, so it lists
/// every model the protocol has.
fn all_models() -> Vec<protocol::DetectionModel> {
    let mut models: Vec<protocol::DetectionModel> = DetectionModel::items()
        .iter()
        .map(|item| item.value.into())
        .collect();
    models.sort_unstable_by_key(|model| u32::from(*model));
    models
}

/// The detection technique a model belongs to.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::DetectionFamily")]
pub(super) enum DetectionFamily {
    /// Matches traffic against a list of known threats.
    KnownThreat,
    /// Applies a classifier trained before deployment.
    PretrainedClassifier,
    /// Counts a behavior and reports when the count reaches a threshold.
    BehaviorThreshold,
    /// Reports traffic that breaks a policy.
    PolicyViolation,
    /// Measures how random a name is.
    Randomness,
    /// Reports a deviation from a learned baseline.
    BaselineDeviation,
    /// Reports what clustering finds anomalous.
    ClusteringAnomaly,
}

/// A detection model and its row of the property table.
pub(super) struct DetectionModelProperties {
    model: protocol::DetectionModel,
    properties: &'static database::DetectionModelProperties,
}

impl DetectionModelProperties {
    fn new(model: protocol::DetectionModel) -> Self {
        Self {
            model,
            properties: database::properties(model),
        }
    }
}

/// The static properties of a detection model, shared by every detection
/// event it reports.
#[Object]
impl DetectionModelProperties {
    /// The detection model these properties describe.
    async fn detection_model(&self) -> DetectionModel {
        self.model.into()
    }

    /// The detection technique.
    async fn family(&self) -> DetectionFamily {
        self.properties.family.into()
    }

    /// The MITRE tactics of the model; empty when no tactic applies.
    async fn categories(&self) -> Vec<ThreatCategory> {
        self.properties
            .categories
            .iter()
            .map(|category| (*category).into())
            .collect()
    }

    /// The engine that runs the model.
    async fn learning_method(&self) -> LearningMethod {
        self.properties.learning_method.into()
    }

    /// The kinds of the raw events the model can report.
    async fn raw_event_kinds(&self) -> Vec<RawEventKind> {
        self.properties
            .raw_event_kinds
            .iter()
            .map(|kind| (*kind).into())
            .collect()
    }

    /// What the model's detection events are about. For
    /// `TIME_OF_WEEK_DEVIATION` this stays `HOST`, but a detection on a type
    /// that splits by customer network is about a network, with the threat
    /// role of the type.
    async fn primary_subject(&self) -> DetectionModelSubject {
        self.properties.primary_subject.into()
    }

    /// What the score measures, in one line. A higher score always means more
    /// suspicious.
    async fn score_meaning(&self) -> &'static str {
        self.properties.score_meaning
    }

    /// Whether the model needs device and account identification.
    async fn requires_device_account_identification(&self) -> bool {
        self.properties.requires_device_account_identification
    }

    /// Whether detections of this model are used in triage.
    async fn used_in_triage(&self) -> bool {
        self.properties.used_in_triage
    }

    /// Whether detections of this model are counted per scenario.
    async fn counted_per_scenario(&self) -> bool {
        self.properties.counted_per_scenario
    }

    /// The values an operator may set for the model in its section of an
    /// engine configuration document, in the order completion adds them.
    async fn operator_values(&self) -> Vec<OperatorValue> {
        self.properties
            .operator_values
            .iter()
            .map(OperatorValue::from)
            .collect()
    }
}

/// The kind of the primary subject a model's detection events are about.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum DetectionModelSubjectKind {
    /// No primary subject: the detection is about a raw event.
    RawEvent,
    /// A host.
    Host,
    /// A cluster.
    Cluster,
    /// A sensor.
    Sensor,
    /// A network.
    Network,
    /// An endpoint, a host running Clumit Endpoint.
    Endpoint,
    /// The primary subject follows the source column of the clustering model
    /// type the model ran on: a host when the source is an IP and an endpoint
    /// when it is an endpoint.
    Source,
}

/// The primary subject a model's detection events are about.
#[derive(Clone, Copy, Debug, Eq, PartialEq, SimpleObject)]
pub(super) struct DetectionModelSubject {
    /// The kind of the subject.
    kind: DetectionModelSubjectKind,
    /// Where the subject's threat role comes from; non-null exactly for
    /// `HOST`, `NETWORK`, `ENDPOINT` and `SOURCE`.
    role_source: Option<ThreatRoleSource>,
}

impl From<database::PrimarySubjectKind> for DetectionModelSubject {
    fn from(subject: database::PrimarySubjectKind) -> Self {
        let (kind, role_source) = match subject {
            database::PrimarySubjectKind::RawEvent => (DetectionModelSubjectKind::RawEvent, None),
            database::PrimarySubjectKind::Host(source) => {
                (DetectionModelSubjectKind::Host, Some(source.into()))
            }
            database::PrimarySubjectKind::Cluster => (DetectionModelSubjectKind::Cluster, None),
            database::PrimarySubjectKind::Sensor => (DetectionModelSubjectKind::Sensor, None),
            database::PrimarySubjectKind::Network(source) => {
                (DetectionModelSubjectKind::Network, Some(source.into()))
            }
            database::PrimarySubjectKind::Endpoint(source) => {
                (DetectionModelSubjectKind::Endpoint, Some(source.into()))
            }
            database::PrimarySubjectKind::Source(source) => {
                (DetectionModelSubjectKind::Source, Some(source.into()))
            }
        };
        Self { kind, role_source }
    }
}

/// Where the threat role of a model's primary subject comes from.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum ThreatRoleSourceKind {
    /// The model always assigns the same role.
    Fixed,
    /// Each detection event sets the role.
    PerEvent,
    /// The time-series type sets the role.
    TimeSeriesType,
}

/// The source of the threat role of a model's primary subject.
#[derive(Clone, Copy, Debug, Eq, PartialEq, SimpleObject)]
pub(super) struct ThreatRoleSource {
    /// Where the role comes from.
    kind: ThreatRoleSourceKind,
    /// The role the model always assigns; non-null exactly for `FIXED`.
    role: Option<ThreatRole>,
}

impl From<database::RoleSource> for ThreatRoleSource {
    fn from(source: database::RoleSource) -> Self {
        match source {
            database::RoleSource::Fixed(role) => Self {
                kind: ThreatRoleSourceKind::Fixed,
                role: Some(role.into()),
            },
            database::RoleSource::PerEvent => Self {
                kind: ThreatRoleSourceKind::PerEvent,
                role: None,
            },
            database::RoleSource::TimeSeriesType => Self {
                kind: ThreatRoleSourceKind::TimeSeriesType,
                role: None,
            },
        }
    }
}

/// The type of an operator value.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum OperatorValueType {
    /// A boolean.
    Boolean,
    /// A 64-bit signed integer.
    Integer,
    /// A 64-bit float.
    Float,
    /// A list of strings.
    StringList,
    /// A list of tables, each with the cells `cells` lists.
    TableList,
}

impl From<&database::OperatorValueKind> for OperatorValueType {
    fn from(kind: &database::OperatorValueKind) -> Self {
        // No wildcard arm: a kind added to review-database must be mapped.
        match kind {
            database::OperatorValueKind::Bool { .. } => Self::Boolean,
            database::OperatorValueKind::Integer { .. } => Self::Integer,
            database::OperatorValueKind::Float { .. } => Self::Float,
            database::OperatorValueKind::StringList { .. } => Self::StringList,
            database::OperatorValueKind::TableList { .. } => Self::TableList,
        }
    }
}

/// The type of a cell of a `TABLE_LIST` operator value's entries.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(super) enum OperatorValueCellType {
    /// A boolean.
    Boolean,
    /// A 64-bit signed integer.
    Integer,
    /// A 64-bit float.
    Float,
    /// A list of strings.
    StringList,
    /// A non-empty list of 64-bit signed integers.
    IntegerList,
    /// A non-empty string.
    NonEmptyString,
}

impl From<&database::CellKind> for OperatorValueCellType {
    fn from(kind: &database::CellKind) -> Self {
        // No wildcard arm: a kind added to review-database must be mapped.
        match kind {
            database::CellKind::Bool { .. } => Self::Boolean,
            database::CellKind::Integer { .. } => Self::Integer,
            database::CellKind::Float { .. } => Self::Float,
            database::CellKind::StringList { .. } => Self::StringList,
            database::CellKind::IntegerList { .. } => Self::IntegerList,
            database::CellKind::NonEmptyString { .. } => Self::NonEmptyString,
        }
    }
}

/// A value an operator may set for a detection model, in that model's
/// section of an engine configuration document.
#[derive(Clone, Debug, PartialEq, SimpleObject)]
pub(super) struct OperatorValue {
    /// The key of the value in the model's section.
    name: String,
    /// The type of the value.
    value_type: OperatorValueType,
    /// The default, written as a TOML value; `[]` for a `TABLE_LIST`.
    default_value: String,
    /// The lower bound, written as a TOML value; null unless the value is a
    /// ranged integer or float. It is inclusive unless `minExclusive` is
    /// true.
    min: Option<String>,
    /// The inclusive upper bound, written as a TOML value; null unless the
    /// value is a ranged integer or float.
    max: Option<String>,
    /// Whether `min` is excluded: true exactly for a float range that
    /// excludes its lower bound.
    min_exclusive: bool,
    /// The cells of each entry; non-null exactly for a `TABLE_LIST`.
    cells: Option<Vec<OperatorValueCell>>,
}

/// A cell of the entries of a `TABLE_LIST` operator value.
#[derive(Clone, Debug, PartialEq, SimpleObject)]
pub(super) struct OperatorValueCell {
    /// The key of the cell in an entry.
    name: String,
    /// The type of the cell.
    value_type: OperatorValueCellType,
    /// The default, written as a TOML value; null when the cell has none, and
    /// then every entry must hold the cell.
    default_value: Option<String>,
    /// The lower bound, written as a TOML value; null unless the cell is a
    /// ranged integer, float or integer list. For an `INTEGER_LIST` it bounds
    /// each element. It is inclusive unless `minExclusive` is true.
    min: Option<String>,
    /// The inclusive upper bound, written as a TOML value; null unless the
    /// cell is a ranged integer, float or integer list. For an
    /// `INTEGER_LIST` it bounds each element.
    max: Option<String>,
    /// Whether `min` is excluded: true exactly for a float range that
    /// excludes its lower bound.
    min_exclusive: bool,
}

/// Returns a list of strings as a TOML value.
fn string_list(items: &[&str]) -> toml::Value {
    toml::Value::Array(items.iter().map(|s| toml::Value::from(*s)).collect())
}

/// Returns a range as the TOML text of its bounds.
fn bounds(
    min: impl Into<toml::Value>,
    max: impl Into<toml::Value>,
) -> (Option<String>, Option<String>) {
    (Some(min.into().to_string()), Some(max.into().to_string()))
}

impl From<&database::OperatorValueSpec> for OperatorValue {
    fn from(spec: &database::OperatorValueSpec) -> Self {
        let mut min_exclusive = false;
        let mut cells = None;
        let (default_value, (min, max)) = match spec.kind {
            database::OperatorValueKind::Bool { default } => {
                (toml::Value::from(default), (None, None))
            }
            database::OperatorValueKind::Integer { min, max, default } => {
                (toml::Value::from(default), bounds(min, max))
            }
            database::OperatorValueKind::Float {
                min,
                max,
                min_exclusive: exclusive,
                default,
            } => {
                min_exclusive = exclusive;
                (toml::Value::from(default), bounds(min, max))
            }
            database::OperatorValueKind::StringList { default } => {
                (string_list(default), (None, None))
            }
            database::OperatorValueKind::TableList { cells: specs } => {
                cells = Some(specs.iter().map(OperatorValueCell::from).collect());
                (toml::Value::Array(Vec::new()), (None, None))
            }
        };
        Self {
            name: spec.name.to_string(),
            value_type: (&spec.kind).into(),
            default_value: default_value.to_string(),
            min,
            max,
            min_exclusive,
            cells,
        }
    }
}

impl From<&database::CellSpec> for OperatorValueCell {
    fn from(spec: &database::CellSpec) -> Self {
        let mut min_exclusive = false;
        let (default_value, (min, max)) = match spec.kind {
            database::CellKind::Bool { default } => (default.map(toml::Value::from), (None, None)),
            database::CellKind::Integer { min, max, default } => {
                (default.map(toml::Value::from), bounds(min, max))
            }
            database::CellKind::Float {
                min,
                max,
                min_exclusive: exclusive,
                default,
            } => {
                min_exclusive = exclusive;
                (default.map(toml::Value::from), bounds(min, max))
            }
            database::CellKind::StringList { default } => (default.map(string_list), (None, None)),
            database::CellKind::IntegerList { min, max, default } => (
                default.map(|items| {
                    toml::Value::Array(items.iter().map(|i| toml::Value::from(*i)).collect())
                }),
                bounds(min, max),
            ),
            database::CellKind::NonEmptyString { default } => {
                (default.map(toml::Value::from), (None, None))
            }
        };
        Self {
            name: spec.name.to_string(),
            value_type: (&spec.kind).into(),
            default_value: default_value.map(|value| value.to_string()),
            min,
            max,
            min_exclusive,
        }
    }
}

#[cfg(test)]
mod tests {
    use async_graphql::{EmptyMutation, EmptySubscription, InputType, Request, Schema, Value};
    use review_database::Role;

    use super::*;
    use crate::graphql::{RoleGuard, TestSchema};

    fn schema() -> Schema<DetectionModelQuery, EmptyMutation, EmptySubscription> {
        Schema::build(DetectionModelQuery, EmptyMutation, EmptySubscription).finish()
    }

    fn spec(kind: database::OperatorValueKind) -> OperatorValue {
        OperatorValue::from(&database::OperatorValueSpec { name: "v", kind })
    }

    #[test]
    fn operator_values_are_written_as_toml_values() {
        assert_eq!(
            spec(database::OperatorValueKind::Bool { default: true }),
            OperatorValue {
                name: "v".to_string(),
                value_type: OperatorValueType::Boolean,
                default_value: "true".to_string(),
                min: None,
                max: None,
                min_exclusive: false,
                cells: None,
            }
        );
        assert_eq!(
            spec(database::OperatorValueKind::Integer {
                min: -3,
                max: 10,
                default: 5,
            }),
            OperatorValue {
                name: "v".to_string(),
                value_type: OperatorValueType::Integer,
                default_value: "5".to_string(),
                min: Some("-3".to_string()),
                max: Some("10".to_string()),
                min_exclusive: false,
                cells: None,
            }
        );
        assert_eq!(
            spec(database::OperatorValueKind::Float {
                min: 0.0,
                max: 1.0,
                min_exclusive: false,
                default: 0.5,
            }),
            OperatorValue {
                name: "v".to_string(),
                value_type: OperatorValueType::Float,
                default_value: "0.5".to_string(),
                min: Some("0.0".to_string()),
                max: Some("1.0".to_string()),
                min_exclusive: false,
                cells: None,
            }
        );
        assert!(
            spec(database::OperatorValueKind::Float {
                min: 0.0,
                max: 1.0,
                min_exclusive: true,
                default: 0.5,
            })
            .min_exclusive
        );
        assert_eq!(
            spec(database::OperatorValueKind::StringList { default: &["a"] }),
            OperatorValue {
                name: "v".to_string(),
                value_type: OperatorValueType::StringList,
                default_value: r#"["a"]"#.to_string(),
                min: None,
                max: None,
                min_exclusive: false,
                cells: None,
            }
        );
        assert_eq!(
            spec(database::OperatorValueKind::StringList { default: &[] }).default_value,
            "[]"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one cell per kind
    fn cells_are_written_as_toml_values() {
        const CELLS: &[database::CellSpec] = &[
            database::CellSpec {
                name: "b",
                kind: database::CellKind::Bool {
                    default: Some(false),
                },
            },
            database::CellSpec {
                name: "i",
                kind: database::CellKind::Integer {
                    min: -1,
                    max: 9,
                    default: None,
                },
            },
            database::CellSpec {
                name: "f",
                kind: database::CellKind::Float {
                    min: 0.0,
                    max: 1.0,
                    min_exclusive: true,
                    default: Some(0.25),
                },
            },
            database::CellSpec {
                name: "s",
                kind: database::CellKind::StringList {
                    default: Some(&["x", "y"]),
                },
            },
            database::CellSpec {
                name: "l",
                kind: database::CellKind::IntegerList {
                    min: 0,
                    max: i64::MAX,
                    default: Some(&[14, 15]),
                },
            },
            database::CellSpec {
                name: "n",
                kind: database::CellKind::NonEmptyString { default: None },
            },
        ];
        let value = spec(database::OperatorValueKind::TableList { cells: CELLS });
        let cell = |name: &str,
                    value_type,
                    default_value: Option<&str>,
                    range: Option<(&str, &str)>,
                    min_exclusive| OperatorValueCell {
            name: name.to_string(),
            value_type,
            default_value: default_value.map(ToString::to_string),
            min: range.map(|(min, _)| min.to_string()),
            max: range.map(|(_, max)| max.to_string()),
            min_exclusive,
        };
        assert_eq!(
            value,
            OperatorValue {
                name: "v".to_string(),
                value_type: OperatorValueType::TableList,
                default_value: "[]".to_string(),
                min: None,
                max: None,
                min_exclusive: false,
                cells: Some(vec![
                    cell(
                        "b",
                        OperatorValueCellType::Boolean,
                        Some("false"),
                        None,
                        false
                    ),
                    cell(
                        "i",
                        OperatorValueCellType::Integer,
                        None,
                        Some(("-1", "9")),
                        false
                    ),
                    cell(
                        "f",
                        OperatorValueCellType::Float,
                        Some("0.25"),
                        Some(("0.0", "1.0")),
                        true,
                    ),
                    cell(
                        "s",
                        OperatorValueCellType::StringList,
                        Some(r#"["x", "y"]"#),
                        None,
                        false,
                    ),
                    cell(
                        "l",
                        OperatorValueCellType::IntegerList,
                        Some("[14, 15]"),
                        Some(("0", "9223372036854775807")),
                        false,
                    ),
                    cell(
                        "n",
                        OperatorValueCellType::NonEmptyString,
                        None,
                        None,
                        false
                    ),
                ]),
            }
        );
    }

    #[test]
    fn every_role_source_and_subject_kind_maps() {
        use database::{PrimarySubjectKind as Kind, RoleSource as Source};

        let fixed = |role| ThreatRoleSource {
            kind: ThreatRoleSourceKind::Fixed,
            role: Some(role),
        };
        let per_event = ThreatRoleSource {
            kind: ThreatRoleSourceKind::PerEvent,
            role: None,
        };
        let time_series_type = ThreatRoleSource {
            kind: ThreatRoleSourceKind::TimeSeriesType,
            role: None,
        };
        let cases = [
            (Kind::RawEvent, DetectionModelSubjectKind::RawEvent, None),
            (Kind::Cluster, DetectionModelSubjectKind::Cluster, None),
            (Kind::Sensor, DetectionModelSubjectKind::Sensor, None),
            (
                Kind::Host(Source::Fixed(protocol::ThreatRole::Actor)),
                DetectionModelSubjectKind::Host,
                Some(fixed(ThreatRole::Actor)),
            ),
            (
                Kind::Network(Source::Fixed(protocol::ThreatRole::Target)),
                DetectionModelSubjectKind::Network,
                Some(fixed(ThreatRole::Target)),
            ),
            (
                Kind::Host(Source::PerEvent),
                DetectionModelSubjectKind::Host,
                Some(per_event),
            ),
            (
                Kind::Network(Source::TimeSeriesType),
                DetectionModelSubjectKind::Network,
                Some(time_series_type),
            ),
            (
                Kind::Endpoint(Source::Fixed(protocol::ThreatRole::Target)),
                DetectionModelSubjectKind::Endpoint,
                Some(fixed(ThreatRole::Target)),
            ),
            (
                Kind::Endpoint(Source::PerEvent),
                DetectionModelSubjectKind::Endpoint,
                Some(per_event),
            ),
            (
                Kind::Endpoint(Source::TimeSeriesType),
                DetectionModelSubjectKind::Endpoint,
                Some(time_series_type),
            ),
            (
                Kind::Source(Source::Fixed(protocol::ThreatRole::Actor)),
                DetectionModelSubjectKind::Source,
                Some(fixed(ThreatRole::Actor)),
            ),
            (
                Kind::Source(Source::PerEvent),
                DetectionModelSubjectKind::Source,
                Some(per_event),
            ),
        ];
        for (subject, kind, role_source) in cases {
            assert_eq!(
                DetectionModelSubject::from(subject),
                DetectionModelSubject { kind, role_source },
                "{subject:?}"
            );
        }
    }

    #[test]
    fn every_operator_value_type_maps() {
        use database::{CellKind as Cell, OperatorValueKind as Kind};

        let cases = [
            (Kind::Bool { default: true }, OperatorValueType::Boolean),
            (
                Kind::Integer {
                    min: 0,
                    max: 1,
                    default: 0,
                },
                OperatorValueType::Integer,
            ),
            (
                Kind::Float {
                    min: 0.0,
                    max: 1.0,
                    min_exclusive: false,
                    default: 0.0,
                },
                OperatorValueType::Float,
            ),
            (
                Kind::StringList { default: &[] },
                OperatorValueType::StringList,
            ),
            (Kind::TableList { cells: &[] }, OperatorValueType::TableList),
        ];
        assert_eq!(cases.len(), OperatorValueType::items().len());
        for (kind, graphql) in cases {
            assert_eq!(OperatorValueType::from(&kind), graphql);
        }

        let cases = [
            (Cell::Bool { default: None }, OperatorValueCellType::Boolean),
            (
                Cell::Integer {
                    min: 0,
                    max: 1,
                    default: None,
                },
                OperatorValueCellType::Integer,
            ),
            (
                Cell::Float {
                    min: 0.0,
                    max: 1.0,
                    min_exclusive: false,
                    default: None,
                },
                OperatorValueCellType::Float,
            ),
            (
                Cell::StringList { default: None },
                OperatorValueCellType::StringList,
            ),
            (
                Cell::IntegerList {
                    min: 0,
                    max: 1,
                    default: None,
                },
                OperatorValueCellType::IntegerList,
            ),
            (
                Cell::NonEmptyString { default: None },
                OperatorValueCellType::NonEmptyString,
            ),
        ];
        assert_eq!(cases.len(), OperatorValueCellType::items().len());
        for (kind, graphql) in cases {
            assert_eq!(OperatorValueCellType::from(&kind), graphql);
        }
    }

    #[test]
    fn models_are_listed_once_each_in_number_order() {
        let models = all_models();
        let numbers: Vec<u32> = models.iter().map(|model| u32::from(*model)).collect();
        let mut expected = Vec::new();
        for n in 0..=u32::from(u16::MAX) {
            if protocol::DetectionModel::try_from(n).is_ok() {
                expected.push(n);
            }
        }
        assert_eq!(numbers, expected);
    }

    /// Returns the expected GraphQL value of the primary subject `subject`,
    /// built without going through the resolver's conversions.
    fn expected_subject(subject: database::PrimarySubjectKind) -> serde_json::Value {
        let (kind, source) = match subject {
            database::PrimarySubjectKind::RawEvent => ("RAW_EVENT", None),
            database::PrimarySubjectKind::Host(source) => ("HOST", Some(source)),
            database::PrimarySubjectKind::Cluster => ("CLUSTER", None),
            database::PrimarySubjectKind::Sensor => ("SENSOR", None),
            database::PrimarySubjectKind::Network(source) => ("NETWORK", Some(source)),
            database::PrimarySubjectKind::Endpoint(source) => ("ENDPOINT", Some(source)),
            database::PrimarySubjectKind::Source(source) => ("SOURCE", Some(source)),
        };
        let role_source = source.map(|source| match source {
            database::RoleSource::Fixed(role) => serde_json::json!({
                "kind": "FIXED",
                "role": ThreatRole::from(role).to_value().into_json().unwrap(),
            }),
            database::RoleSource::PerEvent => {
                serde_json::json!({ "kind": "PER_EVENT", "role": null })
            }
            database::RoleSource::TimeSeriesType => {
                serde_json::json!({ "kind": "TIME_SERIES_TYPE", "role": null })
            }
        });
        serde_json::json!({ "kind": kind, "roleSource": role_source })
    }

    /// Every model with an endpoint subject has a fixed role, so the
    /// property-table test does not reach a per-event endpoint role; this
    /// checks that conversion directly.
    #[test]
    fn an_endpoint_subject_keeps_its_role_source() {
        let kind = database::PrimarySubjectKind::Endpoint(database::RoleSource::PerEvent);
        let subject = DetectionModelSubject::from(kind);
        let role_source = subject.role_source.expect("an endpoint has a role source");
        assert_eq!(
            serde_json::json!({
                "kind": subject.kind.to_value().into_json().unwrap(),
                "roleSource": {
                    "kind": role_source.kind.to_value().into_json().unwrap(),
                    "role": role_source.role.map(|role| role.to_value().into_json().unwrap()),
                },
            }),
            expected_subject(kind)
        );
    }

    /// Returns the expected GraphQL value of the entry of `model`, built from
    /// `properties` without going through the resolver's conversions.
    fn expected_entry(model: protocol::DetectionModel) -> serde_json::Value {
        let properties = database::properties(model);
        let name = |value: Value| match value {
            Value::Enum(name) => name.to_string(),
            other => panic!("not an enum: {other:?}"),
        };
        let enum_name = |value: Value| serde_json::Value::String(name(value));
        let operator_values: Vec<_> = properties
            .operator_values
            .iter()
            .map(|spec| {
                let value = OperatorValue::from(spec);
                let cells = value.cells.as_ref().map(|cells| {
                    cells
                        .iter()
                        .map(|cell| {
                            serde_json::json!({
                                "name": cell.name,
                                "valueType": enum_name(cell.value_type.to_value()),
                                "defaultValue": cell.default_value,
                                "min": cell.min,
                                "max": cell.max,
                                "minExclusive": cell.min_exclusive,
                            })
                        })
                        .collect::<Vec<_>>()
                });
                serde_json::json!({
                    "name": spec.name,
                    "valueType": enum_name(value.value_type.to_value()),
                    "defaultValue": value.default_value,
                    "min": value.min,
                    "max": value.max,
                    "minExclusive": value.min_exclusive,
                    "cells": cells,
                })
            })
            .collect();
        serde_json::json!({
            "detectionModel": enum_name(DetectionModel::from(model).to_value()),
            "family": enum_name(DetectionFamily::from(properties.family).to_value()),
            "categories": properties
                .categories
                .iter()
                .map(|c| enum_name(ThreatCategory::from(*c).to_value()))
                .collect::<Vec<_>>(),
            "learningMethod": enum_name(LearningMethod::from(properties.learning_method).to_value()),
            "rawEventKinds": properties
                .raw_event_kinds
                .iter()
                .map(|k| enum_name(RawEventKind::from(*k).to_value()))
                .collect::<Vec<_>>(),
            "primarySubject": expected_subject(properties.primary_subject),
            "scoreMeaning": properties.score_meaning,
            "requiresDeviceAccountIdentification":
                properties.requires_device_account_identification,
            "operatorValues": operator_values,
            "usedInTriage": properties.used_in_triage,
            "countedPerScenario": properties.counted_per_scenario,
        })
    }

    const QUERY: &str = "{
        detectionModelProperties {
            detectionModel
            family
            categories
            learningMethod
            rawEventKinds
            primarySubject { kind roleSource { kind role } }
            scoreMeaning
            requiresDeviceAccountIdentification
            usedInTriage
            countedPerScenario
            operatorValues {
                name valueType defaultValue min max minExclusive
                cells { name valueType defaultValue min max minExclusive }
            }
        }
    }";

    #[tokio::test]
    async fn every_entry_equals_the_property_table_with_existing_sigma_raw_kinds() {
        let res = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        let models = all_models();
        assert_eq!(entries.len(), DetectionModel::items().len());
        assert_eq!(entries.len(), models.len());
        for (entry, model) in entries.iter().zip(models) {
            assert_eq!(*entry, expected_entry(model), "{model:?}");
        }
    }

    #[tokio::test]
    async fn snort_properties_match_et_with_http_as_the_only_raw_kind() {
        let response = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        let snort = entries
            .iter()
            .find(|entry| entry["detectionModel"] == "SNORT_SIGNATURE")
            .unwrap();
        let mut et = entries
            .iter()
            .find(|entry| entry["detectionModel"] == "ET_SIGNATURE")
            .unwrap()
            .clone();
        assert_eq!(snort["family"], serde_json::json!("KNOWN_THREAT"));
        assert_eq!(snort["rawEventKinds"], serde_json::json!(["HTTP"]));
        assert_eq!(
            snort["operatorValues"],
            serde_json::json!([{
                "name":"enabled", "valueType":"BOOLEAN", "defaultValue":"true",
                "min":null, "max":null, "minExclusive":false, "cells":null,
            }])
        );
        et["detectionModel"] = serde_json::json!("SNORT_SIGNATURE");
        et["rawEventKinds"] = serde_json::json!(["HTTP"]);
        assert_eq!(*snort, et);
    }

    #[tokio::test]
    async fn yara_properties_are_execution_on_amsi_and_disabled_by_default() {
        let response = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let entry = data["detectionModelProperties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["detectionModel"] == "YARA_SIGNATURE")
            .unwrap();
        assert_eq!(entry["family"], serde_json::json!("KNOWN_THREAT"));
        assert_eq!(entry["categories"], serde_json::json!(["EXECUTION"]));
        assert_eq!(entry["rawEventKinds"], serde_json::json!(["AMSI"]));
        assert_eq!(
            entry["operatorValues"],
            serde_json::json!([{
                "name":"enabled", "valueType":"BOOLEAN", "defaultValue":"false",
                "min":null, "max":null, "minExclusive":false, "cells":null,
            }])
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn models_have_their_expected_operator_values_and_raw_kinds() {
        let res = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityManager)))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        let enabled = serde_json::json!({
            "name": "enabled",
            "valueType": "BOOLEAN",
            "defaultValue": "true",
            "min": null,
            "max": null,
            "minExclusive": false,
            "cells": null,
        });
        for entry in entries {
            if ["SCENARIO_MATCH", "POLICY_SCENARIO_MATCH"]
                .iter()
                .any(|model| entry["detectionModel"] == *model)
            {
                assert_eq!(entry["operatorValues"], serde_json::json!([]), "{entry}");
                continue;
            }
            if [
                "LABEL_DB_MATCH",
                "ARP_DHCP_MISMATCH",
                "ROGUE_DHCP_SERVER",
                "ROGUE_IPV6_ROUTER",
                "IPV6_ADDRESS_CONFLICT",
                "WINDOW_OUTLIER",
                "WINDOW_CLUSTER_NOVELTY",
                "WINDOW_CLUSTER_SHIFT",
                "TIME_OF_WEEK_DEVIATION",
                "TIME_SERIES_FIRST_SEEN",
                "SCENARIO_MATCH",
                "POLICY_SCENARIO_MATCH",
            ]
            .iter()
            .any(|model| entry["detectionModel"] == *model)
            {
                continue;
            }
            let mut expected_enabled = enabled.clone();
            if [
                "CLUSTER_INFLOW_SURGE",
                "ET_POLICY_SIGNATURE",
                "YARA_SIGNATURE",
            ]
            .iter()
            .any(|model| entry["detectionModel"] == *model)
            {
                expected_enabled["defaultValue"] = serde_json::json!("false");
            }
            assert_eq!(
                entry["operatorValues"],
                serde_json::json!([expected_enabled]),
                "{entry}"
            );
        }
        let time_series_values = serde_json::json!([
            enabled,
            {
                "name": "pcap_sessions", "valueType": "INTEGER", "defaultValue": "100",
                "min": "1", "max": "1000", "minExclusive": false, "cells": null,
            }
        ]);
        for (model, values) in [
            ("WINDOW_OUTLIER", time_series_values.clone()),
            ("WINDOW_CLUSTER_NOVELTY", time_series_values.clone()),
            ("WINDOW_CLUSTER_SHIFT", time_series_values.clone()),
            ("TIME_OF_WEEK_DEVIATION", time_series_values.clone()),
            ("TIME_SERIES_FIRST_SEEN", time_series_values),
            ("FAR_OUTLIER", serde_json::json!([enabled])),
            // Enabling a model does not enable an indicator list or source.
            ("THREAT_FEED_MATCH", serde_json::json!([enabled])),
            ("AGENTIC_ATTACK_SIGNATURE", serde_json::json!([enabled])),
            ("AGENTIC_ATTACK_INDICATOR", serde_json::json!([enabled])),
        ] {
            let row = entries
                .iter()
                .find(|entry| entry["detectionModel"] == model)
                .unwrap();
            assert_eq!(row["operatorValues"], values, "{model}");
        }
        let watchlist = entries.first().unwrap();
        assert_eq!(watchlist["detectionModel"], "WATCHLIST_MATCH");
        assert_eq!(
            watchlist["primarySubject"],
            serde_json::json!({
                "kind": "HOST",
                "roleSource": { "kind": "PER_EVENT", "role": null },
            })
        );
        // Look up by model, never by a position or a contiguous protocol number.
        for (model, kinds) in [
            ("LABEL_DB_MATCH", vec!["HTTP"]),
            (
                "FAR_OUTLIER",
                vec!["HTTP", "TLS", "CONN", "DNS", "PROCESS_CREATE"],
            ),
            ("WINDOW_OUTLIER", vec!["CONN", "DNS", "RDP", "HTTP", "TLS"]),
            ("ET_SIGNATURE", vec!["HTTP", "DNS", "TLS", "SSH", "CONN"]),
            (
                "ET_POLICY_SIGNATURE",
                vec!["HTTP", "DNS", "TLS", "SSH", "CONN"],
            ),
            (
                "SIGMA_SIGNATURE",
                vec![
                    "HTTP",
                    "DNS",
                    "TLS",
                    "CONN",
                    "PROCESS_CREATE",
                    "FILE_CREATE_TIME",
                    "NETWORK_CONNECT",
                    "SYSMON_SERVICE_STATE_CHANGE",
                    "PROCESS_TERMINATE",
                    "DRIVER_LOAD",
                    "IMAGE_LOAD",
                    "CREATE_REMOTE_THREAD",
                    "RAW_ACCESS_READ",
                    "PROCESS_ACCESS",
                    "FILE_CREATE",
                    "REGISTRY_OBJECT_ADD_DEL",
                    "REGISTRY_VALUE_SET",
                    "REGISTRY_KEY_RENAME",
                    "FILE_CREATE_STREAM_HASH",
                    "SYSMON_CONFIG_CHANGE",
                    "PIPE_EVENT",
                    "DNS_QUERY",
                    "FILE_DELETE",
                    "PROCESS_TAMPER",
                    "FILE_DELETE_DETECTED",
                    "SYSMON_ERROR",
                    "WINDOWS_EVENT_LOG",
                    "JOURNALD",
                    "AUDITD",
                    "AMSI",
                    "MACOS_PROCESS_EXEC",
                    "MACOS_FILE",
                ],
            ),
            ("ARP_DHCP_MISMATCH", vec!["ARP"]),
            ("ROGUE_DHCP_SERVER", vec!["DHCP"]),
        ] {
            let row = entries
                .iter()
                .find(|entry| entry["detectionModel"] == model)
                .unwrap();
            assert_eq!(row["rawEventKinds"], serde_json::json!(kinds), "{model}");
        }
        let string_list = |name| {
            serde_json::json!({
                "name": name, "valueType": "STRING_LIST", "defaultValue": "[]",
                "min": null, "max": null, "minExclusive": false, "cells": null,
            })
        };
        let learning_days = serde_json::json!({
            "name": "learning_days", "valueType": "INTEGER", "defaultValue": "14",
            "min": "1", "max": "90", "minExclusive": false, "cells": null,
        });
        let allowed_only = serde_json::json!({
            "name": "allowed_servers_only", "valueType": "BOOLEAN", "defaultValue": "false",
            "min": null, "max": null, "minExclusive": false, "cells": null,
        });
        let site_wide = serde_json::json!({
            "name": "site_wide", "valueType": "BOOLEAN", "defaultValue": "true",
            "min": null, "max": null, "minExclusive": false, "cells": null,
        });
        for (model, values, role_source) in [
            (
                "ARP_DHCP_MISMATCH",
                serde_json::json!([
                    enabled,
                    learning_days,
                    string_list("role_ips"),
                    string_list("proxy_arp_macs"),
                    site_wide
                ]),
                serde_json::json!({"kind": "PER_EVENT", "role": null}),
            ),
            (
                "ROGUE_DHCP_SERVER",
                serde_json::json!([
                    enabled,
                    learning_days,
                    string_list("allowed_servers"),
                    string_list("allowed_relayed_servers"),
                    allowed_only,
                    site_wide
                ]),
                serde_json::json!({"kind": "FIXED", "role": "ACTOR"}),
            ),
        ] {
            let row = entries
                .iter()
                .find(|entry| entry["detectionModel"] == model)
                .unwrap();
            assert_eq!(row["operatorValues"], values, "{model}");
            assert_eq!(row["family"], "BASELINE_DEVIATION");
            assert_eq!(
                row["categories"],
                serde_json::json!(["CREDENTIAL_ACCESS", "COLLECTION"])
            );
            assert_eq!(row["learningMethod"], "SEMI_SUPERVISED");
            assert_eq!(row["requiresDeviceAccountIdentification"], false);
            assert_eq!(
                row["primarySubject"],
                serde_json::json!({"kind": "HOST", "roleSource": role_source})
            );
        }
    }

    #[tokio::test]
    async fn raw_event_clustering_models_have_their_property_rows() {
        let res = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let rows = data["detectionModelProperties"].as_array().unwrap();
        for (model, name, subject, kinds) in [
            (
                protocol::DetectionModel::RepeatedOutlier,
                "REPEATED_OUTLIER",
                serde_json::json!({"kind": "RAW_EVENT", "roleSource": null}),
                vec!["HTTP", "TLS", "DNS", "PROCESS_CREATE"],
            ),
            (
                protocol::DetectionModel::SourceConcentratedOutlier,
                "SOURCE_CONCENTRATED_OUTLIER",
                serde_json::json!({"kind": "SOURCE", "roleSource": {"kind": "FIXED", "role": "ACTOR"}}),
                vec!["HTTP", "TLS", "CONN", "DNS", "PROCESS_CREATE"],
            ),
            (
                protocol::DetectionModel::ClusterNovelty,
                "CLUSTER_NOVELTY",
                serde_json::json!({"kind": "CLUSTER", "roleSource": null}),
                vec!["HTTP", "TLS", "CONN", "DNS", "PROCESS_CREATE"],
            ),
            (
                protocol::DetectionModel::ClusterInflowSurge,
                "CLUSTER_INFLOW_SURGE",
                serde_json::json!({"kind": "CLUSTER", "roleSource": null}),
                vec!["HTTP", "TLS", "CONN", "DNS", "PROCESS_CREATE"],
            ),
            (
                protocol::DetectionModel::EmergingPattern,
                "EMERGING_PATTERN",
                serde_json::json!({"kind": "CLUSTER", "roleSource": null}),
                vec!["CONN", "HTTP"],
            ),
        ] {
            let row = rows.iter().find(|r| r["detectionModel"] == name).unwrap();
            assert_eq!(*row, expected_entry(model), "{name}");
            assert_eq!(row["primarySubject"], subject, "{name}");
            assert_eq!(row["family"], "CLUSTERING_ANOMALY", "{name}");
            assert_eq!(row["categories"], serde_json::json!([]), "{name}");
            assert_eq!(row["learningMethod"], "UNSUPERVISED", "{name}");
            assert_eq!(row["rawEventKinds"], serde_json::json!(kinds), "{name}");
        }
        let far = rows
            .iter()
            .find(|r| r["detectionModel"] == "FAR_OUTLIER")
            .unwrap();
        assert_eq!(*far, expected_entry(protocol::DetectionModel::FarOutlier));
        assert_eq!(
            far["scoreMeaning"],
            database::properties(protocol::DetectionModel::FarOutlier).score_meaning
        );
    }

    #[tokio::test]
    async fn connection_transfer_and_admin_models_have_their_property_rows() {
        let res = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        let first = entries
            .iter()
            .position(|entry| entry["detectionModel"] == "PERIODIC_CONNECTIONS")
            .unwrap();
        assert_eq!(entries[first - 1]["detectionModel"], "EMERGING_PATTERN");
        let expected: Vec<_> = [
            (
                "PERIODIC_CONNECTIONS",
                "BEHAVIOR_THRESHOLD",
                "COMMAND_AND_CONTROL",
                vec!["CONN"],
            ),
            (
                "LARGE_OUTBOUND_TRANSFER",
                "BEHAVIOR_THRESHOLD",
                "EXFILTRATION",
                vec!["CONN"],
            ),
            (
                "NEW_DESTINATION_UPLOAD",
                "BEHAVIOR_THRESHOLD",
                "EXFILTRATION",
                vec!["CONN"],
            ),
            (
                "REMOTE_EXECUTION_FIRST_SEEN",
                "BASELINE_DEVIATION",
                "LATERAL_MOVEMENT",
                vec!["DCE_RPC"],
            ),
            (
                "REMOTE_ADMIN_FIRST_SEEN",
                "BASELINE_DEVIATION",
                "LATERAL_MOVEMENT",
                vec!["HTTP", "CONN", "DCE_RPC", "SMB"],
            ),
            (
                "REMOTE_ADMIN_FAN_OUT",
                "BASELINE_DEVIATION",
                "LATERAL_MOVEMENT",
                vec!["HTTP", "CONN", "DCE_RPC", "SMB"],
            ),
        ]
        .into_iter()
        .map(|(model, family, category, kinds)| {
            serde_json::json!({
                "detectionModel": model,
                "family": family,
                "categories": [category],
                "learningMethod": "SEMI_SUPERVISED",
                "rawEventKinds": kinds,
                "primarySubject": {
                    "kind": "HOST",
                    "roleSource": { "kind": "FIXED", "role": "ACTOR" },
                },
                "scoreMeaning": "From 0 to 1; higher is more suspicious.",
                "requiresDeviceAccountIdentification": false,
                "usedInTriage": true,
                "countedPerScenario": false,
                "operatorValues": [{
                    "name": "enabled", "valueType": "BOOLEAN", "defaultValue": "true",
                    "min": null, "max": null, "minExclusive": false, "cells": null,
                }],
            })
        })
        .collect();
        assert_eq!(entries[first..first + expected.len()], expected);
    }

    #[tokio::test]
    async fn ftp_brute_force_score_counts_refused_logins() {
        let res = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let ftp = data["detectionModelProperties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["detectionModel"] == "FTP_BRUTE_FORCE")
            .unwrap();
        assert_eq!(
            ftp["scoreMeaning"],
            database::properties(protocol::DetectionModel::FtpBruteForce).score_meaning,
        );
        assert_eq!(
            ftp["scoreMeaning"],
            "0.3, 0.5 or 0.7 as the count of logins the server refused reaches the \
             threshold, 1.5 times it, or twice it.",
        );
    }

    #[tokio::test]
    async fn host_record_models_have_their_property_rows() {
        let res = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        let fixed = |kind: &str, role: &str| serde_json::json!({"kind": kind, "roleSource": {"kind": "FIXED", "role": role}});
        let raw_event = serde_json::json!({"kind": "RAW_EVENT", "roleSource": null});
        let enabled = serde_json::json!([{
            "name": "enabled", "valueType": "BOOLEAN", "defaultValue": "true",
            "min": null, "max": null, "minExclusive": false, "cells": null,
        }]);
        for (model, number, family, categories, kinds, subject, score) in [
            (
                "HOST_LOGON_BRUTE_FORCE",
                29,
                "BEHAVIOR_THRESHOLD",
                vec!["CREDENTIAL_ACCESS"],
                vec!["WINDOWS_EVENT_LOG", "JOURNALD"],
                fixed("ENDPOINT", "TARGET"),
                "0.3, 0.5 or 0.7 as the failed logons to one endpoint from one remote address for one \
                 account reach the threshold, 1.5 times it, or twice it; 0.9 when a logon succeeded \
                 after the failures.",
            ),
            (
                "PASSWORD_SPRAY",
                30,
                "BEHAVIOR_THRESHOLD",
                vec!["CREDENTIAL_ACCESS"],
                vec!["WINDOWS_EVENT_LOG", "JOURNALD"],
                fixed("HOST", "ACTOR"),
                "0.3, 0.5 or 0.7 as the distinct accounts one remote address failed to log on to \
                 across the customer's endpoints reach the threshold, 1.5 times it, or twice it; 0.9 \
                 when a logon succeeded after the spray.",
            ),
            (
                "DEFENDER_ALERT",
                31,
                "KNOWN_THREAT",
                vec!["EXECUTION"],
                vec!["WINDOWS_EVENT_LOG"],
                raw_event,
                "Severity Microsoft Defender assigned to the threat.",
            ),
            (
                "KERBEROASTING",
                32,
                "BEHAVIOR_THRESHOLD",
                vec!["CREDENTIAL_ACCESS"],
                vec!["WINDOWS_EVENT_LOG"],
                fixed("HOST", "ACTOR"),
                "0.3, 0.5 or 0.7 as the distinct services one account requested service tickets for \
                 from one client address reach the threshold, 1.5 times it, or twice it. \
                 RC4-encrypted tickets have a lower threshold of their own, and the higher score counts.",
            ),
            (
                "HOST_STATE_CHANGE",
                33,
                "BASELINE_DEVIATION",
                vec!["PERSISTENCE", "COMMAND_AND_CONTROL", "DEFENSE_EVASION"],
                vec!["HOST_STATE"],
                fixed("ENDPOINT", "TARGET"),
                "Fixed per host state table and kind of change.",
            ),
            (
                "ENDPOINT_TELEMETRY_GAP",
                34,
                "BASELINE_DEVIATION",
                vec!["DEFENSE_EVASION"],
                vec!["CONN"],
                fixed("ENDPOINT", "TARGET"),
                "Fixed.",
            ),
        ] {
            let model_value =
                DetectionModel::parse(Some(Value::Enum(async_graphql::Name::new(model)))).unwrap();
            assert_eq!(
                u32::from(protocol::DetectionModel::from(model_value)),
                number
            );
            let row = entries
                .iter()
                .find(|entry| entry["detectionModel"] == model)
                .unwrap();
            assert_eq!(row["family"], family, "{model}");
            assert_eq!(row["categories"], serde_json::json!(categories), "{model}");
            assert_eq!(row["learningMethod"], "SEMI_SUPERVISED", "{model}");
            assert_eq!(row["rawEventKinds"], serde_json::json!(kinds), "{model}");
            assert_eq!(row["primarySubject"], subject, "{model}");
            assert_eq!(row["scoreMeaning"], score, "{model}");
            assert_eq!(row["requiresDeviceAccountIdentification"], false, "{model}");
            assert_eq!(row["operatorValues"], enabled, "{model}");
        }
    }

    #[tokio::test]
    async fn listed_and_roasted_logon_models_have_their_property_rows() {
        let response = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        for (model, name, family, categories, kinds, subject, role) in [
            (
                protocol::DetectionModel::ListedAddressLogon,
                "LISTED_ADDRESS_LOGON",
                "KNOWN_THREAT",
                vec!["INITIAL_ACCESS"],
                vec!["WINDOWS_EVENT_LOG", "JOURNALD"],
                "ENDPOINT",
                "TARGET",
            ),
            (
                protocol::DetectionModel::RoastedAccountLogon,
                "ROASTED_ACCOUNT_LOGON",
                "BASELINE_DEVIATION",
                vec!["LATERAL_MOVEMENT"],
                vec!["WINDOWS_EVENT_LOG"],
                "HOST",
                "ACTOR",
            ),
        ] {
            let row = entries
                .iter()
                .find(|row| row["detectionModel"] == name)
                .unwrap();
            let properties = database::properties(model);
            assert_eq!(
                *row,
                serde_json::json!({
                    "detectionModel": name, "family": family, "categories": categories,
                    "learningMethod": "SEMI_SUPERVISED", "rawEventKinds": kinds,
                    "primarySubject": {"kind": subject, "roleSource": {"kind": "FIXED", "role": role}},
                    "scoreMeaning": properties.score_meaning,
                    "requiresDeviceAccountIdentification": properties.requires_device_account_identification,
                    "usedInTriage": properties.used_in_triage, "countedPerScenario": properties.counted_per_scenario,
                    "operatorValues": [{"name": "enabled", "valueType": "BOOLEAN", "defaultValue": "true", "min": null, "max": null, "minExclusive": false, "cells": null}],
                })
            );
        }
    }

    #[tokio::test]
    async fn label_db_match_columns_is_a_table_list_with_its_cells() {
        let res = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        let label_db_match = entries
            .iter()
            .find(|entry| entry["detectionModel"] == "LABEL_DB_MATCH")
            .unwrap();
        let values = label_db_match["operatorValues"].as_array().unwrap();
        for value in values {
            assert_eq!(value["minExclusive"], false, "{value}");
            if value["name"] != "columns" {
                assert_eq!(value["cells"], serde_json::Value::Null, "{value}");
            }
        }
        let columns = values
            .iter()
            .find(|value| value["name"] == "columns")
            .unwrap();
        assert_eq!(
            *columns,
            serde_json::json!({
                "name": "columns",
                "valueType": "TABLE_LIST",
                "defaultValue": "[]",
                "min": null,
                "max": null,
                "minExclusive": false,
                "cells": [
                    {
                        "name": "column_ids",
                        "valueType": "INTEGER_LIST",
                        "defaultValue": null,
                        "min": "0",
                        "max": "9223372036854775807",
                        "minExclusive": false,
                    },
                    {
                        "name": "db",
                        "valueType": "NON_EMPTY_STRING",
                        "defaultValue": null,
                        "min": null,
                        "max": null,
                        "minExclusive": false,
                    },
                    {
                        "name": "min_score",
                        "valueType": "FLOAT",
                        "defaultValue": "0.7",
                        "min": "0.0",
                        "max": "1.0",
                        "minExclusive": true,
                    },
                ],
            })
        );
    }

    #[tokio::test]
    async fn the_query_takes_the_event_list_roles() {
        const QUERY: &str = "{ detectionModelProperties { detectionModel } }";
        let schema = TestSchema::new().await;
        for role in [
            Role::SystemAdministrator,
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            let res = schema
                .execute_as_scoped_user(QUERY, role, Some(vec![7]))
                .await;
            assert!(res.errors.is_empty(), "{role:?}: {:?}", res.errors);
        }
        let res = schema.schema.execute(Request::new(QUERY)).await;
        assert_eq!(res.errors.first().unwrap().message, "Forbidden");
    }
    #[tokio::test]
    async fn account_and_ipv6_models_have_the_target_release_property_rows() {
        let res = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        assert!(
            !entries
                .iter()
                .any(|entry| entry["detectionModel"] == "LDAP_BRUTE_FORCE")
        );
        let first = entries
            .iter()
            .position(|entry| entry["detectionModel"] == "NETWORK_PASSWORD_SPRAY")
            .unwrap();
        assert_eq!(entries[first - 1]["detectionModel"], "YARA_SIGNATURE");
        let enabled = serde_json::json!({"name":"enabled", "valueType":"BOOLEAN", "defaultValue":"true", "min":null, "max":null, "minExclusive":false, "cells":null});
        let list = |name| serde_json::json!({"name":name, "valueType":"STRING_LIST", "defaultValue":"[]", "min":null, "max":null, "minExclusive":false, "cells":null});
        let expected: Vec<_> = [
            ("NETWORK_PASSWORD_SPRAY", "BEHAVIOR_THRESHOLD", "CREDENTIAL_ACCESS", vec!["KERBEROS", "LDAP", "NTLM", "SMB"], "ACTOR", vec![enabled.clone()]),
            ("NETWORK_PASSWORD_GUESSING", "BEHAVIOR_THRESHOLD", "CREDENTIAL_ACCESS", vec!["KERBEROS", "LDAP", "NTLM", "SMB"], "ACTOR", vec![enabled.clone()]),
            ("ACCOUNT_ENUMERATION", "BEHAVIOR_THRESHOLD", "DISCOVERY", vec!["KERBEROS", "LDAP", "NTLM"], "ACTOR", vec![enabled.clone()]),
            ("NETWORK_KERBEROASTING", "BEHAVIOR_THRESHOLD", "CREDENTIAL_ACCESS", vec!["KERBEROS"], "ACTOR", vec![enabled.clone()]),
            ("AS_REP_ROASTING", "BEHAVIOR_THRESHOLD", "CREDENTIAL_ACCESS", vec!["KERBEROS"], "ACTOR", vec![enabled.clone()]),
            ("ROGUE_IPV6_ROUTER", "BASELINE_DEVIATION", "CREDENTIAL_ACCESS", vec!["NDP", "DHCPV6"], "ACTOR", vec![enabled.clone(), list("allowed_routers"), list("allowed_dhcpv6_servers"), list("allowed_dns_servers"), serde_json::json!({"name":"allowed_only", "valueType":"BOOLEAN", "defaultValue":"false", "min":null, "max":null, "minExclusive":false, "cells":null})]),
            ("IPV6_ADDRESS_CONFLICT", "BASELINE_DEVIATION", "CREDENTIAL_ACCESS", vec!["NDP"], "TARGET", vec![enabled, list("allowed_address_macs")]),
        ].into_iter().map(|(model, family, category, kinds, role, values)| {
            serde_json::json!({
                "detectionModel":model, "family":family, "categories":[category], "learningMethod":"SEMI_SUPERVISED", "rawEventKinds":kinds,
                "primarySubject":{"kind":"HOST", "roleSource":{"kind":"FIXED", "role":role}},
                "scoreMeaning":"From 0 to 1; higher is more suspicious.", "requiresDeviceAccountIdentification":false, "usedInTriage":true, "countedPerScenario":false, "operatorValues":values,
            })
        }).collect();
        assert_eq!(entries[first..first + 7], expected);
        assert_eq!(
            entries[first + 7]["detectionModel"],
            "REMOTE_FILE_ENCRYPTION"
        );
        assert_eq!(
            entries[first + 8]["detectionModel"],
            "CREDENTIAL_STORE_READ"
        );
    }
    #[tokio::test]
    async fn smb_file_models_have_the_target_release_properties_and_smb_kinds() {
        let response = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let entries = data["detectionModelProperties"].as_array().unwrap();
        let first = entries
            .iter()
            .position(|row| row["detectionModel"] == "REMOTE_FILE_ENCRYPTION")
            .unwrap();
        assert_eq!(
            entries[first - 1]["detectionModel"],
            "IPV6_ADDRESS_CONFLICT"
        );
        let enabled = serde_json::json!([{"name":"enabled","valueType":"BOOLEAN","defaultValue":"true","min":null,"max":null,"minExclusive":false,"cells":null}]);
        for (offset, model, category, kinds, role) in [
            (
                0,
                "REMOTE_FILE_ENCRYPTION",
                "IMPACT",
                vec!["SMB"],
                serde_json::json!({"kind":"PER_EVENT","role":null}),
            ),
            (
                1,
                "CREDENTIAL_STORE_READ",
                "CREDENTIAL_ACCESS",
                vec!["SMB", "DCE_RPC"],
                serde_json::json!({"kind":"FIXED","role":"ACTOR"}),
            ),
        ] {
            assert_eq!(
                entries[first + offset],
                serde_json::json!({
                    "detectionModel":model,"family":"BEHAVIOR_THRESHOLD","categories":[category],"learningMethod":"SEMI_SUPERVISED","rawEventKinds":kinds,
                    "primarySubject":{"kind":"HOST","roleSource":role},"scoreMeaning":"From 0 to 1; higher is more suspicious.",
                    "requiresDeviceAccountIdentification":false,"usedInTriage":true,"countedPerScenario":false,"operatorValues":enabled,
                })
            );
        }
        for (model, kinds) in [
            (
                "REMOTE_ADMIN_FIRST_SEEN",
                vec!["HTTP", "CONN", "DCE_RPC", "SMB"],
            ),
            (
                "REMOTE_ADMIN_FAN_OUT",
                vec!["HTTP", "CONN", "DCE_RPC", "SMB"],
            ),
            (
                "NETWORK_PASSWORD_SPRAY",
                vec!["KERBEROS", "LDAP", "NTLM", "SMB"],
            ),
            (
                "NETWORK_PASSWORD_GUESSING",
                vec!["KERBEROS", "LDAP", "NTLM", "SMB"],
            ),
        ] {
            let row = entries
                .iter()
                .find(|row| row["detectionModel"] == model)
                .unwrap();
            assert_eq!(row["rawEventKinds"], serde_json::json!(kinds), "{model}");
        }
    }
    #[tokio::test]
    async fn reverse_connection_has_the_target_release_properties_after_the_previous_models() {
        let response = schema()
            .execute(Request::new(QUERY).data(RoleGuard::Role(Role::SecurityMonitor)))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let rows = data["detectionModelProperties"].as_array().unwrap();
        assert_eq!(
            rows.iter().rev().nth(1).unwrap()["detectionModel"],
            "CREDENTIAL_STORE_READ"
        );
        assert_eq!(
            rows.last().unwrap(),
            &serde_json::json!({
                "detectionModel":"REVERSE_CONNECTION", "family":"BASELINE_DEVIATION",
                "categories":["COMMAND_AND_CONTROL"], "learningMethod":"SEMI_SUPERVISED", "rawEventKinds":["CONN"],
                "primarySubject":{"kind":"HOST","roleSource":{"kind":"FIXED","role":"ACTOR"}},
                "scoreMeaning":"From 0 to 1; higher is more suspicious.",
                "requiresDeviceAccountIdentification":false,"usedInTriage":true,"countedPerScenario":false,
                "operatorValues":[{"name":"enabled","valueType":"BOOLEAN","defaultValue":"true","min":null,"max":null,"minExclusive":false,"cells":null}],
            })
        );
    }
}
