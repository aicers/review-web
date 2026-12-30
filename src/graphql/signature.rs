//! Signature source metadata, rule overrides and engine status reports.

use std::collections::HashSet;

use async_graphql::{
    Context, Enum, ErrorExtensions, ID, InputObject, Object, Result, SimpleObject, StringNumber,
    Union,
};
use review_database::{self as database, Store};
use review_protocol::types as protocol;
use tracing::warn;

use super::{
    Role, RoleGuard, SharedAgentManager, customer_access, dai,
    filter::{DetectionModel, IndicatorKind, RawEventKind},
    get_store, hex, indicator_list,
    timestamp::Timestamp,
};
use crate::backend::{SignatureRuleFilter, SignatureSnapshotMutation};
use crate::graphql::store_failure::StoreResultExt;

const DEFAULT_RULE_PAGE_SIZE: i32 = 100;
const MAX_RULE_PAGE_SIZE: i32 = 1_000;

#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::SignatureSource")]
pub(super) enum SignatureSource {
    EtOpen,
    SigmaHq,
    SigmaHqEmerging,
    /// The agentic attack detection rules, whose release also supplies the
    /// `agentic_attack_indicators` list.
    AgenticAttackDetections,
    /// The Snort Community rules, from the bundle for Snort 3.
    SnortCommunity,
    /// The YARA rules of the YARA-Forge `core` package.
    YaraForge,
}

/// The signature sources `signatureSources` lists, in source number order.
pub(super) const SOURCES: [protocol::SignatureSource; 6] = [
    protocol::SignatureSource::EtOpen,
    protocol::SignatureSource::SigmaHq,
    protocol::SignatureSource::SigmaHqEmerging,
    protocol::SignatureSource::AgenticAttackDetections,
    protocol::SignatureSource::SnortCommunity,
    protocol::SignatureSource::YaraForge,
];

#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::SignatureVersionState")]
enum SignatureSourceVersionState {
    Converting,
    Staged,
    Applied,
    Kept,
    Failed,
    Discarded,
}

#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "database::SignatureOrigin")]
enum SignatureSourceOrigin {
    Fetch,
    Upload,
}

#[derive(SimpleObject)]
struct SignatureSourceVersion {
    id: ID,
    source: SignatureSource,
    source_version: String,
    fetch_label: Option<String>,
    converter_version: Option<String>,
    origin: SignatureSourceOrigin,
    fetched_url: Option<String>,
    archive_sha256: String,
    content_digest: String,
    received_at: Timestamp,
    state: SignatureSourceVersionState,
    failure_reason: Option<String>,
    summary: Option<String>,
}

impl From<database::SignatureVersion> for SignatureSourceVersion {
    fn from(value: database::SignatureVersion) -> Self {
        Self {
            id: ID(value.id.to_string()),
            source: value.source.into(),
            source_version: value.source_version,
            fetch_label: value.fetch_label,
            converter_version: value.converter_version,
            origin: value.origin.into(),
            fetched_url: value.fetched_url,
            archive_sha256: hex(&value.archive_sha256),
            content_digest: hex(&value.content_digest),
            received_at: value.received_at.into(),
            state: value.state.into(),
            failure_reason: value.failure_reason,
            summary: value.summary,
        }
    }
}

#[derive(SimpleObject)]
struct SignatureReconversion {
    time: Timestamp,
    version_id: ID,
    previous_converter_version: Option<String>,
    attempted_converter_version: String,
    succeeded: bool,
    previous_rule_count: Option<StringNumber<u64>>,
    rule_count: Option<StringNumber<u64>>,
    failure_reason: Option<String>,
}

impl From<database::SignatureReconversion> for SignatureReconversion {
    fn from(value: database::SignatureReconversion) -> Self {
        let (succeeded, previous_rule_count, rule_count, failure_reason) = match value.outcome {
            database::SignatureReconversionOutcome::Succeeded {
                previous_rule_count,
                rule_count,
            } => (
                true,
                previous_rule_count.map(StringNumber),
                Some(StringNumber(rule_count)),
                None,
            ),
            database::SignatureReconversionOutcome::Failed { reason } => {
                (false, None, None, Some(reason))
            }
        };
        Self {
            time: value.time.into(),
            version_id: ID(value.version_id.to_string()),
            previous_converter_version: value.previous_converter_version,
            attempted_converter_version: value.attempted_converter_version,
            succeeded,
            previous_rule_count,
            rule_count,
            failure_reason,
        }
    }
}

#[derive(SimpleObject)]
struct SignatureSourceState {
    source: SignatureSource,
    enabled: bool,
    applied: Option<SignatureSourceVersion>,
    staged: Option<SignatureSourceVersion>,
    kept: Vec<SignatureSourceVersion>,
    versions: Vec<SignatureSourceVersion>,
    last_reconversion: Option<SignatureReconversion>,
}

fn named_version(store: &Store, id: u64) -> Result<SignatureSourceVersion> {
    Ok(store
        .signature_version(id)
        .map_store_failure("cannot read signature version")?
        .ok_or("a signature source names a missing version")?
        .into())
}

#[derive(InputObject)]
struct SignatureRuleFilterInput {
    sources: Option<Vec<SignatureSource>>,
    models: Option<Vec<DetectionModel>>,
    rule_id: Option<String>,
    text: Option<String>,
}

impl From<SignatureRuleFilterInput> for SignatureRuleFilter {
    fn from(value: SignatureRuleFilterInput) -> Self {
        Self {
            sources: value
                .sources
                .unwrap_or_default()
                .into_iter()
                .map(Into::into)
                .collect(),
            models: value
                .models
                .unwrap_or_default()
                .into_iter()
                .map(Into::into)
                .collect(),
            rule_id: value.rule_id,
            text: value.text,
        }
    }
}

#[derive(SimpleObject)]
struct SignatureRule {
    source: SignatureSource,
    detection_model: DetectionModel,
    rule_id: String,
    title: String,
    classification: Option<String>,
    severity: String,
    disabled: bool,
}

#[derive(SimpleObject)]
struct SignatureRuleList {
    rules: Vec<SignatureRule>,
    total_count: StringNumber<usize>,
}

#[derive(SimpleObject)]
struct LoadedSignatureSet {
    source: SignatureSource,
    source_version: String,
    converter_version: String,
    rules: StringNumber<u64>,
    failed_compile: StringNumber<u64>,
    load_error: Option<String>,
}

impl From<protocol::LoadedSignatureSet> for LoadedSignatureSet {
    fn from(value: protocol::LoadedSignatureSet) -> Self {
        Self {
            source: value.source.into(),
            source_version: value.source_version,
            converter_version: value.converter_version,
            rules: StringNumber(value.rules),
            failed_compile: StringNumber(value.failed_compile),
            load_error: value.load_error,
        }
    }
}

/// One indicator list an engine has loaded.
#[derive(SimpleObject)]
struct LoadedIndicatorList {
    list_id: ID,
    /// The id of the list version the engine loaded.
    version_id: ID,
    /// The number of indicators loaded.
    indicators: StringNumber<u64>,
    /// Why loading failed; null on success.
    load_error: Option<String>,
}

impl From<protocol::LoadedIndicatorList> for LoadedIndicatorList {
    fn from(value: protocol::LoadedIndicatorList) -> Self {
        Self {
            list_id: ID(value.list_id),
            version_id: ID(value.version_id.to_string()),
            indicators: StringNumber(value.indicators),
            load_error: value.load_error,
        }
    }
}

#[derive(SimpleObject)]
struct OsGatedSkipCount {
    raw_event_kind: RawEventKind,
    count: StringNumber<u64>,
}

#[derive(SimpleObject)]
struct SignatureEngineStatus {
    node_id: ID,
    agent_key: String,
    received_at: Timestamp,
    loaded: Vec<LoadedSignatureSet>,
    /// The indicator lists the engine has loaded.
    indicator_lists: Vec<LoadedIndicatorList>,
    os_gated_skipped: Vec<OsGatedSkipCount>,
    home_net_fallback: bool,
    /// The detection events the engine cut, one entry per count of the
    /// report, in report order.
    truncated: Vec<SignatureTruncatedCount>,
    truncated_overflow: StringNumber<u64>,
    /// The signature rule revision whose snapshot the engine has published
    /// and uses; null before it publishes its first one.
    applied_revision: Option<StringNumber<u64>>,
    /// Kerberoasting counts since engine start; null while the model is disabled.
    kerberoasting: Option<KerberoastingStatus>,
    /// Listed-address logon counts since engine start; null while the model is disabled.
    listed_address_logon: Option<ListedAddressLogonStatus>,
    /// Roasted-account logon counts since engine start; null while the model is disabled.
    roasted_account_logon: Option<RoastedAccountLogonStatus>,
    /// The records the engine dropped because a queue was full, one entry per
    /// queue that dropped any, in report order.
    dropped_records: Vec<DroppedRecords>,
    /// The script content that endpoints sent only in part or not at all;
    /// null until the engine has counted its first AMSI record.
    script_content: Option<ScriptContentStatus>,
    /// YARA scan totals since engine start; null while the model is disabled
    /// and in reports without them. A smaller count means the engine restarted.
    yara: Option<YaraScanStatus>,
}

/// YARA scan totals since engine start.
#[derive(SimpleObject)]
struct YaraScanStatus {
    /// Content scanned to the end, also when only its start was sent.
    scanned: StringNumber<u64>,
    /// Content dropped because the scan queue was full.
    dropped_queue_full: StringNumber<u64>,
    /// Content dropped because scanning took too long.
    dropped_timeout: StringNumber<u64>,
    /// Content dropped when the engine reloaded its configuration.
    dropped_reload: StringNumber<u64>,
    /// Content dropped because the scan failed for another reason.
    dropped_error: StringNumber<u64>,
    /// Detections withheld by the limit for one endpoint.
    detections_over_cap: StringNumber<u64>,
    /// At most 16 endpoints with the largest sums of the counts other than
    /// `scanned`, the largest first, with that sum as `count`.
    affected: Vec<YaraAffectedEndpoint>,
    /// The number of other endpoints with such a sum, and their total.
    affected_others: YaraAffectedOthers,
}

impl From<protocol::YaraScanStatus> for YaraScanStatus {
    fn from(value: protocol::YaraScanStatus) -> Self {
        Self {
            scanned: StringNumber(value.scanned),
            dropped_queue_full: StringNumber(value.dropped_queue_full),
            dropped_timeout: StringNumber(value.dropped_timeout),
            dropped_reload: StringNumber(value.dropped_reload),
            dropped_error: StringNumber(value.dropped_error),
            detections_over_cap: StringNumber(value.detections_over_cap),
            affected: value
                .affected
                .into_iter()
                .map(|(endpoint_id, count)| YaraAffectedEndpoint {
                    endpoint_id: ID(endpoint_id.to_string()),
                    count: StringNumber(count),
                })
                .collect(),
            affected_others: YaraAffectedOthers {
                endpoints: StringNumber(value.affected_others.0),
                count: StringNumber(value.affected_others.1),
            },
        }
    }
}

/// An endpoint and its sum of YARA drops and withheld detections.
#[derive(SimpleObject)]
struct YaraAffectedEndpoint {
    /// The endpoint's id.
    endpoint_id: ID,
    /// The sum of the counts other than `scanned` for this endpoint.
    count: StringNumber<u64>,
}

/// Other endpoints with YARA drops or withheld detections, and their total.
#[derive(SimpleObject)]
struct YaraAffectedOthers {
    /// Only the other endpoints the engine still keeps a sum for.
    endpoints: StringNumber<u64>,
    /// The sum for all other endpoints, including those the engine no longer keeps.
    count: StringNumber<u64>,
}

/// Kerberoasting counts, cumulative since engine start.
///
/// Eviction counts cover entries forgotten because of a limit on their number,
/// excluding expired entries.
#[derive(SimpleObject)]
struct KerberoastingStatus {
    /// Reported (account, client, service) entries forgotten.
    reported_services_evicted: StringNumber<u64>,
}

impl From<protocol::KerberoastingStatus> for KerberoastingStatus {
    fn from(value: protocol::KerberoastingStatus) -> Self {
        Self {
            reported_services_evicted: StringNumber(value.reported_services_evicted),
        }
    }
}

/// Listed-address logon counts, cumulative since engine start.
///
/// Eviction counts cover entries forgotten because of a limit on their number,
/// excluding expired entries.
#[derive(SimpleObject)]
struct ListedAddressLogonStatus {
    /// Reported (endpoint, account, address) entries forgotten.
    reported_sources_evicted: StringNumber<u64>,
    /// Detections dropped because too many were waiting.
    dropped_queue_full: StringNumber<u64>,
    /// Detections dropped because they waited too long.
    dropped_expired: StringNumber<u64>,
}

impl From<protocol::ListedAddressLogonStatus> for ListedAddressLogonStatus {
    fn from(value: protocol::ListedAddressLogonStatus) -> Self {
        Self {
            reported_sources_evicted: StringNumber(value.reported_sources_evicted),
            dropped_queue_full: StringNumber(value.dropped_queue_full),
            dropped_expired: StringNumber(value.dropped_expired),
        }
    }
}

/// Roasted-account logon counts, cumulative since engine start.
///
/// Eviction counts cover entries forgotten because of a limit on their number,
/// excluding expired entries.
#[derive(SimpleObject)]
struct RoastedAccountLogonStatus {
    /// Addresses accounts log on from, forgotten.
    addresses_evicted: StringNumber<u64>,
    /// State kept per account apart from its addresses, forgotten.
    account_marks_evicted: StringNumber<u64>,
    /// Details kept of a new address, forgotten.
    address_details_evicted: StringNumber<u64>,
    /// Addresses already dealt with and no longer among an account's addresses, forgotten.
    settled_addresses_evicted: StringNumber<u64>,
    /// Accounts whose tickets were requested, forgotten.
    watched_accounts_evicted: StringNumber<u64>,
    /// Requesters of a watched account's ticket, forgotten.
    ticket_requesters_evicted: StringNumber<u64>,
    /// Logon records not used because no host name told whether the account is local.
    logons_without_host_name: StringNumber<u64>,
    /// Detections dropped because too many were waiting.
    dropped_queue_full: StringNumber<u64>,
    /// Detections dropped because they waited too long.
    dropped_expired: StringNumber<u64>,
}

impl From<protocol::RoastedAccountLogonStatus> for RoastedAccountLogonStatus {
    fn from(value: protocol::RoastedAccountLogonStatus) -> Self {
        Self {
            addresses_evicted: StringNumber(value.addresses_evicted),
            account_marks_evicted: StringNumber(value.account_marks_evicted),
            address_details_evicted: StringNumber(value.address_details_evicted),
            settled_addresses_evicted: StringNumber(value.settled_addresses_evicted),
            watched_accounts_evicted: StringNumber(value.watched_accounts_evicted),
            ticket_requesters_evicted: StringNumber(value.ticket_requesters_evicted),
            logons_without_host_name: StringNumber(value.logons_without_host_name),
            dropped_queue_full: StringNumber(value.dropped_queue_full),
            dropped_expired: StringNumber(value.dropped_expired),
        }
    }
}

/// The kind of records a queue of an engine holds.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::DroppedRecordOrigin")]
enum DroppedRecordOrigin {
    /// Records from endpoints.
    Host,
    /// Records from network sensors.
    Network,
}

/// The records one queue of an engine dropped because it was full.
#[derive(SimpleObject)]
struct DroppedRecords {
    /// Which records the queue holds.
    origin: DroppedRecordOrigin,
    /// The queue's name: the detection model that reads it or, for a queue
    /// that holds one protocol's network records, the protocol.
    queue: String,
    /// The total number of records dropped since the engine started. A
    /// smaller value than before means that the engine was restarted.
    count: StringNumber<u64>,
    /// When the last record was dropped.
    last_dropped_at: Timestamp,
}

impl From<protocol::DroppedRecords> for DroppedRecords {
    fn from(value: protocol::DroppedRecords) -> Self {
        Self {
            origin: value.origin.into(),
            queue: value.queue,
            count: StringNumber(value.count),
            last_dropped_at: dai::timestamp(value.last_dropped_at),
        }
    }
}

/// The script content that endpoints sent only in part or not at all, as
/// totals since the engine started. A smaller value than before means that
/// the engine was restarted.
#[derive(SimpleObject)]
struct ScriptContentStatus {
    /// The records sent as `rate_limited`, with the start of the text at most.
    rate_limited: StringNumber<u64>,
    /// The scans that `suppressed` records stand for, without content. Some
    /// can be of content that was sent before or that the policy leaves out.
    suppressed: StringNumber<u64>,
    /// The scans the endpoints' AMSI providers reported as dropped. It may be
    /// inaccurate.
    provider_dropped: StringNumber<u64>,
    /// The `full` records whose text was cut at its size limit.
    cut_text: StringNumber<u64>,
    /// The `full` records whose binary content was cut at its size limit.
    /// This is normal for large files.
    cut_binary: StringNumber<u64>,
    /// The endpoints with the largest sums of `rateLimited`, `suppressed` and
    /// `cutText`, the largest first, in report order.
    endpoints: Vec<ScriptContentEndpoint>,
}

/// An endpoint that sent script content only in part or not at all.
#[derive(SimpleObject)]
struct ScriptContentEndpoint {
    /// The endpoint id, a hyphenated UUID.
    endpoint_id: ID,
    /// The sum of the endpoint's `rateLimited`, `suppressed` and `cutText`
    /// counts since the engine started. A smaller value than before means
    /// that the engine was restarted.
    count: StringNumber<u64>,
}

impl From<protocol::ScriptContentStatus> for ScriptContentStatus {
    fn from(value: protocol::ScriptContentStatus) -> Self {
        Self {
            rate_limited: StringNumber(value.rate_limited),
            suppressed: StringNumber(value.suppressed),
            provider_dropped: StringNumber(value.provider_dropped),
            cut_text: StringNumber(value.cut_text),
            cut_binary: StringNumber(value.cut_binary),
            endpoints: value
                .endpoints
                .into_iter()
                .map(|(id, count)| ScriptContentEndpoint {
                    endpoint_id: ID(id.hyphenated().to_string()),
                    count: StringNumber(count),
                })
                .collect(),
        }
    }
}

/// The number of detection events of one model and one rule or indicator,
/// from one origin, that an engine cut in one window.
#[derive(SimpleObject)]
struct SignatureTruncatedCount {
    /// The model whose detection events were cut.
    detection_model: DetectionModel,
    /// The rule or normalized indicator the cut detection events matched.
    key: TruncationKey,
    /// Where the cut detection events came from.
    origin: TruncationOrigin,
    /// The start of the window, in nanoseconds since the Unix epoch, UTC.
    window_start: StringNumber<i64>,
    /// The number of detection events cut.
    count: StringNumber<u64>,
}

impl From<protocol::TruncatedCount> for SignatureTruncatedCount {
    fn from(value: protocol::TruncatedCount) -> Self {
        Self {
            detection_model: value.detection_model.into(),
            key: value.key.into(),
            origin: value.origin.into(),
            window_start: StringNumber(value.window_start),
            count: StringNumber(value.count),
        }
    }
}

/// A network record's originator address.
#[derive(SimpleObject)]
struct AddrTruncationOrigin {
    /// The address, as text.
    addr: String,
}

/// A host record's endpoint id.
#[derive(SimpleObject)]
struct EndpointTruncationOrigin {
    /// The endpoint id, a hyphenated UUID.
    endpoint_id: String,
}

/// The sensor name of a record with neither an originator address nor an
/// endpoint id.
#[derive(SimpleObject)]
struct SensorTruncationOrigin {
    /// The sensor name.
    sensor: String,
}

/// Where the detection events a truncated count counts came from.
#[derive(Union)]
enum TruncationOrigin {
    Addr(AddrTruncationOrigin),
    Endpoint(EndpointTruncationOrigin),
    Sensor(SensorTruncationOrigin),
}

impl From<protocol::TruncationOrigin> for TruncationOrigin {
    fn from(value: protocol::TruncationOrigin) -> Self {
        // No wildcard arm: an origin added to review-protocol must be mapped.
        match value {
            protocol::TruncationOrigin::Addr(addr) => Self::Addr(AddrTruncationOrigin {
                addr: addr.to_string(),
            }),
            protocol::TruncationOrigin::Endpoint(id) => Self::Endpoint(EndpointTruncationOrigin {
                endpoint_id: id.hyphenated().to_string(),
            }),
            protocol::TruncationOrigin::Sensor(sensor) => {
                Self::Sensor(SensorTruncationOrigin { sensor })
            }
        }
    }
}

/// A rule, by its source and id.
#[derive(SimpleObject)]
struct RuleTruncationKey {
    source: SignatureSource,
    rule_id: String,
}

/// A normalized indicator, by its list, kind and value together: the same
/// text in two kinds is two keys.
#[derive(SimpleObject)]
struct IndicatorTruncationKey {
    list_id: ID,
    indicator_kind: IndicatorKind,
    /// The normalized list value.
    indicator: String,
}

/// The rule or indicator whose detection events were cut.
#[derive(Union)]
enum TruncationKey {
    Rule(RuleTruncationKey),
    Indicator(IndicatorTruncationKey),
}

impl From<protocol::TruncationKey> for TruncationKey {
    fn from(value: protocol::TruncationKey) -> Self {
        match value {
            protocol::TruncationKey::Rule { source, rule_id } => Self::Rule(RuleTruncationKey {
                source: source.into(),
                rule_id,
            }),
            protocol::TruncationKey::Indicator {
                list_id,
                indicator_kind,
                indicator,
            } => Self::Indicator(IndicatorTruncationKey {
                list_id: ID(list_id),
                indicator_kind: indicator_kind.into(),
                indicator,
            }),
        }
    }
}

/// The detection events of one model and one rule or indicator that the
/// engines cut on one UTC date.
#[derive(SimpleObject)]
struct SignatureTruncationDailySum {
    detection_model: DetectionModel,
    key: TruncationKey,
    count: StringNumber<u64>,
}

struct SignatureStatusOverview {
    reports: Vec<SignatureEngineStatus>,
}

#[Object]
impl SignatureStatusOverview {
    async fn reports(&self) -> &[SignatureEngineStatus] {
        &self.reports
    }

    /// The counts stored for the caller's customers on this UTC date, added
    /// up per model and rule or indicator, regardless of the nodes' current
    /// customers. A caller without a customer limit gets all customers' sums;
    /// a caller with an empty customer list gets none.
    async fn truncation_daily_sums(
        &self,
        ctx: &Context<'_>,
        date: String,
    ) -> Result<Vec<SignatureTruncationDailySum>> {
        // Jiff also accepts compact dates; the API accepts only YYYY-MM-DD.
        if date.len() != 10
            || !date.bytes().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            })
        {
            return Err("invalid date; expected YYYY-MM-DD".into());
        }
        let date: jiff::civil::Date = date.parse()?;
        let customers = customer_access::users_customers(ctx)?;
        Ok(get_store(ctx)?
            .signature_truncation_daily(date, customers.as_deref())
            .map_store_failure("cannot read signature truncation daily sums")?
            .into_iter()
            .map(|row| SignatureTruncationDailySum {
                detection_model: row.detection_model.into(),
                key: row.key.into(),
                count: StringNumber(row.count),
            })
            .collect())
    }
}

#[derive(Default)]
pub(super) struct SignatureQuery;

#[Object]
impl SignatureQuery {
    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn signature_sources(&self, ctx: &Context<'_>) -> Result<Vec<SignatureSourceState>> {
        let store = get_store(ctx)?;
        SOURCES
            .into_iter()
            .map(|source| {
                let row = store
                    .signature_source(source)
                    .map_store_failure("cannot read signature source")?;
                Ok(SignatureSourceState {
                    source: source.into(),
                    enabled: row.enabled,
                    applied: row
                        .applied
                        .map(|id| named_version(&store, id))
                        .transpose()?,
                    staged: row.staged.map(|id| named_version(&store, id)).transpose()?,
                    kept: row
                        .kept
                        .into_iter()
                        .map(|id| named_version(&store, id))
                        .collect::<Result<_>>()?,
                    versions: store
                        .signature_versions_of_source(source)
                        .map_store_failure("cannot read signature source versions")?
                        .into_iter()
                        .rev()
                        .map(Into::into)
                        .collect(),
                    last_reconversion: row.last_reconversion.map(Into::into),
                })
            })
            .collect()
    }

    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn signature_source_version(
        &self,
        ctx: &Context<'_>,
        id: ID,
    ) -> Result<Option<SignatureSourceVersion>> {
        Ok(get_store(ctx)?
            .signature_version(version_id(&id)?)
            .map_store_failure("cannot read signature version")?
            .map(Into::into))
    }

    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn signature_rules(
        &self,
        ctx: &Context<'_>,
        filter: Option<SignatureRuleFilterInput>,
        #[graphql(default_with = "Some(0)")] offset: Option<i32>,
        #[graphql(default_with = "Some(DEFAULT_RULE_PAGE_SIZE)")] limit: Option<i32>,
    ) -> Result<SignatureRuleList> {
        let offset = offset.unwrap_or(0);
        let limit = limit.unwrap_or(DEFAULT_RULE_PAGE_SIZE);
        if offset < 0 || !(1..=MAX_RULE_PAGE_SIZE).contains(&limit) {
            return Err("invalid signature rule pagination".into());
        }
        let filter = filter.map_or_else(SignatureRuleFilter::default, Into::into);
        let page = ctx
            .data::<SharedAgentManager>()?
            .signature_rules(&filter, usize::try_from(offset)?, usize::try_from(limit)?)
            .await?;
        let overrides = get_store(ctx)?
            .signature_disabled_rules()
            .map_store_failure("cannot read disabled signature rules")?;
        let disabled: HashSet<_> = overrides
            .iter()
            .map(|(source, id)| (*source, id.as_str()))
            .collect();
        let rules = page
            .rules
            .into_iter()
            .map(|rule| {
                let disabled = disabled.contains(&(rule.source, rule.rule_id.as_str()));
                SignatureRule {
                    source: rule.source.into(),
                    detection_model: rule.detection_model.into(),
                    rule_id: rule.rule_id,
                    title: rule.title,
                    classification: rule.classification,
                    severity: rule.severity,
                    disabled,
                }
            })
            .collect();
        Ok(SignatureRuleList {
            rules,
            total_count: StringNumber(page.total_count),
        })
    }

    #[graphql(
        guard = "RoleGuard::new(Role::SystemAdministrator).or(RoleGuard::new(Role::SecurityAdministrator))"
    )]
    async fn signature_status(&self, ctx: &Context<'_>) -> Result<SignatureStatusOverview> {
        let customers = customer_access::users_customers(ctx)?;
        let store = get_store(ctx)?;
        let mut reports = Vec::new();
        for (instance, status) in store
            .signature_statuses()
            .map_store_failure("cannot read signature statuses")?
        {
            if customers.is_some() {
                let node = store
                    .node_map()
                    .get_by_id(instance.node_id)
                    .map_store_failure("cannot read a node")?;
                if !node.is_some_and(|(node, _, _)| {
                    customer_access::can_access_node(customers.as_deref(), &node)
                }) {
                    continue;
                }
            }
            reports.push(SignatureEngineStatus {
                node_id: ID(instance.node_id.to_string()),
                agent_key: instance.agent_key,
                received_at: status.received_at.into(),
                loaded: status.report.loaded.into_iter().map(Into::into).collect(),
                indicator_lists: status
                    .report
                    .indicator_lists
                    .into_iter()
                    .map(Into::into)
                    .collect(),
                os_gated_skipped: status
                    .report
                    .os_gated_skipped
                    .into_iter()
                    .map(|(kind, count)| OsGatedSkipCount {
                        raw_event_kind: kind.into(),
                        count: StringNumber(count),
                    })
                    .collect(),
                home_net_fallback: status.report.home_net_fallback,
                truncated: status
                    .report
                    .truncated
                    .into_iter()
                    .map(Into::into)
                    .collect(),
                truncated_overflow: StringNumber(status.report.truncated_overflow),
                applied_revision: status.report.applied_revision.map(StringNumber),
                kerberoasting: status.report.kerberoasting.map(Into::into),
                listed_address_logon: status.report.listed_address_logon.map(Into::into),
                roasted_account_logon: status.report.roasted_account_logon.map(Into::into),
                dropped_records: status
                    .report
                    .dropped_records
                    .into_iter()
                    .map(Into::into)
                    .collect(),
                script_content: status.report.script_content.map(Into::into),
                yara: status.report.yara.map(Into::into),
            });
        }
        Ok(SignatureStatusOverview { reports })
    }
}

fn version_id(id: &ID) -> Result<u64> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid signature version ID".into());
    }
    Ok(id.parse()?)
}

// Result::map_err adapters take ownership of their errors.
#[allow(clippy::needless_pass_by_value)]
fn store_error(error: anyhow::Error, operation: &'static str) -> async_graphql::Error {
    if let Some(refused) = error.downcast_ref::<crate::backend::BackendMutationRefusal>() {
        return async_graphql::Error::new(refused.to_string());
    }
    match error.downcast_ref::<database::SignatureError>() {
        Some(database::SignatureError::UnknownVersion { version_id }) => {
            async_graphql::Error::new(error.to_string()).extend_with(|_, extensions| {
                extensions.set("code", "UNKNOWN_SIGNATURE_VERSION");
                extensions.set("versionId", version_id.to_string());
            })
        }
        Some(database::SignatureError::InvalidState { version_id, state }) => {
            async_graphql::Error::new(error.to_string()).extend_with(|_, extensions| {
                extensions.set("code", "INVALID_SIGNATURE_VERSION_STATE");
                extensions.set("versionId", version_id.to_string());
                extensions.set(
                    "state",
                    async_graphql::Value::from(SignatureSourceVersionState::from(*state)),
                );
            })
        }
        _ => crate::graphql::store_failure::store_failure(operation, &error),
    }
}

async fn apply_signature_mutation(
    ctx: &Context<'_>,
    mutation: SignatureSnapshotMutation<'_>,
) -> Result<bool> {
    let manager = ctx.data::<SharedAgentManager>()?;
    let changed = manager
        .apply_signature_mutation(mutation)
        .await
        .map_err(|error| store_error(error, "cannot apply a signature mutation"))?;
    if changed && let Err(error) = manager.send_signature_rules(&[]).await {
        warn!("cannot send signature rule sets: {error:#}");
    }
    Ok(changed)
}

/// Turns the agentic attack source on or off through its own hook, which
/// also changes `agentic_attack_indicators`, and requests both deliveries
/// after a change.
///
/// Both deliveries are attempted even if one fails; a failure is logged and
/// does not fail the committed change.
async fn set_agentic_attack_source_enabled(ctx: &Context<'_>, enabled: bool) -> Result<bool> {
    let manager = ctx.data::<SharedAgentManager>()?;
    let changed = manager
        .set_agentic_attack_source_enabled(enabled)
        .await
        .map_err(indicator_list::mutation_error)?;
    if changed {
        if let Err(error) = manager.send_signature_rules(&[]).await {
            warn!("cannot send signature rule sets: {error:#}");
        }
        if let Err(error) = manager.send_indicator_lists(&[]).await {
            warn!("cannot send indicator lists: {error:#}");
        }
    }
    Ok(changed)
}

#[derive(Default)]
pub(super) struct SignatureMutation;

#[Object]
impl SignatureMutation {
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn apply_signature_source_version(&self, ctx: &Context<'_>, id: ID) -> Result<ID> {
        let version_id = version_id(&id)?;
        apply_signature_mutation(
            ctx,
            SignatureSnapshotMutation::ApplySourceVersion { version_id },
        )
        .await?;
        Ok(ID(version_id.to_string()))
    }

    /// Discards a signature source version in `STAGED` or `CONVERTING`, returning its ID.
    ///
    /// Discarding a `CONVERTING` version leaves the staged version of its source unchanged.
    ///
    /// # Errors
    ///
    /// Refuses a version in another state with `INVALID_SIGNATURE_VERSION_STATE`
    /// and a missing version with `UNKNOWN_SIGNATURE_VERSION`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn discard_signature_source_version(&self, ctx: &Context<'_>, id: ID) -> Result<ID> {
        let version_id = version_id(&id)?;
        get_store(ctx)?
            .discard_signature_version(version_id)
            .map_err(|error| store_error(error, "cannot discard a signature version"))?;
        Ok(ID(version_id.to_string()))
    }

    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn set_signature_source_enabled(
        &self,
        ctx: &Context<'_>,
        source: SignatureSource,
        enabled: bool,
    ) -> Result<bool> {
        if source == SignatureSource::AgenticAttackDetections {
            return set_agentic_attack_source_enabled(ctx, enabled).await;
        }
        apply_signature_mutation(
            ctx,
            SignatureSnapshotMutation::SetSourceEnabled {
                source: source.into(),
                enabled,
            },
        )
        .await
    }

    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)")]
    async fn set_signature_rule_enabled(
        &self,
        ctx: &Context<'_>,
        source: SignatureSource,
        rule_id: String,
        enabled: bool,
        account: String,
    ) -> Result<bool> {
        let account = account.trim();
        if account.is_empty() || rule_id.is_empty() {
            return Err("account and ruleId must not be empty".into());
        }
        apply_signature_mutation(
            ctx,
            SignatureSnapshotMutation::SetRuleEnabled {
                source: source.into(),
                rule_id: &rule_id,
                enabled,
                account,
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests;
