//! Holds the committed schema artifact honest.
//!
//! `schema.graphql` is the output of `examples/schema_sdl.rs`, and this test
//! renders the same schema and compares it against the committed file.

use async_graphql::SDLExportOptions;
use review_web::graphql::{Mutation, Query, Schema, Subscription};

/// The committed artifact, read at compile time so a missing file is a build
/// failure rather than a test that silently passes.
const COMMITTED_SDL: &str = include_str!("../schema.graphql");

const REGENERATE: &str = "the GraphQL schema changed. If the change is deliberate, regenerate the \
                          committed artifact with:\n\n    cargo run --example schema_sdl > \
                          schema.graphql\n";

/// Renders the schema with the same export options as `examples/schema_sdl.rs`.
fn rendered_sdl() -> String {
    Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .finish()
    .sdl_with_options(SDLExportOptions::new().include_specified_by())
}

#[test]
fn committed_sdl_matches_rendered_schema() {
    // Compared with `assert!` rather than `assert_eq!`: the schema is well over
    // a hundred kilobytes, and printing both copies buries the one line that
    // says what to do about it.
    assert!(rendered_sdl() == COMMITTED_SDL, "{REGENERATE}");
}

/// FTP brute-force details expose the stored refused-login count as a string
/// number, independently of the distinct user names and their first-seen order.
#[test]
fn ftp_brute_force_detail_has_its_pinned_shape_and_descriptions() {
    let sdl = rendered_sdl();
    assert_eq!(
        definition(&sdl, "type FtpBruteForceDetail {"),
        concat!(
            "\n",
            "\trespPort: Int!\n",
            "\tproto: Int!\n",
            "\t\"\"\"\n",
            "\tThe distinct user names of the refused logins counted, in the order in which they were first seen. It can be shorter than `refusedLogins`: logins can name the same user, and a login without a user name, or beyond the engine's limit of names, is counted but not listed\n",
            "\t\"\"\"\n",
            "\tuserList: [String!]!\n",
            "\tisInternal: Boolean!\n",
            "\t\"\"\"\n",
            "\tThe number of logins that the server refused and that the detection counted\n",
            "\t\"\"\"\n",
            "\trefusedLogins: StringNumber!\n",
        ),
        "{REGENERATE}",
    );
}

/// DNS sections replace the flat answer and TTL fields without changing the other fields.
#[test]
fn dns_body_exposes_structured_sections_and_edns() {
    let sdl = rendered_sdl();
    for (header, expected) in [
        (
            "type DnsBody {",
            vec![
                "origAddr: String!",
                "origPort: Int!",
                "respAddr: String!",
                "respPort: Int!",
                "proto: Int!",
                "startTime: StringNumber!",
                "duration: StringNumber!",
                "origPkts: StringNumber!",
                "respPkts: StringNumber!",
                "origL2Bytes: StringNumber!",
                "respL2Bytes: StringNumber!",
                "query: String!",
                "transId: Int!",
                "rtt: StringNumber!",
                "qclass: Int!",
                "qtype: Int!",
                "rcode: Int!",
                "aaFlag: Boolean!",
                "tcFlag: Boolean!",
                "rdFlag: Boolean!",
                "raFlag: Boolean!",
                "adFlag: Boolean!",
                "cdFlag: Boolean!",
                "answers: [DnsResourceRecord!]!",
                "authorities: [DnsResourceRecord!]!",
                "additionals: [DnsResourceRecord!]!",
                "edns: DnsEdns",
                "inputPort: String!",
                "channelVlan: Int",
                "vlan: Int",
            ],
        ),
        (
            "type DnsResourceRecord {",
            vec![
                "name: String!",
                "rtype: Int!",
                "class: Int!",
                "ttl: StringNumber!",
                "data: String!",
            ],
        ),
        (
            "type DnsEdns {",
            vec![
                "udpPayloadSize: Int!",
                "extendedRcode: Int!",
                "version: Int!",
                "dnssecOk: Boolean!",
                "options: [DnsEdnsOption!]!",
            ],
        ),
        ("type DnsEdnsOption {", vec!["code: Int!", "data: [Int!]!"]),
    ] {
        let mut in_description = false;
        let fields: Vec<_> = definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| {
                if *line == "\"\"\"" {
                    in_description = !in_description;
                    false
                } else {
                    !in_description && !line.is_empty()
                }
            })
            .collect();
        assert_eq!(fields, expected, "{header}: {REGENERATE}");
    }
}

/// The part number and the omitted-entry counts come after the other protocol
/// fields of each body and before `inputPort`, each with a description.
#[test]
fn network_bodies_describe_their_part_and_omitted_entries() {
    let sdl = rendered_sdl();
    for (body, previous, added) in [
        ("Ftp", "commands", &["part"][..]),
        ("Nfs", "writeFiles", &["part"]),
        ("DceRpc", "request", &["omittedContexts", "omittedRequests"]),
        ("Ldap", "times", &["omittedOperations"]),
        ("Mqtt", "subackReason", &["omittedSubscriptions"]),
        ("Http", "fileSha256", &["omittedFiles"]),
    ] {
        let mut in_description = false;
        let mut described = false;
        let mut fields = Vec::new();
        for line in definition(&sdl, &format!("type {body}Body {{"))
            .lines()
            .map(str::trim)
        {
            if line == "\"\"\"" {
                in_description = !in_description;
                described = true;
            } else if !in_description && let Some((name, kind)) = line.split_once(": ") {
                fields.push((name, kind, described));
                described = false;
            }
        }
        let first = fields
            .iter()
            .position(|(name, ..)| *name == previous)
            .unwrap()
            + 1;
        let (new, rest) = fields[first..].split_at(added.len());
        let expected: Vec<_> = added
            .iter()
            .map(|name| (*name, "StringNumber!", true))
            .collect();
        assert_eq!(new, expected, "{body}: {REGENERATE}");
        assert_eq!(
            rest[0].0,
            if body == "DceRpc" {
                "pipe"
            } else {
                "inputPort"
            },
            "{body}: {REGENERATE}"
        );
    }
}

/// The retired process list has no query or object left in the schema.
#[test]
fn schema_has_no_process_list() {
    let sdl = rendered_sdl();
    assert!(!sdl.contains("processList"), "{REGENERATE}");
    assert!(!sdl.contains("type Process {"), "{REGENERATE}");
}

/// The customer, allow/block network and network tag APIs have no operation,
/// type, event field, filter field or network field left in the schema. The
/// filter's `customers` is not theirs: it lists the ids of the customers whose
/// events to select.
#[test]
fn schema_has_no_customer_allow_block_or_network_tag_api() {
    let sdl = rendered_sdl();
    for removed in [
        "type Customer {",
        "customerList",
        "insertCustomer",
        "updateCustomer",
        "removeCustomers",
        "origCustomer",
        "respCustomer",
        "AllowNetwork",
        "BlockNetwork",
        "allowNetworkList",
        "blockNetworkList",
        "networkTagList",
        "insertNetworkTag",
        "removeNetworkTag",
        "updateNetworkTag",
    ] {
        assert!(!sdl.contains(removed), "{removed}: {REGENERATE}");
    }

    let header = "input EventListFilterInput {";
    let filter = definition(&sdl, header);
    assert!(
        filter.contains("\tcustomers: [ID!]\n"),
        "{header}: {REGENERATE}"
    );
    assert!(!filter.contains("networkTags"), "{header}: {REGENERATE}");

    for header in ["type Network {", "input NetworkUpdateInput {"] {
        assert!(
            !definition(&sdl, header).contains("tagIds"),
            "{header}: {REGENERATE}"
        );
    }
    let insert_network = sdl
        .lines()
        .find(|line| line.contains("insertNetwork("))
        .expect("the schema defines insertNetwork");
    assert!(!insert_network.contains("tagIds"), "{REGENERATE}");
}

/// The data-source API has no operation, type or model field left in the
/// schema.
#[test]
fn schema_has_no_data_source_api() {
    let sdl = rendered_sdl();
    for removed in [
        "dataSourceList",
        "insertDataSource",
        "updateDataSource",
        "removeDataSource",
        "type DataSource {",
        "DataSourceConnection",
        "DataSourceEdge",
        "DataSourceInsertInput",
        "DataSourceUpdateInput",
        "DataSourceTotalCount",
        "enum DataType {",
    ] {
        assert!(!sdl.contains(removed), "{removed}: {REGENERATE}");
    }
    assert!(
        !definition(&sdl, "type ModelDigest {").contains("dataSource"),
        "{REGENERATE}"
    );
}

/// A time series generation policy has a state instead of `immutable`, and
/// no input takes `immutable`.
#[test]
fn time_series_generation_policies_have_no_immutable_api() {
    let sdl = rendered_sdl();
    for header in [
        "type TimeSeriesGenerationPolicy {",
        "input TimeSeriesGenerationPolicyInput {",
    ] {
        assert!(
            !definition(&sdl, header).contains("immutable"),
            "{header}: {REGENERATE}"
        );
    }
    let insert = sdl
        .lines()
        .find(|line| {
            line.trim_start()
                .starts_with("insertTimeSeriesGenerationPolicy(")
        })
        .expect("the schema defines insertTimeSeriesGenerationPolicy");
    assert!(!insert.contains("immutable"), "{REGENERATE}");
    assert!(insert.contains("customerId: ID!"), "{REGENERATE}");
    assert!(
        definition(&sdl, "type TimeSeriesGenerationPolicy {")
            .contains("state: TimeSeriesGenerationPolicyState!"),
        "{REGENERATE}"
    );
}

/// The time series generation policy API has its new names and fields, and a
/// policy made from a type is inserted by its own mutation.
#[test]
fn time_series_generation_policies_have_the_spec_fields() {
    let sdl = rendered_sdl();
    let policy = definition(&sdl, "type TimeSeriesGenerationPolicy {");
    for field in [
        "rawEventKind: RawEventKind!",
        "measure: Measure!",
        "groupBy: EndpointRole\n",
        "groupByUnit: GroupByUnit!",
        "counterpartScope: CounterpartScope!",
        "slotSize: SlotSize!",
        "windowSize: WindowSize!",
        "utcOffset: Int!",
        "srcIp: String",
        "dstIp: String",
        "sensors: [String!]!",
        "timeSeriesType: TimeSeriesTypeRef\n",
        "customerId: ID!",
        "site: String!",
    ] {
        assert!(policy.contains(field), "{field}: {REGENERATE}");
    }
    let input = definition(&sdl, "input TimeSeriesGenerationPolicyInput {");
    assert!(input.contains("sensors: [String!]!"), "{REGENERATE}");
    assert!(input.contains("site: String\n"), "{REGENERATE}");
    let insert = sdl
        .lines()
        .find(|line| {
            line.trim_start()
                .starts_with("insertTimeSeriesGenerationPolicy(")
        })
        .expect("the schema defines insertTimeSeriesGenerationPolicy");
    for text in [input, insert] {
        assert!(!text.contains("timeSeriesType"), "{REGENERATE}");
    }
    for removed in ["kind", "interval", "period", "offset", "node", "column"] {
        for text in [policy, input] {
            assert!(
                !text.contains(&format!("\n\t{removed}:")),
                "{removed}: {REGENERATE}"
            );
        }
    }
    let from_type = sdl
        .split_once("insertTimeSeriesGenerationPolicyFromType(")
        .expect("the schema defines insertTimeSeriesGenerationPolicyFromType")
        .1
        .split_once("): ID!")
        .expect("the insert returns an ID")
        .0;
    // Argument descriptions put the signature on several lines. Compare
    // its arguments after removing those descriptions and whitespace.
    let mut in_description = false;
    let from_type: String = from_type
        .lines()
        .filter(|line| {
            if line.trim() == "\"\"\"" {
                in_description = !in_description;
                false
            } else {
                !in_description
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let from_type = from_type.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        from_type,
        "customerId: ID!, name: String!, timeSeriesType: TimeSeriesTypeRefInput!, \
         site: String, sensors: [String!]!, utcOffset: Int!",
        "{REGENERATE}"
    );
}

/// The enums of a time series generation policy have their values, and the
/// enums they replaced are gone.
#[test]
fn time_series_generation_policy_enums_have_their_values() {
    let sdl = rendered_sdl();
    for removed in ["enum Kind {", "enum Interval {", "enum Period {"] {
        assert!(!sdl.contains(removed), "{removed}: {REGENERATE}");
    }
    for (header, values) in [
        (
            "enum SlotSize {",
            &[
                "FIVE_MINUTES",
                "TEN_MINUTES",
                "FIFTEEN_MINUTES",
                "THIRTY_MINUTES",
                "ONE_HOUR",
            ][..],
        ),
        (
            "enum WindowSize {",
            &["SIX_HOURS", "TWELVE_HOURS", "ONE_DAY"][..],
        ),
        ("enum GroupByUnit {", &["IP", "OWNED_NETWORK"][..]),
        (
            "enum CounterpartScope {",
            &["ANY", "INTERNAL", "EXTERNAL"][..],
        ),
        (
            "enum Measure {",
            &[
                "COUNT",
                "SUM_DURATION",
                "SUM_ORIG_BYTES",
                "SUM_RESP_BYTES",
                "SUM_ORIG_PKTS",
                "SUM_RESP_PKTS",
            ][..],
        ),
    ] {
        let found: Vec<_> = definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('"'))
            .map(ToString::to_string)
            .collect();
        let found: Vec<&str> = found
            .iter()
            .map(String::as_str)
            .filter(|line| values.contains(line))
            .collect();
        assert_eq!(found, values, "{header}: {REGENERATE}");
    }
}

/// Category counts preserve the nullable uncategorized bucket without making
/// the count at the corresponding index nullable.
#[test]
fn category_counter_keeps_nullable_values_and_non_null_counts() {
    let sdl = rendered_sdl();
    let counter = definition(&sdl, "type U8EventCounter {");

    assert!(counter.contains("\n\tvalues: [Int]!\n"), "{REGENERATE}");
    assert!(counter.contains("\n\tcounts: [Int!]!\n"), "{REGENERATE}");
}

/// Neither `DeliveryMode` nor `BootstrapMaterial` may reach GraphQL.
///
/// `BootstrapMaterial` carries `wrapped_secret_id`, a live single-use
/// credential, and no resolver in this repository calls `register`, so neither
/// type has a caller on this side of the API. Putting either in the schema
/// would put the credential in browser memory for nobody.
#[test]
fn schema_names_no_enrollment_type() {
    let sdl = rendered_sdl();
    assert!(!sdl.contains("DeliveryMode"), "{REGENERATE}");
    assert!(!sdl.contains("BootstrapMaterial"), "{REGENERATE}");
}

/// Every time in the schema is the one `DateTime` scalar, which has no
/// description and names RFC 3339 as its specification; no offset-free time
/// scalar is left.
#[tokio::test]
async fn every_time_is_the_rfc3339_datetime_scalar() {
    let sdl = rendered_sdl();
    assert!(!sdl.contains("NaiveDateTime"), "{REGENERATE}");
    assert!(
        sdl.contains(
            "\nscalar DateTime @specifiedBy(url: \"https://datatracker.ietf.org/doc/html/rfc3339\")\n"
        ),
        "{REGENERATE}"
    );

    let response = Schema::build(
        Query::default(),
        Mutation::default(),
        Subscription::default(),
    )
    .finish()
    .execute(r#"{ __type(name: "DateTime") { kind description specifiedByURL } }"#)
    .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response
            .data
            .into_json()
            .expect("introspection data is JSON"),
        serde_json::json!({
            "__type": {
                "kind": "SCALAR",
                "description": null,
                "specifiedByURL": "https://datatracker.ietf.org/doc/html/rfc3339",
            }
        })
    );
}

/// Returns the body of the named type or enum in `sdl`.
///
/// # Panics
///
/// Panics if the schema holds no such definition, which is itself the failure
/// the assertions below are looking for.
fn definition<'a>(sdl: &'a str, header: &str) -> &'a str {
    let start = sdl
        .find(header)
        .unwrap_or_else(|| panic!("the schema defines no {header}"));
    let body = &sdl[start + header.len()..];
    let end = body
        .find("\n}")
        .unwrap_or_else(|| panic!("the {header} definition is unterminated"));
    // Inclusive of the newline that closes the last field, so that a field
    // written last is matched the same way as one written above it.
    &body[..=end]
}

/// The install-state fields carry the nullability the read contract promises,
/// and `instance` crosses as a `StringNumber`.
///
/// The committed artifact above already pins the whole schema, but it pins it
/// as one opaque blob: a regeneration accepts whatever the code renders. These
/// name the signatures that are the contract, so a change to one fails as
/// itself rather than as a diff someone has to read.
#[test]
fn the_install_state_fields_keep_their_signatures() {
    let sdl = rendered_sdl();

    // The two snapshot types are here beside the keyed ones because
    // `nodeStatusList` renders those instead, and the install state has to be
    // readable on the status path as well as on the list path.
    for header in [
        "type Agent {",
        "type ExternalService {",
        "type AgentSnapshot {",
        "type ExternalServiceSnapshot {",
    ] {
        let definition = definition(&sdl, header);
        assert!(
            definition.contains("\n\tinstance: StringNumber\n"),
            "{header}"
        );
        assert!(!definition.contains("instance: Int"), "{header}");
        assert!(
            definition.contains("\n\tinstalledVersion: String\n"),
            "{header}"
        );
        assert!(
            definition.contains("\n\tinstalledCommit: String\n"),
            "{header}"
        );
        assert!(
            definition.contains("\n\tlifecycle: Lifecycle\n"),
            "{header}"
        );
        assert!(
            definition.contains("\n\tupdateAvailable: Boolean!\n"),
            "{header}"
        );
        assert!(
            definition.contains("\n\tupdateCheckFailed: Boolean!\n"),
            "{header}"
        );
        assert!(
            definition.contains("\n\tinstalledBuildWithdrawn: Boolean!\n"),
            "{header}"
        );
        assert!(
            definition.contains("\n\twithdrawalCheckFailed: Boolean!\n"),
            "{header}"
        );
    }

    // `boundAddrs` is on the external service alone: the agent modules bind
    // nothing, and a field that is always empty is one a client has to be told
    // to ignore.
    assert!(definition(&sdl, "type ExternalService {").contains("\n\tboundAddrs: [BoundAddr!]!\n"));
    assert!(
        definition(&sdl, "type ExternalServiceSnapshot {")
            .contains("\n\tboundAddrs: [BoundAddr!]!\n")
    );
    assert!(!definition(&sdl, "type Agent {").contains("boundAddrs"));
    assert!(!definition(&sdl, "type AgentSnapshot {").contains("boundAddrs"));

    let bound_addr = definition(&sdl, "type BoundAddr {");
    assert!(bound_addr.contains("\n\tkey: String!\n"));
    assert!(bound_addr.contains("\n\taddr: String!\n"));

    let core_component = definition(&sdl, "type CoreComponent {");
    assert!(core_component.contains("\n\tcomponent: String!\n"));
    assert!(core_component.contains("\n\thost: String!\n"));
    assert!(core_component.contains("\n\tinstalledVersion: String\n"));
    assert!(core_component.contains("\n\tinstalledCommit: String\n"));
    // Non-null here, and nullable on the two types above: a core component is
    // package-managed by construction.
    assert!(core_component.contains("\n\tlifecycle: Lifecycle!\n"));
    assert!(core_component.contains("\n\tupdateAvailable: Boolean!\n"));
    assert!(core_component.contains("\n\tupdateCheckFailed: Boolean!\n"));
    assert!(core_component.contains("\n\tinstalledBuildWithdrawn: Boolean!\n"));
    assert!(core_component.contains("\n\twithdrawalCheckFailed: Boolean!\n"));
    assert!(core_component.contains("\n\tinstallerManaged: Boolean!\n"));

    assert!(sdl.contains("\n\tcoreComponentList: [CoreComponent!]!\n"));
}

/// The `Lifecycle` enum mirrors the stored one, `UNKNOWN` included and with no
/// eighth variant for the entry that has no package.
#[test]
fn the_lifecycle_enum_mirrors_the_stored_one() {
    let sdl = rendered_sdl();
    let variants: Vec<&str> = definition(&sdl, "enum Lifecycle {")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();

    assert_eq!(
        variants,
        vec![
            "NOT_INSTALLED",
            "INSTALLING",
            "RUNNING",
            "STOPPED",
            "FAILED",
            "REMOVING",
            "UNKNOWN",
        ]
    );
}

/// The update check has two fields and no third state.
///
/// An enum of `UP_TO_DATE | UPDATE_AVAILABLE | UNKNOWN` beside
/// `updateAvailable` would give one question two answers on the same type and
/// let clients branch on either.
///
/// The schema's unrelated `updateStatus` mutation, which edits a node's status
/// description, is why this looks at the types carrying the field rather than
/// at the whole document.
#[test]
fn the_schema_names_no_update_status_enum() {
    let sdl = rendered_sdl();
    assert!(!sdl.contains("enum UpdateStatus"), "{REGENERATE}");
    for header in [
        "type Agent {",
        "type ExternalService {",
        "type AgentSnapshot {",
        "type ExternalServiceSnapshot {",
        "type CoreComponent {",
    ] {
        assert!(
            !definition(&sdl, header).contains("updateStatus"),
            "{header}: {REGENERATE}"
        );
    }
}

/// The observed-state fields are read-only: no input type accepts one.
///
/// They are what a host reports, so a client that could submit one could
/// contradict the host. The check reads field lines rather than the whole
/// block, because an input's description may legitimately mention one of the
/// names in prose.
#[test]
fn no_input_type_accepts_an_observed_state_field() {
    const OBSERVED: [&str; 7] = [
        "instance",
        "installedVersion",
        "installedCommit",
        "lifecycle",
        "updateAvailable",
        "updateCheckFailed",
        "boundAddrs",
    ];

    let sdl = rendered_sdl();
    for block in sdl.split("\ninput ").skip(1) {
        let (name, body) = block
            .split_once(" {\n")
            .expect("an input definition opens with its name");
        let body = body.split_once("\n}").map_or(body, |(fields, _)| fields);
        for line in body.lines().map(str::trim) {
            let Some((field, _)) = line.split_once(':') else {
                continue;
            };
            assert!(
                !OBSERVED.contains(&field),
                "input {name} accepts the observed-state field {field}"
            );
        }
    }
}

/// The core-component registry is a top-level query and not a field of a node.
///
/// A core component is host-fixed infrastructure rather than a child of a node
/// record, and hanging it there would inherit the customer scoping a node read
/// carries.
#[test]
fn the_core_component_registry_is_not_reachable_through_a_node() {
    let sdl = rendered_sdl();
    let node = definition(&sdl, "type Node {");
    assert!(!node.contains("CoreComponent"), "{REGENERATE}");
    assert!(!node.contains("coreComponent"), "{REGENERATE}");
    let node_status = definition(&sdl, "type NodeStatus {");
    assert!(!node_status.contains("CoreComponent"), "{REGENERATE}");
}

/// The operation-attempt surface carries the names, nullability and scalars
/// its contract names.
///
/// The id is a `String!` and not an `ID!`, because the value is client-minted
/// and `ID` coerces an input integer to a string; `instance` is the
/// `StringNumber` this schema already uses for a `u32`; and the two timestamps
/// are the `DateTime` scalar the node read path already renders.
#[test]
fn the_operation_attempt_type_keeps_its_signature() {
    let sdl = rendered_sdl();

    let attempt = definition(&sdl, "type OperationAttempt {");
    for field in [
        "\n\tid: String!\n",
        "\n\taction: OperationAction!\n",
        "\n\tphase: OperationPhase!\n",
        "\n\toutcome: OperationOutcome\n",
        "\n\tfailureKind: OperationFailureKind\n",
        "\n\thost: String!\n",
        "\n\ttarget: String\n",
        "\n\tinstance: StringNumber\n",
        "\n\tresolvedVersion: String\n",
        "\n\tresolvedCommit: String\n",
        "\n\tcleanupOwed: OperationCleanupState\n",
        "\n\tstartedAt: DateTime!\n",
        "\n\texpiresAt: DateTime!\n",
    ] {
        assert!(attempt.contains(field), "{field}: {REGENERATE}");
    }
    assert!(!attempt.contains("id: ID!"), "{REGENERATE}");
    assert!(!attempt.contains("instance: Int"), "{REGENERATE}");
    // The record's internal bookkeeping stays off the wire.
    for field in [
        "installIntent",
        "packageDigest",
        "retryPolicy",
        "finalizedAt",
        "backupId",
        "preUpdateVersion",
    ] {
        assert!(!attempt.contains(field), "{field}: {REGENERATE}");
    }

    assert!(
        sdl.contains("\n\toperationAttempt(id: String!): OperationAttempt\n"),
        "{REGENERATE}"
    );
    assert!(
        sdl.contains(
            "\n\tinFlightInstalls(host: String!, target: String!): [OperationAttempt!]!\n"
        ),
        "{REGENERATE}"
    );
}

/// The five operation enums mirror the stored ones, one variant for one
/// variant, and none of them carries a fallback.
#[test]
fn the_operation_enums_mirror_the_stored_ones() {
    let sdl = rendered_sdl();

    for (header, expected) in [
        (
            "enum OperationAction {",
            vec!["INSTALL", "UPDATE", "REMOVE", "ONBOARD", "APPLY_CONFIG"],
        ),
        (
            "enum OperationPhase {",
            vec!["PENDING", "DISPATCHED", "AWAITING_REPORT", "COMPLETED"],
        ),
        (
            "enum OperationOutcome {",
            vec!["SUCCEEDED", "FAILED", "ROLLED_BACK", "CANCELLED"],
        ),
        (
            "enum OperationCleanupState {",
            vec!["PENDING_DEREGISTER", "PENDING_IDENTITY_TEARDOWN"],
        ),
        (
            "enum OperationFailureKind {",
            vec![
                "HOST_DISK_SPACE",
                "HOST_AGENT_UNSUPPORTED",
                "HOST_NOT_PREPARED",
                "UNMANAGED_INSTANCE",
                "SERVICE_FAILED",
                "NOT_APPLIED",
                "TRUST_ANCHOR_REFUSED",
                "BUILD_NOT_SERVABLE",
                "NO_CONFIRMATION",
                "OTHER",
                "PORT_IN_USE",
                "SERVICE_ACCOUNT_CONFLICT",
                "NAMESPACE_ROOT_UNEXPECTED",
                "MANAGED_SECRETS_LOST",
            ],
        ),
    ] {
        // A variant's description is a `"""` block of its own lines, which
        // names no variant.
        let mut in_description = false;
        let variants: Vec<&str> = definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| {
                if *line == "\"\"\"" {
                    in_description = !in_description;
                    return false;
                }
                !in_description && !line.is_empty()
            })
            .collect();
        assert_eq!(variants, expected, "{header}");
    }
}

/// The inline latest attempt is on the three entry types and the system log
/// collector, and on no other.
///
/// It is reachable only through read paths already guarded
/// `SystemAdministrator` or `SecurityAdministrator` — the system log
/// collector through `systemLogCollectorList`, for a System Administrator
/// alone — and hanging it on another type would be the way that stops being
/// true.
#[test]
fn the_inline_latest_attempt_is_on_the_entry_types_and_the_system_log_collector() {
    let sdl = rendered_sdl();

    for header in [
        "type Agent {",
        "type ExternalService {",
        "type CoreComponent {",
        "type SystemLogCollector {",
    ] {
        assert!(
            definition(&sdl, header).contains("\n\tlatestOperationAttempt: OperationAttempt\n"),
            "{header}: {REGENERATE}"
        );
    }
    assert_eq!(
        sdl.matches("\tlatestOperationAttempt: OperationAttempt\n")
            .count(),
        4,
        "{REGENERATE}"
    );
    // One word for one concept: no type spells it shorter.
    assert!(!sdl.contains("latestOperation:"), "{REGENERATE}");
    // No history query and no desired version comes with it.
    assert!(!sdl.contains("desiredVersion"), "{REGENERATE}");
    assert!(!sdl.contains("operationAttemptList"), "{REGENERATE}");
    assert!(!sdl.contains("operationAttemptHistory"), "{REGENERATE}");
}

/// Both time-series queries document the inclusive trend order range.
#[test]
fn trend_order_descriptions_include_zero() {
    let sdl = rendered_sdl();
    let query = definition(&sdl, "type Query {");
    for field in ["topTimeSeries(", "topTimeSeriesOfCluster("] {
        let arguments = query.split_once(field).unwrap().1;
        let order_description = arguments.split_once("trendiOrder:").unwrap().0;
        assert!(
            order_description.contains("from 0 to 20 inclusive"),
            "{field}: {REGENERATE}"
        );
    }
}

/// The deletion result query and types match the GraphQL API contract.
#[test]
fn customer_data_deletion_result_contract() {
    let sdl = rendered_sdl();
    assert!(
        definition(&sdl, "type Query {").contains(
            "\n\tcustomerDataDeletionResult(customerId: ID!): CustomerDataDeletionResult\n"
        )
    );
    for (header, fields) in [
        (
            "type CustomerDataDeletionResult {",
            vec![
                "customerId: ID!",
                "serviceResults: [CustomerDataDeletionServiceResult!]!",
            ],
        ),
        (
            "type CustomerDataDeletionServiceResult {",
            vec![
                "service: CustomerDataDeletionService!",
                "hostFqdns: [String!]!",
                "status: CustomerDataDeletionStatus!",
                "requestedAt: DateTime!",
                "completedAt: DateTime",
                "error: String",
            ],
        ),
        (
            "enum CustomerDataDeletionService {",
            vec![
                "REVIEW",
                "SENSOR",
                "SEMI_SUPERVISED",
                "DATA_STORE",
                "MODULE_REMOVAL",
            ],
        ),
        (
            "enum CustomerDataDeletionStatus {",
            vec!["IN_PROGRESS", "SUCCEEDED", "FAILED"],
        ),
    ] {
        let actual: Vec<_> = definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        assert_eq!(actual, fields, "{header}");
    }
}

/// Event filters take `detectionModels` as the `DetectionModel` enum, which
/// mirrors review-protocol's detection models, and
/// `eventCountsByDetectionModel` counts into the same enum, so a counted value
/// can be passed back as a filter.
#[test]
#[allow(clippy::too_many_lines)] // Pins every detection-model enum value together.
fn detection_models_cross_as_the_detection_model_enum() {
    let sdl = rendered_sdl();

    let header = "input EventListFilterInput {";
    let input = definition(&sdl, header);
    for field in [
        "\n\tdetectionModels: [DetectionModel!]\n",
        "\n\trawEventKinds: [RawEventKind!]\n",
        "\n\tscoreMin: Float\n",
        "\n\tscoreMax: Float\n",
    ] {
        assert!(input.contains(field), "{header} {field}: {REGENERATE}");
    }
    for removed in ["\n\tkinds:", "\n\tlevels:"] {
        assert!(!input.contains(removed), "{header} {removed}: {REGENERATE}");
    }

    let values = enum_values(&sdl, "DetectionModel");
    assert_eq!(
        values,
        [
            "WATCHLIST_MATCH",
            "CRYPTOCURRENCY_MINING_POOL",
            "LOCKY_RANSOMWARE",
            "SUSPICIOUS_TLS_TRAFFIC",
            "PORT_SCAN",
            "MULTI_HOST_PORT_SCAN",
            "EXTERNAL_DDOS",
            "RDP_BRUTE_FORCE",
            "FTP_BRUTE_FORCE",
            "REPEATED_HTTP_SESSIONS",
            "FTP_PLAIN_TEXT",
            "LDAP_PLAIN_TEXT",
            "NON_BROWSER",
            "TOR_EXIT_NODE",
            "DOMAIN_GENERATION_ALGORITHM",
            "DNS_COVERT_CHANNEL",
            "UNUSUAL_DESTINATION_PATTERN",
            "LABEL_DB_MATCH",
            "FAR_OUTLIER",
            "WINDOW_OUTLIER",
            "ET_SIGNATURE",
            "ET_POLICY_SIGNATURE",
            "SIGMA_SIGNATURE",
            "ARP_DHCP_MISMATCH",
            "ROGUE_DHCP_SERVER",
            "THREAT_FEED_MATCH",
            "AGENTIC_ATTACK_SIGNATURE",
            "AGENTIC_ATTACK_INDICATOR",
            "HOST_LOGON_BRUTE_FORCE",
            "PASSWORD_SPRAY",
            "DEFENDER_ALERT",
            "KERBEROASTING",
            "HOST_STATE_CHANGE",
            "ENDPOINT_TELEMETRY_GAP",
            "REPEATED_OUTLIER",
            "SOURCE_CONCENTRATED_OUTLIER",
            "CLUSTER_NOVELTY",
            "CLUSTER_INFLOW_SURGE",
            "ENDPOINT_VERDICT",
            "CUSTOMER_FIRST_SEEN_BINARY",
            "WINDOW_CLUSTER_NOVELTY",
            "WINDOW_CLUSTER_SHIFT",
            "TIME_OF_WEEK_DEVIATION",
            "TIME_SERIES_FIRST_SEEN",
            "SCENARIO_MATCH",
            "POLICY_SCENARIO_MATCH",
            "EMERGING_PATTERN",
            "PERIODIC_CONNECTIONS",
            "LARGE_OUTBOUND_TRANSFER",
            "NEW_DESTINATION_UPLOAD",
            "REMOTE_EXECUTION_FIRST_SEEN",
            "REMOTE_ADMIN_FIRST_SEEN",
            "REMOTE_ADMIN_FAN_OUT",
            "LISTED_ADDRESS_LOGON",
            "ROASTED_ACCOUNT_LOGON",
            "SNORT_SIGNATURE",
            "YARA_SIGNATURE",
            "NETWORK_PASSWORD_SPRAY",
            "NETWORK_PASSWORD_GUESSING",
            "ACCOUNT_ENUMERATION",
            "NETWORK_KERBEROASTING",
            "AS_REP_ROASTING",
            "ROGUE_IPV6_ROUTER",
            "IPV6_ADDRESS_CONFLICT",
            "REMOTE_FILE_ENCRYPTION",
            "CREDENTIAL_STORE_READ",
            "REVERSE_CONNECTION",
        ],
        "{REGENERATE}"
    );

    let counter = definition(&sdl, "type DetectionModelEventCounter {");
    assert!(
        counter.contains("\n\tvalues: [DetectionModel!]!\n"),
        "{REGENERATE}"
    );
    assert!(counter.contains("\n\tcounts: [Int!]!\n"), "{REGENERATE}");
    let query = definition(&sdl, "type Query {");
    assert!(
        query.contains(
            "\n\teventCountsByDetectionModel(filter: EventListFilterInput!, first: Int!): \
             DetectionModelEventCounter!\n"
        ),
        "{REGENERATE}"
    );
    assert!(
        query.contains(
            "\n\teventCountsByIpAddressPairAndDetectionModel(filter: EventListFilterInput!, \
             first: Int!): StringEventCounter!\n"
        ),
        "{REGENERATE}"
    );
    assert!(
        query.contains(
            "\n\tdetectionEventsByRawEventKeys(keys: [RawEventKeyInput!]!): \
             [[DetectionEvent!]!]!\n"
        ),
        "{REGENERATE}"
    );
}

/// The filter conditions on text state what they look at and what they leave
/// out, and the conditions that cannot work say that they are not supported.
#[test]
fn event_filter_describes_its_text_and_unsupported_conditions() {
    let sdl = rendered_sdl();
    let input = definition(&sdl, "input EventListFilterInput {");
    let description = |field: &str| {
        let (before, _) = input
            .split_once(&format!("\n\t{field}: ["))
            .unwrap_or_else(|| panic!("{field}: {REGENERATE}"));
        let before = before
            .strip_suffix("\"\"\"")
            .unwrap_or_else(|| panic!("{field} has no description: {REGENERATE}"));
        let (_, text) = before
            .rsplit_once("\"\"\"")
            .expect("a description opens with quotes");
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };

    for field in ["keywords", "hostnames", "userNames"] {
        let text = description(field);
        for rule in [
            "about a single raw event",
            "Case is ignored",
            "without trimming",
            "An event about a subject, such as a port scan, never matches.",
            "An empty list selects nothing, and an empty string matches nothing.",
            "must not offer them this condition",
        ] {
            assert!(text.contains(rule), "{field} {rule:?}: {text}");
        }
    }
    let keywords = description("keywords");
    for excluded in [
        "`uri`, `referer`, `password`, `cookie` and `body` of `HttpBody`",
        "`password` of `FtpBody`",
        "`argument` of `LdapBody`",
        "`commandLine` and `parentCommandLine` of `ProcessCreateBody`",
        "`details` of `RegistryValueSetBody`",
        "`contents` of `FileCreateStreamHashBody`",
        "`contentName` and `contentText` of `AmsiBody`",
        "`userDataXml` of `WindowsEventLogBody` and the `value` of each of its `eventData`",
        "the `value` of each log field",
        "Nor is `inputPort`",
        "`commandLine`, `args` and `parentCommandLine` of `MacosProcessExecBody`",
        "the `fields` of `MacosEventBody`",
    ] {
        assert!(keywords.contains(excluded), "{excluded}: {keywords}");
    }
    assert!(description("userNames").contains("`alice` matches `CORP\\alice`"));
    for body in [
        "MacosProcessExecBody",
        "MacosProcessExitBody",
        "MacosFileBody",
        "MacosNetworkBody",
        "MacosEventBody",
    ] {
        assert!(description("userNames").contains(body), "{body}");
    }
    for field in ["userIds", "userDepartments", "os", "devices"] {
        let text = description(field);
        assert!(text.starts_with("Not supported"), "{field}: {text}");
    }
}

/// The detection event API has one object type, and the shapes it replaced
/// are gone without a compatibility layer.
#[test]
fn schema_has_one_detection_event_type_and_no_replaced_shapes() {
    let sdl = rendered_sdl();
    for removed in [
        "interface Event ",
        "enum EventKind ",
        "enum ThreatLevel ",
        "type EventKindEventCounter ",
        "type ThreatLevelEventCounter ",
        "type DnsCovertChannel ",
        "type BlocklistConn ",
        "type HttpThreat ",
        "type WindowsThreat ",
        "type NetworkThreat ",
        "type ExtraThreat ",
        "type TorConnection ",
        "input ConfidenceInput ",
        "eventCountsByLevel",
        "eventCountsByKind",
        "confidenceMin",
        "confidenceMax",
    ] {
        assert!(!sdl.contains(removed), "{removed:?}: {REGENERATE}");
    }
    // The threat level is gone; only Windows event log and ETW records, and the
    // alerts of the health values with their events, carry a field of that name.
    assert!(
        !definition(&sdl, "type DetectionEvent {").contains("\tlevel:"),
        "{REGENERATE}"
    );
    assert_eq!(sdl.matches("\tlevel:").count(), 4, "{REGENERATE}");
    for alert in ["type HealthAlert {", "type HealthAlertEvent {"] {
        assert!(
            definition(&sdl, alert).contains("\n\tlevel: HealthAlertLevel!\n"),
            "{REGENERATE}"
        );
    }
    assert!(
        definition(&sdl, "type WindowsEventLogBody {").contains("\n\tlevel: Int\n"),
        "{REGENERATE}"
    );
    assert!(
        definition(&sdl, "type EtwBody {").contains("\n\tlevel: Int!\n"),
        "{REGENERATE}"
    );
    // A detection event no longer carries a learning method; the only field of
    // that name is the static property of a detection model.
    assert!(
        !definition(&sdl, "type DetectionEvent {").contains("learningMethod"),
        "{REGENERATE}"
    );
    assert_eq!(sdl.matches("\tlearningMethod:").count(), 1, "{REGENERATE}");
    assert!(
        definition(&sdl, "type DetectionModelProperties {")
            .contains("\n\tlearningMethod: LearningMethod!\n"),
        "{REGENERATE}"
    );
    for header in ["enum ThreatRole {", "enum EndpointRole {"] {
        assert!(sdl.contains(header), "{header}: {REGENERATE}");
    }
    assert_eq!(
        definition(&sdl, "enum ThreatRole {")
            .split_whitespace()
            .collect::<Vec<_>>(),
        ["ACTOR", "TARGET"]
    );
    assert_eq!(
        definition(&sdl, "enum EndpointRole {")
            .split_whitespace()
            .collect::<Vec<_>>(),
        ["SOURCE", "DESTINATION"]
    );
}

/// Returns the members of `union name` in schema order.
fn union_members(sdl: &str, name: &str) -> Vec<String> {
    let prefix = format!("union {name} = ");
    let line = sdl
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no union {name}"));
    line[prefix.len()..]
        .split(" | ")
        .map(ToString::to_string)
        .collect()
}

/// Returns the values of `enum name` in schema order, leaving out their
/// descriptions.
fn enum_values(sdl: &str, name: &str) -> Vec<String> {
    let header = format!("enum {name} {{");
    let mut lines = sdl
        .lines()
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| *line != "}");
    let mut values = Vec::new();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line == "\"\"\"" {
            for line in lines.by_ref() {
                if line.trim() == "\"\"\"" {
                    break;
                }
            }
        } else if !line.starts_with('"') {
            values.push(line.to_string());
        }
    }
    assert!(!values.is_empty(), "no enum {name}");
    values
}

/// New endpoint members follow ARP, preserving every existing position.
#[test]
fn endpoint_members_keep_their_positions_around_arp() {
    let sdl = rendered_sdl();

    let members = union_members(&sdl, "PrimarySubject");
    assert_eq!(
        members,
        [
            "HostSubject",
            "ClusterSubject",
            "SensorSubject",
            "NetworkSubject",
            "SentaEndpointSubject",
        ]
    );

    let members = union_members(&sdl, "RawEventBody");
    assert_eq!(members.len(), 56);
    assert_eq!(members[..2], ["ConnBody", "DnsBody"]);
    assert_eq!(
        members[34..],
        [
            "Netflow5Body",
            "Netflow9Body",
            "DriverLoadBody",
            "CreateRemoteThreadBody",
            "RawAccessReadBody",
            "ProcessAccessBody",
            "RegistryObjectAddDelBody",
            "WindowsEventLogBody",
            "JournaldBody",
            "AuditdBody",
            "ArpBody",
            "SysmonServiceStateChangeBody",
            "SysmonConfigChangeBody",
            "SysmonErrorBody",
            "AmsiBody",
            "EtwBody",
            "EndpointVerdictBody",
            "MacosProcessExecBody",
            "MacosProcessExitBody",
            "MacosFileBody",
            "MacosNetworkBody",
            "MacosEventBody",
        ]
    );

    let values = enum_values(&sdl, "RawEventKind");
    assert_eq!(
        values[36..],
        [
            "DRIVER_LOAD",
            "CREATE_REMOTE_THREAD",
            "RAW_ACCESS_READ",
            "PROCESS_ACCESS",
            "REGISTRY_OBJECT_ADD_DEL",
            "WINDOWS_EVENT_LOG",
            "JOURNALD",
            "AUDITD",
            "ARP",
            "SYSMON_SERVICE_STATE_CHANGE",
            "SYSMON_CONFIG_CHANGE",
            "SYSMON_ERROR",
            "AMSI",
            "ETW",
            "HOST_STATE",
            "ENDPOINT_VERDICT",
            "MACOS_PROCESS_EXEC",
            "MACOS_PROCESS_EXIT",
            "MACOS_FILE",
            "MACOS_NETWORK",
            "MACOS_EVENT",
            "DHCPV6",
            "NDP",
        ]
    );

    let values = enum_values(&sdl, "DetectionModelSubjectKind");
    assert!(values.ends_with(&["ENDPOINT".to_string(), "SOURCE".to_string()]));
}

/// The retired inline-triage connection and its dedicated inputs are absent.
#[test]
fn schema_has_no_inline_triage_connection() {
    let sdl = rendered_sdl();
    for removed in [
        "eventListWithTriage",
        "input EventStandardFilterInput {",
        "input EventTriageInput {",
    ] {
        assert!(!sdl.contains(removed), "{removed}: {REGENERATE}");
    }
    assert!(
        sdl.contains("input EventTriagePolicyInput {"),
        "{REGENERATE}"
    );
}

/// ARP and DHCP security projections preserve the protocol's field types,
/// nullability and list shapes, sharing `ArpBody` with the raw-body union.
#[test]
#[allow(clippy::too_many_lines)] // Keep the field and union-member contracts together.
fn arp_and_dhcp_security_fields_have_the_protocol_shapes() {
    let sdl = rendered_sdl();
    for (header, expected) in [
        (
            "type ArpBody {",
            vec![
                "startTime: StringNumber!",
                "op: Int!",
                "senderMac: String!",
                "senderIp: String!",
                "targetMac: String!",
                "targetIp: String!",
                "ethSrcMac: String",
                "ethDstMac: String",
                "gratuitous: Boolean!",
                "inputPort: String!",
                "channelVlan: Int",
                "vlan: Int",
            ],
        ),
        (
            "type ArpDhcpMismatchDetail {",
            vec![
                "leaseConflict: Boolean!",
                "roleIpConflict: Boolean!",
                "claimedIp: String!",
                "claimingMac: String!",
                "expectedMacs: [String!]!",
                "lease: ArpDhcpLease",
                "ethSrcMacDiffers: Boolean",
                "representative: ArpBody!",
                "representativeTime: StringNumber!",
                "arpCount: StringNumber!",
                "replyCount: StringNumber!",
                "techniqueId: String!",
                "truncatedRelatedIps: StringNumber!",
                "closedEarly: Boolean!",
            ],
        ),
        (
            "type ArpDhcpLease {",
            vec![
                "yiaddr: String!",
                "chaddr: String!",
                "xid: StringNumber!",
                "ackedAt: StringNumber!",
                "leaseTime: StringNumber!",
                "verified: Boolean!",
            ],
        ),
        (
            "type RogueDhcpServerDetail {",
            vec![
                "serverIp: String!",
                "srcMac: String",
                "serverId: String!",
                "giaddr: String!",
                "xid: StringNumber!",
                "relayed: Boolean!",
                "unknownServerIp: Boolean!",
                "macMismatch: Boolean!",
                "serverIdMismatch: Boolean!",
                "judgedWithoutMac: Boolean!",
                "clientChaddrs: [String!]!",
                "truncatedClientChaddrs: StringNumber!",
                "responseCount: StringNumber!",
                "techniqueId: String!",
                "truncatedRelatedIps: StringNumber!",
                "closedEarly: Boolean!",
            ],
        ),
    ] {
        assert_eq!(members(&sdl, header), expected, "{header}");
    }
    let details = union_members(&sdl, "Detail");
    let sigma = details
        .iter()
        .position(|member| member == "SigmaSignatureDetail")
        .unwrap();
    assert_eq!(
        details[sigma + 1..],
        [
            "ArpDhcpMismatchDetail",
            "RogueDhcpServerDetail",
            "ThreatFeedMatchDetail",
            "ScenarioMatchDetail",
            "PolicyScenarioMatchDetail",
            "AgenticAttackSignatureDetail",
            "AgenticAttackIndicatorDetail",
            "HostLogonBruteForceDetail",
            "PasswordSprayDetail",
            "DefenderAlertDetail",
            "KerberoastingDetail",
            "HostStateChangeDetail",
            "EndpointTelemetryGapDetail",
            "RepeatedOutlierDetail",
            "SourceConcentratedOutlierDetail",
            "ClusterNoveltyDetail",
            "ClusterInflowSurgeDetail",
            "EndpointVerdictDetail",
            "CustomerFirstSeenBinaryDetail",
            "WindowClusterNoveltyDetail",
            "WindowClusterShiftDetail",
            "TimeOfWeekDeviationDetail",
            "TimeSeriesFirstSeenDetail",
            "EmergingPatternDetail",
            "PeriodicConnectionsDetail",
            "LargeOutboundTransferDetail",
            "NewDestinationUploadDetail",
            "RemoteExecutionFirstSeenDetail",
            "RemoteAdminFirstSeenDetail",
            "RemoteAdminFanOutDetail",
            "ListedAddressLogonDetail",
            "RoastedAccountLogonDetail",
            "SnortSignatureDetail",
            "YaraSignatureDetail",
            "NetworkPasswordSprayDetail",
            "NetworkPasswordGuessingDetail",
            "AccountEnumerationDetail",
            "NetworkKerberoastingDetail",
            "AsRepRoastingDetail",
            "RogueIpv6RouterDetail",
            "Ipv6AddressConflictDetail",
            "RemoteFileEncryptionDetail",
            "CredentialStoreReadDetail",
            "ReverseConnectionDetail",
        ]
    );
}

/// A Semi-supervised Engine agent that selects a time series generation
/// policy is a use of it, and the details of the time-series detection
/// models type their counts as `StringNumber` and their optional values as
/// nullable.
#[test]
#[allow(clippy::too_many_lines)] // Pins the related time-series detail shapes together.
fn hog_uses_and_time_series_details_have_their_shapes() {
    let sdl = rendered_sdl();
    let lines = |header: &str| -> Vec<String> {
        definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| {
                line.split_once(':').is_some_and(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric())
                })
            })
            .map(ToString::to_string)
            .collect()
    };
    let values: Vec<_> = definition(&sdl, "enum TimeSeriesGenerationPolicyUseKind {")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && line.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        values,
        ["DEFINITION", "DETECTOR", "HOG_INSTANCE", "MODEL"],
        "{REGENERATE}"
    );
    for (header, expected) in [
        (
            "type WindowClusterShiftDetail {",
            vec![
                "timeSeriesId: String!",
                "windowStart: DateTime!",
                "usualClusterId: StringNumber!",
                "usualWindows: StringNumber!",
                "historyWindows: StringNumber!",
                "currentClusterId: StringNumber",
                "distance: Float!",
                "topSlots: [SlotDeviation!]!",
                "truncated: StringNumber!",
                "pcapTruncated: StringNumber",
                "deviceHistory: DeviceHistory",
            ],
        ),
        (
            "type TimeSeriesFirstSeenDetail {",
            vec![
                "timeSeriesId: String!",
                "windowStart: DateTime!",
                "lastSeen: DateTime",
                "idleDays: StringNumber!",
                "firstSlot: DateTime!",
                "activeSlots: StringNumber!",
                "value: Float!",
                "newHosts: StringNumber!",
                "truncated: StringNumber!",
                "pcapTruncated: StringNumber",
                "deviceHistory: DeviceHistory",
            ],
        ),
        (
            "type TimeOfWeekDeviationDetail {",
            vec![
                "timeSeriesId: String!",
                "windowStart: DateTime!",
                "rangeChanged: DateTime",
                "basis: DeviationBasis!",
                "history: DeviationHistory!",
                "historyWindows: StringNumber!",
                "value: Float!",
                "usualMax: Float!",
                "usualMean: Float!",
                "usualStdDev: Float!",
                "slots: [DeviatingSlot!]!",
                "slotCount: StringNumber!",
                "dayTotal: DayTotal",
                "coDeviatingHosts: StringNumber!",
                "truncated: StringNumber!",
                "pcapTruncated: StringNumber",
                "deviceHistory: DeviceHistory",
            ],
        ),
        (
            "type DeviceHistory {",
            vec![
                "otherIps: [String!]!",
                "otherIpCount: StringNumber!",
                "sharedAdapter: Boolean!",
            ],
        ),
        (
            "type WindowClusterNoveltyDetail {",
            vec![
                "timeSeriesId: String!",
                "windowStart: DateTime!",
                "nearestClusterId: StringNumber!",
                "distance: Float!",
                "eps: Float!",
                "windows: StringNumber!",
                "hosts: StringNumber!",
                "topSlots: [SlotDeviation!]!",
                "truncatedRelatedIps: StringNumber!",
                "truncated: StringNumber!",
                "pcapTruncated: StringNumber",
            ],
        ),
        (
            "type DayTotal {",
            vec![
                "value: Float!",
                "usualMax: Float!",
                "usualMean: Float!",
                "score: Float",
            ],
        ),
    ] {
        assert_eq!(lines(header), expected, "{header}: {REGENERATE}");
    }
}

/// Endpoint depth bodies expose every protocol field with its full range
/// and preserve the distinction between nullable and required values.
#[test]
fn endpoint_depth_bodies_have_the_protocol_shapes() {
    let sdl = rendered_sdl();
    for (header, expected) in [
        (
            "type SysmonServiceStateChangeBody {",
            vec![
                "agentName: String!",
                "agentId: String!",
                "state: String!",
                "version: String!",
                "schemaVersion: String!",
                "endpoint: SentaEndpointHeader",
            ],
        ),
        (
            "type SysmonConfigChangeBody {",
            vec![
                "agentName: String!",
                "agentId: String!",
                "configuration: String!",
                "configurationFileHash: String!",
                "endpoint: SentaEndpointHeader",
            ],
        ),
        (
            "type SysmonErrorBody {",
            vec![
                "agentName: String!",
                "agentId: String!",
                "id: String!",
                "description: String!",
                "endpoint: SentaEndpointHeader",
            ],
        ),
        (
            "type AmsiBody {",
            vec![
                "appName: String!",
                "appFamily: String!",
                "contentName: String",
                "session: StringNumber",
                "processId: StringNumber",
                "processStartTime: StringNumber",
                "processImage: String",
                "userSid: String",
                "contentState: String!",
                "contentText: String",
                "contentBytes: String",
                "originalSize: StringNumber!",
                "truncated: Boolean!",
                "contentSha256: String!",
                "storedSha256: String",
                "suppressedCount: StringNumber",
                "providerDropped: StringNumber!",
                "endpoint: SentaEndpointHeader!",
            ],
        ),
        (
            "type EtwBody {",
            vec![
                "provider: String!",
                "providerGuid: String!",
                "eventId: Int!",
                "version: Int!",
                "level: Int!",
                "opcode: Int!",
                "task: Int!",
                "keywords: StringNumber!",
                "processId: StringNumber!",
                "threadId: StringNumber!",
                "processStartTime: StringNumber",
                "processImage: String",
                "properties: [SentaEndpointLogField!]!",
                "endpoint: SentaEndpointHeader!",
            ],
        ),
    ] {
        let fields: Vec<_> = definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        assert_eq!(fields, expected, "{header}");
    }
}

#[test]
fn subscription_surface_is_detection_arrivals_and_endpoint_shell() {
    fn fields(sdl: &str, name: &str) -> Vec<String> {
        let start = format!("type {name} {{\n");
        let body = sdl
            .split_once(&start)
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        let mut description = false;
        body.lines()
            .map(str::trim)
            .filter(|line| {
                if *line == "\"\"\"" {
                    description = !description;
                    false
                } else {
                    !description && !line.is_empty()
                }
            })
            .map(str::to_string)
            .collect()
    }
    let sdl = rendered_sdl();
    assert!(!sdl.contains("eventStream"));
    assert!(!sdl.contains("rankedOutlierStream"));
    assert_eq!(
        fields(&sdl, "Subscription"),
        [
            "detectionEventArrivals: DetectionEventArrivals!",
            "endpointShellSession(sessionId: ID!): EndpointShellSessionEvent!",
        ]
    );
    assert_eq!(
        fields(&sdl, "DetectionEventArrivals"),
        [
            "epoch: String!",
            "snapshot: Boolean!",
            "customers: [CustomerArrivalVersion!]!"
        ]
    );
    assert_eq!(
        fields(&sdl, "CustomerArrivalVersion"),
        ["customerId: ID!", "version: String!"]
    );
    assert_eq!(
        union_members(&sdl, "EndpointShellSessionEvent"),
        [
            "EndpointShellOpenResult",
            "EndpointShellFrames",
            "EndpointShellClosed"
        ]
    );
    for (name, expected) in [
        (
            "EndpointShellOpenResult",
            vec!["commandId: ID!", "result: String!"],
        ),
        ("EndpointShellFrames", vec!["frames: [String!]!"]),
        (
            "EndpointShellClosed",
            vec!["reason: String!", "statement: String!"],
        ),
        (
            "SentaEndpointShellClosed",
            vec!["reason: String!", "statement: String!"],
        ),
    ] {
        assert_eq!(fields(&sdl, name), expected);
    }
    assert!(
        fields(&sdl, "SentaEndpointCommand")
            .contains(&"shellClosed: SentaEndpointShellClosed".to_string())
    );
    assert!(
        definition(&sdl, "type Mutation {")
            .contains("sendEndpointShellFrames(sessionId: ID!, frames: [String!]!): Boolean!")
    );
}

/// Daily truncation sums carry a discriminated rule or indicator key in
/// place of the rule-only source and rule id.
#[test]
fn truncation_daily_sums_carry_a_rule_or_indicator_key() {
    let sdl = rendered_sdl();
    let fields = |header: &str| -> Vec<String> {
        definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("\"\"\"") && line.contains(':'))
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(
        fields("type SignatureTruncationDailySum {"),
        [
            "detectionModel: DetectionModel!",
            "key: TruncationKey!",
            "count: StringNumber!",
        ],
        "{REGENERATE}"
    );
    assert_eq!(
        union_members(&sdl, "TruncationKey"),
        ["RuleTruncationKey", "IndicatorTruncationKey"]
    );
    assert_eq!(
        fields("type RuleTruncationKey {"),
        ["source: SignatureSource!", "ruleId: String!"]
    );
    assert_eq!(
        fields("type IndicatorTruncationKey {"),
        [
            "listId: ID!",
            "indicatorKind: IndicatorKind!",
            "indicator: String!",
        ]
    );
    assert_eq!(
        enum_values(&sdl, "IndicatorKind"),
        ["IP_NETWORK", "DOMAIN", "URL", "JA3", "USER_AGENT", "SHA256"]
    );
    assert_eq!(
        enum_values(&sdl, "SignatureSource"),
        [
            "ET_OPEN",
            "SIGMA_HQ",
            "SIGMA_HQ_EMERGING",
            "AGENTIC_ATTACK_DETECTIONS",
            "SNORT_COMMUNITY",
            "YARA_FORGE",
        ]
    );
}

/// The indicator list operations are separate from the model indicator
/// operations, which keep their names.
#[test]
fn indicator_list_operations_sit_beside_the_model_indicator_ones() {
    let sdl = rendered_sdl();
    let query = definition(&sdl, "type Query {");
    for field in [
        "\n\tindicatorLists: [IndicatorList!]!\n",
        "\n\tindicatorListVersion(id: ID!): IndicatorListVersion\n",
        "\n\tindicatorList: [ModelIndicator!]!\n",
    ] {
        assert!(query.contains(field), "{field}: {REGENERATE}");
    }
    let mutation = definition(&sdl, "type Mutation {");
    for field in [
        "\n\tupsertIndicatorList(definition: IndicatorListUpsertInput!): ID!\n",
        "\n\tremoveIndicatorList(list: ID!): ID!\n",
        "\n\tsetIndicatorListEnabled(list: ID!, enabled: Boolean!): ID!\n",
        "\n\tapproveIndicatorListVersion(versionId: ID!): ID!\n",
        "\n\trollbackIndicatorList(list: ID!): ID!\n",
        "\n\tresumeIndicatorListAutoApply(list: ID!): ID!\n",
    ] {
        assert!(mutation.contains(field), "{field}: {REGENERATE}");
    }
}

/// The host record details and truncation origins expose every protocol
/// field, wide integers and times as `StringNumber`.
#[test]
#[allow(clippy::too_many_lines)] // One table lists every new type's fields.
fn host_record_details_and_truncation_origins_have_the_protocol_shapes() {
    let sdl = rendered_sdl();
    let fields = |header: &str| -> Vec<String> {
        definition(&sdl, header)
            .lines()
            .map(str::trim)
            // A field line starts with its name; a description line may hold
            // a colon too, but after a space.
            .filter(|line| {
                line.split_once(':').is_some_and(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric())
                })
            })
            .map(ToString::to_string)
            .collect()
    };
    for (header, expected) in [
        (
            "type HostLogonBruteForceDetail {",
            vec![
                "osFamily: String!",
                "account: String!",
                "failures: StringNumber!",
                "logonTypes: [StringNumber!]!",
                "statuses: [LogonStatus!]!",
                "succeededAt: StringNumber",
                "truncated: StringNumber!",
            ],
        ),
        (
            "type LogonStatus {",
            vec!["status: String!", "subStatus: String!"],
        ),
        (
            "type PasswordSprayDetail {",
            vec![
                "accounts: StringNumber!",
                "accountSample: [String!]!",
                "failures: StringNumber!",
                "endpoints: [String!]!",
                "endpointsTotal: StringNumber!",
                "succeeded: [PasswordSpraySuccess!]!",
                "truncated: StringNumber!",
            ],
        ),
        (
            "type PasswordSpraySuccess {",
            vec![
                "endpointId: String!",
                "account: String!",
                "time: StringNumber!",
            ],
        ),
        (
            "type DefenderAlertDetail {",
            vec![
                "eventId: StringNumber!",
                "threatName: String",
                "threatId: String",
                "severity: String",
                "category: String",
                "detectionId: String",
                "detectionUser: String",
                "processName: String",
                "action: String",
                "errorCode: String",
                "origin: String",
                "engineVersion: String",
                "signatureVersion: String",
                "paths: [String!]!",
            ],
        ),
        (
            "type KerberoastingDetail {",
            vec![
                "dcEndpointIds: [String!]!",
                "account: String!",
                "services: StringNumber!",
                "servicesRequested: [RequestedService!]!",
                "burst: ServiceBurst!",
                "historySince: StringNumber!",
                "encryptionTypes: [String!]!",
                "truncated: StringNumber!",
            ],
        ),
        (
            "type HostStateChangeDetail {",
            vec![
                "table: String!",
                "change: HostStateChangeKind!",
                "key: String!",
                "before: String",
                "after: String!",
                "baselineSnapshot: StringNumber!",
                "baselineTime: StringNumber!",
                "snapshot: StringNumber!",
                "truncated: StringNumber!",
            ],
        ),
        (
            "type EndpointTelemetryGapDetail {",
            vec![
                "lastReceived: StringNumber!",
                "quietSince: StringNumber!",
                "lastHeaderTime: StringNumber!",
                "matchedIp: String!",
                "networkSensor: String!",
                "firstConnAfterGap: StringNumber!",
                "connCount: StringNumber!",
                "truncated: StringNumber!",
            ],
        ),
        (
            "type SignatureTruncatedCount {",
            vec![
                "detectionModel: DetectionModel!",
                "key: TruncationKey!",
                "origin: TruncationOrigin!",
                "windowStart: StringNumber!",
                "count: StringNumber!",
            ],
        ),
        ("type AddrTruncationOrigin {", vec!["addr: String!"]),
        (
            "type EndpointTruncationOrigin {",
            vec!["endpointId: String!"],
        ),
        ("type SensorTruncationOrigin {", vec!["sensor: String!"]),
        (
            "type DroppedRecords {",
            vec![
                "origin: DroppedRecordOrigin!",
                "queue: String!",
                "count: StringNumber!",
                "lastDroppedAt: DateTime!",
            ],
        ),
        (
            "type ScriptContentStatus {",
            vec![
                "rateLimited: StringNumber!",
                "suppressed: StringNumber!",
                "providerDropped: StringNumber!",
                "cutText: StringNumber!",
                "cutBinary: StringNumber!",
                "endpoints: [ScriptContentEndpoint!]!",
            ],
        ),
        (
            "type ScriptContentEndpoint {",
            vec!["endpointId: ID!", "count: StringNumber!"],
        ),
    ] {
        assert_eq!(fields(header), expected, "{header}: {REGENERATE}");
    }
    assert_eq!(
        enum_values(&sdl, "HostStateChangeKind"),
        ["ADDED", "MODIFIED", "MEMBER_ADDED", "DISABLED"]
    );
    assert_eq!(
        union_members(&sdl, "TruncationOrigin"),
        [
            "AddrTruncationOrigin",
            "EndpointTruncationOrigin",
            "SensorTruncationOrigin",
        ]
    );
    let status = fields("type SignatureEngineStatus {");
    let overflow = status
        .iter()
        .position(|field| field == "truncatedOverflow: StringNumber!")
        .expect("truncatedOverflow is kept");
    assert_eq!(
        status.get(overflow - 1).map(String::as_str),
        Some("truncated: [SignatureTruncatedCount!]!"),
        "{REGENERATE}"
    );
    for field in [
        "droppedRecords: [DroppedRecords!]!",
        "scriptContent: ScriptContentStatus",
    ] {
        assert!(
            status.iter().any(|line| line == field),
            "{field}: {REGENERATE}"
        );
    }
    assert_eq!(
        enum_values(&sdl, "DroppedRecordOrigin"),
        ["HOST", "NETWORK"]
    );
}

/// Raw-event clustering details preserve every protocol field and its nullability.
#[test]
#[allow(clippy::too_many_lines)]
fn raw_event_clustering_details_have_the_protocol_shapes() {
    let sdl = rendered_sdl();
    for (name, expected) in [
        (
            "RepeatedOutlierDetail",
            vec![
                "pattern: String!",
                "firstSeen: DateTime!",
                "rounds: StringNumber!",
                "cumulative: StringNumber!",
                "thisRound: StringNumber!",
                "sources: StringNumber!",
                "topSources: [String!]!",
                "truncatedInPattern: StringNumber!",
                "ruleLikeness: RuleLikeness",
            ],
        ),
        (
            "SourceConcentratedOutlierDetail",
            vec![
                "outliers: StringNumber!",
                "events: StringNumber!",
                "baseRate: Float!",
                "distinctShapes: StringNumber!",
                "topShapes: [String!]!",
                "topDestinations: [String!]!",
                "representatives: [RepresentativeEvent!]!",
            ],
        ),
        (
            "ClusterNoveltyDetail",
            vec![
                "createdAt: DateTime!",
                "ageSeconds: StringNumber!",
                "firstSeen: DateTime",
                "outlierRounds: StringNumber",
                "cumulative: StringNumber!",
                "thisRound: StringNumber!",
                "sources: StringNumber!",
                "topSources: [String!]!",
                "truncatedRelatedIps: StringNumber!",
                "shape: ClusterShape!",
                "representatives: [RepresentativeEvent!]!",
                "ruleLikeness: RuleLikeness",
            ],
        ),
        (
            "ClusterInflowSurgeDetail",
            vec![
                "inflow: StringNumber!",
                "carriedInflow: StringNumber!",
                "expected: Float!",
                "ratio: Float!",
                "topSources: [SourceEventCount!]!",
                "truncatedRelatedIps: StringNumber!",
                "shape: ClusterShape!",
                "representatives: [RepresentativeEvent!]!",
                "ruleLikeness: RuleLikeness",
            ],
        ),
        (
            "EmergingPatternDetail",
            vec![
                "records: StringNumber!",
                "usualRecords: Float!",
                "clusterRecords: StringNumber!",
                "knownRecords: StringNumber!",
                "knownSince: DateTime!",
                "columns: [PatternColumn!]!",
                "topSources: [SourceEventCount!]!",
                "topDestinations: [DestinationEventCount!]!",
                "truncatedSources: StringNumber!",
                "truncatedDestinations: StringNumber!",
                "shape: ClusterShape!",
                "representatives: [RepresentativeEvent!]!",
                "truncated: StringNumber!",
            ],
        ),
        (
            "PatternColumn",
            vec!["name: String!", "value: PatternValue!"],
        ),
        ("PatternSame", vec!["value: String!"]),
        (
            "PatternRange",
            vec![
                "low: Float!",
                "high: Float!",
                "usualLow: Float!",
                "usualHigh: Float!",
            ],
        ),
        (
            "DestinationEventCount",
            vec!["destination: String!", "count: StringNumber!"],
        ),
        (
            "RepresentativeEvent",
            vec!["sensor: String!", "time: DateTime!"],
        ),
        (
            "ClusterShape",
            vec!["prefix: ClusterShapePrefix", "profile: ClusterShapeProfile"],
        ),
        ("ClusterShapePrefix", vec!["signature: String!"]),
        (
            "ClusterShapeProfile",
            vec!["columns: [ClusterShapeColumn!]!"],
        ),
        (
            "ClusterShapeColumn",
            vec!["name: String!", "value: String!"],
        ),
        (
            "SourceEventCount",
            vec!["source: String!", "count: StringNumber!"],
        ),
        (
            "FarOutlierDetail",
            vec![
                "prefix: FarOutlierPrefixDetail",
                "centroid: FarOutlierCentroidDetail",
                "joint: FarOutlierJointDetail",
            ],
        ),
        (
            "FarOutlierCentroidDetail",
            vec![
                "nearestClusterId: StringNumber",
                "distance: Float!",
                "eps: Float!",
                "topColumns: [DistanceColumnShare!]!",
            ],
        ),
        (
            "FarOutlierJointDetail",
            vec![
                "nearestClusterId: StringNumber",
                "distance: Float!",
                "eps: Float!",
                "prefixShare: Float!",
                "numericShare: Float!",
                "topColumns: [DistanceColumnShare!]!",
            ],
        ),
        (
            "DistanceColumnShare",
            vec!["name: String!", "share: Float!"],
        ),
    ] {
        let header = format!("type {name} {{");
        let fields: Vec<_> = definition(&sdl, &header)
            .lines()
            .map(str::trim)
            .filter(|line| {
                line.split_once(':').is_some_and(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric())
                })
            })
            .collect();
        assert_eq!(fields, expected, "{name}");
    }
    assert_eq!(
        union_members(&sdl, "PatternValue"),
        ["PatternSame", "PatternRange"]
    );
    assert_eq!(
        enum_values(&sdl, "ClusteringApproach"),
        ["PREFIX", "CENTROID", "JOINT"]
    );
}

/// The host observation settings, the network-to-site table and the host
/// collection cross with the names and the nullability a client relies on.
#[test]
#[allow(clippy::too_many_lines)] // One entry for each type and enum of the API.
fn dai_host_observation_api_keeps_its_signatures() {
    let sdl = rendered_sdl();
    for (header, expected) in [
        (
            "type DaiHostObservationKindSetting {",
            &[
                "kind: DaiHostObservationKind!",
                "enabled: Boolean!",
                "enabledAt: DateTime",
            ][..],
        ),
        (
            "type DaiNetworkSites {",
            &["revision: StringNumber!", "rows: [DaiNetworkSite!]!"],
        ),
        (
            "type DaiNetworkSite {",
            &["network: String!", "server: ID", "site: String!"],
        ),
        (
            "input DaiNetworkSiteInput {",
            &["network: String!", "server: ID", "site: String!"],
        ),
        (
            "type DaiHostCollection {",
            &[
                "extractor: DaiHostExtractor",
                "kinds: [DaiHostKindCollection!]!",
                "oldestPendingSlot: DateTime",
                "gaps: [DaiHostGap!]!",
                "endpointAddressesWithoutSite: [DaiNetworkAddressCount!]!",
                "clientAddressesWithoutSite: [DaiNetworkAddressCount!]!",
                "queuedMerges: StringNumber!",
                "endpointsWithoutInterfaceTable: StringNumber!",
                "auditPolicyOffEndpoints: StringNumber!",
                "domainControllers: [DaiDomainController!]!",
                "logonsWithoutDevice: [DaiDateCount!]!",
                "accountCapExceeded: [DaiEndpointDateCount!]!",
            ],
        ),
        (
            "type DaiHostExtractor {",
            &[
                "agent: String!",
                "statusReceivedAt: DateTime",
                "extractingSince: DateTime",
                "storedUntil: DateTime",
            ],
        ),
        (
            "type DaiHostKindCollection {",
            &[
                "kind: DaiHostObservationKind!",
                "endpoints: StringNumber!",
                "lastRecordTime: DateTime",
            ],
        ),
        (
            "type DaiHostGap {",
            &[
                "start: DateTime!",
                "end: DateTime!",
                "cause: DaiHostGapCause!",
            ],
        ),
        (
            "type DaiNetworkAddressCount {",
            &["network: String!", "addresses: StringNumber!"],
        ),
        (
            "type DaiEndpointDateCount {",
            &["date: String!", "endpointId: ID!", "count: StringNumber!"],
        ),
        (
            "type DaiDomainController {",
            &[
                "endpointId: ID!",
                "confirmed: Boolean!",
                "denied: Boolean!",
                "firstConfirmedAt: DateTime",
                "lastRecordTime: DateTime",
                "auditPolicy: DaiAuditPolicy",
                "domainSid: String",
                "domainName: String",
                "domainNameDiffers: Boolean!",
            ],
        ),
    ] {
        let mut in_description = false;
        let fields: Vec<_> = definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| {
                if *line == "\"\"\"" {
                    in_description = !in_description;
                    return false;
                }
                !in_description && !line.is_empty()
            })
            .collect();
        assert_eq!(fields, expected, "{header}");
    }
    for (name, expected) in [
        (
            "DaiHostObservationKind",
            &["DC_LOG", "WINDOWS_LOGON", "LINUX_LOGON", "HOST_STATE"][..],
        ),
        ("DaiHostGapCause", &["INTERRUPTED", "DROPPED"]),
        (
            "DaiAuditPolicy",
            &["APPLIED", "GPO_MANAGED", "OFF", "OTHER"],
        ),
    ] {
        assert_eq!(enum_values(&sdl, name), expected, "{name}");
    }
    for signature in [
        "daiNetworkSites(customerId: ID!): DaiNetworkSites!",
        "daiHostCollection(customerId: ID!): DaiHostCollection!",
        "replaceDaiNetworkSites(customerId: ID!, revision: StringNumber!, rows: [DaiNetworkSiteInput!]!): StringNumber!",
        "hostObservationKinds: [DaiHostObservationKindSetting!]!",
        "hostObservationKinds: [DaiHostObservationKind!]",
    ] {
        assert!(
            sdl.lines().any(|line| line.trim() == signature),
            "{signature}"
        );
    }
}

/// The names of the fields, or of the values, of the definition that starts
/// with `header`, without their descriptions.
fn members<'a>(sdl: &'a str, header: &str) -> Vec<&'a str> {
    let mut in_description = false;
    definition(sdl, header)
        .lines()
        .map(str::trim)
        .filter(|line| {
            if *line == "\"\"\"" {
                in_description = !in_description;
                return false;
            }
            !in_description && !line.is_empty()
        })
        .collect()
}

/// The logon sessions, the privilege of accounts and their change history cross
/// with the names and the nullability a client relies on.
#[test]
#[allow(clippy::too_many_lines)] // One entry for each type and enum of the API.
fn dai_logon_and_account_privilege_api_keeps_its_signatures() {
    let sdl = rendered_sdl();
    for (header, expected) in [
        (
            "type DaiLogonSession {",
            &[
                "endpointId: ID!",
                "device: DaiDeviceRef",
                "account: DaiAccountRef!",
                "system: DaiLogonSystem!",
                "way: DaiLogonWay!",
                "remoteIp: String",
                "remoteSubject: String",
                "start: DateTime!",
                "end: DateTime",
                "endReason: DaiLogonEndReason",
                "administrator: Boolean",
            ][..],
        ),
        (
            "type DaiLogonSessionConnection {",
            &[
                "pageInfo: PageInfo!",
                "edges: [DaiLogonSessionEdge!]!",
                "nodes: [DaiLogonSession!]!",
                "totalCount: StringNumber!",
                "gaps: [DaiHostGap!]!",
                "gapCount: StringNumber!",
            ],
        ),
        (
            "type DaiDeviceNetworkLogon {",
            &[
                "date: String!",
                "account: DaiAccountRef!",
                "sourceSubject: String",
                "success: StringNumber!",
                "firstSeen: DateTime!",
                "lastSeen: DateTime!",
            ],
        ),
        (
            "type DaiAccountPrivilege {",
            &[
                "effective: Boolean!",
                "operator: DaiOperatorPrivilege!",
                "groups: [DaiPrivilegedGroup!]!",
            ],
        ),
        (
            "type DaiPrivilegedGroup {",
            &[
                "domainSid: String!",
                "sid: String!",
                "name: String",
                "since: DateTime!",
                "lastConfirmed: DateTime",
            ],
        ),
        (
            "type DaiPrivilegedDomain {",
            &[
                "domainSid: String!",
                "dnsName: String",
                "baseline: DateTime",
                "members: StringNumber!",
                "groupMembers: StringNumber!",
            ],
        ),
        (
            "type DaiAccountChange {",
            &[
                "accountId: ID!",
                "time: DateTime!",
                "causedAt: DateTime",
                "kind: DaiAccountChangeKind!",
                "origin: DaiAccountChangeOrigin!",
                "privilegeBefore: DaiAccountPrivilegeState",
                "privilegeAfter: DaiAccountPrivilegeState",
                "kindBefore: DaiAccountKind",
                "kindAfter: DaiAccountKind",
                "otherAccount: DaiAccountRef",
                "otherIsNewName: Boolean",
                "nameBefore: String",
                "nameAfter: String",
                "mergedAccountId: ID",
                "mergedAccountName: String",
                "discardedOperatorPrivilege: DaiOperatorPrivilege",
            ],
        ),
        (
            "type DaiAccountPrivilegeState {",
            &[
                "effective: Boolean!",
                "operator: DaiOperatorPrivilege!",
                "groups: [DaiPrivilegedGroupId!]!",
            ],
        ),
        (
            "type DaiPrivilegedGroupId {",
            &["domainSid: String!", "sid: String!"],
        ),
    ] {
        assert_eq!(members(&sdl, header), expected, "{header}");
    }
    for header in ["type DaiAccount {", "type DaiAccountDetail {"] {
        let fields = members(&sdl, header);
        for field in [
            "privileged: Boolean!",
            "privilege: DaiAccountPrivilege!",
            "localEndpointId: ID",
            "localDevice: DaiDeviceRef",
        ] {
            assert!(fields.contains(&field), "{header} {field}");
        }
    }
    assert!(members(&sdl, "type DaiLogon {").contains(&"sourceSubject: String"));
    for (name, expected) in [
        ("DaiLogonSystem", &["WINDOWS", "LINUX"][..]),
        ("DaiLogonWay", &["CONSOLE", "REMOTE", "SSH"]),
        (
            "DaiLogonEndReason",
            &["LOGOFF", "REBOOT", "REUSED", "EXPIRED"],
        ),
        (
            "DaiOperatorPrivilege",
            &["UNSET", "PRIVILEGED", "NOT_PRIVILEGED"],
        ),
        (
            "DaiAccountChangeKind",
            &[
                "PRIVILEGE",
                "KIND",
                "RENAMED_IN_DIRECTORY",
                "RENAMED_BY_MAPPING",
                "MERGED",
            ],
        ),
        (
            "DaiAccountChangeOrigin",
            &["OBSERVATION", "OPERATOR", "MAPPING"],
        ),
        (
            "DaiLogonProtocol",
            &[
                "KERBEROS",
                "NTLM",
                "RDP",
                "LDAP",
                "HTTP",
                "FTP",
                "WINDOWS_CONSOLE",
                "WINDOWS_REMOTE",
                "WINDOWS_NETWORK",
                "SSH",
                "LINUX_CONSOLE",
                "SUDO",
                "KERBEROS_DC",
            ],
        ),
    ] {
        assert_eq!(enum_values(&sdl, name), expected, "{name}");
    }
}

#[test]
fn dai_name_sources_have_exactly_the_ranked_values() {
    assert_eq!(
        enum_values(&rendered_sdl(), "DaiNameSource"),
        [
            "DNS_QUERY",
            "DNS_CANONICAL",
            "DNS_PTR",
            "NBNS",
            "LLMNR",
            "MDNS",
            "DHCP",
            "HOST",
            "OPERATOR"
        ]
    );
}

/// Triage responses and event tags are gone, and the features named like them stay.
#[test]
fn triage_responses_and_event_tags_are_removed() {
    let sdl = rendered_sdl();
    for removed in ["triageResponse", "TriageResponse", "eventTag", "EventTag"] {
        assert!(!sdl.contains(removed), "{removed} is still in the schema");
    }
    for kept in [
        "\ninput SearchFilterInput {\n\ttime: OutlierTimeRange\n\tdistance: OutlierDistanceRange\n",
        "\ntype Tag {\n",
        "\tworkflowTagList: [Tag!]!\n",
        "\tinsertWorkflowTag(name: String!): ID!\n",
        "\tremoveWorkflowTag(id: ID!): String\n",
        "\tupdateWorkflowTag(id: ID!, old: String!, new: String!): Boolean!\n",
        "\ninput EventTriagePolicyInput {\n",
    ] {
        assert!(sdl.contains(kept), "{kept} is missing from the schema");
    }
}

/// The macOS raw body fields keep their contractual order, types and nullability.
#[test]
#[allow(clippy::too_many_lines)]
fn macos_body_fields_match_the_contract() {
    let sdl = rendered_sdl();
    for (header, expected) in [
        (
            "type MacosProcessExecBody {",
            vec![
                "action: String!",
                "processId: StringNumber",
                "image: String",
                "signingId: String",
                "teamId: String",
                "platformBinary: Boolean",
                "userId: StringNumber",
                "user: String",
                "commandLine: String",
                "args: [String!]!",
                "argsTruncated: Boolean",
                "currentDirectory: String",
                "scriptPath: String",
                "tty: String",
                "cdhash: String",
                "sha256: String",
                "quarantined: Boolean",
                "previousProcessKey: String",
                "parentProcessKey: String",
                "parentProcessId: StringNumber",
                "parentImage: String",
                "parentCommandLine: String",
                "responsibleProcessKey: String",
                "responsibleImage: String",
                "endpoint: SentaEndpointHeader!",
            ],
        ),
        (
            "type MacosProcessExitBody {",
            vec![
                "action: String!",
                "processId: StringNumber",
                "image: String",
                "signingId: String",
                "teamId: String",
                "platformBinary: Boolean",
                "userId: StringNumber",
                "user: String",
                "exitCode: Int",
                "signal: Int",
                "endpoint: SentaEndpointHeader!",
            ],
        ),
        (
            "type MacosFileBody {",
            vec![
                "action: String!",
                "processId: StringNumber",
                "image: String",
                "signingId: String",
                "teamId: String",
                "platformBinary: Boolean",
                "userId: StringNumber",
                "user: String",
                "targetFilename: String",
                "previousFilename: String",
                "endpoint: SentaEndpointHeader!",
            ],
        ),
        (
            "type MacosNetworkBody {",
            vec![
                "action: String!",
                "flowId: String!",
                "processId: StringNumber",
                "image: String",
                "signingId: String",
                "teamId: String",
                "platformBinary: Boolean",
                "userId: StringNumber",
                "user: String",
                "viaProcessId: StringNumber",
                "viaImage: String",
                "protocol: Int",
                "initiated: Boolean",
                "localIp: String",
                "localPort: Int",
                "remoteIp: String",
                "remotePort: Int",
                "remoteHostname: String",
                "dnsQuery: String",
                "dnsCount: StringNumber",
                "endedAt: StringNumber",
                "bytesIn: StringNumber",
                "bytesOut: StringNumber",
                "endpoint: SentaEndpointHeader!",
            ],
        ),
        (
            "type MacosEventBody {",
            vec![
                "sentaKind: Int!",
                "event: String!",
                "processId: StringNumber",
                "image: String",
                "signingId: String",
                "teamId: String",
                "platformBinary: Boolean",
                "userId: StringNumber",
                "user: String",
                "submitterImage: String",
                "fields: [SentaEndpointLogField!]!",
                "endpoint: SentaEndpointHeader!",
            ],
        ),
    ] {
        let actual: Vec<_> = definition(&sdl, header)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        assert_eq!(actual, expected, "{header}");
    }
}

/// Silent-device checks append their enum values and expose their settings and match time.
#[test]
fn dai_checks_append_device_silent_and_expose_its_fields() {
    let sdl = rendered_sdl();
    assert_eq!(
        enum_values(&sdl, "DaiCheckKind"),
        [
            "EOL_OS",
            "ENDPOINT_MISSING",
            "CRITICAL_WITHOUT_OWNER",
            "MOBILE_IN_SERVER_RANGE",
            "PRIVILEGED_GROUP_ADDED",
            "DEVICE_SILENT",
        ]
    );
    assert_eq!(
        enum_values(&sdl, "DaiCheckNotJudgedReason"),
        [
            "OS_UNKNOWN",
            "VERSION_UNKNOWN",
            "SITE_AMBIGUOUS",
            "ENDPOINT_UNDECIDED",
            "NEVER_HEARD",
            "SENSOR_DATA_MISSING",
        ]
    );
    for (header, expected) in [
        (
            "type DaiCheck {",
            vec!["hours: Int", "includeServers: Boolean"],
        ),
        ("type DaiCheckMatch {", vec!["lastHeard: DateTime"]),
        (
            "input DaiCheckSettingsInput {",
            vec!["deviceSilent: DaiDeviceSilentCheckInput"],
        ),
        (
            "input DaiDeviceSilentCheckInput {",
            vec![
                "enabled: Boolean!",
                "hours: Int!",
                "includeServers: Boolean!",
                "gradeFloor: DaiCheckGradeFloor!",
            ],
        ),
    ] {
        let body = definition(&sdl, header);
        for field in expected {
            assert!(
                body.lines().any(|line| line.trim() == field),
                "{header}: {field}"
            );
        }
    }
}

/// Health objects publish their descriptions through GraphQL, not only rustdoc.
#[test]
fn health_types_have_schema_descriptions() {
    let sdl = rendered_sdl();
    for line in sdl.lines().filter(|line| {
        ["type Health", "enum Health", "input Health", "union Health"]
            .iter()
            .any(|prefix| line.starts_with(prefix))
    }) {
        let offset = sdl.find(line).unwrap();
        assert!(
            sdl[..offset].trim_end().ends_with("\"\"\""),
            "missing description for {line}"
        );
    }
}

/// Ownership nulls and hourly percentage units are part of the health contract.
#[test]
fn health_descriptions_explain_ownership_and_hourly_units() {
    let sdl = rendered_sdl();
    for name in [
        "HealthHostMinute",
        "HealthHostHour",
        "HealthDataStoreMinute",
        "HealthDataStoreHour",
    ] {
        let body = definition(&sdl, &format!("type {name} {{"));
        assert!(body.contains("Customer owning this row, or null when the row belongs to nobody."));
        assert!(!body.contains("The stored"));
    }
    for name in [
        "HealthHostHour",
        "HealthFilesystemHour",
        "HealthStorageHour",
    ] {
        let body = definition(&sdl, &format!("type {name} {{"));
        assert!(body.contains("usage in percent; null when"));
    }
}

/// Logon detail and engine count fields retain their public names and nullability.
#[test]
#[allow(clippy::too_many_lines)] // One table pins the related public types.
fn logon_details_and_status_counts_have_their_contractual_shapes_and_descriptions() {
    let sdl = rendered_sdl();
    assert!(!sdl.contains("serviceSample"));
    assert_eq!(enum_values(&sdl, "LogonKind"), ["WINDOWS", "SSH"]);
    for (name, expected) in [
        (
            "RequestedService",
            vec![
                "name: String!",
                "firstTime: StringNumber!",
                "encryptionType: String",
                "reportedBefore: Boolean!",
            ],
        ),
        (
            "ServiceBurst",
            vec![
                "start: StringNumber!",
                "services: StringNumber!",
                "newServices: StringNumber!",
            ],
        ),
        (
            "ListedAddressLogonDetail",
            vec![
                "account: String!",
                "logonKind: LogonKind!",
                "sources: [ListedLogonSource!]!",
                "sourcesTotal: StringNumber!",
                "truncated: StringNumber!",
            ],
        ),
        (
            "ListedLogonSource",
            vec![
                "ip: String!",
                "firstTime: StringNumber!",
                "lastTime: StringNumber!",
                "logons: StringNumber!",
                "listId: String!",
                "listName: String!",
                "listScore: Float!",
                "indicator: String!",
            ],
        ),
        (
            "RoastedAccountLogonDetail",
            vec![
                "account: String!",
                "domains: [String!]!",
                "logonsByKind: LogonsByKind!",
                "endpointIds: [String!]!",
                "endpointsTotal: StringNumber!",
                "firstTime: StringNumber!",
                "lastTime: StringNumber!",
                "requests: [TicketRequester!]!",
                "requestsTruncated: Boolean!",
                "sameClient: Boolean!",
                "truncated: StringNumber!",
            ],
        ),
        (
            "LogonsByKind",
            vec!["windows: LogonCount", "kerberos: LogonCount"],
        ),
        (
            "LogonCount",
            vec![
                "count: StringNumber!",
                "firstTime: StringNumber!",
                "lastTime: StringNumber!",
            ],
        ),
        (
            "TicketRequester",
            vec![
                "account: String!",
                "client: String!",
                "firstTime: StringNumber!",
                "lastTime: StringNumber!",
            ],
        ),
        (
            "KerberoastingStatus",
            vec!["reportedServicesEvicted: StringNumber!"],
        ),
        (
            "ListedAddressLogonStatus",
            vec![
                "reportedSourcesEvicted: StringNumber!",
                "droppedQueueFull: StringNumber!",
                "droppedExpired: StringNumber!",
            ],
        ),
        (
            "RoastedAccountLogonStatus",
            vec![
                "addressesEvicted: StringNumber!",
                "accountMarksEvicted: StringNumber!",
                "addressDetailsEvicted: StringNumber!",
                "settledAddressesEvicted: StringNumber!",
                "watchedAccountsEvicted: StringNumber!",
                "ticketRequestersEvicted: StringNumber!",
                "logonsWithoutHostName: StringNumber!",
                "droppedQueueFull: StringNumber!",
                "droppedExpired: StringNumber!",
            ],
        ),
    ] {
        let header = format!("type {name} {{");
        assert_eq!(members(&sdl, &header), expected, "{name}");
        let prefix = sdl.split_once(&header).unwrap().0.trim_end();
        assert!(
            prefix.ends_with("\"\"\""),
            "{name} needs a type description"
        );
        let body = definition(&sdl, &header);
        for field in &expected {
            let description = body.split_once(field).unwrap().0.trim_end();
            assert!(
                description.ends_with("\"\"\""),
                "{name}.{field} needs a field description"
            );
        }
    }
    let header = "type SignatureEngineStatus {";
    let status = members(&sdl, header);
    for field in [
        "kerberoasting: KerberoastingStatus",
        "listedAddressLogon: ListedAddressLogonStatus",
        "roastedAccountLogon: RoastedAccountLogonStatus",
    ] {
        assert!(status.contains(&field));
        let description = definition(&sdl, header)
            .split_once(field)
            .unwrap()
            .0
            .trim_end();
        assert!(
            description.ends_with("\"\"\""),
            "{field} needs a description"
        );
    }
    for (name, fields) in [
        ("KerberoastingDetail", vec!["historySince"]),
        ("RequestedService", vec!["firstTime"]),
        ("ServiceBurst", vec!["start"]),
        ("ListedLogonSource", vec!["firstTime", "lastTime"]),
        ("RoastedAccountLogonDetail", vec!["firstTime", "lastTime"]),
        ("LogonCount", vec!["firstTime", "lastTime"]),
        ("TicketRequester", vec!["firstTime", "lastTime"]),
    ] {
        let header = format!("type {name} {{");
        for field in fields {
            let prefix = definition(&sdl, &header)
                .split_once(&format!("{field}: "))
                .unwrap()
                .0
                .trim_end();
            let description = prefix
                .strip_suffix("\"\"\"")
                .unwrap()
                .rsplit_once("\"\"\"")
                .unwrap()
                .1;
            assert!(
                description
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .contains("nanoseconds since the Unix epoch"),
                "{name}.{field} needs its time unit"
            );
        }
    }
}

/// The details of the periodic connection, outbound transfer and remote
/// administration models have the shapes clients build on, and every field is
/// described.
#[test]
#[allow(clippy::too_many_lines)] // One entry for each type and enum.
fn connection_transfer_and_admin_details_have_their_shapes() {
    const TRANSFER: &[&str] = &[
        "basis: TransferBasis!",
        "destination: Destination!",
        "sentBytes: StringNumber!",
        "receivedBytes: StringNumber!",
        "dailySent: [DailySentBytes!]!",
        "previousDailyMax: StringNumber!",
        "hostDailyMax: StringNumber!",
        "otherUploadingHosts: StringNumber!",
        "hostFirstSeen: DateTime!",
        "repeated: Boolean!",
        "suppressedDetections: StringNumber!",
        "truncatedRelatedIps: StringNumber!",
    ];
    const ADMIN: &[&str] = &[
        "channels: [RemoteAdminChannel!]!",
        "ports: [Int!]!",
        "operations: [RemoteOperation!]!",
        "newTargets: StringNumber!",
        "usualTargets: StringNumber!",
        "previousMax: StringNumber!",
        "sourceFirstSeen: DateTime!",
        "targetLimitReached: Boolean!",
        "uploadedFile: String",
        "repeated: Boolean!",
        "suppressedDetections: StringNumber!",
        "truncatedRelatedIps: StringNumber!",
    ];

    let sdl = rendered_sdl();
    let types: [(&str, &[&str]); 9] = [
        (
            "PeriodicConnectionsDetail",
            &[
                "destination: Destination!",
                "port: Int!",
                "proto: Int!",
                "checkIns: StringNumber!",
                "medianIntervalSecs: Float!",
                "dispersion: Float!",
                "medianSentBytes: StringNumber!",
                "sentDispersion: Float!",
                "activeHours: Int!",
                "unansweredShare: Float!",
                "otherHosts: StringNumber!",
                "repeated: Boolean!",
                "suppressedDetections: StringNumber!",
                "truncatedRelatedIps: StringNumber!",
            ],
        ),
        ("LargeOutboundTransferDetail", TRANSFER),
        ("NewDestinationUploadDetail", TRANSFER),
        ("RemoteExecutionFirstSeenDetail", ADMIN),
        ("RemoteAdminFirstSeenDetail", ADMIN),
        ("RemoteAdminFanOutDetail", ADMIN),
        (
            "Destination",
            &[
                "name: String!",
                "nameSource: DestinationNameSource!",
                "ports: [Int!]!",
                "internalHosts: StringNumber!",
                "internalShare: Float!",
                "firstSeen: DateTime!",
            ],
        ),
        (
            "DailySentBytes",
            &["day: DateTime!", "sentBytes: StringNumber!"],
        ),
        (
            "RemoteOperation",
            &[
                "interface: RemoteInterface!",
                "opnum: Int!",
                "action: RemoteAction!",
                "technique: String!",
            ],
        ),
    ];
    for (name, expected) in types {
        let header = format!("type {name} {{");
        assert_eq!(members(&sdl, &header), expected, "{name}");
        assert!(
            sdl.contains(&format!("\"\"\"\n{header}")),
            "{name} has a description"
        );
        for field in expected {
            assert!(!description(&sdl, name, field).is_empty(), "{name} {field}");
        }
    }
    for (name, expected) in [
        ("DestinationNameSource", vec!["TLS", "HTTP", "DNS", "NONE"]),
        ("TransferBasis", vec!["HOUR", "DAY", "WEEK"]),
        (
            "RemoteAdminChannel",
            vec![
                "WIN_RM",
                "RDP",
                "SSH",
                "REMOTE_EXECUTION",
                "ADMIN_SHARE",
                "ENCRYPTED_SMB",
            ],
        ),
        (
            "RemoteInterface",
            vec![
                "SERVICE_CONTROL",
                "TASK_SCHEDULER",
                "WMI",
                "LEGACY_TASK",
                "REMOTE_REGISTRY",
            ],
        ),
        ("RemoteAction", vec!["CREATE", "START", "CHANGE", "EXECUTE"]),
    ] {
        assert_eq!(enum_values(&sdl, name), expected, "{name}");
    }
}

/// `newTargets` means something else for each remote administration model, and
/// each type describes only its own meaning.
#[test]
fn remote_administration_targets_are_described_per_model() {
    let sdl = rendered_sdl();
    let types = [
        (
            "RemoteExecutionFirstSeenDetail",
            "The number of distinct internal hosts the source had not used this remote \
             execution interface on before, as far as the engine remembers. The source may have \
             administered them already, over another channel or interface.",
        ),
        (
            "RemoteAdminFirstSeenDetail",
            "The number of distinct internal hosts the source reached over the newly used \
             channel, up to when the detection was made, as far as the engine remembers. The \
             source may have administered them already over another channel.",
        ),
        (
            "RemoteAdminFanOutDetail",
            "The number of distinct internal hosts the source had not administered over any \
             channel before, all channels taken together, as far as the engine remembers.",
        ),
    ];
    for (name, new_targets) in types {
        assert_eq!(
            description(&sdl, name, "newTargets: StringNumber!"),
            new_targets,
            "{name}"
        );
        assert_eq!(
            description(&sdl, name, "previousMax: StringNumber!"),
            "The source's past baseline of new targets that `RemoteAdminFanOut` compares with. \
             It is not necessarily the source's highest past count.",
            "{name}"
        );
    }
}

/// Returns the description of `field`, given with its type, in the type
/// `name`, on one line.
fn description(sdl: &str, name: &str, field: &str) -> String {
    let mut described = String::new();
    let mut open = false;
    for line in definition(sdl, &format!("type {name} {{"))
        .lines()
        .map(str::trim)
    {
        if line == "\"\"\"" {
            open = !open;
            if open {
                described.clear();
            }
        } else if open {
            if !described.is_empty() {
                described.push(' ');
            }
            described.push_str(line);
        } else if line == field {
            return described;
        } else {
            described.clear();
        }
    }
    panic!("{name} has no field {field}");
}

/// Snort's detail shares ET's fields and types while explaining Snort's rule metadata.
#[test]
fn snort_signature_detail_has_the_signature_shape_and_descriptions() {
    let sdl = rendered_sdl();
    assert_eq!(
        members(&sdl, "type SnortSignatureDetail {"),
        members(&sdl, "type EtSignatureDetail {")
    );
    assert!(sdl.contains("A Snort Community rule matched an HTTP raw event."));
    assert!(sdl.contains("The Snort Community rules, from the bundle for Snort 3."));
    assert_eq!(
        description(&sdl, "SnortSignatureDetail", "ruleId: String!"),
        "The rule's `sid`."
    );
    assert_eq!(
        description(&sdl, "SnortSignatureDetail", "ruleRevision: String"),
        "The rule's `rev`."
    );
    assert_eq!(
        description(&sdl, "SnortSignatureDetail", "severity: String!"),
        "Major, Minor or Informational, derived from the rule's priority because Snort rules have no severity of their own."
    );
}

/// The store numbers the events of all alerts together, so the number of an event
/// would tell of the alerts of other customers.
#[test]
fn a_health_alert_event_has_no_number() {
    assert_eq!(
        members(&rendered_sdl(), "type HealthAlertEvent {"),
        [
            "time: StringNumber!",
            "kind: HealthAlertEventKind!",
            "level: HealthAlertLevel!",
            "reason: HealthAlertCloseReason",
        ]
    );
}

/// Client-facing shapes and documentation of the account and IPv6 evidence.
#[test]
#[allow(clippy::too_many_lines)] // Pins all seven details and their shared types together.
fn account_and_ipv6_evidence_has_its_pinned_shapes_and_descriptions() {
    let sdl = rendered_sdl();
    for (name, expected) in [
        (
            "type NetworkPasswordSprayDetail {",
            "accounts:StringNumber! accountList:[AuthAccount!]! servers:[AuthServer!]! failures:StringNumber! unattributedFailures:StringNumber! usualLevel:Float historyDays:StringNumber! lowPerAccountShare:Float! prefix:String truncatedAccounts:StringNumber! truncatedServers:StringNumber! basis:NetworkPasswordSprayBasis! repeated:Boolean! suppressedDetections:StringNumber! truncatedRelatedIps:StringNumber!",
        ),
        (
            "type NetworkPasswordGuessingDetail {",
            "accounts:StringNumber! accountList:[AuthAccount!]! servers:[AuthServer!]! failures:StringNumber! sources:StringNumber! lockedAt:DateTime stale:Boolean! samePassword:Boolean lastSuccessBefore:DateTime perHour:Float! truncatedAccounts:StringNumber! truncatedServers:StringNumber! basis:NetworkPasswordGuessingBasis! repeated:Boolean! suppressedDetections:StringNumber! truncatedRelatedIps:StringNumber!",
        ),
        (
            "type AccountEnumerationDetail {",
            "names:StringNumber! unknownNames:StringNumber! existingNames:StringNumber! accountList:[AuthAccount!]! servers:[AuthServer!]! usualLevel:Float historyDays:StringNumber! prefix:String truncatedAccounts:StringNumber! truncatedServers:StringNumber! basis:AccountEnumerationBasis! repeated:Boolean! suppressedDetections:StringNumber! truncatedRelatedIps:StringNumber!",
        ),
        (
            "type NetworkKerberoastingDetail {",
            "account:String! realm:String services:StringNumber! serviceList:[RequestedServiceTicket!]! weakServices:StringNumber! truncatedServices:StringNumber! sources:[String!]! servers:[AuthServer!]! truncatedServers:StringNumber! basis:NetworkKerberoastingBasis! repeated:Boolean! suppressedDetections:StringNumber! truncatedRelatedIps:StringNumber!",
        ),
        (
            "type AsRepRoastingDetail {",
            "realm:String accounts:StringNumber! accountList:[AuthAccount!]! encryptionTypes:[Int!]! servers:[AuthServer!]! realmAccounts:StringNumber! realmWithoutPreauth:StringNumber! truncatedAccounts:StringNumber! truncatedServers:StringNumber! basis:AsRepRoastingBasis! repeated:Boolean! suppressedDetections:StringNumber! truncatedRelatedIps:StringNumber!",
        ),
        (
            "type RogueIpv6RouterDetail {",
            "role:RouterRole! address:String mac:String optionMac:String duid:String segments:[SegmentRef!]! segmentsTotal:StringNumber! prefixes:[String!]! dnsServers:[String!]! knownDnsServers:[String!]! managed:Boolean! otherConfig:Boolean! routerLifetime:Int redirectTarget:String senders:StringNumber! learned:[LearnedRouter!]! learnedTotal:StringNumber! basis:RogueIpv6RouterBasis! repeated:Boolean! suppressedDetections:StringNumber! truncatedRelatedIps:StringNumber!",
        ),
        (
            "type Ipv6AddressConflictDetail {",
            "address:String! ownerMac:String claimingMac:String! addresses:[String!]! addressesTotal:StringNumber! claims:StringNumber! ownerClaimsAfter:StringNumber! isRouter:Boolean! isDnsServer:Boolean! overrideSeen:Boolean! virtualMac:Boolean! mixedSegment:Boolean! segment:SegmentRef! basis:Ipv6AddressConflictBasis! repeated:Boolean! suppressedDetections:StringNumber! truncatedRelatedIps:StringNumber!",
        ),
        (
            "type AuthServer {",
            "ip:String! port:Int! protocol:AuthProtocol! udp:Boolean! sensor:String! failures:StringNumber!",
        ),
        (
            "type AuthAccount {",
            "name:String! form:AccountForm! domain:String wrongPassword:StringNumber! locked:StringNumber! unknown:StringNumber! last:DateTime! correctCredentialAt:DateTime possiblyCorrect:Boolean!",
        ),
        (
            "type RequestedServiceTicket {",
            "name:String! encryptionType:Int! first:DateTime!",
        ),
        (
            "type LearnedRouter {",
            "role:RouterRole! address:String mac:String duid:String dnsServers:[String!]! segment:SegmentRef!",
        ),
        (
            "type SegmentRef {",
            "sensor:String! inputPort:String! channelVlan:Int vlan:Int",
        ),
        (
            "enum AuthProtocol {",
            "KERBEROS LDAP_SIMPLE LDAP_NTLM HTTP_NTLM SMB_NTLM",
        ),
        ("enum AccountForm {", "SAM UPN DN"),
        ("enum RouterRole {", "ROUTER DHCPV6_SERVER"),
        (
            "enum NetworkPasswordSprayBasis {",
            "BURST HOUR DAY PREFIX UNATTRIBUTED HIGH_BASELINE",
        ),
        (
            "enum NetworkPasswordGuessingBasis {",
            "HOUR DAY NAME_FORMS ALL_SOURCES GROUPED",
        ),
        (
            "enum AccountEnumerationBasis {",
            "HOUR DAY PREFIX HIGH_BASELINE",
        ),
        (
            "enum NetworkKerberoastingBasis {",
            "WEAK_TICKETS NEW_SERVICES NEW_WEB_AND_SQL_SERVICES ACCOUNT_NAMES TICKET_WITHOUT_TGT SINGLE_WEAK_TICKET",
        ),
        ("enum AsRepRoastingBasis {", "ACCOUNT SEVERAL WHOLE_REALM"),
        (
            "enum RogueIpv6RouterBasis {",
            "TOOL_LIKE NEW_DNS LIFETIME_FLAPPING UNKNOWN CONTENT_CHANGED LOCAL_ONLY REDIRECT LATE_SERVER TWO_SERVERS FLOOD LEARNED",
        ),
        (
            "enum Ipv6AddressConflictBasis {",
            "CONTESTED ALTERNATING TAKEN MANY_CLAIMANTS ADDRESS_DENIAL",
        ),
    ] {
        let mut describing = false;
        let mut described = false;
        let mut entries = Vec::new();
        for line in definition(&sdl, name).lines().map(str::trim) {
            if line == "\"\"\"" {
                describing = !describing;
            } else if describing {
                described |= !line.is_empty();
            } else if !line.is_empty() {
                assert!(described, "{name}: {line} has no description");
                entries.push(line.replace(": ", ":"));
                described = false;
            }
        }
        assert_eq!(entries.join(" "), expected, "{name}");
        let before = sdl.split_once(name).unwrap().0.trim_end();
        assert!(before.ends_with("\"\"\""), "{name} has no description");
    }
    for removed in ["LDAP_BRUTE_FORCE", "LdapBruteForceDetail", "LdapCredential"] {
        assert!(!sdl.contains(removed), "{removed}");
    }
    assert!(
        description(&sdl, "AuthAccount", "correctCredentialAt: DateTime").contains("certificate")
    );
    assert!(description(&sdl, "AuthServer", "udp: Boolean!").contains("no proof of who sent it"));
    assert_eq!(
        description(&sdl, "Ipv6AddressConflictDetail", "virtualMac: Boolean!"),
        "The claiming MAC is in a range reserved for VRRP or HSRP."
    );
    for name in ["RogueIpv6RouterDetail", "Ipv6AddressConflictDetail"] {
        let before = sdl.split_once(&format!("type {name} {{")).unwrap().0;
        let summary = before.rsplit("\"\"\"").nth(1).unwrap();
        assert!(summary.contains("no proof of who sent it"), "{name}");
    }
    for (name, value) in [
        ("NetworkPasswordSprayBasis", "HIGH_BASELINE"),
        ("AccountEnumerationBasis", "HIGH_BASELINE"),
        ("AsRepRoastingBasis", "WHOLE_REALM"),
        ("RogueIpv6RouterBasis", "LEARNED"),
    ] {
        assert!(
            definition(&sdl, &format!("enum {name} {{"))
                .contains(&format!("not an attack.\n\t\"\"\"\n\t{value}\n")),
            "{name}.{value} must distinguish a check from an attack"
        );
    }
    let models = definition(&sdl, "enum DetectionModel {");
    let added = [
        "NETWORK_PASSWORD_SPRAY",
        "NETWORK_PASSWORD_GUESSING",
        "ACCOUNT_ENUMERATION",
        "NETWORK_KERBEROASTING",
        "AS_REP_ROASTING",
        "ROGUE_IPV6_ROUTER",
        "IPV6_ADDRESS_CONFLICT",
        "REMOTE_FILE_ENCRYPTION",
        "CREDENTIAL_STORE_READ",
    ];
    let mut previous = models.find("YARA_SIGNATURE").unwrap();
    for model in added {
        let position = models.find(&format!("\n\t{model}\n")).unwrap();
        assert!(position > previous, "{model}");
        previous = position;
    }
    let union = sdl
        .lines()
        .find(|line| line.starts_with("union Detail ="))
        .unwrap();
    assert!(union.ends_with("SnortSignatureDetail | YaraSignatureDetail | NetworkPasswordSprayDetail | NetworkPasswordGuessingDetail | AccountEnumerationDetail | NetworkKerberoastingDetail | AsRepRoastingDetail | RogueIpv6RouterDetail | Ipv6AddressConflictDetail | RemoteFileEncryptionDetail | CredentialStoreReadDetail | ReverseConnectionDetail"));
    let kinds = definition(&sdl, "enum RawEventKind {");
    assert!(kinds.find("\n\tDHCPV6\n").unwrap() > kinds.find("\n\tMACOS_EVENT\n").unwrap());
    assert!(kinds.find("\n\tNDP\n").unwrap() > kinds.find("\n\tDHCPV6\n").unwrap());
}

/// The SMB file evidence types keep their field names, nullability and descriptions.
#[test]
#[allow(clippy::too_many_lines)] // Pins both details, shared types and the two bodies together.
fn smb_file_detection_types_have_their_pinned_shapes_and_descriptions() {
    let sdl = rendered_sdl();
    for (name, fields) in [
        (
            "RemoteFileEncryptionDetail",
            &[
                "bases: [RemoteFileEncryptionBasis!]!",
                "lostFiles: StringNumber!",
                "counts: [RemoteFileEncryptionCount!]!",
                "writtenFiles: StringNumber!",
                "servers: [SmbServer!]!",
                "sources: [String!]!",
                "shares: [String!]!",
                "newSuffix: String",
                "examples: [RenamedFile!]!",
                "readBytes: StringNumber!",
                "writtenBytes: StringNumber!",
                "usualLevel: StringNumber",
                "historyDays: StringNumber!",
                "account: AuthAccount",
                "truncatedServers: StringNumber!",
                "repeated: Boolean!",
                "suppressedDetections: StringNumber!",
                "truncatedRelatedIps: StringNumber!",
            ][..],
        ),
        (
            "CredentialStoreReadDetail",
            &[
                "servers: [SmbServer!]!",
                "share: String!",
                "files: [String!]!",
                "registrySave: Boolean!",
                "readBytes: StringNumber!",
                "writtenBytes: StringNumber!",
                "account: AuthAccount",
                "previousDays: StringNumber!",
                "truncatedServers: StringNumber!",
                "repeated: Boolean!",
                "suppressedDetections: StringNumber!",
                "truncatedRelatedIps: StringNumber!",
            ][..],
        ),
        (
            "RemoteFileEncryptionCount",
            &["basis: RemoteFileEncryptionBasis!", "count: StringNumber!"][..],
        ),
        (
            "SmbServer",
            &[
                "address: String!",
                "files: StringNumber!",
                "sensor: String!",
            ][..],
        ),
        (
            "RenamedFile",
            &["share: String!", "name: String!", "newName: String"][..],
        ),
    ] {
        let header = format!("type {name} {{");
        assert_eq!(members(&sdl, &header), fields, "{name}");
        assert!(sdl.contains(&format!("\"\"\"\n{header}")));
        for field in fields {
            assert!(!description(&sdl, name, field).is_empty(), "{name} {field}");
        }
    }
    let values = [
        "BURST",
        "HOUR",
        "DAY",
        "MASS",
        "SAME_NEW_SUFFIX",
        "SERVER",
        "HUGE_FILES",
        "HIGH_BASELINE",
    ];
    assert_eq!(enum_values(&sdl, "RemoteFileEncryptionBasis"), values);
    let body = definition(&sdl, "enum RemoteFileEncryptionBasis {");
    for value in values {
        assert!(body.contains(&format!("\"\"\"\n\t{value}\n")), "{value}");
    }
    for (name, previous, fields) in [
        (
            "SmbBody",
            "serverGuid: String!",
            &[
                "minWriteOffset: StringNumber!",
                "setFileSize: StringNumber!",
                "renameReplaces: Boolean!",
                "createOptions: StringNumber!",
                "fileAttributes: StringNumber!",
                "serverFlags: StringNumber!",
            ][..],
        ),
        (
            "DceRpcBody",
            "omittedRequests: StringNumber!",
            &[
                "pipe: String!",
                "sessionId: StringNumber!",
                "fid: String!",
                "serverGuid: String!",
            ][..],
        ),
    ] {
        let header = format!("type {name} {{");
        let all = members(&sdl, &header);
        let start = all.iter().position(|field| *field == previous).unwrap() + 1;
        assert_eq!(&all[start..start + fields.len()], fields);
        assert_eq!(all[start + fields.len()], "inputPort: String!");
        for field in fields {
            assert!(!description(&sdl, name, field).is_empty(), "{name} {field}");
        }
    }
    let union = sdl
        .lines()
        .find(|line| line.starts_with("union Detail ="))
        .unwrap();
    assert!(union.ends_with(
        " | RemoteFileEncryptionDetail | CredentialStoreReadDetail | ReverseConnectionDetail"
    ));
    assert!(enum_values(&sdl, "DetectionModel").ends_with(&[
        "REMOTE_FILE_ENCRYPTION".to_string(),
        "CREDENTIAL_STORE_READ".to_string(),
        "REVERSE_CONNECTION".to_string()
    ]));
}

/// Descriptions distinguish observed SMB evidence from unknown or ambiguous values.
#[test]
#[allow(clippy::too_many_lines)] // One table pins the related evidence and unknown-value meanings.
fn smb_file_evidence_describes_unknowns_and_ambiguous_evidence() {
    let sdl = rendered_sdl();
    for (name, field, phrases) in [
        (
            "SmbBody",
            "fileName: String!",
            &["`#`", "lowercase hexadecimal"][..],
        ),
        (
            "SmbBody",
            "fileSize: StringNumber!",
            &["open was not seen", "4294967295"],
        ),
        (
            "SmbBody",
            "resourceType: Int!",
            &[
                "open was not seen",
                "4294967295",
                "0 for a disk",
                "2 for a pipe",
                "3 for a printer",
            ],
        ),
        (
            "SmbBody",
            "dialect: Int!",
            &[
                "767 (0x02ff)",
                "SMB2 or SMB3",
                "0 when not even that is known",
            ],
        ),
        (
            "SmbBody",
            "readBytes: StringNumber!",
            &["success", "server"],
        ),
        (
            "SmbBody",
            "writeBytes: StringNumber!",
            &["success", "server"],
        ),
        (
            "SmbBody",
            "minWriteOffset: StringNumber!",
            &[
                "without appending writes",
                "success",
                "server",
                "18446744073709551615",
                "below `fileSize`",
                "overwritten",
            ],
        ),
        (
            "SmbBody",
            "setFileSize: StringNumber!",
            &[
                "smallest file length",
                "success",
                "server",
                "18446744073709551615",
            ],
        ),
        (
            "SmbBody",
            "renameReplaces: Boolean!",
            &["success", "server", "does not say that such a file existed"],
        ),
        (
            "SmbBody",
            "newFileName: String!",
            &["last new name", "hard link", "replace an existing file"],
        ),
        (
            "SmbBody",
            "encrypted: Boolean!",
            &["compression covers the command", "content cannot be read"],
        ),
        (
            "SmbBody",
            "continued: Boolean!",
            &[
                "later record",
                "open was not seen",
                "not a new successful logon",
                "refused setup is an attempt of its own",
            ],
        ),
        (
            "SmbBody",
            "createOptions: StringNumber!",
            &["bit mask", "0 when unknown"],
        ),
        (
            "SmbBody",
            "fileAttributes: StringNumber!",
            &["open response", "bit mask", "0 when unknown"],
        ),
        (
            "SmbBody",
            "serverFlags: StringNumber!",
            &[
                "SessionFlags",
                "ShareFlags",
                "`command`",
                "0 in every other record",
                "also a real value",
            ],
        ),
        (
            "DceRpcBody",
            "pipe: String!",
            &[
                "open request",
                "host name",
                "Empty over TCP",
                "open was not seen",
            ],
        ),
        (
            "DceRpcBody",
            "sessionId: StringNumber!",
            &["opened the pipe", "0 when unknown or over TCP"],
        ),
        (
            "DceRpcBody",
            "fid: String!",
            &["SmbBody.fid", "All 0 over TCP", "even when `pipe` is empty"],
        ),
        (
            "DceRpcBody",
            "serverGuid: String!",
            &["SmbBody.serverGuid", "All 0 over TCP or when unknown"],
        ),
        (
            "DceRpcBody",
            "context: [DceRpcContext!]!",
            &[
                "Later records",
                "accepted contexts",
                "response was not seen",
            ],
        ),
        (
            "DceRpcContext",
            "acceptance: Int!",
            &[
                "0 both for an accepted context",
                "response was not seen",
                "`transferSyntax` is 0",
                "over TCP",
            ],
        ),
        (
            "RemoteFileEncryptionDetail",
            "counts: [RemoteFileEncryptionCount!]!",
            &[
                "same order",
                "HIGH_BASELINE",
                "without the usual level",
                "`usualLevel` belongs to the first",
                "time span",
                "smaller than `lostFiles`",
                "Which files count depends on the basis",
            ],
        ),
        (
            "SmbServer",
            "files: StringNumber!",
            &[
                "lost files",
                "RemoteFileEncryptionDetail",
                "files read or written",
                "CredentialStoreReadDetail",
            ],
        ),
        (
            "CredentialStoreReadDetail",
            "registrySave: Boolean!",
            &[
                "Saving registry keys was requested",
                "neither which key nor",
                "request was accepted",
            ],
        ),
    ] {
        let doc = description(&sdl, name, field);
        for phrase in phrases {
            assert!(doc.contains(phrase), "{name}.{field} needs {phrase}: {doc}");
        }
    }
    for name in ["RemoteFileEncryptionDetail", "CredentialStoreReadDetail"] {
        let doc = description(&sdl, name, "account: AuthAccount");
        for phrase in [
            "Only `name`, `form`, `domain` and `last`",
            "Counts are 0",
            "`correctCredentialAt`",
            "null",
            "`possiblyCorrect` is false",
            "account's logons",
        ] {
            assert!(doc.contains(phrase), "{name}.account needs {phrase}: {doc}");
        }
    }
    let basis = definition(&sdl, "enum RemoteFileEncryptionBasis {");
    for phrase in [
        "moving or deleting",
        "say that they were encrypted",
        "something",
        "to check, not an attack",
        "Stands alone in `bases`",
    ] {
        assert!(basis.contains(phrase), "{phrase}");
    }
    for name in [
        "RemoteExecutionFirstSeenDetail",
        "RemoteAdminFirstSeenDetail",
        "RemoteAdminFanOutDetail",
    ] {
        let doc = description(&sdl, name, "uploadedFile: String");
        assert!(doc.contains("Supporting evidence; null does not mean nothing was uploaded."));
    }
}

/// YARA detail and scan status expose stored attribution and exact wide counts.
#[test]
fn yara_details_and_scan_status_have_pinned_shapes() {
    let sdl = rendered_sdl();
    for (name, expected) in [
        (
            "YaraSignatureDetail",
            vec![
                "source: SignatureSource!",
                "sourceVersion: String!",
                "converterVersion: String!",
                "rules: [YaraMatchedRule!]!",
                "otherRules: [YaraRulesByAuthor!]!",
                "omittedRules: StringNumber!",
                "scannedBytes: StringNumber!",
                "truncated: Boolean!",
                "endpointCapReached: Boolean!",
            ],
        ),
        (
            "YaraMatchedRule",
            vec![
                "ruleId: String!",
                "title: String!",
                "author: String!",
                "severity: String!",
                "score: Int",
                "reference: String",
                "licenseUrl: String!",
                "strings: [YaraMatchedString!]!",
            ],
        ),
        (
            "YaraMatchedString",
            vec![
                "name: String!",
                "offset: StringNumber!",
                "length: StringNumber!",
            ],
        ),
        (
            "YaraRulesByAuthor",
            vec!["author: String!", "ruleIds: [String!]!"],
        ),
        (
            "YaraScanStatus",
            vec![
                "scanned: StringNumber!",
                "droppedQueueFull: StringNumber!",
                "droppedTimeout: StringNumber!",
                "droppedReload: StringNumber!",
                "droppedError: StringNumber!",
                "detectionsOverCap: StringNumber!",
                "affected: [YaraAffectedEndpoint!]!",
                "affectedOthers: YaraAffectedOthers!",
            ],
        ),
        (
            "YaraAffectedEndpoint",
            vec!["endpointId: ID!", "count: StringNumber!"],
        ),
        (
            "YaraAffectedOthers",
            vec!["endpoints: StringNumber!", "count: StringNumber!"],
        ),
    ] {
        let header = format!("type {name} {{");
        assert_eq!(members(&sdl, &header), expected, "{name}");
        assert!(
            sdl.contains(&format!("\"\"\"\n{header}")),
            "{name} needs a description"
        );
        for field in expected {
            assert!(!description(&sdl, name, field).is_empty(), "{name} {field}");
        }
    }
    assert!(members(&sdl, "type SignatureEngineStatus {").contains(&"yara: YaraScanStatus"));
}

/// Descriptions explain attribution duties, scan totals and endpoint accounting.
#[test]
fn yara_descriptions_explain_attribution_counts_and_source() {
    let sdl = rendered_sdl();
    assert!(
        description(&sdl, "SignatureEngineStatus", "yara: YaraScanStatus")
            .contains("smaller count means the engine restarted")
    );
    assert!(sdl.contains("The YARA rules of the YARA-Forge `core` package."));
    assert!(sdl.contains("There is one detection per script content, however many rules matched."));
    for name in ["YaraMatchedRule", "YaraRulesByAuthor"] {
        let author = description(&sdl, name, "author: String!");
        assert!(author.contains("licenses require the author"));
        assert!(author.contains("show its author with it"));
    }
    assert_eq!(
        description(&sdl, "YaraMatchedRule", "ruleId: String!"),
        "The rule's name in the package."
    );
    assert_eq!(
        description(&sdl, "YaraRulesByAuthor", "ruleIds: [String!]!"),
        "The rules' names in the package."
    );
    assert!(
        description(&sdl, "YaraAffectedOthers", "endpoints: StringNumber!")
            .contains("still keeps a sum")
    );
    assert!(
        description(&sdl, "YaraAffectedOthers", "count: StringNumber!")
            .contains("all other endpoints")
    );
}

#[test]
#[allow(clippy::too_many_lines)] // One table pins the complete backup API contract.
fn installation_backups_have_the_web_contract_and_replace_unused_configuration() {
    let sdl = rendered_sdl();
    assert!(members(&sdl, "type Query {").contains(&"installationBackup: InstallationBackup"));
    for (name, fields) in [
        (
            "InstallationBackup",
            vec![
                "observed: StringNumber!",
                "setUp: Boolean!",
                "refusal: InstallationBackupReason",
                "generation: String",
                "generationStarted: StringNumber",
                "recoveryFileConfirmed: Boolean",
                "directory: String",
                "freeBytes: StringNumber",
                "lastSet: InstallationBackupCompletion",
                "lastDelta: InstallationBackupCompletion",
                "lastSetFailure: InstallationBackupFailure",
                "lastDeltaFailure: InstallationBackupFailure",
                "followUpDue: Boolean!",
            ],
        ),
        (
            "InstallationBackupCompletion",
            vec![
                "number: StringNumber!",
                "copyStarted: StringNumber!",
                "completed: StringNumber!",
                "missing: [InstallationBackupMissingData!]!",
            ],
        ),
        (
            "InstallationBackupMissingData",
            vec![
                "host: String!",
                "data: InstallationBackupData!",
                "lastComplete: StringNumber",
            ],
        ),
        (
            "InstallationBackupFailure",
            vec![
                "time: StringNumber!",
                "number: StringNumber",
                "reason: InstallationBackupReason!",
                "host: String",
                "detail: String!",
            ],
        ),
        (
            "HealthAlertInstallationBackupTarget",
            vec!["backup: InstallationBackupKind!"],
        ),
        (
            "HealthAlertBackupDataTarget",
            vec!["host: String!", "data: InstallationBackupData!"],
        ),
    ] {
        assert_eq!(members(&sdl, &format!("type {name} {{")), fields, "{name}");
        for field in fields {
            assert!(!description(&sdl, name, field).is_empty(), "{name}.{field}");
        }
    }
    assert_eq!(
        enum_values(&sdl, "InstallationBackupKind"),
        ["SET", "DELTA"]
    );
    assert_eq!(
        enum_values(&sdl, "InstallationBackupData"),
        ["EVIDENCE", "INVESTIGATION_AGENT"]
    );
    assert_eq!(
        enum_values(&sdl, "InstallationBackupReason"),
        [
            "NOT_SET_UP",
            "OTHER_GENERATION",
            "CONFIRMATION_MODE",
            "RESTORE_STATE_UNREADABLE",
            "INSTALLATION_RUNNING",
            "BUSY",
            "NOT_ANCHOR",
            "UNKNOWN_RUN",
            "NO_KEY_LEFT",
            "STORAGE_NOT_PREPARED",
            "STORAGE_UNAVAILABLE",
            "STORAGE_FULL",
            "TIMED_OUT",
            "INSTALLATION_STARTED",
            "INTERRUPTED",
            "VERSION_CHANGED",
            "HOST_UNAVAILABLE",
            "OTHER",
        ]
    );
    assert!(enum_values(&sdl, "HealthAlertKind").ends_with(&[
        "BACKUP_SET_OVERDUE".into(),
        "BACKUP_DELTA_OVERDUE".into(),
        "BACKUP_DATA_INCOMPLETE".into(),
    ]));
    assert!(members(&sdl, "type HealthAlert {").contains(&"lastBackup: StringNumber"));
    let union = sdl
        .lines()
        .find(|line| line.starts_with("union HealthAlertTarget ="))
        .unwrap();
    assert!(
        union.ends_with(" | HealthAlertInstallationBackupTarget | HealthAlertBackupDataTarget")
    );
    for removed in [
        "setBackupConfig",
        "updateBackupConfig",
        "backupConfig",
        "BackupConfig",
        "BackupConfigInput",
    ] {
        assert!(!sdl.contains(removed), "{removed} remains in the schema");
    }
}

/// Clients build on the names, types and nullability of rule likeness.
#[test]
#[allow(clippy::too_many_lines)]
fn rule_likeness_has_its_pinned_shape_and_descriptions() {
    let sdl = rendered_sdl();
    assert!(sdl.contains("union RuleLikeness = RuleComparison | RuleNotCompared\n"));
    assert_eq!(
        enum_values(&sdl, "RuleNotComparedReason"),
        [
            "DISABLED",
            "TOO_FEW_RULES",
            "TOO_FEW_SAMPLES",
            "OUT_OF_TIME",
            "NOT_CARRIED"
        ]
    );
    for (name, expected) in [
        ("RuleNotCompared", vec!["reason: RuleNotComparedReason!"]),
        (
            "RuleComparison",
            vec![
                "rulesDigest: String!",
                "measuredAt: DateTime!",
                "rules: StringNumber!",
                "rulesSkipped: StringNumber!",
                "sourceSamples: StringNumber!",
                "recordSamples: StringNumber!",
                "total: StringNumber",
                "valueTruncated: Boolean!",
                "rulesUnchecked: StringNumber!",
                "siteWordsKnown: Boolean!",
                "rulesTurnedOff: Boolean!",
                "candidates: [RuleCandidate!]!",
            ],
        ),
        (
            "RuleCandidate",
            vec![
                "matchedWords: [String!]!",
                "matchedTotal: StringNumber!",
                "members: [RuleMember!]!",
                "membersTotal: StringNumber",
                "highestSeverity: String",
            ],
        ),
        (
            "RuleMember",
            vec![
                "source: SignatureSource!",
                "ruleId: String!",
                "title: String!",
                "author: String",
                "classification: String",
                "techniques: [String!]!",
                "severity: String",
                "similarity: Float!",
                "evidence: Float!",
                "matchedSourceSamples: StringNumber!",
                "matchedRecordSamples: StringNumber!",
                "missingWords: StringNumber!",
                "otherWords: StringNumber!",
                "conditionsUnread: Boolean!",
                "exclusionUnread: Boolean!",
            ],
        ),
    ] {
        assert_eq!(members(&sdl, &format!("type {name} {{")), expected);
        for field in expected {
            assert_ne!(description(&sdl, name, field), "", "{name}.{field}");
        }
    }
    for (name, field, text) in [
        (
            "Query",
            "currentRulesDigest: String",
            "null before there is one",
        ),
        (
            "ClusteringModelType",
            "ruleLikeness: Boolean!",
            "has rule likeness",
        ),
        (
            "ClusteringModelType",
            "ruleLikenessDefault: Boolean!",
            "The default of `enabled`",
        ),
        (
            "FarOutlierPrefixDetail",
            "ruleLikeness: RuleLikeness",
            "null when the clustering type has no rule likeness",
        ),
        (
            "Cluster",
            "ruleLikeness: RuleComparison",
            "null until the cluster was compared for the first time",
        ),
        (
            "RuleComparison",
            "rulesTurnedOff: Boolean!",
            "Always false for a detection",
        ),
        (
            "RuleMember",
            "author: String",
            "shows its author with it, as for detections of signature rules",
        ),
    ] {
        let described = description(&sdl, name, field);
        assert!(described.contains(text), "{name}.{field}: {described}");
    }
}

/// Reverse connection evidence keeps its public shape and describes every value.
#[test]
fn reverse_connection_types_have_their_pinned_shapes_and_descriptions() {
    let sdl = rendered_sdl();
    for (name, fields) in [
        (
            "ReverseConnectionDetail",
            &[
                "peer: String!",
                "inboundPeer: String",
                "port: Int!",
                "proto: Int!",
                "inbound: ReverseConnectionLeg!",
                "outbound: ReverseConnectionLeg!",
                "result: ReverseConnectionResult!",
                "delayNs: StringNumber!",
                "inboundConnections: StringNumber!",
                "newDestinations: StringNumber!",
                "usualReverseConnections: StringNumber!",
                "openedDestinations: StringNumber!",
                "hostAcceptingSince: DateTime!",
                "limitReached: Boolean!",
                "technique: String!",
                "repeated: Boolean!",
                "suppressedDetections: StringNumber!",
                "truncatedRelatedIps: StringNumber!",
            ][..],
        ),
        (
            "ReverseConnectionLeg",
            &[
                "origPort: Int!",
                "respPort: Int!",
                "proto: Int!",
                "service: String!",
                "startTime: DateTime!",
                "endTime: DateTime!",
                "origBytes: StringNumber!",
                "respBytes: StringNumber!",
                "sensor: String!",
                "inputPort: String!",
                "channelVlan: Int",
                "vlan: Int",
            ][..],
        ),
    ] {
        let header = format!("type {name} {{");
        assert_eq!(members(&sdl, &header), fields, "{name}");
        assert!(sdl.contains(&format!("\"\"\"\n{header}")));
        for field in fields {
            assert!(!description(&sdl, name, field).is_empty(), "{name}.{field}");
        }
    }
    let values = ["UNANSWERED", "REFUSED", "CONNECTED", "DATA_EXCHANGED"];
    assert_eq!(enum_values(&sdl, "ReverseConnectionResult"), values);
    assert!(sdl.contains("\"\"\"\nenum ReverseConnectionResult {"));
    let body = definition(&sdl, "enum ReverseConnectionResult {");
    for value in values {
        assert!(body.contains(&format!("\"\"\"\n\t{value}\n")));
    }
    assert!(
        sdl.lines()
            .find(|line| line.starts_with("union Detail ="))
            .unwrap()
            .ends_with(" | CredentialStoreReadDetail | ReverseConnectionDetail")
    );
    assert!(enum_values(&sdl, "DetectionModel").ends_with(&[
        "CREDENTIAL_STORE_READ".to_string(),
        "REVERSE_CONNECTION".to_string(),
    ]));
    assert!(definition(&sdl, "enum DetectionModel {").contains("\"\"\"\n\tREVERSE_CONNECTION\n"));
}

/// Descriptions carry the meanings that clients could otherwise misread.
#[test]
fn reverse_connection_descriptions_explain_grouping_outcomes_and_uncertainty() {
    let sdl = rendered_sdl();
    for (name, field, phrases) in [
        (
            "ReverseConnectionDetail",
            "result: ReverseConnectionResult!",
            &["outbound", "at most one side", "grouped detection"][..],
        ),
        (
            "ReverseConnectionDetail",
            "delayNs: StringNumber!",
            &["0 when", "still open", "grouped detection"],
        ),
        (
            "ReverseConnectionDetail",
            "usualReverseConnections: StringNumber!",
            &[
                "lower bound",
                "counted",
                "no other such peer",
                "limitReached",
                "could not tell",
                "does not show that this is unusual",
            ],
        ),
        (
            "ReverseConnectionDetail",
            "technique: String!",
            &["empty when no data was exchanged"],
        ),
        (
            "ReverseConnectionLeg",
            "service: String!",
            &["empty when not recognized"],
        ),
        (
            "DetectionEvent",
            "origin: DetectionOrigin",
            &[
                "ReverseConnection",
                "sensor",
                "origin",
                "opened back",
                "another sensor or channel",
            ],
        ),
    ] {
        let doc = description(&sdl, name, field);
        for phrase in phrases {
            assert!(doc.contains(phrase), "{name}.{field}: {phrase}");
        }
    }
    for phrase in [
        "something to check",
        "does not by itself show",
        "host is compromised",
        "highest-scoring peer not reported yet",
        "related IPs name the others, up to a maximum",
        "`orig` is the side that opened this connection",
        "external",
        "host in `outbound`",
    ] {
        assert!(sdl.contains(phrase), "{phrase}");
    }
    for field in [
        "peer: String!",
        "inboundPeer: String",
        "port: Int!",
        "proto: Int!",
        "inbound: ReverseConnectionLeg!",
        "outbound: ReverseConnectionLeg!",
        "result: ReverseConnectionResult!",
        "delayNs: StringNumber!",
        "inboundConnections: StringNumber!",
    ] {
        assert!(
            description(&sdl, "ReverseConnectionDetail", field).contains("grouped detection"),
            "{field}"
        );
    }
}

#[test]
fn confirmation_mode_api_describes_admission_answers_marks_and_restart() {
    let sdl = rendered_sdl();
    for field in [
        "restoreRecord: RestoreRecord",
        "sensorConfirmations: [SensorConfirmation!]!",
        "markedSensors: [MarkedSensor!]!",
    ] {
        assert!(members(&sdl, "type Query {").contains(&field), "{field}");
    }
    assert_eq!(enum_values(&sdl, "SensorAnswerKind"), ["CORRECT", "MOVED"]);
    assert_eq!(
        members(&sdl, "type RestoreRecord {"),
        [
            "restoredAt: DateTime!",
            "backupTakenAt: DateTime!",
            "confirmationMode: Boolean!"
        ]
    );
    assert_eq!(
        members(&sdl, "type SensorConfirmation {"),
        [
            "sensor: String!",
            "customerId: ID!",
            "customerDeletionInProgress: Boolean!",
            "answer: SensorAnswer"
        ]
    );
    assert_eq!(
        members(&sdl, "type MarkedSensor {"),
        ["sensor: String!", "customerId: ID!", "since: DateTime!"]
    );
    let mutations = members(&sdl, "type Mutation {");
    for field in [
        "answerSensor(sensor: String!, answer: SensorAnswerKind!, movedAt: DateTime): Boolean!",
        "confirmSensors: [String!]!",
        "releaseConfirmationMode: Boolean!",
    ] {
        assert!(mutations.contains(&field), "{field}");
    }
    let release = description(&sdl, "Mutation", "releaseConfirmationMode: Boolean!");
    for text in [
        "CONFIRMATION_SENSORS_UNANSWERED",
        "extensions.sensors",
        "disconnects",
        "restart",
        "retained",
        "sends no signal",
    ] {
        assert!(release.contains(text), "{release}");
    }
    for text in [
        "`CONFIRMATION_MODE` (HTTP 409)",
        "setEndpointActiveList",
        "MAINTENANCE (HTTP 503)",
    ] {
        assert!(sdl.contains(text), "{text}");
    }
}

/// Cluster evidence and outlier addresses extend the existing query shapes.
#[test]
fn cluster_metadata_and_outlier_address_shapes_and_descriptions() {
    let sdl = rendered_sdl();
    for (name, fields) in [
        (
            "ClusterFirstSeen",
            vec!["kind: ClusterFirstSeenKind!", "time: DateTime"],
        ),
        (
            "ClusterColumnValue",
            vec![
                "columnIndex: StringNumber!",
                "common: ClusterCommonValue",
                "median: Float",
            ],
        ),
        (
            "ClusterCommonValue",
            vec!["value: String!", "uniform: Boolean!"],
        ),
        (
            "ClusterSampleEvent",
            vec!["time: DateTime!", "sensor: String!"],
        ),
    ] {
        assert_eq!(sdl.matches(&format!("type {name} {{")).count(), 1);
        assert_eq!(members(&sdl, &format!("type {name} {{")), fields);
        for field in fields {
            assert!(!description(&sdl, name, field).is_empty(), "{name}.{field}");
        }
    }
    assert_eq!(
        enum_values(&sdl, "ClusterFirstSeenKind"),
        ["TRAINING", "ROUND", "UNKNOWN"]
    );
    for (name, fields) in [
        (
            "Cluster",
            vec![
                "firstSeen: ClusterFirstSeen!",
                "columnValues: [ClusterColumnValue!]!",
                "samples: [ClusterSampleEvent!]!",
            ],
        ),
        ("ClusterConnection", vec!["trainedRunId: ID!"]),
        (
            "RankedOutlier",
            vec!["origAddr: IpAddress", "respAddr: IpAddress"],
        ),
        ("SearchFilterInput", vec!["ipAddress: IpAddress"]),
    ] {
        let header = if name == "SearchFilterInput" {
            format!("input {name} {{")
        } else {
            format!("type {name} {{")
        };
        let body = definition(&sdl, &header);
        for field in fields {
            assert!(body.contains(field), "{name}.{field}");
        }
    }
    let query = definition(&sdl, "type Query {");
    for field in ["ids: [ID!]", "firstSeenSince: DateTime", "search: String"] {
        assert!(query.contains(field), "{field}");
    }
    for phrase in [
        "Digits alone must equal a whole value",
        "One trailing /tcp, /udp or /icmp",
        "excluding the column named proto",
        "blank text adds no condition",
    ] {
        assert!(query.contains(phrase), "{phrase}");
    }
    let top = query
        .lines()
        .find(|line| line.trim_start().starts_with("topIpAddresses("))
        .unwrap();
    assert!(!top.contains("previous"));
}

/// The training sample has its pinned shape, and the schema alone says how to
/// decode its records.
#[test]
fn training_sample_has_its_pinned_shape_and_descriptions() {
    let sdl = rendered_sdl();
    for (name, fields) in [
        (
            "TrainingSample",
            vec![
                "trainedRunId: ID!",
                "eventCount: StringNumber!",
                "clusterCount: StringNumber!",
                "outlierCount: StringNumber!",
                "columns: [TrainingSampleColumn!]!",
                "clusters: [TrainingSampleCluster!]!",
                "records: String!",
            ],
        ),
        (
            "TrainingSampleColumn",
            vec![
                "columnIndex: StringNumber!",
                "scale: TrainingSampleScale",
                "texts: [String!]",
            ],
        ),
        (
            "TrainingSampleScale",
            vec!["log: Boolean!", "subtract: Float!", "multiply: Float!"],
        ),
        (
            "TrainingSampleCluster",
            vec![
                "clusterId: ID!",
                "size: StringNumber!",
                "columnValues: [ClusterColumnValue!]!",
            ],
        ),
    ] {
        assert_eq!(members(&sdl, &format!("type {name} {{")), fields);
        for field in fields {
            assert!(!description(&sdl, name, field).is_empty(), "{name}.{field}");
        }
    }
    let query = description(&sdl, "Query", "trainingSample(model: ID!): TrainingSample");
    assert!(query.contains("come from raw events and are not masked"));
    let records = description(&sdl, "TrainingSample", "records: String!");
    for phrase in [
        "standard padded base64",
        "little-endian",
        "4294967295 for an outlier",
        "one `f32` for each column with `scale`",
        "one `u8` for each column with `texts`",
        "255",
    ] {
        assert!(records.contains(phrase), "{phrase}");
    }
}
