//! Resolver tests of the time series generation policies a Semi-supervised
//! Engine (Hog) document selects: the selection rules of `updateNodeDraft`,
//! `insertNode`, `applyNode` and `applyNodeDraft`, the customer change guard,
//! and the uses of a selected policy.

use review_database::{Agent, EndpointRole};

use super::*;
use crate::graphql::{
    logging_test_support::CapturedEvents,
    run_test_support::insert_agent_node,
    store_failure::test_support::{answered, assert_store_failure},
    time_series_generation_test_support::{
        POLICY_CUSTOMER, PolicyFixture, PolicyShape, generator_config, insert_assigned_policy_of,
        insert_generator_node_with, insert_internal_network, insert_policy_of, sensor_name,
        set_generator_config, type_ref,
    },
};

const HOG_KEY: &str = "001.hog";
const HOG_HOST: &str = "hog-a.example.com";
const GENERATOR_HOST: &str = "gen-a.example.com";
const OTHER_STORE_HOST: &str = "store2.example.com";

/// The engine write fixture with a Hog of customer A and the policies its
/// selection tests read.
struct Hogs {
    f: Fixture,
    hog: ModelInstance,
    /// The generator of A writing to the fixture's Data Store.
    generator: ModelInstance,
    /// A `server_daily_tls` and a `host_daily_tls` policy of A assigned to
    /// `generator`.
    typed: [String; 2],
    /// A custom policy of A assigned to `generator`.
    custom: String,
    /// A `server_daily_tls` policy of A with no assignee.
    unassigned: String,
    /// A `server_daily_tls` policy of B assigned to a generator of B writing
    /// to the fixture's Data Store.
    other_customer: String,
    /// A `server_daily_tls` policy of A assigned to a generator writing to
    /// another Data Store.
    elsewhere: String,
}

async fn hogs() -> Hogs {
    let f = fixture().await;
    let (hog, generator, typed, custom, unassigned, other_customer, elsewhere) = {
        let store = f.store();
        insert_internal_network(&store, A);
        insert_internal_network(&store, B);
        let hog = insert_agent_node(
            &store,
            A,
            HOG_HOST,
            HOG_KEY,
            AgentKind::SemiSupervised,
            None,
        );
        let generator = insert_generator_node_with(
            &store,
            GENERATOR_HOST,
            A,
            Some(generator_config(&f.server_name)),
        );
        let other_store = insert_data_store_node(&store, A, OTHER_STORE_HOST);
        let other_generator = insert_generator_node_with(
            &store,
            "gen-a2.example.com",
            A,
            Some(generator_config(&other_store)),
        );
        let generator_b = insert_generator_node_with(
            &store,
            "gen-b.example.com",
            B,
            Some(generator_config(&f.server_name)),
        );
        let server = || Some(type_ref("server_daily_tls", 1));
        let server_shape = PolicyShape::daily_tls(EndpointRole::Destination);
        let assigned = |name: &str, customer, generator, shape, of| {
            insert_assigned_policy_of(&store, name, customer, generator, shape, of).to_string()
        };
        let typed = [
            assigned("server", A, &generator, server_shape, server()),
            assigned(
                "host",
                A,
                &generator,
                PolicyShape::daily_tls(EndpointRole::Source),
                Some(type_ref("host_daily_tls", 1)),
            ),
        ];
        let custom = assigned("custom", A, &generator, server_shape, None);
        let unassigned = insert_policy_of(
            &store,
            "unassigned",
            A,
            &[&sensor_name(GENERATOR_HOST)],
            server_shape,
            server(),
        )
        .to_string();
        let other_customer = assigned("of b", B, &generator_b, server_shape, server());
        let elsewhere = assigned("elsewhere", A, &other_generator, server_shape, server());
        (
            hog,
            generator,
            typed,
            custom,
            unassigned,
            other_customer,
            elsewhere,
        )
    };
    Hogs {
        f,
        hog,
        generator,
        typed,
        custom,
        unassigned,
        other_customer,
        elsewhere,
    }
}

/// Returns a Hog document reading from the Data Store `giganto_name` and
/// selecting `sources`.
fn hog_doc(giganto_name: &str, sources: &[&str]) -> String {
    format!(
        "giganto_name = {giganto_name:?}\ntime_series_sources = {}\n",
        serde_json::to_string(sources).unwrap()
    )
}

/// Returns the code, `field`, `value` and `agentKey` of the single error of
/// `res`.
fn hog_refused(res: &async_graphql::Response) -> (String, String, String, String) {
    let (_, extensions) = single_error(res);
    let get = |key: &str| match &extensions[key] {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    (get("code"), get("field"), get("value"), get("agentKey"))
}

/// Returns the expected refusal tuple of a Hog document.
fn expected(code: &str, field: &str, value: &str) -> (String, String, String, String) {
    (
        code.to_string(),
        field.to_string(),
        value.to_string(),
        HOG_KEY.to_string(),
    )
}

/// Returns the stored `time_series_policies` of `config`.
fn completed_policies(config: &str) -> toml::Table {
    let document: toml::Table = config.parse().expect("a TOML config");
    document
        .get("time_series_policies")
        .and_then(toml::Value::as_table)
        .cloned()
        .expect("a time_series_policies table")
}

impl Hogs {
    /// Returns a Hog document reading from the fixture's Data Store and
    /// selecting `sources`.
    fn doc(&self, sources: &[&str]) -> String {
        hog_doc(&self.f.server_name, sources)
    }

    fn hog_agent(&self) -> Agent {
        self.f.agent(&self.hog)
    }

    async fn save(&self, draft: Option<&str>) -> async_graphql::Response {
        self.f.save(&self.hog, draft).await
    }

    async fn apply_through(&self, mutation: &str) -> async_graphql::Response {
        let node = self.f.node(self.hog.node_id);
        let query = if mutation == "applyNode" {
            apply(&node)
        } else {
            apply_draft(&node)
        };
        self.f.sec(&query, &[A]).await
    }

    /// Stores `config` and `draft` on the Hog through the agent row, which
    /// checks nothing.
    fn seed(&self, config: Option<&str>, draft: Option<&str>) {
        let old = self.hog_agent();
        let mut new = old.clone();
        new.config = config.map(super::config);
        new.draft = draft.map(super::config);
        self.f
            .store()
            .agents_map()
            .update(&old, &new)
            .expect("update agent row");
    }

    /// Returns the refusal of `document` by a draft save of the Hog, then
    /// checks that `applyNode` and `applyNodeDraft` of it as the stored
    /// draft refuse it alike, leaving nothing stored.
    async fn refused_everywhere(&self, document: &str) -> (String, String, String, String) {
        let saved = hog_refused(&self.save(Some(document)).await);
        assert_eq!(self.hog_agent().draft, None, "{document}");
        self.seed(None, Some(document));
        for mutation in MUTATIONS {
            let applied = hog_refused(&self.apply_through(mutation).await);
            assert_eq!(applied, saved, "{mutation}: {document}");
            assert_eq!(self.hog_agent().config, None, "{mutation}");
        }
        self.seed(None, None);
        saved
    }

    /// Checks that a draft save of `document` stores it as written, and that
    /// each apply of it is accepted, then clears the Hog's documents.
    async fn accepted_everywhere(&self, document: &str) {
        for mutation in MUTATIONS {
            ok(self.save(Some(document)).await);
            assert_eq!(
                self.hog_agent().draft.as_ref().map(AsRef::as_ref),
                Some(document)
            );
            let res = self.apply_through(mutation).await;
            assert!(res.errors.is_empty(), "{mutation}: {document}: {res:?}");
            assert!(self.hog_agent().config.is_some(), "{mutation}");
            self.seed(None, None);
        }
    }

    /// Returns the refusal of a new node of customer A with a Hog whose
    /// draft is `document`, which leaves no node stored.
    async fn insert_refused(&self, document: &str) -> (String, String, String, String) {
        let before = self.node_count();
        let res = self.f.sec(&insert_hog_node(A, document), &[A]).await;
        assert_eq!(self.node_count(), before, "{document}");
        hog_refused(&res)
    }

    fn node_count(&self) -> usize {
        self.f.store().node_map().count().expect("count nodes")
    }

    fn policy_uses(id: &str) -> String {
        format!(
            "{{ timeSeriesGenerationPolicy(id: \"{id}\") {{ \
                usedBy {{ kind name nodeId agentKey detectorId applied pending }} }} }}"
        )
    }
}

/// Returns the `insertNode` of a node of `customer_id` with a Hog whose
/// draft is `draft`.
fn insert_hog_node(customer_id: u32, draft: &str) -> String {
    format!(
        "mutation {{ insertNode(name: \"new hog\", customerId: \"{customer_id}\", \
         description: \"\", hostname: \"new-hog.example.com\", agents: [{{ kind: \
         SEMI_SUPERVISED, key: {key}, status: ENABLED, draft: {draft} }}], \
         externalServices: []) }}",
        key = gql(HOG_KEY),
        draft = gql(draft),
    )
}

// ---------------------------------------------------------------------------
// Accepted selections

#[tokio::test]
async fn a_selection_of_two_typed_policies_is_saved_and_applied() {
    let h = hogs().await;
    let document = h.doc(&[&h.typed[0], &h.typed[1]]);
    ok(h.save(Some(&document)).await);
    assert_eq!(
        h.hog_agent().draft.as_ref().map(AsRef::as_ref),
        Some(document.as_str())
    );

    for mutation in MUTATIONS {
        h.seed(None, Some(&document));
        let res = h.apply_through(mutation).await;
        assert!(res.errors.is_empty(), "{mutation}: {res:?}");
        let config = h.hog_agent().config.expect("an applied config");
        let policies = completed_policies(config.as_ref());
        assert_eq!(
            policies.keys().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from(h.typed.clone()),
            "{mutation}"
        );
        assert_eq!(
            policies[&h.typed[0]]["type"].as_str(),
            Some("server_daily_tls")
        );
        assert_eq!(
            policies[&h.typed[1]]["type"].as_str(),
            Some("host_daily_tls")
        );

        // The applied document, `time_series_policies` included, saves and
        // applies again, as written or with its entries in another order.
        let applied = config.as_ref().to_string();
        ok(h.save(Some(&applied)).await);
        let reordered = format!(
            "{}\n[time_series_policies]\n{:?} = {}\n{:?} = {}\n",
            h.doc(&[&h.typed[0], &h.typed[1]]),
            h.typed[1],
            inline(&policies[&h.typed[1]]),
            h.typed[0],
            inline(&policies[&h.typed[0]]),
        );
        ok(h.save(Some(&reordered)).await);
        let res = h.apply_through(mutation).await;
        assert!(res.errors.is_empty(), "{mutation}: {res:?}");
        h.seed(None, None);
    }
}

/// Returns `value` written as an inline TOML value.
fn inline(value: &toml::Value) -> String {
    value.to_string()
}

#[tokio::test]
async fn an_empty_or_absent_selection_passes() {
    let h = hogs().await;
    h.accepted_everywhere(&h.doc(&[])).await;
    h.accepted_everywhere(&format!("giganto_name = {:?}\n", h.f.server_name))
        .await;
    // No Data Store is needed without a selection.
    h.accepted_everywhere("time_series_sources = []\n").await;
    h.accepted_everywhere("time_series_sources = []\ntime_series_policies = {}\n")
        .await;
    h.accepted_everywhere("[detection_models.port_scan]\nenabled = true\n")
        .await;
    // A new node takes a Hog with no selection too.
    let res =
        h.f.sec(&insert_hog_node(A, "time_series_sources = []\n"), &[A])
            .await;
    ok(res);
}

// ---------------------------------------------------------------------------
// Refused selections

#[tokio::test]
async fn a_malformed_selection_is_refused_as_an_invalid_document() {
    let h = hogs().await;
    for (document, field, value) in [
        (
            "time_series_sources = \"42\"\n",
            "time_series_sources",
            "\"42\"",
        ),
        (
            "time_series_sources = { a = 1 }\n",
            "time_series_sources",
            "{ a = 1 }",
        ),
        (
            "[[time_series_sources]]\na = 1\n",
            "time_series_sources",
            "[{ a = 1 }]",
        ),
        (
            "time_series_sources = [\"1\", 2]\n",
            "time_series_sources[1]",
            "2",
        ),
        (
            "time_series_sources = [[\"1\"]]\n",
            "time_series_sources[0]",
            "[\"1\"]",
        ),
        ("time_series_policies = []\n", "time_series_policies", "[]"),
        (
            "time_series_sources = []\ntime_series_policies = 1\n",
            "time_series_policies",
            "1",
        ),
        (
            "[[time_series_policies]]\na = 1\n",
            "time_series_policies",
            "[{ a = 1 }]",
        ),
    ] {
        let refused = h.refused_everywhere(document).await;
        assert_eq!(
            refused,
            expected("INVALID_DOCUMENT", field, value),
            "{document}"
        );
        assert_eq!(h.insert_refused(document).await, refused, "{document}");
    }
}

#[tokio::test]
async fn a_malformed_selection_beside_a_malformed_section_is_refused_for_the_section() {
    let h = hogs().await;
    let document = "time_series_sources = 1\n[detection_models.port_scan]\nenabled = 1\n";
    assert_eq!(
        h.refused_everywhere(document).await,
        expected(
            "INVALID_DOCUMENT",
            "detection_models.port_scan.enabled",
            "1"
        )
    );
}

#[tokio::test]
async fn a_well_formed_selection_beside_a_malformed_section_is_checked_and_saved() {
    const SECTION: &str = "[detection_models.port_scan]\nenabled = 1\n";
    let h = hogs().await;
    let section_refused = expected(
        "INVALID_DOCUMENT",
        "detection_models.port_scan.enabled",
        "1",
    );
    // The draft saves as before; Apply refuses its section.
    for selection in [h.doc(&[]), h.doc(&[&h.typed[0], &h.typed[1]])] {
        let document = format!("{selection}{SECTION}");
        for mutation in MUTATIONS {
            ok(h.save(Some(&document)).await);
            assert_eq!(
                h.hog_agent().draft.as_ref().map(AsRef::as_ref),
                Some(document.as_str())
            );
            let res = h.apply_through(mutation).await;
            assert_eq!(hog_refused(&res), section_refused, "{mutation}: {document}");
            assert_eq!(h.hog_agent().config, None, "{mutation}");
            h.seed(None, None);
        }
    }
    // The selection is still checked.
    let document = format!("{}{SECTION}", h.doc(&[&h.typed[0], &h.unassigned]));
    assert_eq!(
        h.refused_everywhere(&document).await,
        expected(
            "SOURCE_NOT_ALLOWED",
            "time_series_sources[1]",
            &h.unassigned
        )
    );
    let document = format!(
        "{}time_series_policies = {{}}\n{SECTION}",
        h.doc(&[&h.typed[0]])
    );
    assert_eq!(
        h.refused_everywhere(&document).await,
        expected("SOURCES_INCOMPATIBLE", "time_series_policies", "")
    );
}

#[tokio::test]
async fn each_entry_must_be_an_assigned_policy_of_the_customer() {
    let h = hogs().await;
    let first = h.typed[0].as_str();
    let padded = format!("0{first}");
    for (entry, code) in [
        (h.other_customer.as_str(), "SOURCE_NOT_ALLOWED"),
        ("999999", "SOURCE_NOT_ALLOWED"),
        ("abc", "SOURCE_NOT_ALLOWED"),
        (padded.as_str(), "SOURCE_NOT_ALLOWED"),
        (h.unassigned.as_str(), "SOURCE_NOT_ALLOWED"),
        (first, "DUPLICATE_ENTRY"),
        (h.custom.as_str(), "SOURCES_INCOMPATIBLE"),
    ] {
        let document = h.doc(&[first, entry]);
        assert_eq!(
            h.refused_everywhere(&document).await,
            expected(code, "time_series_sources[1]", entry),
            "{entry}"
        );
        // A new node has no applied profile, so its first entry is refused.
        assert_eq!(
            h.insert_refused(&document).await,
            expected("SOURCE_NOT_ALLOWED", "time_series_sources[0]", first),
            "{entry}"
        );
    }
    // Entries are checked in order: an earlier refusal wins.
    assert_eq!(
        h.refused_everywhere(&h.doc(&[&h.custom, "999999"])).await,
        expected("SOURCES_INCOMPATIBLE", "time_series_sources[0]", &h.custom)
    );
}

#[tokio::test]
async fn a_node_with_no_applied_profile_can_select_no_policy() {
    let h = hogs().await;
    let profile = h.f.node(h.hog.node_id).profile;
    h.f.set_profiles(h.hog.node_id, None, profile);
    assert_eq!(
        hog_refused(&h.save(Some(&h.doc(&[&h.typed[0]]))).await),
        expected("SOURCE_NOT_ALLOWED", "time_series_sources[0]", &h.typed[0])
    );
    ok(h.save(Some(&h.doc(&[]))).await);
}

#[tokio::test]
async fn the_selection_must_be_kept_in_the_hogs_data_store() {
    let h = hogs().await;
    let server_name = h.f.server_name.clone();
    // A policy of another Data Store.
    assert_eq!(
        h.refused_everywhere(&h.doc(&[&h.typed[0], &h.elsewhere]))
            .await,
        expected("SOURCES_INCOMPATIBLE", "giganto_name", &server_name)
    );
    // A Hog reading another Data Store.
    let other = hog_doc("001.giganto.other.example.com", &[&h.typed[0]]);
    assert_eq!(
        h.refused_everywhere(&other).await,
        expected(
            "SOURCES_INCOMPATIBLE",
            "giganto_name",
            "001.giganto.other.example.com"
        )
    );
    // A Hog with no Data Store.
    let document = format!("time_series_sources = [{:?}]\n", h.typed[0]);
    assert_eq!(
        h.refused_everywhere(&document).await,
        expected("SOURCES_INCOMPATIBLE", "giganto_name", "")
    );
    // A generator with no applied Data Store.
    set_generator_config(&h.f.store(), &h.generator, None);
    assert_eq!(
        h.refused_everywhere(&h.doc(&[&h.typed[0]])).await,
        expected("DATA_STORE_NOT_INSTALLED", "giganto_name", &server_name)
    );
}

#[tokio::test]
async fn a_written_time_series_policies_must_be_the_completed_one() {
    let h = hogs().await;
    let selection = h.doc(&[&h.typed[0]]);
    for policies in [
        format!(
            "[time_series_policies.{:?}]\ntype = \"server_daily_tls\"\n",
            h.typed[0]
        ),
        format!("[time_series_policies.{:?}]\n", h.typed[1]),
        "time_series_policies = {}\n".to_string(),
    ] {
        let document = format!("{selection}{policies}");
        assert_eq!(
            h.refused_everywhere(&document).await,
            expected("SOURCES_INCOMPATIBLE", "time_series_policies", ""),
            "{document}"
        );
    }
    // A new node's empty selection completes to an empty table.
    let document = "time_series_sources = []\n[time_series_policies.\"1\"]\n";
    assert_eq!(
        h.insert_refused(document).await,
        expected("SOURCES_INCOMPATIBLE", "time_series_policies", "")
    );
}

// ---------------------------------------------------------------------------
// The customer change guard

#[tokio::test]
async fn a_customer_change_is_refused_while_a_hog_selects_a_policy() {
    let h = hogs().await;
    let selection = h.doc(&[&h.typed[0]]);
    let move_to_b = |h: &Hogs| Fixture::move_query(&h.f.node(h.hog.node_id), B, HOG_HOST);
    for (config, draft) in [
        (Some(selection.as_str()), None),
        (None, Some(selection.as_str())),
        (Some(selection.as_str()), Some(selection.as_str())),
    ] {
        h.seed(config, draft);
        let res = h.f.sys(&move_to_b(&h)).await;
        let (code, field, value, _) = refused(&res);
        assert_eq!(
            (code.as_str(), field.as_str(), value.as_str()),
            (
                "CUSTOMER_CHANGE_REFUSED",
                "customer_id",
                h.typed[0].as_str()
            ),
            "{config:?} {draft:?}"
        );
        assert_eq!(
            h.f.node(h.hog.node_id).profile_draft.unwrap().customer_id,
            A
        );
    }

    // Applying a customer change is refused alike.
    h.seed(Some(&selection), Some(&selection));
    let mut node = h.f.node(h.hog.node_id);
    node.profile_draft = Some(NodeProfile {
        customer_id: B,
        description: String::new(),
        hostname: HOG_HOST.to_string(),
    });
    for query in [apply(&node), apply_draft(&node)] {
        let (code, field, value, _) = refused(&h.f.sys(&query).await);
        assert_eq!(
            (code.as_str(), field.as_str(), value.as_str()),
            (
                "CUSTOMER_CHANGE_REFUSED",
                "customer_id",
                h.typed[0].as_str()
            )
        );
    }

    // An empty selection, or an entry naming no stored policy, holds
    // nothing.
    h.seed(
        Some(&h.doc(&[])),
        Some("time_series_sources = [\"999999\"]\n"),
    );
    ok(h.f.sys(&move_to_b(&h)).await);
    assert_eq!(
        h.f.node(h.hog.node_id).profile_draft.unwrap().customer_id,
        B
    );
}

// ---------------------------------------------------------------------------
// The uses of a selected policy

#[tokio::test]
async fn a_selected_policy_lists_its_hogs_and_stays() {
    let h = hogs().await;
    let [first, second] = h.typed.clone();
    // `first` is selected by the config and the draft, `second` by the
    // config only, and `custom` by the draft only. The custom policy cannot
    // be selected through the API, so the documents are stored directly.
    h.seed(
        Some(&h.doc(&[&first, &second])),
        Some(&h.doc(&[&first, &h.custom])),
    );
    let hog_use = |applied: bool, pending: bool| {
        json!({
            "kind": "HOG_INSTANCE", "name": null,
            "nodeId": h.hog.node_id.to_string(), "agentKey": HOG_KEY,
            "detectorId": null, "applied": applied, "pending": pending,
        })
    };
    for (id, expected) in [
        (&first, hog_use(true, true)),
        (&second, hog_use(true, false)),
        (&h.custom, hog_use(false, true)),
    ] {
        let res = h.f.sys(&Hogs::policy_uses(id)).await;
        assert_eq!(
            data(res),
            json!({ "timeSeriesGenerationPolicy": { "usedBy": [expected] } }),
            "{id}"
        );
    }

    let message = |name: &str, documents: &str| {
        format!(
            "time series generation policy {name:?} is in use by the {documents} document of \
                 Semi-supervised Engine agent {HOG_KEY:?} of node {}",
            h.hog.node_id
        )
    };
    let res =
        h.f.sys(&format!(
            "mutation {{ removeTimeSeriesGenerationPolicies(ids: [\"{second}\"]) }}"
        ))
        .await;
    assert_eq!(plain_error(&res), message("host", "applied"));
    let res =
        h.f.sys(&format!(
            "mutation {{ removeTimeSeriesGenerationPolicies(ids: [\"{}\"]) }}",
            h.custom
        ))
        .await;
    assert_eq!(plain_error(&res), message("custom", "pending"));
    let res =
        h.f.sys(&format!(
            "mutation {{ assignTimeSeriesGenerationPolicy(id: \"{first}\", nodeId: null, \
             agentKey: null, fix: null) }}"
        ))
        .await;
    let unassign = plain_error(&res);
    assert!(
        unassign.contains(&format!(
            "the applied and pending document of Semi-supervised Engine agent {HOG_KEY:?} of node \
             {}",
            h.hog.node_id
        )),
        "{unassign}"
    );
    assert_eq!(
        h.f.store()
            .time_series_generation_policy_map()
            .get_by_id(first.parse().unwrap())
            .unwrap()
            .and_then(|policy| policy.assignee),
        Some(h.generator.clone())
    );
}

#[test]
fn a_selected_policy_that_cannot_be_read_fails_the_check() {
    if CapturedEvents::run_isolated(
        module_path!(),
        "a_selected_policy_that_cannot_be_read_fails_the_check",
    ) {
        return;
    }
    let policies = PolicyFixture::new();
    let source = policies.assigned[0].to_string();
    let f = policies.with_undecodable_row("time series generation policy", "p1");
    let agent = Agent::new(
        0,
        HOG_KEY.to_string(),
        AgentKind::SemiSupervised,
        AgentStatus::Enabled,
        Some(hog_doc(&f.server_name, &[&source])),
        None,
    )
    .unwrap();
    let (events, _guard) = CapturedEvents::start();
    let error =
        hog::validate_hog_documents(&f.store, Some(POLICY_CUSTOMER), [&agent], Slot::Config)
            .expect_err("a policy that cannot be read fails the check");
    assert_store_failure(
        &answered(error),
        &events,
        "cannot read time series generation policies",
    );
}

#[tokio::test]
async fn network_policies_can_be_selected_alone_or_with_ip_policies() {
    let h = hogs().await;
    let network = insert_assigned_policy_of(
        &h.f.store(),
        "network",
        A,
        &h.generator,
        PolicyShape::network_daily_tls(EndpointRole::Destination),
        Some(type_ref("network_daily_tls_destination", 1)),
    )
    .to_string();
    h.accepted_everywhere(&h.doc(&[&network])).await;
    h.accepted_everywhere(&h.doc(&[&network, &h.typed[0]]))
        .await;
    h.accepted_everywhere(&h.doc(&[&h.typed[0], &network]))
        .await;
    let elsewhere = hog_doc("wrong-store", &[&network]);
    assert_eq!(
        h.refused_everywhere(&elsewhere).await,
        expected("SOURCES_INCOMPATIBLE", "giganto_name", "wrong-store")
    );
}
