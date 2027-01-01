//! Tests of the rule likeness of clusters, read against the rules in use, of
//! the digest, and of the severity order. The results of detections are
//! tested with the other details.

use review_database::{Cluster, Role};
use review_protocol::types::{
    RuleCandidate as StoredCandidate, RuleLikeness as StoredLikeness, RuleMember as StoredMember,
    SignatureSource as Source,
};
use serde_json::{Value, json};

use super::*;
use crate::graphql::{
    TestSchema,
    model_test_support::{data, replace_model},
};

const CUSTOMER: u32 = 1;
const DIGEST: [u8; 32] = [0xab; 32];
const OTHER_DIGEST: [u8; 32] = [0xcd; 32];
/// The digests in use a stored result is up to date and out of date with.
const DIGESTS: [[u8; 32]; 2] = [DIGEST, OTHER_DIGEST];

const FIELDS: &str = "rulesDigest measuredAt rules rulesSkipped sourceSamples recordSamples total
    valueTruncated rulesUnchecked siteWordsKnown rulesTurnedOff
    candidates { matchedWords matchedTotal membersTotal highestSeverity
        members { source ruleId title author classification techniques severity similarity evidence
            matchedSourceSamples matchedRecordSamples missingWords otherWords conditionsUnread
            exclusionUnread } }";

fn member(source: Source, rule_id: &str, severity: Option<&str>, similarity: f64) -> StoredMember {
    StoredMember {
        source,
        rule_id: rule_id.to_string(),
        title: format!("title of {rule_id}"),
        author: None,
        classification: None,
        techniques: Vec::new(),
        severity: severity.map(str::to_string),
        similarity,
        evidence: 1.0,
        matched_source_samples: 1,
        matched_record_samples: 1,
        missing_words: 0,
        other_words: 0,
        conditions_unread: false,
        exclusion_unread: false,
    }
}

/// Returns a rule of ET Open.
fn et(rule_id: &str, severity: &str, similarity: f64) -> StoredMember {
    member(Source::EtOpen, rule_id, Some(severity), similarity)
}

fn candidate(members: Vec<StoredMember>, total: u32, max: Option<&str>) -> StoredCandidate {
    StoredCandidate {
        matched_words: vec!["word".to_string()],
        matched_total: 3,
        members,
        members_total: total,
        members_max_severity: max.map(str::to_string),
    }
}

/// Returns a candidate that lists all its rules.
fn listed(members: Vec<StoredMember>) -> StoredCandidate {
    let total = u32::try_from(members.len()).unwrap();
    candidate(members, total, Some("stored"))
}

fn compared(candidates: Vec<StoredCandidate>, total: u32) -> StoredLikeness {
    StoredLikeness::Compared {
        rules_digest: DIGEST,
        measured_at: 1_700_000_000_123_456_789,
        rules: u32::MAX,
        rules_skipped: 2,
        source_samples: 3,
        record_samples: 4,
        total,
        value_truncated: true,
        rules_unchecked: 5,
        site_words_known: true,
        candidates,
    }
}

/// Returns the expected form [`summary`] gives a candidate.
fn left(rules: &[&str], total: Option<&str>, severity: Option<&str>) -> Value {
    json!({ "rules": rules, "total": total, "severity": severity })
}

/// Returns what turned off rules change in `likeness`.
fn summary(likeness: &Value) -> (Value, bool, Vec<Value>) {
    let candidates = likeness["candidates"]
        .as_array()
        .expect("a comparison")
        .iter()
        .map(|candidate| {
            assert_eq!(candidate["matchedWords"], json!(["word"]));
            assert_eq!(candidate["matchedTotal"], "3");
            let rules: Vec<_> = candidate["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|member| &member["ruleId"])
                .collect();
            json!({
                "rules": rules,
                "total": candidate["membersTotal"],
                "severity": candidate["highestSeverity"],
            })
        })
        .collect();
    (
        likeness["total"].clone(),
        likeness["rulesTurnedOff"].as_bool().unwrap(),
        candidates,
    )
}

/// A model whose clusters have rule likeness, with the sources used here on.
struct Fixture {
    schema: TestSchema,
    model: u32,
}

impl Fixture {
    async fn new() -> Self {
        let schema = TestSchema::new().await;
        let model = {
            let store = schema.store();
            for source in [Source::EtOpen, Source::SigmaHq, Source::SnortCommunity] {
                store.set_signature_source_enabled(source, true).unwrap();
            }
            store.set_rule_outlines_digest(&DIGEST).unwrap();
            replace_model(&store, "model", CUSTOMER)
        };
        Self { schema, model }
    }

    fn put(&self, id: u32, rule_likeness: Option<StoredLikeness>) {
        self.schema
            .store()
            .cluster_map()
            .put(&Cluster {
                model_id: self.model,
                id,
                category_id: 1,
                detector_id: 1,
                event_ids: vec![],
                sensors: vec![],
                labels: None,
                qualifier_id: 1,
                status_id: 1,
                signature: String::new(),
                // Descending, so that clusters are returned by id.
                size: 1000 - i64::from(id),
                score: None,
                last_modification_time: None,
                first_seen: review_database::ClusterFirstSeen::Unknown,
                column_values: Vec::new(),
                rule_likeness,
                first_seen: review_database::ClusterFirstSeen::Unknown,
                column_values: Vec::new(),
            })
            .unwrap();
    }

    fn use_digest(&self, digest: &[u8; 32]) {
        self.schema
            .store()
            .set_rule_outlines_digest(digest)
            .unwrap();
    }

    fn turn_off(&self, rules: &[(Source, &str)]) {
        let store = self.schema.store();
        for (source, rule_id) in rules {
            store
                .disable_signature_rule(*source, rule_id, "admin", jiff::Timestamp::now())
                .unwrap();
        }
    }

    fn turn_on(&self, rules: &[(Source, &str)]) {
        let store = self.schema.store();
        for (source, rule_id) in rules {
            store.enable_signature_rule(*source, rule_id).unwrap();
        }
    }

    async fn all(&self, previous: bool) -> Vec<Value> {
        let query = format!(
            "{{ clusters(model: {}, first: 100, previous: {previous}) {{
                nodes {{ ruleLikeness {{ {FIELDS} }} }} }} }}",
            self.model
        );
        let response = self
            .schema
            .execute_as_scoped_user(&query, Role::SecurityMonitor, Some(vec![CUSTOMER]))
            .await;
        data(response)["clusters"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["ruleLikeness"].clone())
            .collect()
    }

    /// Stores `likeness` with the only cluster and returns its summary while
    /// `off` is turned off, which it is only for this call.
    async fn read(
        &self,
        likeness: &StoredLikeness,
        off: &[(Source, &str)],
    ) -> (Value, bool, Vec<Value>) {
        self.put(1, Some(likeness.clone()));
        self.turn_off(off);
        let all = self.all(false).await;
        self.turn_on(off);
        assert_eq!(all.len(), 1);
        summary(&all[0])
    }
}

#[tokio::test]
async fn a_cluster_without_rules_turned_off_is_returned_as_stored() {
    let f = Fixture::new().await;
    let full = StoredMember {
        author: Some("a".repeat(1024)),
        classification: Some("class".to_string()),
        techniques: vec!["T2".to_string(), "T1".to_string()],
        evidence: 0.75,
        matched_source_samples: 6,
        matched_record_samples: 7,
        missing_words: 8,
        other_words: 9,
        conditions_unread: true,
        exclusion_unread: true,
        ..et("1", "Major", 0.5)
    };
    // Out of order, which stays so while no rule is left out.
    let likeness = compared(
        vec![
            listed(vec![full]),
            listed(vec![member(Source::SigmaHq, "s", None, 0.9)]),
        ],
        2,
    );
    f.put(1, None);
    f.put(2, Some(likeness));
    f.put(
        3,
        Some(StoredLikeness::NotCompared {
            reason: protocol::NotComparedReason::Disabled,
        }),
    );
    let expected = json!({
        "rulesDigest": "ab".repeat(32), "measuredAt": "2023-11-14T22:13:20.123456789Z",
        "rules": u32::MAX.to_string(), "rulesSkipped": "2", "sourceSamples": "3",
        "recordSamples": "4", "total": "2", "valueTruncated": true, "rulesUnchecked": "5",
        "siteWordsKnown": true, "rulesTurnedOff": false,
        "candidates": [
            {
                "matchedWords": ["word"], "matchedTotal": "3", "membersTotal": "1",
                "highestSeverity": "Major",
                "members": [{
                    "source": "ET_OPEN", "ruleId": "1", "title": "title of 1",
                    "author": "a".repeat(1024), "classification": "class",
                    "techniques": ["T2", "T1"], "severity": "Major", "similarity": 0.5,
                    "evidence": 0.75, "matchedSourceSamples": "6", "matchedRecordSamples": "7",
                    "missingWords": "8", "otherWords": "9", "conditionsUnread": true,
                    "exclusionUnread": true,
                }],
            },
            {
                "matchedWords": ["word"], "matchedTotal": "3", "membersTotal": "1",
                "highestSeverity": null,
                "members": [{
                    "source": "SIGMA_HQ", "ruleId": "s", "title": "title of s", "author": null,
                    "classification": null, "techniques": [], "severity": null, "similarity": 0.9,
                    "evidence": 1.0, "matchedSourceSamples": "1", "matchedRecordSamples": "1",
                    "missingWords": "0", "otherWords": "0", "conditionsUnread": false,
                    "exclusionUnread": false,
                }],
            },
        ],
    });
    for digest in DIGESTS {
        f.use_digest(&digest);
        assert_eq!(
            f.all(false).await,
            [Value::Null, expected.clone(), Value::Null]
        );
    }
}

#[tokio::test]
async fn a_fully_listed_candidate_follows_the_rules_left() {
    let f = Fixture::new().await;
    let likeness = compared(
        vec![listed(vec![
            et("1", "minor", 0.9),
            et("2", "low", 0.8),
            et("3", "Critical", 0.7),
        ])],
        1,
    );
    for digest in DIGESTS {
        f.use_digest(&digest);
        for (off, turned_off, expected) in [
            (
                vec![],
                false,
                vec![left(&["1", "2", "3"], Some("3"), Some("Critical"))],
            ),
            // The next rule names the candidate.
            (
                vec!["1"],
                true,
                vec![left(&["2", "3"], Some("2"), Some("Critical"))],
            ),
            // Number and severity go down.
            (
                vec!["3"],
                true,
                vec![left(&["1", "2"], Some("2"), Some("minor"))],
            ),
            // The only candidate disappears.
            (vec!["1", "2", "3"], true, vec![]),
        ] {
            let off: Vec<_> = off.into_iter().map(|id| (Source::EtOpen, id)).collect();
            let total = json!(expected.len().to_string());
            assert_eq!(
                f.read(&likeness, &off).await,
                (total, turned_off, expected),
                "{off:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_candidate_with_unlisted_rules_keeps_its_stored_values_until_out_of_date() {
    let f = Fixture::new().await;
    for (total, listed) in [(9_u32, 8), (3, 2)] {
        let ids: Vec<String> = (1..=listed).map(|id| id.to_string()).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let members = ids.iter().map(|id| et(id, "low", 0.5)).collect();
        let likeness = compared(vec![candidate(members, total, Some("Critical"))], 1);
        for digest in DIGESTS {
            f.use_digest(&digest);
            let current = digest == DIGEST;
            let stored = total.to_string();
            // Nothing, a listed rule, and all listed rules turned off.
            for off in [0, 1, ids.len()] {
                let (off, rest) = ids.split_at(off);
                let off: Vec<_> = off.iter().map(|id| (Source::EtOpen, *id)).collect();
                assert_eq!(
                    f.read(&likeness, &off).await,
                    (
                        json!("1"),
                        !off.is_empty(),
                        vec![left(
                            rest,
                            current.then_some(stored.as_str()),
                            current.then_some("Critical"),
                        )]
                    ),
                    "{total} {current} {off:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn the_total_of_unlisted_candidates_is_known_only_with_the_same_digest() {
    let f = Fixture::new().await;
    let likeness = compared(
        vec![
            listed(vec![et("1", "low", 0.9)]),
            listed(vec![et("2", "low", 0.8)]),
        ],
        7,
    );
    let none_listed = compared(vec![], 4);
    let none_found = compared(vec![], 0);
    for digest in DIGESTS {
        f.use_digest(&digest);
        let current = digest == DIGEST;
        let total = json!(current.then_some("7"));
        assert_eq!(
            f.read(&likeness, &[]).await,
            (
                total.clone(),
                false,
                vec![
                    left(&["1"], Some("1"), Some("low")),
                    left(&["2"], Some("1"), Some("low")),
                ]
            )
        );
        assert_eq!(
            f.read(&likeness, &[(Source::EtOpen, "1")]).await,
            (total, true, vec![left(&["2"], Some("1"), Some("low"))])
        );
        assert_eq!(
            f.read(&none_listed, &[]).await,
            (json!(current.then_some("4")), false, vec![])
        );
        assert_eq!(f.read(&none_found, &[]).await, (json!("0"), false, vec![]));
    }
}

/// Returns the ids of the first rules of the candidates left, `-` for none.
fn first_rules(candidates: &[Value]) -> Vec<&str> {
    candidates
        .iter()
        .map(|candidate| candidate["rules"][0].as_str().unwrap_or("-"))
        .collect()
}

#[tokio::test]
async fn candidates_are_ordered_again_only_when_a_rule_was_left_out() {
    let f = Fixture::new().await;
    let with_evidence = |mut rule: StoredMember, evidence| {
        rule.evidence = evidence;
        rule
    };
    let unlisted = |id: &str, max| candidate(vec![et(id, "low", 0.99)], 5, Some(max));
    let likeness = compared(
        vec![
            unlisted("gone-a", "first"),
            listed(vec![et("off", "low", 0.95), et("back", "low", 0.2)]),
            unlisted("gone-b", "second"),
            // Ties in similarity, then in evidence, then in the source.
            listed(vec![member(Source::SnortCommunity, "1", None, 0.5)]),
            listed(vec![member(Source::EtOpen, "b", None, 0.5)]),
            listed(vec![member(Source::EtOpen, "a", None, 0.5)]),
            listed(vec![with_evidence(
                member(Source::SnortCommunity, "z", None, 0.5),
                2.0,
            )]),
            // A negative zero equals a positive one.
            listed(vec![member(Source::SigmaHq, "zero", None, -0.0)]),
            listed(vec![member(Source::EtOpen, "zero-et", None, 0.0)]),
        ],
        9,
    );
    let (_, turned_off, candidates) = f.read(&likeness, &[]).await;
    assert!(!turned_off);
    assert_eq!(
        first_rules(&candidates),
        [
            "gone-a", "off", "gone-b", "1", "b", "a", "z", "zero", "zero-et"
        ]
    );
    let off = ["off", "gone-a", "gone-b"].map(|id| (Source::EtOpen, id));
    let (total, turned_off, candidates) = f.read(&likeness, &off).await;
    assert_eq!((total, turned_off), (json!("9"), true));
    assert_eq!(
        first_rules(&candidates),
        ["z", "a", "b", "1", "back", "zero-et", "zero", "-", "-"]
    );
    // Those without a listed rule stay, in stored order.
    assert_eq!(
        candidates[7..],
        [
            left(&[], Some("5"), Some("first")),
            left(&[], Some("5"), Some("second")),
        ]
    );
}

#[tokio::test]
async fn a_source_or_an_exact_rule_is_turned_off_and_comes_back() {
    let f = Fixture::new().await;
    let likeness = compared(
        vec![listed(vec![
            et("same", "low", 0.9),
            member(Source::SigmaHq, "same", Some("high"), 0.8),
            member(Source::SigmaHq, "other", Some("low"), 0.7),
        ])],
        1,
    );
    let sources = |all: &[Value]| -> Vec<Value> {
        let members = &all[0]["candidates"][0]["members"];
        members
            .as_array()
            .unwrap()
            .iter()
            .map(|member| json!([member["source"], member["ruleId"]]))
            .collect()
    };
    f.put(1, Some(likeness.clone()));
    let first = f.all(false).await;

    f.turn_off(&[(Source::EtOpen, "same"), (Source::EtOpen, "other")]);
    assert_eq!(
        sources(&f.all(false).await),
        [json!(["SIGMA_HQ", "same"]), json!(["SIGMA_HQ", "other"])]
    );
    f.turn_on(&[(Source::EtOpen, "same"), (Source::EtOpen, "other")]);
    assert_eq!(f.all(false).await, first);

    let set_sigma = |enabled| {
        f.schema
            .store()
            .set_signature_source_enabled(Source::SigmaHq, enabled)
            .unwrap();
    };
    set_sigma(false);
    let without = f.all(false).await;
    assert_eq!(sources(&without), [json!(["ET_OPEN", "same"])]);
    assert_eq!(without[0]["rulesTurnedOff"], true);
    set_sigma(true);
    assert_eq!(f.all(false).await, first);

    // Reading changed nothing stored.
    let stored = f
        .schema
        .store()
        .cluster_map()
        .load_clusters(
            f.model, None, None, None, None, None, None, None, &None, &None, true, 10,
        )
        .unwrap();
    assert_eq!(stored[0].rule_likeness, Some(likeness));
}

#[tokio::test]
async fn no_current_digest_is_out_of_date_and_the_previous_result_is_read_alike() {
    // Not the fixture's constructor, which sets a digest.
    let schema = TestSchema::new().await;
    let model = {
        let store = schema.store();
        store
            .set_signature_source_enabled(Source::EtOpen, true)
            .unwrap();
        replace_model(&store, "model", CUSTOMER)
    };
    let f = Fixture { schema, model };
    let likeness = compared(
        vec![candidate(
            vec![et("1", "low", 0.9), et("2", "low", 0.8)],
            3,
            Some("high"),
        )],
        4,
    );
    let out_of_date = |rules: &[&str], off| (Value::Null, off, vec![left(rules, None, None)]);
    assert_eq!(
        f.read(&likeness, &[]).await,
        out_of_date(&["1", "2"], false)
    );

    replace_model(&f.schema.store(), "model", CUSTOMER);
    assert_eq!(f.all(false).await, Vec::<Value>::new());
    f.turn_off(&[(Source::EtOpen, "1")]);
    assert_eq!(summary(&f.all(true).await[0]), out_of_date(&["2"], true));
    f.use_digest(&DIGEST);
    assert_eq!(
        summary(&f.all(true).await[0]),
        (
            json!("4"),
            true,
            vec![left(&["2"], Some("3"), Some("high"))]
        )
    );
}

#[test]
fn the_highest_severity_is_ranked_ignoring_case_and_the_earlier_one_wins() {
    let highest = |severities: &[Option<&str>]| {
        let members: Vec<RuleMember> = severities
            .iter()
            .map(|severity| (&member(Source::EtOpen, "1", *severity, 0.5)).into())
            .collect();
        highest_severity(&members)
    };
    let ranks: [&[&str]; 6] = [
        &["critical", "CRITICAL"],
        &["Major", "high", "HIGH"],
        &["minor", "Medium"],
        &["Low", "low"],
        &["Informational", "informational"],
        &["severe", ""],
    ];
    for (rank, words) in ranks.iter().enumerate() {
        for word in *words {
            for same in *words {
                assert_eq!(
                    highest(&[None, Some(word), Some(same)]).as_deref(),
                    Some(*word)
                );
            }
            for lower in ranks[rank + 1..].iter().copied().flatten() {
                for pair in [[Some(*lower), Some(*word)], [Some(*word), Some(*lower)]] {
                    assert_eq!(highest(&pair).as_deref(), Some(*word), "{pair:?}");
                }
            }
        }
    }
    assert_eq!(highest(&[None, None]), None);
    assert_eq!(highest(&[]), None);
}

#[tokio::test]
async fn the_current_digest_is_returned_to_every_role_that_reads_clusters() {
    const QUERY: &str = "{ currentRulesDigest }";
    let schema = TestSchema::new().await;
    for (digest, expected) in [
        (None, Value::Null),
        (Some(OTHER_DIGEST), json!("cd".repeat(32))),
        (Some(DIGEST), json!("ab".repeat(32))),
    ] {
        if let Some(digest) = digest {
            schema.store().set_rule_outlines_digest(&digest).unwrap();
        }
        for role in [
            Role::SystemAdministrator,
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            let response = schema
                .execute_as_scoped_user(QUERY, role, Some(vec![CUSTOMER]))
                .await;
            assert_eq!(data(response)["currentRulesDigest"], expected, "{role:?}");
        }
    }
}
