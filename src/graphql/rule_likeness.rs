//! Rule likeness: the signature rules whose words are similar to those of the
//! raw events behind a detection or a cluster, information for an analyst and
//! no rule match.
//!
//! A detection's result is a record of its time and is returned as stored. A
//! cluster's result stays until the engine measures again, so it is read
//! against the rules in use now, [`RulesInUse`], which leaves out the rules
//! that are turned off. Nothing stored changes, so a rule that is turned on
//! again comes back.

use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

use async_graphql::{Enum, Result, SimpleObject, StringNumber, Union};
use review_database::Store;
use review_protocol::types as protocol;

use super::{
    hex,
    signature::{SOURCES, SignatureSource},
    statistics::i64_to_timestamp,
    timestamp::Timestamp,
};
use crate::graphql::store_failure::StoreResultExt;

/// The severities of the signature rules, the highest first, each with the
/// words the rules write it in. Any other word ranks below all of them.
const SEVERITIES: [&[&str]; 5] = [
    &["critical"],
    &["major", "high"],
    &["minor", "medium"],
    &["low"],
    &["informational"],
];

/// The signature rules whose words are similar to those of the raw events
/// behind a detection, or why they were not compared. The rules have similar
/// words. They did not match, and this does not identify an attack.
#[derive(Union)]
pub(super) enum RuleLikeness {
    Compared(RuleComparison),
    NotCompared(RuleNotCompared),
}

impl From<&protocol::RuleLikeness> for RuleLikeness {
    fn from(likeness: &protocol::RuleLikeness) -> Self {
        match likeness {
            protocol::RuleLikeness::NotCompared { reason } => Self::NotCompared(RuleNotCompared {
                reason: (*reason).into(),
            }),
            protocol::RuleLikeness::Compared {
                rules_digest,
                measured_at,
                rules,
                rules_skipped,
                source_samples,
                record_samples,
                total,
                value_truncated,
                rules_unchecked,
                site_words_known,
                candidates,
            } => Self::Compared(RuleComparison {
                rules_digest: hex(rules_digest),
                measured_at: i64_to_timestamp(*measured_at),
                rules: StringNumber(*rules),
                rules_skipped: StringNumber(*rules_skipped),
                source_samples: StringNumber(*source_samples),
                record_samples: StringNumber(*record_samples),
                total: Some(StringNumber(*total)),
                value_truncated: *value_truncated,
                rules_unchecked: StringNumber(*rules_unchecked),
                site_words_known: *site_words_known,
                rules_turned_off: false,
                candidates: candidates.iter().map(Into::into).collect(),
            }),
        }
    }
}

/// A comparison with the signature rules that was not performed, or whose
/// result could not be carried.
#[derive(SimpleObject)]
pub(super) struct RuleNotCompared {
    /// Why no result is available.
    reason: RuleNotComparedReason,
}

/// Why no result of a comparison with the signature rules is available.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::NotComparedReason")]
enum RuleNotComparedReason {
    /// The feature is off.
    Disabled,
    /// There are no rules or too few.
    TooFewRules,
    /// There are too few samples.
    TooFewSamples,
    /// The time for the round ran out.
    OutOfTime,
    /// The result could not be carried.
    NotCarried,
}

/// A completed comparison with the words of the signature rules. The rules
/// have similar words. They did not match, and this does not identify an
/// attack.
///
/// No `candidates` with a `total` of 0 means that no similar rule was found,
/// unless `rulesTurnedOff` is true; with a greater `total`, similar rules were
/// found but none could be listed.
#[derive(Debug, PartialEq, SimpleObject)]
pub(super) struct RuleComparison {
    /// The digest of the rule outlines the comparison was made with, in
    /// lowercase hexadecimal.
    rules_digest: String,
    /// When the comparison was made.
    measured_at: Timestamp,
    /// The number of rules compared with.
    rules: StringNumber<u32>,
    /// The number of all rules that could not be compared, both those whose
    /// conditions are too complex and those that the server left out because
    /// their author is too long.
    rules_skipped: StringNumber<u32>,
    /// The size of the raw event sample taken by source; 1 for a detection on
    /// one raw event.
    source_samples: StringNumber<u32>,
    /// The size of the raw event sample taken by record; 1 for a detection on
    /// one raw event.
    record_samples: StringNumber<u32>,
    /// The number of candidates, which also counts those not listed. Null when
    /// the number is no longer known, which happens only for a cluster.
    total: Option<StringNumber<u32>>,
    /// Whether only part of a value was compared.
    value_truncated: bool,
    /// The number of rules left unchecked by the limit for one record.
    rules_unchecked: StringNumber<u32>,
    /// Whether the engine knew which words are common at the site.
    site_words_known: bool,
    /// Whether at least one rule is left out of this answer because it is
    /// turned off now. Always false for a detection. With it, an empty
    /// `candidates` does not mean that no similar rule was found.
    rules_turned_off: bool,
    /// The listed candidates, best first.
    candidates: Vec<RuleCandidate>,
}

/// A group of rules matching exactly the same words of the raw events.
#[derive(Debug, PartialEq, SimpleObject)]
struct RuleCandidate {
    /// The matched words, as words of the rule and never raw event text.
    matched_words: Vec<String>,
    /// The number of matched words, which also counts those not listed.
    matched_total: StringNumber<u32>,
    /// The listed rules, each with its own values; the first names the
    /// candidate. Empty only for a cluster, when every listed rule is turned
    /// off now but rules that are not listed remain.
    members: Vec<RuleMember>,
    /// The number of rules, which also counts those not listed. Null when the
    /// number is no longer known, which happens only for a cluster.
    members_total: Option<StringNumber<u32>>,
    /// The highest severity among the rules of the candidate, in the rule's
    /// own words. If some of them are not listed, it is the value from when
    /// the rules were compared, so it can be higher than that of every member
    /// in `members`. Null when no rule has one, and when `membersTotal` is
    /// null.
    highest_severity: Option<String>,
}

impl From<&protocol::RuleCandidate> for RuleCandidate {
    fn from(candidate: &protocol::RuleCandidate) -> Self {
        Self {
            matched_words: candidate.matched_words.clone(),
            matched_total: StringNumber(candidate.matched_total),
            members: candidate.members.iter().map(Into::into).collect(),
            members_total: Some(StringNumber(candidate.members_total)),
            highest_severity: candidate.members_max_severity.clone(),
        }
    }
}

/// A rule with similar words, and the values of its own comparison.
#[derive(Debug, PartialEq, SimpleObject)]
struct RuleMember {
    /// The rule's source.
    source: SignatureSource,
    /// The rule's identifier.
    rule_id: String,
    /// The rule's title.
    title: String,
    /// The rule's author, whole and never cut; null when the rule names none.
    /// A client that shows or exports a rule's id or title shows its author
    /// with it, as for detections of signature rules.
    author: Option<String>,
    /// The rule's classification; null when it has none.
    classification: Option<String>,
    /// The rule's techniques.
    techniques: Vec<String>,
    /// The rule's severity, in its own words; null when it has none.
    severity: Option<String>,
    /// The similarity measured by the engine.
    similarity: f64,
    /// The evidence measured by the engine.
    evidence: f64,
    /// The number of samples taken by source that are similar to the rule.
    matched_source_samples: StringNumber<u32>,
    /// The number of samples taken by record that are similar to the rule.
    matched_record_samples: StringNumber<u32>,
    /// The number of the rule's compared words that did not match.
    missing_words: StringNumber<u32>,
    /// The number of the rule's words in fields that the clustering type does
    /// not compare.
    other_words: StringNumber<u32>,
    /// Whether a condition of the rule could not be evaluated.
    conditions_unread: bool,
    /// Whether an exclusion of the rule could not be evaluated.
    exclusion_unread: bool,
}

impl From<&protocol::RuleMember> for RuleMember {
    fn from(member: &protocol::RuleMember) -> Self {
        Self {
            source: member.source.into(),
            rule_id: member.rule_id.clone(),
            title: member.title.clone(),
            author: member.author.clone(),
            classification: member.classification.clone(),
            techniques: member.techniques.clone(),
            severity: member.severity.clone(),
            similarity: member.similarity,
            evidence: member.evidence,
            matched_source_samples: StringNumber(member.matched_source_samples),
            matched_record_samples: StringNumber(member.matched_record_samples),
            missing_words: StringNumber(member.missing_words),
            other_words: StringNumber(member.other_words),
            conditions_unread: member.conditions_unread,
            exclusion_unread: member.exclusion_unread,
        }
    }
}

/// What the results of clusters are read against: the digest of the rule
/// outlines now in use, and the rules that are turned off.
pub(super) struct RulesInUse {
    digest: Option<[u8; 32]>,
    disabled_sources: HashSet<protocol::SignatureSource>,
    disabled_rules: HashMap<protocol::SignatureSource, HashSet<String>>,
}

impl RulesInUse {
    /// Reads the current digest, the disabled sources and the disabled rules.
    ///
    /// # Errors
    ///
    /// Returns an error if the store cannot be read.
    pub(super) fn load(store: &Store) -> Result<Self> {
        let digest = store
            .rule_outlines_digest()
            .map_store_failure("cannot read the rule outlines digest")?;
        let mut disabled_sources = HashSet::new();
        for source in SOURCES {
            let state = store
                .signature_source(source)
                .map_store_failure("cannot read signature source")?;
            if !state.enabled {
                disabled_sources.insert(source);
            }
        }
        let mut disabled_rules: HashMap<_, HashSet<_>> = HashMap::new();
        for (source, rule_id) in store
            .signature_disabled_rules()
            .map_store_failure("cannot read disabled signature rules")?
        {
            disabled_rules.entry(source).or_default().insert(rule_id);
        }
        Ok(Self {
            digest,
            disabled_sources,
            disabled_rules,
        })
    }

    fn is_turned_off(&self, member: &RuleMember) -> bool {
        let source = member.source.into();
        self.disabled_sources.contains(&source)
            || self
                .disabled_rules
                .get(&source)
                .is_some_and(|rules| rules.contains(&member.rule_id))
    }

    /// Returns the stored result `likeness` of a cluster without the rules
    /// that are turned off, or `None` for a result that is no comparison,
    /// which the store never keeps for a cluster.
    ///
    /// What the stored result did not list cannot be checked: its numbers and
    /// highest severities still hold while the outlines it was made with are
    /// in use, and are unknown afterwards. What it listed in full is counted
    /// again from the rules left, in either case.
    pub(super) fn cluster_comparison(
        &self,
        likeness: &protocol::RuleLikeness,
    ) -> Option<RuleComparison> {
        let protocol::RuleLikeness::Compared { rules_digest, .. } = likeness else {
            return None;
        };
        let out_of_date = self.digest.as_ref() != Some(rules_digest);
        let RuleLikeness::Compared(mut comparison) = likeness.into() else {
            return None;
        };

        let all_candidates_listed = comparison.total == count(&comparison.candidates);
        let mut turned_off = false;
        comparison.candidates.retain_mut(|candidate| {
            let all_members_listed = candidate.members_total == count(&candidate.members);
            candidate.members.retain(|member| {
                let off = self.is_turned_off(member);
                turned_off |= off;
                !off
            });
            if all_members_listed {
                candidate.members_total = count(&candidate.members);
                candidate.highest_severity = highest_severity(&candidate.members);
                return !candidate.members.is_empty();
            }
            if out_of_date {
                candidate.members_total = None;
                candidate.highest_severity = None;
            }
            true
        });
        if all_candidates_listed {
            comparison.total = count(&comparison.candidates);
        } else if out_of_date {
            comparison.total = None;
        }
        if turned_off {
            // Stable: candidates without a member keep their stored order.
            comparison.candidates.sort_by(by_first_member);
        }
        comparison.rules_turned_off = turned_off;
        Some(comparison)
    }
}

/// Returns the length of `list`, or `None` if it is above every stored number.
fn count<T>(list: &[T]) -> Option<StringNumber<u32>> {
    u32::try_from(list.len()).ok().map(StringNumber)
}

/// Orders candidates by their first member: the higher similarity, then the
/// higher evidence, the lower source number and the lower rule id first.
/// Candidates without a member come last.
fn by_first_member(a: &RuleCandidate, b: &RuleCandidate) -> Ordering {
    // Adding 0 makes a negative zero, which clusters are stored with as
    // received, equal to a positive one.
    let descending = |a: f64, b: f64| (b + 0.0).total_cmp(&(a + 0.0));
    let number = |source: SignatureSource| u32::from(protocol::SignatureSource::from(source));
    match (a.members.first(), b.members.first()) {
        (Some(a), Some(b)) => descending(a.similarity, b.similarity)
            .then_with(|| descending(a.evidence, b.evidence))
            .then_with(|| number(a.source).cmp(&number(b.source)))
            .then_with(|| a.rule_id.cmp(&b.rule_id)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// Returns the severity that ranks highest among those of `members`, in its
/// own words, the earlier of equal ones; `None` if no member has one.
fn highest_severity(members: &[RuleMember]) -> Option<String> {
    members
        .iter()
        .filter_map(|member| member.severity.as_deref())
        .min_by_key(|severity| severity_rank(severity))
        .map(str::to_string)
}

/// Returns the position of `severity` in [`SEVERITIES`], ignoring case, 0 for
/// the highest.
fn severity_rank(severity: &str) -> usize {
    SEVERITIES
        .iter()
        .position(|words| words.iter().any(|word| word.eq_ignore_ascii_case(severity)))
        .unwrap_or(SEVERITIES.len())
}

#[cfg(test)]
mod tests;
