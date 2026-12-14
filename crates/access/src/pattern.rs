//! Resource patterns over dotted topic and group names.
//!
//! A pattern is a topic part and an optional group part separated by `/`.
//! Each part is a dot-separated list of segments. `*` inside a segment matches
//! any run of characters within that segment, and a `**` segment matches any
//! number of whole segments.
//!
//! The grammar allows one `*` per segment and one `**` per part on purpose.
//! Matching stays linear in the length of the name, and the questions that
//! delegated administration asks, whether one pattern lies inside another and
//! whether two patterns share a name, have direct answers without search.

use std::fmt;

use crate::name::{MAX_NAME_BYTES, is_name_byte};

/// Longest accepted pattern: a topic part, `/` and a group part.
const MAX_PATTERN_BYTES: usize = MAX_NAME_BYTES * 2 + 1;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("pattern is empty")]
    Empty,
    #[error("pattern is longer than {MAX_PATTERN_BYTES} bytes")]
    TooLong,
    #[error("empty segment")]
    EmptySegment,
    #[error("more than one `/`, a pattern is one topic part and at most one group part")]
    MultipleSlashes,
    #[error("the group part after `/` is empty")]
    EmptyGroup,
    #[error(
        "character `{0}` is not allowed, names use lowercase letters, digits, `.`, `_` and `-`"
    )]
    Character(char),
    #[error("more than one `*` inside a segment")]
    MultipleStars,
    #[error("`**` must be a whole segment")]
    DoubleStarInsideSegment,
    #[error("more than one `**` in a pattern")]
    MultipleDoubleStars,
}

/// One dot-separated segment of a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(Box<str>),
    /// `prefix*suffix`. Both empty is a bare `*`.
    Glob {
        prefix: Box<str>,
        suffix: Box<str>,
    },
}

impl Segment {
    fn matches(&self, segment: &str) -> bool {
        match self {
            Segment::Literal(literal) => literal.as_ref() == segment,
            Segment::Glob { prefix, suffix } => {
                segment.len() >= prefix.len() + suffix.len()
                    && segment.starts_with(prefix.as_ref())
                    && segment.ends_with(suffix.as_ref())
            }
        }
    }

    /// Whether every segment this one matches is also matched by `outer`.
    fn is_inside(&self, outer: &Segment) -> bool {
        match (self, outer) {
            (Segment::Literal(inner), outer) => outer.matches(inner),
            (Segment::Glob { .. }, Segment::Literal(_)) => false,
            (
                Segment::Glob { prefix, suffix },
                Segment::Glob {
                    prefix: outer_prefix,
                    suffix: outer_suffix,
                },
            ) => {
                prefix.starts_with(outer_prefix.as_ref()) && suffix.ends_with(outer_suffix.as_ref())
            }
        }
    }

    /// Whether some segment is matched by both.
    fn overlaps(&self, other: &Segment) -> bool {
        match (self, other) {
            (Segment::Literal(literal), other) => other.matches(literal),
            (this, Segment::Literal(literal)) => this.matches(literal),
            (
                Segment::Glob { prefix, suffix },
                Segment::Glob {
                    prefix: other_prefix,
                    suffix: other_suffix,
                },
            ) => {
                // The longer prefix followed by the longer suffix matches both
                // when each shorter one agrees with the longer one.
                (prefix.starts_with(other_prefix.as_ref())
                    || other_prefix.starts_with(prefix.as_ref()))
                    && (suffix.ends_with(other_suffix.as_ref())
                        || other_suffix.ends_with(suffix.as_ref()))
            }
        }
    }
}

/// One part of a pattern, topic or group.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Part {
    /// Segments before `**`, or the whole part when there is no `**`.
    head: Vec<Segment>,
    /// Segments after `**`. `None` means the part has no `**`.
    tail: Option<Vec<Segment>>,
}

impl Part {
    fn parse(text: &str) -> Result<Part, PatternError> {
        let mut head = Vec::new();
        let mut tail: Option<Vec<Segment>> = None;
        for segment in text.split('.') {
            if segment.is_empty() {
                return Err(PatternError::EmptySegment);
            }
            if segment == "**" {
                if tail.is_some() {
                    return Err(PatternError::MultipleDoubleStars);
                }
                tail = Some(Vec::new());
                continue;
            }
            if segment.contains("**") {
                return Err(PatternError::DoubleStarInsideSegment);
            }
            if let Some(bad) = segment
                .chars()
                .find(|c| *c != '*' && !(c.is_ascii() && is_name_byte(*c as u8)))
            {
                return Err(PatternError::Character(bad));
            }
            let parsed = match segment.split_once('*') {
                None => Segment::Literal(segment.into()),
                Some((_, suffix)) if suffix.contains('*') => {
                    return Err(PatternError::MultipleStars);
                }
                Some((prefix, suffix)) => Segment::Glob {
                    prefix: prefix.into(),
                    suffix: suffix.into(),
                },
            };
            match &mut tail {
                Some(tail) => tail.push(parsed),
                None => head.push(parsed),
            }
        }
        Ok(Part { head, tail })
    }

    /// Whether the part accepts every name: `**` alone.
    fn matches_everything(&self) -> bool {
        self.head.is_empty() && self.tail.as_ref().is_some_and(Vec::is_empty)
    }

    fn matches(&self, name: &str) -> bool {
        match &self.tail {
            None => {
                let mut segments = name.split('.');
                self.head
                    .iter()
                    .all(|pattern| segments.next().is_some_and(|s| pattern.matches(s)))
                    && segments.next().is_none()
            }
            Some(tail) => {
                name.split('.').count() >= self.head.len() + tail.len()
                    && self
                        .head
                        .iter()
                        .zip(name.split('.'))
                        .all(|(pattern, segment)| pattern.matches(segment))
                    && tail
                        .iter()
                        .rev()
                        .zip(name.rsplit('.'))
                        .all(|(pattern, segment)| pattern.matches(segment))
            }
        }
    }

    /// Whether every name this part matches is also matched by `outer`.
    ///
    /// The answer is never a false yes. It can be a false no in one corner:
    /// an outer part that pads `**` with bare `*` segments, such as `*.**`,
    /// accepts every name an inner `**` does, but is reported as not
    /// containing it. Scope checks only need the yes to be reliable.
    fn is_inside(&self, outer: &Part) -> bool {
        let inside = |inner: &[Segment], outer: &[Segment]| {
            inner.iter().zip(outer).all(|(i, o)| i.is_inside(o))
        };
        match (&self.tail, &outer.tail) {
            (None, None) => self.head.len() == outer.head.len() && inside(&self.head, &outer.head),
            // A part with `**` matches names of unbounded length, a part
            // without one does not.
            (Some(_), None) => false,
            (None, Some(outer_tail)) => {
                self.head.len() >= outer.head.len() + outer_tail.len()
                    && inside(&self.head, &outer.head)
                    && inside(&self.head[self.head.len() - outer_tail.len()..], outer_tail)
            }
            (Some(tail), Some(outer_tail)) => {
                self.head.len() >= outer.head.len()
                    && tail.len() >= outer_tail.len()
                    && inside(&self.head, &outer.head)
                    && inside(&tail[tail.len() - outer_tail.len()..], outer_tail)
            }
        }
    }

    /// Whether some name is matched by both parts. The 128 byte name limit is
    /// ignored, so two patterns whose only shared names would be longer than
    /// that still count as overlapping.
    fn overlaps(&self, other: &Part) -> bool {
        let overlap = |a: &[Segment], b: &[Segment]| a.iter().zip(b).all(|(a, b)| a.overlaps(b));
        let overlap_from_end = |a: &[Segment], b: &[Segment]| {
            a.iter()
                .rev()
                .zip(b.iter().rev())
                .all(|(a, b)| a.overlaps(b))
        };
        match (&self.tail, &other.tail) {
            (None, None) => self.head.len() == other.head.len() && overlap(&self.head, &other.head),
            (None, Some(_)) => other.overlaps(self),
            (Some(tail), None) => {
                other.head.len() >= self.head.len() + tail.len()
                    && overlap(&self.head, &other.head)
                    && overlap_from_end(tail, &other.head)
            }
            // Each `**` absorbs whatever the other side has beyond the
            // shorter head and the shorter tail.
            (Some(tail), Some(other_tail)) => {
                overlap(&self.head, &other.head) && overlap_from_end(tail, other_tail)
            }
        }
    }
}

/// A parsed resource pattern such as `billing.**` or `billing.invoices/workers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    text: Box<str>,
    topic: Part,
    /// `None` covers the topic itself and every group under it. A group part
    /// of `*` or `**` is stored as `None`, since it means the same.
    group: Option<Part>,
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Pattern, PatternError> {
        if text.is_empty() {
            return Err(PatternError::Empty);
        }
        if text.len() > MAX_PATTERN_BYTES {
            return Err(PatternError::TooLong);
        }
        let (topic_text, group_text) = match text.split_once('/') {
            None => (text, None),
            Some((_, group)) if group.contains('/') => return Err(PatternError::MultipleSlashes),
            Some((_, "")) => return Err(PatternError::EmptyGroup),
            Some((topic, group)) => (topic, Some(group)),
        };
        let topic = Part::parse(topic_text)?;
        let group = match group_text {
            None | Some("*") => None,
            Some(group_text) => {
                Some(Part::parse(group_text)?).filter(|group| !group.matches_everything())
            }
        };
        Ok(Pattern {
            text: text.into(),
            topic,
            group,
        })
    }

    /// The pattern as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether the pattern covers a topic, or one group of it.
    ///
    /// `group` is `None` for an operation on the topic as a whole, such as
    /// deleting it. A pattern with a group part covers only that group, so it
    /// does not cover the topic as a whole.
    pub fn matches(&self, topic: &str, group: Option<&str>) -> bool {
        match (&self.group, group) {
            (None, _) => self.topic.matches(topic),
            (Some(_), None) => false,
            (Some(pattern), Some(group)) => self.topic.matches(topic) && pattern.matches(group),
        }
    }

    /// Whether everything this pattern covers is also covered by `outer`.
    /// `payments.eu.*` is inside `payments.**`, and `payments.*` is not inside
    /// `payments.eu.**`. A yes is always correct, see [`Part::is_inside`] for
    /// the one case that reports a cautious no.
    pub fn is_inside(&self, outer: &Pattern) -> bool {
        self.topic.is_inside(&outer.topic)
            && match (&self.group, &outer.group) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(group), Some(outer_group)) => group.is_inside(outer_group),
            }
    }

    /// Whether the two patterns cover something in common.
    pub fn overlaps(&self, other: &Pattern) -> bool {
        self.topic.overlaps(&other.topic)
            && match (&self.group, &other.group) {
                (Some(group), Some(other_group)) => group.overlaps(other_group),
                _ => true,
            }
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(text: &str) -> Pattern {
        Pattern::parse(text).unwrap_or_else(|error| panic!("`{text}` should parse: {error}"))
    }

    /// Asserts which `topic` or `topic/group` resources a pattern covers.
    fn assert_matches(text: &str, yes: &[&str], no: &[&str]) {
        let parsed = pattern(text);
        let covers = |resource: &str| match resource.split_once('/') {
            Some((topic, group)) => parsed.matches(topic, Some(group)),
            None => parsed.matches(resource, None),
        };
        for resource in yes {
            assert!(covers(resource), "`{text}` should cover `{resource}`");
        }
        for resource in no {
            assert!(!covers(resource), "`{text}` should not cover `{resource}`");
        }
    }

    #[test]
    fn matches_the_documented_examples() {
        assert_matches(
            "billing.invoices",
            &["billing.invoices", "billing.invoices/workers"],
            &["billing", "billing.invoices.eu", "billing.invoice"],
        );
        assert_matches(
            "billing.*",
            &["billing.invoices", "billing.invoices/default"],
            &["billing.eu.invoices", "billing"],
        );
        assert_matches(
            "billing.**",
            &[
                "billing",
                "billing.invoices",
                "billing.eu.west.invoices/workers",
            ],
            &["billings", "payments.billing"],
        );
        assert_matches(
            "billing.invoices/workers",
            &["billing.invoices/workers"],
            &[
                "billing.invoices",
                "billing.invoices/default",
                "billing.eu/workers",
            ],
        );
        assert_matches(
            "billing.invoices/*",
            &[
                "billing.invoices",
                "billing.invoices/workers",
                "billing.invoices/a.b",
            ],
            &["billing.eu"],
        );
        assert_matches(
            "billing.**/workers",
            &["billing.invoices/workers", "billing/workers"],
            &[
                "billing.invoices/default",
                "billing.invoices",
                "orders/workers",
            ],
        );
        assert_matches(
            "**/workers",
            &["orders/workers", "a.b.c/workers"],
            &["orders"],
        );
        assert_matches(
            "billing.inv*",
            &["billing.invoices", "billing.inventory", "billing.inv"],
            &["billing.inv.eu", "billing.in"],
        );
        assert_matches(
            "orders/team-*",
            &["orders/team-a", "orders/team-"],
            &["orders/squad-a", "orders", "orders.eu/team-a"],
        );
        assert_matches(
            "*-prod.**",
            &["billing-prod.invoices", "billing-prod"],
            &["billing.invoices", "billing.eu-prod"],
        );
        assert_matches(
            "orders.*-v2",
            &["orders.eu-v2", "orders.us-v2"],
            &["orders.eu.v2", "orders.eu-v3"],
        );
        assert_matches(
            "orders-*-v2",
            &["orders-eu-v2", "orders--v2"],
            &["orders-v2", "orders-eu-v3"],
        );
        assert_matches(
            "billing.*.invoices",
            &["billing.eu.invoices"],
            &["billing.invoices", "billing.eu.west.invoices"],
        );
        assert_matches(
            "**.dlq",
            &["dlq", "orders.dlq", "billing.eu.dlq"],
            &["orders.dlq.old"],
        );
        assert_matches(
            "billing.**.audit",
            &["billing.audit", "billing.eu.west.audit"],
            &["billing", "audit", "billing.audit.eu"],
        );
        assert_matches("**", &["a", "a.b.c", "a.b/c", "Legacy Name"], &[]);
    }

    #[test]
    fn matches_names_at_the_length_limit() {
        let long = format!("billing.{}", "x".repeat(120));
        assert_eq!(long.len(), 128);
        assert_matches("billing.*", &[&long], &[]);
        assert_matches("billing.**", &[&long], &[]);
        assert_matches(&long, &[&long], &[]);
    }

    #[test]
    fn refuses_malformed_patterns() {
        let refused = |text: &str| Pattern::parse(text).expect_err(text);
        assert_eq!(refused("team-*-*"), PatternError::MultipleStars);
        assert_eq!(
            refused("billing.**.eu.**"),
            PatternError::MultipleDoubleStars
        );
        assert_eq!(refused("billing**"), PatternError::DoubleStarInsideSegment);
        assert_eq!(refused("billing..invoices"), PatternError::EmptySegment);
        assert_eq!(refused(".billing"), PatternError::EmptySegment);
        assert_eq!(refused(""), PatternError::Empty);
        assert_eq!(refused("billing/"), PatternError::EmptyGroup);
        assert_eq!(refused("a/b/c"), PatternError::MultipleSlashes);
        assert_eq!(refused("Billing.*"), PatternError::Character('B'));
        assert_eq!(refused("billing invoices"), PatternError::Character(' '));
        assert_eq!(refused(&"a".repeat(300)), PatternError::TooLong);
    }

    #[test]
    fn containment_follows_the_documented_examples() {
        let inside = |inner: &str, outer: &str| pattern(inner).is_inside(&pattern(outer));
        assert!(inside("payments.eu.*", "payments.**"));
        assert!(!inside("payments.*", "payments.eu.**"));
        assert!(inside("payments.eu.**", "payments.**"));
        assert!(!inside("payments.**", "payments.eu.**"));
        assert!(inside("payments", "payments.**"));
        assert!(inside("payments.eu.audit", "payments.**.audit"));
        assert!(inside("payments.eu.**.audit", "payments.**.audit"));
        assert!(!inside("payments.**", "payments.**.audit"));
        assert!(!inside("billing.**", "payments.**"));
        assert!(inside("anything.at.all/group", "**"));
        assert!(inside("**", "**"));

        // Within a segment.
        assert!(inside("team-a", "team-*"));
        assert!(inside("team-eu-*", "team-*"));
        assert!(!inside("team-*", "team-eu-*"));
        assert!(!inside("ab*", "a*b"));
        assert!(!inside("team-*", "team-a"));

        // A pattern without `**` cannot contain one with it.
        assert!(!inside("payments.**", "payments.*"));
        assert!(!inside("payments.*.*", "payments.*"));
    }

    #[test]
    fn containment_respects_the_group_part() {
        let inside = |inner: &str, outer: &str| pattern(inner).is_inside(&pattern(outer));
        assert!(inside("orders/workers", "orders"));
        assert!(inside("orders/workers", "orders/*"));
        assert!(inside("orders/team-a", "orders/team-*"));
        assert!(!inside("orders", "orders/workers"));
        assert!(!inside("orders/*", "orders/workers"));
        assert!(!inside("orders/workers", "orders/audit"));
        assert!(inside("payments.eu/workers", "payments.**/workers"));
    }

    #[test]
    fn overlap_finds_shared_names() {
        let overlaps = |a: &str, b: &str| {
            let (a, b) = (pattern(a), pattern(b));
            let result = a.overlaps(&b);
            assert_eq!(result, b.overlaps(&a), "overlap must be symmetric");
            result
        };
        assert!(overlaps("payments.**", "**.dlq"));
        assert!(overlaps("payments.*", "*.dlq"));
        assert!(overlaps("payments.**", "payments.eu.audit"));
        assert!(overlaps("a*", "*b"));
        assert!(overlaps("payments.**.audit", "payments.eu.**"));
        assert!(overlaps("orders/workers", "orders"));
        assert!(!overlaps("payments.**", "billing.**"));
        assert!(!overlaps("payments.*", "payments.eu.audit"));
        assert!(!overlaps("team-a*", "team-b*"));
        assert!(!overlaps("orders/workers", "orders/audit"));
        assert!(!overlaps("payments.**.audit", "payments.**.dlq"));
        assert!(!overlaps("a.**.b", "a"));
    }

    /// Containment must imply matching: every name the inner pattern covers
    /// is covered by the outer one. Checked over a small exhaustive universe.
    #[test]
    fn containment_and_overlap_agree_with_matching() {
        let patterns: Vec<Pattern> = [
            "a", "b", "a.b", "a.*", "*.b", "a.**", "**.b", "a.**.b", "**", "*", "a*", "*a", "a*b",
            "a.a*", "*.*", "a.*.b", "ab.**", "a.b.**", "**.a.b", "a/g", "a.**/g", "**/g*", "a/*",
        ]
        .into_iter()
        .map(pattern)
        .collect();

        let segments = ["a", "b", "ab", "aab"];
        let mut topics: Vec<String> = Vec::new();
        for first in segments {
            topics.push(first.to_string());
            for second in segments {
                topics.push(format!("{first}.{second}"));
                for third in segments {
                    topics.push(format!("{first}.{second}.{third}"));
                }
            }
        }
        let groups = [None, Some("g"), Some("gg"), Some("h")];

        for inner in &patterns {
            for outer in &patterns {
                let mut shared = false;
                let mut escaped = false;
                for topic in &topics {
                    for group in groups {
                        let in_inner = inner.matches(topic, group);
                        let in_outer = outer.matches(topic, group);
                        shared |= in_inner && in_outer;
                        escaped |= in_inner && !in_outer;
                    }
                }
                if inner.is_inside(outer) {
                    assert!(
                        !escaped,
                        "`{inner}` is reported inside `{outer}` but escapes it"
                    );
                }
                if shared {
                    assert!(
                        inner.overlaps(outer),
                        "`{inner}` and `{outer}` share a name but report no overlap"
                    );
                }
            }
        }
    }
}
