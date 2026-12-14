use std::collections::HashSet;
use std::ops::Range;
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use regex::bytes::Regex;

use crate::rule::{Kind, Rule};

pub const MAX_FINDINGS: usize = 1000;
const MAX_MATCHES_PER_PART: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part<'a> {
    pub role: &'static str,
    pub bytes: &'a [u8],
    pub span: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding<'a> {
    pub detector: &'static str,
    pub parts: Vec<Part<'a>>,
}

impl<'a> Finding<'a> {
    pub fn secret(&self) -> &'a [u8] {
        self.parts[0].bytes
    }

    pub fn span(&self) -> Range<usize> {
        self.parts[0].span.clone()
    }
}

pub struct Engine {
    rules: Vec<&'static Rule>,
    ac: Option<AhoCorasick>,
    keyword_owner: Vec<u32>,
    /// One lazily compiled regex per pattern (single) or part (pair).
    regexes: Vec<Vec<OnceLock<Option<Regex>>>>,
    max_findings: usize,
}

impl Engine {
    pub(crate) fn from_rules(rules: &[&'static Rule]) -> Engine {
        let rules: Vec<&'static Rule> = rules.to_vec();
        let mut patterns = Vec::new();
        let mut keyword_owner = Vec::new();
        for (rule_idx, rule) in rules.iter().enumerate() {
            for keyword in rule.keywords {
                if !keyword.is_empty() {
                    patterns.push(*keyword);
                    keyword_owner.push(rule_idx as u32);
                }
            }
        }
        let ac = if patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&patterns)
                .ok()
        };
        let regexes = rules
            .iter()
            .map(|rule| {
                let slots = match rule.kind {
                    Kind::Single => rule.patterns.len(),
                    Kind::Pair => rule.parts.len(),
                };
                (0..slots).map(|_| OnceLock::new()).collect()
            })
            .collect();
        Engine {
            rules,
            ac,
            keyword_owner,
            regexes,
            max_findings: MAX_FINDINGS,
        }
    }

    fn candidate_rules(&self, haystack: &[u8]) -> Vec<usize> {
        let Some(ac) = &self.ac else {
            return Vec::new();
        };
        let mut seen = vec![false; self.rules.len()];
        let mut order = Vec::new();
        // Overlapping iteration: several rules may own the same keyword, and
        // one keyword may be a substring of another rule's keyword.
        for m in ac.find_overlapping_iter(haystack) {
            let owner = self.keyword_owner[m.pattern().as_usize()] as usize;
            if !seen[owner] {
                seen[owner] = true;
                order.push(owner);
            }
        }
        order
    }

    fn compiled(&self, rule_idx: usize, slot: usize) -> Option<&Regex> {
        let rule = self.rules[rule_idx];
        let source = match rule.kind {
            Kind::Single => rule.patterns.get(slot)?.regex,
            Kind::Pair => rule.parts.get(slot)?.pattern.regex,
        };
        self.regexes[rule_idx][slot]
            .get_or_init(|| Regex::new(source).ok())
            .as_ref()
    }

    /// Visit every valid single-pattern finding for one candidate rule.
    fn for_each_single<'a>(
        &self,
        rule_idx: usize,
        haystack: &'a [u8],
        mut visit: impl FnMut(Finding<'a>) -> bool,
    ) {
        let rule = self.rules[rule_idx];
        for (slot, pattern) in rule.patterns.iter().enumerate() {
            let Some(re) = self.compiled(rule_idx, slot) else {
                continue;
            };
            for caps in re.captures_iter(haystack) {
                let Some(secret) = caps.get(pattern.secret_group as usize) else {
                    continue;
                };
                if !crate::filters::passes(pattern.filters, &caps, pattern.secret_group) {
                    continue;
                }
                let finding = Finding {
                    detector: rule.id,
                    parts: vec![Part {
                        role: "secret",
                        bytes: secret.as_bytes(),
                        span: secret.start()..secret.end(),
                    }],
                };
                if !visit(finding) {
                    return;
                }
            }
        }
    }

    /// All filtered capture spans of one pair part, in haystack order.
    fn part_spans(&self, rule_idx: usize, slot: usize, haystack: &[u8]) -> Vec<Range<usize>> {
        let rule = self.rules[rule_idx];
        let Some(part) = rule.parts.get(slot) else {
            return Vec::new();
        };
        let Some(re) = self.compiled(rule_idx, slot) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for caps in re.captures_iter(haystack) {
            if out.len() >= MAX_MATCHES_PER_PART {
                break;
            }
            let Some(secret) = caps.get(part.pattern.secret_group as usize) else {
                continue;
            };
            if !crate::filters::passes(part.pattern.filters, &caps, part.pattern.secret_group) {
                continue;
            }
            out.push(secret.start()..secret.end());
        }
        out
    }

    /// Visit every valid combination of parts whose total span fits `max_distance`.
    fn for_each_pair<'a>(
        &self,
        rule_idx: usize,
        haystack: &'a [u8],
        mut visit: impl FnMut(Finding<'a>) -> bool,
    ) {
        let rule = self.rules[rule_idx];
        if rule.parts.is_empty() {
            return;
        }
        let per_part: Vec<Vec<Range<usize>>> = (0..rule.parts.len())
            .map(|slot| self.part_spans(rule_idx, slot, haystack))
            .collect();
        if per_part.iter().any(Vec::is_empty) {
            return;
        }
        let mut chosen: Vec<Range<usize>> = Vec::with_capacity(per_part.len());
        let keep_going = pair_recurse(
            rule,
            haystack,
            &per_part,
            0,
            usize::MAX,
            0,
            &mut chosen,
            &mut visit,
        );
        let _ = keep_going;
    }

    fn for_each_rule<'a>(
        &self,
        rule_idx: usize,
        haystack: &'a [u8],
        visit: impl FnMut(Finding<'a>) -> bool,
    ) {
        match self.rules[rule_idx].kind {
            Kind::Single => self.for_each_single(rule_idx, haystack, visit),
            Kind::Pair => self.for_each_pair(rule_idx, haystack, visit),
        }
    }

    pub fn scan<'a>(&self, haystack: &'a [u8]) -> Vec<Finding<'a>> {
        let mut findings = Vec::new();
        if haystack.is_empty() {
            return findings;
        }
        let mut seen: HashSet<(usize, Vec<(usize, usize)>)> = HashSet::new();
        for rule_idx in self.candidate_rules(haystack) {
            self.for_each_rule(rule_idx, haystack, |finding| {
                let spans: Vec<(usize, usize)> = finding
                    .parts
                    .iter()
                    .map(|p| (p.span.start, p.span.end))
                    .collect();
                if seen.insert((rule_idx, spans)) {
                    findings.push(finding);
                }
                findings.len() < self.max_findings
            });
            if findings.len() >= self.max_findings {
                break;
            }
        }
        findings.sort_by(|a, b| {
            a.span()
                .start
                .cmp(&b.span().start)
                .then_with(|| a.detector.cmp(b.detector))
                .then_with(|| {
                    let left: Vec<(usize, usize)> =
                        a.parts.iter().map(|p| (p.span.start, p.span.end)).collect();
                    let right: Vec<(usize, usize)> =
                        b.parts.iter().map(|p| (p.span.start, p.span.end)).collect();
                    left.cmp(&right)
                })
        });
        findings.truncate(self.max_findings);
        findings
    }

    pub fn contains(&self, haystack: &[u8]) -> bool {
        if haystack.is_empty() {
            return false;
        }
        let mut found = false;
        for rule_idx in self.candidate_rules(haystack) {
            self.for_each_rule(rule_idx, haystack, |_| {
                found = true;
                false
            });
            if found {
                return true;
            }
        }
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn pair_recurse<'a>(
    rule: &'static Rule,
    haystack: &'a [u8],
    per_part: &[Vec<Range<usize>>],
    depth: usize,
    min_start: usize,
    max_end: usize,
    chosen: &mut Vec<Range<usize>>,
    visit: &mut impl FnMut(Finding<'a>) -> bool,
) -> bool {
    if depth == per_part.len() {
        let finding = Finding {
            detector: rule.id,
            parts: rule
                .parts
                .iter()
                .zip(chosen.iter())
                .map(|(part, span)| Part {
                    role: part.role,
                    bytes: &haystack[span.clone()],
                    span: span.clone(),
                })
                .collect(),
        };
        return visit(finding);
    }
    for span in &per_part[depth] {
        let new_min = min_start.min(span.start);
        let new_max = max_end.max(span.end);
        if new_max - new_min > rule.max_distance {
            continue;
        }
        chosen.push(span.clone());
        let keep_going = pair_recurse(
            rule,
            haystack,
            per_part,
            depth + 1,
            new_min,
            new_max,
            chosen,
            visit,
        );
        chosen.pop();
        if !keep_going {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::*;

    static STRIPE: Rule = Rule {
        id: "stripe",
        name: "Stripe",
        keywords: &["k_live"],
        kind: Kind::Single,
        patterns: &[Pattern {
            regex: r"[rs]k_live_[a-zA-Z0-9]{20,247}",
            secret_group: 0,
            filters: &[],
        }],
        parts: &[],
        max_distance: 0,
        active: true,
    };
    static TWOPAT: Rule = Rule {
        id: "twopat",
        name: "Twopat",
        keywords: &["k_live"],
        kind: Kind::Single,
        patterns: &[
            Pattern {
                regex: r"k_live_[a-z]{4}",
                secret_group: 0,
                filters: &[],
            },
            Pattern {
                regex: r"k_live_[a-z]{4}",
                secret_group: 0,
                filters: &[],
            },
        ],
        parts: &[],
        max_distance: 0,
        active: true,
    };
    static MANY: Rule = Rule {
        id: "many",
        name: "Many",
        keywords: &["o"],
        kind: Kind::Single,
        patterns: &[Pattern {
            regex: r"o",
            secret_group: 0,
            filters: &[],
        }],
        parts: &[],
        max_distance: 0,
        active: true,
    };

    static DIGIT: Rule = Rule {
        id: "digit",
        name: "Digit",
        keywords: &["k_live"],
        kind: Kind::Single,
        patterns: &[Pattern {
            regex: r"k_live_[a-z0-9]{4}",
            secret_group: 0,
            filters: &[Filter::RequiresDigit { group: None }],
        }],
        parts: &[],
        max_distance: 0,
        active: true,
    };

    static PAIR: Rule = Rule {
        id: "pair",
        name: "Pair",
        keywords: &["AKIA"],
        kind: Kind::Pair,
        patterns: &[],
        parts: &[
            PartRule {
                role: "id",
                pattern: Pattern {
                    regex: r"\b(AKIA[A-Z0-9]{4})\b",
                    secret_group: 1,
                    filters: &[],
                },
            },
            PartRule {
                role: "secret",
                pattern: Pattern {
                    regex: r"secret=([A-Za-z0-9+/]{8})",
                    secret_group: 1,
                    filters: &[],
                },
            },
        ],
        max_distance: 1024,
        active: true,
    };

    fn engine(rules: &[&'static Rule]) -> Engine {
        Engine::from_rules(rules)
    }

    #[test]
    fn pair_within_distance_matches_with_roles() {
        let e = engine(&[&PAIR]);
        let text = b"AKIAABCD other filler secret=AbCd1234";
        let hits = e.scan(text);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].parts.len(), 2);
        assert_eq!(hits[0].parts[0].role, "id");
        assert_eq!(hits[0].parts[0].bytes, b"AKIAABCD");
        assert_eq!(hits[0].parts[1].role, "secret");
        assert_eq!(hits[0].parts[1].bytes, b"AbCd1234");
        assert_eq!(hits[0].secret(), b"AKIAABCD");
        assert!(e.contains(text));
    }

    #[test]
    fn pair_boundary_is_inclusive() {
        let e = engine(&[&PAIR]);
        let gap_exact = 1024 - 8 - "secret=AbCd1234".len();
        let mut ok = b"AKIAABCD".to_vec();
        ok.extend(std::iter::repeat_n(b'-', gap_exact));
        ok.extend_from_slice(b"secret=AbCd1234");
        assert_eq!(e.scan(&ok).len(), 1);

        let mut too_far = b"AKIAABCD".to_vec();
        too_far.extend(std::iter::repeat_n(b'-', gap_exact + 1));
        too_far.extend_from_slice(b"secret=AbCd1234");
        assert_eq!(e.scan(&too_far).len(), 0);
    }

    #[test]
    fn pair_needs_all_parts() {
        let e = engine(&[&PAIR]);
        assert!(e.scan(b"AKIAABCD without the other half").is_empty());
        assert!(e.scan(b"secret=AbCd1234 without the id").is_empty());
        assert!(!e.contains(b"AKIAABCD without the other half"));
    }

    #[test]
    fn pair_cartesian_is_deterministic_and_deduplicated() {
        let e = engine(&[&PAIR]);
        let text = b"AKIAABCD AKIAEFGH secret=AbCd1234 secret=ZzYy9876";
        let hits = e.scan(text);
        assert_eq!(hits.len(), 4);
        let ids: Vec<&[u8]> = hits.iter().map(|h| h.parts[0].bytes).collect();
        let secrets: Vec<&[u8]> = hits.iter().map(|h| h.parts[1].bytes).collect();
        assert!(ids.contains(&b"AKIAABCD".as_slice()) && ids.contains(&b"AKIAEFGH".as_slice()));
        assert!(
            secrets.contains(&b"AbCd1234".as_slice()) && secrets.contains(&b"ZzYy9876".as_slice())
        );
        assert_eq!(hits, e.scan(text));
    }

    #[test]
    fn pair_cartesian_respects_caps() {
        let e = engine(&[&PAIR]);
        let mut text = Vec::new();
        for _ in 0..80 {
            text.extend_from_slice(b"AKIAABCD ");
        }
        for i in 0..80 {
            text.extend_from_slice(format!("secret=AbCd{i:04} ").as_bytes());
        }
        let hits = e.scan(&text);
        assert!(hits.len() <= MAX_FINDINGS);
        assert_eq!(hits.len(), MAX_FINDINGS);
        assert!(e.contains(&text));
    }

    static SHARED_A: Rule = Rule {
        id: "shared_a",
        name: "SharedA",
        keywords: &["k_live"],
        kind: Kind::Single,
        patterns: &[Pattern {
            regex: r"k_live_[a-z]{4}",
            secret_group: 0,
            filters: &[],
        }],
        parts: &[],
        max_distance: 0,
        active: true,
    };
    static SHARED_B: Rule = Rule {
        id: "shared_b",
        name: "SharedB",
        keywords: &["k_live"],
        kind: Kind::Single,
        patterns: &[Pattern {
            regex: r"k_live_[0-9]{4}",
            secret_group: 0,
            filters: &[],
        }],
        parts: &[],
        max_distance: 0,
        active: true,
    };
    static BOX: Rule = Rule {
        id: "box",
        name: "Box",
        keywords: &["box"],
        kind: Kind::Single,
        patterns: &[Pattern {
            regex: r"box_[a-z]{4}",
            secret_group: 0,
            filters: &[],
        }],
        parts: &[],
        max_distance: 0,
        active: true,
    };
    static DROPBOX: Rule = Rule {
        id: "dropbox",
        name: "Dropbox",
        keywords: &["dropbox"],
        kind: Kind::Single,
        patterns: &[Pattern {
            regex: r"dropbox_[a-z]{4}",
            secret_group: 0,
            filters: &[],
        }],
        parts: &[],
        max_distance: 0,
        active: true,
    };

    #[test]
    fn rules_sharing_a_keyword_all_fire() {
        let e = engine(&[&SHARED_A, &SHARED_B]);
        let text = b"k_live_abcd k_live_1234";
        let hits = e.scan(text);
        assert!(
            hits.iter().any(|h| h.detector == "shared_a"),
            "hits = {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.detector == "shared_b"),
            "hits = {hits:?}"
        );
        assert!(e.contains(b"k_live_1234"));
    }

    #[test]
    fn overlapping_keywords_select_every_matching_rule() {
        let e = engine(&[&BOX, &DROPBOX]);
        let hits = e.scan(b"dropbox_abcd");
        assert!(hits.iter().any(|h| h.detector == "box"), "hits = {hits:?}");
        assert!(
            hits.iter().any(|h| h.detector == "dropbox"),
            "hits = {hits:?}"
        );
        assert_eq!(e.scan(b"box_abcd").len(), 1);
    }

    #[test]
    fn keyword_free_text_does_not_compile_or_run_regexes() {
        let e = engine(&[&STRIPE]);
        assert!(e.scan(b"nothing here").is_empty());
        assert!(e.regexes[0][0].get().is_none());
    }

    #[test]
    fn filters_are_applied_before_a_finding_counts() {
        let e = engine(&[&DIGIT]);
        assert!(e.scan(b"k_live_abcd").is_empty());
        assert!(!e.contains(b"k_live_abcd"));
        assert_eq!(e.scan(b"k_live_abc1").len(), 1);
        assert!(e.contains(b"k_live_abc1"));
    }

    #[test]
    fn finds_secret_for_matching_keyword() {
        let e = engine(&[&STRIPE]);
        let text = b"stripe token = 'rk_live_HUOlkIKhNEYOPS0oDSwGwJHbg4xGaXNeJZ2CdvDGeVZQHljoq5TuFwQHgME3W'";
        let hits = e.scan(text);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].detector, "stripe");
        assert_eq!(
            hits[0].secret(),
            b"rk_live_HUOlkIKhNEYOPS0oDSwGwJHbg4xGaXNeJZ2CdvDGeVZQHljoq5TuFwQHgME3W"
        );
        assert!(e.contains(text));
    }

    #[test]
    fn no_keyword_no_finding() {
        let e = engine(&[&STRIPE]);
        assert!(e.scan(b"nothing to see here").is_empty());
        assert!(!e.contains(b"k_liv3 without the keyword"));
    }

    #[test]
    fn keyword_gate_is_ascii_case_insensitive() {
        let e = engine(&[&STRIPE]);
        let text = b"K_LIVE rk_live_HUOlkIKhNEYOPS0oDSwGwJHbg4xGaXNeJZ2CdvDGeVZQHljoq5TuFwQHgME3W";
        assert_eq!(e.scan(text).len(), 1);
    }

    #[test]
    fn duplicate_patterns_on_same_span_yield_one_finding() {
        let e = engine(&[&TWOPAT]);
        let hits = e.scan(b"k_live_abcd");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn findings_are_capped() {
        let e = engine(&[&MANY]);
        let text = vec![b'o'; 1500];
        assert_eq!(e.scan(&text).len(), MAX_FINDINGS);
        assert!(e.contains(&text));
    }

    #[test]
    fn binary_garbage_does_not_panic() {
        let e = engine(&[&STRIPE]);
        let mut data = vec![0xff, 0xfe, 0x00, 0x80];
        data.extend_from_slice(
            b"K_LIVE rk_live_HUOlkIKhNEYOPS0oDSwGwJHbg4xGaXNeJZ2CdvDGeVZQHljoq5TuFwQHgME3W",
        );
        data.extend_from_slice(&[0xc3, 0x28]);
        assert_eq!(e.scan(&data).len(), 1);
        assert_eq!(e.scan(&[0xff, 0x00, 0xff]).len(), 0);
    }

    #[test]
    fn empty_haystack_is_empty() {
        let e = engine(&[&STRIPE]);
        assert!(e.scan(b"").is_empty());
        assert!(!e.contains(b""));
    }
}
