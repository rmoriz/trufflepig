use crate::generated::rules::RULES;
use crate::{Kind, Rule};
use regex::bytes::Regex;
use serde_json::Value;

fn slot_pattern(rule: &Rule, slot: usize) -> &crate::Pattern {
    match rule.kind {
        Kind::Single => &rule.patterns[slot],
        Kind::Pair => &rule.parts[slot].pattern,
    }
}

#[test]
fn rules_are_sorted_and_unique() {
    assert!(!RULES.is_empty());
    for pair in RULES.windows(2) {
        assert!(pair[0].id < pair[1].id, "{} !< {}", pair[0].id, pair[1].id);
    }
}

#[test]
fn every_rule_regex_compiles() {
    for rule in RULES {
        match rule.kind {
            Kind::Single => assert!(!rule.patterns.is_empty(), "{} has no patterns", rule.id),
            Kind::Pair => {
                assert!(
                    rule.parts.len() >= 2,
                    "{} has fewer than two parts",
                    rule.id
                );
                assert!(rule.max_distance > 0, "{} has no max_distance", rule.id);
            }
        }
        for pattern in rule.patterns {
            assert!(
                Regex::new(pattern.regex).is_ok(),
                "{}: {}",
                rule.id,
                pattern.regex
            );
        }
        for part in rule.parts {
            assert!(
                Regex::new(part.pattern.regex).is_ok(),
                "{}: {}",
                rule.id,
                part.pattern.regex
            );
        }
    }
}

#[test]
fn active_single_rules_fire_through_the_full_engine_on_positive_vectors() {
    use crate::Engine;
    let doc: Value =
        serde_json::from_str(include_str!("../rules/vectors.json")).expect("vectors.json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    let engine = Engine::new();
    let mut checked = 0usize;
    let mut missed = Vec::new();
    let mut checked_rules = std::collections::HashSet::new();
    for vector in vectors {
        let rule_id = vector["rule"].as_str().expect("rule");
        let slot = vector["slot"].as_u64().expect("slot") as usize;
        let text = vector["text"].as_str().expect("text");
        let has_positive = !vector["matches"].as_array().expect("matches").is_empty();
        if !has_positive || slot != 0 {
            continue;
        }
        let Some(rule) = RULES.iter().find(|rule| rule.id == rule_id) else {
            continue;
        };
        if rule.kind != Kind::Single || !rule.active {
            continue;
        }
        if !checked_rules.insert(rule_id) {
            continue;
        }
        checked += 1;
        let hits = engine.scan(text.as_bytes());
        if !hits.iter().any(|hit| hit.detector == rule_id) {
            missed.push(format!("{rule_id} on {text:?}"));
        }
    }
    assert!(checked > 500, "only {checked} active single rules checked");
    assert!(
        missed.is_empty(),
        "{} active single rules miss their own positive vector:\n{}",
        missed.len(),
        missed.join("\n")
    );
}

#[test]
fn golden_vectors_match_rust_regexes() {
    let doc: Value =
        serde_json::from_str(include_str!("../rules/vectors.json")).expect("vectors.json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());
    let mut failures = Vec::new();
    let mut compiled: std::collections::HashMap<(&str, usize), Regex> =
        std::collections::HashMap::new();
    for vector in vectors {
        let rule_id = vector["rule"].as_str().expect("rule");
        let slot = vector["slot"].as_u64().expect("slot") as usize;
        let text = vector["text"].as_str().expect("text");
        let expected: Vec<Vec<u8>> = vector["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .map(|m| m.as_str().expect("match string").as_bytes().to_vec())
            .collect();
        let Some(rule) = RULES.iter().find(|rule| rule.id == rule_id) else {
            failures.push(format!("{rule_id}: rule missing from generated table"));
            continue;
        };
        let pattern = slot_pattern(rule, slot);
        let re = compiled
            .entry((rule.id, slot))
            .or_insert_with(|| Regex::new(pattern.regex).expect("rule regex compiles"));
        let got: Vec<Vec<u8>> = re
            .captures_iter(text.as_bytes())
            .map(|caps| {
                caps.get(pattern.secret_group as usize)
                    .map(|m| m.as_bytes().to_vec())
                    .unwrap_or_default()
            })
            .collect();
        if got != expected {
            failures.push(format!(
                "{rule_id} slot {slot} on {text:?}: got {got:?}, expected {expected:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} vector(s) diverged:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
