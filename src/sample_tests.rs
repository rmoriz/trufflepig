use std::collections::HashMap;

use regex::bytes::Regex;
use serde_json::Value;

use crate::generated::rules::RULES;
use crate::{Engine, Kind, Pattern, Rule};

fn slot_pattern(rule: &Rule, slot: usize) -> &Pattern {
    match rule.kind {
        Kind::Single => &rule.patterns[slot],
        Kind::Pair => &rule.parts[slot].pattern,
    }
}

fn slot_count(rule: &Rule) -> usize {
    match rule.kind {
        Kind::Single => rule.patterns.len(),
        Kind::Pair => rule.parts.len(),
    }
}

fn load_samples() -> Vec<Value> {
    let doc: Value =
        serde_json::from_str(include_str!("../rules/samples.json")).expect("samples.json");
    assert_eq!(doc["schema_version"], 1);
    doc["samples"].as_array().expect("samples array").clone()
}

#[test]
fn samples_cover_every_regex_slot() {
    let samples = load_samples();
    let mut seen: HashMap<(String, usize), usize> = HashMap::new();
    for sample in &samples {
        let rule = sample["rule"].as_str().expect("rule").to_string();
        let slot = sample["slot"].as_u64().expect("slot") as usize;
        assert_eq!(
            seen.insert((rule.clone(), slot), 0),
            None,
            "duplicate sample for {rule}[{slot}]"
        );
    }
    for rule in RULES {
        for slot in 0..slot_count(rule) {
            assert!(
                seen.contains_key(&(rule.id.to_string(), slot)),
                "missing sample for {}[{slot}]",
                rule.id
            );
        }
    }
    let total: usize = RULES.iter().map(slot_count).sum();
    assert_eq!(samples.len(), total);
}

#[test]
fn every_sample_matches_its_regex_and_secret_group() {
    let samples = load_samples();
    let mut failures = Vec::new();
    for sample in &samples {
        let rule_id = sample["rule"].as_str().expect("rule");
        let slot = sample["slot"].as_u64().expect("slot") as usize;
        let text = sample["text"].as_str().expect("text");
        let secret = sample["secret"].as_str().expect("secret");
        let Some(rule) = RULES.iter().find(|rule| rule.id == rule_id) else {
            failures.push(format!("{rule_id}: rule missing from generated table"));
            continue;
        };
        let pattern = slot_pattern(rule, slot);
        let re = Regex::new(pattern.regex).expect("rule regex compiles");
        let captured = re
            .captures(text.as_bytes())
            .and_then(|caps| caps.get(pattern.secret_group as usize))
            .map(|m| m.as_bytes().to_vec());
        if captured.as_deref() != Some(secret.as_bytes()) {
            failures.push(format!(
                "{rule_id}[{slot}]: secret group mismatch for {text:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} sample(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn active_single_samples_are_detected_by_the_default_engine() {
    let samples = load_samples();
    let engine = Engine::new();
    let mut failures = Vec::new();
    for sample in &samples {
        let rule_id = sample["rule"].as_str().expect("rule");
        let slot = sample["slot"].as_u64().expect("slot") as usize;
        let text = sample["text"].as_str().expect("text");
        let secret = sample["secret"].as_str().expect("secret");
        let Some(rule) = RULES.iter().find(|rule| rule.id == rule_id) else {
            continue;
        };
        if rule.kind != Kind::Single || !rule.active {
            continue;
        }
        let hits = engine.scan(text.as_bytes());
        let found = hits
            .iter()
            .any(|hit| hit.detector == rule_id && hit.secret() == secret.as_bytes());
        if !found {
            failures.push(format!(
                "{rule_id}[{slot}]: engine did not report secret for {text:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} active single sample(s) missed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn active_pair_samples_are_detected_together() {
    let samples = load_samples();
    let engine = Engine::new();
    let mut by_rule: HashMap<&str, Vec<&Value>> = HashMap::new();
    for sample in &samples {
        by_rule
            .entry(sample["rule"].as_str().expect("rule"))
            .or_default()
            .push(sample);
    }
    let mut failures = Vec::new();
    let mut checked = 0usize;
    for rule in RULES {
        if rule.kind != Kind::Pair || !rule.active {
            continue;
        }
        let Some(entries) = by_rule.get_mut(rule.id) else {
            continue;
        };
        entries.sort_by_key(|sample| sample["slot"].as_u64().unwrap_or(0));
        let combined = entries
            .iter()
            .map(|sample| sample["text"].as_str().expect("text"))
            .collect::<Vec<_>>()
            .join(" ");
        if combined.len() > rule.max_distance {
            continue;
        }
        checked += 1;
        let hits = engine.scan(combined.as_bytes());
        if !hits.iter().any(|hit| hit.detector == rule.id) {
            failures.push(format!("{}: pair not found in {combined:?}", rule.id));
        }
    }
    assert!(checked > 100, "only {checked} pair rules checked");
    assert!(
        failures.is_empty(),
        "{} active pair sample(s) missed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
