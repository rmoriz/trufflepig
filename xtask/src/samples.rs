//! Deterministic dummy strings for every regex slot of the generated rules.
//!
//! Each sample is sampled from the regex itself with a fixed seed per
//! `(rule, slot)`, passes the rule's declarative filters and contains a rule
//! keyword, so it can be fed to the engine as a realistic positive case.

use std::fmt::Write as _;

use regex::Regex;
use regex_syntax::hir::{Class, Hir, HirKind};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct RulesDoc {
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    keywords: Vec<String>,
    kind: String,
    #[serde(default)]
    patterns: Vec<Slot>,
    #[serde(default)]
    parts: Vec<Slot>,
    extraction: Extraction,
}

#[derive(Deserialize)]
struct Extraction {
    status: String,
}

#[derive(Deserialize)]
struct Slot {
    regex: String,
    secret_group: u8,
    #[serde(default)]
    filters: Vec<Filter>,
}

#[derive(Deserialize)]
struct Filter {
    kind: String,
    min: Option<f64>,
    group: Option<u8>,
    literal: Option<String>,
}

#[derive(Serialize)]
pub struct SamplesFile {
    schema_version: u32,
    samples: Vec<Sample>,
}

#[derive(Serialize)]
pub struct Sample {
    rule: String,
    slot: usize,
    text: String,
    secret: String,
}

const POOL: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:/='\"+@$!%*?&,;()[]{}|<>~^`\\ \t";
const PREFIX_CONTEXT: &str = "(?:.|[\\n\\r]){0,40}?";

struct Sampler {
    state: u64,
    budget: usize,
}

impl Sampler {
    fn new(seed: u64) -> Sampler {
        Sampler {
            state: seed ^ 0x9e37_79b9_7f4a_7c15,
            budget: 2048,
        }
    }

    fn next(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn pick(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn fnv1a(text: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

fn pick_from_class_unicode(class: &regex_syntax::hir::ClassUnicode, rng: &mut Sampler) -> char {
    let mut allowed: Vec<char> = Vec::new();
    for ch in POOL.chars() {
        if class
            .iter()
            .any(|range| range.start() <= ch && ch <= range.end())
        {
            allowed.push(ch);
        }
    }
    if allowed.len() == 2 && allowed[0].eq_ignore_ascii_case(&allowed[1]) {
        return allowed[0].to_ascii_lowercase();
    }
    let alnum: Vec<char> = allowed
        .iter()
        .copied()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
    // Narrow token classes sample alphanumerics only; very broad classes
    // (like `.`) mostly take alphanumerics and occasionally punctuation so
    // word boundaries and realistic-looking values both work out.
    let broad_roll = allowed.len() > 40 && rng.pick(10) >= 8;
    let pool = if alnum.is_empty() || broad_roll {
        &allowed
    } else {
        &alnum
    };
    if let Some(&ch) = pool.get(rng.pick(pool.len())) {
        return ch;
    }
    class
        .iter()
        .next()
        .map(|range| range.start())
        .unwrap_or('a')
}

fn pick_from_class_bytes(class: &regex_syntax::hir::ClassBytes, rng: &mut Sampler) -> String {
    let mut allowed: Vec<u8> = Vec::new();
    for &byte in POOL.as_bytes() {
        if class
            .iter()
            .any(|range| range.start() <= byte && byte <= range.end())
        {
            allowed.push(byte);
        }
    }
    if let Some(&byte) = allowed.get(rng.pick(allowed.len())) {
        return (byte as char).to_string();
    }
    class
        .iter()
        .next()
        .map(|range| (range.start() as char).to_string())
        .unwrap_or_else(|| "a".to_string())
}

fn sample_hir(hir: &Hir, rng: &mut Sampler) -> String {
    sample_hir_depth(hir, rng, 0)
}

fn sample_hir_depth(hir: &Hir, rng: &mut Sampler, depth: usize) -> String {
    if rng.budget == 0 || depth > 64 {
        return String::new();
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => String::new(),
        HirKind::Literal(literal) => {
            let text = String::from_utf8_lossy(&literal.0).into_owned();
            rng.budget = rng.budget.saturating_sub(text.len());
            text
        }
        HirKind::Class(Class::Unicode(class)) => {
            rng.budget = rng.budget.saturating_sub(1);
            pick_from_class_unicode(class, rng).to_string()
        }
        HirKind::Class(Class::Bytes(class)) => {
            rng.budget = rng.budget.saturating_sub(1);
            pick_from_class_bytes(class, rng)
        }
        HirKind::Repetition(rep) => {
            let min = rep.min as usize;
            let count = match rep.max {
                Some(max) => {
                    let max = max as usize;
                    if max == 0 {
                        0
                    } else if min == 0 && max == 1 {
                        1
                    } else if min == 0 {
                        1 + rng.pick(max.min(4))
                    } else {
                        let extra = (max - min).min(8);
                        min + rng.pick(extra + 1)
                    }
                }
                None => {
                    if min == 0 {
                        1 + rng.pick(3)
                    } else {
                        min + rng.pick(4)
                    }
                }
            };
            let count = count.min(1024);
            let mut out = String::new();
            for _ in 0..count {
                out.push_str(&sample_hir_depth(&rep.sub, rng, depth + 1));
                if out.len() > 4096 || rng.budget == 0 {
                    break;
                }
            }
            out
        }
        HirKind::Capture(capture) => sample_hir_depth(&capture.sub, rng, depth + 1),
        HirKind::Concat(parts) => {
            let mut out = String::new();
            for part in parts {
                out.push_str(&sample_hir_depth(part, rng, depth + 1));
                if rng.budget == 0 {
                    break;
                }
            }
            out
        }
        HirKind::Alternation(branches) => {
            if branches.is_empty() {
                String::new()
            } else {
                let index = rng.pick(branches.len());
                sample_hir_depth(&branches[index], rng, depth + 1)
            }
        }
    }
}

fn sample_regex(normalized: &str, seed: u64) -> Option<String> {
    let hir = regex_syntax::Parser::new().parse(normalized).ok()?;
    let mut rng = Sampler::new(seed);
    Some(sample_hir(&hir, &mut rng))
}

fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut counts = std::collections::HashMap::new();
    for ch in text.chars() {
        *counts.entry(ch).or_insert(0usize) += 1;
    }
    let inverse_total = 1.0 / bytes.len() as f64;
    let mut value = 0.0;
    for count in counts.values() {
        let probability = *count as f64 * inverse_total;
        value += probability * probability.log2();
    }
    -value
}

fn filters_pass(
    filters: &[Filter],
    captures: &regex::Captures<'_>,
    secret_group: u8,
    secret: &str,
) -> bool {
    for filter in filters {
        let group = filter.group.unwrap_or(secret_group) as usize;
        let Some(captured) = captures.get(group) else {
            return false;
        };
        let bytes = captured.as_str().as_bytes();
        match filter.kind.as_str() {
            "requires_digit" => {
                if !bytes.iter().any(u8::is_ascii_digit) {
                    return false;
                }
            }
            "entropy" => {
                let min = filter.min.unwrap_or(0.0);
                if entropy(bytes) < min {
                    return false;
                }
            }
            "false_positive" => {
                let literal = filter
                    .literal
                    .clone()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if !literal.is_empty() && secret.to_ascii_lowercase().contains(literal.as_str()) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn ensure_keyword(text: String, keywords: &[String], regex: &Regex) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if keywords
        .iter()
        .any(|keyword| !keyword.is_empty() && lower.contains(&keyword.to_ascii_lowercase()))
    {
        return Some(text);
    }
    for keyword in keywords {
        if keyword.is_empty() {
            continue;
        }
        let prefixed = format!("{keyword} {text}");
        if regex.is_match(&prefixed) {
            return Some(prefixed);
        }
    }
    Some(text)
}

/// Build a sample for one regex slot. Returns `(text, secret)`.
fn make_sample(
    regex_text: &str,
    normalized: &str,
    secret_group: u8,
    filters: &[Filter],
    keywords: &[String],
    base_seed: u64,
) -> Result<(String, String), String> {
    let compiled = Regex::new(normalized).map_err(|e| format!("regex does not compile: {e}"))?;
    for attempt in 0..400u64 {
        let seed = base_seed.wrapping_add(attempt.wrapping_mul(0x9e37_79b9));
        let candidate = if let Some((prefix_kw, rest_regex)) = split_prefix_context(normalized) {
            let rest_sample = sample_regex(&rest_regex, seed)
                .ok_or_else(|| format!("cannot sample rest of {regex_text}"))?;
            format!("{prefix_kw} api_key = '{rest_sample}'")
        } else {
            sample_regex(normalized, seed).ok_or_else(|| format!("cannot sample {regex_text}"))?
        };
        let Some(text) = ensure_keyword(candidate, keywords, &compiled) else {
            continue;
        };
        let Some(captures) = compiled.captures(&text) else {
            continue;
        };
        let Some(secret_match) = captures.get(secret_group as usize) else {
            continue;
        };
        let secret = secret_match.as_str().to_string();
        if secret.is_empty() {
            continue;
        }
        if !filters_pass(filters, &captures, secret_group, &secret) {
            continue;
        }
        // Context rules read nicer as `keyword api_key = '<secret>'` when the
        // regex accepts that shape.
        let mut final_text = text;
        if regex_text.starts_with("(?i") && !secret.contains('\'') {
            for keyword in keywords {
                if keyword.is_empty() {
                    continue;
                }
                let pretty = format!("{keyword} api_key = '{secret}'");
                if let Some(pretty_captures) = compiled.captures(&pretty) {
                    if let Some(m) = pretty_captures.get(secret_group as usize) {
                        if m.as_str() == secret
                            && filters_pass(filters, &pretty_captures, secret_group, &secret)
                        {
                            final_text = pretty;
                            break;
                        }
                    }
                }
            }
        }
        return Ok((final_text, secret));
    }
    Err(format!("no sample found for {regex_text}"))
}

/// Recognises the standard `(?i:keyword...)(?:.|[\n\r]){0,40}?<rest>`
/// shape and returns the first keyword and the remaining regex, so context
/// rules render as `keyword api_key = '<secret>'` instead of random filler.
fn split_prefix_context(normalized: &str) -> Option<(String, String)> {
    let rest = normalized.strip_prefix("(?i:")?;
    let close = rest.find(')')?;
    let keywords = &rest[..close];
    let after = &rest[close + 1..];
    let tail = after.strip_prefix(PREFIX_CONTEXT)?;
    let keyword = keywords.split('|').next()?.trim();
    if keyword.is_empty() {
        return None;
    }
    Some((keyword.to_string(), tail.to_string()))
}

/// Generate `rules/samples.json` contents for all `auto` rules.
pub fn generate_samples(rules_json: &str) -> Result<String, String> {
    let doc: RulesDoc = serde_json::from_str(rules_json).map_err(|e| format!("rules.json: {e}"))?;
    let mut samples = Vec::new();
    let mut gaps = String::new();
    for rule in &doc.rules {
        if rule.extraction.status != "auto" {
            continue;
        }
        let slots: &[Slot] = if rule.kind == "pair" {
            &rule.parts
        } else {
            &rule.patterns
        };
        for (slot, spec) in slots.iter().enumerate() {
            let normalized =
                crate::normalize_regex(&spec.regex).map_err(|e| format!("{}: {e}", rule.id))?;
            let base_seed = fnv1a(&format!("{}:{slot}", rule.id));
            match make_sample(
                &spec.regex,
                &normalized,
                spec.secret_group,
                &spec.filters,
                &rule.keywords,
                base_seed,
            ) {
                Ok((text, secret)) => samples.push(Sample {
                    rule: rule.id.clone(),
                    slot,
                    text,
                    secret,
                }),
                Err(reason) => {
                    let _ = writeln!(gaps, "{}[{slot}]: {reason}", rule.id);
                }
            }
        }
    }
    if !gaps.is_empty() {
        return Err(format!("could not generate every sample:\n{gaps}"));
    }
    samples.sort_by(|a, b| a.rule.cmp(&b.rule).then(a.slot.cmp(&b.slot)));
    let file = SamplesFile {
        schema_version: 1,
        samples,
    };
    let mut out =
        serde_json::to_string_pretty(&file).map_err(|e| format!("serialize samples: {e}"))?;
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_context_splitter_picks_keyword_and_tail() {
        let split = split_prefix_context(
            r"(?i:stripe)(?:.|[\n\r]){0,40}?\b([rs]k_live_[a-zA-Z0-9]{20,247})",
        )
        .unwrap();
        assert_eq!(split.0, "stripe");
        assert!(split.1.starts_with(r"\b([rs]k_live_"));
    }

    #[test]
    fn sampler_follows_char_classes_and_quantifiers() {
        let sample = sample_regex(r"[a-z]{4}-\d{2}", 42).unwrap();
        let re = Regex::new(r"^[a-z]{4}-[0-9]{2}$").unwrap();
        assert!(re.is_match(&sample), "sample = {sample}");
    }

    #[test]
    fn splitter_handles_no_prefix() {
        assert!(split_prefix_context(r"(?i)abc").is_none());
        assert!(split_prefix_context(r"plain").is_none());
    }
}
