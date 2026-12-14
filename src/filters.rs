//! Declarative post-match filters applied to a capture before it counts.

use std::collections::HashMap;

use crate::rule::Filter;

/// Every filter must pass. A filter whose capture group is missing fails closed.
pub(crate) fn passes(
    filters: &[Filter],
    caps: &regex::bytes::Captures<'_>,
    secret_group: u8,
) -> bool {
    filters.iter().all(|filter| {
        let group = match filter {
            Filter::RequiresDigit { group } | Filter::Entropy { group, .. } => {
                group.unwrap_or(secret_group)
            }
            Filter::FalsePositive { .. } => secret_group,
        };
        let Some(m) = caps.get(group as usize) else {
            return false;
        };
        let bytes = m.as_bytes();
        match filter {
            Filter::RequiresDigit { .. } => bytes.iter().any(|b| b.is_ascii_digit()),
            Filter::Entropy { min, .. } => shannon_entropy(bytes) >= f64::from(*min),
            Filter::FalsePositive { literal, .. } => !contains_ignore_ascii_case(bytes, literal),
        }
    })
}

/// Same formula as the reference scanner's `StringShannonEntropy`: character counts over
/// the lossily decoded string, divided by the byte length of the input.
fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in text.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let inverse_total = 1.0 / bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts.values() {
        let probability = *count as f64 * inverse_total;
        entropy += probability * probability.log2();
    }
    -entropy
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &str) -> bool {
    let haystack = haystack.to_ascii_lowercase();
    let needle = needle.to_ascii_lowercase();
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::Filter;
    use regex::bytes::Regex;

    fn caps<'t>(re: &Regex, text: &'t [u8], _group: usize) -> regex::bytes::Captures<'t> {
        re.captures(text).expect("test input matches")
    }
    fn cap<'t>(re: &Regex, text: &'t [u8]) -> regex::bytes::Captures<'t> {
        caps(re, text, 1)
    }

    #[test]
    fn entropy_matches_reference_formula() {
        // StringShannonEntropy("aaaa") == 0.0, "abcd" == 2.0, "aabc" == 1.5
        let re = Regex::new(r"(.*)").unwrap();
        let f = [Filter::Entropy {
            min: 2.0,
            group: None,
        }];
        assert!(!passes(&f, &caps(&re, b"aaaa", 0), 1));
        assert!(passes(&f, &caps(&re, b"abcd", 0), 1));
        let f2 = [Filter::Entropy {
            min: 1.5,
            group: None,
        }];
        assert!(passes(&f2, &caps(&re, b"aabc", 0), 1));
        assert!(!passes(
            &[Filter::Entropy {
                min: 2.0,
                group: None
            }],
            &caps(&re, b"aabc", 0),
            1
        ));
    }

    #[test]
    fn requires_digit_checks_only_the_selected_group() {
        let re = Regex::new(r"([a-z]+)([0-9]*)").unwrap();
        assert!(!passes(
            &[Filter::RequiresDigit { group: None }],
            &caps(&re, b"abcd", 1),
            1
        ));
        assert!(passes(
            &[Filter::RequiresDigit { group: None }],
            &caps(&re, b"abc1", 1),
            2
        ));
        let re2 = Regex::new(r"x([a-z]+):([a-z0-9]+)").unwrap();
        assert!(passes(
            &[Filter::RequiresDigit { group: Some(2) }],
            &cap(&re2, b"xabc:a1"),
            1
        ));
        assert!(!passes(
            &[Filter::RequiresDigit { group: Some(2) }],
            &cap(&re2, b"xabc:ab"),
            1
        ));
    }

    #[test]
    fn false_positive_is_case_insensitive_literal_or_contains() {
        let re = Regex::new(r"(.*)").unwrap();
        let f = [Filter::FalsePositive {
            literal: "example",
            word_boundary: false,
        }];
        assert!(!passes(&f, &caps(&re, b"AKIAEXAMPLEKEY1234", 0), 1));
        assert!(!passes(&f, &caps(&re, b"myExampleValue", 0), 1));
        assert!(passes(&f, &caps(&re, b"real-looking-key", 0), 1));
    }

    #[test]
    fn missing_group_fails_closed() {
        let re = Regex::new(r"(abc)").unwrap();
        assert!(!passes(
            &[Filter::RequiresDigit { group: Some(9) }],
            &cap(&re, b"abc"),
            1
        ));
    }

    #[test]
    fn binary_input_with_entropy_does_not_panic() {
        let re = Regex::new(r"(.*)").unwrap();
        let c = caps(&re, &[0xff, 0xfe, 0x00, 0x80], 0);
        let _ = passes(
            &[Filter::Entropy {
                min: 0.5,
                group: None,
            }],
            &c,
            1,
        );
    }
}
