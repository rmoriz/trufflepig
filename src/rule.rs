//! Plain-data description of a detection rule.
//!
//! The table itself lives in `crate::generated::rules` and is produced by
//! `cargo run -p xtask -- gen` from `rules/rules.json`.

/// Whether a rule matches one contiguous secret or pairs several named parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Single,
    Pair,
}

/// Declarative post-match check that must pass for a capture to count.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Filter {
    RequiresDigit {
        group: Option<u8>,
    },
    Entropy {
        min: f32,
        group: Option<u8>,
    },
    FalsePositive {
        literal: &'static str,
        word_boundary: bool,
    },
}

/// One regex and the capture group that holds the secret.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pattern {
    pub regex: &'static str,
    pub secret_group: u8,
    pub filters: &'static [Filter],
}

/// One named part of a pair rule.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PartRule {
    pub role: &'static str,
    pub pattern: Pattern,
}

/// A complete detection rule.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub keywords: &'static [&'static str],
    pub kind: Kind,
    pub patterns: &'static [Pattern],
    pub parts: &'static [PartRule],
    pub max_distance: usize,
    pub active: bool,
}
