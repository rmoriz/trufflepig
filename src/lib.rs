//! Credential detection in byte blobs.
//!
//! Rules live in `rules/rules.json` and are generated into a static table;
//! scanning happens in-process on raw bytes without I/O or network access.

#![forbid(unsafe_code)]

mod engine;
mod filters;
mod generated;
mod rule;

use std::sync::OnceLock;

pub use engine::{Engine, Finding, Part};
pub use rule::{Filter, Kind, PartRule, Pattern, Rule};

/// Public metadata of a rule, without the regex internals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorInfo {
    pub id: &'static str,
    pub name: &'static str,
}

impl Engine {
    /// Engine with the rules the upstream rule set keeps enabled.
    pub fn new() -> Engine {
        let active: Vec<&'static Rule> = generated::rules::RULES
            .iter()
            .filter(|rule| rule.active)
            .collect();
        Engine::from_rules(&active)
    }

    /// Engine with every extracted rule, including upstream-disabled ones.
    pub fn new_all() -> Engine {
        let all: Vec<&'static Rule> = generated::rules::RULES.iter().collect();
        Engine::from_rules(&all)
    }
}

impl Default for Engine {
    fn default() -> Engine {
        Engine::new()
    }
}

/// Shared engine over the active rules, compiled lazily on first use.
pub fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(Engine::new)
}

/// Scan a blob and return every finding, capped at [`engine::MAX_FINDINGS`].
pub fn scan(haystack: &[u8]) -> Vec<Finding<'_>> {
    engine().scan(haystack)
}

/// Whether the blob contains at least one credential; stops at the first hit.
pub fn contains(haystack: &[u8]) -> bool {
    engine().contains(haystack)
}

/// Look up a rule by its id.
pub fn detector(id: &str) -> Option<DetectorInfo> {
    let rules = generated::rules::RULES;
    rules
        .binary_search_by(|rule| rule.id.cmp(id))
        .ok()
        .map(|index| DetectorInfo {
            id: rules[index].id,
            name: rules[index].name,
        })
}

#[cfg(test)]
mod sample_tests;
#[cfg(test)]
mod vector_tests;
