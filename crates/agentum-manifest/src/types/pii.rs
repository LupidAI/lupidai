//! `spec.pii` — PII masking rules.
//!
//! As of Y03 Sub-A, rules are keyed by `(tool, path, mode)` where:
//! - `tool` is a tool name (or `"*"` to match all tools);
//! - `path` is a JSONPath expression (e.g. `$.args.email`) — JSON-pointer
//!   syntax is no longer accepted;
//! - `mode` is one of the canonical [`PiiMode`] enum variants.
//!
//! Rust validation (rule 13, [`crate::validate`]) enforces the wire shape:
//! the `path` must syntactically resemble a JSONPath expression. Full
//! traversal happens TS-side in `sdk/typescript/src/pii/field-rule-trie.ts`.

use serde::{Deserialize, Serialize};

/// `spec.pii` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PiiBlock {
    /// Ordered list of mask rules.
    #[serde(default)]
    pub rules: Vec<PiiRule>,
}

/// One entry of `spec.pii.rules[]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PiiRule {
    /// Tool name the rule applies to, or `"*"` for all tools.
    pub tool: String,
    /// JSONPath into the audited payload, e.g. `$.args.email`.
    ///
    /// Must start with `$.` (or `$[`); brackets must be balanced. A leading
    /// `/` (legacy JSON-pointer) is rejected by rule 13.
    pub path: String,
    /// Masking mode — one of the canonical [`PiiMode`] variants.
    pub mode: PiiMode,
}

/// Masking mode applied to a field that matches a [`PiiRule`].
///
/// Wire format is `snake_case` (`drop`, `hash`, `tokenize`, `mask`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PiiMode {
    /// Remove the field entirely from the emitted payload.
    Drop,
    /// Replace the field's value with a hex-encoded hash.
    Hash,
    /// Replace the field's value with a reversible token.
    Tokenize,
    /// Replace the field's value with a fixed placeholder (e.g. `"***"`).
    Mask,
}
