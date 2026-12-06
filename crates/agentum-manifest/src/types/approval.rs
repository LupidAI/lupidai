//! `spec.approval` — approval workflow + per-rule predicates.
//!
//! Rule 14 (`ApprovalRulePredicateSyntax`) DEGRADES to `Severity::Warning`
//! at MVP-1 — the approval predicate lexer is not yet implemented.
//! Until that lands we accept any string and emit a warning.
//!
//! Rule 15 (`ApprovalRuleDiffChangeUnknown`) validates that any
//! `diff_change` referent is a known diff classifier label.
//! Rule 22 (`ApprovalTimeoutUnparseable`) checks the optional timeout body.

use serde::{Deserialize, Serialize};

/// `spec.approval` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ApprovalBlock {
    /// Ordered list of approval rules.
    #[serde(default)]
    pub rules: Vec<ApprovalRule>,
    /// Default timeout for approvals, parseable as `Ns` / `Nm` / `Nh`.
    #[serde(default)]
    pub timeout: Option<String>,
}

/// One entry of `spec.approval.rules[]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApprovalRule {
    /// Stable rule id.
    pub id: String,
    /// Optional `if` predicate (lexer not yet implemented).
    #[serde(default, rename = "if")]
    pub if_predicate: Option<String>,
    /// Optional diff-change filter (rule 15 validates).
    #[serde(default)]
    pub diff_change: Option<String>,
    /// Actor roles required for approval (free-form for now; downstream
    /// work enforces resolution against the directory).
    #[serde(default)]
    pub require: Vec<String>,
    /// Optional per-rule timeout override.
    #[serde(default)]
    pub timeout: Option<String>,
}

/// Canonical set of diff-change classifier labels emitted by the diff
/// engine. Rule 15 rejects any `diff_change` not in this set.
pub const KNOWN_DIFF_CHANGES: &[&str] = &[
    "capability_added",
    "capability_removed",
    "policy_widened",
    "policy_narrowed",
    "default_changed",
    "tool_added",
    "tool_removed",
    "subagent_added",
    "subagent_removed",
    "identity_schema_bumped",
    "acl_source_added",
    "acl_source_removed",
    "pii_rule_added",
    "pii_rule_removed",
    "approval_rule_changed",
    "enrichment_changed",
    "binding_mode_changed",
];
