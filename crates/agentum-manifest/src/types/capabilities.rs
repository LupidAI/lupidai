//! `spec.capabilities[]` — capability declarations.
//!
//! Each capability has an ID (rule 5), a list of `requires` referents (rules
//! 7 + 8), and an inline `tools` list. The legacy `Capability` shape from
//! S2-B01 — `{ id, require_hitl }` — is preserved at `types/mod.rs` for
//! downstream compatibility; this module owns the richer
//! [`CapabilityDecl`].
//!
//! S3-20 added the hierarchy + customer-visibility fields (`parent_id`,
//! `customer_visible`, `display`) that the validator's new rules 28/29/30
//! enforce. All three are `#[serde(default)]` so existing manifests parse
//! unchanged: `parent_id = None`, `customer_visible = false`,
//! `display = None`.
//!
//! S3-19a (Q-Z3 + Q-Z4 product decisions) adds five fields that the
//! migration-164 `capabilities` table NOT NULL constraints require:
//!
//! - `default_enabled: bool` — manifest-required. Master design explicitly
//!   says "declared in the manifest"; serde-default would silently
//!   misrepresent semantic intent.
//! - `risk: Risk` — manifest-required typed enum (`low | medium | high`).
//!   Drives the toggle UI + revision-approval predicate evaluator. Maps
//!   directly to the SQL CHECK constraint `risk IN ('low','medium','high')`.
//! - `description: Option<String>` — optional human-readable blurb.
//! - `irreversible_when_disabled: bool` — optional safety flag for caps
//!   whose disabling can't be undone in-flight (e.g. flushes a queue).
//! - `display_order: i32` — optional UI ordering hint (default 0 = unset).
//!
//! Per Q-Z4 decision, no new validation rules are added — serde + the
//! typed `Risk` enum naturally reject missing-field and invalid-value
//! cases with `serde_yaml`'s built-in line+column attribution.
//!
//! `#[derive(Default)]` has been removed: there is no sensible default for
//! `risk`. Every literal constructor must supply both `default_enabled`
//! and `risk` explicitly, which surfaces fixture sites that need a
//! deliberate semantic choice.

use serde::{Deserialize, Serialize};

/// Capability risk classification.
///
/// Drives:
/// - the customer-facing toggle UI (high-risk caps render a confirmation),
/// - revision-approval predicate targets (e.g. "any high-risk added cap
///   requires the security lead's sign-off"),
/// - the `risk` column of the `capabilities` table (migration 164), whose
///   CHECK constraint is `risk IN ('low','medium','high')` — the
///   lowercase serialization of these variants matches exactly.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Read-style, low blast radius. Default for "list", "show", "get"
    /// shaped tools.
    Low,
    /// Moderate side-effects but generally recoverable. Default for
    /// capabilities that didn't explicitly think about risk.
    Medium,
    /// Destructive or otherwise hard-to-undo. Default for "delete",
    /// "drop", "archive" shaped tools.
    High,
}

impl Risk {
    /// Lowercase string form for SQL bind.
    ///
    /// Matches the CHECK constraint
    /// `risk IN ('low','medium','high')` in migration 164. Mirrors the
    /// serde-serialized form (`#[serde(rename_all = "lowercase")]`) so
    /// the YAML round-trip and the SQL bind agree.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// One entry of `spec.capabilities[]`.
///
/// `#[derive(Default)]` is intentionally NOT derived: `risk` has no
/// sensible default. Every constructor must supply `default_enabled` +
/// `risk` explicitly; the remaining S3-19a fields default via
/// `#[serde(default)]` and so are still optional on the YAML side.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CapabilityDecl {
    /// Capability ID, e.g. `web_search`. Rule 5 enforces the format
    /// (`^[a-z][a-z0-9_]*$`, up to 64 chars).
    pub id: String,
    /// Optional parent capability id (hierarchy edge). Rule 28 caps walks
    /// to a depth of 6 from any leaf; rule 29 rejects cycles through any
    /// combination of `parent_id` + `requires` edges. Mirrors the
    /// `agentum-capabilities::registry::Capability.parent_id` column.
    #[serde(default)]
    pub parent_id: Option<String>,
    /// Other capability IDs this capability depends on. Rule 7 checks
    /// referents exist; rule 8 checks the requires graph is acyclic.
    #[serde(default)]
    pub requires: Vec<String>,
    /// Tool names this capability implements. Rule 10 checks no tool name
    /// is bound to two capabilities unless explicitly marked shared.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Whether the capability requires HITL approval.
    #[serde(default)]
    pub require_hitl: bool,
    /// Whether the same tool name may appear under multiple capabilities.
    /// Rule 10 ignores duplicates between two `shared: true` capabilities.
    #[serde(default)]
    pub shared: bool,
    /// Whether the capability is exposed via the customer-facing toggle UI.
    /// Rule 30 requires a non-empty `display` when this is `true`. A
    /// `customer_visible: false` parent with `true` children (group header)
    /// and `true` child with `false` parent (orphan checkbox) are both
    /// explicitly legal per master design § Validation lines 147–149.
    #[serde(default)]
    pub customer_visible: bool,
    /// Human-readable label shown in the customer-facing toggle UI.
    /// Rule 30 requires this to be `Some(non_empty)` when
    /// `customer_visible == true`.
    #[serde(default)]
    pub display: Option<String>,
    /// **Manifest-required.** Whether this capability is enabled by
    /// default for a scope that has not explicitly opted in or out via
    /// the toggle UI. Serde rejects manifests missing this field with a
    /// line+column-attributed error — see Q-Z4 (no custom validation
    /// rule needed).
    pub default_enabled: bool,
    /// **Manifest-required.** Risk classification — see [`Risk`].
    pub risk: Risk,
    /// Optional human-readable description (sentence-or-two blurb). Shown
    /// next to the toggle label and surfaced in audit / approval UIs.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional safety flag: if `true`, disabling this capability after
    /// it has been enabled can't be undone in-flight (e.g. flushes a
    /// processing queue). The toggle UI surfaces an extra confirmation.
    #[serde(default)]
    pub irreversible_when_disabled: bool,
    /// Optional ordering hint for the customer-facing toggle UI. Defaults
    /// to `0`; ties are broken alphabetically by `id`.
    #[serde(default)]
    pub display_order: i32,
}
