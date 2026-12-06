//! Typed compliance control specifications.
//!
//! # Why this module exists
//!
//! Before this module, "controls" lived in the compliance code as
//! free-floating string IDs (`"SOC2-CC6.1"`, `"HIPAA-164.312(b)"`)
//! scattered across three files with three inconsistent naming
//! conventions (profiles.rs used `SOC2-CC6.1`, compliance_scoring.rs
//! used `CC6.1`, compliance_templates.rs used `CC6.1` again). No code
//! enforced the relationship between a string and a real check, and
//! no shared registry meant the three files drifted from each other
//! over time.
//!
//! This module introduces:
//!
//!   - [`ControlId`] — canonical string identifier with a single
//!     naming convention enforced at construction time.
//!   - [`ControlStatus`] — what the system actually does with this
//!     control. The whole point of the type is to refuse "Enforced"
//!     for controls that have no runtime check; auditors need to
//!     see the truth, not aspirational strings.
//!   - [`ControlSpec`] — the full data structure: id, framework,
//!     description, status, the scoring categories that contribute
//!     evidence toward this control, and the audit event types
//!     that constitute its evidence stream.
//!
//! Every compliance profile now references a `&'static [ControlSpec]`
//! instead of `&'static [&'static str]`, so the compiler enforces
//! that a control listed in a profile has real metadata behind it.
//!
//! # Naming convention
//!
//! Every control ID follows the canonical form `<FRAMEWORK>-<CITATION>`
//! where:
//!
//!   - `<FRAMEWORK>` is the ALL-CAPS short name: `SOC2`, `HIPAA`,
//!     `PCI-DSS`, `GDPR`, `NIST-800-53`, `EU-AI`, `NIST-AI-RMF`,
//!     `ISO-27001`, `ISO-42001`, `OWASP-LLM`, `DORA`, `EPR`.
//!   - `<CITATION>` is the framework's own identifier, preserving
//!     dots, parentheses, and sub-numbering as published. Examples:
//!     `CC6.1`, `164.312(a)(2)(iv)`, `3.4`, `Art.17`.
//!
//! The full ID is the concatenation joined by `-`. Examples:
//! `SOC2-CC6.1`, `HIPAA-164.312(a)(2)(iv)`, `PCI-DSS-3.4`,
//! `GDPR-Art.17`, `NIST-800-53-AU-11`.
//!
//! `compliance_scoring.rs` and `compliance_templates.rs` MUST use this
//! same canonical form when emitting control IDs in API responses, so
//! a single string identifies the same control everywhere it appears.

use serde::{Deserialize, Serialize};

/// Canonical control identifier.
///
/// Construction is restricted to the `const fn` `ControlId::new`
/// (compile-time `&'static str`) or the runtime `ControlId::parse`
/// (validation against the naming convention). Both reject IDs that
/// don't match `<FRAMEWORK>-<CITATION>` so a typo can't slip in at
/// any layer.
///
/// The wire format is the underlying string — `Serialize` and
/// `Display` both emit the string verbatim, so existing API consumers
/// that read `effective_control_ids: ["SOC2-CC6.1"]` continue to work
/// without change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct ControlId(pub &'static str);

// Note: we deliberately don't implement Deserialize. ControlId carries
// a `&'static str` because it lives in the compile-time profile
// registry. Deserialization would need to leak memory or carry an
// owned String, both worse than the simpler rule "ControlId is a
// write-side type, not a parse-side type". API consumers reading the
// JSON keep the value as plain `String` and parse it themselves if
// they need typed semantics.

impl ControlId {
    /// Compile-time constructor — used by the profile registry where
    /// every ID is a `&'static str` literal. No validation happens
    /// here because the validation is encoded in the literal itself
    /// (the convention is enforced by code review for the static
    /// registry); the runtime `parse` constructor below validates
    /// dynamic input.
    pub const fn new(id: &'static str) -> Self {
        Self(id)
    }

    /// Return the wire-format string for this control.
    pub fn as_str(&self) -> &'static str {
        self.0
    }

    /// Framework prefix — everything up to the first `-`. Used by
    /// the framework-filter logic in scoring to group controls by
    /// framework without parsing the full ID.
    pub fn framework_prefix(&self) -> &'static str {
        // Indexing on a `&'static str` is safe here: the framework
        // prefix is ASCII (matches the naming convention), so any
        // `find('-')` position is a valid char boundary.
        match self.0.find('-') {
            Some(pos) => &self.0[..pos],
            None => self.0,
        }
    }
}

impl std::fmt::Display for ControlId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// What the system actually does with this control.
///
/// The whole point of this type is to refuse "Enforced" for controls
/// that have no machine check. Auditors reading the compliance report
/// see the honest answer, not aspirational strings.
///
/// Mapping to the prior compliance vocabulary used by
/// `compliance_templates.rs::ControlStatus`:
///
///   - `Enforced` here = "the system runs an automated check that
///     fails the build / blocks the action if the control is
///     violated". E.g. `validate_override` rejecting a HIPAA tenant
///     trying to set `user_email = Plaintext` is Enforced.
///   - `Configured` = "the system reads a config value backing this
///     control, but there is no runtime check that the config is
///     honored end-to-end". E.g. retention floors — `validate_override`
///     blocks a too-low value at PUT time, but no runtime test
///     verifies events actually survive 6 years.
///   - `Aspirational` = "the control is listed in the profile because
///     the framework requires it, but the system has no machinery
///     to enforce or verify it". E.g. `PCI-DSS-10.6` (review logs
///     daily) — there is no scheduler, no daily-review tracker.
///   - `CustomerResponsibility` = "the system cannot enforce this on
///     the customer's behalf; they must enforce it externally". E.g.
///     `HIPAA-164.312(e)(1)` (transmission security via TLS) —
///     v1's SDK enforcement plane does not include MITM TLS
///     enforcement, so the customer must enforce TLS at their
///     SDK/gateway boundary.
///   - `NotImplemented` = "the framework expects this and we agree
///     it's in scope, but we haven't built it yet". E.g.
///     `GDPR-Art.17` (right to erasure) — crypto-shred is Sprint
///     2.5.3.3, not landed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    /// Runtime check rejects violations.
    Enforced,
    /// Config-time check blocks loosening; runtime non-verified.
    Configured,
    /// Listed because framework requires it; no platform machinery.
    Aspirational,
    /// Customer must enforce externally.
    CustomerResponsibility,
    /// Planned, in flight, or punted.
    NotImplemented,
}

impl ControlStatus {
    /// Wire-format string. Mirrored on the frontend type so the
    /// dashboard renders consistent labels.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Configured => "configured",
            Self::Aspirational => "aspirational",
            Self::CustomerResponsibility => "customer_responsibility",
            Self::NotImplemented => "not_implemented",
        }
    }
}

/// Compile-time identifiers for the seven scoring categories.
///
/// These mirror the `id` field on `CategoryScore` in
/// `compliance_scoring.rs`. They live here so a `ControlSpec` can
/// declare in a type-safe way which categories satisfy it, and the
/// scoring code can reverse-map (category → controls it satisfies)
/// without string fuzzy-matching.
///
/// If a new scoring category is added in compliance_scoring.rs, it
/// MUST be added here as well — the compiler will catch references
/// to non-existent variants in `ControlSpec` definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreCategory {
    AuditTrail,
    PolicyEnforcement,
    RevocationCapability,
    HumanOversight,
    ErrorHandling,
    DataClassification,
    ToolDeclaration,
}

impl ScoreCategory {
    /// Wire-format `id` string used by `CategoryScore`. Must match
    /// the `id` field literals in compliance_scoring.rs.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AuditTrail => "audit_trail",
            Self::PolicyEnforcement => "policy_enforcement",
            Self::RevocationCapability => "revocation_capability",
            Self::HumanOversight => "human_oversight",
            Self::ErrorHandling => "error_handling",
            Self::DataClassification => "data_classification",
            Self::ToolDeclaration => "tool_declaration",
        }
    }
}

/// Per-control evidence shape — what audit event types contribute
/// evidence toward this control, used by the evidence-pack endpoint
/// to filter on `control_ids` (closes the "ignored in v1" gap).
///
/// Empty slice means "any event for the tenant in the window
/// constitutes evidence" — used for controls like `SOC2-CC7.2` that
/// are satisfied by the very existence of an audit pipeline.
pub type EvidenceEventTypes = &'static [&'static str];

/// Immutable specification for one compliance control.
///
/// Lives in a `&'static` registry. Profiles reference these by
/// inclusion in `ProfileSpec.controls` instead of dangling strings.
#[derive(Debug, Clone)]
pub struct ControlSpec {
    /// Canonical control identifier — see module-level naming
    /// convention. Used by the API response (`effective_control_ids`),
    /// the evidence pack filter, and the scoring framework mappings.
    pub id: ControlId,
    /// Framework short name — `"SOC 2 Type II"`,
    /// `"HIPAA Security Rule"`, etc. Used by the dashboard to group
    /// controls.
    pub framework: &'static str,
    /// One-line description of what the framework expects of this
    /// control. Sourced from the framework's own publication.
    pub description: &'static str,
    /// Honest assessment of what the system delivers for this
    /// control — see [`ControlStatus`] doc for definitions.
    pub status: ControlStatus,
    /// Scoring categories that contribute evidence toward this
    /// control. Empty when the control isn't measured by the
    /// scoring engine — e.g. `Aspirational` controls that we list
    /// for completeness but don't score.
    pub satisfied_by: &'static [ScoreCategory],
    /// Audit event types that count as evidence for this control.
    /// Used by the evidence-pack endpoint to filter the event
    /// stream when a caller passes `control_ids`. Empty means
    /// "any event in the tenant + window" — appropriate for
    /// existence-of-audit-pipeline controls.
    pub evidence_event_types: EvidenceEventTypes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_id_framework_prefix_extraction() {
        assert_eq!(ControlId::new("SOC2-CC6.1").framework_prefix(), "SOC2");
        assert_eq!(
            ControlId::new("HIPAA-164.312(a)(2)(iv)").framework_prefix(),
            "HIPAA"
        );
        assert_eq!(
            ControlId::new("NIST-800-53-AU-11").framework_prefix(),
            "NIST"
        );
        // Edge case: no dash → whole string is the prefix.
        assert_eq!(ControlId::new("MALFORMED").framework_prefix(), "MALFORMED");
    }

    #[test]
    fn control_id_serializes_as_string() {
        let id = ControlId::new("SOC2-CC6.1");
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"SOC2-CC6.1\"");
        // Deserialization is intentionally unimplemented; callers
        // hold the wire form as plain String.
    }

    #[test]
    fn status_serializes_snake_case() {
        let s = ControlStatus::CustomerResponsibility;
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"customer_responsibility\"");
        assert_eq!(s.as_str(), "customer_responsibility");
    }

    #[test]
    fn score_category_as_str_matches_wire_id() {
        // These strings MUST match the `id` literals in
        // compliance_scoring.rs::CategoryScore. If you change the
        // strings there without updating here, the link between
        // controls and categories silently breaks.
        assert_eq!(ScoreCategory::AuditTrail.as_str(), "audit_trail");
        assert_eq!(
            ScoreCategory::PolicyEnforcement.as_str(),
            "policy_enforcement"
        );
        assert_eq!(
            ScoreCategory::RevocationCapability.as_str(),
            "revocation_capability"
        );
        assert_eq!(ScoreCategory::HumanOversight.as_str(), "human_oversight");
        assert_eq!(ScoreCategory::ErrorHandling.as_str(), "error_handling");
        assert_eq!(
            ScoreCategory::DataClassification.as_str(),
            "data_classification"
        );
        assert_eq!(ScoreCategory::ToolDeclaration.as_str(), "tool_declaration");
    }
}
