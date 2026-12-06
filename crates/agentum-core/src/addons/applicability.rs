//! Shape-driven applicability engine (INTEG-A1).
//!
//! The applicability engine answers a single question per `(add-on, agent)`
//! pair: **is this add-on meaningful for what this agent demonstrably is/does?**
//! It is the agnostic replacement for the dead "archetype recommendation"
//! seeding — applicability is computed from the agent's *shape* (its
//! manifest/schema), not from a label the operator picked at create time.
//!
//! ## Provenance (R5 — the headline agnostic case)
//!
//! Each shape facet carries a [`Provenance`]:
//!
//! - [`Provenance::Declared`] — the agent has a live manifest/schema row, so the
//!   facet's `present` is a real `Some(true)` / `Some(false)` from the data.
//! - [`Provenance::Observed`] — Phase 2; upgraded from runtime traffic. Not
//!   populated in v1.
//! - [`Provenance::Unknown`] — there is **no manifest/schema at all** (a
//!   manifest-less R22-proxy-only agent — the LobeChat+DeepSeek path). Every
//!   shape facet is `present = None, provenance = Unknown`, **never** `false`.
//!
//! The distinction is load-bearing: an agent WITH a manifest that simply does
//! not declare a dimension yields `Some(false)` Declared (a genuine
//! `NotApplicable` — "add one to your manifest"); a proxy-only agent yields
//! `None` Unknown (a distinct "not yet observed" UI state — a proxy-only
//! operator can't satisfy a manifest CTA).
//!
//! ## Predicate bindings (R6)
//!
//! [`Applicability`] is a small typed predicate over [`AgentShape`] facets.
//! Plane gating (Agent vs Endpoint) and tenant-scope are derived SEPARATELY
//! from the existing `AddOn::allowed_kinds` / `allowed_scopes` — they are NOT
//! folded into this enum.

use serde::Serialize;

use super::AddOn;
use crate::models::ProjectKind;

/// Where a shape facet's signal came from.
///
/// `Observed` is reserved for Phase 2 (runtime traffic upgrades declared
/// intent); v1 only emits `Declared` and `Unknown`.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    /// Read from the agent's manifest / schema rows.
    Declared,
    /// Phase 2 — upgraded from observed runtime traffic. Not emitted in v1.
    #[allow(dead_code)]
    Observed,
    /// No signal yet — the agent has no manifest/schema at all (proxy-only).
    Unknown,
}

/// Tri-state per facet.
///
/// `present`:
/// - `Some(true)` — the facet is present (e.g. a scoping dimension is declared).
/// - `Some(false)` — declared-absent (a manifest exists but does not declare it).
/// - `None` — Unknown (no manifest/schema to read).
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct Facet {
    pub present: Option<bool>,
    pub provenance: Provenance,
}

impl Facet {
    /// A `Declared` facet with a concrete present/absent value.
    pub fn declared(present: bool) -> Self {
        Self {
            present: Some(present),
            provenance: Provenance::Declared,
        }
    }

    /// An `Unknown` facet (no signal yet — proxy-only / no manifest).
    pub fn unknown() -> Self {
        Self {
            present: None,
            provenance: Provenance::Unknown,
        }
    }
}

/// The computed shape of a project's representative agent.
///
/// Derived from the same sources the bundle builder reads. A manifest-less
/// agent (no `agent_schemas`, no identity model, no MCP, no caps) yields
/// all-`Unknown` facets — see [`AgentShape::all_unknown`].
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AgentShape {
    /// `agent_schemas.scoping_dimension` set OR identity_model primary_key
    /// present.
    pub has_identity_dimension: Facet,
    /// Declared dimension names (for the "why applicable" reason text).
    pub identity_dimensions: Vec<String>,
    /// `agent_mcp_servers` non-empty.
    pub uses_mcp: Facet,
    /// `declared_tools` non-empty.
    pub declares_tools: Facet,
    /// `capabilities` present.
    pub declares_capabilities: Facet,
    /// Project kind (plane). Used for the plane-mismatch check.
    pub kind: ProjectKind,
}

impl AgentShape {
    /// All-`Unknown` shape — for a project with no agent/manifest at all
    /// (proxy-only). `kind` is still carried so the plane gate can run.
    pub fn all_unknown(kind: ProjectKind) -> Self {
        Self {
            has_identity_dimension: Facet::unknown(),
            identity_dimensions: Vec::new(),
            uses_mcp: Facet::unknown(),
            declares_tools: Facet::unknown(),
            declares_capabilities: Facet::unknown(),
            kind,
        }
    }
}

/// Typed predicate that decides whether an add-on is applicable to a shape.
///
/// Plane/scope gating is derived from `AddOn::allowed_kinds` / `allowed_scopes`
/// — NOT from this enum (R6).
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Applicability {
    /// Applies to any governed LLM agent (PII/DLP/HITL/audit/sinks/byok/
    /// signed-revisions/behavioral). HITL can gate raw completions, so it is
    /// `Always`, NOT a tool/capability predicate.
    Always,
    /// `addon.identity.schema` — needs a declared identity dimension.
    RequiresIdentityDimension,
    /// `addon.enforcement.mcp-gateway` — needs MCP usage.
    RequiresMcp,
    /// Capability-template toggles — needs declared capabilities.
    RequiresCapabilities,
}

/// Tri-state applicability outcome surfaced on the effective API.
///
/// `Unknown` is the "not yet observed" state — distinct from `NotApplicable`
/// (declared-absent). It is what a manifest-less proxy-only agent yields for
/// the `Requires*` predicates.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplicabilityState {
    Applicable,
    NotApplicable,
    Unknown,
}

/// Evaluate an add-on's applicability against a computed agent shape.
///
/// Logic:
/// 1. Plane mismatch (`!addon.allows_kind(shape.kind)`) → `NotApplicable`.
/// 2. Mandatory add-ons are always `Applicable`.
/// 3. Otherwise match `addon.applicability`:
///    - `Always` → `Applicable`.
///    - `Requires*` → inspect the matching facet:
///      `Some(true)` → `Applicable`; `Some(false)` → `NotApplicable`
///      (declared-absent); `None`/Unknown → `Unknown` (not yet observed).
pub fn applicability_for(addon: &AddOn, shape: &AgentShape) -> (ApplicabilityState, String) {
    // (1) Plane gate — derived from the existing allowed_kinds vs project.kind.
    if !addon.allows_kind(shape.kind) {
        let plane = match shape.kind {
            ProjectKind::Agent => "Agent",
            ProjectKind::Endpoint => "Endpoint",
            // W3-S1: Infra is behaviourally inert; its own label is fine here.
            ProjectKind::Infra => "Infra",
        };
        return (
            ApplicabilityState::NotApplicable,
            format!("not available on the {plane} plane for this project"),
        );
    }

    // (2) Mandatory add-ons (audit.core) are always applicable.
    if matches!(addon.default_enabled, super::DefaultState::Mandatory) {
        return (
            ApplicabilityState::Applicable,
            "mandatory — always applies".to_string(),
        );
    }

    // (3) Predicate over the shape facets.
    match addon.applicability {
        Applicability::Always => (
            ApplicabilityState::Applicable,
            "applies to any governed agent".to_string(),
        ),
        Applicability::RequiresIdentityDimension => {
            let facet = &shape.has_identity_dimension;
            match facet.present {
                Some(true) => {
                    let reason = if shape.identity_dimensions.is_empty() {
                        "identity dimension declared in this agent's manifest".to_string()
                    } else {
                        format!(
                            "identity dimension(s) declared: {}",
                            shape.identity_dimensions.join(", ")
                        )
                    };
                    (ApplicabilityState::Applicable, reason)
                }
                Some(false) => (
                    ApplicabilityState::NotApplicable,
                    "no identity dimension declared in this agent's manifest".to_string(),
                ),
                None => (
                    ApplicabilityState::Unknown,
                    "not yet observed — will activate when this agent declares or \
                     sends identity dimensions"
                        .to_string(),
                ),
            }
        }
        Applicability::RequiresMcp => match shape.uses_mcp.present {
            Some(true) => (
                ApplicabilityState::Applicable,
                "this agent uses MCP servers".to_string(),
            ),
            Some(false) => (
                ApplicabilityState::NotApplicable,
                "this agent declares no MCP servers".to_string(),
            ),
            None => (
                ApplicabilityState::Unknown,
                "not yet observed — will activate when this agent makes MCP calls".to_string(),
            ),
        },
        Applicability::RequiresCapabilities => match shape.declares_capabilities.present {
            Some(true) => (
                ApplicabilityState::Applicable,
                "this agent declares capabilities".to_string(),
            ),
            Some(false) => (
                ApplicabilityState::NotApplicable,
                "this agent declares no capabilities".to_string(),
            ),
            None => (
                ApplicabilityState::Unknown,
                "not yet observed — will activate when this agent declares capabilities"
                    .to_string(),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addons::catalog::find;

    fn shape_with(
        kind: ProjectKind,
        identity: Facet,
        mcp: Facet,
        caps: Facet,
        dims: Vec<String>,
    ) -> AgentShape {
        AgentShape {
            has_identity_dimension: identity,
            identity_dimensions: dims,
            uses_mcp: mcp,
            declares_tools: Facet::unknown(),
            declares_capabilities: caps,
            kind,
        }
    }

    #[test]
    fn identity_schema_declared_present_is_applicable() {
        let addon = find("addon.identity.schema").expect("identity.schema in catalog");
        let shape = shape_with(
            ProjectKind::Agent,
            Facet::declared(true),
            Facet::unknown(),
            Facet::unknown(),
            vec!["customer_id".to_string()],
        );
        let (state, reason) = applicability_for(addon, &shape);
        assert_eq!(state, ApplicabilityState::Applicable);
        assert!(reason.contains("customer_id"), "reason: {reason}");
    }

    #[test]
    fn identity_schema_declared_absent_is_not_applicable() {
        let addon = find("addon.identity.schema").expect("identity.schema in catalog");
        let shape = shape_with(
            ProjectKind::Agent,
            Facet::declared(false),
            Facet::unknown(),
            Facet::unknown(),
            vec![],
        );
        let (state, _reason) = applicability_for(addon, &shape);
        assert_eq!(state, ApplicabilityState::NotApplicable);
    }

    #[test]
    fn identity_schema_unknown_is_unknown_not_false() {
        let addon = find("addon.identity.schema").expect("identity.schema in catalog");
        let shape = shape_with(
            ProjectKind::Agent,
            Facet::unknown(),
            Facet::unknown(),
            Facet::unknown(),
            vec![],
        );
        let (state, reason) = applicability_for(addon, &shape);
        assert_eq!(
            state,
            ApplicabilityState::Unknown,
            "manifest-less agent must be Unknown, never NotApplicable"
        );
        assert!(reason.contains("not yet observed"), "reason: {reason}");
    }

    #[test]
    fn mcp_gateway_uses_mcp_variants() {
        let addon = find("addon.enforcement.mcp-gateway").expect("mcp-gateway in catalog");

        let present = shape_with(
            ProjectKind::Agent,
            Facet::unknown(),
            Facet::declared(true),
            Facet::unknown(),
            vec![],
        );
        assert_eq!(
            applicability_for(addon, &present).0,
            ApplicabilityState::Applicable
        );

        let absent = shape_with(
            ProjectKind::Agent,
            Facet::unknown(),
            Facet::declared(false),
            Facet::unknown(),
            vec![],
        );
        assert_eq!(
            applicability_for(addon, &absent).0,
            ApplicabilityState::NotApplicable
        );

        let unknown = shape_with(
            ProjectKind::Agent,
            Facet::unknown(),
            Facet::unknown(),
            Facet::unknown(),
            vec![],
        );
        assert_eq!(
            applicability_for(addon, &unknown).0,
            ApplicabilityState::Unknown
        );
    }

    #[test]
    fn endpoint_only_addon_on_agent_plane_is_plane_not_applicable() {
        let addon = find("addon.enforcement.endpoint-shield").expect("endpoint-shield in catalog");
        let shape = AgentShape::all_unknown(ProjectKind::Agent);
        let (state, reason) = applicability_for(addon, &shape);
        assert_eq!(state, ApplicabilityState::NotApplicable);
        assert!(reason.contains("Agent plane"), "reason: {reason}");
    }

    #[test]
    fn mandatory_audit_core_is_applicable() {
        let addon = find("addon.audit.core").expect("audit.core in catalog");
        // Even an all-Unknown shape yields Applicable for a Mandatory add-on.
        let shape = AgentShape::all_unknown(ProjectKind::Agent);
        assert_eq!(
            applicability_for(addon, &shape).0,
            ApplicabilityState::Applicable
        );
    }

    #[test]
    fn always_addon_is_applicable_regardless_of_shape() {
        // HITL is `Always` (can gate raw completions) — applicable even for a
        // manifest-less proxy-only agent.
        let addon = find("addon.policy.hitl").expect("hitl in catalog");
        let shape = AgentShape::all_unknown(ProjectKind::Agent);
        assert_eq!(
            applicability_for(addon, &shape).0,
            ApplicabilityState::Applicable
        );

        // PII too.
        let pii = find("addon.policy.pii-advanced").expect("pii in catalog");
        assert_eq!(
            applicability_for(pii, &shape).0,
            ApplicabilityState::Applicable
        );
    }
}
