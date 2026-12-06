//! Add-on catalog + effective-state resolver.
//!
//! The catalog holds the v1 entries (the `addon.capabilities.<bundle-name>`
//! template row is NOT instantiated in v1). Effective resolution walks the
//! scope hierarchy; the lifecycle rule is "child explicit-true overrides
//! parent" semantics, where "explicit" means "non-NULL", whether TRUE or FALSE.
//!
//! ## Forward-compat convention
//!
//! Variants/fields added without an instantiating catalog entry MUST carry a
//! `#[allow(dead_code)]` attribute AND a `// TODO` comment naming the upcoming
//! work that will use them. Workspace clippy runs `-D warnings`, so the bare
//! unused variant is a hard CI failure. Today the only such variant is
//! `AddOnKind::Capability` (per-bundle capability entries).

pub mod addon_cache;
pub mod applicability;
pub mod catalog;
pub mod resolver;

pub use addon_cache::AddonStateCache;
pub use applicability::{
    applicability_for, AgentShape, Applicability, ApplicabilityState, Facet, Provenance,
};

use serde::Serialize;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AddOnKind {
    Sink,
    Detector,
    PolicyAugmentation,
    IdentitySource,
    Observability,
    Compliance,
    Enforcement,
    // TODO: instantiate per-bundle Capability entries once the capability
    // registry lands. No v1 catalog entry uses this variant yet — kept for
    // forward-compat.
    #[allow(dead_code)]
    Capability,
}

/// Presentation-layer grouping for the Integration Marketplace UI.
///
/// Independent of `AddOnKind` (which is the engine/internal taxonomy) so the
/// frontend can group cards by user-facing theme without leaking
/// implementation detail. Wire format is snake_case (e.g. `"observability"`,
/// `"sinks"`).
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AddOnCategory {
    Observability,
    Enforcement,
    Identity,
    Compliance,
    Sinks,
    Detection,
    Policy,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Tenant,
    Workspace,
    Project,
}

/// Honest, first-class enforcement posture for a catalog add-on (INTEG-C1).
///
/// This is the anti-overclaim field: it tells the marketplace UI what
/// toggling the per-project add-on flag *actually* does at runtime, so the
/// frontend never renders "Preview — enforcing" for something that isn't.
///
/// - [`EnforcementStatus::Enforced`] — flipping the per-project flag changes
///   runtime behavior on a request. (For some entries, e.g.
///   `addon.identity.schema`, the *applicability* gate is what enforces and the
///   toggle controls visibility of schema-aware surfaces; the toggle is still
///   the user-facing enforcement control, so it is `Enforced`.)
/// - [`EnforcementStatus::PlaneLevel`] — the capability is built infra
///   configured at the deployment/tenant plane. The per-project flag does NOT
///   flip the plane on or off; it records intent/visibility only. (forward
///   proxy + MCP gateway live here — this is the honesty fix that corrects the
///   prior "enforcing" overclaim.)
/// - [`EnforcementStatus::Planned`] — honestly not yet wired into any
///   enforcement path. Tracked, not enforcing.
///
/// When uncertain, prefer `Planned` over `Enforced` — never over-claim.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementStatus {
    Enforced,
    PlaneLevel,
    Planned,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DefaultState {
    /// Cannot be disabled. The resolver short-circuits to `enabled=true`
    /// regardless of state rows (defense-in-depth).
    Mandatory,
    DefaultOn,
    DefaultOff,
    /// Resolved against `project.archetype` via `recommended_for_archetypes`.
    RecommendedByArchetype,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct AddOn {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub kind: AddOnKind,
    pub allowed_scopes: &'static [Scope],
    /// Wire-format alias: the frontend (`frontend/lib/types.ts
    /// AddonCatalogEntry`) reads this field as `default_state`. The Rust-side
    /// field name stays `default_enabled` for clarity around `DefaultState`.
    #[serde(rename = "default_state")]
    pub default_enabled: DefaultState,
    pub requires: &'static [&'static str],
    /// JSON Schema as a literal `&'static str`. Not parsed by the catalog;
    /// validated at config-write time.
    pub config_schema: &'static str,
    pub recommended_for_archetypes: &'static [crate::models::Archetype],
    /// Which project `kind`s this add-on is meaningful for. Empty slice means
    /// "all kinds" (cross-plane neutrals like audit/sinks/policy
    /// augmentations). Endpoint-plane add-ons declare
    /// `&[ProjectKind::Endpoint]`; SDK-plane add-ons declare
    /// `&[ProjectKind::Agent]`. The resolver filters and the marketplace
    /// listing facets on this field.
    ///
    /// The empty-slice idiom (rather than an `enum AllowedKinds { Any, Some
    /// }`) mirrors `recommended_for_archetypes: &[]` so adding a new kind in
    /// the future is a one-line catalog edit per row.
    pub allowed_kinds: &'static [crate::models::ProjectKind],
    // Presentation-layer metadata for the Integration Marketplace cards. All
    // fields are required (no Option for category / tagline / icon_name /
    // vendor) so the frontend always has content to render; `tier_required`
    // and `documentation_url` are optional for now (free addons / addons
    // without docs).
    pub category: AddOnCategory,
    /// One-liner shown on the marketplace card (≤ 60 chars by convention).
    pub tagline: &'static str,
    /// `lucide-react` canonical icon name (e.g. `"Bell"`, `"Shield"`).
    /// Whitelisted by `catalog::tests::icon_names_are_lucide_canonical`.
    pub icon_name: &'static str,
    /// `None` → free tier. `Some("pro" | "enterprise")` → tier-required
    /// (advisory in v1; enforcement is a follow-up).
    pub tier_required: Option<&'static str>,
    /// Optional documentation URL.
    pub documentation_url: Option<&'static str>,
    /// Vendor — `"Lupid"` for all v1 entries; reserved for future
    /// marketplace extensibility.
    pub vendor: &'static str,
    /// Typed applicability predicate over an [`AgentShape`] (INTEG-A1). Plane
    /// gating (Agent vs Endpoint) and tenant-scope are derived SEPARATELY from
    /// `allowed_kinds` / `allowed_scopes` — they are NOT folded into this
    /// field. See `applicability::applicability_for`.
    pub applicability: Applicability,
    /// Honest enforcement posture (INTEG-C1). Tells the marketplace what
    /// toggling the per-project flag actually does at runtime. `forward-proxy`
    /// and `mcp-gateway` are [`EnforcementStatus::PlaneLevel`], NOT `Enforced`,
    /// which corrects the prior overclaim. See [`EnforcementStatus`].
    pub enforcement_status: EnforcementStatus,
}

impl AddOn {
    pub fn allows_scope(&self, scope: Scope) -> bool {
        self.allowed_scopes.contains(&scope)
    }

    /// `true` when the add-on is meaningful for the given project kind. Empty
    /// `allowed_kinds` is treated as universal (cross-plane neutrals like
    /// audit/sinks/policy augmentations apply to every kind).
    pub fn allows_kind(&self, kind: crate::models::ProjectKind) -> bool {
        self.allowed_kinds.is_empty() || self.allowed_kinds.contains(&kind)
    }

    pub fn default_for(&self, archetype: Option<crate::models::Archetype>) -> bool {
        match self.default_enabled {
            DefaultState::Mandatory => true,
            DefaultState::DefaultOn => true,
            DefaultState::DefaultOff => false,
            DefaultState::RecommendedByArchetype => archetype
                .map(|a| self.recommended_for_archetypes.contains(&a))
                .unwrap_or(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Archetype;
    use serde_json::json;

    /// Helper — build a minimal-but-complete `AddOn` for unit tests. The new
    /// presentation-layer fields (category, tagline, icon_name, …) are
    /// defaulted to harmless values so test cases only override the bits
    /// they care about.
    fn test_addon(
        id: &'static str,
        kind: AddOnKind,
        allowed_scopes: &'static [Scope],
        default_enabled: DefaultState,
        recommended_for_archetypes: &'static [Archetype],
    ) -> AddOn {
        AddOn {
            id,
            name: id,
            description: id,
            kind,
            allowed_scopes,
            default_enabled,
            requires: &[],
            config_schema: "{}",
            recommended_for_archetypes,
            allowed_kinds: &[],
            category: AddOnCategory::Observability,
            tagline: "test",
            icon_name: "Bell",
            tier_required: None,
            documentation_url: None,
            vendor: "Lupid",
            applicability: Applicability::Always,
            enforcement_status: EnforcementStatus::Enforced,
        }
    }

    #[test]
    fn default_for_mandatory_is_true_regardless() {
        let a = test_addon(
            "x",
            AddOnKind::Sink,
            &[Scope::Tenant],
            DefaultState::Mandatory,
            &[],
        );
        assert!(a.default_for(None));
        assert!(a.default_for(Some(Archetype::Custom)));
    }

    #[test]
    fn default_for_recommended_by_archetype_resolves() {
        let a = test_addon(
            "x",
            AddOnKind::Detector,
            &[Scope::Project],
            DefaultState::RecommendedByArchetype,
            &[Archetype::InternalCopilot],
        );
        assert!(a.default_for(Some(Archetype::InternalCopilot)));
        assert!(!a.default_for(Some(Archetype::Custom)));
        assert!(!a.default_for(None));
    }

    #[test]
    fn allows_scope_membership() {
        let a = test_addon(
            "x",
            AddOnKind::Sink,
            &[Scope::Project, Scope::Workspace],
            DefaultState::DefaultOff,
            &[],
        );
        assert!(a.allows_scope(Scope::Project));
        assert!(a.allows_scope(Scope::Workspace));
        assert!(!a.allows_scope(Scope::Tenant));
    }

    // ── `allows_kind` semantics ─────────────────────────────────────────

    /// Empty `allowed_kinds` is the universal default (cross-plane neutrals).
    #[test]
    fn allows_kind_empty_slice_is_universal() {
        use crate::models::ProjectKind;
        let a = test_addon(
            "x",
            AddOnKind::Sink,
            &[Scope::Tenant],
            DefaultState::DefaultOff,
            &[],
        );
        // test_addon defaults allowed_kinds to &[].
        assert!(a.allows_kind(ProjectKind::Agent));
        assert!(a.allows_kind(ProjectKind::Endpoint));
    }

    /// Single-element slice gates to that one kind.
    #[test]
    fn allows_kind_single_element_gates() {
        use crate::models::ProjectKind;
        let endpoint_only = AddOn {
            allowed_kinds: &[ProjectKind::Endpoint],
            ..test_addon(
                "x",
                AddOnKind::Enforcement,
                &[Scope::Project],
                DefaultState::DefaultOff,
                &[],
            )
        };
        assert!(endpoint_only.allows_kind(ProjectKind::Endpoint));
        assert!(!endpoint_only.allows_kind(ProjectKind::Agent));

        let agent_only = AddOn {
            allowed_kinds: &[ProjectKind::Agent],
            ..test_addon(
                "y",
                AddOnKind::Enforcement,
                &[Scope::Project],
                DefaultState::DefaultOff,
                &[],
            )
        };
        assert!(agent_only.allows_kind(ProjectKind::Agent));
        assert!(!agent_only.allows_kind(ProjectKind::Endpoint));
    }

    /// AddOn { allowed_kinds: [..] } round-trips through serde so the wire
    /// format can be inspected by the marketplace / wizard.
    #[test]
    fn allowed_kinds_serialises_to_array() {
        use crate::models::ProjectKind;
        let a = AddOn {
            allowed_kinds: &[ProjectKind::Endpoint],
            ..test_addon(
                "x",
                AddOnKind::Enforcement,
                &[Scope::Project],
                DefaultState::DefaultOff,
                &[],
            )
        };
        let v = serde_json::to_value(a).expect("serialise AddOn");
        let arr = v
            .get("allowed_kinds")
            .and_then(|x| x.as_array())
            .expect("allowed_kinds is an array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0], json!("endpoint"));
    }

    /// Regression — the JSON wire-format key for `default_enabled` MUST be
    /// `default_state` so frontend types resolve.
    #[test]
    fn wire_format_default_state_rename() {
        let a = test_addon(
            "addon.test",
            AddOnKind::Sink,
            &[Scope::Tenant],
            DefaultState::Mandatory,
            &[],
        );
        let v = serde_json::to_value(a).expect("serialize AddOn");
        assert!(
            v.get("default_state").is_some(),
            "expected key 'default_state'; got: {v}"
        );
        assert!(
            v.get("default_enabled").is_none(),
            "expected key 'default_enabled' to be absent; got: {v}"
        );
        // Sanity: the value is the snake_case enum string.
        assert_eq!(v["default_state"], json!("mandatory"));
    }
}
