//! Static add-on catalog (20 v1 entries + 1 identity-schema entry = 21 total).
//!
//! The catalog is a `&'static [AddOn]` literal — there is no runtime registration.
//! Adding a new add-on is a 6-line PR + reviewer sign-off.
//!
//! The 20 entries correspond 1:1 to the catalog table; the
//! `addon.capabilities.<bundle-name>` row is a TEMPLATE and is NOT
//! instantiated in v1 (those land with the capability registry).
//! `addon.identity.schema` is the 21st entry, surfaced as the per-project
//! opt-in flag for the identity schema primitive.
//! The shipped count is asserted at `catalog_len_matches_section_7_2` in the
//! test module below.
//!
//! ## Presentation-layer metadata
//!
//! Each entry now carries 6 presentation-layer fields used by the Integration
//! Marketplace UI (`category`, `tagline`, `icon_name`, `tier_required`,
//! `documentation_url`, `vendor`). The icon_name whitelist + tagline shape
//! invariants are guarded by `every_addon_has_presentation_metadata` and
//! `icon_names_are_lucide_canonical` at the bottom of this file. `tier_required`
//! is advisory in v1 — actual enforcement is a follow-up.

use super::*;
use crate::models::{Archetype, ProjectKind};
use AddOnCategory as Cat;
use AddOnKind::*;
use Archetype::*;
use DefaultState::*;
use EnforcementStatus as Enf;
use Scope::*;

/// Documentation root for built-in addons. Centralised so a rename only
/// touches one line.
const DOCS_ROOT: &str = "https://docs.lupid.io/integrations/";

pub const ADDON_CATALOG: &[AddOn] = &[
    // ===== Audit (core, mandatory) =====
    AddOn {
        id: "addon.audit.core",
        name: "Core Audit Log",
        description: "Mandatory ClickHouse audit pipeline.",
        kind: Sink,
        allowed_scopes: &[Tenant],
        default_enabled: Mandatory,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[],
        // Cross-plane neutral — mandatory for both Agent and Endpoint kinds
        // (both write to ClickHouse).
        allowed_kinds: &[],
        category: Cat::Observability,
        tagline: "Core audit pipeline (required for all governance)",
        icon_name: "Archive",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Toggling routes/suppresses audit ingest at runtime.
        enforcement_status: Enf::Enforced,
    },
    AddOn {
        id: "addon.audit.retention",
        name: "Audit Retention Manager",
        description: "Tier-aware audit retention sweep.",
        kind: Compliance,
        allowed_scopes: &[Tenant],
        default_enabled: DefaultOn,
        requires: &["addon.audit.core"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"days":{"type":"integer","minimum":1}}}"#,
        recommended_for_archetypes: &[],
        // Cross-plane neutral — retention applies to every audit row
        // regardless of which plane wrote it.
        allowed_kinds: &[],
        category: Cat::Compliance,
        tagline: "Tier-aware audit retention sweep",
        icon_name: "Clock",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Toggling changes the retention sweep behavior at runtime.
        enforcement_status: Enf::Enforced,
    },
    // ===== Sinks =====
    // NOTE: auto-on-when-child-enabled semantics live in the PATCH handler,
    // NOT in this catalog (no sibling-state lookup is available at
    // catalog-load time).
    AddOn {
        id: "addon.sink.core",
        name: "Sink Dispatcher",
        description:
            "Backbone for fan-out to S01/S02/S03; WS-11 auto-enables this when any child sink is enabled.",
        kind: Sink,
        allowed_scopes: &[Tenant],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[],
        // Cross-plane neutral — dispatcher backbone has no plane bias.
        allowed_kinds: &[],
        category: Cat::Sinks,
        tagline: "Fan-out backbone for notification sinks",
        icon_name: "Share2",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Toggling enables/disables sink fan-out at runtime.
        enforcement_status: Enf::Enforced,
    },
    AddOn {
        id: "addon.sink.slack",
        name: "Slack Sink",
        description: "Per-project Slack channel notifications (S01).",
        kind: Sink,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &["addon.sink.core"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["webhook_url"],"properties":{"webhook_url":{"type":"string","format":"uri"}}}"#,
        recommended_for_archetypes: &[InternalCopilot, ProprietaryOrchestrator, PermissionAwareGraph],
        // Cross-plane neutral — alerts on decisions from any plane.
        allowed_kinds: &[],
        category: Cat::Sinks,
        tagline: "Real-time Slack alerts for high-risk decisions",
        icon_name: "MessageSquare",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Toggling enables/disables Slack delivery at runtime.
        enforcement_status: Enf::Enforced,
    },
    AddOn {
        id: "addon.sink.syslog",
        name: "Syslog / CEF / OCSF",
        description: "Per-workspace SIEM-style structured logging (S02).",
        kind: Sink,
        allowed_scopes: &[Workspace, Tenant],
        default_enabled: DefaultOff,
        requires: &["addon.sink.core"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["endpoint","protocol"],"properties":{"endpoint":{"type":"string"},"protocol":{"enum":["tcp","udp","tls"]}}}"#,
        recommended_for_archetypes: &[],
        // Cross-plane neutral — SIEM forwarding is plane-agnostic.
        allowed_kinds: &[],
        category: Cat::Sinks,
        tagline: "SIEM-style CEF/OCSF structured logging",
        icon_name: "FileText",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Toggling enables/disables SIEM forwarding at runtime.
        enforcement_status: Enf::Enforced,
    },
    AddOn {
        id: "addon.sink.webhook",
        name: "Generic Webhook",
        description: "Per-project HTTP webhook (S03).",
        kind: Sink,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &["addon.sink.core"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["url"],"properties":{"url":{"type":"string","format":"uri"},"hmac_secret":{"type":"string"}}}"#,
        recommended_for_archetypes: &[],
        // Cross-plane neutral — generic outbound is plane-agnostic.
        allowed_kinds: &[],
        category: Cat::Sinks,
        tagline: "Generic HMAC-signed webhook",
        icon_name: "Webhook",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Toggling enables/disables webhook delivery at runtime.
        enforcement_status: Enf::Enforced,
    },
    // ===== Detection / Observability =====
    AddOn {
        id: "addon.detection.alerts",
        name: "Alert Rules Engine",
        description: "Project-scoped alerts (A01–A04).",
        kind: Detector,
        allowed_scopes: &[Project],
        default_enabled: RecommendedByArchetype,
        requires: &["addon.audit.core"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[InternalCopilot, ProprietaryOrchestrator, PermissionAwareGraph],
        // Cross-plane neutral — alerts fire on either plane's audit rows.
        allowed_kinds: &[],
        category: Cat::Detection,
        tagline: "Alert on high-risk decisions in real time",
        icon_name: "Bell",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Toggling enables/disables the alert rules engine at runtime.
        enforcement_status: Enf::Enforced,
    },
    AddOn {
        id: "addon.observability.behavioral",
        name: "Behavioral Metrics",
        description: "Per-project behavioral baselines (M02).",
        kind: Observability,
        allowed_scopes: &[Project],
        default_enabled: RecommendedByArchetype,
        requires: &["addon.audit.core"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[InternalCopilot, ProprietaryOrchestrator, PermissionAwareGraph],
        // Cross-plane neutral — baselines apply on either plane.
        allowed_kinds: &[],
        category: Cat::Observability,
        tagline: "Behavioral baselines + drift detection",
        icon_name: "LineChart",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Wired: enabling this add-on flips the per-project
        // `behavior_analytics` gate in the enforcement bundle
        // (policies.rs bundle build), which turns on the rich
        // `llm_turn_observed` telemetry (response body + tokens + cost) on
        // the R22 plane. Disabling it turns capture back off (unless the
        // tenant-level opt-in is independently set).
        enforcement_status: Enf::Enforced,
    },
    // ===== Policy augmentations =====
    AddOn {
        id: "addon.policy.hitl",
        name: "Human-in-the-Loop Gates",
        description: "Per-project HITL approver list (B3 / advice annotations).",
        kind: PolicyAugmentation,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"approvers":{"type":"array","items":{"type":"string","format":"email"}}}}"#,
        recommended_for_archetypes: &[ProprietaryOrchestrator, PermissionAwareGraph],
        // Cross-plane neutral — HITL is a Cedar @advice annotation, valid
        // in both templates.
        allowed_kinds: &[],
        category: Cat::Policy,
        tagline: "Human-in-the-loop approval for sensitive actions",
        icon_name: "UserCheck",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        // R6: HITL can gate raw completions — Always, NOT a tool/cap predicate.
        applicability: Applicability::Always,
        // Toggling gates sensitive actions behind HITL at runtime.
        enforcement_status: Enf::Enforced,
    },
    AddOn {
        id: "addon.policy.pii-advanced",
        name: "Advanced PII Masking",
        description: "Spec 5 PII pipeline (field rules + scanners).",
        kind: PolicyAugmentation,
        allowed_scopes: &[Project],
        default_enabled: RecommendedByArchetype,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"field_rules":{"type":"array"},"scanners":{"type":"array"}}}"#,
        recommended_for_archetypes: &[PermissionAwareGraph],
        // Cross-plane neutral — PII pipeline runs on prompt/tool bodies
        // regardless of plane.
        allowed_kinds: &[],
        category: Cat::Policy,
        tagline: "PII detection, masking, and redaction at scale",
        icon_name: "Shield",
        tier_required: Some("pro"),
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Toggling runs/suppresses the PII pipeline at runtime.
        enforcement_status: Enf::Enforced,
    },
    // ===== Identity sources =====
    AddOn {
        id: "addon.identity.byok",
        name: "BYOK Vault",
        description: "Per-tenant customer KMS DEK wrapping (M10).",
        kind: IdentitySource,
        allowed_scopes: &[Tenant],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["kms_provider","key_arn"],"properties":{"kms_provider":{"enum":["aws","azure","gcp"]},"key_arn":{"type":"string"}}}"#,
        recommended_for_archetypes: &[],
        // Cross-plane neutral — tenant-scope KMS is plane-agnostic.
        allowed_kinds: &[],
        category: Cat::Identity,
        tagline: "Bring-your-own-key encryption for audit data",
        icon_name: "Key",
        tier_required: Some("pro"),
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // KMS DEK wrapping is configured at the tenant/deployment plane; the
        // per-project flag does not flip the vault backend.
        enforcement_status: Enf::PlaneLevel,
    },
    AddOn {
        id: "addon.identity.acl-sources",
        name: "External ACL Sources",
        description: "Per-project Spec 2 acl_sources (Salesforce, SharePoint, OIDC groups).",
        kind: IdentitySource,
        allowed_scopes: &[Project],
        default_enabled: RecommendedByArchetype,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"sources":{"type":"array"}}}"#,
        recommended_for_archetypes: &[PermissionAwareGraph],
        // Cross-plane neutral — ACL syncing applies to either plane's
        // principal evaluation.
        allowed_kinds: &[],
        category: Cat::Identity,
        tagline: "Sync external ACLs from Salesforce, SharePoint, OIDC",
        icon_name: "Users",
        tier_required: Some("pro"),
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // ACL source connectors are provisioned at the deployment/tenant plane;
        // the per-project flag records intent, it does not configure the sync.
        enforcement_status: Enf::PlaneLevel,
    },
    AddOn {
        id: "addon.identity.schema",
        name: "Identity Schema",
        description: "Customer-declared dimensions (account_id, environment, user_class, …) \
                      threaded through audit, Cedar context, alerts, and the embed UI. \
                      Schema content arrives from the customer's manifest via \
                      `lupid revision push`; this toggle controls visibility of \
                      schema-aware UI surfaces (Schema tab, Customers tab, \
                      dimension filters) on the project.",
        // TODO: introduce a dedicated `AddOnKind::Identity` variant once
        // downstream exhaustive matches are audited. Falling back to
        // `IdentitySource` keeps the engine taxonomy aligned with the other
        // `addon.identity.*` entries.
        kind: IdentitySource,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &["addon.audit.core"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[
            InternalCopilot,
            PermissionAwareGraph,
            ProprietaryOrchestrator,
        ],
        // SDK plane only. Endpoint projects use the device→agent resolver,
        // which has a different identity model and does not consume the
        // manifest-declared schema vocabulary.
        allowed_kinds: &[ProjectKind::Agent],
        category: Cat::Identity,
        tagline: "Slice your agent activity by your own customer dimensions",
        icon_name: "Users",
        tier_required: None,
        documentation_url: Some("https://docs.lupid.io/integrations/identity-schema"),
        vendor: "Lupid",
        // R6: applicable only when the agent declares an identity dimension.
        applicability: Applicability::RequiresIdentityDimension,
        // Enforced via bundle scoping_dimension / identity_model. Nuance: the
        // *applicability* predicate (RequiresIdentityDimension) is what gates
        // enforcement; this toggle controls visibility of schema-aware surfaces
        // (Schema tab, Customers tab, dimension filters). It remains the
        // user-facing enforcement control for the schema primitive, so Enforced.
        enforcement_status: Enf::Enforced,
    },
    // ===== Compliance =====
    AddOn {
        id: "addon.compliance.signed-revisions",
        name: "Signed Manifest Revisions",
        description: "Ed25519-signed manifest revisions (Spec 2).",
        kind: Compliance,
        allowed_scopes: &[Tenant],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[PermissionAwareGraph, ProprietaryOrchestrator],
        // Cross-plane neutral — manifest revisions exist on every project
        // regardless of plane.
        allowed_kinds: &[],
        category: Cat::Compliance,
        tagline: "Ed25519-signed manifest revisions for audit-grade history",
        icon_name: "BadgeCheck",
        tier_required: Some("pro"),
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Signing keys are provisioned at the tenant/deployment plane; the
        // per-project flag does not flip the signing infrastructure.
        enforcement_status: Enf::PlaneLevel,
    },
    // ===== Enforcement planes =====
    AddOn {
        id: "addon.enforcement.forward-proxy",
        name: "Trusted Forward Proxy",
        description: "Per-project F01 forward proxy (ADR-0011).",
        kind: Enforcement,
        allowed_scopes: &[Project, Workspace],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[ProprietaryOrchestrator],
        // Trusted-proxy is an SDK-plane choice in v1. AgentNative hybrid
        // (forward-proxy in front of endpoint daemon) is a v1.5 expansion;
        // when that lands, append `ProjectKind::Endpoint` here.
        allowed_kinds: &[ProjectKind::Agent],
        category: Cat::Enforcement,
        tagline: "Trusted forward HTTP proxy for protocol coverage",
        icon_name: "Server",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // HONESTY FIX (INTEG-C1): the forward proxy is deployment-plane infra
        // (the agent's HTTPS_PROXY must point at it). Flipping the per-project
        // flag does NOT stand up or tear down the proxy — it is PlaneLevel, NOT
        // Enforced. This corrects the prior "enforcing" overclaim.
        enforcement_status: Enf::PlaneLevel,
    },
    AddOn {
        id: "addon.enforcement.mcp-gateway",
        name: "Standalone MCP Gateway",
        description: "F02 productized MCP gateway.",
        kind: Enforcement,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[InternalCopilot],
        // Standalone MCP gateway is invoked by SDK-onboarded agents
        // (Claude Desktop, Cursor, IDEs).
        allowed_kinds: &[ProjectKind::Agent],
        category: Cat::Enforcement,
        tagline: "Standalone MCP gateway (Claude Desktop, Cursor, IDEs)",
        icon_name: "Plug",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        // R6: applicability hint — surfaces when the agent uses MCP.
        applicability: Applicability::RequiresMcp,
        // HONESTY FIX (INTEG-C1): the standalone MCP gateway is deployment-plane
        // infra (the agent's MCP client must be repointed at it). Flipping the
        // per-project flag does NOT stand up or tear down the gateway — it is
        // PlaneLevel, NOT Enforced. This corrects the prior "enforcing" overclaim.
        enforcement_status: Enf::PlaneLevel,
    },
    AddOn {
        id: "addon.enforcement.framework-hooks",
        name: "Framework Execution Hooks",
        description: "F03 in-process framework hook (LangChain, Vercel AI, etc.).",
        kind: Enforcement,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[InternalCopilot, ProprietaryOrchestrator],
        // In-process hooks need an SDK patch surface; endpoint mode has no
        // in-process patch site.
        allowed_kinds: &[ProjectKind::Agent],
        category: Cat::Enforcement,
        tagline: "In-process LangChain/Vercel AI/LlamaIndex hooks",
        icon_name: "Boxes",
        tier_required: None,
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Honestly not yet wired into any enforcement path.
        enforcement_status: Enf::Planned,
    },
    AddOn {
        id: "addon.enforcement.provider-webhooks",
        name: "Provider Webhooks",
        description: "F04 Bedrock Guardrails / Anthropic webhook cooperation.",
        kind: Enforcement,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[PermissionAwareGraph],
        // Provider webhooks are cloud-routed; active enforcement plane is
        // SDK-side (the agent that invokes the cooperating provider).
        allowed_kinds: &[ProjectKind::Agent],
        category: Cat::Enforcement,
        tagline: "Bedrock Guardrails / Anthropic webhook cooperation",
        icon_name: "Cloud",
        tier_required: Some("pro"),
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Honestly not yet wired into any enforcement path.
        enforcement_status: Enf::Planned,
    },
    // ===== Endpoint plane =====
    AddOn {
        id: "addon.enforcement.endpoint-shield",
        name: "Endpoint Shield Daemon",
        description: "Per-project shield daemon + shield-proxy (TLS MITM, local-CA).",
        kind: Enforcement,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &[],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[],
        // Shield daemon binds to a device; agent-mode has no daemon.
        allowed_kinds: &[ProjectKind::Endpoint],
        category: Cat::Enforcement,
        tagline: "Endpoint daemon + TLS MITM + local-CA",
        icon_name: "Monitor",
        tier_required: Some("enterprise"),
        documentation_url: None,
        vendor: "Lupid",
        // Plane gating (Endpoint-only) is handled by allowed_kinds, not here.
        applicability: Applicability::Always,
        // The shield daemon is installed/enrolled at the device (deployment)
        // plane; the per-project flag does not deploy the daemon.
        enforcement_status: Enf::PlaneLevel,
    },
    AddOn {
        id: "addon.enforcement.endpoint-ebpf",
        name: "Endpoint eBPF Uprobes",
        description: "libssl/rustls plaintext capture on Linux endpoints.",
        kind: Enforcement,
        allowed_scopes: &[Project],
        default_enabled: DefaultOff,
        requires: &["addon.enforcement.endpoint-shield"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        recommended_for_archetypes: &[],
        // eBPF uprobes are an endpoint-host capability.
        allowed_kinds: &[ProjectKind::Endpoint],
        category: Cat::Enforcement,
        tagline: "libssl/rustls plaintext capture via eBPF uprobes",
        icon_name: "Cpu",
        tier_required: Some("enterprise"),
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // eBPF uprobes are an endpoint-host capability loaded at the device
        // (deployment) plane; the per-project flag does not load the probes.
        enforcement_status: Enf::PlaneLevel,
    },
    AddOn {
        id: "addon.observability.endpoint-audit",
        name: "Endpoint Audit Pipeline",
        description: "endpoint_audit_events ClickHouse table population.",
        kind: Observability,
        allowed_scopes: &[Project],
        default_enabled: RecommendedByArchetype,
        requires: &["addon.enforcement.endpoint-shield"],
        config_schema: r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{}}"#,
        // Recommended dynamically when device_id present — caller filters per
        // the endpoint-addons contract documented on `effective_all_for_project`.
        recommended_for_archetypes: &[],
        // Pipeline populates `endpoint_audit_events`; only the endpoint
        // plane writes here.
        allowed_kinds: &[ProjectKind::Endpoint],
        category: Cat::Observability,
        tagline: "Endpoint-side audit shipping (R07A encrypted-at-rest)",
        icon_name: "Activity",
        tier_required: Some("enterprise"),
        documentation_url: None,
        vendor: "Lupid",
        applicability: Applicability::Always,
        // Endpoint audit shipping is wired at the device (deployment) plane
        // alongside the shield daemon; the per-project flag does not stand it up.
        enforcement_status: Enf::PlaneLevel,
    },
];

// Constant retained so a future caller can route through the canonical docs
// root without re-hardcoding the URL prefix; touching `DOCS_ROOT` propagates
// across the catalog once helpers start using it.
#[allow(dead_code)]
const _DOCS_ROOT_USED: &str = DOCS_ROOT;

pub fn find(id: &str) -> Option<&'static AddOn> {
    ADDON_CATALOG.iter().find(|a| a.id == id)
}

/// Return all addons whose `recommended_for_archetypes` contains `archetype`.
///
/// `Archetype::Custom` is the escape hatch — no v1 catalog entry recommends
/// `Custom`, so this returns an empty `Vec` for it. That is correct:
/// Custom-archetype projects receive no archetype seeding; `DefaultOn` and
/// `Mandatory` addons are handled by the resolver returning the catalog
/// default when no state row exists, NOT by seeding rows at create time. A
/// future engineer who "fixes" the empty result for `Custom` would break this
/// contract.
pub fn recommended_for_archetype(archetype: crate::models::Archetype) -> Vec<&'static AddOn> {
    ADDON_CATALOG
        .iter()
        .filter(|a| a.recommended_for_archetypes.contains(&archetype))
        .collect()
}

pub fn allowed_at_scope(scope: Scope) -> Vec<&'static AddOn> {
    ADDON_CATALOG
        .iter()
        .filter(|a| a.allows_scope(scope))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Entries match the catalog table rows MINUS the
    /// `addon.capabilities.<bundle-name>` template (not instantiated in v1).
    /// This test asserts the actual count of instantiated entries.
    #[test]
    fn catalog_len_matches_section_7_2() {
        assert_eq!(
            ADDON_CATALOG.len(),
            21,
            "expected 21 addons (20 non-template rows from master design \
             §7.2 + addon.identity.schema from S1-BE-ADDON-CATALOG-ENTRY; the \
             addon.capabilities.* template row is not instantiated in v1). \
             See spec discrepancy note above."
        );
    }

    #[test]
    fn no_duplicate_ids() {
        let mut seen: HashSet<&str> = HashSet::new();
        for a in ADDON_CATALOG {
            assert!(seen.insert(a.id), "duplicate addon id: {}", a.id);
        }
    }

    #[test]
    fn requires_graph_is_closed() {
        let ids: HashSet<&str> = ADDON_CATALOG.iter().map(|a| a.id).collect();
        for a in ADDON_CATALOG {
            for r in a.requires {
                assert!(ids.contains(r), "addon {} requires unknown id {}", a.id, r);
            }
        }
    }

    /// `recommended_for_archetypes` slices contain real `Archetype` variants —
    /// the type system enforces this at compile time. The runtime sanity check
    /// is that at least one addon recommends each non-Custom v1 archetype.
    #[test]
    fn each_v1_archetype_has_at_least_one_recommendation() {
        for arch in [
            crate::models::Archetype::InternalCopilot,
            crate::models::Archetype::ProprietaryOrchestrator,
            crate::models::Archetype::PermissionAwareGraph,
        ] {
            let recs = recommended_for_archetype(arch);
            assert!(
                !recs.is_empty(),
                "expected ≥1 catalog entry recommending {arch:?}; found 0"
            );
        }
    }

    /// `Custom` archetype intentionally receives no recommendations.
    #[test]
    fn custom_archetype_has_no_recommendations() {
        let recs = recommended_for_archetype(crate::models::Archetype::Custom);
        assert!(
            recs.is_empty(),
            "Custom archetype should have zero recommendations; found {}",
            recs.len()
        );
    }

    /// Every `config_schema` parses as valid JSON. The catalog stores the JSON
    /// Schema contract; the config layer validates user configs against it at
    /// write time.
    ///
    /// Every entry must also declare
    /// `"$schema": "https://json-schema.org/draft/2020-12/schema"` so the
    /// validator's dialect is locked at the catalog source rather than
    /// inferred from the `jsonschema` crate's default. Guards a future bump
    /// of the `jsonschema` crate from silently flipping the dialect.
    #[test]
    fn all_config_schemas_parse_as_json() {
        const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
        for a in ADDON_CATALOG {
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(a.config_schema);
            assert!(
                parsed.is_ok(),
                "addon {} has unparseable config_schema: {}",
                a.id,
                a.config_schema
            );
            let v = parsed.expect("checked above");
            let dialect = v
                .get("$schema")
                .and_then(|s| s.as_str())
                .unwrap_or_else(|| panic!("addon {} config_schema missing $schema key", a.id));
            assert_eq!(
                dialect, DRAFT_2020_12,
                "addon {} declared wrong $schema dialect: {}",
                a.id, dialect
            );
        }
    }

    /// Spot check: `addon.detection.alerts` is recommended for InternalCopilot
    /// but not for Custom (validates the `RecommendedByArchetype` machinery).
    #[test]
    fn default_for_detection_alerts() {
        let alerts = find("addon.detection.alerts").expect("addon.detection.alerts must exist");
        assert!(alerts.default_for(Some(crate::models::Archetype::InternalCopilot)));
        assert!(!alerts.default_for(Some(crate::models::Archetype::Custom)));
    }

    /// `find` returns None for an unknown id.
    #[test]
    fn find_returns_none_for_unknown() {
        assert!(find("addon.does.not.exist").is_none());
    }

    #[test]
    fn allowed_at_scope_returns_only_matching_addons() {
        for a in allowed_at_scope(Scope::Tenant) {
            assert!(a.allows_scope(Scope::Tenant));
        }
        // At least one tenant-scope addon exists (addon.audit.core).
        assert!(!allowed_at_scope(Scope::Tenant).is_empty());
    }

    // Presentation-layer metadata shape invariants. Every catalog entry
    // must carry non-empty `tagline` + `icon_name`; `category` is non-Option
    // and validated at compile time via the type system. `vendor` is always
    // `"Lupid"` for v1.

    #[test]
    fn every_addon_has_presentation_metadata() {
        for addon in ADDON_CATALOG {
            assert!(
                !addon.tagline.is_empty(),
                "addon {} has empty tagline",
                addon.id
            );
            assert!(
                addon.tagline.len() <= 80,
                "addon {} tagline > 80 chars: {}",
                addon.id,
                addon.tagline.len()
            );
            assert!(
                !addon.icon_name.is_empty(),
                "addon {} has empty icon_name",
                addon.id
            );
            assert!(
                !addon.vendor.is_empty(),
                "addon {} has empty vendor",
                addon.id
            );
            if let Some(tier) = addon.tier_required {
                assert!(
                    matches!(tier, "free" | "starter" | "pro" | "enterprise"),
                    "addon {} has invalid tier_required: {}",
                    addon.id,
                    tier
                );
            }
        }
    }

    /// Backfill snapshot — locks the (addon.id → allowed_kinds) mapping.
    /// Five entries are Agent-only, three are Endpoint-only, and the
    /// remaining thirteen are cross-plane neutrals (empty slice).
    ///
    /// This test is the positive proof that every cross-plane neutral
    /// defaults to empty slice, holding end-to-end. It checks the catalog
    /// literal in code form.
    #[test]
    fn ws_mc_05_allowed_kinds_backfill_snapshot() {
        use crate::models::ProjectKind;

        const AGENT_ONLY: &[&str] = &[
            "addon.enforcement.forward-proxy",
            "addon.enforcement.mcp-gateway",
            "addon.enforcement.framework-hooks",
            "addon.enforcement.provider-webhooks",
            "addon.identity.schema",
        ];
        const ENDPOINT_ONLY: &[&str] = &[
            "addon.enforcement.endpoint-shield",
            "addon.enforcement.endpoint-ebpf",
            "addon.observability.endpoint-audit",
        ];

        for id in AGENT_ONLY {
            let a = find(id).unwrap_or_else(|| panic!("catalog missing {id}"));
            assert_eq!(
                a.allowed_kinds,
                &[ProjectKind::Agent],
                "{id} must be Agent-only per WS-MC-05 §2"
            );
        }

        for id in ENDPOINT_ONLY {
            let a = find(id).unwrap_or_else(|| panic!("catalog missing {id}"));
            assert_eq!(
                a.allowed_kinds,
                &[ProjectKind::Endpoint],
                "{id} must be Endpoint-only per WS-MC-05 §2"
            );
        }

        // Every other entry is a cross-plane neutral (empty slice).
        let plane_specific: std::collections::HashSet<&str> = AGENT_ONLY
            .iter()
            .chain(ENDPOINT_ONLY.iter())
            .copied()
            .collect();
        let mut neutrals = 0;
        for a in ADDON_CATALOG {
            if plane_specific.contains(a.id) {
                continue;
            }
            assert!(
                a.allowed_kinds.is_empty(),
                "{} must be a cross-plane neutral (empty allowed_kinds) per WS-MC-05 §2; got {:?}",
                a.id,
                a.allowed_kinds
            );
            neutrals += 1;
        }
        // 21 total – 5 agent-only – 3 endpoint-only = 13 neutrals.
        assert_eq!(
            neutrals, 13,
            "expected exactly 13 cross-plane neutrals; got {neutrals}"
        );
    }

    /// `allows_kind` round-trip: a neutral allows both, plane-specific allows
    /// only its kind.
    #[test]
    fn allows_kind_consistent_with_backfill() {
        use crate::models::ProjectKind;

        // Cross-plane neutral
        let core = find("addon.audit.core").expect("addon.audit.core");
        assert!(core.allows_kind(ProjectKind::Agent));
        assert!(core.allows_kind(ProjectKind::Endpoint));

        // Endpoint-only
        let shield = find("addon.enforcement.endpoint-shield").expect("shield");
        assert!(shield.allows_kind(ProjectKind::Endpoint));
        assert!(!shield.allows_kind(ProjectKind::Agent));

        // Agent-only
        let fwd = find("addon.enforcement.forward-proxy").expect("forward-proxy");
        assert!(fwd.allows_kind(ProjectKind::Agent));
        assert!(!fwd.allows_kind(ProjectKind::Endpoint));
    }

    /// INTEG-C1: enforcement-honesty classification. The key assertion is the
    /// overclaim fix — `forward-proxy` + `mcp-gateway` are `PlaneLevel`, NOT
    /// `Enforced`. Spot-checks one entry per status.
    #[test]
    fn enforcement_status_classification() {
        use crate::addons::EnforcementStatus;

        // Honesty fix: deployment-plane infra, the per-project toggle does not
        // flip the plane.
        assert_eq!(
            find("addon.enforcement.forward-proxy")
                .expect("forward-proxy")
                .enforcement_status,
            EnforcementStatus::PlaneLevel,
            "forward-proxy must be PlaneLevel (overclaim fix), not Enforced"
        );
        assert_eq!(
            find("addon.enforcement.mcp-gateway")
                .expect("mcp-gateway")
                .enforcement_status,
            EnforcementStatus::PlaneLevel,
            "mcp-gateway must be PlaneLevel (overclaim fix), not Enforced"
        );

        // Genuinely enforced: the per-project toggle changes runtime behavior.
        assert_eq!(
            find("addon.policy.pii-advanced")
                .expect("pii-advanced")
                .enforcement_status,
            EnforcementStatus::Enforced,
        );
        assert_eq!(
            find("addon.policy.hitl").expect("hitl").enforcement_status,
            EnforcementStatus::Enforced,
        );
        assert_eq!(
            find("addon.audit.core")
                .expect("audit.core")
                .enforcement_status,
            EnforcementStatus::Enforced,
        );

        // Honestly not yet wired.
        assert_eq!(
            find("addon.enforcement.framework-hooks")
                .expect("framework-hooks")
                .enforcement_status,
            EnforcementStatus::Planned,
        );
    }

    /// Typo-prevention guard. The whitelist tracks the lucide-react icons we
    /// actually use; adding a new icon to the catalog requires adding it
    /// here.
    #[test]
    fn icon_names_are_lucide_canonical() {
        const KNOWN: &[&str] = &[
            "Archive",
            "Clock",
            "Share2",
            "MessageSquare",
            "FileText",
            "Webhook",
            "Bell",
            "LineChart",
            "UserCheck",
            "Shield",
            "Key",
            "Users",
            "BadgeCheck",
            "Server",
            "Plug",
            "Boxes",
            "Cloud",
            "Monitor",
            "Cpu",
            "Activity",
        ];
        for addon in ADDON_CATALOG {
            assert!(
                KNOWN.contains(&addon.icon_name),
                "addon {} uses unknown icon '{}' — add it to KNOWN if intentional",
                addon.id,
                addon.icon_name
            );
        }
    }
}
