//! Error types for the manifest crate.
//!
//! Three independent surfaces:
//! - [`ParseError`] — YAML → [`crate::types::AgentManifest`].
//! - [`ValidationIssue`] / [`ValidationIssueCode`] / [`Severity`] —
//!   structural / semantic checks (S2-D01 ships the 27-rule enumeration).
//! - [`PrintError`] / [`PrinterVersion`] — typed manifest → canonical
//!   Cedar text (S2-C01 fills the printer).

use thiserror::Error;

/// Errors produced by [`crate::parse::parse`].
#[derive(Debug, Error)]
pub enum ParseError {
    /// Underlying YAML parser failure.
    #[error("yaml syntax: {0}")]
    YamlSyntax(#[from] serde_yaml::Error),
    /// Manifest declares an `apiVersion` this crate does not understand.
    #[error("unsupported apiVersion: {0}")]
    UnsupportedApiVersion(String),
    /// Manifest declares a `kind` other than `AgentManifest`.
    #[error("unsupported kind: {0}")]
    UnsupportedKind(String),
}

/// Stable rule code for a [`ValidationIssue`]. Variant *order* is the
/// canonical ordering — downstream consumers (frontend i18n, CLI output)
/// may match on it. Append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ValidationIssueCode {
    /// Rule 1 — `apiVersion` missing or unsupported. Raised by [`crate::parse::parse`].
    ApiVersionMissingOrWrong,
    /// Rule 2 — `kind` missing or not `AgentManifest`. Raised by [`crate::parse::parse`].
    KindMissingOrWrong,
    /// Rule 3 — `runtime.binding_mode` not in the allowed set.
    BindingModeNotInAllowedSet,
    /// Rule 4 — `runtime.printer_version` not a positive integer.
    PrinterVersionNotPositiveInteger,
    /// Rule 5 — capability id format invalid.
    CapabilityIdMalformed,
    /// Rule 6 — capability id duplicate.
    CapabilityIdDuplicate,
    /// Rule 7 — capability `requires:` references unknown id.
    CapabilityRequiresOrphan,
    /// Rule 8 — capability `requires:` graph has a cycle.
    CapabilityRequiresCycle,
    // Rule 9 — no validation needed (empty tools array is legal).
    /// Rule 10 — tool name duplicated across non-shared capabilities.
    ToolNameDuplicateUnshared,
    /// Rule 11 — policy `capability:` references unknown id.
    PolicyOrphanCapabilityRef,
    /// Rule 12 — `@advice("require_hitl…")` malformed.
    AdviceParseError,
    /// Rule 13 — PII field-rule `path` fails JSONPath syntax check
    /// (Y03 Sub-A promoted this from warning to error; the historical
    /// variant name is retained for downstream string-match stability).
    PiiMaskKindUnknown,
    /// Rule 14 — approval-rule `if:` predicate fails syntax check
    /// (DEGRADES to warning at MVP-1).
    ApprovalRulePredicateSyntax,
    /// Rule 15 — approval-rule `diff_change:` unknown.
    ApprovalRuleDiffChangeUnknown,
    /// Rule 16 — `deploy.target` not in the allowed set.
    DeployTargetNotInAllowedSet,
    /// Rule 17 — `deploy.target: air_gapped` paired with a cloud surface.
    AirgapRejectsCloudSurface,
    /// Rule 18 — `entity_types[].name` duplicated.
    EntityTypeNameDuplicate,
    /// Rule 19 — `binding_mode: per_subagent` without a `Subagent` entity
    /// type (Warning).
    SubagentEntityModeMismatch,
    /// Rule 20 — `acl_sources[].mode` not in the allowed set.
    AclSourceModeMismatch,
    /// Rule 21 — enrichment webhook url is not HTTPS.
    EnrichmentWebhookNotHttps,
    /// Rule 22 — approval timeout unparseable (`30s` / `5m` / `2h`).
    ApprovalTimeoutUnparseable,
    /// Rule 23 — `binding_mode: framework_hook` without `runtime.framework`.
    FrameworkRequiredForFrameworkHook,
    /// Rule 24 — `metadata.agent_id` not a valid UUID.
    AgentIdNotUuid,
    /// Rule 25 — `metadata.tenant_id` not a valid UUID.
    TenantIdNotUuid,
    /// Rule 26 — DEFERRED to push-time (filesystem check).
    SubagentRegistryPathInvalid,
    /// Rule 27 — DEFERRED to printer (Layer F concern).
    JsonPointerEscapingInconsistent,
    /// Rule 28 (S3-20) — capability `parent_id` chain exceeds the
    /// hierarchy depth cap (6 levels — must match
    /// `agentum_capabilities::closure::MAX_DEPTH`).
    CapabilityHierarchyDepthExceeded,
    /// Rule 29 (S3-20) — cycle through the combined graph of `parent_id`
    /// and `requires` edges. Rule 8 catches `requires`-only cycles; rule
    /// 29 additionally catches mixed-edge cycles (e.g. A.parent=B and
    /// B.requires=A).
    CapabilityHierarchyCycle,
    /// Rule 30 (S3-20) — `customer_visible: true` without a non-empty
    /// `display` label. A customer-facing toggle without a human-readable
    /// label is rejected at install time.
    CapabilityCustomerVisibleMissingDisplay,
    /// Rule 31 (M2/G15) — a `spec.declared_tools[].name` has no backing
    /// Cedar permit: it does not appear in any `capabilities[].tools`
    /// (which would auto-permit it) and no `spec.policies[]` entry permits
    /// `tool:<name>`. Under the strict dual-gate such a tool silently
    /// denies at Cedar (`deny_cedar_policy`). Warning-level: existing
    /// manifests are not rejected, but the footgun surfaces in
    /// `validation_issues`. MCP-shape names are exempt.
    DeclaredToolNoBackingPermit,
    /// Rule 32 (B3 slice 1) — a `spec.customer_policies[]` entry has BOTH
    /// `match_customer_id` and `match_user_tier` unset. An unbounded scope
    /// is not a per-customer/per-tier policy — it belongs in `policies[]`.
    CustomerPolicyUnbounded,
    /// Rule 33 (B3 slice 1) — duplicate `spec.customer_policies[].id`.
    CustomerPolicyIdDuplicate,
}

impl ValidationIssueCode {
    /// Stable string label. Mirrors the variant name in `PascalCase` so
    /// downstream string matchers work without an explicit table.
    pub fn as_str(self) -> &'static str {
        use ValidationIssueCode::*;
        match self {
            ApiVersionMissingOrWrong => "ApiVersionMissingOrWrong",
            KindMissingOrWrong => "KindMissingOrWrong",
            BindingModeNotInAllowedSet => "BindingModeNotInAllowedSet",
            PrinterVersionNotPositiveInteger => "PrinterVersionNotPositiveInteger",
            CapabilityIdMalformed => "CapabilityIdMalformed",
            CapabilityIdDuplicate => "CapabilityIdDuplicate",
            CapabilityRequiresOrphan => "CapabilityRequiresOrphan",
            CapabilityRequiresCycle => "CapabilityRequiresCycle",
            ToolNameDuplicateUnshared => "ToolNameDuplicateUnshared",
            PolicyOrphanCapabilityRef => "PolicyOrphanCapabilityRef",
            AdviceParseError => "AdviceParseError",
            PiiMaskKindUnknown => "PiiMaskKindUnknown",
            ApprovalRulePredicateSyntax => "ApprovalRulePredicateSyntax",
            ApprovalRuleDiffChangeUnknown => "ApprovalRuleDiffChangeUnknown",
            DeployTargetNotInAllowedSet => "DeployTargetNotInAllowedSet",
            AirgapRejectsCloudSurface => "AirgapRejectsCloudSurface",
            EntityTypeNameDuplicate => "EntityTypeNameDuplicate",
            SubagentEntityModeMismatch => "SubagentEntityModeMismatch",
            AclSourceModeMismatch => "AclSourceModeMismatch",
            EnrichmentWebhookNotHttps => "EnrichmentWebhookNotHttps",
            ApprovalTimeoutUnparseable => "ApprovalTimeoutUnparseable",
            FrameworkRequiredForFrameworkHook => "FrameworkRequiredForFrameworkHook",
            AgentIdNotUuid => "AgentIdNotUuid",
            TenantIdNotUuid => "TenantIdNotUuid",
            SubagentRegistryPathInvalid => "SubagentRegistryPathInvalid",
            JsonPointerEscapingInconsistent => "JsonPointerEscapingInconsistent",
            CapabilityHierarchyDepthExceeded => "CapabilityHierarchyDepthExceeded",
            CapabilityHierarchyCycle => "CapabilityHierarchyCycle",
            CapabilityCustomerVisibleMissingDisplay => "CapabilityCustomerVisibleMissingDisplay",
            DeclaredToolNoBackingPermit => "DeclaredToolNoBackingPermit",
            CustomerPolicyUnbounded => "CustomerPolicyUnbounded",
            CustomerPolicyIdDuplicate => "CustomerPolicyIdDuplicate",
        }
    }
}

/// A single validation finding produced by [`crate::validate::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    /// Stable rule code.
    pub code: ValidationIssueCode,
    /// Whether this is a hard error, a warning, or informational.
    pub severity: Severity,
    /// Human-readable description.
    pub message: String,
    /// JSON-pointer-style path into the manifest, e.g.
    /// `/spec/declared_tools/0/capability`.
    pub path: String,
}

/// Severity of a [`ValidationIssue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Severity {
    /// Hard failure — `validate()` consumer must reject the manifest.
    Error,
    /// Soft failure — emit, but install may proceed.
    Warning,
    /// Informational — not a failure; useful for UX.
    Info,
}

/// Errors produced by [`crate::printer::emit_cedar`].
#[derive(Debug, Error)]
pub enum PrintError {
    /// Printer was called with a version pin this crate does not support.
    #[error("printer version not supported: {0}")]
    UnsupportedVersion(u32),
}

/// Pinned printer version. Bumping this is the canonical way to evolve the
/// printed Cedar text without breaking existing revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrinterVersion(pub u32);

impl PrinterVersion {
    /// First printer schema. S2-C01 ships v1.
    pub const V1: Self = Self(1);
}
