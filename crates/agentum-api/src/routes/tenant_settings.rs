//! Tenant settings overlay.
//!
//! Per-tenant toggles that override the deployment-wide defaults from
//! `AgentumConfig`.  Current fields:
//!
//! * `allow_scoped_admin` — whether SuperAdmins / Admins may mint API keys
//!   with `agent_scope` set for the given tenant.  Resolves against the
//!   deployment default `AgentumConfig.scoped_admin_keys_enabled`.
//! * `require_policy_proposal` — when true, `PUT /policies/:agent_id` and
//!   `POST /policies/declarative/:agent_id` return 423 and callers must route
//!   the change through `POST /policies/proposals`.  No deployment-wide
//!   default — opt-in per tenant (NULL / row absent ⇒ direct writes allowed).
//! * `proposal_webhook_url` / `proposal_webhook_secret` — outbound webhook
//!   endpoint for proposal-lifecycle events. URL absent
//!   ⇒ webhook disabled (default). Secret is write-only in the response
//!   surface (`has_webhook_secret: bool`) so dashboards can show whether
//!   one is configured without exposing the shared key.
//! * `mcp_observe_unauth_behavior` — per-tenant MCP gateway behavior on
//!   observe-mode fallthrough. One of `forward_no_key`,
//!   `return_401`, `return_200_with_warning_header`. Absent row / NULL
//!   column falls back to `forward_no_key` (historical behavior); SaaS
//!   signups seed the row with `return_200_with_warning_header`.
//! * `compliance_profile` + `compliance_overrides` — per-tenant
//!   compliance posture. Activation rebuilds the
//!   tenant's audit masking policy via the
//!   [`crate::compliance_provider::DbCompliancePolicyProvider`] and
//!   emits a `compliance_profile_activated` audit event. Overrides must
//!   **tighten** the selected profile's floor — attempts to loosen
//!   return 400 with a structured [`agentum_compliance::ComplianceViolation`].
//!
//! # Resolution order
//! When the mint endpoint sees `agent_scope` in the request body, it calls
//! [`effective_allow_scoped_admin`] to compute the effective setting:
//!
//! 1. `tenant_settings.allow_scoped_admin = TRUE`  → allow.
//! 2. `tenant_settings.allow_scoped_admin = FALSE` → deny (403).
//! 3. row absent OR column NULL → fall back to
//!    `AgentumConfig.scoped_admin_keys_enabled` (deployment default).
//!
//! For proposal mode, [`effective_require_policy_proposal`] returns the
//! persisted override directly; there is no deployment-wide default.
//!
//! # Endpoints
//! - `GET /admin/tenant-settings/:tenant_id`  — read effective settings.
//! - `PUT /admin/tenant-settings/:tenant_id`  — upsert overrides.
//!
//! # Access
//! - Tenant `Admin` may read/write their own tenant only.
//! - `SuperAdmin` may read/write any tenant.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::{header::HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
    webhooks::{ProposalWebhookPayload, EVENT_PROPOSED},
};
use agentum_compliance::{
    effective_required_alerts, effective_required_fields, effective_retention_days, profile_spec,
    validate_override, ComplianceOverrides, ComplianceProfile,
};
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;
use std::str::FromStr;

/// Maximum allowed length for the webhook URL. Longer strings are rejected at
/// the API layer rather than trusting DB `TEXT` to accept arbitrary inputs.
/// 2 KiB is well above anything a reasonable provider would emit.
const MAX_URL_LEN: usize = 2048;

/// Upper bound on the HMAC secret.  Practical secrets are 32–64 bytes;
/// 256 chars is a generous safety ceiling that still refuses obvious DoS
/// inputs like multi-MB paste accidents.
const MAX_SECRET_LEN: usize = 256;

// ─── Request / response types ────────────────────────────────────────────────

/// PUT body.  Uses "double Option" semantics so partial updates don't stomp
/// unrelated fields: `None` means "field absent from body → keep current",
/// `Some(None)` means "field present and JSON null → clear override",
/// `Some(Some(v))` means "set to v".  Without this, a PUT that only touches
/// `allow_scoped_admin` would inadvertently clear `require_policy_proposal`
/// back to NULL, which could silently disable proposal mode for a tenant.
#[derive(Debug, Default, Deserialize)]
pub struct UpsertTenantSettingsRequest {
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub allow_scoped_admin: Option<Option<bool>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub require_policy_proposal: Option<Option<bool>>,
    /// MCP authorization fence (MCP-REDESIGN Phase 2a). When ON, an MCP tool
    /// call whose server is not registered+granted for the agent is denied.
    /// `Some(None)` clears (→ OFF/legacy); absent keeps current.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub mcp_fence_enabled: Option<Option<bool>>,
    /// Proposal-webhook endpoint.  `Some(None)` clears, absent keeps current.
    /// Validated at the handler for length + scheme.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub proposal_webhook_url: Option<Option<String>>,
    /// Shared secret used to sign deliveries via `X-Agentum-Signature`.
    /// Write-only — GET never surfaces the stored value.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub proposal_webhook_secret: Option<Option<String>>,
    /// Per-tenant MCP observe-mode fallthrough behavior.
    /// Accepted values: `forward_no_key` | `return_401` | `return_200_with_warning_header`.
    /// `Some(None)` clears the override; absent keeps current.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub mcp_observe_unauth_behavior: Option<Option<String>>,
    /// Compliance profile name. One of the built-in
    /// entries in [`agentum_compliance::profiles`]. `Some(None)` clears
    /// (row falls back to the deployment `"standard"` default);
    /// absent keeps current.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub compliance_profile: Option<Option<String>>,
    /// JSON object of tightening overrides layered on
    /// top of the selected profile. Shape matches
    /// [`agentum_compliance::ComplianceOverrides`]. `Some(None)` clears
    /// overrides back to `{}`; absent keeps current.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub compliance_overrides: Option<Option<serde_json::Value>>,
    /// GitOps source mode.  Accepted values: `"api"` | `"bundle"`.
    /// `Some(None)` clears override (inherits "api"); absent keeps current.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub policy_source: Option<Option<String>>,
    /// HTTPS URL of the bundle tarball.  `Some(None)` clears.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub policy_bundle_url: Option<Option<String>>,
    /// Optional git-style ref (reserved; unused by HTTPS puller).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub policy_bundle_ref: Option<Option<String>>,
    /// Optional bearer token for signed-URL pulls.  Write-only;
    /// GET surfaces `has_policy_bundle_auth_token: bool` only.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub policy_bundle_auth_token: Option<Option<String>>,
    /// The per-tenant two-person change-control switch itself (NEW-R1).
    /// Previously unsettable over the wire — a body containing it was silently
    /// dropped. Now threaded through the enforcement-critical gate so flipping
    /// it (the canonical lever this gate protects) ALWAYS routes through the
    /// always-queue two-person revision path. `Some(None)` clears the override
    /// (back to the deployment default); absent keeps current.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub require_two_person: Option<Option<bool>>,
    /// Task D — single-operator low-risk shell self-approval switch. An
    /// enforcement-critical lever (it relaxes segregation of duties), so any
    /// real change ALWAYS routes through the two-person revision path.
    /// `Some(None)` clears (→ OFF); absent keeps current.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub allow_self_approve_low_risk_shell: Option<Option<bool>>,
}

/// Deserialise a JSON field into `Some(Option<T>)` when present (so we can
/// distinguish "absent" from "present and null") while still letting
/// `#[serde(default)]` supply `None` for the absent case.
fn deserialize_double_option<'de, T, D>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::deserialize(d).map(Some)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TenantSettingsRecord {
    pub tenant_id: String,
    /// Persisted override.  `None` means "no row / no override; inherit
    /// deployment default".
    pub allow_scoped_admin: Option<bool>,
    /// Effective value after resolving against the deployment default.
    /// What the mint endpoint actually enforces.
    pub effective_allow_scoped_admin: bool,
    /// Persisted override for proposal-required mode.  `None` means "no
    /// row / no override; direct policy writes allowed".
    pub require_policy_proposal: Option<bool>,
    /// Effective value — what the policy-write handlers enforce.  Defaults to
    /// `false` when the override is NULL.
    pub effective_require_policy_proposal: bool,
    /// Persisted override for the two-person (separation-of-duties) approval
    /// gate (NEW-R1). `None` ⇒ no row / no override. Surfaced so the console
    /// governance switch can reflect the current state on GET.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub require_two_person: Option<bool>,
    /// Task D — effective single-operator low-risk shell self-approval switch
    /// (`false` when unset / unreadable).
    pub allow_self_approve_low_risk_shell: bool,
    /// Task H2 — provenance of `allow_self_approve_low_risk_shell`:
    /// `deployment_seed` (seeded at boot from deploy config), `operator`
    /// (changed through this API) or `default` (never set ⇒ OFF).
    pub allow_self_approve_low_risk_shell_source: &'static str,
    /// Task H2 — whether a change to `allow_self_approve_low_risk_shell`
    /// through this API queues for a second approver. It is an
    /// enforcement-critical setting: always two-person for any tenant with a
    /// project-scoped agent; applied directly only on an agentless tenant
    /// (`true` on any lookup error — fail-closed).
    pub allow_self_approve_low_risk_shell_change_requires_approval: bool,
    /// Persisted override for the MCP authorization fence (Phase 2a).
    /// `None` ⇒ no override; fence OFF (legacy).
    pub mcp_fence_enabled: Option<bool>,
    /// Effective value — what the MCP enforcement path applies. `false` when
    /// the override is NULL/0.
    pub effective_mcp_fence_enabled: bool,
    /// Outbound proposal-webhook endpoint. `None` ⇒ disabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub proposal_webhook_url: Option<String>,
    /// Whether a signing secret is configured. The actual value is never
    /// returned — callers that need to rotate replace it via PUT.
    pub has_webhook_secret: bool,
    /// Persisted override for MCP observe-mode behavior.
    /// `None` ⇒ no override; the gateway falls back to `forward_no_key`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub mcp_observe_unauth_behavior: Option<String>,
    /// Effective value after resolving against the deployment default.
    /// What the gateway actually applies.
    pub effective_mcp_observe_unauth_behavior: String,
    /// Persisted compliance-profile name
    /// (`standard`, `hipaa`, …). `None` ⇒ no override; the provider
    /// applies the `standard` profile floor.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub compliance_profile: Option<String>,
    /// Effective compliance-profile name — what the masking pipeline
    /// actually applies. Defaults to `"standard"`.
    pub effective_compliance_profile: String,
    /// Framework label for the effective profile (e.g.
    /// `"HIPAA Security Rule (45 CFR §164.312)"`). Populated from the
    /// built-in catalog so the dashboard doesn't have to maintain a
    /// second copy.
    pub effective_compliance_framework: String,
    /// Human-readable description of the effective profile. Same source
    /// as `effective_compliance_framework`.
    pub effective_compliance_description: String,
    /// Tightening overrides applied on top of the profile floor.
    /// Round-trips `agentum_compliance::ComplianceOverrides`. Empty
    /// object when the tenant hasn't tightened anything. Free-form.
    #[schema(value_type = Object)]
    pub compliance_overrides: serde_json::Value,
    /// Effective hot-retention (days) after merging overrides.
    pub effective_retention_hot_days: u32,
    /// Effective cold-retention (days) after merging overrides.
    pub effective_retention_cold_days: u32,
    /// Audit fields the profile + overrides require be populated on
    /// every event. Consumed by the dashboard to show a configuration
    /// checklist.
    pub effective_required_audit_fields: Vec<String>,
    /// Alert rules the profile + overrides require be enabled. Wired
    /// into the dashboard alert-rule checklist.
    pub effective_required_alerts: Vec<String>,
    /// Authoritative control identifiers this profile satisfies
    /// (e.g. `["HIPAA-164.312(a)(2)(iv)", "HIPAA-164.312(b)"]`). Empty
    /// for `minimal`. Auditor evidence exports use this to map our
    /// profile coverage to their questionnaire — without it, an auditor
    /// looking at the response sees a framework name and has to maintain
    /// a side-mapping themselves.
    pub effective_control_ids: Vec<String>,
    /// True when the effective masking policy declares Encrypt
    /// or Tokenize modes that the runtime pipeline currently delivers
    /// as Redact (pending crypto-shred work).
    /// Tenants activating HIPAA/GDPR/FedRAMP need to know the profile
    /// is partially enforced — without this flag, the dashboard would
    /// claim "PHI is encrypted" while the runtime is redacting.
    pub masking_mode_degraded: bool,
    /// Structured warnings surfaced at activation/read time so operators
    /// see exactly which controls are not fully honored under the current
    /// configuration.
    ///
    /// Each entry has a stable `code` string (machine-parseable for
    /// dashboard filtering) and a human-readable `message`. See
    /// `ComplianceWarning` doc for the catalog of codes emitted.
    /// Empty when the profile is fully honored.
    pub effective_compliance_warnings: Vec<ComplianceWarning>,
    /// Persisted GitOps source mode override.  `None` ⇒
    /// inherits `"api"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub policy_source: Option<String>,
    /// Effective source mode: `"api"` (default) or `"bundle"`.
    pub effective_policy_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub policy_bundle_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub policy_bundle_ref: Option<String>,
    /// Whether a bundle auth token is configured.  Actual value is never
    /// surfaced — callers rotate by replacing via PUT.
    pub has_policy_bundle_auth_token: bool,
    /// Commit SHA of the last successfully-applied bundle (when in bundle
    /// mode).  `None` when never synced or not in bundle mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub policy_bundle_last_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub policy_bundle_last_applied_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable, required = false)]
    pub policy_bundle_last_error: Option<String>,
    #[schema(nullable)]
    pub created_at: Option<String>,
    #[schema(nullable)]
    pub updated_at: Option<String>,
}

/// Structured compliance warning surfaced in the activation/read
/// response. Every "the runtime won't deliver exactly what the profile
/// promises" condition emits one of these so the dashboard can render an
/// actionable banner.
///
/// Codes (stable wire identifiers — never repurpose):
///
///   - `mode_degraded_to_redact` — the profile declares Encrypt or
///     Tokenize for one or more fields; the runtime currently degrades
///     these to Redact. Pending crypto-shred work. Severity
///     `info` — operations should know the profile is partially honored
///     but no immediate remediation is required.
///   - `minimal_profile_in_use` — emitted whenever the `minimal`
///     profile is active. Severity `warning` — this profile has no
///     data protection and a 90-day retention floor; never use in
///     production. Tenants who explicitly want `minimal` for dev/test
///     can suppress dashboard rendering by filtering on this code.
///   - `required_field_under_dropping_mask` — a profile- or
///     override-required audit field has an effective masking mode
///     of `Drop`, which contradicts the requirement that the field be
///     populated on every event. Severity `error` — operator must
///     either remove the field from required, or change the masking
///     so the field is preserved.
///   - `required_field_unmasked_pii` — a profile lists a field as
///     required and the effective masking is `Plaintext`, even though
///     the field name suggests PII (e.g. `user_email` under HIPAA).
///     Severity `warning` — the field is preserved but unmasked; the
///     profile floor should be tightening this. Indicates a profile
///     misconfiguration.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ComplianceWarning {
    /// Stable machine identifier — see doc comment for catalog.
    pub code: String,
    /// Human-readable message — what the operator sees.
    pub message: String,
    /// `info` | `warning` | `error`. Dashboards render at increasing
    /// prominence.
    pub severity: String,
}

impl ComplianceWarning {
    fn info(code: &str, message: String) -> Self {
        Self {
            code: code.to_string(),
            message,
            severity: "info".to_string(),
        }
    }

    fn warning(code: &str, message: String) -> Self {
        Self {
            code: code.to_string(),
            message,
            severity: "warning".to_string(),
        }
    }

    fn error(code: &str, message: String) -> Self {
        Self {
            code: code.to_string(),
            message,
            severity: "error".to_string(),
        }
    }
}

/// Compute the activation-time warnings for a (profile, overrides)
/// pair. Pure function — no I/O. Caller must have already validated
/// the override via `agentum_compliance::validate_override`.
///
/// Why pure / no I/O: warnings are computed on every read of
/// `/admin/tenant-settings/:id`, which serves the dashboard banner.
/// A DB query per warning would add latency and put the activation
/// PUT handler in a position where transient DB errors could block
/// emitting an otherwise-valid configuration. The static config
/// check is sufficient — runtime population gaps are caught
/// separately by the audit pipeline's missing-field metrics.
fn compute_compliance_warnings(
    profile: ComplianceProfile,
    overrides: &ComplianceOverrides,
) -> Vec<ComplianceWarning> {
    let mut warnings = Vec::new();
    let spec = profile_spec(profile);
    let policy = agentum_compliance::effective_masking_policy(profile, overrides);

    // Minimal profile in any context emits a warning so audit logs don't
    // make a Minimal activation indistinguishable from a regulated-profile
    // activation. Operators reading the activation response see this
    // immediately.
    if matches!(profile, ComplianceProfile::Minimal) {
        warnings.push(ComplianceWarning::warning(
            "minimal_profile_in_use",
            "minimal profile is dev/test only — no data masking, 90-day retention. \
             Do NOT activate on production tenants. Run a real framework profile \
             (standard / hipaa / pci_dss / gdpr / fedramp) for any tenant handling \
             real user data."
                .to_string(),
        ));
    }

    // Encrypt/Tokenize degradation. Walk the effective policy and report
    // any field whose declared mode is one of these — the runtime delivers
    // Redact for both today.
    let degraded_fields: Vec<&str> = policy
        .fields
        .iter()
        .filter(|(_, mode)| {
            matches!(
                mode,
                agentum_audit::MaskingMode::Encrypt | agentum_audit::MaskingMode::Tokenize
            )
        })
        .map(|(k, _)| k.as_str())
        .collect();
    let global_degraded = matches!(
        policy.default,
        agentum_audit::MaskingMode::Encrypt | agentum_audit::MaskingMode::Tokenize
    );
    let detail_degraded = matches!(
        policy.detail_pii,
        agentum_audit::MaskingMode::Encrypt | agentum_audit::MaskingMode::Tokenize
    );

    if !degraded_fields.is_empty() || global_degraded || detail_degraded {
        let mut details: Vec<String> = degraded_fields.iter().map(|s| s.to_string()).collect();
        if global_degraded {
            details.push("<global_default>".to_string());
        }
        if detail_degraded {
            details.push("detail_pii_mode".to_string());
        }
        warnings.push(ComplianceWarning::info(
            "mode_degraded_to_redact",
            format!(
                "profile {} declares Encrypt/Tokenize for [{}] but the runtime currently \
                 delivers Redact. Reversible encryption requires Sprint 2.5.3.3 (crypto-shred); \
                 until then, the data is non-reversibly redacted, which means breach-investigation \
                 recovery and right-to-erasure crypto-shred semantics are NOT honored. Audit-trail \
                 confidentiality IS honored (redacted = not visible).",
                spec.name,
                details.join(", ")
            ),
        ));
    }

    // Required-field coverage check. For each required field,
    // verify the effective masking mode doesn't drop it. If a field
    // is required but configured to Drop, the requirement cannot be
    // honored — error severity (operator must reconcile).
    let required_fields = agentum_compliance::effective_required_fields(profile, overrides);
    for field in &required_fields {
        let effective_mode = policy.fields.get(field).copied().unwrap_or(policy.default);
        if matches!(effective_mode, agentum_audit::MaskingMode::Drop) {
            warnings.push(ComplianceWarning::error(
                "required_field_under_dropping_mask",
                format!(
                    "field '{field}' is required by profile {} but its effective masking \
                     mode is Drop — the field will not appear on emitted audit events, \
                     breaking the requirement. Either remove '{field}' from the required \
                     list (via additional_required_fields) or change its masking mode in \
                     overrides.masking to anything other than Drop.",
                    spec.name
                ),
            ));
        } else if matches!(effective_mode, agentum_audit::MaskingMode::Plaintext)
            && is_pii_named_field(field)
        {
            // A required PII-named field with Plaintext masking under a
            // regulated profile suggests misconfiguration. Not an error
            // (the field IS populated), but a warning.
            warnings.push(ComplianceWarning::warning(
                "required_field_unmasked_pii",
                format!(
                    "field '{field}' is required and its name suggests PII, but the \
                     effective masking mode is Plaintext under profile {}. This is \
                     legal under the profile floor but may indicate misconfiguration \
                     of overrides.masking — verify intentional.",
                    spec.name
                ),
            ));
        }
    }

    warnings
}

/// Heuristic — is this field name commonly PII? Used by the warning
/// generator above to flag suspicious Plaintext-on-PII configurations.
/// Conservative: if the field name contains any of these substrings,
/// treat as PII. False positives are harmless (they just warn); false
/// negatives mean operators miss a misconfiguration, so err on the
/// side of flagging.
fn is_pii_named_field(field: &str) -> bool {
    let lower = field.to_ascii_lowercase();
    [
        "email",
        "name",
        "phone",
        "ssn",
        "user_id",
        "user_email",
        "actor",
        "subject_id",
        "patient",
        "pan",
        "card",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

// ─── Internal helpers ────────────────────────────────────────────────────────

/// Compute the effective `allow_scoped_admin` for a tenant.
///
/// Returns `true` if minting scoped keys is allowed, `false` otherwise.
/// Used both by the mint endpoint and by the read route so the displayed
/// value matches the value enforced.
pub async fn effective_allow_scoped_admin(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<bool, ApiError> {
    // Single source of truth: `effective_limits()` already merges
    // tier default → legacy SMALLINT (with deployment-default fallback)
    // → feature_overrides JSON. Delegating here prevents the two gates
    // from drifting apart and producing inconsistent decisions.
    Ok(effective_limits(state, tenant_id)
        .await?
        .allow_scoped_admin_keys)
}

/// Compute the effective tier capability matrix for a tenant.
///
/// Two-step resolution:
/// 1. Look up `tenants.tier` and seed defaults from
///    [`agentum_core::limits_for_tier`].
/// 2. If `tenant_settings.feature_overrides` is set, overlay it via
///    [`agentum_core::TierLimits::apply_overrides`].
///
/// On a missing tenant row we fall back to the `free` matrix — this is the
/// safe-by-default behavior. A tenant that doesn't exist shouldn't be
/// reachable through normal request flow (the auth middleware verifies the
/// tenant_id), but if it slips through, free-tier limits prevent runaway
/// allocations.
///
/// This function is the canonical way to resolve "what can this tenant do?".
/// Quota and feature gates throughout the codebase MUST go through this
/// resolver — never read `tenants.tier` directly inside a handler.
pub async fn effective_limits(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<agentum_core::TierLimits, ApiError> {
    use sqlx::Row as _;

    // ── Step 1: load tier ───────────────────────────────────────────────────
    let tier_row = sqlx::query("SELECT tier FROM tenants WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    let tier: String = tier_row
        .as_ref()
        .and_then(|r| r.try_get::<String, _>("tier").ok())
        .unwrap_or_else(|| "free".to_string());
    let mut limits = agentum_core::limits_for_tier(&tier);

    // ── Step 2: legacy `allow_scoped_admin` SMALLINT bridge ────────────────
    // Migration 040 added a per-tenant `allow_scoped_admin` SMALLINT column
    // that predates the unified `feature_overrides` overlay (migration 080).
    // Existing tenants who set this column expect their value to keep
    // working; new tenants set the JSON instead. Precedence:
    //   tier default  <  legacy SMALLINT  <  feature_overrides JSON
    //
    // The deployment default `state.scoped_admin_keys_enabled` is consulted
    // ONLY when neither the SMALLINT column nor the JSON override is set —
    // it preserves on-prem behavior (`true` default) without overriding
    // explicit tenant choices.
    let smallint_row =
        sqlx::query("SELECT allow_scoped_admin FROM tenant_settings WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    let mut explicit_scoped: Option<bool> = None;
    if let Some(r) = smallint_row {
        explicit_scoped = decode_smallint_bool(&r, "allow_scoped_admin");
    }
    if let Some(v) = explicit_scoped {
        limits.allow_scoped_admin_keys = v;
    } else {
        // No explicit per-tenant choice → fall back to deployment default.
        // This keeps on-prem deployments (default true) permissive without a
        // migration step, while SaaS deployments (default false) still
        // produce free-tier behavior unless explicitly opted-in.
        limits.allow_scoped_admin_keys = state.scoped_admin_keys_enabled;
    }

    // ── Step 3: apply feature_overrides JSON (highest precedence) ──────────
    // CAST JSONB → TEXT so sqlx::Any decodes uniformly across PG/SQLite.
    // (sqlx 0.7 does not have a stable JSONB codec on the Any backend.)
    let ov_row = sqlx::query(
        "SELECT CAST(feature_overrides AS TEXT) AS feature_overrides \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    if let Some(r) = ov_row {
        let raw: Option<String> = r.try_get("feature_overrides").unwrap_or(None);
        if let Some(json_text) = raw.filter(|s| !s.trim().is_empty()) {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&json_text) {
                limits.apply_overrides(&parsed);
            }
            // Malformed JSON is silently ignored — the row was written through
            // our PATCH route which validates shape, so a bad value here would
            // mean DB-level tampering. Failing closed (treating as no override
            // and applying tier defaults) is the safest behavior.
        }
    }

    Ok(limits)
}

/// Compute the effective `require_policy_proposal` for a tenant.
///
/// Returns `true` when the tenant has opted into proposal-only policy writes
/// (so `PUT /policies/:agent_id` and `POST /policies/declarative/:agent_id`
/// should refuse with 423 and callers must go through `/policies/proposals`).
///
/// Unlike `allow_scoped_admin`, this flag has no deployment-wide default —
/// absent row or NULL column ⇒ direct writes allowed.
pub async fn effective_require_policy_proposal(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<bool, ApiError> {
    let row =
        sqlx::query("SELECT require_policy_proposal FROM tenant_settings WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

    if let Some(r) = row {
        if let Some(v) = decode_smallint_bool(&r, "require_policy_proposal") {
            return Ok(v);
        }
    }
    Ok(false)
}

/// Compute the effective MCP authorization fence for a tenant
/// (MCP-REDESIGN Phase 2a).
///
/// When ON, an MCP tool call whose server is not registered+granted for the
/// agent is denied (fail-closed). Like `require_policy_proposal`, this flag
/// has **no deployment-wide default** — absent row or NULL/0 column ⇒ OFF
/// (legacy posture: MCP tool calls fall through to ordinary Cedar). Read at
/// bundle-build time and shipped to the PDP as `EnforcementBundle.mcp_fence_enabled`.
pub async fn effective_mcp_fence_enabled(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<bool, ApiError> {
    let row = sqlx::query("SELECT mcp_fence_enabled FROM tenant_settings WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    if let Some(r) = row {
        if let Some(v) = decode_smallint_bool(&r, "mcp_fence_enabled") {
            return Ok(v);
        }
    }
    // Safe-by-default (CLAUDE.md cardinal rule + ADR-0007): an absent settings
    // row or NULL column means the tenant never opted out, so the MCP fence is
    // ON — only authorized servers/tools work. An EXPLICIT `0` above still
    // returns `false` (operator opt-out is respected). Migration 193 set the
    // column DEFAULT to 1 for new rows; this aligns the absent/NULL fallback.
    Ok(true)
}

/// Compute the effective REQUEST-prompt capture mode for a tenant
/// (eP0c, ENGINE-TELEMETRY-REWORK).
///
/// Resolution:
/// 1. Read `tenant_settings.prompt_capture_mode` (AnyPool-safe TEXT;
///    NULL/absent ⇒ the default `Redacted` floor).
/// 2. CLAMP the request floor: `None` is NOT a valid request-capture mode
///    (owner decision 2026-06-19 — the masked-request prompt is always-on),
///    so any `none`/unknown value clamps up to `Redacted`.
/// 3. Tier-gate `Raw`→`Redacted` on non-enterprise tiers via
///    [`agentum_core::tier_limits::effective_capture_mode`].
///
/// Read fail-CLOSED via `?` at bundle-build time and shipped to the PDP/R22 as
/// `EnforcementBundle.prompt_capture_mode` (the bundle is the contract — R22
/// has no DB). The result is never `None`.
pub async fn effective_prompt_capture_mode(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<agentum_core::tier_limits::PromptCaptureMode, ApiError> {
    use agentum_core::tier_limits::PromptCaptureMode;
    use sqlx::Row as _;

    // COALESCE to '' so AnyPool decodes the column as a non-null String even
    // when the row exists but the value is NULL (same trap the user_tier_vocab
    // / compliance COALESCE guards work around).
    let row = sqlx::query(
        "SELECT COALESCE(prompt_capture_mode, '') AS prompt_capture_mode \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let raw: Option<String> = row.and_then(|r| r.try_get::<String, _>("prompt_capture_mode").ok());

    // Parse + clamp the request floor: `from_wire` already maps `none`/unknown/
    // empty → Redacted, so the request mode is never `None`.
    let requested = match raw {
        Some(s) if !s.trim().is_empty() => PromptCaptureMode::from_wire(&s),
        _ => PromptCaptureMode::Redacted,
    };

    // Tier-gate: `Raw` requires the enterprise `audit_capture_raw` capability;
    // otherwise it downgrades to `Redacted`.
    let limits = effective_limits(state, tenant_id).await?;
    Ok(agentum_core::tier_limits::effective_capture_mode(
        requested, &limits,
    ))
}

/// Compute the effective behavior-analytics opt-in for a tenant (eP0c).
///
/// Reads `tenant_settings.behavior_analytics` (SMALLINT 0/1, mirroring
/// `mcp_fence_enabled`'s storage — sqlx::AnyPool cannot decode a Postgres
/// BOOL). Absent row / NULL ⇒ `false` (opt-out; analytics is off until the
/// operator explicitly enables it). Shipped to the PDP as
/// `EnforcementBundle.behavior_analytics`; eP1 consumes it.
pub async fn effective_behavior_analytics(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<bool, ApiError> {
    let row = sqlx::query("SELECT behavior_analytics FROM tenant_settings WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    if let Some(r) = row {
        if let Some(v) = decode_smallint_bool(&r, "behavior_analytics") {
            return Ok(v);
        }
    }
    Ok(false)
}

/// Compute the effective prompt-capture sampling fraction for a tenant
/// (eP0e, ENGINE-TELEMETRY-REWORK).
///
/// Reads `tenant_settings.prompt_capture_sample_rate` (AnyPool-safe TEXT — a
/// stringified float). NULL / absent / un-parseable ⇒ `1.0` (capture all, the
/// owner-decided default). The parsed value is CLAMPED to `[0.0, 1.0]`.
/// Shipped to the PDP/R22 as `EnforcementBundle.prompt_capture_sample_rate`
/// (the bundle is the contract — R22 has no DB); R22 draws one rng value per
/// recognised request and skips the prompt-CAPTURE attach when
/// `draw >= sample_rate`. Read fail-CLOSED via `?` at bundle-build time.
pub async fn effective_prompt_capture_sample_rate(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<f64, ApiError> {
    use sqlx::Row as _;

    // COALESCE to '' so AnyPool decodes the column as a non-null String even
    // when the row exists but the value is NULL (same trap as the
    // prompt_capture_mode / user_tier_vocab COALESCE guards).
    let row = sqlx::query(
        "SELECT COALESCE(prompt_capture_sample_rate, '') AS prompt_capture_sample_rate \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let raw: Option<String> =
        row.and_then(|r| r.try_get::<String, _>("prompt_capture_sample_rate").ok());

    Ok(parse_sample_rate(raw.as_deref()))
}

/// Parse + clamp a stored prompt-capture sample rate (eP0e). NULL / empty /
/// un-parseable ⇒ `1.0` (capture all); otherwise the parsed f64 clamped to
/// `[0.0, 1.0]`. Never errors — a malformed value can't disable capture or
/// crash bundle assembly.
fn parse_sample_rate(raw: Option<&str>) -> f64 {
    match raw {
        Some(s) if !s.trim().is_empty() => match s.trim().parse::<f64>() {
            Ok(v) if v.is_finite() => v.clamp(0.0, 1.0),
            _ => 1.0,
        },
        _ => 1.0,
    }
}

/// Compute the effective `policy_source` for a tenant.
///
/// Returns `"bundle"` if the tenant has opted into GitOps mode, else
/// `"api"`.  Used by the policy + MCP + bootstrap + proposal write
/// handlers to refuse with 423 when the tenant's source-of-truth lives
/// in a bundle.
pub async fn effective_policy_source(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<&'static str, ApiError> {
    let row = sqlx::query("SELECT policy_source FROM tenant_settings WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    if let Some(r) = row {
        use sqlx::Row as _;
        let value: Option<String> = r.try_get("policy_source").unwrap_or(None);
        if let Some(v) = value.filter(|s| !s.trim().is_empty()) {
            if v == "bundle" {
                return Ok("bundle");
            }
            return Ok("api");
        }
    }
    Ok("api")
}

/// The Lupid default end-user tier vocabulary (P2, SUC-B2B2B-TIER-REWORK).
///
/// A tenant that never customizes its tier set inherits this vocabulary. The
/// effective set is computed by [`effective_user_tier_vocab`]; operators
/// read/set the override via `GET/PUT /tenants/:tenant_id/user-tiers`.
pub const DEFAULT_USER_TIER_VOCAB: &[&str] = &["no-login", "free", "individual", "pro"];

/// Materialize [`DEFAULT_USER_TIER_VOCAB`] as an owned `Vec<String>`.
pub fn default_user_tier_vocab() -> Vec<String> {
    DEFAULT_USER_TIER_VOCAB
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Compute the effective end-user tier vocabulary for a tenant.
///
/// Reads `tenant_settings.user_tier_vocab` (a JSON-array TEXT column; see
/// migration 197). On absent row / NULL / empty / parse-error this returns the
/// Lupid default ([`DEFAULT_USER_TIER_VOCAB`]). This helper **never errors** —
/// callers always receive a usable vocabulary, so a malformed override can't
/// break tier classification on the ingest/enforcement paths.
pub async fn effective_user_tier_vocab(pool: &sqlx::AnyPool, tenant_id: &str) -> Vec<String> {
    use sqlx::Row as _;
    // COALESCE to '' so AnyPool decodes the column as a non-null String even
    // when the row exists but the value is NULL (same trap the COALESCE guards
    // in routes/compliance.rs / integrity.rs work around).
    let row = sqlx::query(
        "SELECT COALESCE(user_tier_vocab, '') AS user_tier_vocab \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await;

    let raw: Option<String> = match row {
        Ok(Some(r)) => r.try_get::<String, _>("user_tier_vocab").ok(),
        // No row at all, or a DB error → fall through to the default.
        _ => None,
    };

    match raw {
        Some(s) if !s.trim().is_empty() => match serde_json::from_str::<Vec<String>>(&s) {
            Ok(v) if !v.is_empty() => v,
            // Parse error or empty array → default (never error).
            _ => default_user_tier_vocab(),
        },
        _ => default_user_tier_vocab(),
    }
}

/// Validate the caller-submitted observe-mode behavior string. Returns an
/// API-level error when the value isn't one of the three accepted variants,
/// so the route surfaces a clear 400 instead of a silent DB CHECK violation.
fn validate_mcp_observe_behavior(s: &str) -> Result<(), ApiError> {
    use std::str::FromStr as _;
    agentum_mcp::ObserveUnauthBehavior::from_str(s).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "mcp_observe_unauth_behavior must be one of \
             'forward_no_key', 'return_401', 'return_200_with_warning_header' (got '{s}')"
        )))
    })?;
    Ok(())
}

/// Decode a SMALLINT column encoded as 0/1/NULL into `Option<bool>`.
/// sqlx::Any over Postgres reports SMALLINT as i64 in some driver versions
/// and i32 in others; try both before giving up.
/// Response-header name carrying the queued/applied revision id on the
/// critical-settings PUT so the console can reference the pending revision
/// (GOV-2). Emitted on both the 202 (queued) and the 200 (applied-live) paths.
const REVISION_ID_HEADER: &str = "x-agentum-revision-id";

/// Build the `X-Agentum-Revision-Id` header pair from a revision id. The id is
/// a UUID, so its canonical string form is always a valid header value; we still
/// surface the (unreachable) invalid case as a `Config` error rather than panic.
fn revision_id_header(revision_id: uuid::Uuid) -> Result<(HeaderName, HeaderValue), ApiError> {
    let value = HeaderValue::from_str(&revision_id.to_string()).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "invalid revision id header value: {e}"
        )))
    })?;
    Ok((HeaderName::from_static(REVISION_ID_HEADER), value))
}

fn decode_smallint_bool(r: &sqlx::any::AnyRow, col: &str) -> Option<bool> {
    use sqlx::Row as _;
    if let Ok(Some(v)) = r.try_get::<Option<i32>, _>(col) {
        return Some(v != 0);
    }
    if let Ok(Some(v)) = r.try_get::<Option<i64>, _>(col) {
        return Some(v != 0);
    }
    None
}

async fn fetch_record(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<TenantSettingsRecord, ApiError> {
    // CAST TIMESTAMPTZ → TEXT so sqlx::Any can decode into String on PG.
    // Test DDL uses TEXT columns (so CAST is a no-op there); production PG
    // stores these as TIMESTAMPTZ and `try_get::<Option<String>>` returns None
    // without the cast, hiding the timestamps from the API response.
    let row = sqlx::query(
        "SELECT allow_scoped_admin, require_policy_proposal, mcp_fence_enabled, \
                require_two_person, \
                proposal_webhook_url, proposal_webhook_secret, \
                mcp_observe_unauth_behavior, \
                compliance_profile, compliance_overrides, \
                policy_source, policy_bundle_url, policy_bundle_ref, \
                policy_bundle_auth_token, policy_bundle_last_commit, \
                policy_bundle_last_error, \
                CAST(policy_bundle_last_applied_at AS TEXT) AS policy_bundle_last_applied_at, \
                CAST(created_at AS TEXT) AS created_at, \
                CAST(updated_at AS TEXT) AS updated_at \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    struct Fetched {
        allow_scoped_admin: Option<bool>,
        require_policy_proposal: Option<bool>,
        mcp_fence_enabled: Option<bool>,
        require_two_person: Option<bool>,
        proposal_webhook_url: Option<String>,
        has_webhook_secret: bool,
        mcp_observe_unauth_behavior: Option<String>,
        compliance_profile_raw: Option<String>,
        compliance_overrides_raw: Option<String>,
        policy_source_raw: Option<String>,
        policy_bundle_url: Option<String>,
        policy_bundle_ref: Option<String>,
        has_policy_bundle_auth_token: bool,
        policy_bundle_last_commit: Option<String>,
        policy_bundle_last_applied_at: Option<String>,
        policy_bundle_last_error: Option<String>,
        created_at: Option<String>,
        updated_at: Option<String>,
    }

    let f = if let Some(r) = row {
        use sqlx::Row as _;
        Fetched {
            allow_scoped_admin: decode_smallint_bool(&r, "allow_scoped_admin"),
            require_policy_proposal: decode_smallint_bool(&r, "require_policy_proposal"),
            mcp_fence_enabled: decode_smallint_bool(&r, "mcp_fence_enabled"),
            require_two_person: decode_smallint_bool(&r, "require_two_person"),
            proposal_webhook_url: r
                .try_get::<Option<String>, _>("proposal_webhook_url")
                .unwrap_or(None)
                .filter(|s| !s.is_empty()),
            has_webhook_secret: r
                .try_get::<Option<String>, _>("proposal_webhook_secret")
                .unwrap_or(None)
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            mcp_observe_unauth_behavior: r
                .try_get::<Option<String>, _>("mcp_observe_unauth_behavior")
                .unwrap_or(None)
                .filter(|s| !s.is_empty()),
            compliance_profile_raw: r
                .try_get::<Option<String>, _>("compliance_profile")
                .unwrap_or(None)
                .filter(|s| !s.is_empty()),
            compliance_overrides_raw: r
                .try_get::<Option<String>, _>("compliance_overrides")
                .unwrap_or(None),
            policy_source_raw: r
                .try_get::<Option<String>, _>("policy_source")
                .unwrap_or(None)
                .filter(|s| !s.is_empty()),
            policy_bundle_url: r
                .try_get::<Option<String>, _>("policy_bundle_url")
                .unwrap_or(None)
                .filter(|s| !s.is_empty()),
            policy_bundle_ref: r
                .try_get::<Option<String>, _>("policy_bundle_ref")
                .unwrap_or(None)
                .filter(|s| !s.is_empty()),
            has_policy_bundle_auth_token: r
                .try_get::<Option<String>, _>("policy_bundle_auth_token")
                .unwrap_or(None)
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            policy_bundle_last_commit: r
                .try_get::<Option<String>, _>("policy_bundle_last_commit")
                .unwrap_or(None)
                .filter(|s| !s.is_empty()),
            policy_bundle_last_applied_at: r
                .try_get::<Option<String>, _>("policy_bundle_last_applied_at")
                .unwrap_or(None),
            policy_bundle_last_error: r
                .try_get::<Option<String>, _>("policy_bundle_last_error")
                .unwrap_or(None)
                .filter(|s| !s.is_empty()),
            created_at: r.try_get::<Option<String>, _>("created_at").unwrap_or(None),
            updated_at: r.try_get::<Option<String>, _>("updated_at").unwrap_or(None),
        }
    } else {
        Fetched {
            allow_scoped_admin: None,
            require_policy_proposal: None,
            mcp_fence_enabled: None,
            require_two_person: None,
            proposal_webhook_url: None,
            has_webhook_secret: false,
            mcp_observe_unauth_behavior: None,
            compliance_profile_raw: None,
            compliance_overrides_raw: None,
            policy_source_raw: None,
            policy_bundle_url: None,
            policy_bundle_ref: None,
            has_policy_bundle_auth_token: false,
            policy_bundle_last_commit: None,
            policy_bundle_last_applied_at: None,
            policy_bundle_last_error: None,
            created_at: None,
            updated_at: None,
        }
    };
    let Fetched {
        allow_scoped_admin,
        require_policy_proposal,
        mcp_fence_enabled,
        require_two_person,
        proposal_webhook_url,
        has_webhook_secret,
        mcp_observe_unauth_behavior,
        compliance_profile_raw,
        compliance_overrides_raw,
        policy_source_raw,
        policy_bundle_url,
        policy_bundle_ref,
        has_policy_bundle_auth_token,
        policy_bundle_last_commit,
        policy_bundle_last_applied_at,
        policy_bundle_last_error,
        created_at,
        updated_at,
    } = f;

    let self_approve_raw = fetch_allow_self_approve_low_risk_shell(&state.pool, tenant_id)
        .await
        .unwrap_or(None);
    let allow_self_approve_low_risk_shell = self_approve_raw.unwrap_or(false);
    let allow_self_approve_low_risk_shell_source = self_approval_setting_source(
        self_approve_raw,
        fetch_allow_self_approve_low_risk_shell_source(&state.pool, tenant_id)
            .await
            .unwrap_or(None)
            .as_deref(),
    );
    let allow_self_approve_low_risk_shell_change_requires_approval =
        critical_setting_change_requires_approval(state, tenant_id).await;
    let effective_allow = allow_scoped_admin.unwrap_or(state.scoped_admin_keys_enabled);
    let effective_require = require_policy_proposal.unwrap_or(false);
    // Safe-by-default: NULL/absent fence → ON (see effective_mcp_fence_enabled).
    let effective_fence = mcp_fence_enabled.unwrap_or(true);
    let effective_observe = mcp_observe_unauth_behavior.clone().unwrap_or_else(|| {
        agentum_mcp::ObserveUnauthBehavior::DEFAULT
            .as_str()
            .to_string()
    });

    // Resolve compliance profile + overrides. Unknown persisted profile
    // names fall through to `standard` — the catalog is the source of
    // truth, and unknown values on disk are treated as data rot.
    let effective_profile = compliance_profile_raw
        .as_deref()
        .and_then(|s| ComplianceProfile::from_str(s).ok())
        .unwrap_or(ComplianceProfile::Standard);
    let overrides_value: serde_json::Value = compliance_overrides_raw
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| serde_json::from_str(s).unwrap_or_else(|_| serde_json::json!({})))
        .unwrap_or_else(|| serde_json::json!({}));
    let overrides: ComplianceOverrides =
        serde_json::from_value(overrides_value.clone()).unwrap_or_default();
    let spec = profile_spec(effective_profile);
    let (hot_days, cold_days) = effective_retention_days(effective_profile, &overrides);
    let required_fields = effective_required_fields(effective_profile, &overrides);
    let required_alerts = effective_required_alerts(effective_profile, &overrides);
    // Surface control IDs and structured warnings so the dashboard
    // renders an honest compliance posture instead of a green checkmark
    // on profiles that are partially enforced.
    let control_ids: Vec<String> = spec
        .controls
        .iter()
        .map(|c| c.id.as_str().to_string())
        .collect();
    let warnings = compute_compliance_warnings(effective_profile, &overrides);
    let masking_mode_degraded = warnings.iter().any(|w| w.code == "mode_degraded_to_redact");

    let effective_source = policy_source_raw
        .as_deref()
        .map(|s| if s == "bundle" { "bundle" } else { "api" })
        .unwrap_or("api")
        .to_string();

    Ok(TenantSettingsRecord {
        tenant_id: tenant_id.to_string(),
        allow_scoped_admin,
        effective_allow_scoped_admin: effective_allow,
        require_policy_proposal,
        effective_require_policy_proposal: effective_require,
        require_two_person,
        allow_self_approve_low_risk_shell,
        allow_self_approve_low_risk_shell_source,
        allow_self_approve_low_risk_shell_change_requires_approval,
        mcp_fence_enabled,
        effective_mcp_fence_enabled: effective_fence,
        proposal_webhook_url,
        has_webhook_secret,
        mcp_observe_unauth_behavior,
        effective_mcp_observe_unauth_behavior: effective_observe,
        compliance_profile: compliance_profile_raw,
        effective_compliance_profile: spec.name.to_string(),
        effective_compliance_framework: spec.framework.to_string(),
        effective_compliance_description: spec.description.to_string(),
        compliance_overrides: overrides_value,
        effective_retention_hot_days: hot_days,
        effective_retention_cold_days: cold_days,
        effective_required_audit_fields: required_fields,
        effective_required_alerts: required_alerts,
        effective_control_ids: control_ids,
        masking_mode_degraded,
        effective_compliance_warnings: warnings,
        policy_source: policy_source_raw,
        effective_policy_source: effective_source,
        policy_bundle_url,
        policy_bundle_ref,
        has_policy_bundle_auth_token,
        policy_bundle_last_commit,
        policy_bundle_last_applied_at,
        policy_bundle_last_error,
        created_at,
        updated_at,
    })
}

/// Fetch the currently-stored bundle auth token for a tenant so a
/// partial-update PUT that doesn't touch the token field preserves it.
pub async fn fetch_bundle_auth_token(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Option<String>, AgentumError> {
    let row =
        sqlx::query("SELECT policy_bundle_auth_token FROM tenant_settings WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .map_err(AgentumError::Database)?;
    let Some(r) = row else {
        return Ok(None);
    };
    use sqlx::Row as _;
    Ok(r.try_get::<Option<String>, _>("policy_bundle_auth_token")
        .unwrap_or(None)
        .filter(|s| !s.is_empty()))
}

/// Read the tenant's persisted `require_two_person` override (NEW-R1). `None`
/// means no row / no override. The column is `SMALLINT NULL`; this mirrors the
/// `decode_smallint_bool` semantics used by `fetch_record` for the other
/// boolean columns. Used by the critical-settings detector; `fetch_record`
/// itself decodes the same column inline so `TenantSettingsRecord` surfaces
/// the current value on GET.
pub async fn fetch_require_two_person(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Option<bool>, AgentumError> {
    let row = sqlx::query("SELECT require_two_person FROM tenant_settings WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(AgentumError::Database)?;
    let Some(r) = row else {
        return Ok(None);
    };
    Ok(decode_smallint_bool(&r, "require_two_person"))
}

/// Task D — persisted `allow_self_approve_low_risk_shell` (migration 227).
/// `None` = no row / NULL. Read separately from `fetch_record`'s main SELECT
/// so a pre-227 schema degrades to OFF instead of failing the whole GET.
pub async fn fetch_allow_self_approve_low_risk_shell(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Option<bool>, AgentumError> {
    let row = sqlx::query(
        "SELECT allow_self_approve_low_risk_shell FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    let Some(r) = row else {
        return Ok(None);
    };
    Ok(decode_smallint_bool(
        &r,
        "allow_self_approve_low_risk_shell",
    ))
}

/// Task H2 — persisted provenance of `allow_self_approve_low_risk_shell`
/// (migration 229). `None` = no row / NULL. Read separately so a pre-229
/// schema degrades to "unknown provenance" instead of failing the GET.
pub async fn fetch_allow_self_approve_low_risk_shell_source(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Option<String>, AgentumError> {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT allow_self_approve_low_risk_shell_source FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map(Option::flatten)
    .map_err(AgentumError::Database)
}

/// Task H2 — wire provenance of the self-approval switch: `default` while the
/// switch is unset (NULL ⇒ OFF), `deployment_seed` when the boot seed wrote
/// it, otherwise `operator` (an explicit value that was not seeded can only
/// have come through the API).
pub(crate) fn self_approval_setting_source(
    value: Option<bool>,
    stored_source: Option<&str>,
) -> &'static str {
    match (value, stored_source) {
        (None, _) => "default",
        (Some(_), Some("deployment_seed")) => "deployment_seed",
        (Some(_), _) => "operator",
    }
}

/// Task H2 — does an API change to an enforcement-critical tenant setting
/// queue for a second approver? Mirrors [`propose_critical_settings_change`]:
/// a UUID tenant with a project-scoped carrier agent ⇒ always-queue revision;
/// an agentless tenant ⇒ applied directly. Lookup error / non-UUID tenant ⇒
/// `true` (fail-closed: never advertise a direct write that may not happen).
pub(crate) async fn critical_setting_change_requires_approval(
    state: &AppState,
    tenant_id: &str,
) -> bool {
    let Ok(tenant_uuid) = uuid::Uuid::parse_str(tenant_id) else {
        return true;
    };
    match pick_tenant_representative_agent(&state.workspaces_pg_pool, tenant_uuid).await {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(e) => {
            tracing::warn!(tenant_id, error = %e,
                "representative-agent lookup failed; reporting change as requiring approval");
            true
        }
    }
}

/// Snapshot of bundle config that the sync worker and the manual-sync
/// route both need. Returns `None` for tenants not in bundle mode or
/// missing a URL.
pub struct BundleConfig {
    pub url: String,
    pub auth_token: Option<String>,
    pub last_commit: Option<String>,
}

pub async fn fetch_bundle_config(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Option<BundleConfig>, AgentumError> {
    let row = sqlx::query(
        "SELECT policy_source, policy_bundle_url, policy_bundle_auth_token, \
                policy_bundle_last_commit \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    let Some(r) = row else {
        return Ok(None);
    };
    use sqlx::Row as _;
    let source: Option<String> = r.try_get("policy_source").unwrap_or(None);
    if source.as_deref() != Some("bundle") {
        return Ok(None);
    }
    let url: Option<String> = r
        .try_get("policy_bundle_url")
        .unwrap_or(None)
        .filter(|s: &String| !s.is_empty());
    let Some(url) = url else {
        return Ok(None);
    };
    let auth_token = r
        .try_get::<Option<String>, _>("policy_bundle_auth_token")
        .unwrap_or(None)
        .filter(|s| !s.is_empty());
    let last_commit = r
        .try_get::<Option<String>, _>("policy_bundle_last_commit")
        .unwrap_or(None)
        .filter(|s| !s.is_empty());
    Ok(Some(BundleConfig {
        url,
        auth_token,
        last_commit,
    }))
}

/// Record apply outcome on the tenant's row.  `commit_sha`
/// is written only on success (so the short-circuit check in the next
/// tick sees the new SHA); `error` is written only on failure.
pub async fn record_bundle_apply(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    outcome: BundleApplyOutcome<'_>,
) -> Result<(), AgentumError> {
    match outcome {
        BundleApplyOutcome::Success { commit_sha } => {
            sqlx::query(
                "UPDATE tenant_settings SET \
                     policy_bundle_last_commit = $1, \
                     policy_bundle_last_applied_at = CURRENT_TIMESTAMP, \
                     policy_bundle_last_error = NULL, \
                     updated_at = CURRENT_TIMESTAMP \
                 WHERE tenant_id = $2",
            )
            .bind(commit_sha)
            .bind(tenant_id)
            .execute(pool)
            .await
            .map_err(AgentumError::Database)?;
        }
        BundleApplyOutcome::Failure { error } => {
            sqlx::query(
                "UPDATE tenant_settings SET \
                     policy_bundle_last_error = $1, \
                     updated_at = CURRENT_TIMESTAMP \
                 WHERE tenant_id = $2",
            )
            .bind(error)
            .bind(tenant_id)
            .execute(pool)
            .await
            .map_err(AgentumError::Database)?;
        }
    }
    Ok(())
}

pub enum BundleApplyOutcome<'a> {
    Success { commit_sha: &'a str },
    Failure { error: &'a str },
}

/// Fetch only the outbound webhook configuration for a tenant. Returns
/// `(url, secret)` — both `None` means no webhook should fire. Keeps the
/// hot path on the proposal routes down to a single focused query instead
/// of re-using the wider `fetch_record`.
pub async fn fetch_webhook_config(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<(Option<String>, Option<String>), AgentumError> {
    let row = sqlx::query(
        "SELECT proposal_webhook_url, proposal_webhook_secret \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    let Some(r) = row else {
        return Ok((None, None));
    };
    use sqlx::Row as _;
    let url = r
        .try_get::<Option<String>, _>("proposal_webhook_url")
        .unwrap_or(None)
        .filter(|s| !s.is_empty());
    let secret = r
        .try_get::<Option<String>, _>("proposal_webhook_secret")
        .unwrap_or(None)
        .filter(|s| !s.is_empty());
    Ok((url, secret))
}

/// Validate a proposal-webhook URL submitted via PUT. Accepts only
/// `http` / `https`, rejects loopback and cloud-metadata IPs, enforces a
/// sane length cap. Mirrors the SSRF guards in `routes/policies.rs`
/// OpenAPI-import.
fn validate_webhook_url(url: &str) -> Result<(), ApiError> {
    if url.len() > MAX_URL_LEN {
        return Err(ApiError(AgentumError::Config(format!(
            "proposal_webhook_url exceeds maximum length of {MAX_URL_LEN} chars"
        ))));
    }
    let lower = url.to_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(ApiError(AgentumError::Config(
            "proposal_webhook_url must use http:// or https:// scheme".into(),
        )));
    }
    // Block obvious SSRF targets. A determined attacker can still resolve a
    // hostname to something private at call-time; the dispatcher doesn't
    // (yet) re-check, but at least reject the trivial cases at config time.
    //
    // Under `cfg(test)` we allow loopback so the wiremock-based integration
    // tests (which bind to 127.0.0.1) can exercise the full PUT → dispatch
    // pipeline.  Production builds never see this relaxation.
    let mut banned_hosts: Vec<&str> = vec!["://169.254.169.254", "://metadata.google.internal"];
    if !cfg!(test) {
        banned_hosts.extend_from_slice(&["://localhost", "://127.0.0.1", "://0.0.0.0", "://[::1]"]);
    }
    for banned in banned_hosts {
        if lower.contains(banned) {
            return Err(ApiError(AgentumError::Config(format!(
                "proposal_webhook_url host is not allowed ({banned} blocked to prevent SSRF)"
            ))));
        }
    }
    Ok(())
}

/// Authorise the caller against the target tenant.
///
/// - `SuperAdmin` may touch any tenant.
/// - `Admin` may only touch their own tenant.
/// - Agent-scoped API keys never read or write tenant-wide settings.
fn ensure_tenant_access(op: &OperatorIdentity, tenant_id: &str) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Admin)?;
    reject_scoped_key(op)?;
    if op.role.is_super_admin() {
        return Ok(());
    }
    if op.tenant_id != tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "tenant admin can only manage settings for own tenant ({}), not {}",
            op.tenant_id, tenant_id,
        ))));
    }
    Ok(())
}

/// [`ensure_tenant_access`] for mutation handlers: additionally refuses
/// `read_only` API keys (403).
fn ensure_tenant_write_access(op: &OperatorIdentity, tenant_id: &str) -> Result<(), ApiError> {
    ensure_tenant_access(op, tenant_id)?;
    reject_read_only_for_mutation(op)?;
    Ok(())
}

async fn ensure_tenant_exists(state: &Arc<AppState>, tenant_id: &str) -> Result<(), ApiError> {
    let count: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if count == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }
    Ok(())
}

// ─── F-39/F-40: enforcement/compliance-critical settings (risk-key the gate) ──

/// The non-secret enforcement/compliance-critical settings fields that must
/// ALWAYS route through the Revisions two-person gate regardless of scope
/// (F-39/F-40, owner-decided). A `Some` field is a requested change; a `None`
/// field is left untouched on apply. Carried verbatim in the revision's
/// `diff_payload` so the queued-apply replay re-executes the exact change —
/// every field here is non-secret (booleans / a profile name / retention JSON),
/// so it is safe to persist in the (non-secret) envelope.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct CriticalSettingsChange {
    /// `mcp_fence_enabled` — disables the MCP tool fence tenant-wide.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_fence_enabled: Option<bool>,
    /// Compliance profile name selection (e.g. `standard` / `hipaa`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compliance_profile: Option<String>,
    /// Compliance overrides JSON — carries audit-retention overrides
    /// (`retention_hot_days` / `retention_cold_days`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compliance_overrides: Option<serde_json::Value>,
    /// The two-person switch itself — flipping it OFF unilaterally is the
    /// canonical lever this gate exists to protect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_two_person: Option<bool>,
    /// GitOps policy source mode (`"api"` | `"bundle"`). Flipping a tenant to
    /// `bundle` redirects the entire Cedar policy source to an external tarball
    /// — strictly more dangerous than a single policy edit (F-57). The empty
    /// string represents an explicit clear (→ inherits `"api"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_source: Option<String>,
    /// HTTPS URL of the policy bundle tarball (F-57). Empty string clears.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_bundle_url: Option<String>,
    /// Bearer token for signed-URL bundle pulls (F-57). Empty string clears.
    ///
    /// SECRET. The revision `diff_payload` is readable by anyone holding
    /// `ProjectRevisionRead` (`GET /revisions/:id`, `/diff`, `/history`,
    /// canonical bytes), so the on-chain copy NEVER carries the value:
    /// [`redact_critical_change_secrets`] swaps it for an opaque
    /// `<redacted-secret:REF>` marker and the real value goes into the
    /// AES-GCM apply-draft (`revision_apply_drafts`). On replay,
    /// [`apply_critical_settings_change`] resolves the marker from that draft
    /// (fail-closed if it is missing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_bundle_auth_token: Option<String>,
    /// Proposal-required mode (F-57) — disabling it lets direct policy writes
    /// bypass the proposal webhook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_policy_proposal: Option<bool>,
    /// Scoped-admin allowance (F-57) — widens who can mint scoped operator keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_scoped_admin: Option<bool>,
    /// MCP observe-mode unauth fallthrough behavior (F-57) — controls what the
    /// gateway does with an unauthenticated MCP call in observe mode. The empty
    /// string represents an explicit clear.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_observe_unauth_behavior: Option<String>,
    /// Task D — single-operator low-risk shell self-approval switch. Turning
    /// it ON relaxes segregation of duties, so it is critical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_self_approve_low_risk_shell: Option<bool>,
}

impl CriticalSettingsChange {
    /// True when at least one critical field is being changed — i.e. the PUT
    /// must route through the two-person gate.
    pub fn touches_anything(&self) -> bool {
        self.mcp_fence_enabled.is_some()
            || self.compliance_profile.is_some()
            || self.compliance_overrides.is_some()
            || self.require_two_person.is_some()
            || self.policy_source.is_some()
            || self.policy_bundle_url.is_some()
            || self.policy_bundle_auth_token.is_some()
            || self.require_policy_proposal.is_some()
            || self.allow_scoped_admin.is_some()
            || self.mcp_observe_unauth_behavior.is_some()
            || self.allow_self_approve_low_risk_shell.is_some()
    }
}

/// Resolved (post-validation) next-vs-current view of every enforcement-critical
/// tenant setting, fed into [`CriticalSettingsChange::detect`]. Each `next` is
/// the value the PUT would land (already gated by whether the request touched
/// the field — when absent, `next == current` so no change is recorded). Pure
/// data so the bypass-closing detection (F-57 + NEW-R1) is unit-testable without
/// standing up an `AppState`.
#[derive(Debug, Default)]
pub(crate) struct ResolvedCriticalSettings {
    pub mcp_fence_enabled: ResolvedField<bool>,
    pub compliance_profile: ResolvedField<Option<String>>,
    pub compliance_overrides: ResolvedField<serde_json::Value>,
    pub require_two_person: ResolvedField<bool>,
    pub policy_source: ResolvedField<Option<String>>,
    pub policy_bundle_url: ResolvedField<Option<String>>,
    pub policy_bundle_auth_token: ResolvedField<Option<String>>,
    pub require_policy_proposal: ResolvedField<bool>,
    pub allow_scoped_admin: ResolvedField<bool>,
    pub mcp_observe_unauth_behavior: ResolvedField<Option<String>>,
    pub allow_self_approve_low_risk_shell: ResolvedField<bool>,
}

/// A single field's `(next, current)` pair. `touched` is true only when the PUT
/// actually carried the field; an untouched field never produces a change even
/// if `next == current` happens to differ from the default.
#[derive(Debug)]
pub(crate) struct ResolvedField<T> {
    pub touched: bool,
    pub next: T,
    pub current: T,
}

impl<T: Default> Default for ResolvedField<T> {
    fn default() -> Self {
        Self {
            touched: false,
            next: T::default(),
            current: T::default(),
        }
    }
}

impl CriticalSettingsChange {
    /// Build the always-queue change-set from a resolved next-vs-current view.
    /// A field is carried ONLY when the request touched it AND the resolved
    /// value actually differs from current — so a no-op PUT (or a PUT touching
    /// only cosmetic fields) yields an empty change (`touches_anything()` is
    /// false) and stays on the direct path. String fields encode an explicit
    /// clear as the empty string so [`apply_critical_settings_change`]'s
    /// `NULLIF($1, '')` re-clears the column on replay.
    pub(crate) fn detect(r: &ResolvedCriticalSettings) -> Self {
        let mut c = CriticalSettingsChange::default();
        if r.mcp_fence_enabled.touched && r.mcp_fence_enabled.next != r.mcp_fence_enabled.current {
            c.mcp_fence_enabled = Some(r.mcp_fence_enabled.next);
        }
        if r.compliance_profile.touched && r.compliance_profile.next != r.compliance_profile.current
        {
            c.compliance_profile = Some(r.compliance_profile.next.clone().unwrap_or_default());
        }
        if r.compliance_overrides.touched
            && r.compliance_overrides.next != r.compliance_overrides.current
        {
            c.compliance_overrides = Some(r.compliance_overrides.next.clone());
        }
        if r.require_two_person.touched && r.require_two_person.next != r.require_two_person.current
        {
            c.require_two_person = Some(r.require_two_person.next);
        }
        if r.policy_source.touched && r.policy_source.next != r.policy_source.current {
            c.policy_source = Some(r.policy_source.next.clone().unwrap_or_default());
        }
        if r.policy_bundle_url.touched && r.policy_bundle_url.next != r.policy_bundle_url.current {
            c.policy_bundle_url = Some(r.policy_bundle_url.next.clone().unwrap_or_default());
        }
        if r.policy_bundle_auth_token.touched
            && r.policy_bundle_auth_token.next != r.policy_bundle_auth_token.current
        {
            c.policy_bundle_auth_token =
                Some(r.policy_bundle_auth_token.next.clone().unwrap_or_default());
        }
        if r.require_policy_proposal.touched
            && r.require_policy_proposal.next != r.require_policy_proposal.current
        {
            c.require_policy_proposal = Some(r.require_policy_proposal.next);
        }
        if r.allow_scoped_admin.touched && r.allow_scoped_admin.next != r.allow_scoped_admin.current
        {
            c.allow_scoped_admin = Some(r.allow_scoped_admin.next);
        }
        if r.mcp_observe_unauth_behavior.touched
            && r.mcp_observe_unauth_behavior.next != r.mcp_observe_unauth_behavior.current
        {
            c.mcp_observe_unauth_behavior = Some(
                r.mcp_observe_unauth_behavior
                    .next
                    .clone()
                    .unwrap_or_default(),
            );
        }
        if r.allow_self_approve_low_risk_shell.touched
            && r.allow_self_approve_low_risk_shell.next
                != r.allow_self_approve_low_risk_shell.current
        {
            c.allow_self_approve_low_risk_shell = Some(r.allow_self_approve_low_risk_shell.next);
        }
        c
    }
}

/// Apply a queued-and-approved (or replayed) tenant-scope critical-settings
/// change via targeted single-column UPDATEs. Deliberately does NOT run the
/// full `tenant_settings` UPSERT — that path rewrites every column (including
/// the secret `proposal_webhook_secret` / `policy_bundle_auth_token`) and would
/// clobber unspecified fields. Each present field is its own idempotent SET, so
/// a re-apply of a live revision is a no-op. Ensures the row exists first so a
/// settings change on a tenant with no prior `tenant_settings` row lands.
pub async fn apply_critical_settings_change(
    state: &Arc<AppState>,
    tenant_id: &str,
    change: &CriticalSettingsChange,
) -> Result<(), AgentumError> {
    // Ensure the row exists (idempotent) so the targeted UPDATEs below have a
    // row to mutate even when the tenant was onboarded without a settings row.
    sqlx::query(
        "INSERT INTO tenant_settings (tenant_id, created_at, updated_at) \
         VALUES ($1, NOW(), NOW()) ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if let Some(v) = change.mcp_fence_enabled {
        sqlx::query(
            "UPDATE tenant_settings SET mcp_fence_enabled = $1, updated_at = NOW() \
             WHERE tenant_id = $2",
        )
        .bind(if v { 1_i32 } else { 0_i32 })
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(v) = change.allow_self_approve_low_risk_shell {
        // Task H2: every API write (agentless direct apply or an approved
        // two-person revision replay) records `operator` provenance.
        sqlx::query(
            "UPDATE tenant_settings SET allow_self_approve_low_risk_shell = $1, \
             allow_self_approve_low_risk_shell_source = 'operator', \
             updated_at = NOW() WHERE tenant_id = $2",
        )
        .bind(if v { 1_i32 } else { 0_i32 })
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(v) = change.require_two_person {
        sqlx::query(
            "UPDATE tenant_settings SET require_two_person = $1, updated_at = NOW() \
             WHERE tenant_id = $2",
        )
        .bind(if v { 1_i32 } else { 0_i32 })
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(profile) = &change.compliance_profile {
        sqlx::query(
            "UPDATE tenant_settings SET compliance_profile = NULLIF($1, ''), updated_at = NOW() \
             WHERE tenant_id = $2",
        )
        .bind(profile.trim())
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(overrides) = &change.compliance_overrides {
        let overrides_s = serde_json::to_string(overrides).unwrap_or_else(|_| "{}".to_string());
        sqlx::query(
            "UPDATE tenant_settings SET compliance_overrides = $1, updated_at = NOW() \
             WHERE tenant_id = $2",
        )
        .bind(&overrides_s)
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    // F-57 bypass-closing fields. String fields use NULLIF($1, '') so an empty
    // string in the carried change means "explicit clear" (the detector encodes
    // a clear as the empty string). Boolean fields are 1/0 smallints.
    if let Some(v) = change.require_policy_proposal {
        sqlx::query(
            "UPDATE tenant_settings SET require_policy_proposal = $1, updated_at = NOW() \
             WHERE tenant_id = $2",
        )
        .bind(if v { 1_i32 } else { 0_i32 })
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(v) = change.allow_scoped_admin {
        sqlx::query(
            "UPDATE tenant_settings SET allow_scoped_admin = $1, updated_at = NOW() \
             WHERE tenant_id = $2",
        )
        .bind(if v { 1_i32 } else { 0_i32 })
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(s) = &change.policy_source {
        sqlx::query(
            "UPDATE tenant_settings SET policy_source = NULLIF($1, ''), updated_at = NOW() \
             WHERE tenant_id = $2",
        )
        .bind(s.trim())
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(s) = &change.policy_bundle_url {
        sqlx::query(
            "UPDATE tenant_settings SET policy_bundle_url = NULLIF($1, ''), updated_at = NOW() \
             WHERE tenant_id = $2",
        )
        .bind(s.trim())
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(s) = &change.policy_bundle_auth_token {
        // A queued revision's on-chain payload carries only a redaction
        // marker; the real token lives in the encrypted apply-draft. Never
        // write the marker itself into the column.
        let token = match parse_redacted_secret_marker(s) {
            Some(secret_ref) => resolve_redacted_bundle_token(state, tenant_id, secret_ref).await?,
            None => s.trim().to_string(),
        };
        sqlx::query(
            "UPDATE tenant_settings SET policy_bundle_auth_token = NULLIF($1, ''), \
             updated_at = NOW() WHERE tenant_id = $2",
        )
        .bind(token.trim())
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }
    if let Some(s) = &change.mcp_observe_unauth_behavior {
        sqlx::query(
            "UPDATE tenant_settings SET mcp_observe_unauth_behavior = NULLIF($1, ''), \
             updated_at = NOW() WHERE tenant_id = $2",
        )
        .bind(s.trim())
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }

    // Rebuild the cached masking policy so subsequent audit emits pick up any
    // compliance change. Best-effort; mirrors the direct-path UPSERT handler.
    state
        .compliance_policies
        .invalidate_and_preload(tenant_id)
        .await;
    Ok(())
}

/// `diff_class` label the encrypted apply-draft rows for tenant critical
/// settings are stored under (matches `ProposedDiffClass::EnforcementCriticalSetting`).
const CRITICAL_SETTINGS_DRAFT_CLASS: &str = "EnforcementCriticalSetting";

const REDACTED_SECRET_PREFIX: &str = "<redacted-secret:";
const REDACTED_SECRET_SUFFIX: &str = ">";

/// Opaque marker put in a revision `diff_payload` in place of a secret. The
/// reference is random (never derived from the secret) so the payload leaks
/// nothing about the value — only that it changed.
fn redacted_secret_marker(secret_ref: &str) -> String {
    format!("{REDACTED_SECRET_PREFIX}{secret_ref}{REDACTED_SECRET_SUFFIX}")
}

/// `Some(ref)` when `s` is a [`redacted_secret_marker`].
pub(crate) fn parse_redacted_secret_marker(s: &str) -> Option<&str> {
    s.trim()
        .strip_prefix(REDACTED_SECRET_PREFIX)
        .and_then(|rest| rest.strip_suffix(REDACTED_SECRET_SUFFIX))
        .filter(|r| !r.is_empty())
}

/// A secret pulled out of a [`CriticalSettingsChange`] before it is written to
/// the (readable) revision payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RedactedSecret {
    pub secret_ref: String,
    pub value: String,
}

/// Split a change into the copy that may be stored in the revision
/// `diff_payload` (secrets replaced by markers) and the secret it carried.
/// An explicit clear (empty string) carries no secret and is kept as-is.
pub(crate) fn redact_critical_change_secrets(
    change: &CriticalSettingsChange,
) -> (CriticalSettingsChange, Option<RedactedSecret>) {
    let mut public = change.clone();
    match change.policy_bundle_auth_token.as_deref() {
        Some(token) if !token.trim().is_empty() => {
            let secret_ref = uuid::Uuid::new_v4().simple().to_string();
            public.policy_bundle_auth_token = Some(redacted_secret_marker(&secret_ref));
            (
                public,
                Some(RedactedSecret {
                    secret_ref,
                    value: token.to_string(),
                }),
            )
        }
        _ => (public, None),
    }
}

/// The revision `diff_payload` for a tenant-scope critical-settings change
/// (`{scope, tenant_id, change}`, the shape
/// `revisions::replay_enforcement_critical_setting` reads), with secrets
/// redacted, plus the secret that was pulled out (if any).
pub(crate) fn critical_settings_diff_payload(
    tenant_id: &str,
    change: &CriticalSettingsChange,
) -> (serde_json::Value, Option<RedactedSecret>) {
    let (public_change, redacted_secret) = redact_critical_change_secrets(change);
    (
        serde_json::json!({
            "scope": "tenant",
            "tenant_id": tenant_id,
            "change": public_change,
        }),
        redacted_secret,
    )
}

/// Encrypted apply-draft spec holding the redacted secret of a queued
/// tenant critical-settings revision.
fn critical_settings_draft_spec(tenant_id: &str, secret: &RedactedSecret) -> serde_json::Value {
    serde_json::json!({
        "scope": "tenant",
        "tenant_id": tenant_id,
        "secrets": {
            "policy_bundle_auth_token": {
                "ref": secret.secret_ref,
                "value": secret.value,
            }
        }
    })
}

/// Resolve a redacted `policy_bundle_auth_token` marker back to the real token
/// from this tenant's encrypted critical-settings apply-drafts. Fail-closed:
/// if no draft carries the reference the apply errors rather than writing the
/// marker (or nothing) into the column.
async fn resolve_redacted_bundle_token(
    state: &Arc<AppState>,
    tenant_id: &str,
    secret_ref: &str,
) -> Result<String, AgentumError> {
    let tenant_uuid = uuid::Uuid::parse_str(tenant_id)
        .map_err(|_| AgentumError::Config(format!("tenant_id `{tenant_id}` is not a UUID")))?;
    let revision_ids: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT revision_id FROM revision_apply_drafts \
         WHERE tenant_id = $1 AND diff_class = $2 ORDER BY created_at DESC",
    )
    .bind(tenant_uuid)
    .bind(CRITICAL_SETTINGS_DRAFT_CLASS)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;
    for revision_id in revision_ids {
        let spec = match crate::dao::revision_apply_draft::load_draft(
            &state.workspaces_pg_pool,
            state.registry.encryptor(),
            revision_id,
        )
        .await
        {
            Ok(Some(spec)) => spec,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(
                    %revision_id,
                    error = %e,
                    "critical-settings apply-draft unreadable; skipping"
                );
                continue;
            }
        };
        let entry = &spec["secrets"]["policy_bundle_auth_token"];
        if entry["ref"].as_str() == Some(secret_ref) {
            if let Some(value) = entry["value"].as_str() {
                return Ok(value.to_string());
            }
        }
    }
    Err(AgentumError::Config(
        "policy_bundle_auth_token for this revision is unavailable (its encrypted \
         apply-draft is missing); re-submit the tenant settings change"
            .into(),
    ))
}

/// Pick the tenant's earliest project-scoped agent as the revision carrier for
/// a tenant-scope critical-settings change. The `agent_revisions` table is
/// per-agent; tenant-scope changes still need a carrier agent + project to
/// thread the revision chain. Mirrors
/// `routes::addons::pick_tenant_representative_agent_for_addons`.
pub(crate) async fn pick_tenant_representative_agent(
    pool: &sqlx::PgPool,
    tenant_id: uuid::Uuid,
) -> Result<Option<(uuid::Uuid, uuid::Uuid)>, AgentumError> {
    let row: Option<(uuid::Uuid, uuid::Uuid)> = sqlx::query_as(
        "SELECT agent_id::uuid, project_id FROM agents \
          WHERE tenant_id = $1::text AND project_id IS NOT NULL \
          ORDER BY created_at ASC LIMIT 1",
    )
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(row)
}

/// Fast-path `ApplyStep` for a tenant-scope critical-settings change. The class
/// is always-queue (`fast_path_eligible` returns false), so this runs only when
/// the cascade-SOD threshold permits a self-approval; the queued path replays
/// the same `apply_critical_settings_change` via `replay_enforcement_critical_setting`.
struct CriticalSettingsApply {
    state: Arc<AppState>,
    tenant_id: String,
    change: CriticalSettingsChange,
}

#[async_trait::async_trait]
impl agentum_revisions::ApplyStep for CriticalSettingsApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        apply_critical_settings_change(&self.state, &self.tenant_id, &self.change).await
    }
}

/// Build the `ProposalInput` + `ApplyStep` for a tenant-scope critical-settings
/// change and route it through the Revisions orchestrator. Always-queue by
/// class; an at-or-above-threshold self-approval still applies on the fast
/// path (recorded as a signed revision), and the queued path replays the
/// change on approval.
///
/// Returns `Ok(None)` when the tenant has NO project-scoped agent to carry the
/// revision — the `agent_revisions` table is per-agent, so two-person review is
/// not yet expressible. An agentless tenant has no live enforcement surface to
/// protect, so the caller applies the change directly in that case (preserves
/// agentless onboarding / compliance setup). For any tenant with at least one
/// agent (the F-39/F-40 scenario) the change is gated.
async fn propose_critical_settings_change(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: &str,
    change: CriticalSettingsChange,
) -> Result<Option<agentum_revisions::ProposalOutcome>, AgentumError> {
    let tenant_uuid = uuid::Uuid::parse_str(tenant_id).map_err(|_| {
        AgentumError::Config(format!(
            "tenant_id `{tenant_id}` is not a UUID; revisions require a tenant-scoped key"
        ))
    })?;
    let Some((rep_agent, rep_project)) =
        pick_tenant_representative_agent(&state.workspaces_pg_pool, tenant_uuid).await?
    else {
        return Ok(None);
    };
    let pseudonyms_dao = Arc::new(
        agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao::new(
            state.workspaces_pg_pool.clone(),
            state.revisions_cipher.clone(),
        ),
    );
    let actor_pseudonym_id = crate::orchestrator_glue::resolve_actor_pseudonym(
        &pseudonyms_dao,
        tenant_uuid,
        &op.email,
        Some(&op.email),
        None,
    )
    .await?;

    // The diff_payload is readable by revision readers: carry secrets only as
    // redaction markers. The ApplyStep below keeps the real `change` for the
    // fast path; the secret is persisted in the encrypted apply-draft after
    // the proposal returns.
    let (diff_payload, redacted_secret) = critical_settings_diff_payload(tenant_id, &change);

    let input = agentum_revisions::ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: crate::orchestrator_glue::cascade_role_from_operator(&op.role),
        diff_class: agentum_revisions::ProposedDiffClass::EnforcementCriticalSetting,
        diff_payload,
        title: "Update enforcement-critical tenant settings".to_string(),
    };

    let apply_step = CriticalSettingsApply {
        state: state.clone(),
        tenant_id: tenant_id.to_string(),
        change,
    };

    let outcome = agentum_revisions::propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| AgentumError::Config(format!("revision proposal: {e}")))?;

    // Persist the redacted secret encrypted (AAD = revision_id) so any later
    // replay of this revision's payload — the queued (two-person) apply, where
    // the in-memory ApplyStep is long gone, or a re-apply of a live revision —
    // can resolve the marker in `apply_critical_settings_change`.
    if let Some(secret) = redacted_secret.as_ref() {
        let revision_id = match &outcome {
            agentum_revisions::ProposalOutcome::AppliedLive { revision_id }
            | agentum_revisions::ProposalOutcome::QueuedAwaitingApproval { revision_id } => {
                *revision_id
            }
        };
        crate::dao::revision_apply_draft::insert_draft(
            &state.workspaces_pg_pool,
            state.registry.encryptor(),
            tenant_uuid,
            revision_id,
            CRITICAL_SETTINGS_DRAFT_CLASS,
            &critical_settings_draft_spec(tenant_id, secret),
        )
        .await?;
    }
    Ok(Some(outcome))
}

// ─── Handlers ────────────────────────────────────────────────────────────────

/// `GET /admin/tenant-settings/:tenant_id` — return the current overrides
/// plus the resolved effective values.
#[utoipa::path(
    get,
    path = "/admin/tenant-settings/{tenant_id}",
    tag = "agents",
    params(("tenant_id" = String, Path, description = "Tenant id")),
    responses(
        (status = 200, description = "Tenant settings overrides + resolved effective values", body = TenantSettingsRecord),
    ),
)]
pub async fn get_tenant_settings(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<TenantSettingsRecord>, ApiError> {
    ensure_tenant_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    let rec = fetch_record(&state, &tenant_id).await?;
    Ok(Json(rec))
}

/// `PUT /admin/tenant-settings/:tenant_id` — upsert overrides.
///
/// Partial-update semantics: omit a field to leave it unchanged, pass `null`
/// to clear the override, pass `true`/`false` to set it.  Empty body is a
/// valid no-op (ensures the row exists with updated_at refreshed).
pub async fn upsert_tenant_settings(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(req): Json<UpsertTenantSettingsRequest>,
) -> Result<Response, ApiError> {
    ensure_tenant_write_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge). The
    // `ensure_tenant_access` check above already fences cross-tenant callers,
    // so the bridge resolves against `op.tenant_id` as defence in depth.
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // ── Tier feature gates: allow_policy_bundles + allow_compliance_profiles
    // Gates fire conditionally based on which fields the caller is trying to
    // change — there's no point gating compliance_profile when the body
    // doesn't touch it. Both gates run BEFORE we hydrate `current` so the
    // failure path returns 403 before any DB read overhead.
    {
        let limits = effective_limits(&state, &tenant_id).await?;
        let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &tenant_id)
            .await
            .unwrap_or_else(|_| "unknown".to_string());

        // GitOps policy bundles: only gate when caller is setting policy_source
        // to "bundle" (or providing a bundle URL). Clearing or staying on "api"
        // never trips this gate.
        let touching_bundle = match (&req.policy_source, &req.policy_bundle_url) {
            (Some(Some(src)), _) => src.trim() == "bundle",
            (_, Some(Some(url))) => !url.trim().is_empty(),
            _ => false,
        };
        if touching_bundle {
            let _ = crate::routes::quota::enforce_boolean_feature(
                &state,
                &tenant_id,
                &op.actor(),
                Some(&op.email),
                "allow_policy_bundles",
                limits.allow_policy_bundles,
                &tier_label,
            )
            .await?;
        }

        // Compliance profile selection: gate when caller is setting a
        // non-empty profile other than "standard" (the floor that every
        // tenant gets for free).
        let touching_compliance = match &req.compliance_profile {
            Some(Some(name)) => {
                let trimmed = name.trim();
                !trimmed.is_empty() && trimmed != "standard"
            }
            _ => false,
        };
        if touching_compliance {
            let _ = crate::routes::quota::enforce_boolean_feature(
                &state,
                &tenant_id,
                &op.actor(),
                Some(&op.email),
                "allow_compliance_profiles",
                limits.allow_compliance_profiles,
                &tier_label,
            )
            .await?;
        }
    }

    // Pre-hydrate current row so absent fields retain their current value when
    // we write the UPSERT below. Simpler than hand-rolling a conditional UPDATE
    // clause per column, and matches how other tenant-scoped routes reconcile
    // partial updates (see `routes/tenant_idp.rs`).
    let current = fetch_record(&state, &tenant_id).await?;
    // Pull the secret separately (fetch_record intentionally strips it before
    // returning so the API response never leaks it).
    let (_, current_secret) = fetch_webhook_config(&state.pool, &tenant_id)
        .await
        .map_err(ApiError)?;

    // F-39/F-40 + F-57: snapshot which genuinely NON-critical fields the request
    // mutates BEFORE the resolution matches below consume (move) them. Used by
    // the critical-settings gate to reject mixing a critical change with
    // non-critical edits in the same PUT (the queued replay re-runs only the
    // critical fields). As of F-57 the policy-source / bundle / scoped-admin /
    // proposal-required / observe-behavior fields are themselves CRITICAL and
    // therefore must NOT appear here — only the cosmetic / non-enforcement
    // fields (proposal webhook config, the reserved bundle ref) remain.
    let req_mixes_non_critical = req.proposal_webhook_url.is_some()
        || req.proposal_webhook_secret.is_some()
        || req.policy_bundle_ref.is_some();

    let allow_int: Option<i32> = match req.allow_scoped_admin {
        Some(Some(true)) => Some(1),
        Some(Some(false)) => Some(0),
        Some(None) => None, // explicit clear
        None => current.allow_scoped_admin.map(|b| if b { 1 } else { 0 }),
    };
    let require_int: Option<i32> = match req.require_policy_proposal {
        Some(Some(true)) => Some(1),
        Some(Some(false)) => Some(0),
        Some(None) => None, // explicit clear
        None => current
            .require_policy_proposal
            .map(|b| if b { 1 } else { 0 }),
    };
    let mcp_fence_int: Option<i32> = match req.mcp_fence_enabled {
        Some(Some(true)) => Some(1),
        Some(Some(false)) => Some(0),
        Some(None) => None, // explicit clear
        None => current.mcp_fence_enabled.map(|b| if b { 1 } else { 0 }),
    };
    let observe_behavior: Option<String> = match req.mcp_observe_unauth_behavior.as_ref() {
        Some(Some(s)) => {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                validate_mcp_observe_behavior(&trimmed)?;
                Some(trimmed)
            }
        }
        Some(None) => None, // explicit clear
        None => current.mcp_observe_unauth_behavior.clone(),
    };

    // Compliance profile resolution. Resolve (profile, overrides) for
    // both current and requested state before running
    // validation, so we can emit a meaningful `previous_profile` in the
    // activation audit event and skip the validate+invalidate when the
    // compliance fields didn't change.
    let current_profile_name: Option<String> = current.compliance_profile.clone();
    let next_profile_name: Option<String> = match req.compliance_profile.as_ref() {
        Some(Some(s)) => {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Some(None) => None,
        None => current_profile_name.clone(),
    };
    // Parse the next profile name against the catalog.
    let next_profile = match next_profile_name.as_deref() {
        Some(name) => {
            ComplianceProfile::from_str(name).map_err(|e| ApiError(AgentumError::Config(e)))?
        }
        None => ComplianceProfile::Standard,
    };

    let next_overrides_value: serde_json::Value = match req.compliance_overrides.as_ref() {
        Some(Some(v)) => v.clone(),
        Some(None) => serde_json::json!({}),
        None => current.compliance_overrides.clone(),
    };
    let next_overrides: ComplianceOverrides = serde_json::from_value(next_overrides_value.clone())
        .map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "compliance_overrides is not a valid ComplianceOverrides object: {e}"
            )))
        })?;

    // Enforce the tightening-only rule. Returns a typed violation so
    // SDK clients can render structured "X requires Y, got Z" errors
    // instead of free-form strings.
    validate_override(next_profile, &next_overrides).map_err(|v| {
        ApiError(AgentumError::Config(
            serde_json::to_string(&v).unwrap_or_else(|_| v.to_string()),
        ))
    })?;

    // ── F-39/F-40: RISK-KEY the two-person gate ──────────────────────────────
    //
    // Enforcement/compliance-critical tenant settings must ALWAYS route through
    // the Revisions two-person gate regardless of scope — the old gate was
    // scope-keyed (tenant settings applied DIRECTLY), so the highest-blast-
    // radius levers were the least gated. Detect a real change to one of the
    // critical fields and, if present, route the change through the orchestrator
    // (`EnforcementCriticalSetting`, always-queue) instead of the direct UPSERT.
    {
        // Resolve every critical field's (next, current) pair. String fields are
        // validated here (errors surface early; the direct-path block below
        // re-validates harmlessly on the agentless fall-through). `next == None`
        // for a cleared field, which the detector encodes as the empty string so
        // the replay's `NULLIF($1, '')` re-clears the column.
        let current_two_person = fetch_require_two_person(&state.pool, &tenant_id)
            .await
            .map_err(ApiError)?;
        let req_two_person_next: Option<bool> = match req.require_two_person {
            Some(Some(b)) => Some(b),
            Some(None) => None,
            None => current_two_person,
        };

        let current_policy_source = current.policy_source.clone();
        let next_policy_source: Option<String> = match req.policy_source.as_ref() {
            Some(Some(s)) => {
                let trimmed = s.trim().to_string();
                if trimmed.is_empty() {
                    None
                } else {
                    if !matches!(trimmed.as_str(), "api" | "bundle") {
                        return Err(ApiError(AgentumError::Config(format!(
                            "policy_source must be 'api' or 'bundle' (got '{trimmed}')"
                        ))));
                    }
                    Some(trimmed)
                }
            }
            Some(None) => None,
            None => current_policy_source.clone(),
        };

        let current_bundle_url = current.policy_bundle_url.clone();
        let next_bundle_url: Option<String> = match req.policy_bundle_url.as_ref() {
            Some(Some(s)) => {
                let trimmed = s.trim().to_string();
                if trimmed.is_empty() {
                    None
                } else {
                    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
                        return Err(ApiError(AgentumError::Config(
                            "policy_bundle_url must start with http(s)://".into(),
                        )));
                    }
                    if trimmed.len() > MAX_URL_LEN {
                        return Err(ApiError(AgentumError::Config(format!(
                            "policy_bundle_url exceeds maximum length of {MAX_URL_LEN} chars"
                        ))));
                    }
                    Some(trimmed)
                }
            }
            Some(None) => None,
            None => current_bundle_url.clone(),
        };

        let current_bundle_token = fetch_bundle_auth_token(&state.pool, &tenant_id)
            .await
            .map_err(ApiError)?;
        let next_bundle_token: Option<String> = match req.policy_bundle_auth_token.as_ref() {
            Some(Some(s)) => {
                if s.len() > MAX_SECRET_LEN {
                    return Err(ApiError(AgentumError::Config(format!(
                        "policy_bundle_auth_token exceeds maximum length of {MAX_SECRET_LEN} chars"
                    ))));
                }
                let trimmed = s.trim().to_string();
                // The redaction-marker shape is reserved for revision payloads;
                // accepting it as a literal token would make a replay try to
                // resolve it from the apply-draft store.
                if parse_redacted_secret_marker(&trimmed).is_some() {
                    return Err(ApiError(AgentumError::Config(
                        "policy_bundle_auth_token must not use the reserved \
                         `<redacted-secret:…>` form"
                            .into(),
                    )));
                }
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            Some(None) => None,
            None => current_bundle_token.clone(),
        };

        let current_require_proposal = current.require_policy_proposal;
        let next_require_proposal: Option<bool> = match req.require_policy_proposal {
            Some(Some(b)) => Some(b),
            Some(None) => None,
            None => current_require_proposal,
        };

        let current_allow_scoped = current.allow_scoped_admin;
        let next_allow_scoped: Option<bool> = match req.allow_scoped_admin {
            Some(Some(b)) => Some(b),
            Some(None) => None,
            None => current_allow_scoped,
        };

        let current_observe = current.mcp_observe_unauth_behavior.clone();
        let next_observe: Option<String> = match req.mcp_observe_unauth_behavior.as_ref() {
            Some(Some(s)) => {
                let trimmed = s.trim().to_string();
                if trimmed.is_empty() {
                    None
                } else {
                    validate_mcp_observe_behavior(&trimmed)?;
                    Some(trimmed)
                }
            }
            Some(None) => None,
            None => current_observe.clone(),
        };

        let resolved = ResolvedCriticalSettings {
            mcp_fence_enabled: ResolvedField {
                // Preserve the original F-39/F-40 semantics: only an EXPLICIT
                // set (`Some(Some(_))`) of the fence is carried; a clear
                // (`Some(None)`, → no override / legacy OFF) is intentionally
                // not routed through the gate (it weakens nothing the gate
                // already protects against). `touched` therefore excludes the
                // clear case.
                touched: matches!(req.mcp_fence_enabled, Some(Some(_))),
                next: mcp_fence_int.map(|v| v != 0).unwrap_or(false),
                current: current.mcp_fence_enabled.unwrap_or(false),
            },
            compliance_profile: ResolvedField {
                touched: req.compliance_profile.is_some(),
                next: next_profile_name.clone(),
                current: current_profile_name.clone(),
            },
            compliance_overrides: ResolvedField {
                touched: req.compliance_overrides.is_some(),
                next: next_overrides_value.clone(),
                current: current.compliance_overrides.clone(),
            },
            require_two_person: ResolvedField {
                touched: req.require_two_person.is_some(),
                next: req_two_person_next.unwrap_or(false),
                current: current_two_person.unwrap_or(false),
            },
            policy_source: ResolvedField {
                touched: req.policy_source.is_some(),
                next: next_policy_source.clone(),
                current: current_policy_source.clone(),
            },
            policy_bundle_url: ResolvedField {
                touched: req.policy_bundle_url.is_some(),
                next: next_bundle_url.clone(),
                current: current_bundle_url.clone(),
            },
            policy_bundle_auth_token: ResolvedField {
                touched: req.policy_bundle_auth_token.is_some(),
                next: next_bundle_token.clone(),
                current: current_bundle_token.clone(),
            },
            require_policy_proposal: ResolvedField {
                touched: req.require_policy_proposal.is_some(),
                next: next_require_proposal.unwrap_or(false),
                current: current_require_proposal.unwrap_or(false),
            },
            allow_scoped_admin: ResolvedField {
                touched: req.allow_scoped_admin.is_some(),
                next: next_allow_scoped.unwrap_or(false),
                current: current_allow_scoped.unwrap_or(false),
            },
            mcp_observe_unauth_behavior: ResolvedField {
                touched: req.mcp_observe_unauth_behavior.is_some(),
                next: next_observe.clone(),
                current: current_observe.clone(),
            },
            allow_self_approve_low_risk_shell: ResolvedField {
                touched: req.allow_self_approve_low_risk_shell.is_some(),
                next: matches!(req.allow_self_approve_low_risk_shell, Some(Some(true))),
                current: current.allow_self_approve_low_risk_shell,
            },
        };

        let critical = CriticalSettingsChange::detect(&resolved);

        if critical.touches_anything() {
            // Reject mixing a critical change with non-critical mutations in the
            // same PUT — the queued replay re-executes ONLY the critical fields
            // (it never touches secret columns), so a mixed request would
            // silently drop the non-critical edits. Ask the operator to submit
            // them separately.
            if req_mixes_non_critical {
                return Err(ApiError(AgentumError::Config(
                    "this PUT changes an enforcement-critical setting (mcp_fence_enabled / \
                     compliance_profile / audit retention), which requires two-person approval; \
                     submit the non-critical settings in a separate request"
                        .into(),
                )));
            }

            // `Some(_)` => routed through Revisions (applied-live self-approval
            // or queued for a distinct approver). Return the post-state record
            // either way — on the fast path the change already landed; on the
            // queued path the record reflects the (unchanged) current values
            // plus the now-pending revision. `None` => agentless tenant: no
            // carrier, no live enforcement surface — fall through to the direct
            // UPSERT below.
            let self_approve_change = critical.allow_self_approve_low_risk_shell;
            if let Some(outcome) =
                propose_critical_settings_change(&state, &op, &tenant_id, critical).await?
            {
                let rec = fetch_record(&state, &tenant_id).await?;
                // Surface the queued/applied revision id as a response header so
                // the console can reference the pending revision on the 202 (and
                // the applied-live 200) rather than guessing. The revision id is a
                // UUID, so its string form is always a valid header value.
                let (status, revision_id) = match outcome {
                    agentum_revisions::ProposalOutcome::AppliedLive { revision_id } => {
                        (StatusCode::OK, revision_id)
                    }
                    agentum_revisions::ProposalOutcome::QueuedAwaitingApproval { revision_id } => {
                        (StatusCode::ACCEPTED, revision_id)
                    }
                };
                return Ok((status, [revision_id_header(revision_id)?], Json(rec)).into_response());
            }
            // Agentless fall-through: the direct UPSERT below does not carry
            // the Task D switch, so apply it as its own targeted UPDATE (same
            // agentless semantics as every other critical field).
            if let Some(v) = self_approve_change {
                apply_critical_settings_change(
                    &state,
                    &tenant_id,
                    &CriticalSettingsChange {
                        allow_self_approve_low_risk_shell: Some(v),
                        ..CriticalSettingsChange::default()
                    },
                )
                .await
                .map_err(ApiError)?;
            }
        }
    }

    // Resolve webhook fields with the same triple-state semantics as the
    // booleans above. Also trim whitespace so a paste with a trailing newline
    // doesn't silently break delivery.
    let webhook_url: Option<String> = match req.proposal_webhook_url {
        Some(Some(s)) => {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                validate_webhook_url(&trimmed)?;
                Some(trimmed)
            }
        }
        Some(None) => None,
        None => current.proposal_webhook_url.clone(),
    };
    let webhook_secret: Option<String> = match req.proposal_webhook_secret {
        Some(Some(s)) => {
            if s.len() > MAX_SECRET_LEN {
                return Err(ApiError(AgentumError::Config(format!(
                    "proposal_webhook_secret exceeds maximum length of {MAX_SECRET_LEN} chars"
                ))));
            }
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Some(None) => None,
        None => current_secret,
    };

    // Bundle-mode fields.  Same triple-state semantics.
    let policy_source_next: Option<String> = match req.policy_source {
        Some(Some(s)) => {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                if !matches!(trimmed.as_str(), "api" | "bundle") {
                    return Err(ApiError(AgentumError::Config(format!(
                        "policy_source must be 'api' or 'bundle' (got '{trimmed}')"
                    ))));
                }
                Some(trimmed)
            }
        }
        Some(None) => None,
        None => current.policy_source.clone(),
    };
    let bundle_url_next: Option<String> = match req.policy_bundle_url {
        Some(Some(s)) => {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
                    return Err(ApiError(AgentumError::Config(
                        "policy_bundle_url must start with http(s)://".into(),
                    )));
                }
                if trimmed.len() > MAX_URL_LEN {
                    return Err(ApiError(AgentumError::Config(format!(
                        "policy_bundle_url exceeds maximum length of {MAX_URL_LEN} chars"
                    ))));
                }
                Some(trimmed)
            }
        }
        Some(None) => None,
        None => current.policy_bundle_url.clone(),
    };
    let bundle_ref_next: Option<String> = match req.policy_bundle_ref {
        Some(Some(s)) => {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Some(None) => None,
        None => current.policy_bundle_ref.clone(),
    };
    // Auth token: re-fetch the current stored value when absent (so a PUT
    // that doesn't touch the token field preserves it).  Surfaced to the
    // caller only as `has_policy_bundle_auth_token: bool`.
    let current_token_stored = fetch_bundle_auth_token(&state.pool, &tenant_id)
        .await
        .map_err(ApiError)?;
    let bundle_token_next: Option<String> = match req.policy_bundle_auth_token {
        Some(Some(s)) => {
            if s.len() > MAX_SECRET_LEN {
                return Err(ApiError(AgentumError::Config(format!(
                    "policy_bundle_auth_token exceeds maximum length of {MAX_SECRET_LEN} chars"
                ))));
            }
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Some(None) => None,
        None => current_token_stored,
    };
    // Enforce that bundle mode requires a URL — the sync worker would fail
    // repeatedly on a misconfigured tenant and spam the audit feed.
    if policy_source_next.as_deref() == Some("bundle")
        && bundle_url_next
            .as_deref()
            .map(|s| s.trim())
            .unwrap_or("")
            .is_empty()
    {
        return Err(ApiError(AgentumError::Config(
            "policy_source='bundle' requires policy_bundle_url to be set in the same PUT".into(),
        )));
    }

    let now = Utc::now().to_rfc3339();
    let url_s = webhook_url.as_deref().unwrap_or("");
    let secret_s = webhook_secret.as_deref().unwrap_or("");
    let observe_s = observe_behavior.as_deref().unwrap_or("");
    let profile_s = next_profile_name.as_deref().unwrap_or("");
    let overrides_s =
        serde_json::to_string(&next_overrides_value).unwrap_or_else(|_| "{}".to_string());
    let policy_source_s = policy_source_next.as_deref().unwrap_or("");
    let bundle_url_s = bundle_url_next.as_deref().unwrap_or("");
    let bundle_ref_s = bundle_ref_next.as_deref().unwrap_or("");
    let bundle_token_s = bundle_token_next.as_deref().unwrap_or("");
    // sqlx::Any can't bind a string to TIMESTAMPTZ on PG — use explicit CAST,
    // matching the pattern in `admin_keys.rs` / `policy_proposals.rs`. Without
    // this, every PUT on real PG returns 500 with PG error 42804
    // "column created_at is of type timestamp with time zone but expression is
    // of type text". (Test DDL uses TEXT columns so this was latent.)
    sqlx::query(
        "INSERT INTO tenant_settings \
             (tenant_id, allow_scoped_admin, require_policy_proposal, \
              proposal_webhook_url, proposal_webhook_secret, \
              mcp_observe_unauth_behavior, \
              compliance_profile, compliance_overrides, \
              policy_source, policy_bundle_url, policy_bundle_ref, \
              policy_bundle_auth_token, mcp_fence_enabled, \
              created_at, updated_at) \
         VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''), \
                 NULLIF($7, ''), $8, \
                 NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''), \
                 NULLIF($12, ''), $13, \
                 CAST($14 AS TIMESTAMPTZ), CAST($14 AS TIMESTAMPTZ)) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             allow_scoped_admin = EXCLUDED.allow_scoped_admin, \
             require_policy_proposal = EXCLUDED.require_policy_proposal, \
             proposal_webhook_url = EXCLUDED.proposal_webhook_url, \
             proposal_webhook_secret = EXCLUDED.proposal_webhook_secret, \
             mcp_observe_unauth_behavior = EXCLUDED.mcp_observe_unauth_behavior, \
             compliance_profile = EXCLUDED.compliance_profile, \
             compliance_overrides = EXCLUDED.compliance_overrides, \
             policy_source = EXCLUDED.policy_source, \
             policy_bundle_url = EXCLUDED.policy_bundle_url, \
             policy_bundle_ref = EXCLUDED.policy_bundle_ref, \
             policy_bundle_auth_token = EXCLUDED.policy_bundle_auth_token, \
             mcp_fence_enabled = EXCLUDED.mcp_fence_enabled, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(&tenant_id)
    .bind(allow_int)
    .bind(require_int)
    .bind(url_s)
    .bind(secret_s)
    .bind(observe_s)
    .bind(profile_s)
    .bind(&overrides_s)
    .bind(policy_source_s)
    .bind(bundle_url_s)
    .bind(bundle_ref_s)
    .bind(bundle_token_s)
    .bind(mcp_fence_int)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // Refresh the cached masking policy for this tenant *after* the
    // UPSERT commits so subsequent audit emits pick up the new floor.
    // Best-effort; a DB error here is already surfaced by the SELECT
    // above.
    state
        .compliance_policies
        .invalidate_and_preload(&tenant_id)
        .await;

    // Detect whether compliance posture actually changed, so we only
    // emit `compliance_profile_activated` on real changes (not every
    // unrelated PUT).
    let compliance_changed = current_profile_name != next_profile_name
        || current.compliance_overrides != next_overrides_value;
    if compliance_changed {
        let detail = serde_json::json!({
            "previous_profile": current_profile_name,
            "new_profile": next_profile_name,
            "overrides": next_overrides_value,
        });
        let mut event = AuditEvent {
            event_type: AuditEventType::ComplianceProfileActivated,
            tenant_id: tenant_id.clone(),
            actor: format!("op:{}", op.email),
            tool: "compliance_profile_activated".into(),
            resource: tenant_id.clone(),
            resource_id: Some(tenant_id.clone()),
            user_email: Some(op.email.clone()),
            user_trust: Some("verified".into()),
            risk_score: 0.3,
            outcome: "success".into(),
            detail,
            ..Default::default()
        };
        event = event.with_default_sensitivity();
        state.audit_emitter.emit(event).await;
    }

    // AuditLoggingConfigChanged: detect changes to
    // audit-specific override keys (retention_hot_days, retention_cold_days,
    // masking_policy, required_fields).  These are the fields an attacker
    // would manipulate to weaken the audit trail.  Fire separately from
    // ComplianceProfileActivated so SIEM/anomaly rules can distinguish
    // a full profile change from a targeted audit-config tweak.
    // PCI-DSS 10.3.2 / GDPR Art.32 / MITRE ATT&CK T1562.008.
    let audit_keys = [
        "retention_hot_days",
        "retention_cold_days",
        "masking_policy",
        "required_fields",
    ];
    let old_obj = current.compliance_overrides.as_object();
    let new_obj = next_overrides_value.as_object();
    let changed_audit_keys: Vec<&str> = audit_keys
        .iter()
        .filter(|&&k| {
            let old_v = old_obj.and_then(|m| m.get(k));
            let new_v = new_obj.and_then(|m| m.get(k));
            old_v != new_v
        })
        .copied()
        .collect();
    if !changed_audit_keys.is_empty() {
        let old_vals: serde_json::Value = changed_audit_keys
            .iter()
            .filter_map(|&k| {
                old_obj
                    .and_then(|m| m.get(k))
                    .map(|v| (k.to_string(), v.clone()))
            })
            .collect::<serde_json::Map<_, _>>()
            .into();
        let new_vals: serde_json::Value = changed_audit_keys
            .iter()
            .filter_map(|&k| {
                new_obj
                    .and_then(|m| m.get(k))
                    .map(|v| (k.to_string(), v.clone()))
            })
            .collect::<serde_json::Map<_, _>>()
            .into();
        let mut audit_ev = AuditEvent {
            event_type: AuditEventType::AuditLoggingConfigChanged,
            tenant_id: tenant_id.clone(),
            actor: format!("op:{}", op.email),
            tool: "tenant_settings.put".into(),
            resource: "audit_config".into(),
            resource_id: Some(tenant_id.clone()),
            user_email: Some(op.email.clone()),
            user_trust: Some("verified".into()),
            outcome: "success".into(),
            risk_score: 0.8,
            detail: serde_json::json!({
                "changed_keys": changed_audit_keys,
                "old_values": old_vals,
                "new_values": new_vals,
                "changed_by": op.email,
            }),
            ..Default::default()
        };
        audit_ev = audit_ev.with_default_sensitivity();
        state.audit_emitter.emit(audit_ev).await;
    }

    let rec = fetch_record(&state, &tenant_id).await?;
    Ok((StatusCode::OK, Json(rec)).into_response())
}

// ─── End-user tier vocabulary (P2, SUC-B2B2B-TIER-REWORK) ───────────────────

/// GET/PUT body + response for the per-tenant end-user tier vocabulary.
#[derive(Debug, Serialize, Deserialize)]
pub struct UserTierVocabBody {
    pub user_tier_vocab: Vec<String>,
}

/// `GET /tenants/:tenant_id/user-tiers` — return the effective end-user tier
/// vocabulary (the tenant override if set, else the Lupid default). Operator
/// read; same tenant-scope fence as the sibling tenant-settings handlers.
pub async fn get_user_tiers(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<UserTierVocabBody>, ApiError> {
    ensure_tenant_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    let user_tier_vocab = effective_user_tier_vocab(&state.pool, &tenant_id).await;
    Ok(Json(UserTierVocabBody { user_tier_vocab }))
}

/// `PUT /tenants/:tenant_id/user-tiers` — set the per-tenant end-user tier
/// vocabulary. Operator write, gated by the same mutation guard the sibling
/// `PUT` handlers use (`require_tenant_action(TenantSettingsWrite)` + Admin
/// role). Validates a non-empty array of non-empty, trimmed, unique strings;
/// persists as JSON-array TEXT via upsert.
pub async fn put_user_tiers(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(req): Json<UserTierVocabBody>,
) -> Result<(StatusCode, Json<UserTierVocabBody>), ApiError> {
    ensure_tenant_write_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    // Same mutation gate as `upsert_tenant_settings` (B3-P4): tenant
    // settings-write action gate with the OperatorRole bridge.
    // `ensure_tenant_access` above already fences cross-tenant callers.
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    let vocab = validate_user_tier_vocab(req.user_tier_vocab)?;
    let vocab_json = serde_json::to_string(&vocab).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "failed to serialize user_tier_vocab: {e}"
        )))
    })?;

    let now = Utc::now().to_rfc3339();
    // Mirror the CAST(... AS TIMESTAMPTZ) pattern from `upsert_tenant_settings`
    // so PG doesn't reject the TEXT timestamp binds (test DDL uses TEXT, so the
    // CAST is a no-op there but required on real PG).
    sqlx::query(
        "INSERT INTO tenant_settings (tenant_id, user_tier_vocab, created_at, updated_at) \
         VALUES ($1, $2, CAST($3 AS TIMESTAMPTZ), CAST($3 AS TIMESTAMPTZ)) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             user_tier_vocab = EXCLUDED.user_tier_vocab, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(&tenant_id)
    .bind(&vocab_json)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok((
        StatusCode::OK,
        Json(UserTierVocabBody {
            user_tier_vocab: vocab,
        }),
    ))
}

/// Validate a caller-submitted tier vocabulary: non-empty array of non-empty,
/// trimmed, unique strings. Returns the trimmed/normalized vocabulary on
/// success, or a 400-mapping `ApiError` otherwise.
fn validate_user_tier_vocab(input: Vec<String>) -> Result<Vec<String>, ApiError> {
    if input.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "user_tier_vocab must be a non-empty array".into(),
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(input.len());
    for raw in input {
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(ApiError(AgentumError::Config(
                "user_tier_vocab entries must be non-empty strings".into(),
            )));
        }
        if !seen.insert(trimmed.clone()) {
            return Err(ApiError(AgentumError::Config(format!(
                "user_tier_vocab entries must be unique (duplicate: '{trimmed}')"
            ))));
        }
        out.push(trimmed);
    }
    Ok(out)
}

// ─── Capture-control toggles (eP0c, ENGINE-TELEMETRY-REWORK) ────────────────

/// GET/PUT body + response for the per-tenant operator capture-control toggles.
///
/// `prompt_capture_mode` is the audit-floor capture level for REQUEST prompts
/// (`"redacted"` | `"raw"` — never `"none"`, the masked-request floor is
/// always-on). `behavior_analytics` is the opt-in that enables the richer
/// governed-turn dataset (eP1 consumes it).
#[derive(Debug, Serialize, Deserialize)]
pub struct PromptCaptureBody {
    pub prompt_capture_mode: String,
    pub behavior_analytics: bool,
    /// eP0e: per-tenant prompt-capture sampling fraction in `[0.0, 1.0]`.
    /// `1.0` = capture all (default). `#[serde(default)]` so an older client
    /// PUT-ing only the eP0c fields keeps capture-all rather than zeroing it.
    #[serde(default = "default_sample_rate_body")]
    pub prompt_capture_sample_rate: f64,
}

/// `serde(default)` for [`PromptCaptureBody::prompt_capture_sample_rate`]:
/// capture-all (`1.0`) when a client omits the field (eP0e).
fn default_sample_rate_body() -> f64 {
    1.0
}

/// `GET /tenants/:tenant_id/prompt-capture` — return the effective operator
/// capture-control toggles. The `prompt_capture_mode` is tier-gated +
/// floor-clamped (so a free-tier tenant who stored `raw` reads `redacted`).
/// Operator read; same tenant-scope fence as the sibling settings handlers.
pub async fn get_prompt_capture(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<PromptCaptureBody>, ApiError> {
    ensure_tenant_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    let mode = effective_prompt_capture_mode(&state, &tenant_id).await?;
    let behavior_analytics = effective_behavior_analytics(&state, &tenant_id).await?;
    let prompt_capture_sample_rate =
        effective_prompt_capture_sample_rate(&state, &tenant_id).await?;
    Ok(Json(PromptCaptureBody {
        prompt_capture_mode: mode.as_str().to_string(),
        behavior_analytics,
        prompt_capture_sample_rate,
    }))
}

/// `PUT /tenants/:tenant_id/prompt-capture` — set the operator capture-control
/// toggles. Operator write, gated by the same `TenantSettingsWrite` +
/// Admin-role mutation guard the sibling `PUT` handlers use.
///
/// Validates `prompt_capture_mode ∈ {redacted, raw}` — `none` is REJECTED (the
/// masked-request floor is always-on; owner decision 2026-06-19). Tier-gating
/// of `raw`→`redacted` happens at read/bundle-build time, not here, so an
/// operator can pre-set `raw` before upgrading to enterprise. Stores the mode
/// as TEXT and the analytics opt-in as a 0/1 SMALLINT (AnyPool-safe).
pub async fn put_prompt_capture(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(req): Json<PromptCaptureBody>,
) -> Result<(StatusCode, Json<PromptCaptureBody>), ApiError> {
    ensure_tenant_write_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // Validate the mode: only `redacted` / `raw` are accepted. `none` (and any
    // other value) is rejected — the request-prompt floor cannot be disabled.
    let mode = validate_prompt_capture_mode(&req.prompt_capture_mode)?;
    let analytics_int: i32 = if req.behavior_analytics { 1 } else { 0 };
    // eP0e: validate the sampling fraction must be a finite number in [0.0,1.0].
    // Stored as TEXT (AnyPool-safe) — clamp/parse on read.
    let sample_rate = validate_sample_rate(req.prompt_capture_sample_rate)?;
    let sample_rate_str = sample_rate.to_string();

    let now = Utc::now().to_rfc3339();
    // Mirror the CAST(... AS TIMESTAMPTZ) pattern from the sibling upserts so PG
    // accepts the TEXT timestamp binds (test DDL uses TEXT → CAST is a no-op).
    sqlx::query(
        "INSERT INTO tenant_settings \
             (tenant_id, prompt_capture_mode, behavior_analytics, prompt_capture_sample_rate, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, CAST($5 AS TIMESTAMPTZ), CAST($5 AS TIMESTAMPTZ)) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             prompt_capture_mode = EXCLUDED.prompt_capture_mode, \
             behavior_analytics = EXCLUDED.behavior_analytics, \
             prompt_capture_sample_rate = EXCLUDED.prompt_capture_sample_rate, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(&tenant_id)
    .bind(&mode)
    .bind(analytics_int)
    .bind(&sample_rate_str)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok((
        StatusCode::OK,
        Json(PromptCaptureBody {
            prompt_capture_mode: mode,
            behavior_analytics: req.behavior_analytics,
            prompt_capture_sample_rate: sample_rate,
        }),
    ))
}

/// Validate a caller-submitted `prompt_capture_mode` (eP0c). Only `redacted`
/// and `raw` are accepted; `none` (and any other value) is REJECTED because the
/// masked-request floor is always-on (owner decision 2026-06-19). Returns the
/// trimmed/lowercased mode on success, or a 400-mapping `ApiError` otherwise.
fn validate_prompt_capture_mode(input: &str) -> Result<String, ApiError> {
    let mode = input.trim().to_ascii_lowercase();
    if mode != "redacted" && mode != "raw" {
        return Err(ApiError(AgentumError::Config(format!(
            "prompt_capture_mode must be one of 'redacted', 'raw' \
             ('none' is not allowed — the masked-request floor is always-on; got '{input}')"
        ))));
    }
    Ok(mode)
}

/// Validate a caller-submitted `prompt_capture_sample_rate` (eP0e). Must be a
/// finite number in `[0.0, 1.0]`; anything else (NaN, infinite, out-of-range)
/// is REJECTED with a 400-mapping `ApiError`. Returns the rate on success.
fn validate_sample_rate(rate: f64) -> Result<f64, ApiError> {
    if !rate.is_finite() || !(0.0..=1.0).contains(&rate) {
        return Err(ApiError(AgentumError::Config(format!(
            "prompt_capture_sample_rate must be a number in [0.0, 1.0] (got {rate})"
        ))));
    }
    Ok(rate)
}

// ─── Webhook test-fire + DLQ management ─────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct WebhookTestResponse {
    pub dispatched: bool,
    pub url: String,
    /// Whether the payload was signed (i.e. a secret was configured).
    pub signed: bool,
}

/// `POST /admin/tenant-settings/:tenant_id/webhook-test` — fire a synthetic
/// `policy_proposed` delivery against the tenant's configured URL. The call
/// returns immediately with `dispatched: true` when a URL is configured;
/// actual delivery outcome is visible via the audit feed + DLQ.
pub async fn test_proposal_webhook(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<WebhookTestResponse>, ApiError> {
    ensure_tenant_write_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    let (url, secret) = fetch_webhook_config(&state.pool, &tenant_id)
        .await
        .map_err(ApiError)?;
    let Some(url) = url else {
        return Err(ApiError(AgentumError::Config(
            "no proposal_webhook_url is configured for this tenant".into(),
        )));
    };
    let signed = secret.is_some();

    let payload = ProposalWebhookPayload {
        event_type: EVENT_PROPOSED.to_string(),
        tenant_id: tenant_id.clone(),
        proposal_id: format!("test-{}", Utc::now().timestamp()),
        agent_id: String::new(),
        proposed_by: op.email.clone(),
        status: "pending".into(),
        reviewed_by: None,
        author_mode: "manual".into(),
        note: Some("test_proposal_webhook: synthetic delivery from dashboard".into()),
        ts: Utc::now().to_rfc3339(),
    };
    state
        .proposal_webhooks
        .dispatch(url.clone(), secret, payload);

    Ok(Json(WebhookTestResponse {
        dispatched: true,
        url,
        signed,
    }))
}

/// `GET /admin/tenant-settings/:tenant_id/webhook-dlq` — list failed
/// deliveries waiting in the per-tenant DLQ. Entries live in-memory and
/// vanish across restarts (acceptable for MVP visibility; richer durable
/// storage is a future-sprint feature).
pub async fn list_webhook_dlq(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_tenant_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    let entries = state.proposal_webhooks.dlq_snapshot(&tenant_id);
    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id,
        "count": entries.len(),
        "entries": entries,
    })))
}

/// `DELETE /admin/tenant-settings/:tenant_id/webhook-dlq` — drain all
/// entries in the DLQ. The returned snapshot is the set that was drained.
pub async fn clear_webhook_dlq(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_tenant_write_access(&op, &tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;
    let drained = state.proposal_webhooks.drain_dlq(&tenant_id);
    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id,
        "drained": drained.len(),
        "entries": drained,
    })))
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(
            "/admin/tenant-settings/:tenant_id",
            get(get_tenant_settings).put(upsert_tenant_settings),
        )
        .route(
            "/admin/tenant-settings/:tenant_id/webhook-test",
            post(test_proposal_webhook),
        )
        .route(
            "/admin/tenant-settings/:tenant_id/webhook-dlq",
            get(list_webhook_dlq).delete(clear_webhook_dlq),
        )
        // P2 (SUC-B2B2B-TIER-REWORK): per-tenant end-user tier vocabulary.
        // Operator-gated with the same tenant-scope fence + TenantSettingsWrite
        // mutation guard the sibling settings handlers use.
        .route(
            "/tenants/:tenant_id/user-tiers",
            get(get_user_tiers).put(put_user_tiers),
        )
        // eP0c (ENGINE-TELEMETRY-REWORK): operator capture-control toggles
        // (prompt_capture_mode + behavior_analytics). Same tenant-scope fence +
        // TenantSettingsWrite mutation guard as the sibling settings handlers.
        .route(
            "/tenants/:tenant_id/prompt-capture",
            get(get_prompt_capture).put(put_prompt_capture),
        )
}

// ─── Unit tests (pure helpers) ───────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::OperatorRole;

    // F-39/F-40: the critical-settings detector + envelope round-trip.
    #[test]
    fn critical_settings_change_touches_anything() {
        assert!(!CriticalSettingsChange::default().touches_anything());
        assert!(CriticalSettingsChange {
            mcp_fence_enabled: Some(false),
            ..Default::default()
        }
        .touches_anything());
        assert!(CriticalSettingsChange {
            compliance_profile: Some("hipaa".into()),
            ..Default::default()
        }
        .touches_anything());
        assert!(CriticalSettingsChange {
            require_two_person: Some(false),
            ..Default::default()
        }
        .touches_anything());
        assert!(CriticalSettingsChange {
            compliance_overrides: Some(serde_json::json!({"retention_hot_days": 1})),
            ..Default::default()
        }
        .touches_anything());
    }

    // F-57: every bypass field must now classify as enforcement-critical so a
    // change to it routes through the always-queue two-person gate rather than
    // the direct UPSERT. NEW-R1: require_two_person too.
    #[test]
    fn f57_bypass_fields_classify_as_critical() {
        // policy_source: api → bundle (the proven F-57 attack lever).
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            policy_source: ResolvedField {
                touched: true,
                next: Some("bundle".into()),
                current: None,
            },
            ..Default::default()
        });
        assert!(
            c.touches_anything(),
            "policy_source change must be critical"
        );
        assert_eq!(c.policy_source.as_deref(), Some("bundle"));

        // policy_bundle_url set.
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            policy_bundle_url: ResolvedField {
                touched: true,
                next: Some("https://attacker.invalid/b.tgz".into()),
                current: None,
            },
            ..Default::default()
        });
        assert!(c.touches_anything());
        assert_eq!(
            c.policy_bundle_url.as_deref(),
            Some("https://attacker.invalid/b.tgz")
        );

        // policy_bundle_auth_token set.
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            policy_bundle_auth_token: ResolvedField {
                touched: true,
                next: Some("tok".into()),
                current: None,
            },
            ..Default::default()
        });
        assert!(c.touches_anything());
        assert_eq!(c.policy_bundle_auth_token.as_deref(), Some("tok"));

        // require_policy_proposal off.
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            require_policy_proposal: ResolvedField {
                touched: true,
                next: false,
                current: true,
            },
            ..Default::default()
        });
        assert!(c.touches_anything());
        assert_eq!(c.require_policy_proposal, Some(false));

        // allow_scoped_admin on.
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            allow_scoped_admin: ResolvedField {
                touched: true,
                next: true,
                current: false,
            },
            ..Default::default()
        });
        assert!(c.touches_anything());
        assert_eq!(c.allow_scoped_admin, Some(true));

        // mcp_observe_unauth_behavior change.
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            mcp_observe_unauth_behavior: ResolvedField {
                touched: true,
                next: Some("return_401".into()),
                current: None,
            },
            ..Default::default()
        });
        assert!(c.touches_anything());
        assert_eq!(c.mcp_observe_unauth_behavior.as_deref(), Some("return_401"));

        // NEW-R1: require_two_person flip off (the canonical lever).
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            require_two_person: ResolvedField {
                touched: true,
                next: false,
                current: true,
            },
            ..Default::default()
        });
        assert!(c.touches_anything());
        assert_eq!(c.require_two_person, Some(false));
    }

    // A clear of a critical string field is itself a posture change and must
    // queue, encoded as the empty string so the replay's NULLIF re-clears it.
    #[test]
    fn f57_clear_of_critical_field_queues_as_empty_string() {
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            policy_source: ResolvedField {
                touched: true,
                next: None, // explicit clear
                current: Some("bundle".into()),
            },
            ..Default::default()
        });
        assert!(c.touches_anything());
        assert_eq!(c.policy_source.as_deref(), Some(""));
    }

    // Cosmetic / no-op changes must NOT route through the gate. An untouched
    // field never produces a change; a touched-but-identical field is a no-op.
    #[test]
    fn detect_ignores_untouched_and_noop_fields() {
        // Nothing touched.
        assert!(
            !CriticalSettingsChange::detect(&ResolvedCriticalSettings::default())
                .touches_anything()
        );

        // Touched but unchanged (idempotent PUT) → no critical change.
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            policy_source: ResolvedField {
                touched: true,
                next: Some("api".into()),
                current: Some("api".into()),
            },
            require_two_person: ResolvedField {
                touched: true,
                next: true,
                current: true,
            },
            ..Default::default()
        });
        assert!(
            !c.touches_anything(),
            "no-op PUT must stay on the direct path"
        );
    }

    /// Task D: turning the low-risk self-approval switch ON (or OFF) is an
    /// enforcement-critical change — it must route through the two-person gate.
    #[test]
    fn self_approval_switch_is_critical() {
        let c = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            allow_self_approve_low_risk_shell: ResolvedField {
                touched: true,
                next: true,
                current: false,
            },
            ..Default::default()
        });
        assert!(c.touches_anything());
        assert_eq!(c.allow_self_approve_low_risk_shell, Some(true));
        let unchanged = CriticalSettingsChange::detect(&ResolvedCriticalSettings {
            allow_self_approve_low_risk_shell: ResolvedField {
                touched: true,
                next: true,
                current: true,
            },
            ..Default::default()
        });
        assert!(!unchanged.touches_anything());
    }

    // The diff_payload `change` block must round-trip so the queued-apply
    // replay reconstructs the exact (non-secret) change.
    #[test]
    fn critical_settings_change_serde_round_trips() {
        let change = CriticalSettingsChange {
            mcp_fence_enabled: Some(false),
            compliance_profile: Some("hipaa".into()),
            compliance_overrides: None,
            require_two_person: Some(true),
            // F-57 fields must also survive into the replay envelope, otherwise
            // they would queue but never re-apply on approval.
            policy_source: Some("bundle".into()),
            policy_bundle_url: Some("https://b.example/x.tgz".into()),
            policy_bundle_auth_token: Some("tok".into()),
            require_policy_proposal: Some(false),
            allow_scoped_admin: Some(true),
            mcp_observe_unauth_behavior: Some("return_401".into()),
            allow_self_approve_low_risk_shell: Some(true),
        };
        let v = serde_json::to_value(&change).expect("serialize");
        // Omitted fields are skipped, not serialized as null.
        assert!(v.get("compliance_overrides").is_none());
        let back: CriticalSettingsChange = serde_json::from_value(v).expect("deserialize");
        assert_eq!(back.mcp_fence_enabled, Some(false));
        assert_eq!(back.compliance_profile.as_deref(), Some("hipaa"));
        assert_eq!(back.require_two_person, Some(true));
        assert_eq!(back.compliance_overrides, None);
        assert_eq!(back.policy_source.as_deref(), Some("bundle"));
        assert_eq!(
            back.policy_bundle_url.as_deref(),
            Some("https://b.example/x.tgz")
        );
        assert_eq!(back.policy_bundle_auth_token.as_deref(), Some("tok"));
        assert_eq!(back.require_policy_proposal, Some(false));
        assert_eq!(back.allow_scoped_admin, Some(true));
        // Task D: the self-approval switch must survive into the replay.
        assert_eq!(back.allow_self_approve_low_risk_shell, Some(true));
        assert_eq!(
            back.mcp_observe_unauth_behavior.as_deref(),
            Some("return_401")
        );
    }

    fn op(role: OperatorRole, tenant: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: "u@e".into(),
            role,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: tenant.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn admin_can_only_touch_own_tenant() {
        let admin = op(OperatorRole::Admin, "tenant-a");
        assert!(ensure_tenant_access(&admin, "tenant-a").is_ok());
        assert!(ensure_tenant_access(&admin, "tenant-b").is_err());
    }

    // ─── P2: end-user tier vocabulary ───────────────────

    #[test]
    fn validate_user_tier_vocab_accepts_unique_trimmed() {
        let out =
            validate_user_tier_vocab(vec![" free ".into(), "pro".into(), "individual".into()])
                .expect("valid vocab");
        assert_eq!(out, vec!["free", "pro", "individual"]);
    }

    #[test]
    fn validate_user_tier_vocab_rejects_empty_array() {
        assert!(validate_user_tier_vocab(vec![]).is_err());
    }

    #[test]
    fn validate_user_tier_vocab_rejects_empty_entry() {
        assert!(validate_user_tier_vocab(vec!["free".into(), "   ".into()]).is_err());
    }

    #[test]
    fn validate_user_tier_vocab_rejects_duplicates() {
        // Duplicates surface after trimming.
        assert!(validate_user_tier_vocab(vec!["pro".into(), " pro ".into()]).is_err());
    }

    // ── eP0c (ENGINE-TELEMETRY-REWORK): prompt-capture mode validation ──────

    #[test]
    fn validate_prompt_capture_mode_accepts_redacted_and_raw() {
        assert_eq!(
            validate_prompt_capture_mode("redacted").unwrap(),
            "redacted"
        );
        assert_eq!(validate_prompt_capture_mode("raw").unwrap(), "raw");
        // Trim + case-fold.
        assert_eq!(validate_prompt_capture_mode("  RAW  ").unwrap(), "raw");
    }

    #[test]
    fn validate_prompt_capture_mode_rejects_none() {
        // The masked-request floor is always-on — `none` is not a valid mode.
        assert!(validate_prompt_capture_mode("none").is_err());
        assert!(validate_prompt_capture_mode("NONE").is_err());
    }

    #[test]
    fn validate_prompt_capture_mode_rejects_empty_and_unknown() {
        assert!(validate_prompt_capture_mode("").is_err());
        assert!(validate_prompt_capture_mode("bogus").is_err());
    }

    // ── eP0e (ENGINE-TELEMETRY-REWORK): prompt-capture sample rate ──────────

    #[test]
    fn validate_sample_rate_accepts_in_range() {
        assert_eq!(validate_sample_rate(0.0).unwrap(), 0.0);
        assert_eq!(validate_sample_rate(0.5).unwrap(), 0.5);
        assert_eq!(validate_sample_rate(1.0).unwrap(), 1.0);
    }

    #[test]
    fn validate_sample_rate_rejects_out_of_range_and_nonfinite() {
        assert!(validate_sample_rate(-0.1).is_err());
        assert!(validate_sample_rate(1.1).is_err());
        assert!(validate_sample_rate(f64::NAN).is_err());
        assert!(validate_sample_rate(f64::INFINITY).is_err());
    }

    #[test]
    fn parse_sample_rate_defaults_and_clamps() {
        // NULL / empty → capture-all default.
        assert_eq!(parse_sample_rate(None), 1.0);
        assert_eq!(parse_sample_rate(Some("")), 1.0);
        assert_eq!(parse_sample_rate(Some("   ")), 1.0);
        // Un-parseable → default.
        assert_eq!(parse_sample_rate(Some("bogus")), 1.0);
        // Valid in-range round-trips.
        assert_eq!(parse_sample_rate(Some("0.25")), 0.25);
        assert_eq!(parse_sample_rate(Some(" 0.5 ")), 0.5);
        // Out-of-range / non-finite clamp to [0,1].
        assert_eq!(parse_sample_rate(Some("1.5")), 1.0);
        assert_eq!(parse_sample_rate(Some("-2")), 0.0);
        assert_eq!(parse_sample_rate(Some("inf")), 1.0);
    }

    /// Build an `AnyPool` against `DATABASE_URL` / `TEST_DATABASE_URL`,
    /// skipping the test cleanly when no DB is reachable (this crate's sqlx
    /// doesn't compile in a SQLite driver — DB-backed tests are Postgres-only).
    /// Mirrors `meta::tests::pg_any_or_skip`. Creates an isolated schema so the
    /// `tenant_settings` DDL doesn't collide with the real migration.
    async fn vocab_pool_or_skip() -> Option<sqlx::AnyPool> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_DATABASE_URL").ok())?;
        agentum_core::install_db_drivers();
        let pool = match sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[p2-vocab] Postgres unreachable: {e} — skipping");
                return None;
            }
        };
        let schema = format!("p2_vocab_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        sqlx::query(
            "CREATE TABLE tenant_settings (\
                tenant_id       TEXT PRIMARY KEY,\
                user_tier_vocab TEXT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create tenant_settings table");
        Some(pool)
    }

    #[tokio::test]
    async fn effective_vocab_defaults_when_absent_or_null() {
        let Some(pool) = vocab_pool_or_skip().await else {
            return;
        };
        // No row at all → default.
        assert_eq!(
            effective_user_tier_vocab(&pool, "tenant-x").await,
            default_user_tier_vocab()
        );
        // Row exists but value is NULL → default.
        sqlx::query(
            "INSERT INTO tenant_settings (tenant_id, user_tier_vocab) VALUES ('tenant-x', NULL)",
        )
        .execute(&pool)
        .await
        .expect("insert null row");
        assert_eq!(
            effective_user_tier_vocab(&pool, "tenant-x").await,
            default_user_tier_vocab()
        );
    }

    #[tokio::test]
    async fn effective_vocab_parses_stored_override_and_falls_back_on_garbage() {
        let Some(pool) = vocab_pool_or_skip().await else {
            return;
        };
        sqlx::query(
            "INSERT INTO tenant_settings (tenant_id, user_tier_vocab) \
             VALUES ('tenant-y', '[\"bronze\",\"silver\",\"gold\"]')",
        )
        .execute(&pool)
        .await
        .expect("insert override row");
        assert_eq!(
            effective_user_tier_vocab(&pool, "tenant-y").await,
            vec!["bronze", "silver", "gold"]
        );

        // Unparseable / empty-array values fall back to the default rather than
        // erroring (the helper never errors).
        sqlx::query(
            "UPDATE tenant_settings SET user_tier_vocab = 'not-json' WHERE tenant_id = 'tenant-y'",
        )
        .execute(&pool)
        .await
        .expect("update to garbage");
        assert_eq!(
            effective_user_tier_vocab(&pool, "tenant-y").await,
            default_user_tier_vocab()
        );

        sqlx::query(
            "UPDATE tenant_settings SET user_tier_vocab = '[]' WHERE tenant_id = 'tenant-y'",
        )
        .execute(&pool)
        .await
        .expect("update to empty array");
        assert_eq!(
            effective_user_tier_vocab(&pool, "tenant-y").await,
            default_user_tier_vocab()
        );
    }

    #[test]
    fn superadmin_can_touch_any_tenant() {
        let sa = op(OperatorRole::SuperAdmin, "tenant-a");
        assert!(ensure_tenant_access(&sa, "tenant-a").is_ok());
        assert!(ensure_tenant_access(&sa, "tenant-b").is_ok());
    }

    #[test]
    fn operator_and_viewer_blocked() {
        let oper = op(OperatorRole::Operator, "tenant-a");
        let viewer = op(OperatorRole::Viewer, "tenant-a");
        assert!(ensure_tenant_access(&oper, "tenant-a").is_err());
        assert!(ensure_tenant_access(&viewer, "tenant-a").is_err());
    }

    // ─── Compliance warning tests ───────────────────

    /// HIPAA / GDPR / FedRAMP declare Encrypt mode on PII
    /// fields; the runtime delivers Redact. The activation response
    /// must surface this so tenants know the profile is partially
    /// honored.
    #[test]
    fn hipaa_activation_warns_about_encrypt_to_redact_degradation() {
        let warnings =
            compute_compliance_warnings(ComplianceProfile::Hipaa, &ComplianceOverrides::default());
        let degraded: Vec<_> = warnings
            .iter()
            .filter(|w| w.code == "mode_degraded_to_redact")
            .collect();
        assert_eq!(
            degraded.len(),
            1,
            "exactly one degradation warning for HIPAA"
        );
        assert_eq!(degraded[0].severity, "info");
        // HIPAA declares Encrypt on user_email, user_id, resource_id,
        // and detail_pii_mode = Encrypt → all 4 must appear in the
        // warning message (3 fields + detail_pii_mode token).
        assert!(degraded[0].message.contains("user_email"));
        assert!(degraded[0].message.contains("user_id"));
        assert!(degraded[0].message.contains("resource_id"));
        assert!(degraded[0].message.contains("detail_pii_mode"));
    }

    /// Standard profile uses Hmac (not Encrypt), so no
    /// degradation warning fires. This is the inverse-direction
    /// test — confirms the check isn't a constant true.
    #[test]
    fn standard_activation_has_no_degradation_warning() {
        let warnings = compute_compliance_warnings(
            ComplianceProfile::Standard,
            &ComplianceOverrides::default(),
        );
        assert!(
            warnings.iter().all(|w| w.code != "mode_degraded_to_redact"),
            "Standard profile uses Hmac, no Encrypt — no degradation warning expected; got {warnings:?}"
        );
    }

    /// FedRAMP's masking_global_default = Encrypt also degrades
    /// to Redact. The warning message must mention the
    /// `<global_default>` marker, not just per-field names.
    #[test]
    fn fedramp_activation_warns_about_global_default_degradation() {
        let warnings = compute_compliance_warnings(
            ComplianceProfile::Fedramp,
            &ComplianceOverrides::default(),
        );
        let degraded = warnings
            .iter()
            .find(|w| w.code == "mode_degraded_to_redact")
            .expect("FedRAMP degradation warning expected");
        assert!(
            degraded.message.contains("<global_default>"),
            "FedRAMP warning must reference <global_default> marker; got: {}",
            degraded.message
        );
    }

    /// Minimal profile activation always emits a warning so the
    /// dashboard renders a "dev/test only" banner — and audit logs
    /// distinguish a Minimal activation from a regulated activation.
    #[test]
    fn minimal_activation_emits_dev_only_warning() {
        let warnings = compute_compliance_warnings(
            ComplianceProfile::Minimal,
            &ComplianceOverrides::default(),
        );
        let minimal = warnings
            .iter()
            .find(|w| w.code == "minimal_profile_in_use")
            .expect("Minimal must emit a use-warning");
        assert_eq!(minimal.severity, "warning");
        assert!(minimal.message.to_lowercase().contains("dev"));
    }

    /// A required field configured with Drop masking is a
    /// contradiction — the field can't be both required and dropped.
    /// Severity must be `error` because operator action is needed.
    #[test]
    fn required_field_with_drop_mode_emits_error_warning() {
        let mut overrides = ComplianceOverrides::default();
        overrides
            .masking
            .insert("user_email".to_string(), agentum_audit::MaskingMode::Drop);
        // HIPAA requires user_email AND its profile floor is Encrypt
        // (rank 5). Drop (rank 6) is a tightening, so
        // validate_override accepts it; but combining "required" with
        // "drop" is incoherent → warning fires.
        agentum_compliance::validate_override(ComplianceProfile::Hipaa, &overrides)
            .expect("Drop is a tightening of Encrypt, override is legal");
        let warnings = compute_compliance_warnings(ComplianceProfile::Hipaa, &overrides);
        let dropped = warnings
            .iter()
            .find(|w| w.code == "required_field_under_dropping_mask")
            .expect("required+Drop must emit a warning");
        assert_eq!(dropped.severity, "error");
        assert!(dropped.message.contains("user_email"));
    }

    /// Warn (not error) when a required PII-named
    /// field is configured at Plaintext under a regulated profile.
    /// Standard profile lists user_email as required but its floor
    /// is Hmac, so this scenario only triggers via tenant override
    /// (which Standard allows because its global default IS Plaintext).
    #[test]
    fn required_pii_named_field_at_plaintext_emits_warning() {
        let mut overrides = ComplianceOverrides::default();
        // Note: this is intentionally on the Minimal profile where
        // global_default is Plaintext so the override is legal, AND
        // we add user_email as an additional required field so the
        // warning fires (Minimal has no required fields by default).
        overrides
            .additional_required_fields
            .push("user_email".to_string());
        agentum_compliance::validate_override(ComplianceProfile::Minimal, &overrides).unwrap();
        let warnings = compute_compliance_warnings(ComplianceProfile::Minimal, &overrides);
        // Minimal profile also fires `minimal_profile_in_use` — filter
        // for the specific warning under test.
        let pii_warning = warnings
            .iter()
            .find(|w| w.code == "required_field_unmasked_pii")
            .expect("required user_email at Plaintext should warn under Minimal");
        assert_eq!(pii_warning.severity, "warning");
        assert!(pii_warning.message.contains("user_email"));
    }

    /// Every regulated profile exposes typed control specs. Each spec
    /// must have a well-formed ID and a non-empty framework label.
    /// `Minimal` has no controls by design.
    #[test]
    fn every_regulated_profile_has_typed_controls() {
        for profile in agentum_compliance::profiles::ALL_PROFILES {
            let spec = profile_spec(*profile);
            if matches!(*profile, ComplianceProfile::Minimal) {
                assert!(
                    spec.controls.is_empty(),
                    "Minimal must have no controls; got {} entries",
                    spec.controls.len()
                );
            } else {
                assert!(
                    !spec.controls.is_empty(),
                    "profile {} must declare at least one control",
                    spec.name
                );
                for c in spec.controls {
                    let id = c.id.as_str();
                    assert!(
                        id.contains('-'),
                        "control id {id:?} (profile {}) must follow FRAMEWORK-CITATION convention",
                        spec.name
                    );
                    assert!(
                        !c.framework.is_empty(),
                        "control id {id} (profile {}) has empty framework label",
                        spec.name
                    );
                    assert!(
                        !c.description.is_empty(),
                        "control id {id} (profile {}) has empty description",
                        spec.name
                    );
                }
            }
        }
    }

    /// Honesty invariant: a control declared `Enforced` MUST have at
    /// least one scoring category that satisfies it. Without this, an
    /// Enforced control is just a label with no machinery — the
    /// exact gap the typed registry was built to prevent.
    #[test]
    fn enforced_controls_have_scoring_coverage() {
        use agentum_compliance::ControlStatus;
        for profile in agentum_compliance::profiles::ALL_PROFILES {
            let spec = profile_spec(*profile);
            for c in spec.controls {
                if matches!(c.status, ControlStatus::Enforced) {
                    assert!(
                        !c.satisfied_by.is_empty(),
                        "control {} (profile {}) is marked Enforced but has no satisfied_by \
                         scoring categories — this is the lying-string anti-pattern the registry \
                         was built to prevent. Either add a real scoring category or downgrade \
                         status to Configured/Aspirational.",
                        c.id.as_str(),
                        spec.name
                    );
                }
            }
        }
    }

    // ─── GOV-2: X-Agentum-Revision-Id header + require_two_person on GET ────────

    /// The queued (202) and applied-live (200) critical-settings responses both
    /// carry `X-Agentum-Revision-Id`. This proves the exact header the handler
    /// emits (both paths call `revision_id_header`) is present and non-empty for
    /// a real revision UUID — the console banner references it.
    #[test]
    fn revision_id_header_present_and_nonempty() {
        let revision_id = uuid::Uuid::new_v4();
        let (name, value) = revision_id_header(revision_id).expect("valid header");
        assert_eq!(name.as_str(), "x-agentum-revision-id");
        let rendered = value.to_str().expect("ascii header value");
        assert!(!rendered.is_empty(), "header value must be non-empty");
        assert_eq!(
            rendered,
            revision_id.to_string(),
            "header must carry the revision id verbatim"
        );
    }

    /// Build an `AnyPool` with the columns `fetch_record` / `fetch_require_two_person`
    /// read for `require_two_person`, skipping cleanly when no Postgres is
    /// reachable. Mirrors `vocab_pool_or_skip`. `require_two_person` is a
    /// `SMALLINT NULL` in production DDL, decoded via `decode_smallint_bool`.
    async fn two_person_pool_or_skip() -> Option<sqlx::AnyPool> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_DATABASE_URL").ok())?;
        agentum_core::install_db_drivers();
        let pool = match sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[gov-2] Postgres unreachable: {e} — skipping");
                return None;
            }
        };
        let schema = format!("gov2_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        sqlx::query(
            "CREATE TABLE tenant_settings (\
                tenant_id           TEXT PRIMARY KEY,\
                require_two_person  SMALLINT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create tenant_settings table");
        Some(pool)
    }

    /// `fetch_require_two_person` (the same `decode_smallint_bool` column read
    /// `fetch_record` now uses to surface `require_two_person` on GET) round-trips
    /// the persisted SMALLINT override: absent → None, 1 → Some(true),
    /// 0 → Some(false), NULL → None.
    #[tokio::test]
    async fn fetch_require_two_person_round_trips_smallint() {
        let Some(pool) = two_person_pool_or_skip().await else {
            return;
        };
        // No row at all → None (no override).
        assert_eq!(
            fetch_require_two_person(&pool, "tenant-a")
                .await
                .expect("query ok"),
            None
        );

        // Explicit ON (1).
        sqlx::query(
            "INSERT INTO tenant_settings (tenant_id, require_two_person) VALUES ('tenant-a', 1)",
        )
        .execute(&pool)
        .await
        .expect("insert on");
        assert_eq!(
            fetch_require_two_person(&pool, "tenant-a")
                .await
                .expect("query ok"),
            Some(true)
        );

        // Explicit OFF (0).
        sqlx::query(
            "UPDATE tenant_settings SET require_two_person = 0 WHERE tenant_id = 'tenant-a'",
        )
        .execute(&pool)
        .await
        .expect("update off");
        assert_eq!(
            fetch_require_two_person(&pool, "tenant-a")
                .await
                .expect("query ok"),
            Some(false)
        );

        // NULL override → None.
        sqlx::query(
            "UPDATE tenant_settings SET require_two_person = NULL WHERE tenant_id = 'tenant-a'",
        )
        .execute(&pool)
        .await
        .expect("update null");
        assert_eq!(
            fetch_require_two_person(&pool, "tenant-a")
                .await
                .expect("query ok"),
            None
        );
    }
}

#[cfg(test)]
mod secret_redaction_and_key_guard_tests {
    //! `policy_bundle_auth_token` must never reach the revision `diff_payload`
    //! (readable via `GET /revisions/:id`, `/diff`, `/history`, canonical
    //! bytes); scoped / read-only keys never manage tenant settings.
    use super::*;
    use crate::middleware::auth::PlatformRole;

    const TENANT: &str = "00000000-0000-0000-0000-0000000000c1";
    const SECRET: &str = "ghp_bundle_secret_ABC123";

    fn token_change(token: &str) -> CriticalSettingsChange {
        CriticalSettingsChange {
            policy_source: Some("bundle".into()),
            policy_bundle_url: Some("https://b.example/x.tgz".into()),
            policy_bundle_auth_token: Some(token.into()),
            ..CriticalSettingsChange::default()
        }
    }

    #[test]
    fn bundle_auth_token_is_not_in_revision_payload() {
        let (payload, secret) = critical_settings_diff_payload(TENANT, &token_change(SECRET));
        let wire = serde_json::to_string(&payload).expect("serialize");
        assert!(
            !wire.contains(SECRET),
            "revision diff_payload leaked the bundle auth token: {wire}"
        );
        let secret = secret.expect("the token must be carried out-of-band");
        assert_eq!(secret.value, SECRET);
        // The payload carries a marker that resolves to the draft reference.
        let marker = payload["change"]["policy_bundle_auth_token"]
            .as_str()
            .expect("marker present so approvers see the token changed");
        assert_eq!(
            parse_redacted_secret_marker(marker),
            Some(secret.secret_ref.as_str())
        );
        // Non-secret fields are untouched and the replay shape is preserved.
        assert_eq!(payload["scope"], "tenant");
        assert_eq!(payload["tenant_id"], TENANT);
        assert_eq!(payload["change"]["policy_source"], "bundle");
        assert_eq!(
            payload["change"]["policy_bundle_url"],
            "https://b.example/x.tgz"
        );
        let replayed: CriticalSettingsChange =
            serde_json::from_value(payload["change"].clone()).expect("replay parses");
        assert!(replayed.touches_anything());
    }

    #[test]
    fn marker_reference_is_random_not_derived_from_the_secret() {
        let (a, _) = critical_settings_diff_payload(TENANT, &token_change(SECRET));
        let (b, _) = critical_settings_diff_payload(TENANT, &token_change(SECRET));
        assert_ne!(
            a["change"]["policy_bundle_auth_token"], b["change"]["policy_bundle_auth_token"],
            "same token must not yield a stable (correlatable) marker"
        );
    }

    #[test]
    fn explicit_clear_and_absent_token_carry_no_secret() {
        let (payload, secret) = critical_settings_diff_payload(TENANT, &token_change(""));
        assert!(secret.is_none());
        assert_eq!(payload["change"]["policy_bundle_auth_token"], "");
        let (payload, secret) = critical_settings_diff_payload(
            TENANT,
            &CriticalSettingsChange {
                require_two_person: Some(false),
                ..CriticalSettingsChange::default()
            },
        );
        assert!(secret.is_none());
        assert!(payload["change"].get("policy_bundle_auth_token").is_none());
    }

    #[test]
    fn draft_spec_holds_the_secret_under_its_reference() {
        let (_, secret) = critical_settings_diff_payload(TENANT, &token_change(SECRET));
        let secret = secret.expect("secret");
        let spec = critical_settings_draft_spec(TENANT, &secret);
        let entry = &spec["secrets"]["policy_bundle_auth_token"];
        assert_eq!(entry["ref"].as_str(), Some(secret.secret_ref.as_str()));
        assert_eq!(entry["value"].as_str(), Some(SECRET));
    }

    #[test]
    fn marker_parser_only_accepts_the_reserved_form() {
        assert_eq!(
            parse_redacted_secret_marker("<redacted-secret:abc>"),
            Some("abc")
        );
        assert_eq!(
            parse_redacted_secret_marker("  <redacted-secret:abc>  "),
            Some("abc")
        );
        assert_eq!(parse_redacted_secret_marker("<redacted-secret:>"), None);
        assert_eq!(parse_redacted_secret_marker("ghp_real_token"), None);
        assert_eq!(parse_redacted_secret_marker("<redacted-secret:abc"), None);
    }

    fn admin(tenant: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: "admin@t.test".into(),
            role: OperatorRole::Admin,
            platform_role: PlatformRole::None,
            tenant_id: tenant.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn agent_scoped_admin_key_cannot_touch_tenant_settings() {
        let mut op = admin(TENANT);
        op.agent_scope = Some("agent-1".into());
        assert!(ensure_tenant_access(&op, TENANT).is_err());
        assert!(ensure_tenant_write_access(&op, TENANT).is_err());
    }

    #[test]
    fn read_only_key_can_read_but_not_write_tenant_settings() {
        let mut op = admin(TENANT);
        op.scope_features = Some(vec!["read_only".into()]);
        assert!(ensure_tenant_access(&op, TENANT).is_ok());
        let err = ensure_tenant_write_access(&op, TENANT).expect_err("read_only write");
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "{err:?}"
        );
        assert!(ensure_tenant_write_access(&admin(TENANT), TENANT).is_ok());
    }
}
