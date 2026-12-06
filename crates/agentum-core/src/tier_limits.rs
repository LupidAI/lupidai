//! Tenant tier capability matrix.
//!
//! Maps a `tenants.tier` value (`free` | `starter` | `pro` | `enterprise`) to
//! a structured [`TierLimits`] describing what that tier can do — quota
//! ceilings (numeric) and feature toggles (boolean).
//!
//! # Three-layer model
//!
//! 1. **Tier defaults** — the matrix in [`limits_for_tier`]. Stable, code-defined.
//! 2. **Per-tenant overrides** — JSON-shaped overlay stored in
//!    `tenant_settings.feature_overrides` (migration 080). SuperAdmin can grant
//!    higher numeric ceilings or flip individual booleans on for any tenant.
//!    Applied via [`TierLimits::apply_overrides`].
//! 3. **Enforcement mode** — `AgentumConfig.quota_enforcement_mode`. In
//!    `advisory` (pre-release default) every breach is recorded but allowed
//!    so early adopters never feel hostile blocking. In `strict` (post-billing)
//!    quota gates return 429 / boolean gates return 403.
//!
//! # Why JSON for overrides
//!
//! A column-per-feature schema would force a migration every time a new
//! feature lands. JSON keeps the override surface elastic — the same shape
//! that SuperAdmin sets manually today is what a Stripe webhook will write
//! when monetization ships, so no architectural rework is needed.
//!
//! # Why not extend the [`crate::TenantTier`] enum
//!
//! The enum is missing `Starter` because it predates the four-tier API
//! validation in `routes/tenants.rs`. Extending the enum would cascade
//! through serialization. Limits are keyed by the raw `&str` from the DB,
//! which is the source of truth.

use serde::{Deserialize, Serialize};

/// Numeric and boolean limits applied to one tenant.
///
/// `None` on a numeric field means "unlimited" (the enterprise default for
/// most resources). Use [`Self::is_within`] to test a current usage value.
///
/// Field naming follows the resource being gated, not the action — `max_agents`
/// gates `POST /agents`, `max_operators` gates `POST /operators`, etc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierLimits {
    // ── Numeric quotas ──────────────────────────────────────────────────────
    /// Hard ceiling on registered (non-deleted) agents. None = unlimited.
    pub max_agents: Option<u32>,
    /// Hard ceiling on operators (dashboard users) per tenant.
    pub max_operators: Option<u32>,
    /// Hard ceiling on active (non-revoked) API keys per tenant.
    pub max_api_keys: Option<u32>,
    /// Hard ceiling on registered MCP servers per tenant.
    pub max_mcp_servers: Option<u32>,
    /// Hard ceiling on workspaces per tenant.
    /// None = unlimited (Enterprise). Free=1, Starter=2, Pro=5, Enterprise=None.
    pub max_workspaces: Option<u32>,
    /// Hard ceiling on projects per workspace
    /// (NOT per tenant). Counted with `deleted_at IS NULL` so soft-deleted
    /// projects free a slot. Free=10, Starter=25, Pro=50, Enterprise=None.
    pub max_projects_per_workspace: Option<u32>,
    /// Days that audit events are retained before the purge job removes them.
    ///
    /// **Not enforced by a request-time gate.** The retention engine in
    /// `crates/agentum-audit/src/retention.rs` consumes
    /// `agentum-compliance::effective_retention_days(profile, overrides)`,
    /// which derives retention from the tenant's `compliance_profile` (with
    /// a profile-defined floor that compliance overrides cannot drop below).
    /// The tier-level value here serves two purposes:
    ///   1. UI display — shows the developer what their tier "allocates" so
    ///      they understand what they're paying for.
    ///   2. Future enforcement — when monetization ships, the retention
    ///      engine can take `max(compliance_floor, tier_audit_retention_days,
    ///      override_value)` instead of pure compliance-only resolution.
    ///
    /// Today, an override of this field has no operational effect; setting
    /// the compliance profile is the way to actually change retention.
    pub audit_retention_days: u32,

    // ── Boolean feature flags ───────────────────────────────────────────────
    /// Whether `agent_scope` may be set on minted API keys (gates the
    /// scoped-key onboarding pattern).
    pub allow_scoped_admin_keys: bool,
    /// Whether outbound SIEM webhook export is available.
    pub allow_siem_export: bool,
    /// Whether external IDP (OIDC / SAML) integration is available.
    pub allow_idp_integration: bool,
    /// Whether the policy-proposal approval workflow is available.
    /// (Defaults to true on every tier — security-critical, not paywalled.)
    pub allow_policy_proposals: bool,
    /// Whether GitOps policy bundle sync is available (pull policies from
    /// a git URL instead of authoring through the dashboard).
    pub allow_policy_bundles: bool,
    /// Whether per-tenant compliance profile selection is exposed
    /// (HIPAA, GDPR, etc. — the floor remains `standard` regardless).
    pub allow_compliance_profiles: bool,
    /// Whether the tenant may opt into raw (unredacted) prompt
    /// body capture in endpoint audit segments. Operators on tiers
    /// without this flag who set `capture_prompt_body = raw` are
    /// silently downgraded to `redacted` (the safe default), with a
    /// `warn!` log emitted once at startup so they notice. Enterprise
    /// only: raw retention requires the segment-encryption story
    /// before it materializes plaintext on disk; until then
    /// even enterprise tenants get redacted bodies on the wire and
    /// `retention = raw` is recorded for audit-trail purposes only.
    pub audit_capture_raw: bool,
}

impl TierLimits {
    /// Returns true when `current` is at or below the limit. `None` = unlimited.
    #[inline]
    pub fn is_within(&self, current: u32, limit: Option<u32>) -> bool {
        match limit {
            None => true,
            Some(cap) => current < cap,
        }
    }

    /// Returns the effective audit retention cap in days, respecting
    /// `license_mode`. When `PilotUnlimited`, returns `None` (no cap) so the
    /// audit store leaves the table-level default TTL untouched.
    pub fn effective_audit_ttl_days(&self, mode: LicenseMode) -> Option<u32> {
        match mode {
            LicenseMode::PilotUnlimited => None,
            LicenseMode::Licensed => Some(self.audit_retention_days),
        }
    }

    /// Apply a partial JSON override on top of these tier defaults.
    ///
    /// Override JSON shape (every key optional):
    /// ```json
    /// {
    ///   "max_agents": 100,                  // numeric override (raises or lowers)
    ///   "max_operators": null,              // null = unlimited
    ///   "allow_siem_export": true,          // boolean override
    ///   "audit_retention_days": 730
    /// }
    /// ```
    /// Unknown keys are ignored silently — keeps forward compatibility when
    /// the matrix grows.
    pub fn apply_overrides(&mut self, overrides: &serde_json::Value) {
        let obj = match overrides.as_object() {
            Some(o) => o,
            None => return,
        };

        // Numeric: explicit `null` clears to "unlimited"; missing keeps default.
        if let Some(v) = obj.get("max_agents") {
            self.max_agents = v.as_u64().map(|n| n as u32);
        }
        if let Some(v) = obj.get("max_operators") {
            self.max_operators = v.as_u64().map(|n| n as u32);
        }
        if let Some(v) = obj.get("max_api_keys") {
            self.max_api_keys = v.as_u64().map(|n| n as u32);
        }
        if let Some(v) = obj.get("max_mcp_servers") {
            self.max_mcp_servers = v.as_u64().map(|n| n as u32);
        }
        if let Some(v) = obj.get("max_workspaces") {
            self.max_workspaces = v.as_u64().map(|n| n as u32);
        }
        if let Some(v) = obj.get("max_projects_per_workspace") {
            self.max_projects_per_workspace = v.as_u64().map(|n| n as u32);
        }
        if let Some(v) = obj.get("audit_retention_days") {
            if let Some(n) = v.as_u64() {
                self.audit_retention_days = n as u32;
            }
        }

        // Boolean: only update on explicit true/false.
        if let Some(b) = obj.get("allow_scoped_admin_keys").and_then(|v| v.as_bool()) {
            self.allow_scoped_admin_keys = b;
        }
        if let Some(b) = obj.get("allow_siem_export").and_then(|v| v.as_bool()) {
            self.allow_siem_export = b;
        }
        if let Some(b) = obj.get("allow_idp_integration").and_then(|v| v.as_bool()) {
            self.allow_idp_integration = b;
        }
        if let Some(b) = obj.get("allow_policy_proposals").and_then(|v| v.as_bool()) {
            self.allow_policy_proposals = b;
        }
        if let Some(b) = obj.get("allow_policy_bundles").and_then(|v| v.as_bool()) {
            self.allow_policy_bundles = b;
        }
        if let Some(b) = obj
            .get("allow_compliance_profiles")
            .and_then(|v| v.as_bool())
        {
            self.allow_compliance_profiles = b;
        }
        if let Some(b) = obj.get("audit_capture_raw").and_then(|v| v.as_bool()) {
            self.audit_capture_raw = b;
        }
    }
}

/// Resolve a raw tier string to its capability matrix.
///
/// Unknown / NULL values fall back to the `free` matrix. The DB column has
/// a CHECK constraint that should keep values to the validated set, but the
/// fallback exists so a corrupted row never panics a request.
pub fn limits_for_tier(tier: &str) -> TierLimits {
    match tier {
        "free" => TierLimits {
            max_agents: Some(3),
            max_operators: Some(2),
            max_api_keys: Some(5),
            max_mcp_servers: Some(3),
            max_workspaces: Some(1),
            max_projects_per_workspace: Some(10),
            audit_retention_days: 30,
            allow_scoped_admin_keys: false,
            allow_siem_export: false,
            allow_idp_integration: false,
            allow_policy_proposals: true,
            allow_policy_bundles: false,
            allow_compliance_profiles: false,
            audit_capture_raw: false,
        },
        "starter" => TierLimits {
            max_agents: Some(25),
            max_operators: Some(10),
            max_api_keys: Some(50),
            max_mcp_servers: Some(10),
            max_workspaces: Some(2),
            max_projects_per_workspace: Some(25),
            audit_retention_days: 90,
            allow_scoped_admin_keys: true,
            allow_siem_export: false,
            allow_idp_integration: false,
            allow_policy_proposals: true,
            allow_policy_bundles: false,
            allow_compliance_profiles: false,
            audit_capture_raw: false,
        },
        "pro" => TierLimits {
            max_agents: Some(250),
            max_operators: Some(50),
            max_api_keys: Some(500),
            max_mcp_servers: Some(50),
            max_workspaces: Some(5),
            max_projects_per_workspace: Some(50),
            audit_retention_days: 365,
            allow_scoped_admin_keys: true,
            allow_siem_export: true,
            allow_idp_integration: true,
            allow_policy_proposals: true,
            allow_policy_bundles: true,
            allow_compliance_profiles: true,
            audit_capture_raw: false,
        },
        "enterprise" => TierLimits {
            max_agents: None,
            max_operators: None,
            max_api_keys: None,
            max_mcp_servers: None,
            max_workspaces: None,
            max_projects_per_workspace: None,
            audit_retention_days: 2555, // 7 years — common compliance floor
            allow_scoped_admin_keys: true,
            allow_siem_export: true,
            allow_idp_integration: true,
            allow_policy_proposals: true,
            allow_policy_bundles: true,
            allow_compliance_profiles: true,
            audit_capture_raw: true,
        },
        _ => limits_for_tier("free"),
    }
}

/// Operator-configurable prompt-body capture posture for the
/// endpoint MITM plane.
///
/// `Redacted` is the safe default and the value emitted by every tier
/// that has not explicitly opted into raw retention. `Raw` is wired
/// through the config + tier path **but does NOT yet materialize raw
/// bytes on disk** — the retention mode is recorded on the audit
/// segment so operators see the contract; the unredacted body itself
/// lands once segment encryption is in place. Until
/// then the `content` field on a `RedactedMessage` always carries
/// DLP-redacted text regardless of mode, and `Raw` differs from
/// `Redacted` only in the `retention` tag the audit consumer sees.
///
/// Tier gating: `Raw` requires `TierLimits::audit_capture_raw = true`
/// (enterprise only). When a tenant config requests `Raw` on a tier
/// without that capability, [`effective_capture_mode`] silently
/// downgrades to `Redacted` and emits a warning log. The downgrade is
/// silent on purpose: the request still proceeds (operator config
/// breakage must never crash the proxy), and the warning surfaces in
/// `agentum tenant info` so the operator notices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PromptCaptureMode {
    /// Suppress prompt-body capture entirely. The endpoint emits
    /// `PromptDlpFinding` events as before but no `PromptCaptured`
    /// event lands in the segment. Use this for high-privacy
    /// deployments where even DLP-redacted prompts cross a
    /// regulatory boundary.
    None,
    /// Default. Capture prompt bodies with every detected PII span
    /// replaced by `[REDACTED:<kind>]`, capped at 8 KB per message.
    /// This is the "operator visibility" tier — operators see what
    /// the agent sent, modulo high-precision PII redaction.
    #[default]
    Redacted,
    /// Capture prompt bodies as written. Requires the enterprise
    /// tier (gated by `TierLimits::audit_capture_raw`). **The value
    /// is wired through but still emits redacted content** — raw
    /// retention lands once segment encryption is in
    /// place. The audit event records `retention = raw` so
    /// downstream tooling can distinguish "operator opted in to
    /// raw" from "operator stayed on redacted" even before the
    /// behavioral difference materializes.
    Raw,
}

impl PromptCaptureMode {
    /// Canonical lowercase wire form (matches the `#[serde(rename_all =
    /// "lowercase")]` representation). Used by central when populating the
    /// `EnforcementBundle.prompt_capture_mode` String field.
    pub fn as_str(&self) -> &'static str {
        match self {
            PromptCaptureMode::None => "none",
            PromptCaptureMode::Redacted => "redacted",
            PromptCaptureMode::Raw => "raw",
        }
    }

    /// Parse a wire string (e.g. the `EnforcementBundle.prompt_capture_mode`
    /// field R22 consumes) into a [`PromptCaptureMode`]. Unknown / empty /
    /// unrecognised values fall back to [`PromptCaptureMode::Redacted`] — the
    /// always-on masked-request floor (owner decision 2026-06-19). This never
    /// errors so a malformed bundle value can't disable capture or crash the
    /// proxy hot path.
    pub fn from_wire(s: &str) -> PromptCaptureMode {
        match s.trim().to_ascii_lowercase().as_str() {
            "raw" => PromptCaptureMode::Raw,
            // "none" / "redacted" / anything else clamps to the redacted floor.
            // (`none` is not a valid REQUEST-floor mode per the owner decision;
            // central already clamps it, but defend in depth here too.)
            _ => PromptCaptureMode::Redacted,
        }
    }
}

/// Apply tier gating to a tenant's requested [`PromptCaptureMode`].
///
/// Returns the effective mode that callers should use. When the
/// request was downgraded (operator asked for `Raw` on a tier
/// without `audit_capture_raw`), emits a `warn!` log so the
/// silent downgrade is at least visible in journalctl. The
/// caller is expected to memoize this result (call once at
/// daemon startup) so the warning fires once per process, not
/// once per request.
pub fn effective_capture_mode(
    requested: PromptCaptureMode,
    limits: &TierLimits,
) -> PromptCaptureMode {
    match requested {
        PromptCaptureMode::Raw if !limits.audit_capture_raw => {
            tracing::warn!(
                "audit_capture_raw downgraded to redacted on free/paid tier — \
                 set tier=enterprise to enable raw retention"
            );
            PromptCaptureMode::Redacted
        }
        other => other,
    }
}

/// Deployment-wide license mode. Set via `AGENTUM__LICENSE_MODE` env var
/// (or `license_mode: pilot_unlimited` in agentum.yaml). Default: `Licensed`.
///
/// `PilotUnlimited` disables ALL quota/retention caps — every numeric quota
/// returns `Ok(None)` (unlimited) and the audit TTL cap is not applied.
/// Intended for pre-billing self-hosted pilots (e.g., design partners). See N04.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseMode {
    #[default]
    Licensed,
    PilotUnlimited,
}

/// Deployment-wide enforcement mode. Configured via `AgentumConfig` so it
/// can be flipped without per-tenant migration when monetization ships.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuotaEnforcementMode {
    /// Pre-release default. Quota breaches log + emit audit events + surface
    /// `X-Agentum-Quota-Warning` response header, but the operation succeeds.
    #[default]
    Advisory,
    /// Post-billing default. Quota breaches return 429 (numeric) / 403 (boolean).
    Strict,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn each_tier_returns_distinct_limits() {
        let f = limits_for_tier("free");
        let s = limits_for_tier("starter");
        let p = limits_for_tier("pro");
        let e = limits_for_tier("enterprise");
        // Numeric ladders monotonic-ish (enterprise = unlimited).
        assert!(f.max_agents.unwrap() < s.max_agents.unwrap());
        assert!(s.max_agents.unwrap() < p.max_agents.unwrap());
        assert!(e.max_agents.is_none());
        // Free is the most restricted boolean set.
        assert!(!f.allow_scoped_admin_keys);
        assert!(s.allow_scoped_admin_keys);
        assert!(!f.allow_siem_export);
        assert!(p.allow_siem_export);
        // Policy proposals are NOT paywalled — security-critical.
        assert!(f.allow_policy_proposals);
        assert!(s.allow_policy_proposals);
    }

    #[test]
    fn unknown_tier_falls_back_to_free() {
        let unknown = limits_for_tier("garbage_value");
        let free = limits_for_tier("free");
        assert_eq!(unknown, free);
    }

    #[test]
    fn overrides_can_raise_numeric_limit() {
        let mut limits = limits_for_tier("free");
        assert_eq!(limits.max_agents, Some(3));
        limits.apply_overrides(&json!({"max_agents": 100}));
        assert_eq!(limits.max_agents, Some(100));
    }

    #[test]
    fn override_null_means_unlimited() {
        let mut limits = limits_for_tier("free");
        limits.apply_overrides(&json!({"max_agents": null}));
        assert_eq!(limits.max_agents, None);
    }

    #[test]
    fn overrides_can_flip_boolean_features() {
        let mut limits = limits_for_tier("free");
        assert!(!limits.allow_siem_export);
        limits.apply_overrides(&json!({"allow_siem_export": true}));
        assert!(limits.allow_siem_export);
    }

    #[test]
    fn unknown_override_keys_are_ignored() {
        let mut limits = limits_for_tier("free");
        let snapshot = limits.clone();
        limits.apply_overrides(&json!({"this_key_does_not_exist": 999}));
        assert_eq!(limits, snapshot);
    }

    #[test]
    fn effective_audit_ttl_caps_to_tier_when_licensed() {
        let free = limits_for_tier("free");
        assert_eq!(
            free.effective_audit_ttl_days(LicenseMode::Licensed),
            Some(30)
        );
        let pro = limits_for_tier("pro");
        assert_eq!(
            pro.effective_audit_ttl_days(LicenseMode::Licensed),
            Some(365)
        );
    }

    #[test]
    fn effective_audit_ttl_is_uncapped_under_pilot_unlimited() {
        for tier in ["free", "starter", "pro", "enterprise"] {
            let limits = limits_for_tier(tier);
            assert_eq!(
                limits.effective_audit_ttl_days(LicenseMode::PilotUnlimited),
                None,
                "pilot_unlimited must uncap TTL for tier {tier}"
            );
        }
    }

    #[test]
    fn license_mode_default_is_licensed() {
        assert_eq!(LicenseMode::default(), LicenseMode::Licensed);
    }

    #[test]
    fn license_mode_serde_uses_snake_case() {
        assert_eq!(
            serde_json::to_value(LicenseMode::PilotUnlimited).unwrap(),
            json!("pilot_unlimited")
        );
        let parsed: LicenseMode = serde_json::from_value(json!("licensed")).unwrap();
        assert_eq!(parsed, LicenseMode::Licensed);
    }

    #[test]
    fn non_object_overrides_are_no_op() {
        let mut limits = limits_for_tier("free");
        let snapshot = limits.clone();
        limits.apply_overrides(&json!(null));
        limits.apply_overrides(&json!([1, 2, 3]));
        limits.apply_overrides(&json!("not-an-object"));
        assert_eq!(limits, snapshot);
    }

    #[test]
    fn is_within_handles_unlimited() {
        let limits = limits_for_tier("enterprise");
        assert!(limits.is_within(0, limits.max_agents));
        assert!(limits.is_within(999_999, limits.max_agents));
    }

    #[test]
    fn is_within_blocks_at_cap() {
        let limits = limits_for_tier("free"); // max_agents=3
        assert!(limits.is_within(0, limits.max_agents));
        assert!(limits.is_within(2, limits.max_agents));
        assert!(!limits.is_within(3, limits.max_agents));
        assert!(!limits.is_within(99, limits.max_agents));
    }

    #[test]
    fn enforcement_mode_default_is_advisory() {
        assert_eq!(
            QuotaEnforcementMode::default(),
            QuotaEnforcementMode::Advisory
        );
    }

    #[test]
    fn capture_mode_default_is_redacted() {
        assert_eq!(PromptCaptureMode::default(), PromptCaptureMode::Redacted);
    }

    /// eP0c — `from_wire` round-trips `redacted`/`raw` and clamps everything
    /// else (incl. `none`, empty, unknown, mixed case) up to the always-on
    /// redacted request floor.
    #[test]
    fn from_wire_clamps_to_redacted_floor() {
        assert_eq!(PromptCaptureMode::from_wire("raw"), PromptCaptureMode::Raw);
        assert_eq!(PromptCaptureMode::from_wire("RAW"), PromptCaptureMode::Raw);
        assert_eq!(
            PromptCaptureMode::from_wire("redacted"),
            PromptCaptureMode::Redacted
        );
        // `none` is NOT a valid request-floor mode → clamps to redacted.
        assert_eq!(
            PromptCaptureMode::from_wire("none"),
            PromptCaptureMode::Redacted
        );
        // Empty / unknown also clamp to the floor.
        assert_eq!(
            PromptCaptureMode::from_wire(""),
            PromptCaptureMode::Redacted
        );
        assert_eq!(
            PromptCaptureMode::from_wire("bogus"),
            PromptCaptureMode::Redacted
        );
    }

    /// eP0c — `as_str` is the canonical lowercase wire form central ships on
    /// the bundle, and round-trips through `from_wire` for the two valid
    /// request modes.
    #[test]
    fn as_str_round_trips_request_modes() {
        assert_eq!(PromptCaptureMode::Redacted.as_str(), "redacted");
        assert_eq!(PromptCaptureMode::Raw.as_str(), "raw");
        assert_eq!(PromptCaptureMode::None.as_str(), "none");
        for m in [PromptCaptureMode::Redacted, PromptCaptureMode::Raw] {
            assert_eq!(PromptCaptureMode::from_wire(m.as_str()), m);
        }
    }

    /// `Raw` on a tier that does not allow raw audit capture
    /// silently downgrades to `Redacted`. The warn-once log fires
    /// out-of-band; this test asserts the effective-mode value.
    #[test]
    fn raw_downgrades_on_free() {
        let free = limits_for_tier("free");
        assert!(!free.audit_capture_raw);
        let effective = effective_capture_mode(PromptCaptureMode::Raw, &free);
        assert_eq!(effective, PromptCaptureMode::Redacted);
    }

    #[test]
    fn raw_downgrades_on_starter_and_pro() {
        for tier in ["starter", "pro"] {
            let limits = limits_for_tier(tier);
            assert!(
                !limits.audit_capture_raw,
                "tier {tier} unexpectedly grants audit_capture_raw"
            );
            assert_eq!(
                effective_capture_mode(PromptCaptureMode::Raw, &limits),
                PromptCaptureMode::Redacted,
                "tier {tier} should downgrade Raw to Redacted"
            );
        }
    }

    #[test]
    fn raw_passes_through_on_enterprise() {
        let ent = limits_for_tier("enterprise");
        assert!(ent.audit_capture_raw);
        let effective = effective_capture_mode(PromptCaptureMode::Raw, &ent);
        assert_eq!(effective, PromptCaptureMode::Raw);
    }

    #[test]
    fn redacted_and_none_pass_through_unchanged() {
        let free = limits_for_tier("free");
        assert_eq!(
            effective_capture_mode(PromptCaptureMode::Redacted, &free),
            PromptCaptureMode::Redacted
        );
        assert_eq!(
            effective_capture_mode(PromptCaptureMode::None, &free),
            PromptCaptureMode::None
        );
    }

    /// Each tier exposes the two workspace/project quotas
    /// (starter interpolated). Enterprise remains unlimited (`None`)
    /// for both fields.
    #[test]
    fn ws17_workspace_and_project_quotas_per_tier() {
        let free = limits_for_tier("free");
        assert_eq!(free.max_workspaces, Some(1));
        assert_eq!(free.max_projects_per_workspace, Some(10));

        let starter = limits_for_tier("starter");
        assert_eq!(starter.max_workspaces, Some(2));
        assert_eq!(starter.max_projects_per_workspace, Some(25));

        let pro = limits_for_tier("pro");
        assert_eq!(pro.max_workspaces, Some(5));
        assert_eq!(pro.max_projects_per_workspace, Some(50));

        let enterprise = limits_for_tier("enterprise");
        assert_eq!(enterprise.max_workspaces, None);
        assert_eq!(enterprise.max_projects_per_workspace, None);
    }

    /// feature_overrides JSON layer accepts the new quota keys.
    #[test]
    fn ws17_overrides_can_raise_workspace_and_project_quotas() {
        let mut limits = limits_for_tier("free");
        assert_eq!(limits.max_workspaces, Some(1));
        assert_eq!(limits.max_projects_per_workspace, Some(10));
        limits.apply_overrides(&serde_json::json!({
            "max_workspaces": 7,
            "max_projects_per_workspace": 99
        }));
        assert_eq!(limits.max_workspaces, Some(7));
        assert_eq!(limits.max_projects_per_workspace, Some(99));
    }

    /// Explicit `null` in the override JSON clears to unlimited.
    #[test]
    fn ws17_override_null_lifts_workspace_cap() {
        let mut limits = limits_for_tier("free");
        limits.apply_overrides(&serde_json::json!({
            "max_workspaces": null,
            "max_projects_per_workspace": null
        }));
        assert!(limits.max_workspaces.is_none());
        assert!(limits.max_projects_per_workspace.is_none());
    }

    #[test]
    fn audit_capture_raw_overrideable_via_json() {
        let mut limits = limits_for_tier("pro");
        assert!(!limits.audit_capture_raw);
        limits.apply_overrides(&serde_json::json!({"audit_capture_raw": true}));
        assert!(limits.audit_capture_raw);
    }
}
