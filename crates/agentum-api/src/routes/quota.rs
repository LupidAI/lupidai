//! Quota gate helpers for tier-based feature/limit enforcement.
//!
//! Every quota check goes through this module so the advisory-vs-strict
//! enforcement mode is decided in one place. Handlers don't need to know
//! the mode — they just call [`enforce_numeric_quota`] or
//! [`enforce_boolean_feature`] and the helper does the right thing for the
//! current deployment.
//!
//! # Pre-release behavior (advisory mode)
//!
//! In `QuotaEnforcementMode::Advisory` (the pre-release default) every
//! breach:
//!   1. Emits a `TenantQuotaExceeded` audit event tagged with `kind` +
//!      `current` + `limit`.
//!   2. Returns the [`QuotaWarning`] as `Ok(Some(_))` so the caller can
//!      surface it via the `X-Agentum-Quota-Warning` response header.
//!   3. **Allows the operation through** — early adopters never get blocked.
//!
//! # Post-billing behavior (strict mode)
//!
//! When the deployment flips to `Strict`, the same call returns
//! `Err(ApiError(...))`:
//!   - Numeric breach → 422 Unprocessable Entity
//!     (via `AgentumError::Config`; see `error.rs:99-101`).
//!   - Boolean feature disabled → 403 Forbidden
//!     (via `AgentumError::PermissionDenied`).
//!
//! The audit emission is identical in both modes — compliance / billing
//! reconciliation needs the same data either way.

use std::sync::Arc;

use crate::{error::ApiError, state::AppState};
use agentum_core::AgentumError;

/// Structured warning surfaced to the caller in advisory mode.
///
/// Encoded into the `X-Agentum-Quota-Warning` response header as a
/// `kind=current/limit (tier)` string — short, greppable, and lets the
/// frontend render a banner without a separate API call.
#[derive(Debug, Clone)]
pub struct QuotaWarning {
    /// Stable identifier for the gate, e.g. `"max_agents"` or `"allow_siem_export"`.
    pub kind: &'static str,
    /// Current usage at the time of the check. For boolean gates this is
    /// always 0 (the action that would be allowed if the feature were on).
    pub current: u32,
    /// The limit that was breached. `None` for boolean gates (use
    /// [`Self::is_boolean`] to distinguish).
    pub limit: Option<u32>,
    /// Tenant tier for context (so the frontend can render an upgrade CTA).
    pub tier_label: String,
}

impl QuotaWarning {
    pub fn is_boolean(&self) -> bool {
        // A numeric quota always carries a Some(limit). A boolean feature
        // breach uses limit=None and current=0 — only the kind tells us
        // which feature was disabled.
        self.limit.is_none()
    }

    /// Format as a single-line ASCII-safe header value.
    pub fn to_header_value(&self) -> String {
        match self.limit {
            Some(cap) => format!(
                "{}={}/{} ({})",
                self.kind, self.current, cap, self.tier_label
            ),
            None => format!("{}=disabled ({})", self.kind, self.tier_label),
        }
    }
}

/// Enforce a numeric quota. Returns `Ok(None)` when within the limit,
/// `Ok(Some(warning))` when breached in advisory mode, or `Err` in strict mode.
///
/// `kind` is the static field name used in audit + header (e.g. `"max_agents"`).
/// `current` is the usage *before* the action being gated would take effect —
/// so `is_within(current, limit)` returning false means the next action would
/// push usage to `current + 1`, which exceeds `limit`.
///
/// Audit emission happens for every breach regardless of mode — billing /
/// compliance needs the trail either way.
// reason: every parameter is a distinct quota-decision input; bundling adds a
// struct without simplifying the per-call site.
#[allow(clippy::too_many_arguments)]
pub async fn enforce_numeric_quota(
    state: &Arc<AppState>,
    tenant_id: &str,
    actor: &str,
    actor_email: Option<&str>,
    kind: &'static str,
    current: u32,
    limit: Option<u32>,
    tier_label: &str,
) -> Result<Option<QuotaWarning>, ApiError> {
    // Pilot-unlimited license mode: bypass all quota checks (N04 / TB1).
    if state.license_mode == agentum_core::tier_limits::LicenseMode::PilotUnlimited {
        return Ok(None);
    }
    // Within limit → fast path, no audit, no warning.
    if limit.is_none() {
        return Ok(None); // unlimited
    }
    let cap = limit.unwrap();
    if current < cap {
        return Ok(None);
    }

    let warning = QuotaWarning {
        kind,
        current,
        limit,
        tier_label: tier_label.to_string(),
    };

    // Audit emission first — fire-and-forget enough that we don't want a
    // recorder hiccup to block the caller's request.
    emit_quota_exceeded(state, tenant_id, actor, actor_email, &warning).await;

    match state.quota_enforcement_mode {
        agentum_core::QuotaEnforcementMode::Advisory => Ok(Some(warning)),
        agentum_core::QuotaEnforcementMode::Strict => Err(ApiError(AgentumError::Config(format!(
            "{} quota exceeded: {}/{} on tier '{}'. Contact your administrator to raise the limit.",
            kind, current, cap, tier_label
        )))),
    }
}

/// Enforce a boolean feature flag. Returns `Ok(None)` when the feature is
/// enabled, `Ok(Some(warning))` when disabled in advisory mode, or `Err` in
/// strict mode.
///
/// Use this for "module" gates — SIEM export, IDP integration, GitOps
/// policy bundles, compliance profiles. The semantics are: in advisory mode,
/// the action proceeds but a warning is recorded so we know what early-tier
/// tenants are reaching for; in strict mode, the action is blocked.
pub async fn enforce_boolean_feature(
    state: &Arc<AppState>,
    tenant_id: &str,
    actor: &str,
    actor_email: Option<&str>,
    kind: &'static str,
    enabled: bool,
    tier_label: &str,
) -> Result<Option<QuotaWarning>, ApiError> {
    // Pilot-unlimited license mode: bypass all feature gates (N04 / TB1).
    if state.license_mode == agentum_core::tier_limits::LicenseMode::PilotUnlimited {
        return Ok(None);
    }
    if enabled {
        return Ok(None);
    }
    let warning = QuotaWarning {
        kind,
        current: 0,
        limit: None,
        tier_label: tier_label.to_string(),
    };
    emit_quota_exceeded(state, tenant_id, actor, actor_email, &warning).await;

    match state.quota_enforcement_mode {
        agentum_core::QuotaEnforcementMode::Advisory => Ok(Some(warning)),
        agentum_core::QuotaEnforcementMode::Strict => Err(ApiError(AgentumError::PermissionDenied(
            format!(
                "feature '{}' is not available on tier '{}'. Contact your administrator to enable it.",
                kind, tier_label
            ),
        ))),
    }
}

/// Emit a `TenantQuotaExceeded` audit event. Best-effort; recorder failures
/// are swallowed (audit recorder owns its own backpressure / retry path).
async fn emit_quota_exceeded(
    state: &Arc<AppState>,
    tenant_id: &str,
    actor: &str,
    actor_email: Option<&str>,
    warning: &QuotaWarning,
) {
    use agentum_core::models::audit::{AuditEvent, AuditEventType};
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::TenantQuotaExceeded,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: actor.to_string(),
            tool: "quota_check".to_string(),
            resource: format!("quota://{}", warning.kind),
            outcome: "warn".to_string(),
            rule_id: None,
            risk_score: 0.1,
            detail: serde_json::json!({
                "kind": warning.kind,
                "current": warning.current,
                "limit": warning.limit,
                "tier": warning.tier_label,
                "mode": match state.quota_enforcement_mode {
                    agentum_core::QuotaEnforcementMode::Advisory => "advisory",
                    agentum_core::QuotaEnforcementMode::Strict => "strict",
                },
            }),
            user_id: actor_email.map(|s| s.to_string()),
            user_email: actor_email.map(|s| s.to_string()),
            resource_id: Some(warning.kind.to_string()),
            ..AuditEvent::default()
        })
        .await;
}

/// R98 — `max_agents` quota count: non-deleted agents, excluding the
/// endpoint engine's own identity (`identity_kind = 'engine'`, migration 233).
/// Shared with the in-tx count in `projects.rs` so both stay in lock-step.
pub const COUNT_AGENTS_SQL: &str = "SELECT COUNT(*) FROM agents \
     WHERE tenant_id = $1 AND status != 'deleted' AND identity_kind <> 'engine'";

/// Count current registered (non-deleted) agents for a tenant.
pub async fn count_agents(state: &Arc<AppState>, tenant_id: &str) -> Result<u32, ApiError> {
    let n: i64 = sqlx::query_scalar::<_, i64>(COUNT_AGENTS_SQL)
        .bind(tenant_id)
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    Ok(n.max(0) as u32)
}

/// Count active (non-revoked) API keys for a tenant.
pub async fn count_api_keys(state: &Arc<AppState>, tenant_id: &str) -> Result<u32, ApiError> {
    let n: i64 = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM api_keys WHERE tenant_id = $1 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_one(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(n.max(0) as u32)
}

/// Count active operators for a tenant.
pub async fn count_operators(state: &Arc<AppState>, tenant_id: &str) -> Result<u32, ApiError> {
    let n: i64 = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM operators WHERE tenant_id = $1 AND is_active = true",
    )
    .bind(tenant_id)
    .fetch_one(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(n.max(0) as u32)
}

/// Count registered MCP servers for a tenant.
pub async fn count_mcp_servers(state: &Arc<AppState>, tenant_id: &str) -> Result<u32, ApiError> {
    let n: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM mcp_servers WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    Ok(n.max(0) as u32)
}

/// Stable header name used for advisory-mode warnings. The frontend reads
/// this and surfaces a banner without needing a side-channel API call.
pub const QUOTA_WARNING_HEADER: &str = "X-Agentum-Quota-Warning";

/// Fetch the raw tier string from the `tenants` table. Used by gate sites
/// to populate the audit + warning context. On a missing row or DB hiccup,
/// returns an error that callers can map to "unknown" so a recorder issue
/// never silently blocks a request.
pub async fn fetch_tenant_tier(state: &Arc<AppState>, tenant_id: &str) -> Result<String, ApiError> {
    use sqlx::Row as _;
    let row = sqlx::query("SELECT tier FROM tenants WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    Ok(row
        .as_ref()
        .and_then(|r| r.try_get::<String, _>("tier").ok())
        .unwrap_or_else(|| "free".to_string()))
}

// ─── MISSING-8: self-serve tenant quota ──────────────────────────────────────

/// `GET /api/v1/tenant/quota` — the caller's OWN tenant tier + effective limits
/// + current usage.
///
/// This is a narrowed copy of the SuperAdmin `GET /superadmin/tenants/:id/limits`
/// (`routes/superadmin.rs::get_tenant_limits`) with the cross-tenant path
/// removed: the tenant id is sourced STRICTLY from `op.tenant_id`, never a body
/// or path parameter, so an operator can only ever read their own tenant's
/// usage (no cross-tenant leak). Any authenticated operator of the tenant may
/// read it (Viewer+), unlike the SuperAdmin-only limits handler.
///
/// Response:
/// ```json
/// {
///   "tenant_id": "...",
///   "tier": "free",
///   "effective_limits": { TierLimits shape },
///   "usage": { "agents": 2, "operators": 1, "api_keys": 3, "mcp_servers": 0 }
/// }
/// ```
///
/// Cost / token aggregation is intentionally deferred to a later slice (it needs
/// a new `AuditStore` ClickHouse method) — this endpoint covers the Postgres-side
/// numeric quotas only.
pub async fn get_tenant_quota(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    axum::Extension(op): axum::Extension<crate::middleware::OperatorIdentity>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    use crate::middleware::{require_role, OperatorRole};
    require_role(&op, OperatorRole::Viewer)?;

    // STRICT tenant-scope: the caller's own tenant only. No path/body override.
    let tenant_id = op.tenant_id.as_str();

    let tier = fetch_tenant_tier(&state, tenant_id).await?;
    let effective = crate::routes::tenant_settings::effective_limits(&state, tenant_id).await?;

    let usage = serde_json::json!({
        "agents":      count_agents(&state, tenant_id).await?,
        "operators":   count_operators(&state, tenant_id).await?,
        "api_keys":    count_api_keys(&state, tenant_id).await?,
        "mcp_servers": count_mcp_servers(&state, tenant_id).await?,
    });

    Ok(axum::Json(serde_json::json!({
        "tenant_id": tenant_id,
        "tier": tier,
        "effective_limits": effective,
        "usage": usage,
    })))
}

/// Router for the self-serve quota endpoint. Merged into `api_routes()` so it is
/// reachable at `/api/v1/tenant/quota` (and the legacy bare path).
pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new().route("/tenant/quota", get(get_tenant_quota))
}

#[cfg(test)]
mod r98_quota_tests {
    use super::COUNT_AGENTS_SQL;

    /// The quota excludes ONLY typed engine rows (written solely by migration
    /// 233's legacy reconciliation) — never by name/framework, so an
    /// ordinary agent (even one named or claiming to be the engine) is
    /// always counted.
    #[test]
    fn r98_quota_excludes_only_typed_engine_rows() {
        assert!(COUNT_AGENTS_SQL.contains("identity_kind <> 'engine'"));
        assert!(COUNT_AGENTS_SQL.contains("status != 'deleted'"));
        assert!(COUNT_AGENTS_SQL.contains("tenant_id = $1"));
        for forbidden in ["agentum-shield", "name", "framework"] {
            assert!(!COUNT_AGENTS_SQL.contains(forbidden), "{forbidden}");
        }
    }
}
