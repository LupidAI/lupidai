//! Task D — deploy-time governance settings for the bootstrap tenant.
//!
//! `AGENTUM_BOOTSTRAP_ALLOW_SELF_APPROVE_LOW_RISK_SHELL` (Helm
//! `agentum.governance.allowSelfApproveLowRiskShell` in the on-prem chart):
//!
//! * `1` / `true`  → SEED `tenant_settings.allow_self_approve_low_risk_shell = 1`
//! * `0` / `false` → seed it to `0`
//! * unset / blank → no-op
//!
//! Seed-only (fix round 1): the value is written only while the setting is
//! unset (no row / NULL) and the tenant exists — an explicit value (in
//! particular an operator's explicit OFF) is never overridden.
//! * anything else → logged at ERROR, no-op (fail-closed: never turns it ON)
//!
//! Target tenant: `AGENTUM_BOOTSTRAP_ADMIN_TENANT_ID`, default the seeded
//! system tenant (same tenant the first-admin bootstrap uses). The deploy
//! operator owning the Helm release is trusted to own this lever; over the
//! API the setting is enforcement-critical (always two-person). Idempotent:
//! only a real seed logs at WARN + emits an audit event.

use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::SYSTEM_TENANT_ID_STR;
use uuid::Uuid;

use crate::first_admin_bootstrap::ENV_BOOTSTRAP_ADMIN_TENANT_ID;
use crate::state::AppState;

/// Env var carrying the deploy-time self-approval switch.
pub const ENV_ALLOW_SELF_APPROVE_LOW_RISK_SHELL: &str =
    "AGENTUM_BOOTSTRAP_ALLOW_SELF_APPROVE_LOW_RISK_SHELL";

/// Parse the env value. `Ok(None)` = unset/blank (no-op).
pub fn parse_switch(v: Option<&str>) -> Result<Option<bool>, String> {
    match v.map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => Ok(Some(true)),
            "0" | "false" | "off" | "no" => Ok(Some(false)),
            other => Err(format!(
                "{ENV_ALLOW_SELF_APPROVE_LOW_RISK_SHELL} must be 1/0/true/false (got `{other}`)"
            )),
        },
    }
}

/// Outcome of a seed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedOutcome {
    /// The switch was unset (no row / NULL) and is now seeded.
    Seeded,
    /// The switch already holds an explicit value — left untouched (an
    /// operator's explicit OFF is never overridden).
    AlreadySet,
    /// The tenant does not exist — nothing written.
    NoSuchTenant,
}

/// SEED-ONLY (fix round 1): write the switch only when the tenant exists and
/// the setting is unset (no `tenant_settings` row, or the column is NULL).
/// Never overrides an explicit value.
pub async fn seed_switch(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    on: bool,
) -> Result<SeedOutcome, sqlx::Error> {
    let exists: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tenants WHERE CAST(tenant_id AS TEXT) = $1")
            .bind(tenant_id)
            .fetch_one(pool)
            .await?;
    if exists == 0 {
        return Ok(SeedOutcome::NoSuchTenant);
    }
    let want: i16 = if on { 1 } else { 0 };
    let res = sqlx::query(
        "INSERT INTO tenant_settings (tenant_id, allow_self_approve_low_risk_shell, \
           allow_self_approve_low_risk_shell_source, created_at, updated_at) \
         VALUES ($1, $2, 'deployment_seed', NOW(), NOW()) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
           allow_self_approve_low_risk_shell = EXCLUDED.allow_self_approve_low_risk_shell, \
           allow_self_approve_low_risk_shell_source = 'deployment_seed', \
           updated_at = NOW() \
         WHERE tenant_settings.allow_self_approve_low_risk_shell IS NULL",
    )
    .bind(tenant_id)
    .bind(want)
    .execute(pool)
    .await?;
    if res.rows_affected() > 0 {
        return Ok(SeedOutcome::Seeded);
    }
    // Task H2 (migration 229) provenance adoption: a value seeded BEFORE the
    // source column existed has NULL provenance. If it still equals the
    // deploy-config value, record it as the deployment seed (display-only;
    // never changes the value). Anything written after 229 already carries
    // its source and is left alone.
    sqlx::query(
        "UPDATE tenant_settings SET allow_self_approve_low_risk_shell_source = 'deployment_seed' \
         WHERE tenant_id = $1 AND allow_self_approve_low_risk_shell_source IS NULL \
           AND allow_self_approve_low_risk_shell = $2",
    )
    .bind(tenant_id)
    .bind(want)
    .execute(pool)
    .await?;
    Ok(SeedOutcome::AlreadySet)
}

/// Startup hook (called next to `first_admin_bootstrap::run_from_env`).
/// Never fails startup.
pub async fn run_from_env(state: &AppState) {
    let raw = std::env::var(ENV_ALLOW_SELF_APPROVE_LOW_RISK_SHELL).ok();
    let on = match parse_switch(raw.as_deref()) {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(e) => {
            tracing::error!(error = %e, "governance bootstrap: invalid value; setting untouched");
            return;
        }
    };
    let tenant = std::env::var(ENV_BOOTSTRAP_ADMIN_TENANT_ID)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| SYSTEM_TENANT_ID_STR.to_string());
    match seed_switch(&state.workspaces_pg_pool, &tenant, on).await {
        Ok(SeedOutcome::AlreadySet) => {
            tracing::info!(tenant = %tenant,
                "governance bootstrap: allow_self_approve_low_risk_shell already set; left untouched");
        }
        Ok(SeedOutcome::NoSuchTenant) => {
            tracing::warn!(tenant = %tenant,
                "governance bootstrap: bootstrap tenant does not exist; setting not seeded");
        }
        Ok(SeedOutcome::Seeded) => {
            tracing::warn!(tenant = %tenant, enabled = on,
                "governance bootstrap: allow_self_approve_low_risk_shell seeded from deploy config");
            state
                .audit_emitter
                .emit(AuditEvent {
                    event_id: Uuid::new_v4(),
                    event_type: AuditEventType::StateTransition,
                    ts: chrono::Utc::now(),
                    tenant_id: tenant.clone(),
                    actor: "system:bootstrap".to_string(),
                    tool: "tenant_setting_bootstrap".to_string(),
                    resource: format!(
                        "tenant_settings://{tenant}/allow_self_approve_low_risk_shell"
                    ),
                    outcome: "success".to_string(),
                    risk_score: 0.5,
                    detail: serde_json::json!({
                        "setting": "allow_self_approve_low_risk_shell",
                        "enabled": on,
                        "mode": "seed_only",
                        "source": ENV_ALLOW_SELF_APPROVE_LOW_RISK_SHELL,
                    }),
                    ..AuditEvent::default()
                })
                .await;
        }
        Err(e) => {
            tracing::error!(tenant = %tenant, error = %e,
                "governance bootstrap: failed to seed allow_self_approve_low_risk_shell");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_switch_values() {
        assert_eq!(parse_switch(None), Ok(None));
        assert_eq!(parse_switch(Some("  ")), Ok(None));
        assert_eq!(parse_switch(Some("1")), Ok(Some(true)));
        assert_eq!(parse_switch(Some("TRUE")), Ok(Some(true)));
        assert_eq!(parse_switch(Some("0")), Ok(Some(false)));
        assert_eq!(parse_switch(Some("false")), Ok(Some(false)));
        assert!(parse_switch(Some("maybe")).is_err());
    }
}
