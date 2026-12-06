//! M2 — opt-in first-admin bootstrap.
//!
//! Migration `225_neutralise_seeded_default_operators.sql` strips every seeded
//! console operator and its `role_grants`, so a fresh install has NO usable
//! admin grant. This module gives operators an explicit, opt-in way to seed
//! exactly one:
//!
//! * `AGENTUM_BOOTSTRAP_ADMIN_EMAIL` — the operator email to grant. Unset or
//!   blank ⇒ the bootstrap is disabled (the default; nothing happens).
//! * `AGENTUM_BOOTSTRAP_ADMIN_TENANT_ID` — optional tenant; defaults to the
//!   system tenant [`SYSTEM_TENANT_ID_STR`].
//!
//! At API startup, when the email is set AND the tenant holds NO active
//! tenant-scope grant with an admin-class role (`TenantOwner` /
//! `TenantSuperAdmin`, see [`ADMIN_CLASS_ROLES`]), one tenant-scope
//! `role_grants` row is inserted with role [`BOOTSTRAP_ROLE`] and
//! `granted_by_email = 'system_bootstrap'`. Once any admin-class grant exists
//! the bootstrap is a no-op, so it is idempotent across restarts and replicas.
//!
//! **Why `TenantSuperAdmin` and not `TenantOwner`.** The F-58 clamp
//! (`middleware/auth.rs::clamp_against_role_grants`) maps the grant role onto
//! the operator ladder via `operator_role_from_grant_role`: `TenantOwner` →
//! `Owner`, `TenantSuperAdmin` → `SuperAdmin`, and 403s a session whose
//! HMAC-asserted role exceeds its highest grant. Zitadel admin sessions assert
//! `superadmin`, so a `TenantOwner` bootstrap grant would lock the very admin
//! it is meant to let in.
//!
//! N26: whenever the bootstrap is enabled, the target tenant is also ensured
//! to hold an active revision **approval key**
//! (`routes::admin_approval_keys::ensure_tenant_approval_key`), so the first
//! admin can approve revisions without a manual `/approval-keys/mint`.
//!
//! The insert fires the `role_grants_reload_notify` trigger, so every
//! replica's RBAC resolver reloads without a restart. Each time it fires, the
//! bootstrap logs at WARN and emits a `StateTransition` audit event.

use agentum_core::SYSTEM_TENANT_ID_STR;
use uuid::Uuid;

use crate::state::AppState;

/// Env var naming the operator email to bootstrap as first admin.
pub const ENV_BOOTSTRAP_ADMIN_EMAIL: &str = "AGENTUM_BOOTSTRAP_ADMIN_EMAIL";
/// Env var naming the tenant to bootstrap into (default: system tenant).
pub const ENV_BOOTSTRAP_ADMIN_TENANT_ID: &str = "AGENTUM_BOOTSTRAP_ADMIN_TENANT_ID";
/// The role granted. See the module docs for why this is not `TenantOwner`.
pub const BOOTSTRAP_ROLE: &str = "TenantSuperAdmin";
/// `role_grants.granted_by_email` marker for bootstrap-minted grants.
pub const BOOTSTRAP_GRANTED_BY: &str = "system_bootstrap";
/// Tenant-scope roles that count as "an admin already exists".
pub const ADMIN_CLASS_ROLES: [&str; 2] = ["TenantOwner", "TenantSuperAdmin"];

/// Parsed, validated bootstrap configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapAdminConfig {
    /// Lower-cased, trimmed operator email.
    pub email: String,
    /// Target tenant id.
    pub tenant_id: String,
}

/// What the bootstrap should do on this boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapDecision {
    /// `AGENTUM_BOOTSTRAP_ADMIN_EMAIL` unset/blank — feature off.
    Disabled,
    /// The tenant already holds an active admin-class tenant-scope grant.
    AdminExists,
    /// No admin-class grant exists — insert the bootstrap grant.
    Grant,
}

/// Parse the two env values into a config. `Ok(None)` when the email is unset
/// or blank (feature disabled). `Err` for a set-but-invalid value, so a typo
/// is surfaced loudly rather than silently granting nothing.
pub fn parse_config(
    email: Option<&str>,
    tenant_id: Option<&str>,
) -> Result<Option<BootstrapAdminConfig>, String> {
    let email = match email.map(str::trim) {
        None | Some("") => return Ok(None),
        Some(e) => e.to_ascii_lowercase(),
    };
    let valid_email = !email.chars().any(char::is_whitespace)
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty());
    if !valid_email {
        return Err(format!(
            "{ENV_BOOTSTRAP_ADMIN_EMAIL} is not a valid email address"
        ));
    }
    let tenant_id = match tenant_id.map(str::trim) {
        None | Some("") => SYSTEM_TENANT_ID_STR.to_string(),
        Some(t) => Uuid::parse_str(t)
            .map_err(|_| format!("{ENV_BOOTSTRAP_ADMIN_TENANT_ID} must be a UUID, got '{t}'"))?
            .to_string(),
    };
    Ok(Some(BootstrapAdminConfig { email, tenant_id }))
}

/// Pure decision: grant only when enabled AND no admin-class grant exists.
pub fn decide(
    config: Option<&BootstrapAdminConfig>,
    active_admin_grants: i64,
) -> BootstrapDecision {
    match config {
        None => BootstrapDecision::Disabled,
        Some(_) if active_admin_grants > 0 => BootstrapDecision::AdminExists,
        Some(_) => BootstrapDecision::Grant,
    }
}

/// Count active (unexpired) tenant-scope grants with an admin-class role.
async fn count_active_admin_grants(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM role_grants \
         WHERE tenant_id = $1 AND scope_kind = 'tenant' \
           AND role IN ('TenantOwner', 'TenantSuperAdmin') \
           AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
}

/// Insert the bootstrap grant. The `NOT EXISTS` guard re-checks atomically so
/// two replicas booting concurrently cannot both grant; `ON CONFLICT DO
/// NOTHING` absorbs the unique-index race. Returns `true` iff a row was
/// inserted.
async fn insert_bootstrap_grant(
    pool: &sqlx::AnyPool,
    cfg: &BootstrapAdminConfig,
) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        "INSERT INTO role_grants \
           (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         SELECT $1, 'operator', $2, 'TenantSuperAdmin', 'tenant', $1, 'system_bootstrap' \
         WHERE NOT EXISTS ( \
           SELECT 1 FROM role_grants \
           WHERE tenant_id = $1 AND scope_kind = 'tenant' \
             AND role IN ('TenantOwner', 'TenantSuperAdmin') \
             AND (expires_at IS NULL OR expires_at > NOW()) \
         ) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&cfg.tenant_id)
    .bind(&cfg.email)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Run the bootstrap against `state` using the process environment. Never
/// fails startup: a misconfiguration or DB error is logged at ERROR/WARN and
/// the API keeps booting (the operator can fix the env and restart).
pub async fn run_from_env(state: &AppState) {
    let email = std::env::var(ENV_BOOTSTRAP_ADMIN_EMAIL).ok();
    let tenant = std::env::var(ENV_BOOTSTRAP_ADMIN_TENANT_ID).ok();
    let cfg = match parse_config(email.as_deref(), tenant.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "first-admin bootstrap: invalid configuration; skipped");
            return;
        }
    };
    let Some(cfg) = cfg else {
        return;
    };

    // N26 — the bootstrapped tenant must also hold an active approval key,
    // or its first admin can never approve a revision. Idempotent + fail-soft
    // (WARN + `ApprovalKeyMinted` audit only when a key is actually minted).
    // Runs regardless of whether an admin grant already exists: the key is a
    // tenant property, not an admin property.
    let _ = crate::routes::admin_approval_keys::ensure_tenant_approval_key(
        state,
        &cfg.tenant_id,
        BOOTSTRAP_GRANTED_BY,
    )
    .await;

    let existing = match count_active_admin_grants(&state.pool, &cfg.tenant_id).await {
        Ok(n) => n,
        Err(e) => {
            tracing::error!(error = %e, tenant = %cfg.tenant_id,
                "first-admin bootstrap: admin-grant lookup failed; skipped");
            return;
        }
    };
    match decide(Some(&cfg), existing) {
        BootstrapDecision::Disabled => {}
        BootstrapDecision::AdminExists => {
            tracing::info!(tenant = %cfg.tenant_id,
                "first-admin bootstrap: tenant already has an admin-class grant; no-op \
                 (unset {ENV_BOOTSTRAP_ADMIN_EMAIL} to silence)");
        }
        BootstrapDecision::Grant => match insert_bootstrap_grant(&state.pool, &cfg).await {
            Ok(true) => {
                tracing::warn!(
                    email = %cfg.email,
                    tenant = %cfg.tenant_id,
                    role = BOOTSTRAP_ROLE,
                    "first-admin bootstrap: granted {BOOTSTRAP_ROLE} to {} via \
                     {ENV_BOOTSTRAP_ADMIN_EMAIL}; unset it once the first admin has signed in",
                    cfg.email
                );
                emit_bootstrap_audit(state, &cfg).await;
            }
            Ok(false) => {
                tracing::info!(tenant = %cfg.tenant_id,
                    "first-admin bootstrap: an admin grant appeared concurrently; no-op");
            }
            Err(e) => {
                tracing::error!(error = %e, tenant = %cfg.tenant_id,
                    "first-admin bootstrap: grant insert failed");
            }
        },
    }
}

async fn emit_bootstrap_audit(state: &AppState, cfg: &BootstrapAdminConfig) {
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: cfg.tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: BOOTSTRAP_GRANTED_BY.to_string(),
            tool: "tenant.first_admin_bootstrap".to_string(),
            resource: format!("tenant://{}", cfg.tenant_id),
            outcome: "permit".to_string(),
            rule_id: None,
            risk_score: 0.8,
            detail: serde_json::json!({
                "grantee_email": cfg.email,
                "role": BOOTSTRAP_ROLE,
                "scope_kind": "tenant",
                "granted_by_email": BOOTSTRAP_GRANTED_BY,
                "env": ENV_BOOTSTRAP_ADMIN_EMAIL,
            }),
            user_id: Some(cfg.email.clone()),
            user_email: Some(cfg.email.clone()),
            resource_id: Some(cfg.tenant_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_or_blank_email_disables() {
        assert_eq!(parse_config(None, None), Ok(None));
        assert_eq!(parse_config(Some("   "), Some("x")), Ok(None));
        assert_eq!(decide(None, 0), BootstrapDecision::Disabled);
    }

    #[test]
    fn email_is_normalised_and_tenant_defaults_to_system() {
        let cfg = parse_config(Some("  Admin@Example.COM "), None)
            .expect("valid")
            .expect("enabled");
        assert_eq!(cfg.email, "admin@example.com");
        assert_eq!(cfg.tenant_id, SYSTEM_TENANT_ID_STR);
        let blank_tenant = parse_config(Some("a@b.c"), Some(" "))
            .expect("valid")
            .expect("enabled");
        assert_eq!(blank_tenant.tenant_id, SYSTEM_TENANT_ID_STR);
    }

    #[test]
    fn explicit_tenant_is_honoured() {
        let t = "11111111-2222-3333-4444-555555555555";
        let cfg = parse_config(Some("a@b.c"), Some(t))
            .expect("valid")
            .expect("enabled");
        assert_eq!(cfg.tenant_id, t);
    }

    #[test]
    fn invalid_values_are_errors_not_silent() {
        assert!(parse_config(Some("not-an-email"), None).is_err());
        assert!(parse_config(Some("@b.c"), None).is_err());
        assert!(parse_config(Some("a b@c.d"), None).is_err());
        assert!(parse_config(Some("a@b.c"), Some("tenant-demo")).is_err());
    }

    #[test]
    fn grants_only_when_no_admin_exists() {
        let cfg = parse_config(Some("a@b.c"), None)
            .expect("valid")
            .expect("enabled");
        assert_eq!(decide(Some(&cfg), 0), BootstrapDecision::Grant);
        assert_eq!(decide(Some(&cfg), 1), BootstrapDecision::AdminExists);
        assert_eq!(decide(Some(&cfg), 7), BootstrapDecision::AdminExists);
    }

    #[test]
    fn bootstrap_role_is_superadmin_not_owner() {
        // F-58: Zitadel admin sessions assert `superadmin`; a TenantOwner grant
        // clamps at Owner and would 403 the very admin being bootstrapped.
        assert_eq!(BOOTSTRAP_ROLE, "TenantSuperAdmin");
        assert!(ADMIN_CLASS_ROLES.contains(&BOOTSTRAP_ROLE));
        assert!(ADMIN_CLASS_ROLES.contains(&"TenantOwner"));
        assert_eq!(BOOTSTRAP_GRANTED_BY, "system_bootstrap");
    }
}
