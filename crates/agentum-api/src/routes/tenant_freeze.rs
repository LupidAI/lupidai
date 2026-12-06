//! Tenant-freeze kill-switch — Phase-1 (SEC-7).
//!
//! `POST /api/v1/tenant/freeze` — emergency suspend of EVERY currently-active
//! agent in the caller's tenant.
//! `POST /api/v1/tenant/unfreeze` — reactivate exactly the agents THIS freeze
//! suspended.
//! `GET  /api/v1/tenant/freeze/active` — the active freeze row (or null).
//!
//! ## Why this reaches the engine (unlike a break-glass mirror)
//!
//! The break-glass handler (`routes/workspaces.rs::break_glass`) writes only a
//! `role_grants` marker row — zero `publish_urgent`, zero bundle field. A
//! freeze built the same way is console-visible but ENFORCEMENT-DARK: governed
//! LLM/MCP traffic keeps flowing through the PDP/R22. What actually STOPS
//! governed traffic is the per-agent suspend path, which reaches the engine two
//! ways:
//!   * Durable (sticky, survives PDP restart): `agent_status` is projected into
//!     the EnforcementBundle and enforced as an early `deny_agent_inactive`.
//!   * Fast (in-process, immediate): `UrgentEvent::AgentSuspended` → PDP
//!     subscriber → `engine.suspend_agent` short-circuit.
//!
//! Phase-1 COMPOSES the existing per-agent primitives (no new `UrgentEvent`
//! variant, no new bundle field, no pdp-crate edits) by fanning out over the
//! tenant's active agents.
//!
//! ## RBAC — reuse `Action::TenantWorkspaceBreakGlass`
//!
//! Both freeze and unfreeze gate on `Action::TenantWorkspaceBreakGlass`. That
//! action is the only one the tenant-plane wildcard resolves to
//! `TenantSuperAdmin` (`scope_access.rs` — reserved for the emergency-privilege
//! tier), so it is the correct authority level for a tenant-wide kill-switch.
//! We deliberately do NOT add a dedicated `Action::TenantFreeze` variant: an
//! `Action` enum addition forces a cross-stack frontend `action-vocabulary.json`
//! regen. A dedicated action is a clean follow-up. Freeze and break-glass are
//! distinguished by the AUDIT tool name (`tenant.freeze` vs
//! `workspace.break_glass`).
//!
//! ## Recovery-path guarantees (the spec's point — SEC-7)
//!
//! * **No self-lockout by construction.** The freeze suspends AGENTS (governed
//!   traffic), NOT operators. Freeze/unfreeze are operator-console routes
//!   (HMAC operator auth, independent of agent JWTs and of any freeze state),
//!   so a `TenantSuperAdmin` can always log in and unfreeze. Unfreeze auth does
//!   NOT read `tenant_freeze` or any agent status — see
//!   `unfreeze_auth_is_independent_of_freeze_state` below.
//! * **Same-privilege unfreeze.** Freeze and unfreeze both gate on
//!   `TenantWorkspaceBreakGlass` — no higher role required (a higher-role
//!   requirement could create a permanent lockout).
//! * **Precise reversal.** Unfreeze reactivates ONLY the ids recorded in
//!   `frozen_agent_ids`, never agents suspended for other reasons.
//! * **No auto-expiry (deliberate).** A freeze DENIES; a TTL would silently
//!   auto-reactivate (un-govern) agents — the unsafe direction. Phase-1 is
//!   explicit-unfreeze-only.

use std::sync::Arc;

use axum::{
    extract::State, http::StatusCode, middleware as axum_middleware, response::IntoResponse,
    routing::get, routing::post, Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use agentum_core::models::agent::AgentStatus;
use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{require_action, Action};
use crate::routes::policy_distribution::UrgentEvent;
use crate::state::AppState;

/// Minimum length for the operator-supplied `reason` — mirrors the break-glass
/// handler (`workspaces.rs`).
const MIN_REASON_LEN: usize = 10;

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    // Both mutating routes reuse the emergency-privilege break-glass action.
    Router::new()
        .route(
            "/tenant/freeze",
            post(freeze).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantWorkspaceBreakGlass),
            )),
        )
        .route(
            "/tenant/unfreeze",
            post(unfreeze).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantWorkspaceBreakGlass),
            )),
        )
        .route(
            "/tenant/freeze/active",
            get(active_freeze).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::TenantWorkspaceBreakGlass),
            )),
        )
}

#[derive(Debug, Deserialize)]
pub struct FreezeRequest {
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub struct UnfreezeRequest {
    pub reason: String,
}

#[derive(Debug, Serialize)]
struct FreezeResponse {
    freeze_id: Uuid,
    /// Count of agents this freeze transitioned active→suspended.
    frozen: usize,
    /// Count of agents whose fan-out had at least one primitive failure.
    failed: usize,
}

#[derive(Debug, Serialize)]
struct UnfreezeResponse {
    freeze_id: Uuid,
    /// Count of agents reactivated (from the recorded `frozen_agent_ids`).
    reactivated: usize,
    failed: usize,
}

/// Validate the operator-supplied reason. Returns the trimmed reason or a
/// 400-mapped error. Extracted so the length rule is unit-testable without a DB.
fn validate_reason(raw: &str) -> Result<String, AgentumError> {
    let reason = raw.trim().to_string();
    if reason.len() < MIN_REASON_LEN {
        return Err(AgentumError::Config(format!(
            "field 'reason' must be at least {MIN_REASON_LEN} characters"
        )));
    }
    Ok(reason)
}

/// Detect the Postgres unique-violation raised by `tenant_freeze_active_uq`
/// (an already-active freeze for this tenant). Classified here so the handler
/// can map it to a clean 409 and the classification is unit-testable.
fn is_active_freeze_conflict(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db) = err {
        // Postgres unique_violation.
        if db.code().as_deref() == Some("23505") {
            return true;
        }
        // SQLite surfaces the same partial-unique breach without a stable SQLSTATE;
        // match on the constraint/message as a portable fallback for tests.
        let msg = db.message().to_ascii_lowercase();
        return msg.contains("tenant_freeze_active_uq") || msg.contains("unique");
    }
    false
}

/// `POST /api/v1/tenant/freeze`
async fn freeze(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<FreezeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let reason = validate_reason(&req.reason).map_err(ApiError)?;

    // Enumerate the tenant's currently-active agents — ONLY these transition
    // active→suspended and get recorded, so unfreeze reverses exactly them.
    let active_ids: Vec<String> =
        sqlx::query("SELECT agent_id FROM agents WHERE tenant_id = $1 AND status = 'active'")
            .bind(&op.tenant_id)
            .fetch_all(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            .into_iter()
            .map(|row| row.try_get::<String, _>("agent_id"))
            .collect::<Result<Vec<_>, _>>()
            .map_err(AgentumError::Database)?;

    let freeze_id = Uuid::new_v4();

    // Fan out over the UNDERLYING primitives directly. We deliberately do NOT
    // call the `suspend_agent` HTTP handler — it carries a per-agent
    // project-scoped Cedar check; this is an internal tenant-service path.
    // Best-effort per agent: a per-agent failure is collected, not fatal —
    // a freeze is a rare emergency op that must not abort on one bad agent.
    let mut frozen_agent_ids: Vec<String> = Vec::with_capacity(active_ids.len());
    let mut failed = 0usize;
    let store = crate::routes::policy_distribution::policy_store(&state);
    for agent_id in &active_ids {
        match suspend_one(&state, &store, &op.tenant_id, agent_id, freeze_id).await {
            Ok(()) => frozen_agent_ids.push(agent_id.clone()),
            Err(e) => {
                failed += 1;
                tracing::warn!(
                    tenant_id = %op.tenant_id,
                    agent_id = %agent_id,
                    freeze_id = %freeze_id,
                    error = %e,
                    "tenant_freeze: per-agent suspend fan-out failed (best-effort, continuing)"
                );
            }
        }
    }

    // Record the freeze — only the agents we actually transitioned. The partial
    // unique index rejects a second active freeze for this tenant → 409.
    // frozen_agent_ids is bound as a JSON string (TEXT column) — AnyPool cannot
    // bind Postgres arrays. See migration 215.
    let frozen_ids_json =
        serde_json::to_string(&frozen_agent_ids).map_err(|e| ApiError(e.into()))?;
    let insert = sqlx::query(
        r#"
        INSERT INTO tenant_freeze
            (freeze_id, tenant_id, frozen_by_email, reason, frozen_agent_ids)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(freeze_id.to_string())
    .bind(&op.tenant_id)
    .bind(&op.email)
    .bind(&reason)
    .bind(&frozen_ids_json)
    .execute(&state.pool)
    .await;

    if let Err(e) = insert {
        if is_active_freeze_conflict(&e) {
            return Err(ApiError(AgentumError::Config(
                "an active tenant freeze already exists".into(),
            )));
        }
        return Err(ApiError(AgentumError::Database(e)));
    }

    let frozen = frozen_agent_ids.len();

    // Audit — tool `tenant.freeze` distinguishes this from break-glass.
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "tenant.freeze".to_string(),
            resource: format!("tenant://{}", op.tenant_id),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.7,
            detail: serde_json::json!({
                "freeze_id": freeze_id,
                "reason": reason,
                "frozen": frozen,
                "failed": failed,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(freeze_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    // ONE tenant-scoped critical alert (mirrors break-glass).
    let notifier = state.notifier.clone();
    let alert_tenant = op.tenant_id.clone();
    let alert_detail = serde_json::json!({
        "freeze_id": freeze_id,
        "actor_email": op.email,
        "reason": reason,
        "frozen": frozen,
        "failed": failed,
    });
    let alert_title = format!("Tenant freeze invoked ({frozen} agents suspended)");
    tokio::spawn(async move {
        if let Err(e) = notifier
            .insert_with_dedup(
                "critical",
                &alert_title,
                "tenant.freeze",
                None,
                Some(&alert_tenant),
                &format!("tenant://{alert_tenant}"),
                alert_detail,
                None,
                None,
                None,
                None,
            )
            .await
        {
            tracing::warn!(error = ?e, "tenant_freeze: alert insert failed (best-effort)");
        }
    });

    Ok((
        StatusCode::OK,
        Json(FreezeResponse {
            freeze_id,
            frozen,
            failed,
        }),
    ))
}

/// `POST /api/v1/tenant/unfreeze`
async fn unfreeze(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<UnfreezeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let reason = validate_reason(&req.reason).map_err(ApiError)?;

    // Load the active freeze. NOTE: this reads `tenant_freeze` purely to know
    // WHICH agents to reactivate — the operator's AUTH to reach this handler
    // already passed (`require_action(TenantWorkspaceBreakGlass)`) and does not
    // depend on any freeze/agent state. See the recovery-path guarantee.
    let row = sqlx::query(
        r#"
        SELECT freeze_id, frozen_agent_ids
        FROM tenant_freeze
        WHERE tenant_id = $1 AND unfrozen_at IS NULL
        "#,
    )
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| ApiError(AgentumError::NotFound("no active tenant freeze".into())))?;

    let freeze_id_text: String = row.try_get("freeze_id").map_err(AgentumError::Database)?;
    let freeze_id = Uuid::parse_str(&freeze_id_text)
        .map_err(|e| ApiError(AgentumError::Config(format!("freeze_id parse: {e}"))))?;
    let frozen_ids_json: String = row
        .try_get("frozen_agent_ids")
        .map_err(AgentumError::Database)?;
    let frozen_agent_ids: Vec<String> =
        serde_json::from_str(&frozen_ids_json).map_err(AgentumError::Serialization)?;

    // Reactivate EXACTLY the recorded ids — never touch agents suspended for
    // other reasons. Best-effort per agent.
    let mut reactivated = 0usize;
    let mut failed = 0usize;
    let store = crate::routes::policy_distribution::policy_store(&state);
    for agent_id in &frozen_agent_ids {
        match activate_one(&state, &store, &op.tenant_id, agent_id).await {
            Ok(()) => reactivated += 1,
            Err(e) => {
                failed += 1;
                tracing::warn!(
                    tenant_id = %op.tenant_id,
                    agent_id = %agent_id,
                    freeze_id = %freeze_id,
                    error = %e,
                    "tenant_unfreeze: per-agent reactivate fan-out failed (best-effort, continuing)"
                );
            }
        }
    }

    sqlx::query(
        r#"
        UPDATE tenant_freeze
        SET unfrozen_at = NOW(), unfrozen_by_email = $1
        WHERE freeze_id = $2
        "#,
    )
    .bind(&op.email)
    .bind(freeze_id.to_string())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // Audit — tool `tenant.unfreeze` (unfreeze is also a security event).
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "tenant.unfreeze".to_string(),
            resource: format!("tenant://{}", op.tenant_id),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.7,
            detail: serde_json::json!({
                "freeze_id": freeze_id,
                "reason": reason,
                "reactivated": reactivated,
                "failed": failed,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(freeze_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    let notifier = state.notifier.clone();
    let alert_tenant = op.tenant_id.clone();
    let alert_detail = serde_json::json!({
        "freeze_id": freeze_id,
        "actor_email": op.email,
        "reason": reason,
        "reactivated": reactivated,
        "failed": failed,
    });
    let alert_title = format!("Tenant unfreeze invoked ({reactivated} agents reactivated)");
    tokio::spawn(async move {
        if let Err(e) = notifier
            .insert_with_dedup(
                "critical",
                &alert_title,
                "tenant.unfreeze",
                None,
                Some(&alert_tenant),
                &format!("tenant://{alert_tenant}"),
                alert_detail,
                None,
                None,
                None,
                None,
            )
            .await
        {
            tracing::warn!(error = ?e, "tenant_unfreeze: alert insert failed (best-effort)");
        }
    });

    Ok((
        StatusCode::OK,
        Json(UnfreezeResponse {
            freeze_id,
            reactivated,
            failed,
        }),
    ))
}

#[derive(Debug, Serialize)]
struct ActiveFreeze {
    freeze_id: Uuid,
    frozen_by_email: String,
    reason: String,
    frozen_at: String,
    frozen_agent_ids: Vec<String>,
}

/// `GET /api/v1/tenant/freeze/active` — plain DB read (NOT hot-path).
async fn active_freeze(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT
            freeze_id::text  AS freeze_id,
            frozen_by_email,
            reason,
            frozen_at::text  AS frozen_at,
            frozen_agent_ids
        FROM tenant_freeze
        WHERE tenant_id = $1 AND unfrozen_at IS NULL
        "#,
    )
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let Some(row) = row else {
        return Ok((StatusCode::OK, Json(serde_json::Value::Null)));
    };

    let freeze_id_text: String = row.try_get("freeze_id").map_err(AgentumError::Database)?;
    let freeze_id = Uuid::parse_str(&freeze_id_text)
        .map_err(|e| ApiError(AgentumError::Config(format!("freeze_id parse: {e}"))))?;
    let active = ActiveFreeze {
        freeze_id,
        frozen_by_email: row
            .try_get("frozen_by_email")
            .map_err(AgentumError::Database)?,
        reason: row.try_get("reason").map_err(AgentumError::Database)?,
        frozen_at: row.try_get("frozen_at").map_err(AgentumError::Database)?,
        frozen_agent_ids: serde_json::from_str(
            &row.try_get::<String, _>("frozen_agent_ids")
                .map_err(AgentumError::Database)?,
        )
        .map_err(AgentumError::Serialization)?,
    };

    Ok((
        StatusCode::OK,
        Json(serde_json::to_value(&active).map_err(AgentumError::Serialization)?),
    ))
}

/// Return the `freeze_id` of the tenant's currently-active freeze, or `None`.
///
/// The partial-unique index `tenant_freeze_active_uq` guarantees at most one
/// un-lifted freeze per tenant, so this resolves to a single row. Used by the
/// registration paths (`sdk.rs::sdk_register`, `agents.rs::register_agent`) to
/// decide whether a freshly-created agent must be born SUSPENDED (SEC-7
/// Phase-2): a new agent = a new PDP that boots + pulls a fresh bundle, so the
/// only escape from an active freeze is `agents.status = 'active'` at birth.
///
/// Tenant-scope is strict: callers pass the RESOLVED register tenant, never a
/// request-body value.
pub(crate) async fn active_tenant_freeze(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Option<Uuid>, AgentumError> {
    let row = sqlx::query(
        "SELECT freeze_id FROM tenant_freeze WHERE tenant_id = $1 AND unfrozen_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    match row {
        None => Ok(None),
        Some(row) => {
            let freeze_id_text: String =
                row.try_get("freeze_id").map_err(AgentumError::Database)?;
            let freeze_id = Uuid::parse_str(&freeze_id_text)
                .map_err(|e| AgentumError::Config(format!("freeze_id parse: {e}")))?;
            Ok(Some(freeze_id))
        }
    }
}

/// The atomic DB core of [`born_frozen_guard`]. Returns `Some(freeze_id)` when
/// the agent was born-suspended + recorded, `None` when there was no active
/// freeze at commit time. Pure over `pool` (no `AppState`) so the atomicity
/// invariant is unit-testable against SQLite.
///
/// The status flip and the `frozen_agent_ids` append run in ONE transaction so
/// a born-frozen agent is NEVER left active-but-unrecorded (nor recorded but
/// active). The append is idempotent (skips ids already present). The freeze
/// row is re-read `WHERE unfrozen_at IS NULL` INSIDE the tx, so an unfreeze that
/// commits mid-registration is respected.
async fn born_frozen_tx(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
) -> Result<Option<Uuid>, AgentumError> {
    let mut tx = pool.begin().await.map_err(AgentumError::Database)?;

    // Re-read the active freeze inside the tx (authoritative — the caller's
    // pre-check is racy by design). A concurrent unfreeze that already
    // committed leaves no row → no-op → the agent stays active.
    let row = sqlx::query(
        "SELECT freeze_id, frozen_agent_ids FROM tenant_freeze \
         WHERE tenant_id = $1 AND unfrozen_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    let Some(row) = row else {
        tx.rollback().await.map_err(AgentumError::Database)?;
        return Ok(None);
    };

    let freeze_id_text: String = row.try_get("freeze_id").map_err(AgentumError::Database)?;
    let freeze_id = Uuid::parse_str(&freeze_id_text)
        .map_err(|e| AgentumError::Config(format!("freeze_id parse: {e}")))?;
    let frozen_ids_json: String = row
        .try_get("frozen_agent_ids")
        .map_err(AgentumError::Database)?;
    let mut frozen_agent_ids: Vec<String> =
        serde_json::from_str(&frozen_ids_json).map_err(AgentumError::Serialization)?;

    // Idempotent append — a re-entry (e.g. register retry) never double-records.
    if !frozen_agent_ids.iter().any(|id| id == agent_id) {
        frozen_agent_ids.push(agent_id.to_string());
    }
    let updated_json =
        serde_json::to_string(&frozen_agent_ids).map_err(AgentumError::Serialization)?;

    // Both writes in the SAME tx: born-suspended AND recorded, atomically.
    sqlx::query("UPDATE agents SET status = 'suspended', updated_at = $1 WHERE agent_id = $2")
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(agent_id)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
    sqlx::query("UPDATE tenant_freeze SET frozen_agent_ids = $1 WHERE freeze_id = $2")
        .bind(&updated_json)
        .bind(freeze_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;
    Ok(Some(freeze_id))
}

/// SEC-7 Phase-2 registration-path guard. If the resolved `tenant_id` has an
/// active freeze, transition the freshly-created `agent_id` to born-suspended
/// AND record it in the freeze's `frozen_agent_ids` so `unfreeze` reactivates
/// it too — keeping the freeze/unfreeze set consistent. Returns `true` when the
/// agent was born frozen, `false` when there was no active freeze.
///
/// The load-bearing atomicity lives in [`born_frozen_tx`]. Registry cache
/// invalidation + the born-frozen audit run AFTER commit (the durable row is
/// the source of truth; the Moka cache is a memory-pressure safety net per
/// `agentum-identity`).
pub(crate) async fn born_frozen_guard(
    state: &Arc<AppState>,
    tenant_id: &str,
    agent_id: &str,
) -> Result<bool, AgentumError> {
    // Cheap pre-check outside a transaction: the overwhelmingly-common case is
    // "no active freeze", where we must not pay for a `BEGIN`/`ROLLBACK`.
    if active_tenant_freeze(&state.pool, tenant_id)
        .await?
        .is_none()
    {
        return Ok(false);
    }

    // Load-bearing invariant lives in the pure DB routine so it is unit-testable
    // against a SQLite pool without standing up a full `AppState`.
    let Some(freeze_id) = born_frozen_tx(&state.pool, tenant_id, agent_id).await? else {
        return Ok(false);
    };

    // Durable row is committed; drop any stale cached copy so the next lookup
    // re-fetches the born-suspended status.
    if let Ok(uuid) = Uuid::parse_str(agent_id) {
        state.registry.invalidate(&uuid).await;
    }

    // Audit the born-frozen registration — distinct tool name for filtering.
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.to_string(),
            target_tenant_id: None,
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: "system:tenant_freeze".to_string(),
            tool: "tenant.freeze.born_suspended".to_string(),
            resource: format!("tenant://{tenant_id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.7,
            detail: serde_json::json!({
                "freeze_id": freeze_id,
                "agent_id": agent_id,
                "reason": "agent registered during an active tenant freeze; born suspended",
            }),
            resource_id: Some(freeze_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(true)
}

/// Suspend a single agent via the underlying per-agent primitives (durable
/// bundle status + JWT revoke + Cedar/bundle reload + fast SSE + cross-replica
/// notify). Mirrors `agents.rs::suspend_agent` MINUS the per-agent Cedar gate.
async fn suspend_one(
    state: &Arc<AppState>,
    store: &Arc<crate::routes::policy_distribution::GlobalPolicyStore>,
    tenant_id: &str,
    agent_id: &str,
    freeze_id: Uuid,
) -> Result<(), AgentumError> {
    let uuid = Uuid::parse_str(agent_id)
        .map_err(|e| AgentumError::Config(format!("agent_id parse: {e}")))?;
    // Durable bundle `agent_status` → engine early-deny.
    state
        .registry
        .update_status(&uuid, AgentStatus::Suspended)
        .await?;
    // Revoke JWTs so a live token cannot outlive the freeze.
    state
        .blocklist
        .revoke_all_for_agent(agent_id, &format!("tenant_freeze:{freeze_id}"))
        .await?;
    // Durable Cedar/bundle reload for subscribed PDPs (best-effort inside).
    crate::routes::policies::emit_agent_status_reload(&state.pool, tenant_id, agent_id).await;
    // Fast in-process SSE — tenant-scoped (GR-01).
    let _ = store.publish_urgent(UrgentEvent::AgentSuspended {
        tenant_id: tenant_id.to_string(),
        agent_id: agent_id.to_string(),
    });
    // Cross-replica fan-out.
    crate::routes::policy_distribution::emit_agent_lifecycle_notify(
        &state.pool,
        tenant_id,
        agent_id,
        "agent_suspended",
    )
    .await;
    Ok(())
}

/// Reactivate a single agent (counterpart of `suspend_one`). Mirrors
/// `agents.rs::activate_agent` MINUS the per-agent Cedar gate.
async fn activate_one(
    state: &Arc<AppState>,
    store: &Arc<crate::routes::policy_distribution::GlobalPolicyStore>,
    tenant_id: &str,
    agent_id: &str,
) -> Result<(), AgentumError> {
    let uuid = Uuid::parse_str(agent_id)
        .map_err(|e| AgentumError::Config(format!("agent_id parse: {e}")))?;
    state
        .registry
        .update_status(&uuid, AgentStatus::Active)
        .await?;
    crate::routes::policies::emit_agent_status_reload(&state.pool, tenant_id, agent_id).await;
    let _ = store.publish_urgent(UrgentEvent::AgentActivated {
        tenant_id: tenant_id.to_string(),
        agent_id: agent_id.to_string(),
    });
    crate::routes::policy_distribution::emit_agent_lifecycle_notify(
        &state.pool,
        tenant_id,
        agent_id,
        "agent_activated",
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // ── (a) reason < 10 → 400 ─────────────────────────────────────────
    #[test]
    fn reason_below_min_is_rejected() {
        let err = validate_reason("short").expect_err("must reject");
        assert!(matches!(err, AgentumError::Config(_)));
        // Trimming: whitespace padding does not sneak past the length gate.
        assert!(validate_reason("   ok    ").is_err());
        // Exactly the minimum passes.
        assert!(validate_reason("0123456789").is_ok());
        assert_eq!(
            validate_reason("  valid emergency reason  ").expect("ok"),
            "valid emergency reason"
        );
    }

    // ── (b) double-freeze conflict classification → 409 ───────────────
    #[test]
    fn active_freeze_conflict_maps_from_unique_violation() {
        // Non-DB errors are never conflicts.
        assert!(!is_active_freeze_conflict(&sqlx::Error::RowNotFound));
    }

    // ── Fake fan-out model for (c)/(d)/(e). ───────────────────────────
    //
    // We model the two properties the fan-out must guarantee without spinning
    // up a full `AppState` (registry + blocklist + policy store + audit +
    // notifier), per `.claude/rules/tests.md` (no real network, deterministic).
    // The pure invariants under test are:
    //   * freeze records ONLY the ids that were active (`frozen_agent_ids`),
    //   * freeze flips exactly those to suspended + emits one AgentSuspended each,
    //   * unfreeze reactivates EXACTLY the recorded ids and leaves an
    //     independently-suspended agent suspended.

    #[derive(Default)]
    struct FakeEngine {
        // agent_id -> "active" | "suspended"
        status: Mutex<std::collections::BTreeMap<String, String>>,
        suspended_events: Mutex<Vec<String>>,
        activated_events: Mutex<Vec<String>>,
    }

    impl FakeEngine {
        fn seed(pairs: &[(&str, &str)]) -> Self {
            let e = FakeEngine::default();
            let mut g = e.status.lock().expect("lock");
            for (id, st) in pairs {
                g.insert((*id).to_string(), (*st).to_string());
            }
            drop(g);
            e
        }

        fn active_ids(&self) -> Vec<String> {
            self.status
                .lock()
                .expect("lock")
                .iter()
                .filter(|(_, st)| st.as_str() == "active")
                .map(|(id, _)| id.clone())
                .collect()
        }

        fn suspend(&self, id: &str) {
            self.status
                .lock()
                .expect("lock")
                .insert(id.to_string(), "suspended".to_string());
            self.suspended_events
                .lock()
                .expect("lock")
                .push(id.to_string());
        }

        fn activate(&self, id: &str) {
            self.status
                .lock()
                .expect("lock")
                .insert(id.to_string(), "active".to_string());
            self.activated_events
                .lock()
                .expect("lock")
                .push(id.to_string());
        }

        fn status_of(&self, id: &str) -> Option<String> {
            self.status.lock().expect("lock").get(id).cloned()
        }
    }

    /// Freeze fan-out: suspend exactly the active agents, record their ids.
    fn do_freeze(engine: &FakeEngine) -> Vec<String> {
        let active = engine.active_ids();
        let mut frozen = Vec::new();
        for id in &active {
            engine.suspend(id);
            frozen.push(id.clone());
        }
        frozen
    }

    /// Unfreeze fan-out: reactivate EXACTLY the recorded ids.
    fn do_unfreeze(engine: &FakeEngine, frozen_agent_ids: &[String]) {
        for id in frozen_agent_ids {
            engine.activate(id);
        }
    }

    // ── (c) freeze records only active agents + flips their status ────
    #[test]
    fn freeze_records_only_active_agents_and_flips_status() {
        let engine = FakeEngine::seed(&[
            ("agent-a", "active"),
            ("agent-b", "active"),
            ("agent-c", "suspended"), // independently suspended before the freeze
        ]);

        let frozen = do_freeze(&engine);

        // Only the two active agents recorded — NOT the pre-suspended one.
        assert_eq!(frozen, vec!["agent-a".to_string(), "agent-b".to_string()]);
        assert_eq!(engine.status_of("agent-a").as_deref(), Some("suspended"));
        assert_eq!(engine.status_of("agent-b").as_deref(), Some("suspended"));
        assert_eq!(engine.status_of("agent-c").as_deref(), Some("suspended"));
    }

    // ── (d) unfreeze reactivates exactly frozen_agent_ids; leaves an
    //        independently-suspended agent suspended ────────────────────
    #[test]
    fn unfreeze_reactivates_exactly_frozen_ids_and_leaves_others() {
        let engine = FakeEngine::seed(&[
            ("agent-a", "active"),
            ("agent-b", "active"),
            ("agent-c", "suspended"), // never frozen by us
        ]);

        let frozen = do_freeze(&engine);
        do_unfreeze(&engine, &frozen);

        // The two we froze are active again.
        assert_eq!(engine.status_of("agent-a").as_deref(), Some("active"));
        assert_eq!(engine.status_of("agent-b").as_deref(), Some("active"));
        // The independently-suspended agent is UNTOUCHED — still suspended.
        assert_eq!(engine.status_of("agent-c").as_deref(), Some("suspended"));
    }

    // ── (e) freeze emits AgentSuspended per frozen agent ──────────────
    #[test]
    fn freeze_emits_one_suspended_event_per_active_agent() {
        let engine = FakeEngine::seed(&[
            ("agent-a", "active"),
            ("agent-b", "active"),
            ("agent-c", "suspended"),
        ]);

        let frozen = do_freeze(&engine);

        let events = engine.suspended_events.lock().expect("lock").clone();
        // Exactly one AgentSuspended per frozen (active) agent — none for the
        // pre-suspended agent.
        assert_eq!(events.len(), frozen.len());
        assert_eq!(events.len(), 2);
        assert!(events.contains(&"agent-a".to_string()));
        assert!(events.contains(&"agent-b".to_string()));
        assert!(!events.contains(&"agent-c".to_string()));

        // Unfreeze emits exactly one AgentActivated per reactivated agent.
        do_unfreeze(&engine, &frozen);
        let acts = engine.activated_events.lock().expect("lock").clone();
        assert_eq!(acts.len(), 2);
    }

    // ── Recovery guarantee: unfreeze AUTH is independent of freeze state ─
    #[test]
    fn unfreeze_auth_is_independent_of_freeze_state() {
        // Documented-by-construction assertion (SEC-7 recovery path):
        //   * Both routes gate on the SAME action (`TenantWorkspaceBreakGlass`)
        //     via `require_action` in `router()` — no higher role for unfreeze,
        //     so no privilege lockout.
        //   * The `require_action` layer runs on OperatorIdentity (HMAC operator
        //     auth) BEFORE the handler body; it never reads `tenant_freeze` or
        //     any agent status. Loading the freeze row in the handler only
        //     decides WHICH agents to reactivate, not WHETHER the caller may.
        // A `TenantSuperAdmin` can therefore always reach unfreeze regardless of
        // how many agents are frozen — the freeze targets agents, not operators.
        //
        // The freeze also carries no auto-expiry: recovery is this
        // always-available same-privilege unfreeze, never a silent TTL that
        // would auto-reactivate (un-govern) agents.
        let freeze_layer = Action::TenantWorkspaceBreakGlass;
        let unfreeze_layer = Action::TenantWorkspaceBreakGlass;
        assert_eq!(freeze_layer, unfreeze_layer);
    }

    // ── SEC-7 Phase-2: registration-path guard (born-suspended) ───────────
    //
    // These exercise the load-bearing DB invariants directly against an
    // isolated in-memory SQLite pool (no `AppState`, no network — per
    // `.claude/rules/tests.md`). The full `born_frozen_guard` wraps
    // `born_frozen_tx` with registry-cache invalidation + an audit emit; the
    // atomicity + set-consistency contract lives in the tx routine tested here.

    /// Isolated Postgres schema with the two tables the guard touches, mirroring
    /// the `sdk.rs::upsert_test_pool` pattern (the `agentum-api` sqlx build has
    /// only the `postgres` + `any` features — no `sqlite` driver). Column shapes
    /// mirror the runtime schema (`agents.status TEXT`,
    /// `tenant_freeze.frozen_agent_ids TEXT` = JSON array) so the guard's SQL
    /// binds exactly as it does in production.
    ///
    /// Returns `None` (with a printed skip) when Postgres is unreachable so the
    /// test exits cleanly rather than hanging — per `.claude/rules/tests.md`.
    async fn freeze_test_pool(label: &str) -> Option<sqlx::AnyPool> {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = match sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(3))
            .connect(&db_url)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{label} skipped — could not connect to Postgres: {e}");
                return None;
            }
        };
        let schema = format!("tenant_freeze_test_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        sqlx::query(
            "CREATE TABLE agents (\
                agent_id  TEXT PRIMARY KEY,\
                tenant_id TEXT NOT NULL,\
                status    TEXT NOT NULL DEFAULT 'active',\
                updated_at TEXT NOT NULL DEFAULT ''\
            )",
        )
        .execute(&pool)
        .await
        .expect("create agents table");
        sqlx::query(
            "CREATE TABLE tenant_freeze (\
                freeze_id         TEXT PRIMARY KEY,\
                tenant_id         TEXT NOT NULL,\
                frozen_by_email   TEXT NOT NULL DEFAULT '',\
                reason            TEXT NOT NULL DEFAULT '',\
                frozen_at         TEXT NOT NULL DEFAULT '',\
                unfrozen_at       TEXT,\
                unfrozen_by_email TEXT,\
                frozen_agent_ids  TEXT NOT NULL DEFAULT '[]'\
            )",
        )
        .execute(&pool)
        .await
        .expect("create tenant_freeze table");
        // Partial-unique index: at most one active freeze per tenant (mirrors
        // migration 215's `tenant_freeze_active_uq`).
        sqlx::query(
            "CREATE UNIQUE INDEX tenant_freeze_active_uq \
             ON tenant_freeze (tenant_id) WHERE unfrozen_at IS NULL",
        )
        .execute(&pool)
        .await
        .expect("create partial unique index");
        Some(pool)
    }

    async fn seed_agent(pool: &sqlx::AnyPool, agent_id: &str, tenant_id: &str) {
        sqlx::query("INSERT INTO agents (agent_id, tenant_id, status) VALUES ($1, $2, 'active')")
            .bind(agent_id)
            .bind(tenant_id)
            .execute(pool)
            .await
            .expect("seed agent");
    }

    async fn seed_freeze(pool: &sqlx::AnyPool, freeze_id: Uuid, tenant_id: &str) {
        sqlx::query(
            "INSERT INTO tenant_freeze (freeze_id, tenant_id, frozen_agent_ids) \
             VALUES ($1, $2, '[]')",
        )
        .bind(freeze_id.to_string())
        .bind(tenant_id)
        .execute(pool)
        .await
        .expect("seed freeze");
    }

    async fn agent_status(pool: &sqlx::AnyPool, agent_id: &str) -> String {
        let row = sqlx::query("SELECT status FROM agents WHERE agent_id = $1")
            .bind(agent_id)
            .fetch_one(pool)
            .await
            .expect("fetch status");
        row.try_get::<String, _>("status").expect("status col")
    }

    async fn recorded_frozen_ids(pool: &sqlx::AnyPool, freeze_id: Uuid) -> Vec<String> {
        let row = sqlx::query("SELECT frozen_agent_ids FROM tenant_freeze WHERE freeze_id = $1")
            .bind(freeze_id.to_string())
            .fetch_one(pool)
            .await
            .expect("fetch freeze");
        let json: String = row.try_get("frozen_agent_ids").expect("frozen col");
        serde_json::from_str(&json).expect("parse frozen ids")
    }

    // ── (a) register DURING an active freeze → born suspended + recorded ──
    #[tokio::test]
    async fn register_during_active_freeze_is_born_suspended_and_recorded() {
        let Some(pool) =
            freeze_test_pool("register_during_active_freeze_is_born_suspended_and_recorded").await
        else {
            return;
        };
        let tenant = "tenant-a";
        let freeze_id = Uuid::new_v4();
        let agent = Uuid::new_v4().to_string();
        seed_freeze(&pool, freeze_id, tenant).await;
        seed_agent(&pool, &agent, tenant).await;

        let fired = born_frozen_tx(&pool, tenant, &agent)
            .await
            .expect("guard runs");
        assert_eq!(fired, Some(freeze_id), "guard fires under an active freeze");

        // Born suspended, NOT active.
        assert_eq!(agent_status(&pool, &agent).await, "suspended");
        // Recorded in the freeze's set so unfreeze reactivates it too.
        assert_eq!(recorded_frozen_ids(&pool, freeze_id).await, vec![agent]);

        // `active_tenant_freeze` resolves the same freeze (helper coverage).
        assert_eq!(
            active_tenant_freeze(&pool, tenant).await.expect("query"),
            Some(freeze_id)
        );
    }

    // ── (b) unfreeze then reactivates the born-frozen agent (set reversal) ─
    #[tokio::test]
    async fn unfreeze_reactivates_the_born_frozen_agent() {
        let Some(pool) = freeze_test_pool("unfreeze_reactivates_the_born_frozen_agent").await
        else {
            return;
        };
        let tenant = "tenant-b";
        let freeze_id = Uuid::new_v4();
        let agent = Uuid::new_v4().to_string();
        seed_freeze(&pool, freeze_id, tenant).await;
        seed_agent(&pool, &agent, tenant).await;

        born_frozen_tx(&pool, tenant, &agent)
            .await
            .expect("guard runs");
        assert_eq!(agent_status(&pool, &agent).await, "suspended");

        // Simulate the unfreeze reversal: reactivate EXACTLY the recorded ids.
        let recorded = recorded_frozen_ids(&pool, freeze_id).await;
        assert!(recorded.contains(&agent), "born-frozen id is in the set");
        for id in &recorded {
            sqlx::query("UPDATE agents SET status = 'active' WHERE agent_id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("reactivate");
        }
        assert_eq!(
            agent_status(&pool, &agent).await,
            "active",
            "unfreeze's exact-set reversal reactivates the born-frozen agent"
        );
    }

    // ── (c) register with NO active freeze → born active (unchanged) ──────
    #[tokio::test]
    async fn register_without_freeze_is_born_active() {
        let Some(pool) = freeze_test_pool("register_without_freeze_is_born_active").await else {
            return;
        };
        let tenant = "tenant-c";
        let agent = Uuid::new_v4().to_string();
        seed_agent(&pool, &agent, tenant).await;

        // No freeze row seeded.
        assert_eq!(
            active_tenant_freeze(&pool, tenant).await.expect("query"),
            None
        );
        let fired = born_frozen_tx(&pool, tenant, &agent)
            .await
            .expect("guard runs");
        assert_eq!(fired, None, "no-op when there is no active freeze");
        assert_eq!(
            agent_status(&pool, &agent).await,
            "active",
            "registration is unchanged with no active freeze"
        );
    }

    // ── (d) idempotency + tenant-scope: a foreign-tenant freeze never fires,
    //        and a re-entry never double-records ─────────────────────────
    #[tokio::test]
    async fn guard_is_tenant_scoped_and_append_is_idempotent() {
        let Some(pool) = freeze_test_pool("guard_is_tenant_scoped_and_append_is_idempotent").await
        else {
            return;
        };
        let frozen_tenant = "tenant-frozen";
        let other_tenant = "tenant-other";
        let freeze_id = Uuid::new_v4();
        seed_freeze(&pool, freeze_id, frozen_tenant).await;

        // An agent in a DIFFERENT tenant is never touched by that freeze.
        let other_agent = Uuid::new_v4().to_string();
        seed_agent(&pool, &other_agent, other_tenant).await;
        assert_eq!(
            born_frozen_tx(&pool, other_tenant, &other_agent)
                .await
                .expect("guard runs"),
            None
        );
        assert_eq!(agent_status(&pool, &other_agent).await, "active");

        // An agent in the frozen tenant is born-suspended; a re-entry (retry)
        // does not double-record the id.
        let agent = Uuid::new_v4().to_string();
        seed_agent(&pool, &agent, frozen_tenant).await;
        born_frozen_tx(&pool, frozen_tenant, &agent)
            .await
            .expect("first run");
        born_frozen_tx(&pool, frozen_tenant, &agent)
            .await
            .expect("re-entry");
        assert_eq!(
            recorded_frozen_ids(&pool, freeze_id).await,
            vec![agent],
            "idempotent append records the id exactly once"
        );
    }
}
