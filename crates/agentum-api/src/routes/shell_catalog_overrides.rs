//! Task D — per-tenant shell command catalog overrides.
//!
//! Routes (tenant-scoped via the operator's own tenant; Owner /
//! TenantSuperAdmin only, verified against `role_grants`):
//!
//! - `GET    /tenant/shell-catalog/overrides`          — list
//! - `GET    /tenant/shell-catalog/overrides/:action`  — one action's view
//! - `PUT    /tenant/shell-catalog/overrides/:action`  — `{tier, reason?}`
//! - `DELETE /tenant/shell-catalog/overrides/:action`  — `{reason?}` (restore catalog)
//!
//! Rules (owner decision 2026-10-07):
//! - Catalog HARD-FLOOR entries can never be overridden → 422.
//! - RAISING risk (new tier riskier than the current effective tier, or a
//!   delete that restores a riskier catalog tier) is written immediately
//!   and audited.
//! - LOWERING risk / classifying an uncatalogued (`unknown`) command
//!   requires a non-empty `reason` and creates a `ShellCatalogOverride`
//!   revision (always-queue; self-approvable only when the tenant's
//!   `allow_self_approve_low_risk_shell` is ON). Applying the revision writes
//!   the override; proposal and apply are audited and raise an alert.
//! - Overrides change the APPROVAL tier only, never parser safety rules.

use std::sync::Arc;

use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;
use agentum_llm_filter::{entry_for_shell_action, Tier, CATALOG_VERSION};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::get,
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::{reject_scoped_key, OperatorIdentity};
use crate::routes::endpoint_observed_commands::central_shell_tool_config;
use crate::shell_tiers::{
    self, is_concrete_shell_sub_action, parse_override_tier, risk_rank, OverrideWrite, TierResolver,
};
use crate::state::AppState;

/// Maximum accepted `reason` length.
const MAX_REASON_LEN: usize = 2000;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/tenant/shell-catalog/overrides", get(list_overrides))
        .route(
            "/tenant/shell-catalog/overrides/:action",
            get(get_override).put(put_override).delete(delete_override),
        )
}

#[derive(Debug, Deserialize)]
pub struct PutOverrideBody {
    pub tier: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DeleteOverrideBody {
    #[serde(default)]
    pub reason: Option<String>,
}

/// What a write does. Pure so the raise/lower matrix is unit-testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OverrideRoute {
    /// Nothing changes.
    Unchanged,
    /// Raises (or keeps) risk — write immediately.
    Immediate,
    /// Lowers risk or classifies `unknown` — approval flow.
    Approval,
}

/// Route a PUT: `current` is the current EFFECTIVE tier, `new` the target.
pub(crate) fn route_put(current: Tier, new: Tier) -> OverrideRoute {
    if current == new {
        OverrideRoute::Unchanged
    } else if risk_rank(new) > risk_rank(current) {
        OverrideRoute::Immediate
    } else {
        // Lower, or equal-rank but classifying an `unknown` command.
        OverrideRoute::Approval
    }
}

/// Route a DELETE (restore `catalog`) of an override at `overridden`.
pub(crate) fn route_delete(overridden: Tier, catalog: Tier) -> OverrideRoute {
    if risk_rank(catalog) >= risk_rank(overridden) {
        OverrideRoute::Immediate
    } else {
        OverrideRoute::Approval
    }
}

/// Owner / TenantSuperAdmin gate: DB-verified tenant-scope grant AND an
/// effective role `min(session role, grant)` of Owner+, no agent-scoped or
/// read-only key (same credential rule as the self-approval gate).
async fn require_override_admin(state: &AppState, op: &OperatorIdentity) -> Result<(), ApiError> {
    reject_scoped_key(op)?;
    crate::middleware::auth::reject_read_only_for_mutation(op).map_err(ApiError)?;
    crate::self_approval::check_approver_credentials(&state.pool, op, &op.tenant_id)
        .await
        .map_err(|r| {
            ApiError(AgentumError::PermissionDenied(format!(
                "shell catalog overrides require a TenantOwner or TenantSuperAdmin ({r})"
            )))
        })
}

fn validate_action(action: &str) -> Result<(), ApiError> {
    let cfg = central_shell_tool_config();
    if !is_concrete_shell_sub_action(&cfg, action) {
        return Err(ApiError(AgentumError::Config(format!(
            "not_a_shell_sub_action: `{action}` must be tool:<shell>:<bin>[:<verb>] of a \
             configured shell tool (no wildcards)"
        ))));
    }
    if crate::shell_tiers::TierResolver::catalog_only(&cfg).hard_floor(action) {
        return Err(ApiError(AgentumError::Config(format!(
            "hard_floor_not_overridable: `{action}` is a catalog hard-floor command and can \
             never be overridden"
        ))));
    }
    Ok(())
}

fn validate_reason(reason: Option<&str>, required: bool) -> Result<Option<String>, ApiError> {
    let r = reason.map(str::trim).filter(|s| !s.is_empty());
    if let Some(r) = r {
        if r.len() > MAX_REASON_LEN {
            return Err(ApiError(AgentumError::Config(format!(
                "reason exceeds {MAX_REASON_LEN} bytes"
            ))));
        }
    }
    if required && r.is_none() {
        return Err(ApiError(AgentumError::Config(
            "reason_required: lowering a command's risk tier (or classifying an uncatalogued \
             command) requires a reason"
                .into(),
        )));
    }
    Ok(r.map(str::to_string))
}

fn db(e: sqlx::Error) -> ApiError {
    ApiError(AgentumError::Database(e))
}

/// Effective view of one action for the response.
async fn action_view(
    state: &AppState,
    tenant_id: &str,
    action: &str,
) -> Result<serde_json::Value, ApiError> {
    let cfg = central_shell_tool_config();
    let overrides = shell_tiers::load_override_map(&state.workspaces_pg_pool, tenant_id)
        .await
        .map_err(db)?;
    let r = TierResolver::with_overrides(&cfg, overrides);
    let (tier, source) = r.effective_tier(action);
    let row = shell_tiers::get_override(&state.workspaces_pg_pool, tenant_id, action)
        .await
        .map_err(db)?;
    let entry = entry_for_shell_action(&cfg, action);
    Ok(json!({
        "action": action,
        "tier": tier.as_str(),
        "tier_source": source,
        "catalog_tier": r.catalog_tier(action).as_str(),
        "hard_floor": r.hard_floor(action),
        "customized": source == "override",
        "catalogued": entry.is_some(),
        // Overrides never add parser flag protection: an uncatalogued command
        // has none (UI warning, owner decision 4).
        "flag_protection": entry.is_some(),
        "catalog_version": CATALOG_VERSION,
        "override": row,
    }))
}

async fn list_overrides(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_override_admin(&state, &op).await?;
    let rows = shell_tiers::list_overrides(&state.workspaces_pg_pool, &op.tenant_id)
        .await
        .map_err(db)?;
    Ok(Json(json!({
        "catalog_version": CATALOG_VERSION,
        "overrides": rows,
    })))
}

async fn get_override(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(action): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_override_admin(&state, &op).await?;
    let cfg = central_shell_tool_config();
    if !is_concrete_shell_sub_action(&cfg, &action) {
        return Err(ApiError(AgentumError::Config(format!(
            "not_a_shell_sub_action: `{action}`"
        ))));
    }
    Ok(Json(action_view(&state, &op.tenant_id, &action).await?))
}

async fn put_override(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(action): Path<String>,
    Json(body): Json<PutOverrideBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_override_admin(&state, &op).await?;
    validate_action(&action)?;
    let new = parse_override_tier(body.tier.trim()).ok_or_else(|| {
        ApiError(AgentumError::Config(
            "tier must be one of low | medium | high".into(),
        ))
    })?;
    let cfg = central_shell_tool_config();
    let overrides = shell_tiers::load_override_map(&state.workspaces_pg_pool, &op.tenant_id)
        .await
        .map_err(db)?;
    let r = TierResolver::with_overrides(&cfg, overrides);
    let (current, current_source) = r.effective_tier(&action);
    let catalog = r.catalog_tier(&action);
    let base_override = crate::self_approval::override_fingerprint(
        shell_tiers::get_override(&state.workspaces_pg_pool, &op.tenant_id, &action)
            .await
            .map_err(db)?
            .as_ref(),
    );

    match route_put(current, new) {
        OverrideRoute::Unchanged => {
            let view = action_view(&state, &op.tenant_id, &action).await?;
            Ok((
                StatusCode::OK,
                Json(json!({"outcome": "unchanged", "view": view})),
            ))
        }
        OverrideRoute::Immediate => {
            let reason = validate_reason(body.reason.as_deref(), false)?;
            shell_tiers::upsert_override(
                &state.workspaces_pg_pool,
                &OverrideWrite {
                    tenant_id: &op.tenant_id,
                    action: &action,
                    tier: new,
                    catalog_tier: catalog,
                    reason: reason.as_deref(),
                    created_by: &op.email,
                    revision_id: None,
                },
            )
            .await
            .map_err(db)?;
            emit_override_audit(
                &state,
                &op.tenant_id,
                &op.email,
                "shell_catalog_override_raised",
                json!({
                    "action": action, "tier": new.as_str(), "previous_tier": current.as_str(),
                    "previous_source": current_source, "catalog_tier": catalog.as_str(),
                    "reason": reason, "catalog_version": CATALOG_VERSION,
                }),
            )
            .await;
            let view = action_view(&state, &op.tenant_id, &action).await?;
            Ok((
                StatusCode::OK,
                Json(json!({"outcome": "applied", "view": view})),
            ))
        }
        OverrideRoute::Approval => {
            let reason = validate_reason(body.reason.as_deref(), true)?;
            let payload = json!({
                "op": "upsert",
                "action": action,
                "tier": new.as_str(),
                "reason": reason,
                "previous_tier": current.as_str(),
                "previous_source": current_source,
                "catalog_tier": catalog.as_str(),
                "catalog_version": CATALOG_VERSION,
                "requested_by": op.email,
                "base_override": base_override,
            });
            let revision_id = propose_override_revision(
                &state,
                &op,
                payload.clone(),
                format!("Lower shell command tier: {action} {} → {}", current, new),
            )
            .await?;
            emit_override_audit(
                &state,
                &op.tenant_id,
                &op.email,
                "shell_catalog_override_proposed",
                json!({"revision_id": revision_id, "change": payload}),
            )
            .await;
            alert_override(&state, &op.tenant_id, &action, "proposed", &payload).await;
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "outcome": "queued",
                    "revision_id": revision_id,
                    "awaiting_approval": true,
                    "message": "Lowering a command's risk tier requires approval",
                })),
            ))
        }
    }
}

async fn delete_override(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(action): Path<String>,
    body: Option<Json<DeleteOverrideBody>>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_override_admin(&state, &op).await?;
    validate_action(&action)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let existing = shell_tiers::get_override(&state.workspaces_pg_pool, &op.tenant_id, &action)
        .await
        .map_err(db)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "no override for `{action}`"
            )))
        })?;
    let overridden = parse_override_tier(&existing.tier).unwrap_or(Tier::High);
    let cfg = central_shell_tool_config();
    let catalog = TierResolver::catalog_only(&cfg).catalog_tier(&action);

    match route_delete(overridden, catalog) {
        OverrideRoute::Approval => {
            let reason = validate_reason(body.reason.as_deref(), true)?;
            let payload = json!({
                "op": "delete",
                "action": action,
                "tier": serde_json::Value::Null,
                "reason": reason,
                "previous_tier": overridden.as_str(),
                "previous_source": "override",
                "catalog_tier": catalog.as_str(),
                "catalog_version": CATALOG_VERSION,
                "requested_by": op.email,
                "base_override": crate::self_approval::override_fingerprint(Some(&existing)),
            });
            let revision_id = propose_override_revision(
                &state,
                &op,
                payload.clone(),
                format!("Restore catalog tier (lower risk): {action} {overridden} → {catalog}"),
            )
            .await?;
            emit_override_audit(
                &state,
                &op.tenant_id,
                &op.email,
                "shell_catalog_override_proposed",
                json!({"revision_id": revision_id, "change": payload}),
            )
            .await;
            alert_override(&state, &op.tenant_id, &action, "proposed", &payload).await;
            Ok((
                StatusCode::ACCEPTED,
                Json(
                    json!({"outcome": "queued", "revision_id": revision_id, "awaiting_approval": true}),
                ),
            ))
        }
        _ => {
            shell_tiers::delete_override(&state.workspaces_pg_pool, &op.tenant_id, &action)
                .await
                .map_err(db)?;
            emit_override_audit(
                &state,
                &op.tenant_id,
                &op.email,
                "shell_catalog_override_removed",
                json!({
                    "action": action, "previous_tier": overridden.as_str(),
                    "catalog_tier": catalog.as_str(), "reason": body.reason,
                }),
            )
            .await;
            let view = action_view(&state, &op.tenant_id, &action).await?;
            Ok((
                StatusCode::OK,
                Json(json!({"outcome": "applied", "view": view})),
            ))
        }
    }
}

/// `ApplyStep` — only reachable if the class were ever fast-path eligible
/// (it is not); kept so a future flip still writes through the same path.
struct OverrideApply {
    state: Arc<AppState>,
    tenant_id: String,
    payload: serde_json::Value,
}

#[async_trait::async_trait]
impl agentum_revisions::ApplyStep for OverrideApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        apply_override_payload(&self.state, &self.tenant_id, &self.payload, None, true)
            .await
            .map_err(AgentumError::Config)
    }
}

async fn propose_override_revision(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    payload: serde_json::Value,
    title: String,
) -> Result<Uuid, ApiError> {
    let tenant_uuid = Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(
            "tenant_id is not a UUID; revisions require a tenant-scoped operator".into(),
        ))
    })?;
    let Some((rep_agent, rep_project)) =
        crate::routes::tenant_settings::pick_tenant_representative_agent(
            &state.workspaces_pg_pool,
            tenant_uuid,
        )
        .await
        .map_err(ApiError)?
    else {
        // Fail-closed: no agent to carry the revision ⇒ the approval flow is
        // not expressible, so the lowering is refused (never applied directly).
        return Err(ApiError(AgentumError::Conflict(
            "no_revision_carrier: lowering a command's risk tier needs an approval revision, \
             but the tenant has no project-scoped agent to carry it"
                .into(),
        )));
    };
    let pseudonyms = Arc::new(
        agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao::new(
            state.workspaces_pg_pool.clone(),
            state.revisions_cipher.clone(),
        ),
    );
    let actor_pseudonym_id = crate::orchestrator_glue::resolve_actor_pseudonym(
        &pseudonyms,
        tenant_uuid,
        &op.email,
        Some(&op.email),
        None,
    )
    .await
    .map_err(ApiError)?;
    let input = agentum_revisions::ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: crate::orchestrator_glue::cascade_role_from_operator(&op.role),
        diff_class: agentum_revisions::ProposedDiffClass::ShellCatalogOverride,
        diff_payload: payload.clone(),
        title,
    };
    let outcome = agentum_revisions::propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(state),
        input,
        OverrideApply {
            state: state.clone(),
            tenant_id: op.tenant_id.clone(),
            payload,
        },
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;
    Ok(match outcome {
        agentum_revisions::ProposalOutcome::AppliedLive { revision_id }
        | agentum_revisions::ProposalOutcome::QueuedAwaitingApproval { revision_id } => revision_id,
    })
}

/// Apply an approved `ShellCatalogOverride` payload (queued-apply replay).
/// Re-validates everything (fail-closed): concrete shell sub-action, never a
/// hard floor, valid tier.
pub(crate) async fn apply_override_payload(
    state: &AppState,
    tenant_id: &str,
    payload: &serde_json::Value,
    revision_id: Option<Uuid>,
    enforce_base_cas: bool,
) -> Result<(), String> {
    let action = payload
        .get("action")
        .and_then(serde_json::Value::as_str)
        .ok_or("ShellCatalogOverride replay: missing `action`")?;
    let cfg = central_shell_tool_config();
    if !is_concrete_shell_sub_action(&cfg, action) {
        return Err(format!(
            "ShellCatalogOverride replay: `{action}` is not a shell sub-action"
        ));
    }
    let r = TierResolver::catalog_only(&cfg);
    if r.hard_floor(action) {
        return Err(format!(
            "ShellCatalogOverride replay: `{action}` is hard floor and can never be overridden"
        ));
    }
    // Fix round 1 + Task M #4: compare-and-swap. The base compare and the
    // write run on ONE transaction holding the per-(tenant, action) advisory
    // lock AND the live row (`SELECT … FOR UPDATE`), so the immediate
    // (non-revision) override writers cannot interleave between compare and
    // write. A "no row" baseline inserts with `ON CONFLICT DO NOTHING`: a
    // concurrently inserted row is refused as stale, never clobbered.
    let by = payload
        .get("requested_by")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("system:revisions_apply");
    let op = payload.get("op").and_then(serde_json::Value::as_str);
    let upsert_tier = match op {
        Some("upsert") => Some(
            payload
                .get("tier")
                .and_then(serde_json::Value::as_str)
                .and_then(parse_override_tier)
                .ok_or("ShellCatalogOverride replay: invalid `tier`")?,
        ),
        Some("delete") => None,
        _ => return Err("ShellCatalogOverride replay: invalid `op`".to_string()),
    };
    let reason = payload.get("reason").and_then(serde_json::Value::as_str);

    let mut tx = state
        .workspaces_pg_pool
        .begin()
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("shell_override_cas:{tenant_id}:{action}"))
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    let live = shell_tiers::get_override_for_update(&mut tx, tenant_id, action)
        .await
        .map_err(|e| e.to_string())?;
    if enforce_base_cas {
        crate::self_approval::override_base_matches_row(payload, live.as_ref())
            .map_err(|r| format!("stale_revision: {r}"))?;
    }
    match upsert_tier {
        Some(tier) => {
            let w = OverrideWrite {
                tenant_id,
                action,
                tier,
                catalog_tier: r.catalog_tier(action),
                reason,
                created_by: by,
                revision_id,
            };
            if enforce_base_cas && live.is_none() {
                let written = shell_tiers::insert_override_if_absent(&mut tx, &w)
                    .await
                    .map_err(|e| e.to_string())?;
                if !written {
                    // Rolled back on drop.
                    return Err("stale_revision: override_changed_since_submit".to_string());
                }
            } else {
                shell_tiers::upsert_override(&mut *tx, &w)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        None => {
            shell_tiers::delete_override(&mut *tx, tenant_id, action)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    if let Err(commit_err) = tx.commit().await {
        // Task M #4: a commit error is ambiguous. Never mislabel the
        // revision — re-read: if the intended state is durable the revision
        // DID apply; otherwise nothing was written (and it is not stale).
        let landed = shell_tiers::get_override(&state.workspaces_pg_pool, tenant_id, action)
            .await
            .is_ok_and(|row| match (upsert_tier, row) {
                (Some(tier), Some(row)) => {
                    row.tier == tier.as_str() && row.revision_id == revision_id
                }
                (None, None) => true,
                _ => false,
            });
        if !landed {
            return Err(format!(
                "ShellCatalogOverride replay: commit failed, nothing applied: {commit_err}"
            ));
        }
        tracing::warn!(
            tenant_id,
            action,
            error = %commit_err,
            "ShellCatalogOverride replay: commit reported an error but the write is durable; \
             treating the revision as applied"
        );
    }
    emit_override_audit(
        state,
        tenant_id,
        by,
        "shell_catalog_override_applied",
        json!({"revision_id": revision_id, "change": payload}),
    )
    .await;
    alert_override(state, tenant_id, action, "applied", payload).await;
    Ok(())
}

async fn emit_override_audit(
    state: &AppState,
    tenant_id: &str,
    actor_email: &str,
    tool: &str,
    detail: serde_json::Value,
) {
    let action = detail
        .get("action")
        .or_else(|| detail.get("change").and_then(|c| c.get("action")))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    state
        .audit_emitter
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::PolicyUpdated,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.to_string(),
            actor: format!("operator:{actor_email}"),
            tool: tool.to_string(),
            resource: format!("shell_catalog://{action}"),
            outcome: "success".to_string(),
            risk_score: if tool == "shell_catalog_override_raised" {
                0.2
            } else {
                0.7
            },
            detail,
            operator_email: Some(actor_email.to_string()),
            user_email: Some(actor_email.to_string()),
            resource_id: Some(action),
            ..AuditEvent::default()
        })
        .await;
}

/// Lowering risk (proposal + apply) raises a tenant alert ("customized").
async fn alert_override(
    state: &AppState,
    tenant_id: &str,
    action: &str,
    phase: &str,
    payload: &serde_json::Value,
) {
    let title = format!("Shell command risk tier lowered ({phase}): {action}");
    match state
        .notifier
        .warning_for_tenant(
            tenant_id,
            &title,
            "shell_catalog_override",
            None,
            json!({"phase": phase, "change": payload}),
        )
        .await
    {
        Ok(_) => {
            let _ = state.alerts_tx.send(());
        }
        Err(e) => tracing::warn!(error = %e, "shell catalog override alert failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_routing_matrix() {
        use OverrideRoute::*;
        assert_eq!(route_put(Tier::Low, Tier::Medium), Immediate);
        assert_eq!(route_put(Tier::Medium, Tier::High), Immediate);
        assert_eq!(route_put(Tier::Low, Tier::Low), Unchanged);
        assert_eq!(route_put(Tier::High, Tier::Low), Approval);
        assert_eq!(route_put(Tier::Medium, Tier::Low), Approval);
        // Classifying an uncatalogued command — even as High — is approval.
        assert_eq!(route_put(Tier::Unknown, Tier::High), Approval);
        assert_eq!(route_put(Tier::Unknown, Tier::Low), Approval);
    }

    #[test]
    fn delete_routing_matrix() {
        use OverrideRoute::*;
        // Override Low on catalog Medium: restoring raises → immediate.
        assert_eq!(route_delete(Tier::Low, Tier::Medium), Immediate);
        // Override High on catalog Low: restoring lowers → approval.
        assert_eq!(route_delete(Tier::High, Tier::Low), Approval);
        // Override Low on an uncatalogued command: restoring → unknown (High).
        assert_eq!(route_delete(Tier::Low, Tier::Unknown), Immediate);
        assert_eq!(route_delete(Tier::High, Tier::Unknown), Immediate);
    }
}
