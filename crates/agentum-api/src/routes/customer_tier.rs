//! Operator-declared customer→tier map — `/api/v1/agents/:agent_id/customer-tier`.
//!
//! B4: the operator write path for the `customer_tier_map` table (migration
//! `206_customer_tier_map.sql`). The bundle assembly at `routes/policies.rs`
//! READS this table into `EnforcementBundle.tier_by_scope`; the R22 resolver
//! (`agentum-pdp/src/proxy.rs::resolve_and_mask`) fills `user_tier` from the
//! live scope value in-process when the turn did not already resolve one
//! (zero-code tiering; L01-safe — no webhook, no network hop). This module adds
//! the GET (list) + PUT (upsert / delete) operator API. The exact parallel to
//! `routes/customer_posture.rs` (B5 backend).
//!
//! Routes:
//!   * `GET  /api/v1/agents/:agent_id/customer-tier` — list every
//!     per-`scope_value` tier override for the agent.
//!   * `PUT  /api/v1/agents/:agent_id/customer-tier/:scope_value` — body
//!     `{ "tier": "<canonical or tenant enum>" | null }`.
//!       - `tier` present → reject empty; a value outside
//!         `CANONICAL_USER_TIER_VOCAB` is WARNED (tenant enums extend it) but
//!         accepted, then UPSERTed.
//!       - `tier: null` (or absent) → DELETE the row; that scope no longer
//!         fills `user_tier` from the operator table.
//!
//! Auth mirrors `routes/customer_posture.rs`: `require_role(Admin)` +
//! `require_project_action_for_agent(.., ProjectAgentConfigure)` for writes;
//! `ProjectAgentRead` for the list. The project-RBAC gate doubles as the
//! cross-tenant IDOR guard.
//!
//! After a successful write/delete the change is propagated so the PDP picks up
//! the new `tier_by_scope`: `nudge_pdp_bundle_refetch` (SchemaChanged SSE) +
//! `emit_agent_status_reload` (pg_notify agentum_policy_reload), plus a
//! StateTransition AuditEvent (tool `customer_tier.update`).

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    routing::get,
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::auth::{
    reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity, OperatorRole,
};
use crate::state::AppState;
use agentum_core::AgentumError;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/agents/:agent_id/customer-tier", get(list_customer_tier))
        .route(
            "/agents/:agent_id/customer-tier/:scope_value",
            axum::routing::put(put_customer_tier),
        )
}

/// One per-scope tier override, as returned by the list endpoint.
#[derive(Debug, Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct TierRow {
    pub scope_value: String,
    pub tier: String,
    pub updated_by_email: String,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// PUT body — `tier: null`/absent deletes the override; a present string is
/// validated (reject empty; out-of-vocab warns but is accepted).
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct PutTierBody {
    pub tier: Option<String>,
}

/// Result of a PUT — echoes the effective per-scope tier (null after a
/// delete).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TierView {
    pub scope_value: String,
    #[schema(nullable)]
    pub tier: Option<String>,
}

/// Validate a wire tier string. At minimum reject empty (400). A value outside
/// `CANONICAL_USER_TIER_VOCAB` is WARNED (tenant enums extend the canonical
/// vocab) but accepted — returns the trimmed value on success.
fn validate_tier(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError(AgentumError::BadRequest(
            "tier must not be empty".into(),
        )));
    }
    if !agentum_identity_schema::CANONICAL_USER_TIER_VOCAB.contains(&trimmed) {
        tracing::warn!(
            tier = %trimmed,
            "B4: customer_tier accepts a non-canonical tier (tenant enums extend \
             CANONICAL_USER_TIER_VOCAB)"
        );
    }
    Ok(trimmed.to_string())
}

#[utoipa::path(
    get,
    path = "/agents/{agent_id}/customer-tier",
    tag = "agents",
    params(("agent_id" = String, Path, description = "Agent UUID")),
    responses(
        (status = 200, description = "Per-scope tier overrides for the agent", body = [TierRow]),
    ),
)]
pub async fn list_customer_tier(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<Vec<TierRow>>, ApiError> {
    // Read gate mirrors `list_customer_posture` — resolve the agent's project
    // and require ProjectAgentRead; the gate is also the cross-tenant guard.
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;

    // `customer_tier_map` keys tenant_id/agent_id as TEXT (mirrors the
    // bundle-assembly read at policies.rs, which binds strings).
    let rows = sqlx::query_as::<_, TierRow>(
        r#"SELECT scope_value, tier, updated_by_email, updated_at
             FROM customer_tier_map
            WHERE tenant_id = $1 AND agent_id = $2
            ORDER BY scope_value"#,
    )
    .bind(&scope.tenant_id)
    .bind(agent_id.to_string())
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    Ok(Json(rows))
}

#[utoipa::path(
    put,
    path = "/agents/{agent_id}/customer-tier/{scope_value}",
    tag = "agents",
    params(
        ("agent_id" = String, Path, description = "Agent UUID"),
        ("scope_value" = String, Path, description = "Scope value the tier applies to"),
    ),
    responses(
        (status = 200, description = "Effective per-scope tier after the upsert/delete", body = TierView),
    ),
)]
pub async fn put_customer_tier(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id, scope_value)): Path<(Uuid, String)>,
    Json(body): Json<PutTierBody>,
) -> Result<Json<TierView>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    // Customer tiers drive enforcement for every end user of the agent: never
    // writable by the agent's own (scoped) key or a read-only key.
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    // Write gate mirrors `put_customer_posture`: ProjectAgentConfigure. Doubles
    // as the cross-tenant IDOR guard (cross-tenant → NotFound; unattached /
    // no-grant → 403).
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tenant_id = scope.tenant_id.clone();

    if scope_value.trim().is_empty() {
        return Err(ApiError(AgentumError::BadRequest(
            "scope_value must not be empty".into(),
        )));
    }

    let pool = &state.workspaces_pg_pool;

    // `tier` present → validate + upsert; absent/null → delete (that scope no
    // longer fills `user_tier` from the operator table).
    let effective: Option<String> = match &body.tier {
        Some(raw) => {
            let tier = validate_tier(raw)?;
            sqlx::query(
                r#"INSERT INTO customer_tier_map
                        (tenant_id, agent_id, scope_value, tier,
                         updated_by_email, updated_at)
                    VALUES ($1, $2, $3, $4, $5, now())
               ON CONFLICT (tenant_id, agent_id, scope_value) DO UPDATE
                      SET tier             = EXCLUDED.tier,
                          updated_by_email = EXCLUDED.updated_by_email,
                          updated_at       = now()"#,
            )
            .bind(&tenant_id)
            .bind(agent_id.to_string())
            .bind(&scope_value)
            .bind(&tier)
            .bind(&op.email)
            .execute(pool)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
            Some(tier)
        }
        None => {
            sqlx::query(
                r#"DELETE FROM customer_tier_map
                    WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
            )
            .bind(&tenant_id)
            .bind(agent_id.to_string())
            .bind(&scope_value)
            .execute(pool)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
            None
        }
    };

    // Propagate so the PDP refetches the bundle (now carrying the updated
    // `tier_by_scope`) and peer API replicas converge.
    crate::orchestrator_glue::nudge_pdp_bundle_refetch(&state, tenant_id.clone(), agent_id);
    crate::routes::policies::emit_agent_status_reload(
        &state.pool,
        &tenant_id,
        &agent_id.to_string(),
    )
    .await;

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.clone(),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "customer_tier.update".to_string(),
            resource: format!("agent://{agent_id}/customer-tier/{scope_value}"),
            outcome: "success".to_string(),
            detail: serde_json::json!({
                "scope_value": scope_value,
                "tier": effective,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(TierView {
        scope_value,
        tier: effective,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_tier_accepts_canonical_vocab() {
        assert_eq!(
            validate_tier("enterprise").expect("enterprise"),
            "enterprise"
        );
        assert_eq!(validate_tier("free").expect("free"), "free");
    }

    #[test]
    fn validate_tier_trims_and_accepts_tenant_enum() {
        // Out-of-vocab tenant enums are accepted (warned, not rejected).
        assert_eq!(validate_tier("  platinum  ").expect("platinum"), "platinum");
    }

    #[test]
    fn validate_tier_rejects_empty_as_bad_request() {
        let err = validate_tier("   ").expect_err("empty rejected");
        assert!(
            matches!(err.0, AgentumError::BadRequest(_)),
            "empty tier must map to 400 BadRequest, got {:?}",
            err.0
        );
    }

    // ── DB-backed round-trip (gated on DATABASE_URL, like customer_posture) ──
    //
    // Exercises the exact UPSERT / DELETE / SELECT SQL against the real
    // `customer_tier_map` table so the PUT tier → GET reflects, PUT tier → GET
    // updates, PUT null → GET empty behaviour is proven without standing up the
    // full project-RBAC seed chain (that gate is a straight mirror of the
    // proven `put_customer_posture` path).

    async fn upsert_tier_row(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
        scope_value: &str,
        tier: &str,
        email: &str,
    ) {
        sqlx::query(
            r#"INSERT INTO customer_tier_map
                    (tenant_id, agent_id, scope_value, tier,
                     updated_by_email, updated_at)
                VALUES ($1, $2, $3, $4, $5, now())
           ON CONFLICT (tenant_id, agent_id, scope_value) DO UPDATE
                  SET tier             = EXCLUDED.tier,
                      updated_by_email = EXCLUDED.updated_by_email,
                      updated_at       = now()"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(scope_value)
        .bind(tier)
        .bind(email)
        .execute(pool)
        .await
        .expect("upsert tier");
    }

    async fn delete_tier_row(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
        scope_value: &str,
    ) {
        sqlx::query(
            r#"DELETE FROM customer_tier_map
                WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(scope_value)
        .execute(pool)
        .await
        .expect("delete tier");
    }

    async fn list_tier_rows(pool: &sqlx::PgPool, tenant_id: &str, agent_id: &str) -> Vec<TierRow> {
        sqlx::query_as::<_, TierRow>(
            r#"SELECT scope_value, tier, updated_by_email, updated_at
                 FROM customer_tier_map
                WHERE tenant_id = $1 AND agent_id = $2
                ORDER BY scope_value"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_all(pool)
        .await
        .expect("list tier")
    }

    #[tokio::test]
    async fn tier_upsert_delete_round_trip() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset; skipping tier round-trip test");
            return;
        };
        agentum_core::install_db_drivers();
        let pool = sqlx::PgPool::connect(&url)
            .await
            .expect("connect to DATABASE_URL");

        let tenant_id = Uuid::new_v4().to_string();
        let agent_id = Uuid::new_v4().to_string();
        let scope = "acme";

        // PUT enterprise → GET reflects.
        upsert_tier_row(&pool, &tenant_id, &agent_id, scope, "enterprise", "ops@x").await;
        let rows = list_tier_rows(&pool, &tenant_id, &agent_id).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].scope_value, scope);
        assert_eq!(rows[0].tier, "enterprise");

        // PUT free → GET updates in place (PK conflict → UPDATE).
        upsert_tier_row(&pool, &tenant_id, &agent_id, scope, "free", "ops@x").await;
        let rows = list_tier_rows(&pool, &tenant_id, &agent_id).await;
        assert_eq!(rows.len(), 1, "upsert must not create a second row");
        assert_eq!(rows[0].tier, "free");

        // PUT null → GET empty (scope no longer fills user_tier).
        delete_tier_row(&pool, &tenant_id, &agent_id, scope).await;
        let rows = list_tier_rows(&pool, &tenant_id, &agent_id).await;
        assert!(rows.is_empty(), "delete must remove the override");
    }
}
