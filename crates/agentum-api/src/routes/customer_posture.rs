//! Per-customer governance posture — `/api/v1/agents/:agent_id/customer-posture`.
//!
//! B5 backend: the operator write path for the `customer_segment_posture`
//! table (migration `205_customer_segment_posture.sql`). B3-Slice-2 added the
//! table and the bundle-assembly READ at `routes/policies.rs:~1468` (projected
//! into `EnforcementBundle.effective_posture_by_scope`), but left the write
//! path unimplemented — the row was only settable via raw SQL. This module
//! adds the GET (list) + PUT (upsert / delete) operator API.
//!
//! Routes:
//!   * `GET  /api/v1/agents/:agent_id/customer-posture` — list every
//!     per-`scope_value` posture override for the agent.
//!   * `PUT  /api/v1/agents/:agent_id/customer-posture/:scope_value` — body
//!     `{ "posture": "observe" | "enforce" | null }`.
//!       - `posture` present → validate via `GovernancePosture::from_str`
//!         (unknown strings → 400) and UPSERT the row.
//!       - `posture: null` (or absent) → DELETE the row; that scope falls back
//!         to the agent-global `governance_posture`.
//!
//! Auth mirrors `routes/identity_models.rs::put_identity_model`:
//! `require_role(Admin)` + `require_project_action_for_agent(..,
//! ProjectAgentConfigure)` for writes; `ProjectAgentRead` for the list. The
//! project-RBAC gate doubles as the cross-tenant IDOR guard (cross-tenant →
//! 403/NotFound, unattached agent → 403, no project grant → 403).
//!
//! After a successful write/delete the change is propagated so the PDP picks
//! up the new `effective_posture_by_scope`:
//!   1. `nudge_pdp_bundle_refetch` fires a `SchemaChanged` SSE tick so
//!      subscribed PDPs refetch the bundle.
//!   2. `emit_agent_status_reload` fires `pg_notify(agentum_policy_reload)` so
//!      peer API replicas converge.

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
use agentum_core::models::agent::GovernancePosture;
use agentum_core::AgentumError;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/agents/:agent_id/customer-posture",
            get(list_customer_posture),
        )
        .route(
            "/agents/:agent_id/customer-posture/:scope_value",
            axum::routing::put(put_customer_posture),
        )
}

/// One per-scope posture override, as returned by the list endpoint.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct PostureRow {
    pub scope_value: String,
    pub posture: String,
    pub updated_by_email: String,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// PUT body — `posture: null`/absent deletes the override (fall back to the
/// agent-global posture); a present string is validated as a
/// `GovernancePosture`.
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct PutPostureBody {
    pub posture: Option<String>,
}

/// Result of a PUT — echoes the effective per-scope posture (null after a
/// delete/fallback).
#[derive(Debug, Serialize)]
pub struct PostureView {
    pub scope_value: String,
    pub posture: Option<String>,
}

/// Validate a wire posture string via `GovernancePosture::from_str`. Unknown
/// strings surface as HTTP 400 (`BadRequest`) rather than 422, matching the
/// spec's "reject other strings with 400".
fn parse_posture(raw: &str) -> Result<GovernancePosture, ApiError> {
    raw.parse::<GovernancePosture>()
        .map_err(|e| ApiError(AgentumError::BadRequest(format!("invalid posture: {e}"))))
}

async fn list_customer_posture(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<Vec<PostureRow>>, ApiError> {
    // Read gate mirrors `get_identity_model` — resolve the agent's project and
    // require ProjectAgentRead; the gate is also the cross-tenant guard.
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;

    // `customer_segment_posture` keys tenant_id/agent_id as TEXT (mirrors the
    // bundle-assembly read at policies.rs:~1473, which binds strings).
    let rows = sqlx::query_as::<_, PostureRow>(
        r#"SELECT scope_value, posture, updated_by_email, updated_at
             FROM customer_segment_posture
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

/// Credential gate for the posture PUT: tenant Admin, and neither an
/// agent-scoped key (an agent's own key must not be able to move its
/// customers from enforce to observe) nor a read-only key.
fn authorize_posture_write(op: &OperatorIdentity) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Admin)?;
    reject_scoped_key(op)?;
    reject_read_only_for_mutation(op)?;
    Ok(())
}

async fn put_customer_posture(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id, scope_value)): Path<(Uuid, String)>,
    Json(body): Json<PutPostureBody>,
) -> Result<Json<PostureView>, ApiError> {
    authorize_posture_write(&op)?;
    // Write gate mirrors `put_identity_model`: ProjectAgentConfigure. Doubles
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

    // `posture` present → validate + upsert; absent/null → delete (fallback to
    // the agent-global governance_posture).
    let effective: Option<String> = match &body.posture {
        Some(raw) => {
            let posture = parse_posture(raw)?;
            let posture_str = posture.to_string();
            sqlx::query(
                r#"INSERT INTO customer_segment_posture
                        (tenant_id, agent_id, scope_value, posture,
                         updated_by_email, updated_at)
                    VALUES ($1, $2, $3, $4, $5, now())
               ON CONFLICT (tenant_id, agent_id, scope_value) DO UPDATE
                      SET posture          = EXCLUDED.posture,
                          updated_by_email = EXCLUDED.updated_by_email,
                          updated_at       = now()"#,
            )
            .bind(&tenant_id)
            .bind(agent_id.to_string())
            .bind(&scope_value)
            .bind(&posture_str)
            .bind(&op.email)
            .execute(pool)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
            Some(posture_str)
        }
        None => {
            sqlx::query(
                r#"DELETE FROM customer_segment_posture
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
    // `effective_posture_by_scope`) and peer API replicas converge.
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
            tool: "customer_posture.update".to_string(),
            resource: format!("agent://{agent_id}/customer-posture/{scope_value}"),
            outcome: "success".to_string(),
            detail: serde_json::json!({
                "scope_value": scope_value,
                "posture": effective,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(PostureView {
        scope_value,
        posture: effective,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_posture_accepts_observe_and_enforce() {
        assert_eq!(
            parse_posture("observe").expect("observe parses"),
            GovernancePosture::Observe
        );
        assert_eq!(
            parse_posture("enforce").expect("enforce parses"),
            GovernancePosture::Enforce
        );
    }

    #[test]
    fn parse_posture_rejects_unknown_as_bad_request() {
        let err = parse_posture("audit").expect_err("unknown posture rejected");
        assert!(
            matches!(err.0, AgentumError::BadRequest(_)),
            "unknown posture must map to 400 BadRequest, got {:?}",
            err.0
        );
    }

    #[test]
    fn parse_posture_rejects_tier_style_string() {
        // Tier-style strings (e.g. "tier:enforce") are not valid postures.
        assert!(parse_posture("tier:enforce").is_err());
        assert!(parse_posture("").is_err());
    }

    fn admin(agent_scope: Option<&str>, scope_features: Option<Vec<String>>) -> OperatorIdentity {
        OperatorIdentity {
            email: "admin@example.test".into(),
            role: OperatorRole::Admin,
            platform_role: crate::middleware::PlatformRole::None,
            tenant_id: "tenant-a".into(),
            agent_scope: agent_scope.map(str::to_string),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features,
        }
    }

    #[test]
    fn posture_write_rejects_agent_scoped_key() {
        // The agent's own scoped key must not flip its customers to observe.
        let err = authorize_posture_write(&admin(Some("agent-1"), None)).unwrap_err();
        assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
    }

    #[test]
    fn posture_write_rejects_read_only_key() {
        let err =
            authorize_posture_write(&admin(None, Some(vec!["read_only".into()]))).unwrap_err();
        assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
    }

    #[test]
    fn posture_write_allows_tenant_admin() {
        assert!(authorize_posture_write(&admin(None, None)).is_ok());
    }

    // ── DB-backed round-trip (gated on DATABASE_URL, like revisions.rs) ──────
    //
    // Exercises the exact UPSERT / DELETE / SELECT SQL against the real
    // `customer_segment_posture` table so the PUT observe → GET reflects,
    // PUT enforce → GET updates, PUT null → GET empty behaviour is proven
    // without standing up the full project-RBAC seed chain (that gate is a
    // straight mirror of the proven `put_identity_model` path).

    async fn upsert_posture_row(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
        scope_value: &str,
        posture: &str,
        email: &str,
    ) {
        sqlx::query(
            r#"INSERT INTO customer_segment_posture
                    (tenant_id, agent_id, scope_value, posture,
                     updated_by_email, updated_at)
                VALUES ($1, $2, $3, $4, $5, now())
           ON CONFLICT (tenant_id, agent_id, scope_value) DO UPDATE
                  SET posture          = EXCLUDED.posture,
                      updated_by_email = EXCLUDED.updated_by_email,
                      updated_at       = now()"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(scope_value)
        .bind(posture)
        .bind(email)
        .execute(pool)
        .await
        .expect("upsert posture");
    }

    async fn delete_posture_row(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
        scope_value: &str,
    ) {
        sqlx::query(
            r#"DELETE FROM customer_segment_posture
                WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(scope_value)
        .execute(pool)
        .await
        .expect("delete posture");
    }

    async fn list_posture_rows(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
    ) -> Vec<PostureRow> {
        sqlx::query_as::<_, PostureRow>(
            r#"SELECT scope_value, posture, updated_by_email, updated_at
                 FROM customer_segment_posture
                WHERE tenant_id = $1 AND agent_id = $2
                ORDER BY scope_value"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_all(pool)
        .await
        .expect("list posture")
    }

    #[tokio::test]
    async fn posture_upsert_delete_round_trip() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset; skipping posture round-trip test");
            return;
        };
        agentum_core::install_db_drivers();
        let pool = sqlx::PgPool::connect(&url)
            .await
            .expect("connect to DATABASE_URL");

        let tenant_id = Uuid::new_v4().to_string();
        let agent_id = Uuid::new_v4().to_string();
        let scope = "acme";

        // PUT observe → GET reflects.
        upsert_posture_row(&pool, &tenant_id, &agent_id, scope, "observe", "ops@x").await;
        let rows = list_posture_rows(&pool, &tenant_id, &agent_id).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].scope_value, scope);
        assert_eq!(rows[0].posture, "observe");

        // PUT enforce → GET updates in place (PK conflict → UPDATE).
        upsert_posture_row(&pool, &tenant_id, &agent_id, scope, "enforce", "ops@x").await;
        let rows = list_posture_rows(&pool, &tenant_id, &agent_id).await;
        assert_eq!(rows.len(), 1, "upsert must not create a second row");
        assert_eq!(rows[0].posture, "enforce");

        // PUT null → GET empty (scope falls back to the agent-global posture).
        delete_posture_row(&pool, &tenant_id, &agent_id, scope).await;
        let rows = list_posture_rows(&pool, &tenant_id, &agent_id).await;
        assert!(rows.is_empty(), "delete must remove the override");
    }
}
