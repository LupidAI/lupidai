//! Alert suppression rules CRUD.
//!
//! Operators author rows in `suppression_rules`; the
//! [`SuppressionEvaluator`] on `AppState` consults them on every alert
//! fire, diverting matching alerts to `status = 'suppressed'` instead
//! of the dedup'd open path (see [`agentum_lifecycle::alert_sink`]).
//!
//! All reads + writes are tenant-scoped via `OperatorIdentity::tenant_id`
//! — never via a query/body parameter — matching the posture of
//! `routes/alert_rules.rs`.
//!
//! Scope vocabulary (tenant / workspace / project) mirrors the
//! workspace hierarchy; a tenant-wide rule applies to every project, a
//! workspace-scoped rule only carries forensic metadata at fire time
//! (the scope is honoured at the CRUD level — for filtering the
//! list — and the full tenant set is threaded through the evaluator;
//! per-scope routing at fire time is a follow-on once the alert
//! envelope gains workspace/project_id columns).

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::AgentumError;
use agentum_lifecycle::{SuppressionCriteria, SuppressionScopeKind};

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
};

/// Per-tenant hard cap on the number of suppression rules. Keeps the
/// hot-path scan in `SuppressionEvaluator::first_match` bounded and
/// forces operators to consolidate rather than fork a new rule per
/// noisy event. Mirrors the alert-rules cap pattern.
const MAX_SUPPRESSION_RULES_PER_TENANT: i64 = 200;

/// Wire shape returned by GET / list / create.
#[derive(Debug, Clone, Serialize)]
pub struct SuppressionRuleView {
    pub id: Uuid,
    pub tenant_id: String,
    pub scope_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<Uuid>,
    pub criteria: SuppressionCriteria,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub is_active: bool,
}

/// POST body. `scope_kind = "tenant"` is the default — narrower scopes
/// require `scope_id`. `criteria` is the alert-envelope predicate the
/// evaluator runs at fire time.
#[derive(Debug, Deserialize)]
pub struct CreateSuppressionRuleBody {
    #[serde(default = "default_scope_kind")]
    pub scope_kind: String,
    #[serde(default)]
    pub scope_id: Option<Uuid>,
    #[serde(default)]
    pub criteria: SuppressionCriteria,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Operator opt-in for an unrestricted ("matches everything") rule.
    /// Without this flag the handler refuses an empty `criteria` so an
    /// accidental tenant-wide silence cannot ship.
    #[serde(default)]
    pub allow_unrestricted: bool,
}

fn default_scope_kind() -> String {
    "tenant".to_string()
}

/// PATCH body. Only `is_active` is mutable in v1; criteria edits are a
/// delete + create so the audit trail is unambiguous (the row's
/// `created_at` reflects when the current criteria came into force).
#[derive(Debug, Deserialize)]
pub struct UpdateSuppressionRuleBody {
    pub is_active: bool,
}

/// `GET /api/v1/suppression-rules` — list every rule in the caller's
/// tenant. Includes inactive + expired so the dashboard can show the
/// full set; the evaluator skips them on the fire path.
pub async fn list_rules(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<Vec<SuppressionRuleView>>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    let rows = fetch_views_for_tenant(&state.pool, &op.tenant_id).await?;
    Ok(Json(rows))
}

/// Credential gate for the rule mutations (create / PATCH / DELETE):
/// Operator floor, no agent-scoped key, no read-only key. A read-only key
/// could otherwise create a suppress-everything rule and silence every
/// alert in the tenant.
fn authorize_rule_write(op: &OperatorIdentity) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Operator)?;
    reject_scoped_key(op)?;
    reject_read_only_for_mutation(op)?;
    Ok(())
}

/// `POST /api/v1/suppression-rules` — create a rule. Tenant-scoped via
/// `OperatorIdentity`; cap-enforced; idempotent across replicas thanks
/// to the unique `id` PK + the per-tenant evaluator reload at the end.
pub async fn create_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<CreateSuppressionRuleBody>,
) -> Result<(StatusCode, Json<SuppressionRuleView>), ApiError> {
    authorize_rule_write(&op)?;
    // B3-P3: tenant policy-management action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantPolicyManage,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    // Reject the "matches everything" rule unless the operator opted in.
    // An empty criteria silently silences every alert in the tenant —
    // the single largest false-positive risk.
    if body.criteria.is_unrestricted() && !body.allow_unrestricted {
        return Err(ApiError(AgentumError::Config(
            "criteria has no declared keys — this rule would suppress every alert in the tenant. \
             Pass allow_unrestricted=true to confirm, or add at least one of \
             {alert_type, severity, agent_id, tool, rule_id}."
                .into(),
        )));
    }

    let scope_kind = SuppressionScopeKind::parse(&body.scope_kind).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "unknown scope_kind {:?} — expected tenant / workspace / project",
            body.scope_kind
        )))
    })?;
    match (scope_kind, body.scope_id) {
        (SuppressionScopeKind::Tenant, Some(_)) => {
            return Err(ApiError(AgentumError::Config(
                "scope_id must be omitted when scope_kind = tenant".into(),
            )));
        }
        (SuppressionScopeKind::Workspace, None) | (SuppressionScopeKind::Project, None) => {
            return Err(ApiError(AgentumError::Config(
                "scope_id is required when scope_kind is workspace or project".into(),
            )));
        }
        _ => {}
    }

    // Per-tenant cap — keep the in-memory scan bounded.
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM suppression_rules WHERE tenant_id = $1")
            .bind(&op.tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if count >= MAX_SUPPRESSION_RULES_PER_TENANT {
        return Err(ApiError(AgentumError::Config(format!(
            "tenant has reached the {MAX_SUPPRESSION_RULES_PER_TENANT}-suppression-rule cap"
        ))));
    }

    let id = Uuid::new_v4();
    let criteria_json =
        serde_json::to_string(&body.criteria).map_err(AgentumError::Serialization)?;
    let now = Utc::now().to_rfc3339();
    let expires_str = body.expires_at.map(|d| d.to_rfc3339()).unwrap_or_default();

    sqlx::query(
        "INSERT INTO suppression_rules \
         (id, tenant_id, scope_kind, scope_id, criteria, created_by, \
          created_at, expires_at, is_active) \
         VALUES ($1::uuid, $2, $3, NULLIF($4,'')::uuid, $5::jsonb, $6, \
                 $7::timestamptz, NULLIF($8,'')::timestamptz, TRUE)",
    )
    .bind(id.to_string())
    .bind(&op.tenant_id)
    .bind(scope_kind.as_str())
    .bind(body.scope_id.map(|u| u.to_string()).unwrap_or_default())
    .bind(&criteria_json)
    .bind(&op.email)
    .bind(&now)
    .bind(&expires_str)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // Refresh the evaluator on this replica immediately. Errors here are
    // logged but not fatal — the row is on disk; the next reload will
    // pick it up. Surfacing a 5xx after a successful INSERT would
    // surprise operators.
    if let Err(e) = state
        .suppression_evaluator
        .reload_tenant(&op.tenant_id)
        .await
    {
        tracing::warn!(error = %e, "Z10: suppression evaluator reload after CREATE failed");
    }

    let view = SuppressionRuleView {
        id,
        tenant_id: op.tenant_id.clone(),
        scope_kind: scope_kind.as_str().to_string(),
        scope_id: body.scope_id,
        criteria: body.criteria,
        created_by: op.email.clone(),
        created_at: chrono::DateTime::parse_from_rfc3339(&now)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        expires_at: body.expires_at,
        is_active: true,
    };
    Ok((StatusCode::CREATED, Json(view)))
}

/// `GET /api/v1/suppression-rules/:id` — single rule lookup.
pub async fn get_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<SuppressionRuleView>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    let rows = fetch_views_for_tenant(&state.pool, &op.tenant_id).await?;
    let found = rows.into_iter().find(|r| r.id == id).ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "suppression rule {id} not found for this tenant"
        )))
    })?;
    Ok(Json(found))
}

/// `PATCH /api/v1/suppression-rules/:id` — toggle `is_active`. v1 only
/// supports activation/deactivation; criteria mutation is a delete +
/// create.
pub async fn update_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateSuppressionRuleBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_rule_write(&op)?;
    // B3-P3: tenant policy-management action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantPolicyManage,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    let res = sqlx::query(
        "UPDATE suppression_rules \
         SET is_active = ($1 <> 0) \
         WHERE id = $2::uuid AND tenant_id = $3",
    )
    .bind(i32::from(body.is_active))
    .bind(id.to_string())
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "suppression rule {id} not found for this tenant"
        ))));
    }

    if let Err(e) = state
        .suppression_evaluator
        .reload_tenant(&op.tenant_id)
        .await
    {
        tracing::warn!(error = %e, "Z10: suppression evaluator reload after PATCH failed");
    }

    Ok(Json(
        serde_json::json!({ "updated": id, "is_active": body.is_active }),
    ))
}

/// `DELETE /api/v1/suppression-rules/:id` — hard delete. Suppressed
/// alert rows that referenced this rule retain the `detail.suppressed_by`
/// marker independently (forensic trail).
pub async fn delete_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_rule_write(&op)?;
    // B3-P3: tenant policy-management action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantPolicyManage,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    let res = sqlx::query("DELETE FROM suppression_rules WHERE id = $1::uuid AND tenant_id = $2")
        .bind(id.to_string())
        .bind(&op.tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "suppression rule {id} not found for this tenant"
        ))));
    }

    if let Err(e) = state
        .suppression_evaluator
        .reload_tenant(&op.tenant_id)
        .await
    {
        tracing::warn!(error = %e, "Z10: suppression evaluator reload after DELETE failed");
    }

    Ok(Json(serde_json::json!({ "deleted": id })))
}

/// Tenant-scoped SELECT used by both list + single-rule paths. Decodes
/// via `sqlx::Any` so the same query works against Postgres and the
/// SQLite test pool — COALESCE'd empty strings stand in for SQL NULL on
/// the optional text columns.
async fn fetch_views_for_tenant(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Vec<SuppressionRuleView>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        scope_kind: String,
        scope_id: String,
        criteria: String,
        created_by: String,
        created_at: String,
        expires_at: String,
        is_active: i32,
    }

    let rows: Vec<Row> = sqlx::query_as::<_, Row>(
        // Render timestamptz as RFC3339 (T separator + Z) so the chrono
        // `parse_from_rfc3339` below accepts it. Postgres `::text` emits a
        // space separator and a bare `+00` offset, which RFC3339 rejects
        // (caught live: 422 "bad created_at ...: premature end of input").
        "SELECT id::text AS id, scope_kind, \
                COALESCE(scope_id::text, '') AS scope_id, \
                criteria::text AS criteria, created_by, \
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at, \
                COALESCE(to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), '') AS expires_at, \
                (is_active)::int AS is_active \
         FROM suppression_rules \
         WHERE tenant_id = $1 \
         ORDER BY created_at DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id = Uuid::parse_str(&r.id).map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "suppression_rules: bad id {}: {e}",
                r.id
            )))
        })?;
        let scope_id = if r.scope_id.is_empty() {
            None
        } else {
            Some(Uuid::parse_str(&r.scope_id).map_err(|e| {
                ApiError(AgentumError::Config(format!(
                    "suppression_rules: bad scope_id {}: {e}",
                    r.scope_id
                )))
            })?)
        };
        let criteria: SuppressionCriteria = serde_json::from_str(&r.criteria)
            .map_err(|e| ApiError(AgentumError::Serialization(e)))?;
        let created_at = chrono::DateTime::parse_from_rfc3339(&r.created_at)
            .map_err(|e| {
                ApiError(AgentumError::Config(format!(
                    "suppression_rules: bad created_at {}: {e}",
                    r.created_at
                )))
            })?
            .with_timezone(&Utc);
        let expires_at = if r.expires_at.is_empty() {
            None
        } else {
            Some(
                chrono::DateTime::parse_from_rfc3339(&r.expires_at)
                    .map_err(|e| {
                        ApiError(AgentumError::Config(format!(
                            "suppression_rules: bad expires_at {}: {e}",
                            r.expires_at
                        )))
                    })?
                    .with_timezone(&Utc),
            )
        };
        out.push(SuppressionRuleView {
            id,
            tenant_id: tenant_id.to_string(),
            scope_kind: r.scope_kind,
            scope_id,
            criteria,
            created_by: r.created_by,
            created_at,
            expires_at,
            is_active: r.is_active != 0,
        });
    }
    Ok(out)
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/suppression-rules", get(list_rules).post(create_rule))
        .route(
            "/suppression-rules/:id",
            get(get_rule).patch(update_rule).delete(delete_rule),
        )
        // Belt-and-braces: a separate DELETE handle for clients that
        // can't issue PATCH (some BFFs); the routing layer dispatches
        // verb-by-verb.
        .route("/suppression-rules/:id/delete", post(delete_rule))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(role: OperatorRole, agent_scope: Option<&str>, read_only: bool) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.test".into(),
            role,
            platform_role: crate::middleware::PlatformRole::None,
            tenant_id: "tenant-a".into(),
            agent_scope: agent_scope.map(str::to_string),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: read_only.then(|| vec!["read_only".to_string()]),
        }
    }

    #[test]
    fn rule_write_rejects_read_only_key() {
        // Regression: a read-only admin key could create a suppress-all rule.
        let err = authorize_rule_write(&op(OperatorRole::Admin, None, true)).unwrap_err();
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "got {:?}",
            err.0
        );
    }

    #[test]
    fn rule_write_rejects_agent_scoped_key() {
        assert!(authorize_rule_write(&op(OperatorRole::Admin, Some("agent-1"), false)).is_err());
    }

    #[test]
    fn rule_write_rejects_viewer() {
        assert!(authorize_rule_write(&op(OperatorRole::Viewer, None, false)).is_err());
    }

    #[test]
    fn rule_write_allows_operator() {
        assert!(authorize_rule_write(&op(OperatorRole::Operator, None, false)).is_ok());
    }
}
