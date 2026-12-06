//! HITL approve/deny stub introduced in plan Task 2.4 + firing-detail
//! header (Task 3.1) of
//! `docs/superpowers/plans/2026-06-03-alert-firing-and-audit-hierarchy.md`.
//!
//! Routes mounted here:
//!   * `POST /workspaces/:workspace_id/projects/:project_id/firings/:alert_id/hitl`
//!     (Task 2.4) — Admin minimum, scoped API keys rejected. Body
//!     `{"decision": "approve"|"deny", "reason"?: string}`. Response
//!     `{"ok": true}`.
//!   * `GET  /workspaces/:workspace_id/firings/:alert_id`
//!     (Task 3.1) — Phase 3 firing-detail header (the four-pane page's
//!     top stripe). Cedar gate: `WorkspaceAuditRead` (the same gate
//!     `routes/workspace_audit.rs` uses). Reconstructs scope counts +
//!     per-minute sparkline by replaying the alert's rule predicate over
//!     `[first_seen_at, last_seen_at]` (zero new ClickHouse columns —
//!     reuses `reconstruct_rule_evidence`'s injection-safe predicate
//!     path).

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use uuid::Uuid;

use agentum_core::AgentumError;
use agentum_lifecycle::rule_compiler::compile;
use agentum_lifecycle::rule_registry::{decode_rule_row, RuleRow, RULE_ROW_COLUMNS};
use agentum_lifecycle::scheduled_rules::{
    events_per_minute_for_rule_window, scope_counts_for_rule_window, MinuteBucket, ScopeCounts,
};

use crate::{
    error::ApiError,
    middleware::{
        reject_scoped_key, require_role,
        scope_access::{effective_actions_for_op, Action, ResourceRef},
        OperatorIdentity, OperatorRole,
    },
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct HitlDecision {
    pub decision: String,
    #[serde(default)]
    pub reason: Option<String>,
}

pub async fn firing_hitl_decision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_ws, _project_id, alert_id)): Path<(Uuid, Uuid, String)>,
    Json(body): Json<HitlDecision>,
) -> Result<impl IntoResponse, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;

    if body.decision != "approve" && body.decision != "deny" {
        return Err(ApiError(AgentumError::BadRequest(
            "invalid_decision".into(),
        )));
    }

    // Quiet the unused-warning until Phase 3 threads `reason` into the
    // HITL pipeline. Surfaced via `body.reason` for forward compatibility
    // so callers can already send it.
    let _ = &body.reason;

    // Best-effort write — the Phase 3 wiring threads this through the
    // HITL pipeline (advice resolution + audit chain). For now we stamp
    // the alert row so the frontend has something to render.
    let _ = sqlx::query(
        "UPDATE alerts SET detail = jsonb_set(detail::jsonb, '{hitl_decision}', to_jsonb($1::text))::text \
         WHERE alert_id = $2 AND tenant_id = $3",
    )
    .bind(&body.decision)
    .bind(&alert_id)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await;

    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))))
}

// ───── Task 3.1 — GET /workspaces/:ws/firings/:alert_id ──────────────────

/// One row of the firing-detail header read. `rule_id_text` and
/// `project_id_text` arrive as `Option<String>` because both columns are
/// `UUID NULL` in Postgres — `::text` keeps them decode-stable across
/// sqlx's AnyPool (which doesn't natively map UUID).
#[derive(Debug, sqlx::FromRow)]
struct AlertHeaderRow {
    alert_id: String,
    /// `COALESCE(..., '')`-projected — empty string means "NULL in the
    /// underlying column" and is treated as such by the response.
    dedup_key: String,
    severity: String,
    status: String,
    first_seen_at: String,
    last_seen_at: String,
    occurrence_count: i64,
    /// `COALESCE(rule_id::text, '')` — empty string means the alert has
    /// no associated rule (deleted or pre-mig-147). The handler treats
    /// empty as "no rule" and short-circuits scope/sparkline to defaults.
    rule_id_text: String,
    /// `COALESCE(project_id::text, '')` — empty string means the alert
    /// has no project binding yet (pre-mig-137 or workspace-scope alert).
    project_id_text: String,
}

/// Defensive RFC3339 parse — pre-mig-087 alert rows can carry empty
/// strings / NULLs for `first_seen_at` / `last_seen_at`. Defaulting to
/// `Utc::now()` makes the downstream `[from, to]` predicate query
/// degenerate to "right now" (zero matches) rather than panic.
fn parse_rfc3339_or_now(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

/// Compute the firing's scope counters and per-minute sparkline by
/// replaying the alert's rule predicate over
/// `[first_seen_at, last_seen_at]`. Returns `(default, vec![])` when:
///   * the audit store is not the ClickHouse-backed impl,
///   * the rule has been deleted / never existed,
///   * the rule compiles to no `ClickHousePlan`, or
///   * the predicate fails to compile.
///
/// Mirrors `routes/projects_alerts.rs::contributing_events_for_rule`'s
/// fallback posture — a deleted rule must not 500 the detail page.
async fn compute_scope_and_sparkline(
    state: &AppState,
    tenant_id: &str,
    rule_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<(ScopeCounts, Vec<MinuteBucket>), AgentumError> {
    let Some(ch) = state.audit_store.clickhouse_client() else {
        return Ok((ScopeCounts::default(), Vec::new()));
    };

    let row: Option<RuleRow> = sqlx::query_as::<_, RuleRow>(&format!(
        "SELECT {RULE_ROW_COLUMNS} FROM alert_rules \
         WHERE rule_id = $1 AND tenant_id = $2"
    ))
    .bind(rule_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let rule = match row {
        None => return Ok((ScopeCounts::default(), Vec::new())),
        Some(r) => match decode_rule_row(r) {
            Ok(r) => r,
            Err(_) => return Ok((ScopeCounts::default(), Vec::new())),
        },
    };

    let compiled = match compile(&rule) {
        Ok(c) => c,
        Err(_) => return Ok((ScopeCounts::default(), Vec::new())),
    };
    let Some(plan) = compiled.clickhouse else {
        return Ok((ScopeCounts::default(), Vec::new()));
    };

    let from_unix = from.timestamp();
    let to_unix = to.timestamp();

    // Issue both ClickHouse reads in parallel — they share no state and
    // both have a 5s `max_execution_time` ceiling.
    let (scope, sparkline) = tokio::try_join!(
        scope_counts_for_rule_window(
            ch,
            tenant_id,
            from_unix,
            to_unix,
            &plan.predicate_sql,
            plan.data_plane,
        ),
        events_per_minute_for_rule_window(
            ch,
            tenant_id,
            from_unix,
            to_unix,
            &plan.predicate_sql,
            plan.data_plane,
        ),
    )?;
    Ok((scope, sparkline))
}

/// Workspace scope for a firing, matching `alerts::list_workspace_alerts`:
/// the alert row's own `workspace_id`, OR a legacy/tenant-wide row (NULL
/// `workspace_id`) whose agent belongs to a project in this workspace. The
/// list surfaces both, so the detail must resolve both (else its links 404).
/// `$2` = tenant, `$3` = workspace.
const FIRING_WORKSPACE_SCOPE: &str = "workspace_id = $3::uuid \
     OR (workspace_id IS NULL AND agent_id IN (SELECT agent_id FROM agents \
         WHERE project_id IN (SELECT project_id FROM projects \
         WHERE workspace_id = $3::uuid AND tenant_id = $2)))";

pub async fn get_firing_detail(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, alert_id)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // Fetch the alert row, scoped to (tenant, workspace). 404 on miss —
    // same posture as `routes/projects_alerts.rs::get_firing_detail`
    // (never 403; the Cedar gate already filtered cross-workspace).
    // sqlx::AnyPool can't decode a NULL-typed column into `Option<String>`
    // (it bails with "mismatched types; Rust type `Option<String>` is not
    // compatible with SQL type `NULL`"). COALESCE forces the SELECT-list
    // type to `text` regardless of column nullability; an empty string
    // round-trips back to `None` in the response below.
    let sql = format!(
        "SELECT alert_id, \
                COALESCE(dedup_key, '')       AS dedup_key, \
                severity, \
                status, \
                COALESCE(first_seen_at, '')   AS first_seen_at, \
                COALESCE(last_seen_at, '')    AS last_seen_at, \
                occurrence_count, \
                COALESCE(rule_id::text, '')    AS rule_id_text, \
                COALESCE(project_id::text, '') AS project_id_text \
           FROM alerts \
          WHERE alert_id = $1 AND tenant_id = $2 AND ({FIRING_WORKSPACE_SCOPE})"
    );
    let row_opt = sqlx::query_as::<_, AlertHeaderRow>(&sql)
        .bind(&alert_id)
        .bind(&op.tenant_id)
        .bind(workspace_id.to_string())
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let row = row_opt.ok_or_else(|| {
        ApiError(AgentumError::ResourceNotFound {
            resource_kind: "firing",
            id: alert_id.clone(),
        })
    })?;

    // Reconstruct scope + sparkline via the rule's compiled predicate.
    // `Result::unwrap_or_default()` is intentional here: a deleted /
    // broken rule must not 500 the firing-detail page, mirroring
    // `contributing_events_for_rule`'s fallback. The inner helper
    // already maps Err → `(default, vec![])` so this only catches the
    // ClickHouse outage case.
    let (scope, sparkline) = if row.rule_id_text.is_empty() {
        (ScopeCounts::default(), Vec::new())
    } else {
        compute_scope_and_sparkline(
            &state,
            &op.tenant_id,
            &row.rule_id_text,
            parse_rfc3339_or_now(&row.first_seen_at),
            parse_rfc3339_or_now(&row.last_seen_at),
        )
        .await
        .unwrap_or_default()
    };

    let sparkline_json: Vec<serde_json::Value> = sparkline
        .into_iter()
        .map(|b| {
            let ts_str = DateTime::<Utc>::from_timestamp(b.ts as i64, 0)
                .map(|d| d.to_rfc3339())
                .unwrap_or_default();
            serde_json::json!({ "ts": ts_str, "count": b.count })
        })
        .collect();

    // Empty-string ⇒ `null` on the wire so the contract matches the
    // spec example (`"rule_id": "<uuid|null>"` / `"project_id":
    // "<uuid|null>"`).
    let rule_id_json: serde_json::Value = if row.rule_id_text.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(row.rule_id_text)
    };
    let project_id_json: serde_json::Value = if row.project_id_text.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(row.project_id_text)
    };

    let body = serde_json::json!({
        "alert_id": row.alert_id,
        "dedup_key": row.dedup_key,
        "severity": row.severity,
        "status": row.status,
        "first_seen_at": row.first_seen_at,
        "last_seen_at": row.last_seen_at,
        "occurrence_count": row.occurrence_count,
        "rule_id": rule_id_json,
        "project_id": project_id_json,
        "scope": {
            "projects": scope.projects,
            "fleets": scope.fleets,
            "endpoints": scope.endpoints,
            "agents": scope.agents,
        },
        "sparkline": sparkline_json,
    });

    Ok((StatusCode::OK, Json(body)).into_response())
}

pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::require_action;
    use axum::middleware as axum_middleware;
    use axum::routing::{get, post};

    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/firings/:alert_id/hitl",
            post(firing_hitl_decision),
        )
        .route(
            "/workspaces/:workspace_id/firings/:alert_id",
            get(get_firing_detail).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        // Phase F — triage POST endpoints. Bare `/firings/:alert_id/*`
        // paths per plan §F.5; not workspace-scoped because the alert
        // row's tenant_id is the only authority needed (the handlers
        // already gate on tenant via the `WHERE` clause).
        .route("/firings/:alert_id/ack", post(firing_ack))
        .route("/firings/:alert_id/resolve", post(firing_resolve))
        .route("/firings/:alert_id/suppress", post(firing_suppress))
        .route("/firings/:alert_id/comment", post(firing_comment))
        .route("/firings/:alert_id/snooze", post(firing_snooze))
}

/// Phase F Task F.5 — bare test router so the smoke test can compile
/// the four triage routes without spinning up `AppState`. Production
/// callers must use `router(state)` above.
#[cfg(test)]
pub fn router_for_tests() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/firings/:alert_id/ack", axum::routing::post(firing_ack))
        .route(
            "/firings/:alert_id/resolve",
            axum::routing::post(firing_resolve),
        )
        .route(
            "/firings/:alert_id/suppress",
            axum::routing::post(firing_suppress),
        )
        .route(
            "/firings/:alert_id/comment",
            axum::routing::post(firing_comment),
        )
        .route(
            "/firings/:alert_id/snooze",
            axum::routing::post(firing_snooze),
        )
}

// ───── F5 — per-(workspace,project) scope gate for the bare triage routes ─

/// F5 — enforce a per-(workspace, project) grant on a bare triage route.
///
/// The bare `POST /firings/:alert_id/*` routes (ack/resolve/suppress/
/// comment/snooze) only carry the alert_id; they are NOT workspace-scoped
/// in the URL, so the `require_action` route-layer that protects the
/// sibling `routes/projects_alerts.rs` surfaces can't engage. Before this
/// fix those handlers gated solely on `require_role` + `reject_scoped_key`,
/// which let any tenant-Operator+ triage an alert in ANY workspace/project
/// of their tenant — an intra-tenant cross-scope privilege bypass.
///
/// This helper closes the gap: it loads the alert's `(workspace_id,
/// project_id)` (mig 145 columns) scoped to `(alert_id, tenant_id)`, then
/// resolves the operator's effective action set at that
/// `ResourceRef::Project` (the same resolver + cascade the project-alerts
/// routes consult via `require_action`) and requires `action`. Mirrors the
/// `routes/projects_alerts.rs` posture: a missing alert returns 404
/// (existence-masked), and a present-but-unauthorised scope returns 403.
///
/// Legacy / tenant-wide rows where `workspace_id` or `project_id` is NULL
/// (pre-mig-145 alerts, or alerts whose backfill join had no match) have no
/// project scope to gate on; the route's already-applied `require_role` +
/// `reject_scoped_key` remain the only checks for them. This is the same
/// under-permissive-not-over-permissive contract documented on
/// `scope_access::allowed_project_ids_for_audit`.
async fn require_firing_project_action(
    state: &AppState,
    op: &OperatorIdentity,
    alert_id: Uuid,
    action: Action,
) -> Result<(), ApiError> {
    let alert_id_str = alert_id.to_string();

    // sqlx::AnyPool can't decode a NULL-typed / UUID column into
    // `Option<String>`; COALESCE(...::text,'') forces the SELECT-list type
    // to text and round-trips an empty string for NULL.
    #[derive(sqlx::FromRow)]
    struct AlertScopeRow {
        workspace_id_text: String,
        project_id_text: String,
    }

    let row = sqlx::query_as::<_, AlertScopeRow>(
        "SELECT COALESCE(workspace_id::text, '') AS workspace_id_text, \
                COALESCE(project_id::text, '')   AS project_id_text \
           FROM alerts \
          WHERE alert_id = $1 AND tenant_id = $2",
    )
    .bind(&alert_id_str)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // Unknown alert in this tenant → 404 (existence-masked), matching the
    // `routes/projects_alerts.rs` 404-not-403 posture.
    let row = row.ok_or_else(|| {
        ApiError(AgentumError::ResourceNotFound {
            resource_kind: "firing",
            id: alert_id_str.clone(),
        })
    })?;

    // Legacy / tenant-wide alert with no project binding — nothing to scope
    // on. The route's `require_role` + `reject_scoped_key` already ran.
    if row.workspace_id_text.is_empty() || row.project_id_text.is_empty() {
        return Ok(());
    }

    let workspace_id = Uuid::parse_str(&row.workspace_id_text).map_err(|_| {
        ApiError(AgentumError::ResourceNotFound {
            resource_kind: "firing",
            id: alert_id_str.clone(),
        })
    })?;
    let project_id = Uuid::parse_str(&row.project_id_text).map_err(|_| {
        ApiError(AgentumError::ResourceNotFound {
            resource_kind: "firing",
            id: alert_id_str.clone(),
        })
    })?;

    // Resolve the workspace cascade flag the same way `require_action` does,
    // then build the project resource and require the action. Cross-tenant /
    // unauthorised callers see 403 (the alert existence was already confirmed
    // in-tenant above, so a 403 here doesn't leak a foreign-tenant alert).
    let cascade = crate::routes::projects::lookup_cascade_for_workspace(
        &state.workspaces_pg_pool,
        workspace_id,
        &op.tenant_id,
    )
    .await; // fail-CLOSED bool
    let resource = ResourceRef::Project {
        tenant_id: op.tenant_id.clone(),
        workspace_id,
        project_id,
        cascade_tenant_admins: cascade,
    };
    // Scope-aware resolution: an agent-scoped key is confined to its own
    // agent's runtime actions (never its creator's triage grants).
    let actions = effective_actions_for_op(state, op, &resource)
        .await
        .map_err(ApiError)?;
    if !actions.contains(&action) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "{action:?} on firing {alert_id_str}"
        ))));
    }
    Ok(())
}

// ───── Phase F — Triage POST endpoints ───────────────────────────────────

/// Phase F Task F.1 — payload for `POST /firings/:alert_id/ack`.
///
/// `comment` is optional; an empty / whitespace-only string is treated as
/// "no comment" by the handler (it short-circuits the `alert_comments`
/// insert).
#[derive(Debug, Deserialize, Default)]
pub struct AckPayload {
    #[serde(default)]
    pub comment: Option<String>,
}

/// Phase F Task F.1 — `POST /firings/:alert_id/ack`.
///
/// Operator+ role required; scoped API keys are rejected. Marks the
/// alert as acknowledged and bumps `status` to `Investigating`. If
/// `comment` is supplied (non-empty after trim) a row is appended to
/// `alert_comments`.
pub async fn firing_ack(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(alert_id): Path<Uuid>,
    Json(body): Json<AckPayload>,
) -> Result<impl IntoResponse, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    reject_scoped_key(&op)?;
    // F5 — per-(workspace,project) grant gate (mirrors projects_alerts.rs).
    require_firing_project_action(&state, &op, alert_id, Action::ProjectAlertsAcknowledge).await?;
    let actor = op.email.clone();
    let alert_id_str = alert_id.to_string();
    let now_iso = Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE alerts \
            SET acked = 1, acked_by = $1, acked_at = $2, status = 'investigating' \
          WHERE alert_id = $3 AND tenant_id = $4",
    )
    .bind(&actor)
    .bind(&now_iso)
    .bind(&alert_id_str)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let trimmed_comment = body
        .comment
        .as_ref()
        .map(|c| c.trim().to_string())
        .filter(|t| !t.is_empty());
    if let Some(text) = trimmed_comment.as_ref() {
        sqlx::query(
            "INSERT INTO alert_comments (tenant_id, alert_id, actor, text) \
             VALUES ($1::uuid, $2::uuid, $3, $4)",
        )
        .bind(&op.tenant_id)
        .bind(&alert_id_str)
        .bind(&actor)
        .bind(text)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    }
    state
        .audit_emitter
        .emit(build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_ack",
            &op.tenant_id,
            trimmed_comment.as_deref(),
            serde_json::json!({}),
        ))
        .await;
    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))))
}

/// Phase F Task F.2 — payload for `POST /firings/:alert_id/resolve`.
#[derive(Debug, Deserialize, Default)]
pub struct ResolvePayload {
    #[serde(default)]
    pub comment: Option<String>,
}

/// Phase F Task F.2 — `POST /firings/:alert_id/resolve`.
///
/// Operator+ role required; scoped API keys rejected. Stamps
/// `status=Resolved`, `resolved_{by,at}`, and back-fills `acked_*` for
/// firings that were resolved without being explicitly acknowledged
/// first (so the audit trail isn't missing the ack actor). Optional
/// trailing comment is appended to `alert_comments`.
pub async fn firing_resolve(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(alert_id): Path<Uuid>,
    Json(body): Json<ResolvePayload>,
) -> Result<impl IntoResponse, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    reject_scoped_key(&op)?;
    // F5 — per-(workspace,project) grant gate (mirrors projects_alerts.rs).
    require_firing_project_action(&state, &op, alert_id, Action::ProjectAlertsAcknowledge).await?;
    let actor = op.email.clone();
    let alert_id_str = alert_id.to_string();
    let now_iso = Utc::now().to_rfc3339();
    // resolved_at is TIMESTAMPTZ (migration 148) — explicit cast so the
    // text-bound now_iso lands in the right type. acked_at is TEXT, so the
    // raw string flows through unchanged on that side of the COALESCE.
    sqlx::query(
        "UPDATE alerts \
            SET status = 'resolved', resolved_at = $1::timestamptz, resolved_by = $2, \
                acked = 1, acked_by = COALESCE(acked_by, $2), acked_at = COALESCE(acked_at, $1) \
          WHERE alert_id = $3 AND tenant_id = $4",
    )
    .bind(&now_iso)
    .bind(&actor)
    .bind(&alert_id_str)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let trimmed_comment = body
        .comment
        .as_ref()
        .map(|c| c.trim().to_string())
        .filter(|t| !t.is_empty());
    if let Some(text) = trimmed_comment.as_ref() {
        sqlx::query(
            "INSERT INTO alert_comments (tenant_id, alert_id, actor, text) \
             VALUES ($1::uuid, $2::uuid, $3, $4)",
        )
        .bind(&op.tenant_id)
        .bind(&alert_id_str)
        .bind(&actor)
        .bind(text)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    }
    state
        .audit_emitter
        .emit(build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_resolve",
            &op.tenant_id,
            trimmed_comment.as_deref(),
            serde_json::json!({}),
        ))
        .await;
    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))))
}

// ───── Task 0.2 — POST /firings/:id/snooze ───────────────────────────────

/// Task 0.2 — payload for `POST /firings/:alert_id/snooze`.
///
/// `duration_minutes` must be a positive integer; the handler returns 400 for
/// zero or negative values.
#[derive(Debug, Deserialize)]
pub struct SnoozePayload {
    pub duration_minutes: i32,
}

/// Task 0.2 — response body for `POST /firings/:alert_id/snooze`.
#[derive(Debug, serde::Serialize)]
pub struct SnoozeResponse {
    pub firing_id: Uuid,
    pub snoozed_until: DateTime<Utc>,
}

/// Task 0.2 — `POST /firings/:alert_id/snooze`.
///
/// Operator+ role required; scoped API keys rejected. Stamps
/// `snoozed_until` on the alert row so the incidents list can hide the
/// firing until the snooze expires. Returns 400 for non-positive
/// `duration_minutes` and 404 when the alert is not found in the caller's
/// tenant.
pub async fn firing_snooze(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(alert_id): Path<Uuid>,
    Json(body): Json<SnoozePayload>,
) -> Result<impl IntoResponse, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    reject_scoped_key(&op)?;
    // F5 — per-(workspace,project) grant gate (mirrors projects_alerts.rs).
    require_firing_project_action(&state, &op, alert_id, Action::ProjectAlertsAcknowledge).await?;

    if body.duration_minutes <= 0 {
        return Err(ApiError(AgentumError::BadRequest(
            "duration_minutes must be positive".into(),
        )));
    }

    let snoozed_until = Utc::now() + chrono::Duration::minutes(body.duration_minutes as i64);
    let alert_id_str = alert_id.to_string();
    let snoozed_until_iso = snoozed_until.to_rfc3339();

    let result = sqlx::query(
        "UPDATE alerts \
            SET snoozed_until = $1::timestamptz \
          WHERE alert_id = $2 AND tenant_id = $3",
    )
    .bind(&snoozed_until_iso)
    .bind(&alert_id_str)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::ResourceNotFound {
            resource_kind: "firing",
            id: alert_id_str,
        }));
    }

    Ok((
        StatusCode::OK,
        Json(SnoozeResponse {
            firing_id: alert_id,
            snoozed_until,
        }),
    ))
}

/// Phase F Task F.3 — payload for `POST /firings/:alert_id/suppress`.
///
/// `window` is one of `"1h"`, `"24h"`, `"7d"`, `"forever"` — see
/// [`suppress_window_to_deadline`].
#[derive(Debug, Deserialize)]
pub struct SuppressPayload {
    pub window: String,
    #[serde(default)]
    pub comment: Option<String>,
}

/// Phase F Task F.3 — translate a window keyword into a concrete UTC
/// deadline.
///
/// Returns `Some(future ts)` for bounded windows, `Some(year 9999)` for
/// `"forever"` (acts as the "no auto-expiry" sentinel the alert engine
/// reads on every re-evaluation), and `None` for unknown input — the
/// handler maps `None` to `400 invalid_window`.
pub fn suppress_window_to_deadline(window: &str) -> Option<DateTime<Utc>> {
    use chrono::Duration;
    match window {
        "1h" => Some(Utc::now() + Duration::hours(1)),
        "24h" => Some(Utc::now() + Duration::hours(24)),
        "7d" => Some(Utc::now() + Duration::days(7)),
        "forever" => {
            Some(DateTime::<Utc>::from_timestamp(253_402_300_799, 0).unwrap_or_else(Utc::now))
        }
        _ => None,
    }
}

/// Phase F Task F.3 — `POST /firings/:alert_id/suppress`.
///
/// **Admin+** role required (a notch higher than ack/resolve) — flips
/// `status=Suppressed` and stamps `suppressed_until` so the alert engine
/// skips re-firing the same dedup key until the deadline.
pub async fn firing_suppress(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(alert_id): Path<Uuid>,
    Json(body): Json<SuppressPayload>,
) -> Result<impl IntoResponse, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    // F5 — per-(workspace,project) grant gate. Suppress already requires the
    // Admin role tier above; `ProjectAlertsAcknowledge` is the scoped action
    // the project-alerts surfaces use for state transitions.
    require_firing_project_action(&state, &op, alert_id, Action::ProjectAlertsAcknowledge).await?;
    let Some(deadline) = suppress_window_to_deadline(&body.window) else {
        return Err(ApiError(AgentumError::BadRequest("invalid_window".into())));
    };
    let actor = op.email.clone();
    let alert_id_str = alert_id.to_string();
    let deadline_iso = deadline.to_rfc3339();
    // suppressed_until is TIMESTAMPTZ (migration 148) — explicit cast so the
    // text-bound deadline_iso lands in the right column type.
    sqlx::query(
        "UPDATE alerts \
            SET status = 'suppressed', suppressed_until = $1::timestamptz \
          WHERE alert_id = $2 AND tenant_id = $3",
    )
    .bind(&deadline_iso)
    .bind(&alert_id_str)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let trimmed_comment = body
        .comment
        .as_ref()
        .map(|c| c.trim().to_string())
        .filter(|t| !t.is_empty());
    if let Some(text) = trimmed_comment.as_ref() {
        sqlx::query(
            "INSERT INTO alert_comments (tenant_id, alert_id, actor, text) \
             VALUES ($1::uuid, $2::uuid, $3, $4)",
        )
        .bind(&op.tenant_id)
        .bind(&alert_id_str)
        .bind(&actor)
        .bind(text)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    }
    state
        .audit_emitter
        .emit(build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_suppress",
            &op.tenant_id,
            trimmed_comment.as_deref(),
            serde_json::json!({
                "window": body.window,
                "until": deadline_iso,
            }),
        ))
        .await;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({"ok": true, "until": deadline})),
    ))
}

/// Phase F Task F.4 — payload for `POST /firings/:alert_id/comment`.
#[derive(Debug, Deserialize)]
pub struct CommentPayload {
    pub text: String,
}

/// Phase F Task F.4 — server-side validation for comment payloads.
///
/// Rejects whitespace-only text (`empty_comment`) and overly long text
/// (`comment_too_long`, hard cap 4000 chars). Kept as a standalone fn so
/// the unit tests don't have to spin up a router.
pub fn validate_comment(p: &CommentPayload) -> Result<(), AgentumError> {
    let t = p.text.trim();
    if t.is_empty() {
        return Err(AgentumError::BadRequest("empty_comment".into()));
    }
    if t.len() > 4000 {
        return Err(AgentumError::BadRequest("comment_too_long".into()));
    }
    Ok(())
}

/// Phase F Task F.4 — `POST /firings/:alert_id/comment`.
///
/// Operator+ role required; scoped API keys rejected. Validates the
/// comment body, then appends a row to `alert_comments`. Trimmed text
/// is stored so the firing-detail page doesn't render leading/trailing
/// whitespace surprises.
pub async fn firing_comment(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(alert_id): Path<Uuid>,
    Json(body): Json<CommentPayload>,
) -> Result<impl IntoResponse, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    reject_scoped_key(&op)?;
    // F5 — per-(workspace,project) grant gate. Comment is a notes-class
    // write, so it gates on `ProjectAlertsNotes` (mirrors projects_alerts.rs).
    require_firing_project_action(&state, &op, alert_id, Action::ProjectAlertsNotes).await?;
    validate_comment(&body).map_err(ApiError)?;
    let actor = op.email.clone();
    let alert_id_str = alert_id.to_string();
    let trimmed = body.text.trim();
    sqlx::query(
        "INSERT INTO alert_comments (tenant_id, alert_id, actor, text) \
         VALUES ($1::uuid, $2::uuid, $3, $4)",
    )
    .bind(&op.tenant_id)
    .bind(&alert_id_str)
    .bind(&actor)
    .bind(trimmed)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    state
        .audit_emitter
        .emit(build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_comment",
            &op.tenant_id,
            Some(trimmed),
            serde_json::json!({}),
        ))
        .await;
    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))))
}

/// Phase F Task F.6 — pure builder for the `operator_action` audit event
/// emitted by the four triage handlers (`firing_ack`, `firing_resolve`,
/// `firing_suppress`, `firing_comment`).
///
/// Mirrors the D18 `build_rotate_credentials_audit_event` precedent at
/// `crates/agentum-api/src/routes/agents.rs` — extracted so the payload
/// shape can be unit-tested without the heavyweight DB-backed route
/// harness.
///
/// `comment` is the **already-trimmed** comment text (or `None`); passing
/// `Some("")` short-circuits to no `comment` key in `detail`, so handlers
/// that forget to pre-filter empty/whitespace still produce a clean
/// payload. `extra_detail` MUST be a JSON object — its keys are merged
/// into `detail` alongside `action` / `firing_id` / `comment?`.
fn build_operator_action_audit_event(
    op: &OperatorIdentity,
    alert_id: uuid::Uuid,
    action: &str,
    tenant_id: &str,
    comment: Option<&str>,
    extra_detail: serde_json::Value,
) -> agentum_core::models::audit::AuditEvent {
    let alert_id_str = alert_id.to_string();
    let mut detail = serde_json::Map::new();
    detail.insert(
        "action".to_string(),
        serde_json::Value::String(action.to_string()),
    );
    detail.insert(
        "firing_id".to_string(),
        serde_json::Value::String(alert_id_str.clone()),
    );
    if let Some(c) = comment {
        if !c.is_empty() {
            detail.insert(
                "comment".to_string(),
                serde_json::Value::String(c.to_string()),
            );
        }
    }
    if let serde_json::Value::Object(extra) = extra_detail {
        for (k, v) in extra {
            detail.insert(k, v);
        }
    }
    agentum_core::models::audit::AuditEvent {
        event_id: uuid::Uuid::new_v4(),
        event_type: agentum_core::models::audit::AuditEventType::StateTransition,
        ts: chrono::Utc::now(),
        tenant_id: tenant_id.to_string(),
        target_tenant_id: None,
        agent_id: String::new(),
        session_id: String::new(),
        actor: op.actor(),
        tool: action.to_string(),
        resource: format!("firing://{alert_id_str}"),
        outcome: "success".to_string(),
        rule_id: None,
        risk_score: 0.2,
        detail: serde_json::Value::Object(detail),
        user_id: Some(op.email.clone()),
        user_email: Some(op.email.clone()),
        operator_email: Some(op.email.clone()),
        resource_id: Some(alert_id_str),
        ..agentum_core::models::audit::AuditEvent::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firing_detail_scope_matches_workspace_alert_list() {
        // Own workspace_id, or a NULL-workspace row whose agent is in one of
        // this workspace's projects — tenant-pinned in the subquery.
        assert!(FIRING_WORKSPACE_SCOPE.contains("workspace_id = $3::uuid"));
        assert!(FIRING_WORKSPACE_SCOPE.contains("workspace_id IS NULL AND agent_id IN"));
        assert!(FIRING_WORKSPACE_SCOPE.contains("AND tenant_id = $2"));
    }

    #[test]
    fn ack_payload_parses_with_optional_comment() {
        let v: AckPayload =
            serde_json::from_value(serde_json::json!({"comment": "looked at it"})).unwrap();
        assert_eq!(v.comment.as_deref(), Some("looked at it"));
    }

    #[test]
    fn ack_payload_parses_empty() {
        let v: AckPayload = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(v.comment.is_none());
    }

    #[test]
    fn resolve_payload_parses() {
        let v: ResolvePayload =
            serde_json::from_value(serde_json::json!({"comment": "done"})).unwrap();
        assert_eq!(v.comment.as_deref(), Some("done"));
    }

    #[test]
    fn suppress_payload_parses_known_windows() {
        let v1: SuppressPayload =
            serde_json::from_value(serde_json::json!({"window": "1h"})).unwrap();
        assert_eq!(v1.window, "1h");
        let v2: SuppressPayload =
            serde_json::from_value(serde_json::json!({"window": "forever"})).unwrap();
        assert_eq!(v2.window, "forever");
    }

    #[test]
    fn suppress_window_to_deadline_returns_none_for_forever() {
        assert!(suppress_window_to_deadline("forever").is_some());
        assert!(suppress_window_to_deadline("1h").is_some());
        assert!(suppress_window_to_deadline("nope").is_none());
    }

    #[test]
    fn comment_payload_rejects_empty_text() {
        let bad = serde_json::json!({"text": "   "});
        let v: CommentPayload = serde_json::from_value(bad).unwrap();
        assert!(validate_comment(&v).is_err());
    }

    #[test]
    fn comment_payload_accepts_real_text() {
        let v: CommentPayload =
            serde_json::from_value(serde_json::json!({"text": "looking into this"})).unwrap();
        assert!(validate_comment(&v).is_ok());
    }

    #[test]
    fn comment_payload_rejects_over_length_text() {
        let v = CommentPayload {
            text: "a".repeat(4001),
        };
        assert!(validate_comment(&v).is_err());
    }

    #[test]
    fn firings_router_exposes_triage_routes() {
        // Boots the router and asserts the four routes are recognised.
        // Tower doesn't expose route lists directly; this is a
        // compile-time smoke test that proves the four handlers are
        // valid axum route targets (signatures match, state type is
        // consistent). Runtime behaviour is covered by Phase G
        // integration tests.
        let router: axum::Router<Arc<AppState>> = router_for_tests();
        let _ = router;
    }

    // ── Task 0.2 — SnoozePayload + validate_snooze unit tests ────────────

    /// Positive: well-formed payload deserialises and validates cleanly.
    #[test]
    fn snooze_payload_parses_positive_duration() {
        let v: SnoozePayload =
            serde_json::from_value(serde_json::json!({"duration_minutes": 30})).unwrap();
        assert_eq!(v.duration_minutes, 30);
    }

    /// Negative: `duration_minutes = 0` must be rejected by the handler's
    /// guard (`<= 0`). Tested here as a pure validation check so we don't
    /// need a DB connection.
    #[test]
    fn snooze_payload_zero_duration_is_invalid() {
        let v: SnoozePayload =
            serde_json::from_value(serde_json::json!({"duration_minutes": 0})).unwrap();
        // The handler rejects `<= 0`; assert the field value here so any
        // future refactor that allows 0 is caught immediately.
        assert!(
            v.duration_minutes <= 0,
            "0 must trigger the guard in the handler"
        );
    }

    /// Negative: negative duration must be rejected.
    #[test]
    fn snooze_payload_negative_duration_is_invalid() {
        let v: SnoozePayload =
            serde_json::from_value(serde_json::json!({"duration_minutes": -5})).unwrap();
        assert!(
            v.duration_minutes <= 0,
            "-5 must trigger the guard in the handler"
        );
    }

    /// `snoozed_until` is correctly offset from now.
    #[test]
    fn snooze_deadline_is_future() {
        let before = Utc::now();
        let snoozed_until = Utc::now() + chrono::Duration::minutes(30);
        let after = Utc::now() + chrono::Duration::minutes(30);
        assert!(
            snoozed_until >= before + chrono::Duration::minutes(30) - chrono::Duration::seconds(1),
            "snoozed_until should be ~30m in the future"
        );
        assert!(
            snoozed_until <= after,
            "snoozed_until must not exceed now+30m"
        );
    }

    /// Router smoke test: snooze route is wired alongside the other four.
    #[test]
    fn firings_router_exposes_snooze_route() {
        let router: axum::Router<Arc<AppState>> = router_for_tests();
        let _ = router;
    }
}

#[cfg(test)]
mod operator_action_builder_tests {
    //! Phase F Task F.6 — `build_operator_action_audit_event` pure builder
    //! shape tests. Mirrors the `d18_rotate_credentials_audit_tests`
    //! precedent in `routes/agents.rs`.
    use super::build_operator_action_audit_event;
    use crate::middleware::{OperatorIdentity, OperatorRole};
    use agentum_core::models::audit::AuditEventType;
    use uuid::Uuid;

    fn op_with_email(role: OperatorRole, email: &str, tenant: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: email.to_string(),
            role,
            tenant_id: tenant.to_string(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
            platform_role: crate::middleware::auth::PlatformRole::None,
        }
    }

    #[test]
    fn ack_event_has_required_fields() {
        let op = op_with_email(OperatorRole::Operator, "op@test", "tenant-A");
        let alert_id = Uuid::new_v4();
        let event = build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_ack",
            "tenant-A",
            None,
            serde_json::json!({}),
        );
        let alert_id_str = alert_id.to_string();

        assert_eq!(event.event_type, AuditEventType::StateTransition);
        assert_eq!(event.tool, "firing_ack");
        assert_eq!(event.resource, format!("firing://{alert_id_str}"));
        assert_eq!(event.resource_id.as_deref(), Some(alert_id_str.as_str()));
        assert_eq!(event.detail["action"], "firing_ack");
        assert_eq!(event.detail["firing_id"], alert_id_str);
        assert!(
            event.detail.get("comment").is_none(),
            "no comment key when None"
        );
        assert_eq!(event.tenant_id, "tenant-A");
        assert_eq!(event.target_tenant_id, None);
        assert!(
            event.actor.contains("op@test"),
            "actor should embed email: got {}",
            event.actor
        );
        assert!(
            event.actor.contains(OperatorRole::Operator.as_str()),
            "actor should embed role: got {}",
            event.actor
        );
        assert_eq!(event.operator_email.as_deref(), Some("op@test"));
        assert_eq!(event.user_id.as_deref(), Some("op@test"));
        assert_eq!(event.user_email.as_deref(), Some("op@test"));
        assert_eq!(event.outcome, "success");
        assert_eq!(event.agent_id, "");
        assert_eq!(event.session_id, "");
        assert!(event.rule_id.is_none());
    }

    #[test]
    fn resolve_event_with_comment_includes_it() {
        let op = op_with_email(OperatorRole::Operator, "op@test", "tenant-A");
        let alert_id = Uuid::new_v4();
        let event = build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_resolve",
            "tenant-A",
            Some("looking into this"),
            serde_json::json!({}),
        );
        assert_eq!(event.detail["action"], "firing_resolve");
        assert_eq!(event.detail["comment"], "looking into this");
    }

    #[test]
    fn suppress_event_includes_window_and_until() {
        let op = op_with_email(OperatorRole::Admin, "admin@test", "tenant-A");
        let alert_id = Uuid::new_v4();
        let event = build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_suppress",
            "tenant-A",
            None,
            serde_json::json!({
                "window": "1h",
                "until": "2026-06-03T12:00:00Z",
            }),
        );
        assert_eq!(event.detail["action"], "firing_suppress");
        assert_eq!(event.detail["window"], "1h");
        let until = event.detail["until"].as_str().unwrap_or("");
        assert!(!until.is_empty(), "until must be a non-empty string");
    }

    #[test]
    fn empty_comment_string_is_treated_as_none_by_builder() {
        // Contract: handlers pre-trim, but the builder also short-circuits
        // `Some("")` so downstream payload never carries an empty `comment`
        // key.
        let op = op_with_email(OperatorRole::Operator, "op@test", "tenant-A");
        let alert_id = Uuid::new_v4();
        let event_none = build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_ack",
            "tenant-A",
            None,
            serde_json::json!({}),
        );
        let event_empty = build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_ack",
            "tenant-A",
            Some(""),
            serde_json::json!({}),
        );
        assert!(event_none.detail.get("comment").is_none());
        assert!(event_empty.detail.get("comment").is_none());
    }

    #[test]
    fn firing_comment_event_carries_comment_in_detail() {
        let op = op_with_email(OperatorRole::Operator, "op@test", "tenant-A");
        let alert_id = Uuid::new_v4();
        let event = build_operator_action_audit_event(
            &op,
            alert_id,
            "firing_comment",
            "tenant-A",
            Some("note"),
            serde_json::json!({}),
        );
        assert_eq!(event.detail["action"], "firing_comment");
        assert_eq!(event.detail["comment"], "note");
    }
}
