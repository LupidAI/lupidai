//! `GET /api/v1/tenant/break-glass/active`.
//!
//! Lists currently-active break-glass grants in the caller's tenant for
//! audit visibility. Companion to `POST /workspaces/:id/break-glass`
//! (which lives in `routes/workspaces.rs` next to the rest of the
//! workspace lifecycle handlers). The list endpoint sits in its own
//! module because the path is tenant-scoped (`/tenant/...`), not
//! workspace-scoped, and `workspaces.rs` is already ~2500 lines.
//!
//! ## Permission gating
//!
//! `Action::TenantRead` — any tenant-plane operator can see who has
//! break-glass on what (the grant is visible).
//! Workspace-plane-only operators (e.g. `WorkspaceOwner` with no
//! tenant grant) are excluded by design; affected workspace members
//! see the event through the alerts feed instead (the `AlertNotifier`
//! call in the break-glass handler).
//!
//! ## Marker
//!
//! Every row is filtered on
//! `granted_by_email = workspaces::BREAK_GLASS_MARKER` so this endpoint
//! only ever surfaces break-glass-issued rows — never regular
//! workspace memberships. The marker is the single source of truth
//! shared with `migrations/130_break_glass_marker.sql`, the
//! workspaces.rs upsert, and the future sweeper.

use std::sync::Arc;

use axum::{
    extract::State, http::StatusCode, middleware as axum_middleware, response::IntoResponse,
    routing::get, Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{require_action, Action};
use crate::routes::workspaces::BREAK_GLASS_MARKER;
use crate::state::AppState;

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route(
        "/tenant/break-glass/active",
        get(list_active).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::TenantRead),
        )),
    )
}

#[derive(Debug, Serialize)]
struct ActiveBreakGlassGrant {
    grant_id: Uuid,
    operator_email: String,
    workspace_id: Uuid,
    /// `None` when the workspace row has been hard-deleted but the
    /// expired grant has not yet been swept.
    workspace_name: Option<String>,
    granted_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
struct ListActiveResponse {
    active_grants: Vec<ActiveBreakGlassGrant>,
}

/// `GET /api/v1/tenant/break-glass/active`
///
/// Returns every currently-active break-glass grant in the caller's
/// tenant. `reason` is intentionally NOT included — it can contain
/// free-form operator context; the canonical record of the reason is
/// the audit_events row emitted at invocation time.
async fn list_active(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<impl IntoResponse, ApiError> {
    // The partial regular index in migration 130
    // (`ix_role_grants_break_glass_active`) covers the WHERE-and-ORDER
    // shape below. Workspace-name resolution uses LEFT JOIN so a
    // grant whose target workspace has been hard-deleted still appears
    // (rare in v1 — workspaces only soft-delete — but defensive).
    let rows = sqlx::query(
        r#"
        SELECT
            rg.grant_id::text       AS grant_id,
            rg.grantee_id           AS operator_email,
            rg.scope_id::text       AS workspace_id,
            w.name                  AS workspace_name,
            rg.granted_at::text     AS granted_at,
            rg.expires_at::text     AS expires_at
        FROM role_grants rg
        LEFT JOIN workspaces w ON w.workspace_id::text = rg.scope_id
        WHERE rg.tenant_id        = $1
          AND rg.scope_kind        = 'workspace'
          AND rg.granted_by_email  = $2
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
        ORDER BY rg.granted_at DESC
        "#,
    )
    .bind(&op.tenant_id)
    .bind(BREAK_GLASS_MARKER)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut active_grants = Vec::with_capacity(rows.len());
    for row in rows {
        let grant_id_text: String = row.try_get("grant_id").map_err(AgentumError::Database)?;
        let grant_id = Uuid::parse_str(&grant_id_text)
            .map_err(|e| AgentumError::Config(format!("grant_id parse: {e}")))?;
        let operator_email: String = row
            .try_get("operator_email")
            .map_err(AgentumError::Database)?;
        let workspace_id_text: String = row
            .try_get("workspace_id")
            .map_err(AgentumError::Database)?;
        let workspace_id = Uuid::parse_str(&workspace_id_text)
            .map_err(|e| AgentumError::Config(format!("workspace_id parse: {e}")))?;
        let workspace_name: Option<String> = row.try_get("workspace_name").ok();
        let granted_at_text: String = row.try_get("granted_at").map_err(AgentumError::Database)?;
        let granted_at = parse_pg_timestamp(&granted_at_text)
            .ok_or_else(|| AgentumError::Config(format!("granted_at parse: {granted_at_text}")))?;
        let expires_at_text: Option<String> = row.try_get("expires_at").ok();
        let expires_at = expires_at_text.as_deref().and_then(parse_pg_timestamp);
        active_grants.push(ActiveBreakGlassGrant {
            grant_id,
            operator_email,
            workspace_id,
            workspace_name,
            granted_at,
            expires_at,
        });
    }

    Ok((StatusCode::OK, Json(ListActiveResponse { active_grants })))
}

/// Postgres `CAST(timestamptz AS TEXT)` shape — mirrors the helper used by
/// `workspaces.rs::parse_db_timestamp` (which is module-private so we
/// duplicate the small parser here rather than widen its visibility).
/// Tries RFC 3339 first (SQLite + RFC-stored values), then PG's
/// `YYYY-MM-DD HH:MM:SS[.ffffff]±HH[:MM]` cast format.
fn parse_pg_timestamp(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_matches_workspaces_constant() {
        // Defence-in-depth — if the constant in workspaces.rs ever
        // drifts, the partial-unique index in migration 130 + this
        // list endpoint + the future sweeper all break. Lock the
        // string here so a rename in one place trips a test in the
        // other.
        assert_eq!(BREAK_GLASS_MARKER, "system_break_glass");
    }

    #[test]
    fn parse_pg_timestamp_accepts_both_shapes() {
        // RFC 3339 (SQLite + chrono::to_rfc3339 output).
        assert!(parse_pg_timestamp("2026-05-23T10:00:00+00:00").is_some());
        // PG `CAST AS TEXT`: space separator, short offset.
        assert!(parse_pg_timestamp("2026-05-23 10:00:00.123456+00").is_some());
        assert!(parse_pg_timestamp("2026-05-23 10:00:00+00").is_some());
        assert!(parse_pg_timestamp("").is_none());
        assert!(parse_pg_timestamp("not-a-time").is_none());
    }

    #[test]
    fn active_grant_serializes_with_expected_fields() {
        let g = ActiveBreakGlassGrant {
            grant_id: Uuid::nil(),
            operator_email: "su@example.com".into(),
            workspace_id: Uuid::nil(),
            workspace_name: Some("Support".into()),
            granted_at: Utc::now(),
            expires_at: Some(Utc::now()),
        };
        let v = serde_json::to_value(&g).expect("ser");
        let obj = v.as_object().expect("object");
        // Reason MUST NOT appear — it's audit-only.
        assert!(!obj.contains_key("reason"));
        for k in [
            "grant_id",
            "operator_email",
            "workspace_id",
            "workspace_name",
            "granted_at",
            "expires_at",
        ] {
            assert!(obj.contains_key(k), "missing key: {k}");
        }
    }
}
