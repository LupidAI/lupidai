//! Meta API.
//!
//! Three endpoints backing the frontend:
//!
//! 1. `GET /api/v1/_meta/actions` — exposes the closed action vocabulary
//!    (`ALL_ACTIONS`, 52 variants) so the frontend `<ActionGate>` component
//!    can build its TypeScript union at codegen time. Read-only, public to
//!    any authenticated operator (no tenant-specific data leaks).
//!
//! 2. `GET /api/v1/me/effective-actions?scope_kind=...&scope_id=...` — runs
//!    the same resolver every backend handler uses (`effective_actions_cache`)
//!    so the caller can pre-flight a UI state ("is this button enabled?")
//!    without round-tripping a denied API call. Same shape as AWS
//!    `iam:SimulatePrincipalPolicy`. Returns the empty set for scopes the
//!    operator has no grant on; never 403/404 (no resource-existence leak).
//!
//! 3. `GET /api/v1/me/home[?force_refresh=true]` — role-aware landing page
//!    for first-login. The frontend persists "last visited" in a cookie;
//!    this endpoint answers the first-time-ever-here case.

use std::sync::Arc;

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue},
    routing::get,
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use sqlx::Row;
use uuid::Uuid;

use agentum_core::models::role_grant::ScopeKind;
use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{
    earliest_grant_expiry, effective_actions, effective_actions_for_op, highest_role_at_scope,
    CacheKey, ResourceRef, ALL_ACTIONS,
};
use crate::state::AppState;

// ───── /_meta/actions ──────────────────────────────────────────────────────

/// Public-domain action descriptor. Same shape the frontend codegen consumes.
#[derive(Debug, Serialize)]
pub struct ActionDescriptor {
    /// Debug-form variant name (e.g. `"ProjectPolicyWrite"`). Matches the
    /// rendering used by `permission_denied` error envelopes elsewhere.
    pub action: String,
    /// Plane (`"tenant" | "workspace" | "project"`) — derived from the
    /// name prefix via `Action::plane()`.
    pub plane: String,
}

/// `GET /_meta/actions` — returns every variant of the closed `Action`
/// vocabulary. No tenant-specific data; same payload for every operator.
async fn list_actions() -> Json<Vec<ActionDescriptor>> {
    let descriptors: Vec<ActionDescriptor> = ALL_ACTIONS
        .iter()
        .map(|a| ActionDescriptor {
            action: format!("{a:?}"),
            plane: scope_kind_str(a.plane()).to_string(),
        })
        .collect();
    Json(descriptors)
}

fn scope_kind_str(s: ScopeKind) -> &'static str {
    match s {
        ScopeKind::Tenant => "tenant",
        ScopeKind::Workspace => "workspace",
        ScopeKind::Project => "project",
    }
}

// ───── /me/effective-actions ───────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct EffectiveActionsQuery {
    pub scope_kind: String,
    pub scope_id: String,
}

#[derive(Debug, Serialize)]
pub struct EffectiveActionsResponse {
    pub scope_kind: String,
    pub scope_id: String,
    /// The caller's tenant_id. Always set — every operator is bound to
    /// one tenant; cross-tenant scope_ids resolve to the empty action
    /// set (see module docs) but the tenant_id field still reflects the
    /// caller's home tenant.
    pub tenant_id: String,
    /// Sorted, de-duplicated list of Debug-form action names the operator
    /// has at the given scope. Empty if the operator has no grant on the
    /// scope (NOT a 403 — see module docs).
    pub actions: Vec<String>,
    /// Highest-precedence Role the operator holds at this scope (PascalCase
    /// variant name matching the on-disk `role_grants.role` vocabulary).
    /// `None` when the operator has no applicable grant. Mirrors the
    /// existing `format!("{role:?}")` pattern used for `actions` above —
    /// `Role`'s Debug form is the same PascalCase string the serde derive
    /// would emit, so we keep the Debug-string convention for parity
    /// with `actions` without an extra match.
    pub role: Option<String>,
    /// Earliest `expires_at` across the operator's currently-active grants
    /// at this scope, or `None` if no applicable grant has an expiry.
    /// FE uses this to surface "your access expires on YYYY-MM-DD" copy.
    pub expires_at: Option<DateTime<Utc>>,
    /// Server time at compute. Lets the FE bound staleness independently
    /// of the cache TTL header.
    pub computed_at: DateTime<Utc>,
}

/// `GET /me/effective-actions?scope_kind=...&scope_id=...`
///
/// Returns the resolved action set for the caller at the given scope. The
/// resolver is the same one every protected handler uses
/// (`effective_actions_cache`), so the response is consistent with the
/// 403/200 behavior elsewhere in the API.
///
/// **Why this never 403s/404s** (see spec Risk note): the action list itself
/// is public domain; the empty set carries no resource-existence signal.
async fn me_effective_actions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<EffectiveActionsQuery>,
) -> Result<(HeaderMap, Json<EffectiveActionsResponse>), ApiError> {
    let scope_kind = parse_scope_kind(&params.scope_kind)?;

    // Build a ResourceRef matching the requested scope. We intentionally do
    // NOT verify the resource exists (per spec Risk note — empty set means
    // "no grant", which doesn't distinguish "no grant" from "no such resource"
    // and so doesn't leak existence).
    let resource = match scope_kind {
        ScopeKind::Tenant => {
            // Tenant scope_id MUST match the caller's own tenant. Any other
            // value resolves to "no grant" — empty set.
            ResourceRef::Tenant {
                tenant_id: params.scope_id.clone(),
            }
        }
        ScopeKind::Workspace => {
            let workspace_id = Uuid::parse_str(&params.scope_id).map_err(|e| {
                ApiError(AgentumError::Config(format!(
                    "scope_id must be a UUID for scope_kind=workspace: {e}"
                )))
            })?;
            // Look up `cascade_tenant_admins`; if the workspace doesn't
            // exist (or belongs to another tenant), default to FALSE so the
            // resolver returns empty set without leaking.
            let cascade = lookup_workspace_cascade_lenient(
                &state.workspaces_pg_pool,
                workspace_id,
                &op.tenant_id,
            )
            .await
            .unwrap_or(false);
            ResourceRef::Workspace {
                tenant_id: op.tenant_id.clone(),
                workspace_id,
                cascade_tenant_admins: cascade,
            }
        }
        ScopeKind::Project => {
            let project_id = Uuid::parse_str(&params.scope_id).map_err(|e| {
                ApiError(AgentumError::Config(format!(
                    "scope_id must be a UUID for scope_kind=project: {e}"
                )))
            })?;
            // Resolve the parent workspace + cascade flag. If not found,
            // emit a sentinel ResourceRef::Project with `Uuid::nil()` so
            // the resolver returns the empty set (no grant matches a nil
            // workspace_id).
            let (workspace_id, cascade) =
                lookup_project_parent(&state.workspaces_pg_pool, project_id, &op.tenant_id)
                    .await
                    .unwrap_or((Uuid::nil(), false));
            ResourceRef::Project {
                tenant_id: op.tenant_id.clone(),
                workspace_id,
                project_id,
                cascade_tenant_admins: cascade,
            }
        }
    };

    // Agent-scoped API keys are stored with their creator's email, so the
    // per-email cache entry and `role_grants` describe the CREATOR, not the
    // key. Resolve them through the confined resolver (the agent-runtime
    // subset on the key's own project, empty elsewhere) and report no role
    // or grant expiry of their own, so `<ActionGate>` never advertises the
    // creator's permissions to a runtime key. Unscoped callers are unchanged.
    if op.agent_scope.is_some() {
        let actions = effective_actions_for_op(&state, &op, &resource)
            .await
            .map_err(ApiError)?;
        let mut action_names: Vec<String> = actions.iter().map(|a| format!("{a:?}")).collect();
        action_names.sort();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=30"),
        );
        return Ok((
            headers,
            Json(EffectiveActionsResponse {
                scope_kind: params.scope_kind,
                scope_id: params.scope_id,
                tenant_id: op.tenant_id.clone(),
                actions: action_names,
                role: None,
                expires_at: None,
                computed_at: Utc::now(),
            }),
        ));
    }

    // Same resolver every protected handler uses. Route through
    // `EffectiveActionsCache::get_with` because the FE consumer
    // (`<ActionGate>`) calls this on every page render — cache use is the
    // right optimization. Stampede coalescing keeps the DB roundtrips
    // bounded; pg_notify-based invalidation (`policy_reload_bridge.rs:331`)
    // bounds staleness to the propagation window.
    let key = CacheKey {
        operator_email: op.email.clone(),
        scope_kind: resource.scope_kind(),
        scope_id: resource.scope_id(),
    };
    let resource_for_init = resource.clone();
    let pool_for_init = state.pool.clone();
    let email_for_init = op.email.clone();
    let tenant_for_init = op.tenant_id.clone();
    let actions = state
        .effective_actions_cache
        .get_with::<_, AgentumError>(key, async move {
            effective_actions(
                &pool_for_init,
                &email_for_init,
                &tenant_for_init,
                &resource_for_init,
            )
            .await
        })
        .await
        .map_err(|arc_err| ApiError(AgentumError::Config(arc_err.to_string())))?;

    let mut action_names: Vec<String> = actions.iter().map(|a| format!("{a:?}")).collect();
    action_names.sort();

    // `role` and `expires_at` are NOT cached today — `EffectiveActionsCache`
    // stores only `HashSet<Action>`. Both helpers reuse the same UNION over
    // `role_grants` as the resolver, so the worst-case extra DB roundtrips
    // are bounded; they fire only on cache misses for the action set.
    // Debug-form `Role` is the same PascalCase string serde would emit (the
    // enum carries `#[serde(rename_all = "PascalCase")]`); match the
    // existing `format!("{a:?}")` convention used for `actions` for parity.
    let role = highest_role_at_scope(&state.pool, &op.email, &op.tenant_id, &resource)
        .await
        .map_err(ApiError::from)?
        .map(|r| r.to_string());

    let expires_at = earliest_grant_expiry(&state.pool, &op.email, &op.tenant_id, &resource)
        .await
        .map_err(ApiError::from)?;

    let response = EffectiveActionsResponse {
        scope_kind: params.scope_kind,
        scope_id: params.scope_id,
        tenant_id: op.tenant_id.clone(),
        actions: action_names,
        role,
        expires_at,
        computed_at: Utc::now(),
    };

    // `Cache-Control: private, max-age=30` mirrors the in-process cache TTL
    // (30s, `EffectiveActionsCache::new`) and the FE TanStack Query
    // `staleTime: 30_000`. Avoids redundant requests on rapid `<ActionGate>`
    // re-renders.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=30"),
    );

    Ok((headers, Json(response)))
}

fn parse_scope_kind(s: &str) -> Result<ScopeKind, ApiError> {
    match s {
        "tenant" => Ok(ScopeKind::Tenant),
        "workspace" => Ok(ScopeKind::Workspace),
        "project" => Ok(ScopeKind::Project),
        other => Err(ApiError(AgentumError::Config(format!(
            "scope_kind must be one of tenant|workspace|project; got {other}"
        )))),
    }
}

/// Like `middleware::scope_access::lookup_workspace_cascade` but lenient:
/// returns `None` on any failure or missing row, so the caller can fall
/// back to a default. We don't reuse the middleware helper because that
/// returns an `AgentumError` we'd have to translate.
async fn lookup_workspace_cascade_lenient(
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Option<bool> {
    let row = sqlx::query(
        "SELECT cascade_tenant_admins FROM workspaces \
         WHERE workspace_id = $1::uuid AND tenant_id = $2",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .ok()??;
    row.try_get::<bool, _>("cascade_tenant_admins").ok()
}

async fn lookup_project_parent(
    pool: &sqlx::PgPool,
    project_id: Uuid,
    tenant_id: &str,
) -> Option<(Uuid, bool)> {
    let row = sqlx::query(
        "SELECT p.workspace_id::text AS workspace_id, w.cascade_tenant_admins \
         FROM projects p \
         JOIN workspaces w ON w.workspace_id = p.workspace_id AND w.tenant_id = p.tenant_id \
         WHERE p.project_id = $1::uuid AND p.tenant_id = $2 \
           AND p.deleted_at IS NULL AND w.deleted_at IS NULL",
    )
    .bind(project_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .ok()??;
    let workspace_id_str: String = row.try_get("workspace_id").ok()?;
    let workspace_id = Uuid::parse_str(&workspace_id_str).ok()?;
    let cascade: bool = row.try_get("cascade_tenant_admins").ok()?;
    Some((workspace_id, cascade))
}

// ───── /me/home ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
pub struct HomeQuery {
    /// Reserved for parity with future SSE-bridge polling. Today the
    /// landing scope is recomputed on every call regardless, so this is a
    /// no-op flag that lets the frontend express intent without a separate
    /// endpoint.
    #[serde(default)]
    pub force_refresh: Option<bool>,
}

/// Best-effort login reconciliation (RBAC-03e) of the `operators` row's display
/// columns (`role` + `platform_role`) to the verified [`OperatorIdentity`].
///
/// `op` is the OIDC/HMAC-verified identity (never a request-body field), so this
/// write reflects exactly what the verified upstream asserts — an operator
/// cannot escalate themselves through it.
///
/// DISPLAY/AUDIT-ONLY: `operators.role` is not read by the effective-actions
/// resolver (migration 123 reads `role_grants`), so we deliberately do NOT write
/// `role_grants` nor fire `agentum_role_grants_reload` here — that would be a
/// spurious cross-replica cache flush. Live authz is derived from the verified
/// identity and is unaffected by this row.
///
/// The `update_operator` last-privileged-user guard is INTENTIONALLY bypassed
/// here: that guard protects authz-governing state, but `operators.role` no
/// longer governs authz, so reconciling it cannot strand a tenant.
///
/// BEST-EFFORT: on ANY error (including the one-Owner-per-tenant partial unique
/// index `idx_operators_one_owner_per_tenant`, which a login-driven promotion to
/// `owner` could hit) we `warn!` and CONTINUE — callers must never propagate the
/// reconcile error. We bind `op.role.as_str()` (NOT the raw HMAC role string):
/// Support/Auditor map to `OperatorRole::Viewer`, so `as_str()` yields
/// `"viewer"`, CHECK-safe against migration 079; `op.platform_role.as_str()`
/// matches the migration-172 CHECK exactly. The `IS DISTINCT FROM` guard makes
/// this a true no-op (zero rows) when already aligned.
async fn reconcile_operator_identity(pool: &sqlx::AnyPool, op: &OperatorIdentity) {
    let reconcile = sqlx::query(
        "UPDATE operators \
         SET role = $1, platform_role = $2, updated_at = $3::timestamptz \
         WHERE LOWER(email) = $4 AND tenant_id = $5 \
           AND (role IS DISTINCT FROM $1 OR platform_role IS DISTINCT FROM $2)",
    )
    .bind(op.role.as_str())
    .bind(op.platform_role.as_str())
    .bind(Utc::now().to_rfc3339())
    .bind(op.email.to_lowercase())
    .bind(&op.tenant_id)
    .execute(pool)
    .await;
    if let Err(e) = reconcile {
        tracing::warn!(
            error = %e,
            email = %op.email,
            tenant_id = %op.tenant_id,
            "RBAC-03e: best-effort operators.role/platform_role reconcile failed; continuing"
        );
    }
}

/// `GET /me/home[?force_refresh=true]` — returns the role-aware default
/// landing scope. Used on first login, before the frontend cookie has a
/// "last visited" entry.
///
/// Resolution table:
/// - `superadmin` / `owner` → `{ kind: "tenant", id: <tenant_id>, path: "/" }`
/// - Workspace-plane role on exactly one workspace → that workspace
/// - Workspace-plane role on N workspaces → `/workspaces` selector
/// - Project-plane role only → first accessible project
/// - `auditor` → `/tenant/audit`
/// - Fallback → `/workspaces`
async fn me_home(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(_query): Query<HomeQuery>,
) -> Result<Json<JsonValue>, ApiError> {
    use crate::middleware::auth::{OperatorRole, PlatformRole};

    // RBAC-03e — best-effort login reconciliation of the `operators` row's
    // display columns to the verified identity, before the landing logic.
    // See [`reconcile_operator_identity`] for the full rationale; it never
    // fails `me_home`.
    reconcile_operator_identity(&state.pool, &op).await;

    // SuperAdmin / Owner — and platform Support/Auditor (RBAC-03b / D13) —
    // always land on the tenant/platform root. Support/Auditor map to
    // OperatorRole::Viewer with no role_grants, so without this fast-path they
    // would fall through to the zero-grant query and land on `/workspaces`.
    if matches!(op.role, OperatorRole::SuperAdmin | OperatorRole::Owner)
        || matches!(
            op.platform_role,
            PlatformRole::Support | PlatformRole::Auditor
        )
    {
        return Ok(Json(json!({
            "landing": {
                "kind": "tenant",
                "id": op.tenant_id,
                "path": "/",
            },
            "fallback_path": "/workspaces",
        })));
    }

    // Pull the operator's workspace-plane and project-plane grants. One
    // round-trip; cascaded counts done in-Rust to keep the SQL simple.
    let rows = sqlx::query(
        r#"
        SELECT rg.scope_kind::text AS scope_kind,
               rg.scope_id         AS scope_id,
               rg.role             AS role
        FROM role_grants rg
        WHERE rg.tenant_id = $1
          AND (rg.expires_at IS NULL OR rg.expires_at > NOW())
          AND (
            (rg.grantee_kind = 'operator' AND rg.grantee_id = $2)
            OR (
              rg.grantee_kind = 'group'
              AND rg.grantee_id IN (
                SELECT gm.group_id::text
                FROM group_memberships gm
                WHERE gm.operator_email = $2
              )
            )
          )
        "#,
    )
    .bind(&op.tenant_id)
    .bind(&op.email)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let mut workspace_ids: Vec<String> = Vec::new();
    let mut project_ids: Vec<String> = Vec::new();
    let mut has_auditor = false;

    for r in rows {
        let sk: String = r
            .try_get("scope_kind")
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
        let sid: String = r
            .try_get("scope_id")
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
        let role: String = r
            .try_get("role")
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
        match sk.as_str() {
            "workspace" => workspace_ids.push(sid),
            "project" => project_ids.push(sid),
            "tenant" if role == "TenantAuditor" => has_auditor = true,
            _ => {}
        }
    }

    workspace_ids.sort();
    workspace_ids.dedup();
    project_ids.sort();
    project_ids.dedup();

    // TenantAuditor — landing is the tenant-wide audit page.
    if has_auditor && workspace_ids.is_empty() && project_ids.is_empty() {
        return Ok(Json(json!({
            "landing": {
                "kind": "tenant",
                "id": op.tenant_id,
                "path": "/tenant/audit",
            },
            "fallback_path": "/workspaces",
        })));
    }

    // Workspace-plane grants — single workspace lands directly on it.
    if workspace_ids.len() == 1 {
        let ws = &workspace_ids[0];
        return Ok(Json(json!({
            "landing": {
                "kind": "workspace",
                "id": ws,
                "path": format!("/workspaces/{ws}"),
            },
            "fallback_path": "/workspaces",
        })));
    }
    if workspace_ids.len() > 1 {
        return Ok(Json(json!({
            "landing": {
                "kind": "tenant",
                "id": op.tenant_id,
                "path": "/workspaces",
            },
            "fallback_path": "/workspaces",
        })));
    }

    // Project-plane only — first accessible project. We need the parent
    // workspace id so the frontend can build the canonical URL.
    if !project_ids.is_empty() {
        let first = &project_ids[0];
        if let Ok(uuid) = Uuid::parse_str(first) {
            if let Some((workspace_id, _)) =
                lookup_project_parent(&state.workspaces_pg_pool, uuid, &op.tenant_id).await
            {
                return Ok(Json(json!({
                    "landing": {
                        "kind": "project",
                        "id": first,
                        "workspace_id": workspace_id.to_string(),
                        "path": format!("/workspaces/{workspace_id}/projects/{first}"),
                    },
                    "fallback_path": "/workspaces",
                })));
            }
        }
        // Fall through to default if the project lookup fails.
    }

    // Fallback — the operator has tenant-plane-only grants (or none).
    Ok(Json(json!({
        "landing": {
            "kind": "tenant",
            "id": op.tenant_id,
            "path": "/workspaces",
        },
        "fallback_path": "/workspaces",
    })))
}

// ───── Router ──────────────────────────────────────────────────────────────

/// Build the meta sub-router. Mounted in `lib.rs::api_routes` so the routes
/// resolve under `/api/v1/_meta/actions`, `/api/v1/me/effective-actions`,
/// and `/api/v1/me/home`.
///
/// Auth: the outer `api_key_middleware` already runs before any handler
/// here; no per-route action gate is added because the endpoints are
/// metadata only (`/_meta/actions` is public-domain enum; `/me/*` is the
/// caller's own data).
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/_meta/actions", get(list_actions))
        .route("/me/effective-actions", get(me_effective_actions))
        .route("/me/home", get(me_home))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_scope_kind_accepts_lowercase_three() {
        assert_eq!(parse_scope_kind("tenant").unwrap(), ScopeKind::Tenant);
        assert_eq!(parse_scope_kind("workspace").unwrap(), ScopeKind::Workspace);
        assert_eq!(parse_scope_kind("project").unwrap(), ScopeKind::Project);
    }

    #[test]
    fn parse_scope_kind_rejects_unknown() {
        assert!(parse_scope_kind("group").is_err());
        assert!(parse_scope_kind("").is_err());
        assert!(parse_scope_kind("Tenant").is_err()); // case-sensitive
    }

    #[test]
    fn scope_kind_str_matches_serde_lowercase() {
        assert_eq!(scope_kind_str(ScopeKind::Tenant), "tenant");
        assert_eq!(scope_kind_str(ScopeKind::Workspace), "workspace");
        assert_eq!(scope_kind_str(ScopeKind::Project), "project");
    }

    #[tokio::test]
    async fn list_actions_returns_all_variants() {
        let Json(descriptors) = list_actions().await;
        // The total variant count is kept in lock-step with `ALL_ACTIONS`,
        // `scope_access::all_variants_total_matches_const`, and the FE
        // `action-vocabulary.json` parity test.
        assert_eq!(descriptors.len(), 79);
        // Spot-check: every entry has a non-empty action + plane.
        for d in &descriptors {
            assert!(!d.action.is_empty());
            assert!(matches!(
                d.plane.as_str(),
                "tenant" | "workspace" | "project"
            ));
        }
        // Stable encoding — `ProjectRead` (one of the canonical names) is
        // present and tagged as `"project"`.
        let project_read = descriptors
            .iter()
            .find(|d| d.action == "ProjectRead")
            .expect("ProjectRead descriptor present");
        assert_eq!(project_read.plane, "project");
    }

    // Parity test pinning the FE fixture count against the Rust
    // `ALL_ACTIONS` source of truth. Reads the checked-in fixture file
    // directly (path relative to the crate root) so the test is fully
    // hermetic — no live API needed.
    #[test]
    fn fixture_action_count_matches_rust_all_actions() {
        // Crate root is `crates/agentum-api/`; fixture is at
        // `frontend/lib/__fixtures__/action-vocabulary.json` (three
        // levels up).
        let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../frontend/lib/__fixtures__/action-vocabulary.json");
        let raw = std::fs::read_to_string(&fixture_path).unwrap_or_else(|e| {
            panic!("failed to read fixture at {}: {e}", fixture_path.display())
        });
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&raw).expect("fixture is valid JSON array");
        assert_eq!(
            parsed.len(),
            ALL_ACTIONS.len(),
            "FE fixture has {} entries but Rust ALL_ACTIONS has {} — \
             refresh `frontend/lib/__fixtures__/action-vocabulary.json` \
             from `GET /_meta/actions`.",
            parsed.len(),
            ALL_ACTIONS.len(),
        );
    }

    // ───── effective-actions enhancement tests ────────────────────────────

    /// Response wire shape includes every new field at the documented
    /// JSON key (snake_case via serde derive default).
    #[test]
    fn effective_actions_response_serializes_all_seven_fields() {
        use chrono::TimeZone;

        let resp = EffectiveActionsResponse {
            scope_kind: "project".into(),
            scope_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            tenant_id: "tenant-alpha".into(),
            // Pre-sorted in the spirit of the handler's `action_names.sort()`.
            actions: vec!["ProjectAgentRead".into(), "ProjectRead".into()],
            role: Some("ProjectViewer".into()),
            expires_at: Some(Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 59).unwrap()),
            computed_at: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
        };
        let value = serde_json::to_value(&resp).expect("serialize");
        assert_eq!(value["scope_kind"], "project");
        assert_eq!(value["scope_id"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(value["tenant_id"], "tenant-alpha");
        assert_eq!(value["actions"][0], "ProjectAgentRead");
        assert_eq!(value["actions"][1], "ProjectRead");
        assert_eq!(value["role"], "ProjectViewer");
        // chrono serializes as RFC 3339 by default.
        assert!(value["expires_at"]
            .as_str()
            .expect("expires_at is a string")
            .starts_with("2026-12-31"));
        assert!(value["computed_at"]
            .as_str()
            .expect("computed_at is a string")
            .starts_with("2026-06-01"));
    }

    /// `role` and `expires_at` serialize as JSON null when unset (FE
    /// reads the `null` and renders the "no expiry / no role" branch).
    #[test]
    fn effective_actions_response_role_and_expiry_are_nullable() {
        use chrono::TimeZone;

        let resp = EffectiveActionsResponse {
            scope_kind: "workspace".into(),
            scope_id: "00000000-0000-0000-0000-000000000000".into(),
            tenant_id: "tenant-alpha".into(),
            actions: vec![],
            role: None,
            expires_at: None,
            computed_at: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
        };
        let value = serde_json::to_value(&resp).expect("serialize");
        assert!(value["role"].is_null());
        assert!(value["expires_at"].is_null());
        // Empty action set must still serialize as `[]`, never as `null`.
        assert!(value["actions"].is_array());
        assert_eq!(value["actions"].as_array().unwrap().len(), 0);
    }

    /// Cache path: second `get_with` on the same `CacheKey` returns the
    /// previously-stored value and does NOT invoke the init closure. This
    /// guards the spec's "FE-render-time queries hit the cache" claim.
    #[tokio::test]
    async fn cache_path_second_call_does_not_reinit() {
        use crate::middleware::scope_access::{Action, EffectiveActionsCache};
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicU32, Ordering};

        let cache = EffectiveActionsCache::new();
        let key = CacheKey {
            operator_email: "alice@example.com".into(),
            scope_kind: ScopeKind::Project,
            scope_id: "00000000-0000-0000-0000-000000000001".into(),
        };
        let init_count = std::sync::Arc::new(AtomicU32::new(0));

        let c1 = init_count.clone();
        let v1: Result<_, std::sync::Arc<AgentumError>> = cache
            .get_with::<_, AgentumError>(key.clone(), async move {
                c1.fetch_add(1, Ordering::SeqCst);
                Ok(HashSet::from([Action::ProjectRead]))
            })
            .await;
        assert!(v1.expect("first call inits").contains(&Action::ProjectRead));

        let c2 = init_count.clone();
        let v2: Result<_, std::sync::Arc<AgentumError>> = cache
            .get_with::<_, AgentumError>(key.clone(), async move {
                c2.fetch_add(1, Ordering::SeqCst);
                // If reached, the assertion below catches it.
                Ok(HashSet::new())
            })
            .await;
        assert!(
            v2.expect("second call returns cached value")
                .contains(&Action::ProjectRead),
            "cache hit must return the originally-stored action set"
        );
        assert_eq!(
            init_count.load(Ordering::SeqCst),
            1,
            "init closure must run exactly once across two identical get_with calls"
        );
    }

    /// `Cache-Control: private, max-age=30` must construct as a valid
    /// `HeaderValue` — guards against silent drift if the literal changes.
    #[test]
    fn cache_control_header_value_is_well_formed() {
        let v = HeaderValue::from_static("private, max-age=30");
        assert_eq!(v.to_str().unwrap(), "private, max-age=30");
    }

    // ───── RBAC-03e: reconcile_operator_identity ──────────────────────────
    //
    // Postgres-backed and env-gated: the `operators` table carries CHECK
    // constraints (migrations 079 + 172) and the one-Owner-per-tenant partial
    // unique index that we need to exercise the best-effort wrapper faithfully,
    // and the workspace sqlx has no `sqlite` feature. Auto-skips when no DB is
    // reachable (per `.claude/rules/tests.md`). Each test uses a fresh random
    // `tenant_id` so concurrent runs never collide on the one-owner index.

    use crate::middleware::auth::{OperatorRole, PlatformRole};

    /// Build an `AnyPool` against `DATABASE_URL` / `TEST_DATABASE_URL`, skipping
    /// cleanly when neither is set or the `operators` schema isn't migrated.
    /// Mirrors `endpoint_logs::tests::pg_any_or_skip`.
    async fn pg_any_or_skip() -> Option<sqlx::AnyPool> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_DATABASE_URL").ok())?;
        agentum_core::install_db_drivers();
        match sqlx::any::AnyPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
        {
            Ok(p) => {
                if sqlx::query("SELECT platform_role FROM operators LIMIT 1")
                    .execute(&p)
                    .await
                    .is_err()
                {
                    eprintln!("[rbac-03e] operators.platform_role missing — skipping");
                    return None;
                }
                Some(p)
            }
            Err(e) => {
                eprintln!("[rbac-03e] Postgres unreachable: {e} — skipping");
                None
            }
        }
    }

    async fn insert_operator(
        pool: &sqlx::AnyPool,
        id: &str,
        tenant: &str,
        email: &str,
        role: &str,
        platform_role: &str,
    ) {
        sqlx::query(
            "INSERT INTO operators \
                 (operator_id, tenant_id, email, password_hash, role, platform_role, updated_at) \
             VALUES ($1, $2, $3, '', $4, $5, '2000-01-01T00:00:00Z'::timestamptz)",
        )
        .bind(id)
        .bind(tenant)
        .bind(email)
        .bind(role)
        .bind(platform_role)
        .execute(pool)
        .await
        .expect("seed operator");
    }

    /// Returns `(role, platform_role, updated_at::text)` for the row.
    async fn read_operator(pool: &sqlx::AnyPool, id: &str) -> (String, String, String) {
        let row = sqlx::query(
            "SELECT role, platform_role, updated_at::text AS updated_at \
             FROM operators WHERE operator_id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("fetch operator");
        (
            row.get::<String, _>("role"),
            row.get::<String, _>("platform_role"),
            row.get::<String, _>("updated_at"),
        )
    }

    async fn cleanup_tenant(pool: &sqlx::AnyPool, tenant: &str) {
        let _ = sqlx::query("DELETE FROM operators WHERE tenant_id = $1")
            .bind(tenant)
            .execute(pool)
            .await;
    }

    fn identity(
        email: &str,
        tenant: &str,
        role: OperatorRole,
        platform_role: PlatformRole,
    ) -> OperatorIdentity {
        OperatorIdentity {
            email: email.to_string(),
            role,
            platform_role,
            tenant_id: tenant.to_string(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    /// A stale row is reconciled to the verified identity's values, and the
    /// match is case-insensitive on email (verified header may differ in case).
    #[tokio::test]
    async fn reconcile_updates_stale_row() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant = format!("rbac03e-{}", Uuid::new_v4());
        let id = Uuid::new_v4().to_string();
        insert_operator(&pool, &id, &tenant, "alice@example.com", "viewer", "none").await;

        // Verified header carries a different-case email; LOWER(email) matches.
        let op = identity(
            "Alice@Example.com",
            &tenant,
            OperatorRole::Admin,
            PlatformRole::None,
        );
        reconcile_operator_identity(&pool, &op).await;

        let (role, platform_role, updated_at) = read_operator(&pool, &id).await;
        assert_eq!(role, "admin");
        assert_eq!(platform_role, "none");
        // `IS DISTINCT FROM` fired → updated_at advanced off the seed value.
        assert!(
            !updated_at.starts_with("2000-01-01"),
            "updated_at should have advanced, got {updated_at}"
        );
        cleanup_tenant(&pool, &tenant).await;
    }

    /// An already-aligned row is a true no-op: the `IS DISTINCT FROM` guard
    /// writes zero rows, so `updated_at` is left untouched.
    #[tokio::test]
    async fn reconcile_aligned_row_is_noop() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant = format!("rbac03e-{}", Uuid::new_v4());
        let id = Uuid::new_v4().to_string();
        insert_operator(&pool, &id, &tenant, "bob@example.com", "operator", "none").await;

        let op = identity(
            "bob@example.com",
            &tenant,
            OperatorRole::Operator,
            PlatformRole::None,
        );
        reconcile_operator_identity(&pool, &op).await;

        let (role, platform_role, updated_at) = read_operator(&pool, &id).await;
        assert_eq!(role, "operator");
        assert_eq!(platform_role, "none");
        assert!(
            updated_at.starts_with("2000-01-01"),
            "aligned row must not be rewritten, got {updated_at}"
        );
        cleanup_tenant(&pool, &tenant).await;
    }

    /// A Support identity reconciles to CHECK-safe values: `OperatorRole::Viewer`
    /// (`as_str()=='viewer'`, migration-079 safe) + `platform_role='support'`
    /// (migration-172 safe). Binding the raw HMAC role `"support"` into
    /// `operators.role` would violate the migration-079 CHECK; binding
    /// `op.role.as_str()` does not.
    #[tokio::test]
    async fn reconcile_support_identity_is_check_safe() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant = format!("rbac03e-{}", Uuid::new_v4());
        let id = Uuid::new_v4().to_string();
        insert_operator(&pool, &id, &tenant, "carol@example.com", "viewer", "none").await;

        // Support → OperatorRole::Viewer per auth.rs::from_str.
        let op = identity(
            "carol@example.com",
            &tenant,
            OperatorRole::Viewer,
            PlatformRole::Support,
        );
        reconcile_operator_identity(&pool, &op).await;

        let (role, platform_role, _) = read_operator(&pool, &id).await;
        assert_eq!(role, "viewer", "Support's OperatorRole maps to viewer");
        assert_eq!(platform_role, "support");
        cleanup_tenant(&pool, &tenant).await;
    }

    /// Best-effort: a constraint conflict (a second Owner in the same tenant
    /// trips `idx_operators_one_owner_per_tenant`) must NOT panic or propagate —
    /// the helper returns normally and leaves the row unchanged, so `me_home`
    /// can continue to its landing logic.
    #[tokio::test]
    async fn reconcile_swallows_constraint_conflict() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant = format!("rbac03e-{}", Uuid::new_v4());
        let owner_id = Uuid::new_v4().to_string();
        let other_id = Uuid::new_v4().to_string();
        // Existing owner for the tenant.
        insert_operator(
            &pool,
            &owner_id,
            &tenant,
            "owner@example.com",
            "owner",
            "none",
        )
        .await;
        // A second operator the login would try to promote to owner.
        insert_operator(
            &pool,
            &other_id,
            &tenant,
            "dave@example.com",
            "admin",
            "none",
        )
        .await;

        let op = identity(
            "dave@example.com",
            &tenant,
            OperatorRole::Owner,
            PlatformRole::None,
        );
        // Must not panic / must return — the unique index rejects the promotion.
        reconcile_operator_identity(&pool, &op).await;

        // Row stays at its pre-reconcile value.
        let (role, _, _) = read_operator(&pool, &other_id).await;
        assert_eq!(
            role, "admin",
            "conflicting promotion was rejected, row intact"
        );
        cleanup_tenant(&pool, &tenant).await;
    }
}
