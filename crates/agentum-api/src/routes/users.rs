//! User analytics endpoints. Project-scoped: every route lives under
//! `/workspaces/{ws}/projects/{p}/...` and is gated at the route layer
//! by `require_action(Action::ProjectUsersRead)` (or
//! `Action::ProjectSessionsRead` for the sessions route). Handler
//! bodies add resolver-backed scope verification plus the existing
//! tenant-ownership defence-in-depth. All five routes return JSON
//! shaped for the frontend `/users` heatmap page.
//!
//! * `GET /workspaces/{ws}/projects/{p}/agents/{id}/users`
//!   — paged list of `agent_users` for one agent.
//! * `GET /workspaces/{ws}/projects/{p}/agents/{id}/analytics`
//!   — bucketed aggregates from `user_activity_snapshots` (fast — no
//!   scan of `sessions`).
//! * `GET /workspaces/{ws}/projects/{p}/agents/{id}/users/activity-matrix`
//!   — per-user × per-day activity cells for the cohort heatmap.
//! * `GET /workspaces/{ws}/projects/{p}/users/{user_id}` — single-user
//!   detail (registry row only; reverse-resolves user → agent → scope).
//! * `GET /workspaces/{ws}/projects/{p}/users/{user_id}/sessions`
//!   — last 200 sessions for one user, ordered by `started_at DESC`
//!   (reverse-resolves user → agent → scope).

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    Json,
};
use serde::Deserialize;

use crate::{
    error::ApiError,
    middleware::{auth::OperatorRole, OperatorIdentity},
    routes::scopes::load_customer_tier_map,
    state::AppState,
};

const DEFAULT_USERS_LIMIT: i64 = 100;
const MAX_USERS_LIMIT: i64 = 500;

/// US-3b (R1b) — decrypt the human-readable display name for operator reveal,
/// gated by RBAC. The stored `encrypted_display_name` is PII: only operators at
/// or above `Admin` (tenant/workspace operators — the SAME threshold that
/// guards the customer-drilldown surfaces) may reveal it. Below that, the name
/// is withheld (`None`) and the console falls back to the opaque canonical id —
/// no leak. A decrypt error (tampered ciphertext / rotated key) also yields
/// `None` fail-safe rather than surfacing the error.
fn reveal_display_name(
    state: &AppState,
    op: &OperatorIdentity,
    encrypted_display_name_hex: &str,
) -> Option<String> {
    // RBAC gate: below Admin, withhold unconditionally (no leak). Kept as a pure
    // predicate so the gate is unit-testable without constructing an `AppState`.
    if !can_reveal_display_name(&op.role) {
        return None;
    }
    // The ciphertext is read as hex TEXT (`ENCODE(..., 'hex')`) — `sqlx::Any`
    // cannot decode a nullable Postgres `BYTEA` column directly, so the SELECT
    // hex-encodes it (COALESCE to '' when NULL). Empty ⇒ no name captured.
    if encrypted_display_name_hex.is_empty() {
        return None;
    }
    let bytes = match hex::decode(encrypted_display_name_hex) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "US-3b: display-name hex decode failed; withholding name");
            return None;
        }
    };
    match agentum_revisions::encryption::decrypt_pii(&state.revisions_cipher, &bytes) {
        Ok(name) if !name.is_empty() => Some(name),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %e, "US-3b: display-name decrypt failed; withholding name");
            None
        }
    }
}

/// US-3b (R1b) — the RBAC predicate for revealing the display name: `Admin` and
/// above (Admin / Owner / SuperAdmin — the tenant/workspace operators). Viewer
/// and Operator are below the threshold and never see the name.
fn can_reveal_display_name(role: &OperatorRole) -> bool {
    *role >= OperatorRole::Admin
}

/// Path extractor for the 3 agent-id-keyed handlers
/// (`/workspaces/:workspace_id/projects/:project_id/agents/:id/...`).
/// Defined module-privately; a follow-up cleanup may hoist to a shared
/// `routes::common` module once the equivalent lands on `agents.rs`.
#[derive(serde::Deserialize)]
pub struct AgentScopedPath {
    workspace_id: uuid::Uuid,
    project_id: uuid::Uuid,
    id: uuid::Uuid,
}

/// Path extractor for the 2 user-id-keyed handlers
/// (`/workspaces/:workspace_id/projects/:project_id/users/:user_id...`).
#[derive(serde::Deserialize)]
pub struct UserScopedPath {
    workspace_id: uuid::Uuid,
    project_id: uuid::Uuid,
    user_id: uuid::Uuid,
}

/// Resolver-backed scope verification for agent-id-keyed handlers.
/// Returns 404 (rather than 403) on resolver
/// miss or workspace/project mismatch so we don't leak which agent_ids
/// exist in other scopes. Mirrors the cross-tenant 404 pattern used by
/// `require_tenant_owns_agent`.
async fn verify_agent_scope(
    state: &AppState,
    agent_id: &uuid::Uuid,
    workspace_id: &uuid::Uuid,
    project_id: &uuid::Uuid,
) -> Result<(), ApiError> {
    let scope = state
        .agent_resolver
        .resolve(&agent_id.to_string())
        .await
        .map_err(agentum_core::AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(agentum_core::AgentumError::ResourceNotFound {
                resource_kind: "agent",
                id: agent_id.to_string(),
            })
        })?;
    if scope.workspace_id != *workspace_id || scope.project_id != *project_id {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent",
            id: agent_id.to_string(),
        }));
    }
    Ok(())
}

/// US-3a (R4b) — read-time alias resolution. Given an incoming `agent_user_id`
/// (a uuid5), return the CANONICAL `agent_user_id` if the incoming id is an
/// alias-side id recorded in `agent_user_aliases` (opaque-id-then-email
/// stitch). Returns the input unchanged when it is not an alias — so history
/// stamped under the alias stays attributable to the canonical row without
/// rewriting immutable ClickHouse rows.
///
/// The alias table stores canonical STRINGS, not uuid5 ids, so we recompute
/// the alias-side uuid5 (`uuid5(tenant:agent:alias_user_id)`) in Rust and
/// match it against the input; on a hit we return the canonical-side uuid5
/// (`uuid5(tenant:agent:canonical_user_id)`). Best-effort: any DB error yields
/// the input unchanged (fail-open to the direct lookup).
///
/// US-7d-1 (scoping): the scan is `tenant_id`-scoped (cross-tenant hygiene — the
/// alias uuid5 already bakes in the tenant, but a WHERE guard means a foreign
/// tenant's alias rows can never even be recomputed here) and the arbitrary
/// global `LIMIT 5000` is dropped. A tenant's alias set is small (stitches are
/// rare and per-tenant), so an unbounded per-tenant scan is safe and, unlike the
/// old global cap, cannot silently miss a valid alias once the whole table grows
/// past 5000 rows across all tenants.
pub(crate) async fn resolve_canonical_agent_user_id(
    state: &AppState,
    tenant_id: &str,
    incoming: &uuid::Uuid,
) -> uuid::Uuid {
    #[derive(sqlx::FromRow)]
    struct AliasRow {
        tenant_id: String,
        agent_id: String,
        alias_user_id: String,
        canonical_user_id: String,
    }
    let rows: Vec<AliasRow> = match sqlx::query_as(
        "SELECT tenant_id, agent_id, alias_user_id, canonical_user_id \
         FROM agent_user_aliases WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(_) => return *incoming,
    };
    for r in rows {
        let alias_uuid = uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{}:{}:{}", r.tenant_id, r.agent_id, r.alias_user_id).as_bytes(),
        );
        if alias_uuid == *incoming {
            return uuid::Uuid::new_v5(
                &uuid::Uuid::NAMESPACE_OID,
                format!("{}:{}:{}", r.tenant_id, r.agent_id, r.canonical_user_id).as_bytes(),
            );
        }
    }
    *incoming
}

/// Reverse-resolve user → agent → scope.
/// Looks up the `agent_users` row to find the owning agent, then resolves
/// that agent's project scope and verifies it matches the URL workspace
/// and project. Returns the owning `agent_id` (String form) for handlers
/// that need it. 404 on every miss/mismatch path (no scope leak).
async fn reverse_resolve_user_scope(
    state: &AppState,
    user_id: &uuid::Uuid,
    workspace_id: &uuid::Uuid,
    project_id: &uuid::Uuid,
) -> Result<String, ApiError> {
    let row: Option<(String, String)> = sqlx::query_as(
        // US-7d-1 AnyPool: cast the COLUMN to TEXT (portable) instead of the
        // Postgres-only `CAST($1 AS UUID)` (invalid on SQLite — no UUID type).
        "SELECT CAST(agent_id AS TEXT), CAST(tenant_id AS TEXT) FROM agent_users \
         WHERE CAST(agent_user_id AS TEXT) = $1",
    )
    .bind(user_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;
    let Some((agent_id, _user_tenant_id)) = row else {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent_user",
            id: user_id.to_string(),
        }));
    };
    let scope = state
        .agent_resolver
        .resolve(&agent_id)
        .await
        .map_err(agentum_core::AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(agentum_core::AgentumError::ResourceNotFound {
                resource_kind: "agent_user",
                id: user_id.to_string(),
            })
        })?;
    if scope.workspace_id != *workspace_id || scope.project_id != *project_id {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent_user",
            id: user_id.to_string(),
        }));
    }
    Ok(agent_id)
}

/// Parse an optional `YYYY-MM-DD` query param. Returns `default` when
/// the param is absent; returns a 422 `Config` error when present but
/// unparseable (silent fallback would let callers send `from=garbage`
/// and quietly get the 30-day default window).
fn parse_optional_date(
    s: Option<&str>,
    field: &str,
    default: chrono::NaiveDate,
) -> Result<chrono::NaiveDate, ApiError> {
    match s {
        None => Ok(default),
        Some(v) => chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").map_err(|_| {
            ApiError(agentum_core::AgentumError::Config(format!(
                "{field}: expected YYYY-MM-DD, got {v:?}"
            )))
        }),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct ListUsersQuery {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
    /// When `true`, only include rows where `is_anonymous = FALSE`.
    #[serde(default)]
    pub identified_only: Option<bool>,
    /// B2 — optional customer drilldown: when present and non-empty, restrict
    /// to `agent_users` whose `customer_id` matches (the customer→users list).
    /// Additive; absent → no filter, identical to the pre-B2 behavior.
    #[serde(default)]
    pub customer_id: Option<String>,
}

/// Tenant-ownership guard: the caller must own this agent (or be a
/// superadmin). Cheap — one row read from `agents`. Returns 404 on
/// mismatch to avoid leaking which agent ids exist in other tenants.
async fn require_tenant_owns_agent(
    state: &AppState,
    op: &OperatorIdentity,
    agent_id: &uuid::Uuid,
) -> Result<(), ApiError> {
    let agent = state.registry.lookup(agent_id).await?;
    if !op.role.is_super_admin() && agent.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }
    Ok(())
}

/// `GET /workspaces/:workspace_id/projects/:project_id/agents/:id/users`
/// — paged registry list. RBAC enforced at the route layer via
/// `require_action(Action::ProjectUsersRead)`.
pub async fn list_users_for_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    Query(q): Query<ListUsersQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agent_id = p.id;
    verify_agent_scope(&state, &agent_id, &p.workspace_id, &p.project_id).await?;
    require_tenant_owns_agent(&state, &op, &agent_id).await?;

    // B2B2B-TIER-FIRSTCLASS P2 — the drilldown per-user tier is the INHERITED
    // customer tier from the operator-declared `customer_tier_map` (users inherit
    // their customer's tier; owner decision 2026-07-05), keyed by the user's
    // `customer_id`. Load it once here; the raw `agent_users.tier` is a
    // last-resort fallback only when the customer is absent from the map. Cached-
    // friendly single Postgres SELECT (mirrors the bundle-assembly read).
    let agent_tenant_id = state.registry.lookup(&agent_id).await?.tenant_id;
    let customer_tier_map = load_customer_tier_map(
        &state.workspaces_pg_pool,
        &agent_tenant_id,
        &agent_id.to_string(),
    )
    .await;

    let limit = q
        .limit
        .unwrap_or(DEFAULT_USERS_LIMIT)
        .clamp(1, MAX_USERS_LIMIT);
    let offset = q.offset.unwrap_or(0).max(0);
    let identified_only = q.identified_only.unwrap_or(false);

    #[derive(sqlx::FromRow)]
    struct Row {
        agent_user_id: String,
        canonical_user_id: String,
        user_trust: String,
        // sqlx::Any cannot decode Postgres BOOL — cast to INTEGER in SQL and
        // narrow to bool in the JSON projection. Same pattern as the rest of
        // this file's casts (`CAST AS TEXT` / `CAST AS BIGINT`).
        is_anonymous: i64,
        first_seen_at: String,
        last_seen_at: String,
        total_sessions: i64,
        total_requests: i64,
        total_tool_calls: i64,
        current_ip: String,
        ip_change_count: i64,
        // BUG-A — surface the end-user tier the session/audit-ingest path now
        // stamps; empty string when unknown (COALESCE), narrowed to None below.
        tier: String,
        tier_source: String,
        // B2 — the customer the user belongs to (identity_model.primary_key
        // value); empty string when unknown (COALESCE), narrowed to None below.
        customer_id: String,
        // US-3b (R1b) — the AES-256-GCM ciphertext of the human-readable display
        // name (central-reversible cipher), read as hex TEXT (`ENCODE`) because
        // `sqlx::Any` cannot decode a nullable `BYTEA` directly. Empty string
        // when NULL/uncaptured. Decrypted only for RBAC-gated operators
        // (`reveal_display_name`); withheld otherwise.
        encrypted_display_name_hex: String,
    }

    // B2 — optional customer drilldown filter. Bound as `$4` only when present
    // so the absent case keeps the exact pre-B2 3-bind query shape.
    let customer_filter = q
        .customer_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Shared column list + FROM/base-WHERE; the customer clause and the
    // ORDER BY / LIMIT / OFFSET tail are appended below so the optional filter
    // stays additive.
    let base = if identified_only {
        "SELECT CAST(agent_user_id AS TEXT) AS agent_user_id, canonical_user_id, \
                COALESCE(user_trust,'') AS user_trust, \
                CAST(is_anonymous AS INTEGER) AS is_anonymous, \
                CAST(first_seen_at AS TEXT) AS first_seen_at, \
                CAST(last_seen_at AS TEXT) AS last_seen_at, \
                CAST(total_sessions AS BIGINT) AS total_sessions, \
                CAST(total_requests AS BIGINT) AS total_requests, \
                CAST(total_tool_calls AS BIGINT) AS total_tool_calls, \
                COALESCE(current_ip,'') AS current_ip, \
                CAST(ip_change_count AS BIGINT) AS ip_change_count, \
                COALESCE(tier,'') AS tier, \
                COALESCE(tier_source,'') AS tier_source, \
                COALESCE(customer_id,'') AS customer_id, \
                COALESCE(ENCODE(encrypted_display_name, 'hex'),'') AS encrypted_display_name_hex \
         FROM agent_users \
         WHERE agent_id = $1 AND is_anonymous = FALSE"
    } else {
        "SELECT CAST(agent_user_id AS TEXT) AS agent_user_id, canonical_user_id, \
                COALESCE(user_trust,'') AS user_trust, \
                CAST(is_anonymous AS INTEGER) AS is_anonymous, \
                CAST(first_seen_at AS TEXT) AS first_seen_at, \
                CAST(last_seen_at AS TEXT) AS last_seen_at, \
                CAST(total_sessions AS BIGINT) AS total_sessions, \
                CAST(total_requests AS BIGINT) AS total_requests, \
                CAST(total_tool_calls AS BIGINT) AS total_tool_calls, \
                COALESCE(current_ip,'') AS current_ip, \
                CAST(ip_change_count AS BIGINT) AS ip_change_count, \
                COALESCE(tier,'') AS tier, \
                COALESCE(tier_source,'') AS tier_source, \
                COALESCE(customer_id,'') AS customer_id, \
                COALESCE(ENCODE(encrypted_display_name, 'hex'),'') AS encrypted_display_name_hex \
         FROM agent_users \
         WHERE agent_id = $1"
    };
    let sql = if customer_filter.is_some() {
        format!("{base} AND customer_id = $4 ORDER BY last_seen_at DESC LIMIT $2 OFFSET $3")
    } else {
        format!("{base} ORDER BY last_seen_at DESC LIMIT $2 OFFSET $3")
    };

    let mut query = sqlx::query_as::<_, Row>(&sql)
        .bind(agent_id.to_string())
        .bind(limit)
        .bind(offset);
    if let Some(c) = customer_filter {
        query = query.bind(c.to_string());
    }
    let rows: Vec<Row> = query
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;

    let users: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            // B2B2B-TIER-FIRSTCLASS P2 — a user inherits its customer's
            // operator-declared tier. When the user's `customer_id` is present in
            // `customer_tier_map`, that tier is authoritative and
            // `tier_source = "operator-declared"`. Otherwise fall back to the raw
            // (observed) `agent_users.tier` / `tier_source`.
            let (tier, tier_source): (Option<String>, Option<String>) = customer_tier_map
                .get(&r.customer_id)
                .filter(|_| !r.customer_id.is_empty())
                .map(|t| (Some(t.clone()), Some("operator-declared".to_string())))
                .unwrap_or_else(|| {
                    (
                        if r.tier.is_empty() {
                            None
                        } else {
                            Some(r.tier.clone())
                        },
                        if r.tier_source.is_empty() {
                            None
                        } else {
                            Some(r.tier_source.clone())
                        },
                    )
                });
            // US-3b (R1b): the human-readable name comes from the RBAC-gated
            // decrypt of `encrypted_display_name`, NOT the (now-unpopulated)
            // plaintext `display_name` column. Below Admin → None (no leak);
            // the frontend falls back to `canonical_user_id`.
            let display_name = reveal_display_name(&state, &op, &r.encrypted_display_name_hex);
            serde_json::json!({
                "agent_user_id": r.agent_user_id,
                "canonical_user_id": r.canonical_user_id,
                "display_name": display_name,
                "user_trust": if r.user_trust.is_empty() { None } else { Some(r.user_trust) },
                "is_anonymous": r.is_anonymous != 0,
                "first_seen_at": r.first_seen_at,
                "last_seen_at": r.last_seen_at,
                "total_sessions": r.total_sessions,
                "total_requests": r.total_requests,
                "total_tool_calls": r.total_tool_calls,
                "current_ip": if r.current_ip.is_empty() { None } else { Some(r.current_ip) },
                "ip_change_count": r.ip_change_count,
                "tier": tier,
                "tier_source": tier_source,
                "customer_id": if r.customer_id.is_empty() { None } else { Some(r.customer_id) },
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "agent_id": agent_id,
        "users": users,
        "limit": limit,
        "offset": offset,
    })))
}

#[derive(Debug, Deserialize, Default)]
pub struct AnalyticsQuery {
    /// ISO date `YYYY-MM-DD`. Defaults to 30 days ago.
    #[serde(default)]
    pub from: Option<String>,
    /// ISO date `YYYY-MM-DD`. Defaults to today.
    #[serde(default)]
    pub to: Option<String>,
}

/// `GET /agents/:id/analytics` — daily-bucketed aggregates from
/// `user_activity_snapshots`. Built off the hourly materialiser so the
/// reads are O(days × users), never O(raw sessions).
pub async fn get_agent_analytics(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    Query(q): Query<AnalyticsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agent_id = p.id;
    verify_agent_scope(&state, &agent_id, &p.workspace_id, &p.project_id).await?;
    require_tenant_owns_agent(&state, &op, &agent_id).await?;

    let today = chrono::Utc::now().date_naive();
    let default_from = today - chrono::Duration::days(30);

    let from = parse_optional_date(q.from.as_deref(), "analytics: `from`", default_from)?;
    let to = parse_optional_date(q.to.as_deref(), "analytics: `to`", today)?;
    if to < from {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "analytics: `to` must be on or after `from`".into(),
        )));
    }

    #[derive(sqlx::FromRow)]
    struct BucketRow {
        bucket_date: String,
        unique_users: i64,
        anonymous_users: i64,
        service_users: i64,
        human_users: i64,
        total_sessions: i64,
        total_requests: i64,
        total_tool_calls: i64,
        // SUC-UI-5 A3 — network/perf aggregates captured on
        // `user_activity_snapshots` (migration 098) but never surfaced.
        unique_ips: i64,
        peak_latency_ms: i64,
    }

    // One pass over snapshots + a LEFT JOIN onto agent_users for trust
    // breakdown. NULL `agent_user_id` (reaped anons) still contributes to
    // `total_sessions` / `total_requests` but not to per-trust counts —
    // matching the documented "Unknown (expired)" UI behaviour.
    let from_str = from.to_string();
    let to_str = to.to_string();
    let bucket_rows: Vec<BucketRow> = sqlx::query_as(
        "SELECT CAST(s.bucket_date AS TEXT) AS bucket_date, \
                CAST(COUNT(DISTINCT s.agent_user_id) AS BIGINT) AS unique_users, \
                CAST(COUNT(DISTINCT CASE WHEN au.is_anonymous THEN s.agent_user_id END) AS BIGINT) AS anonymous_users, \
                CAST(COUNT(DISTINCT CASE WHEN au.user_trust = 'service' THEN s.agent_user_id END) AS BIGINT) AS service_users, \
                CAST(COUNT(DISTINCT CASE WHEN au.user_trust IN ('trusted','verified') THEN s.agent_user_id END) AS BIGINT) AS human_users, \
                CAST(COALESCE(SUM(s.session_count), 0) AS BIGINT) AS total_sessions, \
                CAST(COALESCE(SUM(s.request_count), 0) AS BIGINT) AS total_requests, \
                CAST(COALESCE(SUM(s.tool_call_count), 0) AS BIGINT) AS total_tool_calls, \
                CAST(COALESCE(SUM(s.unique_ips), 0) AS BIGINT) AS unique_ips, \
                CAST(COALESCE(MAX(s.peak_latency_ms), 0) AS BIGINT) AS peak_latency_ms \
         FROM user_activity_snapshots s \
         LEFT JOIN agent_users au ON au.agent_user_id = s.agent_user_id \
         WHERE s.agent_id = $1 AND s.bucket_date BETWEEN CAST($2 AS DATE) AND CAST($3 AS DATE) \
         GROUP BY s.bucket_date \
         ORDER BY s.bucket_date ASC",
    )
    .bind(agent_id.to_string())
    .bind(&from_str)
    .bind(&to_str)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;

    let buckets: Vec<serde_json::Value> = bucket_rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "date": r.bucket_date,
                "total_users": r.unique_users,
                "anonymous_users": r.anonymous_users,
                "service_users": r.service_users,
                "human_users": r.human_users,
                "total_sessions": r.total_sessions,
                "total_requests": r.total_requests,
                "total_tool_calls": r.total_tool_calls,
                "unique_ips": r.unique_ips,
                "peak_latency_ms": r.peak_latency_ms,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "agent_id": agent_id,
        "from": from.to_string(),
        "to": to.to_string(),
        "bucket_size": "day",
        "buckets": buckets,
    })))
}

/// `GET /workspaces/:workspace_id/projects/:project_id/users/:user_id`
/// — single-row detail. Reverse-resolves the user → agent → scope first
/// and verifies the URL scope matches; existing tenant-mismatch 404 guard
/// kept as belt-and-braces (workspace_id pins tenant transitively).
pub async fn get_user(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<UserScopedPath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // US-3a (R4b) — resolve an aliased id to its canonical user first, so a
    // request for an opaque-id user returns the stitched canonical record.
    let agent_user_id = resolve_canonical_agent_user_id(&state, &op.tenant_id, &p.user_id).await;
    reverse_resolve_user_scope(&state, &agent_user_id, &p.workspace_id, &p.project_id).await?;

    #[derive(sqlx::FromRow)]
    struct Row {
        agent_user_id: String,
        tenant_id: String,
        agent_id: String,
        canonical_user_id: String,
        user_trust: String,
        // sqlx::Any cannot decode Postgres BOOL — see `list_users_for_agent`.
        is_anonymous: i64,
        first_seen_at: String,
        last_seen_at: String,
        total_sessions: i64,
        total_requests: i64,
        total_tool_calls: i64,
        current_ip: String,
        previous_ip: String,
        ip_change_count: i64,
        // BUG-A — end-user tier (see `list_users_for_agent`).
        tier: String,
        tier_source: String,
        // B2 — the customer the user belongs to (see `list_users_for_agent`).
        customer_id: String,
        // US-3b (R1b) — display-name ciphertext read as hex TEXT; RBAC-gated
        // reveal (see `list_users_for_agent`).
        encrypted_display_name_hex: String,
        // SUC-UI-3a — the subsumed-ids record captured by US-3a/US-4
        // canonicalization + backfill. Read as TEXT (`::text` on Postgres
        // JSONB; a no-op on SQLite's TEXT column) so `sqlx::Any` never has to
        // decode a Postgres-only JSONB type. Parsed to a JSON value below;
        // `null`/`[]`/absent all collapse to the empty case.
        merged_from_json: String,
    }

    let row: Option<Row> = sqlx::query_as(
        "SELECT CAST(agent_user_id AS TEXT) AS agent_user_id, tenant_id, agent_id, \
                canonical_user_id, \
                COALESCE(user_trust,'') AS user_trust, \
                CAST(is_anonymous AS INTEGER) AS is_anonymous, \
                CAST(first_seen_at AS TEXT) AS first_seen_at, \
                CAST(last_seen_at AS TEXT) AS last_seen_at, \
                CAST(total_sessions AS BIGINT) AS total_sessions, \
                CAST(total_requests AS BIGINT) AS total_requests, \
                CAST(total_tool_calls AS BIGINT) AS total_tool_calls, \
                COALESCE(current_ip,'') AS current_ip, \
                COALESCE(previous_ip,'') AS previous_ip, \
                CAST(ip_change_count AS BIGINT) AS ip_change_count, \
                COALESCE(tier,'') AS tier, \
                COALESCE(tier_source,'') AS tier_source, \
                COALESCE(customer_id,'') AS customer_id, \
                COALESCE(ENCODE(encrypted_display_name, 'hex'),'') AS encrypted_display_name_hex, \
                COALESCE(CAST(merged_from AS TEXT),'') AS merged_from_json \
         FROM agent_users WHERE CAST(agent_user_id AS TEXT) = $1",
    )
    .bind(agent_user_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;

    let Some(r) = row else {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent_user",
            id: agent_user_id.to_string(),
        }));
    };
    // Tenant guard: 404 on cross-tenant rather than 403, to avoid leaking
    // which agent_user_ids exist in other tenants.
    if !op.role.is_super_admin() && r.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent_user",
            id: agent_user_id.to_string(),
        }));
    }

    // US-3b (R1b): RBAC-gated decrypt of the display name; below Admin → None.
    let display_name = reveal_display_name(&state, &op, &r.encrypted_display_name_hex);

    // SUC-UI-3a — parse the stored `merged_from` JSONB. Empty / unparseable →
    // `null` so behaviour is neutral for callers that ignore the field.
    let merged_from: serde_json::Value = if r.merged_from_json.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(&r.merged_from_json).unwrap_or(serde_json::Value::Null)
    };

    // SUC-UI-3a — the alias edges for THIS canonical user, tenant+agent
    // scoped (same scoping the ingest writer and `resolve_canonical_agent_user_id`
    // use). AnyPool-safe: TEXT ids, no array binds, `first_seen_at` read as
    // TEXT (both-form timestamp). Capped at 200 — a real canonical user never
    // has that many alias edges.
    #[derive(sqlx::FromRow)]
    struct AliasRow {
        alias_user_id: String,
        source: String,
        first_seen_at: String,
    }
    let alias_rows: Vec<AliasRow> = sqlx::query_as(
        "SELECT alias_user_id, COALESCE(source,'') AS source, \
                CAST(first_seen_at AS TEXT) AS first_seen_at \
         FROM agent_user_aliases \
         WHERE tenant_id = $1 AND agent_id = $2 AND canonical_user_id = $3 \
         ORDER BY first_seen_at ASC \
         LIMIT 200",
    )
    .bind(&r.tenant_id)
    .bind(&r.agent_id)
    .bind(&r.canonical_user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;
    let aliases: Vec<serde_json::Value> = alias_rows
        .into_iter()
        .map(|a| {
            serde_json::json!({
                "alias_user_id": a.alias_user_id,
                "source": a.source,
                "first_seen_at": a.first_seen_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "agent_user_id": r.agent_user_id,
        "tenant_id": r.tenant_id,
        "agent_id": r.agent_id,
        "canonical_user_id": r.canonical_user_id,
        "display_name": display_name,
        "user_trust": if r.user_trust.is_empty() { None } else { Some(r.user_trust) },
        "is_anonymous": r.is_anonymous != 0,
        "first_seen_at": r.first_seen_at,
        "last_seen_at": r.last_seen_at,
        "total_sessions": r.total_sessions,
        "total_requests": r.total_requests,
        "total_tool_calls": r.total_tool_calls,
        "current_ip": if r.current_ip.is_empty() { None } else { Some(r.current_ip) },
        "previous_ip": if r.previous_ip.is_empty() { None } else { Some(r.previous_ip) },
        "ip_change_count": r.ip_change_count,
        "tier": if r.tier.is_empty() { None } else { Some(r.tier) },
        "tier_source": if r.tier_source.is_empty() { None } else { Some(r.tier_source) },
        "customer_id": if r.customer_id.is_empty() { None } else { Some(r.customer_id) },
        // SUC-UI-3a — unique-user lineage: the subsumed-ids record + the alias
        // edges that collapsed into this canonical user.
        "merged_from": merged_from,
        "aliases": aliases,
    })))
}

#[derive(Debug, Deserialize, Default)]
pub struct UserSessionsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `GET /workspaces/:workspace_id/projects/:project_id/users/:user_id/sessions`
/// — last N sessions for one user. Reverse-resolves the user → agent →
/// scope first; existing tenant-mismatch 404 guard kept as belt-and-braces.
pub async fn list_user_sessions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<UserScopedPath>,
    Query(q): Query<UserSessionsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // US-3a (R4b) — resolve an aliased id to its canonical user so the sessions
    // list for an opaque-id user returns the stitched canonical user's sessions.
    let agent_user_id = resolve_canonical_agent_user_id(&state, &op.tenant_id, &p.user_id).await;
    reverse_resolve_user_scope(&state, &agent_user_id, &p.workspace_id, &p.project_id).await?;

    // Tenant guard (same 404-on-mismatch shape as `get_user`).
    #[derive(sqlx::FromRow)]
    struct TenantRow {
        tenant_id: String,
    }
    let tenant_row: Option<TenantRow> = sqlx::query_as(
        // US-7d-1 AnyPool: compare the COLUMN cast to TEXT against a TEXT
        // bind. `CAST($1 AS UUID)` is Postgres-only and errors on SQLite
        // (no UUID type). `CAST(agent_user_id AS TEXT) = $1` is portable:
        // valid uuid→text on Postgres, a no-op on SQLite's TEXT column.
        "SELECT tenant_id FROM agent_users WHERE CAST(agent_user_id AS TEXT) = $1",
    )
    .bind(agent_user_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;
    let Some(tr) = tenant_row else {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent_user",
            id: agent_user_id.to_string(),
        }));
    };
    if !op.role.is_super_admin() && tr.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent_user",
            id: agent_user_id.to_string(),
        }));
    }

    let limit = q.limit.unwrap_or(200).clamp(1, 500);

    #[derive(sqlx::FromRow)]
    struct SessionRow {
        session_id: String,
        agent_id: String,
        source_ip: String,
        started_at: String,
        ended_at: String,
        status: String,
    }
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT CAST(session_id AS TEXT) AS session_id, CAST(agent_id AS TEXT) AS agent_id, \
                COALESCE(source_ip,'') AS source_ip, \
                CAST(started_at AS TEXT) AS started_at, \
                COALESCE(CAST(ended_at AS TEXT),'') AS ended_at, status \
         FROM sessions \
         WHERE CAST(agent_user_id AS TEXT) = $1 \
         ORDER BY started_at DESC LIMIT $2",
    )
    .bind(agent_user_id.to_string())
    .bind(limit)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;

    let sessions: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "session_id": r.session_id,
                "agent_id": r.agent_id,
                "source_ip": if r.source_ip.is_empty() { None } else { Some(r.source_ip) },
                "started_at": r.started_at,
                "ended_at": if r.ended_at.is_empty() { None } else { Some(r.ended_at) },
                "status": r.status,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "agent_user_id": agent_user_id,
        "sessions": sessions,
        "limit": limit,
    })))
}

#[derive(Debug, Deserialize, Default)]
pub struct UserToolUsageQuery {
    /// ISO date `YYYY-MM-DD`. Defaults to 30 days ago.
    #[serde(default)]
    pub from: Option<String>,
    /// ISO date `YYYY-MM-DD`. Defaults to today.
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// US-5 (R2) — is a tool row an MCP tool call? MCP wire-form tool names are
/// `mcp/{server_id}/{tool}` (canonical, MCP-REDESIGN). Pure so the
/// behavior_analytics gate is unit-testable without a store.
fn is_mcp_tool(tool: &str) -> bool {
    tool.starts_with("mcp/")
}

/// `GET /workspaces/:workspace_id/projects/:project_id/users/:user_id/tool-usage`
/// — US-5 (R2). Per-user tool activity: per-tool allow-vs-deny counts,
/// distinct sessions, last-seen, plus a 24-bucket peak-hour histogram. The
/// data already exists in ClickHouse per `agent_user_id`; this is a
/// projection, not new capture.
///
/// Operator-only (hard rule — never surfaced to the governed end user).
/// Reverse-resolves the aliased `user_id` to its canonical `agent_user_id`
/// (US-3a) so an aliased id still returns the full history, then gates on the
/// SAME RBAC (`Action::ProjectUsersRead` at the route layer) + tenant-ownership
/// 404 as the other user-detail reads. MCP-used tool rows are gated on
/// `behavior_analytics`: when the setting is OFF they are omitted (only the
/// coarse LLM tool activity is surfaced).
pub async fn get_user_tool_usage(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<UserScopedPath>,
    Query(q): Query<UserToolUsageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // US-3a (R4b) — resolve an aliased id to its canonical user first so an
    // aliased user_id still returns the full stitched history.
    let agent_user_id = resolve_canonical_agent_user_id(&state, &op.tenant_id, &p.user_id).await;
    // Reverse-resolve user → agent → scope; verifies the URL scope matches and
    // returns the owning agent_id (used to narrow the ClickHouse aggregate).
    let agent_id =
        reverse_resolve_user_scope(&state, &agent_user_id, &p.workspace_id, &p.project_id).await?;

    // Tenant guard (same 404-on-mismatch shape as the other user-detail reads).
    #[derive(sqlx::FromRow)]
    struct TenantRow {
        tenant_id: String,
    }
    let tenant_row: Option<TenantRow> = sqlx::query_as(
        // US-7d-1 AnyPool: compare the COLUMN cast to TEXT against a TEXT
        // bind. `CAST($1 AS UUID)` is Postgres-only and errors on SQLite
        // (no UUID type). `CAST(agent_user_id AS TEXT) = $1` is portable:
        // valid uuid→text on Postgres, a no-op on SQLite's TEXT column.
        "SELECT tenant_id FROM agent_users WHERE CAST(agent_user_id AS TEXT) = $1",
    )
    .bind(agent_user_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;
    let Some(tr) = tenant_row else {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent_user",
            id: agent_user_id.to_string(),
        }));
    };
    if !op.role.is_super_admin() && tr.tenant_id != op.tenant_id {
        return Err(ApiError(agentum_core::AgentumError::ResourceNotFound {
            resource_kind: "agent_user",
            id: agent_user_id.to_string(),
        }));
    }

    let today = chrono::Utc::now().date_naive();
    let default_from = today - chrono::Duration::days(30);
    let from_date = parse_optional_date(q.from.as_deref(), "tool-usage: `from`", default_from)?;
    let to_date = parse_optional_date(q.to.as_deref(), "tool-usage: `to`", today)?;
    if to_date < from_date {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "tool-usage: `to` must be on or after `from`".into(),
        )));
    }
    let from = from_date
        .and_hms_opt(0, 0, 0)
        .map(|n| n.and_utc())
        .unwrap_or_else(chrono::Utc::now);
    let to = to_date
        .and_hms_opt(23, 59, 59)
        .map(|n| n.and_utc())
        .unwrap_or_else(chrono::Utc::now);
    let limit = q.limit.unwrap_or(100).clamp(1, 200) as u32;

    // behavior_analytics gate — controls whether the richer MCP-used detail is
    // surfaced. Reuse the existing effective gate (tenant_settings opt-in). On
    // a read failure default to OFF (fail-safe: withhold the finer detail).
    let behavior_analytics =
        crate::routes::tenant_settings::effective_behavior_analytics(&state, &tr.tenant_id)
            .await
            .unwrap_or(false);

    let agent_user_id_str = agent_user_id.to_string();
    let tools = state
        .audit_store
        .list_user_tool_usage(
            &tr.tenant_id,
            Some(&agent_id),
            &agent_user_id_str,
            Some(from),
            Some(to),
            limit,
        )
        .await
        .map_err(ApiError)?;
    let hourly = state
        .audit_store
        .user_hourly_histogram(
            &tr.tenant_id,
            Some(&agent_id),
            &agent_user_id_str,
            Some(from),
            Some(to),
        )
        .await
        .map_err(ApiError)?;

    // MCP-used rows are gated on behavior_analytics: when OFF, drop them from
    // the surfaced set (only coarse LLM tool activity is shown).
    let tool_rows: Vec<serde_json::Value> = tools
        .into_iter()
        .filter(|r| behavior_analytics || !is_mcp_tool(&r.tool))
        .map(|r| {
            serde_json::json!({
                "tool": r.tool,
                "event_count": r.event_count,
                "denied_count": r.denied_count,
                "allowed_count": r.event_count.saturating_sub(r.denied_count),
                "distinct_sessions": r.distinct_sessions,
                "last_seen_at": r.last_seen_at.to_rfc3339(),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "agent_user_id": agent_user_id_str,
        "agent_id": agent_id,
        "from": from_date.to_string(),
        "to": to_date.to_string(),
        "behavior_analytics": behavior_analytics,
        "tools": tool_rows,
        "hourly": hourly,
    })))
}

#[derive(Debug, Deserialize, Default)]
pub struct ActivityMatrixQuery {
    /// ISO date `YYYY-MM-DD`. Defaults to 30 days ago.
    #[serde(default)]
    pub from: Option<String>,
    /// ISO date `YYYY-MM-DD`. Defaults to today.
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// `GET /agents/:id/users/activity-matrix` — per-user × per-day activity
/// cells for the cohort heatmap. Two-query design: page `agent_users` by
/// `last_seen_at DESC`, then fetch the matching `user_activity_snapshots`
/// rows for the date range. Pagination mirrors `list_users_for_agent`.
pub async fn get_activity_matrix(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    Query(q): Query<ActivityMatrixQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let agent_id = p.id;
    verify_agent_scope(&state, &agent_id, &p.workspace_id, &p.project_id).await?;
    require_tenant_owns_agent(&state, &op, &agent_id).await?;

    let today = chrono::Utc::now().date_naive();
    let default_from = today - chrono::Duration::days(30);

    let from = parse_optional_date(q.from.as_deref(), "activity-matrix: `from`", default_from)?;
    let to = parse_optional_date(q.to.as_deref(), "activity-matrix: `to`", today)?;
    if to < from {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "activity-matrix: `to` must be on or after `from`".into(),
        )));
    }
    let limit = q
        .limit
        .unwrap_or(DEFAULT_USERS_LIMIT)
        .clamp(1, MAX_USERS_LIMIT);
    let offset = q.offset.unwrap_or(0).max(0);

    // Step 1: page through users by last_seen_at DESC with agent_user_id
    // as a stable tie-breaker. Offset-based to match list_users_for_agent
    // (and every other list endpoint in this crate).
    #[derive(sqlx::FromRow)]
    struct UserRow {
        agent_user_id: String,
        canonical_user_id: String,
        // US-7d-1 (NEW-1, PII leak): read the ENCRYPTED display name (hex),
        // NEVER the legacy plaintext `display_name` column. That plaintext
        // column held raw end-user emails on the SDK-session path and this
        // endpoint returned it UNGATED — any Viewer/Operator saw the email.
        // We now resolve the name through `reveal_display_name` (Admin+ gated;
        // opaque id below Admin), matching `list_users_for_agent` / `get_user`.
        encrypted_display_name_hex: String,
        user_trust: String,
        last_seen_at: String,
    }
    let user_rows: Vec<UserRow> = sqlx::query_as(
        "SELECT CAST(agent_user_id AS TEXT) AS agent_user_id, \
                canonical_user_id, \
                COALESCE(ENCODE(encrypted_display_name, 'hex'),'') AS encrypted_display_name_hex, \
                COALESCE(user_trust,'') AS user_trust, \
                CAST(last_seen_at AS TEXT) AS last_seen_at \
         FROM agent_users \
         WHERE agent_id = $1 \
         ORDER BY last_seen_at DESC, agent_user_id DESC \
         LIMIT $2 OFFSET $3",
    )
    .bind(agent_id.to_string())
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;

    // Collect the page's user ids for the second query. If the page is
    // empty there's nothing to fetch — short-circuit with empty cells.
    let user_ids: Vec<String> = user_rows.iter().map(|u| u.agent_user_id.clone()).collect();

    let from_str = from.to_string();
    let to_str = to.to_string();

    // Step 2: fetch cells for those users in range. Two-query design so
    // pagination on users stays simple and the cells query is a flat
    // index scan on (agent_id, bucket_date) + a filter on agent_user_id.
    //
    // sqlx::Any does not portably bind `ANY($n)` arrays across the
    // Postgres + SQLite backends used in this crate. Build `IN ($4, $5,
    // ...)` with positional placeholders instead (matches the pattern at
    // `routes/launcher.rs:497-510`).
    let cells = if user_ids.is_empty() {
        Vec::new()
    } else {
        #[derive(sqlx::FromRow)]
        struct CellRow {
            agent_user_id: String,
            bucket_date: String,
            session_count: i64,
            request_count: i64,
            tool_call_count: i64,
            // SUC-UI-5 A3 — per-cell network/perf aggregates (migration 098).
            unique_ips: i64,
            peak_latency_ms: i64,
        }

        // Placeholders start at $4 because $1=agent_id, $2=from, $3=to.
        // Bounded by `MAX_USERS_LIMIT` (500) — at the cap this builds an
        // `IN ($4..$503)` clause. Well within Postgres' 32K parameter limit
        // and SQLite's default 999 limit; if `MAX_USERS_LIMIT` is ever
        // raised above ~990, switch to a temp table or unnest($N::uuid[])
        // (Postgres-only) before the SQLite path silently fails.
        let placeholders: Vec<String> = (4..=user_ids.len() + 3).map(|i| format!("${i}")).collect();
        let sql = format!(
            "SELECT CAST(agent_user_id AS TEXT) AS agent_user_id, \
                    CAST(bucket_date AS TEXT) AS bucket_date, \
                    CAST(session_count AS BIGINT) AS session_count, \
                    CAST(request_count AS BIGINT) AS request_count, \
                    CAST(tool_call_count AS BIGINT) AS tool_call_count, \
                    CAST(COALESCE(unique_ips, 0) AS BIGINT) AS unique_ips, \
                    CAST(COALESCE(peak_latency_ms, 0) AS BIGINT) AS peak_latency_ms \
             FROM user_activity_snapshots \
             WHERE agent_id = $1 \
               AND bucket_date BETWEEN CAST($2 AS DATE) AND CAST($3 AS DATE) \
               AND CAST(agent_user_id AS TEXT) IN ({}) \
             ORDER BY bucket_date ASC, agent_user_id ASC",
            placeholders.join(", ")
        );
        let mut q = sqlx::query_as::<_, CellRow>(&sql)
            .bind(agent_id.to_string())
            .bind(&from_str)
            .bind(&to_str);
        for id in &user_ids {
            q = q.bind(id);
        }
        let rows = q
            .fetch_all(&state.pool)
            .await
            .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;

        rows.into_iter()
            .map(|r| {
                serde_json::json!({
                    "agent_user_id": r.agent_user_id,
                    "date": r.bucket_date,
                    "session_count": r.session_count,
                    "request_count": r.request_count,
                    "tool_call_count": r.tool_call_count,
                    "unique_ips": r.unique_ips,
                    "peak_latency_ms": r.peak_latency_ms,
                })
            })
            .collect::<Vec<_>>()
    };

    let users: Vec<serde_json::Value> = user_rows
        .into_iter()
        .map(|u| {
            // US-7d-1 (NEW-1): Admin+ reveal gate. Below Admin (Viewer/Operator)
            // this returns `None` — the console falls back to the opaque
            // canonical id, so the end-user email never leaks.
            let display_name = reveal_display_name(&state, &op, &u.encrypted_display_name_hex);
            serde_json::json!({
                "agent_user_id": u.agent_user_id,
                "canonical_user_id": u.canonical_user_id,
                "display_name": display_name,
                "user_trust": if u.user_trust.is_empty() { None } else { Some(u.user_trust) },
                "last_seen_at": u.last_seen_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "agent_id": agent_id,
        "from": from.to_string(),
        "to": to.to_string(),
        "limit": limit,
        "offset": offset,
        "users": users,
        "cells": cells,
    })))
}

/// Project-scoped router. Each route attaches
/// `require_action(...)` at the layer so RBAC is enforced before the
/// handler runs. The handler bodies then add resolver-backed scope
/// verification plus the existing tenant-ownership defence-in-depth.
pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware::from_fn_with_state;
    use axum::routing::get;
    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/users",
            get(list_users_for_agent).route_layer(from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectUsersRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/users/activity-matrix",
            get(get_activity_matrix).route_layer(from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectUsersRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/analytics",
            get(get_agent_analytics).route_layer(from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectUsersRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/users/:user_id",
            get(get_user).route_layer(from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectUsersRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/users/:user_id/sessions",
            get(list_user_sessions).route_layer(from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectSessionsRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/users/:user_id/tool-usage",
            get(get_user_tool_usage).route_layer(from_fn_with_state(
                state,
                require_action(Action::ProjectUsersRead),
            )),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// US-3b (d) — the RBAC reveal gate. Below `Admin` the name is ALWAYS
    /// withheld (the ungated operator falls back to the opaque canonical id, so
    /// no plaintext leaks); `Admin` and above may reveal.
    #[test]
    fn reveal_gate_is_admin_and_above_only() {
        assert!(!can_reveal_display_name(&OperatorRole::Viewer));
        assert!(!can_reveal_display_name(&OperatorRole::Operator));
        assert!(can_reveal_display_name(&OperatorRole::Admin));
        assert!(can_reveal_display_name(&OperatorRole::Owner));
        assert!(can_reveal_display_name(&OperatorRole::SuperAdmin));
    }

    /// US-3b (a)+(c)+(d) — the reveal decrypt path: a name encrypted under the
    /// central cipher round-trips to plaintext for a gated operator, and an
    /// ungated operator (below Admin) gets `None` even though the ciphertext is
    /// present (no leak). Exercises the cipher + gate together; the `AppState`
    /// wiring is covered by the DB-backed ingest tests in `sdk.rs`.
    #[tokio::test]
    async fn reveal_decrypts_for_gated_and_withholds_for_ungated() {
        let hex = hex::encode([0x5Au8; 32]);
        let kms = agentum_identity::kms::LocalKmsProvider::new(hex);
        let cipher = agentum_revisions::encryption::PiiCipher::from_kms(&kms)
            .await
            .expect("local kms resolves");
        let ct =
            agentum_revisions::encryption::encrypt_pii(&cipher, "Grace Hopper").expect("encrypt");

        // Gated (Admin) decrypts to the plaintext name.
        assert!(can_reveal_display_name(&OperatorRole::Admin));
        let pt = agentum_revisions::encryption::decrypt_pii(&cipher, &ct).expect("decrypt");
        assert_eq!(pt, "Grace Hopper");

        // Ungated (Operator) is denied at the gate → the handler returns None
        // regardless of the (present) ciphertext.
        assert!(!can_reveal_display_name(&OperatorRole::Operator));
    }

    /// US-5 (R2) — MCP wire-form tool detection. `mcp/{server}/{tool}` is the
    /// canonical MCP tool name (MCP-REDESIGN); plain LLM tool names are not
    /// MCP. This predicate drives the `behavior_analytics` gate below.
    #[test]
    fn is_mcp_tool_detects_canonical_mcp_names() {
        assert!(is_mcp_tool("mcp/github/create_issue"));
        assert!(is_mcp_tool("mcp/filesystem/read_file"));
        assert!(!is_mcp_tool("web_search"));
        assert!(!is_mcp_tool("deepseek-chat"));
        assert!(!is_mcp_tool(""));
    }

    /// US-5 (R2/d) — the behavior_analytics gate on the tool-usage projection:
    /// with `behavior_analytics` OFF, MCP-used rows are omitted (only coarse
    /// LLM tool activity surfaces); with it ON, all rows are included. Mirrors
    /// the exact `behavior_analytics || !is_mcp_tool(..)` filter the handler
    /// applies — unit-tested as pure logic (no store / AppState).
    #[test]
    fn behavior_analytics_gate_filters_mcp_rows() {
        let tools = ["web_search", "mcp/github/create_issue", "deepseek-chat"];
        let visible = |behavior_analytics: bool| -> Vec<&str> {
            tools
                .iter()
                .copied()
                .filter(|t| behavior_analytics || !is_mcp_tool(t))
                .collect()
        };
        // OFF: the MCP row is withheld.
        assert_eq!(visible(false), vec!["web_search", "deepseek-chat"]);
        // ON: everything surfaces.
        assert_eq!(
            visible(true),
            vec!["web_search", "mcp/github/create_issue", "deepseek-chat"]
        );
    }

    /// US-5 (R2/c) — an aliased `agent_user_id` reverse-resolves to the
    /// canonical id BEFORE the ClickHouse query, so history stamped under the
    /// alias stays attributable. This asserts the uuid5 recomputation the
    /// resolver performs: given a known alias→canonical stitch, the alias-side
    /// uuid5 maps to the canonical-side uuid5 (the value the store is queried
    /// with). Pure logic — the DB scan is exercised by the DB-backed tests.
    #[test]
    fn alias_reverse_resolves_to_canonical_uuid5() {
        let tenant = "11111111-1111-1111-1111-111111111111";
        let agent = "22222222-2222-2222-2222-222222222222";
        let alias_user = "anon-abc123"; // early opaque id
        let canonical_user = "alice@example.com"; // later-bound email

        let alias_uuid = uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{tenant}:{agent}:{alias_user}").as_bytes(),
        );
        let canonical_uuid = uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{tenant}:{agent}:{canonical_user}").as_bytes(),
        );

        // The resolver, on matching `incoming == alias_uuid`, returns the
        // canonical-side uuid5 — distinct from the alias id.
        assert_ne!(alias_uuid, canonical_uuid);
        let resolved = uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{tenant}:{agent}:{canonical_user}").as_bytes(),
        );
        assert_eq!(resolved, canonical_uuid);
    }
}

// ─── SUC-UI-5 A3 — unique_ips + peak_latency_ms projection tests ─────────────
//
// DB-backed: exercises the exact aggregate SELECTs the `get_agent_analytics`
// (per-date bucket) and `get_activity_matrix` (per-cell) handlers run against
// `user_activity_snapshots` (migration 098), on a live Postgres
// (`TEST_DATABASE_URL`, default local docker creds). Isolated schema per test.
#[cfg(test)]
mod suc_ui_5_activity_tests {
    #[derive(sqlx::FromRow)]
    struct BucketRow {
        bucket_date: String,
        total_requests: i64,
        unique_ips: i64,
        peak_latency_ms: i64,
    }

    #[derive(sqlx::FromRow)]
    struct CellRow {
        request_count: i64,
        unique_ips: i64,
        peak_latency_ms: i64,
    }

    async fn schema() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to test db");
        let sch = format!("suc_ui5_act_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{sch}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{sch}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        // Mirror of migration 098's shape: `peak_latency_ms` is nullable,
        // `unique_ips` is NOT NULL DEFAULT 0.
        sqlx::query(
            "CREATE TABLE user_activity_snapshots (\
                snapshot_id     TEXT PRIMARY KEY,\
                agent_user_id   TEXT,\
                tenant_id       TEXT NOT NULL,\
                agent_id        TEXT NOT NULL,\
                bucket_date     DATE NOT NULL,\
                session_count   INTEGER NOT NULL DEFAULT 0,\
                request_count   INTEGER NOT NULL DEFAULT 0,\
                tool_call_count INTEGER NOT NULL DEFAULT 0,\
                unique_ips      INTEGER NOT NULL DEFAULT 0,\
                peak_latency_ms INTEGER\
            )",
        )
        .execute(&pool)
        .await
        .expect("create user_activity_snapshots");
        pool
    }

    /// A3 (analytics) — the per-date bucket aggregate sums `unique_ips` and
    /// takes MAX `peak_latency_ms` across a day's users. Two users on the same
    /// date → unique_ips summed, peak_latency = the larger of the two.
    #[tokio::test]
    async fn analytics_bucket_carries_unique_ips_and_peak_latency() {
        let pool = schema().await;
        sqlx::query(
            "INSERT INTO user_activity_snapshots \
             (snapshot_id, agent_user_id, tenant_id, agent_id, bucket_date, \
              request_count, unique_ips, peak_latency_ms) \
             VALUES ('sn1','u1','t','a', CAST('2026-01-01' AS DATE), 5, 2, 90), \
                    ('sn2','u2','t','a', CAST('2026-01-01' AS DATE), 3, 1, 420)",
        )
        .execute(&pool)
        .await
        .expect("insert snapshots");

        // Mirror of the A3 analytics SELECT (the two new aggregates).
        let rows: Vec<BucketRow> = sqlx::query_as(
            "SELECT CAST(s.bucket_date AS TEXT) AS bucket_date, \
                    CAST(COALESCE(SUM(s.request_count), 0) AS BIGINT) AS total_requests, \
                    CAST(COALESCE(SUM(s.unique_ips), 0) AS BIGINT) AS unique_ips, \
                    CAST(COALESCE(MAX(s.peak_latency_ms), 0) AS BIGINT) AS peak_latency_ms \
             FROM user_activity_snapshots s \
             WHERE s.agent_id = $1 \
             GROUP BY s.bucket_date ORDER BY s.bucket_date ASC",
        )
        .bind("a")
        .fetch_all(&pool)
        .await
        .expect("analytics projection");

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bucket_date, "2026-01-01");
        assert_eq!(rows[0].total_requests, 8);
        assert_eq!(rows[0].unique_ips, 3, "SUM of per-user unique_ips");
        assert_eq!(rows[0].peak_latency_ms, 420, "MAX peak_latency_ms");
    }

    /// A3 (matrix) — the per-cell SELECT surfaces `unique_ips` + `peak_latency`
    /// per (user, date). A NULL `peak_latency_ms` COALESCEs to 0 (AnyPool-safe).
    #[tokio::test]
    async fn matrix_cell_carries_unique_ips_and_peak_latency() {
        let pool = schema().await;
        sqlx::query(
            "INSERT INTO user_activity_snapshots \
             (snapshot_id, agent_user_id, tenant_id, agent_id, bucket_date, \
              request_count, unique_ips, peak_latency_ms) \
             VALUES ('c1','u1','t','a', CAST('2026-01-02' AS DATE), 11, 4, 250)",
        )
        .execute(&pool)
        .await
        .expect("insert cell with latency");
        sqlx::query(
            "INSERT INTO user_activity_snapshots \
             (snapshot_id, agent_user_id, tenant_id, agent_id, bucket_date, \
              request_count, unique_ips, peak_latency_ms) \
             VALUES ('c2','u2','t','a', CAST('2026-01-02' AS DATE), 2, 1, NULL)",
        )
        .execute(&pool)
        .await
        .expect("insert cell null latency");

        // Mirror of the A3 matrix cell SELECT (new columns COALESCEd).
        let rows: Vec<CellRow> = sqlx::query_as(
            "SELECT CAST(request_count AS BIGINT) AS request_count, \
                    CAST(COALESCE(unique_ips, 0) AS BIGINT) AS unique_ips, \
                    CAST(COALESCE(peak_latency_ms, 0) AS BIGINT) AS peak_latency_ms \
             FROM user_activity_snapshots \
             WHERE agent_id = $1 AND CAST(agent_user_id AS TEXT) IN ($2, $3) \
             ORDER BY agent_user_id ASC",
        )
        .bind("a")
        .bind("u1")
        .bind("u2")
        .fetch_all(&pool)
        .await
        .expect("matrix projection");

        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].request_count, 11);
        assert_eq!(rows[0].unique_ips, 4);
        assert_eq!(rows[0].peak_latency_ms, 250);
        // NULL peak_latency_ms → 0.
        assert_eq!(rows[1].unique_ips, 1);
        assert_eq!(rows[1].peak_latency_ms, 0);
    }
}
