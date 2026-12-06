//! WS-12 — Cross-workspace search endpoint.
//!
//! Powers the top-nav CommandPalette (WS-26). Aggregates seven per-kind
//! slices (workspaces, projects, agents, agent_users, audit_ids, devices,
//! alert_rules) into a single response that matches the locked
//! `SearchResponse` shape at `frontend/lib/types.ts:3145-3155` (`devices`
//! and `alert_rules` added by Tasks D2+D4 of the 2026-06-05 audit+alert
//! iteration spec §2.4).
//!
//! Action gate: [`Action::TenantRead`] — any tenant user can hit the
//! endpoint. Per-row filtering then re-checks the relevant per-plane
//! action via [`effective_actions`] so the result set never contains
//! scopes the operator cannot navigate to.
//!
//! Matching: as of D3, every per-kind WHERE uses `pg_trgm`'s `<%` word
//! similarity operator (`$1 <% LOWER(col)`) and `ORDER BY
//! word_similarity($1, LOWER(col)) DESC, col ASC`. Migration
//! `152_pg_trgm_*.sql` adds the GIN trigram indexes the planner picks
//! for this operator (the same `gin_trgm_ops` posting list serves both
//! `%` and `<%`); threshold is the Postgres default
//! `pg_trgm.word_similarity_threshold = 0.6` (no `set_limit` call).
//!
//! Why `<%` not `%` — the spec §2.4 originally named the full-string
//! `%` operator at the 0.3 threshold, but that pair could not satisfy
//! the spec's own load-bearing test case: searching `"prod"` →
//! `"my-prod-workspace"`. `similarity('prod','my-prod-workspace') ≈
//! 0.28` (below the 0.3 default), but `word_similarity('prod',
//! 'my-prod-workspace') ≈ 1.0` because hyphens act as token boundaries
//! — exactly the "token-substring" semantics operators expect.
//!
//! Direction matters. `<%` is **NOT symmetric**: `text1 <% text2` asks
//! "does some word in `text2` match `text1`?". So the *query token*
//! must be on the LEFT and the *row text* on the RIGHT, in both the
//! operator (`$2 <% LOWER(col)`) and the ranking function
//! (`word_similarity($2, LOWER(col))`). Flipping the operands silently
//! reverses the semantics and matches nothing for short queries.
//!
//! `workspace_id` population:
//!   - workspaces / projects / agents / agent_users / audit_ids — populated
//!     (closes the WS-12 contract gap at `frontend/lib/types.ts:2659-2677`).
//!   - alert_rules — Option<Uuid>, NULL for tenant-wide rules per migration
//!     `133_alerts_workspace_project.sql`.
//!   - devices — derived via `agents.device_id → projects.workspace_id`
//!     (devices have no direct workspace_id column; one device can host
//!     agents from multiple projects, so a deterministic MIN pick is used).
//!     The device-list handler (`routes/device.rs:243-356`) uses the same
//!     JOIN shape.
//!
//! `canonical_user_id` on the `agent_users` slice may contain an email
//! address (PII). The per-row [`Action::ProjectUsersRead`] gate restricts
//! visibility; v1 ships without an additional redaction tier. Future DSAR
//! work (R08) is the right place to revisit masking.

use std::sync::Arc;

use axum::{
    extract::{Extension, Query, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use agentum_core::AgentumError;

use crate::{
    error::ApiError,
    middleware::auth::OperatorIdentity,
    middleware::scope_access::{
        effective_actions_for_op, highest_role_at_scope, require_action, Action, ResourceRef,
    },
    state::AppState,
};

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Parse Postgres' textual rendering of a BOOL / `boolean` expression
/// (`"t"` / `"f"` for `BOOL`, `"true"` / `"false"` for `::text` casts).
/// Conservative default: anything we don't recognise as truthy is `false`
/// (fail-CLOSED for the per-row cascade gate).
fn parse_pg_bool_text(s: &str) -> bool {
    matches!(s.trim(), "t" | "true" | "TRUE" | "True" | "1")
}

// ─── Constants ────────────────────────────────────────────────────────────────

const DEFAULT_LIMIT: u32 = 20;
const MAX_LIMIT: u32 = 50;
const MIN_Q_LEN: usize = 2;

// Per spec §B (workspaces/projects/agents/agent_users/audit_ids) plus the
// two kinds added by Task D2 of the 2026-06-05 audit+alert iteration spec
// (`device`, `alert_rule`). Default-empty `kind` lights ALL seven — the
// CommandPalette expects every kind by default.
const KIND_WORKSPACE: &str = "workspace";
const KIND_PROJECT: &str = "project";
const KIND_AGENT: &str = "agent";
const KIND_AGENT_USER: &str = "agent_user";
const KIND_AUDIT_ID: &str = "audit_id";
const KIND_DEVICE: &str = "device";
const KIND_ALERT_RULE: &str = "alert_rule";

// ─── Router ───────────────────────────────────────────────────────────────────

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route(
        "/search",
        get(search).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::TenantRead),
        )),
    )
}

// ─── Query shape ──────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
struct SearchParams {
    /// Search term. Case-insensitive `pg_trgm` word-similarity match
    /// (`q <% LOWER(col)`) across workspace / project / agent names +
    /// slugs, agent-user canonical IDs, device hostnames and alert-rule
    /// names. Must be at least 2 chars; UUIDs additionally trigger the
    /// audit lookup.
    #[serde(default)]
    q: String,
    /// Comma-separated subset of
    /// `workspace,project,agent,agent_user,audit_id,device,alert_rule`.
    /// Unset → search all seven kinds (the default the CommandPalette
    /// expects). Unknown entries are rejected.
    #[serde(default)]
    kind: Option<String>,
    /// Per-kind row cap. Default [`DEFAULT_LIMIT`], clamped to
    /// `[1, MAX_LIMIT]`. `0` → default (the spec calls this out for the
    /// UI's "no override" case).
    #[serde(default)]
    limit: Option<u32>,
}

/// Bitset of which slices the caller wants. Empty `kind` param → all
/// seven. D2 added `device` + `alert_rule`; `KindMask::all` lights them
/// by default (operators expect "search everything" to include devices
/// and alert-rules).
#[derive(Clone, Copy, Debug, Default)]
struct KindMask {
    workspace: bool,
    project: bool,
    agent: bool,
    agent_user: bool,
    audit_id: bool,
    device: bool,
    alert_rule: bool,
}

impl KindMask {
    fn all() -> Self {
        Self {
            workspace: true,
            project: true,
            agent: true,
            agent_user: true,
            audit_id: true,
            device: true,
            alert_rule: true,
        }
    }

    fn is_empty(&self) -> bool {
        !self.workspace
            && !self.project
            && !self.agent
            && !self.agent_user
            && !self.audit_id
            && !self.device
            && !self.alert_rule
    }

    fn parse(raw: Option<&str>) -> Result<Self, AgentumError> {
        let Some(raw) = raw else {
            return Ok(Self::all());
        };
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(Self::all());
        }
        let mut mask = Self::default();
        for part in raw.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            match part {
                KIND_WORKSPACE => mask.workspace = true,
                KIND_PROJECT => mask.project = true,
                KIND_AGENT => mask.agent = true,
                KIND_AGENT_USER => mask.agent_user = true,
                KIND_AUDIT_ID => mask.audit_id = true,
                KIND_DEVICE => mask.device = true,
                KIND_ALERT_RULE => mask.alert_rule = true,
                other => {
                    return Err(AgentumError::Config(format!(
                        "unknown kind '{other}' (allowed: workspace,project,agent,agent_user,audit_id,device,alert_rule)"
                    )));
                }
            }
        }
        // If the caller supplied only commas, treat as all.
        if mask.is_empty() {
            return Ok(Self::all());
        }
        Ok(mask)
    }
}

// ─── Row structs from Postgres ────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct WorkspaceHit {
    pub workspace_id: Uuid,
    pub tenant_id: String,
    pub name: String,
    pub slug: String,
    pub cascade_tenant_admins: bool,
}

#[derive(Debug, Clone)]
pub struct ProjectRow {
    pub project_id: Uuid,
    pub name: String,
    pub workspace_id: Uuid,
    pub archetype: String,
    pub agent_id: Option<String>,
    pub agent_name: Option<String>,
    pub cascade_tenant_admins: bool,
    pub project_matched: bool,
    pub agent_matched: bool,
}

#[derive(Debug, Clone)]
pub struct AgentUserRow {
    pub agent_user_id: Uuid,
    pub canonical_user_id: String,
    pub agent_id: String,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub cascade_tenant_admins: bool,
}

/// D4 — `device` search slice row. Devices have no direct workspace_id
/// column (see `routes/device.rs:243-356`); `workspace_id`/`project_id`
/// are derived by joining `agents.device_id → projects` and picking the
/// (MIN by uuid text) project the device hosts. Both fields are
/// `Option` because a device may exist with no `agents` rows (pre-enrol
/// or post-cleanup) — that device still surfaces in search but with no
/// workspace deep-link.
#[derive(Debug, Clone)]
pub struct DeviceHit {
    pub device_id: String,
    pub machine_hostname: String,
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
}

/// D4 — `alert_rule` search slice row. `rule_id` is TEXT (per
/// `migrations/120_alert_rules.sql:13`), not UUID. `workspace_id` +
/// `project_id` were added nullable by mig
/// `133_alerts_workspace_project.sql`; tenant-wide rules carry NULL in
/// both.
#[derive(Debug, Clone)]
pub struct AlertRuleHit {
    pub rule_id: String,
    pub name: String,
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
}

// ─── Handler ──────────────────────────────────────────────────────────────────

async fn search(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<SearchParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // An agent-scoped key (the SDK's runtime credential) has no business in
    // the cross-workspace command palette. The `TenantRead` route layer
    // already refuses it (its confined action set holds no tenant action);
    // this guard keeps the alert-rule slice, which has no per-row gate,
    // closed even if that layer changes.
    crate::middleware::auth::reject_scoped_key(&op)?;

    // Input validation.
    let q_raw = params.q.trim();
    if q_raw.chars().count() < MIN_Q_LEN {
        return Err(ApiError(AgentumError::Config(format!(
            "query must be at least {MIN_Q_LEN} characters"
        ))));
    }
    let limit = clamp_limit(params.limit);
    let kinds = KindMask::parse(params.kind.as_deref()).map_err(ApiError::from)?;

    // D3 — pg_trgm `<%` (word-similarity) operator wants the literal
    // lowercased query token (no trailing `%`). The prefix-LIKE bind
    // (`format!("{}%", q_lower)`) was the day-one usability bug: "prod"
    // never matched "my-prod-*" because LIKE matches prefixes only. The
    // word_similarity ranking is the contract for every slice — see
    // migration `152_pg_trgm_search.sql` for the GIN indexes that back
    // this (the gin_trgm_ops index serves both % and <%).
    let q_lower = q_raw.to_lowercase();
    let q_uuid = Uuid::parse_str(q_raw).ok();
    let tenant_id = op.tenant_id.clone();

    // The Postgres queries fan out concurrently. The ClickHouse audit
    // lookup is serialised after the parse check (it only runs when `q`
    // is a UUID), so it's outside the try_join.
    let ws_fut = async {
        if kinds.workspace {
            query_workspaces(&state.pool, &tenant_id, &q_lower, limit).await
        } else {
            Ok(Vec::new())
        }
    };
    let pj_fut = async {
        if kinds.project || kinds.agent {
            query_projects_and_agents(&state.pool, &tenant_id, &q_lower, limit).await
        } else {
            Ok(Vec::new())
        }
    };
    let au_fut = async {
        if kinds.agent_user {
            query_agent_users(&state.pool, &tenant_id, &q_lower, limit).await
        } else {
            Ok(Vec::new())
        }
    };
    let dev_fut = async {
        if kinds.device {
            query_devices(&state.pool, &tenant_id, &q_lower, limit).await
        } else {
            Ok(Vec::new())
        }
    };
    let ar_fut = async {
        if kinds.alert_rule {
            query_alert_rules(&state.pool, &tenant_id, &q_lower, limit).await
        } else {
            Ok(Vec::new())
        }
    };

    let (ws_rows, pj_rows, au_rows, dev_rows, ar_rows) =
        tokio::try_join!(ws_fut, pj_fut, au_fut, dev_fut, ar_fut).map_err(ApiError::from)?;

    // Per-row permission filter — re-checks effective_actions for each
    // row's scope so we never surface a scope the operator cannot reach.
    let workspaces = filter_workspaces(&state, &op, &tenant_id, ws_rows).await?;
    let (projects, agents) = filter_projects_and_agents(&state, &op, &tenant_id, pj_rows).await?;
    let agent_users = filter_agent_users(&state, &op, &tenant_id, au_rows).await?;
    let devices = filter_devices(&state, &op, &tenant_id, dev_rows).await?;
    // alert_rules — tenant-scoped only, mirrors `routes/alert_rules.rs::list_rules`'s
    // visibility model (Viewer + tenant filter; no Cedar per-row gate).
    // The route-level `Action::TenantRead` is the sole gate.
    let alert_rules = filter_alert_rules(ar_rows);

    // Audit lookup — only when `q` is a UUID and the audit_id kind is requested.
    let audit_ids = if kinds.audit_id {
        if let Some(uuid) = q_uuid {
            query_audit_id(&state, &op, &tenant_id, uuid).await?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let total = workspaces.len()
        + projects.len()
        + agents.len()
        + agent_users.len()
        + audit_ids.len()
        + devices.len()
        + alert_rules.len();

    // Slices are already `Vec<serde_json::Value>` — wrap them as JSON
    // arrays directly so we don't need to plumb `serde_json::Error` through
    // `ApiError`. Only insert the slice when the caller asked for that
    // kind (consistent with the frontend `SearchResponse` shape, which
    // declares every slice as optional).
    let mut results = serde_json::Map::new();
    if kinds.workspace {
        results.insert("workspaces".into(), serde_json::Value::Array(workspaces));
    }
    if kinds.project {
        results.insert("projects".into(), serde_json::Value::Array(projects));
    }
    if kinds.agent {
        results.insert("agents".into(), serde_json::Value::Array(agents));
    }
    if kinds.agent_user {
        results.insert("agent_users".into(), serde_json::Value::Array(agent_users));
    }
    if kinds.audit_id {
        results.insert("audit_ids".into(), serde_json::Value::Array(audit_ids));
    }
    if kinds.device {
        results.insert("devices".into(), serde_json::Value::Array(devices));
    }
    if kinds.alert_rule {
        results.insert("alert_rules".into(), serde_json::Value::Array(alert_rules));
    }

    Ok(Json(serde_json::json!({
        "query": q_raw,
        "results": serde_json::Value::Object(results),
        "total": total,
    })))
}

fn clamp_limit(limit: Option<u32>) -> u32 {
    match limit {
        None => DEFAULT_LIMIT,
        Some(0) => DEFAULT_LIMIT,
        Some(n) if n > MAX_LIMIT => MAX_LIMIT,
        Some(n) => n,
    }
}

// ─── B.1 — workspaces ─────────────────────────────────────────────────────────

pub async fn query_workspaces(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    q_lower: &str,
    limit: u32,
) -> Result<Vec<WorkspaceHit>, AgentumError> {
    // `cascade_tenant_admins::text` — AnyPool cannot decode Postgres BOOL
    // at runtime (see `crates/agentum-api/src/state.rs:160` comment on
    // `workspaces_pg_pool`); cast to text and post-parse below.
    //
    // D3 — `pg_trgm <%` (word-similarity) operator + word_similarity()
    // ranking; GREATEST across name/slug so the best-matching column
    // dominates the sort. Argument order: word_similarity(query, row).
    let sql = r#"
        SELECT workspace_id::text AS workspace_id,
               tenant_id,
               name,
               slug,
               (cascade_tenant_admins)::text AS cascade_tenant_admins
        FROM workspaces
        WHERE tenant_id = $1
          AND deleted_at IS NULL
          AND ($2 <% LOWER(name) OR $2 <% LOWER(slug))
        ORDER BY GREATEST(word_similarity($2, LOWER(name)),
                          word_similarity($2, LOWER(slug))) DESC,
                 name ASC
        LIMIT $3
    "#;
    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(q_lower)
        .bind(limit as i64)
        .fetch_all(pool)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let workspace_id_text: String = row.try_get("workspace_id")?;
        let workspace_id = Uuid::parse_str(&workspace_id_text)
            .map_err(|e| AgentumError::Config(format!("workspaces.workspace_id: {e}")))?;
        let tenant_id: String = row.try_get("tenant_id")?;
        let name: String = row.try_get("name")?;
        let slug: String = row.try_get("slug")?;
        let cascade_text: String = row
            .try_get::<String, _>("cascade_tenant_admins")
            .unwrap_or_else(|_| "false".to_string());
        let cascade_tenant_admins = parse_pg_bool_text(&cascade_text);
        out.push(WorkspaceHit {
            workspace_id,
            tenant_id,
            name,
            slug,
            cascade_tenant_admins,
        });
    }
    Ok(out)
}

async fn filter_workspaces(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: &str,
    rows: Vec<WorkspaceHit>,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let resource = ResourceRef::Workspace {
            tenant_id: tenant_id.to_string(),
            workspace_id: row.workspace_id,
            cascade_tenant_admins: row.cascade_tenant_admins,
        };
        let actions = effective_actions_for_op(state, op, &resource).await?;
        if !actions.contains(&Action::WorkspaceRead) {
            continue;
        }
        let my_role = highest_role_at_scope(&state.pool, &op.email, tenant_id, &resource).await?;
        out.push(serde_json::json!({
            "workspace_id": row.workspace_id.to_string(),
            "tenant_id": row.tenant_id,
            "name": row.name,
            "slug": row.slug,
            "my_role": my_role,
        }));
    }
    Ok(out)
}

// ─── B.2 — projects + agents (single query, two slices) ───────────────────────

pub async fn query_projects_and_agents(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    q_lower: &str,
    limit: u32,
) -> Result<Vec<ProjectRow>, AgentumError> {
    // We need `workspaces.cascade_tenant_admins` for the per-row gate,
    // so we JOIN through workspaces. The OR over name+slug+agent.name
    // is the same shape the spec specifies; LEFT JOIN agents so projects
    // without onboarded agents still surface when matched by name/slug.
    // BOOL columns + boolean OR expressions are cast to text so AnyPool
    // can decode them (mirrors the workspace query above).
    //
    // D3 — `pg_trgm <%` (word-similarity) operator replaces prefix LIKE
    // on every text column; ranking is GREATEST(word_similarity(q,
    // p.name), word_similarity(q, p.slug), word_similarity(q, a.name))
    // so a stronger match in any column wins. Argument order matters:
    // word_similarity(query_token, row_text).
    let sql = r#"
        SELECT p.project_id::text                                  AS project_id,
               p.name                                              AS project_name,
               p.slug                                              AS project_slug,
               p.workspace_id::text                                AS workspace_id,
               p.archetype                                         AS archetype,
               p.agent_id                                          AS agent_id,
               a.name                                              AS agent_name,
               (w.cascade_tenant_admins)::text                     AS cascade_tenant_admins,
               (($2 <% LOWER(p.name) OR $2 <% LOWER(p.slug)))::text AS project_matched,
               ((a.name IS NOT NULL AND $2 <% LOWER(a.name)))::text AS agent_matched
        FROM projects p
        JOIN workspaces w
          ON w.workspace_id = p.workspace_id
         AND w.tenant_id    = p.tenant_id
         AND w.deleted_at IS NULL
        LEFT JOIN agents a
          ON a.agent_id = p.agent_id
         AND a.identity_kind <> 'engine'
        WHERE p.tenant_id = $1
          AND p.deleted_at IS NULL
          AND (
              $2 <% LOWER(p.name)
              OR $2 <% LOWER(p.slug)
              OR (a.name IS NOT NULL AND $2 <% LOWER(a.name))
          )
        ORDER BY GREATEST(
                     word_similarity($2, LOWER(p.name)),
                     word_similarity($2, LOWER(p.slug)),
                     COALESCE(word_similarity($2, LOWER(a.name)), 0)
                 ) DESC,
                 p.name ASC
        LIMIT $3
    "#;
    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(q_lower)
        .bind(limit as i64)
        .fetch_all(pool)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let project_id_text: String = row.try_get("project_id")?;
        let project_id = Uuid::parse_str(&project_id_text)
            .map_err(|e| AgentumError::Config(format!("projects.project_id: {e}")))?;
        let workspace_id_text: String = row.try_get("workspace_id")?;
        let workspace_id = Uuid::parse_str(&workspace_id_text)
            .map_err(|e| AgentumError::Config(format!("projects.workspace_id: {e}")))?;
        let project_name: String = row.try_get("project_name")?;
        // project_slug is selected so the SQL planner can use the LOWER(slug)
        // partial index, but the response shape does not surface it (the
        // CommandPalette renders `name` only).
        let _project_slug: String = row.try_get("project_slug")?;
        let archetype: String = row.try_get("archetype")?;
        let agent_id: Option<String> = row.try_get("agent_id").ok();
        let agent_name: Option<String> = row.try_get("agent_name").ok();
        let cascade_text: String = row
            .try_get::<String, _>("cascade_tenant_admins")
            .unwrap_or_else(|_| "false".to_string());
        let cascade_tenant_admins = parse_pg_bool_text(&cascade_text);
        let project_matched = parse_pg_bool_text(
            &row.try_get::<String, _>("project_matched")
                .unwrap_or_else(|_| "false".to_string()),
        );
        let agent_matched = parse_pg_bool_text(
            &row.try_get::<String, _>("agent_matched")
                .unwrap_or_else(|_| "false".to_string()),
        );
        out.push(ProjectRow {
            project_id,
            name: project_name,
            workspace_id,
            archetype,
            agent_id,
            agent_name,
            cascade_tenant_admins,
            project_matched,
            agent_matched,
        });
    }
    Ok(out)
}

async fn filter_projects_and_agents(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: &str,
    rows: Vec<ProjectRow>,
) -> Result<(Vec<serde_json::Value>, Vec<serde_json::Value>), ApiError> {
    let mut projects = Vec::new();
    let mut agents = Vec::new();
    for row in rows {
        let resource = ResourceRef::Project {
            tenant_id: tenant_id.to_string(),
            workspace_id: row.workspace_id,
            project_id: row.project_id,
            cascade_tenant_admins: row.cascade_tenant_admins,
        };
        let actions = effective_actions_for_op(state, op, &resource).await?;
        if !actions.contains(&Action::ProjectRead) {
            continue;
        }
        let my_role = highest_role_at_scope(&state.pool, &op.email, tenant_id, &resource).await?;

        // Project slice — emitted when the project itself matched the query.
        // (Per spec §B.2: a row that matched only via agent name does NOT
        // appear in the project slice — only the agent slice.)
        if row.project_matched {
            projects.push(serde_json::json!({
                "project_id": row.project_id.to_string(),
                "name": row.name,
                "workspace_id": row.workspace_id.to_string(),
                "archetype": row.archetype,
                "agent_id": row.agent_id,
                "my_role": my_role,
            }));
        }
        // Agent slice — emitted when the agent name matched. De-dup so a
        // single row that matched on BOTH names appears in both slices.
        if row.agent_matched {
            if let (Some(agent_id), Some(agent_name)) = (&row.agent_id, &row.agent_name) {
                agents.push(serde_json::json!({
                    "agent_id": agent_id,
                    "name": agent_name,
                    "project_id": row.project_id.to_string(),
                    "workspace_id": row.workspace_id.to_string(),
                }));
            }
        }
    }
    Ok((projects, agents))
}

// ─── B.3 — agent_users (tenant-scoped, with workspace_id for deep-link) ──────

pub async fn query_agent_users(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    q_lower: &str,
    limit: u32,
) -> Result<Vec<AgentUserRow>, AgentumError> {
    // JOIN through agents → projects so the result row carries both
    // `project_id` (per-row permission scope) and `workspace_id` (deep-link).
    // The `p.deleted_at IS NULL` filter drops users whose owning project
    // has been soft-deleted (spec §B.3 / risk note).
    //
    // D3 — `pg_trgm <%` (word-similarity) match across canonical_user_id
    // and the optional display_name; GREATEST keeps the best column
    // ranked first. `display_name` is COALESCEd to '' to keep
    // word_similarity() defined when the column is NULL. Argument order:
    // word_similarity(query_token, row_text).
    let sql = r#"
        SELECT au.agent_user_id::text     AS agent_user_id,
               au.canonical_user_id       AS canonical_user_id,
               au.agent_id                AS agent_id,
               a.project_id::text         AS project_id,
               p.workspace_id::text       AS workspace_id,
               (w.cascade_tenant_admins)::text AS cascade_tenant_admins
        FROM agent_users au
        JOIN agents a
          ON a.agent_id = au.agent_id
        JOIN projects p
          ON p.project_id = a.project_id
         AND p.deleted_at IS NULL
        JOIN workspaces w
          ON w.workspace_id = p.workspace_id
         AND w.tenant_id    = p.tenant_id
         AND w.deleted_at IS NULL
        WHERE au.tenant_id = $1
          AND (
              $2 <% LOWER(au.canonical_user_id)
              OR $2 <% LOWER(COALESCE(au.display_name, ''))
          )
        ORDER BY GREATEST(
                     word_similarity($2, LOWER(au.canonical_user_id)),
                     word_similarity($2, LOWER(COALESCE(au.display_name, '')))
                 ) DESC,
                 au.canonical_user_id ASC
        LIMIT $3
    "#;
    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(q_lower)
        .bind(limit as i64)
        .fetch_all(pool)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let agent_user_id_text: String = row.try_get("agent_user_id")?;
        let agent_user_id = Uuid::parse_str(&agent_user_id_text)
            .map_err(|e| AgentumError::Config(format!("agent_users.agent_user_id: {e}")))?;
        let canonical_user_id: String = row.try_get("canonical_user_id")?;
        let agent_id: String = row.try_get("agent_id")?;
        let project_id_text: String = row.try_get("project_id")?;
        let project_id = Uuid::parse_str(&project_id_text)
            .map_err(|e| AgentumError::Config(format!("agents.project_id: {e}")))?;
        let workspace_id_text: String = row.try_get("workspace_id")?;
        let workspace_id = Uuid::parse_str(&workspace_id_text)
            .map_err(|e| AgentumError::Config(format!("projects.workspace_id: {e}")))?;
        let cascade_text: String = row
            .try_get::<String, _>("cascade_tenant_admins")
            .unwrap_or_else(|_| "false".to_string());
        let cascade_tenant_admins = parse_pg_bool_text(&cascade_text);
        out.push(AgentUserRow {
            agent_user_id,
            canonical_user_id,
            agent_id,
            project_id,
            workspace_id,
            cascade_tenant_admins,
        });
    }
    Ok(out)
}

async fn filter_agent_users(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: &str,
    rows: Vec<AgentUserRow>,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let resource = ResourceRef::Project {
            tenant_id: tenant_id.to_string(),
            workspace_id: row.workspace_id,
            project_id: row.project_id,
            cascade_tenant_admins: row.cascade_tenant_admins,
        };
        let actions = effective_actions_for_op(state, op, &resource).await?;
        if !actions.contains(&Action::ProjectUsersRead) {
            continue;
        }
        out.push(serde_json::json!({
            "agent_user_id": row.agent_user_id.to_string(),
            "canonical_user_id": row.canonical_user_id,
            "agent_id": row.agent_id,
            "project_id": row.project_id.to_string(),
            "workspace_id": row.workspace_id.to_string(),
        }));
    }
    Ok(out)
}

// ─── D4 — devices (DISTINCT join through agents → projects) ──────────────────

/// Query the `devices` table for trigram matches on `machine_hostname`,
/// then resolve a `(workspace_id, project_id)` deep-link pair via the
/// `agents.device_id → projects` join. A device may host agents in
/// multiple projects; we pick a deterministic single (MIN-by-uuid)
/// project so the search result row is unambiguous. Devices that have
/// no `agents` rows (pre-enrol or post-cleanup) still surface with
/// `workspace_id`/`project_id` both NULL.
///
/// Tenant scoping comes from `devices.tenant_id = $1`. Per-row
/// authorization is then applied in `filter_devices` via
/// [`Action::ProjectDevicesRead`] (matches the device-list handler at
/// `routes/device.rs:152-205`).
pub async fn query_devices(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    q_lower: &str,
    limit: u32,
) -> Result<Vec<DeviceHit>, AgentumError> {
    let sql = r#"
        SELECT d.device_id           AS device_id,
               d.machine_hostname    AS machine_hostname,
               wp.workspace_id       AS workspace_id,
               wp.project_id         AS project_id
        FROM devices d
        LEFT JOIN LATERAL (
            SELECT p.workspace_id::text AS workspace_id,
                   p.project_id::text   AS project_id
            FROM agents a
            JOIN projects p ON p.project_id = a.project_id
            WHERE a.device_id = d.device_id
              AND p.deleted_at IS NULL
            ORDER BY p.project_id::text ASC
            LIMIT 1
        ) AS wp ON TRUE
        WHERE d.tenant_id = $1
          AND $2 <% LOWER(d.machine_hostname)
        ORDER BY word_similarity($2, LOWER(d.machine_hostname)) DESC,
                 d.machine_hostname ASC
        LIMIT $3
    "#;
    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(q_lower)
        .bind(limit as i64)
        .fetch_all(pool)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let device_id: String = row.try_get("device_id")?;
        let machine_hostname: String = row.try_get("machine_hostname")?;
        // `workspace_id` / `project_id` are nullable from the LEFT JOIN
        // when the device has no `agents` row.
        let workspace_id_text: Option<String> = row.try_get("workspace_id").ok();
        let workspace_id = workspace_id_text
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());
        let project_id_text: Option<String> = row.try_get("project_id").ok();
        let project_id = project_id_text
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());
        out.push(DeviceHit {
            device_id,
            machine_hostname,
            workspace_id,
            project_id,
        });
    }
    Ok(out)
}

/// Filter device search hits to those the operator can navigate to.
/// Mirrors `routes/device.rs::check_device_workspace_visibility`:
/// Owner / SuperAdmin / TenantAdmin / TenantAuditor (and any operator
/// with `TenantAuditReadCrossWorkspace`) are unrestricted; everyone
/// else is scoped by `allowed_project_ids_for_devices`
/// (`Action::ProjectDevicesRead` on the project plane). A device whose
/// only hosting projects fall outside the operator's grants is dropped.
async fn filter_devices(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: &str,
    rows: Vec<DeviceHit>,
) -> Result<Vec<serde_json::Value>, ApiError> {
    // Agent-scoped keys resolve no device visibility from their creator's
    // grants (`allowed_project_ids_for_devices` reads `role_grants` by email
    // and short-circuits on the key's role): empty allowlist → no rows. Same
    // rule as `device::allowed_device_projects_for_op`.
    let allowed = if op.agent_scope.is_some() {
        Some(std::collections::HashSet::new())
    } else {
        crate::middleware::scope_access::allowed_project_ids_for_devices(
            &state.pool,
            &op.email,
            tenant_id,
            &op.role,
            op.platform_role,
        )
        .await
        .map_err(ApiError)?
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        // `None` → unrestricted (Owner / SuperAdmin / etc.); pass-through.
        // `Some(set)` → keep only rows whose resolved project_id is in
        //               the grant set. Devices with NULL project_id (no
        //               agents) are dropped for scoped operators since
        //               there is no project plane to authorize against.
        if let Some(set) = &allowed {
            let pid_text = match row.project_id {
                Some(u) => u.to_string(),
                None => continue,
            };
            if !set.contains(&pid_text) {
                continue;
            }
        }
        out.push(serde_json::json!({
            "device_id": row.device_id,
            "machine_hostname": row.machine_hostname,
            "workspace_id": row.workspace_id.map(|u| u.to_string()),
            "project_id": row.project_id.map(|u| u.to_string()),
        }));
    }
    Ok(out)
}

// ─── D4 — alert_rules (tenant-scoped; mirrors `list_rules` visibility) ──────

/// Query `alert_rules` for trigram matches on `name`. Scoped to the
/// operator's tenant only — mirrors `routes/alert_rules.rs::list_rules`
/// which gates on Viewer-role + tenant filter and applies no per-row
/// Cedar action. `rule_id` is TEXT (per
/// `migrations/120_alert_rules.sql:13`), not UUID. `workspace_id` and
/// `project_id` are nullable per migration
/// `133_alerts_workspace_project.sql` — tenant-wide rules carry NULL.
pub async fn query_alert_rules(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    q_lower: &str,
    limit: u32,
) -> Result<Vec<AlertRuleHit>, AgentumError> {
    let sql = r#"
        SELECT rule_id              AS rule_id,
               name                 AS name,
               workspace_id::text   AS workspace_id,
               project_id::text     AS project_id
        FROM alert_rules
        WHERE tenant_id = $1
          AND $2 <% LOWER(name)
        ORDER BY word_similarity($2, LOWER(name)) DESC, name ASC
        LIMIT $3
    "#;
    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(q_lower)
        .bind(limit as i64)
        .fetch_all(pool)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let rule_id: String = row.try_get("rule_id")?;
        let name: String = row.try_get("name")?;
        let workspace_id_text: Option<String> = row.try_get("workspace_id").ok();
        let workspace_id = workspace_id_text
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());
        let project_id_text: Option<String> = row.try_get("project_id").ok();
        let project_id = project_id_text
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());
        out.push(AlertRuleHit {
            rule_id,
            name,
            workspace_id,
            project_id,
        });
    }
    Ok(out)
}

/// Project the alert-rule hits into the response JSON. No per-row gate:
/// `list_rules` already exposes every rule in the operator's tenant to
/// any Viewer+, and the route-level `Action::TenantRead` enforces that.
fn filter_alert_rules(rows: Vec<AlertRuleHit>) -> Vec<serde_json::Value> {
    rows.into_iter()
        .map(|row| {
            serde_json::json!({
                "rule_id": row.rule_id,
                "name": row.name,
                "workspace_id": row.workspace_id.map(|u| u.to_string()),
                "project_id": row.project_id.map(|u| u.to_string()),
            })
        })
        .collect()
}

// ─── B.4 — audit_ids (ClickHouse exact-match + Postgres workspace fallback) ──

/// Look up a single audit event by `event_id`. Run only when the search
/// term parses as a UUID.
///
/// `workspace_id` resolution:
///   1. Read it directly from `audit_events.workspace_id` (WS-14).
///   2. If NULL (pre-WS-14 historical row), resolve via the Postgres
///      `projects` table from `project_id`.
///   3. If both fail, drop the row — we cannot deep-link without one.
async fn query_audit_id(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: &str,
    event_id: Uuid,
) -> Result<Vec<serde_json::Value>, ApiError> {
    // Existing direct-lookup method on the audit store. tenant_id is
    // validated server-side; we pass the operator's home tenant for the
    // cross-tenant guard. Hits ClickHouse with one `WHERE event_id = ?
    // AND tenant_id = ?` round trip.
    let event = state
        .audit_store
        .get_event_by_id(tenant_id, &event_id.to_string())
        .await
        .map_err(ApiError::from)?;
    let Some(event) = event else {
        return Ok(Vec::new());
    };

    // Tenant isolation defence-in-depth: get_event_by_id already filters,
    // but if the event row somehow surfaces with a different tenant, drop it.
    if event.tenant_id != tenant_id {
        return Ok(Vec::new());
    }

    // Resolve project_id + workspace_id. project_id is required for the
    // per-row permission check; workspace_id is required by the response
    // contract.
    let project_id_str = match event.project_id.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => return Ok(Vec::new()),
    };
    let project_id = match Uuid::parse_str(project_id_str) {
        Ok(u) => u,
        Err(_) => return Ok(Vec::new()),
    };

    // Try ClickHouse first; fall back to Postgres projects lookup.
    let workspace_id_str = match event.workspace_id.as_deref() {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => match lookup_workspace_id_for_project(&state.pool, tenant_id, project_id).await? {
            Some(s) => s,
            None => return Ok(Vec::new()),
        },
    };
    let workspace_id = match Uuid::parse_str(&workspace_id_str) {
        Ok(u) => u,
        Err(_) => return Ok(Vec::new()),
    };

    // Per-row permission gate.
    let cascade_tenant_admins =
        lookup_cascade_for_workspace(&state.pool, tenant_id, workspace_id).await?;
    let resource = ResourceRef::Project {
        tenant_id: tenant_id.to_string(),
        workspace_id,
        project_id,
        cascade_tenant_admins,
    };
    let actions = effective_actions_for_op(state, op, &resource).await?;
    if !actions.contains(&Action::ProjectAuditRead) {
        return Ok(Vec::new());
    }

    Ok(vec![serde_json::json!({
        "event_id": event.event_id.to_string(),
        "ts": event.ts,
        "agent_id": event.agent_id,
        "project_id": project_id.to_string(),
        "workspace_id": workspace_id.to_string(),
    })])
}

/// Resolve `project_id → workspace_id` against the Postgres `projects`
/// table (scoped to the caller's tenant). Used as the WS-14 fallback for
/// audit rows whose `workspace_id` column is NULL. Hard-deleted projects
/// (none today — only soft-delete) yield `None`, in which case the audit
/// row is filtered out (cannot deep-link).
async fn lookup_workspace_id_for_project(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    project_id: Uuid,
) -> Result<Option<String>, AgentumError> {
    let row = sqlx::query(
        r#"
        SELECT workspace_id::text AS workspace_id
        FROM projects
        WHERE project_id = $1::uuid
          AND tenant_id  = $2
        LIMIT 1
        "#,
    )
    .bind(project_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    match row {
        Some(r) => Ok(Some(r.try_get::<String, _>("workspace_id")?)),
        None => Ok(None),
    }
}

/// Cheap lookup of `workspaces.cascade_tenant_admins` for the audit
/// slice's per-row gate. Casts the BOOL to text at the SQL boundary so
/// the AnyPool can decode it (same trick as `query_workspaces`). Returns
/// `false` when the row is missing — fail-CLOSED matches the strict
/// default WS-11c uses for the cascade gate.
async fn lookup_cascade_for_workspace(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
) -> Result<bool, AgentumError> {
    let row = sqlx::query(
        r#"
        SELECT (cascade_tenant_admins)::text AS cascade
        FROM workspaces
        WHERE workspace_id = $1::uuid
          AND tenant_id    = $2
        LIMIT 1
        "#,
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        Some(r) => {
            let s: String = r.try_get("cascade").unwrap_or_else(|_| "false".to_string());
            parse_pg_bool_text(&s)
        }
        None => false,
    })
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_limit_unset_uses_default() {
        assert_eq!(clamp_limit(None), DEFAULT_LIMIT);
    }

    #[test]
    fn clamp_limit_zero_uses_default() {
        // Spec §verification #9 — limit=0 should fall back to the default.
        assert_eq!(clamp_limit(Some(0)), DEFAULT_LIMIT);
    }

    #[test]
    fn clamp_limit_caps_at_max() {
        assert_eq!(clamp_limit(Some(200)), MAX_LIMIT);
        assert_eq!(clamp_limit(Some(MAX_LIMIT)), MAX_LIMIT);
    }

    #[test]
    fn clamp_limit_passes_in_range() {
        assert_eq!(clamp_limit(Some(7)), 7);
        assert_eq!(clamp_limit(Some(1)), 1);
    }

    #[test]
    fn kind_mask_empty_means_all() {
        // D2 — "all" now includes the two new kinds (device + alert_rule).
        // Operators expect "search everything" to surface devices and
        // alert rules without opt-in.
        let m = KindMask::parse(None).expect("None is ok");
        assert!(
            m.workspace
                && m.project
                && m.agent
                && m.agent_user
                && m.audit_id
                && m.device
                && m.alert_rule
        );
        let m = KindMask::parse(Some("")).expect("empty is ok");
        assert!(
            m.workspace
                && m.project
                && m.agent
                && m.agent_user
                && m.audit_id
                && m.device
                && m.alert_rule
        );
        // Whitespace-only / comma-only should also fall back to all.
        let m = KindMask::parse(Some(" , , ")).expect("commas is ok");
        assert!(
            m.workspace
                && m.project
                && m.agent
                && m.agent_user
                && m.audit_id
                && m.device
                && m.alert_rule
        );
    }

    #[test]
    fn kind_mask_subset_only_lights_named() {
        let m = KindMask::parse(Some("workspace,project")).expect("ok");
        assert!(m.workspace);
        assert!(m.project);
        assert!(!m.agent);
        assert!(!m.agent_user);
        assert!(!m.audit_id);
        assert!(!m.device);
        assert!(!m.alert_rule);
    }

    #[test]
    fn kind_mask_parses_device_and_alert_rule() {
        // D2 — the two new tokens parse.
        let m = KindMask::parse(Some("device,alert_rule")).expect("ok");
        assert!(m.device);
        assert!(m.alert_rule);
        assert!(!m.workspace);
        assert!(!m.project);
        assert!(!m.agent);
        assert!(!m.agent_user);
        assert!(!m.audit_id);
    }

    #[test]
    fn kind_mask_rejects_unknown() {
        let err = KindMask::parse(Some("workspace,foo")).expect_err("foo is not a kind");
        let msg = err.to_string();
        assert!(msg.contains("unknown kind"), "msg: {msg}");
    }

    #[test]
    fn kind_mask_trims_whitespace() {
        let m = KindMask::parse(Some(" workspace , agent ")).expect("ok");
        assert!(m.workspace);
        assert!(m.agent);
        assert!(!m.project);
    }

    #[test]
    fn search_params_default_is_empty() {
        let p = SearchParams::default();
        assert_eq!(p.q, "");
        assert!(p.kind.is_none());
        assert!(p.limit.is_none());
    }

    /// Non-UUID strings short-circuit the audit slice. Spec §verification #3.
    #[test]
    fn non_uuid_q_skips_audit() {
        assert!(Uuid::parse_str("acme").is_err());
        assert!(Uuid::parse_str("not-a-uuid").is_err());
    }

    /// UUID strings parse and so will trigger the audit lookup branch.
    #[test]
    fn uuid_q_triggers_audit() {
        let id = Uuid::new_v4().to_string();
        assert!(Uuid::parse_str(&id).is_ok());
    }
}

/// Agent-scoped API keys (stored with their creator's email) must not see
/// the creator's workspaces / projects / devices through search; unscoped
/// keys behave exactly as before.
#[cfg(test)]
mod agent_scoped_key_search_tests {
    use super::*;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip};

    fn params(q: &str) -> SearchParams {
        SearchParams {
            q: q.to_string(),
            kind: None,
            limit: None,
        }
    }

    #[tokio::test]
    async fn search_refuses_agent_scoped_key_of_powerful_creator() {
        let Some(state) = state_or_skip("search_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;

        let r = search(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Query(params("secsweep")),
        )
        .await;
        assert!(
            matches!(r, Err(ApiError(AgentumError::PermissionDenied(_)))),
            "scoped key searched: {r:?}"
        );

        // Unscoped creator key: unchanged — finds the workspace and both
        // projects.
        let Json(body) = search(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            Query(params("secsweep")),
        )
        .await
        .expect("unscoped owner key searches as before");
        let results = &body["results"];
        let ids = |slice: &str, field: &str| -> Vec<String> {
            results[slice]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v[field].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        assert!(
            ids("workspaces", "workspace_id").contains(&fx.workspace_id.to_string()),
            "{body}"
        );
        let projects = ids("projects", "project_id");
        assert!(
            projects.contains(&fx.agent_project_id.to_string()),
            "{body}"
        );
        assert!(
            projects.contains(&fx.endpoint_project_id.to_string()),
            "{body}"
        );
    }

    /// The per-row filters themselves (not just the entry guard) resolve a
    /// scoped key's actions through the confined resolver: even its OWN
    /// project is dropped (`ProjectRead` is not an agent-runtime action), as
    /// are the workspace and the device.
    #[tokio::test]
    async fn search_row_filters_confine_agent_scoped_key() {
        let Some(state) = state_or_skip("search_rows_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;
        let tenant = fx.tenant_id.as_str();

        let ws_rows = query_workspaces(&state.pool, tenant, "secsweep", 20)
            .await
            .expect("query workspaces");
        let pj_rows = query_projects_and_agents(&state.pool, tenant, "secsweep", 20)
            .await
            .expect("query projects");
        let dev_rows = query_devices(&state.pool, tenant, "secsweep", 20)
            .await
            .expect("query devices");
        assert!(!ws_rows.is_empty() && !pj_rows.is_empty() && !dev_rows.is_empty());

        let scoped = fx.scoped_op();
        assert!(filter_workspaces(&state, &scoped, tenant, ws_rows.clone())
            .await
            .expect("filter ws")
            .is_empty());
        let (projects, agents) =
            filter_projects_and_agents(&state, &scoped, tenant, pj_rows.clone())
                .await
                .expect("filter projects");
        assert!(
            projects.is_empty() && agents.is_empty(),
            "{projects:?} {agents:?}"
        );
        assert!(filter_devices(&state, &scoped, tenant, dev_rows.clone())
            .await
            .expect("filter devices")
            .is_empty());

        let unscoped = fx.unscoped_op();
        assert_eq!(
            filter_workspaces(&state, &unscoped, tenant, ws_rows)
                .await
                .expect("filter ws")
                .len(),
            1
        );
        let (projects, _) = filter_projects_and_agents(&state, &unscoped, tenant, pj_rows)
            .await
            .expect("filter projects");
        assert_eq!(projects.len(), 2, "{projects:?}");
        assert_eq!(
            filter_devices(&state, &unscoped, tenant, dev_rows)
                .await
                .expect("filter devices")
                .len(),
            1
        );
    }
}
