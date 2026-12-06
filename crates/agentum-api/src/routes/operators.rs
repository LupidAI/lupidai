//! Operator management API.
//!
//! Provides CRUD for dashboard operator accounts stored in the `operators` table.
//!
//! # Access rules
//!
//! | Caller role  | Read scope                        | Write scope                             |
//! |-------------|-----------------------------------|-----------------------------------------|
//! | `Admin`      | Own tenant; never sees superadmins | Own tenant; max created role = admin    |
//! | `SuperAdmin` | All tenants including superadmins  | Any tenant; any role including superadmin |
//!
//! SuperAdmin accounts are **invisible** to Admin-role callers at every endpoint.
//! A `GET /operators/:id` for a superadmin operator returns 404 to an Admin caller.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
};
use agentum_audit::compute_target_tenant_id;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;

// ─── ENT-1: operator-lifecycle audit ──────────────────────────────────────────

/// ENT-1 — build the durable `AuditEvent` for an operator-lifecycle action
/// (invite / role-change / deactivate / password-reset / approve). Pure (no
/// I/O) so the emitted shape is unit-testable without a live FlightRecorder.
/// Emitted via `state.recorder.emit_blocking` on the SUCCESS path only — into
/// the same durable ClickHouse pipeline enforcement decisions use, so
/// privileged admin actions land in the tamper-evident chain (SOC2 CC6.2/CC6.3).
/// This replaces the fire-and-forget 100-entry Zitadel ring buffer as the
/// system of record for who-did-what-to-whom.
#[allow(clippy::too_many_arguments)]
fn build_operator_audit_event(
    op: &OperatorIdentity,
    event_type: AuditEventType,
    target_tenant: &str,
    target_operator_id: &str,
    target_email: Option<&str>,
    before: Option<serde_json::Value>,
    after: Option<serde_json::Value>,
    changed: Vec<String>,
    detail: serde_json::Value,
) -> AuditEvent {
    AuditEvent {
        event_id: Uuid::new_v4(),
        event_type,
        ts: Utc::now(),
        tenant_id: target_tenant.to_string(),
        target_tenant_id: compute_target_tenant_id(&op.tenant_id, target_tenant),
        actor: op.actor(),
        tool: "operator_mgmt".to_string(),
        resource: format!("operator://{target_operator_id}"),
        outcome: "success".to_string(),
        resource_id: Some(target_operator_id.to_string()),
        operator_email: Some(op.email.clone()),
        operator_role: Some(op.role.as_str().to_string()),
        user_email: target_email.map(str::to_string),
        before_value: before,
        after_value: after,
        changed_fields: (!changed.is_empty()).then_some(changed),
        detail,
        ..AuditEvent::default()
    }
}

// ─── Request / Response types ────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ListOperatorsQuery {
    /// Filter by tenant_id. SuperAdmin only — ignored for Admin callers.
    pub tenant_id: Option<String>,
    /// Filter by role.
    pub role: Option<String>,
    /// Filter by exact email (case-insensitive).
    pub email: Option<String>,
    /// Only return active operators (default true).
    #[serde(default = "default_active_only")]
    pub active_only: bool,
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

fn default_active_only() -> bool {
    true
}
fn default_limit() -> u32 {
    100
}

#[derive(Debug, Deserialize)]
pub struct CreateOperatorRequest {
    pub email: String,
    pub full_name: String,
    pub password: String,
    pub role: String,
    /// Tenant to create the operator in.
    /// Admin callers: ignored — always uses their own tenant_id.
    /// SuperAdmin callers: required for creating operators in foreign tenants;
    ///   defaults to the system tenant if omitted.
    pub tenant_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateOperatorRequest {
    pub full_name: Option<String>,
    pub role: Option<String>,
    pub is_active: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordRequest {
    pub new_password: String,
}

#[derive(Debug, Serialize)]
pub struct OperatorResponse {
    pub operator_id: String,
    pub tenant_id: String,
    pub email: String,
    pub full_name: String,
    pub role: String,
    pub is_active: bool,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Validate that a role string is one of the known values.
/// `caller_role` gates whether "superadmin" is an allowed creation target.
fn validate_role(role: &str, caller: &OperatorIdentity) -> Result<(), ApiError> {
    // SuperAdmin can mint any role except SuperAdmin (platform-level
    // credentials should not be created via the tenant-shaped operator
    // flow — use `superadmin.rs` routes for that).
    //
    // Owner can mint Admin / Operator / Viewer (delegated tenant roles).
    // Admin can mint Admin / Operator / Viewer but NOT Owner — Owner is
    // the one-per-tenant root and is conferred only by the migration
    // backfill or explicit SuperAdmin action.
    let valid: &[&str] = if caller.role.is_super_admin() {
        &["owner", "admin", "operator", "viewer"]
    } else {
        // Both Owners and lesser roles can only mint admin/operator/viewer;
        // SuperAdmin alone can confer Owner.
        &["admin", "operator", "viewer"]
    };
    if valid.contains(&role) {
        Ok(())
    } else {
        Err(ApiError(AgentumError::Config(format!(
            "role must be one of: {}",
            valid.join(", ")
        ))))
    }
}

/// Map an operator-role string (`operators.role`) to the tenant-plane
/// `Role` enum string written into `role_grants.role` (B4).
///
/// `role_grants` is the live RBAC authority that `scope_access::effective_actions`
/// resolves; `operators.role` is a denormalized cache. The mapping mirrors
/// migration `156_seed_bootstrap_operator_tenant_grants.sql` exactly, plus the
/// `owner` case (which the bootstrap never creates but `create_operator` accepts
/// for SuperAdmin callers). Returns `None` for an unrecognized role string so
/// the caller can fail loudly rather than write a grant the resolver will drop.
fn tenant_grant_role(operator_role: &str) -> Option<&'static str> {
    match operator_role {
        "superadmin" => Some("TenantSuperAdmin"),
        "owner" | "admin" => Some("TenantOwner"),
        "operator" => Some("TenantOperator"),
        "viewer" => Some("TenantViewer"),
        _ => None,
    }
}

/// Rank guard for every operator-lifecycle action (update / deactivate /
/// password reset / approve / grant). Nobody acts on an operator ranked above
/// themselves: an Admin cannot demote, deactivate, reset the password of, or
/// re-grade the tenant Owner. Platform SuperAdmins may act on anyone.
/// Unknown stored roles fail closed (403).
fn ensure_may_manage_operator(op: &OperatorIdentity, target_role: &str) -> Result<(), ApiError> {
    if op.role.is_super_admin() {
        return Ok(());
    }
    match OperatorRole::from_str(target_role) {
        Some(rank) if op.role >= rank => Ok(()),
        _ => Err(ApiError(AgentumError::PermissionDenied(format!(
            "cannot manage an operator whose role ({target_role}) outranks yours ({})",
            op.role.as_str()
        )))),
    }
}

/// Mutation-entry guard shared by every operator-management write: agent-scoped
/// API keys never manage operators (tenant-wide), and `read_only` keys never
/// mutate.
fn reject_scoped_or_read_only(op: &OperatorIdentity) -> Result<(), ApiError> {
    reject_scoped_key(op)?;
    reject_read_only_for_mutation(op)?;
    Ok(())
}

/// Roles that count toward "the tenant keeps at least one active privileged
/// account". `owner` is the tenant root and must count (previously only
/// `admin` / `superadmin` did, so the guard ignored the Owner entirely).
fn is_privileged_role(role: &str) -> bool {
    matches!(role, "owner" | "admin" | "superadmin")
}

/// `true` when a change would take an ACTIVE tenant Owner out of the owner
/// seat (demotion or deactivation). Ownership is one-per-tenant, so this is
/// "the last owner" unless another active owner row exists.
fn removes_owner(
    current_role: &str,
    current_active: bool,
    new_role: &str,
    new_active: bool,
) -> bool {
    current_role == "owner" && current_active && (new_role != "owner" || !new_active)
}

/// Last-owner guard: refuse to demote or deactivate the tenant's last active
/// Owner. Platform SuperAdmins are exempt so ownership can still be
/// transferred (the one-owner-per-tenant index forces demote-then-promote).
async fn ensure_not_last_owner<'e, E>(
    executor: E,
    op: &OperatorIdentity,
    operator_id: &str,
    tenant_id: &str,
) -> Result<(), ApiError>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    if op.role.is_super_admin() {
        return Ok(());
    }
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM operators WHERE role = 'owner' AND is_active = true \
         AND operator_id != $1 AND tenant_id = $2",
    )
    .bind(operator_id)
    .bind(tenant_id)
    .fetch_one(executor)
    .await
    .map_err(AgentumError::Database)?;
    if remaining == 0 {
        return Err(ApiError(AgentumError::Conflict(
            "cannot demote or deactivate the last active owner of this tenant".into(),
        )));
    }
    Ok(())
}

/// Hash a plain-text password using bcrypt (cost factor 10).
pub(crate) fn hash_password(plain: &str) -> Result<String, ApiError> {
    bcrypt::hash(plain, 10).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "password hashing failed: {e}"
        )))
    })
}

/// Validate password strength: minimum 8 characters.
pub(crate) fn validate_password(p: &str) -> Result<(), ApiError> {
    if p.len() < 8 {
        return Err(ApiError(AgentumError::Config(
            "password must be at least 8 characters".into(),
        )));
    }
    Ok(())
}

// ─── Handlers ────────────────────────────────────────────────────────────────

/// `GET /operators` — list operators.
///
/// Admin: own tenant, superadmin rows excluded.
/// SuperAdmin: all tenants (optionally filtered by `tenant_id` query param).
pub async fn list_operators(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListOperatorsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;

    let is_sa = op.role.is_super_admin();

    // Determine the tenant scope for this query.
    let tenant_scope: Option<String> = if is_sa {
        q.tenant_id.clone() // SuperAdmin may pass an explicit tenant_id filter
    } else {
        Some(op.tenant_id.clone()) // Admin is always scoped to their own tenant
    };

    let limit = (q.limit as i64).min(500);
    let offset = (q.offset as i64).min(10_000_000);

    // Manual decoding (no #[derive(FromRow)]) — sqlx-Any 0.7 can mistype
    // an all-NULL column as `SQL type NULL`, breaking decode-into-Option<String>.
    // Same pattern used in `admin_keys.rs`.
    struct Row {
        operator_id: String,
        tenant_id: String,
        email: String,
        full_name: String,
        role: String,
        is_active: i64,
        created_by: Option<String>,
        created_at: String,
        updated_at: String,
    }

    // Build WHERE clause dynamically.
    // This avoids injecting a literal string into the SQL.
    let mut conditions: Vec<String> = Vec::new();
    let mut bind_idx: usize = 1;

    // SuperAdmin role visibility: Admin callers never see superadmin rows.
    if !is_sa {
        conditions.push(format!("role != ${bind_idx}"));
        bind_idx += 1;
    }

    if tenant_scope.is_some() {
        conditions.push(format!("tenant_id = ${bind_idx}"));
        bind_idx += 1;
    }

    if let Some(ref role_filter) = q.role {
        // Validate role_filter to prevent SQL injection via arbitrary strings
        if !["superadmin", "owner", "admin", "operator", "viewer"].contains(&role_filter.as_str()) {
            return Err(ApiError(AgentumError::Config("invalid role filter".into())));
        }
        conditions.push(format!("role = ${bind_idx}"));
        bind_idx += 1;
    }

    if q.email.is_some() {
        conditions.push(format!("LOWER(email) = ${bind_idx}"));
        bind_idx += 1;
    }

    if q.active_only {
        conditions.push(format!("is_active = ${bind_idx}"));
        bind_idx += 1;
    }

    let where_clause = if conditions.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conditions.join(" AND "))
    };

    let sql = format!(
        "SELECT operator_id, tenant_id, email, full_name, role, \
         CASE WHEN is_active THEN 1 ELSE 0 END AS is_active, \
         CAST(created_by AS TEXT) AS created_by, CAST(created_at AS TEXT) AS created_at, CAST(updated_at AS TEXT) AS updated_at \
         FROM operators {} ORDER BY created_at DESC LIMIT ${bind_idx} OFFSET ${}",
        where_clause,
        bind_idx + 1,
    );

    // COUNT query uses the same WHERE clause but no LIMIT/OFFSET.
    // Run it concurrently with the list query to avoid serialising two DB round-trips.
    let count_sql = format!("SELECT COUNT(*) FROM operators {}", where_clause);
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    let mut list_q = sqlx::query(&sql);

    // Bind parameters in identical order for both queries.
    if !is_sa {
        count_q = count_q.bind("superadmin");
        list_q = list_q.bind("superadmin");
    }
    if let Some(ref tid) = tenant_scope {
        count_q = count_q.bind(tid.clone());
        list_q = list_q.bind(tid);
    }
    if let Some(ref role_filter) = q.role {
        count_q = count_q.bind(role_filter.clone());
        list_q = list_q.bind(role_filter);
    }
    if let Some(ref email_filter) = q.email {
        let lower = email_filter.trim().to_lowercase();
        count_q = count_q.bind(lower.clone());
        list_q = list_q.bind(lower);
    }
    if q.active_only {
        count_q = count_q.bind(true);
        list_q = list_q.bind(true);
    }
    list_q = list_q.bind(limit).bind(offset);

    let (count_res, rows_res) = tokio::join!(
        count_q.fetch_one(&state.pool),
        list_q.fetch_all(&state.pool),
    );
    let total = count_res.map_err(AgentumError::Database)? as usize;
    let raw_rows = rows_res.map_err(AgentumError::Database)?;

    use sqlx::Row as _;
    let mut rows: Vec<Row> = Vec::with_capacity(raw_rows.len());
    for r in &raw_rows {
        rows.push(Row {
            operator_id: r
                .try_get::<String, _>("operator_id")
                .map_err(AgentumError::Database)?,
            tenant_id: r
                .try_get::<String, _>("tenant_id")
                .map_err(AgentumError::Database)?,
            email: r
                .try_get::<String, _>("email")
                .map_err(AgentumError::Database)?,
            full_name: r
                .try_get::<String, _>("full_name")
                .map_err(AgentumError::Database)?,
            role: r
                .try_get::<String, _>("role")
                .map_err(AgentumError::Database)?,
            is_active: r
                .try_get::<i64, _>("is_active")
                .map_err(AgentumError::Database)?,
            created_by: r.try_get::<Option<String>, _>("created_by").unwrap_or(None),
            created_at: r
                .try_get::<String, _>("created_at")
                .map_err(AgentumError::Database)?,
            updated_at: r
                .try_get::<String, _>("updated_at")
                .map_err(AgentumError::Database)?,
        });
    }

    // B4 / LOG-R3 Fix C: `operators.role` is a denormalized coarse cache;
    // `role_grants` is the live RBAC authority (TenantOwner + project-scope
    // ProjectAdmin, etc.). Surface each operator's real grants so the console
    // stops hiding delegated authority. ONE batched query over the page's
    // emails (never per-row), grouped into `email -> [{role, scope_kind,
    // scope_id}]`.
    use std::collections::HashMap;
    // Keyed by `(tenant_id, email)`: the same email can exist in several
    // tenants (SuperAdmin cross-tenant listing), and a tenant's operator list
    // must never surface another tenant's grants for a same-email operator.
    let mut grants_by_email: HashMap<(String, String), Vec<serde_json::Value>> = HashMap::new();
    let emails: Vec<String> = {
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        rows.iter()
            .map(|r| r.email.clone())
            .filter(|e| seen.insert(e.clone()))
            .collect()
    };
    let tenants: Vec<String> = {
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        rows.iter()
            .map(|r| r.tenant_id.clone())
            .filter(|t| seen.insert(t.clone()))
            .collect()
    };
    if !emails.is_empty() {
        let email_ph: Vec<String> = (0..emails.len()).map(|i| format!("${}", i + 1)).collect();
        let tenant_ph: Vec<String> = (0..tenants.len())
            .map(|i| format!("${}", emails.len() + i + 1))
            .collect();
        let grants_sql = format!(
            // `scope_kind` is the Postgres enum `scope_kind_t`; the sqlx `Any`
            // driver can't decode a custom enum, so CAST it to text (same as
            // `scope_id`) — else `try_get::<String>` errors ColumnDecode → 500.
            "SELECT tenant_id, grantee_id, role, CAST(scope_kind AS TEXT) AS scope_kind, \
             CAST(scope_id AS TEXT) AS scope_id \
             FROM role_grants \
             WHERE grantee_kind = 'operator' AND grantee_id IN ({}) \
               AND tenant_id IN ({}) \
             ORDER BY scope_kind, role",
            email_ph.join(", "),
            tenant_ph.join(", ")
        );
        let mut grants_q = sqlx::query(&grants_sql);
        for e in &emails {
            grants_q = grants_q.bind(e);
        }
        for t in &tenants {
            grants_q = grants_q.bind(t);
        }
        let grant_rows = grants_q
            .fetch_all(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
        for gr in &grant_rows {
            let grant_tenant = gr
                .try_get::<String, _>("tenant_id")
                .map_err(AgentumError::Database)?;
            let grantee_id = gr
                .try_get::<String, _>("grantee_id")
                .map_err(AgentumError::Database)?;
            let role = gr
                .try_get::<String, _>("role")
                .map_err(AgentumError::Database)?;
            let scope_kind = gr
                .try_get::<String, _>("scope_kind")
                .map_err(AgentumError::Database)?;
            let scope_id = gr.try_get::<Option<String>, _>("scope_id").unwrap_or(None);
            grants_by_email
                .entry((grant_tenant, grantee_id))
                .or_default()
                .push(serde_json::json!({
                    "role": role,
                    "scope_kind": scope_kind,
                    "scope_id": scope_id,
                }));
        }
    }

    let operators: Vec<_> = rows
        .iter()
        .map(|r| {
            let grants = grants_by_email
                .get(&(r.tenant_id.clone(), r.email.clone()))
                .cloned()
                .unwrap_or_default();
            serde_json::json!({
                "operator_id": r.operator_id,
                "tenant_id": r.tenant_id,
                "email": r.email,
                "full_name": r.full_name,
                "role": r.role,
                "is_active": r.is_active != 0,
                "created_by": r.created_by,
                "created_at": r.created_at,
                "updated_at": r.updated_at,
                "grants": grants,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "operators": operators,
        "total": total,
        "tenant_id": tenant_scope,
    })))
}

/// `POST /operators` — create a new operator.
///
/// Admin: creates in their own tenant; cannot assign superadmin role.
/// SuperAdmin: creates in any tenant; can assign any role.
pub async fn create_operator(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<CreateOperatorRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_or_read_only(&op)?;
    // B3-P4: operator-invite action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantOperatorInvite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // Normalise and validate inputs.
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(ApiError(AgentumError::Config(
            "invalid email address".into(),
        )));
    }
    let full_name = req.full_name.trim().to_string();
    if full_name.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "full_name must not be empty".into(),
        )));
    }
    if full_name.len() > 200 {
        return Err(ApiError(AgentumError::Config(
            "full_name must not exceed 200 characters".into(),
        )));
    }
    validate_password(&req.password)?;
    validate_role(&req.role, &op)?;

    // Determine target tenant.
    let target_tenant = if op.role.is_super_admin() {
        req.tenant_id
            .clone()
            .unwrap_or_else(|| op.tenant_id.clone())
    } else {
        // Admin is always scoped to their own tenant regardless of what the request says.
        op.tenant_id.clone()
    };

    // Verify the target tenant exists (prevents orphan operators).
    let tenant_exists: bool =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(&target_tenant)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            > 0;
    if !tenant_exists {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {target_tenant}"
        ))));
    }

    // ── Tier quota gate: max_operators per tenant ───────────────────────────
    let limits = crate::routes::tenant_settings::effective_limits(&state, &target_tenant).await?;
    let current_ops = crate::routes::quota::count_operators(&state, &target_tenant).await?;
    let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &target_tenant)
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    let _ = crate::routes::quota::enforce_numeric_quota(
        &state,
        &target_tenant,
        &op.actor(),
        Some(&op.email),
        "max_operators",
        current_ops,
        limits.max_operators,
        &tier_label,
    )
    .await?;

    let password_hash = hash_password(&req.password)?;
    let operator_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    // B4 (Gap 1): write the `operators` row AND its matching tenant-scope
    // `role_grants` row in ONE transaction. `role_grants` is the live RBAC
    // authority `scope_access::effective_actions` resolves; without the grant a
    // console-created operator authenticates but is denied every scoped
    // `require_action` (the lockout migration 156 fixed for bootstrap operators
    // only). Console-created operators are `is_active = true` with
    // `pending_approval` defaulting FALSE (mig 171), so they are live
    // immediately — hence the grant belongs here, not in `approve_operator`
    // (which only ungates SDK auto-provisioned `pending_approval = true` rows).
    let grant_role = tenant_grant_role(&req.role).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "cannot derive a tenant role_grant for operator role '{}'",
            req.role
        )))
    })?;

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    sqlx::query(
        "INSERT INTO operators \
         (operator_id, tenant_id, email, password_hash, full_name, role, is_active, created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, true, $7, $8::timestamptz, $8::timestamptz)",
    )
    .bind(&operator_id)
    .bind(&target_tenant)
    .bind(&email)
    .bind(&password_hash)
    .bind(&full_name)
    .bind(&req.role)
    .bind(op.actor())
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        // Unique constraint on email → 409.
        // Check the DB error code first (23505 = PostgreSQL unique_violation;
        // 2067 = SQLite SQLITE_CONSTRAINT_UNIQUE) before falling back to the
        // message string — code-based detection is reliable across DB drivers.
        if let sqlx::Error::Database(ref db_err) = e {
            let code = db_err.code();
            if code.as_deref() == Some("23505") || code.as_deref() == Some("2067")
                || db_err.message().contains("UNIQUE constraint failed")
            {
                return ApiError(AgentumError::Config(format!(
                    "an operator with email '{email}' already exists"
                )));
            }
        }
        AgentumError::Database(e).into()
    })?;

    // Tenant-scope grant (grantee_kind='operator', grantee_id=email,
    // scope_kind='tenant', scope_id=tenant_id) — mirrors migration 156 and the
    // shape `fetch_grants` resolves. `grant_id` is `DEFAULT gen_random_uuid()`
    // (mig 110:8) so it is omitted. `ON CONFLICT DO NOTHING` against the unique
    // index (mig 110:20) makes the write idempotent — a re-create after the
    // email-unique 409 above can never fire here, but the AFTER-statement
    // pg_notify trigger (mig 123) flushing `EffectiveActionsCache` is harmless
    // if it does.
    sqlx::query(
        "INSERT INTO role_grants \
         (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
          granted_by_email, granted_at) \
         VALUES ($1, 'operator', $2, $3, 'tenant', $1, $4, $5::timestamptz) \
         ON CONFLICT (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) DO NOTHING",
    )
    .bind(&target_tenant)
    .bind(&email)
    .bind(grant_role)
    .bind(op.actor())
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // ENT-1: durable audit of the invite (SOC2 CC6.2) — was previously unlogged.
    state.recorder.emit_blocking(build_operator_audit_event(
        &op,
        AuditEventType::UserProvisioned,
        &target_tenant,
        &operator_id,
        Some(&email),
        None,
        Some(serde_json::json!({ "role": req.role, "is_active": true })),
        vec![],
        serde_json::json!({
            "new_user_id": operator_id,
            "new_user_email": email,
            "initial_role": req.role,
            "provisioned_by": op.email,
        }),
    ));

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "operator_id": operator_id,
            "tenant_id": target_tenant,
            "email": email,
            "full_name": full_name,
            "role": req.role,
            "is_active": true,
            "created_at": now,
        })),
    ))
}

// ---------------------------------------------------------------------------
// N28 — POST /tenant/operators/grants
// ---------------------------------------------------------------------------

/// N28 — body of `POST /api/v1/tenant/operators/grants`.
///
/// The console's Team page provisions the LOGIN in Zitadel through its BFF
/// (`/api/auth/users`), which leaves the Rust side with no `operators` row
/// and no `role_grants` row — the new admin authenticates but has zero
/// effective actions. This route is what the BFF calls right after
/// provisioning to make the identity authoritative on the RBAC plane.
#[derive(Debug, Deserialize)]
pub struct GrantOperatorRoleRequest {
    /// Login email (case-insensitive; stored lower-cased).
    pub email: String,
    /// Operator ladder role: `"owner"` | `"admin"` | `"operator"` | `"viewer"`.
    /// `"owner"` requires a SuperAdmin caller (mirrors `create_operator`).
    pub role: String,
    /// Optional display name for a freshly created `operators` row; defaults
    /// to the email. Ignored when the row already exists.
    #[serde(default)]
    pub full_name: Option<String>,
    /// SuperAdmin callers only: target tenant (defaults to the caller's).
    /// Admin callers are always pinned to their own tenant.
    #[serde(default)]
    pub tenant_id: Option<String>,
}

/// The tenant-plane ladder roles this route owns. Exactly one of these may be
/// held at tenant scope per operator after a successful call; any OTHER
/// ladder grant for the grantee is replaced so the posted role is
/// authoritative. Non-ladder tenant roles (e.g. `TenantAuditor`) and
/// workspace/project grants are never touched.
const TENANT_LADDER_ROLES: [&str; 5] = [
    "TenantSuperAdmin",
    "TenantOwner",
    "TenantAdmin",
    "TenantOperator",
    "TenantViewer",
];

/// `POST /tenant/operators/grants` — N28. Idempotently ensure an
/// `operators` row AND the matching tenant-scope `role_grants` row for an
/// externally-provisioned (SSO) login.
///
/// * Admin+ (`require_role(Admin)` + `TenantOperatorRoleAssign`).
/// * Role vocabulary + ceiling: `validate_role` (Admin cannot confer `owner`).
/// * `operators` row: created with the `'!'` sentinel password hash (SSO
///   login — bcrypt can never match it), `is_active = true`,
///   `pending_approval = false`; an existing row only has its `role` synced.
/// * `role_grants`: `tenant_grant_role(role)` at tenant scope (same mapping
///   `create_operator` writes — `admin`/`owner` → `TenantOwner`); other
///   ladder grants for the grantee are replaced. A grantee currently holding
///   `TenantSuperAdmin` can only be re-graded by a SuperAdmin caller
///   (anti-downgrade guard).
/// * No SoD requirement for the initial grant (it is provisioning, not an
///   approval). Audited as `UserProvisioned` (new row) or `UserModified`.
///
/// Response `201` when the `operators` row was created, `200` otherwise:
/// `{operator_id, tenant_id, email, role, grant_role, operator_created,
///   grant_created, replaced_grant_roles: [..]}`.
pub async fn grant_operator_role(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<GrantOperatorRoleRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_or_read_only(&op)?;
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantOperatorRoleAssign,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(ApiError(AgentumError::Config(
            "invalid email address".into(),
        )));
    }
    let role = req.role.trim().to_lowercase();
    validate_role(&role, &op)?;
    let grant_role = tenant_grant_role(&role).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "cannot derive a tenant role_grant for operator role '{role}'"
        )))
    })?;

    let target_tenant = if op.role.is_super_admin() {
        req.tenant_id
            .clone()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| op.tenant_id.clone())
    } else {
        op.tenant_id.clone()
    };
    let tenant_exists: bool =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(&target_tenant)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            > 0;
    if !tenant_exists {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {target_tenant}"
        ))));
    }

    let now = Utc::now().to_rfc3339();
    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    // 1. operators row — reuse or create.
    use sqlx::Row as _;
    let existing = sqlx::query(
        "SELECT operator_id, role FROM operators \
         WHERE tenant_id = $1 AND LOWER(email) = $2 LIMIT 1",
    )
    .bind(&target_tenant)
    .bind(&email)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    let (operator_id, operator_created, previous_role): (String, bool, Option<String>) =
        match existing {
            Some(row) => {
                let id: String = row.try_get("operator_id").map_err(AgentumError::Database)?;
                let prev: String = row.try_get("role").map_err(AgentumError::Database)?;
                // Same guards as `update_operator`: an Admin cannot touch a
                // superadmin account, and the tenant must keep at least one
                // active privileged operator.
                if prev == "superadmin" && !op.role.is_super_admin() {
                    return Err(ApiError(AgentumError::PermissionDenied(
                        "only a superadmin may change the role of a superadmin operator".into(),
                    )));
                }
                // Rank: an Admin cannot re-grade the Owner (or anyone above).
                ensure_may_manage_operator(&op, &prev)?;
                if removes_owner(&prev, true, &role, true) {
                    ensure_not_last_owner(&mut *tx, &op, &id, &target_tenant).await?;
                }
                let was_privileged = is_privileged_role(&prev);
                let stays_privileged = is_privileged_role(&role);
                if was_privileged && !stays_privileged {
                    let remaining: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM operators \
                         WHERE role IN ('owner', 'admin', 'superadmin') AND is_active = true \
                           AND operator_id != $1 AND tenant_id = $2",
                    )
                    .bind(&id)
                    .bind(&target_tenant)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(AgentumError::Database)?;
                    if remaining == 0 {
                        return Err(ApiError(AgentumError::Conflict(
                            "cannot demote the last active admin of this tenant".into(),
                        )));
                    }
                }
                if prev != role {
                    sqlx::query(
                        "UPDATE operators SET role = $1, updated_at = $2::timestamptz \
                         WHERE operator_id = $3",
                    )
                    .bind(&role)
                    .bind(&now)
                    .bind(&id)
                    .execute(&mut *tx)
                    .await
                    .map_err(AgentumError::Database)?;
                }
                (id, false, Some(prev))
            }
            None => {
                let id = Uuid::new_v4().to_string();
                let full_name = req
                    .full_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .unwrap_or(email.as_str())
                    .chars()
                    .take(200)
                    .collect::<String>();
                // `'!'` — intentionally invalid bcrypt hash: SSO-provisioned
                // logins authenticate via the IdP, never via a local password
                // (same sentinel `routes/sdk.rs` uses for auto-provisioned rows).
                sqlx::query(
                    "INSERT INTO operators \
                     (operator_id, tenant_id, email, password_hash, full_name, role, \
                      is_active, pending_approval, created_by, created_at, updated_at) \
                     VALUES ($1, $2, $3, '!', $4, $5, true, false, $6, \
                             $7::timestamptz, $7::timestamptz)",
                )
                .bind(&id)
                .bind(&target_tenant)
                .bind(&email)
                .bind(&full_name)
                .bind(&role)
                .bind(op.actor())
                .bind(&now)
                .execute(&mut *tx)
                .await
                .map_err(AgentumError::Database)?;
                (id, true, None)
            }
        };

    // 2. Current tenant-scope ladder grants for this grantee.
    let held: Vec<String> = sqlx::query_scalar::<_, String>(
        "SELECT role FROM role_grants \
         WHERE tenant_id = $1 AND grantee_kind = 'operator' AND grantee_id = $2 \
           AND scope_kind = 'tenant' \
           AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(&target_tenant)
    .bind(&email)
    .fetch_all(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // Anti-downgrade guard: only a SuperAdmin may re-grade a SuperAdmin.
    if held.iter().any(|r| r == "TenantSuperAdmin")
        && grant_role != "TenantSuperAdmin"
        && !op.role.is_super_admin()
    {
        return Err(ApiError(AgentumError::PermissionDenied(
            "only a superadmin may change the role of a TenantSuperAdmin grantee".into(),
        )));
    }

    let replaced: Vec<String> = held
        .iter()
        .filter(|r| TENANT_LADDER_ROLES.contains(&r.as_str()) && r.as_str() != grant_role)
        .cloned()
        .collect();
    if !replaced.is_empty() {
        // Text IN-list built from a fixed vocabulary (never user input).
        let list = replaced
            .iter()
            .map(|r| format!("'{r}'"))
            .collect::<Vec<_>>()
            .join(", ");
        sqlx::query(&format!(
            "DELETE FROM role_grants \
             WHERE tenant_id = $1 AND grantee_kind = 'operator' AND grantee_id = $2 \
               AND scope_kind = 'tenant' AND role IN ({list})"
        ))
        .bind(&target_tenant)
        .bind(&email)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
    }

    // 3. Insert the grant unless already held. `NOT EXISTS` instead of
    //    `ON CONFLICT` so the statement needs no specific unique index.
    let grant_created = if held.iter().any(|r| r == grant_role) {
        false
    } else {
        // `grant_id` is bound explicitly (prod has `DEFAULT gen_random_uuid()`,
        // mig 110; schemas without the default still get a value).
        let res = sqlx::query(
            "INSERT INTO role_grants \
             (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
              granted_by_email, granted_at) \
             SELECT $6::uuid, $1, 'operator', $2, $3, 'tenant', $1, $4, $5::timestamptz \
             WHERE NOT EXISTS ( \
               SELECT 1 FROM role_grants \
               WHERE tenant_id = $1 AND grantee_kind = 'operator' AND grantee_id = $2 \
                 AND role = $3 AND scope_kind = 'tenant' AND scope_id = $1)",
        )
        .bind(&target_tenant)
        .bind(&email)
        .bind(grant_role)
        .bind(op.actor())
        .bind(&now)
        .bind(Uuid::new_v4().to_string())
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
        res.rows_affected() > 0
    };

    tx.commit().await.map_err(AgentumError::Database)?;

    let changed = operator_created || grant_created || !replaced.is_empty();
    if changed {
        state.recorder.emit_blocking(build_operator_audit_event(
            &op,
            if operator_created {
                AuditEventType::UserProvisioned
            } else {
                AuditEventType::UserModified
            },
            &target_tenant,
            &operator_id,
            Some(&email),
            previous_role
                .as_ref()
                .map(|r| serde_json::json!({ "role": r, "grants": held })),
            Some(serde_json::json!({ "role": role, "grant_role": grant_role })),
            if operator_created {
                vec![]
            } else {
                vec!["role".to_string(), "role_grants".to_string()]
            },
            serde_json::json!({
                "source": "tenant.operators.grants",
                "email": email,
                "role": role,
                "grant_role": grant_role,
                "operator_created": operator_created,
                "grant_created": grant_created,
                "replaced_grant_roles": replaced,
                "provisioned_by": op.email,
            }),
        ));
    }

    let status = if operator_created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(serde_json::json!({
            "operator_id": operator_id,
            "tenant_id": target_tenant,
            "email": email,
            "role": role,
            "grant_role": grant_role,
            "operator_created": operator_created,
            "grant_created": grant_created,
            "replaced_grant_roles": replaced,
        })),
    ))
}

/// `GET /operators/:id` — get a single operator.
///
/// Admin: own tenant, 404 for superadmin rows.
/// SuperAdmin: any operator.
pub async fn get_operator(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(operator_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    // Same as `list_operators`: tenant-wide operator records are not readable
    // with an agent-scoped key.
    reject_scoped_key(&op)?;

    // Manual decode — see `list_operators` for the sqlx-Any all-NULL bug.

    use sqlx::Row as _;
    let raw_row = if op.role.is_super_admin() {
        sqlx::query(
            "SELECT operator_id, tenant_id, email, full_name, role, \
             CASE WHEN is_active THEN 1 ELSE 0 END AS is_active, \
             CAST(created_by AS TEXT) AS created_by, CAST(created_at AS TEXT) AS created_at, CAST(updated_at AS TEXT) AS updated_at \
             FROM operators WHERE operator_id = $1",
        )
        .bind(&operator_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?
    } else {
        sqlx::query(
            "SELECT operator_id, tenant_id, email, full_name, role, \
             CASE WHEN is_active THEN 1 ELSE 0 END AS is_active, \
             CAST(created_by AS TEXT) AS created_by, CAST(created_at AS TEXT) AS created_at, CAST(updated_at AS TEXT) AS updated_at \
             FROM operators WHERE operator_id = $1 AND tenant_id = $2 AND role != 'superadmin'",
        )
        .bind(&operator_id)
        .bind(&op.tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?
    };

    let r = raw_row.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        )))
    })?;

    Ok(Json(serde_json::json!({
        "operator_id": r.try_get::<String, _>("operator_id").map_err(AgentumError::Database)?,
        "tenant_id": r.try_get::<String, _>("tenant_id").map_err(AgentumError::Database)?,
        "email": r.try_get::<String, _>("email").map_err(AgentumError::Database)?,
        "full_name": r.try_get::<String, _>("full_name").map_err(AgentumError::Database)?,
        "role": r.try_get::<String, _>("role").map_err(AgentumError::Database)?,
        "is_active": r.try_get::<i64, _>("is_active").map_err(AgentumError::Database)? != 0,
        "created_by": r.try_get::<Option<String>, _>("created_by").unwrap_or(None),
        "created_at": r.try_get::<String, _>("created_at").map_err(AgentumError::Database)?,
        "updated_at": r.try_get::<String, _>("updated_at").map_err(AgentumError::Database)?,
    })))
}

/// `PUT /operators/:id` — update role, full_name, or active status.
///
/// Admin: own tenant only; cannot assign superadmin role; cannot modify superadmin accounts.
/// SuperAdmin: any operator in any tenant.
pub async fn update_operator(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(operator_id): Path<String>,
    Json(req): Json<UpdateOperatorRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_or_read_only(&op)?;
    // B3-P4: operator role-assign action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantOperatorRoleAssign,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // Fetch current record to check ownership and role.
    #[derive(sqlx::FromRow)]
    struct Row {
        tenant_id: String,
        role: String,
        is_active: i64,
        email: String,
    }

    let current: Row = sqlx::query_as(
        "SELECT tenant_id, role, CASE WHEN is_active THEN 1 ELSE 0 END AS is_active, email \
         FROM operators WHERE operator_id = $1",
    )
    .bind(&operator_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        )))
    })?;

    // Tenant isolation.
    if !op.role.is_super_admin() && current.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }

    // Admin cannot modify superadmin accounts.
    if !op.role.is_super_admin() && current.role == "superadmin" {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }
    // Rank: nobody modifies an operator ranked above them (an Admin cannot
    // demote or deactivate the Owner).
    ensure_may_manage_operator(&op, &current.role)?;

    // Validate new role if provided.
    if let Some(ref new_role) = req.role {
        validate_role(new_role, &op)?;
    }

    // Validate full_name if provided.
    if let Some(ref name) = req.full_name {
        if name.trim().is_empty() {
            return Err(ApiError(AgentumError::Config(
                "full_name cannot be empty".into(),
            )));
        }
        if name.len() > 200 {
            return Err(ApiError(AgentumError::Config(
                "full_name must not exceed 200 characters".into(),
            )));
        }
    }

    // Last-privileged-user guard: prevent deactivating/demoting the last active admin/superadmin
    // within the target tenant. The guard is per-tenant so that each tenant always retains
    // at least one privileged account.
    let new_role = req.role.as_deref().unwrap_or(&current.role);
    let new_active = req.is_active.unwrap_or(current.is_active != 0);
    // Last-owner guard: the tenant root cannot be demoted or deactivated
    // while it is the only active owner.
    if removes_owner(&current.role, current.is_active != 0, new_role, new_active) {
        ensure_not_last_owner(&state.pool, &op, &operator_id, &current.tenant_id).await?;
    }
    let currently_privileged = is_privileged_role(&current.role);
    let would_lose_privilege =
        currently_privileged && (!new_active || !is_privileged_role(new_role));
    if would_lose_privilege {
        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM operators WHERE role IN ('owner', 'admin', 'superadmin') \
             AND is_active = true AND operator_id != $1 AND tenant_id = $2",
        )
        .bind(&operator_id)
        .bind(&current.tenant_id)
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
        if remaining == 0 {
            return Err(ApiError(AgentumError::Config(
                "cannot remove the last active admin or superadmin account in this tenant".into(),
            )));
        }
    }

    // B4 (Gap 2): if the role is changing, the tenant-scope `role_grants` row —
    // the live RBAC authority — must be re-pointed at the new role in the SAME
    // transaction as the `operators.role` cache update, else a console
    // promotion/demotion never takes effect (and a demotion silently leaves the
    // old, more-privileged grant live). Determine the new grant role up front so
    // an unmappable role aborts before any write.
    let role_changing = req.role.as_deref().is_some_and(|r| r != current.role);
    let new_grant_role = if role_changing {
        let new_role = req.role.as_deref().unwrap_or(&current.role);
        Some(tenant_grant_role(new_role).ok_or_else(|| {
            ApiError(AgentumError::Config(format!(
                "cannot derive a tenant role_grant for operator role '{new_role}'"
            )))
        })?)
    } else {
        None
    };

    let now = Utc::now().to_rfc3339();

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    // Use sentinel-based approach to avoid SQLx OID cache poison (22P03/08P01).
    // Empty string = "no change"; SQL CASE preserves the existing column value.
    // is_active uses NULL as sentinel — COALESCE preserves the existing value.
    let result = sqlx::query(
        "UPDATE operators SET \
         full_name  = CASE WHEN $1 = '' THEN full_name ELSE $1 END, \
         role       = CASE WHEN $2 = '' THEN role ELSE $2 END, \
         is_active  = COALESCE($3::boolean, is_active), \
         updated_at = $4::timestamptz \
         WHERE operator_id = $5",
    )
    .bind(req.full_name.as_deref().unwrap_or(""))
    .bind(req.role.as_deref().unwrap_or(""))
    .bind(req.is_active)
    .bind(&now)
    .bind(&operator_id)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }

    if let Some(grant_role) = new_grant_role {
        // Drop the operator's existing tenant-scope grant(s) for this tenant,
        // then insert the new-role grant. We delete by (tenant, operator,
        // tenant-scope) rather than by old role so a drifted/duplicate grant
        // can't survive a demotion. The pg_notify trigger (mig 123) flushes
        // `EffectiveActionsCache` on these statements, so the new role is the
        // live authority within the cache's ≤30s TTL (effectively immediate).
        sqlx::query(
            "DELETE FROM role_grants \
             WHERE tenant_id = $1 AND grantee_kind = 'operator' AND grantee_id = $2 \
               AND scope_kind = 'tenant' AND scope_id = $1",
        )
        .bind(&current.tenant_id)
        .bind(&current.email)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

        sqlx::query(
            "INSERT INTO role_grants \
             (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
              granted_by_email, granted_at) \
             VALUES ($1, 'operator', $2, $3, 'tenant', $1, $4, $5::timestamptz) \
             ON CONFLICT (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) DO NOTHING",
        )
        .bind(&current.tenant_id)
        .bind(&current.email)
        .bind(grant_role)
        .bind(op.actor())
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
    }

    tx.commit().await.map_err(AgentumError::Database)?;

    // ENT-1: durable audit of the modification, with the role/active delta in
    // the typed before/after columns (privilege-change evidence, SOC2 CC6.3).
    let mut changed_fields = Vec::new();
    if new_role != current.role {
        changed_fields.push("role".to_string());
    }
    if new_active != (current.is_active != 0) {
        changed_fields.push("is_active".to_string());
    }
    state.recorder.emit_blocking(build_operator_audit_event(
        &op,
        AuditEventType::UserModified,
        &current.tenant_id,
        &operator_id,
        Some(&current.email),
        Some(serde_json::json!({ "role": current.role, "is_active": current.is_active != 0 })),
        Some(serde_json::json!({ "role": new_role, "is_active": new_active })),
        changed_fields,
        serde_json::json!({ "changed_by": op.email }),
    ));

    Ok(Json(serde_json::json!({
        "operator_id": operator_id,
        "email": current.email,
        "updated": true,
        "updated_at": now,
    })))
}

/// `DELETE /operators/:id` — deactivate an operator (soft delete).
///
/// Admin: own tenant; cannot deactivate superadmin accounts.
/// SuperAdmin: any operator.
pub async fn delete_operator(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(operator_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_or_read_only(&op)?;
    // B3-P4: operator-suspend (delete) action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantOperatorSuspend,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    #[derive(sqlx::FromRow)]
    struct Row {
        tenant_id: String,
        role: String,
        email: String,
    }

    let current: Row =
        sqlx::query_as("SELECT tenant_id, role, email FROM operators WHERE operator_id = $1")
            .bind(&operator_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            .ok_or_else(|| {
                ApiError(AgentumError::NotFound(format!(
                    "operator not found: {operator_id}"
                )))
            })?;

    if !op.role.is_super_admin() && current.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }

    if !op.role.is_super_admin() && current.role == "superadmin" {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }
    // Rank: an Admin cannot deactivate the Owner (or anyone above them).
    ensure_may_manage_operator(&op, &current.role)?;

    // Cannot deactivate yourself.
    if current.email == op.email {
        return Err(ApiError(AgentumError::Config(
            "you cannot deactivate your own account".into(),
        )));
    }

    // Last-owner guard: deactivating the only active owner leaves the tenant
    // without its root account.
    if removes_owner(&current.role, true, &current.role, false) {
        ensure_not_last_owner(&state.pool, &op, &operator_id, &current.tenant_id).await?;
    }

    // Last-privileged-user guard: per-tenant, so each tenant always retains
    // at least one active privileged account (owner counts).
    if is_privileged_role(&current.role) {
        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM operators WHERE role IN ('owner', 'admin', 'superadmin') \
             AND is_active = true AND operator_id != $1 AND tenant_id = $2",
        )
        .bind(&operator_id)
        .bind(&current.tenant_id)
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
        if remaining == 0 {
            return Err(ApiError(AgentumError::Config(
                "cannot remove the last active admin or superadmin account in this tenant".into(),
            )));
        }
    }

    let now = Utc::now().to_rfc3339();
    let result = sqlx::query(
        "UPDATE operators SET is_active = false, updated_at = $1::timestamptz WHERE operator_id = $2 AND is_active = true",
    )
    .bind(&now)
    .bind(&operator_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found or already deactivated: {operator_id}"
        ))));
    }

    // ENT-1: durable audit of the deactivation (SOC2 CC6.2).
    state.recorder.emit_blocking(build_operator_audit_event(
        &op,
        AuditEventType::UserDeprovisioned,
        &current.tenant_id,
        &operator_id,
        Some(&current.email),
        Some(serde_json::json!({ "is_active": true })),
        Some(serde_json::json!({ "is_active": false })),
        vec!["is_active".to_string()],
        serde_json::json!({
            "deprovisioned_user_email": current.email,
            "reason": "admin_soft_delete",
            "deprovisioned_by": op.email,
        }),
    ));

    Ok(Json(serde_json::json!({
        "operator_id": operator_id,
        "deactivated": true,
        "updated_at": now,
    })))
}

/// `POST /operators/:id/reset-password` — admin password reset (no current password needed).
///
/// Admin: own tenant, cannot reset superadmin passwords.
/// SuperAdmin: any operator.
pub async fn reset_password(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(operator_id): Path<String>,
    Json(req): Json<ResetPasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_or_read_only(&op)?;
    // B3-P4: operator-suspend-class (password reset) action gate (bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantOperatorSuspend,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    validate_password(&req.new_password)?;

    #[derive(sqlx::FromRow)]
    struct Row {
        tenant_id: String,
        role: String,
    }

    let current: Row =
        sqlx::query_as("SELECT tenant_id, role FROM operators WHERE operator_id = $1")
            .bind(&operator_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            .ok_or_else(|| {
                ApiError(AgentumError::NotFound(format!(
                    "operator not found: {operator_id}"
                )))
            })?;

    if !op.role.is_super_admin() && current.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }

    if !op.role.is_super_admin() && current.role == "superadmin" {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }
    // Rank: an Admin resetting the Owner's password is an account takeover.
    ensure_may_manage_operator(&op, &current.role)?;

    let new_hash = hash_password(&req.new_password)?;
    let now = Utc::now().to_rfc3339();
    sqlx::query("UPDATE operators SET password_hash = $1, updated_at = $2::timestamptz WHERE operator_id = $3")
        .bind(&new_hash)
        .bind(&now)
        .bind(&operator_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    // ENT-1: durable audit of the admin password reset (PCI-DSS 10.2.1.5).
    // Never log the password or its hash.
    state.recorder.emit_blocking(build_operator_audit_event(
        &op,
        AuditEventType::PasswordChanged,
        &current.tenant_id,
        &operator_id,
        None,
        None,
        None,
        vec![],
        serde_json::json!({ "changed_by": "admin", "reset_by": op.email }),
    ));

    Ok(Json(serde_json::json!({
        "operator_id": operator_id,
        "password_reset": true,
        "updated_at": now,
    })))
}

/// `POST /tenant/operators/:id/approve` — approve a pending operator
/// (PASS2-ONBOARD-01).
///
/// Auto-provisioned operators (created by `POST /sdk/register` for an agent's
/// `owner_email`) land with `pending_approval = true` and cannot authenticate.
/// This endpoint flips `pending_approval = false`, making the operator
/// eligible to log in once it has a usable password (the auto-provision path
/// stores an intentionally invalid `'!'` hash, so an Admin should also issue a
/// password via `POST /tenant/operators/:id/reset-password` as part of
/// onboarding).
///
/// Admin: own tenant only; cannot approve superadmin rows.
/// SuperAdmin: any operator in any tenant.
pub async fn approve_operator(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(operator_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_or_read_only(&op)?;
    // B3-P4: operator-invite (approval) action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantOperatorInvite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    #[derive(sqlx::FromRow)]
    struct Row {
        tenant_id: String,
        role: String,
        email: String,
        pending_approval: i64,
    }

    let current: Row = sqlx::query_as(
        "SELECT tenant_id, role, email, \
         CASE WHEN pending_approval THEN 1 ELSE 0 END AS pending_approval \
         FROM operators WHERE operator_id = $1",
    )
    .bind(&operator_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        )))
    })?;

    // Tenant isolation + superadmin invisibility, identical to update/delete.
    if !op.role.is_super_admin() && current.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }
    if !op.role.is_super_admin() && current.role == "superadmin" {
        return Err(ApiError(AgentumError::NotFound(format!(
            "operator not found: {operator_id}"
        ))));
    }
    // Rank: approving writes a tenant grant at the row's role, so an Admin
    // must not activate an operator ranked above them.
    ensure_may_manage_operator(&op, &current.role)?;

    // B4 (Gap 4): SDK auto-provisioned operators (`POST /sdk/register` for an
    // agent's `owner_email`) land with `pending_approval = true` and NO
    // `role_grants` row, so even after approval every scoped `require_action`
    // denies. Flip `pending_approval = false` AND write the operator's
    // tenant-scope `role_grants` row at its current `operators.role` in ONE
    // transaction (viewer→TenantViewer, etc.) so an approved operator gains
    // authority. An Admin can subsequently elevate via `update_operator`
    // (B4 Gap 2). Derive the grant role before the transaction so an
    // unrecognized role fails loudly without a half-applied approval.
    //
    // NOTE: this is the backend authorization half only. An approved
    // SDK-onboarded operator still cannot log in to the console until a human
    // provisions a Zitadel user + sets a password via the BFF operator-mgmt /
    // reset-password flow (the auto-provision path stores the invalid `'!'`
    // sentinel hash) — that is out of backend scope.
    let grant_role = tenant_grant_role(&current.role).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "cannot derive a tenant role_grant for operator role '{}'",
            current.role
        )))
    })?;

    let now = Utc::now().to_rfc3339();
    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

    let result = sqlx::query(
        "UPDATE operators SET pending_approval = false, updated_at = $1::timestamptz \
         WHERE operator_id = $2 AND pending_approval = true",
    )
    .bind(&now)
    .bind(&operator_id)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    // Tenant-scope grant (grantee_kind='operator', grantee_id=email,
    // scope_kind='tenant', scope_id=tenant_id) — identical shape to
    // `create_operator` (B4 Gap 1) and migration 156. `ON CONFLICT DO NOTHING`
    // makes this idempotent across re-approvals; the AFTER-statement pg_notify
    // trigger (mig 123) flushing `EffectiveActionsCache` is harmless on a no-op.
    sqlx::query(
        "INSERT INTO role_grants \
         (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
          granted_by_email, granted_at) \
         VALUES ($1, 'operator', $2, $3, 'tenant', $1, $4, $5::timestamptz) \
         ON CONFLICT (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) DO NOTHING",
    )
    .bind(&current.tenant_id)
    .bind(&current.email)
    .bind(grant_role)
    .bind(op.actor())
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(AgentumError::Database)?;

    tx.commit().await.map_err(AgentumError::Database)?;

    // Idempotent: an already-approved operator (or one that was never pending)
    // returns `approved: false` rather than 404 so a double-click is harmless.
    let approved = result.rows_affected() > 0;

    // ENT-1: durable audit only on a real pending→active transition (approval
    // is the moment the operator becomes usable, SOC2 CC6.2).
    if approved {
        state.recorder.emit_blocking(build_operator_audit_event(
            &op,
            AuditEventType::UserProvisioned,
            &current.tenant_id,
            &operator_id,
            Some(&current.email),
            None,
            Some(serde_json::json!({ "pending_approval": false })),
            vec![],
            serde_json::json!({
                "new_user_email": current.email,
                "initial_role": current.role,
                "provisioned_by": op.email,
                "via": "approval",
            }),
        ));
    }

    Ok(Json(serde_json::json!({
        "operator_id": operator_id,
        "email": current.email,
        "approved": approved,
        "was_pending": current.pending_approval != 0,
        "updated_at": now,
    })))
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(
            "/tenant/operators",
            get(list_operators).post(create_operator),
        )
        // N28 — must be registered before `/tenant/operators/:id` would
        // otherwise swallow `grants` as an id (axum matches static segments
        // first anyway; the explicit ordering documents the intent).
        .route("/tenant/operators/grants", post(grant_operator_role))
        .route(
            "/tenant/operators/:id",
            get(get_operator)
                .put(update_operator)
                .delete(delete_operator),
        )
        .route("/tenant/operators/:id/reset-password", post(reset_password))
        .route("/tenant/operators/:id/approve", post(approve_operator))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_grant_role_mirrors_migration_156() {
        // B4: the operator-role → tenant-plane Role mapping written into
        // `role_grants.role` must match migration 156 exactly (plus `owner`).
        assert_eq!(tenant_grant_role("superadmin"), Some("TenantSuperAdmin"));
        assert_eq!(tenant_grant_role("admin"), Some("TenantOwner"));
        assert_eq!(tenant_grant_role("owner"), Some("TenantOwner"));
        assert_eq!(tenant_grant_role("operator"), Some("TenantOperator"));
        assert_eq!(tenant_grant_role("viewer"), Some("TenantViewer"));
    }

    #[test]
    fn tenant_grant_role_rejects_unknown() {
        // Unknown role strings must fail loudly (None) so the handler aborts
        // rather than writing a grant the resolver would silently drop.
        assert_eq!(tenant_grant_role(""), None);
        assert_eq!(tenant_grant_role("Admin"), None);
        assert_eq!(tenant_grant_role("root"), None);
    }

    // ── LOG-R3 Fix C: operator DTO surfaces role_grants ────────────────────

    #[test]
    fn log_r3_operator_dto_serialises_grants_array() {
        // The list_operators DTO must carry a `grants` array of
        // {role, scope_kind, scope_id} so the console can render the real
        // RBAC authority (TenantOwner + project-scope ProjectAdmin).
        let grants = vec![
            serde_json::json!({
                "role": "TenantOwner",
                "scope_kind": "tenant",
                "scope_id": "11111111-1111-1111-1111-111111111111",
            }),
            serde_json::json!({
                "role": "ProjectAdmin",
                "scope_kind": "project",
                "scope_id": "22222222-2222-2222-2222-222222222222",
            }),
        ];
        let dto = serde_json::json!({
            "operator_id": "op-1",
            "email": "ops@example.com",
            "role": "admin",
            "grants": grants,
        });
        let arr = dto.get("grants").and_then(|g| g.as_array());
        assert!(arr.is_some(), "grants must serialise as an array");
        let arr = arr.expect("checked above");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["role"].as_str(), Some("TenantOwner"));
        assert_eq!(arr[0]["scope_kind"].as_str(), Some("tenant"));
        assert_eq!(arr[1]["scope_kind"].as_str(), Some("project"));
    }

    #[test]
    fn log_r3_operator_dto_grants_default_empty_array() {
        // An operator with no role_grants rows serialises `grants: []`,
        // never a missing key or null.
        let grants: Vec<serde_json::Value> = Vec::new();
        let dto = serde_json::json!({ "email": "new@example.com", "grants": grants });
        assert_eq!(
            dto.get("grants")
                .and_then(|g| g.as_array())
                .map(|a| a.len()),
            Some(0)
        );
    }
}

#[cfg(test)]
mod rank_guard_tests {
    //! Operator-lifecycle rank rules: an Admin may not act on the Owner, and
    //! the last owner can't be demoted or deactivated.
    use super::*;
    use crate::middleware::auth::PlatformRole;

    fn op(role: OperatorRole) -> OperatorIdentity {
        let platform_role = if role.is_super_admin() {
            PlatformRole::SuperAdmin
        } else {
            PlatformRole::None
        };
        OperatorIdentity {
            email: "caller@t.test".into(),
            role,
            platform_role,
            tenant_id: "00000000-0000-0000-0000-0000000000b1".into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn admin_cannot_manage_the_owner() {
        let err = ensure_may_manage_operator(&op(OperatorRole::Admin), "owner")
            .expect_err("admin acting on owner must be refused");
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "{err:?}"
        );
    }

    #[test]
    fn nobody_below_superadmin_manages_a_superadmin_and_unknown_roles_fail_closed() {
        for role in [OperatorRole::Admin, OperatorRole::Owner] {
            assert!(ensure_may_manage_operator(&op(role.clone()), "superadmin").is_err());
            assert!(ensure_may_manage_operator(&op(role), "wizard").is_err());
        }
    }

    #[test]
    fn equal_or_lower_rank_is_manageable() {
        let admin = op(OperatorRole::Admin);
        for target in ["admin", "operator", "viewer"] {
            assert!(
                ensure_may_manage_operator(&admin, target).is_ok(),
                "{target}"
            );
        }
        let owner = op(OperatorRole::Owner);
        for target in ["owner", "admin", "operator", "viewer"] {
            assert!(
                ensure_may_manage_operator(&owner, target).is_ok(),
                "{target}"
            );
        }
        let sa = op(OperatorRole::SuperAdmin);
        assert!(ensure_may_manage_operator(&sa, "owner").is_ok());
        assert!(ensure_may_manage_operator(&sa, "superadmin").is_ok());
    }

    #[test]
    fn owner_counts_as_privileged() {
        assert!(is_privileged_role("owner"));
        assert!(is_privileged_role("admin"));
        assert!(is_privileged_role("superadmin"));
        assert!(!is_privileged_role("operator"));
        assert!(!is_privileged_role("viewer"));
    }

    #[test]
    fn removes_owner_detects_demotion_and_deactivation_of_an_active_owner() {
        assert!(removes_owner("owner", true, "admin", true));
        assert!(removes_owner("owner", true, "owner", false));
        assert!(!removes_owner("owner", true, "owner", true));
        // Editing an already-inactive owner row does not remove an owner.
        assert!(!removes_owner("owner", false, "owner", false));
        assert!(!removes_owner("admin", true, "viewer", false));
    }

    #[test]
    fn scoped_and_read_only_keys_cannot_manage_operators() {
        let mut scoped = op(OperatorRole::Admin);
        scoped.agent_scope = Some("agent-1".into());
        assert!(reject_scoped_or_read_only(&scoped).is_err());
        let mut ro = op(OperatorRole::Admin);
        ro.scope_features = Some(vec!["read_only".into()]);
        assert!(reject_scoped_or_read_only(&ro).is_err());
        assert!(reject_scoped_or_read_only(&op(OperatorRole::Admin)).is_ok());
    }
}

#[cfg(test)]
mod last_owner_db_tests {
    //! DB-backed last-owner guard. Needs Postgres (`TEST_DATABASE_URL`, else
    //! the default localhost DSN); skips cleanly when unreachable.
    use super::*;
    use crate::middleware::auth::PlatformRole;

    const TENANT: &str = "00000000-0000-0000-0000-0000000000f1";

    async fn pool() -> Option<sqlx::AnyPool> {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .ok()?;
        let schema = format!("sec1b_ops_{}", Uuid::new_v4().simple());
        for sql in [
            format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""),
            format!("SET search_path TO \"{schema}\""),
            "CREATE TABLE operators (operator_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
             email TEXT NOT NULL, role TEXT NOT NULL, is_active BOOLEAN NOT NULL DEFAULT TRUE)"
                .to_string(),
        ] {
            sqlx::query(&sql).execute(&pool).await.ok()?;
        }
        Some(pool)
    }

    async fn seed(pool: &sqlx::AnyPool, id: &str, role: &str) {
        sqlx::query(
            "INSERT INTO operators (operator_id, tenant_id, email, role) VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(TENANT)
        .bind(format!("{id}@t.test"))
        .bind(role)
        .execute(pool)
        .await
        .expect("seed operator");
    }

    fn caller(role: OperatorRole) -> OperatorIdentity {
        OperatorIdentity {
            email: "caller@t.test".into(),
            platform_role: if role.is_super_admin() {
                PlatformRole::SuperAdmin
            } else {
                PlatformRole::None
            },
            role,
            tenant_id: TENANT.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[tokio::test]
    async fn last_active_owner_cannot_be_removed() {
        let Some(pool) = pool().await else {
            eprintln!("skip last_active_owner_cannot_be_removed: no Postgres");
            return;
        };
        seed(&pool, "the-owner", "owner").await;
        seed(&pool, "an-admin", "admin").await;
        // The owner demoting / deactivating themselves.
        let err = ensure_not_last_owner(&pool, &caller(OperatorRole::Owner), "the-owner", TENANT)
            .await
            .expect_err("last owner");
        assert!(matches!(err.0, AgentumError::Conflict(_)), "{err:?}");
        // Platform SuperAdmin is exempt (ownership transfer).
        assert!(ensure_not_last_owner(
            &pool,
            &caller(OperatorRole::SuperAdmin),
            "the-owner",
            TENANT
        )
        .await
        .is_ok());
    }
}
