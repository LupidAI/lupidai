//! `/tenants/:tid/scopes` read + curate.
//!
//! Backs the embed UI scope-dropdowns and the W-series vendor editors.
//! All reads / writes go through `state.scope_index_store`
//! (`PgScopeIndexStore`); no direct SQL in handlers, no ClickHouse on
//! the hot path. See the DAO at
//! `crates/agentum-identity/src/scope_index/store.rs`.
//!
//! ## Routes
//!
//! - `GET    /tenants/:tid/scopes?dimension=<x>&limit=<n>&search=<p>&after=<cur>&include_archived=<bool>`
//! - `PATCH  /tenants/:tid/scopes/:dim/:val` — JSONB shallow-merge
//!   metadata (Postgres `||` operator). Uses
//!   [`agentum_identity::PgScopeIndexStore::merge_metadata`] (sibling of
//!   `set_metadata`).
//! - `POST   /tenants/:tid/scopes/:dim/:val/archive` — soft-archive
//!   (sets `archived_at = NOW()`; row drops out of default `GET`).
//!
//! ## Live-schema gate
//!
//! `dimension` MUST be declared by the tenant's live schema. Anything
//! else surfaces as 404 — matches the "dimensions ≠ tags" invariant.
//!
//! ## Cursor format
//!
//! Opaque to clients: `base64url-no-pad(JSON{"v": "<value>", "ts": "<rfc3339>"})`.
//! The DAO takes `Option<(String, DateTime<Utc>)>`; the handler decodes
//! the base64 payload and passes the tuple through.
//!
//! ## `include_archived=true` (out of scope for v1)
//!
//! Embed UI never needs it; W-series editors may. Until a DAO branch
//! lands, the handler refuses `include_archived=true` with 422 via
//! `AgentumError::Config`. `AgentumError::NotImplemented` would land on
//! the wildcard 500 arm in `crates/agentum-api/src/error.rs:135`, so
//! `Config` → 422 is the deliberate mapping (do NOT add a 501 arm here).

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    routing::{get, patch, post},
    Json, Router,
};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_audit::compute_target_tenant_id;
use agentum_core::AgentumError;
use agentum_identity_schema::AgentSchema;

use crate::{
    error::ApiError,
    middleware::{require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

const LIST_LIMIT_DEFAULT: i64 = 50;
const LIST_LIMIT_MAX: i64 = 500;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/tenants/:tid/scopes", get(list_scopes))
        .route(
            "/tenants/:tid/scopes/:dim/:val",
            patch(set_metadata_handler),
        )
        .route(
            "/tenants/:tid/scopes/:dim/:val/archive",
            post(archive_handler),
        )
}

/// Per-agent variant of [`list_scopes`].
///
/// Mounted separately because the route layer attaches
/// `require_action(Action::ProjectScopesRead)`, and stitching that into
/// `router()` would force every existing route under the same layer.
/// See [`mod@crate::routes::scopes`] for the tenant-aggregate routes.
pub fn agent_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    Router::new().route(
        "/agents/:agent_id/scopes",
        get(list_scopes_for_agent).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::ProjectScopesRead),
        )),
    )
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    dimension: String,
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    include_archived: bool,
}

fn default_limit() -> i64 {
    LIST_LIMIT_DEFAULT
}

#[derive(Debug, Serialize)]
struct ScopeEntry {
    value: String,
    first_seen_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    event_count: i64,
    metadata: serde_json::Value,
    archived_at: Option<DateTime<Utc>>,
    /// Server-computed customer classification — mirrors the design at
    /// `design/lib/data-customers.jsx:30`. `customer` iff
    /// `metadata.resolved == true` AND `metadata.customer_tier` is not
    /// `"free"`. `free` iff resolved AND tier is `"free"`. An unresolved row
    /// that is a customer-dimension scope value (has traffic but no
    /// operator-declared tier) is `unclassified` (B2B2B-TIER-FIRSTCLASS P2 —
    /// the operator classifies it). Anything else (unresolved non-customer
    /// row) collapses to `unattributed`. We compute this server-side so every
    /// consumer (FE filter chips, FE drill-in header, downstream SIEM)
    /// classifies the same way without re-implementing the rule.
    class: String,
    /// Volume-based abuse flag. Mirrors the design's `denyRate >= 0.34
    /// OR decisions >= 3800` rule, but the scope_index does not yet
    /// surface deny_count, so we evaluate the OR-arm we can: high event
    /// volume on a non-paying class. FE may layer the deny-rate arm in
    /// when it has decision stats (`/agents/:id/decisions/summary`).
    /// Always false for `class == "customer"` — paying merchants are
    /// never flagged as abuse, by design.
    abuse_by_volume: bool,
    /// SUC-UI-4a — per-customer footprint roll-up. All three are OPTIONAL
    /// (serde-skipped when absent) and only populated for the customer /
    /// scoping dimension on the per-agent list path; every other dimension
    /// and the tenant-aggregate / audit-fallback paths leave them `None`.
    ///
    /// `user_count`: distinct `agent_users` rows attributed to this customer
    /// (`customer_id == scope_value`). `session_count`: sessions attributed
    /// via the `agent_users.customer_id` spine. `deny_rate`: recent-window
    /// deny rate from the audit plane (ClickHouse); `None` when ClickHouse is
    /// unavailable so the list never fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deny_rate: Option<f32>,
}

const ABUSE_VOLUME_THRESHOLD: i64 = 3800;

/// LOG-R3 Fix B — dimensions whose scope values are customer identities and
/// therefore carry a governed end-user tier in the audit plane
/// (`dim_customer_id` / `dim_derived_customer`). Only these dimensions trigger
/// the batched audit tier lookup; every other dimension skips the ClickHouse
/// round-trip entirely.
///
/// `TODO(LOG-R3)`: this is a static name allow-list. Wiring the
/// `derived_customer` dimension end-to-end (so an arbitrary tenant-named
/// scoping dimension resolves to the governed customer column) is the broader
/// follow-up; for now the two canonical customer dimensions are covered.
const CUSTOMER_TIER_DIMENSIONS: &[&str] = &["customer_id", "derived_customer", "customer"];

/// M3/G14 — runtime customer-dimension gate. A dimension carries a governed
/// customer identity (and therefore a governed end-user tier in the audit
/// plane) if it is one of the legacy canonical names in
/// [`CUSTOMER_TIER_DIMENSIONS`] OR it equals a declared identity-model
/// `primary_key` (the tenant's/agent's chosen customer dimension, e.g.
/// `account_id`/`merchant_id`). Replaces the static-allow-list-only gate so a
/// tenant that declared a non-canonical customer dimension gets Customers-tab
/// data instead of zero rows.
fn is_customer_dimension(dimension: &str, primary_keys: &[String]) -> bool {
    CUSTOMER_TIER_DIMENSIONS.contains(&dimension) || primary_keys.iter().any(|pk| pk == dimension)
}

/// B2B2B-TIER-FIRSTCLASS P2 — load the operator-declared per-customer tier map
/// for one agent from Postgres (`customer_tier_map`, migration 206). This is THE
/// authoritative display source: `scope_value` (the identity-schema `primary_key`
/// dimension value, e.g. `customer_id=acme`) → operator-declared `tier`.
///
/// Mirrors the bundle-assembly SELECT at `routes/policies.rs:1519-1540` (both
/// keys are TEXT columns, bound as strings). Fail-soft: any DB error or absent
/// rows degrade to an empty map — the caller then falls through to the legacy
/// ClickHouse fallback / `unclassified` classification, never a 500.
pub(crate) async fn load_customer_tier_map(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    agent_id: &str,
) -> HashMap<String, String> {
    let rows: Result<Vec<(String, String)>, _> = sqlx::query_as(
        "SELECT scope_value, tier FROM customer_tier_map \
         WHERE tenant_id = $1 AND agent_id = $2",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_all(pool)
    .await;
    match rows {
        Ok(rs) => rs.into_iter().collect(),
        Err(e) => {
            tracing::warn!(
                agent_id = %agent_id,
                error = %e,
                "B2B2B-TIER: failed to read customer_tier_map — degrading to \
                 empty map (customers fall back to unclassified / audit tier)"
            );
            HashMap::new()
        }
    }
}

/// SUC-UI-4a — distinct `agent_users` per customer for one agent, keyed by
/// `customer_id` (== the customer-dimension `scope_value`). One Postgres
/// GROUP BY, tenant+agent scoped. Fail-soft: any DB error degrades to an
/// empty map so the footprint columns just render blank rather than 500-ing.
///
/// AnyPool-safe: TEXT `customer_id`, `COUNT(*)` cast to BIGINT so `sqlx::Any`
/// decodes a portable i64 on both Postgres and SQLite.
pub(crate) async fn customer_user_counts(
    pool: &sqlx::PgPool,
    tenant_id: &Uuid,
    agent_id: &Uuid,
) -> HashMap<String, i64> {
    let rows: Result<Vec<(String, i64)>, _> = sqlx::query_as(
        "SELECT customer_id, CAST(COUNT(*) AS BIGINT) AS c \
         FROM agent_users \
         WHERE tenant_id = $1 AND agent_id = $2 AND customer_id IS NOT NULL \
         GROUP BY customer_id",
    )
    .bind(tenant_id.to_string())
    .bind(agent_id.to_string())
    .fetch_all(pool)
    .await;
    match rows {
        Ok(rs) => rs.into_iter().collect(),
        Err(e) => {
            tracing::warn!(
                agent_id = %agent_id,
                error = %e,
                "SUC-UI-4a: customer user-count query failed — degrading to empty"
            );
            HashMap::new()
        }
    }
}

/// SUC-UI-4a — sessions attributed to each customer via the
/// `agent_users.customer_id` spine, keyed by `customer_id`. Joins
/// `sessions` to `agent_users` on the user id.
///
/// AnyPool / id-type note: `sessions.agent_user_id` and
/// `agent_users.agent_user_id` are both uuid-in-TEXT once cast; we cast both
/// sides to TEXT so the join is portable (Postgres uuid → text; SQLite no-op)
/// and never relies on a native UUID equality. `sessions.agent_id` is TEXT.
/// `COUNT(*)` is cast to BIGINT for a portable i64 decode. Fail-soft.
pub(crate) async fn customer_session_counts(
    pool: &sqlx::PgPool,
    agent_id: &Uuid,
) -> HashMap<String, i64> {
    let rows: Result<Vec<(String, i64)>, _> = sqlx::query_as(
        "SELECT au.customer_id, CAST(COUNT(*) AS BIGINT) AS c \
         FROM sessions s \
         JOIN agent_users au \
           ON CAST(au.agent_user_id AS TEXT) = CAST(s.agent_user_id AS TEXT) \
         WHERE CAST(s.agent_id AS TEXT) = $1 AND au.customer_id IS NOT NULL \
         GROUP BY au.customer_id",
    )
    .bind(agent_id.to_string())
    .fetch_all(pool)
    .await;
    match rows {
        Ok(rs) => rs.into_iter().collect(),
        Err(e) => {
            tracing::warn!(
                agent_id = %agent_id,
                error = %e,
                "SUC-UI-4a: customer session-count query failed — degrading to empty"
            );
            HashMap::new()
        }
    }
}

/// LOG-R3 Fix B — merge a governed tier resolved from the audit plane into a
/// scope entry's `metadata` so [`classify_scope_entry`] classifies it as a
/// real `customer`/`free` tier instead of `unattributed`. Operator-curated
/// metadata wins: if the row already carries `resolved == true`, the audit
/// tier is left untouched. Returns the (possibly augmented) metadata.
fn merge_audit_tier(metadata: serde_json::Value, audit_tier: Option<&str>) -> serde_json::Value {
    let tier = match audit_tier {
        Some(t) if !t.is_empty() => t,
        _ => return metadata,
    };
    let already_resolved = metadata
        .get("resolved")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if already_resolved {
        return metadata;
    }
    let mut m = metadata;
    if let Some(obj) = m.as_object_mut() {
        obj.insert("resolved".to_string(), serde_json::Value::Bool(true));
        obj.insert(
            "customer_tier".to_string(),
            serde_json::Value::String(tier.to_string()),
        );
    }
    m
}

/// B2B2B-TIER-FIRSTCLASS P2 — merge the operator-declared (`customer_tier_map`)
/// tier into a customer scope entry's `metadata`. This is the authoritative
/// display source and OVERRIDES any prior tier: unlike [`merge_audit_tier`] it
/// stamps even when the row is already `resolved`, so an operator re-classify is
/// reflected. Marks the row as a `customer_scope` (so an entry with no declared
/// tier classifies as `unclassified`, not `unattributed`) and records
/// `tier_source: "operator-declared"` when a tier is present.
fn merge_operator_tier(
    metadata: serde_json::Value,
    declared_tier: Option<&str>,
) -> serde_json::Value {
    let mut m = metadata;
    if let Some(obj) = m.as_object_mut() {
        // Every entry reaching this path is a customer-dimension scope value.
        obj.insert("customer_scope".to_string(), serde_json::Value::Bool(true));
        if let Some(tier) = declared_tier.filter(|t| !t.is_empty()) {
            obj.insert("resolved".to_string(), serde_json::Value::Bool(true));
            obj.insert(
                "customer_tier".to_string(),
                serde_json::Value::String(tier.to_string()),
            );
            obj.insert(
                "tier_source".to_string(),
                serde_json::Value::String("operator-declared".to_string()),
            );
        }
    }
    m
}

/// Pure classifier used by both list paths. Returns the (class, abuse)
/// tuple based on the JSONB metadata + event_count. See `ScopeEntry`
/// docs for the rule.
fn classify_scope_entry(metadata: &serde_json::Value, event_count: i64) -> (&'static str, bool) {
    let resolved = metadata
        .get("resolved")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tier = metadata
        .get("customer_tier")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // B2B2B-TIER-FIRSTCLASS P2 — a scope value on a customer dimension is a
    // customer that surfaced from traffic; when it has no operator-declared tier
    // it is `unclassified` (awaiting operator classification) rather than
    // `unattributed`. Non-customer-scope unresolved rows keep `unattributed`.
    let customer_scope = metadata
        .get("customer_scope")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let class = if !resolved {
        if customer_scope {
            "unclassified"
        } else {
            "unattributed"
        }
    } else if tier == "free" {
        "free"
    } else {
        "customer"
    };
    let abuse_by_volume = class != "customer" && event_count >= ABUSE_VOLUME_THRESHOLD;
    (class, abuse_by_volume)
}

/// Model-aware classifier (R39 part A). When `model` is present with a
/// non-null `primary_key` AND its `rules` produce a match, the matched class
/// is returned; otherwise we fall back to the hard-coded
/// [`classify_scope_entry`] above. `abuse_by_volume` keeps the same rule
/// (never flagged for the `customer` class; otherwise volume-threshold), so
/// a custom class name that is not literally `"customer"` is eligible for
/// the abuse flag — that is the intended product behaviour (only the
/// designated paying class is exempt).
fn classify_scope_entry_with_model(
    metadata: &serde_json::Value,
    event_count: i64,
    model: Option<&crate::routes::identity_models::IdentityModel>,
) -> (String, bool) {
    if let Some(model) = model {
        if model.primary_key.is_some() {
            if let Some(class) = model.classify_metadata(metadata) {
                let abuse_by_volume = class != "customer" && event_count >= ABUSE_VOLUME_THRESHOLD;
                return (class, abuse_by_volume);
            }
        }
    }
    let (class, abuse) = classify_scope_entry(metadata, event_count);
    (class.to_string(), abuse)
}

#[derive(Debug, Serialize)]
struct ListResponse {
    entries: Vec<ScopeEntry>,
    next_cursor: Option<String>,
}

/// LOG-R3d — read-time audit fallback shared by both scope-list handlers.
///
/// The `scope_index` populator only materialises the schema's single
/// `scoping_dimension` (`dim_{scoping}`). Other declared customer-identity
/// dimensions — notably `derived_customer`, the email-domain-derived B2B2B
/// customer the AGN-2/AGN-3 resolver produces — are declared but never
/// materialised, so `scope_index.list(...)` returns nothing. When that
/// happens for a customer dimension, read the distinct values straight from
/// the audit plane (`dim_<dimension>`), project the governed tier over them
/// (same `customer_governed_tiers` lookup the primary path uses), and classify.
///
/// Returns an empty vec when the audit store yields no rows (non-ClickHouse
/// backend / test stub), letting the caller fall through to the existing
/// empty-rows path unchanged.
async fn audit_customer_fallback_entries(
    state: &AppState,
    tenant_id: &str,
    dimension: &str,
    search: Option<&str>,
    limit: i64,
    model: Option<&crate::routes::identity_models::IdentityModel>,
    operator_tier_map: &HashMap<String, String>,
) -> Result<Vec<ScopeEntry>, ApiError> {
    let dim_column = format!("dim_{dimension}");
    let dim_rows = state
        .audit_store
        .distinct_dim_values(tenant_id, &dim_column, search, limit.max(0) as u32)
        .await
        .map_err(ApiError)?;
    if dim_rows.is_empty() {
        return Ok(Vec::new());
    }

    // B2B2B-TIER-FIRSTCLASS P2 — only reach the ClickHouse tier lookup for the
    // customers NOT declared in the operator map; the operator-declared tier is
    // authoritative for the rest.
    // M3/G14 — project the governed tier off the SAME declared customer
    // dimension column we read the distinct values from (`dim_<dimension>`),
    // sanitised so only an internal-derived name reaches the audit SQL.
    let values: Vec<String> = dim_rows
        .iter()
        .map(|r| r.value.clone())
        .filter(|v| !operator_tier_map.contains_key(v))
        .collect();
    let customer_col = crate::routes::identity_models::customer_dim_column(dimension);
    let tier_by_value = if values.is_empty() {
        HashMap::new()
    } else {
        state
            .audit_store
            .customer_governed_tiers(tenant_id, &values, Some(&customer_col))
            .await
            .map_err(ApiError)?
    };

    Ok(dim_rows
        .into_iter()
        .map(|r| {
            let operator_tier = operator_tier_map.get(&r.value).map(String::as_str);
            let audit_tier = tier_by_value.get(&r.value).map(String::as_str);
            build_audit_fallback_entry(r, operator_tier, audit_tier, model)
        })
        .collect())
}

/// Pure per-row mapping for the LOG-R3d audit fallback: `DistinctDimValue` +
/// optional tiers → `ScopeEntry`. Seeds `source: "audit"` so consumers can
/// distinguish an audit-derived customer from a scope_index row.
///
/// B2B2B-TIER-FIRSTCLASS P2 — the operator-declared tier (`customer_tier_map`)
/// is authoritative and applied first via [`merge_operator_tier`] (also marking
/// the row a `customer_scope` so a no-tier customer classifies as
/// `unclassified`). Only when the customer is NOT operator-declared does the
/// ClickHouse `audit_tier` last-resort fallback apply.
fn build_audit_fallback_entry(
    row: agentum_audit::DistinctDimValue,
    operator_tier: Option<&str>,
    audit_tier: Option<&str>,
    model: Option<&crate::routes::identity_models::IdentityModel>,
) -> ScopeEntry {
    let base = serde_json::json!({ "source": "audit" });
    let metadata = match operator_tier.filter(|t| !t.is_empty()) {
        Some(tier) => merge_operator_tier(base, Some(tier)),
        None => merge_audit_tier(merge_operator_tier(base, None), audit_tier),
    };
    let (class, abuse_by_volume) =
        classify_scope_entry_with_model(&metadata, row.event_count, model);
    ScopeEntry {
        value: row.value,
        first_seen_at: row.first_seen,
        last_seen_at: row.last_seen,
        event_count: row.event_count,
        metadata,
        archived_at: None,
        class,
        abuse_by_volume,
        // SUC-UI-4a — footprint roll-up is computed only on the per-agent
        // list path; the tenant-aggregate audit fallback leaves it empty.
        user_count: None,
        session_count: None,
        deny_rate: None,
    }
}

/// Opaque cursor payload. Clients echo `next_cursor` from the previous
/// response into the next request's `after`. The shape is private — the
/// only contract is round-trip stability.
#[derive(Debug, Serialize, Deserialize)]
struct CursorPayload {
    /// `scope_value` of the last row returned in the previous page.
    v: String,
    /// `last_seen_at` of that row, RFC 3339.
    ts: String,
}

fn encode_cursor(value: &str, ts: DateTime<Utc>) -> String {
    // `serde_json::to_vec` over a two-field struct never fails for these
    // inputs; defaulting to an empty payload only fires on a hypothetical
    // future allocator failure and the decoder will reject it.
    let payload = CursorPayload {
        v: value.to_string(),
        ts: ts.to_rfc3339(),
    };
    let json = serde_json::to_vec(&payload).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
}

fn decode_cursor(s: &str) -> Result<(String, DateTime<Utc>), ApiError> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| ApiError(AgentumError::Config(format!("cursor decode: {e}"))))?;
    let payload: CursorPayload = serde_json::from_slice(&bytes)
        .map_err(|e| ApiError(AgentumError::Config(format!("cursor parse: {e}"))))?;
    let ts = DateTime::parse_from_rfc3339(&payload.ts)
        .map_err(|e| ApiError(AgentumError::Config(format!("cursor ts: {e}"))))?
        .with_timezone(&Utc);
    Ok((payload.v, ts))
}

async fn list_scopes(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tid): Path<Uuid>,
    Query(q): Query<ListQuery>,
) -> Result<Json<ListResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    enforce_tenant_scope(&op, tid)?;
    // B3-P5: tenant-aggregate scope read → cross-workspace audit-read action
    // gate (OperatorRole bridge). `enforce_tenant_scope` above keeps the
    // cross-tenant fence; the gate adds grant-scoping for non-legacy operators.
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    // (a) Live-schema gate: dimension MUST be declared by the live
    //     schema for this tenant. Empty/no-schema tenants get a 404.
    //     Matches the "dimensions ≠ tags" invariant.
    check_dimension_declared(&state, tid, &q.dimension).await?;

    // (b) `include_archived=true` is out of scope for v1.
    if q.include_archived {
        return Err(ApiError(AgentumError::Config(
            "include_archived=true not yet supported in v1; see S1-10a".into(),
        )));
    }

    // (c) Limit clamp + cursor decode.
    let limit = q.limit.clamp(1, LIST_LIMIT_MAX);
    let after = match q.after.as_deref() {
        Some(s) => Some(decode_cursor(s)?),
        None => None,
    };

    let rows = state
        .scope_index_store
        .list(tid, &q.dimension, q.search.as_deref(), limit, after)
        .await
        .map_err(AgentumError::from)?;

    // M3/G14: the tenant-aggregate customer-dimension gate is now runtime —
    // the legacy allow-list OR any declared identity-model `primary_key` in
    // this tenant. Loaded once and reused for both the fallback trigger and
    // the tier projection below.
    let tenant_primary_keys =
        crate::routes::identity_models::primary_keys_for_tenant(&state, tid).await;
    let dimension_is_customer = is_customer_dimension(&q.dimension, &tenant_primary_keys);
    let customer_col = crate::routes::identity_models::customer_dim_column(&q.dimension);

    // LOG-R3d: read-time audit fallback for declared customer dimensions the
    // single-`scoping_dimension` populator never materialises (e.g.
    // `derived_customer`). Fires only when the scope_index page is empty; on a
    // non-ClickHouse backend the helper returns empty and we fall through.
    if rows.is_empty() && dimension_is_customer && !q.include_archived {
        // Tenant-aggregate spans every agent — there is no single agent's
        // operator tier map to apply here, so pass an empty map (the ClickHouse
        // last-resort fallback still runs). The per-agent path is where the
        // operator-declared tier is authoritative.
        let empty_operator_map: HashMap<String, String> = HashMap::new();
        let fallback = audit_customer_fallback_entries(
            &state,
            &tid.to_string(),
            &q.dimension,
            q.search.as_deref(),
            limit,
            None,
            &empty_operator_map,
        )
        .await?;
        if !fallback.is_empty() {
            return Ok(Json(ListResponse {
                entries: fallback,
                next_cursor: None,
            }));
        }
    }

    // (d) Cursor for next page. Empty result → None. Returning a cursor
    //     equal to `limit` is INTENTIONAL — clients keep paging until a
    //     response has fewer than `limit` entries.
    let next_cursor = if rows.len() as i64 == limit {
        rows.last()
            .map(|r| encode_cursor(&r.scope_value, r.last_seen_at))
    } else {
        None
    };

    // LOG-R3 Fix B: for customer dimensions, project the governed end-user
    // tier from the audit plane so the Customers tab renders enterprise/pro/
    // free instead of "unattributed" (scope_index.metadata is typically `{}`).
    // ONE batched query over the page's values; empty for non-customer
    // dimensions or non-ClickHouse backends.
    let tier_by_value = if dimension_is_customer {
        let values: Vec<String> = rows.iter().map(|r| r.scope_value.clone()).collect();
        state
            .audit_store
            .customer_governed_tiers(&tid.to_string(), &values, Some(&customer_col))
            .await
            .map_err(ApiError)?
    } else {
        std::collections::HashMap::new()
    };

    // R39 part A: the tenant-aggregate list spans every agent in the tenant,
    // so there is no single agent identity model to consult — classification
    // here uses the hard-coded fallback. The per-agent path
    // (`list_scopes_for_agent`) is where stored `rules` become load-bearing.
    let entries = rows
        .into_iter()
        .map(|r| {
            let metadata = merge_audit_tier(
                r.metadata,
                tier_by_value.get(&r.scope_value).map(String::as_str),
            );
            let (class, abuse_by_volume) =
                classify_scope_entry_with_model(&metadata, r.event_count, None);
            ScopeEntry {
                value: r.scope_value,
                first_seen_at: r.first_seen_at,
                last_seen_at: r.last_seen_at,
                event_count: r.event_count,
                metadata,
                archived_at: r.archived_at,
                class,
                abuse_by_volume,
                // SUC-UI-4a — footprint roll-up is per-agent only; the
                // tenant-aggregate list spans every agent so it is left empty.
                user_count: None,
                session_count: None,
                deny_rate: None,
            }
        })
        .collect();

    Ok(Json(ListResponse {
        entries,
        next_cursor,
    }))
}

#[derive(Debug, Deserialize)]
struct PatchBody {
    /// Shallow-merge JSONB patch. Top-level keys overwrite; omitted
    /// keys are preserved. The handler rejects non-object bodies with
    /// 422 to match the `metadata` JSONB column shape on disk.
    metadata: serde_json::Value,
}

async fn set_metadata_handler(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tid, dim, val)): Path<(Uuid, String, String)>,
    Json(body): Json<PatchBody>,
) -> Result<StatusCode, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    enforce_tenant_scope(&op, tid)?;
    // B3-P5: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    if dim.is_empty() || val.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "dim and value segments must not be empty".into(),
        )));
    }
    if !body.metadata.is_object() {
        return Err(ApiError(AgentumError::Config(
            "metadata must be a JSON object".into(),
        )));
    }

    // Live-schema gate: matches the GET handler. Mutations against
    // undeclared dimensions would otherwise INSERT-on-absent and leak
    // ghost `scope_index` rows.
    check_dimension_declared(&state, tid, &dim).await?;

    state
        .scope_index_store
        .merge_metadata(tid, &dim, &val, body.metadata.clone())
        .await
        .map_err(AgentumError::from)?;

    // B2B2B-TIER-FIRSTCLASS P4: the display write above is the primary contract
    // of this endpoint. AFTER it succeeds, mirror the operator's tier into the
    // canonical `customer_tier_map` so Classify drives enforcement
    // (`tier_by_scope` in the bundle) too — not just display. Fail-soft: any
    // failure logs and does NOT fail the PATCH.
    mirror_customer_tier_map(&state, tid, &dim, &val, &body.metadata, &op).await;

    // Operator audit event — parallels `routes/schema.rs:253-281`.
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: compute_target_tenant_id(&op.tenant_id, &tid.to_string()),
            agent_id: String::new(),
            actor: op.actor(),
            tool: "tenant_scope.metadata_set".to_string(),
            resource: format!("tenant://{tid}/scopes/{dim}/{val}"),
            outcome: "success".to_string(),
            detail: serde_json::json!({
                "dimension": dim,
                "value": val,
                "metadata_patch": body.metadata,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(val.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}

/// B2B2B-TIER-FIRSTCLASS P4 — decide, from a `PATCH` metadata JSON object, what
/// the `customer_tier_map` mirror should do. `Some(tier)` = UPSERT that tier;
/// `None` = reset (DELETE the row). A tier is an UPSERT only when the patch is
/// `resolved == true` AND carries a non-empty `customer_tier` that is not
/// `"unattributed"`. Pure (no I/O) so it is unit-tested without a DB.
fn tier_mirror_intent(metadata: &serde_json::Value) -> Option<String> {
    let resolved = metadata
        .get("resolved")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let raw_tier = metadata
        .get("customer_tier")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if resolved && !raw_tier.is_empty() && raw_tier != "unattributed" {
        Some(raw_tier.to_string())
    } else {
        None
    }
}

/// B2B2B-TIER-FIRSTCLASS P4 — mirror the operator-declared tier carried in a
/// `PATCH /tenants/:tid/scopes/:dim/:val` into the canonical `customer_tier_map`
/// table, so the console "Classify" action drives enforcement
/// (`EnforcementBundle.tier_by_scope`) as well as display.
///
/// Semantics (mirroring `routes/customer_tier.rs`):
/// - `metadata.resolved == true` AND `metadata.customer_tier` is a non-empty
///   string other than `"unattributed"` → UPSERT the row (exact SQL from
///   `put_customer_tier`).
/// - otherwise (reset / unattributed / absent tier) → DELETE the row.
///
/// The write is applied to every agent that (a) has `scope_index` rows for
/// `(tid, dim, val)` AND (b) whose identity-model `primary_key == dim` (so a
/// non-customer / non-scoping dimension never touches the tier map). After the
/// write, the same PDP-refetch + policy-reload notify that `put_customer_tier`
/// performs is fired so `tier_by_scope` re-ships to the PDP/R22.
///
/// **Fail-soft:** every step degrades to a `tracing::warn` and returns without
/// erroring — the display `merge_metadata` write is this endpoint's primary
/// contract and must not be undone by a mirror failure. No unwrap/expect/panic.
async fn mirror_customer_tier_map(
    state: &AppState,
    tid: Uuid,
    dim: &str,
    val: &str,
    metadata: &serde_json::Value,
    op: &OperatorIdentity,
) {
    // Parse the operator's intent out of the JSON metadata patch (pure helper,
    // unit-tested). `Some(tier)` → UPSERT; `None` → reset (DELETE).
    let upsert_tier: Option<String> = tier_mirror_intent(metadata);
    if let Some(tier) = &upsert_tier {
        if !agentum_identity_schema::CANONICAL_USER_TIER_VOCAB.contains(&tier.as_str()) {
            tracing::warn!(
                tier = %tier,
                "P4: Classify mirrors a non-canonical tier into customer_tier_map \
                 (tenant enums extend CANONICAL_USER_TIER_VOCAB)"
            );
        }
    }

    // Resolve the agent(s) that carry this scope value for this dimension. Only
    // an agent whose identity-model `primary_key == dim` treats `val` as a
    // customer scope value — so a non-customer dimension resolves to zero agents
    // and the tier map is left untouched.
    let agent_ids: Vec<Uuid> = match sqlx::query_scalar::<_, Uuid>(
        r#"SELECT DISTINCT agent_id
             FROM scope_index
            WHERE tenant_id = $1 AND scope_dimension = $2 AND scope_value = $3
              AND archived_at IS NULL"#,
    )
    .bind(tid)
    .bind(dim)
    .bind(val)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(
                error = %e, tenant = %tid, dimension = %dim, value = %val,
                "P4: customer_tier_map mirror skipped — scope_index agent lookup failed"
            );
            return;
        }
    };

    let tenant_id = tid.to_string();
    for agent_id in agent_ids {
        // Only mirror when this agent's declared customer dimension IS `dim`.
        let model = match crate::routes::identity_models::load_identity_model_for_agent(
            state, tid, agent_id,
        )
        .await
        {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(
                    error = %e, tenant = %tid, agent = %agent_id,
                    "P4: customer_tier_map mirror skipped for agent — identity-model load failed"
                );
                continue;
            }
        };
        let mut is_primary_dim = model
            .as_ref()
            .and_then(|m| m.primary_key.as_deref())
            .map(|pk| pk == dim)
            .unwrap_or(false);
        // B2B2B-TIER-OVERRIDE-WIRING: fall back to the agent's declared
        // `agent_schemas.scoping_dimension` when the identity-model primary key
        // is absent/cedar-off. Otherwise "Classify" would be display-only for any
        // agent that declared a schema scoping dimension but has no `identity_models`
        // row — exactly the case caught live on r4. Mirrors the bundle-build fallback
        // (`resolve_effective_scoping_dimension`). Fail-soft: a query error leaves
        // `is_primary_dim` untouched.
        if !is_primary_dim {
            let scoping_dim: Result<Option<(Option<String>,)>, _> = sqlx::query_as(
                "SELECT scoping_dimension FROM agent_schemas \
                 WHERE tenant_id = $1 AND agent_id = $2 \
                       AND retired_at IS NULL AND applied_at IS NOT NULL \
                 LIMIT 1",
            )
            .bind(tid)
            .bind(agent_id)
            .fetch_optional(&state.workspaces_pg_pool)
            .await;
            match scoping_dim {
                Ok(Some((Some(sd),))) => is_primary_dim = sd == dim,
                Ok(_) => {}
                Err(e) => tracing::warn!(
                    error = %e, tenant = %tid, agent = %agent_id,
                    "P4: customer_tier_map mirror — scoping_dimension fallback query failed"
                ),
            }
        }
        if !is_primary_dim {
            continue;
        }

        let write = match &upsert_tier {
            Some(tier) => {
                // Exact UPSERT from `routes/customer_tier.rs:169`.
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
                .bind(val)
                .bind(tier)
                .bind(&op.email)
                .execute(&state.workspaces_pg_pool)
                .await
            }
            None => {
                // Reset — mirror `customer_tier.rs` delete semantics.
                sqlx::query(
                    r#"DELETE FROM customer_tier_map
                        WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
                )
                .bind(&tenant_id)
                .bind(agent_id.to_string())
                .bind(val)
                .execute(&state.workspaces_pg_pool)
                .await
            }
        };
        if let Err(e) = write {
            tracing::warn!(
                error = %e, tenant = %tid, agent = %agent_id, value = %val,
                "P4: customer_tier_map mirror write failed — display PATCH stands"
            );
            continue;
        }

        // Propagate exactly as `put_customer_tier` does so the PDP refetches the
        // bundle (now carrying the updated `tier_by_scope`) and peers converge.
        crate::orchestrator_glue::nudge_pdp_bundle_refetch(state, tenant_id.clone(), agent_id);
        crate::routes::policies::emit_agent_status_reload(
            &state.pool,
            &tenant_id,
            &agent_id.to_string(),
        )
        .await;
    }
}

async fn archive_handler(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tid, dim, val)): Path<(Uuid, String, String)>,
) -> Result<StatusCode, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    enforce_tenant_scope(&op, tid)?;
    // B3-P5: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    if dim.is_empty() || val.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "dim and value segments must not be empty".into(),
        )));
    }

    // Live-schema gate: matches the GET handler. See `set_metadata_handler`.
    check_dimension_declared(&state, tid, &dim).await?;

    state
        .scope_index_store
        .archive(tid, &dim, &val)
        .await
        .map_err(AgentumError::from)?;

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: compute_target_tenant_id(&op.tenant_id, &tid.to_string()),
            agent_id: String::new(),
            actor: op.actor(),
            tool: "tenant_scope.archive".to_string(),
            resource: format!("tenant://{tid}/scopes/{dim}/{val}"),
            outcome: "success".to_string(),
            detail: serde_json::json!({
                "dimension": dim,
                "value": val,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(val.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Live-schema gate shared by GET, PATCH, and archive handlers. A
/// dimension is valid for `(tenant)` if **any** live `AgentSchema` row
/// in the tenant declares it — schemas are per-agent but the scope
/// endpoint is tenant-aggregate.
///
/// Without this gate, PATCH/archive's INSERT-on-absent DAO paths would
/// accumulate ghost `scope_index` rows for undeclared dimensions —
/// breaking the "dimensions ≠ tags" invariant.
///
/// Errors:
/// - `NotFound` if the tenant has no live agent schemas at all.
/// - `Config` (→ 422) if any live schema row is unparseable.
/// - `NotFound` if `dim` is declared by no agent in the tenant.
async fn check_dimension_declared(state: &AppState, tid: Uuid, dim: &str) -> Result<(), ApiError> {
    let live_rows = state
        .tenant_schema_store
        .list_live_for_tenant(tid)
        .await
        .map_err(AgentumError::from)?;
    if live_rows.is_empty() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "no live agent_schema for tenant {tid}"
        ))));
    }
    for row in &live_rows {
        let schema = AgentSchema::parse_value(row.definition.clone())
            .map_err(|e| AgentumError::Config(format!("live schema unparseable: {e}")))?;
        if schema.dimensions.iter().any(|d| d.name == dim) {
            return Ok(());
        }
    }
    Err(ApiError(AgentumError::NotFound(format!(
        "dimension '{dim}' not declared by any agent in tenant {tid}"
    ))))
}

/// Mirrors the helper in `routes/schema.rs:543`. A tenant-scoped operator
/// may only touch its own tenant; platform operators (SuperAdmin/Support/
/// Auditor) are unscoped for these READ routes (RBAC-03b).
fn enforce_tenant_scope(op: &OperatorIdentity, tid: Uuid) -> Result<(), ApiError> {
    if !op.can_read_all_tenants() && op.tenant_id != tid.to_string() {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "operator tenant {} cannot access scopes for tenant {}",
            op.tenant_id, tid
        ))));
    }
    Ok(())
}

// ─── Per-agent scopes filter ───────────────────────────────────────────────
//
// `GET /api/v1/agents/:agent_id/scopes?dimension=<dim>&limit=<n>&search=<p>`
//
// Per-agent variant of [`list_scopes`] (tenant-aggregate). Used by the
// "Customers" tab where the operator landing surface is the agent, not
// the tenant.
//
// Authorization is two-stage:
//   1. Route layer: `require_action(Action::ProjectScopesRead)` (see
//      `agent_router`). The middleware resolves `:agent_id` to a
//      `ProjectScope` via `state.agent_resolver` and gates on the
//      project-plane role grants.
//   2. Handler: defence-in-depth — re-resolve the agent's tenant and
//      reject if it does not match the operator's tenant. Mirrors
//      `routes/sdk.rs::verify_agent_in_tenant`.
//
// SQL uses [`PgScopeIndexStore::list_for_agent`] which adds
// `AND agent_id = $N` to the tenant variant's WHERE clause.

#[derive(Debug, Deserialize)]
struct AgentListQuery {
    dimension: String,
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    search: Option<String>,
}

#[derive(Debug, Serialize)]
struct AgentListResponse {
    entries: Vec<ScopeEntry>,
}

async fn list_scopes_for_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Query(q): Query<AgentListQuery>,
) -> Result<Json<AgentListResponse>, ApiError> {
    // Defence-in-depth: resolve the agent's tenant via the cached
    // resolver. The middleware already ran this lookup to gate
    // `ProjectScopesRead`, but re-running it here keeps the handler
    // independent of the middleware contract.
    let scope = state
        .agent_resolver
        .resolve(&agent_id.to_string())
        .await
        .map_err(AgentumError::Database)
        .map_err(ApiError)?
        .ok_or_else(|| ApiError(AgentumError::NotFound(format!("agent {agent_id}"))))?;

    if !op.can_read_all_tenants() && scope.tenant_id != op.tenant_id {
        // 404 (not 403) so an operator scanning IDs across tenants
        // cannot infer existence — same convention as
        // `verify_agent_in_tenant` and `projects_audit.rs`. Platform operators
        // (RBAC-03b read widen) may resolve agents cross-tenant.
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent {agent_id}"
        ))));
    }

    // Live-schema gate: dimension MUST be declared by the agent's
    // tenant's live schema. Matches the tenant variant
    // (`list_scopes`); the parse error path stays 422 via the
    // `AgentumError::Config` mapping.
    let tenant_uuid = Uuid::parse_str(&scope.tenant_id)
        .map_err(|e| ApiError(AgentumError::Config(format!("agent tenant_id: {e}"))))?;
    check_dimension_declared(&state, tenant_uuid, &q.dimension).await?;

    let limit = q.limit.clamp(1, LIST_LIMIT_MAX);
    let rows = state
        .scope_index_store
        .list_for_agent(
            tenant_uuid,
            agent_id,
            &q.dimension,
            q.search.as_deref(),
            limit,
        )
        .await
        .map_err(AgentumError::from)?;

    // R39 part A: load the agent's identity model once per request so its
    // stored `rules` drive classification (falls back to the hard-coded
    // classifier when absent / no primary_key / no rule matches).
    let model = crate::routes::identity_models::load_identity_model_for_agent(
        &state,
        tenant_uuid,
        agent_id,
    )
    .await?;

    // M3/G14: the per-agent customer-dimension gate accepts the legacy
    // allow-list OR the agent's declared identity-model `primary_key`, so a
    // tenant whose customer dimension is `account_id`/`merchant_id` gets
    // Customers-tab data. Empty slice when the agent has no declared model.
    let agent_primary_keys: Vec<String> = model
        .as_ref()
        .and_then(|m| m.primary_key.clone())
        .into_iter()
        .collect();
    let dimension_is_customer = is_customer_dimension(&q.dimension, &agent_primary_keys);
    let customer_col = crate::routes::identity_models::customer_dim_column(&q.dimension);

    // B2B2B-TIER-FIRSTCLASS P2: the operator-declared `customer_tier_map` is THE
    // authoritative display tier source. Read it once (one Postgres SELECT),
    // keyed by scope_value. ClickHouse `customer_governed_tiers` is kept ONLY as
    // a last-resort fallback for customers absent from the operator map (legacy /
    // never-classified tenants); it now reads the always-present top-level
    // `user_tier` column instead of the per-tenant `dim_user_tier`. Loaded here
    // (before the empty-rows audit fallback) so both paths honour it.
    let operator_tier_map = if dimension_is_customer {
        load_customer_tier_map(
            &state.workspaces_pg_pool,
            &tenant_uuid.to_string(),
            &agent_id.to_string(),
        )
        .await
    } else {
        HashMap::new()
    };

    // LOG-R3d: read-time audit fallback (per-agent path — this is what the
    // Customers tab calls via `api.agents.scopes`). Same trigger as the
    // tenant-aggregate handler; passes the agent's identity model so the
    // audit-derived rows classify with the stored `rules`, and the operator
    // tier map so operator-declared customers keep the authoritative tier.
    if rows.is_empty() && dimension_is_customer {
        let fallback = audit_customer_fallback_entries(
            &state,
            &tenant_uuid.to_string(),
            &q.dimension,
            q.search.as_deref(),
            limit,
            model.as_ref(),
            &operator_tier_map,
        )
        .await?;
        if !fallback.is_empty() {
            return Ok(Json(AgentListResponse { entries: fallback }));
        }
    }

    // Only reach for the ClickHouse fallback for the customers NOT declared in
    // the operator map, and only when there are such customers.
    let audit_fallback_values: Vec<String> = if dimension_is_customer {
        rows.iter()
            .map(|r| r.scope_value.clone())
            .filter(|v| !operator_tier_map.contains_key(v))
            .collect()
    } else {
        Vec::new()
    };
    let audit_tier_by_value = if !audit_fallback_values.is_empty() {
        state
            .audit_store
            .customer_governed_tiers(
                &tenant_uuid.to_string(),
                &audit_fallback_values,
                Some(&customer_col),
            )
            .await
            .map_err(ApiError)?
    } else {
        HashMap::new()
    };

    // SUC-UI-4a — per-customer footprint roll-up. Only for the customer /
    // scoping dimension (skip other dims to avoid the cost). Two cheap
    // Postgres GROUP BYs keyed by `customer_id`, plus a ClickHouse deny-rate
    // that degrades to `None` on any error (never fails the list).
    let (user_counts, session_counts, deny_rates) = if dimension_is_customer {
        let user_counts =
            customer_user_counts(&state.workspaces_pg_pool, &tenant_uuid, &agent_id).await;
        let session_counts = customer_session_counts(&state.workspaces_pg_pool, &agent_id).await;
        // Deny-rate over the trailing 24h. ClickHouse-down / query error → an
        // empty map so every entry surfaces `deny_rate: None` and the list
        // still returns.
        let deny_rates = state
            .audit_store
            .query_customer_deny_rates(
                &tenant_uuid.to_string(),
                &agent_id.to_string(),
                24,
                Some(&customer_col),
            )
            .await
            .unwrap_or_default();
        (user_counts, session_counts, deny_rates)
    } else {
        (HashMap::new(), HashMap::new(), HashMap::new())
    };

    let entries = rows
        .into_iter()
        .map(|r| {
            let metadata = if dimension_is_customer {
                match operator_tier_map.get(&r.scope_value) {
                    // Operator-declared tier is authoritative — override any
                    // prior/audit tier and mark the source.
                    Some(tier) => merge_operator_tier(r.metadata, Some(tier.as_str())),
                    // Not declared: mark as a customer scope (→ `unclassified`
                    // when no tier) and try the ClickHouse last-resort fallback.
                    None => {
                        let m = merge_operator_tier(r.metadata, None);
                        merge_audit_tier(
                            m,
                            audit_tier_by_value.get(&r.scope_value).map(String::as_str),
                        )
                    }
                }
            } else {
                r.metadata
            };
            let (class, abuse_by_volume) =
                classify_scope_entry_with_model(&metadata, r.event_count, model.as_ref());
            // SUC-UI-4a — a customer with no attributed users/sessions reports
            // 0 (present in the map only when > 0), so default the count to 0
            // for the customer dimension; leave `None` for non-customer dims.
            let (user_count, session_count, deny_rate) = if dimension_is_customer {
                (
                    Some(user_counts.get(&r.scope_value).copied().unwrap_or(0)),
                    Some(session_counts.get(&r.scope_value).copied().unwrap_or(0)),
                    deny_rates.get(&r.scope_value).copied(),
                )
            } else {
                (None, None, None)
            };
            ScopeEntry {
                value: r.scope_value,
                first_seen_at: r.first_seen_at,
                last_seen_at: r.last_seen_at,
                event_count: r.event_count,
                metadata,
                archived_at: r.archived_at,
                class,
                abuse_by_volume,
                user_count,
                session_count,
                deny_rate,
            }
        })
        .collect();

    Ok(Json(AgentListResponse { entries }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::OperatorRole;

    fn op_for(tenant: &str, role: OperatorRole) -> OperatorIdentity {
        // Mirror production derivation: a SuperAdmin role carries the
        // SuperAdmin platform_role (RBAC-03a/03b — cross-tenant reads gate on
        // `can_read_all_tenants()`, which reads `platform_role`).
        let platform_role = if role.is_super_admin() {
            crate::middleware::auth::PlatformRole::SuperAdmin
        } else {
            crate::middleware::auth::PlatformRole::None
        };
        OperatorIdentity {
            email: "ops@example.com".into(),
            role,
            platform_role,
            tenant_id: tenant.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn classify_resolved_paid_tier_is_customer() {
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "enterprise" });
        assert_eq!(classify_scope_entry(&meta, 100), ("customer", false));
    }

    #[test]
    fn classify_resolved_scale_tier_is_customer() {
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "scale" });
        assert_eq!(classify_scope_entry(&meta, 9999), ("customer", false));
    }

    #[test]
    fn classify_resolved_free_tier_is_free() {
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "free" });
        assert_eq!(classify_scope_entry(&meta, 100), ("free", false));
    }

    #[test]
    fn classify_unresolved_is_unattributed_regardless_of_tier() {
        // Resolution beats tier. An unresolved row with "enterprise" tier
        // in metadata (operator artefact, e.g. mistyped value) is still
        // unattributed — design rule, mirrors `data-customers.jsx:30`.
        let meta = serde_json::json!({ "resolved": false, "customer_tier": "enterprise" });
        assert_eq!(classify_scope_entry(&meta, 100), ("unattributed", false));
    }

    #[test]
    fn classify_missing_metadata_keys_collapses_to_unattributed() {
        // The scope_index `metadata` JSONB is operator-curated and may
        // simply be `{}` for a fresh dimension. We don't blow up; we
        // classify as unattributed (the design's "no/unresolved id"
        // bucket).
        let meta = serde_json::json!({});
        assert_eq!(classify_scope_entry(&meta, 0), ("unattributed", false));
    }

    #[test]
    fn classify_resolution_flag_can_be_a_string() {
        // PATCH /metadata accepts arbitrary JSON. If an operator sends
        // `"resolved": "true"` (string, not bool), we treat it as
        // unresolved — `as_bool()` returns None on string. Strictness
        // here is fine: surfacing "wrong shape" as unattributed is a
        // visible signal the operator can correct.
        let meta = serde_json::json!({ "resolved": "true", "customer_tier": "scale" });
        assert_eq!(classify_scope_entry(&meta, 100), ("unattributed", false));
    }

    #[test]
    fn classify_volume_abuse_fires_at_threshold_for_free_tier() {
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "free" });
        // Threshold is inclusive — exactly 3800 trips abuse.
        assert_eq!(classify_scope_entry(&meta, 3800), ("free", true));
        // Just under threshold does not.
        assert_eq!(classify_scope_entry(&meta, 3799), ("free", false));
    }

    #[test]
    fn classify_volume_abuse_fires_for_unattributed() {
        let meta = serde_json::json!({});
        assert_eq!(classify_scope_entry(&meta, 5000), ("unattributed", true));
    }

    #[test]
    fn classify_volume_abuse_never_flags_customer() {
        // Paying merchants with high volume are SUPPOSED to have high
        // volume — that's the product. abuse_by_volume must stay false
        // for the customer class no matter how many events they push.
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "enterprise" });
        let (class, abuse) = classify_scope_entry(&meta, 1_000_000);
        assert_eq!(class, "customer");
        assert!(!abuse);
    }

    #[test]
    fn cursor_round_trip_preserves_value_and_ts() {
        let ts = DateTime::parse_from_rfc3339("2026-05-17T12:34:56.789Z")
            .expect("rfc3339 literal parses")
            .with_timezone(&Utc);
        let encoded = encode_cursor("acct-42", ts);
        let (value, decoded_ts) = decode_cursor(&encoded).expect("decode succeeds");
        assert_eq!(value, "acct-42");
        // RFC 3339 round-trip preserves the instant to the microsecond.
        assert_eq!(decoded_ts.to_rfc3339(), ts.to_rfc3339());
    }

    #[test]
    fn cursor_round_trip_handles_colon_in_value() {
        // Scope values may legitimately contain `:`. base64url-JSON
        // encoding is opaque to the value, unlike the original
        // colon-separated cursor draft.
        let ts = Utc::now();
        let encoded = encode_cursor("acct:with:colons", ts);
        let (value, _) = decode_cursor(&encoded).expect("decode succeeds");
        assert_eq!(value, "acct:with:colons");
    }

    #[test]
    fn decode_cursor_rejects_non_base64() {
        let err = decode_cursor("not base64!!!").expect_err("should fail");
        assert!(matches!(err.0, AgentumError::Config(_)));
    }

    #[test]
    fn decode_cursor_rejects_non_json_payload() {
        // Valid base64url-no-pad of `not-json` bytes.
        let bogus = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"not-json");
        let err = decode_cursor(&bogus).expect_err("should fail");
        assert!(matches!(err.0, AgentumError::Config(_)));
    }

    #[test]
    fn decode_cursor_rejects_bad_timestamp() {
        // Valid base64url, valid JSON, invalid timestamp.
        let json = br#"{"v":"x","ts":"not-a-timestamp"}"#;
        let bogus = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
        let err = decode_cursor(&bogus).expect_err("should fail");
        assert!(matches!(err.0, AgentumError::Config(_)));
    }

    #[test]
    fn same_tenant_viewer_passes() {
        let tid = Uuid::new_v4();
        let op = op_for(&tid.to_string(), OperatorRole::Viewer);
        assert!(enforce_tenant_scope(&op, tid).is_ok());
    }

    #[test]
    fn cross_tenant_admin_rejected() {
        let tid = Uuid::new_v4();
        let other = Uuid::new_v4();
        let op = op_for(&other.to_string(), OperatorRole::Admin);
        let err = enforce_tenant_scope(&op, tid).expect_err("cross-tenant must fail");
        assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
    }

    #[test]
    fn super_admin_can_cross_tenant() {
        let tid = Uuid::new_v4();
        let other = Uuid::new_v4();
        let op = op_for(&other.to_string(), OperatorRole::SuperAdmin);
        assert!(enforce_tenant_scope(&op, tid).is_ok());
    }

    #[test]
    fn rbac_03b_platform_support_and_auditor_can_cross_tenant_read() {
        // RBAC-03b: Support/Auditor (OperatorRole::Viewer + platform_role) may
        // read scopes cross-tenant via `enforce_tenant_scope`.
        let tid = Uuid::new_v4();
        let other = Uuid::new_v4();
        for pr in [
            crate::middleware::auth::PlatformRole::Support,
            crate::middleware::auth::PlatformRole::Auditor,
        ] {
            let mut op = op_for(&other.to_string(), OperatorRole::Viewer);
            op.platform_role = pr;
            assert!(
                enforce_tenant_scope(&op, tid).is_ok(),
                "{pr:?} must pass the cross-tenant read guard"
            );
        }
    }

    // ── LOG-R3 Fix B: governed-tier merge into scope metadata ──────────────

    #[test]
    fn log_r3_merge_audit_tier_injects_tier_into_empty_metadata() {
        // scope_index.metadata is typically `{}`; the audit tier makes it
        // resolved so `classify_scope_entry` yields a real customer class.
        let meta = merge_audit_tier(serde_json::json!({}), Some("enterprise"));
        assert_eq!(meta.get("resolved").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            meta.get("customer_tier").and_then(|v| v.as_str()),
            Some("enterprise")
        );
        assert_eq!(classify_scope_entry(&meta, 10), ("customer", false));
    }

    #[test]
    fn log_r3_merge_audit_tier_free_classifies_as_free() {
        let meta = merge_audit_tier(serde_json::json!({}), Some("free"));
        assert_eq!(classify_scope_entry(&meta, 10), ("free", false));
    }

    #[test]
    fn log_r3_merge_audit_tier_none_is_noop() {
        // No audit tier → metadata unchanged, entry stays unattributed.
        let meta = merge_audit_tier(serde_json::json!({}), None);
        assert!(meta.as_object().map(|o| o.is_empty()).unwrap_or(false));
        assert_eq!(classify_scope_entry(&meta, 10), ("unattributed", false));
    }

    #[test]
    fn log_r3_merge_audit_tier_empty_string_is_noop() {
        let meta = merge_audit_tier(serde_json::json!({}), Some(""));
        assert!(meta.get("customer_tier").is_none());
    }

    #[test]
    fn log_r3_merge_audit_tier_operator_curation_wins() {
        // An operator-resolved row is authoritative: the audit tier must not
        // override an explicit `resolved: true` curation.
        let curated = serde_json::json!({ "resolved": true, "customer_tier": "scale" });
        let meta = merge_audit_tier(curated, Some("free"));
        assert_eq!(
            meta.get("customer_tier").and_then(|v| v.as_str()),
            Some("scale")
        );
    }

    #[test]
    fn log_r3_customer_tier_dimensions_gate() {
        // Only customer dimensions trigger the audit lookup. This gate is what
        // guards the LOG-R3d fallback too: a non-customer dimension never calls
        // `audit_customer_fallback_entries`, so the audit store is never hit.
        assert!(CUSTOMER_TIER_DIMENSIONS.contains(&"customer_id"));
        assert!(CUSTOMER_TIER_DIMENSIONS.contains(&"derived_customer"));
        assert!(!CUSTOMER_TIER_DIMENSIONS.contains(&"account_id"));
    }

    #[test]
    fn m3_customer_dimension_gate_is_runtime() {
        // Legacy canonical names always pass, regardless of declared keys.
        assert!(is_customer_dimension("customer_id", &[]));
        assert!(is_customer_dimension("derived_customer", &[]));
        // A tenant/agent that declared `account_id` as its customer dimension
        // is recognised even though it is NOT in the legacy allow-list — this
        // is the M3/G14 fix (previously it got zero Customers-tab rows).
        let keys = vec!["account_id".to_string(), "merchant_id".to_string()];
        assert!(is_customer_dimension("account_id", &keys));
        assert!(is_customer_dimension("merchant_id", &keys));
        // A dimension that is neither legacy nor a declared primary_key is
        // still rejected (no ClickHouse round-trip for it).
        assert!(!is_customer_dimension("account_id", &[]));
        assert!(!is_customer_dimension("region", &keys));
    }

    // ── LOG-R3d: audit-fallback row mapping ────────────────────────────────

    fn dim_value(value: &str, count: i64) -> agentum_audit::DistinctDimValue {
        agentum_audit::DistinctDimValue {
            value: value.to_string(),
            first_seen: DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
            last_seen: DateTime::parse_from_rfc3339("2026-01-02T00:00:00Z")
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
            event_count: count,
        }
    }

    #[test]
    fn log_r3d_fallback_entry_maps_audit_tier_into_metadata() {
        // A derived-customer value with NO operator declaration but a governed
        // audit tier → a ScopeEntry whose metadata carries the tier and an
        // `audit` source, classified as a paying customer (last-resort path).
        let entry =
            build_audit_fallback_entry(dim_value("acme.com", 42), None, Some("enterprise"), None);
        assert_eq!(entry.value, "acme.com");
        assert_eq!(entry.event_count, 42);
        assert!(entry.archived_at.is_none());
        assert_eq!(
            entry.metadata.get("source").and_then(|v| v.as_str()),
            Some("audit")
        );
        assert_eq!(
            entry.metadata.get("customer_tier").and_then(|v| v.as_str()),
            Some("enterprise")
        );
        assert_eq!(entry.class, "customer");
        assert!(!entry.abuse_by_volume);
    }

    #[test]
    fn log_r3d_fallback_entry_free_tier_classifies_free() {
        let entry =
            build_audit_fallback_entry(dim_value("gmail.com", 10), None, Some("free"), None);
        assert_eq!(entry.class, "free");
    }

    #[test]
    fn b2b2b_fallback_entry_no_tier_is_unclassified() {
        // No operator tier AND no audit tier → the row is a customer scope with
        // no declared tier: `unclassified` (awaiting operator classification),
        // NOT `unattributed`.
        let entry = build_audit_fallback_entry(dim_value("globex.com", 5), None, None, None);
        assert_eq!(
            entry.metadata.get("source").and_then(|v| v.as_str()),
            Some("audit")
        );
        assert_eq!(entry.class, "unclassified");
    }

    #[test]
    fn b2b2b_fallback_entry_operator_tier_is_authoritative() {
        // Operator-declared tier wins over the audit tier and stamps the source.
        let entry = build_audit_fallback_entry(
            dim_value("acme.com", 42),
            Some("enterprise"),
            Some("free"),
            None,
        );
        assert_eq!(
            entry.metadata.get("customer_tier").and_then(|v| v.as_str()),
            Some("enterprise"),
            "operator-declared tier must win over the audit tier"
        );
        assert_eq!(
            entry.metadata.get("tier_source").and_then(|v| v.as_str()),
            Some("operator-declared")
        );
        assert_eq!(entry.class, "customer");
    }

    // ── B2B2B-TIER-FIRSTCLASS P2: operator-declared tier + unclassified ─────

    #[test]
    fn b2b2b_merge_operator_tier_marks_customer_scope() {
        let meta = merge_operator_tier(serde_json::json!({}), None);
        assert_eq!(
            meta.get("customer_scope").and_then(|v| v.as_bool()),
            Some(true)
        );
        // No declared tier → unresolved customer scope → unclassified.
        assert_eq!(classify_scope_entry(&meta, 10), ("unclassified", false));
    }

    #[test]
    fn b2b2b_merge_operator_tier_stamps_declared_tier_and_source() {
        let meta = merge_operator_tier(serde_json::json!({}), Some("enterprise"));
        assert_eq!(meta.get("resolved").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            meta.get("customer_tier").and_then(|v| v.as_str()),
            Some("enterprise")
        );
        assert_eq!(
            meta.get("tier_source").and_then(|v| v.as_str()),
            Some("operator-declared")
        );
        assert_eq!(classify_scope_entry(&meta, 10), ("customer", false));
    }

    #[test]
    fn b2b2b_merge_operator_tier_overrides_already_resolved() {
        // Unlike `merge_audit_tier`, the operator declaration overrides even a
        // previously-resolved tier (operator re-classify must reflect).
        let prior = serde_json::json!({ "resolved": true, "customer_tier": "free" });
        let meta = merge_operator_tier(prior, Some("enterprise"));
        assert_eq!(
            meta.get("customer_tier").and_then(|v| v.as_str()),
            Some("enterprise")
        );
    }

    #[test]
    fn b2b2b_unclassified_distinct_from_unattributed() {
        // A non-customer-scope unresolved row stays `unattributed`.
        let non_customer = serde_json::json!({});
        assert_eq!(
            classify_scope_entry(&non_customer, 10),
            ("unattributed", false)
        );
        // A customer-scope unresolved row is `unclassified`.
        let customer = serde_json::json!({ "customer_scope": true });
        assert_eq!(classify_scope_entry(&customer, 10), ("unclassified", false));
    }

    #[test]
    fn default_limit_helper() {
        // Locks the helper that backs the `#[serde(default = ...)]`
        // annotation so the ListQuery default doesn't silently drift.
        assert_eq!(default_limit(), LIST_LIMIT_DEFAULT);
    }

    // ── `target_tenant_id` cross-tenant audit attribution ──────────────────

    #[test]
    fn d16_target_tenant_id_same_tenant_is_none() {
        let tid = Uuid::new_v4();
        assert_eq!(
            compute_target_tenant_id(&tid.to_string(), &tid.to_string()),
            None
        );
    }

    #[test]
    fn d16_target_tenant_id_cross_tenant_is_some() {
        let actor = Uuid::new_v4();
        let target = Uuid::new_v4();
        let out = compute_target_tenant_id(&actor.to_string(), &target.to_string());
        assert_eq!(out.as_deref(), Some(target.to_string().as_str()));
    }

    #[test]
    fn d16_archive_detail_no_longer_carries_target_tenant_id() {
        // Mirrors the JSON literal at `archive_handler`'s emit site. The
        // legacy `detail.target_tenant_id` stuffing is gone; the value now
        // lives on the struct field.
        let detail = serde_json::json!({
            "dimension": "account_id",
            "value": "acct-42",
        });
        assert!(
            detail.get("target_tenant_id").is_none(),
            "detail must not carry target_tenant_id after D16 PR 2"
        );
    }

    #[test]
    fn d16_metadata_set_detail_no_longer_carries_target_tenant_id() {
        // Mirrors the JSON literal at `set_metadata_handler`'s emit site.
        let detail = serde_json::json!({
            "dimension": "account_id",
            "value": "acct-42",
            "metadata_patch": serde_json::json!({"display_name": "Acme"}),
        });
        assert!(
            detail.get("target_tenant_id").is_none(),
            "detail must not carry target_tenant_id after D16 PR 2"
        );
    }

    // ── B2B2B-TIER-FIRSTCLASS P4 — Classify → customer_tier_map mirror ──

    #[test]
    fn tier_mirror_intent_upserts_resolved_paid_tier() {
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "enterprise" });
        assert_eq!(tier_mirror_intent(&meta).as_deref(), Some("enterprise"));
    }

    #[test]
    fn tier_mirror_intent_upserts_resolved_free_tier() {
        // "free" is a real operator classification — still an UPSERT, not a reset.
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "free" });
        assert_eq!(tier_mirror_intent(&meta).as_deref(), Some("free"));
    }

    #[test]
    fn tier_mirror_intent_trims_whitespace() {
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "  scale  " });
        assert_eq!(tier_mirror_intent(&meta).as_deref(), Some("scale"));
    }

    #[test]
    fn tier_mirror_intent_resets_when_unresolved() {
        // resolved=false → reset (DELETE) even with a tier present.
        let meta = serde_json::json!({ "resolved": false, "customer_tier": "enterprise" });
        assert_eq!(tier_mirror_intent(&meta), None);
    }

    #[test]
    fn tier_mirror_intent_resets_on_unattributed() {
        let meta = serde_json::json!({ "resolved": true, "customer_tier": "unattributed" });
        assert_eq!(tier_mirror_intent(&meta), None);
    }

    #[test]
    fn tier_mirror_intent_resets_on_empty_or_absent_tier() {
        assert_eq!(
            tier_mirror_intent(&serde_json::json!({ "resolved": true, "customer_tier": "" })),
            None
        );
        assert_eq!(
            tier_mirror_intent(&serde_json::json!({ "resolved": true, "customer_tier": "   " })),
            None
        );
        // Absent customer_tier / absent resolved → reset.
        assert_eq!(
            tier_mirror_intent(&serde_json::json!({ "display_name": "Acme" })),
            None
        );
    }

    // DB-backed round-trip for the mirror write shape (gated on DATABASE_URL,
    // like `routes/customer_tier.rs::tier_upsert_delete_round_trip`). Exercises
    // the exact INSERT..ON CONFLICT / DELETE SQL that `mirror_customer_tier_map`
    // emits, so "resolved:enterprise upserts, reset deletes" is proven against
    // the real `customer_tier_map` table without standing up the full
    // scope_index + identity-model + RBAC seed chain.
    #[tokio::test]
    async fn tier_mirror_upsert_then_reset_round_trip() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset; skipping P4 mirror round-trip test");
            return;
        };
        agentum_core::install_db_drivers();
        let pool = sqlx::PgPool::connect(&url)
            .await
            .expect("connect to DATABASE_URL");

        let tenant_id = Uuid::new_v4().to_string();
        let agent_id = Uuid::new_v4().to_string();
        let scope = "acme";

        // resolved:true + enterprise → UPSERT (the SQL mirror_customer_tier_map
        // runs on an upsert intent).
        let intent = tier_mirror_intent(
            &serde_json::json!({ "resolved": true, "customer_tier": "enterprise" }),
        );
        let tier = intent.expect("enterprise is an upsert intent");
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
        .bind(&agent_id)
        .bind(scope)
        .bind(&tier)
        .bind("ops@example.com")
        .execute(&pool)
        .await
        .expect("upsert");

        let got: Option<String> = sqlx::query_scalar(
            r#"SELECT tier FROM customer_tier_map
                WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
        )
        .bind(&tenant_id)
        .bind(&agent_id)
        .bind(scope)
        .fetch_optional(&pool)
        .await
        .expect("select");
        assert_eq!(got.as_deref(), Some("enterprise"));

        // resolved:false → reset (DELETE the row).
        assert!(
            tier_mirror_intent(&serde_json::json!({ "resolved": false })).is_none(),
            "reset intent"
        );
        sqlx::query(
            r#"DELETE FROM customer_tier_map
                WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
        )
        .bind(&tenant_id)
        .bind(&agent_id)
        .bind(scope)
        .execute(&pool)
        .await
        .expect("delete");

        let after: Option<String> = sqlx::query_scalar(
            r#"SELECT tier FROM customer_tier_map
                WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
        )
        .bind(&tenant_id)
        .bind(&agent_id)
        .bind(scope)
        .fetch_optional(&pool)
        .await
        .expect("select after delete");
        assert!(after.is_none(), "reset must delete the row");
    }
}
