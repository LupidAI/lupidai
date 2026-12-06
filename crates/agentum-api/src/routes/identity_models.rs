//! Identity-model CRUD — `/api/v1/agents/:agent_id/identity-model`.
//!
//! Stores the per-(tenant, agent) labelling/resolution/threading config
//! that sits on top of the raw `agent_schemas` dimensions. See
//! migration `166_identity_models.sql` for the table shape and the
//! design doc at `/Users/Nikhil-S/Projects/agentum/design/lib/data-customers.jsx`
//! for the conceptual shape (`identityModel` object).
//!
//! Routes:
//!   * `GET  /api/v1/agents/:agent_id/identity-model` — returns the stored
//!     row, OR the documented "off" default (empty primary_key, threads
//!     all off) when no row exists yet. The default-empty (vs 404) lets
//!     the FE form always have a coherent starting state; the FE checks
//!     `primary_key != null` to know whether the operator has explicitly
//!     configured it.
//!   * `PUT  /api/v1/agents/:agent_id/identity-model` — upsert. Operator
//!     must hold role >= Admin (mirrors how schema install gates), and
//!     the agent must be resolvable to a project under the operator's
//!     tenant (cross-tenant IDOR guard via
//!     `resolve_tenant_and_project_for_agent`).

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    routing::get,
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::auth::{require_role, OperatorIdentity, OperatorRole};
use crate::routes::schema::resolve_tenant_and_project_for_agent;
use crate::state::AppState;
use agentum_core::models::alert_rule::MatchPredicate;
use agentum_core::AgentumError;

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route(
        "/agents/:agent_id/identity-model",
        get(get_identity_model).put(put_identity_model),
    )
}

#[derive(Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IdentityModel {
    /// Dimension name from the agent's tenant_schema. NULL = unset.
    pub primary_key: Option<String>,
    /// Singular display label ("Merchant", "Workspace", "Account"…).
    pub label: String,
    /// Plural display label.
    pub label_plural: String,
    /// Resolution config — free-shaped JSON (see migration comment).
    pub resolution: JsonValue,
    /// Slicing dimensions in operator-meaningful order.
    pub slice_dims: Vec<String>,
    /// Noise classification predicates (free + unattributed buckets).
    pub rules: JsonValue,
    /// Per-destination threading toggles. See migration comment.
    pub threads: JsonValue,
    /// Last-modifier email. Set server-side on write; ignored on input.
    #[serde(skip_deserializing)]
    pub updated_by_email: String,
    /// Last-modified timestamp. Set server-side on write; ignored on input.
    #[serde(skip_deserializing)]
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl IdentityModel {
    /// Default-empty shape returned by GET when no row exists yet. We
    /// return this instead of 404 so the FE form always has a coherent
    /// starting state. `primary_key == None` is the signal that the
    /// operator hasn't configured anything yet.
    fn empty_default() -> Self {
        Self {
            primary_key: None,
            label: "Customer".to_string(),
            label_plural: "Customers".to_string(),
            resolution: JsonValue::Object(Default::default()),
            slice_dims: Vec::new(),
            rules: JsonValue::Object(Default::default()),
            // R51a: dashboards default-on so agents that never touched the
            // identity model still surface the Customers tab. The other three
            // threads stay off-by-default (load-bearing consumption gates).
            threads: serde_json::json!({
                "audit":      {"on": false},
                "cedar":      {"on": false},
                "alerts":     {"on": false},
                "dashboards": {"on": true},
            }),
            updated_by_email: String::new(),
            updated_at: None,
        }
    }

    /// Parse + validate `rules` as the canonical `{ "<class>": MatchPredicate }`
    /// shape (R39 part A). An empty/absent object is valid (no rules). Returns
    /// the parsed `(class, predicate)` pairs in `rules` object key order, OR an
    /// `AgentumError::Config` (→ 422) when any value is not a well-formed
    /// `MatchPredicate`. We deliberately do NOT run the alert-rule field
    /// whitelist here — classification predicates reference scope-entry
    /// metadata keys (`customer_tier`, `resolved`, …), not the `audit_events`
    /// column set.
    fn parse_rules(rules: &JsonValue) -> Result<Vec<(String, MatchPredicate)>, AgentumError> {
        match rules {
            JsonValue::Object(map) => {
                let mut out = Vec::with_capacity(map.len());
                for (class, pred_json) in map {
                    let pred: MatchPredicate =
                        serde_json::from_value(pred_json.clone()).map_err(|e| {
                            AgentumError::Config(format!(
                                "rules['{class}'] is not a valid MatchPredicate: {e}"
                            ))
                        })?;
                    out.push((class.clone(), pred));
                }
                Ok(out)
            }
            JsonValue::Null => Ok(Vec::new()),
            other => Err(AgentumError::Config(format!(
                "rules must be a JSON object of {{class: predicate}}, got {other}"
            ))),
        }
    }

    /// `true` iff the named thread (`audit` / `cedar` / `alerts` / `dashboards`)
    /// is toggled on. Missing/malformed → `false`. Used by the consumption
    /// paths (Cedar customer_id injection, alerts install guard).
    ///
    /// R39 part D — audit + dashboards threads are intentionally NOT
    /// hard-gated this round. The Customers tab and audit `dim_*` flow already
    /// work and must not regress, so `audit`/`dashboards` `on` is treated as
    /// the default/expected state: dimensions continue to flow to ClickHouse
    /// and the dashboards regardless of the toggle. Only `cedar` (customer_id
    /// injection) and `alerts` (the advisory install warning) are load-bearing
    /// here. Hard-gating audit/dashboards is deferred to a follow-up so we
    /// don't break working surfaces.
    pub(crate) fn thread_on(&self, name: &str) -> bool {
        self.threads
            .get(name)
            .and_then(|t| t.get("on"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
    }

    /// Classify a scope entry's `metadata` against this model's `rules`
    /// (R39 part A). Returns the first class whose predicate matches, in
    /// `rules` object key order; `None` when no rule matches (caller falls
    /// back to the hard-coded classifier). Only meaningful when
    /// `primary_key` is set — callers gate on that before calling.
    pub(crate) fn classify_metadata(&self, metadata: &JsonValue) -> Option<String> {
        // Reparse on each call: this is the cold list-scopes path (one
        // indexed query + a handful of in-memory predicate walks per
        // request), not a hot loop. `parse_rules` already ran at PUT time
        // so the stored JSON is known-good; a parse failure here degrades
        // to the hard-coded fallback rather than erroring the read.
        let parsed = Self::parse_rules(&self.rules).ok()?;
        for (class, pred) in &parsed {
            if pred.eval_against_object(metadata) {
                return Some(class.clone());
            }
        }
        None
    }
}

async fn get_identity_model(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<IdentityModel>, ApiError> {
    // B3-P1 — project-RBAC gate. The manual cross-tenant check below is kept
    // as defence in depth; this adds the action gate the sibling agent routes
    // use (resolve the agent's project, require ProjectAgentRead). superadmin /
    // platform roles still bypass via `require_project_action_for_agent`.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;
    let (tid, _project) = resolve_tenant_and_project_for_agent(&state, agent_id).await?;
    if !op.role.is_super_admin()
        && op.tenant_id != tid.to_string()
        && op.tenant_id != agentum_core::SYSTEM_TENANT_ID_STR
    {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }
    // workspaces_pg_pool is a native PgPool — supports Vec<String> / chrono
    // decoding which the AnyPool used by state.pool cannot.
    let pool = &state.workspaces_pg_pool;
    let row = sqlx::query_as::<_, IdentityModelRow>(
        r#"SELECT primary_key,
                  label,
                  label_plural,
                  resolution,
                  slice_dims,
                  rules,
                  threads,
                  updated_by_email,
                  updated_at
             FROM identity_models
            WHERE tenant_id = $1 AND agent_id = $2"#,
    )
    .bind(tid)
    .bind(agent_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    match row {
        Some(r) => Ok(Json(r.into_model())),
        None => Ok(Json(IdentityModel::empty_default())),
    }
}

async fn put_identity_model(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<IdentityModel>,
) -> Result<Json<IdentityModel>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    // OPEN-16 — project-RBAC gate. Replaces the inline tenant-scope check:
    // cross-tenant → NotFound (existence-masking, identical to the old check);
    // unattached agent → 403; no project grant → 403. The legacy
    // `is_super_admin()` / SYSTEM_TENANT bypass is intentionally removed — a
    // bare TenantSuperAdmin with no workspace/project grant now 403s here.
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tid = Uuid::parse_str(&scope.tenant_id)
        .map_err(|e| ApiError(AgentumError::Config(format!("tenant_id parse: {e}"))))?;

    if body.label.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "label must not be empty".into(),
        )));
    }
    if body.label_plural.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "label_plural must not be empty".into(),
        )));
    }
    if body.slice_dims.len() > 8 {
        return Err(ApiError(AgentumError::Config(format!(
            "slice_dims too long ({}): max 8 per design page-identity-model.jsx:37",
            body.slice_dims.len()
        ))));
    }
    for required in ["audit", "cedar", "alerts", "dashboards"] {
        let v = body.threads.get(required);
        if !v.map(|x| x.is_object()).unwrap_or(false) {
            return Err(ApiError(AgentumError::Config(format!(
                "threads.{required} must be an object like {{ \"on\": bool }}"
            ))));
        }
    }
    // R39 part A: reject malformed `rules` at the write boundary rather than
    // accepting arbitrary JSONB that would silently no-op at classification
    // time. Each value must parse as a `MatchPredicate`.
    IdentityModel::parse_rules(&body.rules).map_err(ApiError)?;

    let pool = &state.workspaces_pg_pool;
    let row = sqlx::query_as::<_, IdentityModelRow>(
        r#"INSERT INTO identity_models
                (tenant_id, agent_id, primary_key, label, label_plural,
                 resolution, slice_dims, rules, threads,
                 updated_by_email, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
       ON CONFLICT (tenant_id, agent_id) DO UPDATE
              SET primary_key      = EXCLUDED.primary_key,
                  label            = EXCLUDED.label,
                  label_plural     = EXCLUDED.label_plural,
                  resolution       = EXCLUDED.resolution,
                  slice_dims       = EXCLUDED.slice_dims,
                  rules            = EXCLUDED.rules,
                  threads          = EXCLUDED.threads,
                  updated_by_email = EXCLUDED.updated_by_email,
                  updated_at       = EXCLUDED.updated_at
       RETURNING primary_key,
                 label,
                 label_plural,
                 resolution,
                 slice_dims,
                 rules,
                 threads,
                 updated_by_email,
                 updated_at"#,
    )
    .bind(tid)
    .bind(agent_id)
    .bind(body.primary_key.as_deref())
    .bind(&body.label)
    .bind(&body.label_plural)
    .bind(&body.resolution)
    .bind(&body.slice_dims)
    .bind(&body.rules)
    .bind(&body.threads)
    .bind(&op.email)
    .fetch_one(pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: tid.to_string(),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "identity_model.update".to_string(),
            resource: format!("agent://{agent_id}/identity-model"),
            outcome: "success".to_string(),
            detail: serde_json::json!({
                "primary_key": body.primary_key,
                "label": body.label,
                "label_plural": body.label_plural,
                "slice_dims_len": body.slice_dims.len(),
                "threads": body.threads,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(row.into_model()))
}

#[derive(sqlx::FromRow)]
struct IdentityModelRow {
    primary_key: Option<String>,
    label: String,
    label_plural: String,
    resolution: JsonValue,
    slice_dims: Vec<String>,
    rules: JsonValue,
    threads: JsonValue,
    updated_by_email: String,
    updated_at: chrono::DateTime<chrono::Utc>,
}

impl IdentityModelRow {
    fn into_model(self) -> IdentityModel {
        IdentityModel {
            primary_key: self.primary_key,
            label: self.label,
            label_plural: self.label_plural,
            resolution: self.resolution,
            slice_dims: self.slice_dims,
            rules: self.rules,
            threads: self.threads,
            updated_by_email: self.updated_by_email,
            updated_at: Some(self.updated_at),
        }
    }
}

/// Load the stored identity model for `(tenant, agent)`, or `None` when no
/// row exists (R39). Consumed by the scope-classification read path and the
/// PDP bundle / central evaluate paths to make the model's `threads` +
/// `rules` load-bearing. Uses the native `workspaces_pg_pool` (Vec<String>
/// / chrono decoding) like the CRUD handlers above.
///
/// Not memoized: the list-scopes path is not hot (one indexed query per
/// request), and the bundle path already pays multiple Postgres round-trips.
/// If a future hot caller appears, wrap this in a small TTL LRU.
pub(crate) async fn load_identity_model_for_agent(
    state: &AppState,
    tenant_id: Uuid,
    agent_id: Uuid,
) -> Result<Option<IdentityModel>, AgentumError> {
    let row = sqlx::query_as::<_, IdentityModelRow>(
        r#"SELECT primary_key,
                  label,
                  label_plural,
                  resolution,
                  slice_dims,
                  rules,
                  threads,
                  updated_by_email,
                  updated_at
             FROM identity_models
            WHERE tenant_id = $1 AND agent_id = $2"#,
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_optional(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(row.map(IdentityModelRow::into_model))
}

/// Primary keys (identity-model `primary_key` values) configured by ANY
/// agent in `tenant_id` whose `alerts` thread is currently OFF (R39 part C).
/// Used by the alert-rule install guard to surface a non-fatal warning when
/// a rule references `dim_<primary_key>` for a customer dimension whose
/// alerts thread the operator hasn't turned on. Rows with a null primary key
/// or alerts thread ON are excluded. A query failure degrades to an empty
/// vec — the guard is advisory, never a hard block.
pub(crate) async fn alerts_off_primary_keys_for_tenant(
    state: &AppState,
    tenant_id: Uuid,
) -> Vec<String> {
    let rows = sqlx::query_as::<_, IdentityModelRow>(
        r#"SELECT primary_key,
                  label,
                  label_plural,
                  resolution,
                  slice_dims,
                  rules,
                  threads,
                  updated_by_email,
                  updated_at
             FROM identity_models
            WHERE tenant_id = $1 AND primary_key IS NOT NULL"#,
    )
    .bind(tenant_id)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .unwrap_or_default();

    rows.into_iter()
        .map(IdentityModelRow::into_model)
        .filter(|m| !m.thread_on("alerts"))
        .filter_map(|m| m.primary_key)
        .collect()
}

/// M3/G14 — every identity-model `primary_key` declared by ANY agent in
/// `tenant_id` (i.e. the tenant's declared customer-dimension names). Used by
/// the tenant-aggregate Customers-tab gate so a tenant that declared
/// `account_id`/`merchant_id` as its customer dimension is recognised as a
/// customer dimension even when it is not one of the legacy canonical names.
/// A query failure degrades to an empty vec (gate falls back to the legacy
/// allow-list).
pub(crate) async fn primary_keys_for_tenant(state: &AppState, tenant_id: Uuid) -> Vec<String> {
    sqlx::query_scalar::<_, String>(
        r#"SELECT DISTINCT primary_key
             FROM identity_models
            WHERE tenant_id = $1 AND primary_key IS NOT NULL"#,
    )
    .bind(tenant_id)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .unwrap_or_default()
}

/// M3/G14 — map a declared dimension NAME to its internal ClickHouse column
/// (`dim_<name>`), sanitising to `[a-z0-9_]` so a column name interpolated into
/// audit SQL is always an internal-derived identifier, never raw caller input.
/// Matches how the dimension materialiser names `dim_*` columns.
pub(crate) fn customer_dim_column(dimension: &str) -> String {
    let sanitized: String = dimension
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
        .collect();
    format!("dim_{sanitized}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn model_with_rules(primary_key: Option<&str>, rules: JsonValue) -> IdentityModel {
        IdentityModel {
            primary_key: primary_key.map(str::to_string),
            rules,
            ..IdentityModel::empty_default()
        }
    }

    #[test]
    fn customer_dim_column_sanitises_to_internal_name() {
        // Legit declared dimensions map 1:1 to their `dim_*` column.
        assert_eq!(customer_dim_column("account_id"), "dim_account_id");
        assert_eq!(
            customer_dim_column("derived_customer"),
            "dim_derived_customer"
        );
        assert_eq!(customer_dim_column("merchant_id"), "dim_merchant_id");
        // Anything outside `[a-z0-9_]` is stripped — a SQL-injection payload
        // can never survive into the interpolated column name.
        // Uppercase is STRIPPED (not lowercased), so the `FROM` keyword
        // vanishes entirely — punctuation, spaces and uppercase can never
        // survive into the interpolated column name.
        assert_eq!(
            customer_dim_column("x, ts) FROM audit_events; --"),
            "dim_xtsaudit_events"
        );
        assert_eq!(customer_dim_column("a'b"), "dim_ab");
        assert_eq!(customer_dim_column("Account"), "dim_ccount");
    }

    #[test]
    fn parse_rules_accepts_class_to_predicate_map() {
        let rules = json!({
            "free": { "leaf": { "field": "customer_tier", "op": "eq", "value": "free" } },
            "vip":  { "leaf": { "field": "customer_tier", "op": "eq", "value": "enterprise" } },
        });
        let parsed = IdentityModel::parse_rules(&rules).expect("valid rules parse");
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn parse_rules_rejects_malformed_predicate() {
        // `op` is not a known MatchOp token.
        let rules = json!({
            "free": { "leaf": { "field": "customer_tier", "op": "approximately", "value": "free" } },
        });
        assert!(matches!(
            IdentityModel::parse_rules(&rules),
            Err(AgentumError::Config(_))
        ));
        // Non-object top-level rules also rejected.
        assert!(matches!(
            IdentityModel::parse_rules(&json!(["nope"])),
            Err(AgentumError::Config(_))
        ));
    }

    #[test]
    fn parse_rules_treats_empty_object_and_null_as_no_rules() {
        assert!(IdentityModel::parse_rules(&json!({})).unwrap().is_empty());
        assert!(IdentityModel::parse_rules(&JsonValue::Null)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn classify_metadata_returns_first_matching_class() {
        let model = model_with_rules(
            Some("merchant_id"),
            json!({
                "free": { "leaf": { "field": "customer_tier", "op": "eq", "value": "free" } },
                "vip":  { "leaf": { "field": "customer_tier", "op": "eq", "value": "enterprise" } },
            }),
        );
        assert_eq!(
            model.classify_metadata(&json!({ "customer_tier": "free" })),
            Some("free".to_string())
        );
        assert_eq!(
            model.classify_metadata(&json!({ "customer_tier": "enterprise" })),
            Some("vip".to_string())
        );
        // No rule matches → None (caller falls back to hard-coded logic).
        assert_eq!(
            model.classify_metadata(&json!({ "customer_tier": "scale" })),
            None
        );
    }

    #[test]
    fn empty_default_dashboards_on() {
        // R51a: never-configured agents must still surface the Customers tab.
        let model = IdentityModel::empty_default();
        assert!(model.thread_on("dashboards"));
        // The other three threads stay off-by-default.
        assert!(!model.thread_on("audit"));
        assert!(!model.thread_on("cedar"));
        assert!(!model.thread_on("alerts"));
    }

    #[test]
    fn thread_on_reads_toggle() {
        let mut model = IdentityModel::empty_default();
        assert!(!model.thread_on("cedar"));
        model.threads = json!({ "cedar": { "on": true }, "alerts": { "on": false } });
        assert!(model.thread_on("cedar"));
        assert!(!model.thread_on("alerts"));
        assert!(!model.thread_on("missing"));
    }
}
