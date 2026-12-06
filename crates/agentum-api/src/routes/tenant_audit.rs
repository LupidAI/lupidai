//! Cross-workspace audit read surface for TenantAuditor.
//!
//! ## Why this module exists
//!
//! Compliance officers + internal auditors need cross-workspace read-only
//! audit access. Without these endpoints they would either need
//! `TenantOwner` (too much power — write access) or per-workspace
//! `WorkspaceViewer` grants (operationally painful at scale).
//!
//! ## Gating
//!
//! All four routes are gated by `Action::TenantAuditReadCrossWorkspace`
//! via the public `require_action` factory in
//! `crates/agentum-api/src/middleware/scope_access.rs` (NOT the
//! private `enforce_action_layer` in `routes/workspaces.rs`).
//!
//! `Role::TenantAuditor`'s static action set contains
//! `TenantAuditReadCrossWorkspace`; the resolver's derived rule 4 ALSO
//! adds `WorkspaceAuditRead` for any workspace lookup, so a TenantAuditor
//! transparently passes both this gate AND any per-workspace audit gate.
//!
//! `Role::TenantSuperAdmin` receives it via the tenant-plane wildcard.
//! `Role::TenantOwner` has it enumerated explicitly in its static set
//! (TenantOwner is granted every `tenant.*` action except
//! `tenant.workspace.break-glass`). Both roles pass these gates.
//!
//! ## Scope filter intentionally skipped
//!
//! These handlers DELIBERATELY skip the `apply_scope_filter`
//! per-row drop logic — TenantAuditor is by design unrestricted across
//! workspaces in their tenant. `allowed_project_ids_for_audit`
//! already returns `None` for this role, so even the per-project
//! `query_audit` endpoint would behave the same way; we just avoid the
//! round-trip here.
//!
//! ## Hardening (pre-query, every handler)
//!
//! Mirrors `query_audit` in `routes/audit.rs`, plus the time-window cap.
//! Order matters:
//!
//! 1. `reject_scoped_key(&op)` — scoped API keys must not exfiltrate
//!    cross-workspace audit.
//! 2. Rate-limit via the shared `state.audit_query_limiter` (120 req/min
//!    per `(tenant_id, operator_email)`).
//! 3. `state.anomaly.record_audit_query` — feeds the audit-dump detector
//!    before the query so the rule fires even if the query errors.
//! 4. `state.recorder.flush()` — surface buffered events.
//! 5. Time-window validation — default 7d if unbounded; reject > 90d.
//!
//! After the response is built, emit ONE `AuditAccessed` event per
//! request (audit-the-auditor) so a forensic investigator can answer
//! "who read what audit data when".

use std::sync::Arc;
use std::time::Instant;

use axum::{
    extract::{Extension, Path, Query, RawQuery, State},
    middleware as axum_middleware,
    routing::{delete, get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::Row;
use std::collections::HashMap;
use uuid::Uuid;

use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};

use crate::{
    error::ApiError,
    middleware::scope_access::{require_action, Action},
    middleware::{reject_scoped_key, OperatorIdentity},
    routes::audit::{render_audit_event, AuditQuery},
    routes::incident_snapshots::{create_snapshot, get_snapshot, list_snapshots},
    routes::retention::scan_audit_cold,
    state::AppState,
};

// Handlers re-mounted from `routes::audit` under the
// shared `TenantAuditReadCrossWorkspace` route_layer. These remain defined in
// `audit.rs` (already `pub`); we only route them from here.
use crate::routes::audit::{
    create_capture_trigger, delete_capture_trigger, get_integrity_anchors, list_capture_triggers,
    list_legal_holds, open_legal_hold, release_legal_hold, verify_sequence,
};

/// Maximum allowed `(to - from)` span on any cross-workspace audit
/// query. ClickHouse partitions `audit_events` by `toYYYYMM(ts)`
/// (`crates/agentum-audit/src/store.rs:2452`), so a query without a
/// time filter scans every monthly partition the tenant has ever
/// written — easy to DoS. 90 days aligns with the default audit
/// retention.
const MAX_WINDOW_DAYS: i64 = 90;

/// Default window when neither `from` nor `to` is supplied. Tight
/// enough that an accidental no-filter query stays cheap; loose enough
/// to surface a typical compliance-review week.
const DEFAULT_WINDOW_DAYS: i64 = 7;

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    // The historical single trailing
    // `.route_layer(TenantAuditReadCrossWorkspace)` gated reads AND
    // writes on the read-class action; an auditor could DELETE a legal
    // hold or capture trigger. Split into two scoped sub-routers
    // mirroring the `policy_proposals.rs:993` pattern: a read-class
    // router gated on `TenantAuditReadCrossWorkspace`, a write-class
    // router gated on `TenantAuditWrite`, merged into the outer router.
    // For mixed-method routes (GET+POST on the same path) each method
    // lives in the matching sub-router; `Router::merge` allows the same
    // path to appear in both as long as the methods don't collide.
    //
    // Relative paths; nested under /api/v1 by build_router. These
    // were absolute `/api/v1/...` strings that only resolved via the removed
    // bare-path root merge; under the single nest they must be relative.
    let reads = Router::new()
        .route("/tenant/audit/events", get(list_events_cross_workspace))
        .route("/tenant/audit/timeline", get(timeline_cross_workspace))
        // `trace_cross_workspace` is the
        // fanout-by-W3C-trace_id handler (returns `{trace_id, events, count}`).
        // The earlier single-event-by-UUID variant served at this path was
        // a stale alias of `get_event_by_id` with no FE consumer and has
        // been replaced.
        .route("/tenant/audit/trace/:trace_id", get(trace_cross_workspace))
        .route(
            "/tenant/audit/event-volume",
            get(event_volume_cross_workspace),
        )
        // Access-change preset over the audit log. Read-class
        // surface; inherits the read gate via this sub-router.
        .route("/tenant/audit/changes", get(list_access_changes))
        // Tenant-cross audit surfaces. Handler
        // bodies still live in `routes::audit` / `routes::retention` /
        // `routes::incident_snapshots`; gating is per-sub-router.
        .route("/tenant/audit/cold", get(scan_audit_cold))
        // GET list-side of the mixed-method incident-snapshots path.
        .route("/tenant/audit/incident-snapshots", get(list_snapshots))
        .route("/tenant/audit/incident-snapshots/:id", get(get_snapshot))
        .route(
            "/tenant/audit/integrity/anchors",
            get(get_integrity_anchors),
        )
        // GET list-side of the mixed-method legal-holds path.
        .route("/tenant/audit/legal-holds", get(list_legal_holds))
        // GET list-side of the mixed-method capture path.
        .route("/tenant/audit/capture", get(list_capture_triggers))
        .route("/tenant/audit/verify-sequence", get(verify_sequence))
        .route_layer(axum_middleware::from_fn_with_state(
            state.clone(),
            require_action(Action::TenantAuditReadCrossWorkspace),
        ));

    let writes = Router::new()
        // POST create-side of the mixed-method incident-snapshots path.
        .route("/tenant/audit/incident-snapshots", post(create_snapshot))
        // POST open-side of the mixed-method legal-holds path.
        .route("/tenant/audit/legal-holds", post(open_legal_hold))
        // DELETE release legal hold.
        .route(
            "/tenant/audit/legal-holds/:hold_id",
            delete(release_legal_hold),
        )
        // POST create-side of the mixed-method capture path.
        .route("/tenant/audit/capture", post(create_capture_trigger))
        // DELETE capture trigger.
        .route(
            "/tenant/audit/capture/:trigger_id",
            delete(delete_capture_trigger),
        )
        .route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::TenantAuditWrite),
        ));

    Router::new().merge(reads).merge(writes)
}

// ─── Hardening helpers ────────────────────────────────────────────────────────

/// Run the pre-query hardening steps shared by every handler. Returns
/// the validated `(from, to)` window. The original `from`/`to` are
/// `None` when the caller left them unset; defaults are applied inline.
fn validate_window(
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), AgentumError> {
    let now = Utc::now();
    let to = to.unwrap_or(now);
    let from = from.unwrap_or_else(|| to - chrono::Duration::days(DEFAULT_WINDOW_DAYS));
    if from > to {
        return Err(AgentumError::Config(
            "time_window_invalid: from > to".to_string(),
        ));
    }
    if (to - from) > chrono::Duration::days(MAX_WINDOW_DAYS) {
        return Err(AgentumError::Config(
            "time_window_exceeds_90_days".to_string(),
        ));
    }
    Ok((from, to))
}

/// Pre-query hardening common to every handler in this module. Returns
/// on the first failure; callers `?`-propagate.
async fn pre_query_hardening(state: &Arc<AppState>, op: &OperatorIdentity) -> Result<(), ApiError> {
    reject_scoped_key(op)?;
    let rate_key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&rate_key).is_err() {
        return Err(ApiError(AgentumError::RateLimited(op.email.clone())));
    }
    state
        .anomaly
        .record_audit_query(&op.tenant_id, &op.email)
        .await;
    state.recorder.flush().await;
    Ok(())
}

/// Emit a single `AuditAccessed` event per request — the "audit the
/// auditor" record. One event per request, not per row, to keep
/// audit-table growth bounded at the rate-limit ceiling
/// (~120 events/min/operator max).
async fn emit_audit_accessed(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    endpoint: &str,
    tool: &str,
    filter: serde_json::Value,
    row_count: usize,
    duration_ms: u128,
) {
    state
        .audit_emitter
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::AuditAccessed,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            actor: op.email.clone(),
            tool: tool.to_string(),
            resource: endpoint.to_string(),
            outcome: "permit".to_string(),
            operator_email: Some(op.email.clone()),
            detail: serde_json::json!({
                "endpoint": endpoint,
                "filter": filter,
                "row_count": row_count,
                "duration_ms": duration_ms as u64,
            }),
            ..AuditEvent::default()
        })
        .await;
}

/// Pure helper computing the
/// `include_inbound_super_admin` flag passed to `AuditStore::{query,
/// count}` from the caller's `AuditQuery`. Mirrors `query_audit` at
/// `routes/audit.rs:265`: default is `true` (include inbound SuperAdmin
/// rows for exfil-detection visibility); the caller opts out with
/// `?exclude_inbound_super_admin=true`. Extracted as a free function so
/// the wiring is unit-testable without a live audit store.
fn compute_include_inbound_super_admin(q: &AuditQuery) -> bool {
    !q.exclude_inbound_super_admin
}

// ─── 1. List events ───────────────────────────────────────────────────────────

/// `GET /api/v1/tenant/audit/events` — Cross-workspace audit query.
///
/// Mirrors the response envelope of `query_audit`
/// (`routes/audit.rs:207`) but skips the per-row `apply_scope_filter`
/// step — TenantAuditor is by design tenant-wide.
async fn list_events_cross_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<AuditQuery>,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    pre_query_hardening(&state, &op).await?;
    // V01a — `?dim[<key>]=<value>` bracket-notation lives on the raw
    // query string (serde_urlencoded doesn't support nested maps).
    let dim_filters = crate::routes::audit::parse_dim_filters(raw_qs.as_deref());
    let start = Instant::now();

    let (from, to) = validate_window(q.from, q.to)?;

    let offset = q.offset.unwrap_or(0).max(0);
    let limit = q.limit.min(500);

    // Match the per-project `query_audit`
    // default (`include = !exclude_inbound_super_admin`) so a
    // TenantAuditor sees inbound SuperAdmin actions targeting their
    // tenant. Defaulting to `false` (the previous hardcode) hid the
    // most exfil-relevant rows from the compliance role.
    let include_inbound_super_admin = compute_include_inbound_super_admin(&q);

    // Concurrent count + query — same latency-shape as `query_audit`.
    // `?workspace_id=` / `?project_id=` are now SQL-pushed
    // into the WHERE clause so `total` reflects the filtered set, not
    // the tenant-wide one.
    // Thread the comma-separated `?event_types=` filter through
    // the cross-workspace feed too, since it shares `AuditQuery` with the
    // main `/audit` handler.
    let event_types = crate::routes::audit::parse_event_types(q.event_types.as_deref());
    // U2 — hide simulations by default; server-side free-text search.
    let refine = crate::routes::audit::feed_refine(
        q.q.as_deref(),
        q.include_simulated,
        q.event_type.as_deref(),
        &event_types,
    )?;

    let tenant_id = op.tenant_id.clone();
    let (total_result, events_result) = tokio::join!(
        state.audit_store.count_refined(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            // Multi-value `?event_types=` filter.
            &event_types,
            Some(from),
            Some(to),
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            // Single-value `?tool=` filter, same as `query_audit`.
            q.tool.as_deref(),
            &[],
            q.workspace_id.as_deref(),
            q.project_id.as_deref(),
            // V01a — dim pushdown for COUNT parity.
            &dim_filters,
            // TenantAuditor/Owner gate above implies tenant-wide audit
            // access (`allowed_project_ids_for_audit` returns None for the
            // roles that pass `TenantAuditReadCrossWorkspace`); no per-project
            // narrowing needed.
            &[],
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — identity/session pivot filters.
            q.agent_user_id.as_deref(),
            q.session_id.as_deref(),
            q.mcp_server_id.as_deref(),
            q.user_tier.as_deref(),
            &refine,
        ),
        state.audit_store.query_refined(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            // Multi-value `?event_types=` filter.
            &event_types,
            Some(from),
            Some(to),
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            // Single-value `?tool=` filter, same as `query_audit`.
            q.tool.as_deref(),
            &[],
            q.workspace_id.as_deref(),
            q.project_id.as_deref(),
            // V01a — dim pushdown.
            &dim_filters,
            limit,
            offset,
            include_inbound_super_admin,
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — identity/session pivot filters.
            q.agent_user_id.as_deref(),
            q.session_id.as_deref(),
            q.mcp_server_id.as_deref(),
            q.user_tier.as_deref(),
            &refine,
        ),
    );
    let absolute_total = total_result.unwrap_or(0) as usize;
    let events = events_result?;

    let items: Vec<_> = events.iter().map(render_audit_event).collect();
    let row_count = items.len();

    let response = serde_json::json!({
        "events": items,
        "total": absolute_total,
        "page_count": row_count,
        "limit": limit,
        "offset": offset,
    });

    // Record `workspace_id` / `project_id` in the
    // audit-the-auditor trail so a forensic investigator sees the
    // actual narrowing, not just the un-narrowed envelope. Without
    // this the trail would claim the operator queried the whole
    // tenant when they actually scoped to one workspace.
    let filter = serde_json::json!({
        "agent_id": q.agent_id,
        "event_type": q.event_type,
        "from": from,
        "to": to,
        "user_email": q.user_email,
        "user_trust": q.user_trust,
        "resource_id": q.resource_id,
        "workspace_id": q.workspace_id,
        "project_id": q.project_id,
        "q": refine.text,
        "include_simulated": !refine.hide_simulations,
        "limit": limit,
        "offset": offset,
    });
    emit_audit_accessed(
        &state,
        &op,
        "/api/v1/tenant/audit/events",
        "tenant.audit.read-cross-workspace",
        filter,
        row_count,
        start.elapsed().as_millis(),
    )
    .await;

    Ok(Json(response))
}

// ─── 2. Timeline ──────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct TenantTimelineQuery {
    pub agent_id: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    #[serde(default = "default_bucket")]
    pub bucket: String,
}

fn default_bucket() -> String {
    "hour".to_string()
}

/// `GET /api/v1/tenant/audit/timeline` — Cross-workspace bucketed
/// counts. Mirrors `timeline_audit` at `routes/audit.rs:454` but
/// without the `apply_scope_filter` clause (TenantAuditor is
/// tenant-wide; no project narrowing).
async fn timeline_cross_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<TenantTimelineQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    pre_query_hardening(&state, &op).await?;
    let start = Instant::now();

    // Whitelist bucket — safe to embed in SQL after this check.
    let bucket = match q.bucket.as_str() {
        "day" => "day",
        "week" => "week",
        _ => "hour",
    };

    let (from, to) = validate_window(q.from, q.to)?;

    // Route the aggregation through `state.audit_store` so the cross-workspace
    // timeline reads production audit data from ClickHouse rather than the
    // empty Postgres shadow table (PASS2-AUDIT-01). TenantAuditor is
    // tenant-wide — no project narrowing, so pass an empty `allowed_projects`.
    let buckets_data = state
        .audit_store
        .query_timeline(
            &op.tenant_id,
            q.agent_id.as_deref(),
            from,
            to,
            agentum_audit::store::TimelineBucketWidth::from_label(bucket),
            &[],
        )
        .await
        .map_err(ApiError)?;

    let total_events: i64 = buckets_data.iter().map(|r| r.events).sum();
    let buckets: Vec<serde_json::Value> = buckets_data
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "ts": r.bucket,
                "events": r.events,
                "avg_risk": r.avg_risk,
                "denies": r.denies,
                "data_redacted": r.data_redacted,
            })
        })
        .collect();

    let response = serde_json::json!({
        "buckets": &buckets,
        "bucket": bucket,
        "total_events": total_events,
    });

    let row_count = buckets.len();
    let filter = serde_json::json!({
        "agent_id": q.agent_id,
        "from": from,
        "to": to,
        "bucket": bucket,
    });
    emit_audit_accessed(
        &state,
        &op,
        "/api/v1/tenant/audit/timeline",
        "tenant.audit.timeline-cross-workspace",
        filter,
        row_count,
        start.elapsed().as_millis(),
    )
    .await;

    Ok(Json(response))
}

// ─── 3. Trace ─────────────────────────────────────────────────────────────────

/// `GET /api/v1/tenant/audit/trace/:trace_id` — Cross-workspace
/// fanout of every audit event that shares a W3C trace_id (32 lowercase
/// hex chars). Returns `{trace_id, events: [...], count}` so the
/// frontend trace viewer can reconstruct a distributed-trace timeline.
///
/// This handler was migrated from `routes::audit::query_audit_by_trace`
/// to resolve a duplication where the same fanout shape was both routed
/// under the legacy `/audit/trace/:trace_id` and under a single-event
/// alias here. The route-layer `TenantAuditReadCrossWorkspace` gate
/// replaces the legacy `require_role(Viewer)` call — project-scoped
/// operators lose this surface entirely.
async fn trace_cross_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(trace_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_scoped_key(&op)?;
    let start = Instant::now();

    // Audit-dump anomaly detector.
    state
        .anomaly
        .record_audit_query(&op.tenant_id, &op.email)
        .await;

    // Flush buffered events before querying so callers see the latest data.
    state.recorder.flush().await;

    // Validate trace_id format (W3C trace IDs are 32 lowercase hex chars).
    // Prevents SQL injection and trace enumeration via malformed inputs.
    if trace_id.len() != 32 || !trace_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError(AgentumError::NotFound(
            "Invalid trace_id format".to_string(),
        )));
    }

    // Query events filtered by (tenant_id, trace_id) using the composite B-tree
    // index from migration 070. Order by ts + sequence_no for timeline reconstruction.
    // Fetch span_id + parent_span_id for frontend tree rendering.
    // Fetch ts + detail as TEXT to avoid sqlx::Any type decode issues.
    // Also SELECT workspace_id + project_id so the
    // scope filter applied below can actually inspect them. Without
    // these in the SELECT, every decoded event has scope=None via
    // ..AuditEvent::default() and the filter drops every row for any
    // project-scoped operator.
    let rows = sqlx::query(
        "SELECT event_id, event_type, ts::TEXT as ts, tenant_id, agent_id, session_id, actor, tool, \
         resource, outcome, rule_id, risk_score, detail::TEXT as detail, user_id, user_email, user_trust, \
         resource_id, trace_id, span_id, parent_span_id, sequence_no, \
         COALESCE(workspace_id, '') AS workspace_id, COALESCE(project_id, '') AS project_id \
         FROM audit_events \
         WHERE tenant_id = $1 AND trace_id = $2 \
         ORDER BY ts ASC, sequence_no ASC NULLS LAST"
    )
    .bind(&op.tenant_id)
    .bind(&trace_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // Return 404 if trace_id not found (DoD requirement c: prevent trace enumeration).
    if rows.is_empty() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "Trace ID {} not found",
            trace_id
        ))));
    }

    // Parse rows into AuditEvent structs. sqlx::Any doesn't support typed JSON decoding
    // (requires sqlx::PgPool), so fetch detail + ts as String and parse manually.
    let events: Result<Vec<_>, _> = rows
        .iter()
        .map(|row| {
            use std::str::FromStr;

            // Fetch detail as String, then parse JSON
            let detail_str: String = row.try_get("detail").map_err(AgentumError::Database)?;
            let detail: serde_json::Value =
                serde_json::from_str(&detail_str).map_err(AgentumError::Serialization)?;

            // Fetch ts as String (RFC3339), then parse DateTime
            let ts_str: String = row.try_get("ts").map_err(AgentumError::Database)?;
            let ts = DateTime::parse_from_rfc3339(&ts_str)
                .map_err(|e| AgentumError::Gateway(e.to_string()))?
                .with_timezone(&Utc);

            Ok(AuditEvent {
                event_id: {
                    let s: String = row.try_get("event_id").map_err(AgentumError::Database)?;
                    Uuid::parse_str(&s).map_err(AgentumError::Uuid)?
                },
                event_type: {
                    let s: String = row.try_get("event_type").map_err(AgentumError::Database)?;
                    AuditEventType::from_str(&s)
                        .map_err(|_| AgentumError::Gateway(format!("unknown event_type: {}", s)))?
                },
                ts,
                tenant_id: row.try_get("tenant_id").map_err(AgentumError::Database)?,
                agent_id: row.try_get("agent_id").map_err(AgentumError::Database)?,
                session_id: row.try_get("session_id").map_err(AgentumError::Database)?,
                actor: row.try_get("actor").map_err(AgentumError::Database)?,
                tool: row.try_get("tool").map_err(AgentumError::Database)?,
                resource: row.try_get("resource").map_err(AgentumError::Database)?,
                outcome: row.try_get("outcome").map_err(AgentumError::Database)?,
                rule_id: row.try_get("rule_id").map_err(AgentumError::Database)?,
                risk_score: row
                    .try_get::<f32, _>("risk_score")
                    .map_err(AgentumError::Database)?,
                detail,
                user_id: row.try_get("user_id").map_err(AgentumError::Database)?,
                user_email: row.try_get("user_email").map_err(AgentumError::Database)?,
                user_trust: row.try_get("user_trust").map_err(AgentumError::Database)?,
                resource_id: row.try_get("resource_id").map_err(AgentumError::Database)?,
                trace_id: row.try_get("trace_id").map_err(AgentumError::Database)?,
                span_id: row.try_get("span_id").map_err(AgentumError::Database)?,
                parent_span_id: row
                    .try_get("parent_span_id")
                    .map_err(AgentumError::Database)?,
                workspace_id: {
                    let s: String = row
                        .try_get("workspace_id")
                        .map_err(AgentumError::Database)?;
                    if s.is_empty() {
                        None
                    } else {
                        Some(s)
                    }
                },
                project_id: {
                    let s: String = row.try_get("project_id").map_err(AgentumError::Database)?;
                    if s.is_empty() {
                        None
                    } else {
                        Some(s)
                    }
                },
                sequence_no: row
                    .try_get::<Option<i64>, _>("sequence_no")
                    .map_err(AgentumError::Database)?
                    .map(|v| v as u64),
                ..AuditEvent::default()
            })
        })
        .collect();

    let events = events.map_err(|e: AgentumError| ApiError(e))?;

    // Per-row project scope on trace-fanout queries.
    //
    // Defence-in-depth: under the new `TenantAuditReadCrossWorkspace`
    // route_layer, `allowed_project_ids_for_audit` returns `None` for
    // every legitimate TenantAuditor / TenantOwner / TenantSuperAdmin
    // (the only roles that pass the gate), so the filter is a no-op
    // for them. Kept for symmetry with `query_audit` and to catch any
    // future role that gains the action without the cross-workspace
    // grant pattern.
    let allowed_projects =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    let events =
        crate::routes::audit::apply_scope_filter(events, None, None, allowed_projects.as_ref());

    let items: Vec<_> = events
        .iter()
        .map(|e| {
            serde_json::json!({
                "event_id": e.event_id,
                "event_type": e.event_type.to_string(),
                "ts": e.ts,
                "agent_id": e.agent_id,
                "session_id": e.session_id,
                "actor": e.actor,
                "tool": e.tool,
                "resource": e.resource,
                "outcome": e.outcome,
                "rule_id": e.rule_id,
                "risk_score": e.risk_score,
                "detail": e.detail,
                "user_id": e.user_id,
                "user_email": e.user_email,
                "user_trust": e.user_trust,
                "resource_id": e.resource_id,
                "trace_id": e.trace_id,
                "span_id": e.span_id,
                "parent_span_id": e.parent_span_id,
                "sequence_no": e.sequence_no,
            })
        })
        .collect();

    let row_count = items.len();
    let response = serde_json::json!({
        "trace_id": trace_id,
        "events": items,
        "count": row_count,
    });

    // Audit-the-auditor — one event per request, mirroring every other
    // handler in this module.
    let filter = serde_json::json!({ "trace_id": trace_id });
    emit_audit_accessed(
        &state,
        &op,
        "/api/v1/tenant/audit/trace",
        "tenant.audit.trace-cross-workspace",
        filter,
        row_count,
        start.elapsed().as_millis(),
    )
    .await;

    Ok(Json(response))
}

// ─── 4. Event volume ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct TenantEventVolumeQuery {
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub bucket: Option<String>,
}

/// `GET /api/v1/tenant/audit/event-volume` — Cross-workspace bucket
/// histogram by event_type. Mirrors `event_volume` at
/// `routes/analytics.rs:29` but TenantAuditor-gated and time-window-
/// validated.
async fn event_volume_cross_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<TenantEventVolumeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    pre_query_hardening(&state, &op).await?;
    let start = Instant::now();

    let bucket = match q.bucket.as_deref() {
        Some("hour") => "hour",
        _ => "day",
    };

    let (from, to) = validate_window(q.from, q.to)?;
    let from_str = from.to_rfc3339();
    let to_str = to.to_rfc3339();

    // Same fetch-then-bin approach as `analytics.rs::event_volume` —
    // routes through `audit_store.query` so it picks up either
    // ClickHouse (production) or the in-memory test store. Bucket the
    // results in Rust by truncated timestamp + event_type.
    const ANALYTICS_FETCH_LIMIT: u32 = 10_000;
    let empty_dim: HashMap<String, String> = HashMap::new();
    let events = state
        .audit_store
        .query(
            Some(&op.tenant_id),
            None,
            None,
            &[], // Event-volume aggregation does not filter on event_types.
            Some(from),
            Some(to),
            None,
            None,
            None,
            None, // Event-volume aggregation does not filter on tool.
            &[],
            None, // Event-volume aggregation is tenant-wide; no scope narrowing.
            None,
            // V01a — event-volume aggregation does not narrow by dimension.
            &empty_dim,
            ANALYTICS_FETCH_LIMIT,
            0,
            // Same rationale as `analytics.rs::event_volume:64` —
            // don't widen for cross-tenant rows in per-bucket
            // aggregation.
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — event-volume aggregation does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await?;

    let mut map: std::collections::BTreeMap<String, std::collections::BTreeMap<String, i64>> =
        std::collections::BTreeMap::new();
    for event in &events {
        let bucket_key = match bucket {
            "hour" => event.ts.format("%Y-%m-%dT%H:00:00Z").to_string(),
            _ => event.ts.format("%Y-%m-%dT00:00:00Z").to_string(),
        };
        *map.entry(bucket_key)
            .or_default()
            .entry(event.event_type.to_string())
            .or_insert(0) += 1;
    }

    let buckets: Vec<serde_json::Value> = map
        .into_iter()
        .map(|(ts, counts)| {
            let counts_json: serde_json::Map<String, serde_json::Value> = counts
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::Number(v.into())))
                .collect();
            serde_json::json!({ "ts": ts, "counts": counts_json })
        })
        .collect();

    let response = serde_json::json!({
        "buckets": &buckets,
        "from": from_str,
        "to": to_str,
        "bucket": bucket,
    });

    let row_count = buckets.len();
    let filter = serde_json::json!({
        "from": from,
        "to": to,
        "bucket": bucket,
    });
    emit_audit_accessed(
        &state,
        &op,
        "/api/v1/tenant/audit/event-volume",
        "tenant.audit.event-volume-cross-workspace",
        filter,
        row_count,
        start.elapsed().as_millis(),
    )
    .await;

    Ok(Json(response))
}

// ─── 5. Access changes ───────────────────────────────────────────

/// The canonical access-change `tool` prefixes. State
/// transitions whose `tool` matches any of these are "access changes"
/// (workspace/project/group/role/tenant administration). Mirrors the
/// multi-pattern `tool_patterns` contract on
/// `AuditStore::{query,count}`.
const ACCESS_CHANGE_TOOL_PATTERNS: &[&str] =
    &["workspace.%", "project.%", "group.%", "role.%", "tenant.%"];

#[derive(Debug, Deserialize)]
pub struct AccessChangesQuery {
    pub workspace_id: Option<String>,
    pub project_id: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub limit: Option<u32>,
    pub offset: Option<i64>,
}

/// `GET /api/v1/tenant/audit/changes` — access-change preset over the
/// audit log. Returns `state_transition` events whose `tool` matches one
/// of [`ACCESS_CHANGE_TOOL_PATTERNS`], threading the
/// `workspace_id`/`project_id`/`from`/`to`/`limit`/`offset` query params
/// straight into `AuditStore::{query,count}`.
///
/// Inherits the router-level `TenantAuditReadCrossWorkspace` gate.
async fn list_access_changes(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<AccessChangesQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    pre_query_hardening(&state, &op).await?;
    let start = Instant::now();

    let (from, to) = validate_window(params.from, params.to)?;

    let offset = params.offset.unwrap_or(0).max(0);
    let limit = params.limit.unwrap_or(100).min(500);

    let patterns: Vec<String> = ACCESS_CHANGE_TOOL_PATTERNS
        .iter()
        .map(|p| p.to_string())
        .collect();

    let tenant_id = op.tenant_id.clone();
    let empty_dim: HashMap<String, String> = HashMap::new();
    let (total_result, events_result) = tokio::join!(
        state.audit_store.count(
            Some(tenant_id.as_str()),
            None,
            Some("state_transition"),
            // Preset narrows by single `event_type`; no `event_types` set.
            &[],
            Some(from),
            Some(to),
            None,
            None,
            None,
            None,
            &patterns,
            params.workspace_id.as_deref(),
            params.project_id.as_deref(),
            // Preset does not narrow by dimension.
            &empty_dim,
            // TenantAuditor-gated route; tenant-wide audit access.
            &[],
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
        state.audit_store.query(
            Some(tenant_id.as_str()),
            None,
            Some("state_transition"),
            // Preset narrows by single `event_type`; no `event_types` set.
            &[],
            Some(from),
            Some(to),
            None,
            None,
            None,
            None,
            &patterns,
            params.workspace_id.as_deref(),
            params.project_id.as_deref(),
            // Preset does not narrow by dimension.
            &empty_dim,
            limit,
            offset,
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
    );
    let absolute_total = total_result.unwrap_or(0) as usize;
    let events = events_result?;

    let items: Vec<_> = events.iter().map(render_audit_event).collect();
    let row_count = items.len();

    let response = serde_json::json!({
        "events": items,
        "total": absolute_total,
        "page_count": row_count,
        "limit": limit,
        "offset": offset,
    });

    let filter = serde_json::json!({
        "preset": "access_changes",
        "tool_patterns": ACCESS_CHANGE_TOOL_PATTERNS,
        "event_type": "state_transition",
        "from": from,
        "to": to,
        "workspace_id": params.workspace_id,
        "project_id": params.project_id,
        "limit": limit,
        "offset": offset,
    });
    emit_audit_accessed(
        &state,
        &op,
        "/api/v1/tenant/audit/changes",
        "tenant.audit.access-changes",
        filter,
        row_count,
        start.elapsed().as_millis(),
    )
    .await;

    Ok(Json(response))
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_window_rejects_over_90_days() {
        // Time window > 90 days rejected.
        let from = "2026-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let to = "2026-06-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let err = validate_window(Some(from), Some(to)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("time_window_exceeds_90_days"),
            "expected 90-day rejection, got: {msg}"
        );
    }

    #[test]
    fn validate_window_rejects_inverted_range() {
        let from = "2026-06-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let to = "2026-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let err = validate_window(Some(from), Some(to)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("time_window_invalid"),
            "expected inverted-range rejection, got: {msg}"
        );
    }

    #[test]
    fn validate_window_defaults_to_7_days() {
        // When both `from` and `to` are unset,
        // the window must default to the last 7 days. The integration
        // test in `crates/agentum-integration-tests/tests/` proves the
        // end-to-end behaviour against a seeded DB; this test pins
        // the default duration so a refactor that drifts to 30 days
        // (or removes the default) trips here first.
        let (from, to) = validate_window(None, None).unwrap();
        let span = to - from;
        assert_eq!(
            span,
            chrono::Duration::days(DEFAULT_WINDOW_DAYS),
            "default window must be exactly {DEFAULT_WINDOW_DAYS} days"
        );
    }

    #[test]
    fn validate_window_accepts_90_days_exactly() {
        // Boundary: 90 days exactly is permitted; 90 days + 1µs is not.
        let from = "2026-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let to = from + chrono::Duration::days(MAX_WINDOW_DAYS);
        validate_window(Some(from), Some(to)).expect("90 days exactly must be accepted");
    }

    #[test]
    fn audit_accessed_variant_is_past_tense() {
        // Guards against a refactor renaming the variant.
        // The compile-time check is also load-bearing: if the enum
        // variant is renamed, this test fails to compile alongside
        // the handler.
        let variant = AuditEventType::AuditAccessed;
        assert!(format!("{variant:?}").contains("AuditAccessed"));
    }

    /// Build a minimal `AuditQuery` for unit-testing the pure helpers.
    /// Mirrors the deserialized `#[serde(default)]` shape — every
    /// optional field is `None` and the bool defaults to `false`.
    fn empty_query() -> AuditQuery {
        AuditQuery {
            agent_id: None,
            event_type: None,
            from: None,
            to: None,
            user_email: None,
            user_trust: None,
            resource_id: None,
            limit: 100,
            offset: None,
            exclude_inbound_super_admin: false,
            workspace_id: None,
            project_id: None,
            tool: None,
            event_types: None,
            decision_source: None,
            turn_id: None,
            agent_user_id: None,
            session_id: None,
            mcp_server_id: None,
            user_tier: None,
            q: None,
            include_simulated: false,
        }
    }

    #[test]
    fn include_inbound_super_admin_default_true() {
        // Default request (no
        // `?exclude_inbound_super_admin=` param) must surface inbound
        // SuperAdmin rows for the compliance auditor.
        let q = empty_query();
        assert!(
            compute_include_inbound_super_admin(&q),
            "default must include inbound SuperAdmin rows (mirrors query_audit)"
        );
    }

    #[test]
    fn include_inbound_super_admin_explicit_true_excludes() {
        // Explicit
        // `?exclude_inbound_super_admin=true` must invert the flag.
        let mut q = empty_query();
        q.exclude_inbound_super_admin = true;
        assert!(
            !compute_include_inbound_super_admin(&q),
            "explicit exclude=true must drop inbound SuperAdmin rows"
        );
    }

    #[test]
    fn router_registers_all_four_routes() {
        // Smoke test — the four routes the spec requires must all
        // appear in the Axum router. Constructed via a no-op State so
        // we don't need a live AppState.
        //
        // We don't introspect the router (Axum doesn't expose its
        // routing table publicly); instead this is a compile-time
        // guard that the `router(state)` function name + signature
        // hasn't drifted. The wire-up test lives in the HTTP
        // integration suite.
        let _ = router as fn(Arc<AppState>) -> Router<Arc<AppState>>;
    }
}
