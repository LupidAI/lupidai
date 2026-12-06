//! Incident snapshots: anchor-on-event forensic capture.
//!
//! An incident snapshot is a pointer row that records "operator X (or the
//! anomaly engine) anchored a forensic capture on audit event Y, computing
//! window [Y.ts - before, Y.ts + after]". The actual events live in the
//! durable audit store (`audit_events`); this module never duplicates them.
//!
//! The `GET .../:id` endpoint reconstructs the snapshot by re-querying the
//! audit store with the stored window. Retention may have moved events to
//! cold tier between snapshot creation and retrieval — readers transparently
//! join through the existing query path.
//!
//! Auto-capture lives in `lib.rs::spawn_anomaly_auto_snapshot`, which
//! subscribes to the FlightRecorder broadcast and creates a snapshot when
//! a critical-severity anomaly event arrives.

use std::sync::Arc;

use agentum_core::{
    models::audit::{AuditEvent, AuditEventType, EventClassification, Severity},
    AgentumError,
};
use axum::{
    extract::{Extension, Path, Query, State},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

/// Default capture window: 5 minutes before the anchor, 1 minute after.
/// Chosen because most anomalies are characterised by precursor events
/// (auth failures, capability checks) leading up to the trigger; the
/// post-anchor minute catches any immediate follow-on activity.
const DEFAULT_WINDOW_BEFORE_SECS: u64 = 300;
const DEFAULT_WINDOW_AFTER_SECS: u64 = 60;

/// Hard cap on a single snapshot's window. Beyond this, operators should
/// use the dedicated audit query / evidence-pack export endpoints — those
/// scale to large windows; this endpoint is for tight per-incident slices.
const MAX_WINDOW_SECS: u64 = 6 * 3600;

/// Hard cap on rows returned in the per-snapshot detail response. The full
/// audit list endpoint already handles pagination for larger result sets;
/// the snapshot view is meant to be a triage glance.
const MAX_EVENTS_PER_SNAPSHOT: u32 = 1_000;

/// Default and max limit for the list endpoint.
const DEFAULT_LIST_LIMIT: u32 = 50;
const MAX_LIST_LIMIT: u32 = 200;

#[derive(Debug, Deserialize)]
pub struct CreateSnapshotRequest {
    pub anchor_event_id: String,
    #[serde(default)]
    pub window_before_seconds: Option<u64>,
    #[serde(default)]
    pub window_after_seconds: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub tenant_id: String,
    pub anchor_event_id: String,
    pub anchor_event_ts: DateTime<Utc>,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub trigger_reason: String,
    pub triggered_by: String,
    pub event_count: u32,
    pub created_at: DateTime<Utc>,
    /// The project the anchor event belongs to. `None` for snapshots
    /// anchored on tenant-wide events (legitimate NULL) and for historical
    /// rows (best-effort backfill).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SnapshotDetail {
    #[serde(flatten)]
    pub summary: SnapshotSummary,
    pub anchor_event: Option<serde_json::Value>,
    /// Events returned by this response, oldest-first. The underlying
    /// `audit_store.query` returns events newest-first; this field is
    /// reversed for chronological display.
    ///
    /// **Truncation semantics**: when `summary.event_count` exceeds
    /// `MAX_EVENTS_PER_SNAPSHOT`, the audit store returns the *newest*
    /// `MAX_EVENTS_PER_SNAPSHOT` rows. The OLDEST events in the window
    /// are dropped — operators relying on this view to inspect
    /// precursor events should fall back to `/audit?from=window_start
    /// &to=window_end` (the linked endpoint paginates and returns the
    /// full set).
    pub events: Vec<serde_json::Value>,
    /// True when the underlying window contains more than
    /// `MAX_EVENTS_PER_SNAPSHOT` events. The `events` field is the
    /// **newest** slice in that case; the oldest precursors are not
    /// returned. See field comment on `events`.
    pub truncated_oldest: bool,
    /// The cap applied — surfaces the threshold so the UI can render
    /// "showing N of M" without hard-coding the constant.
    pub max_events_per_snapshot: u32,
}

#[derive(Debug, Serialize)]
pub struct ListSnapshotsResponse {
    pub snapshots: Vec<SnapshotSummary>,
    /// Total number of snapshots stored for the operator's tenant
    /// (regardless of `limit`). The list is newest-first; if `total`
    /// exceeds the returned slice length, the older snapshots are
    /// truncated. Pagination beyond the cap is not currently supported
    /// — operators bump `?limit=` (capped at MAX_LIST_LIMIT).
    pub total: u32,
    pub limit: u32,
    pub has_more: bool,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub limit: Option<u32>,
}

// ─── POST /api/v1/audit/incident-snapshots ────────────────────────────────

/// Create a new incident snapshot anchored on `anchor_event_id`. The
/// caller's tenant must own the anchor event; cross-tenant lookups return
/// 404 (not 403 — leaking event existence across tenants would itself be
/// a privacy violation).
///
/// Returns the [`SnapshotSummary`]; the caller should follow up with
/// `GET .../:snapshot_id` for the event payload.
pub async fn create_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<CreateSnapshotRequest>,
) -> Result<Json<SnapshotSummary>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    rate_limit(&state, &op)?;

    if req.anchor_event_id.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "anchor_event_id is required".into(),
        )));
    }
    let before = clamp_window(
        req.window_before_seconds
            .unwrap_or(DEFAULT_WINDOW_BEFORE_SECS),
    )?;
    let after = clamp_window(
        req.window_after_seconds
            .unwrap_or(DEFAULT_WINDOW_AFTER_SECS),
    )?;

    let trigger_reason = format!("manual:{}", op.email);
    let summary = create_snapshot_inner(
        &state,
        &op.tenant_id,
        &req.anchor_event_id,
        before,
        after,
        &trigger_reason,
        &op.email,
    )
    .await?;

    // Audit-of-audit: record the operator action itself. PCI-DSS 10.2.1.3
    // — every read of/operation on the audit pipeline is auditable.
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::AuditAccessed,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            actor: op.actor(),
            tool: "/api/v1/audit/incident-snapshots".to_string(),
            resource: format!("audit://incident_snapshots/{}", summary.snapshot_id),
            outcome: "ok".to_string(),
            risk_score: 0.1,
            detail: serde_json::json!({
                "action": "incident_snapshot.create",
                "snapshot_id": summary.snapshot_id,
                "anchor_event_id": summary.anchor_event_id,
                "window_before_seconds": before,
                "window_after_seconds": after,
                "event_count": summary.event_count,
            }),
            operator_id: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            operator_role: Some(format!("{:?}", op.role)),
            severity: Some(Severity::Low),
            classification: Some(EventClassification::Compliance),
            ..AuditEvent::default()
        })
        .await;

    Ok(Json(summary))
}

// ─── GET /api/v1/audit/incident-snapshots ─────────────────────────────────

/// List recent snapshots for the operator's tenant, newest-first.
pub async fn list_snapshots(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListQuery>,
) -> Result<Json<ListSnapshotsResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    rate_limit(&state, &op)?;

    let limit_u32 = q.limit.unwrap_or(DEFAULT_LIST_LIMIT).min(MAX_LIST_LIMIT);
    let limit = limit_u32 as i64;

    // Run the count and the paged select concurrently — same pattern as
    // `query_audit`. Total is needed so the UI can show "X of Y" and
    // hint at pagination.
    let count_fut = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM incident_snapshots WHERE tenant_id = $1",
    )
    .bind(&op.tenant_id)
    .fetch_one(&state.pool);

    let rows_fut = sqlx::query(
        "SELECT snapshot_id, tenant_id, anchor_event_id, anchor_event_ts, \
         window_start, window_end, trigger_reason, triggered_by, event_count, created_at, COALESCE(project_id, '') AS project_id \
         FROM incident_snapshots WHERE tenant_id = $1 \
         ORDER BY created_at DESC LIMIT $2",
    )
    .bind(&op.tenant_id)
    .bind(limit)
    .fetch_all(&state.pool);

    let (count_res, rows_res) = tokio::join!(count_fut, rows_fut);
    let total = count_res
        .map_err(|e| ApiError(AgentumError::Database(e)))?
        .max(0) as u32;
    let rows = rows_res.map_err(|e| ApiError(AgentumError::Database(e)))?;

    let mut snapshots = Vec::with_capacity(rows.len());
    for row in rows {
        snapshots.push(row_to_summary(&row)?);
    }

    // Drop snapshots whose anchor falls outside the operator's
    // allowed-project set. `allowed = None` means tenant-wide audit access
    // (no filter). Snapshots with NULL `project_id` (tenant-wide anchors or
    // historical backfill) are dropped when a filter is active — mirrors the
    // strict-NULL policy in `apply_scope_filter` (routes/audit.rs).
    //
    // Note: `total` is the unfiltered DB count. The dashboard treats
    // it as advisory (same contract as `query_audit`'s `total`); a
    // future follow-up can push the filter into the SQL WHERE
    // clause and emit a filter-aware count alongside.
    let allowed_projects =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    if let Some(ref set) = allowed_projects {
        snapshots.retain(|s| {
            s.project_id
                .as_ref()
                .map(|p| set.contains(p))
                .unwrap_or(false)
        });
    }

    let has_more = (snapshots.len() as u32) < total;

    // PCI-DSS 10.2.1.3 — listing audit-pipeline metadata is itself a read
    // of audit data and must be auditable. Use the same 60s dedup cache
    // (`audit_access_dedup`) the FinOps and audit query handlers use so a
    // dashboard auto-refresh storm doesn't flood the audit log.
    let dedup_key = (
        op.tenant_id.clone(),
        op.email.clone(),
        "incident_snapshot.list".to_string(),
    );
    if state.audit_access_dedup.get(&dedup_key).await.is_none() {
        state
            .audit_access_dedup
            .insert(dedup_key, std::time::Instant::now())
            .await;
        state
            .recorder
            .emit(AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: AuditEventType::AuditAccessed,
                ts: Utc::now(),
                tenant_id: op.tenant_id.clone(),
                actor: op.actor(),
                tool: "/api/v1/audit/incident-snapshots".to_string(),
                resource: "audit://incident_snapshots".to_string(),
                outcome: "ok".to_string(),
                risk_score: 0.05,
                detail: serde_json::json!({
                    "action": "incident_snapshot.list",
                    "limit": limit_u32,
                    "count_returned": snapshots.len(),
                    "total": total,
                }),
                operator_id: Some(op.email.clone()),
                operator_email: Some(op.email.clone()),
                operator_role: Some(format!("{:?}", op.role)),
                severity: Some(Severity::Low),
                classification: Some(EventClassification::Compliance),
                ..AuditEvent::default()
            })
            .await;
    }

    Ok(Json(ListSnapshotsResponse {
        snapshots,
        total,
        limit: limit_u32,
        has_more,
    }))
}

// ─── GET /api/v1/audit/incident-snapshots/:id ─────────────────────────────

pub async fn get_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(snapshot_id): Path<String>,
) -> Result<Json<SnapshotDetail>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // Same refusal as `list_snapshots`: a snapshot replays every tenant event
    // in its window, so an agent-scoped key (stored with its creator's email
    // and role) must not read one.
    reject_scoped_key(&op)?;
    rate_limit(&state, &op)?;

    let row = sqlx::query(
        "SELECT snapshot_id, tenant_id, anchor_event_id, anchor_event_ts, \
         window_start, window_end, trigger_reason, triggered_by, event_count, created_at, COALESCE(project_id, '') AS project_id \
         FROM incident_snapshots WHERE snapshot_id = $1 AND tenant_id = $2",
    )
    .bind(&snapshot_id)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?
    .ok_or_else(|| ApiError(AgentumError::NotFound(format!("snapshot {snapshot_id}"))))?;

    let summary = row_to_summary(&row)?;

    // Per-row scope check on the snapshot itself. Without this, a
    // project-scoped Viewer can fetch a snapshot anchored on an event from a
    // project they cannot read. Tenant-wide snapshots (NULL project_id) are
    // visible only to operators with tenant-wide audit access (i.e.
    // `allowed = None`); when a project filter is active, NULL-project
    // snapshots are dropped — mirrors `apply_scope_filter`'s strict-NULL
    // policy in routes/audit.rs.
    //
    // Returns 404 (not 403) on mismatch — leaking the existence of a
    // foreign-project snapshot would itself be an information disclosure.
    let allowed_projects =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    if let Some(ref set) = allowed_projects {
        let visible = summary
            .project_id
            .as_ref()
            .map(|p| set.contains(p))
            .unwrap_or(false);
        if !visible {
            return Err(ApiError(AgentumError::NotFound(format!(
                "snapshot {snapshot_id}"
            ))));
        }
    }

    // Flush so any in-flight events near the anchor have landed before we
    // re-query — same pattern as `query_audit` and `verify_audit_chain`.
    state.recorder.flush().await;

    // Reconstruct events in the captured window. Cap at
    // MAX_EVENTS_PER_SNAPSHOT to keep the response bounded; the regular
    // /audit endpoint paginates beyond that.
    let events = state
        .audit_store
        .query(
            Some(&op.tenant_id),
            None,
            None,
            &[], // snapshot does not filter on event_types.
            Some(summary.window_start),
            Some(summary.window_end),
            None,
            None,
            None,
            None, // snapshot does not filter on tool.
            &[],
            None, // snapshot is tenant-wide; no scope narrowing.
            None,
            // V01a — incident snapshot does not narrow by dimension.
            &std::collections::HashMap::new(),
            MAX_EVENTS_PER_SNAPSHOT + 1,
            0,
            // incident snapshot — must reproduce the same row set
            // including cross-tenant SuperAdmin events in the window.
            true,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — incident snapshot does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await
        .map_err(ApiError)?;
    // The store returns events newest-first (`ORDER BY ts DESC`). When
    // the window contains MAX+1 or more events, we requested MAX+1, got
    // the newest MAX+1 in DESC order, and the OLDEST events in the
    // window are the ones missing — see the `truncated_oldest` field
    // doc on `SnapshotDetail` for the operator-facing contract.
    let truncated_oldest = events.len() > MAX_EVENTS_PER_SNAPSHOT as usize;
    let mut events = events;
    events.truncate(MAX_EVENTS_PER_SNAPSHOT as usize);
    // Reverse to oldest-first for timeline reading order.
    events.reverse();

    // Anchor event for headline context — re-fetched separately because
    // it may fall outside the window if `before == after == 0`, and
    // because we want it surfaced as a distinct field.
    let anchor_event = state
        .audit_store
        .get_event_by_id(&op.tenant_id, &summary.anchor_event_id)
        .await
        .ok()
        .flatten();

    let serialised_anchor = anchor_event.as_ref().map(render_audit_event);
    let serialised_events: Vec<serde_json::Value> = events.iter().map(render_audit_event).collect();

    // Audit-of-audit again — viewing the snapshot is a read against the
    // audit log itself.
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::AuditAccessed,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            actor: op.actor(),
            tool: format!("/api/v1/audit/incident-snapshots/{}", snapshot_id),
            resource: format!("audit://incident_snapshots/{}", snapshot_id),
            outcome: "ok".to_string(),
            risk_score: 0.1,
            detail: serde_json::json!({
                "action": "incident_snapshot.view",
                "snapshot_id": snapshot_id,
                "event_count_returned": serialised_events.len(),
                "truncated_oldest": truncated_oldest,
            }),
            operator_id: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            operator_role: Some(format!("{:?}", op.role)),
            severity: Some(Severity::Low),
            classification: Some(EventClassification::Compliance),
            ..AuditEvent::default()
        })
        .await;

    Ok(Json(SnapshotDetail {
        summary,
        anchor_event: serialised_anchor,
        events: serialised_events,
        truncated_oldest,
        max_events_per_snapshot: MAX_EVENTS_PER_SNAPSHOT,
    }))
}

// ─── Internal helpers ─────────────────────────────────────────────────────

/// Shared snapshot creation path — used by both the manual endpoint and
/// the auto-capture background task. Public to the crate so `lib.rs` can
/// invoke it without going through HTTP.
///
/// `triggered_by` is recorded as-is (no formatting) — manual paths pass
/// the operator email; the auto-capture task passes `system:anomaly_engine`.
/// `trigger_reason` likewise must be set by the caller (e.g.
/// `manual:alice@example.com`, `anomaly:anomaly_impossible_travel`).
///
/// The manual entry point (`create_snapshot`) gates on
/// `OperatorRole::Admin` (route handler `:141`), which already implies
/// tenant-wide audit visibility (`allowed_project_ids_for_audit` returns
/// `None` for `Admin+`). There is therefore no per-row scope check on
/// the create path: the Admin can already see every row the snapshot
/// would re-query at read time. The auto-capture entry (`spawn_anomaly_
/// auto_snapshot` in `lib.rs`) runs as `system:anomaly_engine` and
/// operates above the per-operator scope model entirely. The read-path
/// filter (the list and get handlers) is the surface that needs the
/// scope gate.
pub async fn create_snapshot_inner(
    state: &Arc<AppState>,
    tenant_id: &str,
    anchor_event_id: &str,
    window_before_seconds: u64,
    window_after_seconds: u64,
    trigger_reason: &str,
    triggered_by: &str,
) -> Result<SnapshotSummary, ApiError> {
    // Flush before the anchor lookup so a freshly-emitted anchor (e.g.
    // a critical anomaly event from milliseconds ago) is findable.
    state.recorder.flush().await;

    let anchor = state
        .audit_store
        .get_event_by_id(tenant_id, anchor_event_id)
        .await
        .map_err(ApiError)?
        .ok_or_else(|| ApiError(AgentumError::NotFound(format!("event {anchor_event_id}"))))?;

    // Defensive: get_event_by_id is already tenant-scoped, but assert.
    if anchor.tenant_id != tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "event {anchor_event_id}"
        ))));
    }

    let window_start = anchor.ts - Duration::seconds(window_before_seconds as i64);
    let window_end = anchor.ts + Duration::seconds(window_after_seconds as i64);

    let event_count = state
        .audit_store
        .count(
            Some(tenant_id),
            None,
            None,
            &[], // snapshot does not filter on event_types.
            Some(window_start),
            Some(window_end),
            None,
            None,
            None,
            None, // snapshot does not filter on tool.
            &[],
            None, // snapshot is tenant-wide; no scope narrowing.
            None,
            // V01a — snapshot creation does not narrow by dimension.
            &std::collections::HashMap::new(),
            // snapshot writer; the caller already verified the operator
            // has tenant-wide audit access via `allowed_project_ids_for_audit`
            // returning `None`. No per-project narrowing applied here.
            &[],
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — incident snapshot does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await
        .map_err(ApiError)? as u32;

    let snapshot_id = uuid::Uuid::new_v4().to_string();
    let created_at = Utc::now();

    // Record the anchor's `project_id` so the read-path filter can
    // scope-gate this snapshot without joining back to `audit_events`.
    // Tenant-wide anchors keep NULL (matches the `audit_events.project_id`
    // semantics).
    let anchor_project_id = anchor.project_id.clone();

    // INSERT ... ON CONFLICT DO NOTHING enforces dedup at the storage
    // layer (UNIQUE constraint on (tenant_id, anchor_event_id), migration
    // 083). Two concurrent callers — e.g. a manual create racing the
    // anomaly auto-capture for the same anchor — will see at most one
    // row land. The losing caller re-fetches the winner via the
    // follow-up SELECT below and returns the existing summary, so the
    // "create" call is idempotent from the API caller's perspective.
    let inserted = sqlx::query(
        "INSERT INTO incident_snapshots \
         (snapshot_id, tenant_id, anchor_event_id, anchor_event_ts, \
          window_start, window_end, trigger_reason, triggered_by, event_count, created_at, project_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT (tenant_id, anchor_event_id) DO NOTHING",
    )
    .bind(&snapshot_id)
    .bind(tenant_id)
    .bind(anchor_event_id)
    .bind(anchor.ts.to_rfc3339())
    .bind(window_start.to_rfc3339())
    .bind(window_end.to_rfc3339())
    .bind(trigger_reason)
    .bind(triggered_by)
    .bind(event_count as i64)
    .bind(created_at.to_rfc3339())
    .bind(anchor_project_id.as_deref())
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    if inserted.rows_affected() == 0 {
        // Lost the dedup race. Re-fetch and return the winning row so
        // the API caller sees a consistent snapshot they can immediately
        // GET by id. The SELECT is tenant-scoped — same isolation as
        // every other read on this table.
        let row = sqlx::query(
            "SELECT snapshot_id, tenant_id, anchor_event_id, anchor_event_ts, \
             window_start, window_end, trigger_reason, triggered_by, event_count, created_at, COALESCE(project_id, '') AS project_id \
             FROM incident_snapshots WHERE tenant_id = $1 AND anchor_event_id = $2",
        )
        .bind(tenant_id)
        .bind(anchor_event_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
        return row_to_summary(&row);
    }

    Ok(SnapshotSummary {
        snapshot_id,
        tenant_id: tenant_id.to_string(),
        anchor_event_id: anchor_event_id.to_string(),
        anchor_event_ts: anchor.ts,
        window_start,
        window_end,
        trigger_reason: trigger_reason.to_string(),
        triggered_by: triggered_by.to_string(),
        event_count,
        created_at,
        project_id: anchor_project_id,
    })
}

/// Apply the same per-(tenant, operator) bucket the `/audit` query
/// endpoints use (120 req/min). Without this an operator can spam create
/// to flood DB inserts, or hammer list/get to exfiltrate audit data —
/// the snapshot endpoints carry the same data sensitivity as `/audit`
/// itself and must share the same protections (NIST AU-9).
fn rate_limit(state: &Arc<AppState>, op: &OperatorIdentity) -> Result<(), ApiError> {
    let key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&key).is_err() {
        return Err(ApiError(AgentumError::RateLimited(op.email.clone())));
    }
    Ok(())
}

fn clamp_window(secs: u64) -> Result<u64, ApiError> {
    if secs > MAX_WINDOW_SECS {
        return Err(ApiError(AgentumError::Config(format!(
            "window seconds {secs} exceeds maximum {MAX_WINDOW_SECS}"
        ))));
    }
    Ok(secs)
}

fn row_to_summary(row: &sqlx::any::AnyRow) -> Result<SnapshotSummary, ApiError> {
    let snapshot_id: String = row
        .try_get("snapshot_id")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let tenant_id: String = row
        .try_get("tenant_id")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let anchor_event_id: String = row
        .try_get("anchor_event_id")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let anchor_event_ts_str: String = row
        .try_get("anchor_event_ts")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let window_start_str: String = row
        .try_get("window_start")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let window_end_str: String = row
        .try_get("window_end")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let trigger_reason: String = row
        .try_get("trigger_reason")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let triggered_by: String = row
        .try_get("triggered_by")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let event_count: i64 = row
        .try_get("event_count")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let created_at_str: String = row
        .try_get("created_at")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    // `project_id` is nullable: tenant-wide anchors and historical rows
    // legitimately have NULL. We SELECT it via
    // `COALESCE(project_id, '') AS project_id` so sqlx::Any always sees
    // a TEXT-typed column (the Any backend can't decode a column whose
    // metadata-type comes back as "NULL"); convert empty → None on the
    // Rust side to restore the intended Option<String> semantic.
    let project_id_raw: String = row
        .try_get("project_id")
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let project_id: Option<String> = if project_id_raw.is_empty() {
        None
    } else {
        Some(project_id_raw)
    };
    // parse_ts is fault-tolerant: a corrupt timestamp falls back to the
    // UNIX epoch with a metric + warn-log. Returning 500 for the whole
    // list/get because one row's `created_at` is malformed would be a
    // self-DoS — the operator needs to see the snapshot exists, even if
    // the displayed timestamp is visibly wrong.
    Ok(SnapshotSummary {
        snapshot_id: snapshot_id.clone(),
        tenant_id,
        anchor_event_id,
        anchor_event_ts: parse_ts_lenient(&anchor_event_ts_str, &snapshot_id, "anchor_event_ts"),
        window_start: parse_ts_lenient(&window_start_str, &snapshot_id, "window_start"),
        window_end: parse_ts_lenient(&window_end_str, &snapshot_id, "window_end"),
        trigger_reason,
        triggered_by,
        event_count: event_count.max(0) as u32,
        created_at: parse_ts_lenient(&created_at_str, &snapshot_id, "created_at"),
        project_id,
    })
}

/// Parse an RFC3339-or-similar timestamp without failing the request.
///
/// A corrupt cell — most likely from a manual UPDATE or a botched
/// migration — is logged with the offending column + snapshot_id so an
/// operator can find and fix the row, but the snapshot stays renderable.
/// Returns UNIX_EPOCH on failure so the visibly-wrong timestamp signals
/// "something is off here" rather than masquerading as a recent value.
fn parse_ts_lenient(s: &str, snapshot_id: &str, column: &'static str) -> DateTime<Utc> {
    match s.parse::<DateTime<Utc>>() {
        Ok(ts) => ts,
        Err(e) => {
            tracing::warn!(
                snapshot_id,
                column,
                raw = %s,
                error = %e,
                "incident_snapshots row has unparseable timestamp; falling back to UNIX_EPOCH"
            );
            ::metrics::counter!(
                "agentum_incident_snapshot_corrupt_row_total",
                "column" => column
            )
            .increment(1);
            DateTime::<Utc>::UNIX_EPOCH
        }
    }
}

// Snapshot detail responses use the SHARED `render_audit_event` helper
// from routes::audit so frontends can reuse the same row component.
// Adding a new AuditEvent field requires editing only that one site.
use crate::routes::audit::render_audit_event;

// The three routes (`POST /audit/incident-snapshots`,
// `GET /audit/incident-snapshots`, `GET /audit/incident-snapshots/:id`)
// are mounted by `routes::tenant_audit::router()` under the shared
// `TenantAuditReadCrossWorkspace` gate. `create_snapshot_inner` (the
// background-task entry point at `spawn_incident_snapshot_auto_capture`)
// stays `pub` and is unaffected.

#[cfg(test)]
mod tests {
    use super::*;

    /// Window-clamping rejects values past MAX_WINDOW_SECS so an operator
    /// can't accidentally hold an audit-store query open for hours.
    #[test]
    fn clamp_window_rejects_oversize() {
        assert!(clamp_window(0).is_ok());
        assert!(clamp_window(MAX_WINDOW_SECS).is_ok());
        assert!(clamp_window(MAX_WINDOW_SECS + 1).is_err());
    }

    /// Default windows fall safely under the cap. Guards against a future
    /// edit that bumps a default past the limit and silently breaks every
    /// no-arg POST.
    // reason: const-expression invariants — clippy flags `assert!(<const>)` as a
    // constant assertion. Keep as runtime assertions inside a `#[test]` so the
    // intent reads at the test layer; the const-time guarantee is incidental.
    #[allow(clippy::assertions_on_constants)]
    #[test]
    fn default_windows_within_cap() {
        assert!(DEFAULT_WINDOW_BEFORE_SECS <= MAX_WINDOW_SECS);
        assert!(DEFAULT_WINDOW_AFTER_SECS <= MAX_WINDOW_SECS);
    }

    /// MAX_LIST_LIMIT must be at or above DEFAULT_LIST_LIMIT so the
    /// default never triggers the cap path.
    #[allow(clippy::assertions_on_constants)]
    #[test]
    fn list_limit_invariants() {
        assert!(MAX_LIST_LIMIT >= DEFAULT_LIST_LIMIT);
        assert!(MAX_EVENTS_PER_SNAPSHOT > 0);
    }
}

/// `get_snapshot` replays every tenant event in a window; an agent-scoped key
/// (stored with its creator's email and role) is refused like on
/// `list_snapshots`, before any lookup. DB-backed; skips without Postgres.
#[cfg(test)]
mod agent_scoped_key_snapshot_tests {
    use super::*;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip};

    #[tokio::test]
    async fn get_snapshot_refuses_agent_scoped_key() {
        let Some(state) = state_or_skip("snapshot_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;
        let id = uuid::Uuid::new_v4().to_string();
        let r = get_snapshot(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Path(id.clone()),
        )
        .await;
        assert!(
            matches!(r, Err(ApiError(AgentumError::PermissionDenied(_)))),
            "scoped key reached the snapshot lookup: {r:?}"
        );
        // Unscoped key: unchanged — an unknown id is a 404.
        let r = get_snapshot(State(state.clone()), Extension(fx.unscoped_op()), Path(id)).await;
        assert!(
            matches!(r, Err(ApiError(AgentumError::NotFound(_)))),
            "unscoped key on an unknown snapshot: {r:?}"
        );
    }
}
