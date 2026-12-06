//! Single-firing rolled-up endpoint (audit + alert) and
//! postmortem-notes read/write surface.
//!
//! Routes mounted here:
//!   * `GET  /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id`
//!     — rolled-up read (now also surfaces `notes_md` from the same
//!     row so the audit page renders both in one round-trip).
//!   * `GET  /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id/notes`
//!     — notes read. Gated by `Action::ProjectAlertsView`.
//!   * `PUT  /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id/notes`
//!     — notes write. Gated by `Action::ProjectAlertsNotes` (split
//!     off from `ProjectAlertsAcknowledge`
//!     so postmortem-prose writes can later diverge from alert-state
//!     transitions). For v1 the action is granted to the same role set
//!     as ack (ProjectEditor / ProjectAdmin / workspace cascade), so
//!     today's behaviour is unchanged. Body cap 16 KiB enforced via
//!     per-route `DefaultBodyLimit` — payloads above the cap return 413
//!     from the extractor before the handler runs.
//!
//! `GET /alerts/:alert_id` returns one `alerts` row (post-dedup — the
//! table itself enforces the `(tenant_id, dedup_key)` unique-open
//! invariant via mig 087's `u_alerts_open_dedup`, so each row already
//! represents an entire firing rolled up by `dedup_key` with
//! `occurrence_count` / `first_seen_at` / `last_seen_at` columns
//! populated) plus a best-effort list of the `audit_events.event_id`s
//! that fed the rule within the firing window.
//!
//! Auth: `Action::ProjectAlertsView` (the same per-project alert-read
//! grant `routes/alerts.rs::list_alerts` consults via
//! `allowed_project_ids_for_alerts`). Cross-tenant / cross-workspace /
//! unauthorised callers see 404 (the `require_action` middleware's
//! `ResourceNotFound` branch), never 403 — same posture as
//! `routes/projects_audit.rs` so an operator scanning IDs can't infer
//! the existence of a project they have no grant on. The notes routes
//! mirror this 404-not-403 invariant in their own `WHERE` clauses below.
//!
//! Contributing-event lookup reuses
//! `agentum_lifecycle::scheduled_rules::reconstruct_rule_evidence` with
//! the alert's stored `[first_seen_at, last_seen_at]` window — the same
//! helper backing `GET /alert-rules/:rule_id/evidence`. Capped at 512
//! IDs; the project audit page serves the unbounded case.
//!
//! Notes storage: the three columns `notes_md`,
//! `notes_updated_at`, `notes_updated_by` live directly on `alerts`
//! (migration 140) — no separate table. The PUT handler stamps
//! `notes_updated_by` from the authenticated operator's email (matches
//! the `acked_by` / `granted_by_email` convention elsewhere in the
//! codebase; `OperatorIdentity` has no separate stable id).

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::{models::alert::AlertSeverity, AgentumError};
use agentum_lifecycle::rule_compiler::compile;
use agentum_lifecycle::rule_registry::{decode_rule_row, RuleRow, RULE_ROW_COLUMNS};
use agentum_lifecycle::scheduled_rules::{reconstruct_rule_evidence, EvidenceRow};

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    routes::datetime_helpers::parse_dt_str,
    state::AppState,
};

/// Hard cap on the contributing-events list. Larger windows route the
/// operator to the project audit page (filtered to the firing window),
/// which is the unbounded surface.
const CONTRIBUTING_EVENTS_CAP: u32 = 512;

/// Hard cap on the contributing-events fed into
/// [`build_graph`]. `reconstruct_rule_evidence` already clamps its
/// `limit` argument to `1..=500` (`scheduled_rules.rs:723`), so passing
/// any value `≥ 500` collapses to the same on-the-wire result. We
/// declare it explicitly here so the `is_truncated` flag in the
/// response wire shape has a load-bearing source of truth — when
/// `events.len() == GRAPH_EVIDENCE_CAP`, the graph is reported as
/// truncated to the operator (it may be exact, but we cannot tell from
/// the inside).
const GRAPH_EVIDENCE_CAP: u32 = 500;

/// Hard cap on the postmortem-notes body. 16 KiB
/// is enough room for a meaningful incident write-up (markdown,
/// ~3000 words) without inviting operators to dump megabyte-sized log
/// pastes onto Postgres rows that ride the same hot path as the alerts
/// inbox. Payloads above this cap are rejected at the route layer with
/// 413 via `DefaultBodyLimit::max(MAX_NOTES_BYTES)` — the extractor
/// short-circuits before the handler runs, so the handler itself never
/// has to check the body length.
const MAX_NOTES_BYTES: usize = 16_384;

/// The on-the-wire response shape — the
/// twelve firing fields plus `notes_md` so the audit page renders the
/// rolled-up firing + its postmortem note in one round-trip. `notes_md`
/// is `None` until a `PUT .../notes` lands on this row.
#[derive(Debug, Serialize)]
pub struct FiringDetail {
    pub alert_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: AlertSeverity,
    pub status: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub occurrence_count: u64,
    pub dedup_key: String,
    pub device_id: Option<String>,
    pub incident_id: Option<String>,
    /// Current assignee (operator email/id) set via the lifecycle PATCH
    /// (R35 wired the write). `None` when the alert is unassigned.
    pub assigned_to: Option<String>,
    /// Audit event IDs in `[first_seen_at, last_seen_at]` matching the
    /// rule's compiled predicate. Ordered by `ts ASC` (deterministic).
    /// Capped at [`CONTRIBUTING_EVENTS_CAP`] entries — the project audit
    /// page is the unbounded surface.
    pub contributing_event_ids: Vec<String>,
    /// Postmortem notes. `None` when the column is NULL on the
    /// alert row (no note has ever been written, or the note was cleared
    /// to NULL — the PUT handler treats empty-string and NULL as the
    /// same "no notes" state and stores empty string as NULL so reads
    /// are unambiguous).
    pub notes_md: Option<String>,
}

/// Notes read response — three fields, one DB row.
/// Shape is `notes_md` / `notes_updated_at` /
/// `notes_updated_by`; the rolled-up firing data lives on the
/// firing-detail endpoint above, this surface answers "what did the operator write?"
/// in isolation so the frontend can poll just the notes without
/// re-fetching the contributing-events list.
#[derive(Debug, Serialize)]
pub struct FiringNotes {
    pub notes_md: Option<String>,
    pub notes_updated_at: Option<DateTime<Utc>>,
    pub notes_updated_by: Option<String>,
}

/// Notes write payload — JSON `{ "notes_md": "..." }`.
/// `notes_md` is required (`null` is rejected at JSON-deserialization
/// time because the field is `String` not `Option<String>`); empty
/// string is explicitly allowed and stored as NULL on the row, mirroring
/// the read-side "no note" representation.
#[derive(Debug, Deserialize)]
pub struct UpdateFiringNotesRequest {
    pub notes_md: String,
}

/// `GET /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id`
pub async fn get_firing_detail(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id, alert_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<FiringDetail>, ApiError> {
    // The `require_action(ProjectAlertsView)` route layer already
    // resolved + authorised the (workspace, project) scope; here we just
    // need to scope the alert lookup to the same project + tenant so a
    // mismatched alert_id collapses to 404 (never leaks existence).
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // Step 1 — fetch the alert row, tenant-and-project scoped. Cross-
    // project / cross-tenant / unknown alert_id all return 404.
    let alert_row = fetch_alert_row(&state, &op.tenant_id, project_id, &alert_id).await?;

    // Step 2 — parse the rule_id stamped into `detail` by AlertSink.
    // Historical rows / manually-created alerts won't carry one — in that
    // case rule_name falls back to "(deleted rule)" and the contributing-
    // events list is empty (we have no predicate to evaluate). Same
    // deletion fallback applies when the rule_id is present but the row
    // is gone from `alert_rules` (the rule was deleted post-fire).
    let detail_val: serde_json::Value =
        serde_json::from_str(&alert_row.detail).unwrap_or(serde_json::Value::Null);
    let rule_id_opt = detail_val
        .get("rule_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // Step 3 — fetch the rule (Postgres). Absent rule → "(deleted rule)".
    let rule_opt = match rule_id_opt.as_deref() {
        Some(rid) => load_rule_opt(&state, &op.tenant_id, rid).await?,
        None => None,
    };
    let rule_id = rule_id_opt.unwrap_or_default();
    let rule_name = rule_opt
        .as_ref()
        .map(|r| r.name.clone())
        .unwrap_or_else(|| "(deleted rule)".to_string());

    // Step 4 — parse the alert's lifecycle timestamps. The columns are
    // TEXT (RFC3339); parse failure surfaces as
    // 422 instead of silently defaulting to "now" (which would mask a
    // malformed row behind a degenerate `[now, now]` contributing-events
    // query). Callers see "invalid rfc3339 timestamp" → bug visible.
    let first_seen_at = parse_rfc3339_required(&alert_row.first_seen_at)?;
    let last_seen_at = parse_rfc3339_required(&alert_row.last_seen_at)?;

    let severity = parse_severity(&alert_row.severity)?;

    // Step 5 — contributing event IDs. Skip the ClickHouse round-trip
    // when we have no rule to evaluate, no CH client (test backends),
    // or the rule fails to compile to a plan. None of those branches is
    // a server error — they all reduce to "no contributing events known"
    // so the dashboard shows the rolled-up row even when the rule has
    // been deleted or this deployment runs the SQLite test backend.
    let contributing_event_ids = if let Some(rule) = rule_opt {
        contributing_events_for_rule(
            state.as_ref(),
            &op.tenant_id,
            &rule,
            first_seen_at,
            last_seen_at,
        )
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok(Json(FiringDetail {
        alert_id: alert_row.alert_id,
        rule_id,
        rule_name,
        severity,
        status: alert_row.status,
        first_seen_at,
        last_seen_at,
        occurrence_count: alert_row.occurrence_count.max(0) as u64,
        dedup_key: alert_row.dedup_key,
        // R49: `device_id`/`incident_id`/`assigned_to`/`notes_md` decode as `''`
        // for SQL NULL (COALESCE in the SELECT); restore the `None` semantics at
        // the response edge so the wire shape keeps its `null` ("unset") form.
        device_id: Some(alert_row.device_id).filter(|s| !s.is_empty()),
        incident_id: Some(alert_row.incident_id).filter(|s| !s.is_empty()),
        assigned_to: Some(alert_row.assigned_to).filter(|s| !s.is_empty()),
        contributing_event_ids,
        notes_md: Some(alert_row.notes_md).filter(|s| !s.is_empty()),
    }))
}

/// `GET /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id/notes`
///
/// Notes read surface. Same tenant/project scoping
/// as the firing-detail read above (404, never 403, on miss). Returns
/// the three notes columns from the alert row; all three are `None` for
/// alerts that have never been annotated.
pub async fn get_firing_notes(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id, alert_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<FiringNotes>, ApiError> {
    // The `require_action(ProjectAlertsView)` route layer already
    // resolved + authorised the (workspace, project) scope; here we
    // scope the lookup to the same tenant + project so a mismatched
    // alert_id collapses to 404 (never leaks existence).
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    let row = fetch_alert_notes_row(&state, &op.tenant_id, project_id, &alert_id).await?;
    Ok(Json(row.into_response()))
}

/// `PUT /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id/notes`
///
/// Notes write surface. Body cap (16 KiB) is
/// enforced by the per-route `DefaultBodyLimit` — payloads above the
/// cap return 413 from Axum's extractor before this handler runs.
///
/// Empty string clears the note: it is stored as NULL so the read path
/// returns `notes_md: null` (one canonical "no notes" representation).
/// `notes_updated_at` / `notes_updated_by` are stamped on every write
/// (including clears) so an operator can see who wiped the note.
pub async fn put_firing_notes(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id, alert_id)): Path<(Uuid, Uuid, String)>,
    Json(body): Json<UpdateFiringNotesRequest>,
) -> Result<Json<FiringNotes>, ApiError> {
    // ProjectAlertsNotes is gated at the route layer; here we just
    // sanity-check the operator role + reject agent-scoped keys
    // (notes is an operator surface — never an SDK surface).
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // Empty string clears the note → store as NULL. Non-empty strings
    // round-trip verbatim.
    let stored: Option<&str> = if body.notes_md.is_empty() {
        None
    } else {
        Some(body.notes_md.as_str())
    };
    let now = Utc::now();
    let updated_by = op.email.clone();

    // Single UPDATE … RETURNING. Tenant + project scoping in the WHERE
    // clause collapses cross-tenant / cross-project writes to a "row
    // not found" miss → 404. The middleware has already authorised
    // (workspace, project); the handler enforces (tenant, project,
    // alert_id) so an attacker who guessed an alert_id can't poke
    // notes onto a foreign tenant's alert.
    // RFC3339 stringified `now` so the bind round-trips through sqlx's
    // `Any` driver (the `AnyArguments` encoder lacks `DateTime<Utc>`).
    // Postgres parses the cast back to TIMESTAMPTZ in `notes_updated_at`.
    let now_str = now.to_rfc3339();
    let row = sqlx::query_as::<_, FiringNotesRow>(
        "UPDATE alerts \
         SET notes_md = $1, \
             notes_updated_at = $2::timestamptz, \
             notes_updated_by = $3 \
         WHERE alert_id = $4 \
           AND tenant_id = $5 \
           AND project_id = $6::uuid \
         RETURNING notes_md, \
                   COALESCE(to_char(notes_updated_at AT TIME ZONE 'UTC', \
                                    'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), '') \
                     AS notes_updated_at_text, \
                   notes_updated_by",
    )
    .bind(stored)
    .bind(&now_str)
    .bind(&updated_by)
    .bind(&alert_id)
    .bind(&op.tenant_id)
    .bind(project_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let row = row.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "alert '{alert_id}' not found"
        )))
    })?;

    Ok(Json(row.into_response()))
}

/// Row decode for the notes-only read path. Distinct from
/// [`FiringAlertRow`] because the notes surface doesn't need the
/// firing-detail columns (status, dedup_key, occurrence_count, …).
///
/// `notes_updated_at` is rendered to TEXT in SQL (`TO_CHAR(...) AS
/// notes_updated_at_text`) because the workspace runs sqlx `Any` and
/// the `AnyRow` ABI cannot decode `TIMESTAMPTZ` into `DateTime<Utc>`
/// reliably — see `dao/tenant_schema.rs::parse_dt_optional` for the
/// same pattern. Empty string is the "column was NULL" sentinel.
#[derive(sqlx::FromRow)]
struct FiringNotesRow {
    notes_md: Option<String>,
    notes_updated_at_text: String,
    notes_updated_by: Option<String>,
}

impl FiringNotesRow {
    fn into_response(self) -> FiringNotes {
        let notes_updated_at = if self.notes_updated_at_text.is_empty() {
            None
        } else {
            parse_dt_str(&self.notes_updated_at_text)
        };
        FiringNotes {
            notes_md: self.notes_md,
            notes_updated_at,
            notes_updated_by: self.notes_updated_by,
        }
    }
}

/// 404-on-miss notes fetch scoped to (tenant_id, project_id, alert_id).
/// Same scoping pattern as [`fetch_alert_row`] — the WHERE clause
/// collapses cross-tenant / cross-project / unknown reads to a single
/// "not found" code path; the middleware's `require_action` layer
/// already authorised (workspace, project).
async fn fetch_alert_notes_row(
    state: &AppState,
    tenant_id: &str,
    project_id: Uuid,
    alert_id: &str,
) -> Result<FiringNotesRow, ApiError> {
    let row = sqlx::query_as::<_, FiringNotesRow>(
        "SELECT notes_md, \
                COALESCE(to_char(notes_updated_at AT TIME ZONE 'UTC', \
                                 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), '') \
                  AS notes_updated_at_text, \
                notes_updated_by \
         FROM alerts \
         WHERE alert_id = $1 \
           AND tenant_id = $2 \
           AND project_id = $3::uuid",
    )
    .bind(alert_id)
    .bind(tenant_id)
    .bind(project_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    row.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "alert '{alert_id}' not found"
        )))
    })
}

/// Internal row decode for `alerts`. Mirrors the `AlertRow` shape in
/// `routes/alerts.rs::list_alerts` but adds `device_id` (mig 137) and
/// `notes_md` (mig 140) and drops the listing-only columns.
/// `COALESCE(...,'')` keeps the decode robust against pre-mig-087 rows
/// where lifecycle columns are NULL.
#[derive(sqlx::FromRow)]
pub(crate) struct FiringAlertRow {
    pub(crate) alert_id: String,
    pub(crate) severity: String,
    pub(crate) detail: String,
    pub(crate) status: String,
    pub(crate) first_seen_at: String,
    pub(crate) last_seen_at: String,
    pub(crate) occurrence_count: i64,
    pub(crate) dedup_key: String,
    /// COALESCE'd to `''` in the SELECT so a NULL UUID column doesn't yield an
    /// untyped SQL NULL that `Option<String>` can't decode under `sqlx::Any`
    /// (R49). Empty-string ↔ `None` conversion happens at the response edge.
    pub(crate) device_id: String,
    /// COALESCE'd to `''` in the SELECT (same `sqlx::Any` NULL-decode reason as
    /// `device_id`): a bare nullable column yields an untyped SQL NULL that
    /// `Option<String>` can't decode under `sqlx::Any` (R49). `''` ↔ `None` is
    /// restored at the response edge.
    pub(crate) incident_id: String,
    /// Current assignee (R35 lifecycle PATCH). COALESCE'd to `''` in the SELECT
    /// (same `sqlx::Any` NULL-decode reason as `device_id`); `''` ↔ `None`
    /// ("unassigned") is restored at the response edge.
    pub(crate) assigned_to: String,
    /// COALESCE'd to `''` in the SELECT (same `sqlx::Any` NULL-decode reason as
    /// `incident_id`: a bare nullable column yields an untyped SQL NULL that
    /// `Option<String>` can't decode under `sqlx::Any` — R49). `''` ↔ `None`
    /// ("no note ever written, or PUT cleared it to NULL") is restored at the
    /// response edge.
    pub(crate) notes_md: String,
}

/// 404-on-miss alert fetch scoped to (tenant_id, project_id, alert_id).
///
/// The `alerts.project_id` column was added in mig 137 and backfilled
/// via the agents-join for rows whose agent existed at the time the
/// migration ran. Rows where the join had no match (deleted agents,
/// pre-existing manual inserts, endpoint-plane alerts before the writer
/// stamps `project_id`) keep `project_id = NULL` and are correctly
/// excluded from a project-scoped read — that's the intended visibility
/// contract until the writer is updated.
async fn fetch_alert_row(
    state: &AppState,
    tenant_id: &str,
    project_id: Uuid,
    alert_id: &str,
) -> Result<FiringAlertRow, ApiError> {
    let row = sqlx::query_as::<_, FiringAlertRow>(
        "SELECT alert_id, severity, \
         COALESCE(detail,'{}') AS detail, \
         COALESCE(status,'open') AS status, \
         COALESCE(first_seen_at,'') AS first_seen_at, \
         COALESCE(last_seen_at,'') AS last_seen_at, \
         COALESCE(occurrence_count,1) AS occurrence_count, \
         COALESCE(dedup_key,'') AS dedup_key, \
         COALESCE(CAST(device_id AS TEXT),'') AS device_id, \
         COALESCE(incident_id,'') AS incident_id, \
         COALESCE(CAST(assigned_to AS TEXT),'') AS assigned_to, \
         COALESCE(notes_md,'') AS notes_md \
         FROM alerts \
         WHERE alert_id = $1 \
           AND tenant_id = $2 \
           AND project_id = $3::uuid",
    )
    .bind(alert_id)
    .bind(tenant_id)
    .bind(project_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    row.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "alert '{alert_id}' not found"
        )))
    })
}

/// Best-effort rule fetch — `None` when the rule has been deleted or
/// never existed. Same query shape as
/// `routes/alert_rules.rs::load_rule` but returns `Option` instead of
/// 404'ing so the caller can fall back to "(deleted rule)".
async fn load_rule_opt(
    state: &AppState,
    tenant_id: &str,
    rule_id: &str,
) -> Result<Option<agentum_core::models::alert_rule::AlertRule>, ApiError> {
    let row: Option<RuleRow> = sqlx::query_as::<_, RuleRow>(&format!(
        "SELECT {RULE_ROW_COLUMNS} FROM alert_rules \
         WHERE rule_id = $1 AND tenant_id = $2"
    ))
    .bind(rule_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    match row {
        None => Ok(None),
        Some(r) => decode_rule_row(r).map(Some).map_err(ApiError),
    }
}

/// Compile the rule's predicate and pull matching `audit_events` IDs
/// from ClickHouse within `[from, to]`. Capped at
/// [`CONTRIBUTING_EVENTS_CAP`]. Returns `Ok(Vec::new())` (not an error)
/// when:
///   * the audit store is not the ClickHouse-backed impl (test fakes),
///   * the rule has no `ClickHousePlan` (a streaming-only shape with no
///     scheduled-plane analogue), or
///   * the rule's predicate fails to compile (a rule that was valid at
///     write time but references a field that was later removed from the
///     whitelist — the alert row still exists, the operator should be
///     able to see it).
///
/// Surfaces ClickHouse query errors as `Err`; the caller drops them to
/// an empty list so a transient CH outage doesn't break the alert detail
/// view (the rolled-up row alone is still useful).
async fn contributing_events_for_rule(
    state: &AppState,
    tenant_id: &str,
    rule: &agentum_core::models::alert_rule::AlertRule,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<String>, AgentumError> {
    let Some(ch) = state.audit_store.clickhouse_client() else {
        return Ok(Vec::new());
    };

    let compiled = match compile(rule) {
        Ok(c) => c,
        Err(_) => return Ok(Vec::new()),
    };
    let Some(plan) = compiled.clickhouse else {
        return Ok(Vec::new());
    };

    let rows = reconstruct_rule_evidence(
        ch,
        tenant_id,
        from.timestamp(),
        to.timestamp(),
        &plan.predicate_sql,
        CONTRIBUTING_EVENTS_CAP,
        plan.data_plane,
    )
    .await?;

    // `reconstruct_rule_evidence` returns rows `ORDER BY ts DESC`; the
    // spec asks for deterministic ASC ordering. Re-sort on `(ts, event_id)`
    // so the response is stable across runs (two events with the same ts
    // are ordered by event_id).
    let mut sortable: Vec<(u32, String)> = rows.into_iter().map(|r| (r.ts, r.event_id)).collect();
    sortable.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(sortable.into_iter().map(|(_, id)| id).collect())
}

/// Parse an RFC3339 timestamp string, surfacing parse failure as
/// `AgentumError::Config` (→ HTTP 422). The
/// previous "default to `Utc::now()` on miss" silently masked a
/// malformed-row condition behind a degenerate (`[now, now]`) query
/// instead of telling the operator the row is bad.
///
/// Callers that want "default to now when the field is *absent*" must
/// handle that at the field-presence layer (e.g.
/// `Option::map(parse_rfc3339_required).transpose()?.unwrap_or_else(Utc::now)`),
/// not inside the parser.
fn parse_rfc3339_required(raw: &str) -> Result<DateTime<Utc>, AgentumError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| AgentumError::Config(format!("invalid rfc3339 timestamp '{raw}': {e}")))
}

/// Map the stored `severity` text column to the typed enum.
/// Previously unknown variants silently coerced to
/// `Info`, which swallowed schema-drift bugs (a row with `severity =
/// 'HIGH'` would paint as info on the dashboard with no indication
/// that the writer is producing values the reader doesn't recognise).
/// Now surfaces unknowns as `AgentumError::Config` (→ HTTP 422); the
/// alert-write paths in `agentum-lifecycle` are the single source of
/// truth for the closed enum and any divergence is a real bug we want
/// to be loud about.
fn parse_severity(raw: &str) -> Result<AlertSeverity, AgentumError> {
    match raw.to_ascii_lowercase().as_str() {
        "critical" => Ok(AlertSeverity::Critical),
        "warning" => Ok(AlertSeverity::Warning),
        "info" => Ok(AlertSeverity::Info),
        other => Err(AgentumError::Config(format!("invalid severity: '{other}'"))),
    }
}

// ─── Firing causality graph ──────────────────────────────────────────
//
// The firing-detail page renders a Causality tab whose stub lives at
// `frontend/components/alerts/firing-causality.tsx`. The graph is built
// from one alert row + its contributing
// `audit_events` (the same `reconstruct_rule_evidence` list backing the
// firing-detail endpoint), rolled up into a node/edge taxonomy
// matching `frontend/components/threat-graph/build-graph.ts` so the
// existing renderer can consume it without a vocabulary translation
// step.
//
// `build_graph(alert, events)` is a **pure function** — it does no I/O,
// takes no DB handle, and is fully unit-testable. The handler is a thin
// wrapper that resolves the alert + evidence then hands both to
// `build_graph`. Frontend agent-name resolution (the spec's "label =
// `agent.name` looked up via `agents`") is deferred — the wire shape
// labels agents by their short-form ID; a follow-on ticket can layer in
// a name map without changing the function signature.

/// Node taxonomy in the firing causality graph. Mirrors the literal
/// `kind` strings the frontend renderer at
/// `frontend/components/threat-graph/build-graph.ts:7-13` expects
/// (`threat | agent | session | tool | device | policy`). Wire-rendered
/// lowercase so the frontend's `type: data.kind` mapping into React Flow
/// node-types matches without a translation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Threat,
    Agent,
    Session,
    Tool,
    Device,
    Policy,
}

/// Edge taxonomy in the firing causality graph. Mirrors the renderer's
/// edge styling decision tree at `build-graph.ts:24-84` — `threat` is
/// the animated red flow from the root, `deny` is the bold red edge
/// out of an agent into a denied tool, `data` is the amber edge from a
/// tool into a policy, `dashed` is the zinc back-link from a session
/// into its agent, and `normal` covers everything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Threat,
    Deny,
    Data,
    Dashed,
    Normal,
}

/// One node in the causality graph. `sublabel` / `severity` / `href`
/// are optional because the renderer treats absence as "render only
/// the label" (no JSON `null` is rendered as text).
#[derive(Debug, Clone, Serialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sublabel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
}

/// One edge in the causality graph. `label` is optional — present only
/// when the edge is a `deny` (rendered as the literal "DENIED" overlay)
/// or some future edge kind wants an annotation.
#[derive(Debug, Clone, Serialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// On-the-wire response shape for the firing-graph endpoint.
///
/// `is_truncated` is `true` whenever the contributing-events list hit
/// the [`GRAPH_EVIDENCE_CAP`] floor — we cannot tell from inside the
/// helper whether the cap was exact or the rule actually produced more
/// rows, so we report "may be incomplete" so the dashboard can surface
/// "showing first N events" to the operator.
#[derive(Debug, Serialize)]
pub struct FiringGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub is_truncated: bool,
}

/// Build a causality graph from one alert row + its contributing
/// `audit_events`. Pure function — no DB, no I/O, no global state.
///
/// Node de-duplication uses [`std::collections::BTreeMap`] keyed by the
/// stable node id so the output is deterministic (no `HashMap` ordering
/// non-determinism on consecutive calls). Edge keys de-dup on
/// `(from, to, kind)` — a deny edge and a normal edge between the same
/// pair are intentionally distinct.
///
/// `device_id` / `session_id` / `policy_id` are read from `event.detail`
/// (a JSON string column) because none are top-level evidence-row
/// columns. We deliberately do not add new ClickHouse columns here — if
/// the schema later promotes any of these, the
/// JSON read here becomes a no-op fallback.
pub(crate) fn build_graph(alert: &FiringAlertRow, events: &[EvidenceRow]) -> FiringGraph {
    use std::collections::{BTreeMap, BTreeSet};

    // The threat root id is stable per response so the frontend's
    // edge-from-root layout heuristic has a fixed anchor.
    let threat_id = "threat-root".to_string();

    // Parse the alert `detail` once. Unknown / malformed JSON degrades
    // gracefully to "no extra detail fields" — we still build the
    // graph from the contributing events.
    let detail_val: serde_json::Value =
        serde_json::from_str(&alert.detail).unwrap_or(serde_json::Value::Null);
    let rule_name_from_detail = detail_val
        .get("rule_name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // Use rule_name from detail when present, else dedup_key, else the
    // literal alert_id. The frontend label is the operator's primary
    // anchor — it must never be empty.
    let threat_label = rule_name_from_detail
        .or_else(|| {
            if alert.dedup_key.is_empty() {
                None
            } else {
                Some(alert.dedup_key.clone())
            }
        })
        .unwrap_or_else(|| alert.alert_id.clone());

    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    // Edge key: `(from, to, kind)`. BTreeMap keeps the wire order
    // deterministic; the actual `GraphEdge` is materialised once at the
    // end so we don't allocate a Vec entry per duplicate-attempted edge.
    let mut edges: BTreeMap<(String, String, EdgeKind), Option<String>> = BTreeMap::new();

    nodes.insert(
        threat_id.clone(),
        GraphNode {
            id: threat_id.clone(),
            kind: NodeKind::Threat,
            label: threat_label,
            sublabel: None,
            severity: Some(alert.severity.clone()),
            href: None,
        },
    );

    // Track which agent_ids have at least one deny event — the deny
    // edge `agent -> tool` only fires for that pair.
    let mut agent_has_deny: BTreeSet<String> = BTreeSet::new();

    for ev in events {
        // ─── Agent node ───
        if !ev.agent_id.is_empty() {
            let agent_node_id = format!("agent-{}", ev.agent_id);
            nodes.entry(agent_node_id.clone()).or_insert_with(|| {
                // Sublabel = short-form id (first 8 chars + ellipsis when
                // long), matching the frontend's existing convention.
                let sublabel = if ev.agent_id.len() > 8 {
                    Some(format!("{}…", &ev.agent_id[..8]))
                } else {
                    Some(ev.agent_id.clone())
                };
                GraphNode {
                    id: agent_node_id.clone(),
                    kind: NodeKind::Agent,
                    label: "Agent".to_string(),
                    sublabel,
                    severity: None,
                    href: Some(format!("/agents/{}", ev.agent_id)),
                }
            });
            // Threat → Agent (always)
            edges
                .entry((threat_id.clone(), agent_node_id.clone(), EdgeKind::Threat))
                .or_insert(None);
            // F-14: reads stored audit rows (post-canonicalization) → deny is
            // the single canonical `blocked`.
            if ev.outcome == "blocked" {
                agent_has_deny.insert(ev.agent_id.clone());
            }
        }

        // ─── Tool node + agent→tool edge ───
        if !ev.tool.is_empty() {
            // `(tool, outcome)` pair → distinct node so two outcomes
            // for the same tool render side-by-side (matches taxonomy
            // table's "unique `(tool, outcome)` pair").
            let tool_node_id = format!("tool-{}-{}", ev.tool, ev.outcome);
            nodes
                .entry(tool_node_id.clone())
                .or_insert_with(|| GraphNode {
                    id: tool_node_id.clone(),
                    kind: NodeKind::Tool,
                    label: ev.tool.clone(),
                    sublabel: if ev.outcome.is_empty() {
                        None
                    } else {
                        Some(ev.outcome.clone())
                    },
                    severity: None,
                    href: None,
                });
            if !ev.agent_id.is_empty() {
                let agent_node_id = format!("agent-{}", ev.agent_id);
                // F-14: stored rows are canonicalized → deny is `blocked`.
                let edge_kind = if ev.outcome == "blocked" {
                    EdgeKind::Deny
                } else {
                    EdgeKind::Normal
                };
                let label = if ev.outcome == "blocked" {
                    Some("DENIED".to_string())
                } else {
                    None
                };
                edges
                    .entry((agent_node_id, tool_node_id.clone(), edge_kind))
                    .or_insert(label);
            }
        }

        // Parse the evidence row's `detail` JSON once per event.
        let ev_detail: serde_json::Value =
            serde_json::from_str(&ev.detail).unwrap_or(serde_json::Value::Null);

        // ─── Session node + dashed session→agent back-link ───
        if let Some(session_id) = ev_detail.get("session_id").and_then(|v| v.as_str()) {
            if !session_id.is_empty() {
                let session_node_id = format!("session-{session_id}");
                let short = if session_id.len() > 8 {
                    format!("{}…", &session_id[..8])
                } else {
                    session_id.to_string()
                };
                nodes
                    .entry(session_node_id.clone())
                    .or_insert_with(|| GraphNode {
                        id: session_node_id.clone(),
                        kind: NodeKind::Session,
                        label: short,
                        sublabel: Some("session".to_string()),
                        severity: None,
                        href: Some("/sessions".to_string()),
                    });
                // Session → Agent (dashed back-link). Only when both
                // ends exist on this event.
                if !ev.agent_id.is_empty() {
                    let agent_node_id = format!("agent-{}", ev.agent_id);
                    edges
                        .entry((session_node_id, agent_node_id, EdgeKind::Dashed))
                        .or_insert(None);
                }
            }
        }

        // ─── Device node — only for the event_types the spec calls out ───
        if matches!(
            ev.event_type.as_str(),
            "device_silent" | "device_recovered" | "device_policy_stale" | "device_version_drift"
        ) {
            if let Some(device_id) = ev_detail.get("device_id").and_then(|v| v.as_str()) {
                if !device_id.is_empty() {
                    let device_node_id = format!("device-{device_id}");
                    let short = if device_id.len() > 8 {
                        format!("{}…", &device_id[..8])
                    } else {
                        device_id.to_string()
                    };
                    nodes
                        .entry(device_node_id.clone())
                        .or_insert_with(|| GraphNode {
                            id: device_node_id.clone(),
                            kind: NodeKind::Device,
                            label: short,
                            sublabel: Some(ev.event_type.clone()),
                            severity: None,
                            href: None,
                        });
                    // Threat → Device direct contributor
                    edges
                        .entry((threat_id.clone(), device_node_id, EdgeKind::Threat))
                        .or_insert(None);
                }
            }
        }

        // ─── Policy node — only on deny events whose detail names one ───
        // F-14: stored rows are canonicalized → deny is `blocked`.
        if ev.outcome == "blocked" {
            if let Some(policy_id) = ev_detail.get("policy_id").and_then(|v| v.as_str()) {
                if !policy_id.is_empty() {
                    let policy_node_id = format!("policy-{policy_id}");
                    nodes
                        .entry(policy_node_id.clone())
                        .or_insert_with(|| GraphNode {
                            id: policy_node_id.clone(),
                            kind: NodeKind::Policy,
                            label: policy_id.to_string(),
                            sublabel: Some("deny".to_string()),
                            severity: None,
                            href: None,
                        });
                    // Tool → Policy (data edge) — only when this event
                    // also produced a tool node above.
                    if !ev.tool.is_empty() {
                        let tool_node_id = format!("tool-{}-{}", ev.tool, ev.outcome);
                        edges
                            .entry((tool_node_id, policy_node_id, EdgeKind::Data))
                            .or_insert(None);
                    }
                }
            }
        }

        // ─── Sessions as direct threat contributors when no agent is
        //     present on the event (orphan session → threat root edge).
        //     The agent-bearing case already wires threat→agent above.
        if ev.agent_id.is_empty() {
            if let Some(session_id) = ev_detail.get("session_id").and_then(|v| v.as_str()) {
                if !session_id.is_empty() {
                    let session_node_id = format!("session-{session_id}");
                    edges
                        .entry((threat_id.clone(), session_node_id, EdgeKind::Threat))
                        .or_insert(None);
                }
            }
        }
    }

    // Materialise the edges in a stable order: BTreeMap iteration is
    // sorted by `(from, to, kind)`, then we lift the label off the
    // value side. The frontend's renderer does not rely on order, but
    // deterministic responses make snapshot tests possible.
    let edges_vec: Vec<GraphEdge> = edges
        .into_iter()
        .map(|((from, to, kind), label)| GraphEdge {
            from,
            to,
            kind,
            label,
        })
        .collect();
    let nodes_vec: Vec<GraphNode> = nodes.into_values().collect();

    FiringGraph {
        nodes: nodes_vec,
        edges: edges_vec,
        // We can't tell from the inside whether the cap was reached
        // exactly or actual truncation, so any
        // `events.len() >= GRAPH_EVIDENCE_CAP` surfaces as truncated.
        // Callers wanting a precise count must paginate the project
        // audit page.
        is_truncated: events.len() as u32 >= GRAPH_EVIDENCE_CAP,
    }
}

/// `GET /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id/graph`
///
/// Thin handler: resolve the alert row +
/// contributing events, hand both to the pure [`build_graph`] helper,
/// return the resulting `{nodes, edges, is_truncated}` body.
///
/// Same scoping invariants as the firing-detail handler: cross-tenant /
/// cross-project / unknown `alert_id` all return 404 via
/// [`fetch_alert_row`]. The middleware's `require_action` layer has
/// already authorised (workspace, project) before the handler runs.
pub async fn get_firing_graph(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id, alert_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<FiringGraph>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // Step 1 — fetch the alert row (tenant + project + alert scoping).
    let alert_row = fetch_alert_row(&state, &op.tenant_id, project_id, &alert_id).await?;

    // Step 2 — best-effort contributing-events lookup. Same fallback
    // posture as `get_firing_detail`: a deleted rule, an absent
    // ClickHouse client, or a non-compilable predicate all collapse to
    // "graph from alert metadata only" — the threat root still renders.
    let detail_val: serde_json::Value =
        serde_json::from_str(&alert_row.detail).unwrap_or(serde_json::Value::Null);
    let rule_id_opt = detail_val
        .get("rule_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let events: Vec<EvidenceRow> = if let Some(rid) = rule_id_opt {
        let rule_opt = load_rule_opt(&state, &op.tenant_id, &rid).await?;
        if let Some(rule) = rule_opt {
            let first_seen_at = parse_rfc3339_required(&alert_row.first_seen_at)?;
            let last_seen_at = parse_rfc3339_required(&alert_row.last_seen_at)?;
            evidence_for_rule(
                state.as_ref(),
                &op.tenant_id,
                &rule,
                first_seen_at,
                last_seen_at,
            )
            .await
            .unwrap_or_default()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let graph = build_graph(&alert_row, &events);
    Ok(Json(graph))
}

/// Pull contributing `EvidenceRow`s for the graph endpoint. Mirrors
/// [`contributing_events_for_rule`] except it returns the rich
/// `EvidenceRow` (not just the event_id) so `build_graph` has the
/// `agent_id` / `tool` / `outcome` / `detail` fields it needs.
async fn evidence_for_rule(
    state: &AppState,
    tenant_id: &str,
    rule: &agentum_core::models::alert_rule::AlertRule,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<EvidenceRow>, AgentumError> {
    let Some(ch) = state.audit_store.clickhouse_client() else {
        return Ok(Vec::new());
    };
    let compiled = match compile(rule) {
        Ok(c) => c,
        Err(_) => return Ok(Vec::new()),
    };
    let Some(plan) = compiled.clickhouse else {
        return Ok(Vec::new());
    };
    reconstruct_rule_evidence(
        ch,
        tenant_id,
        from.timestamp(),
        to.timestamp(),
        &plan.predicate_sql,
        GRAPH_EVIDENCE_CAP,
        plan.data_plane,
    )
    .await
}

// ──── Project-scoped alerts list + SSE plumbing ───────────────────────
//
// Surfaced as a deferred follow-on from EV-FE-ALERTS-LIST (A.4 commit
// `6ff46030`): the frontend's project alerts page was falling back to
// the tenant-wide `GET /alerts` + tenant-wide `/alerts/events` SSE and
// client-filtering by project — which both ate cross-project rows and
// leaked the "an alert exists in $other_project" signal through SSE
// pings. These two handlers close that loop.

/// Maximum `?limit=` accepted on the project-scoped list. Mirrors the
/// tenant-wide cap (`routes/alerts.rs::list_alerts` clamps to 500) so
/// the per-project ceiling can never exceed the per-tenant one.
const PROJECT_ALERTS_LIST_MAX: i64 = 500;

/// Default `?limit=` when the param is absent. Matches the tenant-wide
/// list default so a frontend that just swaps the URL keeps the same
/// page size.
fn default_project_list_limit() -> u32 {
    100
}

/// Status alias accepted on the project-scoped list. The frontend's
/// alerts inbox surfaces three buckets (`firing` = open or
/// investigating, `acknowledged` = investigating-or-resolved by a
/// specific operator, `resolved` = closed). We map those into the
/// canonical `AlertStatus` IN-list at handler-time so the storage
/// vocabulary stays narrow (mig 087's CHECK constraint).
///
/// `firing` is the default when the param is absent — that's the
/// dashboard's "open inbox" view.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProjectAlertsListStatus {
    Firing,
    Acknowledged,
    Resolved,
}

impl ProjectAlertsListStatus {
    fn as_canonical_status_list(&self) -> &'static [&'static str] {
        match self {
            // The dashboard's "still on fire" bucket — open or actively
            // investigated. Matches the default-status semantics of
            // `routes/alerts.rs::list_alerts` (which also defaults to
            // `('open','investigating')`).
            Self::Firing => &["open", "investigating"],
            // An alert someone is actively triaging — investigating
            // only. Distinct from `firing` so the "I claimed this"
            // bucket is queryable in isolation.
            Self::Acknowledged => &["investigating"],
            // Closed buckets. `false_positive` and `suppressed` ride
            // alongside `resolved` because all three release the
            // dedup-slot — they're equivalent from the operator's
            // "this is done" perspective.
            Self::Resolved => &["resolved", "false_positive", "suppressed"],
        }
    }
}

/// `GET /workspaces/:ws/projects/:p/alerts` query params.
#[derive(Debug, Deserialize)]
pub struct ProjectAlertsListQuery {
    /// Lifecycle bucket. `firing` (default) | `acknowledged` |
    /// `resolved`. Unknown / typo values are a 422 via serde — we don't
    /// silently widen to "all" because that would leak suppressed /
    /// resolved alerts a frontend never asked for.
    pub status: Option<ProjectAlertsListStatus>,
    /// Severity filter — exact match on the storage column.
    pub severity: Option<String>,
    /// Page size. Default 100, max 500.
    #[serde(default = "default_project_list_limit")]
    pub limit: u32,
    /// Opaque cursor for keyset pagination. Encodes
    /// `{ first_seen_at, id }` base64-url-no-pad; produced by the
    /// previous page's `next_cursor`. Absent ⇒ start of the list.
    pub cursor: Option<String>,
}

/// One firing in the project-scoped list. Field naming mirrors the
/// tenant-wide list (`routes/alerts.rs::list_alerts`) so a frontend
/// can render either source with one row component, but the rolled-up
/// lifecycle columns (`first_seen_at` / `last_seen_at` /
/// `occurrence_count`) are the canonical ones — `acked_*` is
/// deliberately omitted because the project-scoped view is post-
/// Slice-2 by construction.
#[derive(Debug, Serialize)]
pub struct FiringListItem {
    pub alert_id: String,
    pub ts: String,
    pub rule_id: Option<String>,
    pub alert_type: String,
    pub severity: String,
    pub status: String,
    pub title: String,
    pub detail: serde_json::Value,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub occurrence_count: i64,
    pub dedup_key: String,
    pub device_id: Option<String>,
    pub incident_id: Option<String>,
}

/// Wire shape for `GET /workspaces/:ws/projects/:p/alerts`.
#[derive(Debug, Serialize)]
pub struct ProjectAlertsListResponse {
    pub items: Vec<FiringListItem>,
    /// Total matching rows (post-filter). The frontend uses this for
    /// the badge count next to the inbox tab; the cursor walks pages.
    pub total: usize,
    pub limit: i64,
    /// Base64-url cursor for the next page, or `None` when this page
    /// reached the end of the result set.
    pub next_cursor: Option<String>,
}

/// Scope a firings-list query targets. Project scope binds
/// `tenant_id + workspace_id + project_id`; workspace scope binds
/// `tenant_id + workspace_id` only (and intentionally does NOT filter
/// on `project_id`, so workspace-level rows with `project_id IS NULL`
/// surface alongside project-scoped ones in the workspace inbox).
///
/// The `Workspace` variant is exercised by the unit tests today; the
/// production handler that consumes it lands in Task 1.2 of the
/// workspace-alerts plan
/// (`docs/superpowers/plans/2026-06-07-workspace-alerts-page.md`).
#[derive(Debug, Clone)]
#[allow(dead_code)] // Workspace variant: consumed by Task 1.2 handler.
pub(crate) enum AlertsScope {
    Project {
        tenant: String,
        workspace: String,
        project: String,
    },
    Workspace {
        tenant: String,
        workspace: String,
    },
}

/// Inputs the SQL builder consumes — a pure DTO so the builder stays
/// trivially unit-testable without an `AppState` / `OperatorIdentity`.
/// `status` is a canonical CSV (e.g. `"open,investigating"`); empty /
/// `None` means "default to firing" (matches the dashboard's "still on
/// fire" inbox view).
///
/// Runtime callers must construct via `AlertsListQuery::new` so the
/// `limit` is clamped at the type boundary; this keeps the project-
/// scoped handler (`PROJECT_ALERTS_LIST_MAX`) and the workspace-scoped
/// sibling (`WS_ALERTS_LIST_MAX`) from drifting on the bound. Tests
/// may construct literally — `pub(crate)` fields are deliberate so
/// fixtures stay terse.
#[derive(Debug, Clone, Default)]
pub(crate) struct AlertsListQuery {
    pub(crate) limit: i64,
    pub(crate) cursor: Option<ListCursor>,
    pub(crate) status: Option<String>,
    pub(crate) severity: Option<String>,
}

impl AlertsListQuery {
    /// Construct with a clamped `limit`. `max_limit` is the per-handler
    /// ceiling (e.g. `PROJECT_ALERTS_LIST_MAX`, `WS_ALERTS_LIST_MAX`);
    /// the floor is always 1 so a caller passing `0` (or a negative
    /// signed value) still gets a valid `LIMIT` clause.
    pub(crate) fn new(
        limit: i64,
        max_limit: i64,
        cursor: Option<ListCursor>,
        status: Option<String>,
        severity: Option<String>,
    ) -> Self {
        Self {
            limit: limit.clamp(1, max_limit),
            cursor,
            status,
            severity,
        }
    }
}

/// Decomposed output of `build_alerts_list_sql` so paired aggregations
/// (COUNT(*), heatmap, timeline) can compose against the same WHERE
/// without string-parsing the list SQL.
///
/// The cursor pair (when present) is appended to `binds` AND its
/// placeholders are baked into `where_sql`. Callers that wrap
/// `where_sql` into a COUNT(*) must therefore bind the full `binds`
/// vec — slicing the cursor pair off would leave `$N` placeholders
/// unbound and the query would fail at execute time. This mirrors the
/// pre-refactor behavior at `d8598e24` where the COUNT was sliced out
/// of `list_sql` (cursor predicate included) and bound with the same
/// vec.
pub(crate) struct AlertsSqlParts {
    /// Full SELECT … FROM alerts WHERE … ORDER BY … LIMIT … SQL,
    /// ready to bind. Callers `.bind(q.limit)` after binding `binds`.
    pub(crate) list_sql: String,
    /// `WHERE …` fragment (no leading/trailing space). Compose paired
    /// aggregations against the same filter set without string-parsing
    /// `list_sql`.
    pub(crate) where_sql: String,
    /// Ordered bind values for both `list_sql` and any composed query
    /// using `where_sql`. Does NOT include the trailing `LIMIT` bind.
    pub(crate) binds: Vec<String>,
}

/// Build the SELECT…FROM alerts WHERE… SQL and the ordered bind values
/// for either project- or workspace-scoped listing. Returns
/// `AlertsSqlParts { list_sql, where_sql, binds }` where `binds`
/// contains every value referenced by the generated `$1..$N`
/// placeholders in WHERE order: tenant, workspace, (project for
/// project scope), then status placeholders, severity, and cursor pair
/// when present.
///
/// The SELECT shape matches the existing `Row` struct in
/// `list_project_alerts` so the workspace-scoped sibling can decode
/// into the same type. The `LIMIT` is appended as a trailing `${N}`
/// placeholder in the returned SQL — callers must `.bind(q.limit)`
/// after binding everything from the `binds` vec.
pub(crate) fn build_alerts_list_sql(scope: &AlertsScope, q: &AlertsListQuery) -> AlertsSqlParts {
    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<String> = Vec::new();
    let mut idx: usize = 1;

    match scope {
        AlertsScope::Project {
            tenant,
            workspace,
            project,
        } => {
            conditions.push(format!("tenant_id = ${idx}"));
            binds.push(tenant.clone());
            idx += 1;
            conditions.push(format!("workspace_id = ${idx}::uuid"));
            binds.push(workspace.clone());
            idx += 1;
            conditions.push(format!("project_id = ${idx}::uuid"));
            binds.push(project.clone());
            idx += 1;
        }
        AlertsScope::Workspace { tenant, workspace } => {
            conditions.push(format!("tenant_id = ${idx}"));
            binds.push(tenant.clone());
            idx += 1;
            conditions.push(format!("workspace_id = ${idx}::uuid"));
            binds.push(workspace.clone());
            idx += 1;
        }
    }

    // Status default: all ACTIVE states across BOTH alert subsystems. The
    // rule-engine writes firings as `firing`; the audit→alert bridge
    // (action_blocked / pii_dlp_block / policy / behavioral) writes `open`
    // and moves to `investigating`. Defaulting to `firing` alone made the
    // workspace/project Alerts page show 0 even when the header badge counted
    // open bridge alerts (e.g. a PII/DLP block) — the page read one subsystem,
    // the badge the other. Including all three active states unifies the view.
    // Empty CSV (`""`) is treated the same as `None` — we don't want a syntax
    // error from `status IN ()`.
    let status_csv = q
        .status
        .clone()
        .unwrap_or_else(|| "firing,open,investigating".to_string());
    let statuses: Vec<&str> = status_csv.split(',').filter(|s| !s.is_empty()).collect();
    if !statuses.is_empty() {
        let placeholders: Vec<String> = statuses
            .iter()
            .map(|_| {
                let p = format!("${idx}");
                idx += 1;
                p
            })
            .collect();
        conditions.push(format!("status IN ({})", placeholders.join(",")));
        for s in &statuses {
            binds.push((*s).to_string());
        }
    }

    if let Some(sev) = q.severity.as_deref() {
        conditions.push(format!("severity = ${idx}"));
        idx += 1;
        binds.push(sev.to_string());
    }

    if let Some(cur) = q.cursor.as_ref() {
        // `(first_seen_at, alert_id) < ($N, $N+1)` — strict-less so
        // the cursor row itself is not re-emitted on the next page.
        conditions.push(format!(
            "(first_seen_at, alert_id) < (${}, ${})",
            idx,
            idx + 1
        ));
        idx += 2;
        binds.push(cur.first_seen_at.clone());
        binds.push(cur.alert_id.clone());
    }

    let where_sql = format!("WHERE {}", conditions.join(" AND "));
    let list_sql = format!(
        "SELECT alert_id, ts, \
                COALESCE(alert_type,'unknown') AS alert_type, \
                severity, \
                COALESCE(status,'open') AS status, \
                COALESCE(title,'') AS title, \
                COALESCE(detail,'{{}}') AS detail, \
                COALESCE(first_seen_at,'') AS first_seen_at, \
                COALESCE(last_seen_at,'') AS last_seen_at, \
                COALESCE(occurrence_count,1) AS occurrence_count, \
                COALESCE(dedup_key,'') AS dedup_key, \
                COALESCE(CAST(device_id AS TEXT), '') AS device_id, \
                COALESCE(incident_id, '') AS incident_id \
         FROM alerts {where_sql} \
         ORDER BY first_seen_at DESC, alert_id DESC \
         LIMIT ${idx}"
    );
    AlertsSqlParts {
        list_sql,
        where_sql,
        binds,
    }
}

/// `GET /workspaces/:workspace_id/projects/:project_id/alerts`
///
/// Project-scoped list of firings. Replaces the A.4 fallback through
/// the tenant-wide `/alerts` + client-side project filter — the
/// frontend was scoping post-fetch, which (a) ate bandwidth on
/// tenants with many projects and (b) leaked cross-project row counts
/// through the unfiltered `total` field. Both go away when the WHERE
/// clause runs server-side.
///
/// 404-not-403 invariant: cross-tenant / cross-workspace / unknown
/// project collapses at the `require_action(ProjectAlertsView)` route
/// layer (via `ScopeAccessError::ResourceNotFound`); a real Cedar
/// permission denial returns 403 (`ScopeAccessError::PermissionDenied`).
/// Inside the handler we additionally project-scope the SQL so an
/// attacker who guessed an alert_id from another project can't
/// enumerate via this surface.
pub async fn list_project_alerts(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ProjectAlertsListQuery>,
) -> Result<Json<ProjectAlertsListResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let status_list = q
        .status
        .as_ref()
        .map(ProjectAlertsListStatus::as_canonical_status_list)
        .unwrap_or(ProjectAlertsListStatus::Firing.as_canonical_status_list());

    // Cursor: `{ first_seen_at, alert_id }`. We tiebreak on alert_id
    // because two firings can share a `first_seen_at` (sub-second
    // dedup-key fan-out) and a single-column cursor would loop or
    // skip rows. Both columns are sortable as strings (RFC3339 +
    // UUID), so the lexicographic ordering matches the SQL ORDER BY.
    let cursor = match q.cursor.as_deref() {
        Some(raw) => Some(decode_list_cursor(raw)?),
        None => None,
    };

    // Build the WHERE clause via the shared helper — the workspace-
    // scoped sibling reuses the same builder so the filter shape stays
    // in lockstep. `AlertsListQuery::new` clamps `limit` at the type
    // boundary so the per-handler ceiling can't drift between scopes.
    let scope = AlertsScope::Project {
        tenant: op.tenant_id.clone(),
        workspace: workspace_id.to_string(),
        project: project_id.to_string(),
    };
    let qbuilt = AlertsListQuery::new(
        q.limit as i64,
        PROJECT_ALERTS_LIST_MAX,
        cursor.clone(),
        // Canonical CSV — `as_canonical_status_list` returns the
        // resolved IN-list and the helper joins it back so an empty
        // status list never reaches the SQL.
        Some(status_list.join(",")),
        q.severity.clone(),
    );
    // Hoist the clamped value out of `qbuilt` for the next-cursor
    // predicate and response DTO below — both want the bound page
    // size, not the raw caller input.
    let limit = qbuilt.limit;
    let AlertsSqlParts {
        list_sql,
        where_sql,
        binds,
    } = build_alerts_list_sql(&scope, &qbuilt);

    #[derive(sqlx::FromRow)]
    struct Row {
        alert_id: String,
        ts: String,
        alert_type: String,
        severity: String,
        status: String,
        title: String,
        detail: String,
        first_seen_at: String,
        last_seen_at: String,
        occurrence_count: i64,
        dedup_key: String,
        device_id: String,
        /// COALESCE'd to empty string for NULL — see `FiringAlertRow.incident_id`
        /// for the same sqlx::Any NULL-decode rationale. Empty → None at
        /// the response-mapping layer below.
        incident_id: String,
    }

    let mut q_list = sqlx::query_as::<_, Row>(&list_sql);
    for b in &binds {
        q_list = q_list.bind(b);
    }
    q_list = q_list.bind(qbuilt.limit);

    let rows = q_list
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    // Total row count for the badge. The `next_cursor` derivation
    // doesn't rely on this — it's purely "rows.len() == limit ⇒ a
    // next page may exist". We deliberately don't issue a count(*)
    // query here without binding the same filters; mirror the tenant-
    // list pattern and bind everything except the LIMIT.
    //
    // The builder hands us `where_sql` directly so we compose COUNT(*)
    // without string-parsing `list_sql`. Pre-refactor this was a
    // `list_sql.find("FROM alerts ")` slice with `unwrap_or(0)` —
    // any future SELECT rename (e.g. `FROM alerts a`) would silently
    // degrade COUNT into a cross-tenant scan. The struct return
    // closes that gap.
    let count_sql = format!("SELECT COUNT(*)::bigint AS c FROM alerts {where_sql}");
    let mut q_count = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &binds {
        q_count = q_count.bind(b);
    }
    let total: i64 = q_count
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let items: Vec<FiringListItem> = rows
        .into_iter()
        .map(|r| {
            let detail_val: serde_json::Value = serde_json::from_str(&r.detail)
                .unwrap_or(serde_json::Value::Object(Default::default()));
            // The `rule_id` marker is stamped into `detail.rule_id`
            // by `AlertSink::fire` (R25); pre-R25 / hand-fired rows
            // won't have one — surface `None` in that case so the
            // frontend can decide whether to render a rule chip.
            let rule_id = detail_val
                .get("rule_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let incident_id = if r.incident_id.is_empty() {
                None
            } else {
                Some(r.incident_id)
            };
            let device_id = if r.device_id.is_empty() {
                None
            } else {
                Some(r.device_id)
            };
            FiringListItem {
                alert_id: r.alert_id,
                ts: r.ts,
                rule_id,
                alert_type: r.alert_type,
                severity: r.severity,
                status: r.status,
                title: r.title,
                detail: detail_val,
                first_seen_at: r.first_seen_at,
                last_seen_at: r.last_seen_at,
                occurrence_count: r.occurrence_count,
                dedup_key: r.dedup_key,
                device_id,
                incident_id,
            }
        })
        .collect();

    // Build the next-cursor only if we filled the page; an
    // under-filled page is definitionally the end of the result set
    // and a cursor pointing past the end would be a footgun for the
    // frontend.
    let next_cursor = if (items.len() as i64) == limit {
        items.last().map(|last| {
            encode_list_cursor(&ListCursor {
                first_seen_at: last.first_seen_at.clone(),
                alert_id: last.alert_id.clone(),
            })
        })
    } else {
        None
    };

    Ok(Json(ProjectAlertsListResponse {
        items,
        total: total.max(0) as usize,
        limit,
        next_cursor,
    }))
}

/// Internal cursor shape — `(first_seen_at, alert_id)`. Base64-url-
/// no-pad encoded so the cursor is URL-safe without quoting.
#[derive(Debug, Clone)]
pub(crate) struct ListCursor {
    pub(crate) first_seen_at: String,
    pub(crate) alert_id: String,
}

pub(crate) fn encode_list_cursor(c: &ListCursor) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    // `\t` is illegal in both RFC3339 timestamps and UUIDs, so it's a
    // safe delimiter. Format: `<first_seen_at>\t<alert_id>`. The
    // entire payload is then base64-url-no-pad'd.
    let raw = format!("{}\t{}", c.first_seen_at, c.alert_id);
    URL_SAFE_NO_PAD.encode(raw.as_bytes())
}

pub(crate) fn decode_list_cursor(raw: &str) -> Result<ListCursor, ApiError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .map_err(|_| ApiError(AgentumError::Config("invalid cursor".into())))?;
    let s = std::str::from_utf8(&bytes)
        .map_err(|_| ApiError(AgentumError::Config("invalid cursor".into())))?;
    let mut parts = s.splitn(2, '\t');
    let first_seen_at = parts
        .next()
        .ok_or_else(|| ApiError(AgentumError::Config("invalid cursor".into())))?
        .to_string();
    let alert_id = parts
        .next()
        .ok_or_else(|| ApiError(AgentumError::Config("invalid cursor".into())))?
        .to_string();
    if first_seen_at.is_empty() || alert_id.is_empty() {
        return Err(ApiError(AgentumError::Config("invalid cursor".into())));
    }
    Ok(ListCursor {
        first_seen_at,
        alert_id,
    })
}

/// `GET /workspaces/:workspace_id/projects/:project_id/alerts/stream`
///
/// Per-project Server-Sent-Events channel. The frontend subscribes
/// once per project page and treats every event as "re-fetch the
/// project list". The wire payload is intentionally just `"changed"`
/// — the existing `alerts_tx` broadcast carries no row payload, so
/// there is no cross-project data to leak through this channel even
/// though `alerts_tx` itself is process-wide. The Cedar gate
/// (`ProjectAlertsView`) is enforced at the route layer; a subscriber
/// who lacks read access on this project never reaches this handler
/// in the first place.
///
/// HTTP headers mirror `routes/schema.rs::schema_stream`: `Cache-
/// Control: no-cache` (via `Sse`'s default) and an explicit
/// `X-Accel-Buffering: no` so nginx-style reverse proxies don't coalesce
/// the chunked body. The keepalive is the SSE default (15s) — enough
/// to keep load-balancers from killing the connection, low enough that
/// a wedged client notices within one cycle.
pub async fn project_alerts_stream(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id)): Path<(Uuid, Uuid)>,
) -> Result<axum::response::Response, ApiError> {
    use axum::http::{HeaderMap, HeaderValue};
    use axum::response::sse::{Event, KeepAlive, Sse};
    use axum::response::IntoResponse;

    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let rx = state.alerts_tx.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            Ok(()) => Some((
                Ok::<Event, std::convert::Infallible>(
                    Event::default().event("changed").data("changed"),
                ),
                rx,
            )),
            // `Lagged` is treated identically to a normal tick — the
            // frontend re-queries either way. Mirrors the policy SSE
            // convention; an explicit `event: lagged` is overkill
            // when the wire payload is already "go re-fetch".
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                Some((Ok(Event::default().event("changed").data("lagged")), rx))
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });

    let sse = Sse::new(stream).keep_alive(KeepAlive::default());

    let mut headers = HeaderMap::new();
    headers.insert("Cache-Control", HeaderValue::from_static("no-cache"));
    headers.insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    Ok((headers, sse).into_response())
}

/// Mount the project-scoped alerts routes:
///   * `GET    /alerts`                    — project-scoped firings list
///   * `GET    /alerts/stream`             — project-scoped SSE
///   * `GET    /alerts/:id`               — firing detail
///   * `GET    /alerts/:id/notes`         — notes read
///   * `GET    /alerts/:id/graph`         — firing causality graph
///   * `PUT    /alerts/:id/notes`         — notes write (16 KiB cap)
///
/// Reads gate on `ProjectAlertsView` (the project-scope alert-read
/// grant). The PUT gates on `ProjectAlertsNotes` — split off from
/// `ProjectAlertsAcknowledge` so a tenant can later divorce
/// "can ack alerts" (a state transition) from "can write postmortems"
/// (prose narrative). For v1 both actions are granted to the same role
/// set (ProjectEditor / ProjectAdmin + workspace cascade) so today's
/// behaviour is unchanged; the split exists so future divergence
/// doesn't require another action-vocabulary migration. The middleware
/// returns 404 for cross-tenant / cross-workspace / missing-project so
/// each handler only has to handle "alert in this project doesn't
/// exist" (also 404) below.
pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::extract::DefaultBodyLimit;
    use axum::middleware as axum_middleware;
    use axum::routing::{get, put};
    // NOTE: `GET /workspaces/:ws/projects/:p/alerts` (the project alerts LIST)
    // is owned by `routes::alerts::list_alerts` (returns `AlertsResponse`, which
    // the frontend `api.alerts.list` + alerts-list.tsx read as `data.alerts`).
    // The cursor-paginated `list_project_alerts` below is retained for a future
    // cursor wire-up but is NOT mounted here to avoid an Axum route overlap.
    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts/stream",
            get(project_alerts_stream).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAlertsView),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts/:id",
            get(get_firing_detail).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAlertsView),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts/:id/notes",
            get(get_firing_notes).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAlertsView),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts/:id/graph",
            get(get_firing_graph).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAlertsView),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts/:id/notes",
            put(put_firing_notes)
                // 16 KiB cap on the JSON body — payloads above this
                // return 413 via the Axum extractor before the handler
                // runs. Per-route layer so the global 1 MiB limit on
                // ingest paths is not relaxed for this route either
                // (per-route limits compose with the global one — the
                // tighter limit wins).
                .layer(DefaultBodyLimit::max(MAX_NOTES_BYTES))
                .route_layer(axum_middleware::from_fn_with_state(
                    state,
                    require_action(Action::ProjectAlertsNotes),
                )),
        )
}

#[cfg(test)]
mod alerts_query_builder_tests {
    //! Pure-logic tests for the shared SQL builder used by
    //! `list_project_alerts` and the workspace-scoped sibling.
    //! See `docs/superpowers/plans/2026-06-07-workspace-alerts-page.md`
    //! Task 1.1.

    use super::*;

    #[test]
    fn workspace_scope_emits_workspace_id_clause_and_no_project_filter() {
        let scope = AlertsScope::Workspace {
            tenant: "t".into(),
            workspace: "w".into(),
        };
        let q = AlertsListQuery {
            limit: 50,
            cursor: None,
            status: None,
            severity: None,
        };
        let parts = build_alerts_list_sql(&scope, &q);
        let (sql, binds) = (parts.list_sql, parts.binds);
        assert!(sql.contains("tenant_id = $1"));
        assert!(sql.contains("workspace_id = $2"));
        assert!(
            !sql.contains("project_id ="),
            "workspace scope must not bind project_id"
        );
        // feat-merge 44eb6d58: the default status set is now all THREE active
        // states across both alert subsystems (rule firings + audit→alert
        // bridge), not `firing` alone, so the workspace Alerts page and the
        // header badge read the same rows. Binds reflect the expanded default.
        assert_eq!(
            binds,
            vec![
                "t".to_string(),
                "w".to_string(),
                "firing".to_string(),
                "open".to_string(),
                "investigating".to_string()
            ]
        );
    }

    #[test]
    fn project_scope_emits_workspace_and_project_clauses() {
        let scope = AlertsScope::Project {
            tenant: "t".into(),
            workspace: "w".into(),
            project: "p".into(),
        };
        let q = AlertsListQuery {
            limit: 50,
            cursor: None,
            status: None,
            severity: Some("critical".into()),
        };
        let parts = build_alerts_list_sql(&scope, &q);
        let (sql, binds) = (parts.list_sql, parts.binds);
        assert!(sql.contains("tenant_id = $1"));
        assert!(sql.contains("workspace_id = $2"));
        assert!(sql.contains("project_id = $3::uuid"));
        // feat-merge 44eb6d58: the default status set now expands to three
        // active states (`firing,open,investigating`) occupying $4,$5,$6, so
        // the severity placeholder shifts from $5 to $7. The severity bind is
        // still last.
        assert!(sql.contains("severity = $7"));
        assert_eq!(binds.last().map(String::as_str), Some("critical"));
    }
}

#[cfg(test)]
mod ev_be_firing_detail_tests {
    //! Pure-logic tests for the firing-detail helper functions.
    //! The full handler is exercised in
    //! `crates/agentum-integration-tests/tests/ev_be_firing_detail.rs`
    //! against a live Postgres (and an `#[ignore]`-d ClickHouse path for
    //! the contributing-events cap).

    use super::*;

    #[test]
    fn parse_severity_known_values() {
        assert_eq!(parse_severity("critical").unwrap(), AlertSeverity::Critical);
        assert_eq!(parse_severity("warning").unwrap(), AlertSeverity::Warning);
        assert_eq!(parse_severity("info").unwrap(), AlertSeverity::Info);
        // Case-insensitive (defensive against historical rows).
        assert_eq!(parse_severity("CRITICAL").unwrap(), AlertSeverity::Critical);
        assert_eq!(parse_severity("Warning").unwrap(), AlertSeverity::Warning);
    }

    #[test]
    fn parse_severity_unknown_returns_config_error() {
        // Unknown values must surface as
        // `AgentumError::Config` (→ HTTP 422). Previously the parser
        // silently defaulted to `Info`, which hid writer/reader enum
        // drift from operators.
        for raw in ["", "unknown_severity", "HIGH", "made-up-severity"] {
            let err = parse_severity(raw).expect_err("must reject");
            match err {
                AgentumError::Config(msg) => {
                    assert!(
                        msg.contains("invalid severity"),
                        "got config error '{msg}' for input {raw:?}"
                    );
                }
                other => panic!("expected Config error for {raw:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn parse_rfc3339_required_accepts_rfc3339() {
        let dt = parse_rfc3339_required("2026-06-01T12:00:00Z").expect("rfc3339 parses");
        assert_eq!(dt.timestamp(), 1780315200);
    }

    #[test]
    fn parse_rfc3339_required_returns_config_error_on_garbage() {
        // Malformed input no longer silently
        // defaults to `Utc::now()`. The downstream `[from, to]` query
        // used to degenerate to "now, now" (zero matches) and hide a
        // bad-row condition; now operators see 422 with the offending
        // value in the message.
        for raw in ["", "not-a-timestamp", "2026-06-01"] {
            let err = parse_rfc3339_required(raw).expect_err("must reject");
            match err {
                AgentumError::Config(msg) => {
                    assert!(
                        msg.contains("invalid rfc3339 timestamp"),
                        "got config error '{msg}' for input {raw:?}"
                    );
                }
                other => panic!("expected Config error for {raw:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn contributing_events_cap_matches_spec() {
        // Regression guard: the spec mandates 512 (no truncated flag,
        // no extra fields — the audit page serves unbounded queries).
        assert_eq!(CONTRIBUTING_EVENTS_CAP, 512);
    }

    #[test]
    fn firing_detail_serialises_all_fourteen_fields() {
        // Round-trip the response shape and assert the field set is
        // exactly the twelve firing fields plus `notes_md` and
        // `assigned_to`. Catches accidental additions (e.g. a future
        // `truncated: bool`) before they reach the wire.
        let detail = FiringDetail {
            alert_id: "alert-1".into(),
            rule_id: "rule-1".into(),
            rule_name: "test rule".into(),
            severity: AlertSeverity::Warning,
            status: "open".into(),
            first_seen_at: Utc::now(),
            last_seen_at: Utc::now(),
            occurrence_count: 3,
            dedup_key: "v1:abc".into(),
            device_id: Some("11111111-1111-1111-1111-111111111111".into()),
            incident_id: None,
            assigned_to: Some("ops@example.com".into()),
            contributing_event_ids: vec!["e1".into(), "e2".into()],
            notes_md: Some("postmortem write-up".into()),
        };
        let v = serde_json::to_value(&detail).expect("serialise");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "alert_id",
                "assigned_to",
                "contributing_event_ids",
                "dedup_key",
                "device_id",
                "first_seen_at",
                "incident_id",
                "last_seen_at",
                "notes_md",
                "occurrence_count",
                "rule_id",
                "rule_name",
                "severity",
                "status",
            ],
            "FiringDetail wire shape drifted from EV-BE-FIRING-DETAIL + A.3 spec"
        );
        // 14 fields total (12 firing fields + `notes_md` + `assigned_to`).
        assert_eq!(keys.len(), 14);
    }

    // ──── Notes pure-logic tests ───────────────────

    #[test]
    fn max_notes_bytes_matches_spec() {
        // Regression guard — the spec mandates 16 KiB (16 384 bytes,
        // exact). Operator UX assumes this constant; tightening would
        // surprise the dashboard write-back path, loosening would
        // remove a load-bearing safety rail. Held byte-exact.
        assert_eq!(MAX_NOTES_BYTES, 16_384);
    }

    #[test]
    fn firing_notes_serialises_three_fields_only() {
        // The notes endpoint must NOT smuggle extra fields onto the
        // wire — the spec promised three. Round-trip and check.
        let now = Utc::now();
        let notes = FiringNotes {
            notes_md: Some("hello".into()),
            notes_updated_at: Some(now),
            notes_updated_by: Some("op@example.com".into()),
        };
        let v = serde_json::to_value(&notes).expect("serialise");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec!["notes_md", "notes_updated_at", "notes_updated_by"],
            "FiringNotes wire shape drifted from A.3 spec"
        );
    }

    #[test]
    fn firing_notes_null_state_serialises_nulls() {
        // An un-annotated alert returns all-NULL — must serialise as
        // JSON `null` (not `""` or `"1970-…"`). Operators rely on
        // `notes_md === null` to render the "no notes yet" placeholder.
        let notes = FiringNotes {
            notes_md: None,
            notes_updated_at: None,
            notes_updated_by: None,
        };
        let v = serde_json::to_value(&notes).expect("serialise");
        assert!(v["notes_md"].is_null());
        assert!(v["notes_updated_at"].is_null());
        assert!(v["notes_updated_by"].is_null());
    }

    #[test]
    fn update_firing_notes_request_rejects_null_body() {
        // Body `{"notes_md": null}` must NOT deserialise to a `None`
        // value (empty string is the "clear" sentinel; null is a
        // schema violation). Field type is `String`, so serde rejects
        // null at deserialization time → 422 via the JsonRejection
        // path in `error.rs`.
        let raw = serde_json::json!({"notes_md": serde_json::Value::Null});
        let parsed: Result<UpdateFiringNotesRequest, _> = serde_json::from_value(raw);
        assert!(
            parsed.is_err(),
            "null notes_md must fail to deserialize; got {parsed:?}"
        );
    }

    #[test]
    fn update_firing_notes_request_accepts_empty_string() {
        // Empty string is the "clear notes" sentinel — explicitly
        // allowed at the JSON layer. The handler maps it to a SQL
        // NULL so the read path returns `notes_md: null`.
        let raw = serde_json::json!({"notes_md": ""});
        let parsed: UpdateFiringNotesRequest =
            serde_json::from_value(raw).expect("empty string is valid");
        assert_eq!(parsed.notes_md, "");
    }

    #[test]
    fn update_firing_notes_request_rejects_missing_field() {
        // `{}` must fail — `notes_md` is required. Mirrors the
        // strict-DTO posture of other route DTOs in this crate.
        let raw = serde_json::json!({});
        let parsed: Result<UpdateFiringNotesRequest, _> = serde_json::from_value(raw);
        assert!(parsed.is_err());
    }

    #[test]
    fn update_firing_notes_request_rejects_wrong_type() {
        // `{"notes_md": 42}` must fail. JSON numbers are not strings;
        // the deserializer rejects at parse time.
        let raw = serde_json::json!({"notes_md": 42});
        let parsed: Result<UpdateFiringNotesRequest, _> = serde_json::from_value(raw);
        assert!(parsed.is_err());
    }

    // ──── EV-BE-PROJECT-ALERTS-PLUMBING list+SSE pure-logic tests ─────
    //
    // Handler integration coverage (live Postgres + Cedar middleware)
    // belongs in `crates/agentum-integration-tests/`; the cases here
    // pin the bits we can lock down without booting AppState:
    //
    //   * the status-alias → canonical-status-list mapping (the
    //     wire-vocabulary contract),
    //   * cursor round-trip (encode/decode is a binary protocol),
    //   * `?status=garbage` is rejected by serde at parse time so the
    //     SQL never sees an unvalidated token,
    //   * `?limit=` clamps to the spec ceiling.

    #[test]
    fn project_alerts_status_aliases_map_to_canonical_statuses() {
        // The dashboard's three buckets must each resolve to a fixed,
        // non-empty list of storage statuses. A regression that emits
        // `[]` here would silently break the list (the `status IN ()`
        // clause is a syntax error / always-false predicate).
        assert_eq!(
            ProjectAlertsListStatus::Firing.as_canonical_status_list(),
            &["open", "investigating"]
        );
        assert_eq!(
            ProjectAlertsListStatus::Acknowledged.as_canonical_status_list(),
            &["investigating"]
        );
        assert_eq!(
            ProjectAlertsListStatus::Resolved.as_canonical_status_list(),
            &["resolved", "false_positive", "suppressed"]
        );
    }

    #[test]
    fn project_alerts_list_query_rejects_unknown_status() {
        // The serde enum rejects unknown values → 422 via the
        // JsonRejection path. We must never silently widen an unknown
        // status to "all" because that would surface suppressed /
        // resolved rows the frontend never asked for.
        let raw = serde_json::json!({"status": "garbage"});
        let parsed: Result<ProjectAlertsListQuery, _> = serde_json::from_value(raw);
        assert!(parsed.is_err(), "unknown status must fail to deserialize");
    }

    #[test]
    fn project_alerts_list_query_accepts_known_statuses() {
        for status in &["firing", "acknowledged", "resolved"] {
            let raw = serde_json::json!({"status": status, "limit": 50});
            let parsed: ProjectAlertsListQuery =
                serde_json::from_value(raw).expect("known status deserializes");
            assert!(parsed.status.is_some(), "{status} parsed to Some");
        }
    }

    #[test]
    fn project_alerts_list_query_defaults_limit_to_100() {
        let raw = serde_json::json!({});
        let parsed: ProjectAlertsListQuery =
            serde_json::from_value(raw).expect("default-everything deserializes");
        assert_eq!(parsed.limit, 100);
        assert!(parsed.status.is_none());
    }

    #[test]
    fn project_alerts_list_cap_matches_spec() {
        // Regression guard — the spec mandates 500; tightening would
        // surprise the frontend's "load more" UX, loosening would
        // outpace the tenant-wide cap. Held byte-exact.
        assert_eq!(PROJECT_ALERTS_LIST_MAX, 500);
    }

    #[test]
    fn project_alerts_cursor_round_trips() {
        // Encode → decode must be the identity for any well-formed
        // (first_seen_at, alert_id). Reject mutated tokens.
        let c = ListCursor {
            first_seen_at: "2026-06-01T12:00:00.123456Z".into(),
            alert_id: "550e8400-e29b-41d4-a716-446655440000".into(),
        };
        let encoded = encode_list_cursor(&c);
        let decoded = decode_list_cursor(&encoded).expect("round-trip");
        assert_eq!(decoded.first_seen_at, c.first_seen_at);
        assert_eq!(decoded.alert_id, c.alert_id);
    }

    #[test]
    fn project_alerts_cursor_rejects_garbage() {
        // Non-base64 input → Config error (422 at the API boundary).
        // We don't 500 on a malformed cursor; that's a caller bug, not
        // a server bug.
        assert!(decode_list_cursor("@@@not-base64@@@").is_err());
        // Base64 of a payload missing the `\t` delimiter → reject.
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let bad = URL_SAFE_NO_PAD.encode(b"no-tab-here");
        assert!(decode_list_cursor(&bad).is_err());
        // Empty halves → reject.
        let empty_left = URL_SAFE_NO_PAD.encode(b"\tabc");
        assert!(decode_list_cursor(&empty_left).is_err());
        let empty_right = URL_SAFE_NO_PAD.encode(b"abc\t");
        assert!(decode_list_cursor(&empty_right).is_err());
    }

    #[test]
    fn project_alerts_list_response_field_shape() {
        // Regression guard for the list-response wire shape — the
        // frontend's TanStack Query reader keys on these field names.
        // Adding a field is fine; removing or renaming one breaks
        // every dashboard already in the wild.
        let resp = ProjectAlertsListResponse {
            items: vec![],
            total: 0,
            limit: 100,
            next_cursor: None,
        };
        let v = serde_json::to_value(&resp).expect("serialise");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(keys, vec!["items", "limit", "next_cursor", "total"]);
    }

    #[test]
    fn firing_list_item_field_shape() {
        // Same posture as the response shape — pin every field name.
        let item = FiringListItem {
            alert_id: "a1".into(),
            ts: "2026-06-01T12:00:00Z".into(),
            rule_id: Some("rule-1".into()),
            alert_type: "policy_violation".into(),
            severity: "warning".into(),
            status: "open".into(),
            title: "demo".into(),
            detail: serde_json::json!({}),
            first_seen_at: "2026-06-01T12:00:00Z".into(),
            last_seen_at: "2026-06-01T12:00:01Z".into(),
            occurrence_count: 1,
            dedup_key: "v1:abc".into(),
            device_id: None,
            incident_id: None,
        };
        let v = serde_json::to_value(&item).expect("serialise");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "alert_id",
                "alert_type",
                "dedup_key",
                "detail",
                "device_id",
                "first_seen_at",
                "incident_id",
                "last_seen_at",
                "occurrence_count",
                "rule_id",
                "severity",
                "status",
                "title",
                "ts",
            ],
            "FiringListItem wire shape drifted from EV-BE-PROJECT-ALERTS-PLUMBING spec"
        );
    }

    // ──── R49 regression: SQL NULL incident_id decodes via COALESCE ──
    //
    // Prior to commit 753ab1ed (R49), `Option<String>` failed to decode
    // SQL NULL under sqlx::Any on the `incident_id` column, surfacing as
    // a 500 (ColumnDecode { … NULL }) when an alert rule PUT touched a
    // tenant where the alert had not yet been bound to an incident. The
    // fix has two halves on disk today:
    //   1. `FiringAlertRow.{device_id,incident_id,assigned_to}: String`,
    //      decoded from a `COALESCE(<col>,'')`-wrapped projection (a bare
    //      nullable column yields an untyped SQL NULL that `Option<String>`
    //      cannot decode under `sqlx::Any`; COALESCE gives it a TEXT type).
    //      `fetch_alert_row` and `build_alerts_list_sql` use the same shape.
    //   2. The handler maps `""` → `None` before serialising the
    //      `FiringDetail.{device_id,incident_id,assigned_to}` fields on the
    //      wire, so the `None` ("unassigned" / "no incident") semantics are
    //      preserved end-to-end.
    //
    // This test pins both halves end-to-end against the same
    // `sqlx::query_as::<_, FiringAlertRow>` decode the production
    // handler uses. It is Postgres-gated (mirrors the existing
    // `schema_check_tests` style in `state.rs`) — it talks to the
    // workspace-default Postgres at `TEST_DATABASE_URL` /
    // `AGENTUM_PG_TEST_URL`, falling back to the docker-compose URL the
    // rest of the suite uses. Without a reachable Postgres the test
    // will fail loud, matching the surrounding inline DB tests.
    #[tokio::test]
    async fn r49_incident_id_null_decodes_under_sqlx_any() {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("AGENTUM_PG_TEST_URL")
            .or_else(|_| std::env::var("TEST_DATABASE_URL"))
            .unwrap_or_else(|_| {
                "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
            });

        // Per-test schema so this test doesn't observe other suites'
        // CREATE / DROP. Matches `state.rs::pool_with_tables`.
        let schema = format!("test_r49_incident_id_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
            .execute(&bootstrap)
            .await
            .unwrap();
        bootstrap.close().await;

        let url_with_schema = if db_url.contains('?') {
            format!("{db_url}&options=-csearch_path%3D{schema}")
        } else {
            format!("{db_url}?options=-csearch_path%3D{schema}")
        };
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(2)
            .connect(&url_with_schema)
            .await
            .unwrap();

        // Minimal schema mirroring the columns the production SELECT
        // projection touches. We omit migration scaffolding and only
        // pin the field set `fetch_alert_row` reads — keep this in
        // sync with the SELECT at `projects_alerts.rs::fetch_alert_row`
        // (and the list query in `build_alerts_list_sql`).
        sqlx::query(
            "CREATE TABLE alerts ( \
                alert_id TEXT PRIMARY KEY, \
                tenant_id TEXT NOT NULL, \
                project_id UUID, \
                device_id TEXT, \
                incident_id TEXT, \
                assigned_to TEXT, \
                notes_md TEXT, \
                severity TEXT NOT NULL DEFAULT 'info', \
                detail TEXT, \
                status TEXT, \
                first_seen_at TEXT, \
                last_seen_at TEXT, \
                occurrence_count BIGINT, \
                dedup_key TEXT \
             )",
        )
        .execute(&pool)
        .await
        .unwrap();

        let alert_id = uuid::Uuid::new_v4().to_string();
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let project_id = uuid::Uuid::new_v4();

        // Insert a row with SQL NULL incident_id AND NULL notes_md — the
        // exact shape that triggered the original ColumnDecode 500. Both are
        // nullable TEXT columns of the same bug class: a bare projection of a
        // SQL NULL yields an untyped `sqlx::Any` NULL the Rust field can't
        // decode. Both are now COALESCE'd in the SELECT, so a NULL decodes to
        // a TEXT-typed `''`; the `'' ↔ None` mapping is restored at the
        // response edge.
        sqlx::query(
            "INSERT INTO alerts (alert_id, tenant_id, project_id, incident_id, notes_md) \
             VALUES ($1, $2, $3::uuid, NULL, NULL)",
        )
        .bind(&alert_id)
        .bind(&tenant_id)
        .bind(project_id.to_string())
        .execute(&pool)
        .await
        .unwrap();

        // Drive the same query the production handler does. The
        // `FiringAlertRow` decode must round-trip the NULL columns —
        // that is the regression we're pinning.
        let row = sqlx::query_as::<_, FiringAlertRow>(
            "SELECT alert_id, severity, \
             COALESCE(detail,'{}') AS detail, \
             COALESCE(status,'open') AS status, \
             COALESCE(first_seen_at,'') AS first_seen_at, \
             COALESCE(last_seen_at,'') AS last_seen_at, \
             COALESCE(occurrence_count,1) AS occurrence_count, \
             COALESCE(dedup_key,'') AS dedup_key, \
             COALESCE(CAST(device_id AS TEXT),'') AS device_id, \
             COALESCE(incident_id,'') AS incident_id, \
             COALESCE(CAST(assigned_to AS TEXT),'') AS assigned_to, \
             COALESCE(notes_md,'') AS notes_md \
             FROM alerts \
             WHERE alert_id = $1 \
               AND tenant_id = $2 \
               AND project_id = $3::uuid",
        )
        .bind(&alert_id)
        .bind(&tenant_id)
        .bind(project_id.to_string())
        .fetch_one(&pool)
        .await
        .expect("R49: SELECT must decode NULL incident_id without ColumnDecode");

        assert_eq!(row.alert_id, alert_id);
        // R49: the SELECT now `COALESCE(incident_id,'')`s the column, so a SQL
        // NULL decodes to `""` (a TEXT-typed value) instead of an untyped SQL
        // NULL that `Option<String>` cannot decode under `sqlx::Any`. The
        // `'' ↔ None` mapping is restored at the response edge
        // (`fetch_alert_row` consumer). The regression this pins is the
        // ColumnDecode-free decode of a NULL column, which the COALESCE delivers.
        assert_eq!(
            row.incident_id, "",
            "SQL NULL incident_id must decode (COALESCE'd) to empty string"
        );
        // notes_md is seeded NULL too (same bug class as incident_id): the
        // COALESCE makes a SQL NULL decode to `''` rather than crashing the
        // `sqlx::Any` decode. The `'' ↔ None` ("no notes") mapping is restored
        // at the response edge (`fetch_alert_row` consumer).
        assert_eq!(
            row.notes_md, "",
            "SQL NULL notes_md must decode (COALESCE'd) to empty string"
        );
    }

    // ──── Firing-graph pure-function tests ──────────────────────
    //
    // `build_graph` is pure (no DB, no I/O); we cover ≥ 4
    // distinct shape cases — empty events, agent+deny edge, device
    // node, session back-link. Each test seeds the minimum fixture
    // needed for the assertion and inspects the resulting node/edge
    // taxonomy, **not** layout or styling (the renderer owns those).

    fn alert_fixture(alert_id: &str, dedup: &str, rule_name: Option<&str>) -> FiringAlertRow {
        let detail = match rule_name {
            Some(name) => serde_json::json!({ "rule_id": "rule-1", "rule_name": name }),
            None => serde_json::json!({ "rule_id": "rule-1" }),
        };
        FiringAlertRow {
            alert_id: alert_id.into(),
            severity: "warning".into(),
            detail: detail.to_string(),
            status: "open".into(),
            first_seen_at: "2026-06-01T12:00:00Z".into(),
            last_seen_at: "2026-06-01T12:05:00Z".into(),
            occurrence_count: 1,
            dedup_key: dedup.into(),
            // R49: device_id/incident_id/assigned_to/notes_md decode as `''` (COALESCE) not NULL.
            device_id: String::new(),
            incident_id: String::new(),
            assigned_to: String::new(),
            notes_md: String::new(),
        }
    }

    fn evidence_fixture(
        event_id: &str,
        event_type: &str,
        agent_id: &str,
        tool: &str,
        outcome: &str,
        detail: serde_json::Value,
    ) -> EvidenceRow {
        EvidenceRow {
            event_id: event_id.into(),
            ts: 1780315200,
            event_type: event_type.into(),
            agent_id: agent_id.into(),
            tool: tool.into(),
            outcome: outcome.into(),
            resource: String::new(),
            detail: detail.to_string(),
        }
    }

    #[test]
    fn build_graph_empty_events_yields_threat_root_only() {
        // No contributing events → exactly one threat node, no edges,
        // not truncated. Operators viewing a manually-created alert (no
        // rule, no events) must still see the root tile.
        let alert = alert_fixture("alert-1", "v1:abc", Some("Suspicious tool burst"));
        let graph = build_graph(&alert, &[]);
        assert_eq!(graph.nodes.len(), 1, "exactly one node for empty events");
        assert_eq!(graph.nodes[0].kind, NodeKind::Threat);
        assert_eq!(graph.nodes[0].id, "threat-root");
        assert_eq!(graph.nodes[0].label, "Suspicious tool burst");
        assert_eq!(graph.nodes[0].severity.as_deref(), Some("warning"));
        assert!(graph.edges.is_empty());
        assert!(!graph.is_truncated);
    }

    #[test]
    fn build_graph_threat_label_falls_back_to_dedup_when_no_rule_name() {
        // Alert detail has no `rule_name` → label falls back to the
        // dedup_key. This is the path when an old (pre-stamping) alert
        // is rendered; the operator still gets a meaningful label.
        let alert = alert_fixture("alert-2", "v1:tenant:rule:agent", None);
        let graph = build_graph(&alert, &[]);
        assert_eq!(graph.nodes[0].label, "v1:tenant:rule:agent");
    }

    #[test]
    fn build_graph_agent_deny_event_emits_deny_edge_and_policy_node() {
        // Single contributing event: agent A invoked tool T with the
        // canonical deny outcome (`blocked`, F-14) and detail names a policy.
        // We expect:
        //   threat → agent (Threat edge)
        //   agent  → tool  (Deny edge, label "DENIED")
        //   tool   → policy (Data edge)
        // Plus the four nodes themselves.
        let alert = alert_fixture("alert-3", "v1:abc", Some("Policy violation"));
        let ev = evidence_fixture(
            "ev-1",
            "tool_call",
            "agent-aaa",
            "shell_exec",
            "blocked",
            serde_json::json!({ "policy_id": "policy-xyz" }),
        );
        let graph = build_graph(&alert, &[ev]);

        let kinds: Vec<NodeKind> = graph.nodes.iter().map(|n| n.kind).collect();
        assert!(kinds.contains(&NodeKind::Threat));
        assert!(kinds.contains(&NodeKind::Agent));
        assert!(kinds.contains(&NodeKind::Tool));
        assert!(kinds.contains(&NodeKind::Policy));

        // Deny edge must be present, labelled, and point agent→tool.
        let deny_edge = graph
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::Deny)
            .expect("deny edge");
        assert_eq!(deny_edge.from, "agent-agent-aaa");
        assert_eq!(deny_edge.to, "tool-shell_exec-blocked");
        assert_eq!(deny_edge.label.as_deref(), Some("DENIED"));

        // Data edge tool → policy is present.
        let data_edge = graph
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::Data)
            .expect("data edge");
        assert_eq!(data_edge.from, "tool-shell_exec-blocked");
        assert_eq!(data_edge.to, "policy-policy-xyz");

        // Threat → agent is present and animated (kind=Threat).
        assert!(graph.edges.iter().any(|e| e.kind == EdgeKind::Threat
            && e.from == "threat-root"
            && e.to == "agent-agent-aaa"));
    }

    #[test]
    fn build_graph_device_event_emits_device_node_keyed_by_event_type() {
        // A `device_silent` event with detail.device_id must produce a
        // device node and a Threat edge from the root. Non-device
        // event types must NOT produce a device node even when detail
        // carries device_id (spec's exact-match event-type whitelist).
        let alert = alert_fixture("alert-4", "v1:dev", Some("Device went silent"));

        let device_ev = evidence_fixture(
            "ev-device",
            "device_silent",
            "",
            "",
            "",
            serde_json::json!({ "device_id": "dev-42" }),
        );
        let unrelated_ev = evidence_fixture(
            "ev-unrelated",
            "tool_call",
            "agent-b",
            "noop",
            "allow",
            serde_json::json!({ "device_id": "should-not-leak" }),
        );

        let graph = build_graph(&alert, &[device_ev, unrelated_ev]);

        // Exactly one device node; its id is keyed by the *device_id*
        // from detail, not the event id.
        let device_nodes: Vec<&GraphNode> = graph
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Device)
            .collect();
        assert_eq!(device_nodes.len(), 1, "one device node");
        assert_eq!(device_nodes[0].id, "device-dev-42");

        // The unrelated tool_call event must NOT have produced a
        // second device node — the whitelist is exact-match.
        assert!(!graph.nodes.iter().any(|n| n.id == "device-should-not-leak"));

        // Threat → Device edge present.
        assert!(graph.edges.iter().any(|e| e.kind == EdgeKind::Threat
            && e.from == "threat-root"
            && e.to == "device-dev-42"));
    }

    #[test]
    fn build_graph_session_emits_dashed_back_link_to_agent() {
        // An event with detail.session_id AND a non-empty agent_id
        // must produce a session node, an agent node, and a *dashed*
        // edge session → agent (the back-link).
        let alert = alert_fixture("alert-5", "v1:sess", Some("Session anomaly"));
        let ev = evidence_fixture(
            "ev-sess",
            "tool_call",
            "agent-c",
            "fetch",
            "allow",
            serde_json::json!({ "session_id": "sess-zzz" }),
        );
        let graph = build_graph(&alert, &[ev]);

        // Session + Agent nodes present.
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Session && n.id == "session-sess-zzz"));
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Agent && n.id == "agent-agent-c"));

        // Dashed session → agent back-link.
        assert!(graph.edges.iter().any(|e| {
            e.kind == EdgeKind::Dashed && e.from == "session-sess-zzz" && e.to == "agent-agent-c"
        }));
    }

    #[test]
    fn build_graph_is_truncated_when_events_hit_cap() {
        // When `events.len() >= GRAPH_EVIDENCE_CAP` we report
        // `is_truncated: true` (we can't tell from the inside whether
        // the cap was exact or actual truncation — both surface as
        // "may be incomplete" so the dashboard can warn).
        let alert = alert_fixture("alert-6", "v1:trunc", Some("Burst"));
        let mut events: Vec<EvidenceRow> = Vec::with_capacity(GRAPH_EVIDENCE_CAP as usize);
        for i in 0..GRAPH_EVIDENCE_CAP {
            events.push(evidence_fixture(
                &format!("ev-{i}"),
                "tool_call",
                "agent-x",
                "noop",
                "allow",
                serde_json::json!({}),
            ));
        }
        let graph = build_graph(&alert, &events);
        assert!(graph.is_truncated);
    }

    #[test]
    fn build_graph_dedups_tool_outcome_pair() {
        // Two events for the same `(tool, outcome)` pair from the same
        // agent must collapse to exactly one tool node + one
        // agent→tool edge. Without this, a noisy burst of identical
        // events would explode the node count.
        let alert = alert_fixture("alert-7", "v1:dedup", Some("Burst"));
        let ev1 = evidence_fixture(
            "ev-1",
            "tool_call",
            "agent-a",
            "shell_exec",
            "blocked",
            serde_json::json!({}),
        );
        let ev2 = evidence_fixture(
            "ev-2",
            "tool_call",
            "agent-a",
            "shell_exec",
            "blocked",
            serde_json::json!({}),
        );
        let graph = build_graph(&alert, &[ev1, ev2]);

        let tool_count = graph
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Tool)
            .count();
        assert_eq!(tool_count, 1);

        let deny_edge_count = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Deny)
            .count();
        assert_eq!(deny_edge_count, 1);
    }

    #[test]
    fn firing_graph_wire_shape_is_nodes_edges_is_truncated() {
        // Regression guard on the response shape — exactly these
        // three top-level keys. Catches an accidental field smuggle
        // (e.g. a future `truncation_reason: String`) before it lands.
        let alert = alert_fixture("alert-8", "v1:shape", Some("Shape"));
        let graph = build_graph(&alert, &[]);
        let v = serde_json::to_value(&graph).expect("serialise");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(keys, vec!["edges", "is_truncated", "nodes"]);
    }

    #[test]
    fn node_and_edge_kinds_serialise_snake_case() {
        // The frontend renderer keys off literal kind strings — drift
        // here is silent UI breakage. Hold them byte-exact.
        let n = GraphNode {
            id: "x".into(),
            kind: NodeKind::Threat,
            label: "l".into(),
            sublabel: None,
            severity: None,
            href: None,
        };
        let v = serde_json::to_value(&n).expect("serialise");
        assert_eq!(v["kind"], "threat");

        for (kind, expect) in [
            (EdgeKind::Threat, "threat"),
            (EdgeKind::Deny, "deny"),
            (EdgeKind::Data, "data"),
            (EdgeKind::Dashed, "dashed"),
            (EdgeKind::Normal, "normal"),
        ] {
            let e = GraphEdge {
                from: "a".into(),
                to: "b".into(),
                kind,
                label: None,
            };
            let v = serde_json::to_value(&e).expect("serialise");
            assert_eq!(v["kind"], expect);
        }
    }
}
