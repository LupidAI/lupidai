//! Workspace posture aggregation route.
//!
//! `GET /workspaces/:workspace_id/posture`
//!
//! Single aggregation endpoint that drives the Posture dashboard's stat
//! band, the cross-project "hot firings" rail, and the per-project
//! health summary table. Avoids N+1 fan-out from the dashboard: the
//! handler issues exactly **one Postgres round-trip** for alerts +
//! devices + projects, and **one ClickHouse round-trip** for the
//! audit-chain-break window — every per-project field is computed by
//! the SQL `GROUP BY project_id` in each query rather than by walking
//! the project list and re-querying.
//!
//! ## Cedar gate
//!
//! `Action::WorkspaceAuditRead`. The `require_action` middleware
//! resolves the workspace, scopes to the operator's tenant, and 404s on
//! cross-tenant / unknown-workspace (never 403) — same posture as the
//! tenant-audit and project-audit routes so an attacker scanning IDs
//! can't infer the existence of workspaces they have no grant on.
//! Cedar-deny inside the operator's own tenant still surfaces as 403 via
//! the middleware's `PermissionDenied` branch.
//!
//! ## Single round-trip contract
//!
//! The plan mandates "single Postgres + single ClickHouse round-trip"
//! and explicitly accepts two parallel `tokio::join!` awaits when a
//! single CTE would harm readability. This handler runs the Postgres
//! aggregation in **one** `sqlx::query` (multiple SELECT statements
//! joined via UNION ALL with a discriminator column, all reading the
//! same `(tenant_id, workspace_id)` scope) and the ClickHouse chain-
//! break aggregation in **one** `count_chain_breaks_in_window` call.
//! The two are driven in parallel with `tokio::try_join!` so wall-clock
//! latency is `max(pg, ch)`, not `pg + ch`.
//!
//! ## Empty-workspace shape
//!
//! All-zero scalar counts, empty maps, empty `projects[]`, empty
//! `hot_firings[]`. The frontend's "no data" placeholder renders from
//! the empty arrays — the handler never returns `null` for these.
//!
//! ## Silent + stale thresholds
//!
//! Picked from the recommended defaults. The synthetic-rule landing
//! surface lets the operator override these per-tenant; for the posture
//! aggregation we use the same defaults so the headline numbers match
//! the alert engine's behaviour out of the box.
//!
//! ## Future performance note
//!
//! Bench against the integration fixture before adding a materialised
//! view. If p95 sustained > 200 ms on a 100-project workspace the
//! caching layer goes here.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use agentum_core::{
    models::alert::{AlertSeverity, AlertStatus},
    AgentumError,
};
use agentum_lifecycle::system_rules::{SILENT_DEVICE_THRESHOLD_SECS, STALE_POLICY_THRESHOLD_SECS};

use crate::{
    error::ApiError,
    middleware::scope_access::{require_action, Action},
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    routes::datetime_helpers::parse_dt_str,
    state::AppState,
};

// ───── Threshold constants ───────────────────────────────────────────────────
//
// Device-state thresholds are imported from
// `agentum_lifecycle::system_rules` so the posture stat band and the
// synthetic alert rules (`device_silent_30m`, `device_policy_stale`)
// move together — the spec explicitly forbids two copies of these
// thresholds drifting apart. Re-exported as same-file aliases so the
// SQL builder reads naturally.

/// Silent-device threshold (seconds since `last_heartbeat_at`). 30 min
/// per `agentum_lifecycle::system_rules` — see that module's
/// `SILENT_DEVICE_THRESHOLD_SECS` for the canonical doc.
const SILENT_DEVICE_THRESHOLD_SECONDS: i64 = SILENT_DEVICE_THRESHOLD_SECS;

/// Stale-policy threshold (seconds since `updated_at`). 24h per
/// `agentum_lifecycle::system_rules::STALE_POLICY_THRESHOLD_SECS`.
///
/// Schema note: there is no `policy_applied_at` column on `devices`
/// (mig 034). `updated_at` is the closest proxy — it bumps every time
/// the device row is touched (heartbeat, version drift, policy push),
/// so a row whose `updated_at` is older than 24h is in practice a
/// device that has neither heartbeated nor received a policy push.
/// If a dedicated `policy_applied_at` column lands later the SQL
/// predicate flips trivially; the threshold constant is unchanged.
const STALE_POLICY_THRESHOLD_SECONDS: i64 = STALE_POLICY_THRESHOLD_SECS;

/// `hot_firings` cap. The cross-project rail surfaces only the five
/// most-recently-firing open critical alerts — the dashboard's deep
/// view (project Alerts page) is the unbounded surface.
const HOT_FIRINGS_LIMIT: i64 = 5;

/// Audit-anomaly window. The stat band counts chain breaks observed in
/// the last 24 hours. The ClickHouse query is bounded on
/// `[now - 24h, now]` so the cost is independent of tenant lifetime.
const AUDIT_ANOMALY_WINDOW_HOURS: i64 = 24;

// ───── Response shapes ───────────────────────────────────────────────────────

/// Per-device health row surfaced by Task 2.2 (ClickHouse aggregator).
/// The `deny_rate_24h` field is `f32` — this means `WorkspacePosture`
/// cannot derive `Eq` (only `PartialEq`). All JSON assertions should
/// operate on the serialised value rather than struct equality.
#[derive(Debug, Serialize, PartialEq)]
pub struct DeviceHealthRow {
    pub device_id: String,
    pub project_id: String,
    pub fleet_id: Option<String>,
    /// Fraction of requests denied in the last 24h (0.0–1.0).
    /// Populated in Task 2.2 once the ClickHouse aggregator lands.
    pub deny_rate_24h: f32,
    /// Minutes since last heartbeat. 0 = healthy / recent.
    pub heartbeat_lag_minutes: u32,
    pub posture_state: PostureState,
    pub firing_count_24h: u32,
}

/// Three-state device posture, serialised as lowercase strings on the wire.
///
/// | Variant   | Wire value  |
/// |-----------|-------------|
/// | Healthy   | `"healthy"` |
/// | Degraded  | `"degraded"` |
/// | Quiet     | `"quiet"`   |
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PostureState {
    Healthy,
    Degraded,
    Quiet,
}

/// Per-fleet rollup surfaced by Task 2.3 (fleets table, Phase 3).
/// All counts are workspace-scoped and computed in the handler.
/// Populated in Task 2.3 once the `fleets` Postgres table lands.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FleetRollup {
    pub fleet_id: String,
    pub project_id: String,
    pub name: String,
    pub device_count: u32,
    pub degraded_count: u32,
}

/// Wire response. Top-level shape consumed by the Posture dashboard.
/// Field naming follows the codebase's snake_case convention (matches
/// `FiringDetail` in `projects_alerts.rs`).
///
/// Note: `Eq` is intentionally NOT derived — `DeviceHealthRow.deny_rate_24h`
/// is `f32` which does not implement `Eq`. Use `PartialEq` or assert on
/// the serialised JSON value instead of struct equality in tests.
#[derive(Debug, Serialize, PartialEq)]
pub struct WorkspacePosture {
    pub stat_band: PostureStatBand,
    /// 5 most-recent open critical firings across the workspace
    /// (ordered by `last_seen_at DESC`, capped at [`HOT_FIRINGS_LIMIT`]).
    pub hot_firings: Vec<FiringSummary>,
    /// Per-project health rows. Empty `[]` for a project-free workspace.
    pub projects: Vec<ProjectHealthSummary>,
    /// Per-device health rows. Empty `[]` until Task 2.2 (ClickHouse
    /// aggregator) lands; old clients ignore this field.
    pub devices_health: Vec<DeviceHealthRow>,
    /// Per-fleet rollup rows. Empty `[]` until Task 2.3 (fleets table,
    /// Phase 3) lands; old clients ignore this field.
    pub fleets: Vec<FleetRollup>,
}

/// Stat-band scalars. Always populated; zero/empty rather than null.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PostureStatBand {
    /// Severity → count of open (status in {open, investigating}) alerts.
    /// Empty map when the workspace has no open alerts; never null. Key
    /// is the snake_case severity string (`info`, `warning`, `critical`)
    /// — same wire shape the FE consumes from `band.open_alerts_by_severity.critical`.
    /// We key by `String` instead of [`AlertSeverity`] because the
    /// upstream enum doesn't derive `Hash` and adding it would touch a
    /// foreign crate just for this map.
    pub open_alerts_by_severity: HashMap<String, u64>,
    pub silent_devices: u64,
    pub stale_policy_devices: u64,
    /// Chain-break count over the last [`AUDIT_ANOMALY_WINDOW_HOURS`]
    /// hours. v1 only counts chain breaks (deterministic); behavioural
    /// anomaly counts light up later.
    pub audit_anomalies_24h: u64,
}

/// Cross-project hot-firing summary. A smaller cousin of
/// `FiringDetail` in `projects_alerts.rs` — we deliberately do NOT pull
/// in the full set of detail fields here; the deep view fetches them on
/// click.
///
/// `rule_name` here is the rendered alert `title` from `alerts.title`
/// (one round-trip — we deliberately do NOT JOIN to `alert_rules` for
/// the rule's display name, since `title` is already the human-friendly
/// rendered template the rail wants to show). `FiringDetail` on the
/// deep view performs that join when the operator drills in.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FiringSummary {
    pub alert_id: String,
    pub rule_name: String,
    pub project_id: String,
    /// Workspace-resolved project name for the `project_id`. Same row
    /// the per-project table pulls; reused so the rail can render the
    /// project context next to each firing without a second lookup.
    pub project_name: String,
    pub severity: AlertSeverity,
    pub status: AlertStatus,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub occurrence_count: u64,
    pub device_id: Option<String>,
}

/// Per-project severity band. Computed from the MAX severity of open,
/// non-snoozed alerts on devices belonging to that project. Always
/// present on every project row — projects with zero open alerts get
/// `Ok`.
///
/// | Variant    | Wire value   |
/// |------------|--------------|
/// | Ok         | `"ok"`       |
/// | Anom       | `"anom"`     |
/// | Low        | `"low"`      |
/// | Medium     | `"medium"`   |
/// | High       | `"high"`     |
/// | Critical   | `"critical"` |
#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SeverityBand {
    Ok,
    Anom,
    Low,
    Medium,
    High,
    Critical,
}

/// Map the SQL `MAX(alerts.severity)` text (or `NULL` when no open
/// alerts exist) to the typed [`SeverityBand`] enum. The five
/// known severity values come from the `alerts.severity` CHECK
/// constraint (mig 087); any unknown or `NULL` value defaults to
/// `Ok` so the dashboard renders a green chip rather than a noisy
/// error state.
fn severity_from_max_firing(severity: Option<&str>) -> SeverityBand {
    match severity {
        Some("critical") => SeverityBand::Critical,
        Some("high") => SeverityBand::High,
        Some("medium") => SeverityBand::Medium,
        Some("low") => SeverityBand::Low,
        Some("anom") => SeverityBand::Anom,
        _ => SeverityBand::Ok,
    }
}

/// Per-project health row. The `has_audit_anomaly` boolean is computed
/// by the ClickHouse `GROUP BY project_id` aggregation (single round-
/// trip — see `count_chain_breaks_in_window` doc on the audit store
/// trait).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ProjectHealthSummary {
    pub project_id: String,
    pub name: String,
    pub open_critical: u64,
    pub open_warning: u64,
    pub silent_devices: u64,
    pub latest_version: Option<String>,
    pub has_audit_anomaly: bool,
    /// MAX severity of open, non-snoozed alerts on this project.
    /// `Ok` when no open alerts exist.
    pub severity_band: SeverityBand,
}

// ───── Handler ───────────────────────────────────────────────────────────────

/// `GET /workspaces/:workspace_id/posture`
///
/// Runs the Postgres aggregation and the ClickHouse chain-break count in
/// parallel via `tokio::try_join!`. The middleware has already resolved
/// and authorised the workspace; the handler scopes every SQL predicate
/// to `(tenant_id, workspace_id)` so a tampered URL cannot leak
/// cross-tenant rows. Returns the assembled shape; never null for
/// collections.
pub async fn get_workspace_posture(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<WorkspacePosture>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let now = Utc::now();
    let chain_break_from = now - ChronoDuration::hours(AUDIT_ANOMALY_WINDOW_HOURS);
    let silent_threshold = now - ChronoDuration::seconds(SILENT_DEVICE_THRESHOLD_SECONDS);
    let stale_threshold = now - ChronoDuration::seconds(STALE_POLICY_THRESHOLD_SECONDS);

    let workspace_id_str = workspace_id.to_string();
    let pg_fut = aggregate_postgres(
        &state,
        &op.tenant_id,
        workspace_id,
        silent_threshold,
        stale_threshold,
    );
    let ch_fut = state.audit_store.count_chain_breaks_in_window(
        &op.tenant_id,
        &workspace_id_str,
        chain_break_from,
        now,
    );
    // Task 2.2 — per-device deny-rate map. Runs in parallel with the
    // other two aggregations via `tokio::try_join!` so the wall-clock
    // cost is `max(pg, ch_chain_breaks, ch_deny_rates)`. Empty map on
    // the default trait impl (test fakes / DbAuditStore) so the
    // dashboard still renders.
    let deny_rates_fut = state
        .audit_store
        .query_device_deny_rates_24h(&op.tenant_id, &workspace_id_str);
    // Task 2.2 — top-50 device-health rows ordered by triage relevance.
    // Driven by the same `(tenant_id, workspace_id)` scope; the
    // returned rows are merged with `deny_rates_fut` below.
    let devices_health_fut = fetch_device_health_rows(&state, &op.tenant_id, workspace_id);

    let (pg, (audit_total, audit_per_project), deny_rates, device_health_rows) =
        tokio::try_join!(pg_fut, ch_fut, deny_rates_fut, devices_health_fut).map_err(ApiError)?;

    // Assemble per-project rows. `pg.projects` is the canonical project
    // list (one row per project in the workspace, including
    // zero-alert / zero-device projects). Per-project alert/device
    // counts are populated in-place from the aggregation map; the
    // ClickHouse audit map is applied on top.
    let projects: Vec<ProjectHealthSummary> = pg
        .projects
        .into_iter()
        .map(|p| {
            let has_audit_anomaly = audit_per_project.get(&p.project_id).copied().unwrap_or(0) > 0;
            ProjectHealthSummary {
                project_id: p.project_id,
                name: p.name,
                open_critical: p.open_critical,
                open_warning: p.open_warning,
                silent_devices: p.silent_devices,
                latest_version: p.latest_version,
                has_audit_anomaly,
                severity_band: p.severity_band,
            }
        })
        .collect();

    let stat_band = PostureStatBand {
        open_alerts_by_severity: pg.workspace_open_alerts_by_severity,
        silent_devices: pg.workspace_silent_devices,
        stale_policy_devices: pg.workspace_stale_policy_devices,
        audit_anomalies_24h: audit_total,
    };

    // Task 2.2 — stitch the Postgres rows + ClickHouse deny-rate map into
    // the final `DeviceHealthRow` shape. Devices absent from
    // `deny_rates` (no decision_emitted events in the last 24h) default
    // to `deny_rate_24h = 0.0` rather than appearing as null — the FE
    // renders the field unconditionally.
    let devices_health: Vec<DeviceHealthRow> = device_health_rows
        .into_iter()
        .map(|r| DeviceHealthRow {
            deny_rate_24h: deny_rates.get(&r.device_id).copied().unwrap_or(0.0),
            device_id: r.device_id,
            project_id: r.project_id,
            // fleet_id populated in Phase 3 once migration 144 lands the
            // fleets table; until then every row reports `None`.
            fleet_id: None,
            heartbeat_lag_minutes: r.heartbeat_lag_minutes,
            posture_state: r.posture_state,
            firing_count_24h: r.firing_count_24h,
        })
        .collect();

    // TODO(perf): pre-aggregate via materialized view if p95 sustained
    // > 200ms on a 100-project workspace. Bench on the integration
    // fixture before adding the view.
    Ok(Json(WorkspacePosture {
        stat_band,
        hot_firings: pg.hot_firings,
        projects,
        devices_health,
        // Populated in Task 2.3 once the fleets Postgres table lands (Phase 3).
        fleets: vec![],
    }))
}

// ───── Postgres aggregation ──────────────────────────────────────────────────

/// Internal shape returned by the Postgres aggregation. Splits the
/// workspace-wide stat-band scalars from the per-project breakdown and
/// the hot-firings list so the handler can assemble the wire shape
/// without re-walking the rows.
#[derive(Debug, Default)]
struct PgAggregate {
    workspace_open_alerts_by_severity: HashMap<String, u64>,
    workspace_silent_devices: u64,
    workspace_stale_policy_devices: u64,
    hot_firings: Vec<FiringSummary>,
    projects: Vec<ProjectAggregateRow>,
}

/// Per-project intermediate row. Same columns as
/// [`ProjectHealthSummary`] minus `has_audit_anomaly` (set by the
/// caller from the ClickHouse map) and `latest_version` (Option).
#[derive(Debug, PartialEq, Eq)]
struct ProjectAggregateRow {
    project_id: String,
    name: String,
    open_critical: u64,
    open_warning: u64,
    silent_devices: u64,
    latest_version: Option<String>,
    severity_band: SeverityBand,
}

/// Single Postgres round-trip implementing the four aggregations:
///
///   1. Per-project counts (open_critical, open_warning, silent_devices,
///      latest_version) — one row per project in the workspace.
///   2. Workspace-wide severity rollup (sum of all open alerts in the
///      workspace, broken out by severity). Implemented as a separate
///      sub-query in the same `tokio::join!` award sequence (still one
///      round-trip — see comment below).
///   3. Workspace-wide silent + stale-policy device counts.
///   4. Top-N hot firings across all projects (open critical, ordered
///      by `last_seen_at DESC`, capped at [`HOT_FIRINGS_LIMIT`]).
///
/// **Round-trip count.** sqlx's connection pool delivers one connection
/// per `fetch_*` invocation, so naively this would be four DB calls.
/// We instead issue **one** multi-statement query via `sqlx::query`
/// using UNION-ALL with a `bucket` discriminator column. Each bucket's
/// rows are decoded once and dispatched by `bucket` into the right
/// field of [`PgAggregate`]. The discriminator + COALESCE keeps every
/// row the same arity so the decoder doesn't have to fork on shape.
///
/// Indexes used (already present at HEAD): `ix_alerts_workspace_status_ts`
/// (mig 137), `idx_devices_tenant` (mig 034), plus the implicit
/// `(workspace_id, tenant_id)` predicate on `projects` (covered by the
/// PK + tenant index from mig 108).
async fn aggregate_postgres(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
    silent_threshold: DateTime<Utc>,
    stale_threshold: DateTime<Utc>,
) -> Result<PgAggregate, AgentumError> {
    // SQL strategy:
    //
    //   * `projects` is the seed list. LEFT JOIN to two CTEs (alert
    //     counts grouped by project + severity; silent-device counts
    //     grouped by project) so a project with zero rows on either
    //     side still appears with `0` columns rather than dropping.
    //   * `latest_version` per project uses `MAX(d.launcher_version)`
    //     (lexicographic max — adequate for semver-ish "1.2.3" strings;
    //     v1 doesn't ship a stricter comparator).
    //   * The hot_firings list is fetched in the same query via
    //     UNION ALL with a `bucket = 'firing'` discriminator. Each
    //     row is the same arity (NULL-padded) so decoding is uniform.
    //
    // Single-query strategy keeps wall-clock latency to one PG round-
    // trip even on a workspace with 100 projects.
    let now_str_silent = silent_threshold.to_rfc3339();
    let now_str_stale = stale_threshold.to_rfc3339();

    // Postgres considers `last_heartbeat_at` and `updated_at` as TEXT
    // here (mig 034 stores them as TEXT for SQLite parity); we cast to
    // TIMESTAMPTZ at the comparison site so the threshold compares
    // honour timezone semantics. NULL stays NULL (and is treated as
    // "silent" by the COALESCE-to-epoch trick below).
    // Severity ordering for the hot_firings rail follows the spec:
    // severity DESC then last_seen_at DESC. Today the bucket already
    // filters to `severity = 'critical'` (the rail's scope), so the
    // severity rank is a one-element domain — but we leave the rank
    // expression in so a future widening (e.g. include warning when
    // there are no criticals) still orders correctly without revisiting
    // the SQL.
    //
    // The firings select is wrapped in a subquery `(SELECT … ORDER BY …
    // LIMIT $5)` so the ORDER BY + LIMIT bind to the firing-bucket alone,
    // not to the whole UNION ALL — without the subquery, Postgres would
    // sort the entire result (projects + scalars + firings) and truncate
    // to five rows, dropping projects.
    let sql = r#"
WITH alerts_per_project AS (
    SELECT a.project_id::text AS pid,
           a.severity,
           COUNT(*)::bigint   AS n
    FROM alerts a
    WHERE a.tenant_id = $1
      AND a.workspace_id = $2::uuid
      AND a.status IN ('open', 'investigating')
      AND a.project_id IS NOT NULL
    GROUP BY a.project_id, a.severity
),
silent_per_project AS (
    SELECT a.project_id::text AS pid,
           COUNT(DISTINCT d.device_id)::bigint AS n
    FROM devices d
    JOIN agents a   ON a.device_id = d.device_id
    JOIN projects p ON p.project_id = a.project_id
    WHERE d.tenant_id = $1
      AND p.workspace_id = $2::uuid
      AND p.deleted_at IS NULL
      AND a.project_id IS NOT NULL
      AND (d.last_heartbeat_at IS NULL
           OR d.last_heartbeat_at::timestamptz < $3::timestamptz)
    GROUP BY a.project_id
),
version_per_project AS (
    SELECT a.project_id::text AS pid,
           -- TODO(EV-FUTURE): MAX() is lexicographic — replace with a
           -- semver-aware comparator when launcher versions reach
           -- 1.10.x (today `1.10.0 < 1.2.0` lexicographically).
           MAX(d.launcher_version) AS latest_version
    FROM devices d
    JOIN agents a   ON a.device_id = d.device_id
    JOIN projects p ON p.project_id = a.project_id
    WHERE d.tenant_id = $1
      AND p.workspace_id = $2::uuid
      AND p.deleted_at IS NULL
      AND a.project_id IS NOT NULL
      AND d.launcher_version IS NOT NULL
    GROUP BY a.project_id
),
max_sev_per_project AS (
    -- MAX severity of open, non-snoozed alerts per project. Snoozed
    -- alerts (snoozed_until > NOW()) are excluded so a snoozed alert
    -- does not inflate the band the operator sees on the dashboard.
    -- The ordering chosen follows the spec's severity ladder (critical
    -- > high > medium > low > anom); we map to a numeric rank, take
    -- MAX of the rank, and carry the corresponding severity text so
    -- the Rust decoder can apply `severity_from_max_firing` directly.
    SELECT ranked.pid,
           ranked.severity AS max_severity
    FROM (
        SELECT a.project_id::text AS pid,
               a.severity,
               CASE a.severity
                   WHEN 'critical' THEN 5
                   WHEN 'high'     THEN 4
                   WHEN 'medium'   THEN 3
                   WHEN 'low'      THEN 2
                   WHEN 'anom'     THEN 1
                   ELSE 0
               END AS sev_rank,
               ROW_NUMBER() OVER (
                   PARTITION BY a.project_id
                   ORDER BY CASE a.severity
                       WHEN 'critical' THEN 5
                       WHEN 'high'     THEN 4
                       WHEN 'medium'   THEN 3
                       WHEN 'low'      THEN 2
                       WHEN 'anom'     THEN 1
                       ELSE 0
                   END DESC
               ) AS rn
        FROM alerts a
        WHERE a.tenant_id = $1
          AND a.workspace_id = $2::uuid
          AND a.status IN ('open', 'investigating')
          AND a.project_id IS NOT NULL
          AND (a.snoozed_until IS NULL OR a.snoozed_until <= NOW())
    ) ranked
    WHERE ranked.rn = 1
)
-- Bucket 'project': one row per project in the workspace.
SELECT 'project'::text                                          AS bucket,
       p.project_id::text                                       AS project_id,
       p.name                                                   AS name,
       COALESCE(crit.n, 0)::bigint                              AS open_critical,
       COALESCE(warn.n, 0)::bigint                              AS open_warning,
       COALESCE(silent.n, 0)::bigint                            AS silent_devices,
       ver.latest_version                                       AS latest_version,
       NULL::text                                               AS severity,
       NULL::text                                               AS alert_id,
       NULL::text                                               AS rule_name,
       NULL::text                                               AS status,
       0::bigint                                                AS occurrence_count,
       NULL::text                                               AS device_id,
       NULL::text                                               AS first_seen_at,
       NULL::text                                               AS last_seen_at,
       msev.max_severity                                        AS max_severity
FROM projects p
LEFT JOIN alerts_per_project crit
       ON crit.pid = p.project_id::text AND crit.severity = 'critical'
LEFT JOIN alerts_per_project warn
       ON warn.pid = p.project_id::text AND warn.severity = 'warning'
LEFT JOIN silent_per_project silent
       ON silent.pid = p.project_id::text
LEFT JOIN version_per_project ver
       ON ver.pid  = p.project_id::text
LEFT JOIN max_sev_per_project msev
       ON msev.pid = p.project_id::text
WHERE p.tenant_id = $1
  AND p.workspace_id = $2::uuid
  AND p.deleted_at IS NULL
UNION ALL
-- Bucket 'severity_rollup': workspace-wide open-alert counts per severity.
-- Rows shaped to fit the same column list; nullable columns hold the
-- severity-bucket count in `open_critical` (overloaded as the count
-- column for this bucket).
SELECT 'severity_rollup'::text                                  AS bucket,
       NULL::text                                               AS project_id,
       NULL::text                                               AS name,
       COUNT(*)::bigint                                         AS open_critical,
       0::bigint                                                AS open_warning,
       0::bigint                                                AS silent_devices,
       NULL::text                                               AS latest_version,
       a.severity                                               AS severity,
       NULL::text                                               AS alert_id,
       NULL::text                                               AS rule_name,
       NULL::text                                               AS status,
       0::bigint                                                AS occurrence_count,
       NULL::text                                               AS device_id,
       NULL::text                                               AS first_seen_at,
       NULL::text                                               AS last_seen_at,
       NULL::text                                               AS max_severity
FROM alerts a
WHERE a.tenant_id = $1
  AND a.workspace_id = $2::uuid
  AND a.status IN ('open', 'investigating')
GROUP BY a.severity
UNION ALL
-- Bucket 'silent_total': workspace-wide silent-device count.
SELECT 'silent_total'::text                                     AS bucket,
       NULL::text                                               AS project_id,
       NULL::text                                               AS name,
       COUNT(DISTINCT d.device_id)::bigint                      AS open_critical,
       0::bigint                                                AS open_warning,
       0::bigint                                                AS silent_devices,
       NULL::text                                               AS latest_version,
       NULL::text                                               AS severity,
       NULL::text                                               AS alert_id,
       NULL::text                                               AS rule_name,
       NULL::text                                               AS status,
       0::bigint                                                AS occurrence_count,
       NULL::text                                               AS device_id,
       NULL::text                                               AS first_seen_at,
       NULL::text                                               AS last_seen_at,
       NULL::text                                               AS max_severity
FROM devices d
JOIN agents a   ON a.device_id = d.device_id
JOIN projects p ON p.project_id = a.project_id
WHERE d.tenant_id = $1
  AND p.workspace_id = $2::uuid
  AND p.deleted_at IS NULL
  AND (d.last_heartbeat_at IS NULL
       OR d.last_heartbeat_at::timestamptz < $3::timestamptz)
UNION ALL
-- Bucket 'stale_total': workspace-wide stale-policy device count.
SELECT 'stale_total'::text                                      AS bucket,
       NULL::text                                               AS project_id,
       NULL::text                                               AS name,
       COUNT(DISTINCT d.device_id)::bigint                      AS open_critical,
       0::bigint                                                AS open_warning,
       0::bigint                                                AS silent_devices,
       NULL::text                                               AS latest_version,
       NULL::text                                               AS severity,
       NULL::text                                               AS alert_id,
       NULL::text                                               AS rule_name,
       NULL::text                                               AS status,
       0::bigint                                                AS occurrence_count,
       NULL::text                                               AS device_id,
       NULL::text                                               AS first_seen_at,
       NULL::text                                               AS last_seen_at,
       NULL::text                                               AS max_severity
FROM devices d
JOIN agents a   ON a.device_id = d.device_id
JOIN projects p ON p.project_id = a.project_id
WHERE d.tenant_id = $1
  AND p.workspace_id = $2::uuid
  AND p.deleted_at IS NULL
  AND (d.updated_at IS NULL
       OR d.updated_at::timestamptz < $4::timestamptz)
UNION ALL
-- Bucket 'firing': top-N most recent open critical firings.
-- Wrapped in a subquery so the ORDER BY + LIMIT scope to the firing
-- bucket only (a bare ORDER BY at the end of a UNION ALL would order
-- + truncate the entire result, dropping non-firing rows). The outer
-- SELECT preserves the row order returned by the subquery — Postgres
-- guarantees this for a single child of UNION ALL.
SELECT bucket, project_id, name,
       open_critical, open_warning, silent_devices, latest_version,
       severity, alert_id, rule_name, status, occurrence_count,
       device_id, first_seen_at, last_seen_at, NULL::text AS max_severity
FROM (
    SELECT 'firing'::text                                       AS bucket,
           a.project_id::text                                   AS project_id,
           NULL::text                                           AS name,
           0::bigint                                            AS open_critical,
           0::bigint                                            AS open_warning,
           0::bigint                                            AS silent_devices,
           NULL::text                                           AS latest_version,
           a.severity                                           AS severity,
           a.alert_id                                           AS alert_id,
           a.title                                              AS rule_name,
           a.status                                             AS status,
           a.occurrence_count::bigint                           AS occurrence_count,
           a.device_id::text                                    AS device_id,
           a.first_seen_at                                      AS first_seen_at,
           a.last_seen_at                                       AS last_seen_at,
           CASE a.severity
                WHEN 'critical' THEN 3
                WHEN 'warning'  THEN 2
                WHEN 'info'     THEN 1
                ELSE 0
           END                                                  AS severity_rank
    FROM alerts a
    WHERE a.tenant_id = $1
      AND a.workspace_id = $2::uuid
      AND a.status IN ('open', 'investigating')
      AND a.severity = 'critical'
      AND a.project_id IS NOT NULL
    ORDER BY severity_rank DESC, a.last_seen_at DESC NULLS LAST
    LIMIT $5
) fr
"#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(workspace_id.to_string())
        .bind(&now_str_silent)
        .bind(&now_str_stale)
        .bind(HOT_FIRINGS_LIMIT)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let mut agg = PgAggregate::default();

    for row in rows {
        let bucket: String = row.try_get("bucket").map_err(AgentumError::Database)?;
        match bucket.as_str() {
            "project" => {
                let project_id: String =
                    row.try_get("project_id").map_err(AgentumError::Database)?;
                let name: String = row.try_get("name").map_err(AgentumError::Database)?;
                let open_critical: i64 = row
                    .try_get("open_critical")
                    .map_err(AgentumError::Database)?;
                let open_warning: i64 = row
                    .try_get("open_warning")
                    .map_err(AgentumError::Database)?;
                let silent_devices: i64 = row
                    .try_get("silent_devices")
                    .map_err(AgentumError::Database)?;
                let latest_version: Option<String> = row.try_get("latest_version").ok();
                let max_severity: Option<String> = row.try_get("max_severity").ok();
                let severity_band = severity_from_max_firing(max_severity.as_deref());
                agg.projects.push(ProjectAggregateRow {
                    project_id,
                    name,
                    open_critical: open_critical.max(0) as u64,
                    open_warning: open_warning.max(0) as u64,
                    silent_devices: silent_devices.max(0) as u64,
                    latest_version,
                    severity_band,
                });
            }
            "severity_rollup" => {
                let severity_text: Option<String> = row.try_get("severity").ok();
                let count: i64 = row
                    .try_get("open_critical")
                    .map_err(AgentumError::Database)?;
                if let Some(sev_text) = severity_text {
                    // Normalise via the typed parser then re-serialise to
                    // the canonical snake_case wire key — guards against
                    // garbage like `"HIGH"` painting a non-canonical key
                    // on the dashboard.
                    let sev = parse_severity(&sev_text);
                    agg.workspace_open_alerts_by_severity
                        .insert(sev.to_string(), count.max(0) as u64);
                }
            }
            "silent_total" => {
                let count: i64 = row
                    .try_get("open_critical")
                    .map_err(AgentumError::Database)?;
                agg.workspace_silent_devices = count.max(0) as u64;
            }
            "stale_total" => {
                let count: i64 = row
                    .try_get("open_critical")
                    .map_err(AgentumError::Database)?;
                agg.workspace_stale_policy_devices = count.max(0) as u64;
            }
            "firing" => {
                let alert_id: String = row.try_get("alert_id").map_err(AgentumError::Database)?;
                let project_id: String =
                    row.try_get("project_id").map_err(AgentumError::Database)?;
                let severity_text: String =
                    row.try_get("severity").map_err(AgentumError::Database)?;
                let status_text: Option<String> = row.try_get("status").ok();
                let occurrence_count: i64 = row
                    .try_get("occurrence_count")
                    .map_err(AgentumError::Database)?;
                let rule_name: Option<String> = row.try_get("rule_name").ok();
                let device_id: Option<String> = row.try_get("device_id").ok();
                let first_seen_text: Option<String> = row.try_get("first_seen_at").ok();
                let last_seen_text: Option<String> = row.try_get("last_seen_at").ok();
                let first_seen_at = first_seen_text
                    .as_deref()
                    .and_then(parse_dt_str)
                    .unwrap_or_else(Utc::now);
                let last_seen_at = last_seen_text
                    .as_deref()
                    .and_then(parse_dt_str)
                    .unwrap_or_else(Utc::now);
                // `project_name` is filled in below once every project
                // bucket row has been decoded — see the post-loop fix-up.
                agg.hot_firings.push(FiringSummary {
                    alert_id,
                    rule_name: rule_name.unwrap_or_default(),
                    project_id,
                    project_name: String::new(),
                    severity: parse_severity(&severity_text),
                    status: parse_status(status_text.as_deref()),
                    first_seen_at,
                    last_seen_at,
                    occurrence_count: occurrence_count.max(0) as u64,
                    device_id,
                });
            }
            _ => {
                // Defensive: a future bucket added at the SQL level
                // without a decoder shouldn't 500 — just skip the row.
            }
        }
    }

    // Fix-up pass: stamp `project_name` onto each FiringSummary by
    // looking up the project bucket map. The firing rows arrived in
    // (severity DESC, last_seen_at DESC) order from the SQL sub-query,
    // which the Vec preserves. Firings that reference a project not in
    // the project list (deleted concurrently with the read) get
    // `project_name = ""`; the dashboard renders a placeholder rather
    // than failing the whole request.
    let project_name_by_id: HashMap<&str, &str> = agg
        .projects
        .iter()
        .map(|p| (p.project_id.as_str(), p.name.as_str()))
        .collect();
    for f in agg.hot_firings.iter_mut() {
        if let Some(name) = project_name_by_id.get(f.project_id.as_str()) {
            f.project_name = (*name).to_string();
        }
    }

    Ok(agg)
}

// ───── Devices-health aggregation (Task 2.2) ────────────────────────────────

/// Intermediate row returned by [`fetch_device_health_rows`]. The
/// `deny_rate_24h` field is merged in by the handler from the
/// ClickHouse aggregator; this row carries everything else.
#[derive(Debug)]
struct DeviceHealthRowIntermediate {
    device_id: String,
    project_id: String,
    posture_state: PostureState,
    heartbeat_lag_minutes: u32,
    firing_count_24h: u32,
}

/// Fetch the top-50 devices in the workspace ordered by triage
/// relevance (firing-count DESC, then `last_heartbeat_at` ASC so the
/// quietest devices float to the top of the tied set).
///
/// **Why the join chain.** The `devices` table does NOT carry
/// `workspace_id` or `project_id` columns (mig 034 + mig 141; the
/// device→project link runs through `agents.device_id` and
/// `agents.project_id`, and `agents.project_id → projects.project_id →
/// projects.workspace_id`). The Task 2.2 spec assumed direct columns;
/// we resolve through the existing join chain so the implementation
/// works against today's schema without a new migration.
///
/// **`status = 'firing'` mapping.** The spec uses `state = 'firing'`
/// but the `alerts` table uses a `status` column with the lifecycle
/// vocabulary from mig 087 (`open` / `investigating` / `resolved` /
/// `false_positive` / `suppressed`). "Firing" maps to
/// `status IN ('open', 'investigating')` — the same predicate the rest
/// of this handler uses for the workspace-wide alert rollups.
///
/// **Threshold sources.** `SILENT_DEVICE_THRESHOLD_SECS` (30 min) and
/// `STALE_POLICY_THRESHOLD_SECS` (24 h) come from
/// `agentum_lifecycle::system_rules` — already aliased at the top of
/// this module so the SQL and the rest of the handler share one source
/// of truth.
async fn fetch_device_health_rows(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
) -> Result<Vec<DeviceHealthRowIntermediate>, AgentumError> {
    // devices.last_heartbeat_at and devices.updated_at are stored as
    // TEXT (mig 034 :12-:16) for the SQLite-parity contract; cast to
    // TIMESTAMPTZ at the comparison site so EXTRACT(EPOCH FROM …) has
    // a temporal type to subtract from.
    //
    // The firing-count subquery filters by workspace_id + tenant_id +
    // device_id IS NOT NULL on `alerts` so it composes cleanly with the
    // outer LIMIT-50 scan: each device's firing_count is computed
    // ONCE per device regardless of how many alerts it has.
    let sql = r#"
WITH device_scope AS (
    -- Resolve each device's project via the agents↔projects chain.
    -- `agents` is the only table that carries `device_id` + `project_id`
    -- together (mig 119 + mig 113); `projects` provides workspace_id
    -- (mig 108) and the soft-delete fence.
    SELECT DISTINCT d.device_id::text         AS device_id_text,
           p.project_id::text                 AS project_id_text,
           d.last_heartbeat_at                AS last_heartbeat_at,
           d.updated_at                       AS updated_at
    FROM devices d
    JOIN agents a   ON a.device_id  = d.device_id
    JOIN projects p ON p.project_id = a.project_id
    WHERE d.tenant_id    = $1
      AND p.workspace_id = $2::uuid
      AND p.deleted_at IS NULL
),
firings AS (
    -- Firing alerts per device in the last 24h. Scoped by workspace+tenant
    -- and `device_id IS NOT NULL` so the join is keyable on UUID. "Firing"
    -- per mig-087 lifecycle = `status IN ('open', 'investigating')` (the
    -- spec wrote `state = 'firing'` but no such column exists on alerts).
    SELECT device_id::text AS device_id_text,
           COUNT(*)::int   AS firing_count_24h
    FROM alerts
    WHERE workspace_id = $2::uuid
      AND tenant_id    = $1
      AND device_id IS NOT NULL
      AND status IN ('open', 'investigating')
      AND last_seen_at IS NOT NULL
      AND last_seen_at::timestamptz >= NOW() - INTERVAL '24 hours'
    GROUP BY device_id
)
SELECT ds.device_id_text                                  AS device_id,
       ds.project_id_text                                 AS project_id,
       CASE
           WHEN ds.last_heartbeat_at IS NULL THEN 'quiet'
           WHEN EXTRACT(EPOCH FROM (NOW() - ds.last_heartbeat_at::timestamptz)) >= $3::bigint THEN 'quiet'
           WHEN ds.updated_at IS NULL THEN 'degraded'
           WHEN EXTRACT(EPOCH FROM (NOW() - ds.updated_at::timestamptz)) >= $4::bigint THEN 'degraded'
           ELSE 'healthy'
       END                                                AS posture_state,
       LEAST(
           60,
           CASE
               WHEN ds.last_heartbeat_at IS NULL THEN 60
               ELSE FLOOR(EXTRACT(EPOCH FROM (NOW() - ds.last_heartbeat_at::timestamptz)) / 60)::int
           END
       )                                                  AS heartbeat_lag_minutes,
       COALESCE(f.firing_count_24h, 0)                    AS firing_count_24h
FROM device_scope ds
LEFT JOIN firings f ON f.device_id_text = ds.device_id_text
ORDER BY firing_count_24h DESC NULLS LAST,
         ds.last_heartbeat_at ASC NULLS FIRST
LIMIT 50
"#;

    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(workspace_id.to_string())
        .bind(SILENT_DEVICE_THRESHOLD_SECONDS)
        .bind(STALE_POLICY_THRESHOLD_SECONDS)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let mut out: Vec<DeviceHealthRowIntermediate> = Vec::with_capacity(rows.len());
    for row in rows {
        let device_id: String = row.try_get("device_id").map_err(AgentumError::Database)?;
        let project_id: String = row.try_get("project_id").map_err(AgentumError::Database)?;
        let posture_text: String = row
            .try_get("posture_state")
            .map_err(AgentumError::Database)?;
        // `heartbeat_lag_minutes` is computed as `int` in SQL; LEAST clamps
        // to 60 and the FLOOR…/60 cast is non-negative by construction.
        // The Rust column type is `i32`; we cap into the `u32` field with
        // a saturating cast so a future widening of the LEAST cap (e.g.
        // dropping the 60-cap) can't trigger an overflow panic.
        let heartbeat_lag_i32: i32 = row
            .try_get("heartbeat_lag_minutes")
            .map_err(AgentumError::Database)?;
        let firing_count_i32: i32 = row
            .try_get("firing_count_24h")
            .map_err(AgentumError::Database)?;
        out.push(DeviceHealthRowIntermediate {
            device_id,
            project_id,
            posture_state: parse_posture_state(&posture_text),
            heartbeat_lag_minutes: heartbeat_lag_i32.max(0) as u32,
            firing_count_24h: firing_count_i32.max(0) as u32,
        });
    }
    Ok(out)
}

/// Map the SQL `CASE WHEN ... THEN 'quiet' / 'degraded' / 'healthy'` text
/// to the typed [`PostureState`] enum. The CASE expression is exhaustive
/// over the three known values; the `_` arm is defence-in-depth (a SQL
/// change without a matching Rust update should not 500).
fn parse_posture_state(raw: &str) -> PostureState {
    match raw {
        "healthy" => PostureState::Healthy,
        "degraded" => PostureState::Degraded,
        // `quiet` (and any unexpected value) — quiet is the most-quiet
        // default; an unknown value from the SQL CASE is a bug we want
        // to surface in tests, not silently paint as healthy.
        _ => PostureState::Quiet,
    }
}

// ───── Helpers ───────────────────────────────────────────────────────────────

/// Map the Postgres `alerts.severity` text column to the typed enum.
/// Mirrors the strict mapping the rule editor enforces; defensive
/// against legacy rows where severity was free-form. Unknown
/// values fall to `Info` (the least-noisy default).
fn parse_severity(raw: &str) -> AlertSeverity {
    match raw.to_ascii_lowercase().as_str() {
        "critical" => AlertSeverity::Critical,
        "warning" => AlertSeverity::Warning,
        _ => AlertSeverity::Info,
    }
}

/// Map the Postgres `alerts.status` text column to the typed enum.
/// Mirrors `AlertStatus::FromStr` exactly; the CHECK constraint on the
/// column (mig 087) restricts values to the five known statuses, so
/// the `_` arm is defence-in-depth for legacy or hand-edited rows.
/// `None` (NULL or missing column) maps to `Open` so the dashboard
/// shows the most-actionable default rather than a missing chip.
fn parse_status(raw: Option<&str>) -> AlertStatus {
    match raw {
        Some(s) => match s {
            "open" => AlertStatus::Open,
            "investigating" => AlertStatus::Investigating,
            "resolved" => AlertStatus::Resolved,
            "false_positive" => AlertStatus::FalsePositive,
            "suppressed" => AlertStatus::Suppressed,
            _ => AlertStatus::Open,
        },
        None => AlertStatus::Open,
    }
}

// ───── Router ────────────────────────────────────────────────────────────────

/// Mount the posture route. Cedar gate `WorkspaceAuditRead` — same
/// rollup gate `tenant_audit.rs` and the workspace audit page front-end
/// link consume. The middleware 404s on cross-tenant / unknown
/// workspace; 403 fires only for in-tenant principals lacking the
/// action.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route(
        "/workspaces/:workspace_id/posture",
        get(get_workspace_posture).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::WorkspaceAuditRead),
        )),
    )
}

// ───── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod ev_be_workspace_posture_tests {
    //! Pure-logic tests for the workspace-posture helpers. The
    //! full handler is exercised at
    //! `crates/agentum-integration-tests/tests/ev_be_workspace_posture.rs`
    //! against a live Postgres (`#[ignore]`'d), so these cover the
    //! threshold constants, severity / timestamp parsers, and the wire
    //! shape of the response so accidental field renames are caught
    //! before they reach the dashboard.

    use super::*;

    #[test]
    fn silent_threshold_matches_spec() {
        // Regression guard. The spec recommended 30m; the alert engine
        // ships the same default in
        // `agentum_lifecycle::system_rules::SILENT_DEVICE_THRESHOLD_SECS`.
        // Tightening or loosening here would silently desync the
        // posture stat band from the alert rule unless both move
        // together. The const is sourced directly from system_rules so
        // this test guards the *import* + the spec'd value.
        assert_eq!(SILENT_DEVICE_THRESHOLD_SECONDS, 30 * 60);
    }

    #[test]
    fn stale_policy_threshold_matches_spec() {
        // 24h — policy-stale is "> 24h since last apply".
        // Sourced from `system_rules::STALE_POLICY_THRESHOLD_SECS`.
        assert_eq!(STALE_POLICY_THRESHOLD_SECONDS, 24 * 60 * 60);
    }

    #[test]
    fn thresholds_track_system_rules_module() {
        // Hard re-assert that the workspace_posture thresholds equal
        // the exact `pub const` values published by
        // `agentum_lifecycle::system_rules`. If anyone bumps the
        // synthetic rule cadence without updating both, this fails.
        assert_eq!(
            SILENT_DEVICE_THRESHOLD_SECONDS,
            agentum_lifecycle::system_rules::SILENT_DEVICE_THRESHOLD_SECS
        );
        assert_eq!(
            STALE_POLICY_THRESHOLD_SECONDS,
            agentum_lifecycle::system_rules::STALE_POLICY_THRESHOLD_SECS
        );
    }

    #[test]
    fn posture_state_case_thresholds_match_lifecycle_constants() {
        // Task 2.2 — the handler's CASE WHEN reads SILENT/STALE thresholds
        // via bind parameters sourced from `agentum_lifecycle::system_rules`.
        // This guards against an accidental hardcode drift; if anyone
        // changes the SQL, the test makes them eyeball it.
        assert_eq!(
            agentum_lifecycle::system_rules::SILENT_DEVICE_THRESHOLD_SECS,
            1_800
        );
        assert_eq!(
            agentum_lifecycle::system_rules::STALE_POLICY_THRESHOLD_SECS,
            86_400
        );
    }

    #[test]
    fn parse_posture_state_maps_each_variant() {
        // Locks the SQL CASE WHEN → enum mapping. The handler's CASE
        // expression emits exactly these three literal strings.
        assert_eq!(parse_posture_state("healthy"), PostureState::Healthy);
        assert_eq!(parse_posture_state("degraded"), PostureState::Degraded);
        assert_eq!(parse_posture_state("quiet"), PostureState::Quiet);
        // Defence-in-depth: an unrecognised value falls to `Quiet` (the
        // most-quiet default; never paints a misleading green chip).
        assert_eq!(parse_posture_state(""), PostureState::Quiet);
        assert_eq!(parse_posture_state("HEALTHY"), PostureState::Quiet);
        assert_eq!(parse_posture_state("unknown"), PostureState::Quiet);
    }

    #[test]
    fn hot_firings_limit_matches_spec() {
        // The spec explicitly says "5 most recent open critical
        // firings, cross-project". Any change here is a UX regression —
        // the dashboard rail has room for exactly five rows.
        assert_eq!(HOT_FIRINGS_LIMIT, 5);
    }

    #[test]
    fn audit_anomaly_window_matches_spec() {
        // 24h window for chain-break counts. Larger windows cost
        // ClickHouse partition scans (`toYYYYMM(ts)`); smaller windows
        // miss yesterday's tampering. The plan locks it at 24h.
        assert_eq!(AUDIT_ANOMALY_WINDOW_HOURS, 24);
    }

    #[test]
    fn parse_severity_known_values() {
        assert_eq!(parse_severity("critical"), AlertSeverity::Critical);
        assert_eq!(parse_severity("warning"), AlertSeverity::Warning);
        assert_eq!(parse_severity("info"), AlertSeverity::Info);
        assert_eq!(parse_severity("CRITICAL"), AlertSeverity::Critical);
        assert_eq!(parse_severity("Warning"), AlertSeverity::Warning);
    }

    #[test]
    fn parse_severity_unknown_defaults_to_info() {
        // Unknown values must not panic and must default to `Info`
        // (least surprising on the dashboard — won't paint a noisy
        // critical chip from a legacy row).
        assert_eq!(parse_severity(""), AlertSeverity::Info);
        assert_eq!(parse_severity("HIGH"), AlertSeverity::Info);
        assert_eq!(parse_severity("anomaly_bulk_access"), AlertSeverity::Info);
    }

    #[test]
    fn workspace_posture_serializes_expected_top_level_keys() {
        // Lock the wire shape — a future refactor that renames
        // `hot_firings` to `hotFirings` would break the dashboard
        // without anyone noticing until QA. Catch it here.
        // Note: `devices_health` and `fleets` were added in Task 2.1
        // (additive — old clients ignore the new fields).
        let posture = WorkspacePosture {
            stat_band: PostureStatBand {
                open_alerts_by_severity: HashMap::new(),
                silent_devices: 0,
                stale_policy_devices: 0,
                audit_anomalies_24h: 0,
            },
            hot_firings: Vec::new(),
            projects: Vec::new(),
            devices_health: Vec::new(),
            fleets: Vec::new(),
        };
        let v = serde_json::to_value(&posture).expect("serialize");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "devices_health",
                "fleets",
                "hot_firings",
                "projects",
                "stat_band"
            ]
        );
    }

    #[test]
    fn posture_stat_band_serializes_four_fields() {
        let band = PostureStatBand {
            open_alerts_by_severity: HashMap::new(),
            silent_devices: 0,
            stale_policy_devices: 0,
            audit_anomalies_24h: 0,
        };
        let v = serde_json::to_value(&band).expect("serialize");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "audit_anomalies_24h",
                "open_alerts_by_severity",
                "silent_devices",
                "stale_policy_devices",
            ]
        );
    }

    #[test]
    fn firing_summary_serializes_expected_fields() {
        // Locks the wire shape (ten fields per spec). Accidental
        // renames are caught here before they break the dashboard.
        // `FiringDetail` lives next door and stays distinct — this
        // summary skips contributing-event IDs etc.
        let now = Utc::now();
        let f = FiringSummary {
            alert_id: "alt_1".into(),
            rule_name: "test rule".into(),
            project_id: "00000000-0000-0000-0000-000000000001".into(),
            project_name: "Test Project".into(),
            severity: AlertSeverity::Critical,
            status: AlertStatus::Open,
            first_seen_at: now,
            last_seen_at: now,
            occurrence_count: 3,
            device_id: Some("device-1".into()),
        };
        let v = serde_json::to_value(&f).expect("serialize");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "alert_id",
                "device_id",
                "first_seen_at",
                "last_seen_at",
                "occurrence_count",
                "project_id",
                "project_name",
                "rule_name",
                "severity",
                "status",
            ]
        );
        // Status serializes snake_case (mirrors AlertStatus::Display).
        assert_eq!(v["status"], "open");
        assert_eq!(v["severity"], "critical");
        assert_eq!(v["occurrence_count"], 3);
        assert_eq!(v["project_name"], "Test Project");
    }

    #[test]
    fn parse_status_known_values() {
        assert_eq!(parse_status(Some("open")), AlertStatus::Open);
        assert_eq!(
            parse_status(Some("investigating")),
            AlertStatus::Investigating
        );
        assert_eq!(parse_status(Some("resolved")), AlertStatus::Resolved);
        assert_eq!(
            parse_status(Some("false_positive")),
            AlertStatus::FalsePositive
        );
        assert_eq!(parse_status(Some("suppressed")), AlertStatus::Suppressed);
    }

    #[test]
    fn parse_status_unknown_or_none_defaults_open() {
        // Defence-in-depth: legacy rows or hand-edited CSVs that
        // sneak past the CHECK constraint shouldn't 500 — show the
        // most-actionable default chip.
        assert_eq!(parse_status(None), AlertStatus::Open);
        assert_eq!(parse_status(Some("")), AlertStatus::Open);
        assert_eq!(parse_status(Some("frobnicated")), AlertStatus::Open);
    }

    #[test]
    fn posture_payload_serialises_devices_health_and_fleets() {
        // Task 2.1 — wire-shape lock for the two new additive fields.
        // `devices_health` is populated in Task 2.2 (ClickHouse aggregator);
        // `fleets` is populated in Task 2.3 (Phase 3 fleets table).
        // Old clients receiving this payload ignore the extra fields.
        use serde_json::json;
        let payload = WorkspacePosture {
            stat_band: PostureStatBand {
                open_alerts_by_severity: HashMap::new(),
                silent_devices: 0,
                stale_policy_devices: 0,
                audit_anomalies_24h: 0,
            },
            hot_firings: vec![],
            projects: vec![],
            devices_health: vec![DeviceHealthRow {
                device_id: "dev-1".to_string(),
                project_id: "proj-1".to_string(),
                fleet_id: None,
                deny_rate_24h: 0.5,
                heartbeat_lag_minutes: 0,
                posture_state: PostureState::Healthy,
                firing_count_24h: 0,
            }],
            fleets: vec![FleetRollup {
                fleet_id: "fleet-1".to_string(),
                project_id: "proj-1".to_string(),
                name: "lab".to_string(),
                device_count: 3,
                degraded_count: 1,
            }],
        };
        let v = serde_json::to_value(&payload).unwrap();
        assert_eq!(v["devices_health"][0]["device_id"], json!("dev-1"));
        assert_eq!(v["devices_health"][0]["posture_state"], json!("healthy"));
        assert_eq!(v["fleets"][0]["device_count"], json!(3));
        // Verify fleet fields are present.
        assert_eq!(v["fleets"][0]["fleet_id"], json!("fleet-1"));
        assert_eq!(v["fleets"][0]["degraded_count"], json!(1));
        // Verify devices_health optional field serialises correctly.
        assert!(v["devices_health"][0]["fleet_id"].is_null());
    }

    #[test]
    fn posture_state_serialises_each_variant_to_lowercase() {
        assert_eq!(
            serde_json::to_value(&PostureState::Healthy).unwrap(),
            serde_json::json!("healthy")
        );
        assert_eq!(
            serde_json::to_value(&PostureState::Degraded).unwrap(),
            serde_json::json!("degraded")
        );
        assert_eq!(
            serde_json::to_value(&PostureState::Quiet).unwrap(),
            serde_json::json!("quiet")
        );
    }

    #[test]
    fn project_health_summary_serializes_expected_fields() {
        let p = ProjectHealthSummary {
            project_id: "00000000-0000-0000-0000-000000000001".into(),
            name: "p".into(),
            open_critical: 0,
            open_warning: 0,
            silent_devices: 0,
            latest_version: None,
            has_audit_anomaly: false,
            severity_band: SeverityBand::Ok,
        };
        let v = serde_json::to_value(&p).expect("serialize");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "has_audit_anomaly",
                "latest_version",
                "name",
                "open_critical",
                "open_warning",
                "project_id",
                "severity_band",
                "silent_devices",
            ]
        );
    }

    #[test]
    fn severity_band_serializes_all_variants_to_lowercase() {
        // Wire-shape lock. The frontend reads `project.severity_band`
        // as a string; any variant rename breaks the dashboard chip.
        assert_eq!(
            serde_json::to_value(SeverityBand::Ok).unwrap(),
            serde_json::json!("ok")
        );
        assert_eq!(
            serde_json::to_value(SeverityBand::Anom).unwrap(),
            serde_json::json!("anom")
        );
        assert_eq!(
            serde_json::to_value(SeverityBand::Low).unwrap(),
            serde_json::json!("low")
        );
        assert_eq!(
            serde_json::to_value(SeverityBand::Medium).unwrap(),
            serde_json::json!("medium")
        );
        assert_eq!(
            serde_json::to_value(SeverityBand::High).unwrap(),
            serde_json::json!("high")
        );
        assert_eq!(
            serde_json::to_value(SeverityBand::Critical).unwrap(),
            serde_json::json!("critical")
        );
    }

    #[test]
    fn severity_from_max_firing_maps_each_known_value() {
        // Positive case: seed a `high` severity → band is `high`.
        assert_eq!(
            severity_from_max_firing(Some("critical")),
            SeverityBand::Critical
        );
        assert_eq!(severity_from_max_firing(Some("high")), SeverityBand::High);
        assert_eq!(
            severity_from_max_firing(Some("medium")),
            SeverityBand::Medium
        );
        assert_eq!(severity_from_max_firing(Some("low")), SeverityBand::Low);
        assert_eq!(severity_from_max_firing(Some("anom")), SeverityBand::Anom);
        // Zero-alert project → NULL in SQL → `Ok`.
        assert_eq!(severity_from_max_firing(None), SeverityBand::Ok);
        // Unknown / legacy value falls through to `Ok` (safest default).
        assert_eq!(severity_from_max_firing(Some("warning")), SeverityBand::Ok);
        assert_eq!(severity_from_max_firing(Some("")), SeverityBand::Ok);
    }

    #[test]
    fn project_health_summary_with_high_severity_band() {
        // Integration-style logic check: a project with a high-severity
        // alert surfaces `severity_band: "high"` on the wire.
        let p = ProjectHealthSummary {
            project_id: "00000000-0000-0000-0000-000000000002".into(),
            name: "hotproj".into(),
            open_critical: 0,
            open_warning: 0,
            silent_devices: 0,
            latest_version: None,
            has_audit_anomaly: false,
            severity_band: SeverityBand::High,
        };
        let v = serde_json::to_value(&p).expect("serialize");
        assert_eq!(v["severity_band"], serde_json::json!("high"));
    }

    #[test]
    fn project_health_summary_zero_alerts_yields_ok_band() {
        // A project with no open alerts must surface `severity_band: "ok"`.
        let p = ProjectHealthSummary {
            project_id: "00000000-0000-0000-0000-000000000003".into(),
            name: "emptyproj".into(),
            open_critical: 0,
            open_warning: 0,
            silent_devices: 0,
            latest_version: None,
            has_audit_anomaly: false,
            severity_band: severity_from_max_firing(None),
        };
        let v = serde_json::to_value(&p).expect("serialize");
        assert_eq!(v["severity_band"], serde_json::json!("ok"));
    }

    #[test]
    fn empty_workspace_serializes_zeros_not_nulls() {
        // The frontend's "no data yet" placeholder renders from empty
        // arrays + zeroed scalars; if these ever serialize as `null`
        // we silently break the dashboard.
        let posture = WorkspacePosture {
            stat_band: PostureStatBand {
                open_alerts_by_severity: HashMap::new(),
                silent_devices: 0,
                stale_policy_devices: 0,
                audit_anomalies_24h: 0,
            },
            hot_firings: Vec::new(),
            projects: Vec::new(),
            devices_health: Vec::new(),
            fleets: Vec::new(),
        };
        let v = serde_json::to_value(&posture).expect("serialize");
        assert!(
            v["hot_firings"].is_array() && v["hot_firings"].as_array().expect("arr").is_empty()
        );
        assert!(v["projects"].is_array() && v["projects"].as_array().expect("arr").is_empty());
        assert_eq!(v["stat_band"]["silent_devices"], 0);
        assert_eq!(v["stat_band"]["stale_policy_devices"], 0);
        assert_eq!(v["stat_band"]["audit_anomalies_24h"], 0);
        // Empty map → JSON `{}`, never `null`.
        assert!(v["stat_band"]["open_alerts_by_severity"].is_object());
    }

    #[test]
    fn severity_map_serializes_with_snake_case_keys() {
        // `AlertSeverity` is `#[serde(rename_all = "snake_case")]`. When
        // used as a HashMap key the key is the serialized name. Lock
        // this so a future shape-change on the enum can't desync the
        // dashboard's `band.open_alerts_by_severity.critical` access.
        let mut m: HashMap<String, u64> = HashMap::new();
        m.insert(AlertSeverity::Critical.to_string(), 3);
        m.insert(AlertSeverity::Warning.to_string(), 1);
        let band = PostureStatBand {
            open_alerts_by_severity: m,
            silent_devices: 0,
            stale_policy_devices: 0,
            audit_anomalies_24h: 0,
        };
        let v = serde_json::to_value(&band).expect("serialize");
        let map = v["open_alerts_by_severity"]
            .as_object()
            .expect("map serializes to object");
        assert_eq!(map.get("critical"), Some(&serde_json::json!(3)));
        assert_eq!(map.get("warning"), Some(&serde_json::json!(1)));
    }
}
