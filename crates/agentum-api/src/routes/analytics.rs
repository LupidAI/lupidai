use std::{collections::BTreeMap, sync::Arc};

use axum::{
    extract::{Extension, Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

/// Max events fetched per analytics query — enough for high-volume tenants
/// without unbounded memory use.
const ANALYTICS_FETCH_LIMIT: u32 = 10_000;

// ─── Event Volume ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct EventVolumeQuery {
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub bucket: Option<String>,
}

pub async fn event_volume(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<EventVolumeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: action gate (cross-workspace tenant read) with the OperatorRole
    // bridge — legacy Viewer+ keep access; grant-bearing operators are scoped.
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    let bucket = match q.bucket.as_deref() {
        Some("hour") => "hour",
        _ => "day",
    };

    let now = Utc::now();
    let from = q.from.unwrap_or_else(|| now - chrono::Duration::days(7));
    let to = q.to.unwrap_or(now);
    let from_str = from.to_rfc3339();
    let to_str = to.to_rfc3339();

    // Route through audit_store (ClickHouse in production, Postgres in dev).
    // This correctly reaches wherever the FlightRecorder writes events.
    let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let events = state
        .audit_store
        .query(
            Some(&op.tenant_id),
            None,
            None,
            &[], // analytics aggregation does not filter on event_types.
            Some(from),
            Some(to),
            None,
            None,
            None,
            None, // analytics aggregation does not filter on tool.
            &[],
            None, // analytics aggregation is tenant-wide; no narrowing.
            None,
            // V01a — analytics aggregation does not narrow by dimension.
            &empty_dim,
            ANALYTICS_FETCH_LIMIT,
            0,
            // Analytics on this tenant's own activity. Don't widen —
            // cross-tenant SuperAdmin events would double-count as same-
            // tenant traffic in the per-bucket aggregation.
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — analytics aggregation does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await?;

    // Bucket by truncated timestamp (hour or day) and event_type.
    let mut map: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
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

    Ok(Json(serde_json::json!({
        "buckets": buckets,
        "from": from_str,
        "to": to_str,
        "bucket": bucket,
    })))
}

// ─── Top Agents ───────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct TopAgentsQuery {
    pub days: Option<u32>,
    pub limit: Option<u32>,
}

pub async fn top_agents(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<TopAgentsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: action gate (cross-workspace tenant read) with the OperatorRole
    // bridge — legacy Viewer+ keep access; grant-bearing operators are scoped.
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    let days = q.days.unwrap_or(7).clamp(1, 90);
    let limit = q.limit.unwrap_or(10).clamp(1, 50) as usize;

    let from = Utc::now() - chrono::Duration::days(days as i64);

    // Route through audit_store — correctly reaches ClickHouse or Postgres
    // depending on how the server is configured.
    let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let events = state
        .audit_store
        .query(
            Some(&op.tenant_id),
            None,
            None,
            &[], // top-agents aggregation does not filter on event_types.
            Some(from),
            None,
            None,
            None,
            None,
            None, // top-agents aggregation does not filter on tool.
            &[],
            None, // top-agents aggregation is tenant-wide; no narrowing.
            None,
            // V01a — top-agents aggregation does not narrow by dimension.
            &empty_dim,
            ANALYTICS_FETCH_LIMIT,
            0,
            // Top-agents telemetry — same rationale as `event_counts`.
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — analytics aggregation does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await?;

    // Aggregate per-agent stats in Rust.
    #[derive(Default)]
    struct AgentStats {
        events: i64,
        denies: i64,
        risk_sum: f64,
        last_seen: Option<DateTime<Utc>>,
    }

    let mut map: BTreeMap<String, AgentStats> = BTreeMap::new();
    for event in &events {
        let stats = map.entry(event.agent_id.clone()).or_default();
        stats.events += 1;
        // F-14: reads stored audit rows (post-canonicalization) → deny is the
        // single canonical `blocked`.
        if event.outcome == "blocked" {
            stats.denies += 1;
        }
        stats.risk_sum += event.risk_score as f64;
        if stats.last_seen.is_none_or(|t| event.ts > t) {
            stats.last_seen = Some(event.ts);
        }
    }

    let mut agents: Vec<serde_json::Value> = map
        .into_iter()
        .map(|(agent_id, s)| {
            let avg_risk = if s.events > 0 {
                s.risk_sum / s.events as f64
            } else {
                0.0
            };
            serde_json::json!({
                "agent_id": agent_id,
                "events": s.events,
                "denies": s.denies,
                "avg_risk": avg_risk,
                "last_seen": s.last_seen.map(|t| t.to_rfc3339()).unwrap_or_default(),
            })
        })
        .collect();

    // Sort by event count descending, take top N.
    agents.sort_by(|a, b| {
        let ea = a["events"].as_i64().unwrap_or(0);
        let eb = b["events"].as_i64().unwrap_or(0);
        eb.cmp(&ea)
    });
    agents.truncate(limit);

    // Enrich with agent names from the registry (best-effort, parallel).
    let name_futs: Vec<_> = agents
        .iter()
        .map(|a| {
            let id_str = a["agent_id"].as_str().unwrap_or("").to_string();
            let reg = state.registry.clone();
            async move {
                if let Ok(uuid) = uuid::Uuid::parse_str(&id_str) {
                    reg.lookup(&uuid).await.ok().map(|ag| (id_str, ag.name))
                } else {
                    None
                }
            }
        })
        .collect();
    let names: std::collections::HashMap<String, String> = futures::future::join_all(name_futs)
        .await
        .into_iter()
        .flatten()
        .collect();
    for a in &mut agents {
        if let Some(name) = a["agent_id"].as_str().and_then(|id| names.get(id)) {
            a.as_object_mut()
                .unwrap()
                .insert("name".to_string(), serde_json::json!(name));
        }
    }

    Ok(Json(serde_json::json!({ "agents": agents })))
}

// ─── Risk Distribution ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct RiskDistributionQuery {
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub agent_id: Option<String>,
}

pub async fn risk_distribution(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<RiskDistributionQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: action gate (cross-workspace tenant read) with the OperatorRole
    // bridge — legacy Viewer+ keep access; grant-bearing operators are scoped.
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    let now = Utc::now();
    let from = q.from.unwrap_or_else(|| now - chrono::Duration::days(7));
    let to = q.to.unwrap_or(now);

    // Push the binning into the audit store. Previously we materialised
    // up to `ANALYTICS_FETCH_LIMIT` rows and binned client-side, which
    // silently truncated the headline "EVENTS SCORED" number at 10 000
    // on any high-volume tenant. The store-level `risk_score_histogram`
    // runs a single `GROUP BY floor(risk_score * 10)` in ClickHouse —
    // cheap at any scale, no row cap.
    let counts = state
        .audit_store
        .risk_score_histogram(
            Some(&op.tenant_id),
            q.agent_id.as_deref(),
            Some(from),
            Some(to),
        )
        .await?;

    let labels = [
        "0–10%",
        "10–20%",
        "20–30%",
        "30–40%",
        "40–50%",
        "50–60%",
        "60–70%",
        "70–80%",
        "80–90%",
        "90–100%",
    ];

    let histogram: Vec<serde_json::Value> = labels
        .iter()
        .zip(counts.iter())
        .map(|(label, count)| serde_json::json!({ "range": label, "count": count }))
        .collect();

    Ok(Json(serde_json::json!({ "histogram": histogram })))
}

// ─── Behavioral Metrics ──────────────────────────────────────────────────────

/// GET /analytics/behavioral/:device_id — Behavioral metrics for a device.
///
/// `audit_events` has only `agent_id` (no `device_id` column).
/// Resolves the device's `installed_agents` JSON array (populated by the
/// launcher heartbeat) and aggregates audit_events across those agent_ids.
/// A device with zero installed agents returns empty metrics cleanly
/// rather than silently querying for `agent_id = <device_uuid>` which
/// would never match.
pub async fn behavioral_metrics(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(device_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: action gate (cross-workspace tenant read) with the OperatorRole
    // bridge — legacy Viewer+ keep access; grant-bearing operators are scoped.
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    // Device row + tenant scoping. Missing device = 404-equivalent empty
    // metrics (the frontend drill-in should 404 upstream, but a deleted
    // device mid-session shouldn't 500 the dashboard).
    let installed_agents_json: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(installed_agents, '[]') FROM devices \
         WHERE device_id = $1 AND tenant_id = $2",
    )
    .bind(&device_id)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    let agent_ids: Vec<String> = match installed_agents_json {
        Some(s) => match serde_json::from_str(&s) {
            Ok(ids) => ids,
            Err(e) => {
                // Surface corrupt installed_agents JSON instead of silently
                // returning empty metrics. The previous unwrap_or_default
                // hid genuine data corruption from operators — they would
                // see "no behavioral data for this device" with no signal
                // that the column was malformed.
                tracing::error!(
                    device_id = %device_id,
                    tenant_id = %op.tenant_id,
                    error = %e,
                    "behavioral: failed to parse installed_agents JSON — column corrupt"
                );
                metrics::counter!("agentum_behavioral_installed_agents_parse_failures_total")
                    .increment(1);
                return Err(agentum_core::AgentumError::Serialization(e).into());
            }
        },
        // Device missing or cross-tenant. compute_metrics will substitute a
        // sentinel agent_id so the SQL still runs (constant-time defense
        // against device-existence probing — see behavioral::compute_metrics).
        None => vec![],
    };

    let working_hours = agentum_lifecycle::behavioral::WorkingHours::default();

    // Behavioral metrics are computed by running analytical queries
    // directly against `audit_events` in ClickHouse. The previous
    // implementation queried a legacy Postgres `audit_events` table that
    // is never written on the hot path (production audit writes go to
    // ClickHouse via `ClickHouseAuditStore`), so every device returned
    // all-zero metrics. We now borrow the audit store's `clickhouse::Client`
    // and route the work through it. If the configured audit store does
    // not expose a ClickHouse client (e.g. a test fake), surface a clean
    // 500 rather than silently returning zeros.
    let ch = state.audit_store.clickhouse_client().ok_or_else(|| {
        tracing::error!(
            tenant_id = %op.tenant_id,
            device_id = %device_id,
            "behavioral: audit store does not expose a ClickHouse client — \
             cannot compute behavioral metrics",
        );
        agentum_core::AgentumError::NotImplemented(
            "behavioral metrics require a ClickHouse-backed audit store".into(),
        )
    })?;

    let metrics = agentum_lifecycle::behavioral::compute_metrics(
        ch,
        &agent_ids,
        &op.tenant_id,
        &working_hours,
    )
    .await?;

    Ok(Json(serde_json::to_value(&metrics).unwrap_or_default()))
}

// ─── Router ───────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new()
        .route("/analytics/event-volume", get(event_volume))
        .route("/analytics/top-agents", get(top_agents))
        .route("/analytics/risk-distribution", get(risk_distribution))
        .route("/analytics/behavioral/:device_id", get(behavioral_metrics))
}
