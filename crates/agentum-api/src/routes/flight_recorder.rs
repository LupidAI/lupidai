//! SuperAdmin observability for the audit FlightRecorder + AnomalyEngine.
//!
//! Exposes a JSON snapshot of in-memory state that operators need to verify
//! a deploy without scraping Prometheus: ring buffer fill ratio, DLQ depth,
//! anomaly engine map sizes, persistence + geo-resolver wiring status.
//!
//! Counters from the `metrics` crate (e.g. `agentum_audit_events_dropped_total`)
//! are NOT included here — they are write-only at the API layer; consume them
//! via the existing `/metrics` Prometheus endpoint. This route covers the
//! gauges and structural state that aren't otherwise reachable.

use std::sync::Arc;

use agentum_audit::flight_recorder::{FlushReport, RetryDlqReport, SubscriberInfo};

/// Canonical list of named subscribers spawned by `lib.rs::spawn_background_tasks`
/// and `AnomalyEngine::spawn`. The snapshot endpoint surfaces this so the UI
/// can detect a missing subscriber (e.g., a worker that crashed and was not
/// respawned, or a deploy that forgot to re-wire one).
///
/// IMPORTANT: keep this in sync with the actual `subscribe_named` /
/// `subscribe_critical_named` calls. A new always-on subscriber MUST add
/// its name here so the wiring assertion stays meaningful. Subscribers
/// that come and go per-request (the SSE audit stream's
/// `recorder.subscribe()` in `routes/audit.rs::audit_events`) do NOT
/// belong here — they aren't named.
pub const EXPECTED_SUBSCRIBERS: &[&str] = &[
    "tenant_webhooks",          // routes/tenant_webhooks.rs::Dispatcher::spawn
    "anomaly_engine_critical",  // agentum_audit::AnomalyEngine::spawn (lossless)
    "anomaly_engine_broadcast", // agentum_audit::AnomalyEngine::spawn (best-effort)
    "siem_compliance_fanout",   // lib.rs::spawn_compliance_siem_fanout
    "anomaly_auto_snapshot",    // lib.rs::spawn_anomaly_auto_snapshot
];
use agentum_core::models::audit::{AuditEvent, AuditEventType, EventClassification, Severity};
use axum::{
    extract::{Extension, State},
    Json,
};
use chrono::Utc;
use serde::Serialize;

use crate::{
    error::ApiError,
    middleware::{require_platform_read, require_super_admin, OperatorIdentity},
    state::AppState,
};

#[derive(Debug, Serialize)]
pub struct FlightRecorderSnapshot {
    pub recorder: RecorderHealth,
    pub anomaly: AnomalyHealth,
}

#[derive(Debug, Serialize)]
pub struct RecorderHealth {
    /// Events currently in the lock-free ring buffer awaiting flush.
    pub queue_depth: usize,
    /// Maximum events the ring buffer can hold (constant).
    pub queue_capacity: usize,
    /// Ring buffer fill fraction (0.0–1.0). Values > 0.5 sustained
    /// indicate the flush task is falling behind ingest.
    pub queue_fill_ratio: f64,
    /// Failed batches sitting in the dead-letter queue waiting for retry.
    /// Non-zero implies ClickHouse/DB write failures within the last
    /// retry window.
    pub dlq_depth: usize,
    /// Maximum batches the DLQ can hold before permanent loss begins.
    pub dlq_capacity: usize,
    pub dlq_fill_ratio: f64,
    /// Active lossless critical-event subscribers (anomaly engine + any
    /// SIEM dispatchers).
    pub critical_subscribers: usize,
    /// Broadcast channel capacity (constant).
    pub broadcast_capacity: usize,
    /// Approximate active broadcast receivers (best-effort fan-out).
    pub broadcast_receivers: usize,
    /// Pending OperationalAlert records awaiting synthesis (G1).
    /// Non-zero indicates that a critical-event drop occurred within the
    /// last flush tick. Should normally be zero.
    pub pending_drop_alerts: usize,
    /// Capacity of the pending-drop-alerts queue.
    pub dropped_alerts_capacity: usize,
    /// Cumulative batches that were permanently dropped because the DLQ
    /// was full at write time. Non-zero means real audit data loss —
    /// the UI surfaces this as a hard banner so operators don't miss
    /// it. Mirrors the Prometheus counter
    /// `agentum_audit_dlq_permanent_loss_total`.
    pub dlq_batches_lost: u64,
    /// Cumulative events lost via the same path. Higher granularity for
    /// SLA reporting; one batch is 1..=BATCH_SIZE events. Mirrors
    /// `agentum_audit_dlq_events_permanently_lost_total`.
    pub dlq_events_lost: u64,
    /// Cumulative integrity-row write failures. Each failure means a
    /// per-tenant Merkle commitment never landed for an audit batch —
    /// the events are stored but the hash chain has a gap. Compliance
    /// auditors flag a non-zero here. Mirrors
    /// `agentum_audit_integrity_write_failures_total`.
    pub integrity_write_failures: u64,
    /// Cumulative drop-alert queue overflows. Non-zero means the
    /// OperationalAlerts UI list is incomplete — drops happened that
    /// never surfaced as audit events. Mirrors
    /// `agentum_audit_critical_drop_alerts_overflow_total`.
    pub critical_drop_alerts_overflow: u64,
    /// Live registry of named subscribers (G4). Compare against the
    /// expected set documented at deploy time to confirm wiring is
    /// intact — a missing entry means a background task crashed or was
    /// never spawned.
    pub subscribers: Vec<SubscriberInfo>,
    /// Canonical list of subscribers the API expects to be registered
    /// during normal operation. Frontend computes
    /// `expected_subscribers - subscribers.map(|s| s.name)` and surfaces
    /// any missing entry as a wiring regression.
    pub expected_subscribers: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AnomalyHealth {
    /// Whether anomaly state is persisted to Postgres across restarts.
    pub persistence_enabled: bool,
    /// Whether a real GeoResolver is wired. When false, `new_geo` and
    /// `impossible_travel` rules silently skip every event.
    pub geo_enabled: bool,
    /// Per-DashMap entry counts. High values for `dedup` indicate
    /// recent firing pressure; high values for `auth_failed` /
    /// `audit_queries` etc. indicate active sliding windows.
    pub state_sizes: agentum_audit::AnomalyStateSizes,
    /// V2b — cumulative count of incident-snapshot auto-capture
    /// failures (a critical anomaly fired but the snapshot insert
    /// errored). Non-zero is an operationally critical forensic gap.
    /// Mirrors `agentum_incident_snapshot_auto_capture_failures_total`.
    pub auto_capture_failures: u64,
}

/// `GET /superadmin/flight-recorder` — internal observability for the
/// audit pipeline + anomaly engine. SuperAdmin only — surfaces tenant-wide
/// state that should not be visible to per-tenant operators.
pub async fn flight_recorder_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<FlightRecorderSnapshot>, ApiError> {
    require_platform_read(&op)?;

    let queue_depth = state.recorder.queue_depth();
    let queue_capacity = state.recorder.queue_capacity();
    let dlq_depth = state.recorder.dlq_depth();
    let dlq_capacity = state.recorder.dlq_capacity();

    let queue_fill_ratio = if queue_capacity == 0 {
        0.0
    } else {
        queue_depth as f64 / queue_capacity as f64
    };
    let dlq_fill_ratio = if dlq_capacity == 0 {
        0.0
    } else {
        dlq_depth as f64 / dlq_capacity as f64
    };

    Ok(Json(FlightRecorderSnapshot {
        recorder: RecorderHealth {
            queue_depth,
            queue_capacity,
            queue_fill_ratio,
            dlq_depth,
            dlq_capacity,
            dlq_fill_ratio,
            critical_subscribers: state.recorder.critical_subscriber_count(),
            broadcast_capacity: state.recorder.broadcast_capacity(),
            broadcast_receivers: state.recorder.broadcast_receiver_count(),
            pending_drop_alerts: state.recorder.pending_drop_alerts(),
            dropped_alerts_capacity: state.recorder.dropped_alerts_capacity(),
            dlq_batches_lost: state.recorder.dlq_batches_lost(),
            dlq_events_lost: state.recorder.dlq_events_lost(),
            integrity_write_failures: state.recorder.integrity_write_failures(),
            critical_drop_alerts_overflow: state.recorder.critical_drop_alerts_overflow(),
            subscribers: state.recorder.registered_subscribers(),
            expected_subscribers: EXPECTED_SUBSCRIBERS.iter().map(|s| s.to_string()).collect(),
        },
        anomaly: AnomalyHealth {
            persistence_enabled: state.anomaly.persistence_enabled(),
            geo_enabled: state.anomaly.geo_enabled(),
            state_sizes: state.anomaly.state_sizes(),
            auto_capture_failures: state
                .incident_snapshot_auto_capture_failures
                .load(std::sync::atomic::Ordering::Relaxed),
        },
    }))
}

/// `POST /superadmin/flight-recorder/flush` — drain the in-memory ring
/// buffer to the store right now and return the resulting [`FlushReport`].
///
/// Audited as `AuditAccessed` with `detail.action="flight_recorder.flush"`
/// so the admin action itself is searchable in the audit log (PCI-DSS
/// 10.2.1.3 — log all access to/operation on the audit pipeline).
pub async fn flight_recorder_flush(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<FlushReport>, ApiError> {
    require_super_admin(&op)?;

    let report = state.recorder.flush_with_report().await;

    let detail = serde_json::json!({
        "action": "flight_recorder.flush",
        "drained": report.drained,
        "dlq_depth_after": report.dlq_depth_after,
        "operator_email": op.email,
        "operator_role": format!("{:?}", op.role),
    });
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::AuditAccessed,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            actor: op.actor(),
            tool: "/superadmin/flight-recorder/flush".to_string(),
            resource: "audit://flight_recorder".to_string(),
            // Tag with a synthetic resource_id so the Flight Recorder UI
            // can list recent admin actions via the existing
            // `audit_store.query(resource_id=...)` filter — no trait
            // change needed. The standard masking policy keeps
            // resource_id plaintext (pipeline.rs:134, verified by test
            // `resource_id_is_plaintext_by_default`), so this tag is
            // findable on read.
            resource_id: Some("flight_recorder.admin".to_string()),
            outcome: "ok".to_string(),
            risk_score: 0.1,
            detail,
            operator_id: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            operator_role: Some(format!("{:?}", op.role)),
            severity: Some(Severity::Low),
            classification: Some(EventClassification::Compliance),
            ..AuditEvent::default()
        })
        .await;

    Ok(Json(report))
}

/// `POST /superadmin/flight-recorder/dlq/retry` — force an immediate DLQ
/// retry pass, bypassing the circuit-breaker backoff. Use this after
/// resolving an upstream outage to flush pending batches without waiting
/// for the next 30 s tick.
pub async fn flight_recorder_retry_dlq(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<RetryDlqReport>, ApiError> {
    require_super_admin(&op)?;

    let report = state.recorder.retry_dlq_now().await;

    let detail = serde_json::json!({
        "action": "flight_recorder.dlq_retry",
        "attempted": report.attempted,
        "succeeded": report.succeeded,
        "failed": report.failed,
        "dlq_depth_after": report.dlq_depth_after,
        "operator_email": op.email,
        "operator_role": format!("{:?}", op.role),
    });
    let outcome = if report.failed == 0 {
        "ok"
    } else {
        "partial_failure"
    };
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::AuditAccessed,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            actor: op.actor(),
            tool: "/superadmin/flight-recorder/dlq/retry".to_string(),
            resource: "audit://flight_recorder/dlq".to_string(),
            // Same admin-action tag as flush — see the comment on
            // flight_recorder_flush. detail.action distinguishes the two.
            resource_id: Some("flight_recorder.admin".to_string()),
            outcome: outcome.to_string(),
            risk_score: if report.failed == 0 { 0.1 } else { 0.4 },
            detail,
            operator_id: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            operator_role: Some(format!("{:?}", op.role)),
            severity: Some(Severity::Low),
            classification: Some(EventClassification::Compliance),
            ..AuditEvent::default()
        })
        .await;

    Ok(Json(report))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/superadmin/flight-recorder", get(flight_recorder_snapshot))
        .route(
            "/superadmin/flight-recorder/flush",
            post(flight_recorder_flush),
        )
        .route(
            "/superadmin/flight-recorder/dlq/retry",
            post(flight_recorder_retry_dlq),
        )
}
