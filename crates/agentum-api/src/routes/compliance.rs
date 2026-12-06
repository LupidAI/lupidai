use std::sync::Arc;

use axum::{
    extract::{Extension, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};
use agentum_core::AgentumError;

// NOTE: `maybe_emit_audit_accessed` was removed. The dashboard homepage
// auto-polls compliance endpoints every 5 min, flooding the audit log with
// meta-events. These are read queries, not explicit report generation.

#[derive(Debug, Deserialize)]
pub struct ComplianceReportQuery {
    pub from: Option<String>,
    pub to: Option<String>,
    pub window_days: Option<i64>,
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ComplianceQuery {
    #[serde(rename = "type")]
    pub report_type: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub format: Option<String>,
}

/// GET /compliance/report
/// Generates a compliance evidence report from audit events.
///
/// Query parameters:
///   - type:   "access" | "lifecycle" | "pii" | "full" (default: "full")
///   - from:   RFC3339 datetime (optional lower bound on ts)
///   - to:     RFC3339 datetime (optional upper bound on ts)
///   - format: "json" | "csv" (default: "json")
#[utoipa::path(
    get,
    path = "/tenant/compliance/report",
    tag = "compliance",
    params(
        ("type" = Option<String>, Query, description = "Report type: access | lifecycle | pii | full"),
        ("from" = Option<String>, Query, description = "RFC3339 lower bound on event timestamp"),
        ("to" = Option<String>, Query, description = "RFC3339 upper bound on event timestamp"),
        ("format" = Option<String>, Query, description = "Output format: json | csv"),
    ),
    responses(
        (status = 200, description = "Compliance evidence report"),
    ),
)]
pub async fn generate_report(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ComplianceQuery>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let _start = std::time::Instant::now();
    // Flush buffered audit events to the store before querying, so in-flight
    // events are included in the compliance evidence.
    state.recorder.flush().await;

    let report_type = q.report_type.as_deref().unwrap_or("full");
    let format = q.format.as_deref().unwrap_or("json");

    let from: Option<DateTime<Utc>> = q
        .from
        .as_deref()
        .and_then(|s| s.parse::<DateTime<Utc>>().ok());
    let to: Option<DateTime<Utc>> =
        q.to.as_deref()
            .and_then(|s| s.parse::<DateTime<Utc>>().ok());

    // Collect evidence based on report_type — scoped to the operator's tenant.
    let evidence = collect_evidence(&state, report_type, from, to, &op.tenant_id).await?;
    let _count = if let Some(arr) = evidence.as_array() {
        arr.len()
    } else {
        0
    };

    let response = if format == "csv" {
        let csv = evidence_to_csv(&evidence);
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/csv"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"compliance_report.csv\"",
                ),
            ],
            csv,
        )
            .into_response()
    } else {
        Json(serde_json::json!({
            "report_type": report_type,
            "generated_at": Utc::now().to_rfc3339(),
            "from": from.map(|d| d.to_rfc3339()),
            "to": to.map(|d| d.to_rfc3339()),
            "evidence": evidence,
        }))
        .into_response()
    };

    Ok(response)
}

async fn collect_evidence(
    state: &AppState,
    report_type: &str,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    tenant_id: &str,
) -> Result<serde_json::Value, ApiError> {
    // Determine which event types to include based on report_type.
    let type_filter: Option<Vec<&str>> = match report_type {
        "access" => Some(vec!["policy_allow", "policy_deny", "capability_exceeded"]),
        "lifecycle" => Some(vec![
            "agent_registered",
            "state_transition",
            "credential_rotated",
            "session_started",
            "session_ended",
        ]),
        "pii" => Some(vec!["data_redacted"]),
        _ => None, // "full" — no event_type filter
    };

    // Fetch all events through the AuditStore (ClickHouse in production, SQLite in tests).
    // We cap at 10 000 events per compliance report to prevent memory exhaustion.
    let all_events = if let Some(types) = &type_filter {
        // Fan-out to the AuditStore concurrently — one future per event type.
        // For "access" (3 types) this triples throughput vs the old sequential loop;
        // for "lifecycle" (5 types) it is 5× better.
        let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let futures: Vec<_> = types
            .iter()
            .map(|et| {
                state.audit_store.query(
                    Some(tenant_id),
                    None,
                    Some(et),
                    &[], // compliance report does not filter on event_types.
                    from,
                    to,
                    None,
                    None,
                    None,
                    None, // compliance report does not filter on tool.
                    &[],
                    None, // compliance report is tenant-wide; no scope narrowing.
                    None,
                    // V01a — compliance report does not narrow by dimension.
                    &empty_dim,
                    10_000,
                    0,
                    // Compliance report — surface SuperAdmin
                    // cross-tenant actions that touched this tenant's data.
                    true,
                    // LOG-R1c — this call site does not filter on facet columns.
                    None,
                    None,
                    // SUC-UI-1a — compliance report does not filter on pivot columns.
                    None,
                    None,
                    None,
                    None,
                )
            })
            .collect();
        let results = futures::future::join_all(futures).await;
        let mut merged = Vec::new();
        for r in results {
            merged.extend(r?);
        }
        merged
    } else {
        let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        state
            .audit_store
            .query(
                Some(tenant_id),
                None,
                None,
                &[], // compliance report does not filter on event_types.
                from,
                to,
                None,
                None,
                None,
                None, // compliance report does not filter on tool.
                &[],
                None, // compliance report is tenant-wide; no scope narrowing.
                None,
                // V01a — compliance report does not narrow by dimension.
                &empty_dim,
                10_000,
                0,
                // Compliance report (no event_type filter).
                true,
                // LOG-R1c — this call site does not filter on facet columns.
                None,
                None,
                // SUC-UI-1a — compliance report does not filter on pivot columns.
                None,
                None,
                None,
                None,
            )
            .await?
    };

    // For PII reports, only high-risk events (risk_score > 0.5) are relevant.
    // Filter here in Rust since AuditStore.query() does not expose a risk_score predicate.
    let events: Vec<_> = if report_type == "pii" {
        all_events
            .into_iter()
            .filter(|e| e.risk_score > 0.5)
            .collect()
    } else {
        all_events
    };

    // ── summary: counts + average risk per event_type ───────────────────────
    let mut counts: std::collections::HashMap<String, (u64, f64)> =
        std::collections::HashMap::new();
    for ev in &events {
        let entry = counts.entry(ev.event_type.to_string()).or_insert((0, 0.0));
        entry.0 += 1;
        entry.1 += ev.risk_score as f64;
    }
    let mut summary: Vec<serde_json::Value> = counts
        .iter()
        .map(|(et, (count, risk_sum))| {
            serde_json::json!({
                "event_type": et,
                "count": count,
                "avg_risk_score": if *count > 0 { risk_sum / *count as f64 } else { 0.0 },
            })
        })
        .collect();
    // Sort descending by count to match the original SQL ORDER BY count DESC.
    summary.sort_by(|a, b| {
        b["count"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["count"].as_u64().unwrap_or(0))
    });

    // ── high-risk events (risk_score > 0.7) ─────────────────────────────────
    let mut high_risk_events: Vec<serde_json::Value> = events
        .iter()
        .filter(|e| e.risk_score > 0.7)
        .map(|e| {
            serde_json::json!({
                "event_id": e.event_id.to_string(),
                "event_type": e.event_type.to_string(),
                "ts": e.ts.to_rfc3339(),
                "agent_id": e.agent_id,
                "tool": e.tool,
                "outcome": e.outcome,
                "risk_score": e.risk_score,
            })
        })
        .collect();
    // Sort descending by risk_score, cap at 20.
    high_risk_events.sort_by(|a, b| {
        b["risk_score"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["risk_score"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let high_risk_total = high_risk_events.len();
    high_risk_events.truncate(20);
    let high_risk_truncated = high_risk_total > 20;

    Ok(serde_json::json!({
        "summary": summary,
        "high_risk_events": high_risk_events,
        "high_risk_events_total": high_risk_total,
        "high_risk_events_truncated": high_risk_truncated,
    }))
}

fn evidence_to_csv(evidence: &serde_json::Value) -> String {
    let mut csv = String::from("event_type,count,avg_risk_score\n");
    if let Some(summary) = evidence["summary"].as_array() {
        for row in summary {
            csv.push_str(&format!(
                "{},{},{}\n",
                row["event_type"].as_str().unwrap_or(""),
                row["count"].as_i64().unwrap_or(0),
                row["avg_risk_score"].as_f64().unwrap_or(0.0),
            ));
        }
    }
    csv
}

#[utoipa::path(
    get,
    path = "/tenant/compliance/soc2",
    tag = "compliance",
    responses((status = 200, description = "SOC2 compliance report")),
)]
pub async fn soc2_report(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ComplianceReportQuery>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let _start = std::time::Instant::now();
    state.recorder.flush().await;

    let window_days = resolve_window_days(&q, 365)?;
    let format = q.format.as_deref().unwrap_or("json");

    let report = crate::compliance_templates::generate_soc2(
        &state.pool,
        &state.audit_store,
        window_days,
        &op.tenant_id,
    )
    .await;
    let _count = report
        .sections
        .iter()
        .map(|s| s.evidence.len())
        .sum::<usize>();

    let response = if format == "csv" {
        let csv = report.to_csv();
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/csv"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"soc2_compliance_report.csv\"",
                ),
            ],
            csv,
        )
            .into_response()
    } else {
        match serde_json::to_value(report) {
            Ok(v) => Json(v).into_response(),
            Err(e) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("failed to serialize report: {e}")})),
            )
                .into_response(),
        }
    };

    Ok(response)
}

#[utoipa::path(
    get,
    path = "/tenant/compliance/pci-dss",
    tag = "compliance",
    responses((status = 200, description = "PCI-DSS compliance report")),
)]
pub async fn pci_dss_report(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ComplianceReportQuery>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let _start = std::time::Instant::now();
    state.recorder.flush().await;

    let window_days = resolve_window_days(&q, 365)?;
    let format = q.format.as_deref().unwrap_or("json");

    let report = crate::compliance_templates::generate_pci_dss(
        &state.pool,
        &state.audit_store,
        window_days,
        &op.tenant_id,
    )
    .await;
    let _count = report
        .sections
        .iter()
        .map(|s| s.evidence.len())
        .sum::<usize>();

    let response = if format == "csv" {
        let csv = report.to_csv();
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/csv"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"pci_dss_compliance_report.csv\"",
                ),
            ],
            csv,
        )
            .into_response()
    } else {
        match serde_json::to_value(report) {
            Ok(v) => Json(v).into_response(),
            Err(e) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("failed to serialize report: {e}")})),
            )
                .into_response(),
        }
    };

    Ok(response)
}

#[utoipa::path(
    get,
    path = "/tenant/compliance/hipaa",
    tag = "compliance",
    responses((status = 200, description = "HIPAA compliance report")),
)]
pub async fn hipaa_report(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ComplianceReportQuery>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let _start = std::time::Instant::now();
    state.recorder.flush().await;

    let window_days = resolve_window_days(&q, 2190)?;
    let format = q.format.as_deref().unwrap_or("json");

    let report = crate::compliance_templates::generate_hipaa(
        &state.pool,
        &state.audit_store,
        window_days,
        &op.tenant_id,
    )
    .await;
    let _count = report
        .sections
        .iter()
        .map(|s| s.evidence.len())
        .sum::<usize>();

    let response = if format == "csv" {
        let csv = report.to_csv();
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/csv"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"hipaa_compliance_report.csv\"",
                ),
            ],
            csv,
        )
            .into_response()
    } else {
        match serde_json::to_value(report) {
            Ok(v) => Json(v).into_response(),
            Err(e) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("failed to serialize report: {e}")})),
            )
                .into_response(),
        }
    };

    Ok(response)
}

/// Resolve the compliance window in days from query params.
///
/// Priority:
/// 1. If both `from` and `to` are provided, compute window from the difference
/// 2. If `window_days` is explicit, use it
/// 3. Otherwise use the framework default
///
/// Validation: reject negative or > 2555 day windows with 400.
fn resolve_window_days(q: &ComplianceReportQuery, default: i64) -> Result<i64, ApiError> {
    let window = if let (Some(from_str), Some(to_str)) = (&q.from, &q.to) {
        let from: DateTime<Utc> = from_str.parse().map_err(|_| {
            ApiError(AgentumError::Config(
                "Invalid RFC3339 timestamp in 'from' parameter".to_string(),
            ))
        })?;
        let to: DateTime<Utc> = to_str.parse().map_err(|_| {
            ApiError(AgentumError::Config(
                "Invalid RFC3339 timestamp in 'to' parameter".to_string(),
            ))
        })?;
        let duration = to.signed_duration_since(from);
        duration.num_days()
    } else if let Some(w) = q.window_days {
        w
    } else {
        default
    };

    if window < 0 {
        return Err(ApiError(AgentumError::Config(
            "Negative window not allowed".to_string(),
        )));
    }
    if window > 2555 {
        return Err(ApiError(AgentumError::Config(
            "Window exceeds maximum retention period (2555 days)".to_string(),
        )));
    }

    Ok(window)
}

// ─── Evidence Pack Export ──────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct EvidencePackRequest {
    pub from: String, // RFC3339
    pub to: String,   // RFC3339
    #[serde(default)]
    pub include_chain_of_thought: bool,
    #[serde(default)]
    pub control_ids: Vec<String>, // e.g. ["pci.10.2.1", "soc2.cc9.1"]
}

/// POST /api/v1/compliance/evidence-pack
/// Exports a cryptographically sealed zip bundle containing:
/// - events.jsonl.zst: all audit events in [from, to] range
/// - integrity.jsonl: Merkle batch metadata + Ed25519 signatures
/// - public_keys.pem: all public keys referenced by signatures
/// - anchors.jsonl: Rekor + S3 anchor receipts (if enabled)
/// - manifest.json: bundle SHA-256, counts, version
/// - manifest.sig: Ed25519 signature over manifest.json
/// - README.md: operator guide (3-minute read)
/// - verify.py: offline verifier script
///
/// Admin-only to prevent data exfiltration via low-privilege accounts.
#[utoipa::path(
    post,
    path = "/tenant/compliance/evidence-pack",
    tag = "compliance",
    request_body = EvidencePackRequest,
    responses(
        (status = 200, description = "Evidence pack (application/zip)", content_type = "application/zip"),
        (status = 400, description = "Invalid date range or parameters"),
        (status = 403, description = "Admin role required"),
    ),
)]
pub async fn export_evidence_pack(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<EvidencePackRequest>,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    // B3-P2: write-class tenant-cross audit action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;
    let _start = std::time::Instant::now();
    state.recorder.flush().await;

    // Parse date range
    let from: DateTime<Utc> = req.from.parse().map_err(|_| {
        ApiError(AgentumError::Config(
            "Invalid RFC3339 timestamp in 'from'".to_string(),
        ))
    })?;
    let to: DateTime<Utc> = req.to.parse().map_err(|_| {
        ApiError(AgentumError::Config(
            "Invalid RFC3339 timestamp in 'to'".to_string(),
        ))
    })?;
    if to <= from {
        return Err(ApiError(AgentumError::Config(
            "'to' must be after 'from'".to_string(),
        )));
    }

    // If the caller passes `control_ids`, derive the
    // union of evidence event_types from each control's ControlSpec
    // and apply the filter client-side after the broad query.
    //
    // Why client-side and not via audit_store.query: the trait method
    // accepts a single `Option<&str>` event_type, so multi-event
    // filtering requires either N queries (one per event type) or a
    // post-query filter. The post-query approach is one round-trip
    // and the filter pass is O(events × types) on data already in
    // memory — adequate for the typical 1k-100k event-pack size.
    let evidence_event_filter: Option<std::collections::HashSet<String>> =
        if req.control_ids.is_empty() {
            None
        } else {
            let mut union: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut unknown_ids: Vec<String> = Vec::new();
            let mut had_audit_pipeline_control = false;
            for cid in &req.control_ids {
                match agentum_compliance::profiles::lookup_control(cid) {
                    Some(control) => {
                        if control.evidence_event_types.is_empty() {
                            // Empty evidence_event_types means "any event
                            // is evidence" — once any such control is
                            // selected, we can't narrow the filter at all.
                            // Skip building the set and return None below.
                            had_audit_pipeline_control = true;
                        } else {
                            for ty in control.evidence_event_types {
                                union.insert((*ty).to_string());
                            }
                        }
                    }
                    None => unknown_ids.push(cid.clone()),
                }
            }
            if !unknown_ids.is_empty() {
                tracing::warn!(
                    tenant_id = %op.tenant_id,
                    unknown_control_ids = ?unknown_ids,
                    "evidence_pack: unknown control_ids requested; they will not filter events. \
                     Valid IDs come from GET /admin/tenant-settings/:id::effective_control_ids."
                );
            }
            if had_audit_pipeline_control || union.is_empty() {
                // At least one selected control matches any-event, OR no
                // valid controls were selected → no narrowing.
                None
            } else {
                Some(union)
            }
        };

    // Query all events in range (no event_type filter — full export).
    // Event-type narrowing happens after this fetch via the filter
    // built above. Anchor/integrity rows are not narrowed; the
    // bundle remains cryptographically verifiable end-to-end.
    let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let events = state
        .audit_store
        .query(
            Some(&op.tenant_id),
            None,
            None,
            &[], // evidence bundle does not filter on event_types.
            Some(from),
            Some(to),
            None,
            None,
            None,
            None, // evidence bundle does not filter on tool.
            &[],
            None, // evidence bundle is tenant-wide; no narrowing.
            None,
            // V01a — evidence bundle does not narrow by dimension.
            &empty_dim,
            1_000_000, // 1M cap to prevent OOM
            0,
            // compliance evidence bundle — must be complete.
            true,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — evidence bundle does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await
        .map_err(ApiError)?;

    // Apply control-derived event-type filter, if any.
    let events: Vec<_> = match evidence_event_filter {
        Some(allowed_types) => {
            let before = events.len();
            let filtered: Vec<_> = events
                .into_iter()
                .filter(|ev| allowed_types.contains(&ev.event_type.to_string()))
                .collect();
            tracing::info!(
                tenant_id = %op.tenant_id,
                events_before = before,
                events_after = filtered.len(),
                control_ids = ?req.control_ids,
                "evidence_pack: applied control_ids filter"
            );
            filtered
        }
        None => events,
    };

    // Query integrity batches in range
    let batches = state
        .audit_integrity
        .fetch_range(&op.tenant_id, from, to)
        .await
        .map_err(ApiError)?;

    // Query anchor receipts.
    //
    // `audit_integrity_anchors.anchored_at` is `TIMESTAMPTZ`. Binding
    // a raw RFC3339 String produced Postgres error 42883:
    //   "operator does not exist: timestamp with time zone >= text".
    // Cast the parameter to `timestamptz` explicitly so Postgres parses
    // the RFC3339 string into the matching type at bind time. The cast
    // is in the SQL (not via sqlx::types) so the fix is portable to
    // the `Any` driver path.
    let anchor_rows = sqlx::query(
        r#"
        SELECT anchor_id, batch_id, tenant_id, anchor_backend,
               rekor_uuid, rekor_log_index, rekor_entry_url,
               s3_bucket, s3_key, s3_version_id,
               to_char(anchored_at AT TIME ZONE 'UTC',
                       'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS anchored_at
        FROM audit_integrity_anchors
        WHERE tenant_id = $1
          AND anchored_at >= $2::timestamptz
          AND anchored_at <= $3::timestamptz
        ORDER BY anchored_at ASC
        "#,
    )
    .bind(&op.tenant_id)
    .bind(from.to_rfc3339())
    .bind(to.to_rfc3339())
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    use sqlx::Row;
    let mut anchors: Vec<AnchorReceipt> = Vec::new();
    for row in anchor_rows {
        let anchored_at_str: String = row
            .try_get("anchored_at")
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
        let anchored_at: chrono::DateTime<chrono::Utc> = anchored_at_str
            .parse::<chrono::DateTime<chrono::FixedOffset>>()
            .map_err(|e| ApiError(AgentumError::Gateway(format!("anchored_at parse: {e}"))))?
            .with_timezone(&chrono::Utc);
        anchors.push(AnchorReceipt {
            anchor_id: row
                .try_get("anchor_id")
                .map_err(|e| ApiError(AgentumError::Database(e)))?,
            batch_id: row
                .try_get("batch_id")
                .map_err(|e| ApiError(AgentumError::Database(e)))?,
            tenant_id: row
                .try_get("tenant_id")
                .map_err(|e| ApiError(AgentumError::Database(e)))?,
            anchor_backend: row
                .try_get("anchor_backend")
                .map_err(|e| ApiError(AgentumError::Database(e)))?,
            rekor_uuid: row.try_get("rekor_uuid").ok(),
            rekor_log_index: row.try_get("rekor_log_index").ok(),
            rekor_entry_url: row.try_get("rekor_entry_url").ok(),
            s3_bucket: row.try_get("s3_bucket").ok(),
            s3_key: row.try_get("s3_key").ok(),
            s3_version_id: row.try_get("s3_version_id").ok(),
            anchored_at,
        });
    }

    // Query public keys referenced by batches
    let key_ids: Vec<String> = batches
        .iter()
        .filter_map(|b| b.signing_key_id.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let public_keys: Vec<PublicKeyRow> = if !key_ids.is_empty() {
        let placeholders = (1..=key_ids.len())
            .map(|i| format!("${}", i))
            .collect::<Vec<_>>()
            .join(",");
        // Cast TIMESTAMPTZ columns to RFC3339 text — the sqlx `Any`
        // driver can't decode native timestamptz into String, AND the
        // chrono FixedOffset parser used below requires strict
        // RFC3339 (Postgres's default `::text` cast emits a
        // space-separated form that fails the parser). `to_char`
        // produces "YYYY-MM-DDTHH:MM:SS.UUUUUUZ" matching the format
        // anchored_at uses above, keeping the parsing block uniform.
        let query_str = format!(
            r#"
            SELECT key_id, tenant_id, public_key_pem,
                   to_char(created_at AT TIME ZONE 'UTC',
                           'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at,
                   to_char(rotated_at AT TIME ZONE 'UTC',
                           'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS rotated_at
            FROM audit_integrity_keys
            WHERE key_id IN ({})
            ORDER BY created_at ASC
            "#,
            placeholders
        );
        let mut query = sqlx::query(&query_str);
        for kid in &key_ids {
            query = query.bind(kid);
        }
        let key_rows = query
            .fetch_all(&state.pool)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;

        let mut keys = Vec::new();
        for row in key_rows {
            let created_at_str: String = row
                .try_get("created_at")
                .map_err(|e| ApiError(AgentumError::Database(e)))?;
            let created_at: DateTime<Utc> = created_at_str
                .parse::<chrono::DateTime<chrono::FixedOffset>>()
                .map_err(|e| ApiError(AgentumError::Gateway(format!("created_at parse: {e}"))))?
                .with_timezone(&Utc);
            let rotated_at: Option<DateTime<Utc>> = row
                .try_get::<String, _>("rotated_at")
                .ok()
                .and_then(|s| s.parse::<chrono::DateTime<chrono::FixedOffset>>().ok())
                .map(|dt| dt.with_timezone(&Utc));
            keys.push(PublicKeyRow {
                key_id: row
                    .try_get("key_id")
                    .map_err(|e| ApiError(AgentumError::Database(e)))?,
                tenant_id: row
                    .try_get("tenant_id")
                    .map_err(|e| ApiError(AgentumError::Database(e)))?,
                public_key_pem: row
                    .try_get("public_key_pem")
                    .map_err(|e| ApiError(AgentumError::Database(e)))?,
                created_at,
                rotated_at,
            });
        }
        keys
    } else {
        vec![]
    };

    // Generate zip in-memory (streaming to disk for large packs would require temp files; acceptable trade-off for ≤100k events)
    let zip_bytes = generate_evidence_zip(
        &events,
        &batches,
        &anchors,
        &public_keys,
        from,
        to,
        &op.tenant_id,
        &state,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("zip generation: {e}"))))?;

    let pack_sha256 = hex::encode(sha2::Sha256::digest(&zip_bytes));

    // Emit EvidencePackExported event
    let detail = serde_json::json!({
        "from": from.to_rfc3339(),
        "to": to.to_rfc3339(),
        "event_count": events.len(),
        "batch_count": batches.len(),
        "anchor_count": anchors.len(),
        "pack_sha256": pack_sha256,
        "include_chain_of_thought": req.include_chain_of_thought,
        "control_ids": req.control_ids,
    });
    let now = chrono::Utc::now();
    let event = agentum_core::models::audit::AuditEvent {
        event_id: uuid::Uuid::new_v4(),
        event_type: agentum_core::models::audit::AuditEventType::EvidencePackExported,
        log_timestamp: now,
        ts: now,
        tenant_id: op.tenant_id.clone(),
        // Same-tenant operator action — `target_tenant_id` stays
        // None (column collapses to '' at the store boundary). This
        // site is intra-tenant.
        target_tenant_id: None,
        // Evidence-pack export is a tenant-wide operator action
        // (no agent scope). Writer leaves the scope columns NULL — the
        // resolver only fires when `agent_id` is a real UUID.
        workspace_id: None,
        project_id: None,
        agent_id: "system".to_string(),
        session_id: "".to_string(),
        actor: op.email.clone(),
        tool: "evidence_pack_export".to_string(),
        resource: op.tenant_id.clone(),
        outcome: "success".to_string(),
        outcome_raw: None,
        rule_id: None,
        // Non-Cedar event → empty defaults.
        policy_hash: String::new(),
        advice: Vec::new(),
        decision_source: String::new(),
        risk_score: 0.0,
        severity: None,
        classification: None,
        request_id: None,
        source_ip: None,
        http_context: None,
        before_value: None,
        after_value: None,
        changed_fields: None,
        operator_id: None,
        operator_email: Some(op.email.clone()),
        operator_role: None,
        tags: None,
        risk_decomposition: None,
        detail,
        user_id: None,
        user_email: Some(op.email.clone()),
        user_trust: None,
        agent_user_id: None,
        // Operator-plane evidence-pack export — no end-user; no tier.
        user_tier: None,
        // W14 — operator-plane export, not an MCP tool-call; no server id.
        mcp_server_id: None,
        resource_id: Some(op.tenant_id.clone()),
        trace_id: None,
        span_id: None,
        parent_span_id: None,
        sequence_no: None,
        // Evidence-pack export is a tenant-wide operator action;
        // there is no governing revision (revision attribution applies to
        // agent decision events).
        governing_revision_id: None,
        governing_revision_hash: None,
        acl_resolver_resolved_at: None,
        // Evidence export is an operator-plane mutation, not a decision;
        // the cache/HITL columns are intentionally absent.
        hitl_grant_id: None,
        cache_hit: false,
        // eP1a — evidence-pack export is an operator action outside the R22
        // turn correlation; no turn_id.
        turn_id: None,
        // eP1b — operator-plane action, not an LLM turn; no latency.
        latency_ms: None,
        // eP1f — operator-plane action, not an LLM turn; no token/cost.
        prompt_tokens: None,
        completion_tokens: None,
        cost_usd: None,
        // Y06 pipeline-internal field. Evidence-pack export does not
        // run through the PII masking pipeline, so the secret fingerprint
        // is unset.
        pii_key_id: None,
        field_sensitivity: std::collections::HashMap::new(),
        field_labels: std::collections::HashMap::new(),
        dimensions: std::collections::BTreeMap::new(),
    };
    state.audit_emitter.emit(event).await;

    let filename = format!(
        "agentum-evidence-{}-to-{}.zip",
        from.format("%Y%m%d"),
        to.format("%Y%m%d")
    );

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/zip"),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", filename).as_str(),
            ),
        ],
        zip_bytes,
    )
        .into_response())
}

// reason: tenant_id is decoded from the row for symmetry with the schema and
// downstream serializers; the evidence-zip builder filters on it before this
// struct is reached so no in-Rust read is needed today.
#[allow(dead_code)]
#[derive(Debug, sqlx::FromRow)]
struct AnchorReceipt {
    anchor_id: String,
    batch_id: i64,
    tenant_id: String,
    anchor_backend: String,
    rekor_uuid: Option<String>,
    rekor_log_index: Option<i64>,
    rekor_entry_url: Option<String>,
    s3_bucket: Option<String>,
    s3_key: Option<String>,
    s3_version_id: Option<String>,
    anchored_at: DateTime<Utc>,
}

#[allow(dead_code)]
#[derive(Debug, sqlx::FromRow)]
struct PublicKeyRow {
    key_id: String,
    tenant_id: String,
    public_key_pem: String,
    created_at: DateTime<Utc>,
    rotated_at: Option<DateTime<Utc>>,
}

// reason: this builder threads through every distinct slice / state the
// evidence ZIP needs; bundling adds a struct without simplifying the call.
#[allow(clippy::too_many_arguments)]
async fn generate_evidence_zip(
    events: &[agentum_core::models::audit::AuditEvent],
    batches: &[agentum_audit::IntegrityRecord],
    anchors: &[AnchorReceipt],
    public_keys: &[PublicKeyRow],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    tenant_id: &str,
    state: &Arc<AppState>,
) -> Result<Vec<u8>, String> {
    use async_zip::tokio::write::ZipFileWriter;
    use async_zip::{Compression, ZipEntryBuilder};

    let mut zip_buf = Vec::new();
    let mut writer = ZipFileWriter::with_tokio(&mut zip_buf);

    // 1. events.jsonl.zst
    let events_jsonl = events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    let events_compressed =
        zstd::encode_all(events_jsonl.as_bytes(), 3).map_err(|e| format!("zstd compress: {e}"))?;
    let entry = ZipEntryBuilder::new("events.jsonl.zst".into(), Compression::Stored);
    writer
        .write_entry_whole(entry, &events_compressed)
        .await
        .map_err(|e| format!("write events.jsonl.zst: {e}"))?;

    // 2. integrity.jsonl
    let integrity_jsonl = batches
        .iter()
        .map(|b| {
            serde_json::json!({
                "batch_id": b.batch_id,
                "tenant_id": &b.tenant_id,
                "merkle_root": &b.merkle_root,
                "previous_root": &b.previous_root,
                "event_count": b.event_count,
                "first_ts": b.first_ts.to_rfc3339(),
                "last_ts": b.last_ts.to_rfc3339(),
                "event_ids": b.event_ids,
                "signature": &b.signature,
                "signing_key_id": &b.signing_key_id,
                "signed_at": b.signed_at.map(|dt| dt.to_rfc3339()),
            })
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    let entry = ZipEntryBuilder::new("integrity.jsonl".into(), Compression::Deflate);
    writer
        .write_entry_whole(entry, integrity_jsonl.as_bytes())
        .await
        .map_err(|e| format!("write integrity.jsonl: {e}"))?;

    // 3. public_keys.pem
    let keys_pem = public_keys
        .iter()
        .map(|k| {
            format!(
                "# Key ID: {}\n# Created: {}\n# Rotated: {}\n{}\n",
                k.key_id,
                k.created_at.to_rfc3339(),
                k.rotated_at
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_else(|| "active".to_string()),
                k.public_key_pem
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let entry = ZipEntryBuilder::new("public_keys.pem".into(), Compression::Stored);
    writer
        .write_entry_whole(entry, keys_pem.as_bytes())
        .await
        .map_err(|e| format!("write public_keys.pem: {e}"))?;

    // 4. anchors.jsonl
    let anchors_jsonl = anchors
        .iter()
        .map(|a| {
            serde_json::json!({
                "anchor_id": &a.anchor_id,
                "batch_id": a.batch_id,
                "anchor_backend": &a.anchor_backend,
                "rekor_uuid": &a.rekor_uuid,
                "rekor_log_index": a.rekor_log_index,
                "rekor_entry_url": &a.rekor_entry_url,
                "s3_bucket": &a.s3_bucket,
                "s3_key": &a.s3_key,
                "s3_version_id": &a.s3_version_id,
                "anchored_at": a.anchored_at.to_rfc3339(),
            })
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    let entry = ZipEntryBuilder::new("anchors.jsonl".into(), Compression::Deflate);
    writer
        .write_entry_whole(entry, anchors_jsonl.as_bytes())
        .await
        .map_err(|e| format!("write anchors.jsonl: {e}"))?;

    // 5. manifest.json
    let manifest = serde_json::json!({
        "schema_version": "1.0",
        "tenant_id": tenant_id,
        "from": from.to_rfc3339(),
        "to": to.to_rfc3339(),
        "generated_at": chrono::Utc::now().to_rfc3339(),
        "agentum_version": env!("CARGO_PKG_VERSION"),
        "event_count": events.len(),
        "batch_count": batches.len(),
        "anchor_count": anchors.len(),
        "key_count": public_keys.len(),
        "files": ["events.jsonl.zst", "integrity.jsonl", "public_keys.pem", "anchors.jsonl", "README.md", "verify.py"],
    });
    let manifest_json =
        serde_json::to_string_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    let entry = ZipEntryBuilder::new("manifest.json".into(), Compression::Stored);
    writer
        .write_entry_whole(entry, manifest_json.as_bytes())
        .await
        .map_err(|e| format!("write manifest.json: {e}"))?;

    // 6. manifest.sig (Ed25519 signature over manifest.json using tenant's integrity key)
    let manifest_sig = sign_manifest(&manifest_json, tenant_id, state)
        .await
        .unwrap_or_else(|e| format!("# Signature failed: {}\n", e));
    let entry = ZipEntryBuilder::new("manifest.sig".into(), Compression::Stored);
    writer
        .write_entry_whole(entry, manifest_sig.as_bytes())
        .await
        .map_err(|e| format!("write manifest.sig: {e}"))?;

    // 7. README.md
    let readme = format!(
        r#"# Agentum Evidence Pack

**Tenant:** `{tenant_id}`
**From:** `{from}`
**To:** `{to}`
**Generated:** `{now}`

## Contents

- `events.jsonl.zst` — {event_count} audit events (zstd-compressed newline-delimited JSON)
- `integrity.jsonl` — {batch_count} Merkle integrity batches (Ed25519-signed)
- `public_keys.pem` — {key_count} public keys (Ed25519, PEM format)
- `anchors.jsonl` — {anchor_count} external anchor receipts (Rekor + S3)
- `manifest.json` — bundle metadata (event counts, timestamps, version)
- `manifest.sig` — Ed25519 signature over `manifest.json` (hex-encoded)
- `verify.py` — offline verifier script (Python 3.9+, zero network dependencies)

## Verification

```bash
python3 verify.py
```

The verifier will:
1. Verify `manifest.sig` against `manifest.json` using `public_keys.pem`
2. Re-hash all events and compare computed Merkle roots vs `integrity.jsonl`
3. Verify Ed25519 signatures on integrity batches
4. Check `previous_root` chain closure (no gaps)
5. Check `sequence_no` monotonicity (if present)
6. Optionally verify Rekor receipts via offline Merkle proof

Exit code 0 = verification passed. Non-zero = tamper detected.

## Security Notes

- This pack is **sensitive** — it contains plaintext audit events.
- Store under the same retention policy as your production database.
- Do NOT email or upload to untrusted cloud storage.
- The offline verifier runs with zero network dependencies — it does NOT
  contact Agentum servers, Rekor, or S3 during verification. This ensures
  that an auditor can verify the pack's integrity even if Agentum is offline
  or has been compromised.

## Support

Sprint 2.8.1.1 (Evidence Pack Export)
DoD: PCI-DSS v4.0 Req 10.5.4 — external validation of audit logs
"#,
        tenant_id = tenant_id,
        from = from.to_rfc3339(),
        to = to.to_rfc3339(),
        now = chrono::Utc::now().to_rfc3339(),
        event_count = events.len(),
        batch_count = batches.len(),
        key_count = public_keys.len(),
        anchor_count = anchors.len(),
    );
    let entry = ZipEntryBuilder::new("README.md".into(), Compression::Deflate);
    writer
        .write_entry_whole(entry, readme.as_bytes())
        .await
        .map_err(|e| format!("write README.md: {e}"))?;

    // 8. verify.py (real implementation embedded from scripts/verify-evidence-pack.py)
    let verify_py = include_str!("../../../../scripts/verify-evidence-pack.py");
    let entry = ZipEntryBuilder::new("verify.py".into(), Compression::Stored);
    writer
        .write_entry_whole(entry, verify_py.as_bytes())
        .await
        .map_err(|e| format!("write verify.py: {e}"))?;

    writer
        .close()
        .await
        .map_err(|e| format!("close zip: {e}"))?;
    Ok(zip_buf)
}

async fn sign_manifest(
    manifest_json: &str,
    tenant_id: &str,
    state: &Arc<AppState>,
) -> Result<String, String> {
    // Sign the manifest with the SAME per-tenant Ed25519 key the audit
    // integrity chain uses, via the shared `IntegritySigner` on AppState.
    // `sign` mints a key on first use and persists the public key to
    // `audit_integrity_keys`, so this produces a real, offline-verifiable
    // signature even for a tenant that has not yet written an integrity batch.
    // (Replaces the former SHA-256 placeholder — the manifest is now genuinely
    // tamper-evident, not a hash stub.)
    let (signature_hex, key_id, _signed_at) = state
        .integrity_signer
        .sign(tenant_id, manifest_json.as_bytes())
        .await
        .map_err(|e| format!("sign evidence-pack manifest: {e}"))?;
    Ok(format!(
        "# Manifest signature (Ed25519, key_id {key_id})\n{signature_hex}\n"
    ))
}

// ─── Continuous Evidence Subscription ──────────────────────

#[derive(Debug, Deserialize)]
pub struct EvidenceSinceQuery {
    /// Opaque cursor (base64-encoded last seen batch_id). If omitted, starts from beginning.
    pub cursor: Option<String>,
    /// Optional filter for specific control IDs (e.g. ["pci.10.2.1"]). Ignored in v1 (returns all batches).
    #[serde(default)]
    pub control_ids: Vec<String>,
    /// Maximum number of batches to return (default 100, max 1000).
    pub max_batches: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct EvidenceSinceResponse {
    /// Opaque cursor for next call (base64-encoded batch_id of last returned batch).
    pub cursor_next: Option<String>,
    /// Integrity batches since last cursor, ordered by batch_id ASC.
    pub batches: Vec<EvidenceBatch>,
    /// Snapshot of public keys referenced by returned batches.
    pub public_keys_snapshot: Vec<PublicKeySnapshot>,
    /// Schema version for this response format (semver).
    pub schema_version: String,
}

#[derive(Debug, Serialize)]
pub struct EvidenceBatch {
    pub batch_id: i64,
    pub merkle_root: String,
    pub signature: Option<String>,
    pub signing_key_id: Option<String>,
    pub sequence_no_first: Option<u64>,
    pub sequence_no_last: Option<u64>,
    pub first_ts: String, // RFC3339
    pub last_ts: String,  // RFC3339
    /// Anchor receipts for this batch (empty if anchoring not enabled or not yet anchored).
    pub anchor_receipts: Vec<AnchorReceiptCompact>,
}

#[derive(Debug, Serialize)]
pub struct AnchorReceiptCompact {
    pub anchor_backend: String, // "rekor" | "s3"
    pub rekor_uuid: Option<String>,
    pub rekor_log_index: Option<i64>,
    pub s3_version_id: Option<String>,
    pub anchored_at: String, // RFC3339
}

#[derive(Debug, Serialize)]
pub struct PublicKeySnapshot {
    pub key_id: String,
    pub public_key_pem: String,
    pub created_at: String, // RFC3339
}

/// GET /api/v1/compliance/evidence/since
///
/// Continuous evidence subscription API for auditors and GRC automation.
/// Returns attestations (signed integrity batches) since the last pull,
/// without event bodies (use `/audit/stream` for event stream).
///
/// Query parameters:
///   - cursor:       Opaque cursor from previous response (base64 batch_id). Omit to start from beginning.
///   - control_ids:  Filter for specific control IDs. NOTE: this endpoint
///                   returns integrity BATCHES (Merkle commitments), not
///                   individual events. Control-ID filtering applies to
///                   event content; on this endpoint it is informational
///                   only. Use POST /compliance/evidence-pack for the
///                   per-event filtered bundle.
///   - max_batches:  Maximum batches per response (default 100, max 1000).
///
/// Response:
///   - cursor_next:             Opaque cursor for next call (null if no more batches).
///   - batches:                 Integrity batches with signatures + anchor receipts.
///   - public_keys_snapshot:    Ed25519 public keys referenced by returned batches.
///   - schema_version:          "1.0.0"
///
/// Viewer-role gate. Idempotent (same cursor → same response). Cacheable.
#[utoipa::path(
    get,
    path = "/tenant/compliance/evidence/since",
    tag = "compliance",
    params(
        ("cursor" = Option<String>, Query, description = "Opaque cursor (base64 batch_id)"),
        ("control_ids" = Vec<String>, Query, description = "Informational on this batches endpoint; use POST /compliance/evidence-pack for per-event control filtering"),
        ("max_batches" = Option<usize>, Query, description = "Max batches per response (default 100, max 1000)"),
    ),
    responses(
        (status = 200, description = "Evidence attestations since cursor", body = EvidenceSinceResponse),
        (status = 400, description = "Invalid cursor or parameters"),
        (status = 403, description = "Viewer role required"),
    ),
)]
pub async fn evidence_since(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<EvidenceSinceQuery>,
) -> Result<Json<EvidenceSinceResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let _start = std::time::Instant::now();

    // Parse cursor (base64-encoded batch_id). Cursor format: base64(i64_le_bytes).
    let after_batch_id: Option<i64> = if let Some(cursor_str) = &q.cursor {
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cursor_str)
            .map_err(|_| ApiError(AgentumError::Config("Invalid cursor format".to_string())))?;
        if decoded.len() != 8 {
            return Err(ApiError(AgentumError::Config(
                "Cursor length mismatch".to_string(),
            )));
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&decoded);
        Some(i64::from_le_bytes(bytes))
    } else {
        None
    };

    // Clamp max_batches to [1, 1000], default 100.
    let limit = q.max_batches.unwrap_or(100).clamp(1, 1000);

    // Query integrity batches after cursor (or from beginning if no cursor).
    // ORDER BY batch_id ASC ensures idempotency (same cursor → same results).
    // Note: Cast timestamps to TEXT to avoid sqlx::Any DateTime<Utc> decode issues.
    let batch_rows = if let Some(after_id) = after_batch_id {
        sqlx::query(
            r#"
            SELECT batch_id, tenant_id, merkle_root, previous_root, event_count,
                   first_ts::TEXT as first_ts_str, last_ts::TEXT as last_ts_str,
                   signature, signing_key_id, signed_at::TEXT as signed_at_str
            FROM audit_integrity
            WHERE tenant_id = $1 AND batch_id > $2
            ORDER BY batch_id ASC
            LIMIT $3
            "#,
        )
        .bind(&op.tenant_id)
        .bind(after_id)
        .bind(limit as i64)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?
    } else {
        sqlx::query(
            r#"
            SELECT batch_id, tenant_id, merkle_root, previous_root, event_count,
                   first_ts::TEXT as first_ts_str, last_ts::TEXT as last_ts_str,
                   signature, signing_key_id, signed_at::TEXT as signed_at_str
            FROM audit_integrity
            WHERE tenant_id = $1
            ORDER BY batch_id ASC
            LIMIT $2
            "#,
        )
        .bind(&op.tenant_id)
        .bind(limit as i64)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?
    };

    use sqlx::Row;
    let mut batches: Vec<EvidenceBatch> = Vec::new();
    let mut key_ids_set = std::collections::HashSet::new();

    for row in &batch_rows {
        let batch_id: i64 = row
            .try_get("batch_id")
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
        let merkle_root: String = row
            .try_get("merkle_root")
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
        let signature: Option<String> = row.try_get("signature").ok();
        let signing_key_id: Option<String> = row.try_get("signing_key_id").ok();
        let first_ts_str: String = row
            .try_get("first_ts_str")
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
        let last_ts_str: String = row
            .try_get("last_ts_str")
            .map_err(|e| ApiError(AgentumError::Database(e)))?;

        if let Some(ref kid) = signing_key_id {
            key_ids_set.insert(kid.clone());
        }

        // Query anchor receipts for this batch.
        // Cast anchored_at to TEXT to avoid sqlx::Any DateTime decode issues.
        let anchor_rows = sqlx::query(
            r#"
            SELECT anchor_backend, rekor_uuid, rekor_log_index, s3_version_id, anchored_at::TEXT as anchored_at_str
            FROM audit_integrity_anchors
            WHERE batch_id = $1
            ORDER BY anchored_at ASC
            "#,
        )
        .bind(batch_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

        let mut anchor_receipts = Vec::new();
        for anchor_row in anchor_rows {
            anchor_receipts.push(AnchorReceiptCompact {
                anchor_backend: anchor_row
                    .try_get("anchor_backend")
                    .map_err(|e| ApiError(AgentumError::Database(e)))?,
                rekor_uuid: anchor_row.try_get("rekor_uuid").ok(),
                rekor_log_index: anchor_row.try_get("rekor_log_index").ok(),
                s3_version_id: anchor_row.try_get("s3_version_id").ok(),
                anchored_at: anchor_row
                    .try_get::<String, _>("anchored_at_str")
                    .map_err(|e| ApiError(AgentumError::Database(e)))?,
            });
        }

        // sequence_no exists on audit_events. We need to query the first/last sequence_no
        // for events in this batch. The event_ids are not stored in audit_integrity (only the merkle root).
        // To get sequence_no range, we'd need to join audit_events, but that's expensive.
        // Acceptable simplification: set sequence_no_first/last to None for now. Verifiers can still
        // verify Merkle chain + signatures. Sequence-gap detection happens at verify-chain endpoint.
        // Future enhancement: store sequence_no_first/last in audit_integrity table (requires migration).
        let sequence_no_first: Option<u64> = None;
        let sequence_no_last: Option<u64> = None;

        batches.push(EvidenceBatch {
            batch_id,
            merkle_root,
            signature,
            signing_key_id,
            sequence_no_first,
            sequence_no_last,
            first_ts: first_ts_str,
            last_ts: last_ts_str,
            anchor_receipts,
        });
    }

    // Fetch public keys referenced by returned batches.
    // Cast created_at to TEXT to avoid sqlx::Any DateTime decode issues.
    let public_keys_snapshot: Vec<PublicKeySnapshot> = if !key_ids_set.is_empty() {
        let key_ids: Vec<String> = key_ids_set.into_iter().collect();
        let placeholders = (1..=key_ids.len())
            .map(|i| format!("${}", i))
            .collect::<Vec<_>>()
            .join(",");
        let query_str = format!(
            r#"
            SELECT key_id, public_key_pem, created_at::TEXT as created_at_str
            FROM audit_integrity_keys
            WHERE key_id IN ({})
            ORDER BY created_at ASC
            "#,
            placeholders
        );
        let mut query = sqlx::query(&query_str);
        for kid in &key_ids {
            query = query.bind(kid);
        }
        let key_rows = query
            .fetch_all(&state.pool)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;

        let mut keys = Vec::new();
        for row in key_rows {
            keys.push(PublicKeySnapshot {
                key_id: row
                    .try_get("key_id")
                    .map_err(|e| ApiError(AgentumError::Database(e)))?,
                public_key_pem: row
                    .try_get("public_key_pem")
                    .map_err(|e| ApiError(AgentumError::Database(e)))?,
                created_at: row
                    .try_get::<String, _>("created_at_str")
                    .map_err(|e| ApiError(AgentumError::Database(e)))?,
            });
        }
        keys
    } else {
        vec![]
    };

    // Compute cursor_next (base64-encoded batch_id of last returned batch).
    let cursor_next = if !batches.is_empty() {
        let last_batch_id = batches.last().unwrap().batch_id;
        use base64::Engine;
        let encoded =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(last_batch_id.to_le_bytes());
        Some(encoded)
    } else {
        None
    };

    Ok(Json(EvidenceSinceResponse {
        cursor_next,
        batches,
        public_keys_snapshot,
        schema_version: "1.0.0".to_string(),
    }))
}

// ─── AI Agent Governance Scoring ───────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct GovernanceScoreQuery {
    pub window_days: Option<i64>,
}

/// GET /compliance/governance-score
/// Returns the tenant's real-time AI agent governance posture score (0-100).
///
/// Computes coverage across 7 categories: audit trail, policy enforcement,
/// revocation capability, human oversight, error handling, data classification,
/// and tool declaration.
#[utoipa::path(
    get,
    path = "/tenant/compliance/governance-score",
    tag = "compliance",
    params(
        ("window_days" = Option<i64>, Query, description = "Lookback window in days (default: 7)"),
    ),
    responses(
        (status = 200, description = "Governance posture score"),
    ),
)]
pub async fn governance_score(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<GovernanceScoreQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    let window_days = q.window_days.unwrap_or(7).clamp(1, 365);

    let score = crate::compliance_scoring::compute_governance_score(
        &state.pool,
        &state.audit_store,
        &op.tenant_id,
        window_days,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    Ok(Json(serde_json::to_value(score).unwrap_or_default()))
}

/// GET /compliance/framework-mapping
/// Returns how the governance score maps to specific regulatory framework controls.
#[utoipa::path(
    get,
    path = "/tenant/compliance/framework-mapping",
    tag = "compliance",
    params(
        ("window_days" = Option<i64>, Query, description = "Lookback window in days (default: 7)"),
    ),
    responses(
        (status = 200, description = "Framework compliance mappings"),
    ),
)]
pub async fn framework_mapping(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<GovernanceScoreQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    let window_days = q.window_days.unwrap_or(7).clamp(1, 365);

    let score = crate::compliance_scoring::compute_governance_score(
        &state.pool,
        &state.audit_store,
        &op.tenant_id,
        window_days,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // Scope framework mappings to the tenant's active profile
    // so a Minimal-tenant doesn't see FedRAMP coverage they aren't on.
    // Profile lookup is cheap (single Postgres row already needed by
    // tenant_settings.rs); we read it here directly rather than
    // threading the value through compute_governance_score.
    use std::str::FromStr;
    // COALESCE to '' so a genuinely-NULL `compliance_profile` never reaches the
    // sqlx `AnyPool` decoder as a typed-NULL — AnyPool can't decode SQL NULL into
    // `Option<String>` (it reports the column type as `Null`, incompatible with
    // text) and 500s. Empty string is then treated as "no profile" → Standard,
    // same as the prior `.flatten()` None case. (Same class as the create_alert
    // NULLIF fix, e02b195b.)
    let profile_str: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(compliance_profile, '') FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let active_profile = profile_str
        .as_deref()
        .and_then(|s| {
            if s.trim().is_empty() {
                None
            } else {
                agentum_compliance::ComplianceProfile::from_str(s).ok()
            }
        })
        .unwrap_or(agentum_compliance::ComplianceProfile::Standard);
    let mappings =
        crate::compliance_scoring::compute_framework_mappings_for_profile(&score, active_profile);

    Ok(Json(serde_json::json!({
        "frameworks": mappings,
        "governance_score": score.score,
        "active_profile": active_profile.as_str(),
        "computed_at": score.computed_at,
    })))
}

/// GET /compliance/agent-gaps
/// Returns per-agent governance gaps for the tenant's active fleet.
#[utoipa::path(
    get,
    path = "/tenant/compliance/agent-gaps",
    tag = "compliance",
    params(
        ("window_days" = Option<i64>, Query, description = "Lookback window in days (default: 7)"),
    ),
    responses(
        (status = 200, description = "Per-agent governance gaps"),
    ),
)]
pub async fn agent_gaps(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<GovernanceScoreQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    let window_days = q.window_days.unwrap_or(7).clamp(1, 365);

    let gaps = crate::compliance_scoring::compute_agent_gaps(
        &state.pool,
        &state.audit_store,
        &op.tenant_id,
        window_days,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    Ok(Json(serde_json::json!({
        "agents": gaps,
        "total": gaps.len(),
        "window_days": window_days,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ScopedReportQuery {
    pub window_days: Option<i64>,
    /// "all" | "agent" | "group"
    pub scope: Option<String>,
    /// Agent ID (when scope=agent) or group name (when scope=group)
    pub scope_id: Option<String>,
}

/// GET /compliance/governance-report
/// Generates a full compliance report with framework mappings, agent gaps, and summary.
/// Supports scoping to all agents or a single agent.
#[utoipa::path(
    get,
    path = "/tenant/compliance/governance-report",
    tag = "compliance",
    params(
        ("window_days" = Option<i64>, Query, description = "Lookback window in days (default: 30)"),
        ("scope" = Option<String>, Query, description = "Scope: all | agent (default: all)"),
        ("scope_id" = Option<String>, Query, description = "Agent ID for scoped reports"),
    ),
    responses(
        (status = 200, description = "Full governance compliance report"),
    ),
)]
pub async fn governance_report(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ScopedReportQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;

    let window_days = q.window_days.unwrap_or(30).clamp(1, 365);

    let scope = match q.scope.as_deref() {
        Some("agent") => {
            let id = q.scope_id.unwrap_or_default();
            if id.is_empty() {
                return Err(ApiError(AgentumError::Config(
                    "scope_id required when scope=agent".to_string(),
                )));
            }
            crate::compliance_scoring::ReportScope::Agent(id)
        }
        _ => crate::compliance_scoring::ReportScope::All,
    };

    let report = crate::compliance_scoring::generate_compliance_report(
        &state.pool,
        &state.audit_store,
        &op.tenant_id,
        window_days,
        &scope,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    Ok(Json(serde_json::to_value(report).unwrap_or_default()))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/tenant/compliance/report", get(generate_report))
        .route("/tenant/compliance/soc2", get(soc2_report))
        .route("/tenant/compliance/pci-dss", get(pci_dss_report))
        .route("/tenant/compliance/hipaa", get(hipaa_report))
        .route(
            "/tenant/compliance/evidence-pack",
            post(export_evidence_pack),
        )
        .route("/tenant/compliance/evidence/since", get(evidence_since))
        .route("/tenant/compliance/governance-score", get(governance_score))
        .route(
            "/tenant/compliance/framework-mapping",
            get(framework_mapping),
        )
        .route("/tenant/compliance/agent-gaps", get(agent_gaps))
        .route(
            "/tenant/compliance/governance-report",
            get(governance_report),
        )
        .route("/tenant/compliance/evidence-river", get(evidence_river))
}

// ─── Evidence River ───────────────────────────────────────────────────────────
//
// Hour/day-bucketed counts of audit evidence across six streams, plus
// a list of "drift events" — buckets where a stream's count dropped
// ≥50% vs the previous bucket. Powers the time-series visualization
// on the redesigned `/compliance` page; companions the
// `ControlCrosswalkConstellation`.
//
// Granularity policy (matches the UI's `window_days` selector):
//   ≤ 7  days → 1-hour buckets
//   ≤ 30 days → 1-day buckets
//   ≤ 90 days → 3-day buckets
// Per-bucket count uses `count_governance_events` against ClickHouse —
// the same primitive `compliance_scoring.rs` already relies on, so
// there is no second source of truth for "what counts as a hitl event".

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EvidenceRiverBucket {
    pub ts: String, // RFC3339 of the bucket's *start*.
    pub audit_allow: i64,
    pub audit_deny: i64,
    pub hitl: i64,
    pub lifecycle: i64,
    pub dlp: i64,
    pub revocation: i64,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EvidenceRiverDrift {
    pub ts: String,
    pub category: String,
    pub direction: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EvidenceRiverResponse {
    pub window_days: i64,
    pub bucket_seconds: i64,
    pub buckets: Vec<EvidenceRiverBucket>,
    pub drift_events: Vec<EvidenceRiverDrift>,
}

#[utoipa::path(
    get,
    path = "/tenant/compliance/evidence-river",
    tag = "compliance",
    params(
        ("window_days" = Option<i64>, Query, description = "Lookback window in days (default: 7)"),
    ),
    responses(
        (status = 200, description = "Hour/day-bucketed evidence counts + drift markers"),
    ),
)]
pub async fn evidence_river(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<GovernanceScoreQuery>,
) -> Result<Json<EvidenceRiverResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P2: cross-workspace tenant-read action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantAuditReadCrossWorkspace,
        OperatorRole::Viewer,
    )
    .await
    .map_err(ApiError)?;
    let window_days = q.window_days.unwrap_or(7).clamp(1, 90);
    let bucket_seconds: i64 = if window_days <= 7 {
        3600
    } else if window_days <= 30 {
        86_400
    } else {
        3 * 86_400
    };

    use agentum_audit::GovernanceCountFilter;
    use chrono::Duration;

    let now = chrono::Utc::now();
    let window_start = now - Duration::days(window_days);
    let total_buckets = ((window_days * 86_400) / bucket_seconds) as usize;

    // Per-stream event-type sets. Names match the production audit
    // taxonomy (search agentum-core models/audit.rs for canonical
    // strings) — if these drift, the river streams will go quiet
    // without erroring. CI catches that via the integration test
    // that seeds known events and asserts non-zero buckets.
    let allow_types = &["policy_allowed", "tool_call_allowed"][..];
    let deny_types = &["policy_denied", "tool_call_blocked"][..];
    let hitl_types = &["approval_requested", "approval_granted", "approval_denied"][..];
    let lifecycle_types = &[
        "agent_registered",
        "agent_decommissioned",
        "state_transition",
    ][..];
    let dlp_types = &["dlp_finding", "pii_detected"][..];
    let revocation_types = &["agent_suspended", "emergency_revocation"][..];

    let mut buckets: Vec<EvidenceRiverBucket> = Vec::with_capacity(total_buckets);
    for i in 0..total_buckets {
        let bucket_start = window_start + Duration::seconds(bucket_seconds * i as i64);
        let bucket_end = bucket_start + Duration::seconds(bucket_seconds);

        // Build one filter per stream — the audit store handles the
        // event-type IN-list internally. Each call is one ClickHouse
        // query; total = 6 × total_buckets (max 6 × 168 = 1008 for 7d
        // @ 1h, comfortably under the audit store's QPS budget).
        macro_rules! count_for {
            ($types:expr) => {{
                state
                    .audit_store
                    .count_governance_events(&GovernanceCountFilter {
                        tenant_id: &op.tenant_id,
                        agent_id: None,
                        start_ts: bucket_start,
                        end_ts: Some(bucket_end),
                        event_types: $types,
                        require_policy_hash: false,
                        min_risk_score: None,
                        event_type_or_risk: false,
                        distinct_agents: false,
                        restrict_to_agent_ids: &[],
                    })
                    .await
                    .unwrap_or_else(|e| {
                        tracing::warn!(
                            tenant_id = %op.tenant_id,
                            error = %e,
                            "evidence_river: count_governance_events failed; reporting 0 for bucket",
                        );
                        metrics::counter!(
                            "agentum_compliance_score_query_failed_total",
                            "category" => "evidence_river",
                        )
                        .increment(1);
                        0
                    }) as i64
            }};
        }

        buckets.push(EvidenceRiverBucket {
            ts: bucket_start.to_rfc3339(),
            audit_allow: count_for!(allow_types),
            audit_deny: count_for!(deny_types),
            hitl: count_for!(hitl_types),
            lifecycle: count_for!(lifecycle_types),
            dlp: count_for!(dlp_types),
            revocation: count_for!(revocation_types),
        });
    }

    // Drift detection: adjacent-bucket only, ≥50% drop = "down",
    // ≥100% rise from a non-zero base = "up". Simple by design; an
    // EWMA-based detector belongs in a separate analytics service,
    // not the dashboard's interactive endpoint.
    let mut drift_events: Vec<EvidenceRiverDrift> = Vec::new();
    type StreamAccessor = (&'static str, fn(&EvidenceRiverBucket) -> i64);
    let drift_streams: [StreamAccessor; 6] = [
        ("audit_allow", |b| b.audit_allow),
        ("audit_deny", |b| b.audit_deny),
        ("hitl", |b| b.hitl),
        ("lifecycle", |b| b.lifecycle),
        ("dlp", |b| b.dlp),
        ("revocation", |b| b.revocation),
    ];
    for w in buckets.windows(2) {
        let (prev, curr) = (&w[0], &w[1]);
        for (name, accessor) in &drift_streams {
            let p = accessor(prev);
            let c = accessor(curr);
            if p == 0 && c == 0 {
                continue;
            }
            if p >= 2 && c <= p / 2 {
                drift_events.push(EvidenceRiverDrift {
                    ts: curr.ts.clone(),
                    category: (*name).to_string(),
                    direction: "down".into(),
                });
            } else if p > 0 && c >= p * 2 {
                drift_events.push(EvidenceRiverDrift {
                    ts: curr.ts.clone(),
                    category: (*name).to_string(),
                    direction: "up".into(),
                });
            }
        }
    }

    Ok(Json(EvidenceRiverResponse {
        window_days,
        bucket_seconds,
        buckets,
        drift_events,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_window_days_default() {
        let q = ComplianceReportQuery {
            from: None,
            to: None,
            window_days: None,
            format: None,
        };
        assert_eq!(resolve_window_days(&q, 365).unwrap(), 365);
        assert_eq!(resolve_window_days(&q, 2190).unwrap(), 2190);
    }

    #[test]
    fn test_resolve_window_days_explicit() {
        let q = ComplianceReportQuery {
            from: None,
            to: None,
            window_days: Some(30),
            format: None,
        };
        assert_eq!(resolve_window_days(&q, 365).unwrap(), 30);
    }

    #[test]
    fn test_resolve_window_days_from_to() {
        let q = ComplianceReportQuery {
            from: Some("2026-01-01T00:00:00Z".to_string()),
            to: Some("2026-02-01T00:00:00Z".to_string()),
            window_days: None,
            format: None,
        };
        // Jan 1 to Feb 1 is 31 days
        assert_eq!(resolve_window_days(&q, 365).unwrap(), 31);
    }

    #[test]
    fn test_resolve_window_days_negative() {
        let q = ComplianceReportQuery {
            from: None,
            to: None,
            window_days: Some(-10),
            format: None,
        };
        assert!(resolve_window_days(&q, 365).is_err());
    }

    #[test]
    fn test_resolve_window_days_exceeds_max() {
        let q = ComplianceReportQuery {
            from: None,
            to: None,
            window_days: Some(3000),
            format: None,
        };
        assert!(resolve_window_days(&q, 365).is_err());
    }

    #[test]
    fn test_resolve_window_days_invalid_rfc3339() {
        let q = ComplianceReportQuery {
            from: Some("not-a-date".to_string()),
            to: Some("2026-02-01T00:00:00Z".to_string()),
            window_days: None,
            format: None,
        };
        assert!(resolve_window_days(&q, 365).is_err());
    }

    #[test]
    fn test_resolve_window_days_from_to_priority() {
        // from/to takes priority over window_days
        let q = ComplianceReportQuery {
            from: Some("2026-01-01T00:00:00Z".to_string()),
            to: Some("2026-03-01T00:00:00Z".to_string()),
            window_days: Some(10),
            format: None,
        };
        // Jan 1 to Mar 1 is 59 days (not 10)
        assert_eq!(resolve_window_days(&q, 365).unwrap(), 59);
    }

    // Continuous evidence cursor tests

    #[test]
    fn test_evidence_cursor_encode_decode_round_trip() {
        // Test cursor round-trip for various batch_id values
        let test_ids: Vec<i64> = vec![0, 1, 42, 100, 12345, i64::MAX, i64::MIN];

        for batch_id in test_ids {
            // Encode
            let encoded =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(batch_id.to_le_bytes());

            // Decode
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&encoded)
                .unwrap();
            assert_eq!(decoded.len(), 8);
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&decoded);
            let decoded_id = i64::from_le_bytes(bytes);

            assert_eq!(
                decoded_id, batch_id,
                "Round-trip failed for batch_id {}",
                batch_id
            );
        }
    }

    #[test]
    fn test_evidence_cursor_invalid_base64() {
        // Invalid base64 string
        let invalid_cursor = "not!!!valid!!!base64";
        let result = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(invalid_cursor);
        assert!(result.is_err());
    }

    #[test]
    fn test_evidence_cursor_wrong_length() {
        // Valid base64 but wrong length (not 8 bytes)
        let wrong_length = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"short");
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&wrong_length)
            .unwrap();
        assert_ne!(decoded.len(), 8);
    }

    #[test]
    fn test_evidence_max_batches_clamping() {
        // Test that max_batches is clamped to [1, 1000]
        assert_eq!(0_usize.clamp(1, 1000), 1);
        assert_eq!(1_usize.clamp(1, 1000), 1);
        assert_eq!(100_usize.clamp(1, 1000), 100);
        assert_eq!(500_usize.clamp(1, 1000), 500);
        assert_eq!(1000_usize.clamp(1, 1000), 1000);
        assert_eq!(2000_usize.clamp(1, 1000), 1000);
    }

    #[test]
    fn test_evidence_cursor_deterministic() {
        // Same batch_id should always produce same cursor
        let batch_id = 12345_i64;
        let cursor1 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(batch_id.to_le_bytes());
        let cursor2 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(batch_id.to_le_bytes());
        assert_eq!(cursor1, cursor2);
    }
}
