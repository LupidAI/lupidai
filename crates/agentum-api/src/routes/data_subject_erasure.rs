//! Data-subject erasure.
//!
//! Backs GDPR Article 17 ("right to erasure") by letting an Admin schedule
//! a redact-rewrite against the subject's audit_events rows. The redact
//! runs after a configurable grace window (default 30 days) so mistaken
//! requests can be cancelled.
//!
//! # Endpoints
//! * `POST   /api/v1/data-subjects/erase`                 — Admin; schedule an erasure.
//! * `POST   /api/v1/data-subjects/erasures/:id/cancel`   — Admin; rescind a pending erasure.
//! * `GET    /api/v1/data-subjects/erasures`              — Admin; list recent erasures for the tenant.
//! * `GET    /api/v1/data-subjects/erasures/:id`          — Admin; fetch one erasure row.
//!
//! # Privacy surface
//! The plaintext `subject_id` is **never** persisted. At request time we
//! compute the per-tenant HMAC, snapshot the matching `event_ids`, and
//! store only `(subject_hmac, event_ids)` on the `erasure_log` row. The
//! API response to the caller includes the plaintext as an
//! acknowledgement, but on-disk state is HMAC-only.
//!
//! # Why an event_id snapshot at request time?
//! The sweeper doesn't know the plaintext subject_id at grace expiration.
//! Recomputing the candidate list later would require re-storing the
//! plaintext or the salt-paired value, defeating the HMAC-only guarantee.
//! Snapshotting is deterministic and bounded: events landing after
//! request time are NOT covered by this erasure (the caller is expected
//! to submit a second request if the subject becomes active again before
//! the sweep runs).
//!
//! # Deviations from plan
//! * URL shape: plan said `POST /data-subjects/:id/erase`; body-only
//!   variant matches the DSAR pattern (data_subjects.rs) — URL-encoding
//!   an email `:id` is awkward and redundant with the body field.
//! * Plan mentioned a `POST /data-subjects/:id/erase/cancel`; implemented
//!   as `POST /data-subjects/erasures/:id/cancel` (operates on the
//!   erasure_log row id, not the subject id — the same subject can have
//!   multiple concurrent pending erasures on different tenants).
//! * Plan said to "destroy the subject's per-subject key"; per-subject
//!   keys are not implemented in this codebase (pipeline.rs:87 still
//!   falls back Encrypt→Redact, no per-event ciphertext exists).
//!   Implemented the plan's fallback path — destructive redact-rewrite —
//!   which matches the plan's second bullet for per-tenant-key tenants.
//!   See `docs/compliance/erasure-legal-basis.md` for the tradeoff.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
};
use agentum_audit::{erasure_grace_until, hmac_mask, TenantKeyProvider, DEFAULT_GRACE_PERIOD};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};

const AUDIT_EVENT_LIMIT: u32 = 100_000;
const MAX_GRACE_SECONDS: i64 = 60 * 60 * 24 * 365; // 1 year hard cap
const MIN_GRACE_SECONDS: i64 = 60; // prevent instant-sweep abuse
const DEFAULT_LIST_LIMIT: u32 = 100;
const MAX_LIST_LIMIT: u32 = 500;

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubjectType {
    User,
    Agent,
}

impl SubjectType {
    fn as_str(&self) -> &'static str {
        match self {
            SubjectType::User => "user",
            SubjectType::Agent => "agent",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EraseRequest {
    pub subject_type: SubjectType,
    pub subject_id: String,
    /// SuperAdmin can target any tenant; Admins are forced to their own.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Grace window in seconds. Defaults to 30 days; clamped to
    /// `[60s, 1y]` to prevent instant-sweep or effectively-never configs.
    #[serde(default)]
    pub grace_period_seconds: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct EraseResponse {
    pub erasure_id: String,
    pub subject_type: &'static str,
    pub subject_hmac: String,
    pub tenant_id: String,
    pub event_count: usize,
    pub status: &'static str,
    pub requested_at: String,
    pub grace_until: String,
    pub grace_period_seconds: i64,
}

#[derive(Debug, Serialize)]
pub struct ErasureRow {
    pub id: String,
    pub tenant_id: String,
    pub subject_type: String,
    pub subject_hmac: String,
    pub event_count: i32,
    pub status: String,
    pub requested_by: String,
    pub requested_at: String,
    pub grace_until: String,
    pub erased_at: Option<String>,
    pub cancelled_at: Option<String>,
}

fn resolve_target_tenant(
    op: &OperatorIdentity,
    requested: Option<&str>,
) -> Result<String, ApiError> {
    let requested = requested
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(tid) = requested {
        // SuperAdmin-only by design (platform WRITE — this helper is only used
        // by `schedule_erasure`); Support/Auditor (Viewer) excluded. NOT
        // widened by RBAC-03b (which only widens reads).
        if op.role.is_super_admin() || tid == op.tenant_id {
            return Ok(tid);
        }
        return Err(ApiError(AgentumError::PermissionDenied(
            "cross-tenant data-subject erasure requires SuperAdmin".into(),
        )));
    }
    Ok(op.tenant_id.clone())
}

fn normalise_grace(requested: Option<i64>) -> i64 {
    let raw = requested.unwrap_or(DEFAULT_GRACE_PERIOD.num_seconds());
    raw.clamp(MIN_GRACE_SECONDS, MAX_GRACE_SECONDS)
}

/// Credential gate for the erasure READS (list / get): tenant Admin, never
/// an agent-scoped key (erasure rows name data subjects tenant-wide).
fn authorize_erasure_read(op: &OperatorIdentity) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Admin)?;
    reject_scoped_key(op)?;
    Ok(())
}

/// Credential gate for the erasure MUTATIONS (schedule / cancel): the read
/// gate plus no read-only key.
fn authorize_erasure_mutation(op: &OperatorIdentity) -> Result<(), ApiError> {
    authorize_erasure_read(op)?;
    reject_read_only_for_mutation(op)?;
    Ok(())
}

/// `POST /data-subjects/erase` — schedule a GDPR Art 17 erasure.
pub async fn schedule_erasure(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<EraseRequest>,
) -> Result<Json<EraseResponse>, ApiError> {
    authorize_erasure_mutation(&op)?;

    let subject_id = body.subject_id.trim().to_string();
    if subject_id.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "subject_id is required".into(),
        )));
    }
    let tenant_id = resolve_target_tenant(&op, body.tenant_id.as_deref())?;

    let keys = state
        .tenant_audit_keys
        .keys_for(&tenant_id)
        .await
        .map_err(ApiError)?;
    let subject_hmac = hmac_mask(&keys.hmac_salt, &subject_id);

    // Snapshot the events to erase. Same OR-match shape as DSAR export.
    let events = match body.subject_type {
        SubjectType::User => {
            let candidates = vec![subject_id.clone(), subject_hmac.clone()];
            state
                .audit_store
                .query_for_subject(&tenant_id, &candidates, AUDIT_EVENT_LIMIT)
                .await
                .map_err(ApiError)?
        }
        SubjectType::Agent => state
            .audit_store
            .query(
                Some(&tenant_id),
                Some(&subject_id),
                None,
                &[], // erasure does not filter on event_types.
                None,
                None,
                None,
                None,
                None,
                None, // erasure does not filter on tool.
                &[],
                None, // erasure is tenant-wide; no narrowing.
                None,
                // V01a — erasure does not narrow by dimension.
                &std::collections::HashMap::new(),
                AUDIT_EVENT_LIMIT,
                0,
                // erasure completeness — cross-tenant SuperAdmin
                // events touching this agent must also be erased.
                true,
                // LOG-R1c — this call site does not filter on facet columns.
                None,
                None,
                // SUC-UI-1a — erasure does not filter on pivot columns.
                None,
                None,
                None,
                None,
            )
            .await
            .map_err(ApiError)?,
    };

    let event_ids: Vec<String> = events.iter().map(|e| e.event_id.to_string()).collect();
    let event_count = event_ids.len() as i32;
    let event_ids_json = serde_json::to_string(&event_ids).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "failed to serialise event_ids: {e}"
        )))
    })?;

    // W4 B1-3 — Snapshot each covered event's ORIGINAL leaf hash NOW, at
    // request time, while the events are still un-redacted (the sweeper won't
    // run until the grace window ends). This is the race guard: the hashes are
    // captured before any `[ERASED]` rewrite, from the same `events` vector we
    // already fetched for the event_id snapshot — no second query, no window
    // in which a concurrent sweep could redact the row first.
    //
    // BTreeMap keeps the map sorted by event_id so both the stored JSON and the
    // signed canonical bytes are deterministic.
    let event_hashes: std::collections::BTreeMap<String, String> = events
        .iter()
        .map(|e| (e.event_id.to_string(), agentum_audit::event_hash_hex(e)))
        .collect();
    let event_hashes_json = serde_json::to_string(&event_hashes).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "failed to serialise event_hashes: {e}"
        )))
    })?;

    // W4 M2 — Before signing the ledger row, confirm the events being erased
    // come from `audit_integrity` batches that CURRENTLY verify against their
    // signed merkle root. Otherwise a batch tampered BEFORE this request would
    // have its tampered hash snapshotted as the "original" leaf, and a later
    // `/audit/verify` would accept the tampered value as approved.
    //
    // Fail-CLOSED: a verify ERROR (DB/store failure, not just a mismatch) bubbles
    // up as `Err` here and refuses the erasure — we never silently snapshot.
    // The complementary control is the `TODO(W4)` two-person SoD gate below.
    match crate::routes::audit::verify_batches_covering_events(&state, &tenant_id, &events).await? {
        crate::routes::audit::CoveringBatchCheck::Clean => {}
        crate::routes::audit::CoveringBatchCheck::Tampered { batch_id, reason } => {
            // Emit an audit event recording the refusal, then refuse (409). Do
            // NOT stage the ledger row.
            state
                .recorder
                .emit(AuditEvent {
                    event_id: uuid::Uuid::new_v4(),
                    event_type: AuditEventType::DataSubjectErasureRequested,
                    ts: Utc::now(),
                    tenant_id: tenant_id.clone(),
                    agent_id: String::new(),
                    session_id: String::new(),
                    actor: op.actor(),
                    tool: "schedule_erasure".to_string(),
                    resource: format!(
                        "data-subject://{}/{}",
                        body.subject_type.as_str(),
                        subject_hmac
                    ),
                    outcome: "refused".to_string(),
                    rule_id: None,
                    risk_score: 1.0,
                    detail: json!({
                        "reason": "cannot erase from a batch that fails integrity verification — investigate tampering first",
                        "subject_type": body.subject_type.as_str(),
                        "subject_hmac": subject_hmac,
                        "tampered_batch_id": batch_id,
                        "detail": reason,
                    }),
                    user_id: Some(op.email.clone()),
                    user_email: Some(op.email.clone()),
                    resource_id: Some(tenant_id.clone()),
                    ..AuditEvent::default()
                })
                .await;
            return Err(ApiError(AgentumError::Conflict(format!(
                "cannot erase from a batch that fails integrity verification — \
                 investigate tampering first (batch {batch_id}: {reason})"
            ))));
        }
    }

    let erasure_id = uuid::Uuid::new_v4().to_string();
    let requested_at = Utc::now();
    let grace_period_seconds = normalise_grace(body.grace_period_seconds);
    let grace_until_ts = erasure_grace_until(requested_at, grace_period_seconds);

    let requested_at_str = requested_at.to_rfc3339();
    let grace_until_str = grace_until_ts.to_rfc3339();

    // W4 B1-3 — Backlink to the tenant's prior erasure_log row's signature so
    // the ledger itself is a per-tenant chain (a deleted or reordered ledger
    // row breaks the next row's `prev_hash`). NULL on the tenant's first row.
    let prev_hash: Option<String> = sqlx::query_scalar(
        "SELECT signature FROM erasure_log \
         WHERE tenant_id = $1 AND signature IS NOT NULL \
         ORDER BY requested_at DESC LIMIT 1",
    )
    .bind(&tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .flatten();

    // W4 B1-3 — Sign the ledger row with the SAME Ed25519 signer/key as the
    // audit chain, over the row's canonical bytes (erasure_id, tenant,
    // subject, the sorted event_id->original_hash map, prev_hash, requested_at).
    // A verifier reconstructs these exact bytes and checks this signature +
    // chain BEFORE honouring any hash-substitution — a forged/unsigned row
    // cannot launder a tamper.
    // TODO(W4): route erasure request through the two-person gate — a signed-
    // by-the-requester ledger row is the Stage-1 bar (no SoD gate exists today).
    let canonical = agentum_audit::canonical_erasure_row_bytes(
        &erasure_id,
        &tenant_id,
        body.subject_type.as_str(),
        &subject_hmac,
        &event_hashes,
        prev_hash.as_deref(),
        requested_at,
    );
    let (signature, signing_key_id, signed_at) = state
        .integrity_signer
        .sign(&tenant_id, &canonical)
        .await
        .map_err(ApiError)?;
    let signed_at_str = signed_at.to_rfc3339();

    // Two-path insert for the nullable `prev_hash`: sqlx::Any has limited
    // support for binding Option<&str> into PG TEXT (mirrors the pattern in
    // `integrity.rs::append`).
    let insert_res = match prev_hash.as_deref() {
        Some(prev) => {
            sqlx::query(
                "INSERT INTO erasure_log \
                (id, tenant_id, subject_type, subject_hmac, event_ids, event_count, \
                 grace_period_seconds, requested_at, grace_until, requested_by, status, \
                 event_hashes, signature, signing_key_id, signed_at, prev_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, CAST($8 AS TIMESTAMPTZ), CAST($9 AS TIMESTAMPTZ), \
                     $10, 'pending', $11, $12, $13, $14, $15)",
            )
            .bind(&erasure_id)
            .bind(&tenant_id)
            .bind(body.subject_type.as_str())
            .bind(&subject_hmac)
            .bind(&event_ids_json)
            .bind(event_count)
            .bind(grace_period_seconds as i32)
            .bind(&requested_at_str)
            .bind(&grace_until_str)
            .bind(&op.email)
            .bind(&event_hashes_json)
            .bind(&signature)
            .bind(&signing_key_id)
            .bind(&signed_at_str)
            .bind(prev)
            .execute(&state.pool)
            .await
        }
        None => {
            sqlx::query(
                "INSERT INTO erasure_log \
                (id, tenant_id, subject_type, subject_hmac, event_ids, event_count, \
                 grace_period_seconds, requested_at, grace_until, requested_by, status, \
                 event_hashes, signature, signing_key_id, signed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, CAST($8 AS TIMESTAMPTZ), CAST($9 AS TIMESTAMPTZ), \
                     $10, 'pending', $11, $12, $13, $14)",
            )
            .bind(&erasure_id)
            .bind(&tenant_id)
            .bind(body.subject_type.as_str())
            .bind(&subject_hmac)
            .bind(&event_ids_json)
            .bind(event_count)
            .bind(grace_period_seconds as i32)
            .bind(&requested_at_str)
            .bind(&grace_until_str)
            .bind(&op.email)
            .bind(&event_hashes_json)
            .bind(&signature)
            .bind(&signing_key_id)
            .bind(&signed_at_str)
            .execute(&state.pool)
            .await
        }
    };
    insert_res.map_err(AgentumError::Database)?;

    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::DataSubjectErasureRequested,
            ts: requested_at,
            tenant_id: tenant_id.clone(),
            // Deliberately NOT populating `agent_id` with the subject
            // id for agent subjects: this meta-event fires *after* the
            // event_id snapshot is taken, so if we leaked the plaintext
            // agent_id here it would survive the sweep and become a
            // post-erasure side-channel. The subject_hmac in `resource`
            // + detail is the only identifier that should appear on
            // this row.
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "schedule_erasure".to_string(),
            resource: format!(
                "data-subject://{}/{}",
                body.subject_type.as_str(),
                subject_hmac
            ),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.5,
            detail: json!({
                "erasure_id": erasure_id,
                "subject_type": body.subject_type.as_str(),
                "subject_hmac": subject_hmac,
                "event_count": event_count,
                "grace_until": grace_until_str,
                "grace_period_seconds": grace_period_seconds,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(tenant_id.clone()),
            ..AuditEvent::default()
        })
        .await;

    Ok(Json(EraseResponse {
        erasure_id,
        subject_type: body.subject_type.as_str(),
        subject_hmac,
        tenant_id,
        event_count: event_ids.len(),
        status: "pending",
        requested_at: requested_at_str,
        grace_until: grace_until_str,
        grace_period_seconds,
    }))
}

/// `POST /data-subjects/erasures/:id/cancel` — rescind a pending erasure.
pub async fn cancel_erasure(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_erasure_mutation(&op)?;

    let id = id.trim().to_string();
    if id.is_empty() {
        return Err(ApiError(AgentumError::Config("erasure id required".into())));
    }

    // Load first so we can tenant-scope the cancel. Existence-hide
    // cross-tenant rows as 404 — matches admin_keys precedent.
    let row_opt = sqlx::query("SELECT tenant_id, status FROM erasure_log WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let row = match row_opt {
        Some(r) => r,
        None => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "erasure not found: {id}"
            ))));
        }
    };

    let row_tenant: String = row
        .try_get("tenant_id")
        .map_err(|e| AgentumError::AuditQuery(format!("tenant_id: {e}")))?;
    let status: String = row
        .try_get("status")
        .map_err(|e| AgentumError::AuditQuery(format!("status: {e}")))?;

    // SuperAdmin-only by design (platform WRITE — erasure cancel); Support/
    // Auditor (Viewer) excluded. NOT widened by RBAC-03b (reads only).
    if !op.role.is_super_admin() && row_tenant != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "erasure not found: {id}"
        ))));
    }

    if status != "pending" {
        return Err(ApiError(AgentumError::Config(format!(
            "erasure is not pending: status={status}"
        ))));
    }

    let cancelled_at = Utc::now().to_rfc3339();
    // Atomic status transition — rejects concurrent sweeper finalisation.
    // event_ids is cleared on cancel so a stale snapshot doesn't linger.
    let affected = sqlx::query(
        "UPDATE erasure_log \
         SET status = 'cancelled', \
             cancelled_at = CAST($2 AS TIMESTAMPTZ), \
             event_ids = '[]' \
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(&id)
    .bind(&cancelled_at)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError(AgentumError::Config(
            "erasure is no longer pending — sweeper ran first".into(),
        )));
    }

    Ok(Json(json!({
        "id": id,
        "status": "cancelled",
        "cancelled_at": cancelled_at,
    })))
}

/// `GET /data-subjects/erasures` — list recent erasures.
pub async fn list_erasures(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    axum::extract::Query(params): axum::extract::Query<ListErasuresParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_erasure_read(&op)?;

    // RBAC-03b read widen: platform operators may list erasures cross-tenant.
    let tenant_id = if op.can_read_all_tenants() {
        params.tenant_id.unwrap_or_else(|| op.tenant_id.clone())
    } else {
        op.tenant_id.clone()
    };
    let limit = params
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .min(MAX_LIST_LIMIT);

    let rows = fetch_rows_for_tenant(&state, &tenant_id, Some(limit as i64)).await?;

    Ok(Json(json!({
        "erasures": rows,
        "count": rows.len(),
    })))
}

/// `GET /data-subjects/erasures/:id` — fetch one erasure row.
pub async fn get_erasure(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Result<Json<ErasureRow>, ApiError> {
    authorize_erasure_read(&op)?;

    let row_opt = fetch_row(&state, &id).await?;
    let row = match row_opt {
        Some(r) => r,
        None => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "erasure not found: {id}"
            ))));
        }
    };

    // RBAC-03b read widen: platform operators may read any tenant's erasure row.
    if !op.can_read_all_tenants() && row.tenant_id != op.tenant_id {
        // Existence-hide.
        return Err(ApiError(AgentumError::NotFound(format!(
            "erasure not found: {id}"
        ))));
    }

    Ok(Json(row))
}

#[derive(Debug, Deserialize)]
pub struct ListErasuresParams {
    pub tenant_id: Option<String>,
    pub limit: Option<u32>,
}

async fn fetch_rows_for_tenant(
    state: &Arc<AppState>,
    tenant_id: &str,
    limit: Option<i64>,
) -> Result<Vec<ErasureRow>, ApiError> {
    let limit = limit.unwrap_or(DEFAULT_LIST_LIMIT as i64);
    let sql = "SELECT id, tenant_id, subject_type, subject_hmac, event_count, status, \
                      requested_by, CAST(requested_at AS TEXT) AS requested_at, \
                      CAST(grace_until AS TEXT) AS grace_until, \
                      CAST(erased_at AS TEXT) AS erased_at, \
                      CAST(cancelled_at AS TEXT) AS cancelled_at \
               FROM erasure_log WHERE tenant_id = $1 \
               ORDER BY requested_at DESC LIMIT $2";
    let rows = sqlx::query(sql)
        .bind(tenant_id)
        .bind(limit)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    Ok(rows.into_iter().map(map_row).collect())
}

async fn fetch_row(state: &Arc<AppState>, id: &str) -> Result<Option<ErasureRow>, ApiError> {
    let sql = "SELECT id, tenant_id, subject_type, subject_hmac, event_count, status, \
                      requested_by, CAST(requested_at AS TEXT) AS requested_at, \
                      CAST(grace_until AS TEXT) AS grace_until, \
                      CAST(erased_at AS TEXT) AS erased_at, \
                      CAST(cancelled_at AS TEXT) AS cancelled_at \
               FROM erasure_log WHERE id = $1";
    let row = sqlx::query(sql)
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    Ok(row.map(map_row))
}

fn map_row(r: sqlx::any::AnyRow) -> ErasureRow {
    ErasureRow {
        id: r.try_get("id").unwrap_or_default(),
        tenant_id: r.try_get("tenant_id").unwrap_or_default(),
        subject_type: r.try_get("subject_type").unwrap_or_default(),
        subject_hmac: r.try_get("subject_hmac").unwrap_or_default(),
        event_count: r.try_get("event_count").unwrap_or(0),
        status: r.try_get("status").unwrap_or_default(),
        requested_by: r.try_get("requested_by").unwrap_or_default(),
        requested_at: r.try_get("requested_at").unwrap_or_default(),
        grace_until: r.try_get("grace_until").unwrap_or_default(),
        erased_at: r
            .try_get::<String, _>("erased_at")
            .ok()
            .filter(|s| !s.is_empty()),
        cancelled_at: r
            .try_get::<String, _>("cancelled_at")
            .ok()
            .filter(|s| !s.is_empty()),
    }
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/data-subjects/erase", post(schedule_erasure))
        .route("/data-subjects/erasures/:id/cancel", post(cancel_erasure))
        .route("/data-subjects/erasures", get(list_erasures))
        .route("/data-subjects/erasures/:id", get(get_erasure))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_grace_is_30_days() {
        let secs = normalise_grace(None);
        assert_eq!(secs, 30 * 24 * 60 * 60);
    }

    #[test]
    fn grace_clamped_to_minimum() {
        assert_eq!(normalise_grace(Some(0)), MIN_GRACE_SECONDS);
        assert_eq!(normalise_grace(Some(-5)), MIN_GRACE_SECONDS);
    }

    #[test]
    fn grace_clamped_to_maximum() {
        assert_eq!(normalise_grace(Some(10_i64.pow(9))), MAX_GRACE_SECONDS);
    }

    #[test]
    fn grace_passthrough_within_bounds() {
        assert_eq!(normalise_grace(Some(3600)), 3600);
    }

    #[test]
    fn subject_type_wire_names() {
        assert_eq!(SubjectType::User.as_str(), "user");
        assert_eq!(SubjectType::Agent.as_str(), "agent");
    }

    fn admin(agent_scope: Option<&str>, scope_features: Option<Vec<String>>) -> OperatorIdentity {
        OperatorIdentity {
            email: "admin@example.test".into(),
            role: OperatorRole::Admin,
            platform_role: crate::middleware::PlatformRole::None,
            tenant_id: "tenant-a".into(),
            agent_scope: agent_scope.map(str::to_string),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features,
        }
    }

    fn read_only() -> Option<Vec<String>> {
        Some(vec!["read_only".into()])
    }

    #[test]
    fn erasure_mutation_rejects_agent_scoped_key() {
        // schedule_erasure + cancel_erasure
        let err = authorize_erasure_mutation(&admin(Some("agent-1"), None)).unwrap_err();
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "got {:?}",
            err.0
        );
    }

    #[test]
    fn erasure_mutation_rejects_read_only_key() {
        let err = authorize_erasure_mutation(&admin(None, read_only())).unwrap_err();
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "got {:?}",
            err.0
        );
    }

    #[test]
    fn erasure_read_rejects_agent_scoped_key() {
        // get_erasure + list_erasures
        assert!(authorize_erasure_read(&admin(Some("agent-1"), None)).is_err());
    }

    #[test]
    fn erasure_gates_allow_tenant_admin() {
        assert!(authorize_erasure_mutation(&admin(None, None)).is_ok());
        assert!(authorize_erasure_read(&admin(None, None)).is_ok());
        // A read-only key can still read erasure status.
        assert!(authorize_erasure_read(&admin(None, read_only())).is_ok());
    }
}
