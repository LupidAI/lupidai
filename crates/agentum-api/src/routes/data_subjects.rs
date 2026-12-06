//! Data Subject Access & Export — DSAR.
//!
//! Satisfies GDPR Article 15 (right of access) and Article 20 (data
//! portability): an Admin calls this route to export everything Agentum
//! holds about a specific user or agent into a machine-readable JSON
//! bundle.
//!
//! # Endpoint
//! `POST /api/v1/data-subjects/export` (Admin role; SuperAdmin cross-tenant
//! via optional `tenant_id` body field).
//!
//! # Request body
//! ```json
//! { "subject_type": "user" | "agent",
//!   "subject_id":   "alice@example.com" | "<uuid>",
//!   "tenant_id":    "<uuid>"                           // SuperAdmin only
//! }
//! ```
//!
//! # Response
//! ```json
//! { "subject_type": "user",
//!   "subject_hmac": "hmac-sha256:<16-hex>",
//!   "exported_at":  "<rfc3339>",
//!   "tenant_id":    "<uuid>",
//!   "audit_events": [ ... ],
//!   "sessions":     [ ... ],
//!   "hitl_requests":[ ... ] }
//! ```
//!
//! # Matching semantics
//! For `subject_type = "user"` we compute the per-tenant HMAC of the
//! subject_id and search audit_events where `user_email`, `user_id`, or
//! `actor` is either the plaintext subject_id (policy = Plaintext) or the
//! HMAC form (policy = Hmac). Both forms are searched in a single SQL
//! round-trip via `AuditStore::query_for_subject`.
//!
//! For `subject_type = "agent"` the subject_id is the agent UUID and we
//! filter by `agent_id` directly (never HMAC'd in the audit schema).
//!
//! # Audit trail
//! Every successful export emits a `DataSubjectExport` audit event
//! carrying only the HMAC of the subject — never the plaintext — so the
//! audit-of-the-audit doesn't re-introduce PII for the person exercising
//! their right of access.
//!
//! # Design notes
//! * URL shape: `:id` in the path plus body `subject_id` would be
//!   redundant and awkward for email subjects (URL-encoding `@`).
//!   Body-only keeps the contract simple.
//! * Encrypt / Tokenize masking modes still degrade to Redact in the
//!   pipeline (see keys.rs:7-9); true decrypt plumbing is not yet wired.
//!   Today the export surfaces whatever made it to storage.
//! * JSON only; CSV can be added when there's a real consumer ask. JSON
//!   satisfies GDPR Art 20's machine-readability requirement.

use std::sync::Arc;

use axum::{
    extract::{Extension, State},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};
use agentum_audit::{hmac_mask, TenantKeyProvider};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};

const AUDIT_EVENT_LIMIT: u32 = 100_000;
const HITL_ROW_LIMIT: i64 = 10_000;
const SESSION_ROW_LIMIT: i64 = 10_000;

#[derive(Debug, Deserialize)]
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
pub struct ExportRequest {
    pub subject_type: SubjectType,
    pub subject_id: String,
    /// Optional — SuperAdmin can target any tenant; Admin callers must
    /// omit this or pass their own tenant_id.
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SessionExport {
    pub session_id: String,
    pub agent_id: String,
    pub source_ip: Option<String>,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct HitlExport {
    pub request_id: String,
    pub agent_id: String,
    pub session_id: Option<String>,
    pub tool: String,
    pub resource: Option<String>,
    pub reason: Option<String>,
    pub requested_at: String,
    pub timeout_at: String,
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<String>,
    pub comment: Option<String>,
}

/// Resolve the target tenant. Platform operators (SuperAdmin/Support/Auditor)
/// may set `tenant_id` in the body to target any tenant (RBAC-03b read widen —
/// the export is a GDPR Art 15 READ); other callers target their own tenant and
/// any mismatched `tenant_id` is rejected to prevent accidental cross-tenant
/// exports.
fn resolve_target_tenant(
    op: &OperatorIdentity,
    requested: Option<&str>,
) -> Result<String, ApiError> {
    let requested = requested
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(tid) = requested {
        if op.can_read_all_tenants() || tid == op.tenant_id {
            return Ok(tid);
        }
        return Err(ApiError(AgentumError::PermissionDenied(
            "cross-tenant data-subject export requires a platform role".into(),
        )));
    }
    Ok(op.tenant_id.clone())
}

/// Credential gate for the DSAR export: tenant Admin, and never an
/// agent-scoped key (a key handed to one agent must not be able to export
/// every record about a person across the tenant). A read-only key may run
/// it: the export changes nothing.
fn authorize_dsar_export(op: &OperatorIdentity) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Admin)?;
    reject_scoped_key(op)?;
    Ok(())
}

/// `POST /data-subjects/export` — dump everything Agentum knows about a
/// subject as a JSON bundle.
pub async fn export_data_subject(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<ExportRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_dsar_export(&op)?;

    let subject_id = body.subject_id.trim().to_string();
    if subject_id.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "subject_id is required".into(),
        )));
    }
    let tenant_id = resolve_target_tenant(&op, body.tenant_id.as_deref())?;

    // Compute the HMAC form so we can match Hmac-masked rows in addition to
    // Plaintext rows. Provider returns cached keys (5-min TTL); on provider
    // failure we bubble the error rather than silently omitting HMAC matches
    // — a DSAR that silently under-reports would be legally worse than one
    // that surfaces a DB outage.
    let keys = state
        .tenant_audit_keys
        .keys_for(&tenant_id)
        .await
        .map_err(ApiError)?;
    let subject_hmac = hmac_mask(&keys.hmac_salt, &subject_id);

    let audit_events = match body.subject_type {
        SubjectType::User => {
            // Search by plaintext (Plaintext policy) + HMAC (Hmac policy,
            // standard default for user_email/user_id/actor).
            let candidates = vec![subject_id.clone(), subject_hmac.clone()];
            state
                .audit_store
                .query_for_subject(&tenant_id, &candidates, AUDIT_EVENT_LIMIT)
                .await
                .map_err(ApiError)?
        }
        SubjectType::Agent => {
            // agent_id is never HMAC'd in the audit schema — direct match.
            state
                .audit_store
                .query(
                    Some(&tenant_id),
                    Some(&subject_id),
                    None,
                    &[], // DSAR does not filter on event_types.
                    None,
                    None,
                    None,
                    None,
                    None,
                    None, // DSAR does not filter on tool.
                    &[],
                    None, // DSAR is tenant-wide; no scope narrowing.
                    None,
                    // V01a — DSAR does not narrow by dimension.
                    &std::collections::HashMap::new(),
                    AUDIT_EVENT_LIMIT,
                    0,
                    // DSAR completeness — must include cross-tenant
                    // SuperAdmin actions that touched this agent's data.
                    true,
                    // LOG-R1c — this call site does not filter on facet columns.
                    None,
                    None,
                    // SUC-UI-1a — DSAR does not filter on pivot columns.
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .map_err(ApiError)?
        }
    };

    // Pull sessions. For user subjects, harvest session_ids from matching
    // audit events and fetch the full rows. For agent subjects, query by
    // agent_id directly.
    let sessions = match body.subject_type {
        SubjectType::User => {
            sessions_from_audit_session_ids(&state, &tenant_id, &audit_events).await?
        }
        SubjectType::Agent => sessions_for_agent(&state, &tenant_id, &subject_id).await?,
    };

    // HITL requests. For user subjects, `decided_by = subject_id`; for
    // agent subjects, `agent_id = subject_id`.
    let hitl_requests = match body.subject_type {
        SubjectType::User => hitl_for_decided_by(&state, &tenant_id, &subject_id).await?,
        SubjectType::Agent => hitl_for_agent(&state, &tenant_id, &subject_id).await?,
    };

    let exported_at = Utc::now();

    // Emit the audit-of-the-export. `subject_id` plaintext is NEVER written
    // to the audit row — only its HMAC — so the audit trail of exports
    // doesn't re-introduce the PII the subject just asked about.
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::DataSubjectExport,
            ts: exported_at,
            tenant_id: tenant_id.clone(),
            agent_id: match body.subject_type {
                SubjectType::Agent => subject_id.clone(),
                SubjectType::User => String::new(),
            },
            session_id: String::new(),
            actor: op.actor(),
            tool: "export_data_subject".to_string(),
            resource: format!(
                "data-subject://{}/{}",
                body.subject_type.as_str(),
                subject_hmac
            ),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.3,
            detail: json!({
                "subject_type": body.subject_type.as_str(),
                "subject_hmac": subject_hmac,
                "event_count": audit_events.len(),
                "session_count": sessions.len(),
                "hitl_count": hitl_requests.len(),
                "format": "json",
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(tenant_id.clone()),
            ..AuditEvent::default()
        })
        .await;

    let event_objs: Vec<serde_json::Value> = audit_events
        .iter()
        .map(|e| {
            json!({
                "event_id": e.event_id,
                "event_type": e.event_type.to_string(),
                "ts": e.ts.to_rfc3339(),
                "tenant_id": e.tenant_id,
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
            })
        })
        .collect();

    Ok(Json(json!({
        "subject_type": body.subject_type.as_str(),
        "subject_hmac": subject_hmac,
        "tenant_id": tenant_id,
        "exported_at": exported_at.to_rfc3339(),
        "audit_events": event_objs,
        "sessions": sessions,
        "hitl_requests": hitl_requests,
    })))
}

async fn sessions_from_audit_session_ids(
    state: &Arc<AppState>,
    tenant_id: &str,
    events: &[AuditEvent],
) -> Result<Vec<SessionExport>, ApiError> {
    use std::collections::HashSet;
    let ids: HashSet<&str> = events
        .iter()
        .map(|e| e.session_id.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }

    // Build a single `WHERE tenant_id = $1 AND session_id IN (...)` query.
    let ids: Vec<String> = ids.into_iter().map(|s| s.to_string()).collect();
    let mut placeholders: Vec<String> = Vec::with_capacity(ids.len());
    for i in 0..ids.len() {
        placeholders.push(format!("${}", i + 2));
    }
    let sql = format!(
        "SELECT COALESCE(session_id,'') AS session_id, \
                COALESCE(agent_id,'') AS agent_id, \
                COALESCE(source_ip,'') AS source_ip, \
                started_at, \
                COALESCE(ended_at,'') AS ended_at, \
                status \
         FROM sessions \
         WHERE tenant_id = $1 AND session_id IN ({}) \
         ORDER BY started_at DESC \
         LIMIT {}",
        placeholders.join(","),
        SESSION_ROW_LIMIT,
    );
    let mut q = sqlx::query(&sql).bind(tenant_id);
    for id in &ids {
        q = q.bind(id);
    }
    let rows = q
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    Ok(rows.into_iter().map(session_row_to_export).collect())
}

async fn sessions_for_agent(
    state: &Arc<AppState>,
    tenant_id: &str,
    agent_id: &str,
) -> Result<Vec<SessionExport>, ApiError> {
    let sql = format!(
        "SELECT COALESCE(session_id,'') AS session_id, \
                COALESCE(agent_id,'') AS agent_id, \
                COALESCE(source_ip,'') AS source_ip, \
                started_at, \
                COALESCE(ended_at,'') AS ended_at, \
                status \
         FROM sessions \
         WHERE tenant_id = $1 AND agent_id = $2 \
         ORDER BY started_at DESC \
         LIMIT {}",
        SESSION_ROW_LIMIT,
    );
    let rows = sqlx::query(&sql)
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    Ok(rows.into_iter().map(session_row_to_export).collect())
}

fn session_row_to_export(row: sqlx::any::AnyRow) -> SessionExport {
    SessionExport {
        session_id: row.try_get("session_id").unwrap_or_default(),
        agent_id: row.try_get("agent_id").unwrap_or_default(),
        source_ip: row
            .try_get::<String, _>("source_ip")
            .ok()
            .filter(|s| !s.is_empty()),
        started_at: row.try_get("started_at").unwrap_or_default(),
        ended_at: row
            .try_get::<String, _>("ended_at")
            .ok()
            .filter(|s| !s.is_empty()),
        status: row.try_get("status").unwrap_or_default(),
    }
}

async fn hitl_for_decided_by(
    state: &Arc<AppState>,
    tenant_id: &str,
    decided_by: &str,
) -> Result<Vec<HitlExport>, ApiError> {
    // Some HITL rows are split across approval_requests + approval_decisions
    // (migration 041's multi-approver). A user-scoped DSAR surfaces any row
    // where EITHER the scalar `decided_by` OR any `approval_decisions` row
    // matches the subject.
    let sql = format!(
        "SELECT COALESCE(ar.request_id,'') AS request_id, \
                COALESCE(ar.agent_id,'')   AS agent_id, \
                COALESCE(ar.session_id,'') AS session_id, \
                COALESCE(ar.tool,'')       AS tool, \
                COALESCE(ar.resource,'')   AS resource, \
                COALESCE(ar.reason,'')     AS reason, \
                ar.requested_at            AS requested_at, \
                ar.timeout_at              AS timeout_at, \
                ar.status                  AS status, \
                COALESCE(ar.decided_by,'') AS decided_by, \
                COALESCE(ar.decided_at,'') AS decided_at, \
                COALESCE(ar.comment,'')    AS comment \
         FROM approval_requests ar \
         WHERE ar.tenant_id = $1 \
           AND ( ar.decided_by = $2 \
                 OR EXISTS (SELECT 1 FROM approval_decisions ad \
                            WHERE ad.request_id = ar.request_id \
                              AND ad.decided_by = $2) ) \
         ORDER BY ar.requested_at DESC \
         LIMIT {}",
        HITL_ROW_LIMIT,
    );
    let rows = sqlx::query(&sql)
        .bind(tenant_id)
        .bind(decided_by)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    Ok(rows.into_iter().map(hitl_row_to_export).collect())
}

async fn hitl_for_agent(
    state: &Arc<AppState>,
    tenant_id: &str,
    agent_id: &str,
) -> Result<Vec<HitlExport>, ApiError> {
    let sql = format!(
        "SELECT COALESCE(request_id,'') AS request_id, \
                COALESCE(agent_id,'')   AS agent_id, \
                COALESCE(session_id,'') AS session_id, \
                COALESCE(tool,'')       AS tool, \
                COALESCE(resource,'')   AS resource, \
                COALESCE(reason,'')     AS reason, \
                requested_at            AS requested_at, \
                timeout_at              AS timeout_at, \
                status                  AS status, \
                COALESCE(decided_by,'') AS decided_by, \
                COALESCE(decided_at,'') AS decided_at, \
                COALESCE(comment,'')    AS comment \
         FROM approval_requests \
         WHERE tenant_id = $1 AND agent_id = $2 \
         ORDER BY requested_at DESC \
         LIMIT {}",
        HITL_ROW_LIMIT,
    );
    let rows = sqlx::query(&sql)
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    Ok(rows.into_iter().map(hitl_row_to_export).collect())
}

fn hitl_row_to_export(row: sqlx::any::AnyRow) -> HitlExport {
    HitlExport {
        request_id: row.try_get("request_id").unwrap_or_default(),
        agent_id: row.try_get("agent_id").unwrap_or_default(),
        session_id: row
            .try_get::<String, _>("session_id")
            .ok()
            .filter(|s| !s.is_empty()),
        tool: row.try_get("tool").unwrap_or_default(),
        resource: row
            .try_get::<String, _>("resource")
            .ok()
            .filter(|s| !s.is_empty()),
        reason: row
            .try_get::<String, _>("reason")
            .ok()
            .filter(|s| !s.is_empty()),
        requested_at: row.try_get("requested_at").unwrap_or_default(),
        timeout_at: row.try_get("timeout_at").unwrap_or_default(),
        status: row.try_get("status").unwrap_or_default(),
        decided_by: row
            .try_get::<String, _>("decided_by")
            .ok()
            .filter(|s| !s.is_empty()),
        decided_at: row
            .try_get::<String, _>("decided_at")
            .ok()
            .filter(|s| !s.is_empty()),
        comment: row
            .try_get::<String, _>("comment")
            .ok()
            .filter(|s| !s.is_empty()),
    }
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/data-subjects/export", post(export_data_subject))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_hmac_is_deterministic_under_salt() {
        let salt = [7u8; 32];
        let a = hmac_mask(&salt, "alice@example.com");
        let b = hmac_mask(&salt, "alice@example.com");
        assert_eq!(a, b, "HMAC must be deterministic under a fixed salt");
        assert!(a.starts_with("hmac-sha256:"));
    }

    #[test]
    fn subject_hmac_differs_across_salts() {
        let a = hmac_mask(&[1u8; 32], "alice@example.com");
        let b = hmac_mask(&[2u8; 32], "alice@example.com");
        assert_ne!(a, b);
    }

    #[test]
    fn subject_type_serializes_snake_case() {
        let s: SubjectType = serde_json::from_value(serde_json::json!("user")).unwrap();
        assert_eq!(s.as_str(), "user");
        let a: SubjectType = serde_json::from_value(serde_json::json!("agent")).unwrap();
        assert_eq!(a.as_str(), "agent");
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

    #[test]
    fn dsar_export_rejects_agent_scoped_key() {
        let err = authorize_dsar_export(&admin(Some("agent-1"), None)).unwrap_err();
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "got {:?}",
            err.0
        );
    }

    #[test]
    fn dsar_export_allows_tenant_admin_and_read_only_key() {
        assert!(authorize_dsar_export(&admin(None, None)).is_ok());
        // Export is a read: a read-only key keeps working.
        assert!(authorize_dsar_export(&admin(None, Some(vec!["read_only".into()]))).is_ok());
    }

    #[test]
    fn dsar_export_rejects_operator_role() {
        let mut op = admin(None, None);
        op.role = OperatorRole::Operator;
        assert!(authorize_dsar_export(&op).is_err());
    }
}
