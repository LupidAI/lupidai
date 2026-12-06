//! Policy proposal/approval workflow — **DEPRECATED**.
//!
//! Superseded by the Revisions API (`/revisions`). All six HTTP handlers in
//! this module now respond with **410 Gone** carrying an
//! `X-Deprecation: /revisions` header so callers migrate to Revisions for
//! Cedar-policy governance.
//!
//! The route registration in `project_router` (and its `mod.rs:57` entry) is
//! intentionally retained so old callers receive 410 instead of 404; this
//! preserves the distinction between "endpoint removed" and "endpoint
//! never existed."
//!
//! The underlying `policy_proposals` Postgres table and the
//! `tenant_settings.require_policy_proposal` column are NOT dropped here —
//! per the spec's release-cycle policy, the table drop is deferred to a
//! follow-up migration once telemetry confirms no remaining callers.
//! Helper functions (e.g. `load_proposal_scoped`, `require_proposal_in_project`,
//! `dispatch_proposal_webhook`, `emit_proposal_audit`, `row_to_record`) and
//! the request/response types remain in the module as compile-time dead
//! code until that follow-up lands.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use agentum_core::AgentumError;
use agentum_policy_dsl::{compile as compile_dsl, DeclarativePolicySpec};

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_agent_scope_match, OperatorIdentity},
    routes::tenant_settings::fetch_webhook_config,
    state::AppState,
    webhooks::{ProposalWebhookPayload, EVENT_APPROVED, EVENT_PROPOSED, EVENT_REJECTED},
};

// ─── Request / response types ────────────────────────────────────────────────

/// `POST /policies/proposals` body. Callers MUST set exactly one of
/// `cedar_source` / `declarative_spec`; the route returns 422 otherwise.
#[derive(Debug, Deserialize)]
pub struct CreateProposalRequest {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cedar_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declarative_spec: Option<DeclarativePolicySpec>,
    /// Optional reviewer-facing note captured with the proposal for context.
    #[serde(default)]
    pub note: Option<String>,
}

/// `POST /policies/proposals/:id/approve` body. `reviewer_note` is stored
/// alongside the approval transition for audit + dashboard display.
#[derive(Debug, Deserialize, Default)]
pub struct ApproveProposalRequest {
    #[serde(default)]
    pub reviewer_note: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct RejectProposalRequest {
    #[serde(default)]
    pub reviewer_note: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct WithdrawProposalRequest {}

/// Query string for `GET /policies/proposals`.
#[derive(Debug, Deserialize, Default)]
pub struct ListProposalsQuery {
    /// Filter by status: `pending` | `approved` | `rejected` | `withdrawn`.
    /// Omitted ⇒ return all statuses.
    #[serde(default)]
    pub status: Option<String>,
    /// Narrow the listing to one agent. Combines with tenant-scoping.
    #[serde(default)]
    pub agent_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ProposalRecord {
    pub proposal_id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub proposed_by: String,
    pub proposed_at: String,
    /// Exactly one of these is populated; the other is null. Mirrors the
    /// XOR invariant on the underlying row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cedar_source: Option<String>,
    /// Stored as JSON text on disk; round-tripped back to a structured value
    /// here so SDK consumers don't have to double-decode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declarative_spec: Option<serde_json::Value>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewer_note: Option<String>,
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

#[allow(dead_code)]
const VALID_STATUSES: [&str; 4] = ["pending", "approved", "rejected", "withdrawn"];

/// Build a `ProposalRecord` from a DB row. sqlx::Any cannot round-trip
/// nullable TEXT columns via `FromRow`, so we decode manually with typed
/// `try_get` calls.
#[allow(dead_code)]
fn row_to_record(row: &sqlx::any::AnyRow) -> Result<ProposalRecord, sqlx::Error> {
    let declarative_text: Option<String> = row
        .try_get::<Option<String>, _>("declarative_spec")
        .unwrap_or(None);
    let declarative_spec = declarative_text.and_then(|s| serde_json::from_str(&s).ok());
    Ok(ProposalRecord {
        proposal_id: row.try_get::<String, _>("proposal_id")?,
        tenant_id: row.try_get::<String, _>("tenant_id")?,
        agent_id: row.try_get::<String, _>("agent_id")?,
        proposed_by: row.try_get::<String, _>("proposed_by")?,
        proposed_at: row.try_get::<String, _>("proposed_at")?,
        cedar_source: row
            .try_get::<Option<String>, _>("cedar_source")
            .unwrap_or(None),
        declarative_spec,
        status: row.try_get::<String, _>("status")?,
        reviewed_by: row
            .try_get::<Option<String>, _>("reviewed_by")
            .unwrap_or(None),
        reviewed_at: row
            .try_get::<Option<String>, _>("reviewed_at")
            .unwrap_or(None),
        reviewer_note: row
            .try_get::<Option<String>, _>("reviewer_note")
            .unwrap_or(None),
    })
}

/// Fetch a single proposal by id, tenant-scoped for non-SuperAdmin. Returns
/// 404 for both "row doesn't exist" and "row exists in another tenant" so
/// tenant Admins cannot enumerate cross-tenant proposal ids.
#[allow(dead_code)]
async fn load_proposal_scoped(
    state: &AppState,
    op: &OperatorIdentity,
    proposal_id: &str,
) -> Result<ProposalRecord, ApiError> {
    let row = sqlx::query(
        "SELECT proposal_id, tenant_id, agent_id, proposed_by, \
                CAST(proposed_at AS TEXT) AS proposed_at, \
                cedar_source, declarative_spec, status, reviewed_by, \
                CAST(reviewed_at AS TEXT) AS reviewed_at, reviewer_note \
         FROM policy_proposals WHERE proposal_id = $1",
    )
    .bind(proposal_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "policy_proposal not found: {proposal_id}"
        )))
    })?;

    let rec = row_to_record(&row).map_err(AgentumError::Database)?;
    // RBAC-03b read widen: platform operators (SuperAdmin/Support/Auditor) may
    // read any tenant's proposal; others are tenant-scoped (404 to avoid
    // cross-tenant enumeration).
    if !op.can_read_all_tenants() && rec.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "policy_proposal not found: {proposal_id}"
        ))));
    }
    // Scoped keys may only interact with proposals for their own agent.
    if let Some(ref scope) = op.agent_scope {
        if scope != &rec.agent_id {
            return Err(ApiError(AgentumError::NotFound(format!(
                "policy_proposal not found: {proposal_id}"
            ))));
        }
    }
    Ok(rec)
}

/// Assert that a `proposal_id` carried in
/// the URL belongs to the URL's `(workspace_id, project_id)` scope.
/// Returns the resolved [`ProposalRecord`] on success so callers don't
/// re-query Postgres.
///
/// 404 envelope (existence-hiding) for three indistinguishable cases:
///   - proposal row doesn't exist,
///   - proposal's agent is in a different project than the URL captures,
///   - proposal's agent is in a different tenant than the operator.
///
/// Uses `state.policy_proposal_resolver` (`proposal_id → ProjectScope`)
/// then loads the full row via `load_proposal_scoped`.
#[allow(dead_code)]
async fn require_proposal_in_project(
    state: &AppState,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
    proposal_id: &str,
) -> Result<ProposalRecord, ApiError> {
    let scope = state
        .policy_proposal_resolver
        .resolve(proposal_id)
        .await
        .map_err(AgentumError::Database)?;
    match scope {
        Some(s)
            if s.tenant_id == op.tenant_id
                && s.workspace_id == workspace_id
                && s.project_id == project_id => {}
        _ => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "policy_proposal not found: {proposal_id}"
            ))));
        }
    }
    load_proposal_scoped(state, op, proposal_id).await
}

/// Dispatch the per-tenant outbound proposal webhook if one is configured.
/// Non-blocking: the actual POST runs on a spawned task, so
/// this helper only incurs the cost of one DB round-trip (skipped entirely
/// when no settings row exists). Swallows dispatcher errors because a
/// misconfigured webhook must not poison the audit/reply path.
#[allow(dead_code)]
async fn dispatch_proposal_webhook(state: &AppState, event_type: &str, rec: &ProposalRecord) {
    let (url, secret) = match fetch_webhook_config(&state.pool, &rec.tenant_id).await {
        Ok(pair) => pair,
        Err(e) => {
            tracing::warn!(
                tenant_id = %rec.tenant_id,
                error = %e,
                "proposal webhook: failed to read tenant settings; skipping dispatch"
            );
            return;
        }
    };
    let Some(url) = url else {
        return;
    };
    let author_mode = if rec.declarative_spec.is_some() {
        "declarative"
    } else {
        "manual"
    };
    let payload = ProposalWebhookPayload {
        event_type: event_type.to_string(),
        tenant_id: rec.tenant_id.clone(),
        proposal_id: rec.proposal_id.clone(),
        agent_id: rec.agent_id.clone(),
        proposed_by: rec.proposed_by.clone(),
        status: rec.status.clone(),
        reviewed_by: rec.reviewed_by.clone(),
        author_mode: author_mode.to_string(),
        note: rec.reviewer_note.clone(),
        ts: Utc::now().to_rfc3339(),
    };
    state.proposal_webhooks.dispatch(url, secret, payload);
}

/// Emit a policy-proposal audit event with the canonical shape.
#[allow(dead_code)]
async fn emit_proposal_audit(
    state: &AppState,
    event_type: agentum_core::models::audit::AuditEventType,
    op: &OperatorIdentity,
    rec: &ProposalRecord,
    extra: serde_json::Value,
) {
    let mut detail = serde_json::json!({
        "proposal_id": rec.proposal_id,
        "agent_id": rec.agent_id,
        "proposed_by": rec.proposed_by,
        "author_mode": if rec.declarative_spec.is_some() { "declarative" } else { "manual" },
    });
    if let (serde_json::Value::Object(d), serde_json::Value::Object(e)) = (&mut detail, extra) {
        d.extend(e);
    }
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type,
            ts: Utc::now(),
            tenant_id: rec.tenant_id.clone(),
            agent_id: rec.agent_id.clone(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "policy_proposal".to_string(),
            resource: format!("policy_proposal://{}", rec.proposal_id),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.2,
            detail,
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(rec.proposal_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
}

#[allow(dead_code)]
const MAX_POLICY_BYTES: usize = 512 * 1024;

// ─── Z40 deprecation response ────────────────────────────────────────────────

/// Z40 — common 410 Gone body + deprecation headers used by every handler in
/// this module. The `X-Deprecation` header points clients at the successor
/// API (`/revisions`); `X-Deprecation-Date` is the ISO date the deprecation
/// took effect so clients can age out stale integrations.
fn gone_response() -> (
    StatusCode,
    [(&'static str, &'static str); 2],
    Json<serde_json::Value>,
) {
    (
        StatusCode::GONE,
        [
            ("X-Deprecation", "/revisions"),
            ("X-Deprecation-Date", "2026-06-07"),
        ],
        Json(serde_json::json!({
            "error": "deprecated",
            "message": "policy_proposals is deprecated. Use the Revisions API at /revisions instead.",
            "successor": "/revisions",
        })),
    )
}

// ─── Handlers ────────────────────────────────────────────────────────────────

/// `POST /policies/proposals` — create a new pending proposal.
///
/// Operator+ role. Validates the payload XOR invariant and pre-compiles the
/// Cedar (either by parsing `cedar_source` or by compiling `declarative_spec`)
/// so a malformed proposal cannot sit in the queue waiting to fail at approval
/// time. Does NOT touch `{agent_id}.cedar` — the on-disk file is only written
/// on approve.
pub async fn create_proposal(
    State(_state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id)): Path<(Uuid, Uuid)>,
    Json(_req): Json<CreateProposalRequest>,
) -> (
    StatusCode,
    [(&'static str, &'static str); 2],
    Json<serde_json::Value>,
) {
    // Z40 — endpoint hard-deprecated 2026-06-07; Revisions API supersedes it.
    gone_response()
}

// Z40 — legacy implementation retained as compile-time dead code until the
// Z41 follow-up drops the `policy_proposals` table. Helper functions
// (`row_to_record`, `load_proposal_scoped`, `require_proposal_in_project`,
// `dispatch_proposal_webhook`, `emit_proposal_audit`) are silenced via
// `#[allow(dead_code)]` for the same reason.
#[allow(dead_code)]
async fn _create_proposal_legacy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<CreateProposalRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesWrite)` route layer
    // (`project_router`); the cross-tenant + project-belongs-to-workspace
    // checks happen there too via `resolve_resource_ref`.
    require_agent_scope_match(&op, &req.agent_id)?;

    // Assert the body's `agent_id` belongs to the URL's project + tenant
    // so an operator with workspace/project access cannot mint a
    // proposal targeting an unrelated project's agent.
    let scope = state
        .agent_resolver
        .resolve(&req.agent_id)
        .await
        .map_err(AgentumError::Database)?;
    match scope {
        Some(s) if s.tenant_id == op.tenant_id && s.project_id == project_id => {}
        _ => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "agent not found in project: {}",
                req.agent_id
            ))));
        }
    }

    // ── Tier feature gate: allow_policy_proposals ──────────────────────────
    // The proposal/approval workflow is enabled on every tier by default
    // (security-critical, never paywalled), but SuperAdmin can disable it
    // per-tenant via override (e.g., for a tenant that wants direct writes
    // only). Advisory mode emits an audit event and lets the call through.
    {
        let limits =
            crate::routes::tenant_settings::effective_limits(&state, &op.tenant_id).await?;
        let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &op.tenant_id)
            .await
            .unwrap_or_else(|_| "unknown".to_string());
        let _ = crate::routes::quota::enforce_boolean_feature(
            &state,
            &op.tenant_id,
            &op.actor(),
            Some(&op.email),
            "allow_policy_proposals",
            limits.allow_policy_proposals,
            &tier_label,
        )
        .await?;
    }

    // Bundle-mode gate.  Proposals write `.cedar` files on
    // approval, which would be overwritten by the next bundle sync.  Fail
    // closed so operators don't waste a reviewer's time on a proposal that
    // can't durably take effect.
    if crate::routes::tenant_settings::effective_policy_source(&state, &op.tenant_id).await?
        == "bundle"
    {
        return Err(ApiError(AgentumError::BundleReadOnly(
            "tenant is in GitOps bundle mode; proposals are disabled — commit the policy change \
             to the bundle source instead"
                .into(),
        )));
    }

    // Validate agent_id is a UUID — matches the rest of the policies routes.
    let _ = Uuid::parse_str(&req.agent_id).map_err(|_| {
        ApiError(AgentumError::PolicyParse(
            "agent_id must be a valid UUID".into(),
        ))
    })?;

    // Exactly one payload form. Checked here so 422 surfaces at the API layer
    // with a specific message; the DB CHECK is the belt-and-braces guard.
    let (cedar_source, declarative_spec_text, author_mode) =
        match (req.cedar_source.as_deref(), req.declarative_spec.as_ref()) {
            (Some(s), None) if !s.trim().is_empty() => {
                if s.len() > MAX_POLICY_BYTES {
                    return Err(ApiError(AgentumError::PolicyParse(format!(
                        "cedar_source exceeds maximum size of {MAX_POLICY_BYTES} bytes"
                    ))));
                }
                // Fail fast on a malformed Cedar payload — otherwise an
                // approver would have to catch it at apply time.
                state.policy.validate_policy_syntax(s)?;
                (Some(s.to_string()), None, "manual")
            }
            (None, Some(spec)) => {
                // Path-vs-body consistency: a declarative spec carries its own
                // agent_id; refuse if it disagrees with the proposal's agent_id
                // so an approver cannot be misled into applying the spec to the
                // wrong agent.
                if spec.agent_id != req.agent_id {
                    return Err(ApiError(AgentumError::PolicyParse(format!(
                        "declarative_spec.agent_id '{}' does not match proposal agent_id '{}'",
                        spec.agent_id, req.agent_id,
                    ))));
                }
                let compiled = compile_dsl(spec)
                    .map_err(|e| ApiError(AgentumError::PolicyParse(e.to_string())))?;
                if compiled.len() > MAX_POLICY_BYTES {
                    return Err(ApiError(AgentumError::PolicyParse(format!(
                        "compiled declarative_spec exceeds maximum size of {MAX_POLICY_BYTES} bytes"
                    ))));
                }
                // Defense in depth: Cedar-parse the compiled output before
                // persisting so a buggy DSL release can't land a malformed
                // proposal either.
                state.policy.validate_policy_syntax(&compiled)?;
                let json = serde_json::to_string(spec).map_err(AgentumError::Serialization)?;
                (None, Some(json), "declarative")
            }
            (Some(_), Some(_)) => {
                return Err(ApiError(AgentumError::Config(
                    "send either cedar_source or declarative_spec, not both".into(),
                )));
            }
            _ => {
                return Err(ApiError(AgentumError::Config(
                    "one of cedar_source or declarative_spec is required".into(),
                )));
            }
        };

    let proposal_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let note = req
        .note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    // sqlx::Any binding: see `admin_keys.rs` for the full rationale. Columns
    // stored as TIMESTAMPTZ on PG need `CAST($n AS TIMESTAMPTZ)`; TEXT
    // columns take the `NULLIF($n, '')` sentinel pattern so we never bind a
    // typeless `None`. `proposed_at` uses `NOW()`-like `CURRENT_TIMESTAMP`
    // by default, but we bind an explicit RFC 3339 here for test determinism.
    let cedar_s = cedar_source.as_deref().unwrap_or("");
    let declarative_s = declarative_spec_text.as_deref().unwrap_or("");
    let note_s = note.as_deref().unwrap_or("");
    sqlx::query(
        "INSERT INTO policy_proposals \
         (proposal_id, tenant_id, agent_id, proposed_by, proposed_at, \
          cedar_source, declarative_spec, status, reviewer_note) \
         VALUES ($1, $2, $3, $4, CAST($5 AS TIMESTAMPTZ), \
                 NULLIF($6, ''), NULLIF($7, ''), 'pending', NULLIF($8, ''))",
    )
    .bind(&proposal_id)
    .bind(&op.tenant_id)
    .bind(&req.agent_id)
    .bind(&op.email)
    .bind(&now)
    .bind(cedar_s)
    .bind(declarative_s)
    .bind(note_s)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let rec = ProposalRecord {
        proposal_id: proposal_id.clone(),
        tenant_id: op.tenant_id.clone(),
        agent_id: req.agent_id.clone(),
        proposed_by: op.email.clone(),
        proposed_at: now.clone(),
        cedar_source: cedar_source.clone(),
        declarative_spec: declarative_spec_text
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok()),
        status: "pending".to_string(),
        reviewed_by: None,
        reviewed_at: None,
        reviewer_note: note.clone(),
    };

    emit_proposal_audit(
        &state,
        agentum_core::models::audit::AuditEventType::PolicyProposed,
        &op,
        &rec,
        serde_json::json!({}),
    )
    .await;
    dispatch_proposal_webhook(&state, EVENT_PROPOSED, &rec).await;

    // Report author_mode at the top level of the response so dashboards can
    // render the right preview without sniffing the payload columns.
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "proposal_id": proposal_id,
            "tenant_id": rec.tenant_id,
            "agent_id": rec.agent_id,
            "proposed_by": rec.proposed_by,
            "proposed_at": rec.proposed_at,
            "status": rec.status,
            "author_mode": author_mode,
            "reviewer_note": rec.reviewer_note,
        })),
    ))
}

/// `GET /policies/proposals?status=&agent_id=` — list proposals.
///
/// Operator+ role. Tenant-scoped unless the caller is SuperAdmin. If the
/// caller holds a scoped key, results are further restricted to the scoped
/// agent.
pub async fn list_proposals(
    State(_state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id)): Path<(Uuid, Uuid)>,
    Query(_q): Query<ListProposalsQuery>,
) -> (
    StatusCode,
    [(&'static str, &'static str); 2],
    Json<serde_json::Value>,
) {
    // Z40 — endpoint hard-deprecated 2026-06-07; Revisions API supersedes it.
    gone_response()
}

#[allow(dead_code)]
async fn _list_proposals_legacy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ListProposalsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesRead)` route layer.
    reject_scoped_key(&op)?;

    if let Some(ref s) = q.status {
        if !VALID_STATUSES.contains(&s.as_str()) {
            return Err(ApiError(AgentumError::Config(format!(
                "status filter must be one of {VALID_STATUSES:?}"
            ))));
        }
    }
    if let Some(ref a) = q.agent_id {
        let _ = Uuid::parse_str(a).map_err(|_| {
            ApiError(AgentumError::PolicyParse(
                "agent_id filter must be a valid UUID".into(),
            ))
        })?;
    }
    // Scoped key narrows the query to its agent regardless of query param.
    let effective_agent_id = op.agent_scope.clone().or(q.agent_id);

    // Restrict the listing to agents
    // belonging to the URL's project. Pull the agent ids up-front
    // (operator-cadence path, low cardinality) then bind them as an
    // IN-list. Zero-agent projects short-circuit with an empty result.
    let project_agent_ids: Vec<String> = sqlx::query_scalar(
        "SELECT agent_id FROM agents WHERE project_id = $1::uuid AND tenant_id = $2",
    )
    .bind(project_id)
    .bind(&op.tenant_id)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    if project_agent_ids.is_empty() {
        return Ok(Json(serde_json::json!({
            "proposals": [],
            "total": 0,
        })));
    }

    // sqlx::Any doesn't support dynamic query building well; hand-assemble the
    // SQL and bind positionally. CAST(ts AS TEXT) for timestamptz decode.
    let base = "SELECT proposal_id, tenant_id, agent_id, proposed_by, \
                CAST(proposed_at AS TEXT) AS proposed_at, \
                cedar_source, declarative_spec, status, reviewed_by, \
                CAST(reviewed_at AS TEXT) AS reviewed_at, reviewer_note \
                FROM policy_proposals";
    // SuperAdmin-only cross-tenant by design; NOT widened by RBAC-03b (spec
    // section R-NEW keeps the proposal list/toggle/reload SuperAdmin-only).
    let tenant_scoped = !op.role.is_super_admin();

    let mut sql = String::from(base);
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<String> = Vec::new();
    if tenant_scoped {
        params.push(op.tenant_id.clone());
        clauses.push(format!("tenant_id = ${}", params.len()));
    }
    if let Some(s) = q.status.as_ref() {
        params.push(s.clone());
        clauses.push(format!("status = ${}", params.len()));
    }
    if let Some(a) = effective_agent_id.as_ref() {
        params.push(a.clone());
        clauses.push(format!("agent_id = ${}", params.len()));
    }
    // Project-agent IN-list (always applied — project_router only).
    let placeholders: Vec<String> = project_agent_ids
        .iter()
        .map(|aid| {
            params.push(aid.clone());
            format!("${}", params.len())
        })
        .collect();
    clauses.push(format!("agent_id IN ({})", placeholders.join(", ")));

    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY proposed_at DESC LIMIT 500");

    let mut query = sqlx::query(&sql);
    for p in &params {
        query = query.bind(p);
    }
    let rows = query
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    let proposals: Vec<ProposalRecord> = rows
        .iter()
        .map(row_to_record)
        .collect::<Result<_, _>>()
        .map_err(AgentumError::Database)?;

    Ok(Json(serde_json::json!({
        "proposals": proposals,
        "total": proposals.len(),
    })))
}

/// `GET /policies/proposals/:id` — single-proposal fetch.
///
/// Operator+ role. 404 for cross-tenant / out-of-scope rows.
pub async fn get_proposal(
    State(_state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id, _proposal_id)): Path<(Uuid, Uuid, String)>,
) -> (
    StatusCode,
    [(&'static str, &'static str); 2],
    Json<serde_json::Value>,
) {
    // Z40 — endpoint hard-deprecated 2026-06-07; Revisions API supersedes it.
    gone_response()
}

#[allow(dead_code)]
async fn _get_proposal_legacy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, proposal_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<ProposalRecord>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesRead)` route layer.
    let rec =
        require_proposal_in_project(&state, &op, workspace_id, project_id, &proposal_id).await?;
    Ok(Json(rec))
}

/// `POST /policies/proposals/:id/approve` — apply the proposal to disk.
///
/// Admin role. Rejects self-approval (`op.email == proposal.proposed_by`) to
/// enforce the two-party review invariant. On success, the proposal's Cedar
/// is written to `{agent_id}.cedar`, a sidecar is written, the policy engine
/// reloads, and `PolicyProposalApproved` is emitted.
pub async fn approve_proposal(
    State(_state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id, _proposal_id)): Path<(Uuid, Uuid, String)>,
    Json(_body): Json<ApproveProposalRequest>,
) -> (
    StatusCode,
    [(&'static str, &'static str); 2],
    Json<serde_json::Value>,
) {
    // Z40 — endpoint hard-deprecated 2026-06-07; Revisions API supersedes it.
    gone_response()
}

#[allow(dead_code)]
async fn _approve_proposal_legacy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, proposal_id)): Path<(Uuid, Uuid, String)>,
    Json(body): Json<ApproveProposalRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesWrite)` route layer.

    let mut rec =
        require_proposal_in_project(&state, &op, workspace_id, project_id, &proposal_id).await?;
    if rec.status != "pending" {
        return Err(ApiError(AgentumError::Conflict(format!(
            "proposal is {}, only pending proposals can be approved",
            rec.status
        ))));
    }
    // Anti-self-approval. GitHub-style: the proposer cannot also be the
    // approver. An explicit email compare suffices because `proposed_by` and
    // `op.email` are both normalised to lowercase on their respective write
    // paths (validate_email + OperatorIdentity.email).
    if op.email == rec.proposed_by {
        return Err(ApiError(AgentumError::PermissionDenied(
            "proposer cannot approve their own policy proposal".into(),
        )));
    }
    require_agent_scope_match(&op, &rec.agent_id)?;

    // Resolve the payload to a compiled Cedar string + author_mode tag.
    let (compiled_cedar, author_mode): (String, &'static str) =
        if let Some(ref src) = rec.cedar_source {
            // Re-validate in case the Cedar grammar evolved between propose
            // and approve — cheap defence against a behind-the-back schema
            // change.
            state.policy.validate_policy_syntax(src)?;
            (src.clone(), "manual")
        } else if let Some(ref spec_val) = rec.declarative_spec {
            let spec: DeclarativePolicySpec =
                serde_json::from_value(spec_val.clone()).map_err(AgentumError::Serialization)?;
            let compiled = compile_dsl(&spec)
                .map_err(|e| ApiError(AgentumError::PolicyParse(e.to_string())))?;
            state.policy.validate_policy_syntax(&compiled)?;
            (compiled, "declarative")
        } else {
            // XOR CHECK should make this unreachable on a real DB, but the
            // test fixture drops CHECKs. Treat it as a server bug.
            return Err(ApiError(AgentumError::Config(
                "proposal has no payload".into(),
            )));
        };

    if compiled_cedar.len() > MAX_POLICY_BYTES {
        return Err(ApiError(AgentumError::PolicyParse(format!(
            "policy exceeds maximum size of {MAX_POLICY_BYTES} bytes"
        ))));
    }

    // Persist the approved policy to Postgres. `author_mode`
    // is the manual/declarative provenance already captured above so
    // audit reads can distinguish.
    crate::cedar_policy_write::write_cedar_policy(
        state.policy.store(),
        &rec.tenant_id,
        &rec.agent_id,
        &compiled_cedar,
        author_mode,
        Some(format!("proposal:{}", rec.proposal_id)),
        Some(op.email.as_str()),
    )
    .await?;
    let policy_path = format!("cedar_policies://{}/{}", rec.tenant_id, rec.agent_id);

    // Hot-reload. Per-tenant for tenant-scoped operators, global for system
    // tenant (matches `apply_declarative_policy`). SuperAdmins acting on
    // another tenant's proposal use that tenant's reload path, not their own.
    // SuperAdmin-only by design (platform WRITE — reload); NOT widened by
    // RBAC-03b (reads only).
    let reload_tenant = if op.role.is_super_admin() && rec.tenant_id != op.tenant_id {
        rec.tenant_id.clone()
    } else {
        op.tenant_id.clone()
    };
    if reload_tenant != agentum_core::SYSTEM_TENANT_ID_STR {
        state.policy.reload_tenant(&reload_tenant).await?;
    } else {
        state.policy.reload().await?;
    }
    state.policy_cache.invalidate_all();
    // Bump generation so SDK-side caches evict on next request.
    state
        .policy_generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    // Mark the proposal approved. Use CAST for timestamptz so sqlx::Any
    // binds the reviewed_at string correctly on PG.
    let reviewed_at = Utc::now().to_rfc3339();
    let note = body
        .reviewer_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let note_s = note.as_deref().unwrap_or("");
    sqlx::query(
        "UPDATE policy_proposals \
         SET status = 'approved', reviewed_by = $1, \
             reviewed_at = CAST($2 AS TIMESTAMPTZ), \
             reviewer_note = NULLIF($3, '') \
         WHERE proposal_id = $4",
    )
    .bind(&op.email)
    .bind(&reviewed_at)
    .bind(note_s)
    .bind(&rec.proposal_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    rec.status = "approved".to_string();
    rec.reviewed_by = Some(op.email.clone());
    rec.reviewed_at = Some(reviewed_at.clone());
    rec.reviewer_note = note.clone();

    emit_proposal_audit(
        &state,
        agentum_core::models::audit::AuditEventType::PolicyProposalApproved,
        &op,
        &rec,
        serde_json::json!({
            "applied_path": policy_path,
            "reviewer_note": note,
        }),
    )
    .await;
    dispatch_proposal_webhook(&state, EVENT_APPROVED, &rec).await;

    Ok(Json(serde_json::json!({
        "proposal_id": rec.proposal_id,
        "status": "approved",
        "reviewed_by": op.email,
        "reviewed_at": reviewed_at,
        "applied_path": policy_path,
    })))
}

/// `POST /policies/proposals/:id/reject` — reject a pending proposal.
///
/// Admin role. Does NOT require "not the proposer" — the proposer may not
/// reject their own proposal (they should `withdraw` instead) but the route
/// layer doesn't need to block it; `load_proposal_scoped` + the "pending"
/// status guard + anti-self-review at approve-time give the invariant we
/// care about (writes to disk require two parties).
pub async fn reject_proposal(
    State(_state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id, _proposal_id)): Path<(Uuid, Uuid, String)>,
    Json(_body): Json<RejectProposalRequest>,
) -> (
    StatusCode,
    [(&'static str, &'static str); 2],
    Json<serde_json::Value>,
) {
    // Z40 — endpoint hard-deprecated 2026-06-07; Revisions API supersedes it.
    gone_response()
}

#[allow(dead_code)]
async fn _reject_proposal_legacy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, proposal_id)): Path<(Uuid, Uuid, String)>,
    Json(body): Json<RejectProposalRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesWrite)` route layer.

    let mut rec =
        require_proposal_in_project(&state, &op, workspace_id, project_id, &proposal_id).await?;
    if rec.status != "pending" {
        return Err(ApiError(AgentumError::Conflict(format!(
            "proposal is {}, only pending proposals can be rejected",
            rec.status
        ))));
    }
    require_agent_scope_match(&op, &rec.agent_id)?;

    let reviewed_at = Utc::now().to_rfc3339();
    let note = body
        .reviewer_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let note_s = note.as_deref().unwrap_or("");
    sqlx::query(
        "UPDATE policy_proposals \
         SET status = 'rejected', reviewed_by = $1, \
             reviewed_at = CAST($2 AS TIMESTAMPTZ), \
             reviewer_note = NULLIF($3, '') \
         WHERE proposal_id = $4",
    )
    .bind(&op.email)
    .bind(&reviewed_at)
    .bind(note_s)
    .bind(&rec.proposal_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    rec.status = "rejected".to_string();
    rec.reviewed_by = Some(op.email.clone());
    rec.reviewed_at = Some(reviewed_at.clone());
    rec.reviewer_note = note.clone();

    emit_proposal_audit(
        &state,
        agentum_core::models::audit::AuditEventType::PolicyProposalRejected,
        &op,
        &rec,
        serde_json::json!({
            "reviewer_note": note,
        }),
    )
    .await;
    dispatch_proposal_webhook(&state, EVENT_REJECTED, &rec).await;

    Ok(Json(serde_json::json!({
        "proposal_id": rec.proposal_id,
        "status": "rejected",
        "reviewed_by": op.email,
        "reviewed_at": reviewed_at,
    })))
}

/// `POST /policies/proposals/:id/withdraw` — proposer rescinds their own proposal.
///
/// No role guard beyond Operator+ (the baseline for the rest of the file).
/// The handler rejects non-proposers with 403 — only the original proposer
/// may withdraw. `reviewed_by` / `reviewed_at` stay NULL so the DB CHECK
/// allows the transition. Audit event uses `PolicyProposalRejected` with
/// `detail.withdrawn_by_proposer = true` to avoid introducing a fourth
/// audit event variant for a transition that never mutates policy on disk.
pub async fn withdraw_proposal(
    State(_state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id, _proposal_id)): Path<(Uuid, Uuid, String)>,
    Json(_body): Json<WithdrawProposalRequest>,
) -> (
    StatusCode,
    [(&'static str, &'static str); 2],
    Json<serde_json::Value>,
) {
    // Z40 — endpoint hard-deprecated 2026-06-07; Revisions API supersedes it.
    gone_response()
}

#[allow(dead_code)]
async fn _withdraw_proposal_legacy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, proposal_id)): Path<(Uuid, Uuid, String)>,
    Json(_body): Json<WithdrawProposalRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Operator authorization is enforced by
    // the `require_action(Action::ProjectPoliciesWrite)` route layer.

    let mut rec =
        require_proposal_in_project(&state, &op, workspace_id, project_id, &proposal_id).await?;
    if rec.proposed_by != op.email {
        return Err(ApiError(AgentumError::PermissionDenied(
            "only the original proposer may withdraw a proposal".into(),
        )));
    }
    if rec.status != "pending" {
        return Err(ApiError(AgentumError::Conflict(format!(
            "proposal is {}, only pending proposals can be withdrawn",
            rec.status
        ))));
    }

    // reviewed_by/reviewed_at remain NULL — the DB CHECK constraint allows
    // `withdrawn` with both fields NULL.
    sqlx::query(
        "UPDATE policy_proposals \
         SET status = 'withdrawn' \
         WHERE proposal_id = $1",
    )
    .bind(&rec.proposal_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    rec.status = "withdrawn".to_string();

    emit_proposal_audit(
        &state,
        agentum_core::models::audit::AuditEventType::PolicyProposalRejected,
        &op,
        &rec,
        serde_json::json!({
            "withdrawn_by_proposer": true,
        }),
    )
    .await;
    // Withdrawals ride the "rejected" channel on the wire so tenants that
    // subscribe to the webhook see a single lifecycle stream per proposal.
    // The payload's `status: "withdrawn"` + `reviewed_by: None` lets
    // receivers tell the two apart.
    dispatch_proposal_webhook(&state, EVENT_REJECTED, &rec).await;

    Ok(Json(serde_json::json!({
        "proposal_id": rec.proposal_id,
        "status": "withdrawn",
    })))
}

// ─── Sidecar helper (kept private here; matches the shape used in
//     routes/policies.rs — factoring out to a shared module is a drive-by
//     refactor we explicitly avoid per task-scoping rules). ────────────────

// ─── Router ──────────────────────────────────────────────────────────────────

/// Project-scoped policy-proposal routes.
///
/// Mounted at top level of `lib.rs::api_routes()`; full
/// `/workspaces/:workspace_id/projects/:project_id/policies/proposals*`
/// paths are baked in and each route carries its own `route_layer` with
/// `require_action(Action::ProjectPoliciesRead | ProjectPoliciesWrite)`.
/// Handlers extract `(workspace_id, project_id, [:id])` from the URL and
/// rely on `state.policy_proposal_resolver` to confirm a `:id` belongs
/// to the URL's project. Cross-project addressing returns 404
/// (existence-hiding, matching `load_proposal_scoped`).
pub fn project_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use axum::middleware as axum_middleware;
    use axum::routing::{get, post};

    use crate::middleware::scope_access::{require_action, Action};

    // GET (read) and POST (write) share `/policies/proposals` but require
    // different actions. Two separate `Router::new().route(...).merge(...)`
    // sub-routers keep each method's `route_layer` correctly scoped to one
    // verb — applying the layer at the combined `MethodRouter` would force
    // GETs through the Write gate, which is wrong.
    let proposals_list_get = axum::Router::new().route(
        "/workspaces/:workspace_id/projects/:project_id/policies/proposals",
        get(list_proposals).route_layer(axum_middleware::from_fn_with_state(
            state.clone(),
            require_action(Action::ProjectPoliciesRead),
        )),
    );
    let proposals_create_post = axum::Router::new().route(
        "/workspaces/:workspace_id/projects/:project_id/policies/proposals",
        post(create_proposal).route_layer(axum_middleware::from_fn_with_state(
            state.clone(),
            require_action(Action::ProjectPoliciesWrite),
        )),
    );

    axum::Router::new()
        .merge(proposals_list_get)
        .merge(proposals_create_post)
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies/proposals/:id",
            get(get_proposal).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectPoliciesRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies/proposals/:id/approve",
            post(approve_proposal).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectPoliciesWrite),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies/proposals/:id/reject",
            post(reject_proposal).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectPoliciesWrite),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/policies/proposals/:id/withdraw",
            post(withdraw_proposal).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectPoliciesWrite),
            )),
        )
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    //! Z40 — every handler in this module now returns 410 Gone with an
    //! `X-Deprecation: /revisions` header. The legacy integration tests in
    //! `crate::lib::tests` (e.g. `propose_and_approve_declarative_policy_writes_cedar`,
    //! `reject_proposal_marks_rejected`, `withdraw_proposal_proposer_only`,
    //! `list_proposals_tenant_scoped_and_filtered`, etc.) assert the old
    //! 200/201 behavior and are expected to fail at runtime under Z40; they
    //! remain on disk pending the Z41 follow-up that drops the underlying
    //! table and rewrites or removes those test blocks. This module's tests
    //! call the handler functions directly to confirm the deprecation
    //! contract without spinning up the full router + middleware stack.
    use super::*;
    use axum::response::IntoResponse;

    /// Read the `X-Deprecation` and `X-Deprecation-Date` headers off the
    /// response produced by `gone_response`'s tuple.
    fn assert_410_with_headers(
        resp: (
            StatusCode,
            [(&'static str, &'static str); 2],
            Json<serde_json::Value>,
        ),
    ) {
        let response = resp.into_response();
        assert_eq!(response.status(), StatusCode::GONE);
        let headers = response.headers();
        assert_eq!(
            headers
                .get("X-Deprecation")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            "/revisions",
            "X-Deprecation header must point at /revisions"
        );
        assert_eq!(
            headers
                .get("X-Deprecation-Date")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            "2026-06-07",
            "X-Deprecation-Date must be the Z40 ship date"
        );
    }

    #[test]
    fn gone_response_body_shape_is_stable() {
        // Z40 — contract test for the JSON body so any future tweak surfaces
        // here rather than silently breaking integrators reading `successor`.
        let (status, _headers, Json(body)) = gone_response();
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(body["error"], serde_json::json!("deprecated"));
        assert_eq!(body["successor"], serde_json::json!("/revisions"));
        let msg = body["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("policy_proposals is deprecated"),
            "message must explain the deprecation, got: {msg}"
        );
        assert!(
            msg.contains("Revisions API"),
            "message must direct callers to Revisions, got: {msg}"
        );
    }

    #[test]
    fn gone_response_headers_present_and_correct() {
        assert_410_with_headers(gone_response());
    }
}
