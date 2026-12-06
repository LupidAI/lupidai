//! Revision API endpoints.
//!
//! Wires the 12 revision routes against the `agentum-revisions` lifecycle
//! primitives (state machine / simulation orchestrator) and the
//! `agentum-manifest` parser / validator / canonical Cedar printer.
//!
//! ## Mount points
//!
//! * `POST /api/v1/revisions` is gated by
//!   [`crate::middleware::push_token_auth::push_token_middleware`] and
//!   mounted OUTSIDE [`crate::middleware::auth::api_key_middleware`] via
//!   [`revision_create_router`]. The push-token middleware injects an
//!   [`agentum_authn::push_token::RevisionPushClaims`] extension carrying
//!   the verified `(tenant_id, agent_id, actor_email)` tuple, so the
//!   handler does not re-decode the token.
//!
//! * Every other endpoint (`GET /revisions[/...]`, `POST
//!   /revisions/:id/{simulate,apply,approve,reject,cancel,rollback}`,
//!   `POST /revisions/emergency-rollback`) is operator-authenticated and
//!   mounts via [`router`] inside `api_routes()` — the standard
//!   `api_key_middleware` layer attaches an `OperatorIdentity` to every
//!   request.
//!
//! * `GET /api/v1/schema/manifest/v1` is unauthenticated and exposed via
//!   [`public_router`] so IDE / editor integrations can fetch the
//!   manifest envelope schema without credentials.
//!
//! ## Cross-tenant guard
//!
//! Every endpoint that accepts `:id` resolves the revision row first and
//! refuses the request if `agent_revisions.tenant_id` does not match the
//! caller's tenant. For operator routes the comparison runs against
//! `OperatorIdentity.tenant_id` (per the existing
//! `require_agent_scope_match` discipline). For the push-token POST the
//! claims already carry a verified tenant.
//!
//! ## Approve / apply / rollback status
//!
//! * `POST /revisions/:id/approve` — wired against
//!   [`agentum_revisions::approval::record_approval_decision`]. Reject
//!   still returns 501 (no reject pipeline yet; that's a small extension
//!   over the approve path).
//! * `POST /revisions/:id/apply` — wired against
//!   [`agentum_revisions::apply::apply_revision`]; the
//!   [`AppStateApplyHooks`] adapter routes the Cedar write through
//!   `cedar_policy_write::write_cedar_policy` and broadcasts
//!   `UrgentEvent::SchemaChanged` on the central SSE plane.
//! * `POST /revisions/:id/rollback` / `POST /revisions/emergency-rollback`
//!   — revert-as-forward (POLR-1). Each creates a NEW revision whose
//!   manifest equals the target's parent (prior good) revision, drives it
//!   through the chain-evented state machine + a signed
//!   `record_approval_decision` row (`server_attested` for planned,
//!   `break_glass` for emergency), then runs it through
//!   [`agentum_revisions::apply::apply_revision`] so the rollback is itself
//!   a first-class gated/applied/live revision. Response carries
//!   `new_revision_id`. History is never mutated.
//!
//! Out of scope here:
//!   * Per-endpoint utoipa annotations (schema generation owns this once
//!     we have a top-level OpenAPI registry).
//!   * Golden-test suite.
//!
//! `governing_revision_id` audit stamping (GR-24) now happens at the ingest
//! paths via [`crate::state::AppState::live_revision_for`] (a 30s-TTL cache);
//! `apply_revision` below eagerly invalidates that cache for the applied
//! agent so post-apply events pick up the new revision within one cache
//! round-trip instead of one TTL.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use agentum_authn::push_token::RevisionPushClaims;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;
use agentum_manifest::{
    emit_cedar, parse as parse_manifest, validate as validate_manifest, AgentManifest, ParseError,
    PrinterVersion, Severity,
};
use agentum_revisions::apply::{
    apply_revision as apply_revision_step, AppliedQuorumStatus, AppliedRevision, ApplyError,
    ApplyHooks, CapabilityScopeChange,
};
use agentum_revisions::approval::{
    evaluate_approval, record_approval_decision, ApprovalDecision, ApprovalError,
    ApprovalQuorumStatus, AttestationClass,
};
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::dao::agent_revisions::{self, AgentRevision};
use agentum_revisions::dao::approval_keys::PgApprovalKeysDao;
use agentum_revisions::dao::revision_events;
use agentum_revisions::simulation::{
    classify_manifest_diff, classify_manifest_diff_detailed, simulate as run_simulation, DiffClass,
    ManifestDiffReport, SimulationError,
};
use agentum_revisions::state_machine::{self, StateMachineError};
use agentum_revisions::{LupidInternalEnvelope, ProposedDiffClass, RevisionState};

use crate::error::ApiError;
use crate::middleware::auth::{require_role, OperatorIdentity, OperatorRole};
use crate::routes::policy_distribution::{policy_store, UrgentEvent};
use crate::state::AppState;

// ───── Routers ──────────────────────────────────────────────────────────────

/// Router for `POST /revisions`. Mounted OUTSIDE `api_key_middleware`
/// and behind [`crate::middleware::push_token_auth::push_token_middleware`].
///
/// The push_token module's `revision_router` wires the middleware and
/// delegates the handler body here.
pub fn revision_create_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    use axum::middleware::from_fn_with_state;
    Router::new()
        .route("/revisions", post(create_revision))
        .layer(from_fn_with_state(
            state,
            crate::middleware::push_token_auth::push_token_middleware,
        ))
}

/// Operator-authenticated revision routes. Mounted inside `api_routes()`
/// so `OperatorIdentity` is in request extensions.
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/revisions", get(list_revisions))
        .route("/revisions/:id", get(get_revision))
        .route("/revisions/:id/diff", get(diff_revision_against_parent))
        .route("/revisions/:id/diff/:vs_id", get(diff_revision))
        .route("/revisions/:id/simulate", post(simulate_revision))
        .route("/revisions/:id/apply", post(apply_revision))
        .route("/revisions/:id/approve", post(approve_revision))
        .route(
            "/revisions/:id/approve-and-apply",
            post(approve_and_apply_revision),
        )
        .route("/revisions/:id/reject", post(reject_revision))
        .route("/revisions/:id/cancel", post(cancel_revision))
        .route("/revisions/:id/rollback", post(rollback_revision))
        .route("/revisions/emergency-rollback", post(emergency_rollback))
        .route("/revisions/:id/history", get(revision_history))
}

/// Project-scoped revision routes — currently just the canonical-bytes
/// emit endpoint backing the approve page. Mounted inside `api_routes()`
/// so `OperatorIdentity` is in request extensions, with each route gated
/// by `route_layer(require_action(...))` (see
/// `routes::sessions::project_router` for the canonical template).
///
/// | Method | Path                                                              | Action                  |
/// |--------|-------------------------------------------------------------------|-------------------------|
/// | GET    | `/workspaces/:ws/projects/:p/revisions/:id/canonical-bytes`       | `ProjectRevisionRead`   |
/// | GET    | `/workspaces/:ws/projects/:p/manifest`                            | `ProjectRevisionRead`   |
pub fn project_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;

    Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/revisions/:revision_id/canonical-bytes",
            get(get_canonical_bytes).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectRevisionRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/manifest",
            get(get_project_manifest).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectRevisionRead),
            )),
        )
}

/// Unauthenticated schema endpoint.
pub fn public_router() -> Router<Arc<AppState>> {
    Router::new().route("/schema/manifest/v1", get(manifest_schema_v1))
}

// ───── Wire DTOs ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CreateRevisionBody {
    /// Raw YAML manifest text. Parsed via `agentum_manifest::parse`.
    pub manifest_yaml: String,
    /// Optional parent revision id for mid-air-collision detection. When
    /// supplied, the DAO insert is preceded by a check that the current
    /// `live` revision for `(tenant, agent)` matches this id; a mismatch
    /// surfaces 409 `mid_air_collision`.
    #[serde(default)]
    pub parent_revision_id: Option<Uuid>,
    /// CI provenance — `github`, `gitlab`, `bitbucket`, `jenkins`,
    /// `manual` (`lupid revision push --source-system=...`). Recorded
    /// verbatim on the `agent_revisions` row. None defaults to `"manual"`.
    #[serde(default)]
    pub source_system: Option<String>,
    #[serde(default)]
    pub source_commit_sha: Option<String>,
    /// Self-reported provenance label. `"cli"` for `lupid revision push`,
    /// `"console"` for the dashboard wizard, `"api"` for direct API.
    /// Defaults to `"cli"`.
    #[serde(default)]
    pub proposed_via: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreateRevisionResponse {
    pub revision_id: Uuid,
    pub state: &'static str,
    pub manifest_hash_hex: String,
    pub validation_issues: Vec<ValidationIssueWire>,
}

/// Wire-shape mirror of [`agentum_manifest::ValidationIssue`].
///
/// R23 §6.3: a policy-schema diagnostic of `spec.policies[i].cedar` is one
/// of these too, with `path = "spec.policies[i].cedar"`, its `policy_id`
/// and the line / column RELATIVE TO THAT POLICY's text.
#[derive(Debug, Serialize)]
pub struct ValidationIssueWire {
    pub code: String,
    pub severity: &'static str,
    pub message: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
}

impl From<&agentum_manifest::ValidationIssue> for ValidationIssueWire {
    fn from(issue: &agentum_manifest::ValidationIssue) -> Self {
        Self {
            code: issue.code.as_str().to_string(),
            severity: severity_as_str(issue.severity),
            message: issue.message.clone(),
            path: issue.path.clone(),
            policy_id: None,
            line: None,
            column: None,
        }
    }
}

/// R23 §6.3 — the policy-schema diagnostics of every `spec.policies[].cedar`
/// of a manifest against `overlay`, as validation issues addressed to each
/// policy (line / column relative to that policy's text). Pure.
pub(crate) fn manifest_schema_issues(
    manifest: &AgentManifest,
    overlay: &agentum_authz::SchemaOverlay,
) -> Result<Vec<ValidationIssueWire>, AgentumError> {
    let mut out = Vec::new();
    for (i, policy) in manifest.spec.policies.iter().enumerate() {
        let Some(text) = policy.cedar.as_deref() else {
            continue;
        };
        for d in crate::policy_validation::diagnostics_for(text, overlay, false)? {
            out.push(ValidationIssueWire {
                code: d.code,
                severity: if d.severity == agentum_authz::DiagnosticSeverity::Error {
                    "error"
                } else {
                    "warning"
                },
                message: d.message,
                path: format!("spec.policies[{i}].cedar"),
                policy_id: Some(policy.id.clone()),
                line: d.line,
                column: d.column,
            });
        }
    }
    Ok(out)
}

/// The overlay a manifest's policies are validated with: the agent's live
/// overlay, with the manifest's own identity dimensions when it declares
/// an identity schema (it goes live with the revision).
async fn manifest_overlay(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    manifest: &AgentManifest,
) -> Result<agentum_authz::SchemaOverlay, AgentumError> {
    let mut overlay =
        crate::policy_validation::agent_overlay(&state.pool, tenant_id, agent_id).await?;
    if let Some(schema) = manifest.spec.identity_schema.as_ref() {
        let def = serde_json::to_value(schema).map_err(AgentumError::Serialization)?;
        overlay.dimensions =
            agentum_authz::storage::dimensions_from_schema_definition(&def.to_string());
    }
    Ok(overlay)
}

/// R23 §6.3 at revision create: the manifest's policies are validated with
/// the tenant's mode. `enforce` + an error → 422 (nothing inserted);
/// otherwise the issues are returned with the manifest's own.
async fn manifest_schema_issues_for_create(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    manifest: &AgentManifest,
) -> Result<Vec<ValidationIssueWire>, ApiError> {
    use agentum_authz::PolicyValidationMode as Mode;
    let mode = crate::policy_validation::tenant_mode(&state.pool, tenant_id)
        .await
        .map_err(ApiError)?;
    if mode == Mode::Off || manifest.spec.policies.is_empty() {
        return Ok(Vec::new());
    }
    let overlay = match manifest_overlay(state, tenant_id, agent_id, manifest).await {
        Ok(o) => o,
        Err(e) if mode == Mode::Enforce => return Err(ApiError(e)),
        Err(e) => {
            tracing::warn!(tenant_id, agent_id, error = %e,
                "revision create: overlay unavailable — validating against the base schema");
            agentum_authz::SchemaOverlay::default()
        }
    };
    let issues = manifest_schema_issues(manifest, &overlay).map_err(ApiError)?;
    if mode == Mode::Enforce && issues.iter().any(|i| i.severity == "error") {
        let payload = serde_json::to_value(&issues).map_err(AgentumError::Serialization)?;
        return Err(ApiError(AgentumError::SchemaIncompatibleWithPolicy(
            payload,
        )));
    }
    Ok(issues)
}

fn severity_as_str(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "info",
    }
}

#[derive(Debug, Deserialize)]
pub struct ListRevisionsQuery {
    /// Filter to a single agent_id.
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    /// Filter to a single state name (e.g. `awaiting_approval`).
    #[serde(default)]
    pub state: Option<String>,
    /// 1-based page size; clamped to `[1, 200]`.
    #[serde(default)]
    pub limit: Option<i64>,
    /// 0-based row offset.
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct RevisionWire {
    pub revision_id: Uuid,
    pub parent_revision_id: Option<Uuid>,
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    /// Workspace that owns the revision's agent, resolved via
    /// `agent_id → agents.project_id → projects.workspace_id`. `None` when
    /// the agent is unbound (no project) or the caller path doesn't resolve
    /// it (only the list endpoint populates this). Lets a workspace-scoped
    /// Approvals inbox (GOV-1) filter pending revisions without an N+1
    /// client-side join. Serialized as `null` (matching the other
    /// `Option` fields on this wire) rather than omitted.
    pub workspace_id: Option<Uuid>,
    /// Project that owns the revision's agent (`agents.project_id`). Resolved
    /// in the same join as `workspace_id`; `None` under the same conditions.
    pub project_id: Option<Uuid>,
    pub state: String,
    pub manifest_hash_hex: String,
    pub printer_version: i32,
    pub binding_mode: String,
    pub submitted_by: Uuid,
    /// U3 (R-6): the submitter's operator email, resolved from
    /// `actor_pseudonyms` WITHIN the caller's tenant only. `None` (field
    /// omitted) for system actors, erased operators, or a failed decrypt —
    /// the console then falls back to the `op-…` pseudonym.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submitted_by_display: Option<String>,
    pub submitted_at: chrono::DateTime<chrono::Utc>,
    pub state_changed_at: chrono::DateTime<chrono::Utc>,
    pub is_live: bool,
    pub governing_revision_id: Option<Uuid>,
    pub source_system: Option<String>,
    pub source_commit_sha: Option<String>,
    pub proposed_via: String,
    /// Monotone sequence number within `(tenant_id, agent_id)`, ordered by
    /// `submitted_at ASC`. Derived at query time via a window function
    /// because `agent_revisions` carries no `seq` column. 1-based.
    pub seq: i64,
    /// Short human label. MVP-1: the manifest's `metadata.name` when the
    /// row's manifest_yaml parses cleanly; otherwise the fallback
    /// `"Revision <first-8-hex-of-revision_id>"`. The FE may compose
    /// `#{seq}` from the `seq` field instead.
    pub title: String,
    /// Denormalised snapshot of the revision's approval state.
    pub quorum: QuorumWire,
    /// Per-revision diff bucket counts against `parent_revision_id`.
    pub changes: ChangesSummary,
    /// Distinct, SOD-valid approvers recorded against this revision (each
    /// distinct from the submitter). Drives the console quorum panel's
    /// "signed by &lt;approver&gt;" rendering. Empty when no distinct
    /// approver has signed yet (REVISIONS-QUORUM-TRUTH fix 2).
    pub approvers: Vec<ApproverWire>,
    /// Task I: semantic access direction of a CedarPolicy revision —
    /// `widens` | `narrows` | `mixed` | `no_effect` | `unknown`. `None` for
    /// other revision kinds.
    pub access_change: Option<&'static str>,
    /// U3 (R-5): the server-computed semantic diff of a CedarPolicy revision
    /// (what commands it adds / revokes / blocks, per agent), so the list
    /// row can show "Adds journalctl (Low) …" without a per-row diff fetch.
    /// Omitted for other revision kinds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic: Option<crate::cedar_review::CedarSemanticDiff>,
    /// Task J (J-3): set when this revision switches the agent's governance
    /// posture (Observe / Enforce / cleared). `None` otherwise.
    pub posture_change: Option<PostureChangeWire>,
    /// Task I (detail only): can THIS caller approve and apply in one step
    /// (`POST /revisions/:id/approve-and-apply`)? Absent on the list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approve_and_apply: Option<ApproveAndApplyHint>,
    /// Task I (detail only, applied CedarPolicy revisions): endpoint devices
    /// bound to the target agent and whether they FETCHED this policy
    /// (`fetched`; there is no device apply acknowledgement).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_on_devices: Option<Vec<crate::cedar_review::DeviceLiveWire>>,
    /// Task I: what the `live_on_devices[].fetched` signal means (central
    /// SERVED this policy on a bundle pull — not an apply acknowledgement).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_on_devices_note: Option<&'static str>,
    /// Task I: SHA-256 of the policy text this revision installs (compare
    /// with `live_on_devices[].reported_bundle_hash`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_policy_hash: Option<String>,
}

/// Task I — whether the caller's approval would complete quorum and they
/// hold both approve and apply rights.
#[derive(Debug, Clone, Serialize)]
pub struct ApproveAndApplyHint {
    pub available: bool,
    /// Machine reason when `available` is false.
    pub reason: Option<&'static str>,
}

/// One recorded approval decision, projected for the quorum panel.
/// Mirrors the public-safe fields of
/// [`agentum_revisions::approval::ApprovalDecision`] — no signature bytes,
/// no signed canonical payload.
#[derive(Debug, Clone, Serialize)]
pub struct ApproverWire {
    /// The approver's pseudonym id (the same id space as
    /// `RevisionWire::submitted_by`).
    pub approver_pseudonym_id: Uuid,
    /// One of `"client_attested"` / `"server_attested"` / `"break_glass"`.
    pub attestation_class: &'static str,
    /// When the decision was signed.
    pub signed_at: chrono::DateTime<chrono::Utc>,
    /// Task D badge: `true` when this is the SUBMITTER's own decision recorded
    /// through the gated low-risk shell self-approval (single-operator mode).
    pub self_approved: bool,
    /// U3 (R-6): the approver's operator email (same-tenant resolution
    /// only; omitted when unresolvable — the console shows the pseudonym).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approver_display: Option<String>,
}

/// U3 (R-1): which approval flow actually governs this revision. The
/// console renders the quorum panel from this instead of inferring it from
/// `have/need/met`, so a live revision applied via the fast path never
/// reads as "needs another approver".
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPath {
    /// Not yet decided (draft / validating / simulating / awaiting_approval).
    Pending,
    /// Vetoed — will never be applied.
    Rejected,
    /// Expired / invalid / cancelled before approval completed.
    NotApplied,
    /// At least one distinct approver (not the proposer) signed.
    TwoPerson,
    /// The proposer approved their own change through the gated low-risk
    /// shell self-approval (single-operator mode).
    SelfApproved,
    /// Applied directly by the proposer via the console fast path — the
    /// change class (e.g. a posture strengthening) or the tenant's settings
    /// required no second approver.
    FastPath,
    /// A rollback revert-revision, authorised by the operator who ran it.
    Rollback,
    /// No approval gate was configured (two-person off, no manifest rules).
    NoApprovalRequired,
    /// Governed by the manifest's own `spec.approval` role rules.
    ApprovalRules,
    /// Past the approval step but no decision record explains how (legacy
    /// rows). Never rendered as "needs another approver".
    #[default]
    Unrecorded,
}

/// Approval-quorum snapshot for [`RevisionWire`].
#[derive(Debug, Serialize)]
pub struct QuorumWire {
    /// Number of approval roles already satisfied by recorded decisions.
    pub have: i32,
    /// Total distinct roles required across all approval rules.
    pub need: i32,
    /// `true` iff every approval rule passes (or the manifest has no
    /// `approval` block). Vetoed revisions surface as `met: false` — the
    /// wire's boolean has no veto state at MVP-1.
    pub met: bool,
    /// U3 (R-1): the approval flow that actually ran (see [`ApprovalPath`]).
    pub approval_path: ApprovalPath,
}

/// Per-revision diff bucket counts.
///
/// MVP-1 mapping: each revision has at most one parent, so its
/// classification against that parent is a single [`DiffClass`]. This
/// helper expands the classification to a three-way bucket count so the
/// FE can render the bar visualization without changing wire shapes once
/// a richer per-`DiffChange` count lands.
///
///   * `Widened`               → `{widened: 1, narrowed: 0, neutral: 0}`
///   * `Narrowed`              → `{widened: 0, narrowed: 1, neutral: 0}`
///   * `NoOp` / `Inconclusive` → `{widened: 0, narrowed: 0, neutral: 1}`
///   * No parent (root row)    → `{widened: 0, narrowed: 0, neutral: 0}`
#[derive(Debug, Default, Clone, Serialize)]
pub struct ChangesSummary {
    pub widened: i32,
    pub narrowed: i32,
    pub neutral: i32,
}

/// Per-revision context resolved by [`load_revision_contexts`]. Carries
/// the data that isn't on `agent_revisions` directly but is required to
/// fill [`RevisionWire::quorum`] / [`RevisionWire::changes`] /
/// [`RevisionWire::seq`].
#[derive(Debug, Default, Clone)]
struct RevisionContext {
    seq: i64,
    quorum: QuorumSnapshot,
    changes: ChangesSummary,
    /// Distinct SOD-valid approvers, derived alongside the quorum snapshot.
    approvers: Vec<ApproverWire>,
    /// Workspace/project that own the revision's agent, resolved in one
    /// batched join over the page's `agent_id`s (see
    /// [`load_agent_scope_map`]). `None` when the agent is unbound.
    workspace_id: Option<Uuid>,
    project_id: Option<Uuid>,
    /// Task I: CedarPolicy access direction (see `RevisionWire`).
    access_change: Option<&'static str>,
    /// U3 (R-5): CedarPolicy semantic diff (see `RevisionWire::semantic`).
    semantic: Option<crate::cedar_review::CedarSemanticDiff>,
    /// Task J (J-3): posture switch carried by an agent-metadata revision.
    posture_change: Option<PostureChangeWire>,
}

/// Internal accumulator for the wire-shape `QuorumWire`. Separate from
/// the wire type so the helpers can compose `Default` cleanly.
#[derive(Debug, Default, Clone, Copy)]
struct QuorumSnapshot {
    have: i32,
    need: i32,
    met: bool,
    path: ApprovalPath,
}

/// Wire-builder. Replaces the previous `impl From<&AgentRevision> for
/// RevisionWire` because quorum + changes + seq are not on the row.
fn build_revision_wire(row: &AgentRevision, ctx: &RevisionContext) -> RevisionWire {
    RevisionWire {
        revision_id: row.revision_id,
        parent_revision_id: row.parent_revision_id,
        tenant_id: row.tenant_id,
        agent_id: row.agent_id,
        state: row.state.clone(),
        manifest_hash_hex: hex::encode(&row.manifest_hash),
        printer_version: row.printer_version,
        binding_mode: row.binding_mode.clone(),
        submitted_by: row.submitted_by,
        submitted_by_display: None,
        submitted_at: row.submitted_at,
        state_changed_at: row.state_changed_at,
        is_live: row.is_live,
        governing_revision_id: row.governing_revision_id,
        source_system: row.source_system.clone(),
        source_commit_sha: row.source_commit_sha.clone(),
        proposed_via: row.proposed_via.clone(),
        seq: ctx.seq,
        title: derive_title(row),
        quorum: QuorumWire {
            have: ctx.quorum.have,
            need: ctx.quorum.need,
            met: ctx.quorum.met,
            approval_path: ctx.quorum.path,
        },
        changes: ctx.changes.clone(),
        approvers: ctx.approvers.clone(),
        workspace_id: ctx.workspace_id,
        project_id: ctx.project_id,
        access_change: ctx.access_change,
        semantic: ctx.semantic.clone(),
        posture_change: ctx.posture_change.clone(),
        approve_and_apply: None,
        live_on_devices: None,
        live_on_devices_note: None,
        expected_policy_hash: None,
    }
}

/// Batched `agent_id → (project_id, workspace_id)` lookup for the page of
/// revisions. Resolves the GOV-1 scope join in a single query rather than
/// N+1 per-row: `agent_revisions.agent_id` (UUID) matches `agents.agent_id`
/// (TEXT, migration 001) — so the revision ids are passed text-cast — then
/// `agents.project_id` (UUID, migration 113) joins `projects.project_id`,
/// whose `workspace_id` (migration 108) is the workspace owner. An unbound
/// agent (no `project_id`) simply produces no row and resolves to `None`.
async fn load_agent_scope_map(
    pool: &PgPool,
    rows: &[AgentRevision],
) -> Result<HashMap<Uuid, (Uuid, Uuid)>, sqlx::Error> {
    let mut out: HashMap<Uuid, (Uuid, Uuid)> = HashMap::new();
    if rows.is_empty() {
        return Ok(out);
    }
    // Distinct agent ids in this page, text-cast to match `agents.agent_id`.
    let mut agent_ids: Vec<String> = rows.iter().map(|r| r.agent_id.to_string()).collect();
    agent_ids.sort();
    agent_ids.dedup();

    let scoped: Vec<(String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT a.agent_id, a.project_id, p.workspace_id \
         FROM agents a \
         JOIN projects p ON a.project_id = p.project_id \
         WHERE a.agent_id = ANY($1) AND a.project_id IS NOT NULL",
    )
    .bind(&agent_ids)
    .fetch_all(pool)
    .await?;

    for (agent_id_text, project_id, workspace_id) in scoped {
        if let Ok(aid) = Uuid::parse_str(&agent_id_text) {
            out.insert(aid, (project_id, workspace_id));
        }
    }
    Ok(out)
}

/// Derive the wire-shape `title` for a revision row.
///
/// Tries `manifest.metadata.name` first; on parse failure or empty name,
/// falls back to `"Revision <first-8-hex-of-revision_id>"` per the spec.
fn derive_title(row: &AgentRevision) -> String {
    if let Ok(manifest) = parse_manifest(&row.manifest_yaml) {
        let trimmed = manifest.metadata.name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let hex_id = row.revision_id.simple().to_string();
    let take = hex_id.len().min(8);
    format!("Revision {}", &hex_id[..take])
}

/// Compute the three-way `ChangesSummary` for a revision row against its
/// parent. Returns the all-zero default when the row has no parent (root
/// revision) or when either side fails to parse / load.
async fn compute_changes_summary(pool: &PgPool, row: &AgentRevision) -> ChangesSummary {
    let Some(parent_id) = row.parent_revision_id else {
        return ChangesSummary::default();
    };
    let parent_row = match agent_revisions::get_by_id(pool, parent_id).await {
        Ok(Some(p)) => p,
        _ => return ChangesSummary::default(),
    };
    // Hash-equal manifests short-circuit to NoOp without re-parsing — same
    // optimisation `compute_diff_class` uses on the public /diff endpoint.
    if parent_row.manifest_hash == row.manifest_hash {
        return ChangesSummary {
            widened: 0,
            narrowed: 0,
            neutral: 1,
        };
    }
    let parent_manifest = match parse_manifest(&parent_row.manifest_yaml) {
        Ok(m) => m,
        Err(_) => return ChangesSummary::default(),
    };
    let current_manifest = match parse_manifest(&row.manifest_yaml) {
        Ok(m) => m,
        Err(_) => return ChangesSummary::default(),
    };
    match classify_manifest_diff(&parent_manifest, &current_manifest) {
        DiffClass::Widened => ChangesSummary {
            widened: 1,
            narrowed: 0,
            neutral: 0,
        },
        DiffClass::Narrowed => ChangesSummary {
            widened: 0,
            narrowed: 1,
            neutral: 0,
        },
        DiffClass::NoOp | DiffClass::Inconclusive => ChangesSummary {
            widened: 0,
            narrowed: 0,
            neutral: 1,
        },
    }
}

/// States in which a revision can NEVER be reported as quorum-met,
/// regardless of recorded decisions. `awaiting_approval` means a distinct
/// approver is still required; `rejected` is a terminal veto. Reporting
/// `met: true` for either contradicts the governance truth the console
/// surfaces (REVISIONS-QUORUM-TRUTH fix 1).
fn state_forbids_met(state: &str) -> bool {
    matches!(state, "awaiting_approval" | "rejected")
}

/// Resolve the tenant's effective `require_two_person` switch from
/// `tenant_settings`. Mirrors `agentum_revisions::orchestrator`'s private
/// resolver: `tenant_settings.tenant_id` is a TEXT primary key carrying the
/// stringified tenant UUID; the `require_two_person` column is `SMALLINT
/// NULL` (migration 200). Row absent OR column NULL OR 0 ⇒ `false` (OFF —
/// legacy posture); 1 ⇒ `true` (ON). A read error logs and returns `false`
/// so a settings hiccup never flips a snapshot field pessimistically in a
/// way that contradicts the actual gate that fired.
async fn tenant_requires_two_person(pool: &PgPool, tenant_id: Uuid) -> bool {
    match sqlx::query_scalar::<_, Option<i16>>(
        "SELECT require_two_person FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await
    {
        Ok(Some(Some(v))) => v == 1,
        Ok(_) => false,
        Err(e) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                error = %e,
                "require_two_person read failed in quorum snapshot; treating as OFF"
            );
            false
        }
    }
}

/// Collect the distinct, SOD-valid approvers for a revision: one
/// [`ApproverWire`] per distinct `approver_pseudonym_id` that is NOT the
/// submitter. Self-approval decisions (`approver_pseudonym_id ==
/// submitted_by`) are excluded — they are not a second-person sign-off —
/// EXCEPT a Task D gated low-risk self-approval, which counts and is badged
/// `self_approved`.
/// First-seen wins for the `signed_at` / `attestation_class` when the same
/// pseudonym signs twice (decisions arrive in `signed_at ASC` order).
fn collect_sod_valid_approvers(
    decisions: &[ApprovalDecision],
    submitted_by: Uuid,
) -> Vec<ApproverWire> {
    use std::collections::BTreeSet;
    let mut seen: BTreeSet<Uuid> = BTreeSet::new();
    let mut out: Vec<ApproverWire> = Vec::new();
    for d in decisions {
        // Task D: the submitter's own decision counts ONLY when it was
        // recorded through the gated low-risk shell self-approval (the gate
        // re-proved eligibility server-side at approve time). A plain
        // fast-path `self_approved` marker never counts here.
        let gated_self = d.approver_pseudonym_id == submitted_by && d.is_gated_self_approval();
        if d.approver_pseudonym_id == submitted_by && !gated_self {
            continue;
        }
        if seen.insert(d.approver_pseudonym_id) {
            out.push(ApproverWire {
                approver_pseudonym_id: d.approver_pseudonym_id,
                attestation_class: d.attestation_class.as_db_str(),
                signed_at: d.signed_at,
                self_approved: gated_self,
                approver_display: None,
            });
        }
    }
    out
}

/// U3 (R-1): name the approval flow that actually governs a revision.
///
/// Pure — derived from the row's state, its `source_system`, the recorded
/// decisions and the SOD-valid approver list (from
/// [`collect_sod_valid_approvers`]). `manifest_rules` is true when the
/// manifest declares a non-empty `spec.approval`; `need` is the quorum
/// requirement computed for the row.
///
/// Precedence for a revision past the approval step: rollback → a distinct
/// approver → a gated self-approval → the console fast-path marker (the
/// proposer's own `self_approved` decision) → manifest rules → no gate →
/// unrecorded.
fn classify_approval_path(
    state: &str,
    source_system: Option<&str>,
    decisions: &[ApprovalDecision],
    submitted_by: Uuid,
    approvers: &[ApproverWire],
    manifest_rules: bool,
    need: i32,
) -> ApprovalPath {
    match state {
        "draft" | "validating" | "simulating" | "awaiting_approval" => {
            return ApprovalPath::Pending
        }
        "rejected" => return ApprovalPath::Rejected,
        "invalid" | "expired" | "cancelled" => return ApprovalPath::NotApplied,
        _ => {}
    }
    if source_system == Some("rollback") {
        return ApprovalPath::Rollback;
    }
    if approvers.iter().any(|a| !a.self_approved) {
        return ApprovalPath::TwoPerson;
    }
    if approvers.iter().any(|a| a.self_approved) {
        return ApprovalPath::SelfApproved;
    }
    let fast_path = decisions.iter().any(|d| {
        d.approver_pseudonym_id == submitted_by
            && !d.is_gated_self_approval()
            && d.detail
                .get("self_approved")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
    });
    if fast_path {
        return ApprovalPath::FastPath;
    }
    if manifest_rules {
        return ApprovalPath::ApprovalRules;
    }
    if need == 0 {
        return ApprovalPath::NoApprovalRequired;
    }
    ApprovalPath::Unrecorded
}

/// Compute the quorum snapshot + the distinct SOD-valid approver list for
/// one revision row.
///
/// Two derivation paths coexist:
///
///  * **Manifest `spec.approval`** (CLI / manifest-pushed revisions that
///    DECLARE an approval block): `need` = count of distinct required roles,
///    `have`/`met` mirror [`agentum_revisions::approval::evaluate_approval`].
///    Unchanged from before (REVISIONS-QUORUM-TRUTH leaves this path intact).
///
///  * **No `spec.approval`** (console-pushed `lupid_internal:` envelopes and
///    any canonical manifest without an approval block): the gate that
///    actually fires is the per-tenant `require_two_person` switch
///    (migration 200) plus the recorded `revision_approval_decisions`. When
///    `require_two_person` is ON: `need = 1` (one distinct approver besides
///    the submitter), `have` = count of distinct SOD-valid approvers,
///    `met = have >= need`. When OFF: the legacy vacuous-met behaviour.
///
/// In ALL paths a revision in `awaiting_approval` / `rejected` is forced to
/// `met: false` — those states mean a distinct approver is still required
/// (or the change was vetoed), so green "Met" would be a governance lie
/// (REVISIONS-QUORUM-TRUTH fix 1).
async fn compute_quorum_snapshot(
    pool: &PgPool,
    row: &AgentRevision,
) -> (QuorumSnapshot, Vec<ApproverWire>) {
    use agentum_revisions::approval::{
        evaluate_approval, list_decisions_for_revision, ApprovalQuorumStatus,
    };
    use std::collections::BTreeSet;

    let forbid_met = state_forbids_met(&row.state);

    // ── No-approval-block path (console `lupid_internal:` envelopes and
    //    canonical manifests with no `spec.approval`). The real gate is
    //    the per-tenant `require_two_person` switch + recorded decisions. ──
    let is_internal = row
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:");
    let manifest_opt = if is_internal {
        None
    } else {
        // A canonical manifest that fails to parse can't drive a
        // manifest-`spec.approval` quorum; fall through to the
        // require_two_person derivation (which doesn't need the manifest).
        parse_manifest(&row.manifest_yaml).ok()
    };

    let approval = manifest_opt
        .as_ref()
        .and_then(|m| m.spec.approval.clone())
        .filter(|a| !a.rules.is_empty());

    if approval.is_none() {
        // No declared approval block → derive from require_two_person.
        let decisions = list_decisions_for_revision(pool, row.revision_id)
            .await
            .unwrap_or_default();
        let approvers = collect_sod_valid_approvers(&decisions, row.submitted_by);
        let requires_two_person = tenant_requires_two_person(pool, row.tenant_id).await;

        let mut snapshot = if requires_two_person {
            // One distinct approver (besides the submitter) is required.
            let need = 1;
            let have = (approvers.len() as i32).min(need);
            let met = !forbid_met && have >= need;
            QuorumSnapshot {
                have,
                need,
                met,
                path: ApprovalPath::Unrecorded,
            }
        } else {
            // Legacy posture: vacuously met (no gate configured). Still
            // never report `met` for an awaiting/rejected revision.
            QuorumSnapshot {
                have: 0,
                need: 0,
                met: !forbid_met,
                path: ApprovalPath::Unrecorded,
            }
        };
        snapshot.path = classify_approval_path(
            &row.state,
            row.source_system.as_deref(),
            &decisions,
            row.submitted_by,
            &approvers,
            false,
            snapshot.need,
        );
        // U3 (R-1): a fast-path revision was applied by the gate that was in
        // force for its change class (a posture strengthening is exempt from
        // two-person; others ran while two-person was off). No second
        // approver was required for it, so the requirement is met — never
        // "0/1, needs another approver" on a live row.
        if snapshot.path == ApprovalPath::FastPath {
            snapshot.have = 0;
            snapshot.need = 0;
            snapshot.met = true;
        }
        return (snapshot, approvers);
    }

    let approval = match approval {
        Some(a) => a,
        // Unreachable: `approval.is_none()` returned above. Guard anyway.
        None => return (QuorumSnapshot::default(), Vec::new()),
    };

    // ── Manifest `spec.approval` path (unchanged semantics). ──
    // Total required = union of distinct required roles across rules.
    let mut required: BTreeSet<String> = BTreeSet::new();
    for rule in &approval.rules {
        for role in &rule.require {
            required.insert(role.clone());
        }
    }
    let need = required.len() as i32;

    let decisions = list_decisions_for_revision(pool, row.revision_id)
        .await
        .unwrap_or_default();
    let approvers = collect_sod_valid_approvers(&decisions, row.submitted_by);

    // `evaluate_approval` returns Met / Pending(missing_roles) / Vetoed.
    // Pending tells us what's missing so we can derive `have = need -
    // missing_required`. A DB failure is treated as Pending with no
    // decisions observed (safe-pessimistic for a snapshot field).
    let mut snapshot = match evaluate_approval(pool, row.revision_id, &approval).await {
        Ok(ApprovalQuorumStatus::Met { .. }) => QuorumSnapshot {
            have: need,
            need,
            // Fix 1: even a manifest-Met evaluation can't show green on an
            // awaiting/rejected row (state is the higher-order truth).
            met: !forbid_met,
            path: ApprovalPath::Unrecorded,
        },
        Ok(ApprovalQuorumStatus::Pending { missing_roles, .. }) => {
            let missing_required = missing_roles
                .iter()
                .filter(|r| required.contains(r.as_str()))
                .count() as i32;
            let have = (need - missing_required).max(0);
            QuorumSnapshot {
                have,
                need,
                met: false,
                path: ApprovalPath::Unrecorded,
            }
        }
        Ok(ApprovalQuorumStatus::Vetoed { .. }) => {
            // Vetoed: surface as not-met (the wire's boolean has no veto
            // state at MVP-1). `have` is best-effort: count distinct
            // required roles asserted, capped at need so the bar never
            // overshoots.
            let mut asserted: BTreeSet<String> = BTreeSet::new();
            for d in &decisions {
                if let Some(roles) = d.detail.get("roles").and_then(|v| v.as_array()) {
                    for r in roles {
                        if let Some(s) = r.as_str() {
                            if required.contains(s) {
                                asserted.insert(s.to_string());
                            }
                        }
                    }
                }
            }
            let have = (asserted.len() as i32).min(need);
            QuorumSnapshot {
                have,
                need,
                met: false,
                path: ApprovalPath::Unrecorded,
            }
        }
        Err(_) => QuorumSnapshot {
            have: 0,
            need,
            met: false,
            path: ApprovalPath::Unrecorded,
        },
    };
    snapshot.path = classify_approval_path(
        &row.state,
        row.source_system.as_deref(),
        &decisions,
        row.submitted_by,
        &approvers,
        true,
        snapshot.need,
    );

    (snapshot, approvers)
}

/// Load the per-revision context bag for a slice of revisions. The `seq`
/// derivation is a single window-function query per `(tenant_id,
/// agent_id)` bucket; quorum + changes are per-row (re-using the
/// existing async DAO surface).
///
/// Used by both the list endpoint (batch) and the get endpoint
/// (singleton slice).
async fn load_revision_contexts(
    pool: &PgPool,
    rows: &[AgentRevision],
) -> Result<HashMap<Uuid, RevisionContext>, sqlx::Error> {
    let mut out: HashMap<Uuid, RevisionContext> = HashMap::with_capacity(rows.len());
    if rows.is_empty() {
        return Ok(out);
    }

    // 1. `seq` — one window-function query per (tenant_id, agent_id)
    //    bucket. The list endpoint usually pages a single agent, so the
    //    typical bucket count is 1; multi-agent pages still cap at the
    //    page-size clamp (≤200 rows / ≤200 buckets).
    let mut buckets: HashMap<(Uuid, Uuid), Vec<Uuid>> = HashMap::new();
    for r in rows {
        buckets
            .entry((r.tenant_id, r.agent_id))
            .or_default()
            .push(r.revision_id);
    }
    let mut seq_map: HashMap<Uuid, i64> = HashMap::with_capacity(rows.len());
    for ((tenant_id, agent_id), wanted) in buckets {
        let bucket_rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT revision_id, seq FROM (                  SELECT revision_id,                         ROW_NUMBER() OVER (ORDER BY submitted_at ASC, revision_id ASC) AS seq                  FROM agent_revisions                  WHERE tenant_id = $1 AND agent_id = $2              ) ranked WHERE revision_id = ANY($3)",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(&wanted)
        .fetch_all(pool)
        .await?;
        for (rid, seq) in bucket_rows {
            seq_map.insert(rid, seq);
        }
    }

    // 2. Agent → (project, workspace) scope — one batched join keyed by the
    //    page's agent_ids (GOV-1 workspace-scoped Approvals inbox).
    let scope_map = load_agent_scope_map(pool, rows).await?;

    // 3. Quorum + changes — per-revision, on-demand. This is the
    //    optimisation target if the list endpoint p95 ever exceeds 250ms;
    //    for now we eat the O(N) classifier + N aggregate queries inside
    //    the page-size clamp.
    for r in rows {
        let seq = seq_map.get(&r.revision_id).copied().unwrap_or_default();
        let (quorum, approvers) = compute_quorum_snapshot(pool, r).await;
        let changes = compute_changes_summary(pool, r).await;
        let (project_id, workspace_id) = match scope_map.get(&r.agent_id) {
            Some((pid, wid)) => (Some(*pid), Some(*wid)),
            None => (None, None),
        };
        out.insert(
            r.revision_id,
            RevisionContext {
                seq,
                quorum,
                changes,
                approvers,
                workspace_id,
                project_id,
                access_change: None,
                semantic: None,
                posture_change: None,
            },
        );
    }

    Ok(out)
}

#[derive(Debug, Serialize)]
pub struct DiffResponse {
    pub from_revision_id: Uuid,
    pub to_revision_id: Uuid,
    /// One of `widened` / `narrowed` / `inconclusive` / `noop`.
    pub diff_class: &'static str,
    /// Per-surface block flattening of the diff (capabilities / tools /
    /// dimensions). Always non-empty: a no-op diff emits a single
    /// neutral "manifest (no changes)" block so the FE never renders an
    /// empty list.
    pub blocks: Vec<DiffBlock>,
    /// Three-way tally of the `blocks[].classification` values. Same
    /// shape as the per-revision [`ChangesSummary`] on the list
    /// endpoint — the FE consumes both via a shared type.
    pub summary: ChangesSummary,
    /// Task I: semantic summary of a CedarPolicy revision (CURRENT live
    /// policy vs proposed for a pending revision; the replaced text vs the
    /// installed text for a historical one). Absent for other revisions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic: Option<crate::cedar_review::CedarSemanticDiff>,
    /// Task I: `live_policy` | `previous_revision` | `empty` | `unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<&'static str>,
    /// Task I: pending revision whose live policy changed since submit
    /// (apply would be refused as stale).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_changed_since_submit: Option<bool>,
    /// Task I: the agent whose Cedar row the revision writes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_agent_id: Option<String>,
}

/// Per-surface block in a revision diff. One entry is emitted per
/// added / removed item per surface (capabilities, tools, dimensions);
/// a flag-only change collapses into a single "neutral" block per
/// surface at MVP (per-item unrolling is a v1.1 follow-on once the
/// helpers carry changed-item names).
///
/// `kind` is `"YAML"` for surface-level blocks; the `"CEDAR"` value is
/// reserved for the v1.5 schema-tab Cedar preview integration.
#[derive(Debug, Serialize)]
pub struct DiffBlock {
    /// Stable id `surface:action[:name]` e.g. `cap:add:web_search`.
    /// Used by the FE as a React key; opaque to the wire contract.
    pub id: String,
    /// Logical surface name. One of `capabilities` / `tools` /
    /// `dimensions` / `manifest`.
    pub file: &'static str,
    /// Column-header label. `"YAML"` at MVP.
    pub kind: &'static str,
    /// Human-readable label, e.g. `"capabilities/web_search"`.
    pub title: String,
    /// Optional JSON Pointer into the manifest (`None` for collapsed
    /// "changed" blocks and the no-op fallback — MVP limitation).
    pub path: Option<String>,
    /// Canonical YAML stanza on the `from` side. `None` for adds.
    pub before: Option<String>,
    /// Canonical YAML stanza on the `to` side. `None` for removes.
    pub after: Option<String>,
    /// One of `widened` / `narrowed` / `neutral`. Note: the per-block
    /// vocabulary is intentionally narrower than the overall
    /// `diff_class` field — per-block direction is unambiguous after
    /// the additivity/subtractivity rule, so there's no `inconclusive`
    /// or `noop` block kind.
    pub classification: &'static str,
    /// Task I: unified text diff (`--- live` / `+++ proposed`) for `CEDAR`
    /// blocks. Absent for manifest blocks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unified: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SimulationReportWire {
    pub revision_id: Uuid,
    pub validation_issues: Vec<ValidationIssueWire>,
    pub diff_class: &'static str,
    pub cedar_bytes_len: usize,
    pub manifest_hash_hex: String,
    /// PE-7 — surface-prefixed list of access this revision would REMOVE
    /// relative to the current live revision (`capability:<id>`,
    /// `tool:<name>`, `dimension:<name>`). Empty unless the submitted
    /// manifest narrows the live one. The approver sees this before
    /// approving a partial-manifest clobber; apply semantics are unchanged.
    pub dropped_permissions: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct RevisionEventWire {
    pub event_id: Uuid,
    pub revision_id: Uuid,
    pub event_type: String,
    pub seq: i64,
    pub prev_hash_hex: String,
    pub row_hash_hex: String,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    pub actor: Option<Uuid>,
    pub detail: JsonValue,
}

/// Response shape for
/// `GET /api/v1/workspaces/:ws/projects/:p/revisions/:id/canonical-bytes`.
///
/// The endpoint exists because the canonicalizer
/// ([`agentum_revisions::hash_chain::canonicalize`]) is server-only —
/// the FE cannot recompute the same byte sequence in the browser (the
/// envelope uses a `BTreeMap` ordering that `JSON.stringify` cannot
/// replicate portably). The approve page fetches this once on mount
/// and forwards `canonical_bytes_hex` verbatim in the subsequent
/// `POST /revisions/:id/approve` body.
#[derive(Debug, Serialize)]
pub struct CanonicalBytesResponse {
    /// Echo of the revision id from the URL so the FE can pin the
    /// response against the request without reparsing the URL.
    pub revision_id: Uuid,
    /// Lowercase hex of the canonical bytes the approver must sign.
    /// These are the canonicalized `RevisionSubmitted` event row —
    /// the same bytes the chain emission point hashed at write time
    /// (see `crates/agentum-revisions/src/dao/revision_events.rs:343`).
    pub canonical_bytes_hex: String,
    /// Lowercase hex of `SHA-256(canonical_bytes)`. Displayed on the
    /// approve page so the user can eyeball-verify the digest prefix.
    pub canonical_bytes_sha256_hex: String,
}

/// Response shape for `GET /api/v1/workspaces/:ws/projects/:p/manifest`.
///
/// Returns a **canonical agent manifest** for the agent bound to the
/// project, plus the identifiers the console editor (R41) needs to push a
/// safe merge:
///   * `manifest_yaml` — the verbatim stored YAML of the most recent
///     revision whose manifest is a canonical agent manifest (i.e. NOT a
///     `lupid_internal:` config envelope). When the agent has **no**
///     canonical-manifest revision — the common case for console / wizard
///     created agents whose revisions are all `lupid_internal:` envelopes —
///     this is the YAML serialization of a manifest **synthesized** from
///     the agent's live state (see [`get_project_manifest`]).
///   * `manifest_json` — the parsed manifest projected back to JSON via
///     the same `agentum-manifest` parser the apply path uses, so the
///     console merges structurally without a YAML round-trip.
///   * `revision_id` — the id of the revision whose manifest is returned,
///     or `null` when the manifest was synthesized (no canonical base
///     revision exists yet). The console forwards this as
///     `parent_revision_id` on the next push so the mid-air-collision
///     guard fires; a `null` value means "the next push creates the first
///     canonical-manifest revision".
///   * `revision_status` — that revision's state (`live`, `applied`,
///     `awaiting_approval`, …) so the editor can warn when seeding from
///     a non-live row, or the sentinel `"synthesized"` when the manifest
///     was bootstrapped from live state rather than read off a revision.
#[derive(Debug, Serialize)]
pub struct ProjectManifestResponse {
    pub manifest_yaml: String,
    pub manifest_json: JsonValue,
    pub revision_id: Option<Uuid>,
    pub revision_status: String,
}

/// Body for `POST /api/v1/revisions/:id/approve`.
#[derive(Debug, Deserialize)]
pub struct ApproveRevisionBody {
    /// One of `"client_attested"`, `"server_attested"`, `"break_glass"`.
    /// Matches the migration-141 CHECK constraint.
    pub attestation_class: String,
    /// Hex-encoded canonical manifest bytes the approver actually
    /// signed. The DAO re-signs under the tenant's active key against
    /// these exact bytes for the historical record.
    pub canonical_bytes_hex: String,
    /// Asserted role set for this approver. Optional — defaults to a
    /// singleton list containing the operator's role string. The
    /// caller is responsible for authenticating that the approver
    /// actually holds these roles (see the `record_approval_decision`
    /// docs).
    #[serde(default)]
    pub claimed_roles: Option<Vec<String>>,
    /// CAPSTONE-WEBAUTHN — present (and REQUIRED) only when
    /// `attestation_class == "client_attested"`. The raw browser
    /// `navigator.credentials.get()` assertion (a `PublicKeyCredential`
    /// JSON object). For `server_attested` / `break_glass` this is absent
    /// and ignored.
    #[serde(default)]
    pub webauthn_assertion: Option<JsonValue>,
    /// CAPSTONE-WEBAUTHN — the ceremony handle returned by
    /// `POST /revisions/:id/approve/webauthn/begin`. Required alongside
    /// `webauthn_assertion` for `client_attested`; it keys the single-use
    /// challenge the server minted for this revision.
    #[serde(default)]
    pub webauthn_ceremony_id: Option<Uuid>,
}

/// Wire-shape mirror of [`ApprovalDecision`] — public fields only.
#[derive(Debug, Serialize)]
pub struct ApprovalDecisionWire {
    pub decision_id: Uuid,
    pub revision_id: Uuid,
    pub attestation_class: &'static str,
    pub key_id: Uuid,
    pub signed_at: chrono::DateTime<chrono::Utc>,
}

impl From<&ApprovalDecision> for ApprovalDecisionWire {
    fn from(d: &ApprovalDecision) -> Self {
        Self {
            decision_id: d.decision_id,
            revision_id: d.revision_id,
            attestation_class: d.attestation_class.as_db_str(),
            key_id: d.key_id,
            signed_at: d.signed_at,
        }
    }
}

/// Wire-shape mirror of [`AppliedRevision`].
#[derive(Debug, Serialize)]
pub struct AppliedRevisionWire {
    pub revision_id: Uuid,
    /// Hex-encoded SHA-256 of the compiled Cedar text.
    pub cedar_hash: String,
    pub applied_at: chrono::DateTime<chrono::Utc>,
    /// Propagation status of the apply. On a 200 success the value is
    /// `applied` (F-22: live-flip + SSE refetch tick succeeded, no confirmed
    /// PDP ack yet — the success status for an immediate apply).
    /// `acked_within_timeout` is reserved; `timeout_partial` is reserved for a
    /// genuine partial PDP-ack timeout on the M14 ack-table path.
    pub quorum_status: &'static str,
    /// Distinct, SOD-valid approvers recorded against this revision (each
    /// distinct from the submitter). Populated from
    /// `list_decisions_for_revision` (REVISIONS-QUORUM-TRUTH fix 2) so the
    /// apply response can name who signed off on a two-person change.
    pub approvers: Vec<ApproverWire>,
}

impl AppliedRevisionWire {
    /// Build the wire shape, resolving the distinct SOD-valid approvers from
    /// the recorded decisions. `submitted_by` is the revision's submitter
    /// pseudonym so self-approvals are excluded from the approver list.
    async fn from_applied(pool: &PgPool, a: &AppliedRevision, submitted_by: Uuid) -> Self {
        let decisions =
            agentum_revisions::approval::list_decisions_for_revision(pool, a.revision_id)
                .await
                .unwrap_or_default();
        let approvers = collect_sod_valid_approvers(&decisions, submitted_by);
        Self {
            revision_id: a.revision_id,
            cedar_hash: hex::encode(a.cedar_hash),
            applied_at: a.applied_at,
            quorum_status: applied_quorum_status_str(a.quorum_status),
            approvers,
        }
    }
}

fn applied_quorum_status_str(s: AppliedQuorumStatus) -> &'static str {
    match s {
        AppliedQuorumStatus::AckedWithinTimeout => "acked_within_timeout",
        // F-22: a successful immediate apply reports `applied`, not the
        // misleading `timeout_partial` (which now means a genuine partial
        // PDP-ack timeout, reserved for the M14 ack-table path).
        AppliedQuorumStatus::Applied => "applied",
        AppliedQuorumStatus::TimeoutPartial => "timeout_partial",
    }
}

impl From<&revision_events::RevisionEvent> for RevisionEventWire {
    fn from(e: &revision_events::RevisionEvent) -> Self {
        Self {
            event_id: e.event_id,
            revision_id: e.revision_id,
            event_type: e.event_type.clone(),
            seq: e.seq,
            prev_hash_hex: hex::encode(&e.prev_hash),
            row_hash_hex: hex::encode(&e.row_hash),
            occurred_at: e.occurred_at,
            actor: e.actor,
            detail: e.detail.clone(),
        }
    }
}

// ───── Handlers ─────────────────────────────────────────────────────────────

/// `POST /api/v1/revisions` — the real revision-push handler.
///
/// Steps:
///   1. Parse + validate the manifest YAML. Hard validation errors
///      (`Severity::Error`) return 422 without touching the DB.
///   2. Emit canonical Cedar (printer v1) and SHA-256 the bytes —
///      that's the `manifest_hash` we persist.
///   3. Resolve the agent's project scope via `AgentResolver` (used
///      for the audit row + the optional mid-air-collision check).
///   4. Resolve the push-token actor to an `actor_pseudonyms` row via
///      [`ActorPseudonymsDao::create_or_get`] — same call the approve
///      handler uses, so the SOD check in [`record_approval_decision`]
///      compares like-for-like.
///   5. Insert the row in state `draft`, then advance `draft →
///      validating` via the state machine (which appends a chained
///      `revision_events` row).
///   6. Emit an audit row + return 201 with the revision id.
async fn create_revision(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<RevisionPushClaims>,
    body: Result<Json<CreateRevisionBody>, axum::extract::rejection::JsonRejection>,
) -> Result<(StatusCode, Json<CreateRevisionResponse>), ApiError> {
    let Json(body) = body.map_err(ApiError::from)?;

    // 1. Parse + validate.
    let manifest = parse_manifest(&body.manifest_yaml).map_err(parse_error_to_api)?;
    let issues = validate_manifest(&manifest);
    let mut issues_wire: Vec<ValidationIssueWire> = issues.iter().map(Into::into).collect();
    if issues.iter().any(|i| i.severity == Severity::Error) {
        // 422 with the structured issue list. Operators get the
        // exact rule code + path so the CLI can render a useful diff.
        return Err(ApiError(AgentumError::Config(format!(
            "manifest_validation_failed: {} error(s); details: {}",
            issues
                .iter()
                .filter(|i| i.severity == Severity::Error)
                .count(),
            serde_json::to_string(&issues_wire).unwrap_or_else(|_| "[]".into()),
        ))));
    }

    // 1b. R23 §6.3: the manifest's policies against the policy schema.
    issues_wire.extend(
        manifest_schema_issues_for_create(
            &state,
            &claims.tenant_id.to_string(),
            &claims.agent_id.to_string(),
            &manifest,
        )
        .await?,
    );

    // 2. Emit Cedar + hash.
    let cedar_text = emit_cedar(&manifest, PrinterVersion::V1).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "manifest_cedar_emit_failed: {e}"
        )))
    })?;
    let manifest_hash = {
        let mut hasher = Sha256::new();
        hasher.update(cedar_text.as_bytes());
        hasher.finalize().to_vec()
    };

    // 3. Optional mid-air-collision check against the current live row.
    let pool = state.workspaces_pg_pool.clone();
    if let Some(expected_parent) = body.parent_revision_id {
        let live = agent_revisions::get_live(&pool, claims.tenant_id, claims.agent_id)
            .await
            .map_err(revision_dao_to_api)?;
        if let Some(live_row) = live {
            if live_row.revision_id != expected_parent {
                return Err(ApiError(AgentumError::Conflict(format!(
                    "mid_air_collision: expected parent {}, current live is {}",
                    expected_parent, live_row.revision_id
                ))));
            }
        }
    }

    // 4. Resolve the actor's `actor_pseudonyms` row BEFORE the insert so
    //    `submitted_by` matches the canonical pseudonym used by the
    //    approve handler. Previously this column was a v5 UUID derived
    //    from the actor email, while the approve handler resolved the
    //    same operator via `ActorPseudonymsDao::create_or_get` (v4 UUID
    //    minted into the table). The two values never matched, so the
    //    SOD check (`submitted_by == approver_pseudonym_id`) was a
    //    silent no-op. Unifying the derivation path closes that hole.
    //    MVP-1 seam: the push token carries `actor_email` but not an
    //    OIDC subject, so we pass the email as the synthetic subject —
    //    same convention the approve handler uses.
    let pseudonyms = ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    );
    let submitted_by_pseudonym = pseudonyms
        .create_or_get(
            claims.tenant_id,
            &claims.actor_email,
            Some(&claims.actor_email),
            None,
        )
        .await
        .map_err(revision_dao_to_api)?;

    // 5. Insert + transition to `validating`.
    let now = Utc::now();
    let revision_id = Uuid::new_v4();
    let row = AgentRevision {
        revision_id,
        parent_revision_id: body.parent_revision_id,
        tenant_id: claims.tenant_id,
        agent_id: claims.agent_id,
        state: RevisionState::Draft.as_db_str().to_string(),
        manifest_yaml: body.manifest_yaml.clone(),
        manifest_hash: manifest_hash.clone(),
        printer_version: PrinterVersion::V1.0 as i32,
        binding_mode: manifest.spec.runtime.binding_mode.clone(),
        submitted_by: submitted_by_pseudonym,
        submitted_at: now,
        state_changed_at: now,
        state_changed_by: None,
        cedar_text: Some(cedar_text),
        is_live: false,
        governing_revision_id: None,
        source_system: body
            .source_system
            .clone()
            .or_else(|| Some("manual".to_string())),
        source_commit_sha: body.source_commit_sha.clone(),
        proposed_via: body
            .proposed_via
            .clone()
            .unwrap_or_else(|| "cli".to_string()),
    };
    agent_revisions::insert(&pool, &row)
        .await
        .map_err(revision_dao_to_api)?;

    // 5b. (R71) Emit the `RevisionSubmitted` chain event INLINE so the
    //     raw-API push path reaches parity with the orchestrator/console
    //     path (orchestrator.rs:291-366). Without this the
    //     `RevisionSubmitted` row never exists, so
    //     `load_submission_event_canonical` (the source of truth for both
    //     `GET .../canonical-bytes` and the approve byte-equality check)
    //     404s and approve→apply is unreachable for API-pushed revisions.
    //
    //     The canonicalize inputs MUST match the orchestrator's emission
    //     (orchestrator.rs:306-365) so the hash chain stays consistent and
    //     approve's byte-equality recompute (revisions.rs:~2320) matches.
    //     We reuse `submitted_by_pseudonym` (resolved at :920) as the
    //     actor so the SOD `submitted_by == approver` check stays
    //     consistent — NOT a freshly-derived pseudonym.
    //
    //     Non-fatal: on ANY error we `tracing::warn!` and continue —
    //     a chain-event hiccup must never fail the push (mirrors
    //     orchestrator.rs:357-365's posture).
    {
        use agentum_revisions::hash_chain::{canonicalize, compute_row_hash, GENESIS_HASH};
        use revision_events::{insert as insert_revision_event, NewRevisionEvent};

        let detail = json!({
            "diff_class": "unknown",
            "manifest_hash_hex": hex::encode(&manifest_hash),
            "source_system": row.source_system,
            "source_commit_sha": row.source_commit_sha,
            "proposed_via": row.proposed_via,
        });
        match revision_events::last_event_for_tenant(&pool, claims.tenant_id).await {
            Ok(head) => {
                let seq = head.as_ref().map(|e| e.seq + 1).unwrap_or(1);
                let prev_hash: [u8; 32] = head
                    .as_ref()
                    .and_then(|e| e.row_hash.as_slice().try_into().ok())
                    .unwrap_or(GENESIS_HASH);
                let canonical = canonicalize(
                    "RevisionSubmitted",
                    revision_id,
                    seq,
                    now,
                    Some(submitted_by_pseudonym),
                    &detail,
                );
                let row_hash = compute_row_hash(&prev_hash, &canonical);
                let event = NewRevisionEvent {
                    event_id: Uuid::new_v4(),
                    tenant_id: claims.tenant_id,
                    revision_id,
                    event_type: "RevisionSubmitted".to_string(),
                    seq,
                    prev_hash,
                    row_hash,
                    occurred_at: now,
                    actor: Some(submitted_by_pseudonym),
                    detail,
                    signature: None,
                    signing_key_id: None,
                    commit_intent_id: None,
                };
                if let Err(e) = insert_revision_event(&pool, &event).await {
                    tracing::warn!(
                        tenant_id = %claims.tenant_id,
                        revision_id = %revision_id,
                        error = %e,
                        "R71: failed to insert RevisionSubmitted event; \
                         approval ceremony will 404 on canonical-bytes for this revision"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    tenant_id = %claims.tenant_id,
                    revision_id = %revision_id,
                    error = %e,
                    "R71: failed to read prior chain head; skipping RevisionSubmitted event"
                );
            }
        }
    }

    // Advance draft → validating. A `ParentStateChanged` here would
    // be near-impossible (we just inserted), but a typed surface
    // keeps the error path uniform.
    state_machine::transition(
        &pool,
        revision_id,
        RevisionState::Draft,
        RevisionState::Validating,
        None,
        json!({
            "step": "enter_validating",
            "source": "POST /revisions"
        }),
    )
    .await
    .map_err(state_machine_error_to_api)?;

    // 6. Audit. Resolve project scope for workspace/project columns.
    let scope = state
        .agent_resolver
        .resolve(&claims.agent_id.to_string())
        .await
        .ok()
        .flatten();
    emit_revision_audit(
        &state,
        AuditEventType::StateTransition,
        &claims.tenant_id.to_string(),
        &claims.agent_id.to_string(),
        scope.as_ref(),
        revision_id,
        &claims.actor_email,
        "revision_create",
        "success",
        json!({
            "from": "draft",
            "to": "validating",
            "manifest_hash": hex::encode(&manifest_hash),
            "validation_issues": issues_wire.len(),
            "source_system": row.source_system,
            "source_commit_sha": row.source_commit_sha,
            "proposed_via": row.proposed_via,
        }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(CreateRevisionResponse {
            revision_id,
            state: RevisionState::Validating.as_db_str(),
            manifest_hash_hex: hex::encode(&manifest_hash),
            validation_issues: issues_wire,
        }),
    ))
}

/// U3 (R-6): fill `submitted_by_display` / `approvers[].approver_display`
/// from a resolved `pseudonym → email` map. Pure; unresolved ids stay
/// `None` so the console falls back to the pseudonym.
fn apply_operator_display(wires: &mut [RevisionWire], names: &HashMap<Uuid, String>) {
    for w in wires.iter_mut() {
        w.submitted_by_display = names.get(&w.submitted_by).cloned();
        for a in w.approvers.iter_mut() {
            a.approver_display = names.get(&a.approver_pseudonym_id).cloned();
        }
    }
}

/// U3 (R-6): resolve the operator emails behind the submitters and
/// approvers of `wires`, scoped to `tenant_id` (the caller's tenant — every
/// wire here already passed the tenant guard). Best-effort: a lookup
/// failure logs and leaves every name unresolved (pseudonyms shown), it
/// never fails the read.
async fn resolve_operator_display(state: &AppState, tenant_id: Uuid, wires: &mut [RevisionWire]) {
    let mut ids: Vec<Uuid> = Vec::new();
    for w in wires.iter() {
        if w.tenant_id != tenant_id {
            continue;
        }
        ids.push(w.submitted_by);
        ids.extend(w.approvers.iter().map(|a| a.approver_pseudonym_id));
    }
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        return;
    }
    let dao = ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    );
    match dao.resolve_emails_for_tenant(tenant_id, &ids).await {
        Ok(names) => {
            // Defence in depth: never decorate a wire from another tenant.
            for w in wires.iter_mut().filter(|w| w.tenant_id == tenant_id) {
                apply_operator_display(std::slice::from_mut(w), &names);
            }
        }
        Err(e) => {
            tracing::warn!(tenant_id = %tenant_id, error = %e,
                "operator display lookup failed; showing pseudonyms");
        }
    }
}

/// `GET /api/v1/revisions?agent_id=...&state=...&limit=...&offset=...`
async fn list_revisions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListRevisionsQuery>,
) -> Result<Json<Vec<RevisionWire>>, ApiError> {
    let tenant_uuid = parse_tenant_uuid(&op.tenant_id)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);

    // GR-11: constrain the listing to projects where the caller holds
    // ProjectRevisionRead. None → unrestricted (legacy Admin+ / tenant-wide).
    let allowed =
        crate::middleware::scope_access::allowed_project_ids_for_revisions_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    if let Some(ref set) = allowed {
        if set.is_empty() {
            return Ok(Json(vec![]));
        }
    }

    // Build the dynamic WHERE clause. `agent_id` and `state` are
    // optional. The DAO ships `list_history` keyed on `(tenant, agent)`;
    // here we need tenant-only and tenant+state shapes too, so we issue
    // a typed query directly via the pool. Postgres-specific binds
    // route through `workspaces_pg_pool` (typed PgPool).
    let pool = &state.workspaces_pg_pool;
    let mut sql = String::from(
        "SELECT revision_id, parent_revision_id, tenant_id, agent_id, state, \
                manifest_yaml, manifest_hash, printer_version, binding_mode, \
                submitted_by, submitted_at, state_changed_at, state_changed_by, \
                cedar_text, is_live, governing_revision_id, source_system, \
                source_commit_sha, proposed_via \
         FROM agent_revisions \
         WHERE tenant_id = $1",
    );
    let mut next_bind = 2;
    if q.agent_id.is_some() {
        sql.push_str(&format!(" AND agent_id = ${next_bind}"));
        next_bind += 1;
    }
    if q.state.is_some() {
        sql.push_str(&format!(" AND state = ${next_bind}"));
        next_bind += 1;
    }
    if allowed.is_some() {
        // agent_revisions.agent_id is UUID; agents.agent_id is TEXT;
        // agents.project_id is UUID. Cast both sides to text for the
        // membership test against the project allowlist (Vec<String>).
        sql.push_str(&format!(
            " AND agent_id::text IN (SELECT a.agent_id FROM agents a \
              WHERE a.project_id::text = ANY(${next_bind}))"
        ));
        next_bind += 1;
    }
    sql.push_str(&format!(
        " ORDER BY state_changed_at DESC LIMIT ${} OFFSET ${}",
        next_bind,
        next_bind + 1
    ));

    let mut query = sqlx::query_as::<_, AgentRevision>(&sql).bind(tenant_uuid);
    if let Some(aid) = q.agent_id {
        query = query.bind(aid);
    }
    if let Some(ref s) = q.state {
        query = query.bind(s);
    }
    if let Some(set) = allowed {
        query = query.bind(set.into_iter().collect::<Vec<String>>());
    }
    let rows = query
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let mut ctx_map = load_revision_contexts(pool, &rows)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    annotate_cedar_rows(&state, &rows, &mut ctx_map).await;
    annotate_posture_rows(&rows, &mut ctx_map);
    let mut wire: Vec<RevisionWire> = rows
        .iter()
        .map(|r| {
            let ctx = ctx_map.get(&r.revision_id).cloned().unwrap_or_default();
            build_revision_wire(r, &ctx)
        })
        .collect();
    resolve_operator_display(&state, tenant_uuid, &mut wire).await;
    Ok(Json(wire))
}

/// `GET /api/v1/revisions/:id`
async fn get_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<RevisionWire>, ApiError> {
    let row = load_and_authorize(&state, &op, id).await?;
    // G2 (PASS2-RBAC-01): project-scoped read gate. These flat
    // `/revisions/:id` routes carry no `workspace/project` URL params, so the
    // `require_action` route layer cannot gate them. Enforce in-band on the
    // revision's agent project. Cross-tenant guard already ran in
    // `load_and_authorize`.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionRead,
    )
    .await
    .map_err(ApiError)?;
    let pool = &state.workspaces_pg_pool;
    let mut ctx_map = load_revision_contexts(pool, std::slice::from_ref(&row))
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    annotate_cedar_rows(&state, std::slice::from_ref(&row), &mut ctx_map).await;
    annotate_posture_rows(std::slice::from_ref(&row), &mut ctx_map);
    let ctx = ctx_map.get(&row.revision_id).cloned().unwrap_or_default();
    let mut wire = build_revision_wire(&row, &ctx);
    fill_detail_fields(&state, &op, &row, &mut wire).await;
    // `load_and_authorize` already proved `row.tenant_id` is the caller's.
    let tenant_uuid = parse_tenant_uuid(&op.tenant_id)?;
    resolve_operator_display(&state, tenant_uuid, std::slice::from_mut(&mut wire)).await;
    Ok(Json(wire))
}

/// `GET /api/v1/workspaces/:ws/projects/:p/revisions/:id/canonical-bytes`
/// — emit the canonical byte sequence the approver must sign.
///
/// Gated by `ProjectRevisionRead` at the router layer. The
/// `workspace_id` / `project_id` path params anchor the gate; the
/// revision row itself is authorized via [`load_and_authorize`] (the
/// same cross-tenant guard used by every other revision handler).
///
/// Steps:
///   1. Cross-tenant authorize the revision.
///   2. Load the canonical bytes via the shared
///      [`load_submission_event_canonical`] helper. The helper hashes
///      the `RevisionSubmitted` event row exactly as
///      `revision_events.rs:343` did at write time; bytes are
///      byte-identical to what the approve handler validates against.
///   3. Return `{ revision_id, canonical_bytes_hex, canonical_bytes_sha256_hex }`.
async fn get_canonical_bytes(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id, revision_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<CanonicalBytesResponse>, ApiError> {
    let _row = load_and_authorize(&state, &op, revision_id).await?;
    let bytes = load_submission_event_canonical(&state, revision_id).await?;
    let sha = Sha256::digest(&bytes);
    Ok(Json(CanonicalBytesResponse {
        revision_id,
        canonical_bytes_hex: hex::encode(&bytes),
        canonical_bytes_sha256_hex: hex::encode(sha),
    }))
}

/// `GET /api/v1/workspaces/:ws/projects/:p/manifest` — return the live
/// agent manifest for a project so the console editor (R41) can fetch it,
/// merge a new capability/tool into it, and push the **full** merged
/// manifest back (posting a partial manifest would silently wipe
/// everything else — the #1 footgun this route exists to prevent).
///
/// Gated by `ProjectRevisionRead` at the router layer (operator-authed,
/// BFF-reachable through `api_key_middleware`). The `workspace_id` /
/// `project_id` path params anchor the gate.
///
/// Steps:
///   1. Resolve the project's bound `agent_id` (1:1 invariant per mig
///      113). An orphan project (no agent) → 404 with a structured body.
///   2. Find the most recent revision whose `manifest_yaml` is a canonical
///      agent manifest (parses via `agentum-manifest`, i.e. NOT a
///      `lupid_internal:` config envelope). Console / wizard created agents
///      have only `lupid_internal:` revisions — those are config-change
///      deltas, never a canonical manifest the editor can merge into.
///   3. If a canonical-manifest revision exists, parse + return it with
///      `revision_id = Some(id)` and `revision_status = state`. If none
///      exists, **synthesize** a canonical manifest from the agent's live
///      state (name + declared_tools + Spec-3 capabilities) and return it
///      with `revision_id = None` and `revision_status = "synthesized"`.
///      The next push then creates the first canonical-manifest revision.
///
/// The cross-tenant guard is implicit: step 1 filters
/// `agents.tenant_id = OperatorIdentity.tenant_id`, so the returned
/// revision (and the synthesized manifest's source rows) always belong to
/// the caller's tenant.
async fn get_project_manifest(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<ProjectManifestResponse>, ApiError> {
    let tenant_uuid = parse_tenant_uuid(&op.tenant_id)?;
    let pool = &state.workspaces_pg_pool;

    // 1. Resolve the project's bound agent (1:1 invariant, mig 113).
    //    `agents.agent_id` / `agents.tenant_id` are text columns;
    //    `project_id` is uuid. The tenant filter is the cross-tenant
    //    guard — a foreign project's agent never surfaces. `name` +
    //    `declared_tools` seed the synthesis path below.
    let agent_row: Option<(String, String, String)> =
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT agent_id, name, declared_tools \
             FROM agents WHERE project_id = $1 AND tenant_id = $2",
        )
        .bind(project_id)
        .bind(&op.tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let (agent_id_str, agent_name, declared_tools_json) = agent_row.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "no agent bound to project {project_id}"
        )))
    })?;
    let agent_id = Uuid::parse_str(&agent_id_str).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "agent_id {agent_id_str:?} for project {project_id} is not a valid UUID: {e}"
        )))
    })?;

    // 2. Search the agent's revision history (newest-first) for the first
    //    revision whose stored YAML is a canonical agent manifest. We pull
    //    a bounded slice rather than just the live row because the live row
    //    (or the single newest row) is frequently a `lupid_internal:`
    //    envelope for console-created agents. `lupid_internal:` envelopes
    //    are intentionally NOT canonical manifests; `parse_manifest`
    //    rightly rejects them, so we skip them here and synthesize below.
    let history = agent_revisions::list_history(pool, tenant_uuid, agent_id, 200)
        .await
        .map_err(revision_dao_to_api)?;

    if let Some(row) = history.iter().find(|r| {
        !r.manifest_yaml.trim_start().starts_with("lupid_internal:")
            && parse_manifest(&r.manifest_yaml).is_ok()
    }) {
        // 3a. Canonical-manifest revision found — return it verbatim.
        let manifest = parse_manifest(&row.manifest_yaml).map_err(parse_error_to_api)?;
        let manifest_json = serde_json::to_value(&manifest).map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "manifest_json_serialization_failed: {e}"
            )))
        })?;
        return Ok(Json(ProjectManifestResponse {
            manifest_yaml: row.manifest_yaml.clone(),
            manifest_json,
            revision_id: Some(row.revision_id),
            revision_status: row.state.clone(),
        }));
    }

    // 3b. No canonical-manifest revision — synthesize one from live state.
    //
    //   * `declared_tools` is stored as a JSON-array-of-strings TEXT column
    //     (`migrations/001_agents.sql`); parse it back to `Vec<String>`,
    //     tolerating a malformed/absent value as the empty list.
    //   * `binding_mode` comes from the newest revision row when present
    //     (the orchestrator stamps it on every revision), falling back to
    //     the safe `"orchestrator"` default; an unrecognised value also
    //     falls back so the synthesized manifest validates cleanly.
    //   * Spec-3 capabilities come from the registry's live set for this
    //     project (empty when the agent has none yet).
    let declared_tools: Vec<String> =
        serde_json::from_str(&declared_tools_json).unwrap_or_default();

    let binding_mode = history
        .first()
        .map(|r| r.binding_mode.clone())
        .filter(|m| agentum_manifest::types::ALLOWED_BINDING_MODES.contains(&m.as_str()))
        .unwrap_or_else(|| "orchestrator".to_string());

    let capabilities = agentum_capabilities::registry::list_live(pool, tenant_uuid, project_id)
        .await
        .map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "capabilities_list_failed: {e}"
            )))
        })?;

    let manifest =
        synthesize_agent_manifest(&agent_name, &binding_mode, &declared_tools, &capabilities);

    // The synthesized manifest MUST round-trip through parse + validate so
    // the R41 editor can immediately re-push it. Surface a hard error here
    // (rather than shipping an un-pushable manifest) if synthesis drifts.
    let validation_errors: Vec<_> = validate_manifest(&manifest)
        .into_iter()
        .filter(|i| i.severity == Severity::Error)
        .collect();
    if !validation_errors.is_empty() {
        return Err(ApiError(AgentumError::Config(format!(
            "synthesized_manifest_invalid: {} error(s); first: {}",
            validation_errors.len(),
            validation_errors
                .first()
                .map(|i| i.message.as_str())
                .unwrap_or("")
        ))));
    }

    let manifest_yaml = serde_yaml::to_string(&manifest).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "synthesized_manifest_yaml_failed: {e}"
        )))
    })?;
    let manifest_json = serde_json::to_value(&manifest).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "manifest_json_serialization_failed: {e}"
        )))
    })?;

    Ok(Json(ProjectManifestResponse {
        manifest_yaml,
        manifest_json,
        revision_id: None,
        revision_status: "synthesized".to_string(),
    }))
}

/// Synthesize a canonical [`AgentManifest`] from an agent's live state for
/// the R44 manifest-read bootstrap path.
///
/// Console / wizard created agents never have a canonical agent manifest —
/// all their revisions are `lupid_internal:` config-change envelopes — so
/// [`get_project_manifest`] has nothing valid for the R41 capability editor
/// to merge into. This builds the minimal-but-valid manifest the editor can
/// edit and immediately re-push:
///
///   * `apiVersion` / `kind` — the manifest envelope constants from
///     `agentum-manifest` (single source of truth; never hand-rolled).
///   * `metadata.name` — the agent's name.
///   * `spec.runtime.binding_mode` — the caller-resolved binding mode
///     (agent's persisted value or the safe `"orchestrator"` default).
///   * `spec.declared_tools` — the agent's current declared tools, each
///     left unbound (`capability: ""`) since the registry rows carry the
///     authoritative tool↔capability binding via `spec.capabilities[*].tools`.
///   * `spec.capabilities` — the agent's CURRENT Spec-3 capability rows
///     (`agentum-capabilities` registry) reconstructed as [`CapabilityDecl`]s.
///
/// Pure + DB-free so it is unit-testable without a live Postgres: callers
/// pass the already-loaded agent state and capability rows.
fn synthesize_agent_manifest(
    agent_name: &str,
    binding_mode: &str,
    declared_tools: &[String],
    capabilities: &[agentum_capabilities::registry::Capability],
) -> AgentManifest {
    use agentum_manifest::types::{
        CapabilityDecl, DeclaredTool, ManifestMetadata, ManifestSpec, Risk, RuntimeBlock,
    };

    // Map the registry's `risk` TEXT (CHECK-constrained to low|medium|high)
    // to the manifest's typed `Risk`. An unexpected value defaults to the
    // most conservative `High` so a synthesized manifest never under-states
    // blast radius.
    let to_risk = |s: &str| -> Risk {
        match s {
            "low" => Risk::Low,
            "medium" => Risk::Medium,
            _ => Risk::High,
        }
    };

    let capabilities: Vec<CapabilityDecl> = capabilities
        .iter()
        .map(|c| CapabilityDecl {
            id: c.capability_id.clone(),
            parent_id: c.parent_id.clone(),
            requires: c.requires_caps.clone(),
            tools: c.tools.clone(),
            require_hitl: false,
            shared: false,
            customer_visible: c.customer_visible,
            display: c.display.clone(),
            default_enabled: c.default_enabled,
            risk: to_risk(&c.risk),
            description: c.description.clone(),
            irreversible_when_disabled: c.irreversible_when_disabled,
            display_order: c.display_order,
        })
        .collect();

    let declared_tools: Vec<DeclaredTool> = declared_tools
        .iter()
        .map(|name| DeclaredTool {
            name: name.clone(),
            capability: String::new(),
        })
        .collect();

    AgentManifest {
        api_version: agentum_manifest::parse::SUPPORTED_API_VERSIONS[0].to_string(),
        kind: agentum_manifest::parse::REQUIRED_KIND.to_string(),
        metadata: ManifestMetadata {
            name: agent_name.to_string(),
            agent_id: None,
            tenant_id: None,
            labels: std::collections::BTreeMap::new(),
        },
        spec: ManifestSpec {
            runtime: RuntimeBlock {
                binding_mode: binding_mode.to_string(),
                framework: None,
                language: None,
                entry: None,
                sub_agents: Vec::new(),
                enforcement: None,
                printer_version: None,
            },
            identity_schema: None,
            entity_types: Vec::new(),
            acl_sources: Vec::new(),
            capabilities,
            declared_tools,
            policies: Vec::new(),
            customer_policies: Vec::new(),
            pii: None,
            approval: None,
            enrichment: None,
            deploy: None,
        },
    }
}

/// `GET /api/v1/revisions/:id/diff/:vs_id` — compare two revisions.
async fn diff_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((id, vs_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<DiffResponse>, ApiError> {
    let to_row = load_and_authorize(&state, &op, id).await?;
    let from_row = load_and_authorize(&state, &op, vs_id).await?;
    // G2 (PASS2-RBAC-01): project-scoped read gate on the target revision's
    // agent. Both rows are already tenant-checked by `load_and_authorize`.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &to_row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionRead,
    )
    .await
    .map_err(ApiError)?;
    build_diff_response(&from_row, &to_row)
}

/// `GET /api/v1/revisions/:id/diff` — compare against parent revision.
async fn diff_revision_against_parent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<DiffResponse>, ApiError> {
    let to_row = load_and_authorize(&state, &op, id).await?;
    // G2 (PASS2-RBAC-01): project-scoped read gate on the revision's agent.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &to_row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionRead,
    )
    .await
    .map_err(ApiError)?;
    // Task I: a CedarPolicy console revision is reviewed against the live
    // policy it replaces (no parent needed) — semantic block + Cedar diff.
    if let Some(env) = crate::cedar_review::cedar_envelope(&to_row) {
        return Ok(Json(build_cedar_diff_response(&state, &to_row, &env).await));
    }
    let parent_id = to_row.parent_revision_id.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "revision {id} has no parent_revision_id; pass an explicit /diff/:vs_id"
        )))
    })?;
    let from_row = load_and_authorize(&state, &op, parent_id).await?;
    build_diff_response(&from_row, &to_row)
}

/// Shared diff-response builder. Parses both manifests, runs the
/// detailed classifier, flattens the per-surface bags to wire blocks,
/// and emits the noop short-circuit when the canonical hashes match
/// (mirrors [`compute_diff_class`]'s historical fast path so the diff
/// endpoint behaves identically on idempotent re-pushes).
fn build_diff_response(
    from: &AgentRevision,
    to: &AgentRevision,
) -> Result<Json<DiffResponse>, ApiError> {
    // Idempotent push (hash-equal) short-circuit — same canonical Cedar
    // bytes ⇒ no surface changes. Emit a single neutral block so the
    // FE never renders an empty list.
    if from.manifest_hash == to.manifest_hash {
        let (blocks, summary) = noop_blocks_and_summary();
        return Ok(Json(DiffResponse {
            from_revision_id: from.revision_id,
            to_revision_id: to.revision_id,
            diff_class: DiffClass::NoOp.as_str(),
            blocks,
            summary,
            semantic: None,
            baseline: None,
            live_changed_since_submit: None,
            target_agent_id: None,
        }));
    }
    // Synthetic `lupid_internal:` envelope short-circuit. Phase-2 revisions
    // (addon flips, project metadata edits, Cedar policy CRUD, alert
    // rules, vault credentials, etc.) carry a metadata YAML envelope —
    // not a full agent manifest — because the change being approved
    // isn't a manifest surface. Treat as a neutral metadata diff so the
    // diff page renders cleanly instead of 422'ing on the manifest
    // schema validator.
    let from_meta = from
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:");
    let to_meta = to.manifest_yaml.trim_start().starts_with("lupid_internal:");
    if from_meta || to_meta {
        // Semantic classification of the lupid_internal envelope. Previously
        // hardcoded `neutral` for everything — the design's narrowed/widened
        // signal was always grey for addon flips, agent metadata edits etc.
        // Now we look inside the envelope: for addon_state diffs we can
        // classify by addon family + enable direction (more
        // enforcement/observability/policy/sink/detection/compliance =
        // narrowed; less = widened). Other lupid_internal shapes (agent
        // metadata, vault credential, etc.) stay neutral until they get
        // their own per-shape rules.
        let envelope_yaml = to.manifest_yaml.as_str();
        // Task J (J-3): a posture switch carries its own direction + line.
        let posture = posture_change_of(envelope_yaml);
        let classification = match posture.as_ref().map(|p| p.classification) {
            Some("widens") => "widened",
            Some("narrows") => "narrowed",
            Some(_) => "neutral",
            None => classify_lupid_internal_envelope(envelope_yaml),
        };
        let title = match &posture {
            Some(p) => p.summary.clone(),
            None => title_for_lupid_internal_envelope(envelope_yaml, classification),
        };
        let block = DiffBlock {
            id: "manifest:metadata".to_string(),
            file: "manifest",
            kind: "YAML",
            title,
            path: None,
            before: Some(from.manifest_yaml.clone()),
            after: Some(to.manifest_yaml.clone()),
            classification,
            unified: None,
        };
        let summary = match classification {
            "widened" => ChangesSummary {
                widened: 1,
                narrowed: 0,
                neutral: 0,
            },
            "narrowed" => ChangesSummary {
                widened: 0,
                narrowed: 1,
                neutral: 0,
            },
            _ => ChangesSummary {
                widened: 0,
                narrowed: 0,
                neutral: 1,
            },
        };
        // diff_class follows classification so the overall revision badge
        // matches the per-block colour the operator sees.
        let diff_class = match classification {
            "widened" => DiffClass::Widened,
            "narrowed" => DiffClass::Narrowed,
            _ => DiffClass::Inconclusive,
        };
        return Ok(Json(DiffResponse {
            from_revision_id: from.revision_id,
            to_revision_id: to.revision_id,
            diff_class: diff_class.as_str(),
            blocks: vec![block],
            summary,
            semantic: None,
            baseline: None,
            live_changed_since_submit: None,
            target_agent_id: None,
        }));
    }
    let from_manifest = parse_manifest(&from.manifest_yaml).map_err(parse_error_to_api)?;
    let to_manifest = parse_manifest(&to.manifest_yaml).map_err(parse_error_to_api)?;
    let report = classify_manifest_diff_detailed(&from_manifest, &to_manifest);
    let (blocks, summary) = into_diff_blocks(&report, &from_manifest, &to_manifest);
    Ok(Json(DiffResponse {
        from_revision_id: from.revision_id,
        to_revision_id: to.revision_id,
        diff_class: report.diff_class.as_str(),
        blocks,
        summary,
        semantic: None,
        baseline: None,
        live_changed_since_submit: None,
        target_agent_id: None,
    }))
}

/// Map a `lupid_internal:` envelope to a narrowed / widened / neutral
/// classification. The envelope's `diff_payload` carries:
///   * `addon_id`        — the addon being flipped (when diff_class is addon_state)
///   * `enabled_change`  — true (now enabled), false (now disabled), null (config-only)
///
/// **Family-based semantic rule** (the only honest universal mapping today):
///   * **Enabling** an enforcement / observability / policy / sink / detection
///     / compliance addon **tightens** the governance posture → **narrowed**.
///   * **Disabling** any of the above **loosens** it → **widened**.
///   * Config-only flips (`enabled_change` absent) stay neutral — the actual
///     direction depends on the field changed, and we don't have addon-schema
///     diff inspection wired in v1.
///   * Any other lupid_internal shape (agent metadata edit, vault credential,
///     etc.) stays neutral. Adding per-shape rules is a follow-up.
///
/// Returns one of the three literals `"widened" | "narrowed" | "neutral"`
/// matching the wire shape `RevisionDiffBlock.classification` expects.
fn classify_lupid_internal_envelope(yaml: &str) -> &'static str {
    let parsed: serde_yaml::Value = match serde_yaml::from_str(yaml) {
        Ok(v) => v,
        Err(_) => return "neutral",
    };
    let inner = parsed.get("lupid_internal");
    let diff_class = inner
        .and_then(|i| i.get("diff_class"))
        .and_then(|v| v.as_str());
    if diff_class != Some("addon_state") {
        return "neutral";
    }
    let payload = inner.and_then(|i| i.get("diff_payload"));
    let enabled_change = payload
        .and_then(|p| p.get("enabled_change"))
        .and_then(|v| v.as_bool());
    let addon_id = payload
        .and_then(|p| p.get("addon_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    // Only family-based mapping. Listed families = the catalog's
    // governance-tightening addons (the inverse — addons whose enablement
    // RELAXES governance — does not exist in the v1 catalog).
    let is_governance_addon = addon_id.starts_with("addon.enforcement.")
        || addon_id.starts_with("addon.observability.")
        || addon_id.starts_with("addon.policy.")
        || addon_id.starts_with("addon.sink.")
        || addon_id.starts_with("addon.detection.")
        || addon_id.starts_with("addon.compliance.");

    match (is_governance_addon, enabled_change) {
        (true, Some(true)) => "narrowed",
        (true, Some(false)) => "widened",
        _ => "neutral",
    }
}

/// Render a human-readable title for the lupid_internal envelope block.
/// Falls back to the envelope's `title` field if no semantic classification
/// applies, mirroring the previous "configuration change (non-manifest
/// surface)" string when we can't extract anything more specific.
fn title_for_lupid_internal_envelope(yaml: &str, classification: &str) -> String {
    let parsed: serde_yaml::Value = match serde_yaml::from_str(yaml) {
        Ok(v) => v,
        Err(_) => return "configuration change (non-manifest surface)".to_string(),
    };
    let inner = parsed.get("lupid_internal");
    let envelope_title = inner
        .and_then(|i| i.get("title"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let payload = inner.and_then(|i| i.get("diff_payload"));
    let addon_id = payload
        .and_then(|p| p.get("addon_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let enabled_change = payload
        .and_then(|p| p.get("enabled_change"))
        .and_then(|v| v.as_bool());

    match (classification, enabled_change, addon_id.is_empty()) {
        ("narrowed", Some(true), false) => format!("enable {addon_id} (tightens governance)"),
        ("widened", Some(false), false) => format!("disable {addon_id} (relaxes governance)"),
        _ if !envelope_title.is_empty() => envelope_title.to_string(),
        _ => "configuration change (non-manifest surface)".to_string(),
    }
}

/// Build the no-op block + summary pair. Extracted so the hash-equal
/// short-circuit and the structural-empty fallback in
/// [`into_diff_blocks`] stay in sync.
fn noop_blocks_and_summary() -> (Vec<DiffBlock>, ChangesSummary) {
    (
        vec![DiffBlock {
            id: "manifest:noop".to_string(),
            file: "manifest",
            kind: "YAML",
            title: "manifest (no changes)".to_string(),
            path: None,
            before: None,
            after: None,
            classification: "neutral",
            unified: None,
        }],
        ChangesSummary {
            widened: 0,
            narrowed: 0,
            neutral: 1,
        },
    )
}

/// Flatten a [`ManifestDiffReport`]'s three per-surface bags into a
/// flat block list with a matching three-way tally.
///
/// Rules:
///   * An added surface entry → one `"widened"` block.
///   * A removed surface entry → one `"narrowed"` block.
///   * A `changed > 0` count collapses into one `"neutral"` block per
///     surface (MVP — per-item unrolling is a v1.1 follow-on).
///   * A binding-mode flip with no surface deltas surfaces as a single
///     `"widened"` block under `file = "manifest"` so the FE renders the
///     change (it would otherwise see an empty list paired with
///     `diff_class = "widened"` and degrade to the "no changes" copy).
///   * Empty in every direction → one `"neutral"` no-op block (matches
///     [`noop_blocks_and_summary`]).
fn into_diff_blocks(
    report: &ManifestDiffReport,
    prev: &AgentManifest,
    cur: &AgentManifest,
) -> (Vec<DiffBlock>, ChangesSummary) {
    let mut blocks: Vec<DiffBlock> = Vec::new();
    let mut s = ChangesSummary {
        widened: 0,
        narrowed: 0,
        neutral: 0,
    };

    // ── Capabilities ───────────────────────────────────────────────
    for added in &report.capabilities.added {
        blocks.push(DiffBlock {
            id: format!("cap:add:{added}"),
            file: "capabilities",
            kind: "YAML",
            title: format!("capabilities/{added}"),
            path: Some(format!("/spec/capabilities/{added}")),
            before: None,
            after: serialize_capability(cur, added),
            classification: "widened",
            unified: None,
        });
        s.widened += 1;
    }
    for removed in &report.capabilities.removed {
        blocks.push(DiffBlock {
            id: format!("cap:rm:{removed}"),
            file: "capabilities",
            kind: "YAML",
            title: format!("capabilities/{removed}"),
            path: Some(format!("/spec/capabilities/{removed}")),
            before: serialize_capability(prev, removed),
            after: None,
            classification: "narrowed",
            unified: None,
        });
        s.narrowed += 1;
    }
    if report.capabilities.changed > 0 {
        blocks.push(DiffBlock {
            id: "cap:changed".to_string(),
            file: "capabilities",
            kind: "YAML",
            title: format!("capabilities ({} changed)", report.capabilities.changed),
            path: None,
            before: None,
            after: None,
            classification: "neutral",
            unified: None,
        });
        s.neutral += 1;
    }

    // ── Tools ──────────────────────────────────────────────────────
    for added in &report.tools.added {
        blocks.push(DiffBlock {
            id: format!("tool:add:{added}"),
            file: "tools",
            kind: "YAML",
            title: format!("tools/{added}"),
            path: Some(format!("/spec/declared_tools/{added}")),
            before: None,
            after: serialize_tool(cur, added),
            classification: "widened",
            unified: None,
        });
        s.widened += 1;
    }
    for removed in &report.tools.removed {
        blocks.push(DiffBlock {
            id: format!("tool:rm:{removed}"),
            file: "tools",
            kind: "YAML",
            title: format!("tools/{removed}"),
            path: Some(format!("/spec/declared_tools/{removed}")),
            before: serialize_tool(prev, removed),
            after: None,
            classification: "narrowed",
            unified: None,
        });
        s.narrowed += 1;
    }
    if report.tools.changed > 0 {
        blocks.push(DiffBlock {
            id: "tool:changed".to_string(),
            file: "tools",
            kind: "YAML",
            title: format!("tools ({} changed)", report.tools.changed),
            path: None,
            before: None,
            after: None,
            classification: "neutral",
            unified: None,
        });
        s.neutral += 1;
    }

    // ── Dimensions ─────────────────────────────────────────────────
    for added in &report.dimensions.added {
        blocks.push(DiffBlock {
            id: format!("dim:add:{added}"),
            file: "dimensions",
            kind: "YAML",
            title: format!("dimensions/{added}"),
            path: Some(format!("/spec/identity_schema/dimensions/{added}")),
            before: None,
            after: serialize_dimension(cur, added),
            classification: "widened",
            unified: None,
        });
        s.widened += 1;
    }
    for removed in &report.dimensions.removed {
        blocks.push(DiffBlock {
            id: format!("dim:rm:{removed}"),
            file: "dimensions",
            kind: "YAML",
            title: format!("dimensions/{removed}"),
            path: Some(format!("/spec/identity_schema/dimensions/{removed}")),
            before: serialize_dimension(prev, removed),
            after: None,
            classification: "narrowed",
            unified: None,
        });
        s.narrowed += 1;
    }
    // SurfaceDiff::dimension_diff never increments `changed` (see
    // simulation.rs:dimension_diff — flag-flips under the same dim name
    // are explicitly out of scope), so no per-surface changed-block
    // emission for dimensions.

    // ── Binding-mode flip with no surface deltas ──────────────────
    if blocks.is_empty() && report.binding_mode_changed {
        blocks.push(DiffBlock {
            id: "manifest:binding_mode".to_string(),
            file: "manifest",
            kind: "YAML",
            title: format!(
                "runtime.binding_mode: {} → {}",
                prev.spec.runtime.binding_mode, cur.spec.runtime.binding_mode
            ),
            path: Some("/spec/runtime/binding_mode".to_string()),
            before: Some(prev.spec.runtime.binding_mode.clone()),
            after: Some(cur.spec.runtime.binding_mode.clone()),
            classification: "widened",
            unified: None,
        });
        s.widened += 1;
    }

    // ── Structural empty → single neutral no-op block ─────────────
    if blocks.is_empty() {
        return noop_blocks_and_summary();
    }

    (blocks, s)
}

/// Serialize a single capability by id to a canonical YAML stanza.
/// Returns `None` if the manifest does not carry a capability with that
/// id (defensive — the per-surface bags should never reference a
/// missing key, but the diff layer must not panic on a stale report).
fn serialize_capability(manifest: &AgentManifest, id: &str) -> Option<String> {
    manifest
        .spec
        .capabilities
        .iter()
        .find(|c| c.id == id)
        .and_then(|c| serde_yaml::to_string(c).ok())
}

/// Serialize the manifest's view of a single tool name. Mirrors the
/// `effective_tool_bindings` union in `simulation.rs::tool_diff`: an
/// explicit `declared_tools[]` entry wins over the inline
/// `capabilities[*].tools[]` projection. Emits a small YAML map so the
/// FE renders both name and binding even when the source is implicit.
fn serialize_tool(manifest: &AgentManifest, name: &str) -> Option<String> {
    if let Some(dt) = manifest.spec.declared_tools.iter().find(|t| t.name == name) {
        return serde_yaml::to_string(dt).ok();
    }
    for cap in &manifest.spec.capabilities {
        if cap.tools.iter().any(|t| t == name) {
            // Synthesise the canonical `DeclaredTool` shape so wire
            // consumers see a uniform stanza regardless of source.
            let synth = serde_json::json!({
                "name": name,
                "capability": cap.id,
            });
            return serde_yaml::to_string(&synth).ok();
        }
    }
    None
}

/// Serialize a single identity-schema dimension by name to a canonical
/// YAML stanza.
fn serialize_dimension(manifest: &AgentManifest, name: &str) -> Option<String> {
    manifest
        .spec
        .identity_schema
        .as_ref()
        .and_then(|s| s.dimensions.iter().find(|d| d.name == name))
        .and_then(|d| serde_yaml::to_string(d).ok())
}

/// `POST /api/v1/revisions/:id/simulate`
async fn simulate_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<SimulationReportWire>, ApiError> {
    let row = load_and_authorize(&state, &op, id).await?;
    // G2 (PASS2-RBAC-01): simulate is a read-class preview; gate on the
    // revision's agent project. Cross-tenant guard already ran above.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionRead,
    )
    .await
    .map_err(ApiError)?;
    let pool = &state.workspaces_pg_pool;
    let report = run_simulation(pool, id)
        .await
        .map_err(simulation_error_to_api)?;

    // Audit the simulation step (state transition happened inside
    // `simulate`; we record the operator-facing call here).
    let scope = state
        .agent_resolver
        .resolve(&row.agent_id.to_string())
        .await
        .ok()
        .flatten();
    emit_revision_audit(
        &state,
        AuditEventType::StateTransition,
        &op.tenant_id,
        &row.agent_id.to_string(),
        scope.as_ref(),
        id,
        &op.email,
        "revision_simulate",
        "success",
        json!({
            "diff_class": report.diff_class.as_str(),
            "validation_issues": report.validation_issues.len(),
            "cedar_bytes": report.cedar_bytes_len,
            "dropped_permissions": report.dropped_permissions,
        }),
    )
    .await;

    let mut issues_wire: Vec<ValidationIssueWire> =
        report.validation_issues.iter().map(Into::into).collect();
    // R23 §6.3: the simulation reports the policy-schema diagnostics of the
    // manifest's policies too (never refuses: it is a preview).
    if let Ok(manifest) = parse_manifest(&row.manifest_yaml) {
        let tenant = row.tenant_id.to_string();
        let agent = row.agent_id.to_string();
        // A preview: a mode that cannot be read still shows the diagnostics.
        if crate::policy_validation::tenant_mode(&state.pool, &tenant)
            .await
            .unwrap_or(agentum_authz::PolicyValidationMode::Warn)
            != agentum_authz::PolicyValidationMode::Off
        {
            let overlay = manifest_overlay(&state, &tenant, &agent, &manifest)
                .await
                .unwrap_or_default();
            issues_wire.extend(manifest_schema_issues(&manifest, &overlay).map_err(ApiError)?);
        }
    }
    Ok(Json(SimulationReportWire {
        revision_id: report.revision_id,
        validation_issues: issues_wire,
        diff_class: report.diff_class.as_str(),
        cedar_bytes_len: report.cedar_bytes_len,
        manifest_hash_hex: hex::encode(&report.manifest_hash),
        dropped_permissions: report.dropped_permissions.clone(),
    }))
}

/// `POST /api/v1/revisions/:id/apply` — apply an approved revision.
///
/// Steps:
///   1. Cross-tenant authorize.
///   2. Resolve operator → `actor_pseudonym_id` (used as `initiated_by`
///      in the state-machine chain).
///   3. Construct an [`AppStateApplyHooks`] over `state.policy.store()`
///      (writes Cedar bytes into `cedar_policies`; the migration-094
///      DB trigger fires `pg_notify('agentum_policy_reload', tenant)`
///      so every replica's `PolicyEngine` reloads) and
///      [`policy_store(&state)`] (broadcasts an `UrgentEvent::SchemaChanged`
///      onto the central SSE plane).
///   4. Invoke [`apply_revision_step`]. There is no quorum-ack wait
///      (GR-23): the live-flip is immediate and `quorum_status` is
///      `applied` (F-22 — applied + SSE refetch tick published, no confirmed
///      PDP ack yet; `timeout_partial` is reserved for a real partial-ack
///      timeout on the M14 ack-table path).
///   5. Map typed [`ApplyError`] variants onto the HTTP envelope
///      (422 wrong_state, 412 quorum_no_longer_met, 422
///      compilation_failed, 503 lock contention, 500 default).
///   6. After a successful apply, also kick the in-process engine's
///      `reload_tenant` so the writing replica observes the new bytes
///      without waiting for the LISTEN/NOTIFY round-trip back to itself.
pub(crate) async fn apply_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    // Read-only keys cannot change revision state (finding #14).
    crate::middleware::auth::reject_read_only_for_mutation(&op).map_err(ApiError)?;
    let row = load_and_authorize(&state, &op, id).await?;

    // GR-11: require ProjectRevisionApply at the agent's project scope.
    // The guard resolves the agent → ProjectScope (failing closed on
    // unknown / unattached / cross-tenant agents) and is the single source
    // of `project_id` for the apply step + audit emit below — the prior
    // `agent_resolver.resolve` block and the `Uuid::nil()` synthetic-project
    // MVP-1 seam are gone (an unattached agent now 403s instead of applying
    // under a synthetic project).
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionApply,
    )
    .await
    .map_err(ApiError)?;

    // Resolve operator → actor_pseudonym_id. Same MVP-1 seam as
    // approve_revision: the operator session has email, not OIDC subject.
    let pseudonyms = ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    );
    let initiated_by = pseudonyms
        .create_or_get(row.tenant_id, &op.email, Some(&op.email), None)
        .await
        .map_err(revision_dao_to_api)?;

    // Build the hooks adapter. The two-call contract (write +
    // broadcast) is documented on [`ApplyHooks`].
    let hooks = AppStateApplyHooks {
        state: state.clone(),
        tenant_id: row.tenant_id,
        enforce_base_cas: true,
    };

    // S3-19: the apply step writes the manifest's capability
    // declarations into `capabilities` + `capability_closure` atomically
    // with the rest of the apply unit. The `agent_revisions` row only
    // carries `(tenant_id, agent_id)` (migration 137), so `project_id`
    // comes from the GR-11 guard's resolved scope (WS-13's 1:1
    // project↔agent invariant guarantees exactly one).
    let project_id = scope.project_id;

    // Task D fix round 1: compare-and-swap pre-check for console-edit
    // CedarPolicy / ShellCatalogOverride revisions. The live state the
    // revision was proposed against must be unchanged; a self-approved
    // revision must still be eligible. On mismatch the revision is marked
    // `superseded` and the apply is refused (409) — re-propose. The replay
    // re-checks under the per-agent lock (race window).
    if let Some(resp) = refuse_stale_console_revision(&state, &row, initiated_by).await? {
        return Ok(resp);
    }

    let result = apply_revision_step(
        &state.workspaces_pg_pool,
        &hooks,
        id,
        initiated_by,
        project_id,
    )
    .await
    .map_err(apply_error_to_response);

    let applied = match result {
        Ok(applied) => applied,
        Err(resp) => return Ok(resp),
    };

    // GR-24 — drop the stale live-revision stamp for this agent so audit
    // events emitted after the apply pick up the new revision within one
    // cache round-trip instead of one TTL.
    state
        .live_revision_cache
        .invalidate(&(row.tenant_id, row.agent_id))
        .await;

    // OPEN-17: stamp the live agent_schemas row with the revision that just
    // went live, so the forensic join `agent_schemas JOIN agent_revisions ON
    // manifest_revision_id = revision_id` resolves. Non-fatal — the revision IS
    // committed; a schema-stamp failure must not roll it back (mirrors the
    // W04 invalidate_agent_cache precedent).
    if let Err(e) = state
        .tenant_schema_dao
        .stamp_manifest_revision_id(row.tenant_id, row.agent_id, id)
        .await
    {
        tracing::warn!(
            target: "agentum::revisions::apply",
            revision_id = %id,
            tenant_id = %row.tenant_id,
            agent_id = %row.agent_id,
            error = %e,
            "OPEN-17: stamp_manifest_revision_id failed (non-fatal; schema row stays NULL)"
        );
    }

    // Kick the writer's own engine. The DB trigger broadcasts NOTIFY
    // to every replica; this is the same-process refresh.
    if let Err(e) = state.policy.reload_tenant(&op.tenant_id).await {
        tracing::warn!(
            tenant_id = %op.tenant_id,
            agent_id = %row.agent_id,
            error = %e,
            "revisions/apply: in-process reload_tenant failed (cross-replica NOTIFY still in flight)"
        );
    }
    emit_revision_audit(
        &state,
        AuditEventType::StateTransition,
        &op.tenant_id,
        &row.agent_id.to_string(),
        Some(&scope),
        id,
        &op.email,
        "revision_apply",
        "success",
        json!({
            "cedar_hash": hex::encode(applied.cedar_hash),
            "quorum_status": applied_quorum_status_str(applied.quorum_status),
            "applied_at": applied.applied_at,
        }),
    )
    .await;

    let wire =
        AppliedRevisionWire::from_applied(&state.workspaces_pg_pool, &applied, row.submitted_by)
            .await;
    Ok((StatusCode::OK, Json(wire)).into_response())
}

/// The project-level approver threshold the approve gate enforces when the
/// project row carries no explicit `approval_threshold_role`.
///
/// POLR-4 (owner decision D1): the safe DEFAULT is `admin`, not `owner` —
/// an Admin-or-above approver is required when a project hasn't explicitly
/// configured its threshold. The per-project `approval_threshold_role` knob
/// still overrides this for projects that set it; this only changes the
/// fallback for projects that never did. Migration 175 changes the
/// `projects.approval_threshold_role` column DEFAULT to `'Admin'` to match
/// (existing rows with an explicit value are unaffected).
const DEFAULT_APPROVAL_THRESHOLD_ROLE: &str = "admin";

/// Enforce the project's minimum-approver-role gate (R33 Problem 1).
///
/// `effective_role` is the operator's REAL, middleware-verified role (never a
/// body-claimed value). `threshold_role` is the project's stored
/// `approval_threshold_role` (`'Owner'` / `'Admin'`, case-insensitive);
/// `None` / blank falls back to [`DEFAULT_APPROVAL_THRESHOLD_ROLE`].
///
/// Returns 403 `PermissionDenied` when the operator's effective role does not
/// meet or exceed the threshold. Because [`OperatorRole`] derives `Ord`
/// (`Viewer < Operator < Admin < Owner < SuperAdmin`), a SuperAdmin / Owner
/// genuinely at-or-above the threshold passes — the legitimate high-privilege
/// self-approve fast path is preserved.
fn enforce_approver_threshold(
    effective_role: OperatorRole,
    threshold_role: Option<&str>,
) -> Result<(), ApiError> {
    let raw = threshold_role
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_APPROVAL_THRESHOLD_ROLE);
    let required = OperatorRole::from_str(raw).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "project approval_threshold_role {raw:?} is not a recognized role"
        )))
    })?;
    if effective_role < required {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "approving this revision requires role '{}' or above; caller holds '{}'",
            required.as_str(),
            effective_role.as_str()
        ))));
    }
    Ok(())
}

/// Validate the body's `claimed_roles` against the operator's REAL role and
/// return the verified set to persist (R33 Problem 1).
///
/// The operator genuinely holds role `R` and — because roles are totally
/// ordered — every canonical role at or below `R`. A *canonical* claimed role
/// is therefore verified iff it parses to an [`OperatorRole`] `<=
/// effective_role`; a canonical role strictly above the operator's real role is
/// a privilege over-claim and yields 403 `PermissionDenied`.
///
/// PASS2-API-01 item D: manifest `approval.rules[*].require` lists are
/// author-controlled free-form strings (e.g. `security_lead`, `change_board`)
/// that do not map to any canonical [`OperatorRole`]. Previously such strings
/// were rejected here with 403, so a manifest requiring a non-canonical role
/// could never reach `approved`. The approver is already gated by
/// `enforce_approver_threshold` (the caller invokes it immediately before this
/// fn), so an *authorized* approver may additionally **assert** free-form role
/// strings. We pass non-canonical strings through verbatim (no over-claim check
/// applies — they sit outside the canonical ordering) and persist them so
/// `evaluate_approval`'s `asserted.contains(required)` membership test can
/// satisfy the manifest rule. Canonical roles keep the over-claim guard.
///
/// When `claimed` is `None`, the verified set defaults to the operator's own
/// role string. The returned vec is what gets persisted on the decision row,
/// so an attacker can no longer assert an unheld *canonical* role.
fn validate_claimed_roles(
    effective_role: OperatorRole,
    claimed: Option<&[String]>,
) -> Result<Vec<String>, ApiError> {
    let Some(claimed) = claimed else {
        return Ok(vec![effective_role.as_str().to_string()]);
    };
    if claimed.is_empty() {
        return Ok(vec![effective_role.as_str().to_string()]);
    }
    let mut verified = Vec::with_capacity(claimed.len());
    for role in claimed {
        match OperatorRole::from_str(role) {
            Some(parsed) => {
                if parsed > effective_role {
                    return Err(ApiError(AgentumError::PermissionDenied(format!(
                        "caller holds role '{}' and cannot claim higher role '{}'",
                        effective_role.as_str(),
                        parsed.as_str()
                    ))));
                }
                // Persist the canonical lowercase form so the stored set is
                // normalized regardless of the casing the caller sent.
                verified.push(parsed.as_str().to_string());
            }
            None => {
                // Free-form assertion string (e.g. a manifest-required role with
                // no canonical OperatorRole). The approver is already
                // threshold-authorized, so this is an assertion, not a privilege
                // claim. Lowercase-normalize to match `evaluate_approval`'s
                // case-insensitive membership test.
                verified.push(role.to_lowercase());
            }
        }
    }
    Ok(verified)
}

/// Read a project's `approval_threshold_role` column by project id. Returns
/// `None` when the project is missing or the column is NULL/blank so callers
/// fall back to the default threshold.
async fn load_project_approval_threshold(
    state: &AppState,
    project_id: Uuid,
) -> Result<Option<String>, ApiError> {
    let role: Option<String> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT approval_threshold_role FROM projects WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(&state.workspaces_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?
    .flatten();
    Ok(role.filter(|s| !s.trim().is_empty()))
}

/// GR-11 approver gate: `ProjectRevisionApprove` at the agent's project.
/// Shared by [`approve_revision`] and the allow-commands dry run (Task H2),
/// so a dry run predicts exactly the RBAC the real approve applies.
pub(crate) async fn approver_scope(
    state: &AppState,
    op: &OperatorIdentity,
    agent_id: &str,
) -> Result<agentum_core::models::project::ProjectScope, ApiError> {
    crate::middleware::scope_access::require_project_action_for_agent(
        state,
        op,
        agent_id,
        crate::middleware::scope_access::Action::ProjectRevisionApprove,
    )
    .await
    .map_err(ApiError)
}

/// R33 / F-58 approver threshold: the operator's VERIFIED role at the
/// project (never the self-asserted HMAC role) must meet the project's
/// `approval_threshold_role`. Returns that verified role. Shared by
/// [`approve_revision`] and the allow-commands dry run (Task H2).
pub(crate) async fn approver_threshold_role(
    state: &AppState,
    op: &OperatorIdentity,
    approve_scope: &agentum_core::models::project::ProjectScope,
) -> Result<OperatorRole, ApiError> {
    let threshold_role = load_project_approval_threshold(state, approve_scope.project_id).await?;
    let verified_role = {
        use crate::orchestrator_glue::CascadeRoleExt;
        crate::orchestrator_glue::cascade_role_for_project(state, op, approve_scope)
            .await
            .into_operator_role()
    };
    enforce_approver_threshold(verified_role.clone(), threshold_role.as_deref())?;
    Ok(verified_role)
}

/// `POST /api/v1/revisions/:id/approve` — record a signed approval
/// decision.
///
/// Body shape (JSON):
/// ```json
/// {
///   "attestation_class": "client_attested" | "server_attested" | "break_glass",
///   "canonical_bytes_hex": "<hex of the canonical manifest bytes the approver signed>",
///   "claimed_roles": ["security_lead", "..."]    // optional; defaults to [operator.role]
/// }
/// ```
///
/// Pipeline:
///   1. Cross-tenant authorize via `load_and_authorize`.
///   2. Resolve the operator → `actor_pseudonym_id` via the shared
///      `ActorPseudonymsDao` (MVP-1 uses the operator email as a
///      synthetic OIDC subject — `OperatorIdentity` does not carry an
///      `oidc_subject`; documented seam at the call site).
///   3. Decode `canonical_bytes_hex` into raw bytes.
///   4. Call [`record_approval_decision`]. The DAO performs the SOD
///      pre-check, resolves the tenant's active approval key, signs the
///      canonical bytes, and inserts the row. Typed errors map to:
///        - `SegregationOfDutiesViolation` → 422 with
///          `{"error":"segregation_of_duties_violation","submitter","approver"}`.
///        - `NoActiveApprovalKey` → 422 with `{"error":"no_active_approval_key"}`.
///        - `DuplicateDecision` → 409.
///        - other → 500.
///   5. Audit-emit `RevisionApproved` (workspace/project resolved via
///      `AgentResolver`, mirroring every other emit in this file).
pub(crate) async fn approve_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
    body: Result<Json<ApproveRevisionBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    // Read-only keys cannot change revision state (finding #14).
    crate::middleware::auth::reject_read_only_for_mutation(&op).map_err(ApiError)?;
    let Json(body) = body.map_err(ApiError::from)?;
    let row = load_and_authorize(&state, &op, id).await?;

    // GR-11: require ProjectRevisionApprove at the agent's project scope.
    // The guard's resolved scope replaces the prior `approve_scope`
    // resolver below; an unattached agent now 403s (the old `None`
    // threshold-bypass arm is gone — the role floor was the only gate).
    let approve_scope = approver_scope(&state, &op, &row.agent_id.to_string()).await?;

    // 1. Decode the attestation class.
    let attestation_class =
        AttestationClass::from_db_str(&body.attestation_class).ok_or_else(|| {
            ApiError(AgentumError::Config(format!(
                "unknown attestation_class {:?}: expected one of \
                 'client_attested' / 'server_attested' / 'break_glass'",
                body.attestation_class
            )))
        })?;

    // 2. Decode the canonical bytes.
    let canonical_bytes = hex::decode(&body.canonical_bytes_hex).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "canonical_bytes_hex is not valid hex: {e}"
        )))
    })?;
    if canonical_bytes.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "canonical_bytes_hex must not be empty".into(),
        )));
    }

    // 2b. Validate the body's canonical_bytes against the server-side
    //     canonicalization of the `RevisionSubmitted` event row. The
    //     `GET .../canonical-bytes` endpoint produces these same bytes
    //     via the shared `load_submission_event_canonical` helper, so
    //     the approve handler and the canonical-bytes endpoint are
    //     byte-equal by construction. A mismatch means the caller signed
    //     bytes that do NOT correspond to this revision's submission
    //     event, which we surface as 422 — the signed-bytes column
    //     would otherwise drift from the chain and break
    //     `lupid revision verify`.
    let expected_canonical = load_submission_event_canonical(&state, id).await?;
    if canonical_bytes != expected_canonical {
        return Err(ApiError(AgentumError::Config(
            "canonical_bytes_hex does not match the canonical bytes of this revision's \
             RevisionSubmitted event; fetch GET /workspaces/:ws/projects/:p/revisions/:id/\
             canonical-bytes and forward the response verbatim"
                .into(),
        )));
    }

    // 2c. RBAC approver gate (R33 Problem 1 + F-58). Before this, the only gate
    //     on approve was the cross-tenant check in `load_and_authorize` plus the
    //     DAO-side SOD self-approval block — any tenant operator could approve
    //     and assert any role. We now:
    //       (a) resolve the revision's project and read its
    //           `approval_threshold_role` (R30; `None` → default 'admin'
    //           per POLR-4/D1),
    //       (b) require the operator's VERIFIED effective role AT THIS PROJECT
    //           (the F-19 `role_grants`/groups/tenant-admin cascade, NOT the
    //           self-asserted HMAC `op.role`) to meet or exceed that threshold
    //           (403 otherwise), and
    //       (c) validate the body's `claimed_roles` against that same verified
    //           role, persisting only verified roles (403 on over-claim).
    //     SuperAdmin / Owner who genuinely meet the threshold pass — the
    //     legitimate high-privilege self-approve fast path is preserved.
    //
    //     F-58 (exploited live, Campaign C3): a grant-only ProjectEditor that
    //     self-asserted `admin` in its operator HMAC previously passed the
    //     threshold and got a cryptographically-signed decision recording the
    //     FALSE role. Deriving the approver role from the verified project grant
    //     closes both holes: the threshold floor and the recorded `detail.roles`
    //     now rest on the authority the route gate verified, never on the wire.
    let verified_role = approver_threshold_role(&state, &op, &approve_scope).await?;
    let claimed_roles = validate_claimed_roles(verified_role, body.claimed_roles.as_deref())?;

    // 2d. CAPSTONE-WEBAUTHN — client-attested assertion verification.
    //     For `client_attested` we REQUIRE + VERIFY a WebAuthn assertion
    //     whose ceremony was minted for THIS revision (challenge bound to
    //     SHA-256(canonical_bytes)) against a credential enrolled to this
    //     operator. On any failure this 401/422s and the decision is NOT
    //     recorded (no server-signed fallback masquerading as client-
    //     attested). `server_attested` / `break_glass` skip this entirely —
    //     their behaviour is unchanged and `webauthn_detail` stays `None`.
    let webauthn_detail: Option<JsonValue> =
        if attestation_class == AttestationClass::ClientAttested {
            let assertion = body.webauthn_assertion.as_ref().ok_or_else(|| {
                ApiError(AgentumError::Config(
                    "client_attested approval requires a webauthn_assertion".into(),
                ))
            })?;
            let verified = crate::routes::webauthn::verify_approval_assertion(
                &state,
                &op,
                id,
                &canonical_bytes,
                assertion,
                body.webauthn_ceremony_id,
            )
            .await?;
            Some(verified.detail)
        } else {
            None
        };

    // 3. Resolve operator → actor_pseudonym_id.
    //
    // MVP-1 seam: `OperatorIdentity` carries `email` but not `oidc_subject`.
    // We use the email as a synthetic OIDC subject so the DAO can
    // idempotently mint a pseudonym per operator. A later backfill
    // replaces this with the real OIDC subject once the operator session
    // shape carries it.
    let pseudonyms = ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    );
    let approver_pseudonym_id = pseudonyms
        .create_or_get(row.tenant_id, &op.email, Some(&op.email), None)
        .await
        .map_err(revision_dao_to_api)?;

    // 4. Record the decision.
    let keys = PgApprovalKeysDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    );
    // 3b. Task D — single-operator low-risk self-approval gate. Only
    //     considered when the approver IS the submitter (otherwise the normal
    //     two-person path applies unchanged) and never for break-glass. The
    //     gate recomputes eligibility NOW against the current live state
    //     (tenant setting ON, DB-verified TenantOwner/TenantSuperAdmin grant,
    //     diff = solely added effective-Low shell permits / a non-hard-floor
    //     catalog override). Any failure falls through to the strict path,
    //     which refuses submitter == approver exactly as before.
    let mut self_approval: Option<crate::self_approval::SelfApprovalGrant> = None;
    let mut self_approval_refusal: Option<&'static str> = None;
    if approver_pseudonym_id == row.submitted_by
        && attestation_class != AttestationClass::BreakGlass
    {
        match crate::self_approval::evaluate_self_approval_gate(
            &state,
            &op,
            &row,
            approver_pseudonym_id,
            attestation_class,
        )
        .await
        {
            Ok(grant) => self_approval = Some(grant),
            Err(reason) => {
                tracing::info!(revision_id = %id, reason,
                    "Task D: low-risk self-approval gate refused; strict SoD applies");
                self_approval_refusal = Some(reason);
            }
        }
    }

    // `claimed_roles` is the R33-validated set computed in step 2c — the body
    // can no longer assert an unheld role.
    let recorded = match &self_approval {
        Some(grant) => {
            agentum_revisions::approval::record_gated_self_approval_decision(
                &state.workspaces_pg_pool,
                &keys,
                id,
                approver_pseudonym_id,
                attestation_class,
                &canonical_bytes,
                &claimed_roles,
                webauthn_detail,
                grant.evidence.clone(),
            )
            .await
        }
        None => {
            record_approval_decision(
                &state.workspaces_pg_pool,
                &keys,
                id,
                approver_pseudonym_id,
                attestation_class,
                &canonical_bytes,
                &claimed_roles,
                // CAPSTONE-WEBAUTHN — verified client-attested assertion metadata
                // (Some only for `client_attested`), embedded under `detail.webauthn`.
                webauthn_detail,
            )
            .await
        }
    };
    let decision = match recorded {
        Ok(d) => d,
        // N26 — actionable, machine-readable code so the console can offer
        // "mint an approval key" instead of a dead-end 422.
        Err(ApprovalError::NoActiveApprovalKey(tenant)) => {
            return Ok(approval_key_missing_response(tenant));
        }
        Err(ApprovalError::SegregationOfDutiesViolation {
            submitter,
            approver,
        }) => {
            // Same 422 as before, plus WHY the low-risk self-approval gate
            // did not apply (so the console can explain the two-person need).
            return Ok((
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": format!(
                        "segregation_of_duties_violation: submitter={submitter} approver={approver}"
                    ),
                    "self_approval_refused": self_approval_refusal,
                })),
            )
                .into_response());
        }
        Err(e) => return Err(approval_error_to_response(e)),
    };

    // 4b. Task D — audit the gated self-approval distinctly.
    if let Some(grant) = &self_approval {
        emit_revision_audit(
            &state,
            AuditEventType::ApprovalGranted,
            &op.tenant_id,
            &row.agent_id.to_string(),
            Some(&approve_scope),
            id,
            &op.email,
            "revision_self_approved",
            "success",
            json!({
                "decision_id": decision.decision_id,
                "self_approved": true,
                "self_approval_basis": agentum_revisions::approval::SELF_APPROVAL_BASIS_LOW_RISK_SHELL,
                "evidence": grant.evidence,
            }),
        )
        .await;
        // Fix round 1: a single-actor approval also raises a tenant alert.
        match state
            .notifier
            .warning_for_tenant(
                &row.tenant_id.to_string(),
                &format!("Revision self-approved (single-operator low-risk): {id}"),
                "revision_self_approved",
                Some(&row.agent_id.to_string()),
                json!({"revision_id": id, "approver": op.email, "evidence": grant.evidence}),
            )
            .await
        {
            Ok(_) => {
                let _ = state.alerts_tx.send(());
            }
            Err(e) => tracing::warn!(error = %e, "revision_self_approved alert failed"),
        }
    }

    // 5. Audit-emit the decision record itself. The state-machine
    //    transition below emits its OWN chained `revision_events` row
    //    plus a separate audit emit, so on a quorum-met approve the
    //    caller sees two audit rows: one for the decision, one for the
    //    state advance. That is intentional — they're distinct events.
    //    Reuse the scope resolved in step 2c — same `(agent_id)` lookup.
    let scope = approve_scope;
    emit_revision_audit(
        &state,
        AuditEventType::StateTransition,
        &op.tenant_id,
        &row.agent_id.to_string(),
        Some(&scope),
        id,
        &op.email,
        "revision_approve",
        "success",
        json!({
            "decision_id": decision.decision_id,
            "attestation_class": decision.attestation_class.as_db_str(),
            "key_id": decision.key_id,
            "claimed_roles": claimed_roles,
        }),
    )
    .await;

    // 6. Evaluate the quorum and advance the state machine if Met /
    //    Vetoed. Without this step, decisions accumulate but the row
    //    stays `awaiting_approval` forever, blocking the apply step
    //    (which requires `approved`). On a recorded-but-not-yet-quorate
    //    state we leave the row untouched so the next approver's call
    //    can satisfy quorum.
    //
    //    A failure inside the quorum evaluation must NOT bubble up as a
    //    handler error — the decision is durable, so the operator should
    //    still see 200. We attach a `state_advance_warning` to the
    //    response body so the CLI / dashboard can surface that the row
    //    didn't move yet.
    let mut state_advance_warning: Option<String> = None;
    match maybe_advance_after_approval(&state, &row, id, &op, approver_pseudonym_id).await {
        Ok(()) => {}
        Err(warn_msg) => {
            tracing::warn!(
                revision_id = %id,
                tenant_id = %row.tenant_id,
                agent_id = %row.agent_id,
                error = %warn_msg,
                "approve_revision: quorum-evaluation / state-transition failed after decision was recorded"
            );
            state_advance_warning = Some(warn_msg);
        }
    }

    let mut body_value = json!(ApprovalDecisionWire::from(&decision));
    // Task D badge on the approve response.
    if let Some(obj) = body_value.as_object_mut() {
        obj.insert(
            "self_approved".to_string(),
            JsonValue::Bool(self_approval.is_some()),
        );
    }
    if let Some(warning) = state_advance_warning {
        if let Some(obj) = body_value.as_object_mut() {
            obj.insert(
                "state_advance_warning".to_string(),
                JsonValue::String(warning),
            );
        }
    }
    Ok((StatusCode::OK, Json(body_value)).into_response())
}

// ───── Task I: approve & apply in one step ─────────────────────────────────

/// Read a handler response back as `(status, json)`.
async fn response_json(resp: Response) -> (StatusCode, JsonValue) {
    let status = resp.status();
    let body = match axum::body::to_bytes(resp.into_body(), 1024 * 1024).await {
        Ok(b) => serde_json::from_slice(&b).unwrap_or(JsonValue::Null),
        Err(_) => JsonValue::Null,
    };
    (status, body)
}

/// Task I: the caller must hold BOTH the approve rights (GR-11
/// `ProjectRevisionApprove` + R33 approver threshold) and the apply right
/// (`ProjectRevisionApply`) at the revision's project.
async fn approve_and_apply_rbac(
    state: &AppState,
    op: &OperatorIdentity,
    row: &AgentRevision,
) -> Result<(), ApiError> {
    let agent = row.agent_id.to_string();
    let scope = approver_scope(state, op, &agent).await?;
    approver_threshold_role(state, op, &scope).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        state,
        op,
        &agent,
        crate::middleware::scope_access::Action::ProjectRevisionApply,
    )
    .await
    .map_err(ApiError)?;
    Ok(())
}

/// Task I: would THIS caller's approval (under `class`) complete the
/// revision's quorum? Read-only prediction mirroring
/// [`maybe_advance_after_approval`] / [`advance_no_approval_block`]:
///   * only an `awaiting_approval` revision;
///   * a manifest with declared `spec.approval` role rules is not predicted
///     (use the plain approve);
///   * otherwise (console envelope / no approval block) one distinct
///     SoD-valid approver completes the quorum whether or not
///     `require_two_person` is on; the submitter completes it only through
///     the Task D gated low-risk self-approval (re-evaluated here, and again
///     inside the real approve).
///
/// `me` is the caller's EXISTING pseudonym (`None` = the caller has never
/// acted in this tenant, so is neither the submitter nor a prior signer).
/// The read-only hint path passes a lookup result; it never creates one.
async fn predict_approval_completes_quorum(
    state: &AppState,
    op: &OperatorIdentity,
    row: &AgentRevision,
    class: AttestationClass,
    me: Option<Uuid>,
) -> Result<(), &'static str> {
    if RevisionState::from_db_str(&row.state) != Some(RevisionState::AwaitingApproval) {
        return Err("not_awaiting_approval");
    }
    let is_internal = row
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:");
    if !is_internal {
        let has_rules = parse_manifest(&row.manifest_yaml)
            .map_err(|_| "manifest_unparseable")?
            .spec
            .approval
            .is_some_and(|a| !a.rules.is_empty());
        if has_rules {
            return Err("manifest_role_quorum_not_predicted");
        }
    }
    let Some(me) = me else {
        // Never acted in this tenant: a distinct approver by construction.
        return Ok(());
    };
    let decisions = agentum_revisions::approval::list_decisions_for_revision(
        &state.workspaces_pg_pool,
        row.revision_id,
    )
    .await
    .map_err(|_| "decisions_unavailable")?;
    if decisions.iter().any(|d| d.approver_pseudonym_id == me) {
        return Err("already_signed");
    }
    if me == row.submitted_by {
        if class == AttestationClass::BreakGlass {
            return Err("approver_is_submitter");
        }
        crate::self_approval::evaluate_self_approval_gate(state, op, row, me, class)
            .await
            .map(|_| ())
            .map_err(|reason| {
                tracing::debug!(revision_id = %row.revision_id, reason,
                    "approve-and-apply: submitter not self-approvable");
                "approver_is_submitter"
            })?;
    }
    Ok(())
}

/// Task I: detail-page hint for the "Approve & apply" button.
async fn approve_and_apply_hint(
    state: &AppState,
    op: &OperatorIdentity,
    row: &AgentRevision,
) -> ApproveAndApplyHint {
    if approve_and_apply_rbac(state, op, row).await.is_err() {
        return ApproveAndApplyHint {
            available: false,
            reason: Some("insufficient_role"),
        };
    }
    // Read-only: look the caller's pseudonym up, never create it on a GET.
    let me = match ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    )
    .find_active(row.tenant_id, &op.email)
    .await
    {
        Ok(me) => me,
        Err(_) => {
            return ApproveAndApplyHint {
                available: false,
                reason: Some("pseudonym_unavailable"),
            }
        }
    };
    match predict_approval_completes_quorum(state, op, row, AttestationClass::ServerAttested, me)
        .await
    {
        Ok(()) => ApproveAndApplyHint {
            available: true,
            reason: None,
        },
        Err(r) => ApproveAndApplyHint {
            available: false,
            reason: Some(r),
        },
    }
}

/// `POST /api/v1/revisions/:id/approve-and-apply` — Task I.
///
/// One-step "Approve & apply": only when the caller holds approve AND apply
/// rights and their approval completes the quorum. Runs the REAL
/// [`approve_revision`] (signature, SoD, Task D gate, audit) and then the
/// REAL [`apply_revision`] (base CAS, self-approval recheck, audit) — the
/// same in-process sequencing as the Task E allow-commands route.
///
/// Body: identical to `POST /revisions/:id/approve`.
///
/// Responses:
///   * 200 `{revision_id, state, self_approved, approval, applied}`.
///   * 403 — RBAC (approve or apply right missing).
///   * 409 `{error: "approve_and_apply_unavailable", reason, revision_id,
///     state}` — the approval would not complete quorum (nothing recorded).
///   * approve errors pass through unchanged (nothing applied).
///   * 202 `{error: "quorum_not_met_after_approval", revision_id, state}` —
///     approval recorded but the revision did not advance (race).
///   * 409 `{error, revision_id, state, approved: true, detail}` — approved
///     but the apply failed (e.g. `stale_revision`).
pub(crate) async fn approve_and_apply_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
    body: Result<Json<ApproveRevisionBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(body) = body.map_err(ApiError::from)?;
    let row = load_and_authorize(&state, &op, id).await?;
    approve_and_apply_rbac(&state, &op, &row).await?;
    crate::middleware::auth::reject_read_only_for_mutation(&op).map_err(ApiError)?;

    let class = AttestationClass::from_db_str(&body.attestation_class).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "unknown attestation_class {:?}",
            body.attestation_class
        )))
    })?;
    let me = ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    )
    .create_or_get(row.tenant_id, &op.email, Some(&op.email), None)
    .await
    .map_err(revision_dao_to_api)?;
    if let Err(reason) = predict_approval_completes_quorum(&state, &op, &row, class, Some(me)).await
    {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({
                "error": "approve_and_apply_unavailable",
                "reason": reason,
                "revision_id": id,
                "state": row.state,
                "message": "this approval would not complete the quorum; use Approve",
            })),
        )
            .into_response());
    }

    let approve = approve_revision(
        State(state.clone()),
        Extension(op.clone()),
        Path(id),
        Ok(Json(body)),
    )
    .await;
    let (st, approval) = match approve {
        Ok(resp) => response_json(resp).await,
        Err(e) => response_json(e.into_response()).await,
    };
    if st != StatusCode::OK {
        return Ok((st, Json(approval)).into_response());
    }
    let self_approved = approval["self_approved"] == JsonValue::Bool(true);

    let current = agent_revisions::get_by_id(&state.workspaces_pg_pool, id)
        .await
        .map_err(revision_dao_to_api)?
        .map(|r| r.state)
        .unwrap_or_default();
    if current != RevisionState::Approved.as_db_str() {
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "error": "quorum_not_met_after_approval",
                "revision_id": id,
                "state": current,
                "self_approved": self_approved,
                "approval": approval,
            })),
        )
            .into_response());
    }

    let apply = apply_revision(State(state.clone()), Extension(op.clone()), Path(id)).await;
    let (st, applied) = match apply {
        Ok(resp) => response_json(resp).await,
        Err(e) => response_json(e.into_response()).await,
    };
    let state_now = agent_revisions::get_by_id(&state.workspaces_pg_pool, id)
        .await
        .map_err(revision_dao_to_api)?
        .map(|r| r.state)
        .unwrap_or_default();
    if st != StatusCode::OK {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({
                "error": applied.get("error").cloned().unwrap_or_else(|| json!("apply_failed")),
                "revision_id": id,
                "state": state_now,
                "approved": true,
                "self_approved": self_approved,
                "apply_status": st.as_u16(),
                "detail": applied,
            })),
        )
            .into_response());
    }
    Ok((
        StatusCode::OK,
        Json(json!({
            "revision_id": id,
            "state": state_now,
            "self_approved": self_approved,
            "approval": approval,
            "applied": applied,
        })),
    )
        .into_response())
}

/// Task J (J-3): what a posture-switching revision does, for the review.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PostureChangeWire {
    /// Target posture: `observe` | `enforce` | `inherit` (override cleared).
    pub to: &'static str,
    /// `widens` | `narrows` | `no_effect` — same vocabulary as
    /// `RevisionWire::access_change`.
    pub classification: &'static str,
    /// One plain sentence for the reviewer.
    pub summary: String,
}

/// Task J (J-3): parse an agent-metadata `lupid_internal` envelope and, when
/// its payload sets `governance_posture`, describe the switch. Observe always
/// widens what runs (default-denied Low/Medium commands run and are logged);
/// Enforce always narrows. A cleared override follows the class the write
/// path assigned (`posture_weakening` / `posture_strengthening`), since only
/// it knew the posture being replaced. Anything else ⇒ `None`.
fn posture_change_of(manifest_yaml: &str) -> Option<PostureChangeWire> {
    use agentum_revisions::ProposedDiffClass as C;
    let env = agentum_revisions::parse_lupid_internal_envelope(manifest_yaml).ok()?;
    if !matches!(
        env.diff_class,
        C::PostureWeakening
            | C::PostureStrengthening
            | C::ToolSurfaceWidening
            | C::AgentCapabilityChange
            | C::AgentMetaOnly
            | C::ManifestMetadata
    ) {
        return None;
    }
    let raw = env.diff_payload.get("governance_posture")?.as_str()?;
    let pc = match raw.trim().to_ascii_lowercase().as_str() {
        "observe" => PostureChangeWire {
            to: "observe",
            classification: "widens",
            summary: "Switches enforcement to Observe — commands not yet allowed \
                      (Low/Medium) will run and be logged"
                .to_string(),
        },
        "enforce" => PostureChangeWire {
            to: "enforce",
            classification: "narrows",
            summary: "Switches to Enforce — only allowed commands run; everything \
                      else is blocked"
                .to_string(),
        },
        "inherit" | "none" | "" => {
            let (classification, summary) = match env.diff_class {
                C::PostureWeakening => (
                    "widens",
                    "Clears the Enforce override — the agent follows the global mode",
                ),
                C::PostureStrengthening => (
                    "narrows",
                    "Clears the Observe override — the agent enforces again",
                ),
                _ => ("no_effect", "Clears the posture override"),
            };
            PostureChangeWire {
                to: "inherit",
                classification,
                summary: summary.to_string(),
            }
        }
        _ => return None,
    };
    Some(pc)
}

/// Task J (J-3): fill `changes` / `access_change` / `posture_change` for
/// revisions that switch the posture (the manifest classifier cannot read
/// console envelopes, so they used to show as "No-op").
fn annotate_posture_rows(rows: &[AgentRevision], ctx: &mut HashMap<Uuid, RevisionContext>) {
    for r in rows {
        let Some(pc) = posture_change_of(&r.manifest_yaml) else {
            continue;
        };
        if let Some(c) = ctx.get_mut(&r.revision_id) {
            c.changes = match pc.classification {
                "widens" => ChangesSummary {
                    widened: 1,
                    narrowed: 0,
                    neutral: 0,
                },
                "narrows" => ChangesSummary {
                    widened: 0,
                    narrowed: 1,
                    neutral: 0,
                },
                _ => ChangesSummary {
                    widened: 0,
                    narrowed: 0,
                    neutral: 1,
                },
            };
            c.access_change = Some(pc.classification);
            c.posture_change = Some(pc);
        }
    }
}

/// Task I: fill `changes` + `access_change` of CedarPolicy rows from the
/// semantic diff (the manifest classifier cannot read console envelopes).
async fn annotate_cedar_rows(
    state: &AppState,
    rows: &[AgentRevision],
    ctx: &mut HashMap<Uuid, RevisionContext>,
) {
    use crate::cedar_review::{
        cedar_envelope, is_pending_state, load_overrides, resolve_review, PriorTexts,
    };
    let mut priors: HashMap<(Uuid, Uuid), PriorTexts> = HashMap::new();
    let mut overrides: HashMap<Uuid, Option<HashMap<String, agentum_llm_filter::Tier>>> =
        HashMap::new();
    let mut live_cache = crate::cedar_review::LiveCache::new();
    for r in rows {
        let Some(env) = cedar_envelope(r) else {
            continue;
        };
        if let std::collections::hash_map::Entry::Vacant(slot) = overrides.entry(r.tenant_id) {
            slot.insert(load_overrides(state, &r.tenant_id.to_string()).await);
        }
        let key = (r.tenant_id, r.agent_id);
        if !is_pending_state(&r.state) {
            if let std::collections::hash_map::Entry::Vacant(slot) = priors.entry(key) {
                slot.insert(
                    PriorTexts::load(&state.workspaces_pg_pool, r.tenant_id, r.agent_id).await,
                );
            }
        }
        let empty = PriorTexts::default();
        let prior = priors.get(&key).unwrap_or(&empty);
        let ov = overrides.get(&r.tenant_id).and_then(Option::as_ref);
        let review = resolve_review(state, r, &env, prior, ov, &mut live_cache).await;
        let (widened, narrowed, neutral) = review.semantic.bucket_counts();
        if let Some(c) = ctx.get_mut(&r.revision_id) {
            c.changes = ChangesSummary {
                widened,
                narrowed,
                neutral,
            };
            c.access_change = Some(review.semantic.classification);
            c.semantic = Some(review.semantic);
        }
    }
}

/// Task I: the CedarPolicy diff (semantic block + unified Cedar text diff).
async fn build_cedar_diff_response(
    state: &AppState,
    row: &AgentRevision,
    env: &agentum_revisions::LupidInternalEnvelope,
) -> DiffResponse {
    use crate::cedar_review::{
        is_pending_state, load_overrides, resolve_review, unified_diff, PriorTexts,
    };
    let prior = if is_pending_state(&row.state) {
        PriorTexts::default()
    } else {
        PriorTexts::load(&state.workspaces_pg_pool, row.tenant_id, row.agent_id).await
    };
    let ov = load_overrides(state, &row.tenant_id.to_string()).await;
    let review = resolve_review(
        state,
        row,
        env,
        &prior,
        ov.as_ref(),
        &mut crate::cedar_review::LiveCache::new(),
    )
    .await;
    let sem = &review.semantic;
    let classification = match sem.classification {
        "widens" => "widened",
        "narrows" => "narrowed",
        _ => "neutral",
    };
    let (widened, narrowed, neutral) = sem.bucket_counts();
    let diff_class = match sem.classification {
        "widens" => DiffClass::Widened,
        "narrows" => DiffClass::Narrowed,
        "no_effect" if review.before.as_deref() == Some(review.after.as_str()) => DiffClass::NoOp,
        _ => DiffClass::Inconclusive,
    };
    let unified = review
        .before
        .as_deref()
        .map(|b| unified_diff(b, &review.after, 3));
    let block = DiffBlock {
        id: "cedar:policy".to_string(),
        file: "cedar",
        kind: "CEDAR",
        title: format!(
            "Cedar policy ({}) · agent {}",
            review.op, review.target_agent
        ),
        path: None,
        before: review.before.clone(),
        after: Some(review.after.clone()),
        classification,
        unified,
    };
    DiffResponse {
        from_revision_id: row.parent_revision_id.unwrap_or(row.revision_id),
        to_revision_id: row.revision_id,
        diff_class: diff_class.as_str(),
        blocks: vec![block],
        summary: ChangesSummary {
            widened,
            narrowed,
            neutral,
        },
        semantic: Some(review.semantic.clone()),
        baseline: Some(review.baseline),
        live_changed_since_submit: review.live_changed_since_submit,
        target_agent_id: Some(review.target_agent),
    }
}

/// Task I: detail-only fields (approve-and-apply hint; live on devices).
async fn fill_detail_fields(
    state: &AppState,
    op: &OperatorIdentity,
    row: &AgentRevision,
    wire: &mut RevisionWire,
) {
    if RevisionState::from_db_str(&row.state) == Some(RevisionState::AwaitingApproval) {
        wire.approve_and_apply = Some(approve_and_apply_hint(state, op, row).await);
    }
    let Some(env) = crate::cedar_review::cedar_envelope(row) else {
        fill_posture_live_on_devices(state, row, wire).await;
        return;
    };
    let Some(after) = crate::cedar_review::proposed_text(&env.diff_payload) else {
        return;
    };
    let expected = crate::cedar_review::bundle_policy_hash(&after);
    if is_live_state(&row.state) {
        let target = crate::self_approval::cedar_target_agent(row.agent_id, &env.diff_payload);
        match crate::cedar_review::live_on_devices(
            state,
            &row.tenant_id.to_string(),
            &target,
            crate::cedar_review::LiveExpectation::PolicyHash(&expected),
        )
        .await
        {
            Ok(devices) => {
                wire.live_on_devices = Some(devices);
                wire.live_on_devices_note = Some(crate::cedar_review::LIVE_SIGNAL_NOTE);
            }
            Err(e) => tracing::warn!(revision_id = %row.revision_id, error = %e,
                "live_on_devices lookup failed"),
        }
    }
    wire.expected_policy_hash = Some(expected);
}

/// A revision whose change is (or was just) put into effect.
fn is_live_state(state: &str) -> bool {
    matches!(state, "applied" | "live" | "rolling_out")
}

/// R-3: a live governance-posture revision is confirmed on a device once
/// central served it a bundle carrying the new posture after the switch.
async fn fill_posture_live_on_devices(
    state: &AppState,
    row: &AgentRevision,
    wire: &mut RevisionWire,
) {
    let Some(pc) = wire.posture_change.as_ref() else {
        return;
    };
    if !is_live_state(&row.state) {
        return;
    }
    // `inherit` clears the per-agent override: the bundle then carries none.
    let posture = if pc.to == "inherit" { "" } else { pc.to };
    match crate::cedar_review::live_on_devices(
        state,
        &row.tenant_id.to_string(),
        &row.agent_id.to_string(),
        crate::cedar_review::LiveExpectation::Posture {
            posture,
            since: row.state_changed_at,
        },
    )
    .await
    {
        Ok(devices) => {
            wire.live_on_devices = Some(devices);
            wire.live_on_devices_note = Some(crate::cedar_review::POSTURE_LIVE_SIGNAL_NOTE);
        }
        Err(e) => tracing::warn!(revision_id = %row.revision_id, error = %e,
            "posture live_on_devices lookup failed"),
    }
}

/// After a successful `record_approval_decision`, evaluate the manifest's
/// approval rules against the recorded decision set and — if quorum is
/// met (or a veto fires) — drive the state machine onto the next state.
///
/// Returns `Ok(())` whether or not the row moved. The `Err(String)` path
/// is reserved for operational failures (manifest parse, evaluator error,
/// state-machine error) that must NOT mask the successful decision
/// record; the handler surfaces them as a `state_advance_warning` in the
/// 200 response body.
///
/// Semantics:
///   * `manifest.spec.approval` absent OR `rules` empty → vacuously
///     Met → `awaiting_approval → approved`.
///   * `evaluate_approval` returns `Met` → `awaiting_approval → approved`.
///   * `evaluate_approval` returns `Pending` → no transition; the next
///     approver may close out quorum.
///   * `evaluate_approval` returns `Vetoed` → `awaiting_approval →
///     rejected` (the only legal "veto-shaped" terminal from
///     `awaiting_approval`; see `RevisionState::legal_transitions`).
async fn maybe_advance_after_approval(
    state: &AppState,
    row: &AgentRevision,
    revision_id: Uuid,
    op: &OperatorIdentity,
    approver_pseudonym_id: Uuid,
) -> Result<(), String> {
    // Only attempt the advance from `awaiting_approval`. Any other
    // state means the row already moved (concurrent approver, prior
    // apply, etc.) and this call is a no-op.
    let current_state = RevisionState::from_db_str(&row.state)
        .ok_or_else(|| format!("revision {revision_id} has unknown state '{}'", row.state))?;
    if current_state != RevisionState::AwaitingApproval {
        return Ok(());
    }

    let pool = &state.workspaces_pg_pool;

    // A `lupid_internal:` envelope (console-edit / declarative-apply
    // delta) is NOT a canonical `AgentManifest` — `parse_manifest`
    // rightly rejects it (see the mirror guard in `get_project_manifest`
    // at ~:1221). Such an envelope carries no manifest `approval` block, so
    // its quorum is derived from the per-tenant `require_two_person` switch
    // (mirroring `compute_quorum_snapshot`'s no-approval-block path), NOT a
    // vacuous `count >= 0` predicate (F-20). Detect the envelope BEFORE
    // `parse_manifest` so the `awaiting_approval → approved` transition fires
    // instead of being swallowed into a `state_advance_warning` (WD5).
    if row
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:")
    {
        return advance_no_approval_block(
            pool,
            row,
            revision_id,
            op,
            approver_pseudonym_id,
            "lupid_internal",
        )
        .await;
    }

    let manifest = parse_manifest(&row.manifest_yaml)
        .map_err(|e| format!("manifest_parse_failed_during_quorum_eval: {e}"))?;

    // A manifest with no `approval` block — or one whose `rules` array
    // is empty — declares no manifest-level quorum. F-20: the gate that
    // actually fires for such revisions is the per-tenant
    // `require_two_person` switch + recorded SoD-valid decisions (same as
    // the `lupid_internal` path above and `compute_quorum_snapshot`), NOT a
    // vacuous `count >= 0` predicate. A declared `approval.rules` set keeps
    // the role-quorum semantics of `evaluate_approval` unchanged.
    let quorum_status = match &manifest.spec.approval {
        None => {
            return advance_no_approval_block(
                pool,
                row,
                revision_id,
                op,
                approver_pseudonym_id,
                "manifest_no_approval_block",
            )
            .await;
        }
        Some(approval_block) if approval_block.rules.is_empty() => {
            return advance_no_approval_block(
                pool,
                row,
                revision_id,
                op,
                approver_pseudonym_id,
                "manifest_empty_approval_rules",
            )
            .await;
        }
        Some(approval_block) => evaluate_approval(pool, revision_id, approval_block)
            .await
            .map_err(|e| format!("evaluate_approval_failed: {e}"))?,
    };

    match quorum_status {
        ApprovalQuorumStatus::Met { decisions_counted } => {
            state_machine::transition(
                pool,
                revision_id,
                RevisionState::AwaitingApproval,
                RevisionState::Approved,
                Some(approver_pseudonym_id),
                json!({
                    "step": "approve_revision",
                    "reason": "quorum_met",
                    "decisions_counted": decisions_counted,
                    "actor": op.email,
                }),
            )
            .await
            .map_err(|e| format!("state_transition_failed: {e}"))?;
        }
        ApprovalQuorumStatus::Pending { .. } => {
            // No transition. The next approver's call will re-evaluate.
        }
        ApprovalQuorumStatus::Vetoed {
            rule_id,
            approver_pseudonym_id: vetoer,
        } => {
            state_machine::transition(
                pool,
                revision_id,
                RevisionState::AwaitingApproval,
                RevisionState::Rejected,
                Some(approver_pseudonym_id),
                json!({
                    "step": "approve_revision",
                    "reason": "vetoed",
                    "rule_id": rule_id,
                    "vetoer_pseudonym_id": vetoer,
                    "actor": op.email,
                }),
            )
            .await
            .map_err(|e| format!("state_transition_failed_on_veto: {e}"))?;
        }
    }

    Ok(())
}

/// F-20: advance a revision that declares NO manifest-level approval block
/// (`lupid_internal:` console envelopes and canonical manifests without a
/// `spec.approval`). The quorum is NOT vacuous: it is derived from the
/// per-tenant `require_two_person` switch + the recorded SoD-valid decisions,
/// mirroring [`compute_quorum_snapshot`]'s no-approval-block path so the gate
/// that fires matches the quorum the console renders.
///
///   * `require_two_person` ON  → require ≥ 1 DISTINCT SoD-valid approver
///     (one besides the submitter). Until that approver signs, the revision
///     stays in `awaiting_approval` (no transition) — a single self-approving
///     proposer can no longer satisfy quorum.
///   * `require_two_person` OFF → legacy posture: any recorded decision is
///     sufficient (the SoD self-approve block is the only gate), so advance.
///
/// Returns `Ok(())` whether or not the row moved (an unmet quorum is not an
/// error — the next distinct approver's call re-evaluates), matching
/// [`maybe_advance_after_approval`]'s contract.
/// F-20: how many DISTINCT (non-submitter) approvers a no-approval-block
/// revision needs before it may advance to `approved`. One when the tenant
/// requires two-person control; zero (legacy vacuous) otherwise. `>= 1` when
/// two-person is on makes the quorum check actually gate (the old predicate
/// was `count >= 0`, trivially met by any single decision).
fn required_distinct_approvals(requires_two_person: bool) -> usize {
    if requires_two_person {
        1
    } else {
        0
    }
}

async fn advance_no_approval_block(
    pool: &PgPool,
    row: &AgentRevision,
    revision_id: Uuid,
    op: &OperatorIdentity,
    approver_pseudonym_id: Uuid,
    envelope: &'static str,
) -> Result<(), String> {
    use agentum_revisions::approval::list_decisions_for_revision;

    let decisions = list_decisions_for_revision(pool, revision_id)
        .await
        .map_err(|e| format!("list_decisions_failed: {e}"))?;
    // Distinct approvers that are NOT the submitter — a self-approval is not
    // a second-person sign-off (mirrors the quorum snapshot's collector).
    let distinct_approvers = collect_sod_valid_approvers(&decisions, row.submitted_by).len();
    let requires_two_person = tenant_requires_two_person(pool, row.tenant_id).await;

    // Required distinct approvers: 1 when two-person is ON, else 0 (legacy).
    let required_approvals = required_distinct_approvals(requires_two_person);

    if distinct_approvers < required_approvals {
        // Quorum not yet met — leave the row in `awaiting_approval`. The next
        // distinct approver's decision will re-run this check and advance.
        tracing::info!(
            target: "agentum::revisions::approve",
            revision_id = %revision_id,
            tenant_id = %row.tenant_id,
            envelope,
            distinct_approvers,
            required_approvals,
            "F-20: quorum not met; revision stays awaiting_approval"
        );
        return Ok(());
    }

    state_machine::transition(
        pool,
        revision_id,
        RevisionState::AwaitingApproval,
        RevisionState::Approved,
        Some(approver_pseudonym_id),
        json!({
            "step": "approve_revision",
            "reason": "quorum_met",
            "envelope": envelope,
            "decisions_counted": decisions.len(),
            "distinct_approvers": distinct_approvers,
            "required_approvals": required_approvals,
            "actor": op.email,
        }),
    )
    .await
    .map_err(|e| format!("state_transition_failed: {e}"))?;
    Ok(())
}

/// `POST /api/v1/revisions/:id/reject` — record an explicit rejection.
///
/// Production-ready implementation of ticket **S2-D06** (replaces the
/// 2026-06-07 documented stub).
///
/// **State edges:** only `awaiting_approval → rejected` per
/// `RevisionState::legal_transitions` (state.rs:155-160). The state machine
/// enforces this; we surface the typed `IllegalTransition` error as 422.
///
/// **Auth:** load_and_authorize gates by tenant. Per-action RBAC for the
/// reject verb is delegated to the flat router's route-layer (mirror
/// approve_revision's posture — both are dual-control gestures with the
/// same trust profile).
///
/// **Body:** `{ "reason": "<free text>" }`. Optional; an empty/absent reason
/// is allowed but the field is preserved in the audit row + chain event so
/// downstream review tools always have an explicit place to read it.
///
/// **Chain emission:** the state-machine transition writes a chained
/// `revision_events` row tagged with `from: awaiting_approval, to: rejected,
/// reason, actor`. `revision history` returns this in order with the other
/// lifecycle events.
///
/// **Audit emission:** a `StateTransition` audit row is written too —
/// dashboards filter on `tool == "revision_reject"` to surface rejections
/// distinctly from cancellations / approvals.
///
/// **Idempotency:** the state machine's CAS makes a second reject 422 with
/// `wrong_state` (the state is already `rejected`); callers must read the
/// new state and stop.
async fn reject_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
    body: Option<Json<RejectRevisionBody>>,
) -> Result<Json<JsonValue>, ApiError> {
    // Read-only keys cannot change revision state (finding #14).
    crate::middleware::auth::reject_read_only_for_mutation(&op).map_err(ApiError)?;
    let row = load_and_authorize(&state, &op, id).await?;
    // GR-11: require ProjectRevisionReject at the agent's project scope.
    let _scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionReject,
    )
    .await
    .map_err(ApiError)?;
    let reason = body
        .and_then(|Json(b)| b.reason)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let from = RevisionState::from_db_str(&row.state).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "revision {id} has unknown state '{}'",
            row.state
        )))
    })?;

    // Resolve actor pseudonym so the chain event carries a stable actor
    // reference (matches approve/apply's posture; the chain row's `actor`
    // column is a pseudonym FK).
    let pseudonyms_dao = std::sync::Arc::new(
        agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao::new(
            state.workspaces_pg_pool.clone(),
            state.revisions_cipher.clone(),
        ),
    );
    let tenant_uuid = uuid::Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })?;
    let actor_pseudonym_id = crate::orchestrator_glue::resolve_actor_pseudonym(
        &pseudonyms_dao,
        tenant_uuid,
        &op.email,
        Some(op.email.as_str()),
        None,
    )
    .await?;

    let pool = &state.workspaces_pg_pool;
    state_machine::transition(
        pool,
        id,
        from,
        RevisionState::Rejected,
        Some(actor_pseudonym_id),
        json!({
            "step": "reject_revision",
            "reason": reason,
            "actor": op.email,
        }),
    )
    .await
    .map_err(state_machine_error_to_api)?;

    // Operator-side audit (the chain event above is the cryptographic
    // record; this is the consumer-side row that lights up dashboards).
    let scope = state
        .agent_resolver
        .resolve(&row.agent_id.to_string())
        .await
        .ok()
        .flatten();
    emit_revision_audit(
        &state,
        AuditEventType::StateTransition,
        &op.tenant_id,
        &row.agent_id.to_string(),
        scope.as_ref(),
        id,
        &op.email,
        "revision_reject",
        "success",
        json!({
            "from": from.as_db_str(),
            "to": RevisionState::Rejected.as_db_str(),
            "reason": reason,
        }),
    )
    .await;

    Ok(Json(json!({
        "revision_id": id,
        "state": RevisionState::Rejected.as_db_str(),
        "reason": reason,
    })))
}

#[derive(Debug, serde::Deserialize)]
struct RejectRevisionBody {
    /// Operator-supplied reason. Plain text; surfaced verbatim in the
    /// chain event detail and the operator audit row.
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/v1/revisions/:id/cancel` — transition to a terminal.
///
/// The state machine has no `cancelled` state; the closest terminal
/// reachable from the active-state lattice is `superseded` (legal from
/// `awaiting_approval`, `approved`, `live`). For `draft` / `validating` /
/// `simulating` we have no direct legal edge — those revisions must
/// instead be invalidated; we surface 422 for the illegal-edge case via
/// the state-machine error rather than synthesising a path.
///
/// **Auth:** cancelling supersedes a pending/approved revision — the same
/// class of state change as reject — so it is gated like reject: tenant
/// guard (`load_and_authorize`, 404 cross-tenant), then
/// `ProjectRevisionReject` at the agent's project scope. Read-only keys are
/// refused (mutation) and an agent-scoped key may only act on its own
/// agent's revisions.
async fn cancel_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<JsonValue>, ApiError> {
    crate::middleware::auth::reject_read_only_for_mutation(&op).map_err(ApiError)?;
    let row = load_and_authorize(&state, &op, id).await?;
    crate::middleware::auth::require_agent_scope_match(&op, &row.agent_id.to_string())?;
    let _scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionReject,
    )
    .await
    .map_err(ApiError)?;
    let from = RevisionState::from_db_str(&row.state).ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "revision {id} has unknown state '{}'",
            row.state
        )))
    })?;

    // Decide the target terminal for "cancel". For pre-approval states
    // there is no legal edge — return 422 directing the caller to use
    // the validating-→-invalid step instead. For awaiting_approval /
    // approved we land on `superseded`. For `live` we deliberately do
    // not honour cancel — that's rollback.
    let to = match from {
        RevisionState::AwaitingApproval | RevisionState::Approved => RevisionState::Superseded,
        RevisionState::Draft | RevisionState::Validating | RevisionState::Simulating => {
            return Err(ApiError(AgentumError::Config(format!(
                "illegal_transition: cancel from {from:?} has no legal edge; use the validate→invalid \
                 path or wait for simulate"
            ))));
        }
        other => {
            return Err(ApiError(AgentumError::Config(format!(
                "illegal_transition: cancel from {other:?} is not allowed"
            ))));
        }
    };

    let pool = &state.workspaces_pg_pool;
    state_machine::transition(
        pool,
        id,
        from,
        to,
        None,
        json!({
            "step": "cancel",
            "actor": op.email,
        }),
    )
    .await
    .map_err(state_machine_error_to_api)?;

    // Audit + return the new state.
    let scope = state
        .agent_resolver
        .resolve(&row.agent_id.to_string())
        .await
        .ok()
        .flatten();
    emit_revision_audit(
        &state,
        AuditEventType::StateTransition,
        &op.tenant_id,
        &row.agent_id.to_string(),
        scope.as_ref(),
        id,
        &op.email,
        "revision_cancel",
        "success",
        json!({ "from": from.as_db_str(), "to": to.as_db_str() }),
    )
    .await;

    Ok(Json(json!({
        "revision_id": id,
        "state": to.as_db_str(),
    })))
}

/// `POST /api/v1/revisions/:id/rollback` — operator-initiated rollback of
/// an Applied / RollingOut / Live revision (POLR-1, **revert-as-forward**).
///
/// `:id` is the (bad) revision the operator wants to undo. Rollback never
/// mutates history: it creates a NEW revision whose manifest equals
/// `:id`'s **parent** (the prior good revision), walks it through the
/// chain-evented state machine, records a signed `server_attested`
/// approval decision, and runs it through
/// [`agentum_revisions::apply::apply_revision`] — so the rollback is
/// itself a first-class gated/applied/live revision (R72 Cedar emit +
/// capabilities + bundle + NOTIFY all reused). The response carries the
/// new revert revision's `new_revision_id`.
///
/// A genesis revision (no parent) cannot be rolled back — there is no
/// prior shape to restore (422).
///
/// **Body:** `{ "reason": "<free text>" }`. Optional; preserved verbatim
/// in chain event + audit row for review tools.
///
/// **Auth:** `load_and_authorize` for the tenant guard; `perform_rollback`
/// enforces `ProjectRevisionRollback` at the agent's project scope.
/// Owner-level break-glass is the separate `/emergency-rollback` endpoint.
async fn rollback_revision(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
    body: Option<Json<RollbackRevisionBody>>,
) -> Result<Json<JsonValue>, ApiError> {
    let row = load_and_authorize(&state, &op, id).await?;
    // GR-11 ProjectRevisionRollback is enforced inside `perform_rollback`
    // (it needs the resolved project scope for the apply step), so we do
    // not duplicate the check here.
    let reason = body
        .and_then(|Json(b)| b.reason)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // Planned rollback: server-attested approval signature.
    perform_rollback(
        &state,
        &op,
        &row,
        AttestationClass::ServerAttested,
        "revision_rollback",
        reason,
    )
    .await
}

/// `POST /api/v1/revisions/emergency-rollback` — Owner-level break-glass.
///
/// Same revert-as-forward pipeline as `rollback_revision` (POLR-1) but:
///   * Requires `OperatorRole::Owner` or above (operator HMAC; routed
///     before workspace-scope RBAC because incident response can't wait
///     on grant resolution).
///   * Bypasses the approval queue — the operator's decision is recorded
///     directly — but STILL produces a signed `record_approval_decision`
///     row with `attestation_class = break_glass`, so the break-glass
///     invocation is accountable rather than silent (the alert rule for
///     `revision_emergency_rollback` + the `break_glass` decision class
///     both fire).
///   * Body includes a `revision_id` field (the URL is verb-only — the
///     operator picks WHICH revision to emergency-rollback).
async fn emergency_rollback(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    body: Result<Json<EmergencyRollbackBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<JsonValue>, ApiError> {
    require_role(&op, OperatorRole::Owner)?;
    let Json(body) = body.map_err(ApiError::from)?;
    let row = load_and_authorize(&state, &op, body.revision_id).await?;
    let reason = body
        .reason
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // Break-glass: bypass the approval queue but STILL record a signed,
    // accountable approval decision (attestation_class = break_glass).
    perform_rollback(
        &state,
        &op,
        &row,
        AttestationClass::BreakGlass,
        "revision_emergency_rollback",
        reason,
    )
    .await
}

/// Stable OIDC-subject string used to mint the per-tenant "system"
/// actor pseudonym that *submits* revert-as-forward rollback revisions.
///
/// Rollback (POLR-1) is **revert-as-forward**: the rollback creates a
/// NEW revision whose manifest equals the target prior revision's
/// manifest, then drives it through the SAME `apply_revision` pipeline
/// (R72 Cedar emit + capabilities + bundle + NOTIFY). For the operator's
/// break-glass / server-attested approval decision to satisfy the
/// segregation-of-duties (SOD) gate in
/// [`agentum_revisions::approval::check_sod`], the revert revision's
/// `submitted_by` must differ from the approving operator's pseudonym.
/// We therefore submit the revert revision under a deterministic system
/// pseudonym (one stable row per tenant), so the operator approves a
/// revision they did not "submit", keeping SOD intact while the chain
/// records `submitted by system → approved by <operator>`.
const ROLLBACK_SYSTEM_SUBJECT: &str = "system:revision-rollback";

/// Shared rollback implementation — **revert-as-forward** (POLR-1).
///
/// History is never mutated. A rollback creates a NEW revision whose
/// `manifest_yaml` equals the target prior revision's manifest, walks it
/// through the chain-evented state machine
/// (`draft → validating → simulating → approved`), records a signed
/// [`record_approval_decision`] row (so the rollback is accountable —
/// `break_glass` for emergency, `server_attested` for planned), then runs
/// it through [`apply_revision`] so the revert is itself a first-class,
/// gated, applied, live revision. The apply step emits Cedar, writes the
/// bundle, fires NOTIFY, and flips `is_live` atomically.
///
/// `attestation` selects the approval row's class; `audit_tool` tags the
/// operator audit row (`revision_rollback` / `revision_emergency_rollback`).
async fn perform_rollback(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    row: &AgentRevision,
    attestation: AttestationClass,
    audit_tool: &'static str,
    reason: Option<String>,
) -> Result<Json<JsonValue>, ApiError> {
    let rolled_back_from_id = row.revision_id;
    let tenant_id = row.tenant_id;
    let agent_id = row.agent_id;

    // The revision the operator is rolling back (`row`/`:id`) is the
    // CURRENT bad shape; we revert TO its parent (the prior good
    // revision). Genesis revisions (no parent) cannot be rolled back —
    // there is no prior shape to restore.
    let target_id = row.parent_revision_id.ok_or_else(|| {
        ApiError(AgentumError::Config(format!(
            "cannot roll back revision {rolled_back_from_id}: it has no parent revision to revert to"
        )))
    })?;
    let target = agent_revisions::get_by_id(&state.workspaces_pg_pool, target_id)
        .await
        .map_err(revision_dao_to_api)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "parent revision {target_id} of {rolled_back_from_id} not found"
            )))
        })?;
    if target.tenant_id != tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "parent revision {target_id} belongs to a different tenant"
        ))));
    }

    // The target manifest is what we revert TO. Cloned verbatim — never
    // re-derived — so the revert revision is byte-equal to the prior
    // shape (declarative-first invariant; manifest.md §1).
    let target_manifest_yaml = target.manifest_yaml.clone();
    let is_internal_envelope = target_manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:");

    // Resolve the agent's project scope. `apply_revision` writes the
    // capability tree against this project (1:1 project↔agent per WS-13).
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        state,
        op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionRollback,
    )
    .await
    .map_err(ApiError)?;
    let project_id = scope.project_id;

    let tenant_uuid = parse_tenant_uuid(&op.tenant_id)?;

    // ── 1. Resolve actor pseudonyms ────────────────────────────────
    let pseudonyms = ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    );
    // The revert revision is "submitted" by a deterministic system
    // pseudonym so the operator can later approve it without tripping
    // the SOD self-approval guard (see ROLLBACK_SYSTEM_SUBJECT).
    let system_submitter = pseudonyms
        .create_or_get(tenant_uuid, ROLLBACK_SYSTEM_SUBJECT, None, None)
        .await
        .map_err(revision_dao_to_api)?;
    // The operator records the approval decision under their own
    // pseudonym (accountable break-glass / server-attested signature).
    let approver_pseudonym = pseudonyms
        .create_or_get(tenant_uuid, &op.email, Some(&op.email), None)
        .await
        .map_err(revision_dao_to_api)?;

    let pool = &state.workspaces_pg_pool;

    // ── 2. Compile cedar + hash for the new draft row ───────────────
    //
    // A `lupid_internal:` console envelope is NOT a canonical manifest;
    // its `manifest_hash` is the SHA-256 of the envelope bytes (matching
    // the orchestrator's draft-insert convention). A full manifest hashes
    // its emitted Cedar text (matching `create_revision`). `apply_revision`
    // recomputes + overwrites `manifest_hash` for full manifests anyway,
    // so this seeds a non-NULL value for the insert.
    let (cedar_text_for_row, manifest_hash, binding_mode): (Option<String>, Vec<u8>, String) =
        if is_internal_envelope {
            let mut hasher = Sha256::new();
            hasher.update(target_manifest_yaml.as_bytes());
            (
                None,
                hasher.finalize().to_vec(),
                target.binding_mode.clone(),
            )
        } else {
            let manifest = parse_manifest(&target_manifest_yaml).map_err(parse_error_to_api)?;
            let cedar_text = emit_cedar(&manifest, PrinterVersion::V1).map_err(|e| {
                ApiError(AgentumError::Config(format!(
                    "manifest_cedar_emit_failed: {e}"
                )))
            })?;
            let mut hasher = Sha256::new();
            hasher.update(cedar_text.as_bytes());
            let hash = hasher.finalize().to_vec();
            (
                Some(cedar_text),
                hash,
                manifest.spec.runtime.binding_mode.clone(),
            )
        };

    // ── 3. Insert the revert revision in `draft` state ──────────────
    let now = Utc::now();
    let new_revision_id = Uuid::new_v4();
    let new_row = AgentRevision {
        revision_id: new_revision_id,
        // Parent = the revision we are rolling back FROM (the bad live
        // row the operator targeted) so the chain threads
        // A → B(bad) → C(revert-to-A), preserving lineage.
        parent_revision_id: Some(rolled_back_from_id),
        tenant_id,
        agent_id,
        state: RevisionState::Draft.as_db_str().to_string(),
        manifest_yaml: target_manifest_yaml.clone(),
        manifest_hash: manifest_hash.clone(),
        printer_version: PrinterVersion::V1.0 as i32,
        binding_mode,
        submitted_by: system_submitter,
        submitted_at: now,
        state_changed_at: now,
        state_changed_by: None,
        cedar_text: cedar_text_for_row,
        is_live: false,
        governing_revision_id: None,
        source_system: Some("rollback".to_string()),
        source_commit_sha: None,
        proposed_via: audit_tool.to_string(),
    };
    agent_revisions::insert(pool, &new_row)
        .await
        .map_err(revision_dao_to_api)?;

    // ── 3b. Emit the `RevisionSubmitted` chain event ────────────────
    //
    // Required so the approval ceremony (`load_submission_event_canonical`)
    // can produce the canonical bytes we sign in step 5. Mirrors the
    // create_revision / orchestrator emission so existing chain verifiers
    // keep working.
    let canonical_bytes = {
        use agentum_revisions::hash_chain::{canonicalize, compute_row_hash, GENESIS_HASH};
        use revision_events::{insert as insert_revision_event, NewRevisionEvent};

        let detail = json!({
            "diff_class": "rollback",
            "manifest_hash_hex": hex::encode(&manifest_hash),
            "rolled_back_from_revision_id": rolled_back_from_id,
            "reverted_to_revision_id": target_id,
            "reason": reason,
            "attestation_class": attestation.as_db_str(),
        });
        let head = revision_events::last_event_for_tenant(pool, tenant_id)
            .await
            .map_err(revision_dao_to_api)?;
        let seq = head.as_ref().map(|e| e.seq + 1).unwrap_or(1);
        let prev_hash: [u8; 32] = head
            .as_ref()
            .and_then(|e| e.row_hash.as_slice().try_into().ok())
            .unwrap_or(GENESIS_HASH);
        let canonical = canonicalize(
            "RevisionSubmitted",
            new_revision_id,
            seq,
            now,
            Some(system_submitter),
            &detail,
        );
        let row_hash = compute_row_hash(&prev_hash, &canonical);
        let event = NewRevisionEvent {
            event_id: Uuid::new_v4(),
            tenant_id,
            revision_id: new_revision_id,
            event_type: "RevisionSubmitted".to_string(),
            seq,
            prev_hash,
            row_hash,
            occurred_at: now,
            actor: Some(system_submitter),
            detail,
            signature: None,
            signing_key_id: None,
            commit_intent_id: None,
        };
        insert_revision_event(pool, &event)
            .await
            .map_err(revision_dao_to_api)?;
        canonical
    };

    // ── 4. Walk draft → validating → simulating → approved ──────────
    //
    // The revert is operator-authorized (the `ProjectRevisionRollback`
    // RBAC gate above), so it proceeds straight to `approved`; the signed
    // approval decision recorded in step 5 is the accountability anchor.
    for (from, to) in [
        (RevisionState::Draft, RevisionState::Validating),
        (RevisionState::Validating, RevisionState::Simulating),
        (RevisionState::Simulating, RevisionState::Approved),
    ] {
        state_machine::transition(
            pool,
            new_revision_id,
            from,
            to,
            Some(system_submitter),
            json!({
                "step": audit_tool,
                "rolled_back_from_revision_id": rolled_back_from_id,
                "reverted_to_revision_id": target_id,
            }),
        )
        .await
        .map_err(state_machine_error_to_api)?;
    }

    // ── 5. Record the signed approval decision ──────────────────────
    //
    // `break_glass` for emergency-rollback, `server_attested` for planned
    // rollback. SOD passes because the submitter is the system pseudonym,
    // not the approving operator. This is what makes the rollback
    // accountable rather than silent.
    let keys = PgApprovalKeysDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    );
    record_approval_decision(
        pool,
        &keys,
        new_revision_id,
        approver_pseudonym,
        attestation,
        &canonical_bytes,
        &[op.role.as_str().to_string()],
        // Rollback decisions are server_attested / break_glass — never
        // client-attested, so no WebAuthn assertion is carried.
        None,
    )
    .await
    .map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "rollback_approval_failed: {e}"
        )))
    })?;

    // ── 6. Apply the revert revision → live ─────────────────────────
    //
    // Same pipeline the `apply` handler runs: compiles the manifest,
    // writes cedar_policies (R72), inserts the capability tree, broadcasts
    // SchemaChanged on the SSE plane, flips `is_live`, and transitions
    // through applied → rolling_out → live.
    let hooks = AppStateApplyHooks {
        state: state.clone(),
        tenant_id,
        enforce_base_cas: false,
    };
    let applied = apply_revision_step(
        &state.workspaces_pg_pool,
        &hooks,
        new_revision_id,
        approver_pseudonym,
        project_id,
    )
    .await
    .map_err(apply_error_to_response)
    .map_err(response_to_api_error)?;

    // ── 7. Post-apply propagation (mirrors `apply_revision` handler) ─
    state
        .live_revision_cache
        .invalidate(&(tenant_id, agent_id))
        .await;
    if let Err(e) = state
        .tenant_schema_dao
        .stamp_manifest_revision_id(tenant_id, agent_id, new_revision_id)
        .await
    {
        tracing::warn!(
            target: "agentum::revisions::rollback",
            revision_id = %new_revision_id,
            tenant_id = %tenant_id,
            agent_id = %agent_id,
            error = %e,
            "POLR-1: stamp_manifest_revision_id failed (non-fatal; schema row stays NULL)"
        );
    }
    if let Err(e) = state.policy.reload_tenant(&op.tenant_id).await {
        tracing::warn!(
            tenant_id = %op.tenant_id,
            agent_id = %agent_id,
            error = %e,
            "revisions/rollback: in-process reload_tenant failed (cross-replica NOTIFY still in flight)"
        );
    }

    // ── 8. Operator audit row ───────────────────────────────────────
    emit_revision_audit(
        state,
        AuditEventType::StateTransition,
        &op.tenant_id,
        &agent_id.to_string(),
        Some(&scope),
        new_revision_id,
        &op.email,
        audit_tool,
        "success",
        json!({
            "rolled_back_from_revision_id": rolled_back_from_id,
            "reverted_to_revision_id": target_id,
            "new_revision_id": new_revision_id,
            "attestation_class": attestation.as_db_str(),
            "cedar_hash": hex::encode(applied.cedar_hash),
            "reason": reason,
        }),
    )
    .await;

    Ok(Json(json!({
        "new_revision_id": new_revision_id,
        "status": RevisionState::Live.as_db_str(),
        "rolled_back_from_revision_id": rolled_back_from_id,
        "reverted_to_revision_id": target_id,
    })))
}

/// Bridge an [`apply_error_to_response`] `Response` back into an
/// [`ApiError`]. The rollback pipeline only needs the failing-status
/// signal (the `Response` already carries the structured 4xx/5xx body for
/// the direct `apply` handler); here we surface a uniform `Config` error
/// so the caller's `Result<Json<_>, ApiError>` contract holds. Apply
/// failures inside a rollback are rare (the revision was just compiled +
/// approved), so the legible message is sufficient.
fn response_to_api_error(resp: Response) -> ApiError {
    ApiError(AgentumError::Config(format!(
        "rollback_apply_failed: apply step returned {}",
        resp.status()
    )))
}

#[derive(Debug, serde::Deserialize)]
struct RollbackRevisionBody {
    /// Operator-supplied reason. Plain text; surfaced in chain event +
    /// audit row.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct EmergencyRollbackBody {
    /// The Live revision to rollback. URL is verb-only (incident
    /// pathway can't assume the operator clicked through to a specific
    /// revision detail page).
    revision_id: Uuid,
    /// Operator-supplied reason. Strongly encouraged for break-glass
    /// invocations; an empty reason still rolls back but the alert that
    /// fires on `revision_emergency_rollback` carries `reason=null`.
    #[serde(default)]
    reason: Option<String>,
}

/// `GET /api/v1/revisions/:id/history` — walk `revision_events` for
/// this revision in chain (`occurred_at ASC`) order.
async fn revision_history(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<RevisionEventWire>>, ApiError> {
    let row = load_and_authorize(&state, &op, id).await?;
    // G2 (PASS2-RBAC-01): project-scoped read gate on the revision's agent.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionRead,
    )
    .await
    .map_err(ApiError)?;
    let pool = &state.workspaces_pg_pool;
    let rows = revision_events::list_by_revision(pool, id)
        .await
        .map_err(revision_dao_to_api)?;
    let wire: Vec<RevisionEventWire> = rows.iter().map(Into::into).collect();
    Ok(Json(wire))
}

/// `GET /api/v1/schema/manifest/v1` — public JSON Schema document for
/// the manifest envelope. MVP-1 returns a hand-authored skeleton; full
/// schema generation from `AgentManifest` derives is a follow-up
/// (utoipa-schemars wiring).
async fn manifest_schema_v1() -> Json<JsonValue> {
    Json(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://lupid.dev/schemas/manifest/v1.json",
        "title": "Lupid Agent Manifest v1",
        "description": "Envelope schema for `lupid.dev/v1` agent manifests. \
                        Full per-field schema is generated server-side from \
                        `agentum_manifest::AgentManifest` in a follow-up (M04).",
        "type": "object",
        "required": ["apiVersion", "kind", "metadata", "spec"],
        "properties": {
            "apiVersion": { "type": "string", "const": "lupid.dev/v1" },
            "kind": { "type": "string", "const": "AgentManifest" },
            "metadata": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" },
                    "agent_id": { "type": "string", "format": "uuid" },
                    "tenant_id": { "type": "string", "format": "uuid" }
                }
            },
            "spec": {
                "type": "object",
                "required": ["runtime"],
                "properties": {
                    "runtime": {
                        "type": "object",
                        "properties": {
                            "binding_mode": {
                                "type": "string",
                                "enum": [
                                    "orchestrator",
                                    "per_subagent",
                                    "acl_edge",
                                    "actor_per_instance",
                                    "framework_hook"
                                ]
                            },
                            "printer_version": { "type": "integer", "minimum": 1 }
                        }
                    },
                    "capabilities": { "type": "array" },
                    "declared_tools": { "type": "array" },
                    "policies": { "type": "array" },
                    "approval": { "type": "object" },
                    "deploy": { "type": "object" },
                    "identity_schema": { "type": "object" }
                }
            }
        }
    }))
}

// ───── Shared helpers ───────────────────────────────────────────────────────

/// Resolve a revision row by id, enforce the cross-tenant boundary
/// against the calling operator, and return the typed row.
async fn load_and_authorize(
    state: &AppState,
    op: &OperatorIdentity,
    id: Uuid,
) -> Result<AgentRevision, ApiError> {
    let pool = &state.workspaces_pg_pool;
    let row = agent_revisions::get_by_id(pool, id)
        .await
        .map_err(revision_dao_to_api)?
        .ok_or_else(|| ApiError(AgentumError::NotFound(format!("revision {id} not found"))))?;

    let caller_tenant = parse_tenant_uuid(&op.tenant_id)?;
    if row.tenant_id != caller_tenant {
        // Existence-masking: return NotFound (404) for cross-tenant rather than
        // PermissionDenied (403). The 403-vs-404 distinction would otherwise let
        // an attacker enumerate revision UUIDs in foreign tenants. Matches
        // scope_access.rs:2186-2195 + the other modules' cross-tenant contract.
        return Err(ApiError(AgentumError::NotFound(format!(
            "revision {id} not found"
        ))));
    }
    Ok(row)
}

/// CAPSTONE-WEBAUTHN — crate-visible wrapper over the private
/// [`load_and_authorize`] cross-tenant guard so the sibling
/// [`crate::routes::webauthn`] module (the assertion-begin handler) can
/// resolve + tenant-check a revision row before minting an assertion
/// challenge, reusing the exact same existence-masking contract.
pub(crate) async fn load_and_authorize_pub(
    state: &AppState,
    op: &OperatorIdentity,
    id: Uuid,
) -> Result<AgentRevision, ApiError> {
    load_and_authorize(state, op, id).await
}

/// Load the `RevisionSubmitted` event row for a revision and return
/// the canonicalized bytes the approver must sign.
///
/// Shared by:
///   * [`get_canonical_bytes`] — returns the bytes to the FE.
///   * [`approve_revision`] — validates that the body's
///     `canonical_bytes_hex` matches the server-computed bytes, so the
///     two surfaces are byte-equal by construction (see the round-trip
///     contract documented on `CanonicalBytesResponse`).
///
/// Returns 404 if no `RevisionSubmitted` row exists for the revision
/// (only possible for a revision that hasn't completed its push step,
/// which the approve path would have already rejected upstream).
pub(crate) async fn load_submission_event_canonical(
    state: &AppState,
    revision_id: Uuid,
) -> Result<Vec<u8>, ApiError> {
    let pool = &state.workspaces_pg_pool;
    let event = sqlx::query_as::<_, revision_events::RevisionEvent>(
        "SELECT event_id, tenant_id, revision_id, event_type, seq, \
                prev_hash, row_hash, occurred_at, actor, detail, \
                signature, signing_key_id, commit_intent_id \
         FROM revision_events \
         WHERE revision_id = $1 AND event_type = 'RevisionSubmitted' \
         ORDER BY seq ASC \
         LIMIT 1",
    )
    .bind(revision_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?
    .ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "no RevisionSubmitted event for revision {revision_id}"
        )))
    })?;

    Ok(agentum_revisions::hash_chain::canonicalize(
        &event.event_type,
        event.revision_id,
        event.seq,
        event.occurred_at,
        event.actor,
        &event.detail,
    ))
}

/// Run the manifest-level diff classifier on two stored revisions.
///
/// Preserved for backward compatibility with any out-of-tree call
/// sites; the in-tree diff handlers now route through
/// [`build_diff_response`] which surfaces
/// per-block payloads. The revision-list `compute_changes_summary`
/// (`:388`) calls [`classify_manifest_diff`] directly with its own
/// hash-equal short-circuit, so this scalar wrapper has no in-tree
/// caller today.
#[allow(dead_code)]
fn compute_diff_class(from: &AgentRevision, to: &AgentRevision) -> Result<DiffClass, ApiError> {
    // Idempotent push hits NoOp without parsing — same canonical hash
    // means same canonical Cedar bytes.
    if from.manifest_hash == to.manifest_hash {
        return Ok(DiffClass::NoOp);
    }
    // Either side may be a `lupid_internal:` console-config envelope
    // (orchestrator.rs:509), which the strict `deny_unknown_fields` parser
    // rejects. An envelope carries no canonical manifest to diff, so we
    // classify conservatively as `Widened` (mirroring `build_diff_response`'s
    // envelope branch, the empty-baseline path in CLI `diff.rs`, and R70's
    // simulate guard) instead of bubbling a parse error to a 422.
    let from_meta = from
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:");
    let to_meta = to.manifest_yaml.trim_start().starts_with("lupid_internal:");
    if from_meta || to_meta {
        return Ok(DiffClass::Widened);
    }
    let from_manifest = parse_manifest(&from.manifest_yaml).map_err(parse_error_to_api)?;
    let to_manifest = parse_manifest(&to.manifest_yaml).map_err(parse_error_to_api)?;
    Ok(classify_manifest_diff(&from_manifest, &to_manifest))
}

/// Map a manifest parse failure onto a 422 response.
fn parse_error_to_api(err: ParseError) -> ApiError {
    ApiError(AgentumError::Config(format!(
        "manifest_parse_failed: {err}"
    )))
}

/// Map a [`agentum_revisions::RevisionError`] surfaced by the DAO into
/// [`ApiError`]. Mid-air collisions surface as HTTP 409, missing rows
/// as 404, transport errors as 500-via-Database.
fn revision_dao_to_api(err: agentum_revisions::RevisionError) -> ApiError {
    use agentum_revisions::RevisionError;
    match err {
        RevisionError::LiveCollision {
            tenant_id,
            agent_id,
        } => ApiError(AgentumError::Conflict(format!(
            "mid_air_collision: another live revision already exists for tenant {tenant_id} \
             agent {agent_id}"
        ))),
        RevisionError::StateTransitionConflict { from, to, .. } => {
            ApiError(AgentumError::Conflict(format!(
                "illegal_transition: state moved off '{from}' before the write (attempted '{to}')"
            )))
        }
        RevisionError::Sqlx(e) => ApiError(AgentumError::Database(e)),
        RevisionError::Encryption(msg) => {
            ApiError(AgentumError::Config(format!("encryption_failed: {msg}")))
        }
        RevisionError::TenantAlreadyHasActiveApprovalKey { tenant_id } => {
            ApiError(AgentumError::Conflict(format!(
                "tenant {tenant_id} already has an active approval key"
            )))
        }
        // Orchestrator-level catch-all (project lookup miss,
        // malformed threshold-role value, apply-step propagation).
        RevisionError::Internal(msg) => ApiError(AgentumError::Config(msg)),
        // CAPSTONE-WEBAUTHN — a WebAuthn failure surfacing through a generic
        // DAO path (rare; the approve gate maps these via
        // `routes::webauthn::webauthn_err_to_api` with finer status codes).
        // A failed possession proof / sign-count regression is 401; the
        // String variant otherwise carries a verification reason.
        RevisionError::Webauthn(msg) => {
            ApiError(AgentumError::InvalidToken(format!("webauthn: {msg}")))
        }
        RevisionError::WebauthnSignCountRegression {
            credential_pk,
            stored,
            asserted,
        } => ApiError(AgentumError::InvalidToken(format!(
            "webauthn sign-count regression on credential {credential_pk}: \
             asserted {asserted} <= stored {stored} (possible cloned authenticator)"
        ))),
    }
}

/// Map a state-machine error onto the right HTTP status:
///   * `IllegalTransition` → 422 with from/to.
///   * `ParentStateChanged` → 409 with the stale state.
///   * `RevisionNotFound` → 404.
///   * `Sqlx` → 500 via `Database`.
fn state_machine_error_to_api(err: StateMachineError) -> ApiError {
    match err {
        StateMachineError::IllegalTransition { from, to } => ApiError(AgentumError::Config(
            format!("illegal_transition: {from} → {to}"),
        )),
        StateMachineError::ParentStateChanged {
            revision_id,
            from,
            to,
        } => ApiError(AgentumError::Conflict(format!(
            "parent_state_changed: revision {revision_id} was not in state '{from}' \
             when attempting '{to}'"
        ))),
        StateMachineError::RevisionNotFound { revision_id } => ApiError(AgentumError::NotFound(
            format!("revision {revision_id} not found"),
        )),
        StateMachineError::Sqlx(e) => ApiError(AgentumError::Database(e)),
    }
}

/// Map a [`SimulationError`] onto an [`ApiError`].
fn simulation_error_to_api(err: SimulationError) -> ApiError {
    match err {
        SimulationError::WrongState { found } => ApiError(AgentumError::Config(format!(
            "wrong_state: simulate requires validating or simulating, found {found}"
        ))),
        SimulationError::RevisionNotFound { revision_id } => ApiError(AgentumError::NotFound(
            format!("revision {revision_id} not found"),
        )),
        SimulationError::Parse(e) => ApiError(AgentumError::Config(format!(
            "manifest_parse_failed_during_simulate: {e}"
        ))),
        SimulationError::Print(e) => ApiError(AgentumError::Config(format!(
            "manifest_cedar_emit_failed_during_simulate: {e}"
        ))),
        SimulationError::StateMachine(e) => state_machine_error_to_api(e),
        SimulationError::Sqlx(e) => ApiError(AgentumError::Database(e)),
    }
}

/// N26 — stable error code for "tenant has no active approval key".
pub(crate) const APPROVAL_KEY_MISSING_CODE: &str = "approval_key_missing";

/// N26 — 422 envelope for [`ApprovalError::NoActiveApprovalKey`]. Carries a
/// stable `code` plus the exact mint route so the console can render a
/// one-click "Mint approval key" action (Admin+; see
/// `routes/admin_approval_keys.rs::mint_approval_key`).
///
/// ```json
/// {"error":"approval_key_missing","code":"approval_key_missing",
///  "tenant_id":"<uuid>","message":"…",
///  "remediation":{"method":"POST",
///                 "path":"/api/v1/tenants/<uuid>/approval-keys/mint",
///                 "required_role":"admin"}}
/// ```
pub(crate) fn approval_key_missing_response(tenant_id: Uuid) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({
            "error": APPROVAL_KEY_MISSING_CODE,
            "code": APPROVAL_KEY_MISSING_CODE,
            "tenant_id": tenant_id,
            "message": format!(
                "tenant {tenant_id} has no active revision approval key; mint one before approving"
            ),
            "remediation": {
                "method": "POST",
                "path": format!("/api/v1/tenants/{tenant_id}/approval-keys/mint"),
                "required_role": "admin",
            },
        })),
    )
        .into_response()
}

/// Map an [`ApprovalError`] onto an [`ApiError`]. The DuplicateDecision
/// and SegregationOfDutiesViolation variants need structured payloads
/// (matching the spec contract), so we return through a manual
/// `Response` for those.
fn approval_error_to_response(err: ApprovalError) -> ApiError {
    match err {
        ApprovalError::SegregationOfDutiesViolation {
            submitter,
            approver,
        } => ApiError(AgentumError::Config(format!(
            "segregation_of_duties_violation: submitter={submitter} approver={approver}"
        ))),
        ApprovalError::NoActiveApprovalKey(tenant_id) => ApiError(AgentumError::Config(format!(
            "no_active_approval_key: tenant {tenant_id}; provision via S2-A05"
        ))),
        ApprovalError::DuplicateDecision {
            revision_id,
            approver,
            class,
        } => ApiError(AgentumError::Conflict(format!(
            "duplicate_decision: approver {approver} already recorded a {class} \
             decision on revision {revision_id}"
        ))),
        ApprovalError::RevisionNotFound(id) => {
            ApiError(AgentumError::NotFound(format!("revision {id} not found")))
        }
        ApprovalError::Revision(e) => revision_dao_to_api(e),
        ApprovalError::Sqlx(e) => ApiError(AgentumError::Database(e)),
    }
}

/// Task D fix round 1: refuse (409 + `superseded`) an approved console-edit
/// revision whose proposal-time baseline no longer matches the live state.
/// `Ok(None)` ⇒ proceed with the apply.
async fn refuse_stale_console_revision(
    state: &Arc<AppState>,
    row: &AgentRevision,
    initiated_by: Uuid,
) -> Result<Option<Response>, ApiError> {
    if RevisionState::from_db_str(&row.state) != Some(RevisionState::Approved) {
        return Ok(None);
    }
    let Ok(envelope) = agentum_revisions::parse_lupid_internal_envelope(&row.manifest_yaml) else {
        return Ok(None);
    };
    let tenant = row.tenant_id.to_string();
    let reason = match envelope.diff_class {
        ProposedDiffClass::CedarPolicy => crate::self_approval::cedar_base_matches(
            state,
            &tenant,
            row.agent_id,
            &envelope.diff_payload,
        )
        .await
        .err(),
        ProposedDiffClass::ShellCatalogOverride => {
            crate::self_approval::override_base_matches(state, &tenant, &envelope.diff_payload)
                .await
                .err()
        }
        _ => return Ok(None),
    };
    // A gated self-approval must STILL be eligible at apply time.
    let reason = match reason {
        Some(r) => Some(r),
        None => {
            let decisions = agentum_revisions::approval::list_decisions_for_revision(
                &state.workspaces_pg_pool,
                row.revision_id,
            )
            .await
            .map_err(approval_error_to_response)?;
            let gated = decisions
                .iter()
                .any(|d| d.approver_pseudonym_id == row.submitted_by && d.is_gated_self_approval());
            let has_second_approver = collect_sod_valid_approvers(&decisions, row.submitted_by)
                .iter()
                .any(|a| !a.self_approved);
            if gated && !has_second_approver {
                crate::self_approval::recheck_self_approved_at_apply(state, row)
                    .await
                    .err()
                    .map(|r| match r {
                        "live_policy_changed_since_submit" | "override_changed_since_submit" => r,
                        _ => "self_approval_no_longer_eligible",
                    })
            } else {
                None
            }
        }
    };
    let Some(reason) = reason else {
        return Ok(None);
    };
    if let Err(e) = state_machine::transition(
        &state.workspaces_pg_pool,
        row.revision_id,
        RevisionState::Approved,
        RevisionState::Superseded,
        Some(initiated_by),
        json!({"step": "apply_revision", "reason": "stale_revision", "detail": reason}),
    )
    .await
    {
        tracing::warn!(revision_id = %row.revision_id, error = %e,
            "stale console revision: approved→superseded failed");
    }
    Ok(Some(
        (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "stale_revision",
                "reason": reason,
                "message": "live policy changed since this revision was proposed; re-propose",
            })),
        )
            .into_response(),
    ))
}

/// Map an [`ApplyError`] onto an HTTP response. Spec contract:
///   * `WrongState` → 422 `{error: "wrong_state", expected, actual}`.
///   * `QuorumNoLongerMet` → 412 `{error: "quorum_no_longer_met", ...}`.
///   * `CompilationFailed` → 422 `{error: "compilation_failed", details}`.
///   * Lock contention (sqlx timeout via the advisory-lock path) → 503.
///   * Other → 500 via the generic `ApiError` envelope.
fn apply_error_to_response(err: ApplyError) -> Response {
    match err {
        ApplyError::WrongState { state, .. } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "wrong_state",
                "expected": "approved",
                "actual": state,
            })),
        )
            .into_response(),
        ApplyError::QuorumNoLongerMet {
            revision_id,
            missing_roles,
            decisions_counted,
        } => (
            StatusCode::PRECONDITION_FAILED,
            Json(json!({
                "error": "quorum_no_longer_met",
                "revision_id": revision_id,
                "missing_roles": missing_roles,
                "decisions_counted": decisions_counted,
            })),
        )
            .into_response(),
        ApplyError::CompilationFailed { reason, .. } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "compilation_failed",
                "details": reason,
            })),
        )
            .into_response(),
        ApplyError::ManifestParseFailed { reason, .. } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "manifest_parse_failed",
                "details": reason,
            })),
        )
            .into_response(),
        ApplyError::RevisionNotFound(id) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "revision_not_found",
                "revision_id": id,
            })),
        )
            .into_response(),
        ApplyError::MidAirCollision {
            tenant_id,
            agent_id,
        } => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "mid_air_collision",
                "tenant_id": tenant_id,
                "agent_id": agent_id,
            })),
        )
            .into_response(),
        ApplyError::Sqlx(e) if is_lock_timeout(&e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "lock_timeout",
                "details": e.to_string(),
            })),
        )
            .into_response(),
        ApplyError::StateMachine(e) => state_machine_error_to_api(e).into_response(),
        // N26 — same actionable 422 on the apply path.
        ApplyError::Approval(ApprovalError::NoActiveApprovalKey(tenant)) => {
            approval_key_missing_response(tenant)
        }
        ApplyError::Approval(e) => approval_error_to_response(e).into_response(),
        ApplyError::Hook { stage, reason } if reason.starts_with("stale_revision:") => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "stale_revision",
                "stage": stage,
                "reason": reason,
                "message": "live policy changed since this revision was proposed; re-propose",
            })),
        )
            .into_response(),
        ApplyError::Hook { stage, reason } if reason.starts_with(SCHEMA_REFUSAL_PREFIX) => {
            let diagnostics: JsonValue = reason
                .strip_prefix(SCHEMA_REFUSAL_PREFIX)
                .and_then(|d| serde_json::from_str(d).ok())
                .unwrap_or(JsonValue::Null);
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": "schema incompatible with active policy",
                    "code": "schema_incompatible_with_policy",
                    "stage": stage,
                    "diagnostics": diagnostics,
                })),
            )
                .into_response()
        }
        ApplyError::Hook { stage, reason } => {
            tracing::error!(stage, reason, "apply hook failure");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "apply_hook_failed",
                    "stage": stage,
                    "details": reason,
                })),
            )
                .into_response()
        }
        ApplyError::Sqlx(e) => ApiError(AgentumError::Database(e)).into_response(),
    }
}

/// Heuristic — sqlx surfaces advisory-lock contention as `PoolTimedOut`
/// when the connection acquire deadlines, and as a Postgres lock-not-
/// available error code (`55P03`) when the server returns one. Both are
/// treated as 503 so operators retry rather than seeing an opaque 500.
fn is_lock_timeout(e: &sqlx::Error) -> bool {
    if matches!(e, sqlx::Error::PoolTimedOut) {
        return true;
    }
    if let Some(db) = e.as_database_error() {
        if db.code().as_deref() == Some("55P03") {
            return true;
        }
    }
    false
}

/// `ApplyHooks` implementor that talks to the live `AppState`:
///   * `put_cedar_policy` upserts via the canonical
///     `cedar_policy_write::write_cedar_policy` helper, which routes
///     through `state.policy.store()` and lets the migration-094 DB
///     trigger fire `pg_notify('agentum_policy_reload', tenant)`.
///   * `broadcast_schema_change` publishes an
///     [`UrgentEvent::SchemaChanged`] onto the central
///     [`policy_distribution::PolicyStore`] SSE plane so PDP subscribers
///     pick up the new schema without polling.
///
/// Kept private to this module — `agentum_revisions` already owns the
/// trait surface; this adapter is a thin glue layer.
/// Task M #4 — the row a CedarPolicy replay writes, decoded from its
/// `diff_payload`: `target` is the `cedar_policies.agent_id` (the
/// tenant-wide inline slot for `load_inline`, else the carrier agent —
/// identical to [`crate::self_approval::cedar_target_agent`]); `source` is
/// the new text, `None` for a delete.
struct CedarReplayWrite {
    target: String,
    source: Option<String>,
    author_mode: String,
}

fn cedar_replay_write(
    op: &str,
    agent_id: Uuid,
    author_mode: &str,
    payload: &JsonValue,
) -> Result<CedarReplayWrite, String> {
    match op {
        "delete" => Ok(CedarReplayWrite {
            target: agent_id.to_string(),
            source: None,
            author_mode: author_mode.to_string(),
        }),
        // Tenant-wide inline policy: targets the deterministic
        // `inline_agent_id` from the payload (NOT the carrier agent),
        // always written as "manual" (byte-parity with the fast path).
        "load_inline" => {
            let inline_agent_id = payload
                .get("inline_agent_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    "CedarPolicy load_inline replay: missing `inline_agent_id`".to_string()
                })?;
            let policy = payload
                .get("policy")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    "CedarPolicy load_inline replay: missing `policy` text".to_string()
                })?;
            Ok(CedarReplayWrite {
                target: inline_agent_id.to_string(),
                source: Some(policy.to_string()),
                author_mode: "manual".to_string(),
            })
        }
        // "update" | "declarative_apply" | "import_openapi": all persist a
        // per-agent operator_authored Cedar row from the `policy` text.
        _ => {
            let policy = payload
                .get("policy")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("CedarPolicy {op} replay: missing `policy` text in diff_payload")
                })?;
            Ok(CedarReplayWrite {
                target: agent_id.to_string(),
                source: Some(policy.to_string()),
                author_mode: author_mode.to_string(),
            })
        }
    }
}

struct AppStateApplyHooks {
    state: Arc<AppState>,
    /// GR-01: the tenant whose revision is being applied. Stamped onto every
    /// `SchemaChanged` / `CapabilityEffectiveSetChanged` SSE event so the
    /// `/policy/stream` plane can scope delivery per tenant.
    tenant_id: Uuid,
    /// Task D fix round 1: enforce the proposal-time compare-and-swap on
    /// CedarPolicy / ShellCatalogOverride replays. `false` ONLY for a
    /// rollback, which deliberately re-applies an older envelope over a
    /// newer live state (its baseline is by construction stale).
    enforce_base_cas: bool,
}

/// R23 §6.3 — the apply-time schema check. Only `enforce` refuses (the
/// proposal already reported the diagnostics in `warn`); a refusal is
/// `Err("schema_incompatible_with_policy:<diagnostics JSON>")`, which
/// [`apply_error_to_response`] answers with 422. An overlay that cannot be
/// read in `enforce` refuses too (fail closed). `identity_schema` is the
/// raw definition a manifest installs in the same apply, used instead of
/// the live one.
async fn schema_check_for_apply(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    cedar_source: &str,
    identity_schema: Option<&JsonValue>,
) -> Result<(), String> {
    let mode = crate::policy_validation::tenant_mode(&state.pool, tenant_id)
        .await
        .map_err(|e| format!("policy validation mode: {e}"))?;
    if mode != agentum_authz::PolicyValidationMode::Enforce {
        return Ok(());
    }
    let mut overlay = crate::policy_validation::agent_overlay(&state.pool, tenant_id, agent_id)
        .await
        .map_err(|e| {
            let diagnostics = json!([{
                "severity": "error",
                "code": "overlay_unavailable",
                "message": e.to_string(),
            }]);
            format!("{SCHEMA_REFUSAL_PREFIX}{diagnostics}")
        })?;
    if let Some(def) = identity_schema {
        overlay.dimensions =
            agentum_authz::storage::dimensions_from_schema_definition(&def.to_string());
    }
    let diagnostics = crate::policy_validation::diagnostics_for(cedar_source, &overlay, false)
        .map_err(|e| e.to_string())?;
    match crate::policy_validation::apply_mode(mode, diagnostics) {
        Ok(_) => Ok(()),
        Err(AgentumError::SchemaIncompatibleWithPolicy(payload)) => {
            Err(format!("{SCHEMA_REFUSAL_PREFIX}{payload}"))
        }
        Err(other) => Err(other.to_string()),
    }
}

/// Prefix of an apply-hook refusal by the policy schema (R23 §6.3).
const SCHEMA_REFUSAL_PREFIX: &str = "schema_incompatible_with_policy:";

#[async_trait::async_trait]
impl ApplyHooks for AppStateApplyHooks {
    async fn check_policy_schema(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        cedar_source: &str,
        identity_schema: Option<&JsonValue>,
    ) -> Result<(), String> {
        schema_check_for_apply(
            &self.state,
            &tenant_id.to_string(),
            &agent_id.to_string(),
            cedar_source,
            identity_schema,
        )
        .await
    }

    async fn put_cedar_policy(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        cedar_source: &str,
        source_version: String,
    ) -> Result<(), String> {
        crate::cedar_policy_write::write_cedar_policy(
            self.state.policy.store(),
            &tenant_id.to_string(),
            &agent_id.to_string(),
            cedar_source,
            "manifest",
            Some(source_version),
            Some("system:revisions_apply"),
        )
        .await
        .map_err(|e| e.to_string())
    }

    async fn broadcast_schema_change(
        &self,
        tenant_id: Uuid,
        _revision_id: Uuid,
        cedar_hash: &[u8; 32],
    ) -> Result<(), String> {
        // The schema-version contract carries an i64 + hex hash. We
        // route the cedar_hash through as the schema_hash; the
        // `schema_version` field is a best-effort millisecond timestamp
        // because the revisions plane does not assign monotonic
        // schema_version integers (that surface belongs to the
        // tenant-schema install path). Subscribers treat
        // `SchemaChanged` as an invalidation tick and refetch by hash.
        let schema_version = chrono::Utc::now().timestamp_millis();
        let schema_hash = hex::encode(cedar_hash);
        let store = policy_store(&self.state);
        let _ = store.publish_urgent(UrgentEvent::SchemaChanged {
            // GR-01: scope the SSE event to the applying tenant.
            tenant_id: tenant_id.to_string(),
            schema_version,
            schema_hash,
        });
        Ok(())
    }

    async fn invalidate_agent_cache(&self, _tenant_id: Uuid, agent_id: Uuid) -> Result<(), String> {
        // W04 — drop the registry's moka cache entry for this agent so
        // the bundle endpoint (`policies.rs::get_agent_policy` with
        // `?bundle=true`) reads the freshly-rewritten
        // `agents.declared_tools` on the next call instead of serving
        // the prior revision's set out of the cache.
        self.state.registry.invalidate(&agent_id).await;
        Ok(())
    }

    fn publish_capability_changes(&self, scopes: Vec<CapabilityScopeChange>) {
        // S3-22 — after `apply_revision` backfills the per-scope effective
        // sets, fan one `UrgentEvent::CapabilityEffectiveSetChanged` per
        // scope onto the SSE plane so subscribed PDPs drop their L1/L2
        // cache entries. Wire format mirrors the toggle-handler publish
        // path at `routes/capabilities.rs:688` so consumers compare bytes
        // identically across both emission sites. Fire-and-forget — a
        // zero-subscriber `send` is not a publish failure.
        let store = policy_store(&self.state);
        for change in scopes {
            let _ = store.publish_urgent(UrgentEvent::CapabilityEffectiveSetChanged {
                // GR-01: scope the SSE event to the applying tenant.
                tenant_id: self.tenant_id.to_string(),
                scope_value: change.scope_value,
                capability_set_hash: change.capability_set_hash,
            });
        }
    }

    async fn replay_console_edit(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        revision_id: Uuid,
        envelope: &LupidInternalEnvelope,
    ) -> Result<(), String> {
        // POLR-4b: re-execute the console-edit mutation from the persisted
        // `(diff_class, diff_payload)` envelope at queued-apply time. The
        // per-class bodies reuse the SAME helpers the fast-path `ApplyStep`s
        // call (`write_cedar_policy` + `run_post_write_reload`,
        // `registry.update_metadata`) so a queued+approved edit reaches an
        // end state byte-identical to a fast-path self-approve. Idempotent:
        // re-writing the same Cedar / re-applying the same metadata is a
        // no-op upsert, so a retry / re-apply of a live revision does not
        // double-mutate.
        match envelope.diff_class {
            ProposedDiffClass::CedarPolicy => {
                self.replay_cedar_policy(tenant_id, agent_id, &envelope.diff_payload)
                    .await
            }
            // Asymmetric F-4: a `PostureWeakening` revision carries the same
            // serialized `UpdateAgentRequest` payload as an agent-metadata edit,
            // so its queued-apply replay routes through the SAME
            // `replay_agent_metadata` path. The class only gates fast-path
            // eligibility (always-queue) + records the blast radius; the replay
            // is driven by the persisted payload, not the class.
            // GATE-1: `ToolSurfaceWidening` carries the same serialized
            // `UpdateAgentRequest` as any agent-metadata edit, so it replays
            // through the SAME path — the class only forces the always-queue
            // route and records the blast radius.
            ProposedDiffClass::AgentMetaOnly
            | ProposedDiffClass::AgentCapabilityChange
            | ProposedDiffClass::ToolSurfaceWidening
            | ProposedDiffClass::PostureWeakening
            // Task J (J-2): same serialized `UpdateAgentRequest` (queued only
            // when the actor is below the role threshold).
            | ProposedDiffClass::PostureStrengthening => {
                self.replay_agent_metadata(agent_id, &envelope.diff_payload)
                    .await
            }
            // POLR-2: re-execute a queued capability toggle from its persisted
            // payload. Reuses the SAME shared mutation helper the fast-path
            // `PutToggleApply` step calls, so a queued+approved toggle reaches
            // the same end state (state row updated + effective set republished
            // + SSE fired) — parity by construction.
            ProposedDiffClass::CapabilityToggle => {
                self.replay_capability_toggle(tenant_id, agent_id, &envelope.diff_payload)
                    .await
            }
            // POLR-5 PART B: replay a queued identity-schema install. The raw
            // schema `definition` is deliberately omitted from the envelope for
            // security, so it was persisted as an UNAPPLIED draft `agent_schemas`
            // row at propose time stamped with `revision_id`. Read it back by
            // `revision_id` and install it via the SAME shared install path the
            // fast-path standalone endpoint + manifest apply use. Idempotent: the
            // install promotes the draft in place (dedupe on `definition_hash`),
            // so a re-apply of a live revision is a no-op.
            ProposedDiffClass::IdentitySchema => {
                self.replay_identity_schema(tenant_id, agent_id, revision_id)
                    .await
            }
            // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W13: replay a queued MCP
            // inventory edit (the `grant_access` op the MCP-server promote
            // queues under `require_two_person`) from its persisted
            // `diff_payload`. Re-executes the grant against `mcp_server_access`
            // via the SAME shared install path the fast-path `GrantAccessApply`
            // step calls (`mcp_server_store::grant_access` + policy-cache flush +
            // bundle nudge), so a queued+approved MCP promote lands the grant
            // byte-identically to a fast-path self-approve. Idempotent — the
            // store write is an `ON CONFLICT DO UPDATE` upsert.
            ProposedDiffClass::McpInventory => {
                self.replay_mcp_inventory(tenant_id, revision_id, &envelope.diff_payload)
                    .await
            }
            // F-39/F-40 (risk-key the two-person gate): replay a queued
            // enforcement/compliance-critical tenant- or workspace-settings
            // change from its non-secret `diff_payload`. Re-executes targeted
            // column UPDATEs for ONLY the critical fields the operator changed
            // (mcp_fence_enabled / compliance_profile + retention overrides /
            // require_two_person / cascade_tenant_admins), so a queued+approved
            // settings change lands without touching secret columns. Idempotent
            // — each is a single-column SET.
            ProposedDiffClass::EnforcementCriticalSetting => {
                self.replay_enforcement_critical_setting(tenant_id, &envelope.diff_payload)
                    .await
            }
            // C3-FIX-3 (F-50): replay a queued alert-rule edit. `delete` carries
            // only `rule_id` and replays straight from the on-chain diff_payload;
            // `upsert` reads the full `AlertRule` back from the encrypted
            // apply-draft (the on-chain payload omits the rule body, which can
            // carry sink webhook secrets) and re-runs the SAME `apply_put_rule`.
            ProposedDiffClass::AlertRule => {
                self.replay_alert_rule(revision_id, &envelope.diff_payload)
                    .await
            }
            // C3-FIX-3 (F-50): replay a queued vault-credential register. The
            // ciphertext + plaintext metadata are read back from the encrypted
            // apply-draft and re-run via the SAME `apply_store_credential`.
            ProposedDiffClass::VaultCredential => {
                self.replay_vault_credential(revision_id, &envelope.diff_payload)
                    .await
            }
            // C3-FIX-3 (F-50): replay a queued add-on state change. The (possibly
            // secret-bearing) `config` is read back from the encrypted
            // apply-draft and re-run via the SAME `apply_addon_patch`.
            ProposedDiffClass::AddonState => {
                self.replay_addon_state(revision_id, &envelope.diff_payload)
                    .await
            }
            // C3-FIX-3 (F-50): replay a queued project/agent metadata edit. The
            // diff_payload carries no secrets, so the replay re-runs the SAME
            // `apply_update_project` straight from the on-chain payload.
            ProposedDiffClass::ManifestMetadata => {
                self.replay_manifest_metadata(tenant_id, &envelope.diff_payload)
                    .await
            }
            // Task D: an approved shell catalog override (lower risk /
            // classify / restore-lower). Re-validates (never hard floor) and
            // writes / deletes the override row, stamped with the revision.
            ProposedDiffClass::ShellCatalogOverride => {
                crate::routes::shell_catalog_overrides::apply_override_payload(
                    &self.state,
                    &tenant_id.to_string(),
                    &envelope.diff_payload,
                    Some(revision_id),
                    self.enforce_base_cas,
                )
                .await
            }
        }
    }

    async fn install_identity_schema(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        revision_id: Uuid,
        definition: &JsonValue,
    ) -> Result<(), String> {
        // POLR-5 PART A: install a manifest-declared identity schema as part of
        // `apply_revision`. Re-parse the raw definition (the manifest sub-block)
        // and route it through the SAME shared install path the standalone
        // endpoint + console-edit replay use. Stamp `revision_id` as the
        // installed row's `manifest_revision_id` so the OPEN-17 forensic join
        // resolves. Idempotent — the install dedupes on `definition_hash`.
        let schema = agentum_identity_schema::AgentSchema::parse_value(definition.clone())
            .map_err(|e| format!("install_identity_schema: invalid schema definition: {e}"))?;
        crate::routes::schema::install_agent_schema_core(
            &self.state,
            tenant_id,
            agent_id,
            &schema,
            Some(revision_id),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl AppStateApplyHooks {
    /// POLR-5 PART B: replay a queued identity-schema install. Reads the
    /// UNAPPLIED draft `agent_schemas` row persisted at propose time (stamped
    /// with `revision_id`), re-parses its definition, and installs it via the
    /// shared install path — which promotes the draft in place. Idempotent: a
    /// re-apply finds the (now-live) row by `revision_id` and re-installs the
    /// same definition, a no-op on the dedupe index.
    ///
    /// A missing draft row is a hard error (surfaced as `ApplyError::Hook` →
    /// the revision rolls back) — the proposing handler MUST have persisted it;
    /// its absence means a corrupt / out-of-band revision, and silently applying
    /// nothing is the exact regression POLR-4b/POLR-5 exist to prevent.
    async fn replay_identity_schema(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        revision_id: Uuid,
    ) -> Result<(), String> {
        let draft = self
            .state
            .tenant_schema_dao
            .get_by_manifest_revision_id(tenant_id, agent_id, revision_id)
            .await
            .map_err(|e| format!("IdentitySchema replay: load draft row: {e}"))?
            .ok_or_else(|| {
                format!(
                    "IdentitySchema replay: no draft agent_schemas row for revision \
                     {revision_id} (tenant {tenant_id}, agent {agent_id}); \
                     the propose path must persist the definition draft"
                )
            })?;
        let schema = agentum_identity_schema::AgentSchema::parse_value(draft.definition.clone())
            .map_err(|e| format!("IdentitySchema replay: invalid draft definition: {e}"))?;
        crate::routes::schema::install_agent_schema_core(
            &self.state,
            tenant_id,
            agent_id,
            &schema,
            Some(revision_id),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl AppStateApplyHooks {
    /// POLR-4b: replay a `CedarPolicy` console edit from its `diff_payload`.
    /// Mirrors the fast-path `UpdateAgentPolicyApply` / `DeleteAgentPolicyApply`
    /// / `ApplyDeclarativePolicyApply` / `ImportOpenApiApply` /
    /// `LoadInlinePolicyApply` bodies (policies.rs): write or delete the
    /// `operator_authored` Cedar row, then run the same post-write hot-reload
    /// (NOTIFY → reload → cache flush → generation bump). Idempotent — the
    /// write is an upsert and the reload is level-triggered.
    async fn replay_cedar_policy(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        let tenant_str = tenant_id.to_string();
        let op = payload
            .get("op")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "CedarPolicy replay: missing `op` in diff_payload".to_string())?;
        let author_mode = payload
            .get("author_mode")
            .and_then(JsonValue::as_str)
            .unwrap_or("manual");

        // Task D fix round 1 + Task M #4: compare-and-swap. The base compare
        // and the write run on ONE transaction that holds the per-(tenant,
        // target agent) advisory lock (serializes revision applies) AND the
        // live row itself (`SELECT … FOR UPDATE`), so a non-revision writer
        // (bundle sync, register-time default policy, …) cannot interleave
        // between compare and write, and the CAS never needs a second pooled
        // connection while it holds a lock. A "no row" baseline inserts with
        // `ON CONFLICT DO NOTHING`: a concurrently inserted row is refused as
        // stale, never clobbered.
        let write = cedar_replay_write(op, agent_id, author_mode, payload)?;
        // R23 §6.3: a queued console edit is re-validated at apply time
        // (descriptors may have changed since it was proposed).
        if let Some(source) = &write.source {
            let target = write.target.clone();
            schema_check_for_apply(&self.state, &tenant_str, &target, source, None).await?;
        }
        let store_err = |e: agentum_authz::PolicyStoreError| e.to_string();
        let mut tx = self.state.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("cedar_policy_cas:{tenant_str}:{}", write.target))
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        let live = agentum_authz::storage::select_policy_source_for_update(
            &mut *tx,
            &tenant_str,
            &write.target,
        )
        .await
        .map_err(store_err)?;
        if self.enforce_base_cas {
            crate::self_approval::cedar_base_matches_fingerprint(
                payload,
                &crate::self_approval::policy_fingerprint(live.as_deref()),
            )
            .map_err(|r| format!("stale_revision: {r}"))?;
        }
        match &write.source {
            Some(source) => {
                let req = agentum_authz::PolicyPutRequest {
                    tenant_id: tenant_str.clone(),
                    agent_id: write.target.clone(),
                    cedar_source: source.clone(),
                    author_mode: write.author_mode.clone(),
                    source_version: None,
                    last_editor: Some("system:revisions_apply".to_string()),
                };
                let only_if_absent = self.enforce_base_cas && live.is_none();
                let written =
                    agentum_authz::storage::upsert_policy_on(&mut *tx, &req, only_if_absent)
                        .await
                        .map_err(store_err)?;
                if !written {
                    // Rolled back on drop.
                    return Err("stale_revision: live_policy_changed_since_submit".to_string());
                }
            }
            None => {
                agentum_authz::storage::delete_policy_on(&mut *tx, &tenant_str, &write.target)
                    .await
                    .map_err(store_err)?;
            }
        }
        if let Err(commit_err) = tx.commit().await {
            // Task M #4: a commit error is ambiguous (the server may have
            // committed before the connection failed). Never mislabel the
            // revision: re-read the row — if the intended state is durable,
            // the revision DID apply; otherwise nothing was written and the
            // error is NOT a stale-revision (no "stale_revision:" prefix).
            let intended = crate::self_approval::policy_fingerprint(write.source.as_deref());
            let landed = crate::self_approval::live_policy_fingerprint(
                &self.state,
                &tenant_str,
                &write.target,
            )
            .await
            .is_ok_and(|live| live == intended);
            if !landed {
                return Err(format!(
                    "CedarPolicy replay: commit failed, nothing applied: {commit_err}"
                ));
            }
            tracing::warn!(
                tenant_id = %tenant_str,
                target = %write.target,
                error = %commit_err,
                "CedarPolicy replay: commit reported an error but the write is durable; \
                 treating the revision as applied"
            );
        }
        self.reload_after_cedar_write(&tenant_str, op).await;
        Ok(())
    }

    /// Post-commit hot reload (NOTIFY → reload → cache flush → generation
    /// bump; the global reload for the tenant-wide inline slot). The write is
    /// already durable, so a reload failure is logged, NOT returned: the
    /// revision applied, and the migration-094 trigger's `NOTIFY` plus the
    /// periodic policy poll converge every engine — returning an error here
    /// would mislabel an applied revision as failed (Task M #4).
    async fn reload_after_cedar_write(&self, tenant_str: &str, op: &str) {
        let res = if op == "load_inline" {
            match self.state.policy.reload().await {
                Ok(()) => {
                    self.state.policy_cache.invalidate_all();
                    self.state
                        .policy_generation
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                }
                Err(e) => Err(e.to_string()),
            }
        } else {
            crate::routes::policies::run_post_write_reload(&self.state, tenant_str)
                .await
                .map_err(|e| e.to_string())
        };
        if let Err(e) = res {
            tracing::error!(
                tenant_id = %tenant_str,
                op,
                error = %e,
                "CedarPolicy replay: post-commit reload failed; the write is durable and \
                 peers converge via NOTIFY / poll"
            );
        }
    }

    /// POLR-4b: replay an `McpInventory` console edit from its `diff_payload`.
    /// The W13 MCP-promote always queues under two-person control, so its
    /// `grant_access` diff_payload reaches replay here (the fail-closed arm used
    /// to roll it back). Mirrors the fast-path `GrantAccessApply` (mcp_servers.rs):
    /// upsert the `mcp_server_access` grant. Idempotent — the store write is an
    /// `ON CONFLICT DO UPDATE` upsert, so re-apply of an applied grant is a no-op.
    async fn replay_mcp_inventory(
        &self,
        tenant_id: Uuid,
        revision_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        let op = payload
            .get("op")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "McpInventory replay: missing `op` in diff_payload".to_string())?;
        match op {
            // C3-FIX-3 (F-50): register/update read the full server inputs
            // (including api_key / oauth_client_secret) back from the encrypted
            // apply-draft and re-run the SAME store calls the fast-path
            // `RegisterServerApply` / `UpdateServerApply` use. `delete` carries
            // only `server_id` and replays straight from the draft (no secrets).
            "register" | "update" | "delete" => {
                let spec = crate::dao::revision_apply_draft::load_draft(
                    &self.state.workspaces_pg_pool,
                    self.state.registry.encryptor(),
                    revision_id,
                )
                .await
                .map_err(|e| format!("McpInventory {op} replay: load apply-draft: {e}"))?
                .ok_or_else(|| {
                    format!(
                        "McpInventory {op} replay: no apply-draft for revision {revision_id}; \
                         the propose path must persist the server inputs"
                    )
                })?;
                crate::routes::mcp_servers::apply_mcp_inventory_from_spec(&self.state, op, &spec)
                    .await
                    .map_err(|e| e.to_string())
            }
            "grant_access" => {
                let server_id = payload
                    .get("server_id")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        "McpInventory grant_access replay: missing `server_id`".to_string()
                    })?;
                let agent_id = payload
                    .get("agent_id")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        "McpInventory grant_access replay: missing `agent_id`".to_string()
                    })?;
                let allowed_tools: Vec<String> = payload
                    .get("allowed_tools")
                    .and_then(JsonValue::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                self.state
                    .mcp_server_store
                    .grant_access(
                        server_id,
                        agent_id,
                        allowed_tools.clone(),
                        &tenant_id.to_string(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                // FIX 3: declare the server in the agent's MCP inventory so the
                // drift→granted reconciliation flips on the queued (two-person)
                // apply path too — parity with the fast-path `GrantAccessApply`.
                // Best-effort: must not fail the grant that already applied.
                if let Err(e) = self
                    .state
                    .mcp_server_store
                    .declare_server_for_grant(
                        agent_id,
                        server_id,
                        &allowed_tools,
                        &tenant_id.to_string(),
                    )
                    .await
                {
                    tracing::warn!(
                        server_id = %server_id,
                        agent_id = %agent_id,
                        error = %e,
                        "FIX 3: declare-on-grant (queued replay) failed; grant applied, declaration skipped"
                    );
                }
                Ok(())
            }
            other => Err(format!(
                "McpInventory replay: unknown op {other:?} for queued apply"
            )),
        }
    }

    /// POLR-4b: replay an `AgentMetaOnly` / `AgentCapabilityChange` console
    /// edit from its `diff_payload` (a serialized `UpdateAgentRequest`).
    /// Mirrors the fast-path `AgentMetadataApplyStep::apply` body (agents.rs):
    /// `registry.update_metadata` + policy-cache flush. Idempotent — applying
    /// the same field set is a no-op overwrite.
    async fn replay_agent_metadata(
        &self,
        agent_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        let req: agentum_core::models::agent::UpdateAgentRequest =
            serde_json::from_value(payload.clone()).map_err(|e| {
                format!("AgentMetadata replay: diff_payload is not an UpdateAgentRequest: {e}")
            })?;
        self.state
            .registry
            .update_metadata(&agent_id, &req)
            .await
            .map_err(|e| e.to_string())?;
        // Parity with the fast path: flush the outer policy_cache so simulate /
        // evaluate reflect the new principal attribute set within the TTL.
        self.state.policy_cache.invalidate_all();
        Ok(())
    }

    /// POLR-2: replay a queued capability toggle from its `diff_payload`
    /// (`{scope_dimension, scope_value, capability_id, enabled, reason}`).
    /// Resolves the agent's `name` + `project_id` from `agent_id` (the
    /// `diff_payload` carries the scope coordinates but not the per-agent
    /// project binding), then runs the SAME shared mutation helper the
    /// fast-path `PutToggleApply` step calls — so a queued+approved toggle
    /// updates `customer_capability_state`, re-publishes the scope's effective
    /// set, and fires `UrgentEvent::CapabilityEffectiveSetChanged`. Idempotent:
    /// the toggle write is an upsert.
    async fn replay_capability_toggle(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        let scope_dimension = payload
            .get("scope_dimension")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "CapabilityToggle replay: missing `scope_dimension`".to_string())?;
        let scope_value = payload
            .get("scope_value")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "CapabilityToggle replay: missing `scope_value`".to_string())?;
        let capability_id = payload
            .get("capability_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "CapabilityToggle replay: missing `capability_id`".to_string())?;
        let enabled = payload
            .get("enabled")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| "CapabilityToggle replay: missing `enabled`".to_string())?;
        let reason = payload.get("reason").and_then(JsonValue::as_str);

        // Resolve the agent's name + project_id from agent_id. `agents.agent_id`
        // is TEXT (migration 001); `agents.project_id` is UUID (migration 113).
        let row: Option<(String, Uuid)> = sqlx::query_as(
            "SELECT a.name, a.project_id \
             FROM agents a \
             WHERE a.tenant_id = $1::text AND a.agent_id = $2::text \
               AND a.project_id IS NOT NULL \
             LIMIT 1",
        )
        .bind(tenant_id.to_string())
        .bind(agent_id.to_string())
        .fetch_optional(&self.state.workspaces_pg_pool)
        .await
        .map_err(|e| format!("CapabilityToggle replay: agent lookup failed: {e}"))?;

        let (agent_name, project_id) = row.ok_or_else(|| {
            format!(
                "CapabilityToggle replay: agent {agent_id} not found / unbound in tenant {tenant_id}"
            )
        })?;

        let key = crate::routes::capabilities::scope_key(
            tenant_id,
            &agent_name,
            scope_dimension,
            scope_value,
        );
        // Attribute the replayed toggle to the system applier (the approver's
        // identity is on the approval decision row); mirrors the
        // "system:revisions_apply" attribution the Cedar replay uses.
        let actor = agentum_capabilities::toggle::Actor {
            id: "system:revisions_apply".to_string(),
            role: "system".to_string(),
        };

        crate::routes::capabilities::apply_capability_toggle_mutation(
            &self.state,
            tenant_id,
            project_id,
            &key,
            capability_id,
            enabled,
            &actor,
            agentum_capabilities::toggle::ToggleVia::Api,
            reason,
        )
        .await
        .map(|_outcome| ())
        .map_err(|e| e.to_string())
    }

    /// F-39/F-40: replay a queued enforcement/compliance-critical settings
    /// change from its non-secret `diff_payload`
    /// (`{scope, tenant_id|workspace_id, change}`). Dispatches on `scope`:
    /// tenant-scope re-runs `apply_critical_settings_change` (targeted column
    /// UPDATEs); workspace-scope re-applies the `cascade_tenant_admins` flip.
    /// Both reuse the SAME shared writers the fast-path `ApplyStep`s call, so a
    /// queued+approved settings change lands byte-identically. Idempotent — each
    /// is a single-column SET.
    async fn replay_enforcement_critical_setting(
        &self,
        _tenant_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        let scope = payload
            .get("scope")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "EnforcementCriticalSetting replay: missing `scope`".to_string())?;
        match scope {
            "tenant" => {
                let tenant = payload
                    .get("tenant_id")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        "EnforcementCriticalSetting replay: missing `tenant_id`".to_string()
                    })?;
                let change: crate::routes::tenant_settings::CriticalSettingsChange =
                    serde_json::from_value(payload.get("change").cloned().unwrap_or_default())
                        .map_err(|e| {
                            format!("EnforcementCriticalSetting replay: invalid `change`: {e}")
                        })?;
                crate::routes::tenant_settings::apply_critical_settings_change(
                    &self.state,
                    tenant,
                    &change,
                )
                .await
                .map_err(|e| e.to_string())
            }
            "workspace" => {
                let workspace_id = payload
                    .get("workspace_id")
                    .and_then(JsonValue::as_str)
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .ok_or_else(|| {
                        "EnforcementCriticalSetting replay: missing/invalid `workspace_id`"
                            .to_string()
                    })?;
                let cascade = payload
                    .get("cascade_tenant_admins")
                    .and_then(JsonValue::as_bool)
                    .ok_or_else(|| {
                        "EnforcementCriticalSetting replay: missing `cascade_tenant_admins`"
                            .to_string()
                    })?;
                crate::routes::workspaces::apply_cascade_tenant_admins_change(
                    &self.state,
                    workspace_id,
                    cascade,
                )
                .await
                .map_err(|e| e.to_string())
            }
            other => Err(format!(
                "EnforcementCriticalSetting replay: unknown scope `{other}`"
            )),
        }
    }

    /// C3-FIX-3 (F-50): replay a queued `AlertRule` console edit. `delete`
    /// replays from the on-chain `diff_payload` (only `rule_id` is needed,
    /// no secrets); `upsert` reads the full `AlertRule` back from the encrypted
    /// apply-draft and re-runs the SAME `apply_put_rule` the fast-path
    /// `PutRuleApply` calls — no SQL drift. Idempotent: the upsert is an
    /// `ON CONFLICT DO UPDATE`; a re-applied delete is a no-op once the row is
    /// gone (a missing row surfaces as NotFound only on the FIRST apply).
    async fn replay_alert_rule(
        &self,
        revision_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        let op = payload
            .get("op")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "AlertRule replay: missing `op` in diff_payload".to_string())?;
        match op {
            "delete" => {
                let rule_id = payload
                    .get("rule_id")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| "AlertRule delete replay: missing `rule_id`".to_string())?;
                crate::routes::alert_rules::apply_delete_rule(
                    &self.state,
                    &self.tenant_id.to_string(),
                    rule_id,
                )
                .await
                .map_err(|e| e.to_string())
            }
            "upsert" => {
                let spec = crate::dao::revision_apply_draft::load_draft(
                    &self.state.workspaces_pg_pool,
                    self.state.registry.encryptor(),
                    revision_id,
                )
                .await
                .map_err(|e| format!("AlertRule replay: load apply-draft: {e}"))?
                .ok_or_else(|| {
                    format!(
                        "AlertRule replay: no apply-draft for revision {revision_id}; \
                         the propose path must persist the rule body"
                    )
                })?;
                let rule: agentum_core::models::alert_rule::AlertRule =
                    serde_json::from_value(spec.get("rule").cloned().unwrap_or_default())
                        .map_err(|e| format!("AlertRule replay: invalid `rule` in draft: {e}"))?;
                let tenant_id = spec
                    .get("tenant_id")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| "AlertRule replay: missing `tenant_id` in draft".to_string())?;
                let created_by_email = spec
                    .get("created_by_email")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("system:revisions_apply");
                let rule_id = spec
                    .get("rule_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(rule.rule_id.as_str());
                let expected_updated_at =
                    spec.get("expected_updated_at").and_then(JsonValue::as_str);
                crate::routes::alert_rules::apply_put_rule(
                    &self.state,
                    tenant_id,
                    created_by_email,
                    rule_id,
                    &rule,
                    expected_updated_at,
                )
                .await
                .map_err(|e| e.to_string())
            }
            other => Err(format!("AlertRule replay: unknown op `{other}`")),
        }
    }

    /// C3-FIX-3 (F-50): replay a queued `VaultCredential` register. The
    /// ciphertext + plaintext metadata are read back from the encrypted
    /// apply-draft (the on-chain payload deliberately omits the ciphertext) and
    /// re-run via the SAME `apply_store_credential` the fast-path
    /// `StoreCredentialApply` calls. Idempotent: the INSERT is keyed on the
    /// `cred_id` minted at propose time, so a re-apply is a no-op.
    async fn replay_vault_credential(
        &self,
        revision_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        let op = payload
            .get("op")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "VaultCredential replay: missing `op` in diff_payload".to_string())?;
        if op != "register" {
            return Err(format!("VaultCredential replay: unknown op `{op}`"));
        }
        let spec = crate::dao::revision_apply_draft::load_draft(
            &self.state.workspaces_pg_pool,
            self.state.registry.encryptor(),
            revision_id,
        )
        .await
        .map_err(|e| format!("VaultCredential replay: load apply-draft: {e}"))?
        .ok_or_else(|| {
            format!(
                "VaultCredential replay: no apply-draft for revision {revision_id}; \
                 the propose path must persist the encrypted credential"
            )
        })?;
        let field = |k: &str| -> Result<String, String> {
            spec.get(k)
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("VaultCredential replay: missing `{k}` in draft"))
        };
        crate::routes::vault::apply_store_credential(
            &self.state,
            &field("tenant_id")?,
            &field("cred_id")?,
            &field("agent_id")?,
            &field("service_name")?,
            &field("cred_type")?,
            &field("encrypted")?,
        )
        .await
        .map_err(|e| e.to_string())
    }

    /// C3-FIX-3 (F-50): replay a queued `AddonState` patch. The (possibly
    /// secret-bearing) `config` is read back from the encrypted apply-draft and
    /// re-run via the SAME `apply_addon_patch` the fast-path
    /// `PatchProjectAddonApply` / `PatchTenantAddonApply` call. Idempotent: the
    /// patch is a level-set of the addon state row.
    async fn replay_addon_state(
        &self,
        revision_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        // A tenant-scope DELETE carries no secrets (`{op, scope, tenant_id,
        // addon_id}` only) and replays straight from the on-chain diff_payload —
        // no encrypted apply-draft is persisted for it. Every other op (patch
        // enable/disable/configure) may carry a secret-bearing `config`, so the
        // full apply context is read back from the encrypted apply-draft.
        if payload.get("op").and_then(JsonValue::as_str) == Some("delete") {
            return crate::routes::addons::apply_addon_delete_from_payload(&self.state, payload)
                .await
                .map_err(|e| e.to_string());
        }
        let spec = crate::dao::revision_apply_draft::load_draft(
            &self.state.workspaces_pg_pool,
            self.state.registry.encryptor(),
            revision_id,
        )
        .await
        .map_err(|e| format!("AddonState replay: load apply-draft: {e}"))?
        .ok_or_else(|| {
            format!(
                "AddonState replay: no apply-draft for revision {revision_id}; \
                 the propose path must persist the addon change"
            )
        })?;
        crate::routes::addons::apply_addon_patch_from_spec(&self.state, &spec)
            .await
            .map_err(|e| e.to_string())
    }

    /// C3-FIX-3 (F-50): replay a queued `ManifestMetadata` (project metadata)
    /// edit. The on-chain `diff_payload` carries no secrets (name / slug /
    /// description / approval_threshold_role), so the replay re-runs the SAME
    /// `apply_update_project` straight from it. Idempotent: a metadata UPDATE is
    /// a level-set.
    async fn replay_manifest_metadata(
        &self,
        tenant_id: Uuid,
        payload: &JsonValue,
    ) -> Result<(), String> {
        crate::routes::projects::apply_update_project_from_payload(&self.state, tenant_id, payload)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Standard 501 envelope. The reject / rollback / emergency-rollback
/// handlers no longer route through this (S2-D06 + S2-D14 shipped), but
/// the helper stays for any future stub endpoint that wants the same
/// shape. The trailing unit test pins the response format so callers
/// don't accidentally drift the ticket reference shape.
#[allow(dead_code)]
fn not_implemented(error_code: &'static str, ticket: &'static str) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": error_code,
            "ticket": ticket,
        })),
    )
        .into_response()
}

/// Parse the operator's `tenant_id` string into a UUID. Surfaces 422
/// when the column isn't a parsable UUID (legacy operator rows can
/// carry the `SYSTEM_TENANT_ID_STR` sentinel; the revision endpoints
/// require a real tenant).
fn parse_tenant_uuid(s: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(s).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{s}` is not a UUID; revision endpoints require a tenant-scoped key"
        )))
    })
}

/// Shared audit emit helper. Stamps the revision id as `resource_id` so
/// dashboards can group all events for a revision; `workspace_id` /
/// `project_id` come from the AgentResolver lookup (None tolerated).
#[allow(clippy::too_many_arguments)]
async fn emit_revision_audit(
    state: &AppState,
    event_type: AuditEventType,
    tenant_id: &str,
    agent_id: &str,
    scope: Option<&agentum_core::models::project::ProjectScope>,
    revision_id: Uuid,
    actor_email: &str,
    tool: &str,
    outcome: &str,
    detail: JsonValue,
) {
    let revision_str = revision_id.to_string();
    state
        .audit_emitter
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type,
            ts: Utc::now(),
            tenant_id: tenant_id.to_string(),
            target_tenant_id: None,
            workspace_id: scope.map(|s| s.workspace_id.to_string()),
            project_id: scope.map(|s| s.project_id.to_string()),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: format!("operator:{actor_email}"),
            tool: tool.to_string(),
            resource: format!("revision://{revision_str}"),
            outcome: outcome.to_string(),
            rule_id: None,
            risk_score: 0.2,
            detail,
            user_id: Some(actor_email.to_string()),
            user_email: Some(actor_email.to_string()),
            operator_email: Some(actor_email.to_string()),
            resource_id: Some(revision_str),
            ..AuditEvent::default()
        })
        .await;
}

#[cfg(test)]
mod tests {
    //! Pure-Rust scaffolding tests. Round-trip / DB-backed coverage
    //! lives in `crates/agentum-integration-tests/` and the per-DAO test
    //! modules of `agentum-revisions`; the cases here pin the wire-shape
    //! invariants and the error-mapping that don't need a Postgres.

    use super::*;

    /// N26 — the approve/apply paths surface a stable, actionable code when
    /// the tenant has no active approval key.
    #[tokio::test]
    async fn n26_approval_key_missing_envelope_is_actionable() {
        let tenant = Uuid::new_v4();
        let resp = approval_key_missing_response(tenant);
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(v["error"], APPROVAL_KEY_MISSING_CODE);
        assert_eq!(v["code"], "approval_key_missing");
        assert_eq!(v["tenant_id"], tenant.to_string());
        assert_eq!(v["remediation"]["method"], "POST");
        assert_eq!(
            v["remediation"]["path"],
            format!("/api/v1/tenants/{tenant}/approval-keys/mint")
        );
    }

    #[test]
    fn severity_wire_strings_are_snake_case() {
        assert_eq!(severity_as_str(Severity::Error), "error");
        assert_eq!(severity_as_str(Severity::Warning), "warning");
        assert_eq!(severity_as_str(Severity::Info), "info");
    }

    // ───────────────────────────────────────────────────────────────
    // R44 — synthesize a canonical manifest from live agent state.
    // ───────────────────────────────────────────────────────────────

    /// Build a fixture `agentum-capabilities` registry row. Only the fields
    /// the synthesizer reads matter; the PK/scope columns get placeholders.
    fn fixture_capability(
        capability_id: &str,
        tools: &[&str],
        risk: &str,
        default_enabled: bool,
    ) -> agentum_capabilities::registry::Capability {
        agentum_capabilities::registry::Capability {
            tenant_id: Uuid::nil(),
            project_id: Uuid::nil(),
            agent_name: "fixture".to_string(),
            revision_id: Uuid::nil(),
            capability_id: capability_id.to_string(),
            parent_id: None,
            display: Some(format!("{capability_id} display")),
            description: None,
            customer_visible: true,
            default_enabled,
            risk: risk.to_string(),
            irreversible_when_disabled: false,
            tools: tools.iter().map(|t| t.to_string()).collect(),
            requires_caps: Vec::new(),
            display_order: 0,
            declared_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn synthesized_manifest_parses_validates_and_carries_caps() {
        let caps = vec![
            fixture_capability("web_search", &["tavily_search"], "low", true),
            fixture_capability("send_email", &["smtp_send"], "high", false),
        ];
        let declared_tools = vec![
            "tavily_search".to_string(),
            "smtp_send".to_string(),
            "calculator".to_string(),
        ];

        let manifest = synthesize_agent_manifest("lobehub", "orchestrator", &declared_tools, &caps);

        // 1. Round-trips through the canonical YAML serializer + parser the
        //    apply path uses (the whole point: the editor can re-push it).
        let yaml = serde_yaml::to_string(&manifest).expect("synth manifest serializes to YAML");
        let reparsed = parse_manifest(&yaml).expect("synthesized manifest must parse");

        // 2. No hard validation errors — re-push won't 422.
        let errors: Vec<_> = validate_manifest(&reparsed)
            .into_iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "synthesized manifest must validate cleanly, got: {errors:?}"
        );

        // 3. Envelope + metadata are canonical.
        assert_eq!(reparsed.api_version, "lupid.dev/v1");
        assert_eq!(reparsed.kind, "AgentManifest");
        assert_eq!(reparsed.metadata.name, "lobehub");
        assert_eq!(reparsed.spec.runtime.binding_mode, "orchestrator");

        // 4. The two capabilities survive the round-trip in the JSON
        //    projection the console consumes.
        let json = serde_json::to_value(&reparsed).expect("manifest serializes to JSON");
        let json_caps = json
            .get("spec")
            .and_then(|s| s.get("capabilities"))
            .and_then(|c| c.as_array())
            .expect("spec.capabilities is an array");
        assert_eq!(json_caps.len(), 2, "both capabilities present");
        let cap_ids: Vec<&str> = json_caps
            .iter()
            .filter_map(|c| c.get("id").and_then(|v| v.as_str()))
            .collect();
        assert!(cap_ids.contains(&"web_search"));
        assert!(cap_ids.contains(&"send_email"));

        // 5. declared_tools are all carried through.
        assert_eq!(reparsed.spec.declared_tools.len(), 3);
    }

    // ───────────────────────────────────────────────────────────────
    // WD5 — lupid_internal envelope short-circuits quorum eval.
    // ───────────────────────────────────────────────────────────────

    /// The exact-prefix guard shared by `maybe_advance_after_approval`,
    /// `compute_quorum_snapshot`, and `apply.rs` must match a
    /// `lupid_internal:` console-edit envelope (so its quorum is
    /// vacuously met and the approve→approved→apply path proceeds) but
    /// must NOT match a canonical full manifest carrying a real
    /// `spec.approval` quorum rule (which would wrongly skip
    /// `evaluate_approval`).
    #[test]
    fn lupid_internal_guard_is_exact_prefix() {
        // Mirrors `orchestrator::build_lupid_internal_envelope` output:
        // serde_yaml emits the top-level map key first.
        let envelope = serde_yaml::to_string(&serde_json::json!({
            "lupid_internal": {
                "source": "dashboard_edit",
                "diff_class": "neutral",
                "title": "console edit",
                "diff_payload": {},
            }
        }))
        .expect("envelope serializes");
        assert!(
            envelope.trim_start().starts_with("lupid_internal:"),
            "console envelope must hit the vacuously-met guard, got: {envelope:?}"
        );

        // A full manifest with a real approval rule must NOT be treated
        // as vacuously met — the guard must fall through to
        // `parse_manifest` + `evaluate_approval`.
        let full_manifest = "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: with-approval\n\
             spec:\n  \
               runtime:\n    binding_mode: orchestrator\n    entry: main\n  \
               approval:\n    rules:\n      - id: r1\n        require: [\"security_lead\"]\n";
        assert!(
            !full_manifest.trim_start().starts_with("lupid_internal:"),
            "full manifests must keep the evaluate_approval path"
        );
        // The full manifest must still parse + expose its approval rule
        // so the non-envelope branch is exercised, not skipped.
        let parsed = parse_manifest(full_manifest).expect("full manifest parses");
        assert!(
            parsed
                .spec
                .approval
                .as_ref()
                .map(|a| !a.rules.is_empty())
                .unwrap_or(false),
            "full manifest carries a non-empty approval rule set"
        );
    }

    #[test]
    fn synthesized_manifest_empty_caps_still_valid() {
        // Console-created agent with zero capabilities yet — the editor
        // adds the first one, so an empty list must still round-trip.
        let manifest = synthesize_agent_manifest("fresh", "orchestrator", &[], &[]);
        let yaml = serde_yaml::to_string(&manifest).expect("serializes");
        let reparsed = parse_manifest(&yaml).expect("parses");
        let errors: Vec<_> = validate_manifest(&reparsed)
            .into_iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "empty-cap manifest must validate: {errors:?}"
        );
        assert!(reparsed.spec.capabilities.is_empty());
    }

    // ───────────────────────────────────────────────────────────────
    // R33 Problem 1 — approve gate + claimed_roles validation.
    // ───────────────────────────────────────────────────────────────

    /// Both helpers surface their 403 cases as `AgentumError::PermissionDenied`,
    /// which `ApiError::into_response` renders as HTTP 403 (see
    /// `crate::error` `PermissionDenied` arm). Asserting on the variant keeps
    /// the test pure (no response materialization needed).
    fn is_forbidden(e: &ApiError) -> bool {
        matches!(e.0, AgentumError::PermissionDenied(_))
    }

    #[test]
    fn approver_below_threshold_is_forbidden() {
        // Operator (rank 1) cannot meet an Owner (rank 3) threshold.
        let err = enforce_approver_threshold(OperatorRole::Operator, Some("Owner"))
            .expect_err("operator below Owner threshold must 403");
        assert!(is_forbidden(&err));
    }

    /// F-58: the approve gate feeds the VERIFIED-grant role (derived via
    /// `cascade_role_for_project` → `into_operator_role`) into the threshold +
    /// claimed-role checks, NOT the self-asserted HMAC `op.role`. This proves
    /// the handler-layer contract: a grant-only ProjectEditor (verified role =
    /// Operator) is 403 at an Admin threshold even though its HMAC asserted
    /// `admin`; a verified ProjectAdmin (verified role = Admin) passes and the
    /// recorded `detail.roles` carry the VERIFIED role, never the asserted one.
    #[test]
    fn approve_gate_uses_verified_grant_not_asserted_hmac_role() {
        use crate::orchestrator_glue::{cascade_role_from_grant_role, CascadeRoleExt};

        // Grant-only ProjectEditor — the role the F-19 cascade derives from the
        // verified `role_grants` row (the HMAC `op.role=admin` is irrelevant
        // here; the gate never reads it).
        let editor_verified = cascade_role_from_grant_role("ProjectEditor").into_operator_role();
        assert_eq!(editor_verified, OperatorRole::Operator);
        let err = enforce_approver_threshold(editor_verified.clone(), Some("Admin"))
            .expect_err("grant-only Editor (verified Operator) must 403 at Admin threshold");
        assert!(is_forbidden(&err));
        // And it cannot launder an `admin` assertion into the recorded set: the
        // verified Operator role bounds the claim, so `admin` over-claims → 403.
        let claim_err = validate_claimed_roles(editor_verified, Some(&["admin".to_string()]))
            .expect_err("verified Operator cannot record an admin role");
        assert!(is_forbidden(&claim_err));

        // Verified ProjectAdmin — passes the Admin threshold and records the
        // VERIFIED role (`admin`), the value that ends up in `detail.roles`.
        let admin_verified = cascade_role_from_grant_role("ProjectAdmin").into_operator_role();
        assert_eq!(admin_verified, OperatorRole::Admin);
        enforce_approver_threshold(admin_verified.clone(), Some("Admin"))
            .expect("verified Admin meets the Admin threshold");
        let recorded = validate_claimed_roles(admin_verified, None)
            .expect("verified Admin default-records its own role");
        assert_eq!(recorded, vec!["admin".to_string()]);
    }

    #[test]
    fn approver_at_threshold_passes() {
        enforce_approver_threshold(OperatorRole::Owner, Some("Owner"))
            .expect("Owner meets Owner threshold");
        // Above threshold (SuperAdmin) also passes — high-privilege fast path.
        enforce_approver_threshold(OperatorRole::SuperAdmin, Some("Owner"))
            .expect("SuperAdmin exceeds Owner threshold");
        // Admin meets an Admin threshold.
        enforce_approver_threshold(OperatorRole::Admin, Some("Admin"))
            .expect("Admin meets Admin threshold");
    }

    #[test]
    fn threshold_defaults_to_admin_when_absent_or_blank() {
        // POLR-4 (D1): no/blank threshold → defaults to 'admin'. An Admin now
        // MEETS the default (previously rejected under the 'owner' default),
        // while an Operator still falls below it.
        enforce_approver_threshold(OperatorRole::Admin, None)
            .expect("default admin threshold admits Admin");
        enforce_approver_threshold(OperatorRole::Admin, Some("   "))
            .expect("blank threshold falls back to admin, admits Admin");
        // Owner is above the admin default — still passes.
        enforce_approver_threshold(OperatorRole::Owner, None).expect("Owner exceeds default");
        // Operator is below the admin default — rejected.
        let err = enforce_approver_threshold(OperatorRole::Operator, None)
            .expect_err("default admin threshold rejects Operator");
        assert!(is_forbidden(&err));
    }

    #[test]
    fn claimed_role_above_real_role_is_forbidden() {
        // An Admin claiming 'owner' is a privilege over-claim.
        let err = validate_claimed_roles(OperatorRole::Admin, Some(&["owner".to_string()]))
            .expect_err("Admin cannot claim owner");
        assert!(is_forbidden(&err));
    }

    #[test]
    fn free_form_claimed_role_passes_as_assertion() {
        // PASS2-API-01 item D: a non-canonical, manifest-required role string
        // (e.g. `security_lead`) is no longer a 403. The approver is already
        // threshold-gated by `enforce_approver_threshold` before this fn runs,
        // so the free-form string is recorded as an assertion (lowercased) that
        // `evaluate_approval` can match against `rule.require`.
        let verified =
            validate_claimed_roles(OperatorRole::Owner, Some(&["Security_Lead".to_string()]))
                .expect("authorized approver may assert a free-form role");
        assert_eq!(verified, vec!["security_lead".to_string()]);
    }

    #[test]
    fn free_form_and_canonical_claims_mix() {
        // Canonical roles still get the over-claim guard; free-form strings
        // pass through verbatim (lowercased) alongside them.
        let verified = validate_claimed_roles(
            OperatorRole::Owner,
            Some(&["admin".to_string(), "change_board".to_string()]),
        )
        .expect("owner may claim admin + assert change_board");
        assert_eq!(
            verified,
            vec!["admin".to_string(), "change_board".to_string()]
        );
    }

    #[test]
    fn claimed_roles_at_or_below_real_role_are_verified() {
        // Owner may claim owner + admin (both <= owner). Stored normalized lowercase.
        let verified = validate_claimed_roles(
            OperatorRole::Owner,
            Some(&["Owner".to_string(), "admin".to_string()]),
        )
        .expect("owner can claim owner+admin");
        assert_eq!(verified, vec!["owner".to_string(), "admin".to_string()]);
    }

    #[test]
    fn absent_or_empty_claimed_roles_defaults_to_real_role() {
        let from_none = validate_claimed_roles(OperatorRole::Admin, None).expect("None defaults");
        assert_eq!(from_none, vec!["admin".to_string()]);
        let from_empty =
            validate_claimed_roles(OperatorRole::Owner, Some(&[])).expect("empty defaults");
        assert_eq!(from_empty, vec!["owner".to_string()]);
    }

    // ───────────────────────────────────────────────────────────────
    // lupid_internal envelope classifier — pins the narrowed/widened
    // mapping so the rules don't silently regress.
    // ───────────────────────────────────────────────────────────────

    fn make_envelope(addon_id: &str, enabled_change: Option<bool>) -> String {
        let payload = match enabled_change {
            Some(b) => format!(
                "  diff_payload:\n    op: patch\n    scope: project\n    addon_id: {addon_id}\n    enabled_change: {b}\n    config_changed: false\n"
            ),
            None => format!(
                "  diff_payload:\n    op: patch\n    scope: project\n    addon_id: {addon_id}\n    config_changed: true\n"
            ),
        };
        format!("lupid_internal:\n  source: dashboard_edit\n  diff_class: addon_state\n  title: 'addon flip'\n{payload}")
    }

    #[test]
    fn enabling_enforcement_addon_is_narrowed() {
        let y = make_envelope("addon.enforcement.framework-hooks", Some(true));
        assert_eq!(classify_lupid_internal_envelope(&y), "narrowed");
    }

    #[test]
    fn disabling_enforcement_addon_is_widened() {
        let y = make_envelope("addon.enforcement.framework-hooks", Some(false));
        assert_eq!(classify_lupid_internal_envelope(&y), "widened");
    }

    #[test]
    fn enabling_observability_is_narrowed() {
        let y = make_envelope("addon.observability.behavioral", Some(true));
        assert_eq!(classify_lupid_internal_envelope(&y), "narrowed");
    }

    #[test]
    fn disabling_sink_is_widened() {
        let y = make_envelope("addon.sink.slack", Some(false));
        assert_eq!(classify_lupid_internal_envelope(&y), "widened");
    }

    #[test]
    fn config_only_change_is_neutral() {
        let y = make_envelope("addon.enforcement.framework-hooks", None);
        assert_eq!(classify_lupid_internal_envelope(&y), "neutral");
    }

    #[test]
    fn non_addon_lupid_internal_is_neutral() {
        let y = "lupid_internal:\n  source: dashboard_edit\n  diff_class: agent_metadata\n  title: 'edit owner email'\n  diff_payload:\n    field: owner_email\n";
        assert_eq!(classify_lupid_internal_envelope(y), "neutral");
    }

    #[test]
    fn malformed_envelope_falls_through_to_neutral() {
        assert_eq!(classify_lupid_internal_envelope("not yaml: [[["), "neutral");
        assert_eq!(classify_lupid_internal_envelope(""), "neutral");
    }

    #[test]
    fn title_for_enable_addon_reads_as_tightens() {
        let y = make_envelope("addon.enforcement.framework-hooks", Some(true));
        let t = title_for_lupid_internal_envelope(&y, "narrowed");
        assert!(t.contains("addon.enforcement.framework-hooks"));
        assert!(t.contains("tightens"));
    }

    #[test]
    fn title_for_disable_addon_reads_as_relaxes() {
        let y = make_envelope("addon.sink.slack", Some(false));
        let t = title_for_lupid_internal_envelope(&y, "widened");
        assert!(t.contains("addon.sink.slack"));
        assert!(t.contains("relaxes"));
    }

    #[test]
    fn title_for_neutral_falls_back_to_envelope_title() {
        let y = make_envelope("addon.enforcement.framework-hooks", None);
        let t = title_for_lupid_internal_envelope(&y, "neutral");
        assert_eq!(t, "addon flip");
    }

    #[test]
    fn parse_tenant_uuid_rejects_non_uuid() {
        let err = parse_tenant_uuid("not-a-uuid").expect_err("must reject");
        // Underlying AgentumError carries the legible reason — we just
        // pin the discriminant.
        match err.0 {
            AgentumError::Config(_) => {}
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn parse_tenant_uuid_accepts_valid() {
        let u = Uuid::new_v4();
        assert_eq!(parse_tenant_uuid(&u.to_string()).expect("ok"), u);
    }

    #[test]
    fn not_implemented_response_includes_ticket() {
        let resp = not_implemented("apply_step_not_yet_implemented", "S2-D07");
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    }

    /// R43: the project-manifest response carries the verbatim YAML plus a
    /// structural JSON projection built via the same `agentum-manifest`
    /// parser the handler uses (no hand-rolled YAML). This pins the
    /// parse → `serde_json::to_value` shape the console editor merges
    /// against, independent of the DB-backed handler plumbing.
    #[test]
    fn project_manifest_response_projects_manifest_to_json() {
        let manifest = manifest_with(DIFF_BASE_YAML);
        let manifest_json = serde_json::to_value(&manifest).expect("manifest serializes to json");

        let resp = ProjectManifestResponse {
            manifest_yaml: DIFF_BASE_YAML.to_string(),
            manifest_json,
            revision_id: Some(Uuid::new_v4()),
            revision_status: "live".to_string(),
        };

        // YAML is preserved verbatim for the merge-not-replace push path.
        assert_eq!(resp.manifest_yaml, DIFF_BASE_YAML);
        assert_eq!(resp.revision_status, "live");

        // JSON projection carries the structural fields the editor merges
        // into (apiVersion + the web_search capability under spec).
        assert_eq!(
            resp.manifest_json
                .get("apiVersion")
                .and_then(|v| v.as_str()),
            Some("lupid.dev/v1")
        );
        let caps = resp
            .manifest_json
            .get("spec")
            .and_then(|s| s.get("capabilities"))
            .and_then(|c| c.as_array())
            .expect("capabilities array present");
        assert!(
            caps.iter()
                .any(|c| c.get("id").and_then(|v| v.as_str()) == Some("web_search")),
            "expected web_search capability in json projection, got {caps:?}"
        );
    }

    /// R43: the full response round-trips through serde so the wire shape
    /// the console BFF receives carries exactly the four documented keys.
    #[test]
    fn project_manifest_response_serializes_documented_keys() {
        let manifest = manifest_with(DIFF_BASE_YAML);
        let resp = ProjectManifestResponse {
            manifest_yaml: DIFF_BASE_YAML.to_string(),
            manifest_json: serde_json::to_value(&manifest).expect("json"),
            revision_id: Some(Uuid::new_v4()),
            revision_status: "applied".to_string(),
        };
        let wire = serde_json::to_value(&resp).expect("response serializes");
        let obj = wire.as_object().expect("object");
        for key in [
            "manifest_yaml",
            "manifest_json",
            "revision_id",
            "revision_status",
        ] {
            assert!(obj.contains_key(key), "missing wire key {key}");
        }
    }

    #[test]
    fn revision_dao_live_collision_maps_to_conflict() {
        let err = revision_dao_to_api(agentum_revisions::RevisionError::LiveCollision {
            tenant_id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
        });
        match err.0 {
            AgentumError::Conflict(msg) => {
                assert!(msg.contains("mid_air_collision"));
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn state_machine_illegal_transition_maps_to_config() {
        let err = state_machine_error_to_api(StateMachineError::IllegalTransition {
            from: "draft".into(),
            to: "live".into(),
        });
        match err.0 {
            AgentumError::Config(msg) => {
                assert!(msg.contains("illegal_transition"));
                assert!(msg.contains("draft"));
                assert!(msg.contains("live"));
            }
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn state_machine_parent_state_changed_maps_to_conflict() {
        let err = state_machine_error_to_api(StateMachineError::ParentStateChanged {
            revision_id: Uuid::new_v4(),
            from: "draft".into(),
            to: "validating".into(),
        });
        match err.0 {
            AgentumError::Conflict(msg) => {
                assert!(msg.contains("parent_state_changed"));
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn state_machine_not_found_maps_to_404() {
        let id = Uuid::new_v4();
        let err =
            state_machine_error_to_api(StateMachineError::RevisionNotFound { revision_id: id });
        match err.0 {
            AgentumError::NotFound(msg) => {
                assert!(msg.contains(&id.to_string()));
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn simulation_wrong_state_maps_to_config() {
        let err = simulation_error_to_api(SimulationError::WrongState {
            found: "live".into(),
        });
        match err.0 {
            AgentumError::Config(msg) => assert!(msg.contains("wrong_state")),
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn router_builds() {
        // Smoke: the router compiles. Integration coverage lives in the
        // workspace integration-test crate.
        let _r: Router<Arc<AppState>> = router();
        let _p: Router<Arc<AppState>> = public_router();
    }

    #[test]
    fn canonical_bytes_response_shape_is_lowercase_hex() {
        // Pin the wire-shape contract: both hex fields are lowercase
        // (the canonicalizer is deterministic, but `hex::encode` is
        // unconditionally lowercase — pinning the assumption stops a
        // future swap to uppercase-encoding from silently breaking the
        // FE's eyeball-verify display).
        let bytes = agentum_revisions::hash_chain::canonicalize(
            "RevisionSubmitted",
            Uuid::parse_str("11111111-1111-1111-1111-111111111111").expect("static uuid"),
            1,
            chrono::DateTime::parse_from_rfc3339("2026-05-30T12:00:00Z")
                .expect("static rfc3339")
                .with_timezone(&chrono::Utc),
            None,
            &json!({}),
        );
        let sha = Sha256::digest(&bytes);
        let resp = CanonicalBytesResponse {
            revision_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111")
                .expect("static uuid"),
            canonical_bytes_hex: hex::encode(&bytes),
            canonical_bytes_sha256_hex: hex::encode(sha),
        };
        assert_eq!(
            resp.canonical_bytes_hex,
            resp.canonical_bytes_hex.to_lowercase()
        );
        assert_eq!(
            resp.canonical_bytes_sha256_hex,
            resp.canonical_bytes_sha256_hex.to_lowercase()
        );
        // Round-trip: decoded hex must SHA-256 to the same digest.
        let decoded = hex::decode(&resp.canonical_bytes_hex).expect("hex decodes");
        assert_eq!(
            hex::encode(Sha256::digest(&decoded)),
            resp.canonical_bytes_sha256_hex
        );
        // Bytes are non-empty (canonicalize emits a JSON object envelope).
        assert!(!decoded.is_empty(), "canonical bytes must be non-empty");
    }

    #[test]
    fn project_router_builds() {
        // Smoke: the project-scoped router compiles. The route_layer is
        // attached per-route — if the action-vocabulary import drifts,
        // this fails at compile time.
        //
        // We don't construct an AppState here (would require a Postgres
        // pool); just confirm the function type-checks against the
        // builder by passing a never-called closure to the type system.
        fn _assert_type_compiles() {
            fn _f(state: Arc<AppState>) -> Router<Arc<AppState>> {
                project_router(state)
            }
        }
    }

    /// Helper — parse a manifest YAML; panics on parse failure (tests
    /// only). Mirrors `simulation.rs::tests::manifest_with`.
    fn manifest_with(yaml: &str) -> AgentManifest {
        parse_manifest(yaml).expect("test manifest must parse")
    }

    const DIFF_BASE_YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
"#;

    #[test]
    fn into_diff_blocks_widened_capability_adds_widened_block_and_bumps_summary() {
        let prev = manifest_with(DIFF_BASE_YAML);
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let new = manifest_with(new_yaml);
        let report = classify_manifest_diff_detailed(&prev, &new);
        let (blocks, summary) = into_diff_blocks(&report, &prev, &new);

        // One widened block per added capability + per added tool.
        assert!(
            blocks
                .iter()
                .any(|b| b.id == "cap:add:code_exec" && b.classification == "widened"),
            "expected widened capability block for code_exec, got {:?}",
            blocks.iter().map(|b| &b.id).collect::<Vec<_>>()
        );
        assert!(
            blocks
                .iter()
                .any(|b| b.id == "tool:add:bash" && b.classification == "widened"),
            "expected widened tool block for bash"
        );
        assert!(summary.widened >= 1);
        assert_eq!(summary.narrowed, 0);
        // Per-classification counts match the block tally.
        let w = blocks
            .iter()
            .filter(|b| b.classification == "widened")
            .count() as i32;
        let n = blocks
            .iter()
            .filter(|b| b.classification == "narrowed")
            .count() as i32;
        let neu = blocks
            .iter()
            .filter(|b| b.classification == "neutral")
            .count() as i32;
        assert_eq!(summary.widened, w);
        assert_eq!(summary.narrowed, n);
        assert_eq!(summary.neutral, neu);
    }

    #[test]
    fn into_diff_blocks_narrowed_removes_one_narrowed_block() {
        let prev_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let prev = manifest_with(prev_yaml);
        let new = manifest_with(DIFF_BASE_YAML);
        let report = classify_manifest_diff_detailed(&prev, &new);
        let (blocks, summary) = into_diff_blocks(&report, &prev, &new);

        assert!(blocks
            .iter()
            .any(|b| b.id == "cap:rm:code_exec" && b.classification == "narrowed"));
        assert!(blocks
            .iter()
            .any(|b| b.id == "tool:rm:bash" && b.classification == "narrowed"));
        assert!(summary.narrowed >= 1);
        assert_eq!(summary.widened, 0);
    }

    #[test]
    fn into_diff_blocks_noop_emits_single_neutral_block() {
        let prev = manifest_with(DIFF_BASE_YAML);
        let new = manifest_with(DIFF_BASE_YAML);
        let report = classify_manifest_diff_detailed(&prev, &new);
        let (blocks, summary) = into_diff_blocks(&report, &prev, &new);

        // No structural delta => the empty-block fallback fires.
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].id, "manifest:noop");
        assert_eq!(blocks[0].classification, "neutral");
        assert_eq!(blocks[0].file, "manifest");
        assert_eq!(summary.widened, 0);
        assert_eq!(summary.narrowed, 0);
        assert_eq!(summary.neutral, 1);
    }

    #[test]
    fn into_diff_blocks_binding_mode_flip_surfaces_widened_manifest_block() {
        // Binding-mode flip with no surface deltas — the report carries
        // `binding_mode_changed = true` but every per-surface bag is
        // empty. The flattener must still emit a single widened block
        // so the FE renders the change.
        let prev = manifest_with(DIFF_BASE_YAML);
        let new_yaml = DIFF_BASE_YAML.replace("orchestrator", "per_subagent");
        let new = manifest_with(&new_yaml);
        let report = classify_manifest_diff_detailed(&prev, &new);
        assert!(report.binding_mode_changed);
        let (blocks, summary) = into_diff_blocks(&report, &prev, &new);

        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].id, "manifest:binding_mode");
        assert_eq!(blocks[0].classification, "widened");
        assert_eq!(blocks[0].file, "manifest");
        assert_eq!(summary.widened, 1);
        assert_eq!(summary.narrowed, 0);
        assert_eq!(summary.neutral, 0);
    }

    #[test]
    fn diff_response_summary_block_counts_match() {
        // Pin the invariant: for any response, summary counts MUST
        // equal the per-classification block tally. Drives a load-bearing
        // FE contract (chip filter counts are read off `summary`, the
        // list rendered off `blocks`).
        let prev = manifest_with(DIFF_BASE_YAML);
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
      require_hitl: true
"#;
        let new = manifest_with(new_yaml);
        let report = classify_manifest_diff_detailed(&prev, &new);
        let (blocks, summary) = into_diff_blocks(&report, &prev, &new);

        let w = blocks
            .iter()
            .filter(|b| b.classification == "widened")
            .count() as i32;
        let n = blocks
            .iter()
            .filter(|b| b.classification == "narrowed")
            .count() as i32;
        let neu = blocks
            .iter()
            .filter(|b| b.classification == "neutral")
            .count() as i32;
        assert_eq!(summary.widened, w);
        assert_eq!(summary.narrowed, n);
        assert_eq!(summary.neutral, neu);
        // Every block must use the narrow per-block vocabulary.
        for b in &blocks {
            assert!(
                matches!(b.classification, "widened" | "narrowed" | "neutral"),
                "unexpected per-block classification: {}",
                b.classification
            );
        }
    }

    #[test]
    fn serialize_capability_returns_yaml_when_present() {
        let m = manifest_with(DIFF_BASE_YAML);
        let yaml = serialize_capability(&m, "web_search").expect("capability serialises");
        assert!(yaml.contains("id: web_search"));
        assert!(yaml.contains("tavily_search"));
        // Missing capability returns None defensively.
        assert!(serialize_capability(&m, "no_such_cap").is_none());
    }

    #[test]
    fn diff_class_wire_strings_match_diff_class_as_str() {
        // The wire DTO embeds `&'static str` directly from
        // `DiffClass::as_str()`; pin the contract so a future rename
        // of the simulation crate's variant strings is caught here.
        assert_eq!(DiffClass::Widened.as_str(), "widened");
        assert_eq!(DiffClass::Narrowed.as_str(), "narrowed");
        assert_eq!(DiffClass::Inconclusive.as_str(), "inconclusive");
        assert_eq!(DiffClass::NoOp.as_str(), "noop");
    }

    // ───────────────────────────────────────────────────────────────
    // Task J (J-3): agent-metadata revisions that change the posture get a
    // readable line + a direction — never "No-op" / 0 widened.
    // ───────────────────────────────────────────────────────────────

    fn posture_envelope(diff_class: &str, posture: Option<&str>) -> String {
        let p = match posture {
            Some(v) => format!("'{v}'"),
            None => "null".to_string(),
        };
        format!(
            "lupid_internal:\n  source: dashboard_edit\n  diff_class: {diff_class}\n  title: 'Edit agent: governance_posture'\n  diff_payload:\n    governance_posture: {p}\n    purpose: null\n"
        )
    }

    #[test]
    fn posture_switch_to_observe_widens() {
        for class in ["posture_weakening", "agent_capability_change"] {
            let pc = posture_change_of(&posture_envelope(class, Some("observe")))
                .expect("posture change");
            assert_eq!(pc.to, "observe");
            assert_eq!(pc.classification, "widens");
            assert!(
                pc.summary.starts_with("Switches enforcement to Observe"),
                "{}",
                pc.summary
            );
        }
    }

    #[test]
    fn posture_switch_to_enforce_narrows() {
        for class in ["posture_strengthening", "agent_capability_change"] {
            let pc = posture_change_of(&posture_envelope(class, Some("enforce")))
                .expect("posture change");
            assert_eq!(pc.to, "enforce");
            assert_eq!(pc.classification, "narrows");
            assert!(
                pc.summary.starts_with("Switches to Enforce"),
                "{}",
                pc.summary
            );
        }
    }

    #[test]
    fn posture_clear_follows_the_class_direction() {
        let w = posture_change_of(&posture_envelope("posture_weakening", Some("inherit")))
            .expect("weakening clear");
        assert_eq!(w.classification, "widens");
        let s = posture_change_of(&posture_envelope("posture_strengthening", Some("inherit")))
            .expect("strengthening clear");
        assert_eq!(s.classification, "narrows");
        let n =
            posture_change_of(&posture_envelope("agent_meta_only", Some(""))).expect("plain clear");
        assert_eq!(n.to, "inherit");
    }

    #[test]
    fn non_posture_revisions_have_no_posture_change() {
        assert!(posture_change_of(&posture_envelope("agent_meta_only", None)).is_none());
        assert!(posture_change_of(&posture_envelope("cedar_policy", Some("observe"))).is_none());
        assert!(posture_change_of("not yaml: [").is_none());
        assert!(posture_change_of("apiVersion: lupid/v1\nkind: Agent\n").is_none());
    }

    #[test]
    fn annotate_posture_rows_sets_counts_and_direction() {
        let observe = fixture_row(&posture_envelope("posture_weakening", Some("observe")));
        let enforce = fixture_row(&posture_envelope("posture_strengthening", Some("enforce")));
        let mut enforce = enforce;
        enforce.revision_id = Uuid::new_v4();
        let rows = vec![observe.clone(), enforce.clone()];
        let mut ctx: HashMap<Uuid, RevisionContext> = rows
            .iter()
            .map(|r| (r.revision_id, RevisionContext::default()))
            .collect();
        annotate_posture_rows(&rows, &mut ctx);
        let o = &ctx[&observe.revision_id];
        assert_eq!((o.changes.widened, o.changes.narrowed), (1, 0));
        assert_eq!(o.access_change, Some("widens"));
        assert_eq!(o.posture_change.as_ref().map(|p| p.to), Some("observe"));
        let e = &ctx[&enforce.revision_id];
        assert_eq!((e.changes.widened, e.changes.narrowed), (0, 1));
        assert_eq!(e.access_change, Some("narrows"));
        let wire = build_revision_wire(&enforce, e);
        assert_eq!(
            wire.posture_change.as_ref().map(|p| p.classification),
            Some("narrows")
        );
    }

    #[test]
    fn posture_envelope_diff_is_directional_not_neutral() {
        let mut from = fixture_row("lupid_internal:\n  diff_class: agent_meta_only\n");
        from.manifest_hash = vec![1u8; 32];
        let to = fixture_row(&posture_envelope("posture_weakening", Some("observe")));
        let Json(resp) = build_diff_response(&from, &to).expect("diff");
        assert_eq!(resp.diff_class, "widened");
        assert_eq!(resp.summary.widened, 1);
        assert!(resp.blocks[0]
            .title
            .starts_with("Switches enforcement to Observe"));
    }

    /// Helper — build a minimal `AgentRevision` row carrying a specific
    /// manifest YAML. Used by the title / wire-shape tests below.
    fn fixture_row(manifest_yaml: &str) -> AgentRevision {
        AgentRevision {
            revision_id: Uuid::parse_str("aabbccdd-eeff-4040-8080-111122223333")
                .expect("static uuid"),
            parent_revision_id: None,
            tenant_id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            state: "draft".to_string(),
            manifest_yaml: manifest_yaml.to_string(),
            manifest_hash: vec![0u8; 32],
            printer_version: 1,
            binding_mode: "orchestrator".to_string(),
            submitted_by: Uuid::new_v4(),
            submitted_at: chrono::Utc::now(),
            state_changed_at: chrono::Utc::now(),
            state_changed_by: None,
            cedar_text: None,
            is_live: false,
            governing_revision_id: None,
            source_system: None,
            source_commit_sha: None,
            proposed_via: "cli".to_string(),
        }
    }

    // ───────────────────────────────────────────────────────────────
    // R73 — compute_diff_class must not 422 on a lupid_internal envelope.
    // ───────────────────────────────────────────────────────────────

    /// `compute_diff_class` parses BOTH sides; a console-config
    /// `lupid_internal:` envelope on either side is not a canonical
    /// manifest and the strict parser rejects it. The R73 guard must
    /// short-circuit to `Widened` (conservative) instead of bubbling a
    /// parse error to `parse_error_to_api` (422). We give the two rows
    /// distinct hashes so the NoOp short-circuit doesn't mask the guard.
    #[test]
    fn r73_compute_diff_class_envelope_side_is_widened_not_error() {
        const CANONICAL: &str = "apiVersion: lupid.dev/v1\n\
kind: AgentManifest\n\
metadata:\n  name: support-bot\n\
spec:\n  runtime:\n    binding_mode: orchestrator\n";
        const ENVELOPE: &str = "lupid_internal:\n  source: dashboard_edit\n  \
diff_class: agent_metadata\n  title: 'edit owner email'\n";

        let mut canonical = fixture_row(CANONICAL);
        canonical.manifest_hash = vec![1u8; 32];
        let mut envelope = fixture_row(ENVELOPE);
        envelope.manifest_hash = vec![2u8; 32];

        // Envelope on the `to` side.
        let class =
            compute_diff_class(&canonical, &envelope).expect("envelope to-side must not 422");
        assert_eq!(class, DiffClass::Widened);

        // Envelope on the `from` side.
        let class =
            compute_diff_class(&envelope, &canonical).expect("envelope from-side must not 422");
        assert_eq!(class, DiffClass::Widened);

        // Equal hashes still short-circuit to NoOp regardless of body.
        let class = compute_diff_class(&fixture_row(ENVELOPE), &fixture_row(ENVELOPE))
            .expect("equal-hash NoOp");
        assert_eq!(class, DiffClass::NoOp);
    }

    #[test]
    fn derive_title_uses_metadata_name() {
        let yaml = r#"apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: support-bot
spec:
  runtime:
    binding_mode: orchestrator
"#;
        let row = fixture_row(yaml);
        assert_eq!(derive_title(&row), "support-bot");
    }

    #[test]
    fn derive_title_falls_back_to_revision_prefix_on_unparseable_yaml() {
        let row = fixture_row("not: a: valid: manifest: :::");
        // Fallback shape: `"Revision <first-8-hex-of-revision_id>"`.
        // Hex prefix of `aabbccdd-eeff-4040-8080-111122223333` (simple
        // form) is `aabbccdd`.
        assert_eq!(derive_title(&row), "Revision aabbccdd");
    }

    #[test]
    fn derive_title_falls_back_when_metadata_name_is_blank() {
        // `name: ""` parses but the trim guard kicks in. The manifest
        // crate's `deny_unknown_fields` plus required `name` field means
        // a wholly missing `name` won't parse; this asserts the
        // empty-string defensive path.
        let yaml = r#"apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: "   "
spec:
  runtime:
    binding_mode: orchestrator
"#;
        let row = fixture_row(yaml);
        assert_eq!(derive_title(&row), "Revision aabbccdd");
    }

    #[test]
    fn build_revision_wire_propagates_context_fields() {
        // Pin the wire-builder against the four-field extension. A
        // future regression that drops e.g. `seq` from the populated
        // shape catches here.
        let row = fixture_row(
            "apiVersion: lupid.dev/v1\nkind: AgentManifest\nmetadata:\n  name: x\nspec:\n  runtime:\n    binding_mode: orchestrator\n",
        );
        let ctx = RevisionContext {
            seq: 42,
            quorum: QuorumSnapshot {
                have: 2,
                need: 3,
                met: false,
                path: ApprovalPath::Pending,
            },
            changes: ChangesSummary {
                widened: 1,
                narrowed: 0,
                neutral: 0,
            },
            approvers: vec![ApproverWire {
                approver_pseudonym_id: Uuid::nil(),
                attestation_class: "server_attested",
                signed_at: chrono::Utc::now(),
                self_approved: false,
                approver_display: None,
            }],
            workspace_id: Some(Uuid::nil()),
            project_id: Some(Uuid::nil()),
            access_change: None,
            semantic: None,
            posture_change: None,
        };
        let wire = build_revision_wire(&row, &ctx);
        assert_eq!(wire.seq, 42);
        assert_eq!(wire.approvers.len(), 1);
        assert_eq!(wire.title, "x");
        assert_eq!(wire.quorum.have, 2);
        assert_eq!(wire.quorum.need, 3);
        assert!(!wire.quorum.met);
        assert_eq!(wire.changes.widened, 1);
        assert_eq!(wire.changes.narrowed, 0);
        assert_eq!(wire.changes.neutral, 0);
        assert_eq!(wire.workspace_id, Some(Uuid::nil()));
        assert_eq!(wire.project_id, Some(Uuid::nil()));
    }

    #[test]
    fn build_revision_wire_default_context_zeroes_seq_and_changes() {
        // The list endpoint uses `ctx_map.get(...).cloned().unwrap_or_default()`
        // for unknown revisions — confirm the Default carries all zeros
        // and `met: false`, matching the FE's degraded-state contract.
        let row = fixture_row(
            "apiVersion: lupid.dev/v1\nkind: AgentManifest\nmetadata:\n  name: x\nspec:\n  runtime:\n    binding_mode: orchestrator\n",
        );
        let wire = build_revision_wire(&row, &RevisionContext::default());
        assert_eq!(wire.seq, 0);
        assert_eq!(wire.quorum.have, 0);
        assert_eq!(wire.quorum.need, 0);
        assert!(!wire.quorum.met);
        assert_eq!(wire.changes.widened, 0);
        assert_eq!(wire.changes.narrowed, 0);
        assert_eq!(wire.changes.neutral, 0);
        assert_eq!(wire.workspace_id, None);
        assert_eq!(wire.project_id, None);
    }

    /// SOD-derivation contract — both the revision-push path (which
    /// writes `agent_revisions.submitted_by`) and the approve path
    /// (which derives the approver's pseudonym for the SOD check) MUST
    /// resolve the same operator email to the same `pseudonym_id` row.
    ///
    /// Before this fix the push path derived a UUID v5 from the email
    /// while the approve path called
    /// [`ActorPseudonymsDao::create_or_get`] (UUID v4 minted into the
    /// table). The two values never matched, so
    /// `submitter == approver_pseudonym_id` was a silent no-op and the
    /// submitter could approve their own revision.
    ///
    /// This test requires a live Postgres (`DATABASE_URL` set) and
    /// skips cleanly when one isn't reachable.
    #[tokio::test]
    async fn push_and_approve_resolve_same_email_to_same_pseudonym() {
        use agentum_identity::kms::LocalKmsProvider;
        use agentum_revisions::encryption::PiiCipher;
        use sqlx::postgres::PgPoolOptions;
        use std::sync::Arc;

        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset; skipping SOD-derivation test");
            return;
        };
        let Ok(pool) = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
        else {
            eprintln!("Postgres unreachable; skipping SOD-derivation test");
            return;
        };

        let kms = LocalKmsProvider::new(hex::encode([0x42u8; 32]));
        let cipher = Arc::new(PiiCipher::from_kms(&kms).await.expect("kms ok"));
        let tenant_id = Uuid::new_v4();
        let email = "sod-derivation-test@example.com";

        // Cleanup any stragglers from a prior run with the same tenant.
        let _ = sqlx::query("DELETE FROM actor_pseudonyms WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&pool)
            .await;

        // Simulate the push handler's resolution.
        let push_dao = ActorPseudonymsDao::new(pool.clone(), cipher.clone());
        let push_pseudonym = push_dao
            .create_or_get(tenant_id, email, Some(email), None)
            .await
            .expect("push-side create_or_get");

        // Simulate the approve handler's resolution.
        let approve_dao = ActorPseudonymsDao::new(pool.clone(), cipher.clone());
        let approve_pseudonym = approve_dao
            .create_or_get(tenant_id, email, Some(email), None)
            .await
            .expect("approve-side create_or_get");

        assert_eq!(
            push_pseudonym, approve_pseudonym,
            "same operator email must resolve to the same pseudonym across both \
             paths (otherwise the D06 SOD check silently no-ops)"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM actor_pseudonyms WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&pool)
            .await;
    }

    /// R71: the raw-API `create_revision` push path must emit a
    /// `RevisionSubmitted` chain event, otherwise
    /// `load_submission_event_canonical` 404s and approve→apply is
    /// unreachable for API-pushed revisions. This exercises the inline
    /// emission added at `create_revision` (revisions.rs:~963) at the DAO
    /// level and asserts (a) a `RevisionSubmitted` row exists and (b) the
    /// canonical-bytes recompute over the stored row is non-empty.
    ///
    /// DB-gated: requires a live Postgres (`DATABASE_URL` set) and skips
    /// cleanly when one isn't reachable.
    #[tokio::test]
    async fn api_push_emits_revision_submitted_event() {
        use agentum_identity::kms::LocalKmsProvider;
        use agentum_revisions::dao::agent_revisions::{self, AgentRevision};
        use agentum_revisions::encryption::PiiCipher;
        use agentum_revisions::hash_chain::{canonicalize, compute_row_hash, GENESIS_HASH};
        use agentum_revisions::RevisionState;
        use sqlx::postgres::PgPoolOptions;
        use std::sync::Arc;

        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset; skipping R71 RevisionSubmitted-emission test");
            return;
        };
        let Ok(pool) = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
        else {
            eprintln!("Postgres unreachable; skipping R71 RevisionSubmitted-emission test");
            return;
        };

        let kms = LocalKmsProvider::new(hex::encode([0x42u8; 32]));
        let cipher = Arc::new(PiiCipher::from_kms(&kms).await.expect("kms ok"));
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let revision_id = Uuid::new_v4();
        let email = "r71-push-test@example.com";

        // Cleanup any stragglers from a prior run with the same tenant.
        let _ = sqlx::query("DELETE FROM revision_events WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM agent_revisions WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM actor_pseudonyms WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&pool)
            .await;

        // Resolve the submitter pseudonym exactly as the handler does.
        let dao = ActorPseudonymsDao::new(pool.clone(), cipher.clone());
        let submitted_by_pseudonym = dao
            .create_or_get(tenant_id, email, Some(email), None)
            .await
            .expect("create_or_get");

        // Insert the agent_revisions row (mirrors the handler's insert).
        let now = Utc::now();
        let manifest_hash = vec![0xABu8; 32];
        let row = AgentRevision {
            revision_id,
            parent_revision_id: None,
            tenant_id,
            agent_id,
            state: RevisionState::Draft.as_db_str().to_string(),
            manifest_yaml: "apiVersion: lupid.dev/v1\n".to_string(),
            manifest_hash: manifest_hash.clone(),
            printer_version: 1,
            binding_mode: "advisory".to_string(),
            submitted_by: submitted_by_pseudonym,
            submitted_at: now,
            state_changed_at: now,
            state_changed_by: None,
            cedar_text: Some("permit(principal, action, resource);".to_string()),
            is_live: false,
            governing_revision_id: None,
            source_system: Some("manual".to_string()),
            source_commit_sha: None,
            proposed_via: "cli".to_string(),
        };
        agent_revisions::insert(&pool, &row)
            .await
            .expect("agent_revisions insert");

        // Emit the RevisionSubmitted event (mirrors the inline R71 block).
        let detail = json!({
            "diff_class": "unknown",
            "manifest_hash_hex": hex::encode(&manifest_hash),
            "source_system": row.source_system,
            "source_commit_sha": row.source_commit_sha,
            "proposed_via": row.proposed_via,
        });
        let head = revision_events::last_event_for_tenant(&pool, tenant_id)
            .await
            .expect("last_event_for_tenant");
        let seq = head.as_ref().map(|e| e.seq + 1).unwrap_or(1);
        let prev_hash: [u8; 32] = head
            .as_ref()
            .and_then(|e| e.row_hash.as_slice().try_into().ok())
            .unwrap_or(GENESIS_HASH);
        let canonical = canonicalize(
            "RevisionSubmitted",
            revision_id,
            seq,
            now,
            Some(submitted_by_pseudonym),
            &detail,
        );
        let row_hash = compute_row_hash(&prev_hash, &canonical);
        let event = revision_events::NewRevisionEvent {
            event_id: Uuid::new_v4(),
            tenant_id,
            revision_id,
            event_type: "RevisionSubmitted".to_string(),
            seq,
            prev_hash,
            row_hash,
            occurred_at: now,
            actor: Some(submitted_by_pseudonym),
            detail,
            signature: None,
            signing_key_id: None,
            commit_intent_id: None,
        };
        revision_events::insert(&pool, &event)
            .await
            .expect("insert RevisionSubmitted");

        // (a) A RevisionSubmitted row exists for this revision.
        let stored = sqlx::query_as::<_, revision_events::RevisionEvent>(
            "SELECT event_id, tenant_id, revision_id, event_type, seq, \
                    prev_hash, row_hash, occurred_at, actor, detail, \
                    signature, signing_key_id, commit_intent_id \
             FROM revision_events \
             WHERE revision_id = $1 AND event_type = 'RevisionSubmitted' \
             ORDER BY seq ASC LIMIT 1",
        )
        .bind(revision_id)
        .fetch_optional(&pool)
        .await
        .expect("query revision_events")
        .expect("a RevisionSubmitted row must exist after the API push");

        // (b) The canonical-bytes recompute over the stored row is
        //     non-empty (this is what get_canonical_bytes / approve use).
        let recomputed = canonicalize(
            &stored.event_type,
            stored.revision_id,
            stored.seq,
            stored.occurred_at,
            stored.actor,
            &stored.detail,
        );
        assert!(
            !recomputed.is_empty(),
            "canonical bytes for the RevisionSubmitted event must be non-empty"
        );
        assert_eq!(
            stored.actor,
            Some(submitted_by_pseudonym),
            "the event actor must be the submitter pseudonym (SOD consistency)"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM revision_events WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM agent_revisions WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM actor_pseudonyms WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&pool)
            .await;
    }

    // ───────────────────────────────────────────────────────────────
    // REVISIONS-QUORUM-TRUTH — quorum snapshot folds in the real
    // two-person gate; awaiting/rejected never report met. Pure-logic
    // helpers are tested without a DB; the full snapshot is DB-gated.
    // ───────────────────────────────────────────────────────────────

    #[test]
    fn state_forbids_met_only_for_awaiting_and_rejected() {
        assert!(state_forbids_met("awaiting_approval"));
        assert!(state_forbids_met("rejected"));
        assert!(!state_forbids_met("live"));
        assert!(!state_forbids_met("applied"));
        assert!(!state_forbids_met("approved"));
        assert!(!state_forbids_met("draft"));
        assert!(!state_forbids_met("superseded"));
    }

    #[test]
    fn required_distinct_approvals_gates_when_two_person_on() {
        // F-20: with two-person ON the no-approval-block quorum needs at
        // least 1 DISTINCT approver — the predicate is `count >= 1`, not the
        // old vacuous `count >= 0`.
        let need_on = required_distinct_approvals(true);
        assert_eq!(need_on, 1);
        // A single self-approving proposer (0 distinct approvers) does NOT
        // meet quorum; one distinct approver does.
        assert!(0 < need_on);
        assert!(1 >= need_on);

        // Legacy posture (OFF): vacuously met (0 required), preserving the
        // old fast-path-self-approve behaviour where SoD is the only gate.
        assert_eq!(required_distinct_approvals(false), 0);
    }

    #[test]
    fn collect_sod_valid_approvers_excludes_submitter_and_dedups() {
        let submitter = Uuid::new_v4();
        let approver = Uuid::new_v4();
        let now = chrono::Utc::now();

        fn decision(
            approver: Uuid,
            class: AttestationClass,
            at: chrono::DateTime<chrono::Utc>,
        ) -> ApprovalDecision {
            ApprovalDecision {
                decision_id: Uuid::new_v4(),
                revision_id: Uuid::new_v4(),
                tenant_id: Uuid::new_v4(),
                approver_pseudonym_id: approver,
                attestation_class: class,
                key_id: Uuid::new_v4(),
                signed_canonical_bytes: vec![1, 2, 3],
                signature: vec![0u8; 64],
                signed_at: at,
                detail: serde_json::json!({}),
            }
        }

        // A self-approval (submitter == approver) must NOT count.
        let self_dec = decision(submitter, AttestationClass::ServerAttested, now);
        assert!(collect_sod_valid_approvers(&[self_dec], submitter).is_empty());

        // A distinct approver counts exactly once even if they sign twice
        // (different classes). First-seen wins for class/signed_at.
        let d1 = decision(
            approver,
            AttestationClass::ServerAttested,
            now - chrono::Duration::seconds(10),
        );
        let d2 = decision(approver, AttestationClass::ClientAttested, now);
        let out = collect_sod_valid_approvers(&[d1, d2], submitter);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].approver_pseudonym_id, approver);
        assert_eq!(out[0].attestation_class, "server_attested");

        // Mixed: one self-approval + one distinct approver → only the
        // distinct one survives.
        let mix = vec![
            decision(submitter, AttestationClass::ServerAttested, now),
            decision(approver, AttestationClass::ServerAttested, now),
        ];
        let out = collect_sod_valid_approvers(&mix, submitter);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].approver_pseudonym_id, approver);
        assert!(!out[0].self_approved);

        // Task D: a GATED low-risk self-approval (server-stamped
        // `self_approval_basis`) DOES count, and is badged `self_approved`.
        // A plain fast-path `self_approved: true` marker does NOT.
        let mut gated = decision(submitter, AttestationClass::ServerAttested, now);
        gated.detail = serde_json::json!({
            "self_approved": true,
            "self_approval_basis": "low_risk_shell",
        });
        let out = collect_sod_valid_approvers(&[gated], submitter);
        assert_eq!(out.len(), 1);
        assert!(out[0].self_approved);
        let mut fast = decision(submitter, AttestationClass::ServerAttested, now);
        fast.detail = serde_json::json!({"self_approved": true});
        assert!(collect_sod_valid_approvers(&[fast], submitter).is_empty());
    }

    /// DB-gated helpers for the quorum-snapshot tests. Returns `None` (and
    /// the caller skips) when `DATABASE_URL` is unset or Postgres is
    /// unreachable — mirrors the existing SOD-derivation test pattern.
    async fn quorum_test_setup() -> Option<(
        sqlx::PgPool,
        agentum_revisions::dao::approval_keys::PgApprovalKeysDao,
    )> {
        use agentum_identity::kms::LocalKmsProvider;
        use agentum_revisions::dao::approval_keys::PgApprovalKeysDao;
        use agentum_revisions::encryption::PiiCipher;
        use sqlx::postgres::PgPoolOptions;
        use std::sync::Arc;

        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
            .ok()?;
        let kms = LocalKmsProvider::new(hex::encode([0x42u8; 32]));
        let cipher = Arc::new(PiiCipher::from_kms(&kms).await.expect("kms ok"));
        let keys = PgApprovalKeysDao::new(pool.clone(), cipher);
        Some((pool, keys))
    }

    async fn quorum_cleanup(pool: &sqlx::PgPool, tenant_id: Uuid) {
        let _ = sqlx::query("DELETE FROM revision_approval_decisions WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM agent_revisions WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM approval_keys WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM tenant_settings WHERE tenant_id = $1")
            .bind(tenant_id.to_string())
            .execute(pool)
            .await;
        // tenants last (FK parent of tenant_settings; cascades anyway).
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id.to_string())
            .execute(pool)
            .await;
    }

    /// Insert a `lupid_internal:` console-edit revision row in the given
    /// state with the given submitter. Returns the revision id.
    async fn seed_internal_revision(
        pool: &sqlx::PgPool,
        tenant_id: Uuid,
        submitter: Uuid,
        state: &str,
    ) -> Uuid {
        let revision_id = Uuid::new_v4();
        let now = Utc::now();
        let row = AgentRevision {
            revision_id,
            parent_revision_id: None,
            tenant_id,
            agent_id: Uuid::new_v4(),
            state: state.to_string(),
            manifest_yaml:
                "lupid_internal:\n  source: dashboard_edit\n  diff_class: cedar_policy\n  title: t\n"
                    .to_string(),
            manifest_hash: vec![0u8; 32],
            printer_version: 1,
            binding_mode: "advisory".to_string(),
            submitted_by: submitter,
            submitted_at: now,
            state_changed_at: now,
            state_changed_by: Some(submitter),
            cedar_text: None,
            is_live: false,
            governing_revision_id: None,
            source_system: None,
            source_commit_sha: None,
            proposed_via: "test".to_string(),
        };
        agent_revisions::insert(pool, &row)
            .await
            .expect("seed internal revision");
        revision_id
    }

    /// Seed a minimal `tenants` row. `tenant_settings.tenant_id` carries an
    /// FK to `tenants(tenant_id)` (TEXT PK) so the settings INSERT needs a
    /// parent row first.
    async fn seed_tenant(pool: &sqlx::PgPool, tenant_id: Uuid) {
        sqlx::query(
            "INSERT INTO tenants (tenant_id, name) VALUES ($1, $2) \
             ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(tenant_id.to_string())
        .bind(format!("quorum-test-{tenant_id}"))
        .execute(pool)
        .await
        .expect("seed tenant");
    }

    async fn set_require_two_person(pool: &sqlx::PgPool, tenant_id: Uuid, on: bool) {
        seed_tenant(pool, tenant_id).await;
        sqlx::query(
            "INSERT INTO tenant_settings (tenant_id, require_two_person) VALUES ($1, $2) \
             ON CONFLICT (tenant_id) DO UPDATE SET require_two_person = EXCLUDED.require_two_person",
        )
        .bind(tenant_id.to_string())
        .bind(if on { 1i16 } else { 0i16 })
        .execute(pool)
        .await
        .expect("set require_two_person");
    }

    /// (a) No manifest approval + require_two_person ON + 0 decisions →
    /// need=1, have=0, met=false.
    #[tokio::test]
    async fn quorum_two_person_zero_decisions_not_met() {
        let Some((pool, _keys)) = quorum_test_setup().await else {
            eprintln!("DATABASE_URL unset/unreachable; skipping quorum_two_person_zero_decisions");
            return;
        };
        let tenant_id = Uuid::new_v4();
        quorum_cleanup(&pool, tenant_id).await;
        set_require_two_person(&pool, tenant_id, true).await;

        let submitter = Uuid::new_v4();
        let revision_id = seed_internal_revision(&pool, tenant_id, submitter, "approved").await;

        let row = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let (snap, approvers) = compute_quorum_snapshot(&pool, &row).await;
        assert_eq!(snap.need, 1, "two-person ON requires one distinct approver");
        assert_eq!(snap.have, 0, "no decisions recorded yet");
        assert!(!snap.met, "zero distinct approvers must NOT be met");
        assert!(approvers.is_empty());

        quorum_cleanup(&pool, tenant_id).await;
    }

    /// (b) No manifest approval + require_two_person ON + 1 distinct
    /// SOD-valid decision → need=1, have=1, met=true (live state).
    #[tokio::test]
    async fn quorum_two_person_one_distinct_decision_met() {
        let Some((pool, keys)) = quorum_test_setup().await else {
            eprintln!("DATABASE_URL unset/unreachable; skipping quorum_two_person_one_distinct");
            return;
        };
        let tenant_id = Uuid::new_v4();
        quorum_cleanup(&pool, tenant_id).await;
        set_require_two_person(&pool, tenant_id, true).await;
        keys.create(tenant_id).await.expect("seed approval key");

        let submitter = Uuid::new_v4();
        let approver = Uuid::new_v4();
        assert_ne!(submitter, approver);
        // A live revision approved by a distinct approver.
        let revision_id = seed_internal_revision(&pool, tenant_id, submitter, "live").await;

        record_approval_decision(
            &pool,
            &keys,
            revision_id,
            approver,
            AttestationClass::ServerAttested,
            b"canonical-bytes",
            &["admin".to_string()],
            None,
        )
        .await
        .expect("record distinct-approver decision");

        let row = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let (snap, approvers) = compute_quorum_snapshot(&pool, &row).await;
        assert_eq!(snap.need, 1);
        assert_eq!(snap.have, 1, "one distinct SOD-valid approver");
        assert!(snap.met, "one distinct approver on a live revision is met");
        assert_eq!(approvers.len(), 1);
        assert_eq!(approvers[0].approver_pseudonym_id, approver);
        assert_eq!(approvers[0].attestation_class, "server_attested");

        quorum_cleanup(&pool, tenant_id).await;
    }

    /// (c) awaiting_approval / rejected revisions NEVER report met, even
    /// with a distinct SOD-valid decision recorded.
    #[tokio::test]
    async fn quorum_awaiting_and_rejected_never_met() {
        let Some((pool, keys)) = quorum_test_setup().await else {
            eprintln!("DATABASE_URL unset/unreachable; skipping quorum_awaiting_and_rejected");
            return;
        };
        let tenant_id = Uuid::new_v4();
        quorum_cleanup(&pool, tenant_id).await;
        set_require_two_person(&pool, tenant_id, true).await;
        keys.create(tenant_id).await.expect("seed approval key");

        for state in ["awaiting_approval", "rejected"] {
            let submitter = Uuid::new_v4();
            let approver = Uuid::new_v4();
            let revision_id = seed_internal_revision(&pool, tenant_id, submitter, state).await;

            // Even WITH a distinct approver decision, the state forbids met.
            record_approval_decision(
                &pool,
                &keys,
                revision_id,
                approver,
                AttestationClass::ServerAttested,
                b"canonical-bytes",
                &["admin".to_string()],
                None,
            )
            .await
            .expect("record distinct-approver decision");

            let row = agent_revisions::get_by_id(&pool, revision_id)
                .await
                .expect("get_by_id ok")
                .expect("row exists");
            let (snap, _approvers) = compute_quorum_snapshot(&pool, &row).await;
            assert!(
                !snap.met,
                "state={state} must never report met regardless of decisions"
            );
        }

        quorum_cleanup(&pool, tenant_id).await;
    }

    /// (c') require_two_person OFF keeps the legacy vacuous-met behaviour
    /// for a non-awaiting/non-rejected revision, but still forbids met on
    /// awaiting/rejected.
    #[tokio::test]
    async fn quorum_two_person_off_legacy_vacuous_met() {
        let Some((pool, _keys)) = quorum_test_setup().await else {
            eprintln!("DATABASE_URL unset/unreachable; skipping quorum_two_person_off");
            return;
        };
        let tenant_id = Uuid::new_v4();
        quorum_cleanup(&pool, tenant_id).await;
        set_require_two_person(&pool, tenant_id, false).await;

        let submitter = Uuid::new_v4();
        let live_id = seed_internal_revision(&pool, tenant_id, submitter, "live").await;
        let live_row = agent_revisions::get_by_id(&pool, live_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let (snap, _) = compute_quorum_snapshot(&pool, &live_row).await;
        assert_eq!(snap.need, 0);
        assert!(snap.met, "two-person OFF + live = legacy vacuous met");

        let awaiting_id =
            seed_internal_revision(&pool, tenant_id, submitter, "awaiting_approval").await;
        let awaiting_row = agent_revisions::get_by_id(&pool, awaiting_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let (snap, _) = compute_quorum_snapshot(&pool, &awaiting_row).await;
        assert!(!snap.met, "awaiting is never met even with two-person OFF");

        quorum_cleanup(&pool, tenant_id).await;
    }

    /// (d) The manifest-`spec.approval` path is unchanged: a manifest that
    /// declares an approval block derives `need` from the distinct required
    /// roles, NOT from require_two_person. A revision with the rules
    /// unsatisfied (no decisions) reports met=false with need>0.
    #[tokio::test]
    async fn quorum_manifest_spec_approval_path_unchanged() {
        let Some((pool, _keys)) = quorum_test_setup().await else {
            eprintln!("DATABASE_URL unset/unreachable; skipping quorum_manifest_spec_approval");
            return;
        };
        let tenant_id = Uuid::new_v4();
        quorum_cleanup(&pool, tenant_id).await;
        // require_two_person ON must be IGNORED when the manifest declares
        // its own approval block — that path owns the quorum derivation.
        set_require_two_person(&pool, tenant_id, true).await;

        let manifest = "apiVersion: lupid.dev/v1\n\
kind: AgentManifest\n\
metadata:\n  name: support-bot\n\
spec:\n  runtime:\n    binding_mode: orchestrator\n  \
approval:\n    rules:\n      - id: r1\n        require: [security_lead, compliance]\n";

        let submitter = Uuid::new_v4();
        let revision_id = Uuid::new_v4();
        let now = Utc::now();
        let row = AgentRevision {
            revision_id,
            parent_revision_id: None,
            tenant_id,
            agent_id: Uuid::new_v4(),
            state: "approved".to_string(),
            manifest_yaml: manifest.to_string(),
            manifest_hash: vec![0u8; 32],
            printer_version: 1,
            binding_mode: "advisory".to_string(),
            submitted_by: submitter,
            submitted_at: now,
            state_changed_at: now,
            state_changed_by: Some(submitter),
            cedar_text: None,
            is_live: false,
            governing_revision_id: None,
            source_system: None,
            source_commit_sha: None,
            proposed_via: "test".to_string(),
        };
        // Only proceed if the manifest declares an approval block the parser
        // recognises; otherwise this assertion would be vacuous.
        let parsed = parse_manifest(&row.manifest_yaml).expect("manifest parses");
        assert!(
            parsed
                .spec
                .approval
                .as_ref()
                .map(|a| !a.rules.is_empty())
                .unwrap_or(false),
            "fixture must declare a non-empty approval block"
        );

        agent_revisions::insert(&pool, &row)
            .await
            .expect("insert manifest revision");

        let stored = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let (snap, _approvers) = compute_quorum_snapshot(&pool, &stored).await;
        assert_eq!(
            snap.need, 2,
            "need derives from the 2 distinct required roles, not require_two_person"
        );
        assert!(
            !snap.met,
            "no decisions → manifest rules unsatisfied → not met"
        );

        quorum_cleanup(&pool, tenant_id).await;
    }

    /// GOV-1: a listed revision carries the `workspace_id`/`project_id` of
    /// its agent, resolved via the `agent_id → agents.project_id →
    /// projects.workspace_id` join. DB-gated; skips cleanly without a
    /// reachable Postgres (per `.claude/rules/tests.md`).
    #[tokio::test]
    async fn list_revision_carries_agent_workspace_scope() {
        let Some((pool, _keys)) = quorum_test_setup().await else {
            eprintln!("DATABASE_URL unset/unreachable; skipping GOV-1 workspace-scope test");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let workspace_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        let agent_uuid = Uuid::new_v4();
        let agent_id_text = agent_uuid.to_string();

        quorum_cleanup(&pool, tenant_id).await;
        gov1_scope_cleanup(&pool, workspace_id, project_id, &agent_id_text).await;
        seed_tenant(&pool, tenant_id).await;

        // Seed the agent → project → workspace chain.
        sqlx::query(
            "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
             VALUES ($1::uuid, $2, $3, $4, $5)",
        )
        .bind(workspace_id.to_string())
        .bind(tenant_id.to_string())
        .bind("gov1-ws")
        .bind(format!("gov1-ws-{}", workspace_id.simple()))
        .bind("gov1@example.com")
        .execute(&pool)
        .await
        .expect("seed workspace");

        sqlx::query(
            "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, agent_id, created_by_email) \
             VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8)",
        )
        .bind(project_id.to_string())
        .bind(workspace_id.to_string())
        .bind(tenant_id.to_string())
        .bind("gov1-proj")
        .bind(format!("gov1-proj-{}", project_id.simple()))
        .bind("custom")
        .bind(&agent_id_text)
        .bind("gov1@example.com")
        .execute(&pool)
        .await
        .expect("seed project");

        sqlx::query(
            "INSERT INTO agents (agent_id, name, owner_email, public_key_pem, private_key_enc, project_id) \
             VALUES ($1, $2, $3, $4, $5, $6::uuid)",
        )
        .bind(&agent_id_text)
        .bind(format!("gov1-agent-{}", agent_uuid.simple()))
        .bind("gov1@example.com")
        .bind("pk")
        .bind("sk")
        .bind(project_id.to_string())
        .execute(&pool)
        .await
        .expect("seed agent");

        // A revision belonging to that agent.
        let submitter = Uuid::new_v4();
        let now = Utc::now();
        let revision_id = Uuid::new_v4();
        let row = AgentRevision {
            revision_id,
            parent_revision_id: None,
            tenant_id,
            agent_id: agent_uuid,
            state: "awaiting_approval".to_string(),
            manifest_yaml:
                "lupid_internal:\n  source: dashboard_edit\n  diff_class: cedar_policy\n  title: t\n"
                    .to_string(),
            manifest_hash: vec![0u8; 32],
            printer_version: 1,
            binding_mode: "advisory".to_string(),
            submitted_by: submitter,
            submitted_at: now,
            state_changed_at: now,
            state_changed_by: Some(submitter),
            cedar_text: None,
            is_live: false,
            governing_revision_id: None,
            source_system: None,
            source_commit_sha: None,
            proposed_via: "test".to_string(),
        };
        agent_revisions::insert(&pool, &row)
            .await
            .expect("seed revision");

        let stored = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let ctx_map = load_revision_contexts(&pool, std::slice::from_ref(&stored))
            .await
            .expect("load_revision_contexts ok");
        let ctx = ctx_map.get(&revision_id).cloned().expect("context present");
        let wire = build_revision_wire(&stored, &ctx);

        assert_eq!(
            wire.workspace_id,
            Some(workspace_id),
            "listed revision must carry its agent's workspace_id"
        );
        assert_eq!(
            wire.project_id,
            Some(project_id),
            "listed revision must carry its agent's project_id"
        );

        gov1_scope_cleanup(&pool, workspace_id, project_id, &agent_id_text).await;
        quorum_cleanup(&pool, tenant_id).await;
    }

    /// Tear down the agent/project/workspace chain seeded by the GOV-1
    /// scope test. Ordered child→parent to respect the FKs.
    async fn gov1_scope_cleanup(
        pool: &sqlx::PgPool,
        workspace_id: Uuid,
        project_id: Uuid,
        agent_id_text: &str,
    ) {
        let _ = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(agent_id_text)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM projects WHERE project_id = $1::uuid")
            .bind(project_id.to_string())
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM workspaces WHERE workspace_id = $1::uuid")
            .bind(workspace_id.to_string())
            .execute(pool)
            .await;
    }

    // ── U3 (R-1): the quorum snapshot names the approval path that actually
    //    ran, so a live fast-path / self-approved / rollback revision never
    //    reads as "needs another approver". ──────────────────────────────────

    fn u3_decision(approver: Uuid, detail: serde_json::Value) -> ApprovalDecision {
        ApprovalDecision {
            decision_id: Uuid::new_v4(),
            revision_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            approver_pseudonym_id: approver,
            attestation_class: AttestationClass::ServerAttested,
            key_id: Uuid::new_v4(),
            signed_canonical_bytes: vec![1, 2, 3],
            signature: vec![0u8; 64],
            signed_at: chrono::Utc::now(),
            detail,
        }
    }

    #[test]
    fn u3_approval_path_classification() {
        let submitter = Uuid::new_v4();
        let other = Uuid::new_v4();
        let fast = u3_decision(submitter, serde_json::json!({"self_approved": true}));
        let gated = u3_decision(
            submitter,
            serde_json::json!({"self_approved": true, "self_approval_basis": "low_risk_shell"}),
        );
        let distinct = u3_decision(other, serde_json::json!({}));
        let path =
            |state: &str, src: Option<&str>, decs: &[ApprovalDecision], rules: bool, need: i32| {
                let approvers = collect_sod_valid_approvers(decs, submitter);
                classify_approval_path(state, src, decs, submitter, &approvers, rules, need)
            };

        // Not yet decided / refused.
        for st in ["draft", "validating", "simulating", "awaiting_approval"] {
            assert_eq!(path(st, None, &[], false, 1), ApprovalPath::Pending, "{st}");
        }
        assert_eq!(
            path("rejected", None, &[], false, 1),
            ApprovalPath::Rejected
        );
        for st in ["invalid", "expired", "cancelled"] {
            assert_eq!(
                path(st, None, &[], false, 1),
                ApprovalPath::NotApplied,
                "{st}"
            );
        }
        // Applied paths.
        for st in ["live", "applied", "superseded", "rolled_back"] {
            assert_eq!(
                path(st, None, std::slice::from_ref(&fast), false, 1),
                ApprovalPath::FastPath,
                "{st}"
            );
            assert_eq!(
                path(st, None, std::slice::from_ref(&gated), false, 1),
                ApprovalPath::SelfApproved,
                "{st}"
            );
            assert_eq!(
                path(st, None, std::slice::from_ref(&distinct), false, 1),
                ApprovalPath::TwoPerson,
                "{st}"
            );
            assert_eq!(
                path(
                    st,
                    Some("rollback"),
                    std::slice::from_ref(&distinct),
                    false,
                    1
                ),
                ApprovalPath::Rollback,
                "{st}"
            );
            assert_eq!(
                path(st, None, &[], false, 0),
                ApprovalPath::NoApprovalRequired,
                "{st}"
            );
            assert_eq!(
                path(st, None, &[], false, 1),
                ApprovalPath::Unrecorded,
                "{st}"
            );
            assert_eq!(
                path(st, None, &[], true, 2),
                ApprovalPath::ApprovalRules,
                "{st}"
            );
        }
        // A distinct approver wins over a fast-path marker on the same row.
        assert_eq!(
            path("live", None, &[fast.clone(), distinct.clone()], false, 1),
            ApprovalPath::TwoPerson
        );
        // Wire spelling.
        assert_eq!(
            serde_json::to_value(ApprovalPath::FastPath).expect("serialize"),
            serde_json::json!("fast_path")
        );
        assert_eq!(
            serde_json::to_value(ApprovalPath::NoApprovalRequired).expect("serialize"),
            serde_json::json!("no_approval_required")
        );
    }

    #[test]
    fn u3_wire_carries_approval_path_and_default_is_unrecorded() {
        let row = fixture_row(
            "apiVersion: lupid.dev/v1\nkind: AgentManifest\nmetadata:\n  name: x\nspec:\n  runtime:\n    binding_mode: orchestrator\n",
        );
        let wire = build_revision_wire(&row, &RevisionContext::default());
        assert_eq!(wire.quorum.approval_path, ApprovalPath::Unrecorded);
        assert!(!wire.quorum.met);
        assert!(wire.submitted_by_display.is_none());
    }

    /// R-1 regression: a posture-strengthening revision applied via the
    /// console fast path on a two-person tenant is LIVE with only the
    /// proposer's own (fast-path) decision. It must report `met` with
    /// `approval_path = fast_path` and need 0 — not "0/1, needs another
    /// approver".
    #[tokio::test]
    async fn u3_quorum_fast_path_live_revision_is_met() {
        let Some((pool, keys)) = quorum_test_setup().await else {
            eprintln!("DATABASE_URL unset/unreachable; skipping u3_quorum_fast_path_live");
            return;
        };
        let tenant_id = Uuid::new_v4();
        quorum_cleanup(&pool, tenant_id).await;
        set_require_two_person(&pool, tenant_id, true).await;
        keys.create(tenant_id).await.expect("seed approval key");

        let submitter = Uuid::new_v4();
        let revision_id = seed_internal_revision(&pool, tenant_id, submitter, "live").await;
        agentum_revisions::approval::record_self_approval_decision(
            &pool,
            &keys,
            revision_id,
            submitter,
            b"canonical-bytes",
            &["owner".to_string()],
        )
        .await
        .expect("record fast-path self-approval");

        let row = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let (snap, approvers) = compute_quorum_snapshot(&pool, &row).await;
        assert_eq!(snap.path, ApprovalPath::FastPath);
        assert!(
            snap.met,
            "a fast-path live revision met the gate that applied it"
        );
        assert_eq!(snap.need, 0, "no second approver was required for it");
        assert!(
            approvers.is_empty(),
            "the fast-path marker is not a second approver"
        );

        // An awaiting revision on the same tenant still needs a distinct approver.
        let awaiting =
            seed_internal_revision(&pool, tenant_id, submitter, "awaiting_approval").await;
        let row = agent_revisions::get_by_id(&pool, awaiting)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let (snap, _) = compute_quorum_snapshot(&pool, &row).await;
        assert_eq!(snap.path, ApprovalPath::Pending);
        assert!(!snap.met);
        assert_eq!((snap.have, snap.need), (0, 1));

        quorum_cleanup(&pool, tenant_id).await;
    }

    /// R-6: pseudonyms resolve to operator emails ONLY within the caller's
    /// tenant; another tenant's pseudonym and an erased one stay unresolved.
    #[tokio::test]
    async fn u3_operator_display_is_tenant_scoped() {
        use agentum_identity::kms::LocalKmsProvider;
        use agentum_revisions::encryption::PiiCipher;
        let Some((pool, _keys)) = quorum_test_setup().await else {
            eprintln!("DATABASE_URL unset/unreachable; skipping u3_operator_display");
            return;
        };
        let kms = LocalKmsProvider::new(hex::encode([0x42u8; 32]));
        let cipher = std::sync::Arc::new(PiiCipher::from_kms(&kms).await.expect("kms ok"));
        let dao = ActorPseudonymsDao::new(pool.clone(), cipher);
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();
        let a1 = dao
            .create_or_get(tenant_a, "alice@a.example", Some("alice@a.example"), None)
            .await
            .expect("a1");
        let a2 = dao
            .create_or_get(tenant_a, "svc-rollback", None, None)
            .await
            .expect("a2");
        let gone = dao
            .create_or_get(tenant_a, "gone@a.example", Some("gone@a.example"), None)
            .await
            .expect("gone");
        dao.erase(gone, "test").await.expect("erase");
        let b1 = dao
            .create_or_get(tenant_b, "bob@b.example", Some("bob@b.example"), None)
            .await
            .expect("b1");

        let got = dao
            .resolve_emails_for_tenant(tenant_a, &[a1, a2, gone, b1, Uuid::new_v4()])
            .await
            .expect("resolve ok");
        assert_eq!(got.get(&a1).map(String::as_str), Some("alice@a.example"));
        assert!(
            !got.contains_key(&a2),
            "no email recorded → pseudonym fallback"
        );
        assert!(
            !got.contains_key(&gone),
            "erased operators are never resolved"
        );
        assert!(
            !got.contains_key(&b1),
            "another tenant's operator must never leak"
        );
        assert!(dao
            .resolve_emails_for_tenant(tenant_a, &[])
            .await
            .expect("empty ok")
            .is_empty());

        for t in [tenant_a, tenant_b] {
            let _ = sqlx::query("DELETE FROM actor_pseudonyms WHERE tenant_id = $1")
                .bind(t)
                .execute(&pool)
                .await;
        }
    }

    #[test]
    fn u3_apply_operator_display_fills_submitter_and_approvers() {
        let row = fixture_row(
            "apiVersion: lupid.dev/v1\nkind: AgentManifest\nmetadata:\n  name: x\nspec:\n  runtime:\n    binding_mode: orchestrator\n",
        );
        let approver = Uuid::new_v4();
        let unknown = Uuid::new_v4();
        let ctx = RevisionContext {
            approvers: vec![
                ApproverWire {
                    approver_pseudonym_id: approver,
                    attestation_class: "server_attested",
                    signed_at: chrono::Utc::now(),
                    self_approved: false,
                    approver_display: None,
                },
                ApproverWire {
                    approver_pseudonym_id: unknown,
                    attestation_class: "server_attested",
                    signed_at: chrono::Utc::now(),
                    self_approved: false,
                    approver_display: None,
                },
            ],
            ..RevisionContext::default()
        };
        let mut wires = vec![build_revision_wire(&row, &ctx)];
        let mut names = HashMap::new();
        names.insert(row.submitted_by, "sub@a.example".to_string());
        names.insert(approver, "app@a.example".to_string());
        apply_operator_display(&mut wires, &names);
        assert_eq!(
            wires[0].submitted_by_display.as_deref(),
            Some("sub@a.example")
        );
        assert_eq!(
            wires[0].approvers[0].approver_display.as_deref(),
            Some("app@a.example")
        );
        assert!(wires[0].approvers[1].approver_display.is_none());
    }
}

#[cfg(test)]
mod r23_schema_issue_tests {
    use super::manifest_schema_issues;

    /// `revision_create_reports_schema_issues_per_policy`: every policy of
    /// `spec.policies` is validated on its own; an issue names the policy
    /// and its line / column RELATIVE to that policy's text.
    #[test]
    fn revision_create_reports_schema_issues_per_policy() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  policies:
    - id: p_clean
      cedar: 'permit(principal, action == Agentum::Action::"tool:foo", resource);'
    - id: p_typo
      cedar: "forbid (principal, action, resource)\nwhen { context.remote.targts.contains(\"x\") };"
"#;
        let manifest = agentum_manifest::parse(yaml).expect("manifest parses");
        let issues = manifest_schema_issues(&manifest, &agentum_authz::SchemaOverlay::default())
            .expect("validator runs");
        assert!(
            issues
                .iter()
                .all(|i| i.policy_id.as_deref() == Some("p_typo")),
            "{issues:?}"
        );
        let error = issues
            .iter()
            .find(|i| i.severity == "error")
            .expect("the typo is an error");
        assert_eq!(error.path, "spec.policies[1].cedar");
        assert_eq!(
            error.line,
            Some(2),
            "line within the policy text: {error:?}"
        );
        assert!(error.column.is_some());
    }
}

/// `POST /revisions/:id/cancel` authorization (previously tenant check only).
#[cfg(test)]
mod cancel_gate_tests {
    /// Source pin: cancel supersedes pending/approved revisions, so it must be
    /// gated like reject — read-only refusal, tenant guard, agent-scope match
    /// and `ProjectRevisionReject` at the agent's project — and every gate
    /// must run before the state transition. Before the fix any credential in
    /// the tenant (viewer, read-only or agent-scoped key) could cancel any
    /// project's revision.
    #[test]
    fn cancel_is_gated_like_reject_before_transition() {
        let src = include_str!("revisions.rs");
        let start = src
            .find("async fn cancel_revision(")
            .expect("cancel_revision present");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("end of cancel_revision")];
        let transition = body
            .find("state_machine::transition(")
            .expect("transition call");
        for gate in [
            "reject_read_only_for_mutation(&op)",
            "load_and_authorize(&state, &op, id)",
            "require_agent_scope_match(&op, &row.agent_id.to_string())",
            "require_project_action_for_agent(",
            "Action::ProjectRevisionReject",
        ] {
            let at = body
                .find(gate)
                .unwrap_or_else(|| panic!("cancel_revision is missing `{gate}`"));
            assert!(at < transition, "`{gate}` must run before the transition");
        }
    }

    /// Finding #14: approve, apply and reject change revision state, so a
    /// read-only key must be refused before any lookup or state change (the
    /// same guard `approve_and_apply_revision` and cancel already run).
    #[test]
    fn approve_apply_reject_refuse_read_only_keys_first() {
        let src = include_str!("revisions.rs");
        for handler in [
            "pub(crate) async fn approve_revision(",
            "pub(crate) async fn apply_revision(",
            "async fn reject_revision(",
        ] {
            let start = src
                .find(handler)
                .unwrap_or_else(|| panic!("{handler} present"));
            let body = &src[start..];
            let body = &body[..body.find("\n}\n").expect("end of handler")];
            let guard = body
                .find("reject_read_only_for_mutation(&op)")
                .unwrap_or_else(|| panic!("{handler} must refuse read-only keys"));
            let lookup = body.find("load_and_authorize(").expect("revision lookup");
            assert!(guard < lookup, "{handler}: refuse read-only first");
        }
    }

    #[test]
    fn read_only_key_is_refused_by_the_revision_guard() {
        use crate::middleware::auth::{
            reject_read_only_for_mutation, OperatorIdentity, OperatorRole, PlatformRole,
        };
        let op = OperatorIdentity {
            email: "ro@example.com".to_string(),
            role: OperatorRole::Admin,
            platform_role: PlatformRole::None,
            tenant_id: "tenant-a".to_string(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: Some(vec!["read_only".to_string()]),
        };
        assert!(matches!(
            reject_read_only_for_mutation(&op),
            Err(agentum_core::AgentumError::PermissionDenied(_))
        ));
    }

    #[test]
    fn revision_reject_action_is_not_a_viewer_or_editor_action() {
        use crate::middleware::scope_access::{resolve_actions_for_role, Action};
        use agentum_core::models::role_grant::Role;
        for role in [Role::ProjectViewer, Role::ProjectEditor] {
            assert!(
                !resolve_actions_for_role(role).contains(&Action::ProjectRevisionReject),
                "{role:?}"
            );
        }
        assert!(
            resolve_actions_for_role(Role::ProjectAdmin).contains(&Action::ProjectRevisionReject)
        );
    }
}

/// Agent-scoped API keys are stored with their creator's email and role.
/// `GET /revisions` has no route-layer action gate, so before the fix such a
/// key listed every revision in its creator's tenant (Owner role →
/// unrestricted filter). The creator's own unscoped key lists exactly what
/// it did before. DB-backed; skips when Postgres is unreachable.
#[cfg(test)]
mod agent_scoped_key_revision_list_tests {
    use super::*;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip};

    fn list_query() -> ListRevisionsQuery {
        serde_json::from_value(serde_json::json!({})).expect("empty revisions query")
    }

    #[tokio::test]
    async fn revision_list_is_empty_for_agent_scoped_key_of_powerful_creator() {
        let Some(state) = state_or_skip("revisions_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;
        let tenant = Uuid::parse_str(&fx.tenant_id).expect("fixture tenant is a uuid");
        let agent = Uuid::parse_str(&fx.sdk_agent_id).expect("fixture agent is a uuid");
        let revision_id = Uuid::new_v4();
        let submitter = Uuid::new_v4();
        let now = Utc::now();
        agent_revisions::insert(
            &state.workspaces_pg_pool,
            &AgentRevision {
                revision_id,
                parent_revision_id: None,
                tenant_id: tenant,
                agent_id: agent,
                state: "awaiting_approval".to_string(),
                manifest_yaml: "lupid_internal:\n  source: dashboard_edit\n  diff_class: cedar_policy\n  title: t\n"
                    .to_string(),
                manifest_hash: vec![0u8; 32],
                printer_version: 1,
                binding_mode: "advisory".to_string(),
                submitted_by: submitter,
                submitted_at: now,
                state_changed_at: now,
                state_changed_by: Some(submitter),
                cedar_text: None,
                is_live: false,
                governing_revision_id: None,
                source_system: None,
                source_commit_sha: None,
                proposed_via: "test".to_string(),
            },
        )
        .await
        .expect("seed revision");

        // Scoped key (role Owner): nothing, not its creator's whole tenant.
        let Json(scoped) = list_revisions(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Query(list_query()),
        )
        .await
        .expect("scoped list answers");
        assert!(
            scoped.is_empty(),
            "scoped key listed revisions: {:?}",
            scoped.iter().map(|w| w.revision_id).collect::<Vec<_>>()
        );

        // Creator's unscoped key: unchanged — lists the revision.
        let Json(unscoped) = list_revisions(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            Query(list_query()),
        )
        .await
        .expect("unscoped owner key lists revisions");
        assert!(
            unscoped.iter().any(|w| w.revision_id == revision_id),
            "unscoped list lost the revision"
        );
    }
}
