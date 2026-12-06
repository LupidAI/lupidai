//! Task E (2026-10-07 endpoint observe/allow UX) — one-click "Allow".
//!
//! `POST /workspaces/:workspace_id/projects/:project_id/endpoint/allow-commands`
//!
//! Turns observed, default-denied shell sub-actions of an endpoint agent
//! into a Cedar permit on THAT agent's policy row, through the normal
//! CedarPolicy revision flow ([`propose_scoped_policy_update`]).
//!
//! ## What is generated
//! A single agent-pinned block, marked with a Cedar line comment:
//! ```cedar
//! // lupid:allowed-commands
//! permit(
//!     principal == Agentum::Agent::"<agent_id>",
//!     action in [
//!         Agentum::Action::"tool:bash:journalctl"
//!     ],
//!     resource
//! );
//! ```
//! If the live policy already contains a marked block of EXACTLY this
//! generated shape for the agent, the new actions are appended to its list;
//! otherwise a new block is appended at the end. All other bytes of the live
//! policy are preserved verbatim. The pinned principal keeps the grant from
//! leaking tenant-wide (tenant PolicySets merge every agent's rows) and is
//! the only principal form the Task D self-approval gate accepts.
//!
//! ## Server-side checks (the client is never trusted)
//! Every requested action must be `allowable` per the observed-commands
//! assessment for this agent (observed in the last 90 days, concrete
//! `tool:<shell>:<bin>[:<verb>]`, not hard floor, not a base tool, never
//! `tool:<shell>:*`, tier not Unknown, current verdict a plain default deny),
//! Medium/High need `acknowledge_risk: true`, and a dry run of the PROPOSED
//! tenant policy set with the real engine must allow it (a live `forbid`
//! still winning ⇒ `forbidden_by_policy`). Any failure rejects the whole
//! request with 422 and per-action reasons.
//!
//! ## Approval
//! The change is always proposed (CedarPolicy always queues). With
//! `auto_approve: true` and the Task D gate eligible for this caller, the
//! route runs the real approve handler (gate re-evaluated there) and the
//! real apply handler (compare-and-swap there) in the same request. A stale
//! base at apply time ⇒ 409.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    middleware as axum_middleware,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use uuid::Uuid;

use agentum_authz::{AgentCedarContext, AuthzRequest, Outcome};
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;
use agentum_llm_filter::{Tier, CATALOG_VERSION};
use agentum_revisions::approval::AttestationClass;
use agentum_revisions::{ProposalOutcome, ProposedDiffClass};

use crate::{
    error::ApiError,
    middleware::scope_access::{require_action, Action},
    middleware::{
        reject_read_only_for_mutation, require_agent_scope_match, require_role, OperatorIdentity,
        OperatorRole,
    },
    routes::endpoint_observed_commands::{
        assess_observed_actions_for_agent, observed_verdict_context, TierResolver,
    },
    routes::policies::ScopedProposeError,
    self_approval::{cedar_permit_additions, policy_fingerprint},
    state::AppState,
};

/// Marker line of the generated block (a Cedar line comment).
pub(crate) const ALLOWED_COMMANDS_MARKER: &str = "// lupid:allowed-commands";

/// Upper bound on actions per request (keeps the dry run bounded).
const MAX_ACTIONS: usize = 50;

// ───── Wire shapes ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct AllowCommandsBody {
    pub agent_id: String,
    pub actions: Vec<String>,
    /// Required (true) when any action is Medium/High tier.
    #[serde(default)]
    pub acknowledge_risk: bool,
    /// Self-approve + apply in this request when the Task D gate allows it.
    #[serde(default)]
    pub auto_approve: bool,
    /// Task H2: run every check (allowability, risk acknowledgement, block
    /// generation + structural self-check, proposed-set engine dry run, the
    /// raw-PUT pre-proposal validation, the Task D gate and the approver RBAC
    /// for THIS caller) and return the exact Cedar diff the real call would
    /// propose — WITHOUT proposing: no revision, no approval, no audit row.
    #[serde(default)]
    pub dry_run: bool,
    /// Task H2 compare-and-swap: the `cedar_diff.base_policy_sha256` the
    /// caller previewed (e.g. from a `dry_run`). When present and the live
    /// row is no longer that text ⇒ 409 `stale_base` and nothing is proposed,
    /// so what was previewed is exactly what gets proposed.
    #[serde(default)]
    pub expected_base_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ActionRefusal {
    pub action: String,
    /// Stable machine string: any `not_allowable_reason` of the
    /// observed-commands panel, or `not_observed`, `risk_not_acknowledged`,
    /// `not_observed_window_truncated`, `unsupported_characters`,
    /// `forbidden_by_policy`,
    /// `dry_run_not_allowed`, `duplicate`.
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct CedarDiff {
    /// `append` (new marked block) | `merge` (actions added to the existing
    /// marked block).
    pub mode: &'static str,
    pub base_policy_sha256: String,
    pub proposed_policy_sha256: String,
    /// The replaced marked block (merge only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed: Option<String>,
    /// The block as it will appear in the proposed policy.
    pub added: String,
}

#[derive(Debug, Serialize)]
pub struct AllowCommandsResponse {
    pub revision_id: Uuid,
    /// `applied` when self-approved and applied in this request; otherwise
    /// the revision's state (normally `awaiting_approval`).
    pub state: String,
    pub self_approvable: bool,
    /// Why the Task D gate would refuse (`None` when self-approvable).
    pub self_approval_reason: Option<String>,
    pub self_approved: bool,
    pub added_actions: Vec<String>,
    pub cedar_diff: CedarDiff,
    pub catalog_version: &'static str,
    /// Set when auto-approve was requested and eligible but the approve
    /// step did not complete (the revision stays queued).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_approve_error: Option<JsonValue>,
}

/// Task H2 `dry_run: true` (200). Nothing is proposed.
#[derive(Debug, Serialize)]
pub struct AllowCommandsDryRunResponse {
    pub dry_run: bool,
    /// What the real call would end in: `applied` (self-approved + applied
    /// in-request) or `awaiting_approval`. A concurrent live edit before the
    /// real call still yields 409 (send `expected_base_sha256`).
    pub expected_state: &'static str,
    /// Task D gate result for this caller (same semantics as the real
    /// response's `self_approvable`; independent of `auto_approve`).
    pub self_approvable: bool,
    pub self_approval_reason: Option<String>,
    /// `true` iff the real call with this body would self-approve + apply.
    pub will_self_approve: bool,
    /// Why not: `auto_approve_not_requested`, a gate reason, or
    /// `approver_lacks_revision_approve` / `approver_below_threshold`.
    pub will_self_approve_blocker: Option<String>,
    pub added_actions: Vec<String>,
    pub cedar_diff: CedarDiff,
    /// The full policy text the real call would propose.
    pub proposed_policy: String,
    /// Schema-validation warnings the real proposal would carry.
    pub policy_warnings: JsonValue,
    pub catalog_version: &'static str,
}

// ───── Cedar text generation (pure) ──────────────────────────────────

/// The generated block for `actions` (no trailing newline).
pub(crate) fn render_allowed_block(agent_id: &str, actions: &[String]) -> String {
    let mut s = format!(
        "{ALLOWED_COMMANDS_MARKER}\npermit(\n    principal == Agentum::Agent::\"{agent_id}\",\n    action in [\n"
    );
    for (i, a) in actions.iter().enumerate() {
        let sep = if i + 1 < actions.len() { "," } else { "" };
        s.push_str(&format!("        Agentum::Action::\"{a}\"{sep}\n"));
    }
    s.push_str("    ],\n    resource\n);");
    s
}

/// Action ids of a generated block starting at `text[0]` (which must begin
/// with the marker line), if — and only if — the block is byte-identical to
/// [`render_allowed_block`] for this agent and those actions.
fn parse_generated_block(text: &str, agent_id: &str) -> Option<(Vec<String>, usize)> {
    let header = format!(
        "{ALLOWED_COMMANDS_MARKER}\npermit(\n    principal == Agentum::Agent::\"{agent_id}\",\n    action in [\n"
    );
    let rest = text.strip_prefix(&header)?;
    let mut actions = Vec::new();
    for line in rest.split('\n') {
        if line == "    ]," {
            break;
        }
        let inner = line
            .strip_prefix("        Agentum::Action::\"")?
            .trim_end_matches(',');
        let id = inner.strip_suffix('"')?;
        if id.is_empty() || !id.chars().all(is_safe_action_char) {
            return None;
        }
        actions.push(id.to_string());
    }
    if actions.is_empty() {
        return None;
    }
    let rendered = render_allowed_block(agent_id, &actions);
    text.starts_with(&rendered)
        .then_some((actions, rendered.len()))
}

/// Characters an action id may contain to be embedded in the generated
/// Cedar string literal verbatim (no escaping needed, no injection).
fn is_safe_action_char(c: char) -> bool {
    c.is_ascii_graphic() && c != '"' && c != '\\'
}

/// Outcome of [`merge_allowed_commands`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AllowMerge {
    pub text: String,
    /// `true` when the actions were added to an existing marked block.
    pub merged: bool,
    pub removed_block: Option<String>,
    pub added_block: String,
}

/// Start offsets of marker lines (marker at a line start, alone on its line).
fn marker_offsets(live: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = live[from..].find(ALLOWED_COMMANDS_MARKER) {
        let at = from + i;
        let line_start = at == 0 || live.as_bytes().get(at - 1) == Some(&b'\n');
        let after = at + ALLOWED_COMMANDS_MARKER.len();
        let line_end = live.as_bytes().get(after) == Some(&b'\n');
        if line_start && line_end {
            out.push(at);
        }
        from = after;
    }
    out
}

/// Add `new_actions` to `live`: into the first marked block of exactly the
/// generated shape for `agent_id` (`allow_merge`), else as a new block
/// appended at the end. Every other byte of `live` is preserved.
pub(crate) fn merge_allowed_commands(
    live: &str,
    agent_id: &str,
    new_actions: &[String],
    allow_merge: bool,
) -> AllowMerge {
    if allow_merge {
        for at in marker_offsets(live) {
            let Some((existing, len)) = parse_generated_block(&live[at..], agent_id) else {
                continue;
            };
            let mut actions = existing.clone();
            let have: HashSet<String> = existing.into_iter().collect();
            actions.extend(new_actions.iter().filter(|a| !have.contains(*a)).cloned());
            let block = render_allowed_block(agent_id, &actions);
            let text = format!("{}{}{}", &live[..at], block, &live[at + len..]);
            return AllowMerge {
                text,
                merged: true,
                removed_block: Some(live[at..at + len].to_string()),
                added_block: block,
            };
        }
    }
    let block = render_allowed_block(agent_id, new_actions);
    let mut text = live.to_string();
    if !text.is_empty() {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push('\n');
    }
    text.push_str(&block);
    text.push('\n');
    AllowMerge {
        text,
        merged: false,
        removed_block: None,
        added_block: block,
    }
}

/// R01: the text an allow proposal is built on for a stored row — what the
/// device bundle carries for it
/// ([`crate::routes::policies::served_endpoint_policy_text`]: an unchanged
/// v1 endpoint default is served as the current rendering, floor forbid
/// included). `None` when the agent has no row.
pub(crate) fn proposal_base_text(stored: Option<&str>, agent_id: &str) -> Option<String> {
    stored.map(|t| crate::routes::policies::served_endpoint_policy_text(t, agent_id))
}

/// Classify the dry-run decision of the PROPOSED policy set.
fn dry_run_refusal(decision: &agentum_authz::AuthzDecision) -> Option<&'static str> {
    match decision.outcome {
        Outcome::Allow => None,
        Outcome::Deny if decision.rule_id.is_some() => Some("forbidden_by_policy"),
        Outcome::Deny => Some("dry_run_not_allowed"),
    }
}

fn dry_run(
    engine: &agentum_authz::PolicyEngine,
    tenant_id: &str,
    agent_id: &str,
    action: &str,
    resource: &str,
    tenant_text: &str,
    ctx: &AgentCedarContext,
) -> Option<&'static str> {
    // R21: the dry run evaluates with the COMPLETE default-valued Gate-2
    // context of the action (every key present, no facts overlaid), as the
    // endpoint does. An erroring `forbid` now denies, and on `{}` a
    // conditional forbid that reads `context.flags` / `context.files`
    // unguarded would error and refuse a command it does not forbid.
    let context = observed_verdict_context(action, Some(&json!({}))).unwrap_or_else(|| json!({}));
    let req = AuthzRequest {
        tenant_id,
        agent_id,
        action,
        resource,
        context,
        context_hash: 0,
        dimensions: BTreeMap::new(),
    };
    match engine.evaluate_inline_with_context(&req, tenant_text, Some(ctx)) {
        Ok(d) => dry_run_refusal(&d),
        Err(_) => Some("dry_run_not_allowed"),
    }
}

fn refused(refusals: Vec<ActionRefusal>, dry_run: bool) -> Response {
    let mut body = json!({
        "error": "actions_not_allowable",
        "refusals": refusals,
    });
    if dry_run {
        body["dry_run"] = JsonValue::Bool(true);
    }
    (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response()
}

#[allow(clippy::too_many_arguments)]
async fn emit_allow_audit(
    state: &AppState,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
    revision_id: Option<Uuid>,
    outcome: &str,
    detail: JsonValue,
) {
    state
        .audit_emitter
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::StateTransition,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: None,
            workspace_id: Some(workspace_id.to_string()),
            project_id: Some(project_id.to_string()),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: format!("operator:{}", op.email),
            tool: "endpoint_allow_commands".to_string(),
            resource: revision_id
                .map(|r| format!("revision://{r}"))
                .unwrap_or_else(|| format!("agent://{agent_id}")),
            outcome: outcome.to_string(),
            rule_id: None,
            risk_score: 0.2,
            detail,
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: revision_id.map(|r| r.to_string()),
            ..AuditEvent::default()
        })
        .await;
}

async fn read_json(resp: Response) -> (StatusCode, JsonValue) {
    let status = resp.status();
    let body = match axum::body::to_bytes(resp.into_body(), 1024 * 1024).await {
        Ok(b) => serde_json::from_slice(&b).unwrap_or(JsonValue::Null),
        Err(_) => JsonValue::Null,
    };
    (status, body)
}

async fn revision_state(state: &AppState, revision_id: Uuid) -> String {
    sqlx::query_scalar::<_, String>("SELECT state FROM agent_revisions WHERE revision_id = $1")
        .bind(revision_id)
        .fetch_optional(&state.workspaces_pg_pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".to_string())
}

// ───── Plan (shared by the real call and the dry run) ─────────────────

/// A fully checked change: the exact text the proposal will carry.
struct AllowPlan {
    /// Sorted requested actions (all allowable).
    actions: Vec<String>,
    merge: AllowMerge,
    /// Fingerprint of the live row `merge.text` was built on.
    base_sha: String,
}

enum Planned {
    Ready(AllowPlan),
    Refused(Vec<ActionRefusal>),
}

/// Steps 1–3 of the route, read-only: effective tiers, server-recomputed
/// allowability + risk acknowledgement, block generation on the exact live
/// row with the structural self-check, and the real-engine dry run of the
/// PROPOSED tenant set. Used verbatim by both the real call and `dry_run`.
async fn plan_allow_commands(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
    body: &AllowCommandsBody,
) -> Result<Planned, ApiError> {
    // Effective tiers — fail-closed on an override read error (an override
    // can RAISE a tier; ignoring it could under-classify).
    let cfg = crate::routes::endpoint_observed_commands::central_shell_tool_config_for_agent(
        state,
        &op.tenant_id,
        agent_id,
    )
    .await;
    let overrides = crate::shell_tiers::load_override_map(&state.workspaces_pg_pool, &op.tenant_id)
        .await
        .map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "shell catalog overrides unavailable: {e}"
            )))
        })?;
    let tiers = TierResolver::with_overrides(&cfg, overrides);

    let assessment = assess_observed_actions_for_agent(
        state,
        &op.tenant_id,
        workspace_id,
        project_id,
        agent_id,
        &tiers,
    )
    .await?;

    // 1. Allowability (server-recomputed) + risk acknowledgement.
    let mut refusals = Vec::new();
    let mut seen = HashSet::new();
    let mut actions: Vec<String> = Vec::new();
    for action in &body.actions {
        let reason = if !seen.insert(action.clone()) {
            Some("duplicate")
        } else if action.is_empty() || !action.chars().all(is_safe_action_char) {
            Some("unsupported_characters")
        } else {
            match assessment.actions.get(action) {
                // A truncated window could hide an observation — still
                // refuse (fail-closed), but say why.
                None if assessment.truncated => Some("not_observed_window_truncated"),
                None => Some("not_observed"),
                Some((a, _)) => match a.not_allowable_reason {
                    Some(r) => Some(r),
                    None if a.tier != Tier::Low && !body.acknowledge_risk => {
                        Some("risk_not_acknowledged")
                    }
                    None => None,
                },
            }
        };
        match reason {
            Some(reason) => refusals.push(ActionRefusal {
                action: action.clone(),
                reason,
            }),
            None => actions.push(action.clone()),
        }
    }
    if !refusals.is_empty() {
        return Ok(Planned::Refused(refusals));
    }
    actions.sort();

    // 2. Build the proposed text on top of the text the device actually
    //    carries for the exact live row (R01: an unchanged v1 endpoint
    //    default is SERVED as the current rendering, with the floor forbid;
    //    building on the stored v1 text would produce an "edited v1" text
    //    that is served verbatim and silently loses the floor). The CAS
    //    fingerprint stays over the STORED row (concurrency).
    let live = state
        .policy
        .store()
        .get_policy(&op.tenant_id, agent_id)
        .await
        .map_err(|e| ApiError(AgentumError::PolicyParse(format!("store read: {e}"))))?
        .map(|p| p.cedar_source);
    let base_sha = policy_fingerprint(live.as_deref());
    let served = proposal_base_text(live.as_deref(), agent_id);
    let live_text = served.as_deref().unwrap_or("");
    let expected: BTreeSet<String> = actions.iter().cloned().collect();
    // Self-check: the generated change must be EXACTLY "permit these
    // actions for this agent" (structural diff). Merge first; fall back to
    // a fresh appended block if the merge does not verify.
    let verifies = |m: &AllowMerge| {
        cedar_permit_additions(live_text, &m.text, &tiers, agent_id)
            .is_ok_and(|ok| ok.added_actions.iter().cloned().collect::<BTreeSet<_>>() == expected)
    };
    let merged = merge_allowed_commands(live_text, agent_id, &actions, true);
    let merge = if verifies(&merged) {
        merged
    } else {
        let appended = merge_allowed_commands(live_text, agent_id, &actions, false);
        if !verifies(&appended) {
            return Err(ApiError(AgentumError::PolicyParse(
                "generated allow block failed its structural self-check".into(),
            )));
        }
        appended
    };

    // 3. Dry-run the PROPOSED policy with the real engine: a live forbid
    //    (or anything else) still denying ⇒ refuse. Final review #2: the
    //    text evaluated is exactly what the agent's device bundle would
    //    carry after the change — its OWN row, replaced by the proposal
    //    (`policies::bundle_policy_text`) — never the tenant-merged set, so
    //    another agent's permit / forbid cannot make the dry run disagree
    //    with the endpoint.
    let tenant_text = merge.text.clone();
    for action in &actions {
        let resource = assessment
            .actions
            .get(action)
            .map(|(_, r)| r.as_str())
            .unwrap_or("*");
        if let Some(reason) = dry_run(
            &state.policy,
            &op.tenant_id,
            agent_id,
            action,
            resource,
            &tenant_text,
            &assessment.ctx,
        ) {
            refusals.push(ActionRefusal {
                action: action.clone(),
                reason,
            });
        }
    }
    if !refusals.is_empty() {
        return Ok(Planned::Refused(refusals));
    }
    Ok(Planned::Ready(AllowPlan {
        actions,
        merge,
        base_sha,
    }))
}

/// Task M #6: the dry run's blocker for a failed approve-RBAC helper. A
/// genuine refusal (`PermissionDenied` / `NotFound`) keeps its RBAC reason;
/// anything else (database, config, …) is an infrastructure failure and is
/// reported as `internal_error` — never mislabelled as a permission problem.
fn approve_rbac_blocker(err: &AgentumError, rbac_reason: &'static str) -> &'static str {
    match err {
        AgentumError::PermissionDenied(_) | AgentumError::NotFound(_) => rbac_reason,
        other => {
            tracing::error!(error = %other, "allow-commands dry run: approve RBAC check failed");
            "internal_error"
        }
    }
}

/// Task M #6: the in-request self-approve signs the approval with the
/// tenant's ACTIVE approval key (the approve handler never auto-provisions
/// one). `Err(blocker)`: `no_active_approval_key`, or `internal_error` when
/// the lookup itself failed (fail-closed).
async fn approval_key_ready(state: &AppState, tenant_id: Uuid) -> Result<(), &'static str> {
    match crate::orchestrator_glue::approval_keys_dao(state)
        .get_active_for_tenant(tenant_id)
        .await
    {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err("no_active_approval_key"),
        Err(e) => {
            tracing::error!(error = %e, "allow-commands dry run: approval key lookup failed");
            Err("internal_error")
        }
    }
}

/// Task H2 `dry_run: true` response. Runs the remaining checks of the real
/// call WITHOUT side effects:
/// - the raw-PUT pre-proposal validation ([`validate_scoped_policy_update`]:
///   423 gates, size, syntax, schema, capability ids) — errors propagate
///   exactly as the real call's would;
/// - the Task D gate for THIS caller on the exact `diff_payload` the real
///   proposal would persist ([`evaluate_self_approval_gate_for_change`], the
///   same code path as the approve handler's gate: setting, strong
///   credentials, live fingerprint, recomputed diff, effective-Low tiers);
/// - the approve handler's RBAC (`ProjectRevisionApprove` + approver
///   threshold), which the in-request auto-approve must also pass.
///
/// Writes nothing (no revision, pseudonym, approval or audit row).
async fn dry_run_response(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
    body: &AllowCommandsBody,
    plan: AllowPlan,
) -> Result<Response, ApiError> {
    let (tenant_uuid, policy_warnings) = crate::routes::policies::validate_scoped_policy_update(
        state,
        op,
        workspace_id,
        project_id,
        agent_id,
        &plan.merge.text,
    )
    .await?;
    let agent_uuid = Uuid::parse_str(agent_id)
        .map_err(|_| ApiError(AgentumError::Config("agent_id must be a UUID".into())))?;
    let payload =
        crate::routes::policies::cedar_update_diff_payload(&plan.merge.text, Some(&plan.base_sha));
    let gate = crate::self_approval::evaluate_self_approval_gate_for_change(
        state,
        op,
        &tenant_uuid.to_string(),
        agent_uuid,
        ProposedDiffClass::CedarPolicy,
        &payload,
        AttestationClass::ServerAttested,
    )
    .await;
    let self_approvable = gate.is_ok();
    let self_approval_reason = gate.err().map(str::to_string);

    // The in-request auto-approve goes through the real approve handler, so
    // its RBAC must pass too (same helpers).
    let approve_rbac: Result<(), &'static str> =
        match crate::routes::revisions::approver_scope(state, op, agent_id).await {
            Err(e) => Err(approve_rbac_blocker(
                &e.0,
                "approver_lacks_revision_approve",
            )),
            Ok(scope) => crate::routes::revisions::approver_threshold_role(state, op, &scope)
                .await
                .map(|_| ())
                .map_err(|e| approve_rbac_blocker(&e.0, "approver_below_threshold")),
        };
    let will_self_approve_blocker: Option<String> = if !body.auto_approve {
        Some("auto_approve_not_requested".to_string())
    } else if let Some(r) = &self_approval_reason {
        Some(r.clone())
    } else if let Err(r) = approve_rbac {
        Some(r.to_string())
    } else {
        approval_key_ready(state, tenant_uuid)
            .await
            .err()
            .map(str::to_string)
    };
    let will_self_approve = will_self_approve_blocker.is_none();
    tracing::debug!(
        agent_id,
        will_self_approve,
        ?will_self_approve_blocker,
        "allow-commands dry run (nothing proposed)"
    );

    let resp = AllowCommandsDryRunResponse {
        dry_run: true,
        expected_state: if will_self_approve {
            "applied"
        } else {
            "awaiting_approval"
        },
        self_approvable,
        self_approval_reason,
        will_self_approve,
        will_self_approve_blocker,
        added_actions: plan.actions,
        cedar_diff: CedarDiff {
            mode: if plan.merge.merged { "merge" } else { "append" },
            base_policy_sha256: plan.base_sha,
            proposed_policy_sha256: policy_fingerprint(Some(&plan.merge.text)),
            removed: plan.merge.removed_block,
            added: plan.merge.added_block,
        },
        proposed_policy: plan.merge.text,
        policy_warnings: serde_json::to_value(&policy_warnings)
            .map_err(AgentumError::Serialization)?,
        catalog_version: CATALOG_VERSION,
    };
    Ok((StatusCode::OK, Json(resp)).into_response())
}

// ───── Handler ───────────────────────────────────────────────────────

pub async fn allow_commands(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    body: Result<Json<AllowCommandsBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    // Same permission as editing the agent's policy: the route layer holds
    // `ProjectPoliciesWrite`; additionally operator role ≥ Admin.
    require_role(&op, OperatorRole::Admin)?;
    reject_read_only_for_mutation(&op)?;
    let Json(body) = body.map_err(ApiError::from)?;
    let agent_id = Uuid::parse_str(body.agent_id.trim())
        .map_err(|_| ApiError(AgentumError::Config("agent_id must be a UUID".into())))?
        .to_string();
    require_agent_scope_match(&op, &agent_id)?;
    if body.actions.is_empty() || body.actions.len() > MAX_ACTIONS {
        return Err(ApiError(AgentumError::Config(format!(
            "actions must contain 1..={MAX_ACTIONS} entries"
        ))));
    }

    // The agent must belong to the URL's workspace/project in this tenant.
    let scope = state
        .agent_resolver
        .resolve(&agent_id)
        .await
        .map_err(AgentumError::Database)?;
    if !crate::routes::policies::scope_matches_path(
        scope.as_ref(),
        &op.tenant_id,
        workspace_id,
        project_id,
    ) {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found in project: {agent_id}"
        ))));
    }

    let plan =
        match plan_allow_commands(&state, &op, workspace_id, project_id, &agent_id, &body).await? {
            Planned::Ready(plan) => plan,
            Planned::Refused(refusals) => {
                if body.dry_run {
                    tracing::debug!(agent_id = %agent_id, ?refusals,
                    "allow-commands dry run: refused (nothing proposed)");
                } else {
                    emit_allow_audit(
                        &state,
                        &op,
                        workspace_id,
                        project_id,
                        &agent_id,
                        None,
                        "denied",
                        json!({ "requested_actions": body.actions, "refusals": refusals }),
                    )
                    .await;
                }
                return Ok(refused(refusals, body.dry_run));
            }
        };
    if let Some(expected) = body.expected_base_sha256.as_deref() {
        if expected != plan.base_sha {
            return Ok(crate::routes::policies::stale_base_response(Some(
                &plan.base_sha,
            )));
        }
    }
    if body.dry_run {
        return dry_run_response(
            &state,
            &op,
            workspace_id,
            project_id,
            &agent_id,
            &body,
            plan,
        )
        .await;
    }
    let AllowPlan {
        actions,
        merge,
        base_sha,
    } = plan;

    // 4. Propose through the normal CedarPolicy path (base CAS: the live
    //    row must still be the one the text was built on).
    let proposal = match crate::routes::policies::propose_scoped_policy_update(
        &state,
        &op,
        workspace_id,
        project_id,
        &agent_id,
        merge.text.clone(),
        Some(&base_sha),
    )
    .await
    {
        Ok(p) => p,
        Err(ScopedProposeError::Api(e)) => return Err(e),
        Err(stale @ ScopedProposeError::StaleBase { .. }) => return Ok(stale.into_response()),
    };
    let (revision_id, fast_applied) = match proposal.outcome {
        ProposalOutcome::AppliedLive { revision_id } => (revision_id, true),
        ProposalOutcome::QueuedAwaitingApproval { revision_id } => (revision_id, false),
    };

    // 5. Task D gate eligibility for THIS caller (read-only evaluation; the
    //    approve handler re-evaluates it before recording anything).
    let row = crate::routes::revisions::load_and_authorize_pub(&state, &op, revision_id).await?;
    let gate = crate::self_approval::evaluate_self_approval_gate(
        &state,
        &op,
        &row,
        row.submitted_by,
        AttestationClass::ServerAttested,
    )
    .await;
    let self_approvable = gate.is_ok();
    let self_approval_reason = gate.err().map(str::to_string);

    let mut self_approved = false;
    let mut applied = fast_applied;
    let mut auto_approve_error = None;
    if body.auto_approve && self_approvable && !applied {
        let canonical =
            crate::routes::revisions::load_submission_event_canonical(&state, revision_id).await?;
        let approve = crate::routes::revisions::approve_revision(
            State(state.clone()),
            Extension(op.clone()),
            Path(revision_id),
            Ok(Json(crate::routes::revisions::ApproveRevisionBody {
                attestation_class: "server_attested".to_string(),
                canonical_bytes_hex: hex::encode(&canonical),
                claimed_roles: None,
                webauthn_assertion: None,
                webauthn_ceremony_id: None,
            })),
        )
        .await;
        let (st, approve_body) = match approve {
            Ok(resp) => read_json(resp).await,
            Err(e) => read_json(e.into_response()).await,
        };
        if st == StatusCode::OK && approve_body["self_approved"] == JsonValue::Bool(true) {
            self_approved = true;
            if revision_state(&state, revision_id).await == "approved" {
                let apply = crate::routes::revisions::apply_revision(
                    State(state.clone()),
                    Extension(op.clone()),
                    Path(revision_id),
                )
                .await;
                let (st, apply_body) = match apply {
                    Ok(resp) => read_json(resp).await,
                    Err(e) => read_json(e.into_response()).await,
                };
                if st == StatusCode::OK {
                    applied = true;
                } else {
                    emit_allow_audit(
                        &state,
                        &op,
                        workspace_id,
                        project_id,
                        &agent_id,
                        Some(revision_id),
                        "conflict",
                        json!({ "added_actions": actions, "apply_status": st.as_u16(),
                                "apply_error": apply_body }),
                    )
                    .await;
                    let status = if st == StatusCode::CONFLICT {
                        StatusCode::CONFLICT
                    } else {
                        st
                    };
                    return Ok((
                        status,
                        Json(json!({
                            "error": apply_body.get("error").cloned()
                                .unwrap_or_else(|| json!("apply_failed")),
                            "revision_id": revision_id,
                            "state": revision_state(&state, revision_id).await,
                            "self_approved": true,
                            "detail": apply_body,
                        })),
                    )
                        .into_response());
                }
            }
        } else {
            auto_approve_error = Some(json!({ "status": st.as_u16(), "body": approve_body }));
        }
    }

    let state_str = if applied {
        "applied".to_string()
    } else {
        revision_state(&state, revision_id).await
    };
    emit_allow_audit(
        &state,
        &op,
        workspace_id,
        project_id,
        &agent_id,
        Some(revision_id),
        "success",
        json!({
            "added_actions": actions,
            "revision_id": revision_id,
            "state": state_str,
            "self_approvable": self_approvable,
            "self_approved": self_approved,
            "mode": if merge.merged { "merge" } else { "append" },
            "acknowledge_risk": body.acknowledge_risk,
            "catalog_version": CATALOG_VERSION,
        }),
    )
    .await;

    let resp = AllowCommandsResponse {
        revision_id,
        state: state_str,
        self_approvable,
        self_approval_reason,
        self_approved,
        added_actions: actions,
        cedar_diff: CedarDiff {
            mode: if merge.merged { "merge" } else { "append" },
            base_policy_sha256: base_sha,
            proposed_policy_sha256: policy_fingerprint(Some(&merge.text)),
            removed: merge.removed_block,
            added: merge.added_block,
        },
        catalog_version: CATALOG_VERSION,
        auto_approve_error,
    };
    let status = if applied {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, Json(resp)).into_response())
}

// ───── Router ────────────────────────────────────────────────────────

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route(
        "/workspaces/:workspace_id/projects/:project_id/endpoint/allow-commands",
        post(allow_commands).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::ProjectPoliciesWrite),
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = "21a252e1-e6f2-4270-96b7-e73da7d5cda4";
    const LIVE: &str = "permit(principal, action == Agentum::Action::\"llm:chat.completion\", resource);\n// keep me\nforbid(principal, action == Agentum::Action::\"tool:bash:curl\", resource);";

    fn a(s: &str) -> String {
        s.to_string()
    }

    /// Task M #6 — RBAC refusals keep their reason; infrastructure errors
    /// (DB, config, …) are `internal_error`, never an RBAC reason.
    #[test]
    fn approve_rbac_blocker_maps_infra_errors_to_internal_error() {
        use agentum_core::AgentumError as E;
        let rbac = "approver_below_threshold";
        assert_eq!(
            approve_rbac_blocker(&E::PermissionDenied("x".into()), rbac),
            rbac
        );
        assert_eq!(approve_rbac_blocker(&E::NotFound("x".into()), rbac), rbac);
        assert_eq!(
            approve_rbac_blocker(&E::Database(sqlx::Error::PoolTimedOut), rbac),
            "internal_error"
        );
        assert_eq!(
            approve_rbac_blocker(&E::Config("bad threshold".into()), rbac),
            "internal_error"
        );
    }

    /// R01 (phase-1 follow-up #2): an allow on an UNCHANGED v1 endpoint
    /// default is built on the served (current) rendering, so the proposed
    /// text keeps the floor forbid; the change relative to what the device
    /// runs is exactly the generated permit; and the proposed text (no
    /// longer a v1 rendering) is then served verbatim — floor still in.
    #[test]
    fn allow_on_unchanged_v1_default_keeps_the_floor() {
        let agent = "6f1e4b2a-1c3d-4e5f-8a9b-0c1d2e3f4a5b";
        let current = agentum_policy_bundle::render_endpoint_default_policy(agent).expect("render");
        let cut = current.find("// Floor (R01").expect("floor section");
        let v1 = format!("{}\n", current[..cut].trim_end());
        assert_eq!(
            agentum_policy_bundle::upgrade_legacy_endpoint_default(&v1, agent).as_deref(),
            Some(current.as_str()),
            "fixture is the v1 rendering"
        );
        let base = proposal_base_text(Some(&v1), agent).expect("row");
        assert_eq!(base, current);
        let m = merge_allowed_commands(&base, agent, &[a("tool:zsh:uptime")], true);
        assert!(m.text.contains("context.floor.containsAny"), "{}", m.text);
        assert!(m.text.contains("tool:zsh:uptime"));
        assert_eq!(
            crate::routes::policies::served_endpoint_policy_text(&m.text, agent),
            m.text,
            "the proposed text is served verbatim"
        );
        // Building on the STORED v1 text would have lost the floor.
        let lost = merge_allowed_commands(&v1, agent, &[a("tool:zsh:uptime")], true);
        assert!(!lost.text.contains("context.floor"));
        // A custom / edited row is used verbatim.
        assert_eq!(
            proposal_base_text(Some("permit(principal, action, resource);"), agent).as_deref(),
            Some("permit(principal, action, resource);")
        );
        assert_eq!(proposal_base_text(None, agent), None);
    }

    /// R23 `allow_commands_generated_block_validates`: the block the
    /// allow-commands flow generates, merged onto the endpoint default
    /// template, has no policy-schema error (it is validated on save).
    #[test]
    fn allow_commands_generated_block_validates() {
        let agent = "00000000-0000-0000-0000-0000000000a1";
        let live = agentum_policy_bundle::render_endpoint_default_policy(agent).expect("template");
        let actions = vec![
            a("tool:bash:kubectl:get"),
            a("tool:bash:ls"),
            a("tool:bash:@ssm:systemctl:status"),
        ];
        let merged = merge_allowed_commands(&live, agent, &actions, true);
        let diagnostics = crate::policy_validation::diagnostics_for(
            &merged.text,
            &agentum_authz::SchemaOverlay::default(),
            false,
        )
        .expect("validator runs");
        let errors: Vec<_> = diagnostics.iter().filter(|d| d.is_error()).collect();
        assert!(errors.is_empty(), "{errors:#?}\n{}", merged.text);
    }

    #[test]
    fn render_block_is_agent_pinned_and_marked() {
        let b = render_allowed_block(AGENT, &[a("tool:bash:journalctl"), a("tool:bash:uptime")]);
        assert_eq!(
            b,
            format!(
                "// lupid:allowed-commands\npermit(\n    principal == Agentum::Agent::\"{AGENT}\",\n    action in [\n        Agentum::Action::\"tool:bash:journalctl\",\n        Agentum::Action::\"tool:bash:uptime\"\n    ],\n    resource\n);"
            )
        );
        assert!(<cedar_policy::PolicySet as std::str::FromStr>::from_str(&b).is_ok());
    }

    #[test]
    fn append_preserves_live_text_byte_for_byte() {
        let m = merge_allowed_commands(LIVE, AGENT, &[a("tool:bash:uptime")], true);
        assert!(!m.merged);
        assert!(m.text.starts_with(LIVE));
        assert_eq!(
            m.text,
            format!(
                "{LIVE}\n\n{}\n",
                render_allowed_block(AGENT, &[a("tool:bash:uptime")])
            )
        );
        // Empty live policy ⇒ just the block.
        let m = merge_allowed_commands("", AGENT, &[a("tool:bash:uptime")], true);
        assert_eq!(
            m.text,
            format!(
                "{}\n",
                render_allowed_block(AGENT, &[a("tool:bash:uptime")])
            )
        );
    }

    #[test]
    fn merge_extends_existing_generated_block_in_place() {
        let existing = render_allowed_block(AGENT, &[a("tool:bash:uptime")]);
        let live = format!("{LIVE}\n\n{existing}\n// after\n");
        let m = merge_allowed_commands(
            &live,
            AGENT,
            &[a("tool:bash:df"), a("tool:bash:uptime")],
            true,
        );
        assert!(m.merged);
        assert_eq!(m.removed_block.as_deref(), Some(existing.as_str()));
        let merged = render_allowed_block(AGENT, &[a("tool:bash:uptime"), a("tool:bash:df")]);
        assert_eq!(m.text, format!("{LIVE}\n\n{merged}\n// after\n"));
    }

    #[test]
    fn hand_edited_or_foreign_marked_block_is_not_merged() {
        let existing = render_allowed_block(AGENT, &[a("tool:bash:uptime")]);
        // Hand-edited (condition added) ⇒ not the generated shape ⇒ append.
        let edited = existing.replace(
            "    resource\n);",
            "    resource\n) when { context.x == 1 };",
        );
        let live = format!("{LIVE}\n{edited}\n");
        let m = merge_allowed_commands(&live, AGENT, &[a("tool:bash:df")], true);
        assert!(!m.merged);
        assert!(m.text.starts_with(&live));
        // Block of ANOTHER agent ⇒ append.
        let other = render_allowed_block("other-agent", &[a("tool:bash:uptime")]);
        let live = format!("{LIVE}\n{other}\n");
        let m = merge_allowed_commands(&live, AGENT, &[a("tool:bash:df")], true);
        assert!(!m.merged);
        assert!(m.text.starts_with(&live));
        // Marker not alone on its line ⇒ ignored.
        let live = format!("{LIVE}\n  {existing}\n");
        assert!(!merge_allowed_commands(&live, AGENT, &[a("tool:bash:df")], true).merged);
        // Merge disabled ⇒ append.
        let live = format!("{LIVE}\n{existing}\n");
        assert!(!merge_allowed_commands(&live, AGENT, &[a("tool:bash:df")], false).merged);
    }

    #[test]
    fn unsafe_action_chars_are_rejected() {
        for bad in [
            "tool:bash:a\"b",
            "tool:bash:a\\b",
            "tool:bash:a b",
            "tool:bash:é",
        ] {
            assert!(!bad.chars().all(is_safe_action_char), "{bad}");
        }
        assert!("tool:bash:kubectl:get".chars().all(is_safe_action_char));
    }

    /// Dry run with the real engine: an explicit forbid still wins over the
    /// generated permit ⇒ `forbidden_by_policy`; otherwise the permit allows.
    #[tokio::test]
    async fn dry_run_with_real_engine_detects_live_forbid() {
        let engine = agentum_authz::PolicyEngine::with_memory_store()
            .await
            .expect("engine");
        let block = render_allowed_block(AGENT, &[a("tool:bash:curl"), a("tool:bash:uptime")]);
        let text = format!("{LIVE}\n{block}\n");
        let eval = |action: &str| {
            let req = AuthzRequest {
                tenant_id: agentum_core::SYSTEM_TENANT_ID_STR,
                agent_id: AGENT,
                action,
                resource: "api.deepseek.com",
                context: json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            };
            dry_run_refusal(&engine.evaluate_inline(&req, &text).expect("eval"))
        };
        assert_eq!(eval("tool:bash:curl"), Some("forbidden_by_policy"));
        assert_eq!(eval("tool:bash:uptime"), None);
        assert_eq!(eval("tool:bash:df"), Some("dry_run_not_allowed"));
    }

    /// Final review #2: the dry run evaluates exactly the agent's proposed
    /// OWN row (what its device bundle will carry) — an unscoped forbid or
    /// permit living on ANOTHER agent's row in the central tenant set
    /// neither blocks nor grants anything here.
    #[tokio::test]
    async fn dry_run_ignores_other_agents_rows() {
        let engine = agentum_authz::PolicyEngine::with_memory_store()
            .await
            .expect("engine");
        engine
            .load_inline(
                r#"forbid(principal, action == Agentum::Action::"tool:bash:uptime", resource);
permit(principal, action == Agentum::Action::"tool:bash:df", resource);"#,
            )
            .await
            .expect("load other agent's row");
        let block = render_allowed_block(AGENT, &[a("tool:bash:uptime")]);
        let text = format!("{LIVE}\n{block}\n");
        let ctx = AgentCedarContext::empty();
        let run = |action: &str| {
            dry_run(
                &engine,
                agentum_core::SYSTEM_TENANT_ID_STR,
                AGENT,
                action,
                "api.deepseek.com",
                &text,
                &ctx,
            )
        };
        assert_eq!(run("tool:bash:uptime"), None);
        assert_eq!(run("tool:bash:df"), Some("dry_run_not_allowed"));
    }

    /// R21: an erroring `forbid` now denies (`forbid_error:<id>`), so the dry
    /// run must evaluate with the COMPLETE Gate-2 context, as the endpoint
    /// does. On an empty context a CONDITIONAL forbid that reads
    /// `context.flags` unguarded (the shipped sre-agent policy has one for
    /// `journalctl` follow mode) errors, and the one-click allow of a command
    /// it does not forbid would be refused as `forbidden_by_policy`.
    #[tokio::test]
    async fn r21_dry_run_evaluates_conditional_forbids_on_the_complete_context() {
        let engine = agentum_authz::PolicyEngine::with_memory_store()
            .await
            .expect("engine");
        let live = format!(
            "{LIVE}\nforbid(principal, action == Agentum::Action::\"tool:bash:journalctl\", resource)\n\
             when {{ context.flags.containsAny([\"-f\", \"--follow\"]) }};\n\
             forbid(principal, action == Agentum::Action::\"tool:bash:uptime\", resource)\n\
             when {{ context.not_a_gate2_key == 1 }};"
        );
        let block =
            render_allowed_block(AGENT, &[a("tool:bash:journalctl"), a("tool:bash:uptime")]);
        let text = format!("{live}\n{block}\n");
        let ctx = AgentCedarContext::empty();
        let run = |action: &str| {
            dry_run(
                &engine,
                agentum_core::SYSTEM_TENANT_ID_STR,
                AGENT,
                action,
                "api.deepseek.com",
                &text,
                &ctx,
            )
        };
        // The follow-mode forbid evaluates cleanly (no flags) ⇒ allowed.
        assert_eq!(run("tool:bash:journalctl"), None);
        // A forbid that errors even on the complete context is a broken
        // forbid: fail closed.
        assert_eq!(run("tool:bash:uptime"), Some("forbidden_by_policy"));
    }
}
