//! Task C (2026-10-07 endpoint observe/allow UX) — "Observed commands".
//!
//! `GET /workspaces/:workspace_id/projects/:project_id/endpoint/observed-commands`
//!
//! Aggregates the shell sub-actions endpoint agents actually ran (Task B
//! audit detail, `endpoint_audit_events`) via
//! [`AuditStore::query_observed_commands`] and enriches each
//! `(agent_id, action)` row with:
//! - the catalog risk tier + hard-floor flag + accepted example command
//!   (`agentum_llm_filter::shell_catalog`, the `_shell` variants);
//! - `current_verdict`: the action evaluated against the agent's CURRENT
//!   central Cedar policy set (same `PolicyEngine` + `AgentCedarContext` path
//!   as `POST /policies/simulate`).
//!
//! ## Query parameters
//! - `agent_id` / `device_id` — optional UUID narrowing (422 if malformed, like the sibling activity route).
//! - `since` — RFC3339 timestamp OR a relative window `<n>m|h|d`
//!   (default `7d`, clamped to 90 days).
//! - `limit` — rows per bucket, default 200, max 1000.
//!
//! ## Gate
//! `Action::ProjectEndpointAuditRead` (endpoint-audit read; the response
//! carries redacted command lines). `require_action` resolves the
//! workspace/project against the operator's tenant; the ClickHouse query
//! still binds `(tenant_id, workspace_id, project_id)` as defence in depth.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_audit::{
    ObservedCommandRow, ObservedCommandsFilter, UnanalyzableCommandRow, OBSERVED_COMMANDS_MAX_LIMIT,
};
use agentum_authz::{AgentCedarContext, AuthzDecision, AuthzRequest, DenyCode, Outcome};
use agentum_core::AgentumError;
use agentum_llm_filter::{entry_for_shell_action, ShellToolConfig, Tier, CATALOG_VERSION};

use crate::{
    error::ApiError,
    middleware::scope_access::{require_action, Action},
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

const DEFAULT_LIMIT: u32 = 200;
const DEFAULT_SINCE: &str = "7d";
const MAX_WINDOW_DAYS: i64 = 90;

// ───── Wire shapes ───────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
pub struct ObservedCommandsParams {
    pub agent_id: Option<String>,
    pub device_id: Option<String>,
    /// RFC3339 lower bound or relative `<n>m|h|d`. Default `7d`.
    pub since: Option<String>,
    pub limit: Option<u32>,
}

/// Per-action counts, per evaluated sub-action occurrence over the window.
/// - `allowed`: the endpoint PDP allowed the sub-action.
/// - `denied`: denied and enforced (`detail.would_block == false`).
/// - `would_block`: denied but the call went through
///   (`detail.would_block == true`). Only meaningful once endpoint observe
///   mode (Task G) lands; until then it is always 0.
/// - `forbid`: denied with the never-softenable flag — an explicit Cedar
///   `forbid`, a catalog hard floor, OR a STRUCTURAL PDP deny (no policy
///   installed, agent suspended/inactive, stale bundle, declared-tools/MCP
///   fence). "Forbidden or structural", NOT proof of an explicit `forbid`
///   statement; overlaps `denied` / `would_block`. Use
///   `current_verdict.deny_kind` for the precise current classification.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ObservedCounts {
    pub allowed: u64,
    pub denied: u64,
    pub would_block: u64,
    pub forbid: u64,
}

/// The action evaluated now against the agent's live central Cedar.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CurrentVerdict {
    /// `allow` | `deny`.
    pub decision: &'static str,
    /// On deny: `default_deny` (no permit matched — allowable),
    /// `forbid` (a forbid policy matched), `hard_floor` (catalog hard floor,
    /// default-denied), `no_policy` (no Cedar installed for the tenant),
    /// `error` (request/context/entity error — fail closed). `None` on allow.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_kind: Option<&'static str>,
    /// Determining policy id (permit on allow, forbid on deny), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// sha256 hex of the tenant policy set evaluated.
    pub policy_hash: String,
    /// R01: `true` when the row carries no Gate-2 v2 facts (an event written
    /// before v2, or truncated facts), so the verdict was evaluated with an
    /// EMPTY Cedar context: a `context`-conditioned rule (e.g. the endpoint
    /// default's floor forbid) could not apply. Omitted when `false`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub context_unavailable: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ObservedCommandOut {
    pub agent_id: String,
    pub action: String,
    /// Shell tool name parsed from the action (`tool:<tool>[:...]`).
    pub tool: String,
    /// `None` for the base `tool:<shell>` row.
    pub bin: Option<String>,
    pub verb: Option<String>,
    pub count: u64,
    pub last_seen: DateTime<Utc>,
    pub example_command_redacted: Option<String>,
    pub counts: ObservedCounts,
    /// Effective risk tier (`low|medium|high|unknown`; unknown ⇒ treat as
    /// high). Catalog-only until Task D's tenant overrides land.
    pub tier: &'static str,
    /// Where `tier` came from: `catalog` | `override` (per-tenant override,
    /// Task D — the "customized" marker; never for a hard-floor action).
    pub tier_source: &'static str,
    /// Never allowable, never overridable.
    pub hard_floor: bool,
    /// Accepted command form for the catalog entry (e.g.
    /// `journalctl --no-pager`); `None` if not catalogued.
    pub catalog_example: Option<String>,
    pub catalog_rationale: Option<&'static str>,
    /// `None` when the agent's Cedar context could not be loaded.
    pub current_verdict: Option<CurrentVerdict>,
    /// Server-computed: may this action be offered for one-click Allow?
    /// `true` only for a concrete `tool:<shell>:<bin>[:<verb>]` sub-action of
    /// a configured shell tool that is catalogued (tier not `unknown`), not
    /// hard floor, and whose current verdict is a plain `default_deny`.
    pub allowable: bool,
    /// Why `allowable` is false (stable machine string): `base_tool_action`,
    /// `not_a_shell_sub_action`, `hard_floor`, `unknown_tier`,
    /// `forbidden_by_policy`, `no_policy`, `verdict_error`,
    /// `verdict_unavailable`, `already_allowed`. `None` when allowable.
    pub not_allowable_reason: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UnanalyzableOut {
    pub agent_id: String,
    pub tool: String,
    pub reason: String,
    pub count: u64,
    pub last_seen: DateTime<Utc>,
    pub example_command_redacted: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ObservedCommandsResponse {
    pub catalog_version: &'static str,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub actions: Vec<ObservedCommandOut>,
    pub unanalyzable: Vec<UnanalyzableOut>,
    pub truncated: bool,
}

// ───── Handler ───────────────────────────────────────────────────────

pub async fn get_observed_commands(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ObservedCommandsParams>,
) -> Result<Json<ObservedCommandsResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let now = Utc::now();
    let from = resolve_since(q.since.as_deref(), now)?;
    let agent_id = validate_uuid_param("agent_id", q.agent_id)?;
    let device_id = validate_uuid_param("device_id", q.device_id)?;
    let limit = q
        .limit
        .unwrap_or(DEFAULT_LIMIT)
        .clamp(1, OBSERVED_COMMANDS_MAX_LIMIT);

    let filter = ObservedCommandsFilter {
        tenant_id: op.tenant_id.clone(),
        workspace_id: workspace_id.to_string(),
        project_id: project_id.to_string(),
        agent_id,
        device_id,
        from_ts: from,
        to_ts: now,
        limit,
    };
    let observed = state
        .audit_store
        .query_observed_commands(&filter)
        .await
        .map_err(ApiError)?;

    let cfg = match filter.agent_id.as_deref() {
        Some(agent) => central_shell_tool_config_for_agent(&state, &op.tenant_id, agent).await,
        None => central_shell_tool_config(),
    };
    // Task D: effective tier = per-tenant override ?? catalog (hard floor
    // ignores overrides). An override-table read failure degrades to the
    // catalog tier (display surface; the self-approval gate itself refuses
    // on that error) — logged, never 500s the panel.
    let overrides =
        match crate::shell_tiers::load_override_map(&state.workspaces_pg_pool, &op.tenant_id).await
        {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e,
                    "observed-commands: shell catalog overrides unavailable; catalog tiers only");
                Default::default()
            }
        };
    let tiers = TierResolver::with_overrides(&cfg, overrides);

    // One Cedar-context load per distinct agent. A load failure degrades
    // that agent's verdicts to `null` (display-only surface).
    // Each agent's verdict is computed against ITS device-bundle policy
    // text (own row), as the endpoint evaluates it.
    #[allow(clippy::type_complexity)]
    let mut contexts: HashMap<String, Option<(AgentCedarContext, Option<String>)>> = HashMap::new();
    for row in &observed.actions {
        if contexts.contains_key(&row.agent_id) {
            continue;
        }
        let ctx = match crate::routes::policies::load_agent_cedar_context(
            &state,
            &op.tenant_id,
            &row.agent_id,
            false,
            &BTreeMap::new(),
        )
        .await
        {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!(agent_id = %row.agent_id, error = %e,
                    "observed-commands: agent Cedar context load failed; verdict omitted");
                None
            }
        };
        let text = match ctx {
            None => None,
            Some(c) => match crate::routes::policies::load_bundle_policy_text(
                &state,
                &op.tenant_id,
                &row.agent_id,
            )
            .await
            {
                Ok(t) => Some((c, t)),
                Err(e) => {
                    tracing::warn!(agent_id = %row.agent_id, error = %e,
                        "observed-commands: agent policy load failed; verdict omitted");
                    None
                }
            },
        };
        contexts.insert(row.agent_id.clone(), text);
    }

    let actions = observed
        .actions
        .into_iter()
        .map(|row| {
            let verdict =
                contexts
                    .get(&row.agent_id)
                    .and_then(|c| c.as_ref())
                    .map(|(ctx, text)| {
                        observed_row_verdict(
                            &state.policy,
                            &op.tenant_id,
                            &row.agent_id,
                            &row.action,
                            row.host.as_deref().unwrap_or("*"),
                            ctx,
                            tiers.hard_floor(&row.action),
                            text.as_deref(),
                            row.example_facts.as_ref(),
                        )
                    });
            enrich_row(row, &tiers, verdict)
        })
        .collect();

    Ok(Json(ObservedCommandsResponse {
        catalog_version: CATALOG_VERSION,
        from,
        to: now,
        actions,
        unanalyzable: observed
            .unanalyzable
            .into_iter()
            .map(unanalyzable_out)
            .collect(),
        truncated: observed.truncated,
    }))
}

// ───── Helpers ───────────────────────────────────────────────────────

/// Shell tools the central plane treats as shell tools for tier lookup,
/// when no agent is in view (tenant-wide catalog surfaces): the built-in
/// descriptors, plus the deprecated `AGENTUM_SHELL_TOOLS` fallback (R23
/// §4.3: each listed name without a descriptor becomes a synthetic shell
/// descriptor). A tool outside this set tiers as `Unknown` (⇒ High).
pub(crate) fn central_shell_tool_config() -> ShellToolConfig {
    shell_tool_config_of(&with_env_shell_tools(
        agentum_policy_model::descriptor::DescriptorSet::builtin(),
    ))
}

/// The shell tools of a descriptor set, the pre-R23 default list's order
/// first (`bash` stays the catalog's default tool), then the others.
pub(crate) fn shell_tool_config_of(
    descriptors: &agentum_policy_model::descriptor::DescriptorSet,
) -> ShellToolConfig {
    let described = ShellToolConfig::from_descriptors(descriptors);
    let mut names: Vec<String> = ShellToolConfig::default()
        .tools()
        .iter()
        .filter(|t| described.is_shell_tool(t))
        .cloned()
        .collect();
    for t in described.tools() {
        if !names.contains(t) {
            names.push(t.clone());
        }
    }
    // Tool names never contain `,` (descriptor name rule).
    ShellToolConfig::from_csv(Some(&names.join(",")))
}

/// The shell tool config of one agent: its effective descriptors (agent >
/// project > tenant > builtin) plus the `AGENTUM_SHELL_TOOLS` fallback.
pub(crate) async fn central_shell_tool_config_for_agent(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
) -> ShellToolConfig {
    let descriptors =
        crate::policy_validation::effective_descriptor_set(&state.pool, tenant_id, agent_id).await;
    shell_tool_config_of(&with_env_shell_tools(&descriptors))
}

/// `descriptors` plus a synthetic shell descriptor for every name in the
/// deprecated `AGENTUM_SHELL_TOOLS` that no descriptor matches. The env
/// var is logged once per process as deprecated.
pub(crate) fn with_env_shell_tools(
    descriptors: &agentum_policy_model::descriptor::DescriptorSet,
) -> agentum_policy_model::descriptor::DescriptorSet {
    let env: Vec<String> = std::env::var("AGENTUM_SHELL_TOOLS")
        .ok()
        .map(|csv| {
            csv.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if env.is_empty() {
        return descriptors.clone();
    }
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        tracing::warn!(
            "AGENTUM_SHELL_TOOLS is deprecated (R23): describe shell tools with tool descriptors \
             (PUT /api/v1/tenants/:tid/tool-descriptors/:id) instead"
        );
    });
    let extra: Vec<agentum_policy_model::descriptor::ToolDescriptor> = descriptors
        .iter()
        .filter(|d| d.source != agentum_policy_model::descriptor::DescriptorSource::Builtin)
        .cloned()
        .collect();
    agentum_policy_model::descriptor::DescriptorSet::with_overrides_and_env(&extra, &env)
}

pub(crate) use crate::shell_tiers::TierResolver;

/// Split `tool:<tool>[:<bin>[:<verb>]]` into `(tool, bin, verb)`. Reused by
/// Task F (`endpoint_simulate_shell`) for the per-command breakdown.
pub(crate) fn split_action(action: &str) -> (String, Option<String>, Option<String>) {
    let rest = action.strip_prefix("tool:").unwrap_or(action);
    let mut parts = rest.splitn(3, ':');
    let tool = parts.next().unwrap_or_default().to_string();
    let bin = parts.next().filter(|s| !s.is_empty()).map(str::to_string);
    let verb = parts.next().filter(|s| !s.is_empty()).map(str::to_string);
    (tool, bin, verb)
}

/// Server-side allowability assessment of one observed action — the single
/// source of truth for the panel's `allowable` flag AND the Task E one-click
/// Allow route (which re-computes it, never trusting the client).
#[derive(Debug, Clone)]
pub(crate) struct ActionAssessment {
    pub tier: Tier,
    pub tier_source: &'static str,
    pub hard_floor: bool,
    /// `None` ⇔ allowable (see [`ObservedCommandOut::not_allowable_reason`]).
    pub not_allowable_reason: Option<&'static str>,
}

pub(crate) fn assess_action(
    tiers: &TierResolver<'_>,
    action: &str,
    verdict: Option<&CurrentVerdict>,
) -> ActionAssessment {
    let (tier, tier_source) = tiers.effective_tier(action);
    let hard_floor = tiers.hard_floor(action);
    ActionAssessment {
        tier,
        tier_source,
        hard_floor,
        not_allowable_reason: not_allowable_reason(tiers.cfg(), action, hard_floor, tier, verdict),
    }
}

/// Observed, assessed actions of ONE agent (Task E). Unlike the display
/// route this is fail-closed: a Cedar-context load or audit query error is
/// an error, never a degraded verdict.
pub(crate) struct AgentObservedAssessment {
    pub ctx: AgentCedarContext,
    /// action → (assessment, resource the verdict was evaluated against).
    pub actions: HashMap<String, (ActionAssessment, String)>,
    /// The observed query hit its row limit (an unlisted action may still
    /// have been observed — callers treat it as not observed: fail-closed).
    pub truncated: bool,
}

/// Re-compute the observed-commands assessment for one agent over the
/// maximum window (90 days, max rows). Same SQL, verdict and allowability
/// logic as [`get_observed_commands`].
pub(crate) async fn assess_observed_actions_for_agent(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
    tiers: &TierResolver<'_>,
) -> Result<AgentObservedAssessment, ApiError> {
    let now = Utc::now();
    let filter = ObservedCommandsFilter {
        tenant_id: tenant_id.to_string(),
        workspace_id: workspace_id.to_string(),
        project_id: project_id.to_string(),
        agent_id: Some(agent_id.to_string()),
        device_id: None,
        from_ts: now - ChronoDuration::days(MAX_WINDOW_DAYS),
        to_ts: now,
        limit: OBSERVED_COMMANDS_MAX_LIMIT,
    };
    let observed = state
        .audit_store
        .query_observed_commands(&filter)
        .await
        .map_err(ApiError)?;
    let ctx = crate::routes::policies::load_agent_cedar_context(
        state,
        tenant_id,
        agent_id,
        false,
        &BTreeMap::new(),
    )
    .await?;
    let device_policy =
        crate::routes::policies::load_bundle_policy_text(state, tenant_id, agent_id).await?;
    let mut actions = HashMap::new();
    for row in observed.actions {
        if row.agent_id != agent_id {
            continue; // defence in depth over the SQL agent filter
        }
        let resource = row.host.clone().unwrap_or_else(|| "*".to_string());
        let verdict = observed_row_verdict(
            &state.policy,
            tenant_id,
            agent_id,
            &row.action,
            &resource,
            &ctx,
            tiers.hard_floor(&row.action),
            device_policy.as_deref(),
            row.example_facts.as_ref(),
        );
        let a = assess_action(tiers, &row.action, Some(&verdict));
        actions.insert(row.action, (a, resource));
    }
    Ok(AgentObservedAssessment {
        ctx,
        actions,
        truncated: observed.truncated,
    })
}

fn enrich_row(
    row: ObservedCommandRow,
    tiers: &TierResolver<'_>,
    current_verdict: Option<CurrentVerdict>,
) -> ObservedCommandOut {
    let (tool, bin, verb) = split_action(&row.action);
    let entry = entry_for_shell_action(tiers.cfg(), &row.action);
    let ActionAssessment {
        tier,
        tier_source,
        hard_floor,
        not_allowable_reason,
    } = assess_action(tiers, &row.action, current_verdict.as_ref());
    ObservedCommandOut {
        allowable: not_allowable_reason.is_none(),
        not_allowable_reason,
        hard_floor,
        tier: tier.as_str(),
        tier_source,
        catalog_example: entry.map(|e| e.example_command()),
        catalog_rationale: entry.map(|e| e.rationale),
        tool,
        bin,
        verb,
        count: row.count,
        last_seen: row.last_seen,
        example_command_redacted: row.example_command_redacted,
        counts: ObservedCounts {
            allowed: row.allowed,
            denied: row.denied,
            would_block: row.would_block,
            forbid: row.forbid,
        },
        current_verdict,
        agent_id: row.agent_id,
        action: row.action,
    }
}

/// `None` ⇔ allowable. Fail-closed: anything not positively a default-
/// denied, catalogued, non-floor concrete shell sub-action is refused.
fn not_allowable_reason(
    cfg: &ShellToolConfig,
    action: &str,
    hard_floor: bool,
    tier: Tier,
    verdict: Option<&CurrentVerdict>,
) -> Option<&'static str> {
    let Some(rest) = action.strip_prefix("tool:") else {
        return Some("not_a_shell_sub_action");
    };
    if !rest.contains(':') {
        return Some(if cfg.is_shell_tool(rest) {
            "base_tool_action"
        } else {
            "not_a_shell_sub_action"
        });
    }
    // R01 Gate-2 v2 forms: `@unanalyzable` covers EVERY command that could
    // not be analysed and remote `@ssm:` / `@ssh:` / `@kexec:` /
    // `@container:` programs run on other hosts — neither is ever offered
    // for one-click Allow (a hand-written policy decides). `aws:<svc>:<op>`
    // is a concrete program but uncatalogued (falls to `unknown_tier`).
    // Otherwise concrete `<bin>[:<verb>]` only: no wildcard umbrella, no
    // empty parts, no deeper nesting.
    use crate::shell_tiers::{shell_action_form, ShellActionForm};
    match shell_action_form(cfg, action) {
        ShellActionForm::Unanalyzable => return Some("unanalyzable"),
        ShellActionForm::Remote => return Some("remote_action"),
        ShellActionForm::Local | ShellActionForm::AwsOperation => {}
        ShellActionForm::Other => return Some("not_a_shell_sub_action"),
    }
    if hard_floor {
        return Some("hard_floor");
    }
    if tier == Tier::Unknown {
        return Some("unknown_tier");
    }
    match verdict {
        None => Some("verdict_unavailable"),
        Some(v) if v.decision == "allow" => Some("already_allowed"),
        Some(v) => match v.deny_kind {
            Some("default_deny") => None,
            Some("forbid") => Some("forbidden_by_policy"),
            Some("no_policy") => Some("no_policy"),
            Some("hard_floor") => Some("hard_floor"),
            _ => Some("verdict_error"),
        },
    }
}

fn unanalyzable_out(r: UnanalyzableCommandRow) -> UnanalyzableOut {
    UnanalyzableOut {
        agent_id: r.agent_id,
        tool: r.tool,
        reason: r.reason,
        count: r.count,
        last_seen: r.last_seen,
        example_command_redacted: r.example_command_redacted,
    }
}

/// Evaluate `action` for `agent_id` against `device_policy` — the Cedar
/// text the agent's device bundle carries
/// ([`crate::routes::policies::load_bundle_policy_text`]: the agent's OWN
/// row, or a draft that would replace it), NOT the tenant-merged central
/// PolicySet: a permit / forbid on another agent's row never reaches the
/// endpoint, so it must not change this verdict either. `None` (no row) ⇒
/// `no_policy`; text that does not evaluate ⇒ `error` (fail-closed). Cedar
/// only: endpoint-PDP structural fences (suspend short-circuit,
/// declared_tools, MCP grants, bundle staleness) are not replayed here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn current_verdict(
    engine: &agentum_authz::PolicyEngine,
    tenant_id: &str,
    agent_id: &str,
    action: &str,
    resource: &str,
    ctx: &AgentCedarContext,
    hard_floor: bool,
    device_policy: Option<&str>,
) -> CurrentVerdict {
    current_verdict_with_context(
        engine,
        tenant_id,
        agent_id,
        action,
        resource,
        ctx,
        hard_floor,
        device_policy,
        &serde_json::json!({}),
    )
}

/// [`current_verdict`] with an explicit Cedar request `context` (R01: the
/// Gate-2 v2 facts the endpoint evaluates a sub-action with).
#[allow(clippy::too_many_arguments)]
pub(crate) fn current_verdict_with_context(
    engine: &agentum_authz::PolicyEngine,
    tenant_id: &str,
    agent_id: &str,
    action: &str,
    resource: &str,
    ctx: &AgentCedarContext,
    hard_floor: bool,
    device_policy: Option<&str>,
    context: &serde_json::Value,
) -> CurrentVerdict {
    let Some(text) = device_policy else {
        return CurrentVerdict {
            decision: "deny",
            deny_kind: Some("no_policy"),
            rule_id: None,
            policy_hash: String::new(),
            context_unavailable: false,
        };
    };
    let req = AuthzRequest {
        tenant_id,
        agent_id,
        action,
        resource,
        context: context.clone(),
        context_hash: 0,
        dimensions: BTreeMap::new(),
    };
    match engine.evaluate_inline_with_context(&req, text, Some(ctx)) {
        Ok(d) => classify_decision(&d, hard_floor),
        Err(_) => CurrentVerdict {
            decision: "deny",
            deny_kind: Some("error"),
            rule_id: None,
            policy_hash: String::new(),
            context_unavailable: false,
        },
    }
}

/// R01: the Cedar context to re-evaluate an observed row with — the complete
/// Gate-2 v2 context shape (`shell_model::context::base_context`, every key
/// present, so no `forbid` errors on a missing attribute) overlaid with the
/// latest stored facts of that sub-action. `None` for a v1 row (no facts),
/// non-object facts or a truncated facts marker (`{"truncated": …}`): the
/// caller then evaluates with an empty context and flags
/// `context_unavailable`. The stored facts are the endpoint's REDACTED audit
/// projection (no `command` / `segment`; those stay empty here).
pub(crate) fn observed_verdict_context(
    action: &str,
    facts: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    let facts = facts?.as_object()?;
    if facts.contains_key("truncated") {
        return None;
    }
    let tool = action
        .strip_prefix("tool:")
        .and_then(|r| r.split(':').next())
        .unwrap_or_default();
    let mut ctx = agentum_llm_filter::shell_model::context::base_context(
        &agentum_llm_filter::shell_model::context::ContextInput { tool, command: "" },
    );
    overlay_json(&mut ctx, facts);
    Some(ctx)
}

/// Recursively overlay `src` onto `dst`: objects merge key by key, any other
/// value replaces. Keys only in `src` are added.
fn overlay_json(dst: &mut serde_json::Value, src: &serde_json::Map<String, serde_json::Value>) {
    let Some(d) = dst.as_object_mut() else {
        *dst = serde_json::Value::Object(src.clone());
        return;
    };
    for (k, v) in src {
        match (d.get_mut(k), v) {
            (Some(existing @ serde_json::Value::Object(_)), serde_json::Value::Object(sv)) => {
                overlay_json(existing, sv)
            }
            _ => {
                d.insert(k.clone(), v.clone());
            }
        }
    }
}

/// The current verdict of an observed row: evaluated with its stored v2
/// facts when present ([`observed_verdict_context`]), else with an empty
/// context and `context_unavailable = true`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn observed_row_verdict(
    engine: &agentum_authz::PolicyEngine,
    tenant_id: &str,
    agent_id: &str,
    action: &str,
    resource: &str,
    ctx: &AgentCedarContext,
    hard_floor: bool,
    device_policy: Option<&str>,
    facts: Option<&serde_json::Value>,
) -> CurrentVerdict {
    match observed_verdict_context(action, facts) {
        Some(context) => current_verdict_with_context(
            engine,
            tenant_id,
            agent_id,
            action,
            resource,
            ctx,
            hard_floor,
            device_policy,
            &context,
        ),
        None => CurrentVerdict {
            context_unavailable: true,
            ..current_verdict(
                engine,
                tenant_id,
                agent_id,
                action,
                resource,
                ctx,
                hard_floor,
                device_policy,
            )
        },
    }
}

/// Classify a raw Cedar [`AuthzDecision`] into the stable
/// `decision`/`deny_kind` vocabulary. Reused by Task F
/// (`endpoint_simulate_shell`) so the live and draft-policy dry-run paths
/// share one taxonomy (`forbid` / `default_deny` / `hard_floor` /
/// `no_policy` / `error`).
pub(crate) fn classify_decision(d: &AuthzDecision, hard_floor: bool) -> CurrentVerdict {
    let (decision, deny_kind) = match d.outcome {
        Outcome::Allow => ("allow", None),
        Outcome::Deny => {
            let kind = if d.rule_id.is_some() {
                "forbid"
            } else if d.deny_code == Some(DenyCode::NoPolicy) {
                "no_policy"
            } else if d.deny_code != Some(DenyCode::CedarPolicy) || d.reason.is_some() {
                // Invalid request/context/entities, or a Cedar evaluation
                // error (e.g. an erroring forbid) — fail closed.
                "error"
            } else if hard_floor {
                "hard_floor"
            } else {
                "default_deny"
            };
            ("deny", Some(kind))
        }
    };
    CurrentVerdict {
        decision,
        deny_kind,
        rule_id: d.rule_id.clone(),
        policy_hash: agentum_authz::policy_hash_hex(&d.policy_hash),
        context_unavailable: false,
    }
}

fn validate_uuid_param(name: &str, v: Option<String>) -> Result<Option<String>, ApiError> {
    match v.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => Uuid::parse_str(s)
            .map(|u| Some(u.to_string()))
            .map_err(|_| ApiError(AgentumError::Config(format!("{name} must be a UUID")))),
    }
}

/// Resolve `since` to an absolute lower bound, clamped to 90 days.
pub(crate) fn resolve_since(
    since: Option<&str>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ApiError> {
    let raw = since
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SINCE);
    let bad = || {
        ApiError(AgentumError::Config(format!(
            "since must be RFC3339 or <n>m|h|d (got {raw:?})"
        )))
    };
    let from = if let Ok(ts) = DateTime::parse_from_rfc3339(raw) {
        ts.with_timezone(&Utc)
    } else {
        // Char-safe suffix handling: only an ASCII `m|h|d` suffix is
        // accepted, so a multi-byte last char is a 422, never a panic.
        let (num, ctor): (&str, fn(i64) -> ChronoDuration) = if let Some(n) = raw.strip_suffix('m')
        {
            (n, ChronoDuration::minutes)
        } else if let Some(n) = raw.strip_suffix('h') {
            (n, ChronoDuration::hours)
        } else if let Some(n) = raw.strip_suffix('d') {
            (n, ChronoDuration::days)
        } else {
            return Err(bad());
        };
        let n: i64 = num.parse().map_err(|_| bad())?;
        if n <= 0 {
            return Err(bad());
        }
        // Clamp before constructing the Duration (overflow-safe); the final
        // `max` below applies the exact 90-day bound.
        let d = ctor(n.min(MAX_WINDOW_DAYS * 24 * 60));
        now - d
    };
    Ok(from.max(now - ChronoDuration::days(MAX_WINDOW_DAYS)))
}

// ───── Router ────────────────────────────────────────────────────────

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route(
        "/workspaces/:workspace_id/projects/:project_id/endpoint/observed-commands",
        get(get_observed_commands).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::ProjectEndpointAuditRead),
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R23: the central shell tools come from the descriptors (built-ins
    /// cover the pre-R23 default list) and keep its order.
    #[test]
    fn central_shell_tools_from_descriptors_keep_legacy_order() {
        let cfg = central_shell_tool_config();
        let legacy = ShellToolConfig::default();
        assert_eq!(cfg.tools().first().map(String::as_str), Some("bash"));
        for t in legacy.tools() {
            assert!(cfg.is_shell_tool(t), "{t}");
        }
        assert!(
            cfg.is_shell_tool("Bash"),
            "Claude Code's Bash is a built-in shell"
        );
    }
    use agentum_core::SYSTEM_TENANT_ID_STR;
    use chrono::TimeZone;

    fn row(action: &str) -> ObservedCommandRow {
        ObservedCommandRow {
            agent_id: "a1".into(),
            action: action.into(),
            count: 5,
            last_seen: Utc.with_ymd_and_hms(2026, 10, 7, 12, 0, 0).unwrap(),
            example_command_redacted: Some("journalctl -u x".into()),
            host: Some("api.deepseek.com".into()),
            example_facts: None,
            allowed: 1,
            denied: 2,
            would_block: 2,
            forbid: 0,
        }
    }

    #[test]
    fn enrich_row_adds_catalog_tier_hard_floor_and_example() {
        let cfg = ShellToolConfig::default();
        let tiers = TierResolver::catalog_only(&cfg);

        let j = enrich_row(row("tool:bash:journalctl"), &tiers, None);
        assert_eq!(
            (j.tool.as_str(), j.bin.as_deref(), j.verb.as_deref()),
            ("bash", Some("journalctl"), None)
        );
        assert_eq!(
            j.tier,
            agentum_llm_filter::tier_of_shell(&cfg, "tool:bash:journalctl").as_str()
        );
        assert_eq!(j.tier_source, "catalog");
        assert!(!j.hard_floor);
        assert_eq!(j.catalog_example.as_deref(), Some("journalctl --no-pager"));
        assert_eq!(
            j.counts,
            ObservedCounts {
                allowed: 1,
                denied: 2,
                would_block: 2,
                forbid: 0
            }
        );

        let k = enrich_row(row("tool:bash:kubectl:get"), &tiers, None);
        assert_eq!(
            (k.bin.as_deref(), k.verb.as_deref()),
            (Some("kubectl"), Some("get"))
        );
        assert_eq!(k.tier, "low");

        let c = enrich_row(row("tool:bash:curl"), &tiers, None);
        assert!(c.hard_floor);
        assert_eq!(c.tier, "high");

        let u = enrich_row(row("tool:bash:frobnicate"), &tiers, None);
        assert_eq!(
            (u.tier, u.hard_floor, u.catalog_example.clone()),
            ("unknown", false, None)
        );

        // Not a configured shell tool ⇒ never inherits the bin's tier.
        let g = enrich_row(row("tool:github:cat"), &tiers, None);
        assert_eq!(g.tier, "unknown");

        let base = enrich_row(row("tool:bash"), &tiers, None);
        assert_eq!((base.tool.as_str(), base.bin.clone()), ("bash", None));
    }

    async fn engine(policy: &str) -> agentum_authz::PolicyEngine {
        let e = agentum_authz::PolicyEngine::new(Arc::new(agentum_authz::MemoryPolicyStore::new()))
            .await
            .expect("engine");
        if !policy.is_empty() {
            e.load_inline(policy).await.expect("load policy");
        }
        e
    }

    #[tokio::test]
    async fn current_verdict_classifies_allow_default_deny_forbid_and_hard_floor() {
        const POLICY: &str = r#"
            permit(principal, action == Agentum::Action::"tool:bash", resource);
            permit(principal, action == Agentum::Action::"tool:bash:whoami", resource);
            forbid(principal, action == Agentum::Action::"tool:bash:curl", resource);
            "#;
        let e = engine("").await;
        let ctx = AgentCedarContext::empty();
        let v = |action: &str, hf: bool| {
            current_verdict(
                &e,
                SYSTEM_TENANT_ID_STR,
                "agent-1",
                action,
                "api.deepseek.com",
                &ctx,
                hf,
                Some(POLICY),
            )
        };

        let allow = v("tool:bash:whoami", false);
        assert_eq!((allow.decision, allow.deny_kind), ("allow", None));
        assert_eq!(allow.policy_hash.len(), 64);

        let dd = v("tool:bash:hostname", false);
        assert_eq!((dd.decision, dd.deny_kind), ("deny", Some("default_deny")));

        let f = v("tool:bash:curl", true);
        assert_eq!((f.decision, f.deny_kind), ("deny", Some("forbid")));
        assert!(
            f.rule_id.is_some(),
            "forbid deny carries the forbid policy id"
        );

        let hf = v("tool:bash:wget", true);
        assert_eq!((hf.decision, hf.deny_kind), ("deny", Some("hard_floor")));

        // `tool:bash:*` is the only umbrella; `action in [tool]` doesn't cover commands.
        let r = current_verdict(
            &e,
            SYSTEM_TENANT_ID_STR,
            "agent-1",
            "tool:bash:id",
            "*",
            &ctx,
            false,
            Some(r#"permit(principal, action in [Agentum::Action::"tool"], resource);"#),
        );
        assert_eq!(r.deny_kind, Some("default_deny"));
    }

    #[tokio::test]
    async fn current_verdict_no_policy_is_classified() {
        let e = engine("").await;
        let r = current_verdict(
            &e,
            SYSTEM_TENANT_ID_STR,
            "agent-1",
            "tool:bash:id",
            "*",
            &AgentCedarContext::empty(),
            false,
            None,
        );
        assert_eq!((r.decision, r.deny_kind), ("deny", Some("no_policy")));
    }

    /// Final review #2: the verdict is computed against the agent's OWN
    /// (device-bundle) policy text — a permit or forbid that lives only in
    /// the central engine's tenant-merged set (another agent's row) has no
    /// effect, exactly as on the endpoint.
    #[tokio::test]
    async fn current_verdict_ignores_other_agents_rows() {
        // The central engine's tenant set holds an UNSCOPED forbid + permit
        // that, merged, would decide `tool:bash:id` / `tool:bash:uptime`.
        let e = engine(
            r#"
            forbid(principal, action == Agentum::Action::"tool:bash:id", resource);
            permit(principal, action == Agentum::Action::"tool:bash:uptime", resource);
            "#,
        )
        .await;
        let own = r#"permit(principal, action == Agentum::Action::"tool:bash:id", resource);"#;
        let ctx = AgentCedarContext::empty();
        let v = |action: &str| {
            current_verdict(
                &e,
                SYSTEM_TENANT_ID_STR,
                "agent-1",
                action,
                "*",
                &ctx,
                false,
                Some(own),
            )
        };
        assert_eq!(v("tool:bash:id").decision, "allow");
        let up = v("tool:bash:uptime");
        assert_eq!((up.decision, up.deny_kind), ("deny", Some("default_deny")));
    }

    #[test]
    fn resolve_since_defaults_parses_and_clamps() {
        let now = Utc.with_ymd_and_hms(2026, 10, 7, 12, 0, 0).unwrap();
        assert_eq!(
            resolve_since(None, now).ok(),
            Some(now - ChronoDuration::days(7))
        );
        assert_eq!(
            resolve_since(Some("24h"), now).ok(),
            Some(now - ChronoDuration::hours(24))
        );
        assert_eq!(
            resolve_since(Some("30m"), now).ok(),
            Some(now - ChronoDuration::minutes(30))
        );
        assert_eq!(
            resolve_since(Some("2026-10-01T00:00:00Z"), now).ok(),
            Some(Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).unwrap())
        );
        assert_eq!(
            resolve_since(Some("400d"), now).ok(),
            Some(now - ChronoDuration::days(90))
        );
        assert_eq!(
            resolve_since(Some("2020-01-01T00:00:00Z"), now).ok(),
            Some(now - ChronoDuration::days(90))
        );
        // Multi-byte suffixes must be rejected (422), never panic on a
        // non-char-boundary split.
        for bad in [
            "7x",
            "d",
            "-1d",
            "0h",
            "abc",
            "7é",
            "é",
            "1日",
            "7\u{1F600}",
        ] {
            assert!(resolve_since(Some(bad), now).is_err(), "{bad}");
        }
    }

    #[test]
    fn uuid_params_are_validated() {
        assert_eq!(validate_uuid_param("agent_id", None).ok(), Some(None));
        assert_eq!(
            validate_uuid_param("agent_id", Some(" ".into())).ok(),
            Some(None)
        );
        assert!(validate_uuid_param("agent_id", Some("nope".into())).is_err());
        let u = Uuid::new_v4().to_string();
        assert_eq!(
            validate_uuid_param("agent_id", Some(u.clone())).ok(),
            Some(Some(u))
        );
    }

    fn verdict(decision: &'static str, deny_kind: Option<&'static str>) -> CurrentVerdict {
        CurrentVerdict {
            decision,
            deny_kind,
            rule_id: None,
            policy_hash: String::new(),
            context_unavailable: false,
        }
    }

    #[test]
    fn allowable_only_for_default_denied_concrete_non_floor_catalogued_sub_actions() {
        let cfg = ShellToolConfig::default();
        let tiers = TierResolver::catalog_only(&cfg);
        let dd = || Some(verdict("deny", Some("default_deny")));
        let case = |action: &str, v: Option<CurrentVerdict>| {
            let o = enrich_row(row(action), &tiers, v);
            (o.allowable, o.not_allowable_reason)
        };
        assert_eq!(case("tool:bash:journalctl", dd()), (true, None));
        assert_eq!(case("tool:bash:kubectl:get", dd()), (true, None));
        assert_eq!(case("tool:bash", dd()), (false, Some("base_tool_action")));
        assert_eq!(
            case("tool:github:cat", dd()),
            (false, Some("not_a_shell_sub_action"))
        );
        assert_eq!(
            case("tool:bash:*", dd()),
            (false, Some("not_a_shell_sub_action"))
        );
        assert_eq!(case("tool:bash:curl", dd()), (false, Some("hard_floor")));
        assert_eq!(
            case("tool:bash:frobnicate", dd()),
            (false, Some("unknown_tier"))
        );
        assert_eq!(
            case(
                "tool:bash:journalctl",
                Some(verdict("deny", Some("forbid")))
            ),
            (false, Some("forbidden_by_policy"))
        );
        assert_eq!(
            case(
                "tool:bash:journalctl",
                Some(verdict("deny", Some("no_policy")))
            ),
            (false, Some("no_policy"))
        );
        assert_eq!(
            case("tool:bash:journalctl", Some(verdict("deny", Some("error")))),
            (false, Some("verdict_error"))
        );
        assert_eq!(
            case("tool:bash:journalctl", None),
            (false, Some("verdict_unavailable"))
        );
        assert_eq!(
            case("tool:bash:journalctl", Some(verdict("allow", None))),
            (false, Some("already_allowed"))
        );
        // R01 Gate-2 v2 forms are never one-click allowable.
        assert_eq!(
            case("tool:bash:@unanalyzable", dd()),
            (false, Some("unanalyzable"))
        );
        assert_eq!(
            case("tool:bash:@ssm:@unanalyzable", dd()),
            (false, Some("unanalyzable"))
        );
        for remote in [
            "tool:bash:@ssm:cat",
            "tool:bash:@ssm:aws:s3:ls",
            "tool:bash:@ssh:df",
            "tool:bash:@kexec:ls",
            "tool:bash:@container:ps",
            "tool:bash:@ssm:@ssh:df",
        ] {
            assert_eq!(
                case(remote, dd()),
                (false, Some("remote_action")),
                "{remote}"
            );
        }
        assert_eq!(
            case("tool:bash:aws:ec2:describe-instances", dd()),
            (false, Some("unknown_tier"))
        );
        assert_eq!(
            case("tool:bash:@ssm:*", dd()),
            (false, Some("not_a_shell_sub_action"))
        );
    }

    /// Even a (hypothetical) tenant override for `@unanalyzable` or a remote
    /// form never makes it allowable: overrides apply only to LOCAL
    /// concrete sub-actions.
    #[test]
    fn v2_forms_ignore_tier_overrides() {
        let cfg = ShellToolConfig::default();
        let mut overrides = HashMap::new();
        for a in ["tool:bash:@unanalyzable", "tool:bash:@ssm:cat"] {
            overrides.insert(a.to_string(), Tier::Low);
        }
        let tiers = TierResolver::with_overrides(&cfg, overrides);
        let dd = Some(verdict("deny", Some("default_deny")));
        let u = enrich_row(row("tool:bash:@unanalyzable"), &tiers, dd.clone());
        assert_eq!((u.allowable, u.tier_source), (false, "catalog"));
        let r = enrich_row(row("tool:bash:@ssm:cat"), &tiers, dd);
        assert_eq!((r.allowable, r.tier_source), (false, "catalog"));
    }

    /// R01: an observed v2 row is re-evaluated with its stored facts over
    /// the complete context shape (a `context.floor` forbid applies); a v1
    /// row / truncated facts fall back to an empty context, flagged.
    #[tokio::test]
    async fn observed_row_verdict_uses_stored_facts() {
        const POLICY: &str = r#"
            permit(principal, action in [Agentum::Action::"tool:bash:*"], resource);
            forbid(principal, action in [Agentum::Action::"tool:bash:*"], resource)
              when { context has floor && context.floor.containsAny(["sensitive_path"]) };
            forbid(principal, action == Agentum::Action::"tool:bash:kubectl:get", resource)
              when { context.kube.context == "prod" };
            "#;
        let e = engine("").await;
        let ctx = AgentCedarContext::empty();
        let v = |action: &str, facts: Option<serde_json::Value>| {
            observed_row_verdict(
                &e,
                SYSTEM_TENANT_ID_STR,
                "a1",
                action,
                "*",
                &ctx,
                false,
                Some(POLICY),
                facts.as_ref(),
            )
        };
        // v2 facts: the floor forbid applies.
        let floored = v(
            "tool:bash:cat",
            Some(serde_json::json!({"kind": "exec", "bin": "cat", "floor": ["sensitive_path"]})),
        );
        assert_eq!(
            (floored.decision, floored.deny_kind),
            ("deny", Some("forbid"))
        );
        assert!(!floored.context_unavailable);
        // Partial facts still evaluate over the complete shape (no attribute
        // error on `context.kube.context`): allowed for a dev context.
        let dev = v(
            "tool:bash:kubectl:get",
            Some(serde_json::json!({"kube": {"context": "dev"}})),
        );
        assert_eq!(dev.decision, "allow", "{dev:?}");
        let prod = v(
            "tool:bash:kubectl:get",
            Some(serde_json::json!({"kube": {"context": "prod"}})),
        );
        assert_eq!((prod.decision, prod.deny_kind), ("deny", Some("forbid")));
        // v1 row: empty context, flagged; the floor forbid cannot apply.
        let v1 = v("tool:bash:cat", None);
        assert!(v1.context_unavailable);
        assert_eq!(v1.decision, "allow");
        // Truncated facts are treated like a v1 row.
        let t = v(
            "tool:bash:cat",
            Some(serde_json::json!({"truncated": "event_cap", "bytes": 9000})),
        );
        assert!(t.context_unavailable);
        let ser = serde_json::to_value(&t).expect("ser");
        assert_eq!(ser["context_unavailable"], true);
        let ser = serde_json::to_value(&floored).expect("ser");
        assert!(ser.get("context_unavailable").is_none());
    }
}
